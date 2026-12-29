// SPDX-License-Identifier: Apache-2.0
//! Bidirectional Privacy Release Gate (`#250` §2): inspects inbound and outbound payloads
//! BEFORE serialization or streaming, distinguishes Offline / ScopedConnectorRead /
//! OnDeviceInference / ApprovedLanPeer, supports Deny / FieldAllowlist / Redact /
//! RequireApproval, fails closed when classification or redaction cannot complete, and
//! guarantees 0 protected bytes released on denial (including streamed prefixes) and
//! 0 raw secrets in audit records.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::continuum_privacy::is_hard_excluded_path;
use crate::object_offer::{DlpGate, OfferDestination, instructions_cannot_grant_authority};
use crate::receipts::redact_sensitive_text;

use super::{MCP_ECOSYSTEM_SCHEMA, McpEcosystemError, sha256_hex};

/// Direction inspected by [`PrivacyReleaseGate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GateDirection {
    Outbound,
    Inbound,
}

impl GateDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outbound => "outbound",
            Self::Inbound => "inbound",
        }
    }
}

/// Distinct destination / trust zone for privacy policy evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ReleaseDestination {
    Offline,
    ScopedConnectorRead {
        connector_id: String,
        account_id: String,
    },
    OnDeviceInference,
    ApprovedLanPeer {
        peer_id: String,
        pinned_fingerprint: String,
    },
}

impl ReleaseDestination {
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::ScopedConnectorRead { .. } => "scoped_connector_read",
            Self::OnDeviceInference => "on_device_inference",
            Self::ApprovedLanPeer { .. } => "approved_lan_peer",
        }
    }

    pub fn destination_label(&self) -> String {
        match self {
            Self::Offline => String::from("offline"),
            Self::ScopedConnectorRead {
                connector_id,
                account_id,
            } => format!("connector:{connector_id}@{account_id}"),
            Self::OnDeviceInference => String::from("on_device_inference"),
            Self::ApprovedLanPeer { peer_id, .. } => format!("lan_peer:{peer_id}"),
        }
    }
}

/// Action configured by a [`PrivacyPolicyRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrivacyRuleAction {
    Deny,
    FieldAllowlist,
    Redact,
    RequireApproval,
}

impl PrivacyRuleAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::FieldAllowlist => "field_allowlist",
            Self::Redact => "redact",
            Self::RequireApproval => "require_approval",
        }
    }
}

/// Classification/redaction readiness state for fail-closed checking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrivacyClassificationStatus {
    Classified,
    ClassifierUnavailable,
    RedactionEngineFailed,
}

/// Configured destination policy rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyPolicyRule {
    pub destination_kind: &'static str,
    pub action: PrivacyRuleAction,
    pub allowed_fields: Vec<String>,
    pub allow_sensitive_after_redaction: bool,
}

/// Structured candidate payload evaluated BEFORE serialization or streaming.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleasePayload {
    pub source_path: String,
    pub fields: Vec<(String, String)>,
    pub raw_body: String,
    pub classification_status: PrivacyClassificationStatus,
}

impl ReleasePayload {
    pub fn canonical_digest(&self) -> String {
        let mut buf = format!("path={}\n", self.source_path);
        for (k, v) in &self.fields {
            buf.push_str(&format!("{k}={v}\n"));
        }
        buf.push_str(&self.raw_body);
        sha256_hex(buf.as_bytes())
    }
}

/// Outcome kind emitted by [`PrivacyReleaseGate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrivacyDecisionKind {
    Allowed,
    AllowedFiltered,
    AllowedRedacted,
    ApprovalRequired,
    Denied,
}

impl PrivacyDecisionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::AllowedFiltered => "allowed_filtered",
            Self::AllowedRedacted => "allowed_redacted",
            Self::ApprovalRequired => "approval_required",
            Self::Denied => "denied",
        }
    }
}

/// Redacted audit record guaranteed to contain 0 raw secret bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyAuditRecord {
    pub schema_version: String,
    pub direction: GateDirection,
    pub destination_label: String,
    pub decision: PrivacyDecisionKind,
    pub reason_code: &'static str,
    pub payload_sha256: String,
    pub released_bytes: usize,
    pub finding_codes: Vec<&'static str>,
    pub contains_raw_secret: bool,
}

/// Result of a single-shot bidirectional privacy release check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyDecision {
    pub kind: PrivacyDecisionKind,
    pub allowed: bool,
    pub released_fields: Vec<(String, String)>,
    pub released_body: String,
    pub released_bytes: usize,
    pub protected_bytes_released: usize,
    pub approval_digest: Option<String>,
    pub audit: PrivacyAuditRecord,
}

/// Result of a buffered stream evaluation guaranteeing 0 leaked prefix bytes on denial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamReleaseDecision {
    pub allowed: bool,
    pub released_chunks: Vec<String>,
    pub released_bytes: usize,
    pub protected_bytes_released: usize,
    pub audit: PrivacyAuditRecord,
}

/// Bidirectional Privacy Release Gate (`#250` §2).
#[derive(Clone, Debug)]
pub struct PrivacyReleaseGate {
    dlp: DlpGate,
    rules: Vec<PrivacyPolicyRule>,
    approved_lan_peers: BTreeSet<(String, String)>,
    custom_canaries: Vec<String>,
    audit_log: Vec<PrivacyAuditRecord>,
}

impl Default for PrivacyReleaseGate {
    fn default() -> Self {
        Self::new()
    }
}

impl PrivacyReleaseGate {
    pub fn new() -> Self {
        Self {
            dlp: DlpGate::new(),
            rules: Vec::new(),
            approved_lan_peers: BTreeSet::new(),
            custom_canaries: Vec::new(),
            audit_log: Vec::new(),
        }
    }

    pub fn add_canary(&mut self, marker: impl Into<String>) {
        let m = marker.into();
        if !m.is_empty() && !self.custom_canaries.iter().any(|x| x == &m) {
            self.dlp = self.dlp.clone().with_private_marker(m.clone());
            self.custom_canaries.push(m);
        }
    }

    pub fn approve_lan_peer(&mut self, peer_id: &str, pinned_fingerprint: &str) {
        self.approved_lan_peers
            .insert((String::from(peer_id), String::from(pinned_fingerprint)));
    }

    pub fn set_rule(&mut self, rule: PrivacyPolicyRule) {
        self.rules
            .retain(|r| r.destination_kind != rule.destination_kind);
        self.rules.push(rule);
    }

    pub fn audit_log(&self) -> &[PrivacyAuditRecord] {
        &self.audit_log
    }

    fn rule_for(&self, dest: &ReleaseDestination) -> Option<&PrivacyPolicyRule> {
        let kind = dest.kind_str();
        self.rules.iter().find(|r| r.destination_kind == kind)
    }

    fn contains_sensitive_content(&self, text: &str) -> (bool, Vec<&'static str>) {
        let scan = self
            .dlp
            .scan_outbound("/work/check", text, OfferDestination::LocalAgent, false);
        let codes: Vec<&'static str> = scan.findings.iter().map(|f| f.kind.code()).collect();
        let canary_hit = self
            .custom_canaries
            .iter()
            .any(|c| !c.is_empty() && text.contains(c.as_str()));
        (!codes.is_empty() || canary_hit, codes)
    }

    fn redact_text(&self, text: &str) -> String {
        let mut out = redact_sensitive_text(text);
        for canary in &self.custom_canaries {
            if !canary.is_empty() {
                out = out.replace(canary.as_str(), "[REDACTED]");
            }
        }
        out
    }

    fn deny_result(
        &mut self,
        direction: GateDirection,
        dest: &ReleaseDestination,
        reason_code: &'static str,
        payload_sha256: String,
        finding_codes: Vec<&'static str>,
    ) -> PrivacyDecision {
        let audit = PrivacyAuditRecord {
            schema_version: String::from(MCP_ECOSYSTEM_SCHEMA),
            direction,
            destination_label: dest.destination_label(),
            decision: PrivacyDecisionKind::Denied,
            reason_code,
            payload_sha256,
            released_bytes: 0,
            finding_codes,
            contains_raw_secret: false,
        };
        self.audit_log.push(audit.clone());
        PrivacyDecision {
            kind: PrivacyDecisionKind::Denied,
            allowed: false,
            released_fields: Vec::new(),
            released_body: String::new(),
            released_bytes: 0,
            protected_bytes_released: 0,
            approval_digest: None,
            audit,
        }
    }

    /// Evaluates a payload in `direction` for `dest` BEFORE serialization/transmission.
    pub fn evaluate_release(
        &mut self,
        direction: GateDirection,
        dest: &ReleaseDestination,
        payload: &ReleasePayload,
        approved_digest: Option<&str>,
    ) -> PrivacyDecision {
        let digest = payload.canonical_digest();
        // Fail closed when required classification/redaction engine cannot complete.
        match payload.classification_status {
            PrivacyClassificationStatus::ClassifierUnavailable => {
                return self.deny_result(
                    direction,
                    dest,
                    McpEcosystemError::PrivacyClassificationIncomplete.code(),
                    digest,
                    Vec::new(),
                );
            }
            PrivacyClassificationStatus::RedactionEngineFailed => {
                return self.deny_result(
                    direction,
                    dest,
                    McpEcosystemError::PrivacyRedactionFailed.code(),
                    digest,
                    Vec::new(),
                );
            }
            PrivacyClassificationStatus::Classified => {}
        }

        // Unapproved LAN peers are rejected fail-closed.
        if let ReleaseDestination::ApprovedLanPeer {
            peer_id,
            pinned_fingerprint,
        } = dest
            && !self
                .approved_lan_peers
                .contains(&(peer_id.clone(), pinned_fingerprint.clone()))
        {
            return self.deny_result(direction, dest, "lan_peer_not_approved", digest, Vec::new());
        }

        // Hard-excluded paths (/vault, /etc/shadow, /etc/keyring) are unconditionally denied.
        if is_hard_excluded_path(&payload.source_path).is_some() {
            return self.deny_result(
                direction,
                dest,
                "protected_path_excluded",
                digest,
                alloc::vec!["dlp_protected_vault_path"],
            );
        }

        // Inbound direction additionally blocks prompt injection & authority escalation.
        if direction == GateDirection::Inbound {
            let mut inj_codes = Vec::new();
            for (_, v) in &payload.fields {
                inj_codes.extend(
                    instructions_cannot_grant_authority(v)
                        .into_iter()
                        .map(|f| f.kind.code()),
                );
            }
            inj_codes.extend(
                instructions_cannot_grant_authority(&payload.raw_body)
                    .into_iter()
                    .map(|f| f.kind.code()),
            );
            if !inj_codes.is_empty() {
                return self.deny_result(
                    direction,
                    dest,
                    "inbound_authority_injection_blocked",
                    digest,
                    inj_codes,
                );
            }
        }

        let rule = self.rule_for(dest).cloned().unwrap_or(PrivacyPolicyRule {
            destination_kind: dest.kind_str(),
            action: match dest {
                ReleaseDestination::Offline | ReleaseDestination::OnDeviceInference => {
                    PrivacyRuleAction::Redact
                }
                ReleaseDestination::ScopedConnectorRead { .. } => PrivacyRuleAction::FieldAllowlist,
                ReleaseDestination::ApprovedLanPeer { .. } => PrivacyRuleAction::RequireApproval,
            },
            allowed_fields: Vec::new(),
            allow_sensitive_after_redaction: true,
        });

        match rule.action {
            PrivacyRuleAction::Deny => self.deny_result(
                direction,
                dest,
                McpEcosystemError::PrivacyReleaseDenied.code(),
                digest,
                Vec::new(),
            ),
            PrivacyRuleAction::FieldAllowlist => {
                let mut kept = Vec::new();
                let mut bytes = 0usize;
                for (k, v) in &payload.fields {
                    if rule.allowed_fields.iter().any(|a| a == k) {
                        let (has_secret, codes) = self.contains_sensitive_content(v);
                        if has_secret {
                            return self.deny_result(
                                direction,
                                dest,
                                "allowlisted_field_contains_secret",
                                digest,
                                codes,
                            );
                        }
                        bytes = bytes.saturating_add(k.len() + v.len());
                        kept.push((k.clone(), v.clone()));
                    }
                }
                let audit = PrivacyAuditRecord {
                    schema_version: String::from(MCP_ECOSYSTEM_SCHEMA),
                    direction,
                    destination_label: dest.destination_label(),
                    decision: PrivacyDecisionKind::AllowedFiltered,
                    reason_code: "field_allowlist_applied",
                    payload_sha256: digest,
                    released_bytes: bytes,
                    finding_codes: Vec::new(),
                    contains_raw_secret: false,
                };
                self.audit_log.push(audit.clone());
                PrivacyDecision {
                    kind: PrivacyDecisionKind::AllowedFiltered,
                    allowed: true,
                    released_fields: kept,
                    released_body: String::new(),
                    released_bytes: bytes,
                    protected_bytes_released: 0,
                    approval_digest: None,
                    audit,
                }
            }
            PrivacyRuleAction::Redact => {
                let mut red_fields = Vec::new();
                let mut codes = Vec::new();
                for (k, v) in &payload.fields {
                    let (_, fc) = self.contains_sensitive_content(v);
                    codes.extend(fc);
                    let rv = self.redact_text(v);
                    let (still_secret, _) = self.contains_sensitive_content(&rv);
                    if still_secret {
                        return self.deny_result(
                            direction,
                            dest,
                            McpEcosystemError::PrivacyRedactionFailed.code(),
                            digest,
                            codes,
                        );
                    }
                    red_fields.push((k.clone(), rv));
                }
                let (_, bc) = self.contains_sensitive_content(&payload.raw_body);
                codes.extend(bc);
                let red_body = self.redact_text(&payload.raw_body);
                let (still_secret, _) = self.contains_sensitive_content(&red_body);
                if still_secret || (!codes.is_empty() && !rule.allow_sensitive_after_redaction) {
                    return self.deny_result(
                        direction,
                        dest,
                        McpEcosystemError::PrivacyRedactionFailed.code(),
                        digest,
                        codes,
                    );
                }
                let bytes = red_body.len()
                    + red_fields
                        .iter()
                        .map(|(k, v)| k.len() + v.len())
                        .sum::<usize>();
                let kind = if codes.is_empty() {
                    PrivacyDecisionKind::Allowed
                } else {
                    PrivacyDecisionKind::AllowedRedacted
                };
                let audit = PrivacyAuditRecord {
                    schema_version: String::from(MCP_ECOSYSTEM_SCHEMA),
                    direction,
                    destination_label: dest.destination_label(),
                    decision: kind,
                    reason_code: if codes.is_empty() {
                        "clean_release"
                    } else {
                        "redacted_before_release"
                    },
                    payload_sha256: digest,
                    released_bytes: bytes,
                    finding_codes: codes,
                    contains_raw_secret: false,
                };
                self.audit_log.push(audit.clone());
                PrivacyDecision {
                    kind,
                    allowed: true,
                    released_fields: red_fields,
                    released_body: red_body,
                    released_bytes: bytes,
                    protected_bytes_released: 0,
                    approval_digest: None,
                    audit,
                }
            }
            PrivacyRuleAction::RequireApproval => {
                // Secrets are still blocked even under RequireApproval unless cleaned first.
                let (body_secret, mut codes) = self.contains_sensitive_content(&payload.raw_body);
                let mut field_secret = false;
                for (_, v) in &payload.fields {
                    let (hs, fc) = self.contains_sensitive_content(v);
                    if hs {
                        field_secret = true;
                        codes.extend(fc);
                    }
                }
                if body_secret || field_secret {
                    return self.deny_result(
                        direction,
                        dest,
                        "secret_blocked_before_approval",
                        digest,
                        codes,
                    );
                }
                if approved_digest != Some(digest.as_str()) {
                    let audit = PrivacyAuditRecord {
                        schema_version: String::from(MCP_ECOSYSTEM_SCHEMA),
                        direction,
                        destination_label: dest.destination_label(),
                        decision: PrivacyDecisionKind::ApprovalRequired,
                        reason_code: McpEcosystemError::PrivacyApprovalRequired.code(),
                        payload_sha256: digest.clone(),
                        released_bytes: 0,
                        finding_codes: Vec::new(),
                        contains_raw_secret: false,
                    };
                    self.audit_log.push(audit.clone());
                    return PrivacyDecision {
                        kind: PrivacyDecisionKind::ApprovalRequired,
                        allowed: false,
                        released_fields: Vec::new(),
                        released_body: String::new(),
                        released_bytes: 0,
                        protected_bytes_released: 0,
                        approval_digest: Some(digest),
                        audit,
                    };
                }
                let bytes = payload.raw_body.len()
                    + payload
                        .fields
                        .iter()
                        .map(|(k, v)| k.len() + v.len())
                        .sum::<usize>();
                let audit = PrivacyAuditRecord {
                    schema_version: String::from(MCP_ECOSYSTEM_SCHEMA),
                    direction,
                    destination_label: dest.destination_label(),
                    decision: PrivacyDecisionKind::Allowed,
                    reason_code: "approved_digest_matched",
                    payload_sha256: digest,
                    released_bytes: bytes,
                    finding_codes: Vec::new(),
                    contains_raw_secret: false,
                };
                self.audit_log.push(audit.clone());
                PrivacyDecision {
                    kind: PrivacyDecisionKind::Allowed,
                    allowed: true,
                    released_fields: payload.fields.clone(),
                    released_body: payload.raw_body.clone(),
                    released_bytes: bytes,
                    protected_bytes_released: 0,
                    approval_digest: None,
                    audit,
                }
            }
        }
    }

    /// Evaluates a chunked stream BEFORE emitting any chunk, guaranteeing **0 protected bytes
    /// (and 0 streamed prefixes)** are released when a later chunk triggers denial!
    pub fn evaluate_stream_release(
        &mut self,
        direction: GateDirection,
        dest: &ReleaseDestination,
        source_path: &str,
        chunks: &[&str],
        classification_status: PrivacyClassificationStatus,
    ) -> StreamReleaseDecision {
        let mut combined = String::new();
        for c in chunks {
            combined.push_str(c);
        }
        let payload = ReleasePayload {
            source_path: String::from(source_path),
            fields: Vec::new(),
            raw_body: combined,
            classification_status,
        };
        let (has_secret, codes) = self.contains_sensitive_content(&payload.raw_body);
        if has_secret {
            let denied = self.deny_result(
                direction,
                dest,
                "stream_protected_bytes_blocked",
                payload.canonical_digest(),
                codes,
            );
            return StreamReleaseDecision {
                allowed: false,
                released_chunks: Vec::new(),
                released_bytes: 0,
                protected_bytes_released: 0,
                audit: denied.audit,
            };
        }
        let dec = self.evaluate_release(direction, dest, &payload, None);
        if !dec.allowed {
            return StreamReleaseDecision {
                allowed: false,
                released_chunks: Vec::new(),
                released_bytes: 0,
                protected_bytes_released: 0,
                audit: dec.audit,
            };
        }
        let out_chunks: Vec<String> = chunks.iter().map(|c| String::from(*c)).collect();
        let bytes = out_chunks.iter().map(String::len).sum();
        StreamReleaseDecision {
            allowed: true,
            released_chunks: out_chunks,
            released_bytes: bytes,
            protected_bytes_released: 0,
            audit: dec.audit,
        }
    }
}
