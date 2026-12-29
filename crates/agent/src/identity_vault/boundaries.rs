// SPDX-License-Identifier: Apache-2.0
//! Strict `StandardUser` vs `Admin` vs `LockedSession` vs `AgentCaller` access boundary
//! enforcement and planted-secret diagnostic/audit leak auditor (`M133`, `#288` & `#307`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::continuum_privacy::redact_continuum_text;

use super::credentials::{CredentialKind, PasswordManager};
use super::fido2::Fido2AuthenticatorRegistry;
use super::{
    CREDENTIALS_EXCLUDED_FROM_AGENT_CONTEXT, CREDENTIALS_EXCLUDED_FROM_TELEMETRY,
    IDENTITY_VAULT_SCHEMA, IdentityVaultError, MAX_AUDIT_LOG_ENTRIES, MAX_PLANTED_MARKERS,
};

/// Canonical versioned schema identifier for `#307` User Trust Public Commitments.
pub const TRUST_COMMITMENTS_SCHEMA: &str = "rustic-trust-commitments-v1";

/// Honest delivery status for each `#307` public commitment row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrustCommitmentStatus {
    Verified,
    InProgress,
    DeferredHardwareGate,
}

impl TrustCommitmentStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "Verified",
            Self::InProgress => "InProgress",
            Self::DeferredHardwareGate => "DeferredHardwareGate",
        }
    }
}

/// Versioned `#307` User Trust Public Commitment entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustCommitmentRow {
    pub id: &'static str,
    pub wave: &'static str,
    pub status: TrustCommitmentStatus,
    pub refs: &'static str,
    pub summary: &'static str,
}

/// Authoritative `#307` User Trust Public Commitments table (never claims unshipped Wave 5/6 work).
pub const PUBLIC_TRUST_COMMITMENTS: &[TrustCommitmentRow] = &[
    TrustCommitmentRow {
        id: "clean_editions_zero_ai",
        wave: "wave0",
        status: TrustCommitmentStatus::Verified,
        refs: "PR #372 (#317)",
        summary: "Core/Desktop Clean Editions ship 0% AI crates, services, and binaries",
    },
    TrustCommitmentRow {
        id: "concrete_authority_adr0002",
        wave: "wave0",
        status: TrustCommitmentStatus::Verified,
        refs: "PR #371 (ADR-0002)",
        summary: "Scoped finite-TTL grants with zero coarse tiers and 0 revived on reboot",
    },
    TrustCommitmentRow {
        id: "hardware_trusted_prompts",
        wave: "wave0",
        status: TrustCommitmentStatus::Verified,
        refs: "PR #371 (ADR-0007)",
        summary: "800ms hardware-only prompts excluded from ui.windows and ui.capture",
    },
    TrustCommitmentRow {
        id: "quality_lab_lifespan",
        wave: "wave0",
        status: TrustCommitmentStatus::Verified,
        refs: "PR #373 (#278, #290)",
        summary: "Redacted HW-EVIDENCE v1 and honest QEMU vs unmeasured bare-metal labels",
    },
    TrustCommitmentRow {
        id: "trust_center_radar_inspector",
        wave: "wave1",
        status: TrustCommitmentStatus::Verified,
        refs: "PR #376 (#321, #265, #266, #296)",
        summary: "Emergency stop-all, timed net isolate, Privacy Radar, read-only inspector",
    },
    TrustCommitmentRow {
        id: "proof_receipts_contracts",
        wave: "wave1",
        status: TrustCommitmentStatus::Verified,
        refs: "PR #377 (#308, #309, #311)",
        summary: "Separates untrusted model statements from verified destination receipts",
    },
    TrustCommitmentRow {
        id: "continuum_cow_recovery",
        wave: "wave2",
        status: TrustCommitmentStatus::Verified,
        refs: "PR #378-#382 (#349-#359)",
        summary: "Privacy-excluded causal CoW selective recovery verified in UEFI QEMU",
    },
    TrustCommitmentRow {
        id: "app_dna_rpkg_v2_api",
        wave: "wave3",
        status: TrustCommitmentStatus::Verified,
        refs: "PR #383 (#337, #285, #336)",
        summary: "Ed25519 RUSTPKG2 packages, clean uninstall GC, and typed Personal API",
    },
    TrustCommitmentRow {
        id: "living_objects_clipboard",
        wave: "wave3",
        status: TrustCommitmentStatus::Verified,
        refs: "PR #384 (#263, #255, #262)",
        summary: "Frozen ObjectOffer DLP gate and secret clipboard exclusion/zeroization",
    },
    TrustCommitmentRow {
        id: "trials_updates_ghost_shadow",
        wave: "wave3",
        status: TrustCommitmentStatus::Verified,
        refs: "PR #385 (#264, #257, #310)",
        summary: "CoW TrialSession, LKG updates, disposable Ghost apps, non-mutating Shadow",
    },
    TrustCommitmentRow {
        id: "inbox_focus_spaces_a11y",
        wave: "wave3",
        status: TrustCommitmentStatus::Verified,
        refs: "PR #386-#388 (#295, #254, #284)",
        summary: "Hardware Decision Inbox, OS-enforced SpaceId, boot-to-rescue a11y",
    },
    TrustCommitmentRow {
        id: "supervision_rescue_resources",
        wave: "wave4",
        status: TrustCommitmentStatus::Verified,
        refs: "PR #389-#390 (#279, #282, #280)",
        summary: "IPC gen/FLR fencing, CoW trial repair, 0% AI Rescue, currency ledger",
    },
    TrustCommitmentRow {
        id: "agents_mcp_guest_adapter",
        wave: "wave4",
        status: TrustCommitmentStatus::Verified,
        refs: "PR #391 (#249, #250, #367, #361)",
        summary: "Outbound MCP isolation, PrivacyReleaseGate, narrow Linux guest RPC",
    },
    TrustCommitmentRow {
        id: "credential_isolation_fido2",
        wave: "wave4",
        status: TrustCommitmentStatus::Verified,
        refs: "M133 (#288, #307)",
        summary: "Account/app ChaCha20-Poly1305 vault, optional P-256 FIDO2, 0 planted leaks",
    },
    TrustCommitmentRow {
        id: "wave4_open_workstreams",
        wave: "wave4",
        status: TrustCommitmentStatus::InProgress,
        refs: "#274, #323",
        summary: "Remaining Wave 4 milestones pending merge; not claimed complete",
    },
    TrustCommitmentRow {
        id: "wave5_roadmap_items",
        wave: "wave5",
        status: TrustCommitmentStatus::InProgress,
        refs: "#319, #292, #341, #286",
        summary: "Planned Wave 5 commitments (never claimed shipped)",
    },
    TrustCommitmentRow {
        id: "wave6_hw_peer_rd_gates",
        wave: "wave6",
        status: TrustCommitmentStatus::DeferredHardwareGate,
        refs: "#314, #315/#272, #277, #31",
        summary: "Cross-device peer trusted path (#272) and bare-metal HCL/R&D gates (#31)",
    },
];

/// Security principal attempting an identity-vault or diagnostic operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityCallerRole {
    /// Non-admin interactive user scoped strictly to one `(account_id, app_id)`.
    StandardUser { account_id: String, app_id: String },
    /// Interactive administrator; admin recovery slots additionally require `hardware_confirmed`.
    Admin {
        account_id: String,
        app_id: String,
        hardware_confirmed: bool,
    },
    /// Locked desktop/session principal (denied all secret reads and writes).
    LockedSession { account_id: String },
    /// Any delegated or local AI/automation agent (ALWAYS denied raw credential access).
    AgentCaller {
        agent_id: String,
        delegated_account_id: String,
        app_id: String,
    },
}

impl IdentityCallerRole {
    /// Constructs a canonical [`IdentityCallerRole`] from authenticated caller flags.
    pub fn from_flags(
        pid: u64,
        is_admin: bool,
        is_agent: bool,
        locked: bool,
        account_id: &str,
        app_id: &str,
        hardware_confirmed: bool,
    ) -> Self {
        let (acct, app) = (String::from(account_id), String::from(app_id));
        if is_agent {
            Self::AgentCaller {
                agent_id: format!("pid-{pid}"),
                delegated_account_id: acct,
                app_id: app,
            }
        } else if locked {
            Self::LockedSession { account_id: acct }
        } else if is_admin {
            Self::Admin {
                account_id: acct,
                app_id: app,
                hardware_confirmed,
            }
        } else {
            Self::StandardUser {
                account_id: acct,
                app_id: app,
            }
        }
    }

    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::StandardUser { .. } => "standard_user",
            Self::Admin { .. } => "admin",
            Self::LockedSession { .. } => "locked_session",
            Self::AgentCaller { .. } => "agent_caller",
        }
    }
}

/// Requested identity-vault operation evaluated by [`IdentityBoundaryGate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityAction {
    ReadCredential {
        target_account: String,
        target_app: String,
        origin: String,
        credential_id: String,
    },
    StoreCredential {
        target_account: String,
        target_app: String,
        origin: String,
        credential_id: String,
        kind: CredentialKind,
    },
    ReadAdminRecoverySlot {
        target_account: String,
        slot_id: String,
    },
    ListMetadata {
        target_account: String,
        target_app: String,
    },
    VerifyPasskey {
        target_account: String,
        rp_id: String,
    },
    ExportDiagnostics,
}

impl IdentityAction {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ReadCredential { .. } => "read_credential",
            Self::StoreCredential { .. } => "store_credential",
            Self::ReadAdminRecoverySlot { .. } => "read_admin_recovery_slot",
            Self::ListMetadata { .. } => "list_metadata",
            Self::VerifyPasskey { .. } => "verify_passkey",
            Self::ExportDiagnostics => "export_diagnostics",
        }
    }
}

/// Synthetic canary secret planted solely to verify zero leakage in audit & diagnostic exports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlantedSecretMarker {
    pub label: String,
    pub marker_value: String,
}

/// Secret-free bounded audit record captured by [`IdentityBoundaryGate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundaryAuditEntry {
    pub seq: u64,
    pub tick: u64,
    pub caller_kind: &'static str,
    pub action: &'static str,
    pub allowed: bool,
    pub reason_code: &'static str,
    pub redacted_summary: String,
}

/// Scrubbed diagnostic export verified against every registered [`PlantedSecretMarker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedIdentityDiagnostics {
    pub schema: &'static str,
    pub session_locked: bool,
    pub unlocked_account_count: usize,
    pub stored_credential_count: usize,
    pub registered_passkey_count: usize,
    pub cloned_passkey_alerts: usize,
    pub agent_denials: u64,
    pub locked_denials: u64,
    pub cross_account_denials: u64,
    pub cross_app_denials: u64,
    pub admin_slot_denials: u64,
    pub credentials_excluded_from_telemetry: bool,
    pub credentials_excluded_from_agent_context: bool,
    pub audit_lines: Vec<String>,
    pub planted_markers_checked: usize,
    pub planted_markers_leaked: usize,
    pub raw_export_text: String,
}

/// Enforces `StandardUser` / `Admin` / `LockedSession` / `AgentCaller` boundaries and
/// guarantees zero planted-secret leakage across diagnostic and audit exports.
#[derive(Clone, Debug, Default)]
pub struct IdentityBoundaryGate {
    audit_log: Vec<BoundaryAuditEntry>,
    next_seq: u64,
    agent_denials: u64,
    locked_denials: u64,
    cross_account_denials: u64,
    cross_app_denials: u64,
    admin_slot_denials: u64,
    planted_markers: Vec<PlantedSecretMarker>,
}

impl IdentityBoundaryGate {
    pub const fn new() -> Self {
        Self {
            audit_log: Vec::new(),
            next_seq: 1,
            agent_denials: 0,
            locked_denials: 0,
            cross_account_denials: 0,
            cross_app_denials: 0,
            admin_slot_denials: 0,
            planted_markers: Vec::new(),
        }
    }

    /// Registers a synthetic planted secret marker (passphrase, API key, recovery key, or passkey seed)
    /// to be scrubbed and verified absent from all diagnostic/audit exports.
    pub fn register_planted_marker(
        &mut self,
        label: &str,
        marker_value: &str,
    ) -> Result<(), IdentityVaultError> {
        let lbl = label.trim();
        let val = marker_value.trim();
        if lbl.is_empty() || lbl.len() > 64 || val.len() < 4 || val.len() > 256 {
            return Err(IdentityVaultError::InvalidPlantedMarker);
        }
        if self.planted_markers.iter().any(|m| m.marker_value == val) {
            return Ok(());
        }
        if self.planted_markers.len() >= MAX_PLANTED_MARKERS {
            return Err(IdentityVaultError::TooManyPlantedMarkers);
        }
        self.planted_markers.push(PlantedSecretMarker {
            label: String::from(lbl),
            marker_value: String::from(val),
        });
        Ok(())
    }

    /// Borrows all bounded redacted audit records.
    pub fn audit_log(&self) -> &[BoundaryAuditEntry] {
        &self.audit_log
    }

    /// Records an untrusted diagnostic note after scrubbing all secret patterns and planted markers.
    pub fn record_scrubbed_note(&mut self, tick: u64, caller_kind: &'static str, raw_note: &str) {
        let scrubbed = self.scrub_text(raw_note);
        self.push_audit(
            tick,
            caller_kind,
            "diagnostic_note",
            true,
            "recorded",
            scrubbed,
        );
    }

    /// Evaluates whether `role` may perform `action` given live `session_locked` state.
    pub fn authorize(
        &mut self,
        role: &IdentityCallerRole,
        session_locked: bool,
        action: &IdentityAction,
        tick: u64,
    ) -> Result<(), IdentityVaultError> {
        let decision = self.evaluate_policy(role, session_locked, action);
        match decision {
            Ok(()) => {
                self.push_audit(
                    tick,
                    role.kind_str(),
                    action.as_str(),
                    true,
                    "allowed",
                    format!(
                        "role={} action={} outcome=allowed",
                        role.kind_str(),
                        action.as_str()
                    ),
                );
                Ok(())
            }
            Err(err) => {
                match err {
                    IdentityVaultError::AgentCredentialAccessDenied => {
                        self.agent_denials = self.agent_denials.saturating_add(1);
                    }
                    IdentityVaultError::SessionLockedDenied => {
                        self.locked_denials = self.locked_denials.saturating_add(1);
                    }
                    IdentityVaultError::CrossAccountAccessDenied => {
                        self.cross_account_denials = self.cross_account_denials.saturating_add(1);
                    }
                    IdentityVaultError::CrossAppAccessDenied => {
                        self.cross_app_denials = self.cross_app_denials.saturating_add(1);
                    }
                    IdentityVaultError::AdminRecoverySlotDenied => {
                        self.admin_slot_denials = self.admin_slot_denials.saturating_add(1);
                    }
                    _ => {}
                }
                self.push_audit(
                    tick,
                    role.kind_str(),
                    action.as_str(),
                    false,
                    err.code(),
                    format!(
                        "role={} action={} outcome=denied code={}",
                        role.kind_str(),
                        action.as_str(),
                        err.code()
                    ),
                );
                Err(err)
            }
        }
    }

    fn evaluate_policy(
        &self,
        role: &IdentityCallerRole,
        session_locked: bool,
        action: &IdentityAction,
    ) -> Result<(), IdentityVaultError> {
        // Diagnostics export is always non-secret and scrubbed; still denied raw secrets.
        if matches!(action, IdentityAction::ExportDiagnostics) {
            return Ok(());
        }

        // 1. Agents are UNCONDITIONALLY denied raw credential access & vault ops.
        if matches!(role, IdentityCallerRole::AgentCaller { .. }) {
            return Err(IdentityVaultError::AgentCredentialAccessDenied);
        }

        // 2. Locked sessions deny ALL secret reads/writes/listings (even for Admin).
        if session_locked || matches!(role, IdentityCallerRole::LockedSession { .. }) {
            return Err(IdentityVaultError::SessionLockedDenied);
        }

        match (role, action) {
            (
                IdentityCallerRole::StandardUser { account_id, app_id },
                IdentityAction::ReadCredential {
                    target_account,
                    target_app,
                    ..
                }
                | IdentityAction::ListMetadata {
                    target_account,
                    target_app,
                },
            ) => {
                if account_id != target_account {
                    return Err(IdentityVaultError::CrossAccountAccessDenied);
                }
                if app_id != target_app {
                    return Err(IdentityVaultError::CrossAppAccessDenied);
                }
                Ok(())
            }
            (
                IdentityCallerRole::StandardUser { account_id, app_id },
                IdentityAction::StoreCredential {
                    target_account,
                    target_app,
                    kind,
                    ..
                },
            ) => {
                if *kind == CredentialKind::RecoverySlot {
                    return Err(IdentityVaultError::AdminRecoverySlotDenied);
                }
                if account_id != target_account {
                    return Err(IdentityVaultError::CrossAccountAccessDenied);
                }
                if app_id != target_app {
                    return Err(IdentityVaultError::CrossAppAccessDenied);
                }
                Ok(())
            }
            (
                IdentityCallerRole::StandardUser { .. },
                IdentityAction::ReadAdminRecoverySlot { .. },
            ) => Err(IdentityVaultError::AdminRecoverySlotDenied),
            (
                IdentityCallerRole::StandardUser { account_id, .. },
                IdentityAction::VerifyPasskey { target_account, .. },
            ) => {
                if account_id != target_account {
                    return Err(IdentityVaultError::CrossAccountAccessDenied);
                }
                Ok(())
            }
            (
                IdentityCallerRole::Admin {
                    account_id,
                    app_id,
                    hardware_confirmed,
                },
                IdentityAction::ReadCredential {
                    target_account,
                    target_app,
                    ..
                }
                | IdentityAction::ListMetadata {
                    target_account,
                    target_app,
                },
            ) => {
                let _ = hardware_confirmed;
                // Even Admin is isolated from reading another user's private per-app passwords.
                if account_id != target_account {
                    return Err(IdentityVaultError::CrossAccountAccessDenied);
                }
                if app_id != target_app {
                    return Err(IdentityVaultError::CrossAppAccessDenied);
                }
                Ok(())
            }
            (
                IdentityCallerRole::Admin {
                    account_id,
                    app_id,
                    hardware_confirmed,
                },
                IdentityAction::StoreCredential {
                    target_account,
                    target_app,
                    kind,
                    ..
                },
            ) => {
                if *kind == CredentialKind::RecoverySlot && !*hardware_confirmed {
                    return Err(IdentityVaultError::AdminRecoverySlotDenied);
                }
                if account_id != target_account {
                    return Err(IdentityVaultError::CrossAccountAccessDenied);
                }
                if app_id != target_app {
                    return Err(IdentityVaultError::CrossAppAccessDenied);
                }
                Ok(())
            }
            (
                IdentityCallerRole::Admin {
                    hardware_confirmed, ..
                },
                IdentityAction::ReadAdminRecoverySlot { .. },
            ) => {
                if !*hardware_confirmed {
                    return Err(IdentityVaultError::AdminRecoverySlotDenied);
                }
                Ok(())
            }
            (
                IdentityCallerRole::Admin { account_id, .. },
                IdentityAction::VerifyPasskey { target_account, .. },
            ) => {
                if account_id != target_account {
                    return Err(IdentityVaultError::CrossAccountAccessDenied);
                }
                Ok(())
            }
            (
                IdentityCallerRole::LockedSession { .. } | IdentityCallerRole::AgentCaller { .. },
                _,
            )
            | (_, IdentityAction::ExportDiagnostics) => unreachable!(),
        }
    }

    /// Scrubs PEM private keys, built-in secret patterns, and every planted marker from `raw`.
    pub fn scrub_text(&self, raw: &str) -> String {
        let mut out = strip_pem_blocks(raw);
        let custom_markers: Vec<String> = self
            .planted_markers
            .iter()
            .map(|m| m.marker_value.clone())
            .collect();
        out = redact_continuum_text(&out, &custom_markers);
        // Redact any residual case-insensitive match of planted markers.
        for marker in &self.planted_markers {
            out = replace_ascii_case_insensitive(
                &out,
                &marker.marker_value,
                "[REDACTED:planted_secret]",
            );
        }
        out
    }

    /// Exports strictly redacted identity diagnostics and verifies **zero planted markers leaked**.
    pub fn export_redacted_diagnostics(
        &self,
        vault: &PasswordManager,
        fido2: &Fido2AuthenticatorRegistry,
        extra_diagnostic_inputs: &[&str],
    ) -> RedactedIdentityDiagnostics {
        let mut audit_lines =
            Vec::with_capacity(self.audit_log.len() + extra_diagnostic_inputs.len());
        for entry in &self.audit_log {
            let line = format!(
                "seq={} tick={} caller={} action={} allowed={} code={} detail={}",
                entry.seq,
                entry.tick,
                entry.caller_kind,
                entry.action,
                entry.allowed,
                entry.reason_code,
                self.scrub_text(&entry.redacted_summary),
            );
            audit_lines.push(line);
        }
        for raw_extra in extra_diagnostic_inputs {
            audit_lines.push(format!("diag={}", self.scrub_text(raw_extra)));
        }

        let mut raw_export_text = format!(
            "schema={IDENTITY_VAULT_SCHEMA}\nsession_locked={}\nunlocked_accounts={}\nstored_credentials={}\nregistered_passkeys={}\ncloned_passkey_alerts={}\nagent_denials={}\nlocked_denials={}\ncross_account_denials={}\ncross_app_denials={}\nadmin_slot_denials={}\ncredentials_excluded_from_telemetry={CREDENTIALS_EXCLUDED_FROM_TELEMETRY}\ncredentials_excluded_from_agent_context={CREDENTIALS_EXCLUDED_FROM_AGENT_CONTEXT}\n",
            vault.is_session_locked(),
            vault.unlocked_account_count(),
            vault.total_credential_count(),
            fido2.total_registered(),
            fido2.cloned_alert_count(),
            self.agent_denials,
            self.locked_denials,
            self.cross_account_denials,
            self.cross_app_denials,
            self.admin_slot_denials,
        );
        for line in &audit_lines {
            raw_export_text.push_str(line);
            raw_export_text.push('\n');
        }

        let export_lower = raw_export_text.to_ascii_lowercase();
        let mut planted_markers_leaked = 0usize;
        for marker in &self.planted_markers {
            let needle_lower = marker.marker_value.to_ascii_lowercase();
            if raw_export_text.contains(&marker.marker_value)
                || export_lower.contains(&needle_lower)
            {
                planted_markers_leaked = planted_markers_leaked.saturating_add(1);
            }
        }

        RedactedIdentityDiagnostics {
            schema: IDENTITY_VAULT_SCHEMA,
            session_locked: vault.is_session_locked(),
            unlocked_account_count: vault.unlocked_account_count(),
            stored_credential_count: vault.total_credential_count(),
            registered_passkey_count: fido2.total_registered(),
            cloned_passkey_alerts: fido2.cloned_alert_count(),
            agent_denials: self.agent_denials,
            locked_denials: self.locked_denials,
            cross_account_denials: self.cross_account_denials,
            cross_app_denials: self.cross_app_denials,
            admin_slot_denials: self.admin_slot_denials,
            credentials_excluded_from_telemetry: CREDENTIALS_EXCLUDED_FROM_TELEMETRY,
            credentials_excluded_from_agent_context: CREDENTIALS_EXCLUDED_FROM_AGENT_CONTEXT,
            audit_lines,
            planted_markers_checked: self.planted_markers.len(),
            planted_markers_leaked,
            raw_export_text,
        }
    }

    /// Independent post-export verification returning `Err(PlantedSecretLeakDetected)` if any
    /// secret marker appears in `export`.
    pub fn verify_zero_leaks(
        export: &RedactedIdentityDiagnostics,
        extra_secrets: &[&str],
    ) -> Result<(), IdentityVaultError> {
        if export.planted_markers_leaked > 0 {
            return Err(IdentityVaultError::PlantedSecretLeakDetected);
        }
        let lower = export.raw_export_text.to_ascii_lowercase();
        for secret in extra_secrets {
            let s = secret.trim();
            if s.is_empty() {
                continue;
            }
            if export.raw_export_text.contains(s) || lower.contains(&s.to_ascii_lowercase()) {
                return Err(IdentityVaultError::PlantedSecretLeakDetected);
            }
        }
        Ok(())
    }

    fn push_audit(
        &mut self,
        tick: u64,
        caller_kind: &'static str,
        action: &'static str,
        allowed: bool,
        reason_code: &'static str,
        summary: String,
    ) {
        if self.audit_log.len() >= MAX_AUDIT_LOG_ENTRIES {
            self.audit_log.remove(0);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.audit_log.push(BoundaryAuditEntry {
            seq,
            tick,
            caller_kind,
            action,
            allowed,
            reason_code,
            redacted_summary: self.scrub_text(&summary),
        });
    }
}

fn strip_pem_blocks(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((head, tail)) = rest.split_once("-----BEGIN ") {
        out.push_str(head);
        let nl = tail.find('\n').unwrap_or(tail.len());
        if tail[..nl].contains("PRIVATE KEY-----") {
            out.push_str("[REDACTED:private_key]");
            rest = tail
                .split_once("-----END ")
                .and_then(|(_, end)| end.split_once("PRIVATE KEY-----").map(|(_, rem)| rem))
                .unwrap_or("");
        } else {
            out.push_str("-----BEGIN ");
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || haystack.len() < needle.len() {
        return String::from(haystack);
    }
    let hay_lower = haystack.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    while let Some(rel) = hay_lower[cursor..].find(&needle_lower) {
        let start = cursor + rel;
        out.push_str(&haystack[cursor..start]);
        out.push_str(replacement);
        cursor = start + needle.len();
    }
    out.push_str(&haystack[cursor..]);
    out
}
