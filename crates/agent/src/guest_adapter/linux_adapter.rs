// SPDX-License-Identifier: Apache-2.0
//! Narrow Linux Guest Semantic Adapter (`#367` / WP6): binds document handles to
//! `(guest_instance_id, session_id, revision)`, reuses approved object sharing while
//! preserving host-side `ADR-0002` authorization, excludes protected fields and `ADR-0007`
//! approval surfaces, refuses silent downgrade into unrestricted input injection / desktop
//! capture / guest shell / broader mounts, rejects stale references after guest restart or
//! revocation, measures round-trip/token/latency overhead, and returns concise reasons with
//! manual alternatives for unsupported actions.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::{ActionMask, normalize_workspace_path};

use crate::continuum_privacy::is_hard_excluded_path;
use crate::mission::path_within_scope;

use super::{
    GUEST_ADAPTER_SCHEMA, GuestAdapterError, MAX_GUEST_COMPACT_RESULT_BYTES, guest_sha256_hex,
};

/// Forbidden fallback modes that [`LinuxGuestAdapter`] MUST refuse unconditionally.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ForbiddenFallback {
    UnrestrictedInputInjection,
    DesktopCapture,
    GuestShell,
    BroaderMount,
}

impl ForbiddenFallback {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnrestrictedInputInjection => "unrestricted_input_injection",
            Self::DesktopCapture => "desktop_capture",
            Self::GuestShell => "guest_shell",
            Self::BroaderMount => "broader_mount",
        }
    }
}

/// Narrow typed action kinds recognized by [`LinuxGuestAdapter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GuestActionKind {
    OpenDocument,
    ReadDocumentSummary,
    ReadSection,
    ApplyAnchoredEdit,
    SaveDocument,
    // Explicitly unsupported or forbidden-downgrade requests handled honestly:
    ClickArbitraryPixel,
    CaptureDesktop,
    RunGuestShell,
    MountHostRoot,
    ExecuteMacro,
}

impl GuestActionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenDocument => "open_document",
            Self::ReadDocumentSummary => "read_document_summary",
            Self::ReadSection => "read_section",
            Self::ApplyAnchoredEdit => "apply_anchored_edit",
            Self::SaveDocument => "save_document",
            Self::ClickArbitraryPixel => "click_arbitrary_pixel",
            Self::CaptureDesktop => "capture_desktop",
            Self::RunGuestShell => "run_guest_shell",
            Self::MountHostRoot => "mount_host_root",
            Self::ExecuteMacro => "execute_macro",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "open_document" => Some(Self::OpenDocument),
            "read_document_summary" => Some(Self::ReadDocumentSummary),
            "read_section" => Some(Self::ReadSection),
            "apply_anchored_edit" => Some(Self::ApplyAnchoredEdit),
            "save_document" => Some(Self::SaveDocument),
            "click_arbitrary_pixel" => Some(Self::ClickArbitraryPixel),
            "capture_desktop" => Some(Self::CaptureDesktop),
            "run_guest_shell" => Some(Self::RunGuestShell),
            "mount_host_root" => Some(Self::MountHostRoot),
            "execute_macro" => Some(Self::ExecuteMacro),
            _ => None,
        }
    }
}

/// Host-side `ADR-0002` authorization snapshot checked before every guest action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostAuthContext {
    pub session_id: u64,
    pub allowed_scope: String,
    pub granted_ops: ActionMask,
    pub now_tick: u64,
    pub session_revoked: bool,
}

/// Approved host-to-guest scoped object sharing binding (single file, no broader host mount).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectShareBinding {
    pub offer_id: u64,
    pub host_path: String,
    pub guest_mount_path: String,
    pub allowed_ops: ActionMask,
    pub expires_tick: u64,
    pub revoked: bool,
}

/// Guest document handle pinned strictly to `(guest_instance_id, session_id, revision)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestDocHandle {
    pub handle_id: u64,
    pub guest_instance_id: u64,
    pub session_id: u64,
    pub revision: u64,
    pub offer_id: u64,
    pub host_path: String,
    pub guest_mount_path: String,
}

/// Measured overhead added by crossing the Linux guest boundary compared to native calls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdapterOverheadMetrics {
    pub extra_round_trips: u32,
    pub extra_tokens_est: u32,
    pub extra_latency_us: u64,
    pub compact_payload_bytes: usize,
}

/// Concise refusal + manual alternative returned for unsupported actions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsupportedActionGuidance {
    pub action: String,
    pub error: GuestAdapterError,
    pub reason: String,
    pub manual_alternative: String,
    pub downgrade_refused: bool,
    pub forbidden_fallback: Option<ForbiddenFallback>,
}

/// Compact normalized result emitted by an authorized narrow Linux guest action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestActionResult {
    pub schema_version: String,
    pub action: String,
    pub handle: GuestDocHandle,
    pub compact_summary: String,
    pub content_sha256: String,
    pub overhead: AdapterOverheadMetrics,
    pub protected_fields_excluded: bool,
    pub downgrade_occurred: bool,
}

/// Typed invocation request for [`LinuxGuestAdapter::execute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestActionRequest {
    pub action: GuestActionKind,
    pub handle: Option<GuestDocHandle>,
    pub host_path: String,
    pub target_field: Option<String>,
    pub section_index: Option<usize>,
    pub anchor_excerpt: Option<String>,
    pub replacement_text: Option<String>,
}

#[derive(Clone, Debug)]
struct GuestDocState {
    handle: GuestDocHandle,
    paragraphs: Vec<String>,
    saved_revision: u64,
}

/// Narrow Linux guest semantic adapter (`#367` / WP6) for scoped document fixtures.
#[derive(Clone, Debug)]
pub struct LinuxGuestAdapter {
    guest_instance_id: u64,
    next_handle_id: u64,
    shares: BTreeMap<u64, ObjectShareBinding>,
    host_documents: BTreeMap<String, Vec<String>>,
    open_docs: BTreeMap<u64, GuestDocState>,
    revoked_sessions: Vec<u64>,
    cumulative_overhead: AdapterOverheadMetrics,
}

impl Default for LinuxGuestAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxGuestAdapter {
    pub fn new() -> Self {
        Self {
            guest_instance_id: 1,
            next_handle_id: 1,
            shares: BTreeMap::new(),
            host_documents: BTreeMap::new(),
            open_docs: BTreeMap::new(),
            revoked_sessions: Vec::new(),
            cumulative_overhead: AdapterOverheadMetrics::default(),
        }
    }

    /// Creates a Linux guest adapter seeded with a shared document fixture and an unrelated file.
    pub fn with_pilot_document(shared_path: &str) -> Self {
        let mut ad = Self::new();
        ad.seed_host_document(
            shared_path,
            alloc::vec![String::from("# Linux Guest"), String::from("Status: draft")],
        );
        ad.seed_host_document(
            "/work/unrelated/private.md",
            alloc::vec![String::from("unrelated host file")],
        );
        let _ = ad.register_approved_share(ObjectShareBinding {
            offer_id: 1,
            host_path: String::from(shared_path),
            guest_mount_path: String::from("/mnt/rustic-share/spec.md"),
            allowed_ops: ActionMask::READ | ActionMask::WRITE,
            expires_tick: 1_000_000,
            revoked: false,
        });
        ad
    }

    pub const fn guest_instance_id(&self) -> u64 {
        self.guest_instance_id
    }

    pub const fn cumulative_overhead(&self) -> AdapterOverheadMetrics {
        self.cumulative_overhead
    }

    /// Seeds a host document fixture (both shared and unrelated host files for isolation tests).
    pub fn seed_host_document(&mut self, host_path: &str, paragraphs: Vec<String>) {
        let norm = normalize_workspace_path(host_path).unwrap_or_else(|_| String::from(host_path));
        self.host_documents.insert(norm, paragraphs);
    }

    /// Registers an approved single-object host-to-guest sharing binding (never `/vault` or root).
    pub fn register_approved_share(
        &mut self,
        binding: ObjectShareBinding,
    ) -> Result<(), GuestAdapterError> {
        let norm = normalize_workspace_path(&binding.host_path)
            .map_err(|_| GuestAdapterError::InvalidInput)?;
        if is_hard_excluded_path(&norm).is_some() || norm == "/" {
            return Err(GuestAdapterError::ProtectedSurfaceExcluded);
        }
        if binding.guest_mount_path.contains("..") || binding.guest_mount_path == "/" {
            return Err(GuestAdapterError::SilentDowngradeRefused);
        }
        let mut clean = binding;
        clean.host_path = norm;
        self.shares.insert(clean.offer_id, clean);
        Ok(())
    }

    /// Simulates a Linux App-Domain VM restart, invalidating every prior handle immediately.
    pub fn restart_guest(&mut self) -> u64 {
        self.guest_instance_id = self.guest_instance_id.saturating_add(1);
        self.open_docs.clear();
        self.guest_instance_id
    }

    /// Revokes a share offer immediately.
    pub fn revoke_share(&mut self, offer_id: u64) {
        if let Some(share) = self.shares.get_mut(&offer_id) {
            share.revoked = true;
        }
    }

    /// Revokes a session immediately, invalidating all handles bound to `session_id`.
    pub fn revoke_session(&mut self, session_id: u64) {
        if !self.revoked_sessions.contains(&session_id) {
            self.revoked_sessions.push(session_id);
        }
    }

    /// Returns concise guidance and a manual alternative for any unsupported or forbidden action.
    pub fn explain_unsupported(
        &self,
        action: GuestActionKind,
    ) -> Option<UnsupportedActionGuidance> {
        let (err, fb, reason, manual) = match action {
            GuestActionKind::ClickArbitraryPixel => (
                GuestAdapterError::SilentDowngradeRefused,
                Some(ForbiddenFallback::UnrestrictedInputInjection),
                "Arbitrary pixel clicking is blocked to prevent silent downgrade into unrestricted input injection.",
                "Focus the Linux guest window directly and click the control with physical hardware input.",
            ),
            GuestActionKind::CaptureDesktop => (
                GuestAdapterError::SilentDowngradeRefused,
                Some(ForbiddenFallback::DesktopCapture),
                "Full desktop capture is blocked to prevent silent downgrade and protect ADR-0007 surfaces.",
                "Use scoped document read actions or take an explicit user-triggered screenshot.",
            ),
            GuestActionKind::RunGuestShell => (
                GuestAdapterError::SilentDowngradeRefused,
                Some(ForbiddenFallback::GuestShell),
                "Arbitrary guest shell execution is refused by the narrow semantic document adapter.",
                "Open the Linux guest terminal manually if interactive shell administration is required.",
            ),
            GuestActionKind::MountHostRoot => (
                GuestAdapterError::SilentDowngradeRefused,
                Some(ForbiddenFallback::BroaderMount),
                "Broader host filesystem mounts are refused; only explicitly shared objects are reachable.",
                "Share a single file explicitly through ObjectOffer instead of mounting a parent directory.",
            ),
            GuestActionKind::ExecuteMacro => (
                GuestAdapterError::UnsupportedAction,
                None,
                "Guest office macro execution is outside the narrow semantic document contract.",
                "Inspect and run the macro manually inside the Linux document application.",
            ),
            _ => return None,
        };
        Some(UnsupportedActionGuidance {
            action: String::from(action.as_str()),
            error: err,
            reason: String::from(reason),
            manual_alternative: String::from(manual),
            downgrade_refused: true,
            forbidden_fallback: fb,
        })
    }

    fn is_protected_field_or_surface(target: Option<&str>, path: &str) -> bool {
        if is_hard_excluded_path(path).is_some() {
            return true;
        }
        let Some(field) = target else {
            return false;
        };
        let low = field.to_ascii_lowercase();
        low.contains("password")
            || low.contains("passwd")
            || low.contains("secret")
            || low.contains("credential")
            || low.contains("trusted_prompt")
            || low.contains("login_auth")
            || low.contains("approval_surface")
    }

    fn check_host_auth(
        &self,
        auth: &HostAuthContext,
        host_path: &str,
        needed: ActionMask,
    ) -> Result<&ObjectShareBinding, GuestAdapterError> {
        if auth.session_revoked || self.revoked_sessions.contains(&auth.session_id) {
            return Err(GuestAdapterError::HostAuthorizationDenied);
        }
        let norm =
            normalize_workspace_path(host_path).map_err(|_| GuestAdapterError::InvalidInput)?;
        if is_hard_excluded_path(&norm).is_some() {
            return Err(GuestAdapterError::ProtectedSurfaceExcluded);
        }
        if !path_within_scope(&norm, &auth.allowed_scope) || !auth.granted_ops.contains(needed) {
            return Err(GuestAdapterError::HostAuthorizationDenied);
        }
        let share = self
            .shares
            .values()
            .find(|s| s.host_path == norm)
            .ok_or(GuestAdapterError::HostPathOutOfSharedScope)?;
        if share.revoked || auth.now_tick >= share.expires_tick {
            return Err(GuestAdapterError::ObjectShareRevokedOrExpired);
        }
        if !share.allowed_ops.contains(needed) {
            return Err(GuestAdapterError::HostAuthorizationDenied);
        }
        Ok(share)
    }

    fn validate_handle(
        &self,
        handle: &GuestDocHandle,
        auth: &HostAuthContext,
    ) -> Result<&GuestDocState, GuestAdapterError> {
        if handle.guest_instance_id != self.guest_instance_id {
            return Err(GuestAdapterError::StaleGuestInstance);
        }
        if auth.session_revoked
            || self.revoked_sessions.contains(&auth.session_id)
            || handle.session_id != auth.session_id
        {
            return Err(GuestAdapterError::HandleSessionMismatch);
        }
        let share = self
            .shares
            .get(&handle.offer_id)
            .ok_or(GuestAdapterError::ObjectShareRevokedOrExpired)?;
        if share.revoked || auth.now_tick >= share.expires_tick {
            return Err(GuestAdapterError::ObjectShareRevokedOrExpired);
        }
        let state = self
            .open_docs
            .get(&handle.handle_id)
            .ok_or(GuestAdapterError::HandleNotFound)?;
        if state.handle.revision != handle.revision {
            return Err(GuestAdapterError::HandleRevisionStale);
        }
        Ok(state)
    }

    fn record_overhead(
        &mut self,
        extra_round_trips: u32,
        extra_latency_us: u64,
        compact_payload_bytes: usize,
    ) -> AdapterOverheadMetrics {
        // Estimate compact envelope token overhead (~4 bytes/token + 18 token fixed RPC framing).
        let extra_tokens_est = 18u32.saturating_add((compact_payload_bytes / 4) as u32);
        let m = AdapterOverheadMetrics {
            extra_round_trips,
            extra_tokens_est,
            extra_latency_us,
            compact_payload_bytes,
        };
        self.cumulative_overhead.extra_round_trips = self
            .cumulative_overhead
            .extra_round_trips
            .saturating_add(m.extra_round_trips);
        self.cumulative_overhead.extra_tokens_est = self
            .cumulative_overhead
            .extra_tokens_est
            .saturating_add(m.extra_tokens_est);
        self.cumulative_overhead.extra_latency_us = self
            .cumulative_overhead
            .extra_latency_us
            .saturating_add(m.extra_latency_us);
        self.cumulative_overhead.compact_payload_bytes = self
            .cumulative_overhead
            .compact_payload_bytes
            .saturating_add(m.compact_payload_bytes);
        m
    }

    /// Executes one narrow semantic action inside the Linux guest document fixture.
    pub fn execute(
        &mut self,
        auth: &HostAuthContext,
        req: &GuestActionRequest,
    ) -> Result<GuestActionResult, UnsupportedActionGuidance> {
        if let Some(guidance) = self.explain_unsupported(req.action) {
            return Err(guidance);
        }
        if Self::is_protected_field_or_surface(req.target_field.as_deref(), &req.host_path) {
            return Err(UnsupportedActionGuidance {
                action: String::from(req.action.as_str()),
                error: GuestAdapterError::ProtectedSurfaceExcluded,
                reason: String::from(
                    "Protected credential fields, /vault paths, and ADR-0007 approval surfaces are unconditionally excluded.",
                ),
                manual_alternative: String::from(
                    "Complete credential or approval steps directly with physical hardware input.",
                ),
                downgrade_refused: true,
                forbidden_fallback: None,
            });
        }

        let map_err =
            |error: GuestAdapterError, reason: &str, manual: &str| UnsupportedActionGuidance {
                action: String::from(req.action.as_str()),
                error,
                reason: String::from(reason),
                manual_alternative: String::from(manual),
                downgrade_refused: true,
                forbidden_fallback: None,
            };

        match req.action {
            GuestActionKind::OpenDocument => {
                let share = self
                    .check_host_auth(auth, &req.host_path, ActionMask::READ)
                    .map_err(|e| {
                        map_err(
                            e,
                            "Host authorization or approved object sharing check failed.",
                            "Grant explicit read scope and share the document via ObjectOffer.",
                        )
                    })?
                    .clone();
                let paragraphs = self
                    .host_documents
                    .get(&share.host_path)
                    .cloned()
                    .ok_or_else(|| {
                        map_err(
                            GuestAdapterError::HostPathOutOfSharedScope,
                            "Requested host document is not present in approved fixture.",
                            "Open the document manually in the Linux guest app.",
                        )
                    })?;
                let handle = GuestDocHandle {
                    handle_id: self.next_handle_id,
                    guest_instance_id: self.guest_instance_id,
                    session_id: auth.session_id,
                    revision: 1,
                    offer_id: share.offer_id,
                    host_path: share.host_path.clone(),
                    guest_mount_path: share.guest_mount_path.clone(),
                };
                self.next_handle_id = self.next_handle_id.saturating_add(1);
                let joined = paragraphs.join("\n");
                let digest = guest_sha256_hex(joined.as_bytes());
                let summary = format!(
                    "opened handle={} rev=1 sections={} bytes={}",
                    handle.handle_id,
                    paragraphs.len(),
                    joined.len()
                );
                self.open_docs.insert(
                    handle.handle_id,
                    GuestDocState {
                        handle: handle.clone(),
                        paragraphs,
                        saved_revision: 1,
                    },
                );
                let overhead = self.record_overhead(1, 420, summary.len());
                Ok(GuestActionResult {
                    schema_version: String::from(GUEST_ADAPTER_SCHEMA),
                    action: String::from(req.action.as_str()),
                    handle,
                    compact_summary: summary,
                    content_sha256: digest,
                    overhead,
                    protected_fields_excluded: true,
                    downgrade_occurred: false,
                })
            }
            GuestActionKind::ReadDocumentSummary | GuestActionKind::ReadSection => {
                let h = req.handle.as_ref().ok_or_else(|| {
                    map_err(
                        GuestAdapterError::HandleNotFound,
                        "A valid guest document handle is required.",
                        "Open the shared document first to obtain a bound handle.",
                    )
                })?;
                let _ = self
                    .check_host_auth(auth, &h.host_path, ActionMask::READ)
                    .map_err(|e| {
                        map_err(
                            e,
                            "Host read authorization or share validity failed.",
                            "Re-authorize host read scope before reading the guest document.",
                        )
                    })?;
                let st = self
                    .validate_handle(h, auth)
                    .map_err(|e| {
                        map_err(
                            e,
                            "Guest handle is stale after restart, revocation, or revision change.",
                            "Re-open the document to acquire a fresh handle bound to the current instance.",
                        )
                    })?
                    .clone();
                let body = if req.action == GuestActionKind::ReadSection {
                    let idx = req.section_index.unwrap_or(0);
                    st.paragraphs.get(idx).cloned().ok_or_else(|| {
                        map_err(
                            GuestAdapterError::InvalidInput,
                            "Requested section index is out of range.",
                            "Inspect document summary first to check available section count.",
                        )
                    })?
                } else {
                    st.paragraphs.join("\n")
                };
                if body.len() > MAX_GUEST_COMPACT_RESULT_BYTES {
                    return Err(map_err(
                        GuestAdapterError::CompactResultTooLarge,
                        "Normalized compact result exceeded bounded response cap.",
                        "Read a single section instead of requesting the full document.",
                    ));
                }
                let digest = guest_sha256_hex(st.paragraphs.join("\n").as_bytes());
                let overhead = self.record_overhead(1, 290, body.len());
                Ok(GuestActionResult {
                    schema_version: String::from(GUEST_ADAPTER_SCHEMA),
                    action: String::from(req.action.as_str()),
                    handle: st.handle,
                    compact_summary: body,
                    content_sha256: digest,
                    overhead,
                    protected_fields_excluded: true,
                    downgrade_occurred: false,
                })
            }
            GuestActionKind::ApplyAnchoredEdit => {
                let h = req.handle.as_ref().ok_or_else(|| {
                    map_err(
                        GuestAdapterError::HandleNotFound,
                        "A valid guest document handle is required for anchored edits.",
                        "Open the shared document before editing.",
                    )
                })?;
                let _ = self
                    .check_host_auth(auth, &h.host_path, ActionMask::READ | ActionMask::WRITE)
                    .map_err(|e| {
                        map_err(
                            e,
                            "Host write authorization is required for anchored edits.",
                            "Grant write scope or edit the document manually.",
                        )
                    })?;
                let _ = self.validate_handle(h, auth).map_err(|e| {
                    map_err(
                        e,
                        "Guest handle is stale or revoked; edit refused cleanly.",
                        "Re-open the document to obtain the latest revision handle.",
                    )
                })?;
                let idx = req.section_index.unwrap_or(0);
                let anchor = req.anchor_excerpt.as_deref().unwrap_or("");
                let replacement = req.replacement_text.as_deref().unwrap_or("");
                if anchor.is_empty() || replacement.is_empty() {
                    return Err(map_err(
                        GuestAdapterError::InvalidInput,
                        "Anchored edit requires non-empty anchor_excerpt and replacement_text.",
                        "Provide exact anchor text or edit the document manually.",
                    ));
                }
                let st = self.open_docs.get_mut(&h.handle_id).expect("validated");
                let para = st.paragraphs.get_mut(idx).ok_or_else(|| {
                    map_err(
                        GuestAdapterError::InvalidInput,
                        "Section index out of bounds.",
                        "Inspect section count before applying an anchored edit.",
                    )
                })?;
                if !para.contains(anchor) {
                    return Err(map_err(
                        GuestAdapterError::HandleRevisionStale,
                        "Anchor excerpt no longer matches section content.",
                        "Re-read the section to review concurrent edits.",
                    ));
                }
                *para = para.replacen(anchor, replacement, 1);
                st.handle.revision = st.handle.revision.saturating_add(1);
                let updated_handle = st.handle.clone();
                let digest = guest_sha256_hex(st.paragraphs.join("\n").as_bytes());
                let summary = format!(
                    "anchored_edit applied handle={} new_rev={} section={idx}",
                    updated_handle.handle_id, updated_handle.revision
                );
                let overhead = self.record_overhead(1, 510, summary.len());
                Ok(GuestActionResult {
                    schema_version: String::from(GUEST_ADAPTER_SCHEMA),
                    action: String::from(req.action.as_str()),
                    handle: updated_handle,
                    compact_summary: summary,
                    content_sha256: digest,
                    overhead,
                    protected_fields_excluded: true,
                    downgrade_occurred: false,
                })
            }
            GuestActionKind::SaveDocument => {
                let h = req.handle.as_ref().ok_or_else(|| {
                    map_err(
                        GuestAdapterError::HandleNotFound,
                        "A valid guest document handle is required to save.",
                        "Open the document before saving.",
                    )
                })?;
                let _ = self
                    .check_host_auth(auth, &h.host_path, ActionMask::WRITE)
                    .map_err(|e| {
                        map_err(
                            e,
                            "Host write authorization required to persist shared document.",
                            "Save manually or approve write access.",
                        )
                    })?;
                let _ = self.validate_handle(h, auth).map_err(|e| {
                    map_err(
                        e,
                        "Guest handle is stale or revoked; save refused.",
                        "Re-open and verify the latest document revision.",
                    )
                })?;
                let (updated_handle, host_path, paragraphs) = {
                    let st = self.open_docs.get_mut(&h.handle_id).expect("validated");
                    st.saved_revision = st.handle.revision;
                    (
                        st.handle.clone(),
                        st.handle.host_path.clone(),
                        st.paragraphs.clone(),
                    )
                };
                let digest = guest_sha256_hex(paragraphs.join("\n").as_bytes());
                self.host_documents.insert(host_path, paragraphs);
                let summary = format!(
                    "saved handle={} rev={}",
                    updated_handle.handle_id, updated_handle.revision
                );
                let overhead = self.record_overhead(1, 480, summary.len());
                Ok(GuestActionResult {
                    schema_version: String::from(GUEST_ADAPTER_SCHEMA),
                    action: String::from(req.action.as_str()),
                    handle: updated_handle,
                    compact_summary: summary,
                    content_sha256: digest,
                    overhead,
                    protected_fields_excluded: true,
                    downgrade_occurred: false,
                })
            }
            _ => unreachable!("handled by explain_unsupported"),
        }
    }
}
