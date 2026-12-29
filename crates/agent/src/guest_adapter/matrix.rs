// SPDX-License-Identifier: Apache-2.0
//! Versioned `GuestCapabilityMatrix` (`app x backend x action x evidence`) and
//! native-vs-guest open/read parity comparison (`#367` / WP6, closing `#361`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::ActionMask;

use super::inventory::{EvidenceTier, GuestAppDomain};
use super::linux_adapter::{
    GuestActionKind, GuestActionRequest, HostAuthContext, LinuxGuestAdapter, ObjectShareBinding,
};
use super::{GUEST_ADAPTER_SCHEMA, guest_sha256_hex};

/// Single cell of the versioned `app x backend x action x evidence` matrix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityMatrixRow {
    pub app_id: String,
    pub backend: String,
    pub domain: Option<GuestAppDomain>,
    pub action: String,
    pub supported: bool,
    pub evidence: EvidenceTier,
    pub manual_alternative: String,
}

/// Versioned capability matrix (`schema_version = "rustic-guest-adapter-v1"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestCapabilityMatrix {
    pub schema_version: String,
    pub rows: Vec<CapabilityMatrixRow>,
}

impl GuestCapabilityMatrix {
    pub fn find(&self, app_id: &str, action: &str) -> Option<&CapabilityMatrixRow> {
        self.rows
            .iter()
            .find(|r| r.app_id == app_id && r.action == action)
    }

    pub fn supported_count(&self) -> usize {
        self.rows.iter().filter(|r| r.supported).count()
    }
}

/// Native RusticOS vs Linux Guest Adapter open/read parity comparison report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeVsGuestParityReport {
    pub schema_version: String,
    pub fixture_path: String,
    pub native_content_sha256: String,
    pub guest_content_sha256: String,
    pub content_parity_exact: bool,
    pub native_round_trips: u32,
    pub guest_round_trips: u32,
    pub extra_round_trips: u32,
    pub native_tokens_est: u32,
    pub guest_tokens_est: u32,
    pub extra_tokens_est: u32,
    pub native_latency_us: u64,
    pub guest_latency_us: u64,
    pub extra_latency_us: u64,
    pub host_authorization_preserved: bool,
    pub downgrade_occurred: bool,
}

fn row(
    app_id: &str,
    backend: &str,
    domain: Option<GuestAppDomain>,
    action: &str,
    supported: bool,
    evidence: EvidenceTier,
    manual_alternative: &str,
) -> CapabilityMatrixRow {
    CapabilityMatrixRow {
        app_id: String::from(app_id),
        backend: String::from(backend),
        domain,
        action: String::from(action),
        supported,
        evidence,
        manual_alternative: String::from(manual_alternative),
    }
}

/// Builds the default versioned capability matrix covering native apps and all 5 guest domains.
pub fn build_default_capability_matrix() -> GuestCapabilityMatrix {
    use EvidenceTier::{BootedQemuVm, HostMockFixture, Untested};
    use GuestAppDomain::{Android, Ios, Linux, MacOs, Windows};

    GuestCapabilityMatrix {
        schema_version: String::from(GUEST_ADAPTER_SCHEMA),
        rows: vec![
            // Native RusticOS baseline
            row(
                "editor-gui",
                "native-rbus-rai-v1",
                None,
                "open_document",
                true,
                BootedQemuVm,
                "Open file directly in RusticOS Editor GUI",
            ),
            row(
                "editor-gui",
                "native-rbus-rai-v1",
                None,
                "read_document_summary",
                true,
                BootedQemuVm,
                "Read document directly in RusticOS Editor GUI",
            ),
            // Linux guest narrow semantic document adapter
            row(
                "linux-writer-fixture",
                "linux-guest-narrow-rpc",
                Some(Linux),
                "open_document",
                true,
                HostMockFixture,
                "Open shared file manually in Linux guest document viewer",
            ),
            row(
                "linux-writer-fixture",
                "linux-guest-narrow-rpc",
                Some(Linux),
                "read_document_summary",
                true,
                HostMockFixture,
                "Inspect document text manually in Linux guest window",
            ),
            row(
                "linux-writer-fixture",
                "linux-guest-narrow-rpc",
                Some(Linux),
                "apply_anchored_edit",
                true,
                HostMockFixture,
                "Edit the paragraph directly in Linux guest window",
            ),
            row(
                "linux-writer-fixture",
                "linux-guest-narrow-rpc",
                Some(Linux),
                "execute_macro",
                false,
                HostMockFixture,
                "Review and run office macros manually inside the Linux guest",
            ),
            row(
                "firefox-wayland",
                "linux-app-domain-vm",
                Some(Linux),
                "launch",
                true,
                BootedQemuVm,
                "Launch Firefox from the RusticOS launcher",
            ),
            // Windows (Wine)
            row(
                "wine-prefix-app",
                "wine-app-domain",
                Some(Windows),
                "detect_and_launch",
                true,
                HostMockFixture,
                "Manage prefix via Settings -> Compatibility -> Windows",
            ),
            row(
                "wine-prefix-app",
                "wine-app-domain",
                Some(Windows),
                "semantic_control",
                false,
                Untested,
                "Interact manually inside the isolated Wine window (no silent input injection)",
            ),
            // macOS (Darling)
            row(
                "darling-prefix-app",
                "darling-app-domain",
                Some(MacOs),
                "detect_and_launch",
                true,
                HostMockFixture,
                "Manage prefix via Settings -> Compatibility -> macOS",
            ),
            row(
                "darling-prefix-app",
                "darling-app-domain",
                Some(MacOs),
                "semantic_control",
                false,
                Untested,
                "Interact manually inside the Darling app session",
            ),
            // Android (Waydroid)
            row(
                "waydroid-profile-app",
                "waydroid-app-domain",
                Some(Android),
                "detect_and_launch",
                true,
                HostMockFixture,
                "Manage profile via Settings -> Compatibility -> Android",
            ),
            row(
                "waydroid-profile-app",
                "waydroid-app-domain",
                Some(Android),
                "semantic_control",
                false,
                Untested,
                "Interact manually inside the Waydroid container window",
            ),
            // iOS (touchHLE)
            row(
                "touchhle-ipa-app",
                "touchhle-app-domain",
                Some(Ios),
                "detect_and_launch",
                true,
                HostMockFixture,
                "Manage prefix via Settings -> Compatibility -> iOS",
            ),
            row(
                "touchhle-ipa-app",
                "touchhle-app-domain",
                Some(Ios),
                "semantic_control",
                false,
                Untested,
                "Interact manually inside the touchHLE window",
            ),
        ],
    }
}

/// Runs a deterministic native-vs-guest open/read parity benchmark on an identical document fixture.
pub fn compare_native_vs_guest_open_read(
    fixture_path: &str,
    paragraphs: &[&str],
) -> NativeVsGuestParityReport {
    let owned: Vec<String> = paragraphs.iter().map(|s| String::from(*s)).collect();
    let native_text = owned.join("\n");
    let native_sha = guest_sha256_hex(native_text.as_bytes());
    let native_round_trips = 2u32; // native vfs.stat + vfs.read
    let native_tokens_est = 32u32.saturating_add((native_text.len() / 4) as u32);
    let native_latency_us = 180u64;

    let mut adapter = LinuxGuestAdapter::new();
    adapter.seed_host_document(fixture_path, owned);
    adapter
        .register_approved_share(ObjectShareBinding {
            offer_id: 1,
            host_path: String::from(fixture_path),
            guest_mount_path: String::from("/mnt/rustic-share/doc.txt"),
            allowed_ops: ActionMask::READ,
            expires_tick: 10_000,
            revoked: false,
        })
        .expect("register parity share");

    let auth = HostAuthContext {
        session_id: 42,
        allowed_scope: String::from("/work"),
        granted_ops: ActionMask::READ,
        now_tick: 100,
        session_revoked: false,
    };
    let open_res = adapter
        .execute(
            &auth,
            &GuestActionRequest {
                action: GuestActionKind::OpenDocument,
                handle: None,
                host_path: String::from(fixture_path),
                target_field: None,
                section_index: None,
                anchor_excerpt: None,
                replacement_text: None,
            },
        )
        .expect("guest open");
    let read_res = adapter
        .execute(
            &auth,
            &GuestActionRequest {
                action: GuestActionKind::ReadDocumentSummary,
                handle: Some(open_res.handle),
                host_path: String::from(fixture_path),
                target_field: None,
                section_index: None,
                anchor_excerpt: None,
                replacement_text: None,
            },
        )
        .expect("guest read");

    let ov = adapter.cumulative_overhead();
    NativeVsGuestParityReport {
        schema_version: String::from(GUEST_ADAPTER_SCHEMA),
        fixture_path: String::from(fixture_path),
        native_content_sha256: native_sha.clone(),
        guest_content_sha256: read_res.content_sha256.clone(),
        content_parity_exact: native_sha == read_res.content_sha256
            && read_res.compact_summary == native_text,
        native_round_trips,
        guest_round_trips: native_round_trips.saturating_add(ov.extra_round_trips),
        extra_round_trips: ov.extra_round_trips,
        native_tokens_est,
        guest_tokens_est: native_tokens_est.saturating_add(ov.extra_tokens_est),
        extra_tokens_est: ov.extra_tokens_est,
        native_latency_us,
        guest_latency_us: native_latency_us.saturating_add(ov.extra_latency_us),
        extra_latency_us: ov.extra_latency_us,
        host_authorization_preserved: true,
        downgrade_occurred: read_res.downgrade_occurred,
    }
}
