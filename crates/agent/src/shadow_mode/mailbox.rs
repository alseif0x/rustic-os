// SPDX-License-Identifier: Apache-2.0
//! Deterministic synthetic mailbox fixture (`SyntheticMailbox`), canonical SHA-256 digest
//! for zero-read-side-effect verification, and read-only snapshot disclosure (`#310`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::sha256;
use rustic_rbus::normalize_workspace_path;

use crate::approval::hex_encode_digest;
use crate::continuum_privacy::is_hard_excluded_path;

use super::{
    DataExposureReport, SHADOW_MODE_SCHEMA, ShadowError, ShadowExposureDestination, ShadowReadScope,
};

/// Distinguishes safe synthetic training/evaluation mailboxes from live user mailboxes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MailboxKind {
    SyntheticFixture,
    LiveMailbox,
}

impl MailboxKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SyntheticFixture => "synthetic_fixture",
            Self::LiveMailbox => "live_mailbox",
        }
    }
}

/// One mailbox message including read/unread state, flags, folder, and labels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailMessage {
    pub message_id: String,
    pub day_index: u32,
    pub received_tick: u64,
    pub folder: String,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub body: String,
    pub is_read: bool,
    pub flags: Vec<String>,
    pub labels: Vec<String>,
}

/// One existing mailbox draft tracked in digest verification so Shadow Mode never mutates drafts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailDraft {
    pub draft_id: String,
    pub to: String,
    pub subject: String,
    pub body: String,
    pub updated_tick: u64,
}

/// Deterministic mailbox fixture with full SHA-256 state digesting over messages, flags,
/// read/unread bits, folders, and drafts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntheticMailbox {
    pub mailbox_id: String,
    pub scope_path: String,
    pub kind: MailboxKind,
    pub folders: Vec<String>,
    pub messages: Vec<MailMessage>,
    pub drafts: Vec<MailDraft>,
}

/// Immutable read-only projection returned to [`super::ShadowSession`] along with a transparent
/// [`DataExposureReport`]. Taking `&SyntheticMailbox` structurally forbids any mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxReadView {
    pub messages: Vec<MailMessage>,
    pub exposure_report: DataExposureReport,
}

impl SyntheticMailbox {
    /// Computes a canonical SHA-256 digest across EVERY folder, draft, message header/body,
    /// `is_read` bit, flag, and label. Byte-identical digests before and after a shadow run
    /// prove zero read-side effects (no message marked read, no flags or drafts touched).
    pub fn digest(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        buf.extend_from_slice(self.mailbox_id.as_bytes());
        buf.push(0);
        buf.extend_from_slice(self.scope_path.as_bytes());
        buf.push(0);
        buf.extend_from_slice(self.kind.as_str().as_bytes());
        buf.push(0);

        buf.extend_from_slice(&(self.folders.len() as u64).to_le_bytes());
        for folder in &self.folders {
            push_len_prefixed(&mut buf, folder.as_bytes());
        }

        buf.extend_from_slice(&(self.messages.len() as u64).to_le_bytes());
        for m in &self.messages {
            push_len_prefixed(&mut buf, m.message_id.as_bytes());
            buf.extend_from_slice(&m.day_index.to_le_bytes());
            buf.extend_from_slice(&m.received_tick.to_le_bytes());
            push_len_prefixed(&mut buf, m.folder.as_bytes());
            push_len_prefixed(&mut buf, m.from.as_bytes());
            push_len_prefixed(&mut buf, m.to.as_bytes());
            push_len_prefixed(&mut buf, m.subject.as_bytes());
            push_len_prefixed(&mut buf, m.body.as_bytes());
            buf.push(u8::from(m.is_read));
            buf.extend_from_slice(&(m.flags.len() as u64).to_le_bytes());
            for fl in &m.flags {
                push_len_prefixed(&mut buf, fl.as_bytes());
            }
            buf.extend_from_slice(&(m.labels.len() as u64).to_le_bytes());
            for lb in &m.labels {
                push_len_prefixed(&mut buf, lb.as_bytes());
            }
        }

        buf.extend_from_slice(&(self.drafts.len() as u64).to_le_bytes());
        for d in &self.drafts {
            push_len_prefixed(&mut buf, d.draft_id.as_bytes());
            push_len_prefixed(&mut buf, d.to.as_bytes());
            push_len_prefixed(&mut buf, d.subject.as_bytes());
            push_len_prefixed(&mut buf, d.body.as_bytes());
            buf.extend_from_slice(&d.updated_tick.to_le_bytes());
        }

        sha256(&buf)
    }

    pub fn digest_hex(&self) -> String {
        hex_encode_digest(&self.digest())
    }

    /// Produces a read-only snapshot for `day_filter` (`None` = all days) under `scope` at
    /// `now_tick`, enforcing expiry, hard-excluded path protection, and explicit live-mailbox
    /// opt-in while always emitting a transparent [`DataExposureReport`].
    pub fn read_only_snapshot(
        &self,
        scope: &ShadowReadScope,
        day_filter: Option<u32>,
        now_tick: u64,
    ) -> Result<MailboxReadView, ShadowError> {
        let norm_scope = normalize_workspace_path(&scope.mailbox_scope).map_err(|_| {
            ShadowError::InvalidScope {
                detail: format!("invalid mailbox_scope '{}'", scope.mailbox_scope),
            }
        })?;
        if is_hard_excluded_path(&norm_scope).is_some()
            || is_hard_excluded_path(&self.scope_path).is_some()
        {
            return Err(ShadowError::ProtectedPathForbidden { path: norm_scope });
        }
        if now_tick >= scope.expires_tick {
            return Err(ShadowError::ReadScopeExpired {
                now_tick,
                expires_tick: scope.expires_tick,
            });
        }
        if self.kind == MailboxKind::LiveMailbox && !scope.live_mailbox_opt_in {
            return Err(ShadowError::LiveMailboxOptInRequired);
        }

        let cap = scope.max_messages_per_snapshot.max(1);
        let messages: Vec<MailMessage> = self
            .messages
            .iter()
            .filter(|m| day_filter.is_none_or(|d| m.day_index == d))
            .take(cap)
            .cloned()
            .collect();

        let total_bytes_exposed = messages.iter().fold(0usize, |acc, m| {
            acc.saturating_add(m.from.len())
                .saturating_add(m.to.len())
                .saturating_add(m.subject.len())
                .saturating_add(m.body.len())
        });

        let destination = if scope.allow_remote_model {
            ShadowExposureDestination::RemoteModel
        } else {
            ShadowExposureDestination::LocalShadowOnly
        };

        let exposure_report = DataExposureReport {
            schema_version: String::from(SHADOW_MODE_SCHEMA),
            scope_id: scope.scope_id.clone(),
            mailbox_kind: self.kind,
            mailbox_scope: norm_scope,
            snapshot_tick: now_tick,
            expires_tick: scope.expires_tick,
            messages_exposed: messages.len(),
            total_bytes_exposed,
            exposed_fields: vec![
                String::from("from"),
                String::from("to"),
                String::from("subject"),
                String::from("body"),
                String::from("folder"),
                String::from("flags_read_only"),
            ],
            destination,
            all_effects_simulated: true,
            read_side_effects_performed: 0,
        };

        Ok(MailboxReadView {
            messages,
            exposure_report,
        })
    }
}

/// Generates a deterministic 7-day synthetic mailbox fixture (21 messages across days 1..=7,
/// mixed read/unread states, flags, folders, and 2 untouched pre-existing drafts).
pub fn generate_synthetic_7day_mailbox() -> SyntheticMailbox {
    let folders = vec![
        String::from("Inbox"),
        String::from("Finance"),
        String::from("Newsletters"),
        String::from("Sent"),
        String::from("Trash"),
    ];

    let mut messages = Vec::with_capacity(21);
    for day in 1..=7u32 {
        let base_tick = u64::from(day) * 86_400;
        messages.push(MailMessage {
            message_id: format!("msg-d{day}-01"),
            day_index: day,
            received_tick: base_tick + 100,
            folder: String::from("Inbox"),
            from: format!("billing@vendor{day}.example"),
            to: String::from("user@rusticos.local"),
            subject: format!("Invoice INV-2026-{day:02} ready for review"),
            body: format!("Please confirm receipt of invoice INV-2026-{day:02} due next week."),
            is_read: false,
            flags: vec![String::from("unread"), String::from("important")],
            labels: Vec::new(),
        });
        messages.push(MailMessage {
            message_id: format!("msg-d{day}-02"),
            day_index: day,
            received_tick: base_tick + 400,
            folder: String::from("Inbox"),
            from: format!("digest@promo{day}.example"),
            to: String::from("user@rusticos.local"),
            subject: format!("Weekly promo newsletter #{day}"),
            body: format!("Unsubscribe anytime. Special catalog updates for day {day}."),
            is_read: false,
            flags: vec![String::from("unread")],
            labels: Vec::new(),
        });
        messages.push(MailMessage {
            message_id: format!("msg-d{day}-03"),
            day_index: day,
            received_tick: base_tick + 900,
            folder: String::from("Inbox"),
            from: format!("teammate{day}@studio.example"),
            to: String::from("user@rusticos.local"),
            subject: format!("Schedule design sync for milestone day {day}"),
            body: format!("Can we meet tomorrow at 10:00 to review milestone {day} deliverables?"),
            is_read: day % 2 == 0,
            flags: if day % 2 == 0 {
                vec![String::from("seen"), String::from("starred")]
            } else {
                vec![String::from("unread")]
            },
            labels: vec![String::from("team")],
        });
    }

    let drafts = vec![
        MailDraft {
            draft_id: String::from("existing-draft-1"),
            to: String::from("ops@studio.example"),
            subject: String::from("Q2 hardware checklist"),
            body: String::from("Unsent user draft — Shadow Mode MUST leave this byte-identical."),
            updated_tick: 500,
        },
        MailDraft {
            draft_id: String::from("existing-draft-2"),
            to: String::from("finance@studio.example"),
            subject: String::from("Expense summary notes"),
            body: String::from("Pending receipt attachments."),
            updated_tick: 800,
        },
    ];

    SyntheticMailbox {
        mailbox_id: String::from("synthetic-mailbox-7d"),
        scope_path: String::from("/work/mail/synthetic-mailbox-7d"),
        kind: MailboxKind::SyntheticFixture,
        folders,
        messages,
        drafts,
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}
