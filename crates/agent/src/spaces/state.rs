// SPDX-License-Identifier: Apache-2.0
//! Per-space isolated data containers (`SpaceRecord`, `AppSpaceBinding`, `SecretHandleRecord`,
//! `SearchDocument`, `AgentMemoryEntry`, `SpaceNotification`, `SpaceGrant`, `ActiveSpaceWork`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::ActionMask;

use super::cleanup::{DisposableCleanupEntry, wipe_bytes, wipe_string};
use super::templates::{SpaceTemplate, SpaceTemplateConfig, VpnState};
use super::{SpaceId, TransferItemKind, WorkspaceOwner};

/// Lifecycle state of an OS-enforced space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpaceLifecycleState {
    Active,
    Background,
    Suspended,
    Locked,
}

impl SpaceLifecycleState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Background => "background",
            Self::Suspended => "suspended",
            Self::Locked => "locked",
        }
    }
}

/// Execution state of live agent or background work inside a space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpaceWorkState {
    Running,
    FencedSuspended,
    Stopped,
}

impl SpaceWorkState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::FencedSuspended => "fenced_suspended",
            Self::Stopped => "stopped",
        }
    }
}

/// Opaque space-isolated credential/secret handle bound to one `(space_id, app_id, key)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretHandleRecord {
    pub handle_id: String,
    pub space_id: SpaceId,
    pub app_id: String,
    pub key: String,
    pub value_sha256_hex: String,
    pub(crate) secret_bytes: Vec<u8>,
}

impl SecretHandleRecord {
    /// Returns the secret bytes strictly for authorized same-space callers.
    pub fn secret_bytes(&self) -> &[u8] {
        &self.secret_bytes
    }

    pub(crate) fn wipe(&mut self) {
        wipe_bytes(&mut self.secret_bytes);
        wipe_string(&mut self.value_sha256_hex);
    }
}

/// Per-space binding for an application opened inside a specific [`SpaceId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppSpaceBinding {
    pub app_id: String,
    pub space_id: SpaceId,
    pub identity_label: String,
    pub storage_root: String,
    pub profile_dir: String,
    pub recent_files: Vec<String>,
    pub secret_handles: BTreeMap<String, SecretHandleRecord>,
}

impl AppSpaceBinding {
    pub(crate) fn new(space_id: SpaceId, app_id: String, identity_label: String) -> Self {
        let storage_root = format!("/spaces/{}/apps/{app_id}/data", space_id.raw());
        let profile_dir = format!("/spaces/{}/apps/{app_id}/profile", space_id.raw());
        Self {
            app_id,
            space_id,
            identity_label,
            storage_root,
            profile_dir,
            recent_files: Vec::new(),
            secret_handles: BTreeMap::new(),
        }
    }
}

/// Search index entry strictly scoped to one [`SpaceId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchDocument {
    pub doc_id: String,
    pub space_id: SpaceId,
    pub app_id: String,
    pub path: String,
    pub title: String,
    pub tokens: Vec<String>,
}

/// Agent memory record strictly scoped to one [`SpaceId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentMemoryEntry {
    pub memory_id: u64,
    pub space_id: SpaceId,
    pub owner: WorkspaceOwner,
    pub key: String,
    pub summary: String,
    pub created_tick: u64,
}

/// Notification strictly scoped to one [`SpaceId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceNotification {
    pub notification_id: u64,
    pub space_id: SpaceId,
    pub app_id: String,
    pub title: String,
    pub preview: String,
    pub created_tick: u64,
}

/// Clipboard item strictly scoped to one [`SpaceId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceClipboardItem {
    pub item_id: u64,
    pub space_id: SpaceId,
    pub origin_app: String,
    pub content: String,
    pub created_tick: u64,
}

/// Concrete `ADR-0002` capability grant scoped strictly to one [`SpaceId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceGrant {
    pub grant_id: u64,
    pub space_id: SpaceId,
    pub subject_pid: u64,
    pub scope: String,
    pub actions: ActionMask,
    pub expires_tick: u64,
    pub revoked: bool,
}

impl SpaceGrant {
    pub const fn is_active(&self, now_tick: u64) -> bool {
        !self.revoked && now_tick < self.expires_tick
    }
}

/// Active agent or background work tracked inside one [`SpaceId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveSpaceWork {
    pub work_id: u64,
    pub owner: WorkspaceOwner,
    pub space_id: SpaceId,
    pub label: String,
    pub started_tick: u64,
    pub state: SpaceWorkState,
    pub fenced_reason: Option<String>,
    pub blocked_write_attempts: u64,
    pub blocked_traffic_attempts: u64,
}

/// Immutable receipt stored in the destination space when an approved transfer is delivered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveredTransferRecord {
    pub transfer_id: u64,
    pub source_space: SpaceId,
    pub destination_space: SpaceId,
    pub item_kind: TransferItemKind,
    pub label: String,
    pub destination_ref: String,
    pub exact_bytes: usize,
    pub payload_sha256_hex: String,
    pub approved_by_human: String,
    pub delivered_tick: u64,
    pub payload: Vec<u8>,
}

/// Complete isolated OS state for one [`SpaceId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceRecord {
    pub id: SpaceId,
    pub name: String,
    pub template: SpaceTemplate,
    pub config: SpaceTemplateConfig,
    pub state: SpaceLifecycleState,
    pub storage_root: String,
    pub vpn_state: VpnState,
    pub created_tick: u64,
    pub last_active_tick: u64,
    pub apps: BTreeMap<String, AppSpaceBinding>,
    pub storage_files: BTreeMap<String, Vec<u8>>,
    pub search_index: Vec<SearchDocument>,
    pub agent_memory: Vec<AgentMemoryEntry>,
    pub notifications: Vec<SpaceNotification>,
    pub clipboard: Vec<SpaceClipboardItem>,
    pub grants: Vec<SpaceGrant>,
    pub active_work: Vec<ActiveSpaceWork>,
    pub received_transfers: Vec<DeliveredTransferRecord>,
    pub blocked_cross_space_writes: u64,
    pub blocked_cross_space_traffic: u64,
    pub blocked_vpn_traffic: u64,
}

impl SpaceRecord {
    pub(crate) fn new(
        id: SpaceId,
        name: String,
        config: SpaceTemplateConfig,
        state: SpaceLifecycleState,
        now_tick: u64,
    ) -> Self {
        let storage_root = format!("/spaces/{}", id.raw());
        let vpn_state = if config.vpn_policy.requires_vpn() {
            VpnState::Disconnected
        } else {
            VpnState::Connected
        };
        Self {
            id,
            name,
            template: config.template,
            config,
            state,
            storage_root,
            vpn_state,
            created_tick: now_tick,
            last_active_tick: now_tick,
            apps: BTreeMap::new(),
            storage_files: BTreeMap::new(),
            search_index: Vec::new(),
            agent_memory: Vec::new(),
            notifications: Vec::new(),
            clipboard: Vec::new(),
            grants: Vec::new(),
            active_work: Vec::new(),
            received_transfers: Vec::new(),
            blocked_cross_space_writes: 0,
            blocked_cross_space_traffic: 0,
            blocked_vpn_traffic: 0,
        }
    }

    /// Fences all running work items in this space, returning their IDs and affected sessions.
    pub(crate) fn fence_running_work(&mut self, reason: &str) -> (Vec<u64>, Vec<u64>) {
        let mut fenced_ids = Vec::new();
        let mut sessions = Vec::new();
        for w in &mut self.active_work {
            if w.state == SpaceWorkState::Running {
                w.state = SpaceWorkState::FencedSuspended;
                w.fenced_reason = Some(String::from(reason));
                fenced_ids.push(w.work_id);
                if let Some(sid) = w.owner.session_id()
                    && !sessions.contains(&sid)
                {
                    sessions.push(sid);
                }
            }
        }
        (fenced_ids, sessions)
    }

    /// Clears transient clipboard items and zeroes their buffers.
    pub(crate) fn clear_clipboard(&mut self) -> usize {
        let count = self.clipboard.len();
        for item in &mut self.clipboard {
            wipe_string(&mut item.content);
        }
        self.clipboard.clear();
        count
    }

    /// Revokes all active grants in this space, returning the number newly revoked.
    pub(crate) fn revoke_all_grants(&mut self) -> usize {
        let mut revoked = 0;
        for g in &mut self.grants {
            if !g.revoked {
                g.revoked = true;
                revoked += 1;
            }
        }
        revoked
    }

    /// Deterministically wipes and purges all OS-enforced data in this space, returning
    /// exact purge counters for [`DisposableCleanupEntry`].
    pub(crate) fn purge_all(&mut self, cancelled_transfers: usize) -> DisposableCleanupEntry {
        let purged_storage_files = self.storage_files.len();
        for bytes in self.storage_files.values_mut() {
            wipe_bytes(bytes);
        }
        self.storage_files.clear();

        let purged_app_profiles = self.apps.len();
        let mut purged_secret_handles = 0;
        let mut purged_recent_files = 0;
        for app in self.apps.values_mut() {
            purged_recent_files += app.recent_files.len();
            app.recent_files.clear();
            purged_secret_handles += app.secret_handles.len();
            for secret in app.secret_handles.values_mut() {
                secret.wipe();
            }
            app.secret_handles.clear();
        }
        self.apps.clear();

        let purged_search_docs = self.search_index.len();
        self.search_index.clear();

        let purged_agent_memory_items = self.agent_memory.len();
        for m in &mut self.agent_memory {
            wipe_string(&mut m.summary);
        }
        self.agent_memory.clear();

        let purged_notifications = self.notifications.len();
        for n in &mut self.notifications {
            wipe_string(&mut n.preview);
        }
        self.notifications.clear();

        let purged_clipboard_items = self.clear_clipboard();
        let revoked_grants = self.grants.len();
        self.grants.clear();

        let aborted_work_items = self.active_work.len();
        self.active_work.clear();

        for rec in &mut self.received_transfers {
            wipe_bytes(&mut rec.payload);
        }
        self.received_transfers.clear();

        DisposableCleanupEntry {
            space_id: self.id,
            space_name: self.name.clone(),
            template: self.template,
            purged_storage_root: self.storage_root.clone(),
            purged_storage_files,
            purged_app_profiles,
            purged_secret_handles,
            purged_recent_files,
            purged_search_docs,
            purged_agent_memory_items,
            purged_notifications,
            purged_clipboard_items,
            revoked_grants,
            cancelled_transfers,
            aborted_work_items,
        }
    }
}
