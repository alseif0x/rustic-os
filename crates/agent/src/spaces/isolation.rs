// SPDX-License-Identifier: Apache-2.0
//! Strict per-space OS boundary operations on [`SpaceRegistry`]: isolated app bindings,
//! storage roots, recent files, secret handles, search indexes, agent memory, notifications,
//! clipboards, grants, and live agent work registration (`#267`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_crypto::sha256;
use rustic_rbus::ActionMask;

use crate::approval::hex_encode_digest;
use crate::mission::path_within_scope;

use super::registry::SpaceRegistry;
use super::state::{
    ActiveSpaceWork, AgentMemoryEntry, AppSpaceBinding, SearchDocument, SecretHandleRecord,
    SpaceClipboardItem, SpaceGrant, SpaceLifecycleState, SpaceNotification, SpaceWorkState,
};
use super::{
    MAX_ACTIVE_WORK_PER_SPACE, MAX_AGENT_MEMORY_PER_SPACE, MAX_APPS_PER_SPACE,
    MAX_CLIPBOARD_ITEMS_PER_SPACE, MAX_GRANTS_PER_SPACE, MAX_NOTIFICATIONS_PER_SPACE,
    MAX_RECENT_FILES_PER_APP, MAX_SEARCH_DOCS_PER_SPACE, MAX_SECRETS_PER_APP, SpaceError, SpaceId,
    WorkspaceOwner, bounded_text, validate_ident, validate_rel_path,
};

impl SpaceRegistry {
    /// Opens or re-binds `app_id` inside `space_id` with its own isolated storage root, profile
    /// directory, recent files list, and secret handle table.
    pub fn open_app_in_space(
        &mut self,
        space_id: SpaceId,
        app_id: &str,
        identity_label: &str,
    ) -> Result<&AppSpaceBinding, SpaceError> {
        let app_key = validate_ident(app_id)?;
        let identity = bounded_text(identity_label.trim());
        if identity.is_empty() {
            return Err(SpaceError::InvalidIdentifier);
        }
        let space = self
            .spaces
            .get_mut(&space_id)
            .ok_or(SpaceError::SpaceNotFound)?;
        if space.state == SpaceLifecycleState::Locked {
            return Err(SpaceError::SpaceLocked);
        }
        if !space.apps.contains_key(&app_key) {
            if space.apps.len() >= MAX_APPS_PER_SPACE {
                return Err(SpaceError::CapacityExceeded);
            }
            space.apps.insert(
                app_key.clone(),
                AppSpaceBinding::new(space_id, app_key.clone(), identity),
            );
        } else if let Some(binding) = space.apps.get_mut(&app_key) {
            binding.identity_label = identity;
        }
        space
            .apps
            .get(&app_key)
            .ok_or(SpaceError::AppNotOpenInSpace)
    }

    /// Starts live agent (or background) work strictly bound to `owner.space_id()`.
    pub fn start_agent_work(
        &mut self,
        owner: WorkspaceOwner,
        label: &str,
        now_tick: u64,
    ) -> Result<u64, SpaceError> {
        let space_id = owner.space_id();
        let clean_label = bounded_text(label.trim());
        if clean_label.is_empty() {
            return Err(SpaceError::InvalidIdentifier);
        }
        let space = self
            .spaces
            .get_mut(&space_id)
            .ok_or(SpaceError::SpaceNotFound)?;
        if space.state == SpaceLifecycleState::Locked {
            return Err(SpaceError::SpaceLocked);
        }
        if space.state == SpaceLifecycleState::Suspended {
            return Err(SpaceError::SpaceSuspended);
        }
        if space.active_work.len() >= MAX_ACTIVE_WORK_PER_SPACE {
            return Err(SpaceError::CapacityExceeded);
        }
        let work_id = self.next_work_id;
        self.next_work_id = self.next_work_id.saturating_add(1).max(1);
        space.active_work.push(ActiveSpaceWork {
            work_id,
            owner,
            space_id,
            label: clean_label,
            started_tick: now_tick,
            state: SpaceWorkState::Running,
            fenced_reason: None,
            blocked_write_attempts: 0,
            blocked_traffic_attempts: 0,
        });
        Ok(work_id)
    }

    /// Marks an active work item as stopped.
    pub fn complete_agent_work(
        &mut self,
        space_id: SpaceId,
        work_id: u64,
    ) -> Result<(), SpaceError> {
        let space = self
            .spaces
            .get_mut(&space_id)
            .ok_or(SpaceError::SpaceNotFound)?;
        let item = space
            .active_work
            .iter_mut()
            .find(|w| w.work_id == work_id)
            .ok_or(SpaceError::InvalidIdentifier)?;
        item.state = SpaceWorkState::Stopped;
        Ok(())
    }

    /// Writes an app-scoped file strictly inside `target_space`, blocking cross-space writes and
    /// fenced agent writes fail-closed with [`SpaceError::CrossSpaceWriteBlocked`].
    pub fn write_space_file(
        &mut self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
        app_id: &str,
        rel_path: &str,
        bytes: &[u8],
    ) -> Result<String, SpaceError> {
        self.enforce_write_boundary(owner, target_space)?;
        let app_key = validate_ident(app_id)?;
        let rel = validate_rel_path(rel_path)?;
        let space = self
            .spaces
            .get_mut(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        let binding = space
            .apps
            .get_mut(&app_key)
            .ok_or(SpaceError::AppNotOpenInSpace)?;
        let full_path = format!("{}/{rel}", binding.storage_root);
        space
            .storage_files
            .insert(full_path.clone(), bytes.to_vec());
        if !binding.recent_files.contains(&full_path) {
            if binding.recent_files.len() >= MAX_RECENT_FILES_PER_APP {
                binding.recent_files.remove(0);
            }
            binding.recent_files.push(full_path.clone());
        }
        Ok(full_path)
    }

    /// Reads an app-scoped file strictly inside `target_space`.
    pub fn read_space_file(
        &self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
        app_id: &str,
        rel_path: &str,
    ) -> Result<&[u8], SpaceError> {
        self.enforce_read_boundary(owner, target_space)?;
        let app_key = validate_ident(app_id)?;
        let rel = validate_rel_path(rel_path)?;
        let space = self
            .spaces
            .get(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        let binding = space
            .apps
            .get(&app_key)
            .ok_or(SpaceError::AppNotOpenInSpace)?;
        let full_path = format!("{}/{rel}", binding.storage_root);
        space
            .storage_files
            .get(&full_path)
            .map(Vec::as_slice)
            .ok_or(SpaceError::InvalidPath)
    }

    /// Records a recent file for `app_id` strictly within `target_space`.
    pub fn record_recent_file(
        &mut self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
        app_id: &str,
        rel_path: &str,
    ) -> Result<String, SpaceError> {
        self.enforce_write_boundary(owner, target_space)?;
        let app_key = validate_ident(app_id)?;
        let rel = validate_rel_path(rel_path)?;
        let space = self
            .spaces
            .get_mut(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        let binding = space
            .apps
            .get_mut(&app_key)
            .ok_or(SpaceError::AppNotOpenInSpace)?;
        let full_path = format!("{}/{rel}", binding.storage_root);
        if !binding.recent_files.contains(&full_path) {
            if binding.recent_files.len() >= MAX_RECENT_FILES_PER_APP {
                binding.recent_files.remove(0);
            }
            binding.recent_files.push(full_path.clone());
        }
        Ok(full_path)
    }

    /// Returns recent files for `app_id` strictly inside `target_space`.
    pub fn recent_files(
        &self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
        app_id: &str,
    ) -> Result<&[String], SpaceError> {
        self.enforce_read_boundary(owner, target_space)?;
        let app_key = validate_ident(app_id)?;
        let space = self
            .spaces
            .get(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        let binding = space
            .apps
            .get(&app_key)
            .ok_or(SpaceError::AppNotOpenInSpace)?;
        Ok(&binding.recent_files)
    }

    /// Stores an isolated secret handle for `(target_space, app_id, key)`.
    pub fn store_secret_handle(
        &mut self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
        app_id: &str,
        key: &str,
        secret_value: &[u8],
    ) -> Result<String, SpaceError> {
        self.enforce_write_boundary(owner, target_space)?;
        let app_key = validate_ident(app_id)?;
        let sec_key = validate_ident(key)?;
        if secret_value.is_empty() {
            return Err(SpaceError::InvalidIdentifier);
        }
        let space = self
            .spaces
            .get_mut(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        let binding = space
            .apps
            .get_mut(&app_key)
            .ok_or(SpaceError::AppNotOpenInSpace)?;
        if !binding.secret_handles.contains_key(&sec_key)
            && binding.secret_handles.len() >= MAX_SECRETS_PER_APP
        {
            return Err(SpaceError::CapacityExceeded);
        }
        let handle_id = format!("sec:space-{}:{app_key}:{sec_key}", target_space.raw());
        let digest = sha256(secret_value);
        binding.secret_handles.insert(
            sec_key.clone(),
            SecretHandleRecord {
                handle_id: handle_id.clone(),
                space_id: target_space,
                app_id: app_key,
                key: sec_key,
                value_sha256_hex: hex_encode_digest(&digest),
                secret_bytes: secret_value.to_vec(),
            },
        );
        Ok(handle_id)
    }

    /// Resolves a secret handle strictly for an authorized same-space owner.
    pub fn resolve_secret_handle(
        &self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
        app_id: &str,
        key: &str,
    ) -> Result<&SecretHandleRecord, SpaceError> {
        self.enforce_read_boundary(owner, target_space)?;
        let app_key = validate_ident(app_id)?;
        let sec_key = validate_ident(key)?;
        let space = self
            .spaces
            .get(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        let binding = space
            .apps
            .get(&app_key)
            .ok_or(SpaceError::AppNotOpenInSpace)?;
        binding
            .secret_handles
            .get(&sec_key)
            .ok_or(SpaceError::SecretNotFound)
    }

    /// Indexes a document strictly within `target_space`'s isolated search index.
    #[allow(clippy::too_many_arguments)]
    pub fn index_search_document(
        &mut self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
        app_id: &str,
        doc_id: &str,
        rel_path: &str,
        title: &str,
        body: &str,
    ) -> Result<(), SpaceError> {
        self.enforce_write_boundary(owner, target_space)?;
        let app_key = validate_ident(app_id)?;
        let doc_key = validate_ident(doc_id)?;
        let rel = validate_rel_path(rel_path)?;
        let space = self
            .spaces
            .get_mut(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        let binding = space
            .apps
            .get(&app_key)
            .ok_or(SpaceError::AppNotOpenInSpace)?;
        let full_path = format!("{}/{rel}", binding.storage_root);
        let mut tokens = Vec::new();
        for tok in title.split_whitespace().chain(body.split_whitespace()) {
            let norm = tok
                .trim_matches(|c: char| !c.is_alphanumeric())
                .to_ascii_lowercase();
            if !norm.is_empty() && !tokens.contains(&norm) && tokens.len() < 64 {
                tokens.push(norm);
            }
        }
        space.search_index.retain(|d| d.doc_id != doc_key);
        if space.search_index.len() >= MAX_SEARCH_DOCS_PER_SPACE {
            space.search_index.remove(0);
        }
        space.search_index.push(SearchDocument {
            doc_id: doc_key,
            space_id: target_space,
            app_id: app_key,
            path: full_path,
            title: bounded_text(title),
            tokens,
        });
        Ok(())
    }

    /// Searches ONLY within `target_space`'s isolated search index.
    pub fn search_space(
        &self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
        query: &str,
    ) -> Result<Vec<&SearchDocument>, SpaceError> {
        self.enforce_read_boundary(owner, target_space)?;
        let needle = query.trim().to_ascii_lowercase();
        let space = self
            .spaces
            .get(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        if needle.is_empty() {
            return Ok(Vec::new());
        }
        Ok(space
            .search_index
            .iter()
            .filter(|doc| {
                doc.title.to_ascii_lowercase().contains(&needle)
                    || doc.tokens.iter().any(|t| t.contains(&needle))
            })
            .collect())
    }

    /// Writes an agent memory entry strictly inside `target_space` (when permitted by template).
    pub fn write_agent_memory(
        &mut self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
        key: &str,
        summary: &str,
        now_tick: u64,
    ) -> Result<u64, SpaceError> {
        self.enforce_write_boundary(owner, target_space)?;
        let mem_key = validate_ident(key)?;
        let id = self.alloc_item_id();
        let space = self
            .spaces
            .get_mut(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        if !space.config.allow_agent_memory {
            return Err(SpaceError::AgentMemoryDisabled);
        }
        if space.agent_memory.len() >= MAX_AGENT_MEMORY_PER_SPACE {
            space.agent_memory.remove(0);
        }
        space.agent_memory.push(AgentMemoryEntry {
            memory_id: id,
            space_id: target_space,
            owner,
            key: mem_key,
            summary: bounded_text(summary),
            created_tick: now_tick,
        });
        Ok(id)
    }

    /// Reads agent memory strictly inside `target_space`.
    pub fn read_agent_memory(
        &self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
    ) -> Result<&[AgentMemoryEntry], SpaceError> {
        self.enforce_read_boundary(owner, target_space)?;
        let space = self
            .spaces
            .get(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        Ok(&space.agent_memory)
    }

    /// Posts a notification strictly inside `target_space`.
    pub fn post_notification(
        &mut self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
        app_id: &str,
        title: &str,
        preview: &str,
        now_tick: u64,
    ) -> Result<u64, SpaceError> {
        self.enforce_write_boundary(owner, target_space)?;
        let app_key = validate_ident(app_id)?;
        let id = self.alloc_item_id();
        let space = self
            .spaces
            .get_mut(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        if space.notifications.len() >= MAX_NOTIFICATIONS_PER_SPACE {
            space.notifications.remove(0);
        }
        space.notifications.push(SpaceNotification {
            notification_id: id,
            space_id: target_space,
            app_id: app_key,
            title: bounded_text(title),
            preview: bounded_text(preview),
            created_tick: now_tick,
        });
        Ok(id)
    }

    /// Lists notifications strictly inside `target_space`.
    pub fn list_notifications(
        &self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
    ) -> Result<&[SpaceNotification], SpaceError> {
        self.enforce_read_boundary(owner, target_space)?;
        let space = self
            .spaces
            .get(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        Ok(&space.notifications)
    }

    /// Stores a clipboard item strictly inside `target_space`.
    pub fn set_clipboard_item(
        &mut self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
        origin_app: &str,
        content: &str,
        now_tick: u64,
    ) -> Result<u64, SpaceError> {
        self.enforce_write_boundary(owner, target_space)?;
        let app_key = validate_ident(origin_app)?;
        let id = self.alloc_item_id();
        let space = self
            .spaces
            .get_mut(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        if space.clipboard.len() >= MAX_CLIPBOARD_ITEMS_PER_SPACE {
            space.clipboard.remove(0);
        }
        space.clipboard.push(SpaceClipboardItem {
            item_id: id,
            space_id: target_space,
            origin_app: app_key,
            content: bounded_text(content),
            created_tick: now_tick,
        });
        Ok(id)
    }

    /// Reads clipboard items strictly inside `target_space`.
    pub fn read_clipboard_items(
        &self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
    ) -> Result<&[SpaceClipboardItem], SpaceError> {
        self.enforce_read_boundary(owner, target_space)?;
        let space = self
            .spaces
            .get(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        Ok(&space.clipboard)
    }

    /// Issues a concrete `ADR-0002` capability grant scoped strictly to `space_id`.
    pub fn issue_space_grant(
        &mut self,
        space_id: SpaceId,
        subject_pid: u64,
        scope: &str,
        actions: ActionMask,
        expires_tick: u64,
        now_tick: u64,
    ) -> Result<u64, SpaceError> {
        if subject_pid == 0 || actions.is_empty() || expires_tick <= now_tick {
            return Err(SpaceError::InvalidIdentifier);
        }
        let rel = validate_rel_path(scope)?;
        let norm_scope = format!("/{rel}");
        let id = self.alloc_item_id();
        let space = self
            .spaces
            .get_mut(&space_id)
            .ok_or(SpaceError::SpaceNotFound)?;
        if space.state == SpaceLifecycleState::Locked {
            return Err(SpaceError::SpaceLocked);
        }
        if space.grants.len() >= MAX_GRANTS_PER_SPACE {
            return Err(SpaceError::CapacityExceeded);
        }
        space.grants.push(SpaceGrant {
            grant_id: id,
            space_id,
            subject_pid,
            scope: norm_scope,
            actions,
            expires_tick,
            revoked: false,
        });
        Ok(id)
    }

    /// Checks whether `subject_pid` holds a live grant inside `target_space`.
    pub fn check_space_grant(
        &self,
        owner: WorkspaceOwner,
        target_space: SpaceId,
        subject_pid: u64,
        scope: &str,
        required: ActionMask,
        now_tick: u64,
    ) -> Result<bool, SpaceError> {
        self.enforce_read_boundary(owner, target_space)?;
        let rel = validate_rel_path(scope)?;
        let norm_scope = format!("/{rel}");
        let space = self
            .spaces
            .get(&target_space)
            .ok_or(SpaceError::SpaceNotFound)?;
        Ok(space.grants.iter().any(|g| {
            g.subject_pid == subject_pid
                && g.is_active(now_tick)
                && g.actions.contains(required)
                && path_within_scope(&norm_scope, &g.scope)
        }))
    }
}
