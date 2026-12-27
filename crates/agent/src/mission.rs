// SPDX-License-Identifier: Apache-2.0
//! Persistent mission state machine, scope/path helpers, and deterministic SHA-256 review digest.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use rustic_rbus::{GrantId, SubjectId, normalize_workspace_path};
use rustic_vfs::{BranchId, Change, ChangeKind, FileKind};

use crate::limits::{MAX_MISSION_COMMENT_LEN, MAX_MISSION_NAME_LEN, MAX_MISSION_STEP_LOG};

/// Monotonic persistent mission identifier (`1..`).
pub type MissionId = u64;

/// Root `/var` directory on RusticFS.
pub const VAR_DIR: &str = "/var";
/// Parent directory for persistent agent runtime metadata.
pub const AGENTS_DIR: &str = "/var/agents";
/// Directory storing atomic `<id>.meta` mission metadata records.
pub const MISSIONS_DIR: &str = "/var/agents/missions";

/// Errors returned by pure mission state transitions and validation helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissionError {
    InvalidName,
    InvalidScope,
    VaultScopeForbidden,
    MissionsScopeForbidden,
    PathOutsideScope,
    InvalidTransition,
    UndoUnavailable,
    InvalidDigest,
}

impl MissionError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidName => "invalid_mission_name",
            Self::InvalidScope => "invalid_mission_scope",
            Self::VaultScopeForbidden => "vault_scope_forbidden",
            Self::MissionsScopeForbidden => "missions_scope_forbidden",
            Self::PathOutsideScope => "path_outside_mission_scope",
            Self::InvalidTransition => "invalid_mission_state_transition",
            Self::UndoUnavailable => "mission_undo_unavailable",
            Self::InvalidDigest => "invalid_review_digest",
        }
    }
}

/// Lifecycle state of a persistent RusticFS-backed agent mission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MissionState {
    /// Active writable branch accepting changes inside `scope`.
    Open,
    /// Branch is sealed for human review with a deterministic SHA-256 `digest`
    /// pinned to `frozen_branch_generation`.
    Submitted {
        digest: String,
        frozen_branch_generation: u64,
    },
    /// Atomically merged into the live RusticFS tree.
    Merged { undo_available: bool },
    /// Merged changes were atomically reverted via RusticFS scoped `branch_undo`.
    Undone,
    /// Suspended (e.g., on reboot, expiry, or manual pause); grants are never revived.
    Suspended,
    /// Abandoned/discarded without mutating the live workspace.
    Discarded,
}

impl MissionState {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Submitted { .. } => "submitted",
            Self::Merged { .. } => "merged",
            Self::Undone => "undone",
            Self::Suspended => "suspended",
            Self::Discarded => "discarded",
        }
    }

    /// Returns `true` when this mission counts against `MAX_OPEN_MISSIONS`.
    pub const fn counts_as_open(&self) -> bool {
        matches!(self, Self::Open | Self::Submitted { .. })
    }

    /// Returns `true` when this mission is currently active (`Open` or `Submitted`).
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Open | Self::Submitted { .. })
    }

    /// Returns `true` when a merged mission can still be reverted via `branch_undo`.
    pub const fn undo_available(&self) -> bool {
        matches!(
            self,
            Self::Merged {
                undo_available: true
            }
        )
    }

    /// Returns the frozen RusticFS branch generation if currently `Submitted`.
    pub const fn frozen_branch_generation(&self) -> Option<u64> {
        match self {
            Self::Submitted {
                frozen_branch_generation,
                ..
            } => Some(*frozen_branch_generation),
            _ => None,
        }
    }

    /// Returns the review digest embedded in `Submitted`, if any.
    pub fn submitted_digest(&self) -> Option<&str> {
        match self {
            Self::Submitted { digest, .. } => Some(digest.as_str()),
            _ => None,
        }
    }
}

/// Reconciliation health status surfaced on each mission record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileStatus {
    Ok,
    BootSuspended,
    MissingBranch,
    StateDrift,
}

impl ReconcileStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::BootSuspended => "boot_suspended",
            Self::MissingBranch => "missing_branch",
            Self::StateDrift => "state_drift",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ok" => Some(Self::Ok),
            "boot_suspended" => Some(Self::BootSuspended),
            "missing_branch" => Some(Self::MissingBranch),
            "state_drift" => Some(Self::StateDrift),
            _ => None,
        }
    }
}

/// Per-subject network egress policy attached to a mission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MissionEgressPolicy {
    /// Default-deny: no outbound network calls permitted for the bound PID.
    Deny,
    /// Pinned to a single `(host, port)` destination (`port == 0` allows any port).
    AllowHost { host: String, port: u16 },
}

impl MissionEgressPolicy {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::AllowHost { .. } => "allow_host",
        }
    }

    pub fn host(&self) -> &str {
        match self {
            Self::AllowHost { host, .. } => host.as_str(),
            Self::Deny => "",
        }
    }

    pub const fn port(&self) -> u16 {
        match self {
            Self::AllowHost { port, .. } => *port,
            Self::Deny => 0,
        }
    }
}

/// Parameters for creating a new persistent [`MissionRecord`].
pub struct NewMissionParams {
    pub id: MissionId,
    pub branch_id: BranchId,
    pub name: String,
    pub scope: String,
    pub owner: SubjectId,
    pub session_id: Option<u64>,
    pub created_tick: u64,
    pub expires_tick: Option<u64>,
    pub max_steps: u64,
    pub egress_policy: MissionEgressPolicy,
    pub egress_applied: bool,
    pub grant_ids: Vec<GrantId>,
    pub comment: String,
}

/// Complete persistent mission record stored under `/var/agents/missions/<id>.meta`.
///
/// Runtime-only authorization fields (`grant_ids`, `egress_applied`, `step_log`) are
/// intentionally NOT persisted across reboots so grants never revive automatically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissionRecord {
    pub id: MissionId,
    pub branch_id: BranchId,
    pub name: String,
    pub scope: String,
    pub owner_boot_gen: u64,
    pub owner_pid: u64,
    pub session_id: Option<u64>,
    pub state: MissionState,
    pub created_tick: u64,
    pub updated_tick: u64,
    pub expires_tick: Option<u64>,
    pub max_steps: u64,
    pub steps_used: u64,
    pub review_digest: Option<String>,
    pub comment: String,
    pub reconcile_status: ReconcileStatus,
    pub reconcile_note: String,
    pub egress_policy: MissionEgressPolicy,
    // Runtime-only ephemeral fields (empty after reboot/load).
    pub grant_ids: Vec<GrantId>,
    pub egress_applied: bool,
    pub step_log: Vec<String>,
}

impl MissionRecord {
    /// Constructs a new `Open` persistent mission record after validating its name and scope.
    pub fn open(params: NewMissionParams) -> Result<Self, MissionError> {
        let name = sanitize_mission_name(&params.name)?;
        let scope = validate_mission_scope(&params.scope)?;
        let comment = sanitize_mission_comment(&params.comment);
        Ok(Self {
            id: params.id,
            branch_id: params.branch_id,
            name,
            scope,
            owner_boot_gen: params.owner.boot_gen,
            owner_pid: params.owner.pid,
            session_id: params.session_id.filter(|&id| id > 0),
            state: MissionState::Open,
            created_tick: params.created_tick,
            updated_tick: params.created_tick,
            expires_tick: params.expires_tick,
            max_steps: params.max_steps.max(1),
            steps_used: 0,
            review_digest: None,
            comment,
            reconcile_status: ReconcileStatus::Ok,
            reconcile_note: String::new(),
            egress_policy: params.egress_policy,
            grant_ids: params.grant_ids,
            egress_applied: params.egress_applied,
            step_log: Vec::new(),
        })
    }

    pub const fn owner(&self) -> SubjectId {
        SubjectId::new(self.owner_boot_gen, self.owner_pid)
    }

    pub fn display_branch(&self) -> String {
        format!("mission/{}", self.id)
    }

    pub fn branch_root(&self) -> String {
        mission_branch_root(self.branch_id)
    }

    pub const fn remaining_steps(&self) -> u64 {
        self.max_steps.saturating_sub(self.steps_used)
    }

    pub fn is_expired(&self, tick: u64) -> bool {
        self.expires_tick.is_some_and(|exp| tick >= exp)
    }

    /// Records a completed mutation step in memory and bumps `steps_used` / `updated_tick`.
    pub fn record_step(&mut self, summary: String, tick: u64) -> (u64, u64) {
        self.steps_used = self.steps_used.saturating_add(1);
        self.updated_tick = tick;
        if self.step_log.len() >= MAX_MISSION_STEP_LOG {
            self.step_log.remove(0);
        }
        self.step_log.push(summary);
        (self.steps_used, self.max_steps)
    }

    /// Transitions `Open -> Submitted { digest, frozen_branch_generation }`.
    pub fn submit(
        &mut self,
        digest: String,
        frozen_branch_generation: u64,
        comment: Option<&str>,
        tick: u64,
    ) -> Result<(), MissionError> {
        if !matches!(self.state, MissionState::Open) {
            return Err(MissionError::InvalidTransition);
        }
        if !is_valid_sha256_hex(&digest) {
            return Err(MissionError::InvalidDigest);
        }
        self.review_digest = Some(digest.clone());
        self.state = MissionState::Submitted {
            digest,
            frozen_branch_generation,
        };
        if let Some(note) = comment {
            self.comment = sanitize_mission_comment(note);
        }
        self.updated_tick = tick;
        Ok(())
    }

    /// Transitions `Submitted -> Open` on human request-changes or merge conflict.
    pub fn reopen_from_submitted(
        &mut self,
        reason: Option<&str>,
        tick: u64,
    ) -> Result<(), MissionError> {
        if !matches!(self.state, MissionState::Submitted { .. }) {
            return Err(MissionError::InvalidTransition);
        }
        self.state = MissionState::Open;
        if let Some(note) = reason {
            self.comment = sanitize_mission_comment(note);
        }
        self.updated_tick = tick;
        Ok(())
    }

    /// Transitions `Submitted` (or `Open`) -> `Merged { undo_available: true }`.
    pub fn mark_merged(&mut self, digest: Option<String>, tick: u64) -> Result<(), MissionError> {
        if !matches!(
            self.state,
            MissionState::Open | MissionState::Submitted { .. }
        ) {
            return Err(MissionError::InvalidTransition);
        }
        if let Some(d) = digest {
            if !is_valid_sha256_hex(&d) {
                return Err(MissionError::InvalidDigest);
            }
            self.review_digest = Some(d);
        }
        self.state = MissionState::Merged {
            undo_available: true,
        };
        self.reconcile_status = ReconcileStatus::Ok;
        self.reconcile_note.clear();
        self.updated_tick = tick;
        Ok(())
    }

    /// Transitions `Merged { undo_available: true } -> Undone`.
    pub fn mark_undone(&mut self, tick: u64) -> Result<(), MissionError> {
        match self.state {
            MissionState::Merged {
                undo_available: true,
            } => {
                self.state = MissionState::Undone;
                self.reconcile_status = ReconcileStatus::Ok;
                self.reconcile_note.clear();
                self.updated_tick = tick;
                Ok(())
            }
            MissionState::Merged {
                undo_available: false,
            } => Err(MissionError::UndoUnavailable),
            _ => Err(MissionError::InvalidTransition),
        }
    }

    /// Transitions an active mission (`Open | Submitted`) -> `Suspended`.
    pub fn suspend(&mut self, note: Option<&str>, tick: u64) -> Result<(), MissionError> {
        if !self.state.is_active() {
            return Err(MissionError::InvalidTransition);
        }
        self.state = MissionState::Suspended;
        self.grant_ids.clear();
        self.egress_applied = false;
        if let Some(text) = note {
            self.comment = sanitize_mission_comment(text);
        }
        self.updated_tick = tick;
        Ok(())
    }

    /// Transitions `Suspended -> Open` after explicit human/admin re-authorization.
    pub fn resume(&mut self, new_owner: Option<SubjectId>, tick: u64) -> Result<(), MissionError> {
        if !matches!(self.state, MissionState::Suspended) {
            return Err(MissionError::InvalidTransition);
        }
        if let Some(owner) = new_owner {
            self.owner_boot_gen = owner.boot_gen;
            self.owner_pid = owner.pid;
        }
        self.state = MissionState::Open;
        self.review_digest = None;
        self.reconcile_status = ReconcileStatus::Ok;
        self.reconcile_note.clear();
        self.updated_tick = tick;
        Ok(())
    }

    /// Transitions `Open | Submitted | Suspended -> Discarded`.
    pub fn discard(&mut self, tick: u64) -> Result<(), MissionError> {
        if !matches!(
            self.state,
            MissionState::Open | MissionState::Submitted { .. } | MissionState::Suspended
        ) {
            return Err(MissionError::InvalidTransition);
        }
        self.state = MissionState::Discarded;
        self.grant_ids.clear();
        self.egress_applied = false;
        self.reconcile_status = ReconcileStatus::Ok;
        self.reconcile_note.clear();
        self.updated_tick = tick;
        Ok(())
    }
}

/// Sanitizes a human-readable mission name/title (printable non-control chars, bounded length).
pub fn sanitize_mission_name(raw: &str) -> Result<String, MissionError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MissionError::InvalidName);
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_MISSION_NAME_LEN)
        .collect();
    if cleaned.is_empty() {
        return Err(MissionError::InvalidName);
    }
    Ok(cleaned)
}

/// Sanitizes an optional mission comment or reconcile note (strips control chars, caps length).
pub fn sanitize_mission_comment(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_MISSION_COMMENT_LEN)
        .collect()
}

/// Validates and normalizes a mission workspace scope (forbidding `/vault` and `/missions`).
pub fn validate_mission_scope(raw_scope: &str) -> Result<String, MissionError> {
    let scope = normalize_workspace_path(raw_scope).map_err(|_| MissionError::InvalidScope)?;
    if scope == "/vault" || scope.starts_with("/vault/") {
        return Err(MissionError::VaultScopeForbidden);
    }
    if scope == "/missions" || scope.starts_with("/missions/") {
        return Err(MissionError::MissionsScopeForbidden);
    }
    Ok(scope)
}

/// Returns `true` if normalized `path` sits strictly within normalized `prefix`.
pub fn path_within_scope(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns the virtual VFS branch root `/missions/<branch_id>`.
pub fn mission_branch_root(branch_id: BranchId) -> String {
    format!("/missions/{branch_id}")
}

/// Translates a normalized `workspace_path` inside `scope` into its VFS branch path
/// `/missions/<branch_id>/...`.
///
/// Because `crates/vfs` maps `/missions/<branch_id>` directly to the branch's scoped directory,
/// `/work/sub/file.txt` under scope `/work` maps to `/missions/<branch_id>/sub/file.txt`.
pub fn mission_vfs_path(
    branch_id: BranchId,
    scope: &str,
    workspace_path: &str,
) -> Result<String, MissionError> {
    let norm_scope = normalize_workspace_path(scope).map_err(|_| MissionError::InvalidScope)?;
    let norm_path =
        normalize_workspace_path(workspace_path).map_err(|_| MissionError::PathOutsideScope)?;
    if !path_within_scope(&norm_path, &norm_scope) {
        return Err(MissionError::PathOutsideScope);
    }
    let tail = if norm_scope == "/" {
        norm_path.trim_start_matches('/')
    } else if norm_path == norm_scope {
        ""
    } else {
        norm_path[norm_scope.len()..].trim_start_matches('/')
    };
    if tail.is_empty() {
        Ok(format!("/missions/{branch_id}"))
    } else {
        Ok(format!("/missions/{branch_id}/{tail}"))
    }
}

/// Returns `true` when `s` is a valid 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

const fn change_kind_tag(kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Added => "added",
        ChangeKind::Removed => "removed",
        ChangeKind::Modified => "modified",
        ChangeKind::Moved { modified: false } => "moved",
        ChangeKind::Moved { modified: true } => "moved_modified",
    }
}

const fn file_kind_tag(kind: FileKind) -> &'static str {
    match kind {
        FileKind::File => "file",
        FileKind::Directory => "dir",
        FileKind::Symlink => "symlink",
    }
}

/// Computes a deterministic 64-hex-char SHA-256 review digest over sorted branch changes.
pub fn compute_review_digest(
    branch_id: BranchId,
    scope: &str,
    branch_generation: u64,
    changes: &[Change],
) -> String {
    let mut sorted: Vec<&Change> = changes.iter().collect();
    sorted.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.old_path.cmp(&b.old_path))
            .then_with(|| change_kind_tag(a.kind).cmp(change_kind_tag(b.kind)))
    });

    let mut canonical = String::new();
    let _ = writeln!(
        canonical,
        "rustic-mission-review-v1\nbranch={branch_id}\nscope={scope}\ngen={branch_generation}\ncount={}",
        sorted.len()
    );
    for chg in sorted {
        let old_p = chg.old_path.as_deref().unwrap_or("");
        let (o_ino, o_sz, o_gen) = chg.old.map_or((0, 0, 0), |v| (v.ino, v.size, v.generation));
        let (n_ino, n_sz, n_gen) = chg.new.map_or((0, 0, 0), |v| (v.ino, v.size, v.generation));
        let _ = writeln!(
            canonical,
            "{}|{}|{}|{}|{o_ino}:{o_sz}:{o_gen}|{n_ino}:{n_sz}:{n_gen}",
            change_kind_tag(chg.kind),
            file_kind_tag(chg.file_kind),
            chg.path,
            old_p,
        );
    }

    let hash = rustic_crypto::sha256(canonical.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in hash {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use rustic_vfs::Version;

    fn sample_mission() -> MissionRecord {
        MissionRecord::open(NewMissionParams {
            id: 1,
            branch_id: 7,
            name: String::from("Refactor parser"),
            scope: String::from("/work"),
            owner: SubjectId::new(1, 22),
            session_id: None,
            created_tick: 100,
            expires_tick: Some(500),
            max_steps: 16,
            egress_policy: MissionEgressPolicy::Deny,
            egress_applied: true,
            grant_ids: vec![GrantId(1), GrantId(2)],
            comment: String::new(),
        })
        .unwrap()
    }

    #[test]
    fn state_machine_covers_open_submit_reopen_merge_undo_suspend_resume_and_discard() {
        let mut m = sample_mission();
        assert_eq!(m.state, MissionState::Open);
        assert!(m.state.counts_as_open());

        let digest = compute_review_digest(7, "/work", 42, &[]);
        assert!(is_valid_sha256_hex(&digest));

        // Open -> Submitted -> Open (request changes / conflict) -> Submitted -> Merged -> Undone.
        m.submit(digest.clone(), 42, Some("ready for review"), 110)
            .unwrap();
        assert!(matches!(
            m.state,
            MissionState::Submitted {
                frozen_branch_generation: 42,
                ..
            }
        ));
        assert_eq!(m.comment, "ready for review");

        // Cannot undo while submitted.
        assert_eq!(m.mark_undone(115), Err(MissionError::InvalidTransition));

        m.reopen_from_submitted(Some("fix conflict"), 120).unwrap();
        assert_eq!(m.state, MissionState::Open);
        assert_eq!(m.comment, "fix conflict");

        m.submit(digest.clone(), 45, None, 130).unwrap();
        m.mark_merged(Some(digest), 140).unwrap();
        assert_eq!(
            m.state,
            MissionState::Merged {
                undo_available: true
            }
        );
        assert!(!m.state.counts_as_open());

        m.mark_undone(150).unwrap();
        assert_eq!(m.state, MissionState::Undone);
        assert_eq!(m.mark_undone(160), Err(MissionError::InvalidTransition));

        // Active -> Suspended clears grants; Suspended -> Open via resume; Open -> Discarded.
        let mut m2 = sample_mission();
        m2.suspend(Some("paused"), 200).unwrap();
        assert_eq!(m2.state, MissionState::Suspended);
        assert!(m2.grant_ids.is_empty());
        assert!(!m2.egress_applied);

        m2.resume(Some(SubjectId::new(2, 44)), 210).unwrap();
        assert_eq!(m2.state, MissionState::Open);
        assert_eq!(m2.owner(), SubjectId::new(2, 44));

        m2.discard(220).unwrap();
        assert_eq!(m2.state, MissionState::Discarded);
        assert_eq!(m2.resume(None, 230), Err(MissionError::InvalidTransition));
    }

    #[test]
    fn mission_vfs_path_translates_within_scope_and_rejects_escapes() {
        assert_eq!(
            mission_vfs_path(7, "/work", "/work"),
            Ok(String::from("/missions/7"))
        );
        assert_eq!(
            mission_vfs_path(7, "/work", "/work/app.rs"),
            Ok(String::from("/missions/7/app.rs"))
        );
        assert_eq!(
            mission_vfs_path(7, "/work/sub", "/work/sub/a/b.txt"),
            Ok(String::from("/missions/7/a/b.txt"))
        );
        assert_eq!(
            mission_vfs_path(7, "/", "/etc/config"),
            Ok(String::from("/missions/7/etc/config"))
        );
        assert_eq!(
            mission_vfs_path(7, "/work", "/etc/passwd"),
            Err(MissionError::PathOutsideScope)
        );
        assert_eq!(
            mission_vfs_path(7, "/work", "/workspace/evil"),
            Err(MissionError::PathOutsideScope)
        );
        assert_eq!(
            validate_mission_scope("/vault"),
            Err(MissionError::VaultScopeForbidden)
        );
        assert_eq!(
            validate_mission_scope("/missions/7"),
            Err(MissionError::MissionsScopeForbidden)
        );
    }

    #[test]
    fn review_digest_is_order_independent_and_sensitive_to_content_generation() {
        let c1 = Change {
            path: String::from("/work/b.txt"),
            old_path: None,
            kind: ChangeKind::Added,
            file_kind: FileKind::File,
            old: None,
            new: Some(Version {
                ino: 11,
                size: 5,
                generation: 3,
            }),
        };
        let c2 = Change {
            path: String::from("/work/a.txt"),
            old_path: None,
            kind: ChangeKind::Modified,
            file_kind: FileKind::File,
            old: Some(Version {
                ino: 10,
                size: 4,
                generation: 1,
            }),
            new: Some(Version {
                ino: 10,
                size: 8,
                generation: 4,
            }),
        };
        let d_ab = compute_review_digest(7, "/work", 10, &[c1.clone(), c2.clone()]);
        let d_ba = compute_review_digest(7, "/work", 10, &[c2.clone(), c1.clone()]);
        assert_eq!(d_ab, d_ba);
        let d_other_gen = compute_review_digest(7, "/work", 11, &[c1, c2]);
        assert_ne!(d_ab, d_other_gen);
    }
}
