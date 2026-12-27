// SPDX-License-Identifier: Apache-2.0
//! Agent session identity, mandatory finite TTL validation, and bounded [`SessionTable`].
//!
//! Every agent session carries a monotonic [`AgentSessionId`], explicit [`AgentKind`],
//! kernel-authenticated [`SubjectId`], optional [`PairingInfo`], and a strictly finite
//! expiration deadline capped at [`MAX_AGENT_TTL`] (8 hours). Indefinite agent sessions
//! and indefinite agent-session grants are structurally forbidden.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::{SubjectId, normalize_workspace_path};

use crate::mission::MissionId;
use crate::stop::StagedStop;

/// Monotonic per-boot identifier assigned to an [`AgentSession`] (`1..`).
pub type AgentSessionId = u64;

/// Default and maximum mandatory TTL for any agent session or agent-session grant (8 hours, in ms).
pub const DEFAULT_AGENT_SESSION_TTL_MS: u64 = 8 * 60 * 60 * 1000;
/// Hard upper bound on any agent session or agent-session grant TTL in milliseconds (8 hours).
pub const MAX_AGENT_TTL: u64 = DEFAULT_AGENT_SESSION_TTL_MS;
/// Milliseconds per monotonic broker/kernel clock tick (100 Hz = 10 ms per tick).
pub const AGENT_TICK_MS: u64 = 10;

/// Converts a millisecond duration to 100 Hz monotonic broker ticks (10 ms/tick),
/// rounding up so any non-zero millisecond duration produces at least 1 tick.
pub const fn ms_to_ticks(ms: u64) -> u64 {
    if ms == 0 {
        0
    } else {
        ms.div_ceil(AGENT_TICK_MS)
    }
}

/// Formats a millisecond duration as a concise human-readable duration string
/// (e.g. `"500ms"`, `"30s"`, `"15m"`, `"1h 30m"`, `"8h"`).
pub fn format_duration_ms(ms: u64) -> String {
    if ms < 1_000 {
        return format!("{ms}ms");
    }
    let total_secs = ms.saturating_add(500) / 1_000;
    let hours = total_secs / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;
    match (hours, mins, secs) {
        (h, 0, 0) if h > 0 => format!("{h}h"),
        (h, m, 0) if h > 0 => format!("{h}h {m}m"),
        (h, 0, s) if h > 0 => format!("{h}h {s}s"),
        (h, m, s) if h > 0 => format!("{h}h {m}m {s}s"),
        (0, m, 0) if m > 0 => format!("{m}m"),
        (0, m, s) if m > 0 => format!("{m}m {s}s"),
        _ => format!("{secs}s"),
    }
}

/// Hard upper bound on any agent session or agent-session grant TTL in 100 Hz ticks
/// (`8 * 3600 * 100 = 2_880_000` ticks = 8 hours).
pub const MAX_AGENT_TTL_TICKS: u64 = ms_to_ticks(MAX_AGENT_TTL);
/// Maximum UTF-8 byte length of an agent session name or pairing client name.
pub const MAX_AGENT_NAME_LEN: usize = 64;
/// Maximum UTF-8 byte length of a pairing code label.
pub const MAX_PAIRING_CODE_LEN: usize = 64;
/// Maximum simultaneously live (`Active` or `Stopping`) agent sessions.
pub const MAX_ACTIVE_AGENT_SESSIONS: usize = 32;
/// Maximum retained (live + historical) agent session records in memory.
pub const MAX_RETAINED_AGENT_SESSIONS: usize = 128;

/// Errors returned by agent session creation, TTL validation, and lifecycle operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    InvalidName,
    InvalidKind,
    InvalidPairing,
    InvalidScope,
    IndefiniteTtlForbidden,
    ExpiredTtl,
    TtlExceedsMax,
    TtlExceedsSession,
    SessionNotFound,
    SessionNotActive,
    SessionNotStopping,
    SubjectAlreadyHasSession,
    RunNotPending,
    TooManySessions,
}

impl SessionError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidName => "invalid_agent_name",
            Self::InvalidKind => "invalid_agent_kind",
            Self::InvalidPairing => "invalid_pairing_info",
            Self::InvalidScope => "invalid_agent_scope",
            Self::IndefiniteTtlForbidden => "indefinite_agent_ttl_forbidden",
            Self::ExpiredTtl => "agent_ttl_expired",
            Self::TtlExceedsMax => "agent_ttl_exceeds_max",
            Self::TtlExceedsSession => "agent_grant_ttl_exceeds_session",
            Self::SessionNotFound => "agent_session_not_found",
            Self::SessionNotActive => "agent_session_not_active",
            Self::SessionNotStopping => "agent_session_not_stopping",
            Self::SubjectAlreadyHasSession => "subject_already_has_agent_session",
            Self::RunNotPending => "run_not_pending",
            Self::TooManySessions => "too_many_agent_sessions",
        }
    }
}

/// Classification of an authenticated agent session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgentKind {
    ExternalMcp,
    InternalAssistant,
    Custom,
}

impl AgentKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExternalMcp => "external_mcp",
            Self::InternalAssistant => "internal_assistant",
            Self::Custom => "custom",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "external_mcp" => Some(Self::ExternalMcp),
            "internal_assistant" => Some(Self::InternalAssistant),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

/// Lifecycle state of an [`AgentSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentSessionState {
    Active,
    Stopping,
    Stopped,
    Expired,
}

impl AgentSessionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Expired => "expired",
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    pub const fn is_live(self) -> bool {
        matches!(self, Self::Active | Self::Stopping)
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Expired)
    }
}

/// Pairing provenance recorded when an external client pairs with RusticOS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingInfo {
    pub client_name: String,
    pub code: String,
    pub paired_tick: u64,
}

/// Parameters for opening a new [`AgentSession`] in [`SessionTable`].
pub struct NewSessionParams {
    pub kind: AgentKind,
    pub name: String,
    pub subject: SubjectId,
    pub pairing: Option<PairingInfo>,
    pub created_tick: u64,
    pub expires_tick: Option<u64>,
    pub allowed_scopes: Vec<String>,
}

/// Active or historical agent session bound to a kernel-authenticated [`SubjectId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentSession {
    pub id: AgentSessionId,
    pub kind: AgentKind,
    pub name: String,
    pub subject: SubjectId,
    pub pairing: Option<PairingInfo>,
    pub state: AgentSessionState,
    pub created_tick: u64,
    pub expires_tick: u64,
    pub allowed_scopes: Vec<String>,
    pub active_mission_id: Option<MissionId>,
    pub active_run_ids: Vec<u64>,
    pub stop: Option<StagedStop>,
}

impl AgentSession {
    pub const fn is_active(&self) -> bool {
        self.state.is_active()
    }

    pub const fn is_expired_at(&self, now_tick: u64) -> bool {
        now_tick >= self.expires_tick
    }
}

/// Validates a non-empty printable agent/client name without control characters.
pub fn validate_agent_name(raw: &str) -> Result<String, SessionError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_AGENT_NAME_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(SessionError::InvalidName);
    }
    Ok(String::from(trimmed))
}

fn validate_pairing(info: PairingInfo) -> Result<PairingInfo, SessionError> {
    let client_name = info.client_name.trim();
    let code = info.code.trim();
    if client_name.is_empty()
        || client_name.len() > MAX_AGENT_NAME_LEN
        || client_name.chars().any(char::is_control)
        || code.len() > MAX_PAIRING_CODE_LEN
        || code.chars().any(char::is_control)
    {
        return Err(SessionError::InvalidPairing);
    }
    Ok(PairingInfo {
        client_name: String::from(client_name),
        code: String::from(code),
        paired_tick: info.paired_tick,
    })
}

fn normalize_session_scope(raw: &str) -> Result<String, SessionError> {
    let trimmed = raw.trim();
    if let Some(svc) = trimmed.strip_prefix("service:") {
        if rustic_rbus::is_valid_service_name(svc) {
            return Ok(String::from(trimmed));
        }
        return Err(SessionError::InvalidScope);
    }
    let norm = normalize_workspace_path(trimmed).map_err(|_| SessionError::InvalidScope)?;
    if norm == "/vault"
        || norm.starts_with("/vault/")
        || norm == "/missions"
        || norm.starts_with("/missions/")
    {
        return Err(SessionError::InvalidScope);
    }
    Ok(norm)
}

/// Enforces mandatory finite TTL for an agent session or agent-session grant.
///
/// Rejects `None` (indefinite), `<= now` (already expired or zero-length), and any
/// deadline exceeding `now + MAX_AGENT_TTL_TICKS` (8 hours at 100 Hz = `2_880_000` ticks).
pub fn validate_agent_ttl(now: u64, expires_tick: Option<u64>) -> Result<u64, SessionError> {
    let Some(exp) = expires_tick else {
        return Err(SessionError::IndefiniteTtlForbidden);
    };
    if exp <= now {
        return Err(SessionError::ExpiredTtl);
    }
    if exp.saturating_sub(now) > MAX_AGENT_TTL_TICKS {
        return Err(SessionError::TtlExceedsMax);
    }
    Ok(exp)
}

/// Enforces mandatory finite TTL for a grant issued to an active agent session.
///
/// Requires `now < expires_tick <= min(now + MAX_AGENT_TTL_TICKS, session_expires_tick)`.
pub fn validate_agent_grant_ttl(
    now: u64,
    expires_tick: Option<u64>,
    session_expires_tick: u64,
) -> Result<u64, SessionError> {
    if now >= session_expires_tick {
        return Err(SessionError::SessionNotActive);
    }
    let exp = validate_agent_ttl(now, expires_tick)?;
    if exp > session_expires_tick {
        return Err(SessionError::TtlExceedsSession);
    }
    Ok(exp)
}

/// Broker-owned table tracking active and historical [`AgentSession`] records.
#[derive(Clone, Debug)]
pub struct SessionTable {
    sessions: Vec<AgentSession>,
    next_id: AgentSessionId,
}

impl Default for SessionTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionTable {
    pub const fn new() -> Self {
        Self {
            sessions: Vec::new(),
            next_id: 1,
        }
    }

    /// Opens a new `Active` [`AgentSession`] after validating name, pairing, scopes, and
    /// mandatory finite TTL.
    pub fn open(&mut self, params: NewSessionParams) -> Result<&AgentSession, SessionError> {
        let name = validate_agent_name(&params.name)?;
        let expires_tick = validate_agent_ttl(params.created_tick, params.expires_tick)?;
        if params.subject.pid == 0 {
            return Err(SessionError::InvalidName);
        }
        let pairing = params.pairing.map(validate_pairing).transpose()?;

        if self
            .sessions
            .iter()
            .any(|s| s.subject == params.subject && s.state.is_live())
        {
            return Err(SessionError::SubjectAlreadyHasSession);
        }

        let live_count = self.sessions.iter().filter(|s| s.state.is_live()).count();
        if live_count >= MAX_ACTIVE_AGENT_SESSIONS {
            return Err(SessionError::TooManySessions);
        }

        let mut normalized_scopes = Vec::with_capacity(params.allowed_scopes.len());
        for raw_scope in &params.allowed_scopes {
            let norm = normalize_session_scope(raw_scope)?;
            if !normalized_scopes.contains(&norm) {
                normalized_scopes.push(norm);
            }
        }

        if self.sessions.len() >= MAX_RETAINED_AGENT_SESSIONS {
            if let Some(pos) = self.sessions.iter().position(|s| s.state.is_terminal()) {
                self.sessions.remove(pos);
            } else {
                return Err(SessionError::TooManySessions);
            }
        }

        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.sessions.push(AgentSession {
            id,
            kind: params.kind,
            name,
            subject: params.subject,
            pairing,
            state: AgentSessionState::Active,
            created_tick: params.created_tick,
            expires_tick,
            allowed_scopes: normalized_scopes,
            active_mission_id: None,
            active_run_ids: Vec::new(),
            stop: None,
        });
        Ok(self.sessions.last().expect("just pushed"))
    }

    /// Looks up a session by its monotonic [`AgentSessionId`].
    pub fn get(&self, id: AgentSessionId) -> Option<&AgentSession> {
        self.sessions.iter().find(|s| s.id == id)
    }

    /// Mutably looks up a session by [`AgentSessionId`].
    pub fn get_mut(&mut self, id: AgentSessionId) -> Option<&mut AgentSession> {
        self.sessions.iter_mut().find(|s| s.id == id)
    }

    /// Returns the currently `Active` session bound to `subject`, if any.
    pub fn active_for_subject(&self, subject: SubjectId) -> Option<&AgentSession> {
        self.sessions
            .iter()
            .rev()
            .find(|s| s.subject == subject && s.state == AgentSessionState::Active)
    }

    /// Returns the currently `Active` or `Stopping` session bound to `subject`, if any.
    pub fn live_for_subject(&self, subject: SubjectId) -> Option<&AgentSession> {
        self.sessions
            .iter()
            .rev()
            .find(|s| s.subject == subject && s.state.is_live())
    }

    /// Returns `true` if `subject` currently has a session in the `Stopping` state.
    pub fn is_subject_stopping(&self, subject: SubjectId) -> bool {
        self.sessions
            .iter()
            .any(|s| s.subject == subject && s.state == AgentSessionState::Stopping)
    }

    /// Returns all active and historical sessions in creation order.
    pub fn all(&self) -> &[AgentSession] {
        &self.sessions
    }

    /// Associates an active mission ID with `session_id`.
    pub fn set_active_mission(
        &mut self,
        session_id: AgentSessionId,
        mission_id: Option<MissionId>,
    ) -> Result<(), SessionError> {
        let session = self
            .get_mut(session_id)
            .ok_or(SessionError::SessionNotFound)?;
        session.active_mission_id = mission_id;
        Ok(())
    }

    /// Registers an active run ID against an `Active` session so staged stop waits for it.
    pub fn register_run(
        &mut self,
        session_id: AgentSessionId,
        run_id: u64,
    ) -> Result<(), SessionError> {
        let session = self
            .get_mut(session_id)
            .ok_or(SessionError::SessionNotFound)?;
        if !session.state.is_active() {
            return Err(SessionError::SessionNotActive);
        }
        if run_id > 0 && !session.active_run_ids.contains(&run_id) {
            session.active_run_ids.push(run_id);
        }
        Ok(())
    }

    /// Removes a normally completed run ID from an `Active` session.
    pub fn finish_run(&mut self, session_id: AgentSessionId, run_id: u64) -> bool {
        let Some(session) = self.get_mut(session_id) else {
            return false;
        };
        if let Some(pos) = session.active_run_ids.iter().position(|&r| r == run_id) {
            session.active_run_ids.remove(pos);
            true
        } else {
            false
        }
    }

    /// Begins a staged stop for `session_id`, transitioning `Active -> Stopping` and
    /// capturing all currently active runs plus any `extra_pending_runs`.
    pub fn begin_stop(
        &mut self,
        session_id: AgentSessionId,
        extra_pending_runs: &[u64],
        tick: u64,
    ) -> Result<&mut AgentSession, SessionError> {
        let session = self
            .get_mut(session_id)
            .ok_or(SessionError::SessionNotFound)?;
        match session.state {
            AgentSessionState::Active => {
                let mut runs = session.active_run_ids.clone();
                for &run_id in extra_pending_runs {
                    if run_id > 0 && !runs.contains(&run_id) {
                        runs.push(run_id);
                    }
                }
                session.active_run_ids = runs.clone();
                session.stop = Some(StagedStop::begin(tick, runs));
                session.state = AgentSessionState::Stopping;
                Ok(session)
            }
            AgentSessionState::Stopping => {
                if let Some(stop) = session.stop.as_mut() {
                    for &run_id in extra_pending_runs {
                        stop.add_pending_run(run_id);
                        if run_id > 0 && !session.active_run_ids.contains(&run_id) {
                            session.active_run_ids.push(run_id);
                        }
                    }
                }
                Ok(session)
            }
            AgentSessionState::Stopped | AgentSessionState::Expired => Ok(session),
        }
    }

    /// Marks access revoked and missions suspended on a `Stopping` session, advancing to
    /// `Stopped` immediately if zero pending runs remain.
    pub fn record_stop_fenced(
        &mut self,
        session_id: AgentSessionId,
        tick: u64,
    ) -> Result<&AgentSession, SessionError> {
        let session = self
            .get_mut(session_id)
            .ok_or(SessionError::SessionNotFound)?;
        if let Some(stop) = session.stop.as_mut() {
            stop.mark_access_revoked(tick);
            stop.mark_missions_suspended(tick);
            if stop.is_stopped() {
                session.state = AgentSessionState::Stopped;
                session.active_mission_id = None;
            }
        }
        Ok(session)
    }

    /// Confirms termination of `run_id` for a `Stopping` session, transitioning to `Stopped`
    /// only once every stage has confirmed.
    pub fn confirm_run_stopped(
        &mut self,
        session_id: AgentSessionId,
        run_id: u64,
        tick: u64,
    ) -> Result<&AgentSession, SessionError> {
        let session = self
            .get_mut(session_id)
            .ok_or(SessionError::SessionNotFound)?;
        if session.state != AgentSessionState::Stopping {
            return Err(SessionError::SessionNotStopping);
        }
        let Some(stop) = session.stop.as_mut() else {
            return Err(SessionError::SessionNotStopping);
        };
        if !stop.confirm_run_stopped(run_id, tick) {
            return Err(SessionError::RunNotPending);
        }
        session.active_run_ids.retain(|&id| id != run_id);
        if stop.is_stopped() {
            session.state = AgentSessionState::Stopped;
            session.active_mission_id = None;
        }
        Ok(session)
    }

    /// Expires all `Active` sessions whose `expires_tick <= now_tick`, returning the
    /// expired `(AgentSessionId, SubjectId)` pairs for immediate grant/approval/mission cleanup.
    pub fn expire_due(&mut self, now_tick: u64) -> Vec<(AgentSessionId, SubjectId)> {
        let mut expired = Vec::new();
        for session in &mut self.sessions {
            if session.state == AgentSessionState::Active && now_tick >= session.expires_tick {
                session.state = AgentSessionState::Expired;
                session.active_mission_id = None;
                expired.push((session.id, session.subject));
            }
        }
        expired
    }

    /// Ends any live (`Active` or `Stopping`) session bound to `subject` upon disconnect,
    /// returning the affected [`AgentSessionId`] values so grants/approvals/missions are cleaned up.
    pub fn disconnect_subject(&mut self, subject: SubjectId, now_tick: u64) -> Vec<AgentSessionId> {
        let mut ended = Vec::new();
        for session in &mut self.sessions {
            if session.subject == subject && session.state.is_live() {
                let mut stop = session
                    .stop
                    .take()
                    .unwrap_or_else(|| StagedStop::begin(now_tick, Vec::new()));
                stop.pending_run_ids.clear();
                stop.mark_access_revoked(now_tick);
                stop.mark_missions_suspended(now_tick);
                session.stop = Some(stop);
                session.active_run_ids.clear();
                session.active_mission_id = None;
                session.state = AgentSessionState::Stopped;
                ended.push(session.id);
            }
        }
        ended
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn subj(pid: u64) -> SubjectId {
        SubjectId::new(1, pid)
    }

    #[test]
    fn mandatory_ttl_validation_rejects_indefinite_expired_and_overlong_deadlines() {
        assert_eq!(
            validate_agent_ttl(100, None),
            Err(SessionError::IndefiniteTtlForbidden)
        );
        assert_eq!(
            validate_agent_ttl(100, Some(100)),
            Err(SessionError::ExpiredTtl)
        );
        assert_eq!(
            validate_agent_ttl(100, Some(50)),
            Err(SessionError::ExpiredTtl)
        );
        assert_eq!(
            validate_agent_ttl(100, Some(100 + MAX_AGENT_TTL_TICKS + 1)),
            Err(SessionError::TtlExceedsMax)
        );
        assert_eq!(
            validate_agent_ttl(100, Some(100 + MAX_AGENT_TTL_TICKS)),
            Ok(100 + MAX_AGENT_TTL_TICKS)
        );
        // 8 hours in ms (28_800_000) equals 2_880_000 ticks at 100 Hz, NOT 28_800_000 ticks (80h)!
        assert_eq!(ms_to_ticks(0), 0);
        assert_eq!(ms_to_ticks(1), 1);
        assert_eq!(ms_to_ticks(10), 1);
        assert_eq!(ms_to_ticks(11), 2);
        assert_eq!(ms_to_ticks(28_800_000), 2_880_000);
        assert_eq!(MAX_AGENT_TTL_TICKS, 2_880_000);
        // Explicitly passing 80h worth of ticks (28_800_000) must be rejected as TtlExceedsMax.
        assert_eq!(
            validate_agent_ttl(100, Some(100 + 28_800_000)),
            Err(SessionError::TtlExceedsMax)
        );

        assert_eq!(
            validate_agent_grant_ttl(100, None, 5000),
            Err(SessionError::IndefiniteTtlForbidden)
        );
        assert_eq!(
            validate_agent_grant_ttl(100, Some(5001), 5000),
            Err(SessionError::TtlExceedsSession)
        );
        assert_eq!(validate_agent_grant_ttl(100, Some(5000), 5000), Ok(5000));
        assert_eq!(
            validate_agent_grant_ttl(5000, Some(5000), 5000),
            Err(SessionError::SessionNotActive)
        );
    }

    #[test]
    fn session_table_lifecycle_expiry_disconnect_and_reuse_after_stop() {
        let mut table = SessionTable::new();
        let s1 = table
            .open(NewSessionParams {
                kind: AgentKind::ExternalMcp,
                name: String::from("claude-code"),
                subject: subj(10),
                pairing: Some(PairingInfo {
                    client_name: String::from("Claude Desktop"),
                    code: String::from("PAIR-1234"),
                    paired_tick: 100,
                }),
                created_tick: 100,
                expires_tick: Some(1100),
                allowed_scopes: vec![String::from("/work/alpha"), String::from("service:mission")],
            })
            .unwrap()
            .id;
        assert_eq!(s1, 1);
        assert_eq!(table.active_for_subject(subj(10)).unwrap().id, 1);

        // Cannot open a second concurrent live session on the same subject.
        assert_eq!(
            table.open(NewSessionParams {
                kind: AgentKind::Custom,
                name: String::from("dup"),
                subject: subj(10),
                pairing: None,
                created_tick: 120,
                expires_tick: Some(500),
                allowed_scopes: Vec::new(),
            }),
            Err(SessionError::SubjectAlreadyHasSession)
        );

        // Expiry sweep transitions due session to Expired and removes it from active lookup.
        assert!(table.expire_due(1099).is_empty());
        let expired = table.expire_due(1100);
        assert_eq!(expired, vec![(1, subj(10))]);
        assert_eq!(table.get(1).unwrap().state, AgentSessionState::Expired);
        assert!(table.active_for_subject(subj(10)).is_none());

        // Same subject may now open a fresh session with a strictly newer monotonic ID.
        let s2 = table
            .open(NewSessionParams {
                kind: AgentKind::InternalAssistant,
                name: String::from("assistant"),
                subject: subj(10),
                pairing: None,
                created_tick: 1200,
                expires_tick: Some(5000),
                allowed_scopes: vec![String::from("/work/beta")],
            })
            .unwrap()
            .id;
        assert_eq!(s2, 2);

        // Disconnect permanently ends the live session.
        let ended = table.disconnect_subject(subj(10), 1300);
        assert_eq!(ended, vec![2]);
        assert_eq!(table.get(2).unwrap().state, AgentSessionState::Stopped);
        assert!(table.active_for_subject(subj(10)).is_none());
    }

    #[test]
    fn session_table_staged_stop_tracks_runs_and_rejects_vault_or_missions_scopes() {
        let mut table = SessionTable::new();
        assert_eq!(
            table.open(NewSessionParams {
                kind: AgentKind::Custom,
                name: String::from("bad-scope"),
                subject: subj(11),
                pairing: None,
                created_tick: 10,
                expires_tick: Some(500),
                allowed_scopes: vec![String::from("/vault")],
            }),
            Err(SessionError::InvalidScope)
        );
        assert_eq!(
            table.open(NewSessionParams {
                kind: AgentKind::Custom,
                name: String::from("bad-missions"),
                subject: subj(11),
                pairing: None,
                created_tick: 10,
                expires_tick: Some(500),
                allowed_scopes: vec![String::from("/missions/1")],
            }),
            Err(SessionError::InvalidScope)
        );

        let sid = table
            .open(NewSessionParams {
                kind: AgentKind::ExternalMcp,
                name: String::from("runner"),
                subject: subj(11),
                pairing: None,
                created_tick: 10,
                expires_tick: Some(500),
                allowed_scopes: vec![String::from("/work/a")],
            })
            .unwrap()
            .id;
        table.register_run(sid, 7).unwrap();
        table.begin_stop(sid, &[9], 50).unwrap();
        let stopping = table.record_stop_fenced(sid, 50).unwrap();
        assert_eq!(stopping.state, AgentSessionState::Stopping);
        assert!(table.is_subject_stopping(subj(11)));
        assert!(table.active_for_subject(subj(11)).is_none());
        // Expiry sweep must NOT clobber a Stopping session while runs are unconfirmed.
        assert!(table.expire_due(1000).is_empty());
        assert_eq!(table.get(sid).unwrap().state, AgentSessionState::Stopping);

        assert_eq!(
            table.confirm_run_stopped(sid, 7, 60).unwrap().state,
            AgentSessionState::Stopping
        );
        let stopped = table.confirm_run_stopped(sid, 9, 70).unwrap();
        assert_eq!(stopped.state, AgentSessionState::Stopped);
        assert_eq!(stopped.stop.as_ref().unwrap().confirmed_tick, Some(70));
    }

    #[test]
    fn format_duration_ms_renders_human_readable_durations() {
        assert_eq!(format_duration_ms(0), "0ms");
        assert_eq!(format_duration_ms(500), "500ms");
        assert_eq!(format_duration_ms(1_000), "1s");
        assert_eq!(format_duration_ms(30_000), "30s");
        assert_eq!(format_duration_ms(900_000), "15m");
        assert_eq!(format_duration_ms(5_400_000), "1h 30m");
        assert_eq!(format_duration_ms(28_800_000), "8h");
        assert_eq!(format_duration_ms(28_799_910), "8h");
    }
}
