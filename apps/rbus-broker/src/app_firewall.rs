// SPDX-License-Identifier: Apache-2.0
//! Per-application network egress firewall profiles enforced by `rbus-broker`
//! ahead of `net-srv`'s global `EgressPolicy` (`ADR-0002` defense-in-depth).
//!
//! Each unprivileged Ring-3 application PID may have either an explicit per-PID
//! policy override or a bound role (e.g. `"browser"`, `"store"`, `"mcp"`).
//! Unprofiled PIDs fall through to `net-srv`'s global default-deny allowlist so
//! legacy scoped callers keep full compatibility, while profiled apps such as
//! `"mcp"` (`deny` by default) or an explicitly restricted PID are blocked with
//! `"app_egress_denied"` even while `"browser"` (`allow_web`) is permitted.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

const MAX_PID_ENTRIES: usize = 64;
const MAX_ROLE_ENTRIES: usize = 32;
const MAX_SCOPED_EGRESS_TARGETS: usize = 64;
const MAX_RULES_PER_SCOPED_TARGET: usize = 16;

/// Explicit exact-host egress allow rule attached to an agent session or mission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedEgressRule {
    pub host: String,
    pub port: u16,
    pub allowed_count: u64,
}

impl ScopedEgressRule {
    pub fn new(host: String, port: u16) -> Self {
        Self {
            host,
            port,
            allowed_count: 0,
        }
    }

    /// Evaluates strict exact-host (and exact-port when `self.port != 0`) match.
    /// For `proto == "dns"`, only DNS lookups for the explicitly allowed host are permitted.
    pub fn permits(&self, proto: &str, host: &str, port: u16) -> bool {
        let req_host = strip_host_brackets(host);
        if !req_host.eq_ignore_ascii_case(&self.host) {
            return false;
        }
        if proto == "dns" {
            return true;
        }
        self.port == 0 || self.port == port
    }
}

pub(crate) fn strip_host_brackets(host: &str) -> &str {
    let trimmed = host.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
}

/// Validates a non-wildcard explicit destination host for scoped agent/mission egress rules.
pub fn is_valid_exact_egress_host(host: &str) -> bool {
    let bare = strip_host_brackets(host);
    !bare.is_empty()
        && bare.len() <= 255
        && bare != "*"
        && !bare.contains('*')
        && !bare.contains('/')
        && !bare.contains('\\')
        && bare
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

/// Egress mode attached to an application role or individual PID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppEgressMode {
    /// Block all outbound network operations (`dns`, `https`, `wss`, `ping6`).
    Deny,
    /// Permit standard web operations (`dns`, `https`, `wss`, `ping6`), still
    /// bounded by `net-srv`'s global `EgressPolicy`.
    AllowWeb,
    /// Permit DNS lookups plus HTTPS/WSS exclusively to a specific `(host, port)`
    /// (`port == 0` permits any port on `host`; `host == "*"` permits any host).
    AllowHost { host: String, port: u16 },
}

impl AppEgressMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::AllowWeb => "allow_web",
            Self::AllowHost { .. } => "allow_host",
        }
    }

    pub fn host(&self) -> &str {
        match self {
            Self::AllowHost { host, .. } => host.as_str(),
            _ => "",
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::AllowHost { port, .. } => *port,
            _ => 0,
        }
    }

    /// Evaluates whether a network request `(proto, host, port)` is permitted.
    pub fn permits(&self, proto: &str, host: &str, port: u16) -> bool {
        match self {
            Self::Deny => false,
            Self::AllowWeb => true,
            Self::AllowHost {
                host: allowed_host,
                port: allowed_port,
            } => {
                if proto == "dns" {
                    return true;
                }
                let host_ok = allowed_host == "*" || host.eq_ignore_ascii_case(allowed_host);
                let port_ok = *allowed_port == 0 || *allowed_port == port;
                host_ok && port_ok
            }
        }
    }
}

/// Stored profile record with live allowed/blocked forensic counters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppEgressProfile {
    pub mode: AppEgressMode,
    pub allowed_count: u64,
    pub blocked_count: u64,
}

impl AppEgressProfile {
    pub const fn new(mode: AppEgressMode) -> Self {
        Self {
            mode,
            allowed_count: 0,
            blocked_count: 0,
        }
    }
}

/// Snapshot row exported by `net.list_app_policies`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppPolicySnapshot {
    pub target: String,
    pub kind: &'static str,
    pub role: String,
    pub policy: &'static str,
    pub host: String,
    pub port: u16,
    pub allowed: u64,
    pub blocked: u64,
}

/// Per-application egress policy registry owned by `BrokerEngine`.
#[derive(Clone, Debug)]
pub struct AppFirewall {
    role_profiles: BTreeMap<String, AppEgressProfile>,
    pid_roles: BTreeMap<u64, String>,
    pid_profiles: BTreeMap<u64, AppEgressProfile>,
    session_rules: BTreeMap<u64, Vec<ScopedEgressRule>>,
    mission_rules: BTreeMap<u64, Vec<ScopedEgressRule>>,
    total_allowed: u64,
    total_blocked: u64,
}

impl Default for AppFirewall {
    fn default() -> Self {
        Self::new()
    }
}

impl AppFirewall {
    /// Creates a new registry pre-seeded with least-privilege desktop defaults:
    /// `browser` and `store` default to `allow_web`, while `mcp` defaults to `deny`.
    pub fn new() -> Self {
        let mut role_profiles = BTreeMap::new();
        role_profiles.insert(
            String::from("browser"),
            AppEgressProfile::new(AppEgressMode::AllowWeb),
        );
        role_profiles.insert(
            String::from("store"),
            AppEgressProfile::new(AppEgressMode::AllowWeb),
        );
        role_profiles.insert(
            String::from("mcp"),
            AppEgressProfile::new(AppEgressMode::Deny),
        );
        Self {
            role_profiles,
            pid_roles: BTreeMap::new(),
            pid_profiles: BTreeMap::new(),
            session_rules: BTreeMap::new(),
            mission_rules: BTreeMap::new(),
            total_allowed: 0,
            total_blocked: 0,
        }
    }

    pub fn is_valid_role(role: &str) -> bool {
        !role.is_empty()
            && role.len() <= 32
            && role
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    }

    /// Binds a live PID to a named role (e.g. `"browser"`, `"store"`, `"mcp"`).
    pub fn bind_pid_role(&mut self, pid: u64, role: &str) -> Result<(), &'static str> {
        if pid == 0 || !Self::is_valid_role(role) {
            return Err("invalid_app_target");
        }
        if self.pid_roles.len() >= MAX_PID_ENTRIES
            && !self.pid_roles.contains_key(&pid)
            && let Some(&oldest) = self.pid_roles.keys().next()
        {
            self.pid_roles.remove(&oldest);
        }
        self.pid_roles.insert(pid, String::from(role));
        Ok(())
    }

    /// Sets or updates a named role's egress policy.
    pub fn set_role_policy(&mut self, role: &str, mode: AppEgressMode) -> Result<(), &'static str> {
        if !Self::is_valid_role(role) {
            return Err("invalid_app_target");
        }
        if self.role_profiles.len() >= MAX_ROLE_ENTRIES && !self.role_profiles.contains_key(role) {
            return Err("app_policy_table_full");
        }
        if let Some(existing) = self.role_profiles.get_mut(role) {
            existing.mode = mode;
        } else {
            self.role_profiles
                .insert(String::from(role), AppEgressProfile::new(mode));
        }
        Ok(())
    }

    /// Sets or updates an explicit per-PID egress policy override.
    pub fn set_pid_policy(&mut self, pid: u64, mode: AppEgressMode) -> Result<(), &'static str> {
        if pid == 0 {
            return Err("invalid_app_target");
        }
        if self.pid_profiles.len() >= MAX_PID_ENTRIES
            && !self.pid_profiles.contains_key(&pid)
            && let Some(&oldest) = self.pid_profiles.keys().next()
        {
            self.pid_profiles.remove(&oldest);
        }
        if let Some(existing) = self.pid_profiles.get_mut(&pid) {
            existing.mode = mode;
        } else {
            self.pid_profiles.insert(pid, AppEgressProfile::new(mode));
        }
        Ok(())
    }

    /// Returns the explicit per-PID egress mode override currently bound to `pid`, if any.
    pub fn pid_policy(&self, pid: u64) -> Option<AppEgressMode> {
        self.pid_profiles.get(&pid).map(|p| p.mode.clone())
    }

    /// Restores (or removes, when `prev` is `None`) a per-PID egress mode override without
    /// disturbing any role binding on `pid`.
    pub fn restore_pid_policy(&mut self, pid: u64, prev: Option<AppEgressMode>) {
        match prev {
            Some(mode) => {
                let _ = self.set_pid_policy(pid, mode);
            }
            None => {
                self.pid_profiles.remove(&pid);
            }
        }
    }

    /// Removes a per-PID override and role binding, or removes a non-builtin role.
    pub fn clear_target(&mut self, target: &str) -> Result<(), &'static str> {
        if let Ok(pid) = target.parse::<u64>() {
            if pid == 0 {
                return Err("invalid_app_target");
            }
            self.pid_profiles.remove(&pid);
            self.pid_roles.remove(&pid);
            return Ok(());
        }
        if !Self::is_valid_role(target) {
            return Err("invalid_app_target");
        }
        self.role_profiles.remove(target);
        Ok(())
    }

    /// Adds an explicit exact-host/port egress allow rule to an active agent session.
    pub fn allow_session_egress(
        &mut self,
        session_id: u64,
        host: &str,
        port: u16,
    ) -> Result<(), &'static str> {
        Self::add_scoped_rule(&mut self.session_rules, session_id, host, port)
    }

    /// Removes all explicit egress rules bound to `session_id`.
    pub fn clear_session_egress(&mut self, session_id: u64) {
        self.session_rules.remove(&session_id);
    }

    /// Returns explicit egress rules bound to `session_id`.
    pub fn session_egress_rules(&self, session_id: u64) -> &[ScopedEgressRule] {
        self.session_rules
            .get(&session_id)
            .map_or(&[], Vec::as_slice)
    }

    /// Adds an explicit exact-host/port egress allow rule to a mission.
    pub fn allow_mission_egress(
        &mut self,
        mission_id: u64,
        host: &str,
        port: u16,
    ) -> Result<(), &'static str> {
        Self::add_scoped_rule(&mut self.mission_rules, mission_id, host, port)
    }

    /// Removes all explicit egress rules bound to `mission_id`.
    pub fn clear_mission_egress(&mut self, mission_id: u64) {
        self.mission_rules.remove(&mission_id);
    }

    fn add_scoped_rule(
        table: &mut BTreeMap<u64, Vec<ScopedEgressRule>>,
        id: u64,
        host: &str,
        port: u16,
    ) -> Result<(), &'static str> {
        if id == 0 {
            return Err("invalid_app_target");
        }
        if !is_valid_exact_egress_host(host) {
            return Err("invalid_egress_host");
        }
        if table.len() >= MAX_SCOPED_EGRESS_TARGETS && !table.contains_key(&id) {
            return Err("app_policy_table_full");
        }
        let canonical = strip_host_brackets(host).to_ascii_lowercase();
        let rules = table.entry(id).or_default();
        if rules.iter().any(|r| r.host == canonical && r.port == port) {
            return Ok(());
        }
        if rules.len() >= MAX_RULES_PER_SCOPED_TARGET {
            return Err("app_policy_table_full");
        }
        rules.push(ScopedEgressRule::new(canonical, port));
        Ok(())
    }

    /// Evaluates egress policy for an unprivileged caller `pid`, enforcing strict
    /// **default-deny egress** whenever the caller belongs to an active `AgentSession`.
    ///
    /// - Non-agent desktop callers (`agent_session_id == None`) preserve existing
    ///   per-PID / per-role / global-fallback behavior.
    /// - Agent session callers (`agent_session_id == Some(sid)`) are DENIED unless an
    ///   explicit exact-host rule on `sid`, one of `active_mission_ids`, or a non-wildcard
    ///   per-PID `AllowHost` override explicitly permits `(proto, host, port)`.
    pub fn check_egress_for_caller(
        &mut self,
        pid: u64,
        agent_session_id: Option<u64>,
        active_mission_ids: &[u64],
        proto: &str,
        host: &str,
        port: u16,
    ) -> Result<(), &'static str> {
        let Some(sid) = agent_session_id else {
            return self.check_egress(pid, proto, host, port);
        };

        if let Some(rules) = self.session_rules.get_mut(&sid)
            && let Some(rule) = rules.iter_mut().find(|r| r.permits(proto, host, port))
        {
            rule.allowed_count = rule.allowed_count.saturating_add(1);
            self.total_allowed = self.total_allowed.saturating_add(1);
            return Ok(());
        }

        for &mid in active_mission_ids {
            if let Some(rules) = self.mission_rules.get_mut(&mid)
                && let Some(rule) = rules.iter_mut().find(|r| r.permits(proto, host, port))
            {
                rule.allowed_count = rule.allowed_count.saturating_add(1);
                self.total_allowed = self.total_allowed.saturating_add(1);
                return Ok(());
            }
        }

        if let Some(profile) = self.pid_profiles.get_mut(&pid)
            && let AppEgressMode::AllowHost {
                host: allowed_host,
                port: allowed_port,
            } = &profile.mode
            && allowed_host != "*"
            && is_valid_exact_egress_host(allowed_host)
        {
            let req_host = strip_host_brackets(host);
            let allowed_bare = strip_host_brackets(allowed_host);
            let host_ok = req_host.eq_ignore_ascii_case(allowed_bare);
            let port_ok = proto == "dns" || *allowed_port == 0 || *allowed_port == port;
            if host_ok && port_ok {
                profile.allowed_count = profile.allowed_count.saturating_add(1);
                self.total_allowed = self.total_allowed.saturating_add(1);
                return Ok(());
            }
            profile.blocked_count = profile.blocked_count.saturating_add(1);
            self.total_blocked = self.total_blocked.saturating_add(1);
            return Err("agent_egress_denied");
        }

        if let Some(profile) = self.pid_profiles.get_mut(&pid) {
            profile.blocked_count = profile.blocked_count.saturating_add(1);
        }
        self.total_blocked = self.total_blocked.saturating_add(1);
        Err("agent_egress_denied")
    }

    /// Evaluates egress policy for an unprivileged caller `pid`.
    ///
    /// Returns `Ok(())` when either allowed by the active profile or no profile
    /// is attached to `pid` (falling through to `net-srv`'s global allowlist).
    /// Returns `Err("app_egress_denied")` when the app's profile rejects the call.
    pub fn check_egress(
        &mut self,
        pid: u64,
        proto: &str,
        host: &str,
        port: u16,
    ) -> Result<(), &'static str> {
        if let Some(profile) = self.pid_profiles.get_mut(&pid) {
            if profile.mode.permits(proto, host, port) {
                profile.allowed_count = profile.allowed_count.saturating_add(1);
                self.total_allowed = self.total_allowed.saturating_add(1);
                return Ok(());
            }
            profile.blocked_count = profile.blocked_count.saturating_add(1);
            self.total_blocked = self.total_blocked.saturating_add(1);
            return Err("app_egress_denied");
        }

        if let Some(role) = self.pid_roles.get(&pid).cloned()
            && let Some(profile) = self.role_profiles.get_mut(&role)
        {
            if profile.mode.permits(proto, host, port) {
                profile.allowed_count = profile.allowed_count.saturating_add(1);
                self.total_allowed = self.total_allowed.saturating_add(1);
                return Ok(());
            }
            profile.blocked_count = profile.blocked_count.saturating_add(1);
            self.total_blocked = self.total_blocked.saturating_add(1);
            return Err("app_egress_denied");
        }

        Ok(())
    }

    pub fn total_allowed(&self) -> u64 {
        self.total_allowed
    }

    pub fn total_blocked(&self) -> u64 {
        self.total_blocked
    }

    /// Exports all registered role and per-PID policies for CLI and Agent Guard UI.
    pub fn snapshot(&self) -> Vec<AppPolicySnapshot> {
        let mut out = Vec::new();
        for (role, prof) in &self.role_profiles {
            out.push(AppPolicySnapshot {
                target: role.clone(),
                kind: "role",
                role: role.clone(),
                policy: prof.mode.as_str(),
                host: String::from(prof.mode.host()),
                port: prof.mode.port(),
                allowed: prof.allowed_count,
                blocked: prof.blocked_count,
            });
        }
        for (&pid, prof) in &self.pid_profiles {
            let bound_role = self.pid_roles.get(&pid).cloned().unwrap_or_default();
            out.push(AppPolicySnapshot {
                target: format!("{pid}"),
                kind: "pid",
                role: bound_role,
                policy: prof.mode.as_str(),
                host: String::from(prof.mode.host()),
                port: prof.mode.port(),
                allowed: prof.allowed_count,
                blocked: prof.blocked_count,
            });
        }
        for (&sid, rules) in &self.session_rules {
            for rule in rules {
                out.push(AppPolicySnapshot {
                    target: format!("session:{sid}"),
                    kind: "session",
                    role: String::new(),
                    policy: "allow_host",
                    host: rule.host.clone(),
                    port: rule.port,
                    allowed: rule.allowed_count,
                    blocked: 0,
                });
            }
        }
        for (&mid, rules) in &self.mission_rules {
            for rule in rules {
                out.push(AppPolicySnapshot {
                    target: format!("mission:{mid}"),
                    kind: "mission",
                    role: String::new(),
                    policy: "allow_host",
                    host: rule.host.clone(),
                    port: rule.port,
                    allowed: rule.allowed_count,
                    blocked: 0,
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_allowed_while_mcp_and_denied_pid_blocked_with_counters() {
        let mut fw = AppFirewall::new();
        fw.bind_pid_role(12, "browser").unwrap();
        fw.bind_pid_role(14, "mcp").unwrap();
        fw.set_pid_policy(19, AppEgressMode::Deny).unwrap();

        assert_eq!(fw.check_egress(12, "https", "example.test", 443), Ok(()));
        assert_eq!(
            fw.check_egress(14, "https", "example.test", 443),
            Err("app_egress_denied")
        );
        assert_eq!(
            fw.check_egress(19, "https", "example.test", 443),
            Err("app_egress_denied")
        );
        // Unprofiled PID falls through to net-srv global EgressPolicy.
        assert_eq!(fw.check_egress(99, "https", "example.test", 443), Ok(()));

        assert_eq!(fw.total_allowed(), 1);
        assert_eq!(fw.total_blocked(), 2);
        let snap = fw.snapshot();
        assert!(
            snap.iter()
                .any(|s| s.target == "browser" && s.policy == "allow_web" && s.allowed == 1)
        );
        assert!(
            snap.iter()
                .any(|s| s.target == "mcp" && s.policy == "deny" && s.blocked == 1)
        );
        assert!(
            snap.iter()
                .any(|s| s.target == "19" && s.kind == "pid" && s.blocked == 1)
        );
    }

    #[test]
    fn allow_host_enforces_exact_host_and_port_while_permitting_dns() {
        let mut fw = AppFirewall::new();
        fw.set_pid_policy(
            21,
            AppEgressMode::AllowHost {
                host: String::from("api.rustic.test"),
                port: 8443,
            },
        )
        .unwrap();

        assert_eq!(fw.check_egress(21, "dns", "api.rustic.test", 53), Ok(()));
        assert_eq!(
            fw.check_egress(21, "https", "API.RUSTIC.TEST", 8443),
            Ok(())
        );
        assert_eq!(
            fw.check_egress(21, "https", "api.rustic.test", 443),
            Err("app_egress_denied")
        );
        assert_eq!(
            fw.check_egress(21, "https", "evil.test", 8443),
            Err("app_egress_denied")
        );
        assert_eq!(fw.total_allowed(), 2);
        assert_eq!(fw.total_blocked(), 2);
    }
}
