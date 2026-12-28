// SPDX-License-Identifier: Apache-2.0
//! Permission-scoped, bounded `rai/v1` session summary builder (`#362`).
//!
//! Every summary is derived strictly from the caller's live `agent.grants` snapshot
//! evaluated at `snapshot.now_tick`, is strictly advisory (`advisory_only: true`), never
//! grants authority, never leaks credentials, unrelated paths, other sessions, or hidden
//! capability names, and enforces a hard serialized budget of [`MAX_RAI_SESSION_SUMMARY_BYTES`].

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionMask, ConfirmationPolicy, GrantRecord, JsonValue, ResourceScope, Value, json_to_value,
    serialize_json,
};

use crate::catalog::{
    CapabilityClause, MAX_WAIT_SECONDS, ToolGroup, ToolSpec, filter_tools_for_grants,
    is_grant_live, is_tool_permitted,
};
use crate::executor::{MAX_SEARCH_FILES, MAX_SEARCH_TOTAL_BYTES, SelfGrantsSnapshot};

/// Wire protocol version for compact RAI session summaries and progressive discovery.
pub const RAI_PROTOCOL_VERSION: &str = "rai/v1";
/// Hard upper bound (in serialized UTF-8 JSON bytes) for a single `rai/v1` session summary.
pub const MAX_RAI_SESSION_SUMMARY_BYTES: usize = 2048;

const FNV1A_128_OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
const FNV1A_128_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
const MAX_COMPACTED_SCOPE_BYTES: usize = 128;
const MAX_COMPACTED_STATE_BYTES: usize = 64;

/// High-level client session posture derived strictly from live broker grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RaiClientState {
    Unpaired,
    Paired,
    Expired,
    Restricted,
}

impl RaiClientState {
    /// Returns the stable lowercase wire identifier for this client state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unpaired => "unpaired",
            Self::Paired => "paired",
            Self::Expired => "expired",
            Self::Restricted => "restricted",
        }
    }
}

/// Non-secret caller/adapter context hashed into [`RaiSessionSummary::session_revision`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RaiSessionContext<'a> {
    pub adapter_version: &'a str,
    pub edition_profile: Option<&'a str>,
    pub active_mission_id: Option<u64>,
    pub active_mission_revision: Option<u64>,
    pub active_mission_state: Option<&'a str>,
    pub had_prior_grants: bool,
    pub progressive_mode: bool,
}

impl<'a> RaiSessionContext<'a> {
    /// Constructs a minimal session context for `adapter_version`.
    pub const fn new(adapter_version: &'a str) -> Self {
        Self {
            adapter_version,
            edition_profile: None,
            active_mission_id: None,
            active_mission_revision: None,
            active_mission_state: None,
            had_prior_grants: false,
            progressive_mode: false,
        }
    }
}

/// Compact representation of one authorized workspace scope with an opaque reference handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaiWorkspaceSummary {
    pub ref_id: String,
    pub scope: String,
    pub effects: Vec<&'static str>,
    pub confirmation_required: bool,
    pub expires_tick: Option<u64>,
}

/// Authorized action family entry (unauthorized families are never listed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaiActionFamilySummary {
    pub family: &'static str,
    pub count: usize,
    pub confirmation_required: bool,
}

/// Compact summary of the active mission bound to this session, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaiActiveMissionSummary {
    pub id: u64,
    pub revision: Option<u64>,
    pub state: Option<String>,
}

/// Static safety and polling ceilings advertised to agents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RaiLimits {
    pub max_wait_seconds: u64,
    pub max_search_files: usize,
    pub max_search_bytes: usize,
}

impl Default for RaiLimits {
    fn default() -> Self {
        Self {
            max_wait_seconds: MAX_WAIT_SECONDS,
            max_search_files: MAX_SEARCH_FILES,
            max_search_bytes: MAX_SEARCH_TOTAL_BYTES,
        }
    }
}

/// Bounded, advisory-only `rai/v1` session summary derived from live broker grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaiSessionSummary {
    pub rai_version: &'static str,
    pub state: RaiClientState,
    pub session_revision: String,
    pub progressive_mode: bool,
    pub progressive_discovery_supported: bool,
    pub advisory_only: bool,
    pub confirmation_required: bool,
    pub session_id: Option<u64>,
    pub now_tick: u64,
    pub earliest_grant_expiry_tick: Option<u64>,
    pub workspaces: Vec<RaiWorkspaceSummary>,
    pub active_mission: Option<RaiActiveMissionSummary>,
    pub action_families: Vec<RaiActionFamilySummary>,
    pub execution_backend: &'static str,
    pub network_policy: &'static str,
    pub limits: RaiLimits,
}

/// Returns `true` when any live grant satisfying an active requirement clause of `tool`
/// carries [`ConfirmationPolicy::Required`], ensuring confirmation gates are never hidden.
pub fn tool_confirmation_required(tool: &ToolSpec, grants: &[GrantRecord], now_tick: u64) -> bool {
    if !is_tool_permitted(tool, grants, now_tick) {
        return false;
    }
    for conjunction in tool.requirement.any_of {
        if !conjunction
            .iter()
            .all(|&c| clause_matches(c, grants, now_tick, false))
        {
            continue;
        }
        if conjunction.iter().any(|&c| {
            !matches!(c, CapabilityClause::Always) && clause_matches(c, grants, now_tick, true)
        }) {
            return true;
        }
    }
    false
}

fn clause_matches(
    clause: CapabilityClause,
    grants: &[GrantRecord],
    now_tick: u64,
    require_confirmed: bool,
) -> bool {
    match clause {
        CapabilityClause::Always => !require_confirmed,
        CapabilityClause::Workspace(req) => grants.iter().any(|g| {
            is_grant_live(g, now_tick)
                && (!require_confirmed || g.confirmation == ConfirmationPolicy::Required)
                && g.actions.contains(req)
                && matches!(g.scope, ResourceScope::Workspace(_) | ResourceScope::Global)
        }),
        CapabilityClause::Service { service, actions } => grants.iter().any(|g| {
            is_grant_live(g, now_tick)
                && (!require_confirmed || g.confirmation == ConfirmationPolicy::Required)
                && g.actions.contains(actions)
                && match &g.scope {
                    ResourceScope::Service(name) => name == service,
                    ResourceScope::Global => true,
                    ResourceScope::Workspace(_) | ResourceScope::Process(_) => false,
                }
        }),
    }
}

/// Builds a compact, strictly permission-scoped [`RaiSessionSummary`] from a live
/// [`SelfGrantsSnapshot`] and [`RaiSessionContext`].
pub fn build_rai_session_summary(
    snapshot: &SelfGrantsSnapshot,
    ctx: &RaiSessionContext<'_>,
) -> RaiSessionSummary {
    let now_tick = snapshot.now_tick;
    let live_grants: Vec<&GrantRecord> = snapshot
        .grants
        .iter()
        .filter(|g| is_grant_live(g, now_tick))
        .collect();

    let state = classify_client_state(snapshot, &live_grants, ctx.had_prior_grants);
    let session_revision = compute_session_revision(snapshot, &live_grants, ctx, state);
    let workspaces = build_workspaces(&live_grants);
    let earliest_grant_expiry_tick = live_grants.iter().filter_map(|g| g.expires_tick).min();
    let permitted = filter_tools_for_grants(&snapshot.grants, now_tick);
    let action_families = build_action_families(&permitted, &snapshot.grants, now_tick);

    let execution_backend = if live_grants.iter().any(|g| {
        g.actions.contains(ActionMask::EXEC)
            && matches!(&g.scope, ResourceScope::Service(s) if s == "run")
            || (g.actions.contains(ActionMask::EXEC) && matches!(g.scope, ResourceScope::Global))
    }) {
        "wasm"
    } else {
        "unavailable"
    };

    let network_policy = if live_grants.iter().any(|g| {
        !g.actions.is_empty() && matches!(&g.scope, ResourceScope::Service(s) if s == "net")
    }) {
        "authorized_scoped"
    } else {
        "unavailable"
    };

    let confirmation_required = workspaces.iter().any(|w| w.confirmation_required)
        || action_families.iter().any(|f| f.confirmation_required)
        || live_grants
            .iter()
            .any(|g| g.confirmation == ConfirmationPolicy::Required);

    let active_mission = ctx.active_mission_id.map(|id| RaiActiveMissionSummary {
        id,
        revision: ctx.active_mission_revision,
        state: ctx.active_mission_state.map(String::from),
    });

    RaiSessionSummary {
        rai_version: RAI_PROTOCOL_VERSION,
        state,
        session_revision,
        progressive_mode: ctx.progressive_mode,
        progressive_discovery_supported: true,
        advisory_only: true,
        confirmation_required,
        session_id: snapshot.session_id,
        now_tick,
        earliest_grant_expiry_tick,
        workspaces,
        active_mission,
        action_families,
        execution_backend,
        network_policy,
        limits: RaiLimits::default(),
    }
}

fn classify_client_state(
    snapshot: &SelfGrantsSnapshot,
    live_grants: &[&GrantRecord],
    had_prior_grants: bool,
) -> RaiClientState {
    if live_grants.is_empty() {
        if !snapshot.grants.is_empty() || had_prior_grants {
            return RaiClientState::Expired;
        }
        return if snapshot.has_session {
            RaiClientState::Restricted
        } else {
            RaiClientState::Unpaired
        };
    }

    let edit_bits = ActionMask::WRITE
        .union(ActionMask::CREATE)
        .union(ActionMask::DELETE)
        .union(ActionMask::SNAPSHOT);
    let ws_edit = live_grants.iter().any(|g| {
        g.confirmation == ConfirmationPolicy::None
            && matches!(g.scope, ResourceScope::Workspace(_) | ResourceScope::Global)
            && !g.actions.intersection(edit_bits).is_empty()
    });
    let ws_read = live_grants.iter().any(|g| {
        g.confirmation == ConfirmationPolicy::None
            && matches!(g.scope, ResourceScope::Workspace(_) | ResourceScope::Global)
            && g.actions.contains(ActionMask::READ)
    });
    let mission_mut = live_grants.iter().any(|g| {
        g.confirmation == ConfirmationPolicy::None
            && matches!(&g.scope, ResourceScope::Service(s) if s == "mission")
            && g.actions.contains(ActionMask::SNAPSHOT)
    });

    if ws_edit || (ws_read && mission_mut) {
        RaiClientState::Paired
    } else {
        RaiClientState::Restricted
    }
}

fn build_workspaces(live_grants: &[&GrantRecord]) -> Vec<RaiWorkspaceSummary> {
    let mut grouped: BTreeMap<String, (ActionMask, bool, Option<u64>)> = BTreeMap::new();
    for grant in live_grants {
        let scope = match &grant.scope {
            ResourceScope::Workspace(path) => path.clone(),
            ResourceScope::Global => String::from("*"),
            ResourceScope::Service(_) | ResourceScope::Process(_) => continue,
        };
        let entry = grouped
            .entry(scope)
            .or_insert((ActionMask::NONE, false, None));
        entry.0 |= grant.actions;
        if grant.confirmation == ConfirmationPolicy::Required {
            entry.1 = true;
        }
        if let Some(exp) = grant.expires_tick {
            entry.2 = Some(entry.2.map_or(exp, |prev| prev.min(exp)));
        }
    }

    grouped
        .into_iter()
        .enumerate()
        .map(|(idx, (scope, (actions, conf, exp)))| {
            let mut effects = Vec::new();
            for (mask, label) in [
                (ActionMask::READ, "read"),
                (ActionMask::WRITE, "write"),
                (ActionMask::SNAPSHOT, "snapshot"),
                (ActionMask::DELETE, "delete"),
            ] {
                if actions.contains(mask) {
                    effects.push(label);
                }
            }
            RaiWorkspaceSummary {
                ref_id: format!("ws_{idx}"),
                scope,
                effects,
                confirmation_required: conf,
                expires_tick: exp,
            }
        })
        .collect()
}

fn build_action_families(
    permitted_tools: &[&ToolSpec],
    grants: &[GrantRecord],
    now_tick: u64,
) -> Vec<RaiActionFamilySummary> {
    const ORDER: [ToolGroup; 5] = [
        ToolGroup::Session,
        ToolGroup::Permissions,
        ToolGroup::Files,
        ToolGroup::Mission,
        ToolGroup::Runs,
    ];
    let mut families = Vec::new();
    for group in ORDER {
        let mut count = 0usize;
        let mut conf = false;
        for tool in permitted_tools {
            if tool.group == group {
                count += 1;
                if tool_confirmation_required(tool, grants, now_tick) {
                    conf = true;
                }
            }
        }
        if count > 0 {
            families.push(RaiActionFamilySummary {
                family: group.as_str(),
                count,
                confirmation_required: conf,
            });
        }
    }
    families
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct CanonicalGrantKey {
    id: u64,
    scope_tag: u8,
    scope_label: String,
    actions: u32,
    confirmation: u8,
    expires_tick: Option<u64>,
    generation: u64,
}

fn compute_session_revision(
    snapshot: &SelfGrantsSnapshot,
    live_grants: &[&GrantRecord],
    ctx: &RaiSessionContext<'_>,
    state: RaiClientState,
) -> String {
    let mut h = Fnv1a128(FNV1A_128_OFFSET);
    h.str(RAI_PROTOCOL_VERSION);
    h.str(ctx.adapter_version);
    h.opt_str(ctx.edition_profile);
    h.opt_u64(ctx.active_mission_id);
    h.opt_u64(ctx.active_mission_revision);
    h.opt_str(ctx.active_mission_state);
    h.byte(u8::from(snapshot.has_session));
    h.opt_u64(snapshot.session_id);
    h.str(state.as_str());
    h.byte(u8::from(ctx.progressive_mode));

    let mut keys: Vec<CanonicalGrantKey> = live_grants
        .iter()
        .map(|g| {
            let (scope_tag, scope_label) = match &g.scope {
                ResourceScope::Workspace(p) => (1, p.clone()),
                ResourceScope::Service(s) => (2, s.clone()),
                ResourceScope::Process(pid) => (3, format!("{pid}")),
                ResourceScope::Global => (4, String::from("*")),
            };
            CanonicalGrantKey {
                id: g.id.raw(),
                scope_tag,
                scope_label,
                actions: g.actions.bits(),
                confirmation: g.confirmation.code(),
                expires_tick: g.expires_tick,
                generation: g.generation,
            }
        })
        .collect();
    keys.sort();

    h.u64(keys.len() as u64);
    for k in keys {
        h.u64(k.id);
        h.byte(k.scope_tag);
        h.str(&k.scope_label);
        h.u64(u64::from(k.actions));
        h.byte(k.confirmation);
        h.opt_u64(k.expires_tick);
        h.u64(k.generation);
    }
    format!("{:032x}", h.0)
}

struct Fnv1a128(u128);

impl Fnv1a128 {
    fn byte(&mut self, b: u8) {
        self.0 ^= u128::from(b);
        self.0 = self.0.wrapping_mul(FNV1A_128_PRIME);
    }

    fn bytes(&mut self, bs: &[u8]) {
        for &b in bs {
            self.byte(b);
        }
    }

    fn u64(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }

    fn str(&mut self, s: &str) {
        self.u64(s.len() as u64);
        self.bytes(s.as_bytes());
        self.byte(0xff);
    }

    fn opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(v) => {
                self.byte(1);
                self.str(v);
            }
            None => self.byte(0),
        }
    }

    fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(n) => {
                self.byte(1);
                self.u64(n);
            }
            None => self.byte(0),
        }
    }
}

impl RaiSessionSummary {
    /// Serializes this summary into a compact [`JsonValue`] guaranteed to fit within
    /// [`MAX_RAI_SESSION_SUMMARY_BYTES`] without ever dropping `confirmation_required`,
    /// `earliest_grant_expiry_tick`, `session_revision`, or `advisory_only`.
    pub fn to_json(&self) -> JsonValue {
        let full = self.render_json(self.workspaces.len(), None, None);
        if serialize_json(&full).len() <= MAX_RAI_SESSION_SUMMARY_BYTES {
            return full;
        }
        let mut kept = self.workspaces.len();
        loop {
            let cand = self.render_json(
                kept,
                Some(MAX_COMPACTED_SCOPE_BYTES),
                Some(MAX_COMPACTED_STATE_BYTES),
            );
            if serialize_json(&cand).len() <= MAX_RAI_SESSION_SUMMARY_BYTES {
                return cand;
            }
            if kept == 0 {
                return self.render_json(0, Some(32), Some(32));
            }
            kept -= 1;
        }
    }

    /// Serializes this bounded summary directly into an `RBus` [`Value::Map`].
    pub fn to_rbus_value(&self) -> Value {
        json_to_value(&self.to_json()).unwrap_or(Value::Null)
    }

    fn render_json(
        &self,
        max_ws: usize,
        scope_cap: Option<usize>,
        mission_state_cap: Option<usize>,
    ) -> JsonValue {
        let truncated = max_ws < self.workspaces.len();
        let ws_json: Vec<JsonValue> = self
            .workspaces
            .iter()
            .take(max_ws)
            .map(|w| {
                let scope_s = scope_cap.map_or_else(
                    || w.scope.clone(),
                    |c| truncate_utf8_with_ellipsis(&w.scope, c),
                );
                let effs = w
                    .effects
                    .iter()
                    .map(|e| JsonValue::Str(String::from(*e)))
                    .collect();
                JsonValue::Object(vec![
                    jstr("ref", &w.ref_id),
                    jstr("scope", &scope_s),
                    (String::from("effects"), JsonValue::Array(effs)),
                    jbool("confirmation_required", w.confirmation_required),
                    jopt_u64("expires_tick", w.expires_tick),
                ])
            })
            .collect();

        let fam_json: Vec<JsonValue> = self
            .action_families
            .iter()
            .map(|f| {
                JsonValue::Object(vec![
                    jstr("family", f.family),
                    jint("count", f.count as i64),
                    jbool("confirmation_required", f.confirmation_required),
                ])
            })
            .collect();

        let mission_json = match &self.active_mission {
            Some(m) => {
                let st = match (&m.state, mission_state_cap) {
                    (Some(s), Some(c)) => JsonValue::Str(truncate_utf8_with_ellipsis(s, c)),
                    (Some(s), None) => JsonValue::Str(s.clone()),
                    (None, _) => JsonValue::Null,
                };
                JsonValue::Object(vec![
                    ju64("id", m.id),
                    jopt_u64("revision", m.revision),
                    (String::from("state"), st),
                ])
            }
            None => JsonValue::Null,
        };

        let limits_json = JsonValue::Object(vec![
            ju64("max_wait_seconds", self.limits.max_wait_seconds),
            jint("max_search_files", self.limits.max_search_files as i64),
            jint("max_search_bytes", self.limits.max_search_bytes as i64),
        ]);

        let mut fields = vec![
            jstr("rai_version", self.rai_version),
            jstr("state", self.state.as_str()),
            jstr("session_revision", &self.session_revision),
            jbool("progressive_mode", self.progressive_mode),
            jbool(
                "progressive_discovery_supported",
                self.progressive_discovery_supported,
            ),
            jbool("advisory_only", self.advisory_only),
            jbool("confirmation_required", self.confirmation_required),
            jopt_u64("session_id", self.session_id),
            ju64("now_tick", self.now_tick),
            jopt_u64(
                "earliest_grant_expiry_tick",
                self.earliest_grant_expiry_tick,
            ),
            (String::from("workspaces"), JsonValue::Array(ws_json)),
            (String::from("active_mission"), mission_json),
            (String::from("action_families"), JsonValue::Array(fam_json)),
            jstr("execution_backend", self.execution_backend),
            jstr("network_policy", self.network_policy),
            (String::from("limits"), limits_json),
        ];
        if truncated {
            fields.push(jbool("workspaces_truncated", true));
            fields.push(jint("workspaces_total", self.workspaces.len() as i64));
        }
        JsonValue::Object(fields)
    }
}

fn jstr(k: &str, v: &str) -> (String, JsonValue) {
    (String::from(k), JsonValue::Str(String::from(v)))
}

fn jbool(k: &str, v: bool) -> (String, JsonValue) {
    (String::from(k), JsonValue::Bool(v))
}

fn jint(k: &str, v: i64) -> (String, JsonValue) {
    (String::from(k), JsonValue::Int(v))
}

fn ju64(k: &str, n: u64) -> (String, JsonValue) {
    (
        String::from(k),
        JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX)),
    )
}

fn jopt_u64(k: &str, n: Option<u64>) -> (String, JsonValue) {
    (
        String::from(k),
        n.map_or(JsonValue::Null, |v| {
            JsonValue::Int(i64::try_from(v).unwrap_or(i64::MAX))
        }),
    )
}

fn truncate_utf8_with_ellipsis(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return String::from(raw);
    }
    let keep = max_bytes.saturating_sub(3);
    let mut end = 0usize;
    for (idx, ch) in raw.char_indices() {
        if idx + ch.len_utf8() > keep {
            break;
        }
        end = idx + ch.len_utf8();
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&raw[..end]);
    out.push_str("...");
    out
}
