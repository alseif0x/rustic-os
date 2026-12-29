// SPDX-License-Identifier: Apache-2.0
//! Live `service:agent` RBus handlers (`#250`, `#367` / WP6): `router_select`, `connector_call`,
//! `skill_run`, and `guest_action`. Strictly RAM-only (`ADR-0005`), Clean Edition safe.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_agent::guest_adapter::{
    GUEST_ADAPTER_SCHEMA as G_VER, GuestActionKind, GuestActionRequest, GuestDocHandle,
    HostAuthContext, LinuxGuestAdapter, build_default_capability_matrix,
    compare_native_vs_guest_open_read, recorded_app_domain_inventory,
};
use rustic_agent::mcp_ecosystem::{
    CallerAttribution, CallerBoundary, CollisionPolicy, GateDirection,
    MCP_ECOSYSTEM_SCHEMA as M_VER, McpCallRequest, McpConnectorManager, McpEcosystemError,
    PrivacyClassificationStatus, PrivacyReleaseGate, ReleaseDestination, ReleasePayload,
    SkillCatalog, SkillExecutorKind, SkillRegistry,
};
use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, ResourceScope, Value,
};

use crate::contract_schema::{kv, parse_bool_arg, parse_u64_arg, sv};
use crate::edition::load_edition_status;
use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, optional_str_arg,
};

const SKILL_ID: &str = "pilot-doc-check";
const GUEST_DOC: &str = "/work/guest/spec.md";

macro_rules! ok_eco {
    ($res:expr, $ver:expr; $($k:expr => $v:expr);* $(;)?) => {
        Ok((None, Value::Map(vec![kv("schema_version", sv($ver)), $(kv($k, $v)),*]), $res))
    };
}
macro_rules! fail_map {
    ($err:expr, $det:expr; $($k:expr => $v:expr);* $(;)?) => {
        Err(ExecFailure { error: $err, detail: $det, new_version: None, payload: Value::Map(vec![$(kv($k, $v)),*]) })
    };
}

fn vu(n: u64) -> Value {
    Value::U64(n)
}
fn vb(v: bool) -> Value {
    Value::Bool(v)
}
fn fail(e: RBusError, d: &'static str) -> ExecFailure {
    ExecFailure::with_detail(e, d)
}
fn adm(c: CallerContext) -> Result<(), ExecFailure> {
    if c.is_admin {
        Ok(())
    } else {
        Err(fail(RBusError::Denied, "admin_required"))
    }
}
fn arg<'a>(req: &'a CallRequest, k: &str, d: &'a str) -> Result<&'a str, ExecFailure> {
    Ok(optional_str_arg(req, k)?.unwrap_or(d))
}
fn uarg(req: &CallRequest, k: &str, d: u64) -> Result<u64, ExecFailure> {
    Ok(parse_u64_arg(req, k)?.unwrap_or(d))
}

/// Strictly RAM-only broker runtime state for `#250` MCP ecosystem & `#367` Linux guest adapter.
#[derive(Clone, Debug)]
pub(crate) struct EcosystemRuntimeState {
    pub(crate) connectors: McpConnectorManager,
    pub(crate) privacy_gate: PrivacyReleaseGate,
    pub(crate) skills: SkillRegistry,
    pub(crate) guest: LinuxGuestAdapter,
}

impl EcosystemRuntimeState {
    pub fn new() -> Self {
        Self {
            connectors: McpConnectorManager::with_pilot_fixtures(),
            privacy_gate: PrivacyReleaseGate::new(),
            skills: SkillRegistry::with_pilot_fixture(),
            guest: LinuxGuestAdapter::with_pilot_document(GUEST_DOC),
        }
    }

    pub fn reset_on_lock(&mut self) {
        self.connectors.revoke_all_grants();
        let _ = self.guest.restart_guest();
    }

    pub fn cancel_all_active(&mut self, _reason: &str) {
        self.reset_on_lock();
    }
}

/// Returns the 4 live `service:agent` action descriptors for `#250` & `#367`.
pub(crate) fn ecosystem_actions() -> Vec<ActionDesc> {
    let specs = [
        (
            "router_select",
            "Route & privacy gate",
            ActionMask::READ,
            "destination:s,provider:s,peer_id:s,peer_fingerprint:s,approve_lan_peer:b,source_path:s,payload:s,approved_digest:s",
        ),
        (
            "connector_call",
            "Outbound MCP connectors",
            ActionMask::WRITE,
            "op:s,caller_boundary:s,server_id:s,account_id:s,tool:s,scope:s,timeout_ms:u,elapsed_ms:u,ttl_ticks:u,call_id:u",
        ),
        (
            "skill_run",
            "Portable skills executor",
            ActionMask::WRITE,
            "op:s,skill_id:s,catalog:s,executor:s,actor_id:s,collision:s",
        ),
        (
            "guest_action",
            "5-domain matrix & Linux guest RPC",
            ActionMask::WRITE,
            "op:s,action:s,host_path:s,handle_id:u,guest_instance_id:u,revision:u,section_index:u,anchor_excerpt:s,replacement_text:s,target_field:s,scope:s",
        ),
    ];
    specs
        .into_iter()
        .map(|(n, d, a, r)| ActionDesc {
            name: n.into(),
            description: d.into(),
            required_action: a,
            params: r
                .split(',')
                .map(|tok| {
                    let (k, t) = tok.split_once(':').unwrap_or((tok, "s"));
                    let kind = match t {
                        "u" => ParamType::U64,
                        "b" => ParamType::Bool,
                        _ => ParamType::Str,
                    };
                    ParamDesc {
                        name: k.into(),
                        kind,
                        required: false,
                        description: k.into(),
                    }
                })
                .collect(),
        })
        .collect()
}

fn map_err(err: McpEcosystemError) -> ExecFailure {
    use McpEcosystemError as E;
    let r = match err {
        E::ServerNotFound | E::ToolNotFound | E::SkillNotFound | E::TimelineEventNotFound => {
            RBusError::NotFound
        }
        E::GrantExpired => RBusError::Expired,
        E::GrantRevoked => RBusError::Revoked,
        E::ResponseExceedsBound => RBusError::TooLarge,
        E::InvalidInput
        | E::DuplicateServer
        | E::DuplicateSkill
        | E::DependencyCycleDetected
        | E::IncompatibleSkillVersion
        | E::NoPriorSkillVersion => RBusError::Invalid,
        _ => RBusError::Denied,
    };
    fail(r, err.code())
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_agent_router_select(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let dest = arg(req, "destination", "offline")?;
        let ed = load_edition_status(&mut self.fs);
        let clean = !ed.ai_local_enabled && !ed.llm_bridge_enabled;
        let pid = arg(req, "peer_id", "lan-peer-1")?;
        let pfp = arg(req, "peer_fingerprint", "fp-lan-1")?;
        if parse_bool_arg(req, "approve_lan_peer", false)? {
            adm(caller)?;
            self.contracts
                .ecosystem
                .privacy_gate
                .approve_lan_peer(pid, pfp);
        }
        let (prov, rel, offline) = match dest {
            "offline" => ("offline-deterministic", ReleaseDestination::Offline, true),
            "on_device_inference" if !ed.ai_local_enabled => {
                return Err(fail(RBusError::Denied, "clean_edition_ai_local_disabled"));
            }
            "on_device_inference" => (
                arg(req, "provider", "local-q8")?,
                ReleaseDestination::OnDeviceInference,
                true,
            ),
            "approved_lan_peer" => {
                let d = ReleaseDestination::ApprovedLanPeer {
                    peer_id: pid.into(),
                    pinned_fingerprint: pfp.into(),
                };
                (pid, d, false)
            }
            "remote_provider" => {
                let ns = ResourceScope::Service("net".into());
                let ok = caller.is_admin
                    || self
                        .authority
                        .authorize(caller.subject, &ns, ActionMask::WRITE, tick, false)
                        .is_ok();
                if !ed.llm_bridge_enabled || !ok {
                    return Err(fail(RBusError::Denied, "remote_provider_route_denied"));
                }
                let d = ReleaseDestination::ScopedConnectorRead {
                    connector_id: "remote-provider".into(),
                    account_id: "explicit-account".into(),
                };
                (arg(req, "provider", "explicit-remote")?, d, false)
            }
            _ => return Err(fail(RBusError::Invalid, "invalid_destination")),
        };
        let pl = ReleasePayload {
            source_path: arg(req, "source_path", "/work/request.txt")?.into(),
            fields: Vec::new(),
            raw_body: arg(req, "payload", "")?.into(),
            classification_status: PrivacyClassificationStatus::Classified,
        };
        let dig = optional_str_arg(req, "approved_digest")?;
        let gate = &mut self.contracts.ecosystem.privacy_gate;
        let dec = gate.evaluate_release(GateDirection::Outbound, &rel, &pl, dig);
        if !dec.allowed {
            let ap = dec.approval_digest.as_deref().unwrap_or("");
            return fail_map!(RBusError::Denied, dec.audit.reason_code;
                "error" => sv(dec.audit.reason_code); "decision" => sv(dec.kind.as_str());
                "released_bytes" => vu(0); "contains_raw_secret" => vb(false);
                "silent_fallback" => vb(false); "approval_digest" => sv(ap));
        }
        ok_eco!(format!("agent:router_select:{dest}"), M_VER;
            "destination" => sv(dest); "selected_provider" => sv(prov); "offline_only" => vb(offline);
            "clean_edition_active" => vb(clean); "privacy_decision" => sv(dec.kind.as_str());
            "released_bytes" => vu(dec.released_bytes as u64);
            "contains_raw_secret" => vb(dec.audit.contains_raw_secret); "silent_fallback" => vb(false))
    }

    pub(crate) fn exec_agent_connector_call(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let op = arg(req, "op", "invoke")?;
        let bnd = if arg(req, "caller_boundary", "local")? == "external_inbound" {
            CallerBoundary::ExternalInboundMcpClient
        } else {
            CallerBoundary::LocalAuthorized
        };
        let srv = arg(req, "server_id", "github-work")?;
        let acct = arg(req, "account_id", "acct-work")?;
        let tool = arg(req, "tool", "github.issue_read")?;
        let scope = arg(req, "scope", "/work")?;
        let conns = &mut self.contracts.ecosystem.connectors;
        match op {
            "list" => {
                let ts: Vec<Value> = conns
                    .list_tools_for_caller(bnd)
                    .into_iter()
                    .map(|t| sv(&t.namespaced_name))
                    .collect();
                let exp = McpConnectorManager::inbound_client_can_inherit_credentials(bnd);
                ok_eco!("agent:connector_call:list".into(), M_VER;
                    "tool_count" => vu(ts.len() as u64); "tools" => Value::List(ts);
                    "outbound_credentials_exposed" => vb(exp))
            }
            "grant" => {
                adm(caller)?;
                let exp = tick.saturating_add(uarg(req, "ttl_ticks", 5_000)?);
                let g = conns
                    .issue_grant(srv, tool, scope, tick, exp)
                    .map_err(map_err)?;
                ok_eco!(format!("agent:connector_call:grant:{srv}"), M_VER;
                    "grant_id" => vu(g.grant_id); "server_id" => sv(&g.server_id);
                    "account_id" => sv(&g.account_id); "tool" => sv(&g.tool_namespaced);
                    "tool_schema_digest" => sv(&g.tool_schema_digest))
            }
            "disconnect" => {
                adm(caller)?;
                conns.disconnect_account(srv, acct).map_err(map_err)?;
                ok_eco!(format!("agent:connector_call:disconnect:{srv}"), M_VER;
                    "server_id" => sv(srv); "account_id" => sv(acct); "connected" => vb(false))
            }
            "invoke" => {
                let creq = McpCallRequest {
                    call_id: uarg(req, "call_id", 1)?,
                    caller: bnd,
                    server_id: srv.into(),
                    account_id: acct.into(),
                    tool_namespaced: tool.into(),
                    scope: scope.into(),
                    argument_summary: String::new(),
                    timeout_ms: uarg(req, "timeout_ms", 5_000)?,
                    simulated_elapsed_ms: uarg(req, "elapsed_ms", 40)?,
                    now_tick: tick,
                };
                let o = conns.invoke_tool(&creq).map_err(map_err)?;
                ok_eco!(format!("agent:connector_call:invoke:{tool}"), &o.schema_version;
                    "server_id" => sv(&o.server_id); "account_id" => sv(&o.account_id);
                    "tool" => sv(&o.tool_namespaced); "transport" => sv(o.transport_kind);
                    "response" => sv(&o.response.content); "trusted" => vb(o.response.trusted);
                    "silent_account_fallback" => vb(o.silent_account_fallback);
                    "outbound_credentials_exposed" => vb(o.outbound_credentials_exposed))
            }
            _ => Err(fail(RBusError::Invalid, "invalid_op")),
        }
    }

    pub(crate) fn exec_agent_skill_run(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        _tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let (op, id) = (arg(req, "op", "run")?, arg(req, "skill_id", SKILL_ID)?);
        let cat = match arg(req, "catalog", "user")? {
            "system" => SkillCatalog::System,
            "project" => SkillCatalog::Project,
            _ => SkillCatalog::User,
        };
        let sk = &mut self.contracts.ecosystem.skills;
        match op {
            "run" => {
                let exec = match arg(req, "executor", "manual")? {
                    "planner_a" => SkillExecutorKind::PlannerFixtureA,
                    "planner_b" => SkillExecutorKind::PlannerFixtureB,
                    _ => SkillExecutorKind::ManualStepper,
                };
                let actor = optional_str_arg(req, "actor_id")?
                    .map_or_else(|| format!("pid:{}", caller.subject.pid), String::from);
                let attr = CallerAttribution {
                    executor: exec,
                    actor_id: actor,
                    manual_mode: exec == SkillExecutorKind::ManualStepper,
                };
                let r = sk.execute_skill(id, None, attr).map_err(map_err)?;
                let effs = r.authorized_effects.iter().map(|e| sv(e)).collect();
                ok_eco!(format!("agent:skill_run:{id}"), &r.schema_version;
                    "skill_id" => sv(&r.skill_id); "catalog" => sv(r.catalog.as_str());
                    "executor" => sv(r.attribution.executor.as_str());
                    "actor_id" => sv(&r.attribution.actor_id);
                    "manual_mode" => vb(r.attribution.manual_mode);
                    "effects_digest" => sv(&r.effects_digest);
                    "authorized_effects" => Value::List(effs))
            }
            "install_project_shadow" => {
                let pol = if optional_str_arg(req, "collision")? == Some("pin") {
                    CollisionPolicy::PinExplicitCatalog(SkillCatalog::User)
                } else {
                    CollisionPolicy::RejectSilentShadow
                };
                let (m, g) =
                    SkillRegistry::pilot_manifest_and_grants((1, 0), SkillCatalog::Project, false);
                sk.install_skill(m, g, pol).map_err(map_err)?;
                ok_eco!(format!("agent:skill_run:install:{id}"), M_VER; "installed" => vb(true))
            }
            "update_expand" => {
                adm(caller)?;
                let m = SkillRegistry::pilot_manifest_and_grants((1, 1), cat, true).0;
                let u = sk.update_skill(m).map_err(map_err)?;
                ok_eco!(format!("agent:skill_run:update:{id}"), M_VER;
                    "status" => sv(u.status.as_str());
                    "expanded_scope_count" => vu(u.expanded_scopes.len() as u64))
            }
            "rollback" => {
                adm(caller)?;
                let r = sk.rollback_skill(cat, id).map_err(map_err)?;
                ok_eco!(format!("agent:skill_run:rollback:{id}"), M_VER;
                    "status" => sv(r.status.as_str());
                    "user_documents_preserved" => vb(r.user_documents_preserved))
            }
            _ => Err(fail(RBusError::Invalid, "invalid_op")),
        }
    }

    pub(crate) fn exec_agent_guest_action(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        match arg(req, "op", "execute")? {
            "inventory" => ok_eco!("agent:guest_action:inventory".into(), G_VER;
                "cell_count" => vu(recorded_app_domain_inventory().len() as u64)),
            "matrix" => {
                let m = build_default_capability_matrix();
                ok_eco!("agent:guest_action:matrix".into(), &m.schema_version;
                    "row_count" => vu(m.rows.len() as u64);
                    "supported_count" => vu(m.supported_count() as u64))
            }
            "parity" => {
                let p = compare_native_vs_guest_open_read(GUEST_DOC, &["# Parity", "Line 2"]);
                ok_eco!("agent:guest_action:parity".into(), &p.schema_version;
                    "content_parity_exact" => vb(p.content_parity_exact);
                    "extra_round_trips" => vu(u64::from(p.extra_round_trips));
                    "extra_tokens_est" => vu(u64::from(p.extra_tokens_est));
                    "extra_latency_us" => vu(p.extra_latency_us);
                    "downgrade_occurred" => vb(p.downgrade_occurred))
            }
            "restart" => {
                adm(caller)?;
                let inst = self.contracts.ecosystem.guest.restart_guest();
                ok_eco!("agent:guest_action:restart".into(), G_VER; "guest_instance_id" => vu(inst))
            }
            "execute" => {
                let act_raw = arg(req, "action", "open_document")?;
                let action = GuestActionKind::parse(act_raw)
                    .ok_or_else(|| fail(RBusError::Invalid, "invalid_action"))?;
                let path = arg(req, "host_path", GUEST_DOC)?;
                let scope = arg(req, "scope", "/work/guest")?;
                let ws = ResourceScope::Workspace(path.into());
                let mut ops = ActionMask::NONE;
                for m in [ActionMask::READ, ActionMask::WRITE] {
                    if caller.is_admin
                        || self
                            .authority
                            .authorize(caller.subject, &ws, m, tick, false)
                            .is_ok()
                    {
                        ops |= m;
                    }
                }
                let sid = self
                    .active_agent_session_id(caller.subject)
                    .unwrap_or(caller.subject.pid);
                let auth = HostAuthContext {
                    session_id: sid,
                    allowed_scope: scope.into(),
                    granted_ops: ops,
                    now_tick: tick,
                    session_revoked: false,
                };
                let (gi, rv) = (
                    uarg(req, "guest_instance_id", 1)?,
                    uarg(req, "revision", 1)?,
                );
                let handle = parse_u64_arg(req, "handle_id")?.map(|hid| GuestDocHandle {
                    handle_id: hid,
                    guest_instance_id: gi,
                    session_id: sid,
                    revision: rv,
                    offer_id: 1,
                    host_path: path.into(),
                    guest_mount_path: "/mnt/rustic-share/spec.md".into(),
                });
                let greq = GuestActionRequest {
                    action,
                    handle,
                    host_path: path.into(),
                    target_field: optional_str_arg(req, "target_field")?.map(String::from),
                    section_index: parse_u64_arg(req, "section_index")?
                        .and_then(|n| usize::try_from(n).ok()),
                    anchor_excerpt: optional_str_arg(req, "anchor_excerpt")?.map(String::from),
                    replacement_text: optional_str_arg(req, "replacement_text")?.map(String::from),
                };
                match self.contracts.ecosystem.guest.execute(&auth, &greq) {
                    Ok(r) => ok_eco!(format!("agent:guest_action:{act_raw}"), &r.schema_version;
                        "action" => sv(&r.action); "handle_id" => vu(r.handle.handle_id);
                        "guest_instance_id" => vu(r.handle.guest_instance_id); "revision" => vu(r.handle.revision);
                        "compact_summary" => sv(&r.compact_summary); "content_sha256" => sv(&r.content_sha256);
                        "downgrade_occurred" => vb(r.downgrade_occurred)),
                    Err(g) => fail_map!(RBusError::Denied, g.error.code();
                        "error" => sv(g.error.code()); "reason" => sv(&g.reason);
                        "manual_alternative" => sv(&g.manual_alternative);
                        "downgrade_refused" => vb(g.downgrade_refused)),
                }
            }
            _ => Err(fail(RBusError::Invalid, "invalid_op")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edition::EDITION_CONF_PATH;
    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    use rustic_rbus::{
        AutonomyMode, CallResponse, ConfirmationPolicy, GrantIssuePayload, SubjectId,
    };

    fn go(e: &mut BrokerEngine<MockFs>, a: bool, act: &str, spec: &str, t: u64) -> CallResponse {
        let args = spec
            .split(';')
            .filter(|s| !s.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap();
                (
                    String::from(k),
                    v.strip_prefix("u:")
                        .map_or_else(|| sv(v), |n| vu(n.parse().unwrap())),
                )
            })
            .collect();
        let who = CallerContext {
            subject: SubjectId::new(BOOT_GEN, if a { 1 } else { 77 }),
            is_admin: a,
        };
        let req = CallRequest {
            service: "agent".into(),
            action: act.into(),
            resource: "service:agent".into(),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        e.handle_call(who, &req, t)
    }

    #[test]
    fn broker_ecosystem_handlers_work_in_clean_edition_and_enforce_invariants() {
        let mut fs = MockFs::new();
        let conf = b"format=rustic-edition-v1\nprofile=desktop\nai_local=0\nllm_bridge=0\n";
        fs.seed_file(EDITION_CONF_PATH, conf);
        let mut e = BrokerEngine::new(fs);
        let admin = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 1),
            is_admin: true,
        };
        let gp = GrantIssuePayload {
            subject: SubjectId::new(BOOT_GEN, 77),
            scope: ResourceScope::service("agent").unwrap(),
            actions: ActionMask::READ | ActionMask::WRITE,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(50_000),
            snapshot_name: None,
        };
        e.handle_grant_issue(admin, gp, 1).unwrap();
        let (ok, den) = (Ok(()), Err(RBusError::Denied));
        let st = |e: &mut BrokerEngine<MockFs>, a, act, s: &str, t| go(e, a, act, s, t).status;

        let r0 = go(&mut e, false, "router_select", "destination=offline", 10);
        assert!(r0.status == ok && r0.payload.get("clean_edition_active") == Some(&vb(true)));
        let ext = "op=list;caller_boundary=external_inbound";
        let ex = go(&mut e, false, "connector_call", ext, 20);
        assert!(ex.status == ok && ex.payload.get("tool_count") == Some(&vu(0)));
        let gr = "op=grant;server_id=github-work;tool=github.issue_read";
        let dc = "op=disconnect;server_id=github-work;account_id=acct-work";
        assert_eq!(
            (
                st(&mut e, true, "connector_call", gr, 21),
                st(&mut e, true, "connector_call", dc, 22)
            ),
            (ok, ok)
        );

        let sa = go(&mut e, false, "skill_run", "executor=planner_a", 30);
        let sm = go(&mut e, false, "skill_run", "executor=manual", 31);
        assert!(sa.status == ok && sm.status == ok);
        assert_eq!(
            sa.payload.get("effects_digest"),
            sm.payload.get("effects_digest")
        );

        let inv = go(&mut e, false, "guest_action", "op=inventory", 40);
        let par = go(&mut e, false, "guest_action", "op=parity", 41);
        assert!(inv.payload.get("cell_count") == Some(&vu(25)));
        assert!(par.payload.get("content_parity_exact") == Some(&vb(true)));
        let od = go(&mut e, true, "guest_action", "action=open_document", 42);
        let hid = od.payload.get("handle_id").and_then(Value::as_u64).unwrap();
        let dg = go(&mut e, true, "guest_action", "action=run_guest_shell", 43);
        assert!(dg.status == den && dg.payload.get("downgrade_refused") == Some(&vb(true)));
        assert_eq!(st(&mut e, true, "guest_action", "op=restart", 44), ok);

        let stale = format!("action=read_document_summary;handle_id=u:{hid};guest_instance_id=u:1");
        let inv_gh = "op=invoke;server_id=github-work;account_id=acct-work;tool=github.issue_read";
        for (a, act, spec) in [
            (false, "router_select", "destination=on_device_inference"),
            (false, "router_select", "source_path=/vault/secret.key"),
            (false, "connector_call", inv_gh),
            (false, "skill_run", "op=install_project_shadow"),
            (true, "guest_action", stale.as_str()),
        ] {
            assert_eq!(st(&mut e, a, act, spec, 45), den);
        }
    }
}
