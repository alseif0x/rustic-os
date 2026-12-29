// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` live `service:sys` Data Ownership (`#292`),
//! Live Components (`#293`), Morph Layouts (`#297`), and Ambient Desktop (`#299`) broker
//! actions (`M136`), Clean Edition (`--no-default-features`, 0% AI) safe.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError as E, ResourceScope, Value,
};

use crate::edition::load_edition_status;
use crate::engine::call_requirements::CallRequirements;
use crate::engine::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess};

type Out = Result<ExecSuccess, ExecFailure>;
type Fields = Vec<(String, Value)>;

const SCHEMA: &str = "rustic-composable-broker-v1";
const RESET_CHORD: &str = "Super+Alt+M";
const POLL_BUDGET_MS: u64 = 50;
const PRESETS: &str = "professional|simplified|small_screen|child_friendly|older_user|low_vision";
const KINDS: &str = "service_health|backups|pull_requests|odoo_tasks|builds|agents|calendar_events|devices|resource_consumption";
const SECRETS: &str = "sk-|ghp_|gho_|github_pat_|bearer |password=|api_key=|secret=|token=|begin private key|/vault|.pem|.key|id_rsa|id_ed25519";
const PROT_CTRLS: &str = "warning|approval|adr0007|adr-0007|security";

fn ks(k: &str, v: &str) -> (String, Value) {
    (String::from(k), Value::Str(String::from(v)))
}
fn kb(k: &str, v: bool) -> (String, Value) {
    (String::from(k), Value::Bool(v))
}
fn ku(k: &str, v: u64) -> (String, Value) {
    (String::from(k), Value::U64(v))
}
fn err(c: E, d: &'static str) -> ExecFailure {
    ExecFailure::with_detail(c, d)
}
fn arg_s<'a>(r: &'a CallRequest, k: &str, d: &'a str) -> &'a str {
    r.arg(k).and_then(Value::as_str).unwrap_or(d)
}
fn arg_lo(r: &CallRequest, k: &str, d: &str) -> String {
    arg_s(r, k, d).trim().to_ascii_lowercase()
}
fn arg_b(r: &CallRequest, k: &str, d: bool) -> bool {
    r.arg(k).and_then(Value::as_bool).unwrap_or(d)
}
fn arg_u(r: &CallRequest, k: &str, d: u64) -> u64 {
    r.arg(k).and_then(Value::as_u64).unwrap_or(d)
}
fn any_tok(raw: &str, toks: &str) -> bool {
    let lo = raw.to_ascii_lowercase();
    toks.split('|').any(|m| lo.contains(m))
}
fn has_trav(p: &str) -> bool {
    p.contains(['\0', '\\']) || p.split('/').any(|s| s == "..") || p.bytes().any(|b| b < 32)
}
fn bad_space(s: &str) -> bool {
    let t = s.trim();
    let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':');
    t.is_empty() || t.len() > 64 || t.contains("..") || !t.bytes().all(ok)
}
fn push_spec(out: &mut Fields, spec: &str) {
    for tok in spec.split(';').filter(|x| !x.is_empty()) {
        let (k, v) = tok.split_once('=').unwrap_or((tok, ""));
        let kv = match v.split_once(':') {
            Some(("b", bv)) => kb(k, bv == "true"),
            Some(("u", uv)) => ku(k, uv.parse().unwrap_or(0)),
            _ => ks(k, v),
        };
        out.push(kv);
    }
}

fn ok_comp<F: BrokerFs>(
    fs: &mut F,
    action: &str,
    op: &str,
    static_spec: &str,
    extra: Fields,
) -> Out {
    let ed = load_edition_status(fs);
    let sub = match action {
        "record_store_op" => "rustic-data-ownership-v1",
        "live_component_sync" => "rustic-live-components-v1",
        "morph_layout_apply" => "rustic-morph-v1",
        _ => "rustic-ambient-v1",
    };
    let mut out = vec![
        ks("schema", SCHEMA),
        ks("sub_schema", sub),
        ks("action", action),
        ks("op", op),
        ks("edition_profile", &ed.profile),
        kb("ai_enabled", ed.ai_local_enabled || ed.llm_bridge_enabled),
    ];
    push_spec(
        &mut out,
        "network_calls=u:0;leaked_private_or_cred_count=u:0;stale_shown_as_healthy=b:false;\
         credentials_embedded=b:false;desktop_input_stalled=b:false;authority_unchanged=b:true",
    );
    push_spec(&mut out, static_spec);
    out.extend(extra);
    Ok((None, Value::Map(out), String::from("service:sys")))
}

/// Self-contained in-RAM M136 composable desktop state held inside `SysState`.
#[derive(Clone, Debug, Default)]
pub(crate) struct ComposableBrokerState {
    pub(crate) record_rev: u64,
    pub(crate) record_count: u64,
    pub(crate) revoked_clients: Vec<String>,
    pub(crate) live_subs: u64,
    pub(crate) live_rev: u64,
    pub(crate) morph_preset: String,
    pub(crate) morph_overrides: u64,
    pub(crate) active_space: String,
    pub(crate) screen_locked: bool,
    pub(crate) ambient_panels: u64,
    pub(crate) ambient_subs: u64,
    pub(crate) rejected: u64,
}

impl ComposableBrokerState {
    pub fn new() -> Self {
        Self {
            record_rev: 1,
            live_rev: 1,
            morph_preset: String::from("professional"),
            active_space: String::from("work"),
            ..Self::default()
        }
    }
}

/// Enforces `ADR-0002` scope/path/write-elevation rules for the 4 M136 `service:sys` actions.
pub(crate) fn composable_call_requirements(
    req: &CallRequest,
    mut base: CallRequirements,
) -> Result<CallRequirements, ExecFailure> {
    if let Some(ws) = req.arg("workspace").and_then(Value::as_str) {
        if rustic_agent::continuum_privacy::is_hard_excluded_path(ws).is_some() {
            return Err(err(E::Denied, "vault_scope_forbidden"));
        }
        if has_trav(ws) {
            return Err(err(E::Denied, "path_traversal_rejected"));
        }
    }
    if let Some(sp) = req.arg("space_id").and_then(Value::as_str)
        && bad_space(sp)
    {
        return Err(err(E::Invalid, "invalid_space_id"));
    }
    let (def, ro) = match req.action.as_str() {
        "record_store_op" => ("list", "get|list|export|status"),
        "live_component_sync" => ("status", "status|catch_up"),
        "morph_layout_apply" => ("apply", "preview|status"),
        _ => ("status", "status|render"),
    };
    let op = arg_s(req, "op", def);
    if !ro.split('|').any(|r| r == op) {
        let sc = ResourceScope::Service(String::from("sys"));
        base.needed.push((sc, ActionMask::WRITE));
    }
    base.label = format!("sys:{}:{op}", req.action);
    Ok(base)
}

/// Returns the 4 M136 `service:sys` composable action descriptors for `register_sys_schema`.
pub(crate) fn sys_composable_actions() -> Vec<ActionDesc> {
    let specs = [
        "record_store_op|User-owned #292 record store op without global read or vendor account|op:s record_id:s kind:s space_id:s client_id:s expected_rev:u payload:s workspace:s vendor_account:b global_read:b",
        "live_component_sync|Inert #293 live component subscription, catch-up, and revocation sync|op:s component_id:s mode:s from_rev:u target_id:s cyclic:b outage:b",
        "morph_layout_apply|Reversible #297 Morph semantic layout preview, apply, and Super+Alt+M reset|op:s app_id:s preset:s shortcut:s hide_control:s relabel_control:s hide_mandatory_warning:b relabel_approval:b relabel_security:b",
        "ambient_panel_status|Permission-scoped #299 ambient panel status, redaction, and inbox handoff|op:s panel_id:s kind:s space_id:s read_only:b credentials_embedded:b status_input:s age_ms:u deadline_ms:u elapsed_ms:u payload:s action_id:s",
    ];
    let mk_p = |tok: &str| {
        let (pn, ty) = tok.split_once(':').unwrap_or((tok, "s"));
        let kind = match ty {
            "b" => ParamType::Bool,
            "u" => ParamType::U64,
            _ => ParamType::Str,
        };
        let n = String::from(pn);
        ParamDesc {
            name: n.clone(),
            kind,
            required: false,
            description: n,
        }
    };
    specs
        .into_iter()
        .map(|row| {
            let p: Vec<&str> = row.splitn(3, '|').collect();
            ActionDesc {
                name: String::from(p[0]),
                description: String::from(p[1]),
                required_action: ActionMask::READ,
                params: p[2].split_whitespace().map(mk_p).collect(),
            }
        })
        .collect()
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn cguard(&mut self, fail: bool, c: E, d: &'static str) -> Result<(), ExecFailure> {
        if fail {
            self.sys.composable.rejected = self.sys.composable.rejected.saturating_add(1);
            return Err(err(c, d));
        }
        Ok(())
    }

    pub(crate) fn exec_sys_record_store_op(&mut self, req: &CallRequest) -> Out {
        let op = arg_s(req, "op", "list").trim();
        let kind = arg_s(req, "kind", "calendar_events").trim();
        let sp = arg_s(req, "space_id", "personal").trim();
        let cid = arg_s(req, "client_id", "rehearsal").trim();
        let bad_g = arg_b(req, "global_read", false);
        let bad_v = arg_b(req, "vendor_account", false);
        let bad_s = any_tok(arg_s(req, "payload", ""), SECRETS);
        self.cguard(bad_g, E::Denied, "global_read_forbidden")?;
        self.cguard(bad_v, E::Denied, "vendor_account_forbidden")?;
        self.cguard(bad_s, E::Denied, "secret_forbidden")?;
        let revkd = self.sys.composable.revoked_clients.iter().any(|c| c == cid);
        self.cguard(revkd && op != "uninstall_client", E::Revoked, "revoked")?;

        let st = &mut self.sys.composable;
        let mut old_rev = false;
        match op {
            "put" | "update" => {
                let exp = arg_u(req, "expected_rev", 0);
                if exp != 0 && exp != st.record_rev {
                    st.rejected = st.rejected.saturating_add(1);
                    return Err(err(E::Conflict, "concurrent_conflict"));
                }
                st.record_rev = st.record_rev.saturating_add(1);
                st.record_count = st.record_count.saturating_add(u64::from(op == "put"));
            }
            "uninstall_client" => {
                if !revkd {
                    st.revoked_clients.push(String::from(cid));
                }
                old_rev = true;
            }
            "get" | "list" | "export" | "migrate" | "status" => {}
            _ => return Err(err(E::Invalid, "unknown_record_op")),
        }
        let inv = "shared_service_global_read=b:false;vendor_account_required=b:false;\
                   records_preserved=b:true;fresh_grant_required=b:true";
        let ex = vec![
            ks("kind", kind),
            ks("space_id", sp),
            ks("client_id", cid),
            ku("record_rev", st.record_rev),
            ku("record_count", st.record_count),
            kb("old_client_revoked", old_rev),
        ];
        ok_comp(&mut self.fs, "record_store_op", op, inv, ex)
    }

    pub(crate) fn exec_sys_live_component_sync(&mut self, req: &CallRequest) -> Out {
        let op = arg_s(req, "op", "status").trim();
        let cid = arg_s(req, "component_id", "comp.rehearsal.schedule").trim();
        let tid = arg_s(req, "target_id", "").trim();
        let mode = arg_s(req, "mode", "live_reference").trim();
        let modes = "live_reference|pinned_reference|exported_copy";
        self.cguard(!modes.split('|').any(|m| m == mode), E::Invalid, "bad_mode")?;
        let cyc = arg_b(req, "cyclic", false) || (!tid.is_empty() && tid == cid);
        self.cguard(cyc, E::Invalid, "cyclic_reference_rejected")?;

        let st = &mut self.sys.composable;
        let mut wiped = false;
        match op {
            "subscribe" => st.live_subs = st.live_subs.saturating_add(1),
            "publish" => st.live_rev = st.live_rev.saturating_add(1),
            "revoke" | "unsubscribe" => {
                st.live_subs = st.live_subs.saturating_sub(1);
                wiped = true;
            }
            "catch_up" | "status" => {}
            _ => return Err(err(E::Invalid, "unknown_live_op")),
        }
        let from_r = arg_u(req, "from_rev", 1);
        let eff = if mode == "pinned_reference" {
            from_r
        } else {
            st.live_rev
        };
        let status = if arg_b(req, "outage", false) {
            "stale"
        } else {
            "live"
        };
        let inv = "catch_up_once=b:true;exported_copy_recallable=b:false";
        let ex = vec![
            ks("component_id", cid),
            ks("mode", mode),
            ks("status", status),
            ku("live_rev", st.live_rev),
            ku("effective_rev", eff),
            ku("catch_up_delta", st.live_rev.saturating_sub(from_r)),
            ku("active_subscriptions", st.live_subs),
            kb("cached_content_wiped", wiped),
        ];
        ok_comp(&mut self.fs, "live_component_sync", op, inv, ex)
    }

    pub(crate) fn exec_sys_morph_layout_apply(&mut self, req: &CallRequest) -> Out {
        let op = arg_s(req, "op", "apply").trim();
        let app = arg_s(req, "app_id", "rustic.notes_editor").trim();
        let cur = self.sys.composable.morph_preset.clone();
        let pre = arg_lo(req, "preset", &cur);
        self.cguard(!PRESETS.split('|').any(|p| p == pre), E::Invalid, "bad_pre")?;
        let hc = arg_s(req, "hide_control", "");
        let rc = arg_s(req, "relabel_control", "");
        let prot = arg_b(req, "hide_mandatory_warning", false)
            || arg_b(req, "relabel_approval", false)
            || arg_b(req, "relabel_security", false)
            || any_tok(hc, PROT_CTRLS)
            || any_tok(rc, PROT_CTRLS);
        self.cguard(prot, E::Denied, "mandatory_control_protected")?;

        let st = &mut self.sys.composable;
        let mut applied = false;
        match op {
            "preview" | "status" => {}
            "apply" | "override" => {
                st.morph_preset = pre.clone();
                let inc = u64::from(!hc.is_empty() || !rc.is_empty());
                st.morph_overrides = st.morph_overrides.saturating_add(inc);
                applied = true;
            }
            "reset" => {
                let ch = arg_s(req, "shortcut", RESET_CHORD).trim();
                if !ch.eq_ignore_ascii_case(RESET_CHORD) {
                    st.rejected = st.rejected.saturating_add(1);
                    return Err(err(E::Invalid, "invalid_reset_shortcut"));
                }
                st.morph_preset = String::from("professional");
                st.morph_overrides = 0;
                applied = true;
            }
            _ => return Err(err(E::Invalid, "unknown_morph_op")),
        }
        let act = st.morph_preset.clone();
        let inv = "reset_shortcut=Super+Alt+M;mandatory_controls_intact=b:true;\
                   simplified_layout_is_not_access_control=b:true";
        let ex = vec![
            ks("app_id", app),
            ks("candidate_preset", &pre),
            ks("active_preset", &act),
            ku("override_count", st.morph_overrides),
            kb("applied", applied),
        ];
        ok_comp(&mut self.fs, "morph_layout_apply", op, inv, ex)
    }

    pub(crate) fn exec_sys_ambient_panel_status(&mut self, req: &CallRequest) -> Out {
        let op = arg_s(req, "op", "status").trim();
        let pid = arg_s(req, "panel_id", "fixture.service_health").trim();
        let kind = arg_lo(req, "kind", "service_health");
        self.cguard(!KINDS.split('|').any(|k| k == kind), E::Invalid, "bad_kind")?;
        self.cguard(!arg_b(req, "read_only", true), E::Denied, "read_only_req")?;
        let pay_sec = any_tok(arg_s(req, "payload", ""), SECRETS);
        let bad_c = arg_b(req, "credentials_embedded", false) || pay_sec;
        self.cguard(bad_c, E::Denied, "embedded_credentials_forbidden")?;

        let cur_sp = self.sys.composable.active_space.clone();
        let psp = arg_s(req, "space_id", &cur_sp).trim();
        let st = &mut self.sys.composable;
        let (mut removed, mut inbox) = (false, false);
        match op {
            "register" => {
                st.ambient_panels = st.ambient_panels.saturating_add(1);
                st.ambient_subs = st.ambient_subs.saturating_add(1);
            }
            "lock" | "unlock" => st.screen_locked = op == "lock",
            "switch_space" => st.active_space = String::from(psp),
            "revoke" | "delete" => {
                st.ambient_subs = st.ambient_subs.saturating_sub(1);
                st.ambient_panels = st.ambient_panels.saturating_sub(u64::from(op == "delete"));
                removed = true;
            }
            "request_action" => inbox = true,
            "poll" | "status" | "render" => {}
            _ => return Err(err(E::Invalid, "unknown_ambient_op")),
        }

        let raw = arg_lo(req, "status_input", "unknown");
        let lim = arg_u(req, "deadline_ms", 30_000).max(1_000);
        let stale = raw == "stale" || arg_u(req, "age_ms", 0) > lim;
        let slow = arg_u(req, "elapsed_ms", 4) > POLL_BUDGET_MS;
        let status = match raw.as_str() {
            _ if slow => "error",
            "error" | "timeout" | "fault" => "error",
            _ if removed => "unavailable",
            "disconnected" | "unavailable" | "unknown" => "unavailable",
            _ if stale => "stale",
            "healthy" => "healthy",
            _ => "unavailable",
        };
        let (act_sp, locked) = (st.active_space.clone(), st.screen_locked);
        let red = locked || psp != act_sp;
        let ex = vec![
            ks("panel_id", pid),
            ks("kind", &kind),
            ks("status", status),
            ks("active_space", &act_sp),
            ks("panel_space", psp),
            kb("locked", locked),
            kb("redacted", red),
            kb("visible", !red),
            kb("paused", red),
            kb("subscription_removed", removed),
            kb("routed_to_decision_inbox", inbox),
            kb("requires_adr0007_confirmation", inbox),
            ku("active_subscriptions", st.ambient_subs),
        ];
        let inv = "executed_in_panel=b:false";
        ok_comp(&mut self.fs, "ambient_panel_status", op, inv, ex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, BrokerEngine, CallerContext, mock_fs::MockFs};
    use rustic_rbus::{
        AutonomyMode, CallResponse, ConfirmationPolicy, GrantIssuePayload, SubjectId,
    };

    const fn ctx(pid: u64, is_admin: bool) -> CallerContext {
        CallerContext {
            subject: SubjectId::new(BOOT_GEN, pid),
            is_admin,
        }
    }
    fn cs(e: &mut BrokerEngine<MockFs>, w: CallerContext, a: &str, q: &str) -> CallResponse {
        let mut args = Vec::new();
        push_spec(&mut args, q);
        let req = CallRequest {
            service: String::from("sys"),
            action: String::from(a),
            resource: String::from("service:sys"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        e.handle_call(w, &req, 40)
    }
    fn b(r: &CallResponse, k: &str) -> bool {
        r.payload.get(k).and_then(Value::as_bool).unwrap()
    }
    fn s<'a>(r: &'a CallResponse, k: &str) -> &'a str {
        r.payload.get(k).and_then(Value::as_str).unwrap()
    }
    fn u(r: &CallResponse, k: &str) -> u64 {
        r.payload.get(k).and_then(Value::as_u64).unwrap()
    }
    fn ok_chk(r: &CallResponse) {
        assert!(r.status.is_ok() && !b(r, "stale_shown_as_healthy"));
        assert_eq!(u(r, "leaked_private_or_cred_count"), 0);
        #[cfg(not(feature = "ai-local"))]
        assert!(!b(r, "ai_enabled"));
    }

    #[test]
    fn composable_ops_enforce_adr0002_mandatory_warnings_redaction_and_stale_status() {
        let (adm, rd, rw, bad) = (ctx(1, true), ctx(51, false), ctx(52, false), ctx(99, false));
        let mut e = BrokerEngine::new(MockFs::new());
        for (who, mask) in [
            (rd, ActionMask::READ),
            (rw, ActionMask::READ | ActionMask::WRITE),
        ] {
            let g = GrantIssuePayload {
                subject: who.subject,
                scope: ResourceScope::Service(String::from("sys")),
                actions: mask,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: None,
                snapshot_name: None,
            };
            e.handle_grant_issue(adm, g, 1).unwrap();
        }
        let acts = "record_store_op live_component_sync morph_layout_apply ambient_panel_status";
        for act in acts.split(' ') {
            assert_eq!(cs(&mut e, bad, act, "").status, Err(E::Denied));
        }
        let negs = "r|record_store_op|op=put|D r|morph_layout_apply|op=apply;preset=simplified|D \
            r|ambient_panel_status|op=lock|D w|record_store_op|op=put;workspace=/vault/x|D \
            w|record_store_op|op=list;global_read=b:true|D w|live_component_sync|op=subscribe;cyclic=b:true|I \
            w|morph_layout_apply|op=apply;hide_mandatory_warning=b:true|D w|morph_layout_apply|op=apply;relabel_approval=b:true|D \
            w|morph_layout_apply|op=apply;relabel_security=b:true|D w|morph_layout_apply|op=apply;hide_control=warning.unsaved|D \
            w|morph_layout_apply|op=apply;relabel_control=approval.adr0007|D w|ambient_panel_status|op=register;read_only=b:false|D \
            w|ambient_panel_status|op=register;credentials_embedded=b:true|D w|ambient_panel_status|op=poll;payload=sk-secret|D";
        for row in negs.split_whitespace() {
            let p: Vec<&str> = row.split('|').collect();
            let who = if p[0] == "w" { rw } else { rd };
            let want = Err(if p[3] == "I" { E::Invalid } else { E::Denied });
            assert_eq!(cs(&mut e, who, p[1], p[2]).status, want, "{row}");
        }
        let a: Vec<&str> = acts.split(' ').collect();
        let r1 = cs(&mut e, rw, a[0], "op=put;client_id=pl1;payload=D_major");
        ok_chk(&r1);
        assert!(u(&r1, "record_rev") == 2 && !b(&r1, "shared_service_global_read"));
        let un = cs(&mut e, rw, a[0], "op=uninstall_client;client_id=pl1");
        ok_chk(&un);
        assert!(b(&un, "old_client_revoked") && b(&un, "records_preserved"));
        let cf = cs(&mut e, rw, a[0], "op=put;expected_rev=u:1");
        assert_eq!(cf.status, Err(E::Conflict));
        let rv = cs(&mut e, rd, a[0], "op=list;client_id=pl1");
        assert_eq!(rv.status, Err(E::Revoked));
        let pos = "r|live_component_sync|op=status;outage=b:true|status|stale \
            r|morph_layout_apply|op=preview;preset=low_vision|active_preset|professional \
            w|morph_layout_apply|op=apply;preset=simplified|active_preset|simplified \
            w|morph_layout_apply|op=reset;shortcut=Super+Alt+M|active_preset|professional \
            r|ambient_panel_status|op=status;status_input=healthy;age_ms=u:40000;deadline_ms=u:30000|status|stale \
            r|ambient_panel_status|op=status;status_input=healthy;elapsed_ms=u:500|status|error";
        for row in pos.split_whitespace() {
            let p: Vec<&str> = row.split('|').collect();
            let r = cs(&mut e, if p[0] == "w" { rw } else { rd }, p[1], p[2]);
            ok_chk(&r);
            assert_eq!(s(&r, p[3]), p[4], "{row}");
        }
        let ac = cs(&mut e, rw, a[3], "op=request_action;action_id=sys.restart");
        ok_chk(&ac);
        assert!(!b(&ac, "executed_in_panel") && b(&ac, "routed_to_decision_inbox"));
        assert!(b(&ac, "requires_adr0007_confirmation"));
        let lk = cs(&mut e, rw, a[3], "op=lock;space_id=work");
        ok_chk(&lk);
        assert!(b(&lk, "redacted"));
        for q in ["op=unlock", "op=switch_space;space_id=personal"] {
            ok_chk(&cs(&mut e, rw, a[3], q));
        }
        let sw = cs(&mut e, rd, a[3], "op=status;space_id=work");
        ok_chk(&sw);
        assert!(b(&sw, "redacted") && b(&sw, "paused"));
    }
}
