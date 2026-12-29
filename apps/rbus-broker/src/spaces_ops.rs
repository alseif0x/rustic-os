// SPDX-License-Identifier: Apache-2.0
//! First-party `service:agent` RBus handlers (`#267`): OS-Enforced Spaces (`space_list`,
//! `space_create`, `space_switch`, `space_lock`, `space_transfer`, `space_delete`).
//! Strictly RAM-only (`ADR-0005`), Clean Edition (`--no-default-features`) safe.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    BackgroundTaskPolicy, DEFAULT_TRANSFER_TTL_TICKS, FORENSIC_ERASURE_CLAIMED,
    NETWORK_ANONYMITY_CLAIMED, NewTransferParams, OsBoundaryMatrix, SPACES_SCHEMA,
    SYSTEM_AUDIT_RECORDS_PRESERVED, SpaceError, SpaceId, SpaceLifecycleState, SpaceRecord,
    SpaceRegistry, SpaceTemplate, SpaceTemplatePatch, TransferItemKind, TransferPreview, VpnPolicy,
    VpnState, WorkspaceOwner, redact_sensitive_text,
};
use rustic_rbus::{
    ActionDesc, ActionMask, AuditMeta, AuditOutcome, CallRequest, ParamDesc, ParamType, RBusError,
    Value,
};

use crate::contract_schema::{kv, parse_bool_arg, parse_u64_arg, sv};
use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, optional_str_arg,
    require_str_arg,
};

macro_rules! vmap {
    ($($k:expr => $v:expr);* $(;)?) => { Value::Map(vec![$(kv($k, $v)),*]) };
}
macro_rules! ok_sp {
    ($lbl:expr; $($k:expr => $v:expr);* $(;)?) => {
        Ok((None, Value::Map(vec![kv("schema_version", sv(SPACES_SCHEMA)), $(kv($k, $v)),*]), $lbl))
    };
}

/// Strictly RAM-only broker runtime state for `#267` OS-Enforced Spaces.
#[derive(Clone, Debug, Default)]
pub(crate) struct SpacesRuntimeState {
    pub(crate) registry: SpaceRegistry,
}

impl SpacesRuntimeState {
    pub fn reset_on_lock(&mut self) {
        self.registry.on_session_lock();
    }
    pub fn fence_all_active(&mut self, reason: &str) {
        let _ = self.registry.fence_all_agent_work(reason);
    }
}

/// Returns the 6 `service:agent` RBus action descriptors for `#267` OS-Enforced Spaces.
pub(crate) fn spaces_actions() -> Vec<ActionDesc> {
    const SPECS: &[(&str, &str, ActionMask, &str)] = &[
        (
            "space_list",
            "List spaces, templates, and boundaries",
            ActionMask::READ,
            "space_id:u:0,include_templates:b:0,include_boundaries:b:0,include_transfers:b:0",
        ),
        (
            "space_create",
            "Create isolated space from template",
            ActionMask::CREATE,
            "name:s:1,template:s:1,vpn_policy:s:0,vpn_profile_id:s:0,vpn_state:s:0,background_tasks:s:0,theme:s:0,accent_color:s:0,is_disposable:b:0",
        ),
        (
            "space_switch",
            "Switch active space or check VPN/egress",
            ActionMask::WRITE,
            "space_id:u:1,vpn_state:s:0,update_only:b:0,check_egress_host:s:0,check_egress_port:u:0,caller_space_id:u:0,start_agent_work:s:0,app_id:s:0,identity_label:s:0,write_file:s:0,write_content:s:0",
        ),
        (
            "space_lock",
            "Lock, unlock, suspend, or resume space",
            ActionMask::WRITE,
            "space_id:u:0,action:s:0",
        ),
        (
            "space_transfer",
            "Propose, preview, approve, deliver transfer",
            ActionMask::WRITE,
            "action:s:0,transfer_id:u:0,source_space_id:u:0,destination_space_id:u:0,item_kind:s:0,label:s:0,source_ref:s:0,destination_ref:s:0,payload:s:0,ttl_ticks:u:0,expected_sha256:s:0",
        ),
        (
            "space_delete",
            "Delete space or reconcile disposable reboot",
            ActionMask::DELETE,
            "space_id:u:0,reconcile_disposable_reboot:b:0",
        ),
    ];
    SPECS
        .iter()
        .map(|&(n, d, required_action, raw)| {
            let params = raw
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|tok| {
                    let mut it = tok.split(':');
                    let k = it.next().unwrap_or("");
                    let kind = match it.next().unwrap_or("s") {
                        "u" => ParamType::U64,
                        "b" => ParamType::Bool,
                        _ => ParamType::Str,
                    };
                    let required = it.next() == Some("1");
                    ParamDesc {
                        name: k.into(),
                        kind,
                        required,
                        description: k.into(),
                    }
                })
                .collect();
            ActionDesc {
                name: n.into(),
                description: d.into(),
                required_action,
                params,
            }
        })
        .collect()
}

fn sp_err(e: SpaceError) -> ExecFailure {
    ExecFailure::with_detail(e.rbus_error(), e.code())
}
fn inv(d: &'static str) -> ExecFailure {
    ExecFailure::with_detail(RBusError::Invalid, d)
}
fn su(id: SpaceId) -> Value {
    Value::U64(u64::from(id.raw()))
}
fn opt_sid(req: &CallRequest, k: &str) -> Result<Option<SpaceId>, ExecFailure> {
    let Some(n) = parse_u64_arg(req, k)? else {
        return Ok(None);
    };
    let r = u32::try_from(n).map_err(|_| inv("space_invalid_id"))?;
    SpaceId::new(r).map(Some).map_err(sp_err)
}
fn req_sid(req: &CallRequest, k: &str) -> Result<SpaceId, ExecFailure> {
    opt_sid(req, k)?.ok_or_else(|| inv("missing_space_id"))
}
fn req_tid(req: &CallRequest) -> Result<u64, ExecFailure> {
    parse_u64_arg(req, "transfer_id")?.ok_or_else(|| inv("missing_transfer_id"))
}

fn enc_space(s: &SpaceRecord, locked: bool) -> Value {
    let nm = if locked {
        String::from("[locked]")
    } else {
        redact_sensitive_text(&s.name)
    };
    let vp = s.config.vpn_policy.profile_id().map_or(Value::Null, sv);
    let (u, b) = (Value::U64, Value::Bool);
    vmap![
        "schema_version" => sv(SPACES_SCHEMA); "space_id" => su(s.id); "name" => Value::Str(nm);
        "template" => sv(s.template.as_str()); "state" => sv(s.state.as_str());
        "is_disposable" => b(s.config.is_disposable); "storage_root" => sv(&s.storage_root);
        "vpn_policy" => sv(s.config.vpn_policy.as_str()); "vpn_profile_id" => vp;
        "vpn_state" => sv(s.vpn_state.as_str()); "app_count" => u(s.apps.len() as u64);
        "active_work_count" => u(s.active_work.len() as u64);
        "blocked_vpn_traffic" => u(s.blocked_vpn_traffic);
    ]
}

fn enc_prev(tid: u64, p: &TransferPreview, k: &str, v: Value, lbl: String) -> ExecSuccess {
    let u = Value::U64;
    let val = vmap![
        "schema_version" => sv(SPACES_SCHEMA); "transfer_id" => u(tid); k => v;
        "source_space_id" => su(p.source_space); "destination_space_id" => su(p.destination_space);
        "exact_bytes" => u(p.exact_bytes as u64); "payload_sha256" => sv(&p.payload_sha256_hex);
        "summary" => sv(&p.summary); "expires_tick" => u(p.expires_tick);
    ];
    (None, val, lbl)
}

fn enc_bounds(m: OsBoundaryMatrix) -> Value {
    let ls = |xs: &[&str]| Value::List(xs.iter().map(|s| sv(s)).collect());
    let b = Value::Bool;
    vmap![
        "os_enforced" => ls(m.os_enforced_boundaries());
        "visual_presentation_only" => ls(m.visual_presentation_only());
        "visual_layout_is_security_boundary" => b(false);
        "forensic_erasure_claimed" => b(FORENSIC_ERASURE_CLAIMED);
        "network_anonymity_claimed" => b(NETWORK_ANONYMITY_CLAIMED);
        "system_audit_records_preserved" => b(SYSTEM_AUDIT_RECORDS_PRESERVED);
    ]
}

fn parse_vpn(req: &CallRequest) -> Result<Option<VpnPolicy>, ExecFailure> {
    match optional_str_arg(req, "vpn_policy")? {
        None => Ok(None),
        Some("optional") => Ok(Some(VpnPolicy::Optional)),
        Some("mandatory_fail_closed") => {
            let pid = optional_str_arg(req, "vpn_profile_id")?
                .unwrap_or("")
                .into();
            Ok(Some(VpnPolicy::MandatoryFailClosed { profile_id: pid }))
        }
        Some(_) => Err(inv("invalid_vpn_policy")),
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn sp(&mut self) -> &mut SpaceRegistry {
        &mut self.contracts.spaces.registry
    }
    fn owner_for(&self, c: CallerContext, space_id: SpaceId) -> WorkspaceOwner {
        if let Some(session_id) = self.active_agent_session_id(c.subject) {
            WorkspaceOwner::Agent {
                space_id,
                session_id,
                mission_id: None,
            }
        } else if !c.is_admin {
            WorkspaceOwner::Agent {
                space_id,
                session_id: c.subject.pid,
                mission_id: None,
            }
        } else {
            WorkspaceOwner::Human { space_id }
        }
    }
    fn need_admin(&self, c: CallerContext) -> Result<(), ExecFailure> {
        if !c.is_admin || self.active_agent_session_id(c.subject).is_some() {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        Ok(())
    }
    fn s_aud(&mut self, t: u64, c: CallerContext, id: SpaceId, a: &str, ok: bool, d: &str) {
        let o = if ok {
            AuditOutcome::Allowed
        } else {
            AuditOutcome::Denied
        };
        let m = AuditMeta {
            space_id: id.raw(),
            resource_class: String::from("space"),
            ..Default::default()
        };
        let r = format!("space:{}", id.raw());
        let _ = self.record_audit_with_meta(t, c.subject, None, "spaces", a, &r, o, d, m);
    }

    pub(crate) fn exec_agent_space_list(
        &mut self,
        _c: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.sp().expire_transfers(tick);
        let (fid, locked, b, u) = (
            opt_sid(req, "space_id")?,
            self.session_locked,
            Value::Bool,
            Value::U64,
        );
        let reg = &self.contracts.spaces.registry;
        let sp: Vec<Value> = reg
            .spaces()
            .filter(|s| fid.is_none_or(|id| s.id == id))
            .map(|s| enc_space(s, locked))
            .collect();
        let mut f = vec![
            kv("schema_version", sv(SPACES_SCHEMA)),
            kv("active_space_id", su(reg.active_space_id())),
            kv("session_locked", b(locked)),
            kv("space_count", u(sp.len() as u64)),
            kv("spaces", Value::List(sp)),
            kv("forensic_erasure_claimed", b(FORENSIC_ERASURE_CLAIMED)),
            kv("network_anonymity_claimed", b(NETWORK_ANONYMITY_CLAIMED)),
            kv(
                "system_audit_records_preserved",
                b(SYSTEM_AUDIT_RECORDS_PRESERVED),
            ),
        ];
        if parse_bool_arg(req, "include_templates", false)? {
            let ts = reg
                .templates()
                .iter()
                .map(|t| vmap!["template" => sv(t.template.as_str()); "is_disposable" => b(t.is_disposable)]);
            f.push(kv("templates", Value::List(ts.collect())));
        }
        if parse_bool_arg(req, "include_boundaries", false)? {
            f.push(kv("boundaries", enc_bounds(reg.boundary_matrix())));
        }
        if parse_bool_arg(req, "include_transfers", false)? {
            let xs = reg.transfers().map(
                |t| vmap!["transfer_id" => u(t.transfer_id); "status" => sv(t.status.as_str())],
            );
            f.push(kv("transfers", Value::List(xs.collect())));
        }
        Ok((None, Value::Map(f), String::from("service:agent")))
    }

    pub(crate) fn exec_agent_space_create(
        &mut self,
        c: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let name = require_str_arg(req, "name")?;
        let raw_t = require_str_arg(req, "template")?;
        let tmpl = SpaceTemplate::parse(raw_t).ok_or_else(|| inv("invalid_space_template"))?;
        let vpn = parse_vpn(req)?;
        let bg = optional_str_arg(req, "background_tasks")?
            .map(|r| BackgroundTaskPolicy::parse(r).ok_or_else(|| inv("invalid_bg")))
            .transpose()?;
        let disp = match req.arg("is_disposable") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(v)) => Some(*v),
            _ => return Err(inv("invalid_bool")),
        };
        let ivpn = match optional_str_arg(req, "vpn_state")? {
            None => None,
            Some(r) => {
                self.need_admin(c)?;
                Some(VpnState::parse(r).ok_or_else(|| inv("invalid_vpn_state"))?)
            }
        };
        let sid = self
            .sp()
            .create_space(name, tmpl, vpn, tick)
            .map_err(sp_err)?;
        let (th, ac) = (
            optional_str_arg(req, "theme")?,
            optional_str_arg(req, "accent_color")?,
        );
        if bg.is_some() || disp.is_some() || th.is_some() || ac.is_some() {
            let mut app = self.sp().get(sid).unwrap().config.appearance.clone();
            if let Some(t) = th {
                app.theme = t.into();
            }
            if let Some(a) = ac {
                app.accent_color = a.into();
            }
            let p = SpaceTemplatePatch {
                appearance: Some(app),
                background_tasks: bg,
                is_disposable: disp,
                ..Default::default()
            };
            self.sp().update_space_config(sid, p).map_err(sp_err)?;
        }
        if let Some(vs) = ivpn {
            self.sp().set_vpn_state(sid, vs).map_err(sp_err)?;
        }
        let locked = self.session_locked;
        let val = enc_space(self.sp().get(sid).unwrap(), locked);
        self.s_aud(tick, c, sid, "space_create", true, tmpl.as_str());
        Ok((None, val, format!("space:{}", sid.raw())))
    }

    pub(crate) fn exec_agent_space_switch(
        &mut self,
        c: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let (tgt, b, u) = (req_sid(req, "space_id")?, Value::Bool, Value::U64);
        let lbl = format!("space:{}", tgt.raw());
        if let Some(rv) = optional_str_arg(req, "vpn_state")? {
            self.need_admin(c)?;
            let st = VpnState::parse(rv).ok_or_else(|| inv("invalid_vpn_state"))?;
            self.sp().set_vpn_state(tgt, st).map_err(sp_err)?;
            self.s_aud(tick, c, tgt, "vpn_state", true, st.as_str());
        }
        let own = self.owner_for(c, opt_sid(req, "caller_space_id")?.unwrap_or(tgt));
        if let Some(app) = optional_str_arg(req, "app_id")? {
            let id = optional_str_arg(req, "identity_label")?.unwrap_or(app);
            self.sp().open_app_in_space(tgt, app, id).map_err(sp_err)?;
            if let Some(rel) = optional_str_arg(req, "write_file")? {
                let d = optional_str_arg(req, "write_content")?.unwrap_or("");
                let wp = self
                    .sp()
                    .write_space_file(own, tgt, app, rel, d.as_bytes())
                    .map_err(sp_err)?;
                return ok_sp!(lbl; "space_id" => su(tgt); "written_path" => sv(&wp));
            }
        }
        if let Some(wl) = optional_str_arg(req, "start_agent_work")? {
            let wid = self.sp().start_agent_work(own, wl, tick).map_err(sp_err)?;
            return ok_sp!(lbl; "space_id" => su(tgt); "work_id" => u(wid));
        }
        if let Some(host) = optional_str_arg(req, "check_egress_host")? {
            let port = parse_u64_arg(req, "check_egress_port")?.unwrap_or(443) as u16;
            return match self.sp().authorize_network_egress(own, tgt, host, port) {
                Ok(p) => {
                    self.s_aud(tick, c, tgt, "egress_check", true, host);
                    let vp = p.via_vpn_profile.as_deref().map_or(Value::Null, sv);
                    ok_sp!(lbl; "space_id" => su(tgt); "egress_allowed" => b(true); "vpn_required" => b(p.vpn_required); "via_vpn_profile" => vp; "unencrypted_fallback_used" => b(false))
                }
                Err(e) => {
                    self.s_aud(tick, c, tgt, "egress_check", false, e.code());
                    Err(sp_err(e))
                }
            };
        }
        if parse_bool_arg(req, "update_only", false)? {
            let locked = self.session_locked;
            let s = self
                .sp()
                .get(tgt)
                .ok_or_else(|| sp_err(SpaceError::SpaceNotFound))?;
            return Ok((None, enc_space(s, locked), lbl));
        }
        let rep = self.sp().switch_space(tgt, tick).map_err(sp_err)?;
        let a = self.sp().get(tgt).unwrap();
        let (vp, vs) = (a.config.vpn_policy.as_str(), a.vpn_state.as_str());
        let fc = rep.fenced_work_ids.len() as u64;
        self.s_aud(tick, c, tgt, "space_switch", true, "switched");
        ok_sp!(lbl; "previous_space_id" => su(rep.previous_space); "active_space_id" => su(rep.active_space); "previous_state" => sv(rep.previous_state.as_str()); "fenced_work_count" => u(fc); "vpn_policy" => sv(vp); "vpn_state" => sv(vs))
    }

    pub(crate) fn exec_agent_space_lock(
        &mut self,
        c: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let sid = opt_sid(req, "space_id")?.unwrap_or(self.sp().active_space_id());
        let act = optional_str_arg(req, "action")?.unwrap_or("lock");
        if act == "unlock" {
            self.need_admin(c)?;
        }
        let f = match act {
            "lock" => self.sp().lock_space(sid, tick).map_err(sp_err)?,
            "unlock" => self
                .sp()
                .unlock_space(sid, tick)
                .map(|()| 0)
                .map_err(sp_err)?,
            "suspend" => self.sp().suspend_space(sid, tick).map_err(sp_err)?,
            "resume" => self
                .sp()
                .resume_space(sid, tick)
                .map(|()| 0)
                .map_err(sp_err)?,
            _ => return Err(inv("invalid_lock_action")),
        };
        let st = self.sp().get(sid).unwrap().state;
        self.s_aud(tick, c, sid, "space_lock", true, act);
        ok_sp!(format!("space:{}", sid.raw()); "space_id" => su(sid); "state" => sv(st.as_str()); "locked" => Value::Bool(st == SpaceLifecycleState::Locked); "fenced_work_count" => Value::U64(f as u64))
    }

    pub(crate) fn exec_agent_space_transfer(
        &mut self,
        c: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let (act, u) = (
            optional_str_arg(req, "action")?.unwrap_or("propose"),
            Value::U64,
        );
        if act == "propose" {
            let (src, dst) = (
                req_sid(req, "source_space_id")?,
                req_sid(req, "destination_space_id")?,
            );
            let kind = match optional_str_arg(req, "item_kind")? {
                None => TransferItemKind::FileCopy,
                Some(r) => TransferItemKind::parse(r).ok_or_else(|| inv("invalid_kind"))?,
            };
            let sref: String = require_str_arg(req, "source_ref")?.into();
            let dref: String = optional_str_arg(req, "destination_ref")?
                .unwrap_or(&sref)
                .into();
            let ttl = parse_u64_arg(req, "ttl_ticks")?.unwrap_or(DEFAULT_TRANSFER_TTL_TICKS);
            let data = optional_str_arg(req, "payload")?
                .unwrap_or("")
                .as_bytes()
                .to_vec();
            let p = NewTransferParams {
                source_space: src,
                destination_space: dst,
                requested_by: self.owner_for(c, src),
                item_kind: kind,
                label: require_str_arg(req, "label")?.into(),
                source_ref: sref,
                destination_ref: dref,
                payload: data,
                now_tick: tick,
                expires_tick: tick.saturating_add(ttl),
            };
            let (tid, pv) = self.sp().propose_transfer(p).map_err(sp_err)?;
            self.s_aud(tick, c, src, "space_transfer_propose", true, "pending");
            return Ok(enc_prev(
                tid,
                &pv,
                "status",
                sv("pending_approval"),
                format!("space_transfer:{tid}"),
            ));
        }
        let tid = req_tid(req)?;
        let lbl = format!("space_transfer:{tid}");
        match act {
            "preview" => {
                let pv = self.sp().preview_transfer(tid, tick).map_err(sp_err)?;
                Ok(enc_prev(
                    tid,
                    &pv,
                    "preview_acknowledged",
                    Value::Bool(true),
                    lbl,
                ))
            }
            "approve" => {
                let dig = require_str_arg(req, "expected_sha256")?;
                let tx = self.sp().get_transfer(tid);
                let dst = tx
                    .ok_or_else(|| sp_err(SpaceError::TransferNotFound))?
                    .destination_space;
                let appr = self.owner_for(c, dst);
                let u_nm = if self.active_user.is_empty() {
                    "admin"
                } else {
                    &self.active_user
                };
                let who = String::from(u_nm);
                self.sp()
                    .approve_transfer(tid, appr, &who, dig, tick)
                    .map_err(sp_err)?;
                self.s_aud(tick, c, dst, "space_transfer_approve", true, "approved");
                ok_sp!(lbl; "transfer_id" => u(tid); "status" => sv("approved"); "approved_by_human" => sv(&who))
            }
            "deliver" => {
                let r = self.sp().deliver_transfer(tid, tick).map_err(sp_err)?;
                self.s_aud(
                    tick,
                    c,
                    r.destination_space,
                    "space_transfer_deliver",
                    true,
                    "ok",
                );
                ok_sp!(lbl; "transfer_id" => u(tid); "status" => sv("delivered"); "destination_space_id" => su(r.destination_space); "exact_bytes" => u(r.exact_bytes as u64))
            }
            "reject" => {
                self.sp().reject_transfer(tid, tick).map_err(sp_err)?;
                ok_sp!(lbl; "transfer_id" => u(tid); "status" => sv("rejected"))
            }
            _ => Err(inv("invalid_transfer_action")),
        }
    }

    pub(crate) fn exec_agent_space_delete(
        &mut self,
        c: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.need_admin(c)?;
        let (b, u) = (Value::Bool, Value::U64);
        if parse_bool_arg(req, "reconcile_disposable_reboot", false)? {
            let snap = self.audit.entries().to_vec();
            let rep = self
                .sp()
                .reconcile_disposable_guest_after_reboot(&snap, tick);
            let seqs: Vec<Value> = rep
                .preserved_system_audit_entries
                .iter()
                .map(|e| u(e.seq))
                .collect();
            return ok_sp!("spaces:disposable_reboot_cleanup".into();
                "cleaned_count" => u(rep.cleaned_spaces.len() as u64);
                "preserved_system_audit_count" => u(seqs.len() as u64);
                "preserved_system_audit_seqs" => Value::List(seqs);
                "forensic_erasure_claimed" => b(rep.forensic_erasure_claimed);
                "network_anonymity_claimed" => b(rep.network_anonymity_claimed);
                "system_audit_records_preserved" => b(rep.system_audit_records_preserved));
        }
        let sid = req_sid(req, "space_id")?;
        let cln = self.sp().delete_space(sid, tick).map_err(sp_err)?;
        self.s_aud(tick, c, sid, "space_delete", true, "deleted");
        let kept = self
            .audit
            .entries()
            .iter()
            .filter(|e| e.space_id == sid.raw())
            .count() as u64;
        ok_sp!(format!("space:{}", sid.raw()); "space_id" => su(sid); "deleted" => b(true); "purged_storage_files" => u(cln.purged_storage_files as u64); "preserved_system_audit_count" => u(kept); "forensic_erasure_claimed" => b(FORENSIC_ERASURE_CLAIMED); "system_audit_records_preserved" => b(SYSTEM_AUDIT_RECORDS_PRESERVED))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::mock_fs::MockFs;
    use crate::engine::{BOOT_GEN, BrokerEngine, CallerContext};
    use rustic_rbus::{
        AutonomyMode, CallResponse, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    fn go(e: &mut BrokerEngine<MockFs>, adm: bool, act: &str, spec: &str, t: u64) -> CallResponse {
        let pid = if adm { 1 } else { 77 };
        let who = CallerContext {
            subject: SubjectId::new(BOOT_GEN, pid),
            is_admin: adm,
        };
        let args = spec
            .split(';')
            .filter(|s| !s.is_empty())
            .map(|p| {
                let (k, r) = p.split_once('=').unwrap();
                let v = if let Some(n) = r.strip_prefix("u:") {
                    Value::U64(n.parse().unwrap())
                } else if let Some(b) = r.strip_prefix("b:") {
                    Value::Bool(b == "true")
                } else {
                    sv(r)
                };
                (String::from(k), v)
            })
            .collect();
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
    fn broker_spaces_isolation_vpn_drop_transfer_and_disposable_reboot_clean_edition() {
        let mut e = BrokerEngine::new(MockFs::new());
        let d = e.schema.describe("agent").expect("agent schema");
        for a in [
            "space_list",
            "space_create",
            "space_switch",
            "space_lock",
            "space_transfer",
            "space_delete",
        ] {
            assert!(d.actions.iter().any(|x| x.name == a), "missing {a}");
        }
        let adm = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 1),
            is_admin: true,
        };
        let g = GrantIssuePayload {
            subject: SubjectId::new(BOOT_GEN, 77),
            scope: ResourceScope::service("agent").unwrap(),
            actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(50_000),
            snapshot_name: None,
        };
        e.handle_grant_issue(adm, g, 1).unwrap();
        let u64v = |r: &CallResponse, k| r.payload.get(k).and_then(Value::as_u64).unwrap();
        let st = |e: &mut BrokerEngine<MockFs>, a, act, s: &str, t| go(e, a, act, s, t).status;

        let wr = go(&mut e, true, "space_create", "name=Work;template=work", 10);
        let gr = go(
            &mut e,
            true,
            "space_create",
            "name=Guest;template=guest",
            11,
        );
        let (wid, gid) = (u64v(&wr, "space_id"), u64v(&gr, "space_id"));
        assert_eq!((wr.status, gr.status), (Ok(()), Ok(())));

        let sw_w = format!("space_id=u:{wid}");
        let wk_s = format!("space_id=u:{wid};start_agent_work=sync");
        let eg_s = format!("space_id=u:{wid};check_egress_host=api.corp.internal");
        let vc_s = format!("space_id=u:{wid};vpn_state=connected;update_only=b:true");
        let vd_s = format!("space_id=u:{wid};vpn_state=disconnected;update_only=b:true");
        assert_eq!(st(&mut e, true, "space_switch", &sw_w, 12), Ok(()));
        assert_eq!(st(&mut e, false, "space_switch", &wk_s, 13), Ok(()));
        let d1 = go(&mut e, true, "space_switch", &eg_s, 14);
        assert_eq!(
            d1.payload.get("error"),
            Some(&sv("space_vpn_required_traffic_blocked"))
        );
        assert_eq!(st(&mut e, true, "space_switch", &vc_s, 15), Ok(()));
        assert_eq!(st(&mut e, true, "space_switch", &eg_s, 16), Ok(()));
        assert_eq!(st(&mut e, true, "space_switch", &vd_s, 16), Ok(()));
        assert_eq!(
            st(&mut e, true, "space_switch", &eg_s, 16),
            Err(RBusError::Denied)
        );

        let sw = go(&mut e, true, "space_switch", "space_id=u:1", 17);
        assert_eq!((sw.status, u64v(&sw, "fenced_work_count")), (Ok(()), 1));
        let cw_s =
            format!("space_id=u:1;caller_space_id=u:{wid};app_id=n;write_file=l;write_content=x");
        let cw = go(&mut e, false, "space_switch", &cw_s, 18);
        assert_eq!(
            cw.payload.get("error"),
            Some(&sv("space_cross_space_write_blocked"))
        );

        let lk = format!("space_id=u:{wid};action=lock");
        let ul = format!("space_id=u:{wid};action=unlock");
        assert_eq!(st(&mut e, true, "space_lock", &lk, 19), Ok(()));
        assert_eq!(
            st(&mut e, true, "space_switch", &sw_w, 19),
            Err(RBusError::Denied)
        );
        assert_eq!(st(&mut e, true, "space_lock", &ul, 19), Ok(()));

        let pr_s = format!(
            "action=propose;source_space_id=u:{wid};destination_space_id=u:1;label=R;source_ref=/d/r;payload=ok;ttl_ticks=u:50"
        );
        let pr = go(&mut e, true, "space_transfer", &pr_s, 20);
        let tid = u64v(&pr, "transfer_id");
        let sha = pr
            .payload
            .get("payload_sha256")
            .and_then(Value::as_str)
            .unwrap();
        let pv = format!("action=preview;transfer_id=u:{tid}");
        let ap = format!("action=approve;transfer_id=u:{tid};expected_sha256={sha}");
        let dl = format!("action=deliver;transfer_id=u:{tid}");
        assert_eq!(st(&mut e, true, "space_transfer", &pv, 21), Ok(()));
        assert_eq!(
            st(&mut e, false, "space_transfer", &ap, 22),
            Err(RBusError::Denied)
        );
        assert_eq!(st(&mut e, true, "space_transfer", &ap, 23), Ok(()));
        assert_eq!(st(&mut e, true, "space_transfer", &dl, 24), Ok(()));

        let ex_s = format!(
            "action=propose;source_space_id=u:{wid};destination_space_id=u:1;label=E;source_ref=/d/e;payload=x;ttl_ticks=u:5"
        );
        let eid = u64v(
            &go(&mut e, true, "space_transfer", &ex_s, 25),
            "transfer_id",
        );
        let ep = format!("action=preview;transfer_id=u:{eid}");
        assert_eq!(
            st(&mut e, true, "space_transfer", &ep, 31),
            Err(RBusError::Expired)
        );

        let cln = go(
            &mut e,
            true,
            "space_delete",
            "reconcile_disposable_reboot=b:true",
            32,
        );
        assert_eq!((cln.status, u64v(&cln, "cleaned_count")), (Ok(()), 1));
        assert!(u64v(&cln, "preserved_system_audit_count") >= 1);
        assert!(
            e.contracts
                .spaces
                .registry
                .get(SpaceId(gid as u32))
                .is_none()
        );

        e.contracts.reset_on_lock();
        let ls = go(
            &mut e,
            true,
            "space_list",
            "include_boundaries=b:true;include_templates=b:true",
            33,
        );
        assert_eq!(
            ls.payload.get("forensic_erasure_claimed"),
            Some(&Value::Bool(false))
        );
    }
}
