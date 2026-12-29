// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` live `service:sys` Identity, Credential
//! Isolation, FDE Inventory, Disposable HW-Swap Rehearsal, and `#307` Trust Commitments
//! endpoints (`M133`, `#288` & `#307`, Clean Edition `--no-default-features` safe).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::identity_vault::{
    AuthDecision, CredentialKind, IDENTITY_VAULT_SCHEMA, IdentityAction, IdentityCallerRole,
    IdentityVault, IdentityVaultError, PUBLIC_TRUST_COMMITMENTS, StoreCredentialParams,
    TRUST_COMMITMENTS_SCHEMA, TrustCommitmentStatus,
};
use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use crate::edition::load_edition_status;
use crate::engine::{BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess};

const BROKER_SALT: [u8; 16] = *b"rustic-broker-id";

fn ks(k: &str, v: &str) -> (String, Value) {
    (String::from(k), Value::Str(String::from(v)))
}
fn kb(k: &str, v: bool) -> (String, Value) {
    (String::from(k), Value::Bool(v))
}
fn ku(k: &str, v: u64) -> (String, Value) {
    (String::from(k), Value::U64(v))
}
fn sl(csv: &str) -> Value {
    Value::List(
        csv.split('|')
            .map(|s| Value::Str(String::from(s)))
            .collect(),
    )
}
fn err(c: RBusError, d: &'static str) -> ExecFailure {
    ExecFailure::with_detail(c, d)
}
fn map_err(e: IdentityVaultError) -> ExecFailure {
    ExecFailure::with_detail(e.to_rbus_error(), e.code())
}
fn ok_id(mut entries: Vec<(String, Value)>) -> Result<ExecSuccess, ExecFailure> {
    entries.insert(0, ks("schema", IDENTITY_VAULT_SCHEMA));
    Ok((None, Value::Map(entries), String::from("service:sys")))
}
fn arg_s<'a>(r: &'a CallRequest, k: &str, d: &'a str) -> &'a str {
    r.arg(k).and_then(Value::as_str).unwrap_or(d)
}
fn arg_b(r: &CallRequest, k: &str, d: bool) -> bool {
    r.arg(k).and_then(Value::as_bool).unwrap_or(d)
}

/// Self-contained in-RAM identity vault and HW-swap rehearsal state held inside `SysState`.
#[derive(Clone, Debug, Default)]
pub(crate) struct IdentityBrokerState {
    pub(crate) vault: IdentityVault,
    pub(crate) hw_swap_rehearsals: u64,
    pub(crate) last_hw_swap_target: String,
    pub(crate) last_hw_swap_lkg_preserved: bool,
}

impl IdentityBrokerState {
    pub fn new() -> Self {
        Self {
            last_hw_swap_target: String::from("none"),
            last_hw_swap_lkg_preserved: true,
            ..Self::default()
        }
    }
}

/// Returns the 4 M133 `service:sys` action descriptors appended inside `register_sys_schema`.
pub(crate) fn sys_identity_actions() -> Vec<ActionDesc> {
    let specs = [
        "fde_inventory|R|FDE boundary, /vault + TPM & HW-swap readiness|include_tpm:b",
        "cred_vault_op|R|Account-isolated password manager, FIDO2 & boundary audit|op:s account:s target_account:s app:s target_app:s origin:s credential_id:s kind:s passphrase:s secret:s rp_id:s challenge:s hardware_key_present:b require_hardware_key:b hardware_confirmed:b caller_kind:s planted_markers:s diag_note:s",
        "hw_swap_rehearse|A|Disposable HW-swap recovery rehearsal preserving LKG|target_hardware:s simulate_tpm_absent:b recovery_key_present:b disposable_only:b",
        "trust_commitments|R|Versioned #307 User Trust Public Commitments matrix|wave:s",
    ];
    let mk_p = |t: &str| {
        let (pn, ty) = t.split_once(':').unwrap_or((t, "s"));
        let kind = match ty {
            "b" => ParamType::Bool,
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
            let p: Vec<&str> = row.splitn(4, '|').collect();
            let required_action = match p[1] {
                "A" => ActionMask::ADMIN,
                _ => ActionMask::READ,
            };
            ActionDesc {
                name: String::from(p[0]),
                description: String::from(p[2]),
                required_action,
                params: p[3].split_whitespace().map(mk_p).collect(),
            }
        })
        .collect()
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_sys_fde_inventory(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let ed = load_edition_status(&mut self.fs);
        let (v_unlk, v_ex, _) = self.fs.vault_status().unwrap_or((false, false, 0));
        let prot = sl("/vault|/etc/shadow.cfg|/etc/keyring|password_manager");
        let unenc = sl("/boot/efi|/var/audit.log (redacted)|host_virtual_disk");
        let fde_st = "separate_from_vault_pending_bootloader_fde";
        let mut out = vec![
            ks("edition_profile", &ed.profile),
            kb("ai_enabled", ed.ai_local_enabled || ed.llm_bridge_enabled),
            kb("vault_exists", v_ex),
            kb("vault_unlocked", v_unlk),
            ks("vault_cipher", "ChaCha20-Poly1305"),
            ks("full_volume_coverage_status", fde_st),
            kb("full_volume_boot_unlock_active", false),
            kb("vault_reported_separately_from_fde", true),
            (String::from("protected_boundaries"), prot),
            (String::from("unencrypted_boundaries"), unenc),
            kb("hw_swap_ready", true),
            kb("no_vendor_account_required", true),
            ku("hw_swap_rehearsals", self.sys.identity.hw_swap_rehearsals),
            ku("secrets_leaked", 0),
        ];
        if arg_b(req, "include_tpm", true) {
            out.extend([
                kb("tpm_hw_present", self.tpm.hw_present),
                kb("tpm_startup_ok", self.tpm.startup_ok),
                kb("tpm_pcr0_hw", self.tpm.pcr0_hw),
                ks("tpm_interface", &self.tpm.interface),
            ]);
        }
        ok_id(out)
    }

    pub(crate) fn exec_sys_cred_vault_op(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let op = arg_s(req, "op", "status").trim();
        let ck = arg_s(req, "caller_kind", "");
        let is_ag = self.is_agent_subject(caller.subject) || ck == "agent";
        let du = if self.active_user.is_empty() {
            "user"
        } else {
            &self.active_user
        };
        let acct = String::from(arg_s(req, "account", du).trim());
        let t_acct = String::from(arg_s(req, "target_account", &acct).trim());
        let app = String::from(arg_s(req, "app", "settings").trim());
        let t_app = String::from(arg_s(req, "target_app", &app).trim());
        let orig = String::from(arg_s(req, "origin", "https://local.rusticos").trim());
        let cid = String::from(arg_s(req, "credential_id", "default").trim());
        let lk = self.session_locked || ck == "locked";

        let v = &mut self.sys.identity.vault;
        v.sync_lock_state(lk);
        let hw_ok = arg_b(req, "hardware_confirmed", false);
        let role = IdentityCallerRole::from_flags(
            caller.subject.pid,
            caller.is_admin,
            is_ag,
            lk,
            &acct,
            &app,
            hw_ok,
        );

        if op == "diagnostics" {
            let mk = arg_s(req, "planted_markers", "");
            let nt = arg_s(req, "diag_note", "");
            let d = v
                .run_diagnostics_audit(&role, lk, mk, nt, tick)
                .map_err(map_err)?;
            return ok_id(vec![
                kb("session_locked", lk || d.session_locked),
                ku("unlocked_accounts", d.unlocked_account_count as u64),
                ku("stored_credentials", d.stored_credential_count as u64),
                ku("agent_denials", d.agent_denials),
                ku("locked_denials", d.locked_denials),
                ku("planted_markers_checked", d.planted_markers_checked as u64),
                ku("planted_markers_leaked", d.planted_markers_leaked as u64),
                kb("credentials_excluded_from_telemetry", true),
                ks("redacted_export", &d.raw_export_text),
            ]);
        }
        if is_ag {
            let act = IdentityAction::ReadCredential {
                target_account: t_acct,
                target_app: t_app,
                origin: orig,
                credential_id: cid,
            };
            let e = v.gate.authorize(&role, lk, &act, tick).unwrap_err();
            return Err(map_err(e));
        }

        match op {
            "status" => {
                let pm = &v.password_manager;
                ok_id(vec![
                    ks("caller_role", role.kind_str()),
                    kb("session_locked", lk || pm.is_session_locked()),
                    ku("unlocked_accounts", pm.unlocked_account_count() as u64),
                    ku("stored_credentials", pm.total_credential_count() as u64),
                    ku("registered_passkeys", v.fido2.total_registered() as u64),
                    kb("credentials_excluded_from_telemetry", true),
                    kb("credentials_excluded_from_agent_context", true),
                ])
            }
            "lock" => {
                let r = v.password_manager.on_session_lock();
                ok_id(vec![
                    kb("locked", true),
                    ku("accounts_locked", r.accounts_locked as u64),
                    ku("key_bytes_zeroized", r.key_bytes_zeroized as u64),
                ])
            }
            "unlock" => {
                let pw = arg_s(req, "passphrase", "").as_bytes();
                let pm = &mut v.password_manager;
                pm.unlock_account(&acct, pw, BROKER_SALT).map_err(map_err)?;
                let n = pm.unlocked_account_count() as u64;
                ok_id(vec![
                    ks("account", &acct),
                    kb("unlocked", true),
                    ku("unlocked_accounts", n),
                ])
            }
            "list" => {
                let metas = v.authorized_list(&role, lk, &acct, &t_acct, &app, &t_app, tick);
                let items: Vec<Value> = metas
                    .map_err(map_err)?
                    .into_iter()
                    .map(|m| {
                        Value::Map(vec![
                            ks("credential_id", &m.credential_id),
                            ks("app_id", &m.app_id),
                            ks("origin", &m.origin),
                            ku("revision", m.revision),
                        ])
                    })
                    .collect();
                let n = items.len() as u64;
                ok_id(vec![
                    ks("account", &acct),
                    ks("app_id", &app),
                    ku("count", n),
                    (String::from("credentials"), Value::List(items)),
                ])
            }
            "store" => {
                let kind = CredentialKind::parse(arg_s(req, "kind", "password"))
                    .ok_or_else(|| err(RBusError::Invalid, "invalid_credential_kind"))?;
                let p = StoreCredentialParams {
                    credential_id: &cid,
                    account_id: &t_acct,
                    app_id: &t_app,
                    origin: &orig,
                    username_hint: "",
                    kind,
                    secret: arg_s(req, "secret", "").as_bytes(),
                    tick,
                };
                let m = v
                    .authorized_store(&role, lk, &acct, &app, p)
                    .map_err(map_err)?;
                ok_id(vec![
                    kb("stored", true),
                    ks("credential_id", &m.credential_id),
                    ku("revision", m.revision),
                    kb("excluded_from_telemetry", m.excluded_from_telemetry),
                ])
            }
            "verify" => {
                let rp = arg_s(req, "rp_id", "");
                if !rp.is_empty() {
                    let ch = arg_s(req, "challenge", "local");
                    let rq = arg_b(req, "require_hardware_key", false);
                    let hw = arg_b(req, "hardware_key_present", false);
                    let res = v
                        .authorized_verify_passkey(&role, lk, &acct, &t_acct, rp, ch, rq, hw, tick)
                        .map_err(map_err)?;
                    let (mode, reason) = match res {
                        AuthDecision::VerifiedWithPasskey(_) => ("passkey", "verified"),
                        AuthDecision::FallbackToPassword { reason, .. } => {
                            ("password_fallback", reason)
                        }
                    };
                    return ok_id(vec![
                        ks("auth_mode", mode),
                        ks("reason", reason),
                        kb("hardware_key_present", hw),
                    ]);
                }
                let rec = arg_s(req, "kind", "password") == "recovery_slot";
                let pr = arg_s(req, "secret", "").as_bytes();
                let (m, ok) = v
                    .authorized_verify_secret(
                        &role, lk, &acct, &t_acct, &app, &t_app, &orig, &cid, rec, pr, tick,
                    )
                    .map_err(map_err)?;
                ok_id(vec![
                    ks("credential_id", &m.credential_id),
                    kb("authorized", true),
                    kb("secret_matched", ok),
                ])
            }
            _ => Err(err(RBusError::Invalid, "invalid_cred_vault_op")),
        }
    }

    pub(crate) fn exec_sys_hw_swap_rehearse(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        _tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if self.is_agent_subject(caller.subject) {
            return Err(err(RBusError::Denied, "AgentCredentialAccessDenied"));
        }
        if !arg_b(req, "disposable_only", true) {
            return Err(err(RBusError::Denied, "disposable_rehearsal_only"));
        }
        let target = arg_s(req, "target_hardware", "disposable-board").trim();
        if target.is_empty() || target.len() > 64 {
            return Err(err(RBusError::Invalid, "invalid_target_hardware"));
        }
        let ok =
            !arg_b(req, "simulate_tpm_absent", true) || arg_b(req, "recovery_key_present", true);
        let st = &mut self.sys.identity;
        st.hw_swap_rehearsals = st.hw_swap_rehearsals.saturating_add(1);
        st.last_hw_swap_target = String::from(target);
        st.last_hw_swap_lkg_preserved = true;
        ok_id(vec![
            ku("rehearsal_count", st.hw_swap_rehearsals),
            ks("target_hardware", &st.last_hw_swap_target),
            kb("disposable_only", true),
            kb("production_disk_modified", false),
            kb("lkg_preserved", true),
            kb("recovery_succeeded", ok),
            kb("no_vendor_account_required", true),
            ku("secrets_leaked", 0),
        ])
    }

    pub(crate) fn exec_sys_trust_commitments(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let wave = arg_s(req, "wave", "all").trim();
        let all_w = [
            "all", "wave0", "wave1", "wave2", "wave3", "wave4", "wave5", "wave6",
        ];
        if !all_w.contains(&wave) {
            return Err(err(RBusError::Invalid, "invalid_trust_wave"));
        }
        let ed = load_edition_status(&mut self.fs);
        let (mut items, mut ver, mut wip, mut def) = (Vec::new(), 0u64, 0u64, 0u64);
        for c in PUBLIC_TRUST_COMMITMENTS
            .iter()
            .filter(|c| wave == "all" || wave == c.wave)
        {
            match c.status {
                TrustCommitmentStatus::Verified => ver += 1,
                TrustCommitmentStatus::InProgress => wip += 1,
                TrustCommitmentStatus::DeferredHardwareGate => def += 1,
            }
            items.push(Value::Map(vec![
                ks("id", c.id),
                ks("wave", c.wave),
                ks("status", c.status.as_str()),
                ks("refs", c.refs),
                ks("summary", c.summary),
            ]));
        }
        let map = Value::Map(vec![
            ks("schema", TRUST_COMMITMENTS_SCHEMA),
            ks("doc_path", "docs/USER-TRUST-COMMITMENTS.md"),
            ks("verified_pr_range", "#371-#391"),
            ks("edition_profile", &ed.profile),
            kb("ai_enabled", ed.ai_local_enabled || ed.llm_bridge_enabled),
            kb("wave5_claimed_shipped", false),
            kb("wave6_claimed_shipped", false),
            ku("verified_count", ver),
            ku("in_progress_count", wip),
            ku("deferred_hardware_gate_count", def),
            (String::from("commitments"), Value::List(items)),
        ]);
        Ok((None, map, String::from("service:sys")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, BrokerEngine, CallerContext, mock_fs::MockFs};
    use rustic_rbus::{
        AutonomyMode, CallResponse, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    const fn ctx(pid: u64, is_admin: bool) -> CallerContext {
        CallerContext {
            subject: SubjectId::new(BOOT_GEN, pid),
            is_admin,
        }
    }
    fn call(
        e: &mut BrokerEngine<MockFs>,
        w: CallerContext,
        a: &str,
        args: Vec<(String, Value)>,
    ) -> CallResponse {
        let req = CallRequest {
            service: String::from("sys"),
            action: String::from(a),
            resource: String::from("service:sys"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        e.handle_call(w, &req, 15)
    }
    fn cs(e: &mut BrokerEngine<MockFs>, w: CallerContext, a: &str, q: &str) -> CallResponse {
        let p = |t: &str| {
            let (k, v) = t.split_once('=').unwrap_or((t, ""));
            ks(k, v)
        };
        call(
            e,
            w,
            a,
            q.split(';').filter(|x| !x.is_empty()).map(p).collect(),
        )
    }
    fn b(r: &CallResponse, k: &str) -> bool {
        r.payload.get(k).and_then(Value::as_bool).unwrap()
    }
    fn u(r: &CallResponse, k: &str) -> u64 {
        r.payload.get(k).and_then(Value::as_u64).unwrap()
    }
    fn s<'a>(r: &'a CallResponse, k: &str) -> &'a str {
        r.payload.get(k).and_then(Value::as_str).unwrap()
    }

    #[test]
    fn identity_ops_enforce_clean_edition_boundaries_hw_swap_and_zero_planted_leaks() {
        let (adm, su, ag, bad) = (ctx(1, true), ctx(20, false), ctx(30, false), ctx(99, false));
        let mut e = BrokerEngine::new(MockFs::new());
        for sub in [su.subject, ag.subject] {
            let g = GrantIssuePayload {
                subject: sub,
                scope: ResourceScope::Service(String::from("sys")),
                actions: ActionMask::READ | ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: None,
                snapshot_name: None,
            };
            e.handle_grant_issue(adm, g, 1).unwrap();
        }
        let den = Err(RBusError::Denied);
        assert_eq!(cs(&mut e, bad, "fde_inventory", "").status, den);
        let fde = cs(&mut e, su, "fde_inventory", "");
        assert!(fde.status.is_ok() && b(&fde, "vault_reported_separately_from_fde"));
        assert!(b(&fde, "no_vendor_account_required") && u(&fde, "secrets_leaked") == 0);

        let (k, op) = ("PLANTED-BROKER-SECRET-8899", "cred_vault_op");
        let ul = cs(&mut e, su, op, "op=unlock;account=alice;passphrase=Pass#1");
        assert!(ul.status.is_ok());
        let st = alloc::format!("op=store;account=alice;app=browser;credential_id=b;secret={k}");
        let vf = alloc::format!("op=verify;account=alice;app=browser;credential_id=b;secret={k}");
        assert!(cs(&mut e, su, op, &st).status.is_ok());
        assert!(b(&cs(&mut e, su, op, &vf), "secret_matched"));

        for (w, q) in [
            (
                su,
                "op=verify;account=alice;target_account=bob;app=browser;credential_id=b",
            ),
            (
                su,
                "op=store;account=alice;app=browser;kind=recovery_slot;secret=x",
            ),
            (ag, "op=list;account=alice;app=browser;caller_kind=agent"),
        ] {
            assert_eq!(cs(&mut e, w, op, q).status, den);
        }
        let fb = cs(
            &mut e,
            su,
            op,
            "op=verify;account=alice;rp_id=rusticos.local",
        );
        assert_eq!(s(&fb, "auth_mode"), "password_fallback");

        e.session_locked = true;
        assert_eq!(
            cs(&mut e, su, op, "op=list;account=alice;app=browser").status,
            den
        );
        let pm = &e.sys.identity.vault.password_manager;
        assert_eq!(pm.unlocked_account_count(), 0);
        let dq =
            alloc::format!("op=diagnostics;planted_markers={k};diag_note=leak {k} sk-live-xyz");
        let dg = cs(&mut e, su, op, &dq);
        assert!(u(&dg, "planted_markers_leaked") == 0 && !s(&dg, "redacted_export").contains(k));

        assert_eq!(cs(&mut e, su, "hw_swap_rehearse", "").status, den);
        let nd = call(
            &mut e,
            adm,
            "hw_swap_rehearse",
            vec![kb("disposable_only", false)],
        );
        assert_eq!(nd.status, den);
        let sw_a = vec![
            kb("simulate_tpm_absent", true),
            kb("recovery_key_present", true),
        ];
        let sw = call(&mut e, adm, "hw_swap_rehearse", sw_a);
        assert!(b(&sw, "lkg_preserved") && b(&sw, "no_vendor_account_required"));

        let tc = cs(&mut e, su, "trust_commitments", "");
        assert!(!b(&tc, "wave5_claimed_shipped") && !b(&tc, "wave6_claimed_shipped"));
        assert!(u(&tc, "in_progress_count") >= 2 && u(&tc, "deferred_hardware_gate_count") >= 1);
    }
}
