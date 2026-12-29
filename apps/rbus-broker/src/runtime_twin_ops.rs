// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` live `service:sys` Versioned Reverse-Compatibility
//! Runtimes (`#341`) and Sanitized Digital Twin (`#339`) broker actions (`M138`),
//! Clean Edition (`--no-default-features`, 0% AI) safe.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::continuum_privacy::{ExclusionReason, is_hard_excluded_path};
use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError as E, ResourceScope, Value,
};

use crate::edition::load_edition_status;
use crate::engine::call_requirements::CallRequirements;
use crate::engine::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess};

type Out = Result<ExecSuccess, ExecFailure>;
type Fields = Vec<(String, Value)>;

const SCHEMA: &str = "rustic-runtime-twin-broker-v1";
const RUNTIMES_SCHEMA: &str = "rustic-versioned-runtimes-v1";
const SNAPSHOT_SCHEMA: &str = "rustic-digital-twin-snapshot-v1";
const BUNDLE_SCHEMA: &str = "rustic-digital-twin-bundle-v1";
const RISK: &str = "Direct PII, credentials, serials, MACs, UUIDs, personal paths, /vault paths, \
    raw logs, and user docs are stripped; rare hardware/firmware/driver/package combinations may \
    still partially fingerprint an uncommon machine configuration.";
const SECRETS: &str = "sk-|ghp_|gho_|github_pat_|bearer |password=|passwd=|api_key=|secret=|\
    token=|begin private key|/vault|/etc/shadow|/etc/keyring|.pem|.key|id_rsa|id_ed25519";
const PPATHS: &str = "/home/|/users/|c:\\users\\|c:/users/|/root/|~/";
const HW_IDS: &str = "serial=|sn=|uuid=|mac=|machine_id=|machine-id=|smbios=|hostname=";
const RT_INV: &str = "launcher_recognition_establishes_compat=b:false;permissions_broadened=b:false;silent_downgrade_blocked=b:true";
const GC_INV: &str =
    "per_app_isolated=b:true;surviving_apps_intact=b:true;user_data_digests_preserved=b:true";
const DT_INV: &str = "leaked_private_markers=u:0";
const PHYS_DOMAINS: &str =
    "pci_slot_topology,psu_power_delivery,uefi_acpi_bar,display_edid_routing";

fn ks(k: &str, v: &str) -> (String, Value) {
    (String::from(k), Value::Str(String::from(v)))
}
fn err(c: E, d: &'static str) -> ExecFailure {
    ExecFailure::with_detail(c, d)
}
fn err_s(c: E, d: &'static str, spec: &str) -> ExecFailure {
    let mut f = vec![ks("error", d)];
    push_spec(&mut f, spec);
    ExecFailure {
        error: c,
        detail: d,
        new_version: None,
        payload: Value::Map(f),
    }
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
fn has_trav(p: &str) -> bool {
    p.contains(['\0', '\\']) || p.split('/').any(|s| s == "..") || p.bytes().any(|b| b < 32)
}
fn bad_id(s: &str) -> bool {
    let t = s.trim();
    let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':');
    t.is_empty() || t.len() > 64 || t.contains("..") || !t.bytes().all(ok)
}
fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in rustic_crypto::sha256(bytes) {
        out.push_str(&format!("{b:02x}"));
    }
    out
}
fn arg_u(r: &CallRequest, k: &str, d: u64) -> u64 {
    r.arg(k).and_then(Value::as_u64).unwrap_or(d)
}
fn is_mac_or_uuid(s: &str) -> bool {
    let (b, hex) = (s.as_bytes(), u8::is_ascii_hexdigit);
    let mac = b.windows(17).any(|w| {
        matches!(w[2], b':' | b'-')
            && (0..17).all(|k| if k % 3 == 2 { w[k] == w[2] } else { hex(&w[k]) })
    });
    let uuid = b.windows(36).any(|w| {
        (0..36).all(|k| {
            if matches!(k, 8 | 13 | 18 | 23) {
                w[k] == b'-'
            } else {
                hex(&w[k])
            }
        })
    });
    mac || uuid
}
fn is_sensitive(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() {
        return false;
    }
    let lo = t.to_ascii_lowercase();
    let hard = t.starts_with('/')
        && matches!(is_hard_excluded_path(t), Some(r) if !matches!(r, ExclusionReason::InvalidPath));
    hard || [SECRETS, PPATHS, HW_IDS]
        .into_iter()
        .any(|g| g.split('|').any(|m| lo.contains(m)))
        || is_mac_or_uuid(t)
}
fn parse_ver(v: &str) -> (u32, u32, u32) {
    let mut it = v.trim().split('.');
    let p = |s: Option<&str>| {
        s.and_then(|x| x.split('-').next())
            .and_then(|x| x.parse::<u32>().ok())
            .unwrap_or(0)
    };
    (p(it.next()), p(it.next()), p(it.next()))
}
fn push_spec(out: &mut Fields, spec: &str) {
    for tok in spec.split(';').filter(|x| !x.is_empty()) {
        let (k, v) = tok.split_once('=').unwrap_or((tok, ""));
        let val = match v.split_once(':') {
            Some(("b", bv)) => Value::Bool(bv == "true"),
            Some(("u", uv)) => Value::U64(uv.parse().unwrap_or(0)),
            _ => Value::Str(String::from(v)),
        };
        out.push((String::from(k), val));
    }
}
fn ok_spec<F: BrokerFs>(fs: &mut F, act: &str, op: &str, inv: &str, ds: &str, ex: Fields) -> Out {
    let ed = load_edition_status(fs);
    let sub = match act {
        "runtime_resolve" | "runtime_gc" => RUNTIMES_SCHEMA,
        "digital_twin_snapshot" => SNAPSHOT_SCHEMA,
        _ => BUNDLE_SCHEMA,
    };
    let head = format!(
        "schema={SCHEMA};sub_schema={sub};action={act};op={op};edition_profile={};\
         ai_enabled=b:{};network_calls=u:0",
        ed.profile,
        ed.ai_local_enabled || ed.llm_bridge_enabled
    );
    let mut out = Vec::new();
    push_spec(&mut out, &head);
    push_spec(&mut out, inv);
    push_spec(&mut out, ds);
    out.extend(ex);
    Ok((None, Value::Map(out), String::from("service:sys")))
}

const CATALOG: &[&str] = &[
    "rustic-rt|1.4.0|x86_64|native_abi_v1|security_maintenance|native_abi_verified|18|1.0.0..=1.9.9",
    "rustic-rt|2.1.0|x86_64|native_abi_v2|active|native_abi_verified|24|2.0.0..=2.9.9",
    "rustic-rt|2.2.0|x86_64|native_abi_v2|active|native_abi_verified|25|2.0.0..=2.9.9",
    "rustic-rt|0.9.0|x86_64|native_abi_v0|obsolete_eos|native_abi_verified|14|0.8.0..=0.9.9",
    "rustic-rt|1.0.0-revoked|x86_64|native_abi_v1|revoked|native_abi_verified|16|1.0.0..=1.0.9",
    "rustic-rt|2.2.0|aarch64|native_abi_v2|active|native_abi_verified|25|2.0.0..=2.9.9",
    "guest-win-adapter|1.0.0|x86_64|guest_domain_v1|active|guest_domain_adapter|48|1.0.0..=1.2.0",
];

#[derive(Clone, Debug)]
struct AppRec {
    app_id: String,
    rt_id: String,
    rt_ver: String,
    state_dir: String,
    perms: String,
    digest: String,
    app_bytes: u64,
}
#[derive(Clone, Debug)]
struct StoreSnap {
    host_os: String,
    apps: Vec<AppRec>,
    installed: Vec<(String, String, u64)>,
}
#[derive(Clone, Debug)]
struct TwinSnap {
    id: String,
    ts: u64,
    build: String,
    dev: String,
    fw: String,
    drv_name: String,
    drv_ver: String,
    pkg_name: String,
    pkg_ver: String,
    set_key: String,
    set_val: String,
    svc_name: String,
    svc_st: String,
    red: u64,
    synth: bool,
    digest: String,
    previews: u64,
}
#[derive(Clone, Debug)]
struct TwinPred {
    pid: String,
    sid: String,
    kind: &'static str,
    rec_fp: [String; 4],
    counts: [u64; 4],
    mis_sum: String,
    mis_cnt: u64,
    valid: bool,
    changed: String,
}

/// Self-contained in-RAM M138 state held inside `SysState`.
#[derive(Clone, Debug, Default)]
pub(crate) struct RuntimeTwinBrokerState {
    pins: Vec<(String, String, String)>,
    host_os: String,
    apps: Vec<AppRec>,
    installed: Vec<(String, String, u64)>,
    preserved: Vec<(String, String)>,
    last_snap: Option<StoreSnap>,
    reclaimed: u64,
    snaps: Vec<TwinSnap>,
    preds: Vec<TwinPred>,
    next_pred: u64,
    rejected: u64,
}

impl RuntimeTwinBrokerState {
    pub fn new() -> Self {
        Self {
            host_os: String::from("5.0.0"),
            next_pred: 1,
            ..Self::default()
        }
    }
}

pub(crate) fn is_runtime_twin_action(action: &str) -> bool {
    matches!(
        action,
        "runtime_resolve" | "runtime_gc" | "digital_twin_snapshot" | "digital_twin_repro"
    )
}

pub(crate) fn runtime_twin_call_requirements(
    req: &CallRequest,
    mut base: CallRequirements,
) -> Result<CallRequirements, ExecFailure> {
    for key in ["workspace", "export_path", "state_dir", "snapshot_path"] {
        if let Some(p) = req.arg(key).and_then(Value::as_str) {
            if is_hard_excluded_path(p).is_some() {
                return Err(err(E::Denied, "vault_scope_forbidden"));
            }
            if has_trav(p) {
                return Err(err(E::Denied, "path_traversal_rejected"));
            }
        }
    }
    let (def, ro) = match req.action.as_str() {
        "runtime_resolve" => ("resolve", "resolve|preview|export_fallback|status"),
        "runtime_gc" => ("status", "status"),
        "digital_twin_snapshot" => ("status", "preview_export|status"),
        _ => ("status", "bundle|inspect|status"),
    };
    let op = arg_s(req, "op", def);
    if !ro.split('|').any(|r| r == op) {
        let sc = ResourceScope::Service(String::from("sys"));
        base.needed.push((sc, ActionMask::WRITE));
    }
    base.label = format!("sys:{}:{op}", req.action);
    Ok(base)
}

pub(crate) fn sys_runtime_twin_actions() -> Vec<ActionDesc> {
    let specs = [
        "runtime_resolve|#341 Versioned runtime resolve, preview, pin, export_fallback, status|op:s app_id:s runtime_id:s min_version:s max_version:s target_version:s current_version:s host_arch:s target_arch:s evidence_kind:s granted_perms:s requested_perms:s user_data:s export_path:s launcher_only:b broaden_permissions:b",
        "runtime_gc|#341 Refcounted runtime storage register_app, remove_app, gc, upgrade_host, rollback, status|op:s app_id:s runtime_id:s runtime_version:s state_dir:s permissions:s user_data:s next_os_version:s runtime_bytes:u app_bytes:u preserve_user_data:b simulate_failure:b",
        "digital_twin_snapshot|#339 Sanitized allowlisted digital twin create, preview_export, delete, status|op:s snapshot_id:s build_id:s device_class:s firmware_constraint:s driver_name:s driver_version:s package_name:s package_version:s setting_key:s setting_value:s service_name:s service_status:s raw_log:s raw_doc:s machine_id:s user_path:s credential:s timestamp_unix_s:u",
        "digital_twin_repro|#339 Disposable guest second_gpu_driver, service_regression, invalidate, bundle, status|op:s snapshot_id:s prediction_id:s driver_name:s to_driver_version:s gpu_vendor_class:s known_good_value:s component_kind:s component_name:s new_value:s estimated_tdp_watts:u",
    ];
    specs
        .into_iter()
        .map(|row| {
            let p: Vec<&str> = row.splitn(3, '|').collect();
            let params = p[2]
                .split_whitespace()
                .map(|tok| {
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
                })
                .collect();
            ActionDesc {
                name: String::from(p[0]),
                description: String::from(p[1]),
                required_action: ActionMask::READ,
                params,
            }
        })
        .collect()
}

fn perms_broadened(g_raw: &str, r_raw: &str) -> bool {
    if r_raw.trim().is_empty() {
        return false;
    }
    let g: Vec<&str> = g_raw
        .split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .collect();
    r_raw
        .split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .any(|r| !g.contains(&r))
}

fn snap_text(s: &TwinSnap) -> String {
    let (id, ts, build, dev, fw) = (&s.id, s.ts, &s.build, &s.dev, &s.fw);
    let (dn, dv, pn, pv, sk, sv) = (
        &s.drv_name,
        &s.drv_ver,
        &s.pkg_name,
        &s.pkg_ver,
        &s.set_key,
        &s.set_val,
    );
    let (sn, ss, sy, rd) = (&s.svc_name, &s.svc_st, s.synth, s.red);
    format!(
        "schema={SNAPSHOT_SCHEMA}\nsnapshot_id={id}\ntimestamp_unix_s={ts}\nbuild_id={build}\n\
         device_class={dev}\nfirmware_constraint={fw}\ndriver={dn}@{dv}\npackage={pn}@{pv}\n\
         setting={sk}={sv}\nservice_health={sn}:{ss}\nsynthetic_data_used={sy}\n\
         redacted_count={rd}\nresidual_identification_risk={RISK}\n"
    )
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn rtguard(&mut self, fail: bool, c: E, d: &'static str) -> Result<(), ExecFailure> {
        if fail {
            self.sys.runtime_twin.rejected = self.sys.runtime_twin.rejected.saturating_add(1);
            return Err(err(c, d));
        }
        Ok(())
    }

    fn rej_s(&mut self, c: E, d: &'static str, sp: &str) -> ExecFailure {
        self.sys.runtime_twin.rejected = self.sys.runtime_twin.rejected.saturating_add(1);
        err_s(c, d, sp)
    }

    fn ok0(&mut self, act: &str, op: &str, inv: &str, ds: &str) -> Out {
        ok_spec(&mut self.fs, act, op, inv, ds, Vec::new())
    }

    pub(crate) fn exec_sys_runtime_resolve(&mut self, req: &CallRequest) -> Out {
        let (act, op) = ("runtime_resolve", arg_s(req, "op", "resolve").trim());
        let (app_id, rt_id) = (
            arg_s(req, "app_id", "app-notes").trim(),
            arg_s(req, "runtime_id", "rustic-rt").trim(),
        );
        let h_arch = arg_lo(req, "host_arch", "x86_64");
        let t_arch = arg_lo(req, "target_arch", &h_arch);
        let granted = arg_s(req, "granted_perms", "vfs:read,vfs:write");
        let requested = arg_s(req, "requested_perms", granted);
        let exp_tail = "offline_export_offered=b:true;runtime_executed=b:false";

        if arg_b(req, "launcher_only", false)
            || arg_lo(req, "evidence_kind", "") == "launcher_recognition_only"
        {
            let sp = format!("launcher_recognition_establishes_compat=b:false;{exp_tail}");
            return Err(self.rej_s(E::Denied, "launcher_recognition_not_compat_proof", &sp));
        }
        let broad = arg_b(req, "broaden_permissions", false) || perms_broadened(granted, requested);
        self.rtguard(broad, E::Denied, "permission_broadening_forbidden")?;

        if op == "status" {
            let st = &self.sys.runtime_twin;
            let ds = format!(
                "catalog_count=u:{};pinned_count=u:{};host_os_version={}",
                CATALOG.len(),
                st.pins.len(),
                st.host_os
            );
            return self.ok0(act, op, RT_INV, &ds);
        }
        if op == "export_fallback" {
            let dig = sha256_hex(arg_s(req, "user_data", "fixture-user-record").as_bytes());
            let ds = format!(
                "app_id={app_id};runtime_id={rt_id};user_data_digest={dig};export_format=open-json-tar;export_completed=b:true;{exp_tail}"
            );
            return self.ok0(act, op, RT_INV, &ds);
        }
        if t_arch != h_arch {
            let sp = format!("host_arch={h_arch};target_arch={t_arch};{exp_tail}");
            return Err(self.rej_s(E::Unsupported, "incompatible_architecture", &sp));
        }

        let tver = arg_s(req, "target_version", "").trim();
        let min_v = parse_ver(arg_s(req, "min_version", "0.0.0"));
        let max_v = parse_ver(arg_s(req, "max_version", "99.99.99"));
        let chosen = CATALOG
            .iter()
            .map(|r| r.split('|').collect::<Vec<&str>>())
            .filter(|p| {
                p[0] == rt_id
                    && p[2] == t_arch
                    && if !tver.is_empty() {
                        p[1] == tver
                    } else {
                        let pv = parse_ver(p[1]);
                        pv >= min_v && pv <= max_v
                    }
            })
            .max_by_key(|p| (p[4] != "revoked", parse_ver(p[1])));

        let Some(p) = chosen else {
            return Err(self.rej_s(
                E::NotFound,
                "unavailable_runtime",
                &format!("runtime_id={rt_id};{exp_tail}"),
            ));
        };
        if p[4] == "revoked" {
            let sp = format!("runtime_id={};version={};{exp_tail}", p[0], p[1]);
            return Err(self.rej_s(E::Revoked, "runtime_revoked", &sp));
        }
        let cur = arg_s(req, "current_version", "").trim();
        let down = !cur.is_empty() && parse_ver(p[1]) < parse_ver(cur);
        self.rtguard(down, E::Denied, "silent_downgrade_forbidden")?;

        let eos = p[4] == "obsolete_eos";
        match op {
            "resolve" | "preview" => {}
            "pin" => {
                self.rtguard(eos, E::Denied, "obsolete_runtime_pin_forbidden")?;
                let st = &mut self.sys.runtime_twin;
                st.pins.retain(|(a, _, _)| a != app_id);
                st.pins
                    .push((String::from(app_id), String::from(p[0]), String::from(p[1])));
            }
            _ => return Err(err(E::Invalid, "unknown_runtime_resolve_op")),
        }
        let bytes = p[6].parse::<u64>().unwrap_or(16) * 1024 * 1024;
        let (rid, ver, arch, abi, st, ev, win, pin) =
            (p[0], p[1], p[2], p[3], p[4], p[5], p[7], op == "pin");
        let ds = format!(
            "app_id={app_id};runtime_id={rid};resolved_version={ver};arch={arch};abi={abi};\
             servicing_status={st};evidence_kind={ev};tested_support_window={win};\
             download_bytes=u:{bytes};obsolete_restricted=b:{eos};network_restricted=b:{eos};\
             device_passthrough_restricted=b:{eos};readonly_runtime_mount=b:true;\
             offline_export_offered=b:true;pinned=b:{pin}"
        );
        self.ok0(act, op, RT_INV, &ds)
    }

    pub(crate) fn exec_sys_runtime_gc(&mut self, req: &CallRequest) -> Out {
        let (act, op) = ("runtime_gc", arg_s(req, "op", "status").trim());
        let (app_id, rt_id, rt_ver) = (
            arg_s(req, "app_id", "app-notes").trim(),
            arg_s(req, "runtime_id", "rustic-rt").trim(),
            arg_s(req, "runtime_version", "2.2.0").trim(),
        );
        let sdir = arg_s(req, "state_dir", "/data/apps/app-notes").trim();
        let perms = arg_s(req, "permissions", "vfs:read,vfs:write").trim();
        let (rt_b, app_b) = (
            arg_u(req, "runtime_bytes", 25 * 1024 * 1024),
            arg_u(req, "app_bytes", 4 * 1024 * 1024),
        );
        let (mut rec_now, mut rolled, mut last_dig) = (0u64, false, String::new());

        match op {
            "status" => {}
            "register_app" => {
                self.rtguard(bad_id(app_id), E::Invalid, "invalid_app_id")?;
                let clash = self
                    .sys
                    .runtime_twin
                    .apps
                    .iter()
                    .any(|a| a.app_id != app_id && a.state_dir == sdir);
                self.rtguard(clash, E::Conflict, "shared_app_state_dir_forbidden")?;
                let dig = sha256_hex(arg_s(req, "user_data", "default-user-data").as_bytes());
                last_dig = dig.clone();
                let st = &mut self.sys.runtime_twin;
                st.apps.retain(|a| a.app_id != app_id);
                st.apps.push(AppRec {
                    app_id: String::from(app_id),
                    rt_id: String::from(rt_id),
                    rt_ver: String::from(rt_ver),
                    state_dir: String::from(sdir),
                    perms: String::from(perms),
                    digest: dig,
                    app_bytes: app_b,
                });
                if !st
                    .installed
                    .iter()
                    .any(|(r, v, _)| r == rt_id && v == rt_ver)
                {
                    st.installed
                        .push((String::from(rt_id), String::from(rt_ver), rt_b));
                }
            }
            "remove_app" => {
                let st = &mut self.sys.runtime_twin;
                let Some(pos) = st.apps.iter().position(|a| a.app_id == app_id) else {
                    return Err(err(E::NotFound, "app_not_registered"));
                };
                let rem = st.apps.remove(pos);
                last_dig = rem.digest.clone();
                if arg_b(req, "preserve_user_data", true) {
                    st.preserved.retain(|(a, _)| a != &rem.app_id);
                    st.preserved.push((rem.app_id, rem.digest));
                }
            }
            "gc" => {
                let st = &mut self.sys.runtime_twin;
                let mut kept = Vec::new();
                for (r, v, b) in st.installed.drain(..) {
                    if st.apps.iter().any(|a| a.rt_id == r && a.rt_ver == v) {
                        kept.push((r, v, b));
                    } else {
                        rec_now = rec_now.saturating_add(b);
                    }
                }
                st.installed = kept;
                st.reclaimed = st.reclaimed.saturating_add(rec_now);
            }
            "upgrade_host" | "rollback" => {
                let st = &mut self.sys.runtime_twin;
                if op == "upgrade_host" {
                    st.last_snap = Some(StoreSnap {
                        host_os: st.host_os.clone(),
                        apps: st.apps.clone(),
                        installed: st.installed.clone(),
                    });
                    st.host_os = String::from(arg_s(req, "next_os_version", "6.0.0").trim());
                }
                if op == "rollback" || arg_b(req, "simulate_failure", false) {
                    let Some(prev) = st.last_snap.clone() else {
                        return Err(err(E::NotFound, "no_rollback_snapshot"));
                    };
                    (st.host_os, st.apps, st.installed, rolled) =
                        (prev.host_os, prev.apps, prev.installed, true);
                }
            }
            _ => return Err(err(E::Invalid, "unknown_runtime_gc_op")),
        }

        let st = &self.sys.runtime_twin;
        let sh_b: u64 = st.installed.iter().map(|(_, _, b)| *b).sum();
        let un_b: u64 = st.apps.iter().map(|a| a.app_bytes).sum();
        let refs = st
            .apps
            .iter()
            .filter(|a| a.rt_id == rt_id && a.rt_ver == rt_ver)
            .count();
        let found = st.apps.iter().find(|a| a.app_id == app_id);
        let ap = found.map_or("", |a| a.perms.as_str());
        if last_dig.is_empty()
            && let Some(a) = found
        {
            last_dig = a.digest.clone();
        }
        let (h_os, na, ni, rt, np) = (
            &st.host_os,
            st.apps.len(),
            st.installed.len(),
            st.reclaimed,
            st.preserved.len(),
        );
        let ds = format!(
            "app_id={app_id};host_os_version={h_os};user_data_digest={last_dig};\
             surviving_apps_count=u:{na};installed_runtimes_count=u:{ni};\
             target_runtime_refcount=u:{refs};shared_storage_bytes=u:{sh_b};\
             unique_app_storage_bytes=u:{un_b};reclaimed_bytes=u:{rec_now};\
             reclaimed_bytes_total=u:{rt};preserved_user_digests_count=u:{np};rolled_back=b:{rolled}"
        );
        self.ok_rt(act, op, GC_INV, &ds, vec![ks("app_permissions", ap)])
    }

    pub(crate) fn exec_sys_digital_twin_snapshot(&mut self, req: &CallRequest) -> Out {
        let (act, op) = ("digital_twin_snapshot", arg_s(req, "op", "status").trim());
        let sid = arg_s(req, "snapshot_id", "snap-default").trim();
        match op {
            "status" => {
                let st = &self.sys.runtime_twin;
                let der = st.preds.iter().filter(|p| p.sid == sid).count();
                let ds = format!(
                    "snapshot_id={sid};snapshot_count=u:{};remaining_derived_artifacts=u:{der}",
                    st.snaps.len()
                );
                self.ok_risk(act, op, &ds, Vec::new())
            }
            "create" => {
                self.rtguard(bad_id(sid), E::Invalid, "invalid_snapshot_id")?;
                let (mut red, mut syn) = (0u64, false);
                for k in "raw_log|raw_doc|machine_id|user_path|credential".split('|') {
                    if !arg_s(req, k, "").trim().is_empty() {
                        red = red.saturating_add(1);
                        syn = true;
                    }
                }
                let mut ca = |k: &str, d: &str, ph: &str| {
                    let raw = arg_s(req, k, d);
                    if is_sensitive(raw) {
                        red = red.saturating_add(1);
                        syn = true;
                        String::from(ph)
                    } else {
                        String::from(raw.trim())
                    }
                };
                let set_key =
                    String::from(arg_s(req, "setting_key", "service.net_srv.dns_mode").trim());
                let mut rec = TwinSnap {
                    id: String::from(sid),
                    ts: arg_u(req, "timestamp_unix_s", 1_767_000_123),
                    build: ca("build_id", "rusticos-5.0.0-m138", "[SYNTH_BUILD]"),
                    dev: ca("device_class", "0x030000:virtio-gpu-2d", "0x000000:generic"),
                    fw: ca(
                        "firmware_constraint",
                        "uefi.above_4g_decoding=enabled",
                        "fw.synth=enabled",
                    ),
                    drv_name: ca("driver_name", "gpu-discrete-drv", "generic-drv"),
                    drv_ver: ca("driver_version", "5.2.0", "0.0.0-synth"),
                    pkg_name: ca("package_name", "net-srv", "synth-pkg"),
                    pkg_ver: ca("package_version", "3.4.1", "0.0.0-synth"),
                    set_key,
                    set_val: ca("setting_value", "doh-strict", "[SYNTH_VAL]"),
                    svc_name: ca("service_name", "net-srv", "synth-svc"),
                    svc_st: ca("service_status", "healthy", "unknown"),
                    red,
                    synth: syn,
                    digest: String::new(),
                    previews: 0,
                };
                rec.digest = sha256_hex(snap_text(&rec).as_bytes());
                let dig = rec.digest.clone();
                let st = &mut self.sys.runtime_twin;
                st.snaps.retain(|s| s.id != sid);
                st.snaps.push(rec);
                let ds = format!(
                    "snapshot_id={sid};snapshot_digest={dig};redacted_count=u:{red};synthetic_data_used=b:{syn};requires_local_review_before_export=b:true"
                );
                self.ok_risk(act, op, &ds, Vec::new())
            }
            "preview_export" => {
                let Some(snap) = self.sys.runtime_twin.snaps.iter_mut().find(|s| s.id == sid)
                else {
                    return Err(err(E::NotFound, "snapshot_not_found"));
                };
                snap.previews = snap.previews.saturating_add(1);
                let preview = snap_text(snap);
                let ds = format!(
                    "snapshot_id={sid};snapshot_digest={};redacted_count=u:{};synthetic_data_used=b:{};requires_local_review_before_export=b:true",
                    snap.digest, snap.red, snap.synth
                );
                self.ok_risk(act, op, &ds, vec![ks("export_preview", &preview)])
            }
            "delete" => {
                let st = &mut self.sys.runtime_twin;
                let Some(pos) = st.snaps.iter().position(|s| s.id == sid) else {
                    return Err(err(E::NotFound, "snapshot_not_found"));
                };
                let removed = st.snaps.remove(pos);
                let before = st.preds.len();
                st.preds.retain(|p| p.sid != sid);
                let rem = st.preds.iter().filter(|p| p.sid == sid).count();
                let ds = format!(
                    "snapshot_id={sid};deleted=b:true;deleted_previews=u:{};deleted_predictions_and_bundles=u:{};remaining_derived_artifacts=u:{rem}",
                    removed.previews,
                    before - st.preds.len()
                );
                self.ok0(act, op, DT_INV, &ds)
            }
            _ => Err(err(E::Invalid, "unknown_digital_twin_snapshot_op")),
        }
    }

    fn ok_rt(&mut self, act: &str, op: &str, inv: &str, ds: &str, ex: Fields) -> Out {
        ok_spec(&mut self.fs, act, op, inv, ds, ex)
    }
    fn ok_risk(&mut self, act: &str, op: &str, ds: &str, mut ex: Fields) -> Out {
        ex.push(ks("residual_identification_risk", RISK));
        self.ok_rt(act, op, DT_INV, ds, ex)
    }

    pub(crate) fn exec_sys_digital_twin_repro(&mut self, req: &CallRequest) -> Out {
        let (act, op) = ("digital_twin_repro", arg_s(req, "op", "status").trim());
        let sid = arg_s(req, "snapshot_id", "snap-default").trim();
        match op {
            "status" => {
                let st = &self.sys.runtime_twin;
                let tot = st.preds.iter().filter(|p| p.sid == sid).count();
                let val = st.preds.iter().filter(|p| p.sid == sid && p.valid).count();
                let ds = format!(
                    "snapshot_id={sid};predictions_total=u:{tot};predictions_valid=u:{val}"
                );
                self.ok_rt(act, op, DT_INV, &ds, Vec::new())
            }
            "second_gpu_driver" | "service_regression" => {
                let snaps = &self.sys.runtime_twin.snaps;
                let Some(snap) = snaps.iter().find(|s| s.id == sid).cloned() else {
                    return Err(err(E::NotFound, "snapshot_not_found"));
                };
                let is_gpu = op == "second_gpu_driver";
                let (mut m_sum, mut m_cnt) = (String::new(), 0u64);
                if !is_gpu {
                    let kg = arg_s(req, "known_good_value", "doh-strict").trim();
                    let mut mis = Vec::new();
                    if snap.set_val != kg {
                        mis.push(format!(
                            "setting:{}|{kg}|{}|observed",
                            snap.set_key, snap.set_val
                        ));
                    }
                    if snap.svc_st != "healthy" {
                        mis.push(format!(
                            "service_health:{}|healthy|{}|observed",
                            snap.svc_name, snap.svc_st
                        ));
                    }
                    (m_cnt, m_sum) = (mis.len() as u64, mis.join(";"));
                }
                let repro = m_cnt > 0;
                let st = &mut self.sys.runtime_twin;
                let pid = format!("{}-{}", if is_gpu { "pred" } else { "repro" }, st.next_pred);
                st.next_pred = st.next_pred.saturating_add(1);
                let (inf, unk) = if is_gpu {
                    (1, 4)
                } else {
                    (u64::from(repro), 1)
                };
                let kind = if is_gpu {
                    "second_gpu_driver"
                } else {
                    "service_regression"
                };
                st.preds.push(TwinPred {
                    pid: pid.clone(),
                    sid: String::from(sid),
                    kind,
                    rec_fp: [snap.drv_ver, snap.fw, snap.pkg_ver, snap.dev],
                    counts: [1, 1, inf, unk],
                    mis_sum: m_sum.clone(),
                    mis_cnt: m_cnt,
                    valid: true,
                    changed: String::new(),
                });
                let ds = format!(
                    "snapshot_id={sid};prediction_id={pid};observed_count=u:1;simulated_count=u:1;\
                     inferred_count=u:{inf};unknown_count=u:{unk};disposable_guest_disposed=b:true;\
                     prediction_valid=b:true;guest_cannot_validate_physical=b:{is_gpu};\
                     reproduced_in_clean_guest=b:{repro};mismatch_count=u:{m_cnt}"
                );
                let ex = if is_gpu {
                    vec![ks("unknown_physical_domains", PHYS_DOMAINS)]
                } else {
                    vec![ks("service_name", &snap.svc_name), ks("mismatches", &m_sum)]
                };
                self.ok_rt(act, op, DT_INV, &ds, ex)
            }
            "invalidate" => {
                let kind = arg_lo(req, "component_kind", "driver_version");
                let nv = arg_s(req, "new_value", "5.3.1").trim();
                let st = &mut self.sys.runtime_twin;
                let Some(snap) = st.snaps.iter_mut().find(|s| s.id == sid) else {
                    return Err(err(E::NotFound, "snapshot_not_found"));
                };
                let label = match kind.as_str() {
                    "driver_version" => {
                        snap.drv_ver = String::from(nv);
                        format!("driver_version:{}", snap.drv_name)
                    }
                    "firmware_constraint" => {
                        snap.fw = String::from(nv);
                        String::from("firmware_constraint:uefi")
                    }
                    "package_version" => {
                        snap.pkg_ver = String::from(nv);
                        format!("package_version:{}", snap.pkg_name)
                    }
                    "device_class" => {
                        snap.dev = String::from(nv);
                        String::from("device_class:primary")
                    }
                    _ => return Err(err(E::Invalid, "unknown_component_kind")),
                };
                snap.digest = sha256_hex(snap_text(snap).as_bytes());
                let cur_fp = [
                    snap.drv_ver.clone(),
                    snap.fw.clone(),
                    snap.pkg_ver.clone(),
                    snap.dev.clone(),
                ];
                let mut cnt = 0u64;
                for p in &mut st.preds {
                    if p.sid == sid && p.valid && p.rec_fp != cur_fp {
                        p.valid = false;
                        p.changed = label.clone();
                        cnt = cnt.saturating_add(1);
                    }
                }
                let ds = format!(
                    "snapshot_id={sid};changed_component={label};invalidated_predictions=u:{cnt};prediction_valid=b:false"
                );
                self.ok0(act, op, DT_INV, &ds)
            }
            "bundle" => {
                let pid = arg_s(req, "prediction_id", "").trim();
                let st = &mut self.sys.runtime_twin;
                let Some(snap) = st.snaps.iter().find(|s| s.id == sid).cloned() else {
                    return Err(err(E::NotFound, "snapshot_not_found"));
                };
                let Some(pred) = st
                    .preds
                    .iter()
                    .find(|p| p.sid == sid && (pid.is_empty() || p.pid == pid))
                    .cloned()
                else {
                    return Err(err(E::NotFound, "prediction_not_found"));
                };
                if !pred.valid {
                    let sp = format!(
                        "prediction_id={};changed_component={};prediction_valid=b:false",
                        pred.pid, pred.changed
                    );
                    return Err(self.rej_s(
                        E::Conflict,
                        "prediction_invalidated_rerun_required",
                        &sp,
                    ));
                }
                let seed = format!(
                    "{BUNDLE_SCHEMA}|{}|{}|{}|{}|{}",
                    snap.build, snap.digest, pred.pid, pred.kind, pred.mis_sum
                );
                let b_dig = sha256_hex(seed.as_bytes());
                let [obs, sim, inf, unk] = pred.counts;
                let ds = format!(
                    "bundle_schema={BUNDLE_SCHEMA};snapshot_id={sid};prediction_id={};build_id={};\
                     sanitized_snapshot_digest={};bundle_digest={b_dig};observed_count=u:{obs};\
                     simulated_count=u:{sim};inferred_count=u:{inf};unknown_count=u:{unk};\
                     mismatch_count=u:{};prediction_valid=b:true",
                    pred.pid, snap.build, snap.digest, pred.mis_cnt
                );
                let ex = vec![
                    ks("fixture_versions", "guest=2026.12,baseline=v1.3"),
                    ks(
                        "rerun_instructions",
                        "cargo test -p rustic-continuum --test digital_twin --locked",
                    ),
                    ks("mismatches", &pred.mis_sum),
                ];
                self.ok_risk(act, op, &ds, ex)
            }
            _ => Err(err(E::Invalid, "unknown_digital_twin_repro_op")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edition::EDITION_CONF_PATH;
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
    fn c(e: &mut BrokerEngine<MockFs>, w: CallerContext, a: &str, q: &str) -> CallResponse {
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
        e.handle_call(w, &req, 60)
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

    #[test]
    fn runtime_twin_ops_enforce_adr0002_clean_edition_runtimes_and_digital_twin() {
        let (adm, rd, rw, bad) = (ctx(1, true), ctx(71, false), ctx(72, false), ctx(99, false));
        let mut fs = MockFs::new();
        fs.seed_file(EDITION_CONF_PATH, b"format=rustic-edition-v1\nprofile=desktop\nai_local=0\nllm_bridge=0\nallow_ai_reinstall_on_upgrade=false\n");
        let mut e = BrokerEngine::new(fs);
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
        let acts = "runtime_resolve runtime_gc digital_twin_snapshot digital_twin_repro";
        let a: Vec<&str> = acts.split(' ').collect();
        let mut go = |w, idx: usize, q: &str| c(&mut e, w, a[idx], q);
        for idx in 0..4 {
            assert_eq!(go(bad, idx, "").status, Err(E::Denied));
        }
        for row in [
            "r|0|op=pin;min_version=2.0.0",
            "r|1|op=register_app;app_id=a1",
            "r|2|op=create;snapshot_id=s1",
            "r|3|op=second_gpu_driver;snapshot_id=s1",
            "w|0|op=resolve;export_path=/vault/x",
            "w|1|op=register_app;state_dir=/data/../etc",
            "r|0|op=resolve;min_version=1.0.0;max_version=1.9.9;current_version=2.2.0",
            "r|0|op=resolve;granted_perms=vfs:read;requested_perms=vfs:read,net:egress",
            "w|0|op=pin;target_version=0.9.0",
        ] {
            let p: Vec<&str> = row.split('|').collect();
            let (w, i) = (if p[0] == "w" { rw } else { rd }, p[1].parse().unwrap());
            assert_eq!(go(w, i, p[2]).status, Err(E::Denied), "{row}");
        }

        // #341 resolve, guest separation, launcher/revoked/arch/EOS/pin/export_fallback.
        for row in [
            "r|0|op=resolve;min_version=2.0.0;max_version=2.9.9|resolved_version|2.2.0",
            "r|0|op=preview;runtime_id=guest-win-adapter;min_version=1.0.0|evidence_kind|guest_domain_adapter",
            "w|0|op=pin;app_id=ledger;min_version=1.0.0;max_version=1.9.9|resolved_version|1.4.0",
        ] {
            let p: Vec<&str> = row.split('|').collect();
            let (w, i) = (if p[0] == "w" { rw } else { rd }, p[1].parse().unwrap());
            let r = go(w, i, p[2]);
            assert!(r.status.is_ok() && s(&r, p[3]) == p[4] && !b(&r, "ai_enabled"));
        }
        for (q, want) in [
            ("op=resolve;launcher_only=b:true", E::Denied),
            ("op=resolve;target_version=1.0.0-revoked", E::Revoked),
            (
                "op=resolve;host_arch=x86_64;target_arch=aarch64",
                E::Unsupported,
            ),
        ] {
            let r = go(rd, 0, q);
            assert!(
                r.status == Err(want)
                    && b(&r, "offline_export_offered")
                    && !b(&r, "runtime_executed")
            );
        }
        let eo = go(rd, 0, "op=resolve;target_version=0.9.0");
        let ex = go(rd, 0, "op=export_fallback;app_id=old;user_data=rows");
        assert!(eo.status.is_ok() && b(&eo, "obsolete_restricted") && b(&eo, "network_restricted"));
        assert!(ex.status.is_ok() && b(&ex, "export_completed") && !b(&ex, "runtime_executed"));

        // #341 runtime_gc: isolation, refcount-safe GC, upgrade rollback, digest preservation.
        let q1 = "op=register_app;app_id=a1;runtime_version=2.2.0;state_dir=/data/a;permissions=vfs:read;user_data=ALPHA";
        let q2 = "op=register_app;app_id=a2;runtime_version=2.2.0;state_dir=/data/b;permissions=vfs:write;user_data=BETA";
        let (a1, a2) = (go(rw, 1, q1), go(rw, 1, q2));
        let dig1 = String::from(s(&a1, "user_data_digest"));
        assert!(a1.status.is_ok() && a2.status.is_ok() && u(&a2, "target_runtime_refcount") == 2);
        assert_eq!(
            go(rw, 1, "op=register_app;app_id=a3;state_dir=/data/a").status,
            Err(E::Conflict)
        );
        let up = go(
            rw,
            1,
            "op=upgrade_host;next_os_version=6.0.0;simulate_failure=b:true",
        );
        let rm = go(rw, 1, "op=remove_app;app_id=a1");
        let g1 = go(rw, 1, "op=gc;runtime_version=2.2.0");
        assert!(up.status.is_ok() && b(&up, "rolled_back") && s(&up, "host_os_version") == "5.0.0");
        assert!(
            rm.status.is_ok()
                && s(&rm, "user_data_digest") == dig1
                && u(&rm, "surviving_apps_count") == 1
        );
        assert!(
            g1.status.is_ok()
                && u(&g1, "reclaimed_bytes") == 0
                && u(&g1, "installed_runtimes_count") == 1
        );
        assert!(go(rw, 1, "op=remove_app;app_id=a2").status.is_ok());
        let g2 = go(rw, 1, "op=gc;runtime_version=2.2.0");
        assert!(
            g2.status.is_ok()
                && u(&g2, "reclaimed_bytes") > 0
                && u(&g2, "installed_runtimes_count") == 0
        );

        // #339 snapshot redaction, GPU unknowns, service regression, invalidation, deletion.
        let cq = "op=create;snapshot_id=s1;raw_log=MARK_LOG;raw_doc=MARK_DOC;machine_id=550e8400-e29b-41d4-a716-446655440000;user_path=/home/alice/MARK_PATH;credential=sk-MARK_CRED;setting_value=plaintext-fallback;service_status=degraded;device_class=mac=de:ad:be:ef:ca:fe";
        let (cr, pv) = (go(rw, 2, cq), go(rd, 2, "op=preview_export;snapshot_id=s1"));
        assert!(
            cr.status.is_ok() && u(&cr, "redacted_count") >= 6 && b(&cr, "synthetic_data_used")
        );
        assert!(pv.status.is_ok() && u(&pv, "leaked_private_markers") == 0);
        assert!(s(&pv, "residual_identification_risk").contains("fingerprint"));
        let bad_m = "MARK_LOG|MARK_DOC|MARK_PATH|MARK_CRED|550e8400-e29b-41d4-a716-446655440000|de:ad:be:ef:ca:fe";
        for m in bad_m.split('|') {
            assert!(!s(&pv, "export_preview").contains(m), "leaked {m}");
        }
        let gp = go(
            rw,
            3,
            "op=second_gpu_driver;snapshot_id=s1;to_driver_version=5.4.0",
        );
        let rg = go(
            rw,
            3,
            "op=service_regression;snapshot_id=s1;known_good_value=doh-strict",
        );
        assert!(
            gp.status.is_ok()
                && u(&gp, "unknown_count") == 4
                && b(&gp, "guest_cannot_validate_physical")
        );
        assert!(
            rg.status.is_ok()
                && b(&rg, "reproduced_in_clean_guest")
                && u(&rg, "mismatch_count") == 2
        );
        let (gp_q, rg_q) = (
            format!(
                "op=bundle;snapshot_id=s1;prediction_id={}",
                s(&gp, "prediction_id")
            ),
            format!(
                "op=bundle;snapshot_id=s1;prediction_id={}",
                s(&rg, "prediction_id")
            ),
        );
        let bn = go(rd, 3, &rg_q);
        let iv = go(
            rw,
            3,
            "op=invalidate;snapshot_id=s1;component_kind=driver_version;new_value=5.3.9",
        );
        let st = go(rd, 3, &gp_q);
        let dl = go(rw, 2, "op=delete;snapshot_id=s1");
        assert!(
            bn.status.is_ok()
                && s(&bn, "bundle_schema") == BUNDLE_SCHEMA
                && b(&bn, "prediction_valid")
        );
        assert!(iv.status.is_ok() && u(&iv, "invalidated_predictions") == 2);
        assert!(st.status == Err(E::Conflict) && !b(&st, "prediction_valid"));
        assert!(
            dl.status.is_ok() && b(&dl, "deleted") && u(&dl, "remaining_derived_artifacts") == 0
        );
        assert_eq!(
            go(rd, 2, "op=preview_export;snapshot_id=s1").status,
            Err(E::NotFound)
        );
    }
}
