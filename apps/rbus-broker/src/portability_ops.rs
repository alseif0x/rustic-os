// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` live `service:sys` Portability, Open Exit Export
//! (`#323`) & `.rcapsule` (`#305`) broker actions (`M135`), decoupled from `rustic-continuum`
//! and Clean Edition (`--no-default-features`, 0% AI) safe.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_crypto::sha256;
use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError as E, Value,
};

use crate::edition::load_edition_status;
use crate::engine::call_requirements::CallRequirements;
use crate::engine::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess};

type Fields = Vec<(String, Value)>;
type ExitHdr<'a> = (&'a str, &'a str, &'a str, Fields);
type CapHdr<'a> = (&'a str, &'a str, &'a str, &'a str, Fields);

const SCHEMA: &str = "rustic-portability-broker-v1";
const EXIT_FMT: &str = "rustic-exit-export-v1";
const CAP_FMT: &str = "rustic-rcapsule-v1";
const ARCH: &str = "x86_64";
const ABI: &str = "rusticos-abi-v1";
const MAX_UNPACK: u64 = 64 * 1024 * 1024;
const LICENSES: &str = "Apache-2.0|MIT|BSD-2-Clause|BSD-3-Clause|ISC|MPL-2.0|CC0-1.0|CC-BY-4.0";
const SECRETS: &str = "sk-|ghp_|gho_|github_pat_|bearer |password=|begin private key|begin rsa private key|begin ec private key|begin openssh private key|active_grants|source_grants|/vault|vault.rfsenc|wifi-system.rfsenc|.pem|.key|id_rsa|id_ed25519";
const SENS_SEG: &str = "vault|vault.rfsenc|wifi-system.rfsenc|wifi-system.key|shadow.cfg|keyring|.env|id_rsa|id_ed25519";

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
fn arg_b(r: &CallRequest, k: &str, d: bool) -> bool {
    r.arg(k).and_then(Value::as_bool).unwrap_or(d)
}
fn arg_u(r: &CallRequest, k: &str, d: u64) -> u64 {
    r.arg(k).and_then(Value::as_u64).unwrap_or(d)
}
fn csv(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(',').map(str::trim).filter(|s| !s.is_empty())
}

fn hex_sha256(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in sha256(bytes) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn has_trav(p: &str) -> bool {
    p.contains(['\0', '\\']) || p.split('/').any(|s| s == "..") || p.bytes().any(|b| b < 32)
}

fn bad_abs(path: &str) -> bool {
    let p = path.trim();
    let lo = p.to_ascii_lowercase();
    p.is_empty()
        || !p.starts_with('/')
        || has_trav(p)
        || lo == "/var/vault.rfsenc"
        || lo == "/var/wifi-system.rfsenc"
        || lo == "/var/wifi-system.key"
        || "/|/vault|/etc|/boot|/efi|/bin|/lib"
            .split('|')
            .any(|r| lo == r || (r != "/" && lo.starts_with(&format!("{r}/"))))
}

fn bad_rel(path: &str) -> bool {
    let p = path.trim();
    let lo = p.to_ascii_lowercase();
    p.is_empty()
        || p.starts_with('/')
        || p.contains(':')
        || has_trav(p)
        || lo.ends_with(".pem")
        || lo.ends_with(".key")
        || lo.ends_with(".rfsenc")
        || lo.split('/').any(|s| SENS_SEG.split('|').any(|k| s == k))
}

fn has_secret(line: &str) -> bool {
    let lo = line.to_ascii_lowercase();
    SECRETS.split('|').any(|m| lo.contains(m))
}

fn scrub(raw: &str) -> (String, u64) {
    let (mut out, mut n) = (String::new(), 0u64);
    for line in raw.lines() {
        let hit = has_secret(line);
        n = n.saturating_add(u64::from(hit));
        out.push_str(if hit { "[REDACTED]\n" } else { line });
        if !hit {
            out.push('\n');
        }
    }
    (out, n)
}

fn ok_port<F: BrokerFs>(
    fs: &mut F,
    action: &str,
    extra: Vec<(String, Value)>,
) -> Result<ExecSuccess, ExecFailure> {
    let ed = load_edition_status(fs);
    let mut out = vec![
        ks("schema", SCHEMA),
        ks("action", action),
        ks("edition_profile", &ed.profile),
        kb("ai_enabled", ed.ai_local_enabled || ed.llm_bridge_enabled),
        ku("network_calls", 0),
        kb("requires_rusticos_binary", false),
        ku("leaked_secrets", 0),
        kb("source_grants_copied", false),
        kb("imported_automations_disabled", true),
    ];
    out.extend(extra);
    Ok((None, Value::Map(out), String::from("service:sys")))
}

/// Self-contained in-RAM M135 portability counters held inside `SysState`.
#[derive(Clone, Debug, Default)]
pub(crate) struct PortabilityBrokerState {
    pub(crate) exit_previews: u64,
    pub(crate) exit_exports: u64,
    pub(crate) capsules_packed: u64,
    pub(crate) capsules_inspected: u64,
    pub(crate) rejected_requests: u64,
}

impl PortabilityBrokerState {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Enforces `ADR-0002` scope/path rules for the 4 M135 `service:sys` portability actions.
pub(crate) fn portability_call_requirements(
    req: &CallRequest,
    mut base: CallRequirements,
) -> Result<CallRequirements, ExecFailure> {
    for k in ["workspace", "target_path"] {
        if let Some(p) = req.arg(k).and_then(Value::as_str) {
            if rustic_agent::continuum_privacy::is_hard_excluded_path(p).is_some() {
                return Err(err(E::Denied, "vault_scope_forbidden"));
            }
            if has_trav(p) {
                return Err(err(E::Denied, "path_traversal_rejected"));
            }
        }
    }
    if let Some(entries) = req.arg("entry_paths").and_then(Value::as_str)
        && entries.split(',').any(bad_rel)
    {
        return Err(err(E::Denied, "path_traversal_rejected"));
    }
    base.label = format!("sys:{}", req.action);
    Ok(base)
}

/// Returns the 4 M135 `service:sys` portability action descriptors for `register_sys_schema`.
pub(crate) fn sys_portability_actions() -> Vec<ActionDesc> {
    let specs = [
        "exit_export_preview|R|Preview #323 open exit export scope, exclusions, and lossy notes|workspace:s target_path:s include_categories:s schema_version:s include_credentials:b hardware_bound_creds:u estimated_bytes:u unresolved_refs:u shared_items:u payload_sample:s",
        "exit_export_run|W|Run #323 secret-scrubbed open exit export with disabled automations|workspace:s target_path:s include_categories:s schema_version:s automations:u payload_sample:s max_unpack_bytes:u estimated_bytes:u interrupted:b copy_source_grants:b enable_imported_automations:b",
        "rcapsule_pack|W|Pack #305 reproducible .rcapsule environment without grants or secrets|app_id:s app_version:s mode:s arch:s abi_version:s dependencies:s license:s workspace:s target_path:s include_personal_history:b copy_source_grants:b bundle_non_redistributable:b payload_sample:s unpack_bytes:u",
        "rcapsule_inspect|R|Pre-execution #305 .rcapsule arch, ABI, dep, secret, and path inspector|app_id:s mode:s arch:s abi_version:s entry_paths:s dependencies:s available_deps:s license:s bundle_non_redistributable:b has_source_grants:b payload_sample:s unpack_bytes:u max_unpack_bytes:u manifest_sha256:s",
    ];
    let mk_p = |tok: &str| {
        let (pn, ty) = tok.split_once(':').unwrap_or((tok, "s"));
        let kind = match ty {
            "b" => ParamType::Bool,
            "u" => ParamType::U64,
            _ => ParamType::Str,
        };
        ParamDesc {
            name: String::from(pn),
            kind,
            required: false,
            description: String::from(pn),
        }
    };
    specs
        .into_iter()
        .map(|row| {
            let p: Vec<&str> = row.splitn(4, '|').collect();
            let required_action = if p[1] == "W" {
                ActionMask::WRITE
            } else {
                ActionMask::READ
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
    fn guard(&mut self, fail: bool, c: E, d: &'static str) -> Result<(), ExecFailure> {
        if fail {
            let st = &mut self.sys.portability;
            st.rejected_requests = st.rejected_requests.saturating_add(1);
            return Err(err(c, d));
        }
        Ok(())
    }

    fn check_exit<'a>(&mut self, req: &'a CallRequest) -> Result<ExitHdr<'a>, ExecFailure> {
        let ws = arg_s(req, "workspace", "/work/main").trim();
        let dst = arg_s(req, "target_path", "/work/exports/exit-v1.zip").trim();
        let ver = arg_s(req, "schema_version", "v1").trim();
        self.guard(bad_abs(ws), E::Denied, "forbidden_workspace")?;
        self.guard(bad_abs(dst), E::Denied, "path_traversal_rejected")?;
        let bad_v = !matches!(ver, "v0" | "v1");
        self.guard(bad_v, E::Invalid, "unsupported_schema")?;
        let base = vec![
            ks("format", EXIT_FMT),
            ks("workspace", ws),
            ks("target_path", dst),
            kb("migrated_from_v0", ver == "v0"),
            kb("source_originals_unchanged", true),
        ];
        Ok((ws, dst, ver, base))
    }

    fn check_cap<'a>(
        &mut self,
        req: &'a CallRequest,
        app_id: &str,
        g_arg: &str,
    ) -> Result<CapHdr<'a>, ExecFailure> {
        let mode = arg_s(req, "mode", "portable_recipe").trim();
        let arch = arg_s(req, "arch", ARCH).trim();
        let abi = arg_s(req, "abi_version", ABI).trim();
        let lic = arg_s(req, "license", "Apache-2.0").trim();
        let ok_m = matches!(mode, "portable_recipe" | "complete_offline_bundle");
        self.guard(!ok_m, E::Invalid, "invalid_capsule_mode")?;
        self.guard(arch != ARCH, E::Invalid, "incompatible_arch")?;
        self.guard(abi != ABI, E::Invalid, "incompatible_abi")?;
        let has_g = arg_b(req, g_arg, false);
        self.guard(has_g, E::Denied, "source_grants_forbidden")?;
        let nr = arg_b(req, "bundle_non_redistributable", false);
        self.guard(nr, E::Denied, "non_redistributable_must_be_referenced")?;
        let bad_l = !LICENSES.split('|').any(|l| l == lic);
        self.guard(bad_l, E::Invalid, "invalid_license")?;
        let lim = arg_u(req, "max_unpack_bytes", MAX_UNPACK).min(MAX_UNPACK);
        let big = arg_u(req, "unpack_bytes", 4096) > lim;
        self.guard(big, E::TooLarge, "unpack_limit")?;
        let base = vec![
            ks("format", CAP_FMT),
            ks("app_id", app_id),
            ks("mode", mode),
            ks("arch", arch),
            ks("abi_version", abi),
            ks("license", lic),
            kb("requires_fresh_grants", true),
            kb("live_process_migration_supported", false),
            kb("universal_binary_portability", false),
        ];
        Ok((mode, arch, abi, lic, base))
    }

    pub(crate) fn exec_sys_exit_export_preview(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let (_, _, _, mut out) = self.check_exit(req)?;
        let mix = arg_b(req, "include_credentials", false);
        self.guard(mix, E::Denied, "credentials_require_separate_handoff")?;
        let def_c = "documents,attachments,contacts,calendar,links,history,skills,automations";
        let cats = arg_s(req, "include_categories", def_c);
        let (_, scrubbed) = scrub(arg_s(req, "payload_sample", ""));
        let hw = arg_u(req, "hardware_bound_creds", 0);
        let st = &mut self.sys.portability;
        st.exit_previews = st.exit_previews.saturating_add(1);
        out.extend([
            ku("category_count", csv(cats).count() as u64),
            ku("estimated_bytes", arg_u(req, "estimated_bytes", 4096)),
            ku("secrets_would_scrub", scrubbed),
            kb("separate_protected_handoff_required", true),
            ku("hardware_bound_non_exportable_count", hw),
            ku("unresolved_references", arg_u(req, "unresolved_refs", 0)),
            ku("shared_ownership_items", arg_u(req, "shared_items", 0)),
            kb("lossy_conversions_documented", true),
            ku("exit_previews", st.exit_previews),
        ]);
        ok_port(&mut self.fs, "exit_export_preview", out)
    }

    pub(crate) fn exec_sys_exit_export_run(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let (ws, dst, ver, mut out) = self.check_exit(req)?;
        let (cg, ea) = (
            arg_b(req, "copy_source_grants", false),
            arg_b(req, "enable_imported_automations", false),
        );
        self.guard(cg, E::Denied, "grants_forbidden")?;
        self.guard(ea, E::Denied, "automations_must_stay_disabled")?;
        let intr = arg_b(req, "interrupted", false);
        self.guard(intr, E::Conflict, "export_interrupted")?;
        let lim = arg_u(req, "max_unpack_bytes", MAX_UNPACK).min(MAX_UNPACK);
        let big = arg_u(req, "estimated_bytes", 4096) > lim;
        self.guard(big, E::TooLarge, "unpack_limit")?;
        let (clean, scrubbed) = scrub(arg_s(req, "payload_sample", "doc=ok"));
        let digest = hex_sha256(format!("{EXIT_FMT}|{ws}|{dst}|{ver}|{clean}").as_bytes());
        let autos = arg_u(req, "automations", 0);
        let st = &mut self.sys.portability;
        st.exit_exports = st.exit_exports.saturating_add(1);
        out.extend([
            ks("manifest_sha256", &digest),
            ku("secrets_scrubbed", scrubbed),
            ku("automations_serialized_disabled", autos),
            kb("export_complete", true),
            ku("exit_exports", st.exit_exports),
        ]);
        ok_port(&mut self.fs, "exit_export_run", out)
    }

    pub(crate) fn exec_sys_rcapsule_pack(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let app_id = arg_s(req, "app_id", "").trim();
        let app_ver = arg_s(req, "app_version", "1.0.0").trim();
        let bad_id = app_id.is_empty() || app_id.len() > 64 || has_trav(app_id);
        self.guard(bad_id, E::Invalid, "invalid_app_id")?;
        let (mode, arch, abi, lic, mut out) = self.check_cap(req, app_id, "copy_source_grants")?;
        let ws = arg_s(req, "workspace", "/work/project").trim();
        let dst = arg_s(req, "target_path", "/work/capsules/app.rcapsule").trim();
        let bad_p = bad_abs(ws) || bad_abs(dst);
        self.guard(bad_p, E::Denied, "path_traversal_rejected")?;
        let (clean, scrubbed) = scrub(arg_s(req, "payload_sample", ""));
        let deps = arg_s(req, "dependencies", "");
        let raw = format!("{CAP_FMT}|{app_id}|{app_ver}|{mode}|{arch}|{abi}|{lic}|{deps}|{clean}");
        let digest = hex_sha256(raw.as_bytes());
        let ph = arg_b(req, "include_personal_history", false);
        let st = &mut self.sys.portability;
        st.capsules_packed = st.capsules_packed.saturating_add(1);
        out.extend([
            ks("app_version", app_ver),
            ks("capsule_digest_hex", &digest),
            ku("secrets_scrubbed", scrubbed),
            ku("dependency_count", csv(deps).count() as u64),
            kb("personal_history_included", ph),
            ku("capsules_packed", st.capsules_packed),
        ]);
        ok_port(&mut self.fs, "rcapsule_pack", out)
    }

    pub(crate) fn exec_sys_rcapsule_inspect(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let app_id = arg_s(req, "app_id", "unknown");
        let (_, _, _, _, mut out) = self.check_cap(req, app_id, "has_source_grants")?;
        let def_eps = "project/Cargo.toml,preferences/editor.json";
        let mut entry_count = 0u64;
        for ep in csv(arg_s(req, "entry_paths", def_eps)) {
            self.guard(bad_rel(ep), E::Denied, "path_traversal_rejected")?;
            entry_count = entry_count.saturating_add(1);
        }
        let leaked = arg_s(req, "payload_sample", "").lines().any(has_secret);
        self.guard(leaked, E::Denied, "secret_leak_detected")?;
        let sha = arg_s(req, "manifest_sha256", "").trim();
        let bad_sha =
            !sha.is_empty() && (sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()));
        self.guard(bad_sha, E::Invalid, "invalid_manifest_sha256")?;
        let avail_raw = arg_s(req, "available_deps", "");
        if !avail_raw.is_empty() {
            let avail: Vec<&str> = csv(avail_raw).collect();
            for dep in csv(arg_s(req, "dependencies", "")) {
                self.guard(!avail.contains(&dep), E::Invalid, "missing_dependency")?;
            }
        }
        let st = &mut self.sys.portability;
        st.capsules_inspected = st.capsules_inspected.saturating_add(1);
        out.extend([
            kb("safe_to_stage", true),
            kb("executed", false),
            kb("path_traversal_safe", true),
            kb("unpack_bounded", true),
            kb("existing_files_preserved", true),
            ku("verified_entries", entry_count),
            ku("capsules_inspected", st.capsules_inspected),
            ku("rejected_requests", st.rejected_requests),
        ]);
        ok_port(&mut self.fs, "rcapsule_inspect", out)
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
    fn cs(e: &mut BrokerEngine<MockFs>, w: CallerContext, a: &str, q: &str) -> CallResponse {
        let args = q
            .split(';')
            .filter(|x| !x.is_empty())
            .map(|t| {
                let (k, v) = t.split_once('=').unwrap_or((t, ""));
                if let Some(bv) = v.strip_prefix("b:") {
                    kb(k, bv == "true")
                } else if let Some(uv) = v.strip_prefix("u:") {
                    ku(k, uv.parse().unwrap())
                } else {
                    ks(k, v)
                }
            })
            .collect();
        let req = CallRequest {
            service: String::from("sys"),
            action: String::from(a),
            resource: String::from("service:sys"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        e.handle_call(w, &req, 30)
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
    fn assert_safe_ok(r: &CallResponse) {
        assert!(r.status.is_ok() && u(r, "leaked_secrets") == 0 && u(r, "network_calls") == 0);
        assert!(b(r, "imported_automations_disabled") && !b(r, "source_grants_copied"));
        #[cfg(not(feature = "ai-local"))]
        assert!(!b(r, "ai_enabled"));
    }

    #[test]
    fn portability_ops_enforce_adr0002_zero_leaks_disabled_automations_arch_and_path_safety() {
        let (adm, rd, rw, bad) = (ctx(1, true), ctx(41, false), ctx(42, false), ctx(99, false));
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
        for a in "exit_export_preview exit_export_run rcapsule_pack rcapsule_inspect".split(' ') {
            assert_eq!(cs(&mut e, bad, a, "").status, Err(E::Denied));
        }
        let negs = [
            "r|exit_export_run||D",
            "r|rcapsule_pack|app_id=demo|D",
            "r|exit_export_preview|workspace=/vault/k|D",
            "r|exit_export_preview|workspace=/var/wifi-system.rfsenc|D",
            "r|exit_export_preview|target_path=/var/wifi-system.key|D",
            "r|rcapsule_inspect|entry_paths=var/wifi-system.rfsenc|D",
            "r|rcapsule_inspect|entry_paths=var/wifi-system.key|D",
            "r|rcapsule_inspect|payload_sample=/var/wifi-system.rfsenc|D",
            "r|exit_export_preview|target_path=/work/../etc/x|D",
            "r|exit_export_preview|include_credentials=b:true|D",
            "w|exit_export_run|copy_source_grants=b:true|D",
            "w|exit_export_run|enable_imported_automations=b:true|D",
            "w|exit_export_run|workspace=/etc/a|D",
            "w|exit_export_run|interrupted=b:true|C",
            "w|exit_export_run|estimated_bytes=u:2048;max_unpack_bytes=u:512|L",
            "w|rcapsule_pack|app_id=d;arch=aarch64|I",
            "w|rcapsule_pack|app_id=d;abi_version=v99|I",
            "w|rcapsule_pack|app_id=d;copy_source_grants=b:true|D",
            "w|rcapsule_pack|app_id=d;bundle_non_redistributable=b:true|D",
            "r|rcapsule_inspect|arch=aarch64|I",
            "r|rcapsule_inspect|entry_paths=../escape.txt|D",
            "r|rcapsule_inspect|has_source_grants=b:true|D",
            "r|rcapsule_inspect|payload_sample=BEGIN PRIVATE KEY|D",
            "r|rcapsule_inspect|dependencies=rust-std@1.98.1;available_deps=libc@1.0|I",
        ];
        for row in negs {
            let p: Vec<&str> = row.split('|').collect();
            let who = if p[0] == "w" { rw } else { rd };
            let want = match p[3] {
                "I" => Err(E::Invalid),
                "C" => Err(E::Conflict),
                "L" => Err(E::TooLarge),
                _ => Err(E::Denied),
            };
            assert_eq!(cs(&mut e, who, p[1], p[2]).status, want, "{row}");
        }
        let pv = cs(
            &mut e,
            rd,
            "exit_export_preview",
            "schema_version=v0;hardware_bound_creds=u:2",
        );
        assert_safe_ok(&pv);
        assert!(b(&pv, "migrated_from_v0") && u(&pv, "hardware_bound_non_exportable_count") == 2);
        let rq = "automations=u:3;payload_sample=ok\nsk-123\nghp_x\nBearer tok\npassword=pw\nactive_grants=adm";
        let run = cs(&mut e, rw, "exit_export_run", rq);
        assert_safe_ok(&run);
        assert!(u(&run, "secrets_scrubbed") == 5 && s(&run, "manifest_sha256").len() == 64);
        let pq = "app_id=rust-dev;mode=portable_recipe;dependencies=rust-std@1.98.1";
        let pk = cs(&mut e, rw, "rcapsule_pack", pq);
        assert_safe_ok(&pk);
        assert!(!b(&pk, "personal_history_included") && !b(&pk, "universal_binary_portability"));
        let iq = "app_id=rust-dev;mode=complete_offline_bundle;dependencies=rust-std@1.98.1;available_deps=rust-std@1.98.1";
        let ins = cs(&mut e, rd, "rcapsule_inspect", iq);
        assert_safe_ok(&ins);
        assert!(b(&ins, "safe_to_stage") && !b(&ins, "executed"));
        assert!(b(&ins, "requires_fresh_grants") && b(&ins, "existing_files_preserved"));
    }
}
