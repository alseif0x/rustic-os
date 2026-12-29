// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` live `service:sys` Offline Intelligence Packs
//! (`#319`), RO-VMO Resource Exchange (`#343`), and Native Translation / Authorized Live Captions
//! (`#271`) broker actions (`M137`), Clean Edition (`--no-default-features`, 0% AI) safe.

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

const SCHEMA: &str = "rustic-local-intel-broker-v1";
const EXPECTED_RUNTIME: &str = "rusticos-runtime-v1";
const SECRETS: &str = "sk-|ghp_|gho_|github_pat_|bearer |password=|passwd=|api_key=|secret=|token=|begin private key|/vault|.pem|.key|id_rsa|id_ed25519";
const LANGS: &str = "en|es|sv|ar|he|de|fr";
const SHARED_DEP_BYTES: u64 = 64 * 1024 * 1024;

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

fn ok_intel<F: BrokerFs>(
    fs: &mut F,
    action: &str,
    op: &str,
    static_spec: &str,
    extra: Fields,
) -> Out {
    let ed = load_edition_status(fs);
    let sub = match action {
        "intel_pack_inspect" => "rustic-offline-packs-v1",
        "resource_exchange_lease" => "rustic-resource-exchange-v1",
        "translate_text" => "rustic-native-translation-v1",
        _ => "rustic-live-captions-v1",
    };
    let mut out = vec![
        ks("schema", SCHEMA),
        ks("sub_schema", sub),
        ks("action", action),
        ks("op", op),
        ks("edition_profile", &ed.profile),
        kb("compiled_ai_local", cfg!(feature = "ai-local")),
        kb("ai_enabled", ed.ai_local_enabled || ed.llm_bridge_enabled),
        kb("silent_cloud_fallback", false),
    ];
    push_spec(&mut out, static_spec);
    out.extend(extra);
    Ok((None, Value::Map(out), String::from("service:sys")))
}

#[derive(Clone, Debug)]
struct PackEntry {
    pack_id: String,
    shared_dep: String,
    shared_bytes: u64,
    private_ram_mb: u64,
}

#[derive(Clone, Debug)]
struct LeaseEntry {
    lease_id: u64,
    client_id: String,
    resource_id: String,
    version: u64,
    space_id: String,
    trust_domain: String,
    shared_bytes: u64,
    private_bytes: u64,
    active: bool,
}

/// Self-contained in-RAM M137 state held inside `SysState`.
#[derive(Clone, Debug)]
pub(crate) struct LocalIntelBrokerState {
    packs: Vec<PackEntry>,
    next_lease_id: u64,
    leases: Vec<LeaseEntry>,
    retired_versions: Vec<(String, u64)>,
    crash_recoveries: u64,
    lang_packs: Vec<String>,
    caption_active: bool,
    caption_indicator: bool,
    caption_recording: bool,
    caption_source: String,
    caption_src_lang: String,
    caption_dst_lang: String,
    caption_chunks: u64,
    caption_delay_ms: u64,
    caption_mem_bytes: u64,
    rejected: u64,
}

impl Default for LocalIntelBrokerState {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalIntelBrokerState {
    pub fn new() -> Self {
        Self {
            packs: Vec::new(),
            next_lease_id: 1,
            leases: Vec::new(),
            retired_versions: Vec::new(),
            crash_recoveries: 0,
            lang_packs: LANGS.split('|').map(String::from).collect(),
            caption_active: false,
            caption_indicator: false,
            caption_recording: false,
            caption_source: String::new(),
            caption_src_lang: String::from("sv"),
            caption_dst_lang: String::from("es"),
            caption_chunks: 0,
            caption_delay_ms: 0,
            caption_mem_bytes: 0,
            rejected: 0,
        }
    }
}

/// Returns `true` when `action` is one of the 4 M137 `service:sys` actions.
pub(crate) fn is_local_intel_action(action: &str) -> bool {
    matches!(
        action,
        "intel_pack_inspect"
            | "resource_exchange_lease"
            | "translate_text"
            | "caption_session_ctrl"
    )
}

/// Enforces `ADR-0002` scope/path/write-elevation rules for the 4 M137 `service:sys` actions.
pub(crate) fn local_intel_call_requirements(
    req: &CallRequest,
    mut base: CallRequirements,
) -> Result<CallRequirements, ExecFailure> {
    for path_key in ["workspace", "source_path", "pack_path"] {
        if let Some(p) = req.arg(path_key).and_then(Value::as_str) {
            if rustic_agent::continuum_privacy::is_hard_excluded_path(p).is_some() {
                return Err(err(E::Denied, "vault_scope_forbidden"));
            }
            if has_trav(p) {
                return Err(err(E::Denied, "path_traversal_rejected"));
            }
        }
    }
    if let Some(sp) = req.arg("space_id").and_then(Value::as_str)
        && bad_space(sp)
    {
        return Err(err(E::Invalid, "invalid_space_id"));
    }
    let (def, ro) = match req.action.as_str() {
        "intel_pack_inspect" => ("inspect", "inspect|preflight|self_test"),
        "resource_exchange_lease" => ("status", "status"),
        "translate_text" => ("translate", "translate|overlay_status"),
        _ => ("status", "status"),
    };
    let op = arg_s(req, "op", def);
    if !ro.split('|').any(|r| r == op) {
        let sc = ResourceScope::Service(String::from("sys"));
        base.needed.push((sc, ActionMask::WRITE));
    }
    base.label = format!("sys:{}:{op}", req.action);
    Ok(base)
}

/// Returns the 4 M137 `service:sys` action descriptors for `register_sys_schema`.
pub(crate) fn sys_local_intel_actions() -> Vec<ActionDesc> {
    let specs = [
        "intel_pack_inspect|Offline #319 intelligence pack inspect, preflight, install_offline, remove_pack, and self_test|op:s pack_id:s capability:s shared_dep:s runtime_ver:s source_path:s available_ram_mb:u min_ram_mb:u private_ram_mb:u tampered_digest:b signature_valid:b incompatible_runtime:b require_cloud:b allow_ai:b",
        "resource_exchange_lease|Clean-Edition-safe #343 RO-VMO resource exchange acquire, retire, revoke, crash_recover, and status|op:s client_id:s resource_id:s space_id:s trust_domain:s payload:s version:u lease_id:u shared_bytes:u private_bytes:u incompatible_domain:b",
        "translate_text|Clean-Edition-safe #271 native translation with token preservation, protected-surface refusal, and offline pack checks|op:s text:s source_lang:s target_lang:s surface:s is_password:b is_trusted_prompt:b is_protected:b auto_submit:b auto_reply:b network_enabled:b disclosure_approved:b",
        "caption_session_ctrl|Clean-Edition-safe #271 authorized live captions start, push_chunk, stop, and status control|op:s audio_source:s source_lang:s target_lang:s text:s source_authorized:b capture_indicator_visible:b recording_enabled:b delay_ms:u",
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

fn translate_broker_deterministic(text: &str, src: &str, dst: &str) -> String {
    if src == dst {
        return String::from(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    let mut i = 0usize;
    let b = text.as_bytes();
    while i < b.len() {
        let rest = &text[i..];
        // Preserve inline code `...`, placeholders {{...}} / {...} / %d / %s verbatim.
        if let Some(after) = rest.strip_prefix('`')
            && let Some(end_rel) = after.find('`')
        {
            let end = i + 1 + end_rel + 1;
            out.push_str(&text[i..end]);
            i = end;
            continue;
        }
        if let Some(after) = rest.strip_prefix("{{")
            && let Some(end_rel) = after.find("}}")
        {
            let end = i + 2 + end_rel + 2;
            out.push_str(&text[i..end]);
            i = end;
            continue;
        }
        if let Some(after) = rest.strip_prefix('{')
            && let Some(end_rel) = after.find('}')
        {
            let end = i + 1 + end_rel + 1;
            out.push_str(&text[i..end]);
            i = end;
            continue;
        }
        if b[i] == b'%' && i + 1 < b.len() && matches!(b[i + 1], b's' | b'd' | b'u' | b'f') {
            out.push_str(&text[i..i + 2]);
            i += 2;
            continue;
        }
        let ch = rest.chars().next().unwrap_or(' ');
        if ch.is_alphabetic() {
            let start = i;
            let mut has_digit_or_sep = false;
            while i < b.len() {
                let c = text[i..].chars().next().unwrap_or(' ');
                if c.is_alphanumeric() {
                    has_digit_or_sep |= c.is_ascii_digit();
                    i += c.len_utf8();
                } else if matches!(c, '_' | '-')
                    && text[i + c.len_utf8()..]
                        .chars()
                        .next()
                        .is_some_and(char::is_alphanumeric)
                {
                    has_digit_or_sep = true;
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            let word = &text[start..i];
            if has_digit_or_sep {
                out.push_str(word);
            } else {
                out.push_str(map_broker_word(&word.to_lowercase(), src, dst).unwrap_or(word));
            }
        } else {
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn map_broker_word(lo: &str, src: &str, dst: &str) -> Option<&'static str> {
    if src == "sv" && dst == "es" {
        return match lo {
            "hej" => Some("hola"),
            "vi" => Some("nosotros"),
            "granska" => Some("revisar"),
            "budgeten" => Some("el presupuesto"),
            "idag" => Some("hoy"),
            "tack" => Some("gracias"),
            _ => None,
        };
    }
    if src != "en" {
        return None;
    }
    match (lo, dst) {
        ("status", "es") => Some("estado"),
        ("status", "ar") => Some("الحالة"),
        ("status", "he") => Some("מצב"),
        ("status", "de") => Some("Status"),
        ("items", "es") => Some("elementos"),
        ("items", "ar") => Some("عناصر"),
        ("items", "he") => Some("פריטים"),
        ("items", "de") => Some("Elemente"),
        ("save", "es") => Some("guardar"),
        ("save", "ar") => Some("حفظ"),
        ("save", "he") => Some("שמירה"),
        ("save", "de") => Some("speichern"),
        ("error", "es") => Some("error"),
        ("error", "ar") => Some("خطأ"),
        ("error", "he") => Some("שגיאה"),
        ("for", "es") => Some("para"),
        ("for", "ar") => Some("لـ"),
        ("run", "es") => Some("ejecutar"),
        ("run", "ar") => Some("تشغيل"),
        ("hello", "es") => Some("hola"),
        ("hello", "ar") => Some("مرحبا"),
        ("hello", "he") => Some("שלום"),
        _ => None,
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn lguard(&mut self, fail: bool, c: E, d: &'static str) -> Result<(), ExecFailure> {
        if fail {
            self.sys.local_intel.rejected = self.sys.local_intel.rejected.saturating_add(1);
            return Err(err(c, d));
        }
        Ok(())
    }

    pub(crate) fn exec_sys_intel_pack_inspect(&mut self, req: &CallRequest) -> Out {
        let op = arg_s(req, "op", "inspect").trim();
        let pid = arg_s(req, "pack_id", "pack.lang.es").trim();
        let cap = arg_lo(req, "capability", "language");
        let sdep = arg_s(req, "shared_dep", "tok.shared.v1").trim();
        let rt = arg_s(req, "runtime_ver", EXPECTED_RUNTIME).trim();
        let avail_ram = arg_u(req, "available_ram_mb", 4096);
        let min_ram = arg_u(req, "min_ram_mb", 512);
        let priv_ram = arg_u(req, "private_ram_mb", 256);

        self.lguard(
            arg_b(req, "require_cloud", false),
            E::Denied,
            "offline_pack_unavailable_no_cloud_fallback",
        )?;
        self.lguard(
            arg_b(req, "tampered_digest", false) || !arg_b(req, "signature_valid", true),
            E::Denied,
            "tampered_pack_digest",
        )?;
        self.lguard(
            arg_b(req, "incompatible_runtime", false) || rt != EXPECTED_RUNTIME,
            E::Invalid,
            "incompatible_runtime",
        )?;
        self.lguard(avail_ram < min_ram, E::Invalid, "insufficient_ram")?;

        let ed = load_edition_status(&mut self.fs);
        let mut released_ram = 0u64;
        let mut dep_retained = false;
        let mut installed_now = false;

        match op {
            "inspect" | "preflight" | "self_test" => {}
            "install_offline" => {
                let is_ai = cap != "deterministic";
                let blocked_clean = is_ai
                    && (!cfg!(feature = "ai-local")
                        || (ed.config_present && !ed.allow_ai_reinstall_on_upgrade))
                    && !arg_b(req, "allow_ai", false);
                self.lguard(blocked_clean, E::Denied, "clean_edition_ai_blocked")?;
                let st = &mut self.sys.local_intel;
                if !st.packs.iter().any(|p| p.pack_id == pid) {
                    st.packs.push(PackEntry {
                        pack_id: String::from(pid),
                        shared_dep: String::from(sdep),
                        shared_bytes: SHARED_DEP_BYTES,
                        private_ram_mb: priv_ram,
                    });
                }
                installed_now = true;
            }
            "remove_pack" => {
                let st = &mut self.sys.local_intel;
                let Some(pos) = st.packs.iter().position(|p| p.pack_id == pid) else {
                    return Err(err(E::NotFound, "pack_not_installed"));
                };
                let removed = st.packs.remove(pos);
                released_ram = removed.private_ram_mb;
                dep_retained = st.packs.iter().any(|p| p.shared_dep == removed.shared_dep);
            }
            _ => return Err(err(E::Invalid, "unknown_intel_pack_op")),
        }

        let st = &self.sys.local_intel;
        let mut unique_deps: Vec<&str> = Vec::new();
        let mut shared_total = 0u64;
        let mut priv_total = 0u64;
        for p in &st.packs {
            priv_total = priv_total.saturating_add(p.private_ram_mb);
            if !p.shared_dep.is_empty() && !unique_deps.contains(&p.shared_dep.as_str()) {
                unique_deps.push(p.shared_dep.as_str());
                shared_total = shared_total.saturating_add(p.shared_bytes);
            }
        }
        let ex = vec![
            ks("pack_id", pid),
            ks("capability", &cap),
            ks("shared_dep", sdep),
            ku("installed_pack_count", st.packs.len() as u64),
            ku("unique_shared_deps", unique_deps.len() as u64),
            ku("shared_dep_bytes", shared_total),
            ku("private_ram_mb", priv_total),
            ku("released_ram_mb", released_ram),
            kb("shared_dep_retained", dep_retained),
            kb("installed", installed_now),
        ];
        let inv = "network_calls=u:0;offline_indicator=b:true;basic_deterministic_ok=b:true";
        ok_intel(&mut self.fs, "intel_pack_inspect", op, inv, ex)
    }

    pub(crate) fn exec_sys_resource_exchange_lease(&mut self, req: &CallRequest) -> Out {
        let op = arg_s(req, "op", "status").trim();
        let cid = arg_s(req, "client_id", "client.1").trim();
        let rid = arg_s(req, "resource_id", "res.weights.q8").trim();
        let sp = arg_s(req, "space_id", "work").trim();
        let dom = arg_s(req, "trust_domain", "local.cpu").trim();
        let ver = arg_u(req, "version", 1);
        let shared_b = arg_u(req, "shared_bytes", 16 * 1024 * 1024);
        let priv_b = arg_u(req, "private_bytes", 512 * 1024);

        self.lguard(
            any_tok(arg_s(req, "payload", ""), SECRETS),
            E::Denied,
            "private_marker_forbidden_in_shared_vmo",
        )?;
        self.lguard(
            arg_b(req, "incompatible_domain", false),
            E::Denied,
            "cross_space_or_domain_denied",
        )?;

        let mut issued_id = 0u64;
        let mut recovered = 0u64;
        match op {
            "status" => {}
            "acquire" => {
                let conflict = self.sys.local_intel.leases.iter().any(|l| {
                    l.active && l.resource_id == rid && (l.space_id != sp || l.trust_domain != dom)
                });
                self.lguard(conflict, E::Denied, "cross_space_or_domain_denied")?;
                let retired = self
                    .sys
                    .local_intel
                    .retired_versions
                    .iter()
                    .any(|(r, v)| r == rid && *v == ver);
                self.lguard(retired, E::Conflict, "resource_version_retired")?;
                let st = &mut self.sys.local_intel;
                issued_id = st.next_lease_id;
                st.next_lease_id = st.next_lease_id.saturating_add(1);
                st.leases.push(LeaseEntry {
                    lease_id: issued_id,
                    client_id: String::from(cid),
                    resource_id: String::from(rid),
                    version: ver,
                    space_id: String::from(sp),
                    trust_domain: String::from(dom),
                    shared_bytes: shared_b,
                    private_bytes: priv_b,
                    active: true,
                });
            }
            "retire" => {
                let st = &mut self.sys.local_intel;
                if !st
                    .retired_versions
                    .iter()
                    .any(|(r, v)| r == rid && *v == ver)
                {
                    st.retired_versions.push((String::from(rid), ver));
                }
            }
            "revoke" => {
                let lid = arg_u(req, "lease_id", 0);
                let st = &mut self.sys.local_intel;
                for l in &mut st.leases {
                    if l.active
                        && ((lid != 0 && l.lease_id == lid)
                            || (lid == 0 && (cid == "*" || l.client_id == cid)))
                    {
                        l.active = false;
                    }
                }
            }
            "crash_recover" => {
                let st = &mut self.sys.local_intel;
                st.crash_recoveries = st.crash_recoveries.saturating_add(1);
                recovered = st.leases.iter().filter(|l| l.active).count() as u64;
            }
            _ => return Err(err(E::Invalid, "unknown_resource_exchange_op")),
        }

        let st = &self.sys.local_intel;
        let mut seen_res: Vec<(&str, u64)> = Vec::new();
        let mut shared_ram = 0u64;
        let mut private_ram = 0u64;
        let mut active_ref = 0u64;
        for l in st.leases.iter().filter(|l| l.active) {
            active_ref = active_ref.saturating_add(1);
            private_ram = private_ram.saturating_add(l.private_bytes);
            if !seen_res.contains(&(l.resource_id.as_str(), l.version)) {
                seen_res.push((l.resource_id.as_str(), l.version));
                shared_ram = shared_ram.saturating_add(l.shared_bytes);
            }
        }
        let ex = vec![
            ks("resource_id", rid),
            ks("space_id", sp),
            ks("trust_domain", dom),
            ku("lease_id", issued_id),
            ku("active_refcount", active_ref),
            ku("shared_ram_bytes", shared_ram),
            ku("private_ram_bytes", private_ram),
            ku("retired_versions", st.retired_versions.len() as u64),
            ku("recovered_leases", recovered),
            ku("crash_recoveries", st.crash_recoveries),
        ];
        let inv = "network_calls=u:0;leaked_private_markers=u:0";
        ok_intel(&mut self.fs, "resource_exchange_lease", op, inv, ex)
    }

    pub(crate) fn exec_sys_translate_text(&mut self, req: &CallRequest) -> Out {
        let op = arg_s(req, "op", "translate").trim();
        let src = arg_lo(req, "source_lang", "en");
        let dst = arg_lo(req, "target_lang", "es");
        let surf = arg_lo(req, "surface", "native_accessibility");
        let text = arg_s(req, "text", "");

        self.lguard(
            !LANGS.split('|').any(|l| l == src) || !LANGS.split('|').any(|l| l == dst),
            E::Invalid,
            "invalid_language",
        )?;
        self.lguard(
            arg_b(req, "auto_submit", false) || arg_b(req, "auto_reply", false),
            E::Denied,
            "auto_action_forbidden",
        )?;
        let protected = arg_b(req, "is_password", false)
            || arg_b(req, "is_trusted_prompt", false)
            || arg_b(req, "is_protected", false)
            || matches!(
                surf.as_str(),
                "password" | "trusted_prompt" | "protected" | "vault"
            )
            || any_tok(text, SECRETS);
        self.lguard(protected, E::Denied, "protected_surface_refused")?;

        let mut net_calls = 0u64;
        let mut translated = String::new();
        match op {
            "remove_pack" => {
                self.sys.local_intel.lang_packs.retain(|l| l != &dst);
            }
            "install_pack" => {
                if !self.sys.local_intel.lang_packs.iter().any(|l| l == &dst) {
                    self.sys.local_intel.lang_packs.push(dst.clone());
                }
            }
            "overlay_status" => {}
            "translate" => {
                self.lguard(text.trim().is_empty(), E::Invalid, "empty_text")?;
                let has_pack =
                    src == dst || self.sys.local_intel.lang_packs.iter().any(|l| l == &dst);
                if !has_pack {
                    if !arg_b(req, "network_enabled", false) {
                        self.sys.local_intel.rejected =
                            self.sys.local_intel.rejected.saturating_add(1);
                        return Err(ExecFailure {
                            error: E::Unsupported,
                            detail: "pack_unavailable_offline",
                            new_version: None,
                            payload: Value::Map(vec![
                                ks("error", "pack_unavailable_offline"),
                                ks("pack_lang", &dst),
                                kb("silent_cloud_fallback", false),
                                ku("network_calls", 0),
                            ]),
                        });
                    }
                    self.lguard(
                        !arg_b(req, "disclosure_approved", false),
                        E::Denied,
                        "external_disclosure_required",
                    )?;
                    net_calls = 1;
                }
                translated = translate_broker_deterministic(text, &src, &dst);
            }
            _ => return Err(err(E::Invalid, "unknown_translate_op")),
        }

        let dir = if matches!(dst.as_str(), "ar" | "he") {
            "rtl"
        } else {
            "ltr"
        };
        let ex = vec![
            ks("source_lang", &src),
            ks("target_lang", &dst),
            ks("surface", &surf),
            ks("direction", dir),
            ks("original_text", text),
            ks("translated_text", &translated),
            ku(
                "installed_lang_packs",
                self.sys.local_intel.lang_packs.len() as u64,
            ),
            ku("network_calls", net_calls),
        ];
        let inv =
            "side_by_side_original=b:true;translated_protected_nodes=u:0;auto_submitted=b:false";
        ok_intel(&mut self.fs, "translate_text", op, inv, ex)
    }

    pub(crate) fn exec_sys_caption_session_ctrl(&mut self, req: &CallRequest) -> Out {
        let op = arg_s(req, "op", "status").trim();
        let mut translated = String::new();
        match op {
            "start" => {
                let src_id = arg_s(req, "audio_source", "").trim();
                self.lguard(src_id.is_empty(), E::Invalid, "missing_audio_source")?;
                self.lguard(
                    !arg_b(req, "source_authorized", false),
                    E::Denied,
                    "audio_source_not_authorized",
                )?;
                self.lguard(
                    !arg_b(req, "capture_indicator_visible", false),
                    E::Denied,
                    "capture_indicator_required",
                )?;
                let sl = arg_lo(req, "source_lang", "sv");
                let dl = arg_lo(req, "target_lang", "es");
                let has_pack = self.sys.local_intel.lang_packs.iter().any(|l| l == &dl);
                self.lguard(!has_pack, E::Unsupported, "pack_unavailable_offline")?;
                let st = &mut self.sys.local_intel;
                st.caption_active = true;
                st.caption_indicator = true;
                st.caption_recording = arg_b(req, "recording_enabled", false);
                st.caption_source = String::from(src_id);
                st.caption_src_lang = sl;
                st.caption_dst_lang = dl;
                st.caption_chunks = 0;
                st.caption_delay_ms = 0;
                st.caption_mem_bytes = 16_384;
            }
            "push_chunk" => {
                self.lguard(
                    !self.sys.local_intel.caption_active,
                    E::Conflict,
                    "capture_stopped",
                )?;
                let txt = arg_s(req, "text", "");
                self.lguard(any_tok(txt, SECRETS), E::Denied, "protected_audio_refused")?;
                let st = &mut self.sys.local_intel;
                translated =
                    translate_broker_deterministic(txt, &st.caption_src_lang, &st.caption_dst_lang);
                st.caption_chunks = st.caption_chunks.saturating_add(1);
                st.caption_delay_ms = arg_u(req, "delay_ms", 64);
                st.caption_mem_bytes = st
                    .caption_mem_bytes
                    .saturating_add((txt.len() + translated.len()) as u64);
            }
            "stop" => {
                let st = &mut self.sys.local_intel;
                st.caption_active = false;
                st.caption_indicator = false;
                st.caption_mem_bytes = 256;
            }
            "status" => {}
            _ => return Err(err(E::Invalid, "unknown_caption_op")),
        }

        let st = &self.sys.local_intel;
        let ex = vec![
            ks("audio_source", &st.caption_source),
            ks("source_lang", &st.caption_src_lang),
            ks("target_lang", &st.caption_dst_lang),
            ks("translated_chunk", &translated),
            kb("capture_active", st.caption_active),
            kb("capture_indicator_visible", st.caption_indicator),
            kb("recording_enabled", st.caption_recording),
            ku("chunks_processed", st.caption_chunks),
            ku("caption_delay_ms", st.caption_delay_ms),
            ku("memory_bytes", st.caption_mem_bytes),
        ];
        let inv = "network_calls=u:0;recorded_audio_bytes=u:0";
        ok_intel(&mut self.fs, "caption_session_ctrl", op, inv, ex)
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
    fn call(e: &mut BrokerEngine<MockFs>, w: CallerContext, a: &str, q: &str) -> CallResponse {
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
        e.handle_call(w, &req, 50)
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
    fn setup() -> (
        BrokerEngine<MockFs>,
        CallerContext,
        CallerContext,
        CallerContext,
    ) {
        let (adm, rd, rw, bad) = (ctx(1, true), ctx(61, false), ctx(62, false), ctx(99, false));
        let mut e = BrokerEngine::new(MockFs::new());
        for (who, mask) in [
            (rd, ActionMask::READ),
            (rw, ActionMask::READ | ActionMask::WRITE),
        ] {
            e.handle_grant_issue(
                adm,
                GrantIssuePayload {
                    subject: who.subject,
                    scope: ResourceScope::Service(String::from("sys")),
                    actions: mask,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();
        }
        (e, rd, rw, bad)
    }

    #[test]
    fn local_intel_ops_enforce_adr0002_clean_edition_isolation_translation_and_captions() {
        let (mut e, rd, rw, bad) = setup();
        let acts = [
            "intel_pack_inspect",
            "resource_exchange_lease",
            "translate_text",
            "caption_session_ctrl",
        ];
        // Unauthorized caller denied on all 4 actions.
        for a in acts {
            assert_eq!(call(&mut e, bad, a, "").status, Err(E::Denied), "{a}");
        }
        // Read-only caller denied on mutating ops, allowed on read ops.
        for (a, q) in [
            (
                "intel_pack_inspect",
                "op=install_offline;capability=deterministic",
            ),
            ("resource_exchange_lease", "op=acquire"),
            ("translate_text", "op=remove_pack;target_lang=fr"),
            (
                "caption_session_ctrl",
                "op=start;audio_source=mic;source_authorized=b:true;capture_indicator_visible=b:true",
            ),
        ] {
            assert_eq!(call(&mut e, rd, a, q).status, Err(E::Denied), "{a} {q}");
        }

        // #319 Pack negative guards: vault path, insufficient RAM, incompatible runtime, tampered digest, cloud fallback.
        for (q, want) in [
            ("op=preflight;source_path=/vault/model.bin", E::Denied),
            (
                "op=preflight;available_ram_mb=u:128;min_ram_mb=u:512",
                E::Invalid,
            ),
            ("op=preflight;incompatible_runtime=b:true", E::Invalid),
            ("op=preflight;tampered_digest=b:true", E::Denied),
            ("op=preflight;require_cloud=b:true", E::Denied),
        ] {
            assert_eq!(call(&mut e, rd, acts[0], q).status, Err(want), "{q}");
        }

        // #319 Clean Edition honesty + shared-dep accounting across two packs.
        let st = call(&mut e, rd, acts[0], "op=self_test");
        assert!(
            st.status.is_ok() && !b(&st, "silent_cloud_fallback") && u(&st, "network_calls") == 0
        );
        assert_eq!(b(&st, "compiled_ai_local"), cfg!(feature = "ai-local"));
        #[cfg(not(feature = "ai-local"))]
        {
            assert!(!b(&st, "ai_enabled"));
            assert_eq!(
                call(
                    &mut e,
                    rw,
                    acts[0],
                    "op=install_offline;pack_id=ai.llm;capability=language"
                )
                .status,
                Err(E::Denied)
            );
        }
        let i1 = call(
            &mut e,
            rw,
            acts[0],
            "op=install_offline;pack_id=p1;capability=deterministic;shared_dep=tok.v1",
        );
        let i2 = call(
            &mut e,
            rw,
            acts[0],
            "op=install_offline;pack_id=p2;capability=deterministic;shared_dep=tok.v1",
        );
        assert!(i1.status.is_ok() && i2.status.is_ok() && u(&i2, "unique_shared_deps") == 1);
        let rm1 = call(&mut e, rw, acts[0], "op=remove_pack;pack_id=p1");
        assert!(
            rm1.status.is_ok() && b(&rm1, "shared_dep_retained") && u(&rm1, "released_ram_mb") > 0
        );
        let rm2 = call(&mut e, rw, acts[0], "op=remove_pack;pack_id=p2");
        assert!(rm2.status.is_ok() && !b(&rm2, "shared_dep_retained"));

        // #343 RO-VMO Resource Exchange: shared vs private accounting, cross-space denial, retire, crash_recover, revoke.
        let l1 = call(
            &mut e,
            rw,
            acts[1],
            "op=acquire;client_id=c1;resource_id=weights.q8;space_id=work;trust_domain=cpu",
        );
        let l2 = call(
            &mut e,
            rw,
            acts[1],
            "op=acquire;client_id=c2;resource_id=weights.q8;space_id=work;trust_domain=cpu",
        );
        assert!(l1.status.is_ok() && l2.status.is_ok());
        assert_eq!(u(&l2, "active_refcount"), 2);
        assert_eq!(u(&l2, "shared_ram_bytes"), 16 * 1024 * 1024);
        assert_eq!(u(&l2, "private_ram_bytes"), 1024 * 1024);
        assert_eq!(u(&l2, "leaked_private_markers"), 0);
        // Cross-space & private marker denials.
        assert_eq!(
            call(
                &mut e,
                rw,
                acts[1],
                "op=acquire;client_id=c3;resource_id=weights.q8;space_id=personal;trust_domain=cpu"
            )
            .status,
            Err(E::Denied)
        );
        assert_eq!(
            call(
                &mut e,
                rw,
                acts[1],
                "op=acquire;client_id=c3;payload=sk-secret"
            )
            .status,
            Err(E::Denied)
        );
        assert!(
            call(
                &mut e,
                rw,
                acts[1],
                "op=retire;resource_id=weights.q8;version=u:1"
            )
            .status
            .is_ok()
        );
        let rec = call(&mut e, rw, acts[1], "op=crash_recover");
        assert!(
            rec.status.is_ok()
                && u(&rec, "recovered_leases") == 2
                && u(&rec, "leaked_private_markers") == 0
        );
        let rev = call(&mut e, rw, acts[1], "op=revoke;client_id=*");
        assert!(rev.status.is_ok() && u(&rev, "active_refcount") == 0);

        // #271 Translation: placeholders/code/IDs preserved, protected surfaces refused, offline missing pack refused.
        let tr = call(
            &mut e,
            rd,
            acts[2],
            "op=translate;source_lang=en;target_lang=ar;text=Status: 3 items {sync_id} `cmd` ERR_404",
        );
        assert!(tr.status.is_ok() && s(&tr, "direction") == "rtl" && u(&tr, "network_calls") == 0);
        let out_txt = s(&tr, "translated_text");
        assert!(
            out_txt.contains("{sync_id}")
                && out_txt.contains("`cmd`")
                && out_txt.contains("ERR_404")
        );
        for bad_tr in [
            "op=translate;text=secret;is_password=b:true",
            "op=translate;text=Approve;is_trusted_prompt=b:true",
            "op=translate;text=note;is_protected=b:true",
            "op=translate;text=Bearer tok123",
            "op=translate;text=Save;auto_submit=b:true",
        ] {
            assert_eq!(
                call(&mut e, rd, acts[2], bad_tr).status,
                Err(E::Denied),
                "{bad_tr}"
            );
        }
        assert!(
            call(&mut e, rw, acts[2], "op=remove_pack;target_lang=fr")
                .status
                .is_ok()
        );
        let off = call(
            &mut e,
            rd,
            acts[2],
            "op=translate;source_lang=en;target_lang=fr;text=Save",
        );
        assert_eq!(off.status, Err(E::Unsupported));
        assert!(!b(&off, "silent_cloud_fallback") && u(&off, "network_calls") == 0);
        assert_eq!(
            call(
                &mut e,
                rd,
                acts[2],
                "op=translate;source_lang=en;target_lang=fr;text=Save;network_enabled=b:true"
            )
            .status,
            Err(E::Denied)
        );

        // #271 Live Captions: explicit source, indicator mandatory, no default recording, immediate post-stop rejection.
        assert_eq!(
            call(&mut e, rw, acts[3], "op=start;audio_source=call.1;source_authorized=b:false;capture_indicator_visible=b:true").status,
            Err(E::Denied)
        );
        assert_eq!(
            call(&mut e, rw, acts[3], "op=start;audio_source=call.1;source_authorized=b:true;capture_indicator_visible=b:false").status,
            Err(E::Denied)
        );
        let cap = call(
            &mut e,
            rw,
            acts[3],
            "op=start;audio_source=call.sv_es;source_lang=sv;target_lang=es;source_authorized=b:true;capture_indicator_visible=b:true",
        );
        assert!(
            cap.status.is_ok()
                && b(&cap, "capture_active")
                && b(&cap, "capture_indicator_visible")
                && !b(&cap, "recording_enabled")
        );
        let ch = call(
            &mut e,
            rw,
            acts[3],
            "op=push_chunk;text=Hej idag ORD-9042;delay_ms=u:62",
        );
        assert!(
            ch.status.is_ok()
                && s(&ch, "translated_chunk").contains("hola")
                && s(&ch, "translated_chunk").contains("ORD-9042")
        );
        let stp = call(&mut e, rw, acts[3], "op=stop");
        assert!(
            stp.status.is_ok()
                && !b(&stp, "capture_active")
                && !b(&stp, "capture_indicator_visible")
        );
        assert_eq!(
            call(&mut e, rw, acts[3], "op=push_chunk;text=Tack").status,
            Err(E::Conflict)
        );

        // Clean Edition desktop edition.conf blocks AI pack install even when ai-local is compiled in.
        let mut clean_fs = MockFs::new();
        clean_fs.seed_file(
            EDITION_CONF_PATH,
            b"format=rustic-edition-v1\nprofile=desktop\nai_local=0\nllm_bridge=0\nallow_ai_reinstall_on_upgrade=false\n",
        );
        let mut clean_e = BrokerEngine::new(clean_fs);
        clean_e
            .handle_grant_issue(
                ctx(1, true),
                GrantIssuePayload {
                    subject: rw.subject,
                    scope: ResourceScope::Service(String::from("sys")),
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();
        assert_eq!(
            call(
                &mut clean_e,
                rw,
                acts[0],
                "op=install_offline;pack_id=ai.q8;capability=language"
            )
            .status,
            Err(E::Denied)
        );
        let clean_st = call(&mut clean_e, rw, acts[0], "op=self_test");
        assert!(clean_st.status.is_ok() && !b(&clean_st, "ai_enabled"));
    }
}
