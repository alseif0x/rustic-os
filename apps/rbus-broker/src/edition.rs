// SPDX-License-Identifier: Apache-2.0
//! Clean Edition configuration parser, `sys.edition` read-only reporting, and
//! fail-closed package-installation guard against silent AI component reinstalls.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_pkg::Package;
use rustic_rbus::{ActionDesc, ActionMask, RBusError, Value};
use rustic_sdk::vfs::VfsError;

use crate::engine::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess};

/// Canonical VFS path for the active RusticOS edition descriptor.
pub const EDITION_CONF_PATH: &str = "/etc/sys/edition.conf";
/// Canonical format header required by [`EDITION_CONF_PATH`].
pub const EDITION_CONF_FORMAT: &str = "rustic-edition-v1";
/// Whether on-device quantized Q8 local AI (`rustic-ai-local`) is compiled in.
pub const COMPILED_AI_LOCAL: bool = cfg!(feature = "ai-local");
/// Whether the `virtio-vsock` host LLM bridge (`llm.*`) is compiled in.
pub const COMPILED_LLM_BRIDGE: bool = cfg!(feature = "llm-bridge");
/// Paths inspected for retained AI state so users know what remains on disk.
pub const RETAINED_AI_PATHS: [&str; 3] = ["/var/agents", "/etc/assistant", "/var/ai"];

/// Parsed and truthfully clamped runtime edition status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditionStatus {
    pub profile: String,
    pub compiled_ai_local: bool,
    pub compiled_llm_bridge: bool,
    pub ai_local_enabled: bool,
    pub llm_bridge_enabled: bool,
    pub mcp_enabled: bool,
    pub assistant_enabled: bool,
    pub guest_agent_enabled: bool,
    pub allow_ai_reinstall_on_upgrade: bool,
    pub recipe_sha256: String,
    pub config_present: bool,
}

impl EditionStatus {
    const fn default_profile_name() -> &'static str {
        if !COMPILED_AI_LOCAL && !COMPILED_LLM_BRIDGE {
            "clean"
        } else {
            "intelligence"
        }
    }

    fn fallback(ai_local: bool, llm_bridge: bool, enable_optional: bool) -> Self {
        Self {
            profile: String::from(Self::default_profile_name()),
            compiled_ai_local: COMPILED_AI_LOCAL,
            compiled_llm_bridge: COMPILED_LLM_BRIDGE,
            ai_local_enabled: ai_local,
            llm_bridge_enabled: llm_bridge,
            mcp_enabled: enable_optional,
            assistant_enabled: enable_optional,
            guest_agent_enabled: enable_optional,
            allow_ai_reinstall_on_upgrade: enable_optional,
            recipe_sha256: String::new(),
            config_present: false,
        }
    }

    /// Fallback used when `/etc/sys/edition.conf` does not exist on disk.
    pub fn default_when_missing() -> Self {
        let compiled_clean = !COMPILED_AI_LOCAL && !COMPILED_LLM_BRIDGE;
        Self::fallback(COMPILED_AI_LOCAL, COMPILED_LLM_BRIDGE, !compiled_clean)
    }

    /// Fail-closed fallback used when `/etc/sys/edition.conf` exists but is malformed/unreadable.
    pub fn fail_closed_malformed() -> Self {
        Self::fallback(false, false, false)
    }
}

fn parse_bool(raw: &str) -> Option<bool> {
    let t = raw.trim();
    if t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes") {
        Some(true)
    } else if t == "0" || t.eq_ignore_ascii_case("false") || t.eq_ignore_ascii_case("no") {
        Some(false)
    } else {
        None
    }
}

fn is_valid_profile_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Strictly parses a `rustic-edition-v1` `/etc/sys/edition.conf` document.
pub fn parse_edition_conf(raw: &str) -> Option<EditionStatus> {
    let mut st = EditionStatus::fail_closed_malformed();
    let (mut format_ok, mut allow_reinstall) = (false, None);
    for line in raw.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=')?;
        let (key, val) = (k.trim(), v.trim());
        if key.is_empty() {
            return None;
        }
        match key {
            "format" if val == EDITION_CONF_FORMAT => format_ok = true,
            "format" => return None,
            "profile" if is_valid_profile_id(val) => st.profile = String::from(val),
            "profile" => return None,
            "ai_local" => st.ai_local_enabled = parse_bool(val)? && COMPILED_AI_LOCAL,
            "llm_bridge" => st.llm_bridge_enabled = parse_bool(val)? && COMPILED_LLM_BRIDGE,
            "mcp" => st.mcp_enabled = parse_bool(val)?,
            "assistant" => st.assistant_enabled = parse_bool(val)?,
            "guest_agent" => st.guest_agent_enabled = parse_bool(val)?,
            "allow_ai_reinstall_on_upgrade" => allow_reinstall = Some(parse_bool(val)?),
            "recipe_sha256" if val.len() <= 128 && val.bytes().all(|b| b > 0x20 && b < 0x7f) => {
                st.recipe_sha256 = String::from(val);
            }
            "recipe_sha256" => return None,
            _ => {}
        }
    }
    if !format_ok {
        return None;
    }
    let clean_profile = ["core", "desktop", "clean", "developer"]
        .iter()
        .any(|p| st.profile.eq_ignore_ascii_case(p));
    st.allow_ai_reinstall_on_upgrade = allow_reinstall.unwrap_or(!clean_profile);
    st.config_present = true;
    Some(st)
}

/// Loads `/etc/sys/edition.conf` from `fs`, falling back fail-closed when missing or malformed.
pub fn load_edition_status<F: BrokerFs>(fs: &mut F) -> EditionStatus {
    match fs.read_file(EDITION_CONF_PATH) {
        Ok(bytes) => core::str::from_utf8(&bytes)
            .ok()
            .and_then(parse_edition_conf)
            .unwrap_or_else(EditionStatus::fail_closed_malformed),
        Err(VfsError::NotFound) => EditionStatus::default_when_missing(),
        Err(_) => EditionStatus::fail_closed_malformed(),
    }
}

/// Lists any retained AI data/config paths currently present on `fs`.
pub fn detect_retained_ai_paths<F: BrokerFs>(fs: &mut F) -> Vec<String> {
    RETAINED_AI_PATHS
        .iter()
        .filter(|path| fs.stat(path).is_ok())
        .map(|&path| String::from(path))
        .collect()
}

fn is_ai_stem(stem: &str) -> bool {
    let s = stem.strip_suffix(".elf").unwrap_or(stem);
    let s = s.strip_prefix("rustic-").unwrap_or(s);
    let exact = [
        "assistant",
        "guest-agent",
        "mcp-adapter",
        "ai-local",
        "copilot",
        "ai",
        "llm",
    ];
    let pfx = [
        "ai-",
        "llm-",
        "copilot",
        "assistant-",
        "guest-agent-",
        "mcp-adapter-",
    ];
    exact.contains(&s) || pfx.iter().any(|p| s.starts_with(p))
}

/// Returns `true` when `name` identifies an AI / assistant / MCP package component.
pub fn is_ai_package_name(name: &str) -> bool {
    is_ai_stem(&name.trim().to_ascii_lowercase())
}

/// Returns `true` when an installed file path targets an AI / assistant / MCP component.
pub fn is_ai_component_path(path: &str) -> bool {
    let l = path.trim().to_ascii_lowercase();
    matches!(l.as_str(), "/etc/assistant" | "/var/ai")
        || l.starts_with("/etc/assistant/")
        || l.starts_with("/var/ai/")
        || is_ai_stem(l.rsplit('/').next().unwrap_or(""))
}

/// Enforces Clean Edition no-silent-AI-reinstall policy BEFORE touching disk.
pub(crate) fn check_pkg_allowed_by_edition<F: BrokerFs>(
    fs: &mut F,
    pkg: &Package,
    explicit_allow_ai: bool,
) -> Result<(), ExecFailure> {
    if explicit_allow_ai {
        return Ok(());
    }
    let targets_ai =
        is_ai_package_name(&pkg.name) || pkg.files.iter().any(|f| is_ai_component_path(&f.path));
    if targets_ai && !load_edition_status(fs).allow_ai_reinstall_on_upgrade {
        return Err(ExecFailure::with_detail(
            RBusError::Denied,
            "clean_edition_ai_blocked",
        ));
    }
    Ok(())
}

/// Appends the read-only `sys.edition` action descriptor to the `sys` service schema.
pub(crate) fn register_edition_actions(actions: &mut Vec<ActionDesc>) {
    actions.push(ActionDesc {
        name: String::from("edition"),
        description: String::from(
            "Inspect compiled capabilities, active /etc/sys/edition.conf policy, and retained AI data paths",
        ),
        required_action: ActionMask::READ,
        params: Vec::new(),
    });
}

fn kv(key: &str, val: Value) -> (String, Value) {
    (String::from(key), val)
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn edition_summary_fields(&mut self) -> [(String, Value); 2] {
        let status = load_edition_status(&mut self.fs);
        [
            kv("edition_profile", Value::Str(status.profile)),
            kv("edition_ai_local", Value::Bool(status.ai_local_enabled)),
        ]
    }

    pub(crate) fn exec_sys_edition(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let s = load_edition_status(&mut self.fs);
        let retained = detect_retained_ai_paths(&mut self.fs)
            .into_iter()
            .map(Value::Str)
            .collect();
        let payload = Value::Map(vec![
            kv("profile", Value::Str(s.profile)),
            kv("compiled_ai_local", Value::Bool(s.compiled_ai_local)),
            kv("compiled_llm_bridge", Value::Bool(s.compiled_llm_bridge)),
            kv("ai_local_enabled", Value::Bool(s.ai_local_enabled)),
            kv("llm_bridge_enabled", Value::Bool(s.llm_bridge_enabled)),
            kv("mcp_enabled", Value::Bool(s.mcp_enabled)),
            kv("assistant_enabled", Value::Bool(s.assistant_enabled)),
            kv("guest_agent_enabled", Value::Bool(s.guest_agent_enabled)),
            kv(
                "allow_ai_reinstall_on_upgrade",
                Value::Bool(s.allow_ai_reinstall_on_upgrade),
            ),
            kv("recipe_sha256", Value::Str(s.recipe_sha256)),
            kv("config_present", Value::Bool(s.config_present)),
            kv("retained_ai_paths", Value::List(retained)),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{
        BOOT_GEN, CallerContext, DEFAULT_PKG_PUBKEY_PATH, default_schema_registry, mock_fs::MockFs,
    };
    use rustic_pkg::PkgFile;
    use rustic_rbus::{CallRequest, CallResponse, SubjectId};

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 2),
        is_admin: true,
    };

    fn run(
        e: &mut BrokerEngine<MockFs>,
        svc: &str,
        act: &str,
        args: Vec<(String, Value)>,
    ) -> CallResponse {
        e.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from(svc),
                action: String::from(act),
                resource: alloc::format!("service:{svc}"),
                args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            10,
        )
    }

    fn kvs(k: &str, v: &str) -> (String, Value) {
        kv(k, Value::Str(String::from(v)))
    }
    fn gs<'a>(r: &'a CallResponse, k: &str) -> Option<&'a str> {
        r.payload.get(k).and_then(Value::as_str)
    }
    fn gb(r: &CallResponse, k: &str) -> Option<bool> {
        r.payload.get(k).and_then(Value::as_bool)
    }

    #[test]
    fn parses_edition_conf_truthfully_and_fails_closed_on_malformed() {
        let mut fs = MockFs::new();
        let m = load_edition_status(&mut fs);
        let clean = !COMPILED_AI_LOCAL && !COMPILED_LLM_BRIDGE;
        assert!(!m.config_present && m.profile == if clean { "clean" } else { "intelligence" });
        assert_eq!(m.compiled_ai_local, COMPILED_AI_LOCAL);
        assert_eq!(m.compiled_llm_bridge, COMPILED_LLM_BRIDGE);

        let d = parse_edition_conf(
            "format=rustic-edition-v1\nprofile=desktop\nai_local=0\nllm_bridge=0\n\
             mcp=0\nassistant=0\nguest_agent=0\nallow_ai_reinstall_on_upgrade=false\n\
             recipe_sha256=deadbeef1234\nui=1\n",
        )
        .unwrap();
        assert!(d.config_present && d.profile == "desktop" && d.recipe_sha256 == "deadbeef1234");
        assert!(!d.ai_local_enabled && !d.llm_bridge_enabled && !d.mcp_enabled);
        assert!(!d.assistant_enabled && !d.allow_ai_reinstall_on_upgrade);

        let intel = parse_edition_conf(
            "format=rustic-edition-v1\nprofile=intelligence\nai_local=1\nllm_bridge=true\n\
             mcp=1\nassistant=1\nguest_agent=1\n",
        )
        .unwrap();
        assert_eq!(intel.ai_local_enabled, COMPILED_AI_LOCAL);
        assert_eq!(intel.llm_bridge_enabled, COMPILED_LLM_BRIDGE);
        assert!(intel.allow_ai_reinstall_on_upgrade);

        for bad in [
            "profile=desktop\n",
            "format=wrong-v2\nprofile=desktop\n",
            "format=rustic-edition-v1\nai_local=maybe\n",
        ] {
            assert!(parse_edition_conf(bad).is_none());
        }
        fs.seed_file(EDITION_CONF_PATH, b"corrupt-edition-file");
        let fb = load_edition_status(&mut fs);
        assert!(!fb.config_present && !fb.allow_ai_reinstall_on_upgrade);
    }

    #[test]
    fn sys_edition_hw_info_and_feature_absence_work() {
        let mut fs = MockFs::new();
        fs.seed_file(
            EDITION_CONF_PATH,
            b"format=rustic-edition-v1\nprofile=desktop\nai_local=0\nllm_bridge=0\n\
              mcp=0\nassistant=0\nguest_agent=0\nallow_ai_reinstall_on_upgrade=0\nrecipe_sha256=abc\n",
        );
        fs.seed_file("/var/agents/state.txt", b"retained\n");
        fs.seed_file("/etc/assistant/endpoint.txt", b"https://example.test\n");

        let mut e = BrokerEngine::new(fs);
        let ed = run(&mut e, "sys", "edition", Vec::new());
        assert_eq!(ed.status, Ok(()));
        assert_eq!(gs(&ed, "profile"), Some("desktop"));
        assert_eq!(gb(&ed, "config_present"), Some(true));
        assert_eq!(gb(&ed, "compiled_ai_local"), Some(COMPILED_AI_LOCAL));
        let paths: Vec<_> = ed
            .payload
            .get("retained_ai_paths")
            .and_then(Value::as_list)
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(paths, vec!["/var/agents", "/etc/assistant"]);

        let hw = run(&mut e, "sys", "hw_info", Vec::new());
        assert_eq!(gs(&hw, "edition_profile"), Some("desktop"));
        assert_eq!(gb(&hw, "edition_ai_local"), Some(false));

        let reg = default_schema_registry();
        assert!(reg.describe("index").is_some());
        assert_eq!(run(&mut e, "index", "stats", Vec::new()).status, Ok(()));
        #[cfg(not(feature = "ai-local"))]
        assert!(
            reg.describe("ai").is_none()
                && run(&mut e, "ai", "info", vec![]).status == Err(RBusError::NotFound)
        );
        #[cfg(not(feature = "llm-bridge"))]
        assert!(
            reg.describe("llm").is_none()
                && run(&mut e, "llm", "info", vec![]).status == Err(RBusError::NotFound)
        );
    }

    #[test]
    fn pkg_install_blocks_ai_on_clean_edition_before_disk_touch_unless_opted_in() {
        let seed = [0x51u8; 32];
        let mk = |name: &str, path: &str| {
            let f = PkgFile {
                path: String::from(path),
                executable: true,
                bytes: b"stub".to_vec(),
            };
            Package::create_signed(&seed, name, "1.0.0", vec![f]).unwrap()
        };
        let ai_pkg = mk("assistant", "/bin/assistant.elf");
        let disguised = mk("utility-pack", "/bin/mcp-adapter.elf");
        let clean = mk("demo-tool", "/opt/demo/tool.txt");

        let mut fs = MockFs::new();
        fs.seed_file(
            EDITION_CONF_PATH,
            b"format=rustic-edition-v1\nprofile=desktop\nallow_ai_reinstall_on_upgrade=false\n",
        );
        fs.seed_file(DEFAULT_PKG_PUBKEY_PATH, &ai_pkg.signer_pubkey);
        fs.seed_file("/packages/ai.rpkg", &ai_pkg.encode());
        fs.seed_file("/packages/disguised.rpkg", &disguised.encode());
        fs.seed_file("/packages/demo.rpkg", &clean.encode());

        let mut e = BrokerEngine::new(fs);
        for blocked in ["/packages/ai.rpkg", "/packages/disguised.rpkg"] {
            let r = run(&mut e, "pkg", "install", vec![kvs("path", blocked)]);
            assert_eq!(r.status, Err(RBusError::Denied));
            assert_eq!(gs(&r, "error"), Some("clean_edition_ai_blocked"));
        }
        assert!(!e.fs().files.contains_key("/bin/assistant.elf"));
        assert!(e.fs().snapshots.is_empty());

        let demo_args = vec![kvs("path", "/packages/demo.rpkg")];
        assert_eq!(run(&mut e, "pkg", "install", demo_args).status, Ok(()));
        assert!(e.fs().files.contains_key("/opt/demo/tool.txt"));

        let opt = vec![
            kvs("path", "/packages/ai.rpkg"),
            kv("allow_ai", Value::Bool(true)),
        ];
        assert_eq!(run(&mut e, "pkg", "install", opt).status, Ok(()));
        assert!(e.fs().files.contains_key("/bin/assistant.elf"));
    }
}
