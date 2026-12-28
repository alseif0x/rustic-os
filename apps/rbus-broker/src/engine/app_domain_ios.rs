// SPDX-License-Identifier: Apache-2.0
//! iOS compatibility (touchHLE + Darling simulator) App-Domain prefix inventory,
//! runtime telemetry, config persistence, strict prefix validation, and
//! `apps.ios_prefixes` / `apps.ios_reset_prefix` RBus handlers (`M110`).
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};

use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, ServiceDesc, Value};

use super::{
    BrokerEngine, BrokerFs, ExecFailure, ExecSuccess, app_domain_android, app_domain_mac,
    app_domain_ops::{
        AppDomainState, MAX_PENDING_COMMANDS, PendingAppCommand, full, invalid, kb, ks, ku,
        ok_apps, opt_bool, opt_str, sanitize_tsv_cell,
    },
    app_domain_wine,
};

/// Maximum length of an isolated iOS prefix name (`[a-zA-Z0-9._-]{1,48}`).
pub const MAX_IOS_PREFIX_LEN: usize = app_domain_wine::MAX_WINE_PREFIX_LEN;
/// Maximum number of tracked iOS prefixes retained in broker state.
pub const MAX_IOS_PREFIXES: usize = app_domain_wine::MAX_WINE_PREFIXES;

/// Tracked isolated iOS compatibility prefix record reported by `app-vm-srv`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosPrefixRecord {
    pub prefix: String,
    pub runtime: String,
    pub arch: String,
    pub app_count: u64,
    pub status: String,
}

/// Broker-owned iOS compatibility App-Domain telemetry, enablement policy, and prefix inventory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosDomainMeta {
    pub ios_running: bool,
    pub ios_enabled: bool,
    pub ios_bundle_present: bool,
    pub ios_runtime: String,
    pub ios_touchhle_ready: bool,
    pub ios_sim_darling_ready: bool,
    pub ios_prefixes: Vec<IosPrefixRecord>,
}

/// Combined enablement flags for extended App-Domains (`macos`, `android`, `ios`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ExtDomainEnabled {
    pub macos: bool,
    pub android: bool,
    pub ios: bool,
}

/// Validates an isolated iOS prefix name: 1..=48 ASCII `[a-zA-Z0-9._-]`,
/// not starting with `.`, and containing neither `..` nor `/`.
pub(crate) fn validate_ios_prefix(raw: &str) -> bool {
    raw.len() <= MAX_IOS_PREFIX_LEN && app_domain_wine::validate_wine_prefix(raw)
}

/// Validates and normalizes `apps.list` domain filter across all five domains plus `"all"`.
pub(super) fn parse_list_domain(raw: Option<&str>) -> Result<&'static str, ExecFailure> {
    if raw == Some("ios") {
        return Ok("ios");
    }
    app_domain_android::parse_list_domain(raw)
}

/// Validates and normalizes `apps.launch` domain across `"linux"`, `"windows"`, `"macos"`,
/// `"android"`, and `"ios"`.
pub(super) fn parse_launch_domain(raw: Option<&str>) -> Result<&'static str, ExecFailure> {
    if raw == Some("ios") {
        return Ok("ios");
    }
    app_domain_android::parse_launch_domain(raw)
}

/// Parses `ios_enabled=0|1|true|false` from raw `/etc/sys/app-domains.cfg` bytes.
pub(crate) fn parse_ios_enabled_bytes(bytes: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(bytes) else {
        return false;
    };
    let mut enabled = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        if raw_key.trim() == "ios_enabled" {
            match raw_val.trim() {
                "1" | "true" | "yes" => enabled = true,
                "0" | "false" | "no" => enabled = false,
                _ => {}
            }
        }
    }
    enabled
}

/// Loads persisted `macos_enabled`, `android_enabled`, and `ios_enabled` flags from
/// `/etc/sys/app-domains.cfg`.
pub(super) fn load_config_ext(state: &mut AppDomainState, bytes: &[u8]) {
    app_domain_android::load_config_ext(state, bytes);
    state.ios.ios_enabled = parse_ios_enabled_bytes(bytes);
}

/// Resolves next `(macos, android, ios)` enablement values from an `apps.set_config` request.
pub(super) fn next_ext_enabled(
    state: &AppDomainState,
    req: &CallRequest,
) -> Result<ExtDomainEnabled, ExecFailure> {
    let (macos, android) = app_domain_android::next_ext_enabled(state, req)?;
    let ios = opt_bool(req, "ios_enabled")?.unwrap_or(state.ios.ios_enabled);
    Ok(ExtDomainEnabled {
        macos,
        android,
        ios,
    })
}

/// Appends `macos_enabled`, `android_enabled`, and `ios_enabled` lines to `/etc/sys/app-domains.cfg`.
pub(super) fn append_serialized_ext(base: String, ext: ExtDomainEnabled) -> String {
    let mut out = app_domain_android::append_serialized_ext(base, ext.macos, ext.android);
    out.push_str(&format!("ios_enabled={}\n", u8::from(ext.ios)));
    out
}

/// Commits extended domain enablement policy flags into broker state.
pub(super) fn apply_ext_enabled(state: &mut AppDomainState, ext: ExtDomainEnabled) {
    state.mac.macos_enabled = ext.macos;
    state.android.android_enabled = ext.android;
    state.ios.ios_enabled = ext.ios;
}

/// Appends extended domain enablement flags to the `apps.set_config` response map.
pub(super) fn append_ext_config_fields(fields: &mut Vec<(String, Value)>, ext: ExtDomainEnabled) {
    fields.push(kb("macos_enabled", ext.macos));
    fields.push(kb("android_enabled", ext.android));
    fields.push(kb("ios_enabled", ext.ios));
}

/// Parses UTF-8 TSV iOS prefix lines (`prefix\truntime\tarch\tapp_count\tstatus\n`).
pub(crate) fn parse_ios_prefixes_tsv(tsv: &str) -> Vec<IosPrefixRecord> {
    let mut out = Vec::new();
    for raw in tsv.lines() {
        if out.len() >= MAX_IOS_PREFIXES {
            break;
        }
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let (Some(prefix), Some(runtime)) = (cols.next(), cols.next()) else {
            continue;
        };
        let prefix = prefix.trim();
        if !validate_ios_prefix(prefix) {
            continue;
        }
        let arch = cols
            .next()
            .map_or_else(String::new, |v| sanitize_tsv_cell(v, 32));
        let app_count = cols
            .next()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let status_raw = cols.next().map_or("ready", str::trim);
        let status = if status_raw.is_empty() {
            String::from("ready")
        } else {
            sanitize_tsv_cell(status_raw, 32)
        };
        out.push(IosPrefixRecord {
            prefix: String::from(prefix),
            runtime: sanitize_tsv_cell(runtime, 64),
            arch,
            app_count,
            status,
        });
    }
    out
}

/// Formats tracked iOS prefix records as UTF-8 TSV
/// (`prefix\truntime\tarch\tapp_count\tstatus\n`).
pub(crate) fn format_ios_prefixes_tsv(entries: &[IosPrefixRecord]) -> String {
    let mut out = String::new();
    for e in entries.iter().take(MAX_IOS_PREFIXES) {
        if !validate_ios_prefix(&e.prefix) {
            continue;
        }
        let status = if e.status.is_empty() {
            "ready"
        } else {
            e.status.as_str()
        };
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            e.prefix, e.runtime, e.arch, e.app_count, status
        ));
    }
    out
}

/// Extends the `"apps"` service schema with iOS compatibility params and prefix actions.
pub(super) fn extend_apps_service_desc(desc: &mut ServiceDesc) {
    use ActionMask as M;
    use ParamType::{Bool, Str};

    let param = |name: &str, kind: ParamType, required: bool, description: &str| ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    };

    if let Some(list) = desc.actions.iter_mut().find(|a| a.name == "list")
        && let Some(dom) = list.params.iter_mut().find(|p| p.name == "domain")
    {
        dom.description = String::from("linux|windows|macos|android|ios|all (default all)");
    }
    if let Some(launch) = desc.actions.iter_mut().find(|a| a.name == "launch") {
        if let Some(dom) = launch.params.iter_mut().find(|p| p.name == "domain") {
            dom.description = String::from("linux (default), windows, macos, android, or ios");
        }
        if let Some(pfx) = launch.params.iter_mut().find(|p| p.name == "prefix") {
            pfx.description = String::from(
                "Optional isolated Wine/macOS/Android/iOS prefix ([a-zA-Z0-9._-]{1,48})",
            );
        }
    }
    if let Some(set_config) = desc.actions.iter_mut().find(|a| a.name == "set_config") {
        set_config.params.push(param(
            "ios_enabled",
            Bool,
            false,
            "Enable iOS compatibility App-Domain",
        ));
    }
    if let Some(set_state) = desc.actions.iter_mut().find(|a| a.name == "set_state") {
        set_state.params.extend([
            param("ios_running", Bool, false, "iOS VM running flag"),
            param(
                "ios_bundle_present",
                Bool,
                false,
                "Offline iOS App-Domain bundle present",
            ),
            param(
                "ios_runtime",
                Str,
                false,
                "Detected iOS runtime (touchhle+darling|touchhle|darling|none)",
            ),
            param(
                "ios_touchhle_ready",
                Bool,
                false,
                "touchHLE 32-bit iOS runtime ready",
            ),
            param(
                "ios_sim_darling_ready",
                Bool,
                false,
                "Darling iOS simulator runtime ready",
            ),
            param("ios_prefixes_tsv", Str, false, "Isolated iOS prefixes TSV"),
        ]);
    }
    desc.actions.push(ActionDesc {
        name: String::from("ios_prefixes"),
        description: String::from("List isolated iOS compatibility prefixes and runtime telemetry"),
        required_action: M::READ,
        params: Vec::new(),
    });
    desc.actions.push(ActionDesc {
        name: String::from("ios_reset_prefix"),
        description: String::from("Validate and queue an isolated iOS prefix reset"),
        required_action: M::WRITE,
        params: vec![param(
            "prefix",
            Str,
            true,
            "Isolated iOS prefix name ([a-zA-Z0-9._-]{1,48})",
        )],
    });
}

/// Appends iOS compatibility runtime and policy fields to the `apps.status` payload map.
pub(super) fn append_status_fields(fields: &mut Vec<(String, Value)>, ios: &IosDomainMeta) {
    fields.push(kb("ios_running", ios.ios_running));
    fields.push(kb("ios_enabled", ios.ios_enabled));
    fields.push(kb("ios_bundle_present", ios.ios_bundle_present));
    fields.push(ks("ios_runtime", &ios.ios_runtime));
    fields.push(kb("ios_touchhle_ready", ios.ios_touchhle_ready));
    fields.push(kb("ios_sim_darling_ready", ios.ios_sim_darling_ready));
    fields.push(ku("ios_prefix_count", ios.ios_prefixes.len() as u64));
}

/// Appends Wine, macOS, Android, and iOS domain status telemetry fields to `apps.status`.
pub(super) fn append_all_ext_status(fields: &mut Vec<(String, Value)>, state: &AppDomainState) {
    app_domain_android::append_all_ext_status(fields, state);
    append_status_fields(fields, &state.ios);
}

/// Validates the optional `prefix` parameter on `apps.launch` across all domains.
pub(super) fn parse_opt_launch_prefix(
    domain: &str,
    req: &CallRequest,
) -> Result<String, ExecFailure> {
    if domain == "ios" {
        return match opt_str(req, "prefix")? {
            None | Some("") => Ok(String::new()),
            Some(p) if validate_ios_prefix(p) => Ok(String::from(p)),
            Some(_) => Err(invalid("invalid_ios_prefix")),
        };
    }
    app_domain_android::parse_opt_launch_prefix(domain, req)
}

/// Applies optional iOS compatibility telemetry updates from `apps.set_state`.
pub(super) fn apply_set_state_ios(
    ios: &mut IosDomainMeta,
    req: &CallRequest,
) -> Result<(), ExecFailure> {
    if let Some(v) = opt_bool(req, "ios_running")? {
        ios.ios_running = v;
    }
    if let Some(v) = opt_bool(req, "ios_bundle_present")? {
        ios.ios_bundle_present = v;
    }
    if let Some(v) = opt_str(req, "ios_runtime")? {
        ios.ios_runtime = sanitize_tsv_cell(v, 64);
    }
    if let Some(v) = opt_bool(req, "ios_touchhle_ready")? {
        ios.ios_touchhle_ready = v;
    }
    if let Some(v) = opt_bool(req, "ios_sim_darling_ready")? {
        ios.ios_sim_darling_ready = v;
    }
    if let Some(tsv) = opt_str(req, "ios_prefixes_tsv")? {
        ios.ios_prefixes = parse_ios_prefixes_tsv(tsv);
    } else if let Some(tsv) = opt_str(req, "ios_prefixes")? {
        ios.ios_prefixes = parse_ios_prefixes_tsv(tsv);
    }
    Ok(())
}

/// Applies Wine, macOS, Android, and iOS telemetry fields from an `apps.set_state` call.
pub(super) fn apply_set_state_ext(
    state: &mut AppDomainState,
    req: &CallRequest,
) -> Result<(), ExecFailure> {
    app_domain_android::apply_set_state_ext(state, req)?;
    apply_set_state_ios(&mut state.ios, req)
}

/// Serializes a queued `ResetIosPrefix` pending command for `apps.set_state` draining.
pub(super) fn reset_ios_prefix_cmd_value(request_id: u64, prefix: &str) -> Value {
    Value::Map(vec![
        ks("kind", "reset_ios_prefix"),
        ku("request_id", request_id),
        ks("prefix", prefix),
        ks(
            "command",
            &format!("reset_ios_prefix|{request_id}|{prefix}"),
        ),
    ])
}

/// Serializes any queued domain prefix/profile reset [`PendingAppCommand`] for `apps.set_state`.
pub(super) fn reset_cmd_to_value(cmd: &PendingAppCommand) -> Value {
    match cmd {
        PendingAppCommand::ResetPrefix { request_id, prefix } => {
            app_domain_wine::reset_prefix_cmd_value(*request_id, prefix)
        }
        PendingAppCommand::ResetMacPrefix { request_id, prefix } => {
            app_domain_mac::reset_mac_prefix_cmd_value(*request_id, prefix)
        }
        PendingAppCommand::ResetAndroidProfile {
            request_id,
            profile,
        } => app_domain_android::reset_android_profile_cmd_value(*request_id, profile),
        PendingAppCommand::ResetIosPrefix { request_id, prefix } => {
            reset_ios_prefix_cmd_value(*request_id, prefix)
        }
        _ => Value::Null,
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_apps_ios_prefixes(&self) -> Result<ExecSuccess, ExecFailure> {
        let ios = &self.app_domain.ios;
        ok_apps(Value::Map(vec![
            ku("count", ios.ios_prefixes.len() as u64),
            ks("prefixes", &format_ios_prefixes_tsv(&ios.ios_prefixes)),
            ks("ios_runtime", &ios.ios_runtime),
            kb("ios_touchhle_ready", ios.ios_touchhle_ready),
            kb("ios_sim_darling_ready", ios.ios_sim_darling_ready),
            kb("ios_bundle_present", ios.ios_bundle_present),
            kb("ios_running", ios.ios_running),
        ]))
    }

    pub(super) fn exec_apps_ios_reset_prefix(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let prefix = match req.arg("prefix") {
            Some(Value::Str(s)) if validate_ios_prefix(s) => s.as_str(),
            _ => return Err(invalid("invalid_ios_prefix")),
        };
        if self.app_domain.pending.len() >= MAX_PENDING_COMMANDS {
            return Err(full("command_queue_full"));
        }
        let request_id = self.app_domain.alloc_request_id();
        self.app_domain
            .pending
            .push(PendingAppCommand::ResetIosPrefix {
                request_id,
                prefix: String::from(prefix),
            });
        ok_apps(Value::Map(vec![
            kb("ok", true),
            kb("queued", true),
            ku("request_id", request_id),
            ks("prefix", prefix),
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{
        BOOT_GEN, CallerContext, app_domain_ops::APP_DOMAINS_CONFIG_PATH, mock_fs::MockFs,
    };
    use rustic_rbus::{
        AutonomyMode, CallResponse, ConfirmationPolicy, GrantIssuePayload, RBusError,
        ResourceScope, SubjectId,
    };

    const fn ctx(pid: u64, is_admin: bool) -> CallerContext {
        CallerContext {
            subject: SubjectId::new(BOOT_GEN, pid),
            is_admin,
        }
    }

    const ADMIN: CallerContext = ctx(1, true);
    const READER: CallerContext = ctx(91, false);
    const WRITER: CallerContext = ctx(92, false);
    const UNGRANTED: CallerContext = ctx(93, false);

    fn call(
        engine: &mut BrokerEngine<MockFs>,
        caller: CallerContext,
        action: &str,
        args: Vec<(String, Value)>,
        tick: u64,
    ) -> CallResponse {
        let req = CallRequest {
            service: String::from("apps"),
            action: String::from(action),
            resource: String::from("service:apps"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        engine.handle_call(caller, &req, tick)
    }

    fn grant_apps(
        engine: &mut BrokerEngine<MockFs>,
        subject: SubjectId,
        actions: ActionMask,
        tick: u64,
    ) {
        let payload = GrantIssuePayload {
            subject,
            scope: ResourceScope::Service(String::from("apps")),
            actions,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(10_000),
            snapshot_name: None,
        };
        engine.handle_grant_issue(ADMIN, payload, tick).unwrap();
    }

    #[test]
    fn apps_ios_prefixes_and_status_hydrate_from_set_state() {
        let mut engine = BrokerEngine::new(MockFs::new());

        let initial = call(&mut engine, ADMIN, "ios_prefixes", vec![], 1);
        assert_eq!(initial.status, Ok(()));
        assert_eq!(initial.payload.get("count"), Some(&Value::U64(0)));
        assert_eq!(
            initial.payload.get("prefixes").and_then(Value::as_str),
            Some("")
        );
        assert_eq!(
            initial.payload.get("ios_runtime").and_then(Value::as_str),
            Some("")
        );
        assert_eq!(
            initial.payload.get("ios_touchhle_ready"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            initial.payload.get("ios_sim_darling_ready"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            initial.payload.get("ios_bundle_present"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            initial.payload.get("ios_running"),
            Some(&Value::Bool(false))
        );

        let st0 = call(&mut engine, ADMIN, "status", vec![], 2);
        assert_eq!(st0.payload.get("ios_running"), Some(&Value::Bool(false)));
        assert_eq!(st0.payload.get("ios_enabled"), Some(&Value::Bool(false)));
        assert_eq!(
            st0.payload.get("ios_bundle_present"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            st0.payload.get("ios_runtime").and_then(Value::as_str),
            Some("")
        );
        assert_eq!(
            st0.payload.get("ios_touchhle_ready"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            st0.payload.get("ios_sim_darling_ready"),
            Some(&Value::Bool(false))
        );
        assert_eq!(st0.payload.get("ios_prefix_count"), Some(&Value::U64(0)));

        let tsv = "../escape\ttouchhle\tarmv7\t9\tready\n\
                   .hidden\tdarling\tx86_64-sim\t0\tready\n\
                   monkeyball\ttouchhle\tarmv7\t1\tready\n\
                   com.example.sim\tdarling\tx86_64-sim\t2\tready\n";
        let push = call(
            &mut engine,
            ADMIN,
            "set_state",
            vec![
                kb("ios_running", true),
                kb("ios_bundle_present", true),
                ks("ios_runtime", "touchhle+darling"),
                kb("ios_touchhle_ready", true),
                kb("ios_sim_darling_ready", true),
                ks("ios_prefixes_tsv", tsv),
            ],
            3,
        );
        assert_eq!(push.status, Ok(()));

        let listed = call(&mut engine, ADMIN, "ios_prefixes", vec![], 4);
        assert_eq!(listed.status, Ok(()));
        assert_eq!(listed.payload.get("count"), Some(&Value::U64(2)));
        assert_eq!(
            listed.payload.get("prefixes").and_then(Value::as_str),
            Some(
                "monkeyball\ttouchhle\tarmv7\t1\tready\ncom.example.sim\tdarling\tx86_64-sim\t2\tready\n"
            )
        );
        assert_eq!(
            listed.payload.get("ios_runtime").and_then(Value::as_str),
            Some("touchhle+darling")
        );
        assert_eq!(
            listed.payload.get("ios_touchhle_ready"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            listed.payload.get("ios_sim_darling_ready"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            listed.payload.get("ios_bundle_present"),
            Some(&Value::Bool(true))
        );
        assert_eq!(listed.payload.get("ios_running"), Some(&Value::Bool(true)));

        let st1 = call(&mut engine, ADMIN, "status", vec![], 5);
        assert_eq!(st1.payload.get("ios_running"), Some(&Value::Bool(true)));
        assert_eq!(
            st1.payload.get("ios_bundle_present"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            st1.payload.get("ios_runtime").and_then(Value::as_str),
            Some("touchhle+darling")
        );
        assert_eq!(
            st1.payload.get("ios_touchhle_ready"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            st1.payload.get("ios_sim_darling_ready"),
            Some(&Value::Bool(true))
        );
        assert_eq!(st1.payload.get("ios_prefix_count"), Some(&Value::U64(2)));
    }

    #[test]
    fn apps_ios_config_persists_ios_enabled_across_reload() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let set = call(
            &mut engine,
            ADMIN,
            "set_config",
            vec![
                kb("macos_enabled", true),
                kb("android_enabled", true),
                kb("ios_enabled", true),
                ku("ram_mib", 2048),
            ],
            1,
        );
        assert_eq!(set.status, Ok(()));
        assert_eq!(set.payload.get("macos_enabled"), Some(&Value::Bool(true)));
        assert_eq!(set.payload.get("android_enabled"), Some(&Value::Bool(true)));
        assert_eq!(set.payload.get("ios_enabled"), Some(&Value::Bool(true)));

        let persisted = engine
            .fs()
            .files
            .get(APP_DOMAINS_CONFIG_PATH)
            .unwrap()
            .clone();
        let text = core::str::from_utf8(&persisted).unwrap();
        assert!(text.contains("macos_enabled=1\n"));
        assert!(text.contains("android_enabled=1\n"));
        assert!(text.contains("ios_enabled=1\n"));

        // Unrelated set_config preserves macos_enabled, android_enabled, and ios_enabled.
        let keep = call(
            &mut engine,
            ADMIN,
            "set_config",
            vec![ku("ram_mib", 1024)],
            2,
        );
        assert_eq!(keep.status, Ok(()));
        assert_eq!(keep.payload.get("macos_enabled"), Some(&Value::Bool(true)));
        assert_eq!(
            keep.payload.get("android_enabled"),
            Some(&Value::Bool(true))
        );
        assert_eq!(keep.payload.get("ios_enabled"), Some(&Value::Bool(true)));

        let mut fs2 = MockFs::new();
        fs2.seed_file(APP_DOMAINS_CONFIG_PATH, &persisted);
        let mut engine2 = BrokerEngine::new(fs2);
        let st = call(&mut engine2, ADMIN, "status", vec![], 1);
        assert_eq!(st.payload.get("macos_enabled"), Some(&Value::Bool(true)));
        assert_eq!(st.payload.get("android_enabled"), Some(&Value::Bool(true)));
        assert_eq!(st.payload.get("ios_enabled"), Some(&Value::Bool(true)));

        // Corrupt UTF-8 falls back cleanly to disabled.
        let mut fs3 = MockFs::new();
        fs3.seed_file(APP_DOMAINS_CONFIG_PATH, &[0xFF, 0xFE]);
        let mut engine3 = BrokerEngine::new(fs3);
        let st3 = call(&mut engine3, ADMIN, "status", vec![], 1);
        assert_eq!(st3.payload.get("ios_enabled"), Some(&Value::Bool(false)));
    }

    #[test]
    fn apps_ios_list_and_launch_support_ios_domain_args_and_prefix() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let apps_tsv = "firefox\tMozilla Firefox\t/usr/bin/firefox\tlinux\tfirefox\tNetwork;\n\
                        monkeyball\tSuper Monkey Ball\t/usr/bin/touchhle\tios\tmonkeyball\tGame;\n";
        let procs_tsv = "105\tfirefox\tlinux\trunning\n612\tmonkeyball\tios\trunning\n";
        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "set_state",
                vec![ks("apps_tsv", apps_tsv), ks("procs_tsv", procs_tsv)],
                1,
            )
            .status,
            Ok(())
        );

        let list_ios = call(&mut engine, ADMIN, "list", vec![ks("domain", "ios")], 2);
        assert_eq!(list_ios.status, Ok(()));
        assert_eq!(list_ios.payload.get("count"), Some(&Value::U64(1)));
        assert!(
            list_ios
                .payload
                .get("apps")
                .and_then(Value::as_str)
                .unwrap()
                .contains("monkeyball\tSuper Monkey Ball\t")
        );
        assert_eq!(
            list_ios.payload.get("procs").and_then(Value::as_str),
            Some("612\tmonkeyball\tios\trunning\n")
        );

        for bad in ["../home", ".hidden", "foo/bar", "a..b"] {
            let r = call(
                &mut engine,
                ADMIN,
                "launch",
                vec![
                    ks("app_id", "monkeyball"),
                    ks("domain", "ios"),
                    ks("prefix", bad),
                ],
                3,
            );
            assert_eq!(r.status, Err(RBusError::Invalid), "reject prefix `{bad}`");
            assert_eq!(
                r.payload.get("error").and_then(Value::as_str),
                Some("invalid_ios_prefix")
            );
        }

        let ok = call(
            &mut engine,
            ADMIN,
            "launch",
            vec![
                ks("app_id", "monkeyball"),
                ks("domain", "ios"),
                ks("args", "/home/alice/Downloads/MonkeyBall.ipa"),
                ks("prefix", "monkeyball"),
            ],
            4,
        );
        assert_eq!(ok.status, Ok(()));
        assert_eq!(
            ok.payload.get("domain").and_then(Value::as_str),
            Some("ios")
        );
        assert_eq!(
            ok.payload.get("prefix").and_then(Value::as_str),
            Some("monkeyball")
        );

        let drained = call(&mut engine, ADMIN, "set_state", vec![], 5);
        let Some(Value::List(cmds)) = drained.payload.get("pending_commands") else {
            panic!("expected pending_commands");
        };
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].get("kind").and_then(Value::as_str), Some("launch"));
        assert_eq!(cmds[0].get("domain").and_then(Value::as_str), Some("ios"));
        assert_eq!(
            cmds[0].get("args").and_then(Value::as_str),
            Some("/home/alice/Downloads/MonkeyBall.ipa")
        );
        assert_eq!(
            cmds[0].get("prefix").and_then(Value::as_str),
            Some("monkeyball")
        );
    }

    #[test]
    fn apps_ios_reset_prefix_rejects_traversal_enforces_cap_and_drains() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let too_long = "i".repeat(MAX_IOS_PREFIX_LEN + 1);
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "../home",
            "a..b",
            "foo/bar",
            "foo\\bar",
            "bad;rm",
            "with space",
            too_long.as_str(),
        ] {
            let r = call(
                &mut engine,
                ADMIN,
                "ios_reset_prefix",
                vec![ks("prefix", bad)],
                1,
            );
            assert_eq!(r.status, Err(RBusError::Invalid), "reject `{bad}`");
            assert_eq!(
                r.payload.get("error").and_then(Value::as_str),
                Some("invalid_ios_prefix")
            );
        }
        let missing = call(&mut engine, ADMIN, "ios_reset_prefix", vec![], 2);
        assert_eq!(missing.status, Err(RBusError::Invalid));

        for i in 1..=MAX_PENDING_COMMANDS {
            let pfx = format!("ios-{i}");
            let r = call(
                &mut engine,
                ADMIN,
                "ios_reset_prefix",
                vec![ks("prefix", &pfx)],
                10 + i as u64,
            );
            assert_eq!(r.status, Ok(()));
            assert_eq!(r.payload.get("ok"), Some(&Value::Bool(true)));
            assert_eq!(r.payload.get("queued"), Some(&Value::Bool(true)));
            assert_eq!(r.payload.get("request_id"), Some(&Value::U64(i as u64)));
            assert_eq!(
                r.payload.get("prefix").and_then(Value::as_str),
                Some(pfx.as_str())
            );
        }
        let overflow = call(
            &mut engine,
            ADMIN,
            "ios_reset_prefix",
            vec![ks("prefix", "overflow")],
            40,
        );
        assert_eq!(overflow.status, Err(RBusError::Full));

        let drained = call(&mut engine, ADMIN, "set_state", vec![], 41);
        assert_eq!(
            drained.payload.get("pending_count"),
            Some(&Value::U64(MAX_PENDING_COMMANDS as u64))
        );
        let Some(Value::List(cmds)) = drained.payload.get("pending_commands") else {
            panic!("expected pending_commands list");
        };
        assert_eq!(cmds.len(), MAX_PENDING_COMMANDS);
        assert_eq!(
            cmds[0].get("kind").and_then(Value::as_str),
            Some("reset_ios_prefix")
        );
        assert_eq!(cmds[0].get("request_id"), Some(&Value::U64(1)));
        assert_eq!(cmds[0].get("prefix").and_then(Value::as_str), Some("ios-1"));
        assert_eq!(
            cmds[0].get("command").and_then(Value::as_str),
            Some("reset_ios_prefix|1|ios-1")
        );
    }

    #[test]
    fn apps_ios_rbac_enforces_read_and_write_boundaries() {
        let mut engine = BrokerEngine::new(MockFs::new());
        grant_apps(&mut engine, READER.subject, ActionMask::READ, 1);
        grant_apps(
            &mut engine,
            WRITER.subject,
            ActionMask::READ | ActionMask::WRITE,
            2,
        );

        assert_eq!(
            call(&mut engine, UNGRANTED, "ios_prefixes", vec![], 3).status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            call(
                &mut engine,
                UNGRANTED,
                "ios_reset_prefix",
                vec![ks("prefix", "ios-app")],
                4
            )
            .status,
            Err(RBusError::Denied)
        );

        assert_eq!(
            call(&mut engine, READER, "ios_prefixes", vec![], 5).status,
            Ok(())
        );
        assert_eq!(
            call(
                &mut engine,
                READER,
                "ios_reset_prefix",
                vec![ks("prefix", "ios-app")],
                6
            )
            .status,
            Err(RBusError::Denied)
        );

        assert_eq!(
            call(&mut engine, WRITER, "ios_prefixes", vec![], 7).status,
            Ok(())
        );
        assert_eq!(
            call(
                &mut engine,
                WRITER,
                "ios_reset_prefix",
                vec![ks("prefix", "ios-app")],
                8
            )
            .status,
            Ok(())
        );
    }
}
