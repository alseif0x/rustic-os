// SPDX-License-Identifier: Apache-2.0
//! Android/Waydroid App-Domain profile inventory, runtime telemetry, config persistence,
//! strict profile validation, and `apps.android_profiles` / `apps.android_reset_prefix`
//! RBus handlers (`M108`).
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};

use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, ServiceDesc, Value};

use super::{
    BrokerEngine, BrokerFs, ExecFailure, ExecSuccess, app_domain_mac,
    app_domain_ops::{
        AppDomainState, MAX_PENDING_COMMANDS, PendingAppCommand, full, invalid, kb, ks, ku,
        ok_apps, opt_bool, opt_str, sanitize_tsv_cell,
    },
    app_domain_wine,
};

/// Maximum length of an isolated Android/Waydroid profile name (`[a-zA-Z0-9._-]{1,48}`).
pub const MAX_ANDROID_PROFILE_LEN: usize = app_domain_wine::MAX_WINE_PREFIX_LEN;
/// Maximum number of tracked Android/Waydroid profiles retained in broker state.
pub const MAX_ANDROID_PROFILES: usize = app_domain_wine::MAX_WINE_PREFIXES;

/// Tracked isolated Android/Waydroid profile record reported by `app-vm-srv`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AndroidProfileRecord {
    pub profile: String,
    pub runtime: String,
    pub abi: String,
    pub app_count: u64,
    pub status: String,
}

/// Broker-owned Android/Waydroid App-Domain telemetry, enablement policy, and profile inventory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AndroidDomainMeta {
    pub android_running: bool,
    pub android_enabled: bool,
    pub android_bundle_present: bool,
    pub android_runtime: String,
    pub android_abi: String,
    pub android_binder_ready: bool,
    pub android_profiles: Vec<AndroidProfileRecord>,
}

/// Validates an isolated Android/Waydroid profile name: 1..=48 ASCII `[a-zA-Z0-9._-]`,
/// not starting with `.`, and containing neither `..` nor `/`.
pub(crate) fn validate_android_profile(raw: &str) -> bool {
    raw.len() <= MAX_ANDROID_PROFILE_LEN && app_domain_wine::validate_wine_prefix(raw)
}

/// Validates and normalizes `apps.list` domain filter across all four domains plus `"all"`.
pub(super) fn parse_list_domain(raw: Option<&str>) -> Result<&'static str, ExecFailure> {
    match raw {
        None | Some("") | Some("all") => Ok("all"),
        Some("linux") => Ok("linux"),
        Some("windows") => Ok("windows"),
        Some("macos") => Ok("macos"),
        Some("android") => Ok("android"),
        Some(_) => Err(invalid("invalid_domain")),
    }
}

/// Validates and normalizes `apps.launch` domain across `"linux"`, `"windows"`, `"macos"`, `"android"`.
pub(super) fn parse_launch_domain(raw: Option<&str>) -> Result<&'static str, ExecFailure> {
    match raw {
        None | Some("") | Some("linux") => Ok("linux"),
        Some("windows") => Ok("windows"),
        Some("macos") => Ok("macos"),
        Some("android") => Ok("android"),
        Some(_) => Err(invalid("invalid_domain")),
    }
}

/// Parses `android_enabled=0|1|true|false` from raw `/etc/sys/app-domains.cfg` bytes.
pub(crate) fn parse_android_enabled_bytes(bytes: &[u8]) -> bool {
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
        if raw_key.trim() == "android_enabled" {
            match raw_val.trim() {
                "1" | "true" | "yes" => enabled = true,
                "0" | "false" | "no" => enabled = false,
                _ => {}
            }
        }
    }
    enabled
}

/// Loads persisted `macos_enabled` and `android_enabled` flags from `/etc/sys/app-domains.cfg`.
pub(super) fn load_config_ext(state: &mut AppDomainState, bytes: &[u8]) {
    app_domain_mac::load_config_mac(&mut state.mac, bytes);
    state.android.android_enabled = parse_android_enabled_bytes(bytes);
}

/// Resolves next `(macos_enabled, android_enabled)` policy values from an `apps.set_config` request.
pub(super) fn next_ext_enabled(
    state: &AppDomainState,
    req: &CallRequest,
) -> Result<(bool, bool), ExecFailure> {
    let mac_en = app_domain_mac::next_macos_enabled(&state.mac, req)?;
    let android_en = opt_bool(req, "android_enabled")?.unwrap_or(state.android.android_enabled);
    Ok((mac_en, android_en))
}

/// Appends `macos_enabled=0|1\n` and `android_enabled=0|1\n` to `/etc/sys/app-domains.cfg`.
pub(super) fn append_serialized_ext(
    base: String,
    macos_enabled: bool,
    android_enabled: bool,
) -> String {
    let mut out = app_domain_mac::append_serialized_mac(base, macos_enabled);
    out.push_str(&format!("android_enabled={}\n", u8::from(android_enabled)));
    out
}

/// Parses UTF-8 TSV Android profile lines (`profile\truntime\tabi\tapp_count\tstatus\n`).
pub(crate) fn parse_android_profiles_tsv(tsv: &str) -> Vec<AndroidProfileRecord> {
    let mut out = Vec::new();
    for raw in tsv.lines() {
        if out.len() >= MAX_ANDROID_PROFILES {
            break;
        }
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let (Some(profile), Some(runtime)) = (cols.next(), cols.next()) else {
            continue;
        };
        let profile = profile.trim();
        if !validate_android_profile(profile) {
            continue;
        }
        let abi = cols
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
        out.push(AndroidProfileRecord {
            profile: String::from(profile),
            runtime: sanitize_tsv_cell(runtime, 64),
            abi,
            app_count,
            status,
        });
    }
    out
}

/// Formats tracked Android profile records as UTF-8 TSV
/// (`profile\truntime\tabi\tapp_count\tstatus\n`).
pub(crate) fn format_android_profiles_tsv(entries: &[AndroidProfileRecord]) -> String {
    let mut out = String::new();
    for e in entries.iter().take(MAX_ANDROID_PROFILES) {
        if !validate_android_profile(&e.profile) {
            continue;
        }
        let status = if e.status.is_empty() {
            "ready"
        } else {
            e.status.as_str()
        };
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            e.profile, e.runtime, e.abi, e.app_count, status
        ));
    }
    out
}

/// Extends the `"apps"` service schema with Android/Waydroid params and profile actions.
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
        dom.description = String::from("linux|windows|macos|android|all (default all)");
    }
    if let Some(launch) = desc.actions.iter_mut().find(|a| a.name == "launch") {
        if let Some(dom) = launch.params.iter_mut().find(|p| p.name == "domain") {
            dom.description = String::from("linux (default), windows, macos, or android");
        }
        if let Some(pfx) = launch.params.iter_mut().find(|p| p.name == "prefix") {
            pfx.description =
                String::from("Optional isolated Wine/macOS/Android profile ([a-zA-Z0-9._-]{1,48})");
        }
    }
    if let Some(set_config) = desc.actions.iter_mut().find(|a| a.name == "set_config") {
        set_config.params.push(param(
            "android_enabled",
            Bool,
            false,
            "Enable Android/Waydroid App-Domain",
        ));
    }
    if let Some(set_state) = desc.actions.iter_mut().find(|a| a.name == "set_state") {
        set_state.params.extend([
            param("android_running", Bool, false, "Android VM running flag"),
            param(
                "android_bundle_present",
                Bool,
                false,
                "Offline Android App-Domain bundle present",
            ),
            param(
                "android_runtime",
                Str,
                false,
                "Detected Android runtime name (waydroid|none)",
            ),
            param(
                "android_abi",
                Str,
                false,
                "Supported Android ABI (x86_64|x86_64+arm64|none)",
            ),
            param(
                "android_binder_ready",
                Bool,
                false,
                "Android binderfs IPC ready",
            ),
            param(
                "android_profiles_tsv",
                Str,
                false,
                "Isolated Android profiles TSV",
            ),
        ]);
    }
    desc.actions.push(ActionDesc {
        name: String::from("android_profiles"),
        description: String::from("List isolated Android/Waydroid profiles and runtime telemetry"),
        required_action: M::READ,
        params: Vec::new(),
    });
    desc.actions.push(ActionDesc {
        name: String::from("android_reset_prefix"),
        description: String::from("Validate and queue an isolated Android/Waydroid profile reset"),
        required_action: M::WRITE,
        params: vec![param(
            "prefix",
            Str,
            true,
            "Isolated Android profile name ([a-zA-Z0-9._-]{1,48})",
        )],
    });
}

/// Appends Android/Waydroid runtime and policy fields to the `apps.status` payload map.
pub(super) fn append_status_fields(fields: &mut Vec<(String, Value)>, android: &AndroidDomainMeta) {
    fields.push(kb("android_running", android.android_running));
    fields.push(kb("android_enabled", android.android_enabled));
    fields.push(kb("android_bundle_present", android.android_bundle_present));
    fields.push(ks("android_runtime", &android.android_runtime));
    fields.push(ks("android_abi", &android.android_abi));
    fields.push(kb("android_binder_ready", android.android_binder_ready));
    fields.push(ku(
        "android_profile_count",
        android.android_profiles.len() as u64,
    ));
}

/// Appends Wine, macOS, and Android domain status telemetry fields to `apps.status`.
pub(super) fn append_all_ext_status(fields: &mut Vec<(String, Value)>, state: &AppDomainState) {
    app_domain_wine::append_status_fields(fields, &state.wine);
    app_domain_mac::append_status_fields(fields, &state.mac);
    append_status_fields(fields, &state.android);
}

/// Validates the optional `prefix` parameter on `apps.launch` across Wine, macOS, and Android.
pub(super) fn parse_opt_launch_prefix(
    domain: &str,
    req: &CallRequest,
) -> Result<String, ExecFailure> {
    if domain == "android" {
        return match opt_str(req, "prefix")? {
            None | Some("") => Ok(String::new()),
            Some(p) if validate_android_profile(p) => Ok(String::from(p)),
            Some(_) => Err(invalid("invalid_android_profile")),
        };
    }
    app_domain_mac::parse_opt_launch_prefix(domain, req)
}

/// Applies optional Android/Waydroid telemetry updates from `apps.set_state`.
pub(super) fn apply_set_state_android(
    android: &mut AndroidDomainMeta,
    req: &CallRequest,
) -> Result<(), ExecFailure> {
    if let Some(v) = opt_bool(req, "android_running")? {
        android.android_running = v;
    }
    if let Some(v) = opt_bool(req, "android_bundle_present")? {
        android.android_bundle_present = v;
    }
    if let Some(v) = opt_str(req, "android_runtime")? {
        android.android_runtime = sanitize_tsv_cell(v, 64);
    }
    if let Some(v) = opt_str(req, "android_abi")? {
        android.android_abi = sanitize_tsv_cell(v, 32);
    }
    if let Some(v) = opt_bool(req, "android_binder_ready")? {
        android.android_binder_ready = v;
    }
    if let Some(tsv) = opt_str(req, "android_profiles_tsv")? {
        android.android_profiles = parse_android_profiles_tsv(tsv);
    } else if let Some(tsv) = opt_str(req, "android_profiles")? {
        android.android_profiles = parse_android_profiles_tsv(tsv);
    }
    Ok(())
}

/// Applies Wine, macOS, and Android telemetry fields from an `apps.set_state` call.
pub(super) fn apply_set_state_ext(
    state: &mut AppDomainState,
    req: &CallRequest,
) -> Result<(), ExecFailure> {
    app_domain_wine::apply_set_state_wine(&mut state.wine, req)?;
    app_domain_mac::apply_set_state_mac(&mut state.mac, req)?;
    apply_set_state_android(&mut state.android, req)
}

/// Serializes a queued `ResetAndroidProfile` pending command for `apps.set_state` draining.
pub(super) fn reset_android_profile_cmd_value(request_id: u64, profile: &str) -> Value {
    Value::Map(vec![
        ks("kind", "reset_android_profile"),
        ku("request_id", request_id),
        ks("profile", profile),
        ks("prefix", profile),
        ks(
            "command",
            &format!("reset_android_profile|{request_id}|{profile}"),
        ),
    ])
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_apps_android_profiles(&self) -> Result<ExecSuccess, ExecFailure> {
        let android = &self.app_domain.android;
        ok_apps(Value::Map(vec![
            ku("count", android.android_profiles.len() as u64),
            ks(
                "profiles",
                &format_android_profiles_tsv(&android.android_profiles),
            ),
            ks("android_runtime", &android.android_runtime),
            ks("android_abi", &android.android_abi),
            kb("android_binder_ready", android.android_binder_ready),
            kb("android_bundle_present", android.android_bundle_present),
            kb("android_running", android.android_running),
        ]))
    }

    pub(super) fn exec_apps_android_reset_prefix(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let prefix = match req.arg("prefix") {
            Some(Value::Str(s)) if validate_android_profile(s) => s.as_str(),
            _ => return Err(invalid("invalid_android_profile")),
        };
        if self.app_domain.pending.len() >= MAX_PENDING_COMMANDS {
            return Err(full("command_queue_full"));
        }
        let request_id = self.app_domain.alloc_request_id();
        self.app_domain
            .pending
            .push(PendingAppCommand::ResetAndroidProfile {
                request_id,
                profile: String::from(prefix),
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
    const READER: CallerContext = ctx(81, false);
    const WRITER: CallerContext = ctx(82, false);
    const UNGRANTED: CallerContext = ctx(83, false);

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
    fn apps_android_profiles_and_status_hydrate_from_set_state() {
        let mut engine = BrokerEngine::new(MockFs::new());

        let initial = call(&mut engine, ADMIN, "android_profiles", vec![], 1);
        assert_eq!(initial.status, Ok(()));
        assert_eq!(initial.payload.get("count"), Some(&Value::U64(0)));
        assert_eq!(
            initial.payload.get("profiles").and_then(Value::as_str),
            Some("")
        );
        assert_eq!(
            initial
                .payload
                .get("android_runtime")
                .and_then(Value::as_str),
            Some("")
        );
        assert_eq!(
            initial.payload.get("android_abi").and_then(Value::as_str),
            Some("")
        );
        assert_eq!(
            initial.payload.get("android_binder_ready"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            initial.payload.get("android_bundle_present"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            initial.payload.get("android_running"),
            Some(&Value::Bool(false))
        );

        let st0 = call(&mut engine, ADMIN, "status", vec![], 2);
        assert_eq!(
            st0.payload.get("android_running"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            st0.payload.get("android_enabled"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            st0.payload.get("android_bundle_present"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            st0.payload.get("android_runtime").and_then(Value::as_str),
            Some("")
        );
        assert_eq!(
            st0.payload.get("android_abi").and_then(Value::as_str),
            Some("")
        );
        assert_eq!(
            st0.payload.get("android_binder_ready"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            st0.payload.get("android_profile_count"),
            Some(&Value::U64(0))
        );

        let tsv = "../escape\twaydroid\tx86_64\t9\tready\n\
                   .hidden\twaydroid\tx86_64\t0\tready\n\
                   default\twaydroid\tx86_64\t2\tready\n\
                   org.fdroid.fdroid\twaydroid\tx86_64+arm64\t3\tready\n";
        let push = call(
            &mut engine,
            ADMIN,
            "set_state",
            vec![
                kb("android_running", true),
                kb("android_bundle_present", true),
                ks("android_runtime", "waydroid"),
                ks("android_abi", "x86_64+arm64"),
                kb("android_binder_ready", true),
                ks("android_profiles_tsv", tsv),
            ],
            3,
        );
        assert_eq!(push.status, Ok(()));

        let listed = call(&mut engine, ADMIN, "android_profiles", vec![], 4);
        assert_eq!(listed.status, Ok(()));
        assert_eq!(listed.payload.get("count"), Some(&Value::U64(2)));
        assert_eq!(
            listed.payload.get("profiles").and_then(Value::as_str),
            Some(
                "default\twaydroid\tx86_64\t2\tready\norg.fdroid.fdroid\twaydroid\tx86_64+arm64\t3\tready\n"
            )
        );
        assert_eq!(
            listed
                .payload
                .get("android_runtime")
                .and_then(Value::as_str),
            Some("waydroid")
        );
        assert_eq!(
            listed.payload.get("android_abi").and_then(Value::as_str),
            Some("x86_64+arm64")
        );
        assert_eq!(
            listed.payload.get("android_binder_ready"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            listed.payload.get("android_bundle_present"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            listed.payload.get("android_running"),
            Some(&Value::Bool(true))
        );

        let st1 = call(&mut engine, ADMIN, "status", vec![], 5);
        assert_eq!(st1.payload.get("android_running"), Some(&Value::Bool(true)));
        assert_eq!(
            st1.payload.get("android_bundle_present"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            st1.payload.get("android_runtime").and_then(Value::as_str),
            Some("waydroid")
        );
        assert_eq!(
            st1.payload.get("android_abi").and_then(Value::as_str),
            Some("x86_64+arm64")
        );
        assert_eq!(
            st1.payload.get("android_binder_ready"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            st1.payload.get("android_profile_count"),
            Some(&Value::U64(2))
        );
    }

    #[test]
    fn apps_android_config_persists_android_enabled_across_reload() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let set = call(
            &mut engine,
            ADMIN,
            "set_config",
            vec![
                kb("macos_enabled", true),
                kb("android_enabled", true),
                ku("ram_mib", 2048),
            ],
            1,
        );
        assert_eq!(set.status, Ok(()));
        assert_eq!(set.payload.get("macos_enabled"), Some(&Value::Bool(true)));
        assert_eq!(set.payload.get("android_enabled"), Some(&Value::Bool(true)));

        let persisted = engine
            .fs()
            .files
            .get(APP_DOMAINS_CONFIG_PATH)
            .unwrap()
            .clone();
        let text = core::str::from_utf8(&persisted).unwrap();
        assert!(text.contains("macos_enabled=1\n"));
        assert!(text.contains("android_enabled=1\n"));

        // Unrelated set_config preserves both macos_enabled and android_enabled.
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

        let mut fs2 = MockFs::new();
        fs2.seed_file(APP_DOMAINS_CONFIG_PATH, &persisted);
        let mut engine2 = BrokerEngine::new(fs2);
        let st = call(&mut engine2, ADMIN, "status", vec![], 1);
        assert_eq!(st.payload.get("macos_enabled"), Some(&Value::Bool(true)));
        assert_eq!(st.payload.get("android_enabled"), Some(&Value::Bool(true)));

        // Corrupt UTF-8 falls back cleanly to disabled.
        let mut fs3 = MockFs::new();
        fs3.seed_file(APP_DOMAINS_CONFIG_PATH, &[0xFF, 0xFE]);
        let mut engine3 = BrokerEngine::new(fs3);
        let st3 = call(&mut engine3, ADMIN, "status", vec![], 1);
        assert_eq!(
            st3.payload.get("android_enabled"),
            Some(&Value::Bool(false))
        );
    }

    #[test]
    fn apps_android_list_and_launch_support_android_domain_args_and_prefix() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let apps_tsv = "firefox\tMozilla Firefox\t/usr/bin/firefox\tlinux\tfirefox\tNetwork;\n\
                        org.fdroid.fdroid\tF-Droid\t/usr/bin/waydroid\tandroid\tfdroid\tSystem;\n";
        let procs_tsv = "105\tfirefox\tlinux\trunning\n512\torg.fdroid.fdroid\tandroid\trunning\n";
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

        let list_android = call(&mut engine, ADMIN, "list", vec![ks("domain", "android")], 2);
        assert_eq!(list_android.status, Ok(()));
        assert_eq!(list_android.payload.get("count"), Some(&Value::U64(1)));
        assert!(
            list_android
                .payload
                .get("apps")
                .and_then(Value::as_str)
                .unwrap()
                .contains("org.fdroid.fdroid\tF-Droid\t")
        );
        assert_eq!(
            list_android.payload.get("procs").and_then(Value::as_str),
            Some("512\torg.fdroid.fdroid\tandroid\trunning\n")
        );

        for bad in ["../home", ".hidden", "foo/bar", "a..b"] {
            let r = call(
                &mut engine,
                ADMIN,
                "launch",
                vec![
                    ks("app_id", "org.fdroid.fdroid"),
                    ks("domain", "android"),
                    ks("prefix", bad),
                ],
                3,
            );
            assert_eq!(r.status, Err(RBusError::Invalid), "reject prefix `{bad}`");
            assert_eq!(
                r.payload.get("error").and_then(Value::as_str),
                Some("invalid_android_profile")
            );
        }

        let ok = call(
            &mut engine,
            ADMIN,
            "launch",
            vec![
                ks("app_id", "org.fdroid.fdroid"),
                ks("domain", "android"),
                ks("args", "/home/alice/Downloads/fdroid.apk"),
                ks("prefix", "org.fdroid.fdroid"),
            ],
            4,
        );
        assert_eq!(ok.status, Ok(()));
        assert_eq!(
            ok.payload.get("domain").and_then(Value::as_str),
            Some("android")
        );
        assert_eq!(
            ok.payload.get("prefix").and_then(Value::as_str),
            Some("org.fdroid.fdroid")
        );

        let drained = call(&mut engine, ADMIN, "set_state", vec![], 5);
        let Some(Value::List(cmds)) = drained.payload.get("pending_commands") else {
            panic!("expected pending_commands");
        };
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].get("kind").and_then(Value::as_str), Some("launch"));
        assert_eq!(
            cmds[0].get("domain").and_then(Value::as_str),
            Some("android")
        );
        assert_eq!(
            cmds[0].get("args").and_then(Value::as_str),
            Some("/home/alice/Downloads/fdroid.apk")
        );
        assert_eq!(
            cmds[0].get("prefix").and_then(Value::as_str),
            Some("org.fdroid.fdroid")
        );
    }

    #[test]
    fn apps_android_reset_prefix_rejects_traversal_enforces_cap_and_drains() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let too_long = "a".repeat(MAX_ANDROID_PROFILE_LEN + 1);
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
                "android_reset_prefix",
                vec![ks("prefix", bad)],
                1,
            );
            assert_eq!(r.status, Err(RBusError::Invalid), "reject `{bad}`");
            assert_eq!(
                r.payload.get("error").and_then(Value::as_str),
                Some("invalid_android_profile")
            );
        }
        let missing = call(&mut engine, ADMIN, "android_reset_prefix", vec![], 2);
        assert_eq!(missing.status, Err(RBusError::Invalid));

        for i in 1..=MAX_PENDING_COMMANDS {
            let pfx = format!("android-{i}");
            let r = call(
                &mut engine,
                ADMIN,
                "android_reset_prefix",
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
            "android_reset_prefix",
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
            Some("reset_android_profile")
        );
        assert_eq!(cmds[0].get("request_id"), Some(&Value::U64(1)));
        assert_eq!(
            cmds[0].get("profile").and_then(Value::as_str),
            Some("android-1")
        );
        assert_eq!(
            cmds[0].get("prefix").and_then(Value::as_str),
            Some("android-1")
        );
        assert_eq!(
            cmds[0].get("command").and_then(Value::as_str),
            Some("reset_android_profile|1|android-1")
        );
    }

    #[test]
    fn apps_android_rbac_enforces_read_and_write_boundaries() {
        let mut engine = BrokerEngine::new(MockFs::new());
        grant_apps(&mut engine, READER.subject, ActionMask::READ, 1);
        grant_apps(
            &mut engine,
            WRITER.subject,
            ActionMask::READ | ActionMask::WRITE,
            2,
        );

        assert_eq!(
            call(&mut engine, UNGRANTED, "android_profiles", vec![], 3).status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            call(
                &mut engine,
                UNGRANTED,
                "android_reset_prefix",
                vec![ks("prefix", "default")],
                4
            )
            .status,
            Err(RBusError::Denied)
        );

        assert_eq!(
            call(&mut engine, READER, "android_profiles", vec![], 5).status,
            Ok(())
        );
        assert_eq!(
            call(
                &mut engine,
                READER,
                "android_reset_prefix",
                vec![ks("prefix", "default")],
                6
            )
            .status,
            Err(RBusError::Denied)
        );

        assert_eq!(
            call(&mut engine, WRITER, "android_profiles", vec![], 7).status,
            Ok(())
        );
        assert_eq!(
            call(
                &mut engine,
                WRITER,
                "android_reset_prefix",
                vec![ks("prefix", "default")],
                8
            )
            .status,
            Ok(())
        );
    }
}
