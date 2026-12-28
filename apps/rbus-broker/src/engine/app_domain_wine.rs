// SPDX-License-Identifier: Apache-2.0
//! Windows/Wine App-Domain prefix inventory, runtime telemetry, strict prefix validation,
//! and `apps.wine_prefixes` / `apps.wine_reset_prefix` RBus handlers (`M104`).
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};

use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, ServiceDesc, Value};

use super::{
    BrokerEngine, BrokerFs, ExecFailure, ExecSuccess,
    app_domain_ops::{
        MAX_PENDING_COMMANDS, PendingAppCommand, full, invalid, kb, ks, ku, ok_apps, opt_bool,
        opt_str, sanitize_tsv_cell,
    },
};

/// Maximum length of an isolated Wine prefix name (`[a-zA-Z0-9._-]{1,48}`).
pub const MAX_WINE_PREFIX_LEN: usize = 48;
/// Maximum number of tracked Wine prefixes retained in broker state.
pub const MAX_WINE_PREFIXES: usize = 64;

/// Tracked isolated Wine prefix record reported by `app-vm-srv`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WinePrefixRecord {
    pub prefix: String,
    pub runtime: String,
    pub dxvk: bool,
    pub exe_count: u64,
    pub status: String,
}

/// Broker-owned Windows/Wine App-Domain telemetry and isolated prefix inventory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WineDomainMeta {
    pub win_bundle_present: bool,
    pub wine_runtime: String,
    pub dxvk_enabled: bool,
    pub wine_prefixes: Vec<WinePrefixRecord>,
}

/// Validates an isolated Wine prefix name: 1..=48 ASCII `[a-zA-Z0-9._-]`,
/// not starting with `.`, and containing neither `..` nor `/`.
pub(crate) fn validate_wine_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_WINE_PREFIX_LEN
        && bytes[0] != b'.'
        && !raw.contains("..")
        && !raw.contains('/')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Parses UTF-8 TSV Wine prefix lines (`prefix\truntime\tdxvk\texe_count\tstatus\n`).
pub(crate) fn parse_wine_prefixes_tsv(tsv: &str) -> Vec<WinePrefixRecord> {
    let mut out = Vec::new();
    for raw in tsv.lines() {
        if out.len() >= MAX_WINE_PREFIXES {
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
        if !validate_wine_prefix(prefix) {
            continue;
        }
        let dxvk = cols
            .next()
            .is_some_and(|v| matches!(v.trim(), "1" | "true"));
        let exe_count = cols
            .next()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let status_raw = cols.next().map_or("ready", str::trim);
        let status = if status_raw.is_empty() {
            String::from("ready")
        } else {
            sanitize_tsv_cell(status_raw, 32)
        };
        out.push(WinePrefixRecord {
            prefix: String::from(prefix),
            runtime: sanitize_tsv_cell(runtime, 64),
            dxvk,
            exe_count,
            status,
        });
    }
    out
}

/// Formats tracked Wine prefix records as UTF-8 TSV (`prefix\truntime\tdxvk\texe_count\tstatus\n`).
pub(crate) fn format_wine_prefixes_tsv(entries: &[WinePrefixRecord]) -> String {
    let mut out = String::new();
    for e in entries.iter().take(MAX_WINE_PREFIXES) {
        if !validate_wine_prefix(&e.prefix) {
            continue;
        }
        let status = if e.status.is_empty() {
            "ready"
        } else {
            e.status.as_str()
        };
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            e.prefix,
            e.runtime,
            u8::from(e.dxvk),
            e.exe_count,
            status
        ));
    }
    out
}

/// Extends the `"apps"` service schema with Wine prefix params and management actions.
pub(super) fn extend_apps_service_desc(desc: &mut ServiceDesc) {
    use ActionMask as M;
    use ParamType::{Bool, Str};

    let param = |name: &str, kind: ParamType, required: bool, description: &str| ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    };

    if let Some(launch) = desc.actions.iter_mut().find(|a| a.name == "launch") {
        launch.params.push(param(
            "prefix",
            Str,
            false,
            "Optional isolated Wine prefix ([a-zA-Z0-9._-]{1,48})",
        ));
    }
    if let Some(set_state) = desc.actions.iter_mut().find(|a| a.name == "set_state") {
        set_state.params.extend([
            param(
                "win_bundle_present",
                Bool,
                false,
                "Offline Windows App-Domain bundle present",
            ),
            param(
                "wine_runtime",
                Str,
                false,
                "Detected Wine/Proton runtime name",
            ),
            param("dxvk_enabled", Bool, false, "DXVK/Vulkan translation ready"),
            param("wine_prefixes", Str, false, "Isolated Wine prefixes TSV"),
        ]);
    }
    desc.actions.push(ActionDesc {
        name: String::from("wine_prefixes"),
        description: String::from("List isolated Windows/Wine prefixes and runtime telemetry"),
        required_action: M::READ,
        params: Vec::new(),
    });
    desc.actions.push(ActionDesc {
        name: String::from("wine_reset_prefix"),
        description: String::from("Validate and queue an isolated Wine prefix reset"),
        required_action: M::WRITE,
        params: vec![param(
            "prefix",
            Str,
            true,
            "Isolated Wine prefix name ([a-zA-Z0-9._-]{1,48})",
        )],
    });
}

/// Appends Windows/Wine runtime fields to the `apps.status` payload map.
pub(super) fn append_status_fields(fields: &mut Vec<(String, Value)>, wine: &WineDomainMeta) {
    fields.push(kb("win_bundle_present", wine.win_bundle_present));
    fields.push(ks("wine_runtime", &wine.wine_runtime));
    fields.push(kb("dxvk_enabled", wine.dxvk_enabled));
    fields.push(ku("wine_prefix_count", wine.wine_prefixes.len() as u64));
}

/// Validates the optional `prefix` parameter on `apps.launch`.
pub(super) fn parse_opt_launch_prefix(req: &CallRequest) -> Result<String, ExecFailure> {
    match opt_str(req, "prefix")? {
        None | Some("") => Ok(String::new()),
        Some(p) if validate_wine_prefix(p) => Ok(String::from(p)),
        Some(_) => Err(invalid("invalid_wine_prefix")),
    }
}

/// Applies optional Wine telemetry updates from `apps.set_state`.
pub(super) fn apply_set_state_wine(
    wine: &mut WineDomainMeta,
    req: &CallRequest,
) -> Result<(), ExecFailure> {
    if let Some(v) = opt_bool(req, "win_bundle_present")? {
        wine.win_bundle_present = v;
    }
    if let Some(v) = opt_str(req, "wine_runtime")? {
        wine.wine_runtime = sanitize_tsv_cell(v, 64);
    }
    if let Some(v) = opt_bool(req, "dxvk_enabled")? {
        wine.dxvk_enabled = v;
    }
    if let Some(tsv) = opt_str(req, "wine_prefixes")? {
        wine.wine_prefixes = parse_wine_prefixes_tsv(tsv);
    }
    Ok(())
}

/// Serializes a queued `ResetPrefix` pending command for `apps.set_state` draining.
pub(super) fn reset_prefix_cmd_value(request_id: u64, prefix: &str) -> Value {
    Value::Map(vec![
        ks("kind", "reset_prefix"),
        ku("request_id", request_id),
        ks("prefix", prefix),
        ks("command", &format!("reset_prefix|{request_id}|{prefix}")),
    ])
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_apps_wine_prefixes(&self) -> Result<ExecSuccess, ExecFailure> {
        let wine = &self.app_domain.wine;
        ok_apps(Value::Map(vec![
            ku("count", wine.wine_prefixes.len() as u64),
            ks("prefixes", &format_wine_prefixes_tsv(&wine.wine_prefixes)),
            ks("wine_runtime", &wine.wine_runtime),
            kb("dxvk_enabled", wine.dxvk_enabled),
            kb("win_bundle_present", wine.win_bundle_present),
            kb("windows_running", self.app_domain.windows_running),
        ]))
    }

    pub(super) fn exec_apps_wine_reset_prefix(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let prefix = match req.arg("prefix") {
            Some(Value::Str(s)) if validate_wine_prefix(s) => s.as_str(),
            _ => return Err(invalid("invalid_wine_prefix")),
        };
        if self.app_domain.pending.len() >= MAX_PENDING_COMMANDS {
            return Err(full("command_queue_full"));
        }
        let request_id = self.app_domain.alloc_request_id();
        self.app_domain
            .pending
            .push(PendingAppCommand::ResetPrefix {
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
    use crate::engine::{BOOT_GEN, CallerContext, mock_fs::MockFs};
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
    const READER: CallerContext = ctx(61, false);
    const WRITER: CallerContext = ctx(62, false);
    const UNGRANTED: CallerContext = ctx(63, false);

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
    fn apps_wine_prefixes_and_status_hydrate_from_set_state() {
        let mut engine = BrokerEngine::new(MockFs::new());

        let initial = call(&mut engine, ADMIN, "wine_prefixes", vec![], 1);
        assert_eq!(initial.status, Ok(()));
        assert_eq!(initial.payload.get("count"), Some(&Value::U64(0)));
        assert_eq!(
            initial.payload.get("prefixes").and_then(Value::as_str),
            Some("")
        );
        assert_eq!(
            initial.payload.get("win_bundle_present"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            initial.payload.get("windows_running"),
            Some(&Value::Bool(false))
        );

        let st0 = call(&mut engine, ADMIN, "status", vec![], 2);
        assert_eq!(
            st0.payload.get("win_bundle_present"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            st0.payload.get("wine_runtime").and_then(Value::as_str),
            Some("")
        );
        assert_eq!(st0.payload.get("dxvk_enabled"), Some(&Value::Bool(false)));
        assert_eq!(st0.payload.get("wine_prefix_count"), Some(&Value::U64(0)));

        // Malicious traversal rows in wine_prefixes TSV are skipped cleanly.
        let tsv = "../escape\twine-wow64\t1\t9\tready\n\
                   .hidden\twine-wow64\t0\t0\tready\n\
                   notepadpp\twine-wow64\t1\t2\tready\n\
                   installer-app\tproton-ge\t0\t1\tready\n";
        let push = call(
            &mut engine,
            ADMIN,
            "set_state",
            vec![
                kb("windows_running", true),
                kb("wine_available", true),
                kb("win_bundle_present", true),
                ks("wine_runtime", "wine-wow64"),
                kb("dxvk_enabled", true),
                ks("wine_prefixes", tsv),
            ],
            3,
        );
        assert_eq!(push.status, Ok(()));

        let listed = call(&mut engine, ADMIN, "wine_prefixes", vec![], 4);
        assert_eq!(listed.status, Ok(()));
        assert_eq!(listed.payload.get("count"), Some(&Value::U64(2)));
        assert_eq!(
            listed.payload.get("prefixes").and_then(Value::as_str),
            Some("notepadpp\twine-wow64\t1\t2\tready\ninstaller-app\tproton-ge\t0\t1\tready\n")
        );
        assert_eq!(
            listed.payload.get("wine_runtime").and_then(Value::as_str),
            Some("wine-wow64")
        );
        assert_eq!(listed.payload.get("dxvk_enabled"), Some(&Value::Bool(true)));
        assert_eq!(
            listed.payload.get("win_bundle_present"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            listed.payload.get("windows_running"),
            Some(&Value::Bool(true))
        );

        let st1 = call(&mut engine, ADMIN, "status", vec![], 5);
        assert_eq!(
            st1.payload.get("win_bundle_present"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            st1.payload.get("wine_runtime").and_then(Value::as_str),
            Some("wine-wow64")
        );
        assert_eq!(st1.payload.get("dxvk_enabled"), Some(&Value::Bool(true)));
        assert_eq!(st1.payload.get("wine_prefix_count"), Some(&Value::U64(2)));
    }

    #[test]
    fn apps_wine_reset_prefix_rejects_traversal_enforces_cap_and_drains() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let too_long = "a".repeat(MAX_WINE_PREFIX_LEN + 1);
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
                "wine_reset_prefix",
                vec![ks("prefix", bad)],
                1,
            );
            assert_eq!(r.status, Err(RBusError::Invalid), "reject `{bad}`");
            assert_eq!(
                r.payload.get("error").and_then(Value::as_str),
                Some("invalid_wine_prefix")
            );
        }
        // Missing prefix is rejected cleanly too.
        let missing = call(&mut engine, ADMIN, "wine_reset_prefix", vec![], 2);
        assert_eq!(missing.status, Err(RBusError::Invalid));

        // Valid resets enqueue up to MAX_PENDING_COMMANDS and then return Full.
        for i in 1..=MAX_PENDING_COMMANDS {
            let pfx = format!("pfx-{i}");
            let r = call(
                &mut engine,
                ADMIN,
                "wine_reset_prefix",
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
            "wine_reset_prefix",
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
            Some("reset_prefix")
        );
        assert_eq!(cmds[0].get("request_id"), Some(&Value::U64(1)));
        assert_eq!(cmds[0].get("prefix").and_then(Value::as_str), Some("pfx-1"));
        assert_eq!(
            cmds[0].get("command").and_then(Value::as_str),
            Some("reset_prefix|1|pfx-1")
        );
    }

    #[test]
    fn apps_launch_windows_validates_and_forwards_prefix() {
        let mut engine = BrokerEngine::new(MockFs::new());
        for bad in ["../home", ".hidden", "foo/bar", "a..b"] {
            let r = call(
                &mut engine,
                ADMIN,
                "launch",
                vec![
                    ks("app_id", "notepad"),
                    ks("domain", "windows"),
                    ks("prefix", bad),
                ],
                1,
            );
            assert_eq!(r.status, Err(RBusError::Invalid), "reject prefix `{bad}`");
            assert_eq!(
                r.payload.get("error").and_then(Value::as_str),
                Some("invalid_wine_prefix")
            );
        }

        let ok = call(
            &mut engine,
            ADMIN,
            "launch",
            vec![
                ks("app_id", "notepadpp"),
                ks("domain", "windows"),
                ks("url", "/home/alice/Downloads/notes.txt"),
                ks("prefix", "notepadpp"),
            ],
            2,
        );
        assert_eq!(ok.status, Ok(()));
        assert_eq!(
            ok.payload.get("prefix").and_then(Value::as_str),
            Some("notepadpp")
        );

        let drained = call(&mut engine, ADMIN, "set_state", vec![], 3);
        let Some(Value::List(cmds)) = drained.payload.get("pending_commands") else {
            panic!("expected pending_commands");
        };
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].get("kind").and_then(Value::as_str), Some("launch"));
        assert_eq!(
            cmds[0].get("domain").and_then(Value::as_str),
            Some("windows")
        );
        assert_eq!(
            cmds[0].get("prefix").and_then(Value::as_str),
            Some("notepadpp")
        );
    }

    #[test]
    fn apps_wine_rbac_enforces_read_and_write_boundaries() {
        let mut engine = BrokerEngine::new(MockFs::new());
        grant_apps(&mut engine, READER.subject, ActionMask::READ, 1);
        grant_apps(
            &mut engine,
            WRITER.subject,
            ActionMask::READ | ActionMask::WRITE,
            2,
        );

        assert_eq!(
            call(&mut engine, UNGRANTED, "wine_prefixes", vec![], 3).status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            call(
                &mut engine,
                UNGRANTED,
                "wine_reset_prefix",
                vec![ks("prefix", "notepadpp")],
                4
            )
            .status,
            Err(RBusError::Denied)
        );

        assert_eq!(
            call(&mut engine, READER, "wine_prefixes", vec![], 5).status,
            Ok(())
        );
        assert_eq!(
            call(
                &mut engine,
                READER,
                "wine_reset_prefix",
                vec![ks("prefix", "notepadpp")],
                6
            )
            .status,
            Err(RBusError::Denied)
        );

        assert_eq!(
            call(&mut engine, WRITER, "wine_prefixes", vec![], 7).status,
            Ok(())
        );
        assert_eq!(
            call(
                &mut engine,
                WRITER,
                "wine_reset_prefix",
                vec![ks("prefix", "notepadpp")],
                8
            )
            .status,
            Ok(())
        );
    }
}
