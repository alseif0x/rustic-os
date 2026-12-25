// SPDX-License-Identifier: Apache-2.0
//! M21 shell command `wasm run <path.wasm> [--scope <dir>] [--write] [--fuel <n>] [args...]`
//! launching `/bin/wasm-run.elf` via the zero-race `SPAWN_RBUS` -> scoped `ADR-0002`
//! grant -> `START_WAIT` -> `revoke_subject` lifecycle.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    abi::supervisor,
    rbus::{
        ActionMask, AutonomyMode, ConfirmationPolicy, DEFAULT_BOOT_GEN, GrantIssuePayload,
        ResourceScope, SubjectId,
    },
};

use crate::{
    commands::SupervisorClient,
    fs_cmds::{ShellVfs, resolve_path},
    jobs::format_exit,
    rbus_cmds::ShellRBus,
};

const WASM_RUNNER_PATH: &str = "/bin/wasm-run.elf";
const WASM_GRANT_TTL_TICKS: u64 = 60_000;

/// Dispatches the `wasm` or `run` scoped Ring-3 runner shell command.
pub fn dispatch_runner_cmd(
    name: &str,
    cwd: &str,
    args: &[String],
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    match name {
        "wasm" => cmd_wasm(cwd, args, sup, vfs, rbus, out),
        "run" => cmd_run(cwd, args, sup, vfs, rbus, out),
        _ => Err(format!("{name}: unknown runner command")),
    }
}

/// Executes `wasm run <path.wasm> [--ui] [--audio] [--scope <dir>] [--write] [--fuel <n>] [--env K=V] [args...]`.
pub fn cmd_wasm(
    cwd: &str,
    args: &[String],
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !vfs.available() {
        return Err(String::from("wasm: filesystem unavailable"));
    }
    if !rbus.available() {
        return Err(String::from("wasm: rbus service unavailable"));
    }
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: wasm run <path.wasm> [--ui] [--audio] [--scope <dir>] [--write] [--fuel <n>] [args...]",
        ));
    };
    if sub != "run" {
        return Err(format!("wasm: unknown subcommand '{sub}' (use run)"));
    }
    let rest = &args[1..];
    let Some(raw_module) = rest.first() else {
        return Err(String::from(
            "usage: wasm run <path.wasm> [--ui] [--audio] [--scope <dir>] [--write] [--fuel <n>] [args...]",
        ));
    };
    let module_path =
        resolve_path(cwd, raw_module).map_err(|e| format!("wasm: {raw_module}: {e}"))?;

    let mut scope_dir = String::from("/work");
    let mut allow_write = false;
    let mut allow_ui = false;
    let mut allow_audio = false;
    let mut fuel_opt: Option<u64> = None;
    let mut extra_env: Vec<String> = Vec::new();
    let mut extra_args: Vec<String> = Vec::new();

    let mut i = 1;
    while i < rest.len() {
        match rest[i].as_str() {
            "--ui" => {
                allow_ui = true;
                i += 1;
            }
            "--audio" => {
                allow_audio = true;
                i += 1;
            }
            "--scope" => {
                let raw = rest
                    .get(i + 1)
                    .ok_or_else(|| String::from("wasm: --scope requires a directory"))?;
                scope_dir = resolve_path(cwd, raw).map_err(|e| format!("wasm: {raw}: {e}"))?;
                i += 2;
            }
            "--write" => {
                allow_write = true;
                i += 1;
            }
            "--fuel" => {
                let raw = rest
                    .get(i + 1)
                    .ok_or_else(|| String::from("wasm: --fuel requires an integer"))?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| format!("wasm: invalid fuel '{raw}'"))?;
                fuel_opt = Some(parsed);
                i += 2;
            }
            "--env" => {
                let raw = rest
                    .get(i + 1)
                    .ok_or_else(|| String::from("wasm: --env requires KEY=VALUE"))?;
                if !raw.contains('=') {
                    return Err(format!("wasm: invalid --env '{raw}' (expected KEY=VALUE)"));
                }
                extra_env.push(String::from(raw));
                i += 2;
            }
            other => {
                extra_args.push(String::from(other));
                i += 1;
            }
        }
    }

    let mut runner_arg = format!(
        "module={module_path} scope={scope_dir} write={} ui={} audio={}",
        u8::from(allow_write),
        u8::from(allow_ui),
        u8::from(allow_audio),
    );
    if let Some(fuel) = fuel_opt {
        runner_arg.push_str(&format!(" fuel={fuel}"));
    }
    for e in &extra_env {
        runner_arg.push_str(" env=");
        runner_arg.push_str(e);
    }
    for a in &extra_args {
        runner_arg.push_str(" arg=");
        runner_arg.push_str(a);
    }

    let bundle = vfs
        .prepare_exec_vmos(WASM_RUNNER_PATH, Some(runner_arg.as_bytes()))
        .map_err(|e| format!("wasm: {WASM_RUNNER_PATH}: {e}"))?;

    let child_pid = sup
        .spawn_rbus(bundle)
        .map_err(|_| format!("wasm: supervisor refused to spawn {WASM_RUNNER_PATH}"))?;
    let subject = SubjectId::new(DEFAULT_BOOT_GEN, child_pid);
    let expires = Some(rbus.clock_ticks().saturating_add(WASM_GRANT_TTL_TICKS));

    let mod_scope = match ResourceScope::workspace(&module_path) {
        Ok(s) => s,
        Err(e) => {
            let _ = sup.kill_child(child_pid);
            return Err(format!("wasm: invalid module scope '{module_path}': {e}"));
        }
    };
    let dir_scope = match ResourceScope::workspace(&scope_dir) {
        Ok(s) => s,
        Err(e) => {
            let _ = sup.kill_child(child_pid);
            return Err(format!("wasm: invalid scope '{scope_dir}': {e}"));
        }
    };

    let mod_grant = GrantIssuePayload {
        subject,
        scope: mod_scope,
        actions: ActionMask::READ,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: expires,
        snapshot_name: None,
    };
    let dir_actions = if allow_write {
        ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE
    } else {
        ActionMask::READ
    };
    let dir_grant = GrantIssuePayload {
        subject,
        scope: dir_scope,
        actions: dir_actions,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: expires,
        snapshot_name: None,
    };

    if let Err(err) = rbus
        .grant_issue(&mod_grant)
        .and_then(|_| rbus.grant_issue(&dir_grant))
        .and_then(|_| {
            if allow_ui {
                let ui_scope = ResourceScope::service("ui")
                    .map_err(|_| rustic_sdk::rbus::RBusError::Invalid)?;
                rbus.grant_issue(&GrantIssuePayload {
                    subject,
                    scope: ui_scope,
                    actions: ActionMask::READ
                        | ActionMask::WRITE
                        | ActionMask::CREATE
                        | ActionMask::DELETE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: expires,
                    snapshot_name: None,
                })
            } else {
                Ok(rustic_sdk::rbus::GrantId(0))
            }
        })
        .and_then(|_| {
            if allow_audio {
                let audio_scope = ResourceScope::service("audio")
                    .map_err(|_| rustic_sdk::rbus::RBusError::Invalid)?;
                rbus.grant_issue(&GrantIssuePayload {
                    subject,
                    scope: audio_scope,
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: expires,
                    snapshot_name: None,
                })
            } else {
                Ok(rustic_sdk::rbus::GrantId(0))
            }
        })
    {
        let _ = rbus.revoke_subject(subject);
        let _ = sup.kill_child(child_pid);
        return Err(format!("wasm: failed to issue scoped grants: {err}"));
    }

    let flags = supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE;
    let outcome = sup.start_wait(child_pid, flags);
    let _ = rbus.revoke_subject(subject);
    match outcome {
        Ok(res) => {
            let line = format!(
                "wasm pid={} {}\n",
                res.pid,
                format_exit(res.exit_kind, res.exit_code)
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        Err(_) => {
            let _ = sup.kill_child(child_pid);
            Err(format!("wasm: execution failed for {module_path}"))
        }
    }
}

fn push_quoted_arg(buf: &mut String, tok: &str) {
    if !buf.is_empty() {
        buf.push(' ');
    }
    let needs_quote = tok.is_empty()
        || tok
            .chars()
            .any(|c| c.is_ascii_whitespace() || c == '"' || c == '\'' || c == '\\');
    if !needs_quote {
        buf.push_str(tok);
        return;
    }
    buf.push('"');
    for ch in tok.chars() {
        if ch == '"' || ch == '\\' {
            buf.push('\\');
        }
        buf.push(ch);
    }
    buf.push('"');
}

/// Executes a capability-scoped Ring-3 `RBus` ELF binary (e.g. `rustic-libc` C11 runtimes
/// such as `/apps/lua.elf`, `/apps/sqlite3.elf`, `/apps/qjs.elf`) via the zero-race
/// `SPAWN_RBUS` -> scoped `ADR-0002` grants -> `START_WAIT` -> `revoke_subject` lifecycle.
///
/// Usage: `run <elf_path> [--scope <dir>] [--write] [--ui] [--audio] [--] [args...]`
pub fn cmd_run(
    cwd: &str,
    args: &[String],
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !vfs.available() {
        return Err(String::from("run: filesystem unavailable"));
    }
    if !rbus.available() {
        return Err(String::from("run: rbus service unavailable"));
    }
    let Some(raw_elf) = args.first() else {
        return Err(String::from(
            "usage: run <elf_path> [--scope <dir>] [--write] [--ui] [--audio] [--] [args...]",
        ));
    };
    let elf_path = resolve_path(cwd, raw_elf).map_err(|e| format!("run: {raw_elf}: {e}"))?;

    let mut scope_dir = String::from("/work");
    let mut allow_write = false;
    let mut allow_ui = false;
    let mut allow_audio = false;
    let mut passthrough = false;
    let mut child_args: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        if passthrough {
            child_args.push(args[i].clone());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" => {
                passthrough = true;
                i += 1;
            }
            "--scope" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| String::from("run: --scope requires a directory"))?;
                scope_dir = resolve_path(cwd, raw).map_err(|e| format!("run: {raw}: {e}"))?;
                i += 2;
            }
            "--write" => {
                allow_write = true;
                i += 1;
            }
            "--ui" => {
                allow_ui = true;
                i += 1;
            }
            "--audio" => {
                allow_audio = true;
                i += 1;
            }
            other => {
                child_args.push(String::from(other));
                i += 1;
            }
        }
    }

    let mut cmdline = String::new();
    push_quoted_arg(&mut cmdline, &elf_path);
    for tok in &child_args {
        push_quoted_arg(&mut cmdline, tok);
    }

    let bundle = vfs
        .prepare_exec_vmos(&elf_path, Some(cmdline.as_bytes()))
        .map_err(|e| format!("run: {elf_path}: {e}"))?;

    let child_pid = sup
        .spawn_rbus(bundle)
        .map_err(|_| format!("run: supervisor refused to spawn {elf_path}"))?;
    let subject = SubjectId::new(DEFAULT_BOOT_GEN, child_pid);
    let expires = Some(rbus.clock_ticks().saturating_add(WASM_GRANT_TTL_TICKS));

    let dir_scope = match ResourceScope::workspace(&scope_dir) {
        Ok(s) => s,
        Err(e) => {
            let _ = sup.kill_child(child_pid);
            return Err(format!("run: invalid scope '{scope_dir}': {e}"));
        }
    };
    let dir_actions = if allow_write {
        ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE
    } else {
        ActionMask::READ
    };
    let dir_grant = GrantIssuePayload {
        subject,
        scope: dir_scope,
        actions: dir_actions,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: expires,
        snapshot_name: None,
    };

    if let Err(err) = rbus
        .grant_issue(&dir_grant)
        .and_then(|_| {
            if allow_ui {
                let ui_scope = ResourceScope::service("ui")
                    .map_err(|_| rustic_sdk::rbus::RBusError::Invalid)?;
                rbus.grant_issue(&GrantIssuePayload {
                    subject,
                    scope: ui_scope,
                    actions: ActionMask::READ
                        | ActionMask::WRITE
                        | ActionMask::CREATE
                        | ActionMask::DELETE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: expires,
                    snapshot_name: None,
                })
            } else {
                Ok(rustic_sdk::rbus::GrantId(0))
            }
        })
        .and_then(|_| {
            if allow_audio {
                let audio_scope = ResourceScope::service("audio")
                    .map_err(|_| rustic_sdk::rbus::RBusError::Invalid)?;
                rbus.grant_issue(&GrantIssuePayload {
                    subject,
                    scope: audio_scope,
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: expires,
                    snapshot_name: None,
                })
            } else {
                Ok(rustic_sdk::rbus::GrantId(0))
            }
        })
    {
        let _ = rbus.revoke_subject(subject);
        let _ = sup.kill_child(child_pid);
        return Err(format!("run: failed to issue scoped grants: {err}"));
    }

    let flags = supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE;
    let outcome = sup.start_wait(child_pid, flags);
    let _ = rbus.revoke_subject(subject);
    match outcome {
        Ok(res) => {
            let line = format!(
                "run pid={} {}\n",
                res.pid,
                format_exit(res.exit_kind, res.exit_code)
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        Err(_) => {
            let _ = sup.kill_child(child_pid);
            Err(format!("run: execution failed for {elf_path}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::push_quoted_arg;
    use alloc::string::String;

    #[test]
    fn push_quoted_arg_preserves_spaces_and_quotes() {
        let mut s = String::new();
        push_quoted_arg(&mut s, "/apps/sqlite3.elf");
        push_quoted_arg(&mut s, "/work/app.db");
        push_quoted_arg(&mut s, "SELECT 'ok', \"hi\";");
        assert_eq!(
            s,
            r#"/apps/sqlite3.elf /work/app.db "SELECT 'ok', \"hi\";""#
        );
    }
}
