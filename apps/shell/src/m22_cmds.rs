// SPDX-License-Identifier: Apache-2.0
//! M22/M23 shell commands: `session <status|lock|unlock|login|logout|users>`, `passwd`, `whoami`, and `keyring`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use crate::commands::SupervisorClient;
use crate::fs_cmds::ShellVfs;
use crate::rbus_cmds::ShellRBus;

/// Executes `install-os <password>`, staging an ephemeral `/tmp/install-plan.cfg` and
/// removing it immediately once `/bin/installer.elf` exits.
pub fn cmd_install_os(
    args: &[String],
    is_single: bool,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
    program_name: fn(u64) -> &'static str,
) -> Result<(), String> {
    if args.len() != 1 {
        return Err(String::from("usage: install-os <password>"));
    }
    if !is_single {
        return Err(String::from("install-os: cannot run inside a pipeline"));
    }
    let password = args[0].as_str();
    if password.trim().is_empty() || password.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(String::from(
            "error: install-os requires a non-empty password without newlines",
        ));
    }
    if !vfs.available() {
        return Err(String::from("error: install-os requires VFS"));
    }
    let plan = format!("vault_pass={password}\n");
    vfs.write_all("/tmp/install-plan.cfg", plan.as_bytes(), false)
        .map_err(|_| String::from("error: failed to stage /tmp/install-plan.cfg"))?;
    let install_res = sup.install_os();
    let _ = vfs.unlink("/tmp/install-plan.cfg");
    let reply = install_res.map_err(|_| {
        String::from(
            "error: install-os failed (no unmounted target disk or /bin/installer.elf missing)",
        )
    })?;
    let exit_kind = reply[1];
    let exit_code = reply[2];
    let driver = program_name(reply[3]);
    let sectors = reply[4];
    let mib = (sectors * 512) / (1024 * 1024);
    let line = format!(
        "install-os: driver={driver} sectors={sectors} ({mib} MiB) exit_kind={exit_kind} exit_code={exit_code}\n"
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn require_rbus(rbus: &impl ShellRBus) -> Result<(), String> {
    if rbus.available() {
        Ok(())
    } else {
        Err(String::from("error: rbus service unavailable"))
    }
}

fn rbus_req(service: &str, action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: format!("service:{service}"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn err_detail(resp: &CallResponse, fallback: RBusError) -> &str {
    resp.payload
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.as_str())
}

/// Executes `session <status|lock|unlock|login|logout|users>` over `RBus`.
pub fn cmd_session(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: session <status|lock|unlock <pass>|login <user> <pass>|logout|users>",
        ));
    };
    let rest = &args[1..];
    match sub {
        "status" => {
            let req = rbus_req("session", "status", Vec::new());
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("session status: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("session status: {}", err_detail(&resp, err)));
            }
            let locked = u8::from(
                resp.payload
                    .get("locked")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let vault = u8::from(
                resp.payload
                    .get("vault_unlocked")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let theme = resp
                .payload
                .get("theme")
                .and_then(Value::as_str)
                .unwrap_or("dark");
            let user = resp
                .payload
                .get("user")
                .and_then(Value::as_str)
                .unwrap_or("user");
            let role = resp
                .payload
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("admin");
            let home = resp
                .payload
                .get("home")
                .and_then(Value::as_str)
                .unwrap_or("/home/user");
            let has_pw = u8::from(
                resp.payload
                    .get("has_password")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            out.extend_from_slice(
                format!(
                    "session user={user} role={role} home={home} locked={locked} vault_unlocked={vault} theme={theme} has_password={has_pw}\n"
                )
                .as_bytes(),
            );
            Ok(())
        }
        "lock" => {
            let req = rbus_req("session", "lock", Vec::new());
            let resp = rbus.call(&req).map_err(|e| format!("session lock: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("session lock: {}", err_detail(&resp, err)));
            }
            out.extend_from_slice(b"session locked=1 vault_unlocked=0\n");
            Ok(())
        }
        "unlock" => {
            if rest.is_empty() {
                return Err(String::from("usage: session unlock <passphrase>"));
            }
            let pass = rest.join(" ");
            let req = rbus_req(
                "session",
                "unlock",
                vec![(String::from("passphrase"), Value::Str(pass))],
            );
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("session unlock: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("session unlock: {}", err_detail(&resp, err)));
            }
            out.extend_from_slice(b"session locked=0 vault_unlocked=1\n");
            Ok(())
        }
        "login" => {
            if rest.len() < 2 {
                return Err(String::from("usage: session login <username> <password>"));
            }
            let username = rest[0].clone();
            let password = rest[1..].join(" ");
            let req = rbus_req(
                "session",
                "login",
                vec![
                    (String::from("username"), Value::Str(username)),
                    (String::from("password"), Value::Str(password)),
                ],
            );
            let resp = rbus.call(&req).map_err(|e| format!("session login: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("session login: {}", err_detail(&resp, err)));
            }
            let user = resp
                .payload
                .get("user")
                .and_then(Value::as_str)
                .unwrap_or("user");
            let home = resp
                .payload
                .get("home")
                .and_then(Value::as_str)
                .unwrap_or("/home/user");
            let vault = u8::from(
                resp.payload
                    .get("vault_unlocked")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let theme = resp
                .payload
                .get("theme")
                .and_then(Value::as_str)
                .unwrap_or("dark");
            let keymap = resp
                .payload
                .get("keymap")
                .and_then(Value::as_str)
                .unwrap_or("us");
            out.extend_from_slice(
                format!(
                    "session login ok user={user} home={home} vault_unlocked={vault} theme={theme} keymap={keymap}\n"
                )
                .as_bytes(),
            );
            Ok(())
        }
        "logout" => {
            if !rest.is_empty() {
                return Err(String::from("usage: session logout"));
            }
            let req = rbus_req("session", "logout", Vec::new());
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("session logout: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("session logout: {}", err_detail(&resp, err)));
            }
            out.extend_from_slice(b"session logout ok locked=1 vault_unlocked=0\n");
            Ok(())
        }
        "users" => {
            if !rest.is_empty() {
                return Err(String::from("usage: session users"));
            }
            let req = rbus_req("session", "users", Vec::new());
            let resp = rbus.call(&req).map_err(|e| format!("session users: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("session users: {}", err_detail(&resp, err)));
            }
            let count = resp
                .payload
                .get("count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let active = resp
                .payload
                .get("active_user")
                .and_then(Value::as_str)
                .unwrap_or("user");
            out.extend_from_slice(format!("users count={count} active={active}\n").as_bytes());
            if let Some(Value::List(items)) = resp.payload.get("users") {
                for item in items {
                    if let Some(u) = item.as_str() {
                        out.extend_from_slice(format!("  {u}\n").as_bytes());
                    } else if let Some(u) = item.get("username").and_then(Value::as_str) {
                        let role = item.get("role").and_then(Value::as_str).unwrap_or("admin");
                        let home = item
                            .get("home")
                            .and_then(Value::as_str)
                            .unwrap_or("/home/user");
                        let has_pw = u8::from(
                            item.get("has_password")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                        );
                        out.extend_from_slice(
                            format!("  {u} role={role} home={home} has_password={has_pw}\n")
                                .as_bytes(),
                        );
                    }
                }
            }
            Ok(())
        }
        "profile" => {
            let (action, call_args) = if rest.is_empty() {
                ("get_profile", Vec::new())
            } else {
                let mut pairs = Vec::new();
                for tok in rest {
                    let Some((k, v)) = tok.split_once('=') else {
                        return Err(String::from(
                            "usage: session profile [theme=<dark|light>] [keymap=<us|es>] [volume=<0..100>]",
                        ));
                    };
                    match k {
                        "theme" | "keymap" => {
                            pairs.push((String::from(k), Value::Str(String::from(v))));
                        }
                        "volume" => {
                            let n = v
                                .parse::<u64>()
                                .map_err(|_| String::from("session profile: invalid volume"))?;
                            pairs.push((String::from("volume"), Value::U64(n)));
                        }
                        _ => {
                            return Err(format!("session profile: unknown field '{k}'"));
                        }
                    }
                }
                ("set_profile", pairs)
            };
            let req = rbus_req("session", action, call_args);
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("session profile: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("session profile: {}", err_detail(&resp, err)));
            }
            let user = resp
                .payload
                .get("user")
                .and_then(Value::as_str)
                .unwrap_or("user");
            let theme = resp
                .payload
                .get("theme")
                .and_then(Value::as_str)
                .unwrap_or("dark");
            let keymap = resp
                .payload
                .get("keymap")
                .and_then(Value::as_str)
                .unwrap_or("us");
            let vol = resp
                .payload
                .get("volume")
                .and_then(Value::as_u64)
                .unwrap_or(80);
            let enc = u8::from(
                resp.payload
                    .get("encrypted_mirror")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let keys = resp
                .payload
                .get("keyring_entries")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(
                format!(
                    "profile user={user} theme={theme} keymap={keymap} volume={vol} encrypted_mirror={enc} keyring_entries={keys}\n"
                )
                .as_bytes(),
            );
            Ok(())
        }
        _ => Err(format!(
            "session: unknown subcommand '{sub}' (use status|lock|unlock|login|logout|users|profile)"
        )),
    }
}

/// Executes `passwd <username> [<old_password>] <new_password>` over `RBus`.
pub fn cmd_passwd(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let (username, old_password, new_password) = match args.len() {
        2 => (args[0].clone(), String::new(), args[1].clone()),
        3 => (args[0].clone(), args[1].clone(), args[2].clone()),
        _ => {
            return Err(String::from(
                "usage: passwd <username> [<old_password>] <new_password>",
            ));
        }
    };
    let mut call_args = vec![
        (String::from("username"), Value::Str(username.clone())),
        (String::from("new_password"), Value::Str(new_password)),
    ];
    if !old_password.is_empty() {
        call_args.push((String::from("old_password"), Value::Str(old_password)));
    }
    let req = rbus_req("session", "set_password", call_args);
    let resp = rbus.call(&req).map_err(|e| format!("passwd: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("passwd: {}", err_detail(&resp, err)));
    }
    let home = resp
        .payload
        .get("home")
        .and_then(Value::as_str)
        .unwrap_or("/home/user");
    out.extend_from_slice(format!("passwd updated user={username} home={home}\n").as_bytes());
    Ok(())
}

/// Executes `whoami` over `RBus` (`session.status`).
pub fn cmd_whoami(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !args.is_empty() {
        return Err(String::from("usage: whoami"));
    }
    require_rbus(rbus)?;
    let req = rbus_req("session", "status", Vec::new());
    let resp = rbus.call(&req).map_err(|e| format!("whoami: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("whoami: {}", err_detail(&resp, err)));
    }
    let user = resp
        .payload
        .get("user")
        .and_then(Value::as_str)
        .unwrap_or("user");
    let role = resp
        .payload
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("admin");
    out.extend_from_slice(format!("{user} ({role})\n").as_bytes());
    Ok(())
}

fn require_active_admin(
    rbus: &mut impl ShellRBus,
    elevated: bool,
    cmd: &str,
) -> Result<(), String> {
    if elevated {
        return Ok(());
    }
    let req = rbus_req("session", "status", Vec::new());
    let resp = rbus.call(&req).map_err(|e| format!("{cmd}: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("{cmd}: {}", err_detail(&resp, err)));
    }
    if resp.payload.get("is_admin").and_then(Value::as_bool) != Some(true) {
        return Err(format!(
            "{cmd}: admin privileges required (use: sudo <admin_password> {cmd} ...)"
        ));
    }
    Ok(())
}

/// Executes `useradd <username> <password> [standard|admin]` over `RBus`.
pub fn cmd_useradd(
    args: &[String],
    elevated: bool,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    if args.len() < 2 || args.len() > 3 {
        return Err(String::from(
            "usage: useradd <username> <password> [standard|admin]",
        ));
    }
    require_active_admin(rbus, elevated, "useradd")?;
    let username = args[0].clone();
    let password = args[1].clone();
    let role = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| String::from("standard"));
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("create_user"),
        resource: String::from("service:session"),
        args: vec![
            (String::from("username"), Value::Str(username.clone())),
            (String::from("password"), Value::Str(password)),
            (String::from("role"), Value::Str(role.clone())),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("useradd: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("useradd: {}", err_detail(&resp, err)));
    }
    let home = resp
        .payload
        .get("home")
        .and_then(Value::as_str)
        .unwrap_or("/home/user");
    let created_role = resp
        .payload
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or(&role);
    out.extend_from_slice(
        format!("useradd ok user={username} role={created_role} home={home}\n").as_bytes(),
    );
    Ok(())
}

/// Executes `userdel <username>` over `RBus`.
pub fn cmd_userdel(
    args: &[String],
    elevated: bool,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    if args.len() != 1 {
        return Err(String::from("usage: userdel <username>"));
    }
    require_active_admin(rbus, elevated, "userdel")?;
    let username = args[0].clone();
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("delete_user"),
        resource: String::from("service:session"),
        args: vec![(String::from("username"), Value::Str(username.clone()))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("userdel: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("userdel: {}", err_detail(&resp, err)));
    }
    let remaining = resp
        .payload
        .get("remaining")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    out.extend_from_slice(format!("userdel ok user={username} remaining={remaining}\n").as_bytes());
    Ok(())
}

/// Verifies administrator credentials for `sudo <admin_password> <cmd...>` via `session.verify_admin`.
pub fn verify_sudo_admin(password: &str, rbus: &mut impl ShellRBus) -> Result<String, String> {
    require_rbus(rbus)?;
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("verify_admin"),
        resource: String::from("service:session"),
        args: vec![(String::from("password"), Value::Str(String::from(password)))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("sudo: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!(
            "sudo: authentication failed ({})",
            err_detail(&resp, err)
        ));
    }
    Ok(resp
        .payload
        .get("admin_user")
        .and_then(Value::as_str)
        .unwrap_or("admin")
        .into())
}

/// Exponential backoff delay (ms) after `consecutive_failures` failed serial login attempts:
/// `0` for `0`, `500` for `1`, `1_000` for `2`, `2_000` for `3`, `4_000` for `4`,
/// and capped at `8_000` for `>= 5`.
pub const fn serial_login_backoff_ms(consecutive_failures: u32) -> u64 {
    match consecutive_failures {
        0 => 0,
        1 => 500,
        2 => 1_000,
        3 => 2_000,
        4 => 4_000,
        _ => 8_000,
    }
}

/// Returns `true` when running on a permanently installed root filesystem
/// (`/etc/sys/installed.txt`), requiring serial console authentication before
/// exposing the interactive shell prompt.
///
/// Minimal diskless boot modes without a VFS service (`!vfs.available()`) have
/// neither an installed filesystem nor `rbus-broker`, so they return `false`.
/// When VFS is available, any error other than `VfsError::NotFound` fails closed
/// (`true`) so VFS I/O or IPC faults never silently bypass serial login.
pub fn serial_login_required(vfs: &mut impl ShellVfs) -> bool {
    if !vfs.available() {
        return false;
    }
    !matches!(
        vfs.stat("/etc/sys/installed.txt"),
        Err(rustic_sdk::vfs::VfsError::NotFound)
    )
}

/// Verifies serial console administrator credentials against `/etc/shadow.cfg` via
/// `session.verify_user` without unlocking the graphical desktop session or `/vault`.
///
/// Because the serial shell holds administrator `RBus` privileges, non-admin (`standard`)
/// accounts are rejected with `Err("admin_required")`.
pub fn verify_serial_credentials(
    rbus: &mut impl ShellRBus,
    username: &str,
    password: &str,
) -> Result<(String, String), &'static str> {
    if !rbus.available() {
        return Err("rbus_unavailable");
    }
    let user = username.trim();
    if user.is_empty() {
        return Err("invalid_username");
    }
    if password.trim().is_empty() {
        return Err("empty_password_denied");
    }
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("verify_user"),
        resource: String::from("service:session"),
        args: vec![
            (String::from("username"), Value::Str(String::from(user))),
            (String::from("password"), Value::Str(String::from(password))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| e.as_str())?;
    if let Err(err) = resp.status {
        let detail = match resp.payload.get("error").and_then(Value::as_str) {
            Some("invalid_username") => "invalid_username",
            Some("invalid_password") => "invalid_password",
            Some("empty_password_denied") => "empty_password_denied",
            Some("shadow_not_configured") => "shadow_not_configured",
            Some("shadow_corrupt") => "shadow_corrupt",
            Some("invalid_credentials") => "invalid_credentials",
            _ => err.as_str(),
        };
        return Err(detail);
    }
    if resp.payload.get("verified").and_then(Value::as_bool) != Some(true) {
        return Err("invalid_credentials");
    }
    let authed_user = resp
        .payload
        .get("user")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(user);
    let role = resp
        .payload
        .get("role")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("standard");
    let is_admin = resp.payload.get("is_admin").and_then(Value::as_bool) == Some(true);
    if !is_admin || role != "admin" {
        return Err("admin_required");
    }
    Ok((String::from(authed_user), String::from(role)))
}

/// Executes `eject` over `RBus` (`sys.eject_usb`) to flush and safely unmount `/mnt/usb`.
pub fn cmd_eject(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !args.is_empty() && args != ["/mnt/usb"] {
        return Err(String::from("usage: eject [/mnt/usb]"));
    }
    require_rbus(rbus)?;
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from("eject_usb"),
        resource: String::from("service:sys"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("eject: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("eject: {}", err_detail(&resp, err)));
    }
    let mounted = u8::from(
        resp.payload
            .get("usb_mounted")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    );
    out.extend_from_slice(format!("eject requested path=/mnt/usb mounted={mounted}\n").as_bytes());
    Ok(())
}

/// Executes `keyring <set <app> <key> <val>|get <app> <key>|list [app]|del <app> <key>>` over `RBus`.
pub fn cmd_keyring(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: keyring <set <app> <key> <val>|get <app> <key>|list [app]|del <app> <key>>",
        ));
    };
    let rest = &args[1..];
    match sub {
        "set" => {
            if rest.len() < 3 {
                return Err(String::from(
                    "usage: keyring set <app> <key> <val> [hosts=<csv>] [header=<fmt>]",
                ));
            }
            let app = rest[0].clone();
            let key = rest[1].clone();
            let mut value_parts: Vec<&str> = Vec::new();
            let mut allowed_hosts: Option<String> = None;
            let mut header_format: Option<String> = None;
            for tok in &rest[2..] {
                if let Some(h) = tok.strip_prefix("hosts=") {
                    allowed_hosts = Some(String::from(h));
                } else if let Some(hdr) = tok.strip_prefix("header=") {
                    header_format = Some(String::from(hdr));
                } else {
                    value_parts.push(tok.as_str());
                }
            }
            if value_parts.is_empty() {
                return Err(String::from(
                    "usage: keyring set <app> <key> <val> [hosts=<csv>] [header=<fmt>]",
                ));
            }
            let val = value_parts.join(" ");
            let mut call_args = vec![
                (String::from("app"), Value::Str(app.clone())),
                (String::from("key"), Value::Str(key.clone())),
                (String::from("value"), Value::Str(val)),
            ];
            if let Some(hosts) = allowed_hosts {
                call_args.push((String::from("allowed_hosts"), Value::Str(hosts)));
            }
            if let Some(header) = header_format {
                call_args.push((String::from("header_format"), Value::Str(header)));
            }
            let req = CallRequest {
                service: String::from("keyring"),
                action: String::from("set"),
                resource: String::from("service:keyring"),
                args: call_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("keyring set: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("keyring set: {}", err_detail(&resp, err)));
            }
            let count = resp
                .payload
                .get("count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(format!("keyring set {app}/{key} count={count}\n").as_bytes());
            Ok(())
        }
        "get" => {
            if rest.len() != 2 {
                return Err(String::from("usage: keyring get <app> <key>"));
            }
            let app = rest[0].clone();
            let key = rest[1].clone();
            let req = CallRequest {
                service: String::from("keyring"),
                action: String::from("get"),
                resource: String::from("service:keyring"),
                args: vec![
                    (String::from("app"), Value::Str(app.clone())),
                    (String::from("key"), Value::Str(key.clone())),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("keyring get: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("keyring get: {}", err_detail(&resp, err)));
            }
            let val = resp
                .payload
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("");
            out.extend_from_slice(format!("{app}/{key}={val}\n").as_bytes());
            Ok(())
        }
        "list" => {
            let mut call_args = Vec::new();
            if let Some(app) = rest.first() {
                call_args.push((String::from("app"), Value::Str(app.clone())));
            }
            let req = CallRequest {
                service: String::from("keyring"),
                action: String::from("list"),
                resource: String::from("service:keyring"),
                args: call_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("keyring list: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("keyring list: {}", err_detail(&resp, err)));
            }
            let count = resp
                .payload
                .get("count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(format!("keyring keys={count}\n").as_bytes());
            if let Some(Value::List(items)) = resp.payload.get("keys") {
                for item in items {
                    if let Some(s) = item.as_str() {
                        out.extend_from_slice(format!("  {s}\n").as_bytes());
                    }
                }
            }
            Ok(())
        }
        "del" | "delete" => {
            if rest.len() != 2 {
                return Err(String::from("usage: keyring del <app> <key>"));
            }
            let app = rest[0].clone();
            let key = rest[1].clone();
            let req = CallRequest {
                service: String::from("keyring"),
                action: String::from("delete"),
                resource: String::from("service:keyring"),
                args: vec![
                    (String::from("app"), Value::Str(app.clone())),
                    (String::from("key"), Value::Str(key.clone())),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("keyring del: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("keyring del: {}", err_detail(&resp, err)));
            }
            out.extend_from_slice(format!("keyring deleted {app}/{key}\n").as_bytes());
            Ok(())
        }
        _ => Err(format!(
            "keyring: unknown subcommand '{sub}' (use set|get|list|del)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_sdk::rbus::{
        AuditEntry, GrantId, GrantIssuePayload, GrantRecord, ServiceDesc, SubjectId,
    };

    struct MockM27Bus {
        is_admin: bool,
        admin_pass: &'static str,
        created: Vec<(String, String)>,
        deleted: Vec<String>,
        ejected: bool,
        status_override: Option<Result<CallResponse, RBusError>>,
    }

    impl ShellRBus for MockM27Bus {
        fn available(&self) -> bool {
            true
        }
        fn mcp_pid(&self) -> u64 {
            0
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(Vec::new())
        }
        fn describe(&mut self, _service: &str) -> Result<ServiceDesc, RBusError> {
            Err(RBusError::NotFound)
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            if req.service == "session"
                && req.action == "status"
                && let Some(override_resp) = self.status_override.take()
            {
                return override_resp;
            }
            let mut status = Ok(());
            let payload = match (req.service.as_str(), req.action.as_str()) {
                ("session", "status") => Value::Map(vec![
                    (
                        String::from("user"),
                        Value::Str(String::from(if self.is_admin { "joe" } else { "alice" })),
                    ),
                    (
                        String::from("role"),
                        Value::Str(String::from(if self.is_admin {
                            "admin"
                        } else {
                            "standard"
                        })),
                    ),
                    (String::from("is_admin"), Value::Bool(self.is_admin)),
                    (
                        String::from("home"),
                        Value::Str(String::from("/home/alice")),
                    ),
                ]),
                ("session", "verify_admin") => {
                    let pw = req.arg("password").and_then(Value::as_str).unwrap_or("");
                    if pw == self.admin_pass {
                        Value::Map(vec![
                            (String::from("verified"), Value::Bool(true)),
                            (String::from("admin_user"), Value::Str(String::from("joe"))),
                        ])
                    } else {
                        status = Err(RBusError::Denied);
                        Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("invalid_admin_credentials")),
                        )])
                    }
                }
                ("session", "create_user") => {
                    let u = req
                        .arg("username")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .into();
                    let r = req
                        .arg("role")
                        .and_then(Value::as_str)
                        .unwrap_or("standard")
                        .into();
                    self.created.push((u, r));
                    Value::Map(vec![
                        (String::from("created"), Value::Bool(true)),
                        (String::from("role"), Value::Str(String::from("standard"))),
                        (String::from("home"), Value::Str(String::from("/home/bob"))),
                    ])
                }
                ("session", "delete_user") => {
                    let u = req
                        .arg("username")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .into();
                    self.deleted.push(u);
                    Value::Map(vec![(String::from("remaining"), Value::U64(1))])
                }
                ("sys", "eject_usb") => {
                    self.ejected = true;
                    Value::Map(vec![
                        (String::from("accepted"), Value::Bool(true)),
                        (String::from("usb_mounted"), Value::Bool(true)),
                    ])
                }
                _ => Value::Null,
            };
            Ok(CallResponse {
                status,
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }
        fn grant_issue(&mut self, _payload: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            Ok(GrantId(1))
        }
        fn grant_revoke(&mut self, _grant_id: GrantId) -> Result<(), RBusError> {
            Ok(())
        }
        fn revoke_subject(&mut self, _subject: SubjectId) -> Result<u64, RBusError> {
            Ok(0)
        }
        fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            Ok(Vec::new())
        }
        fn audit_tail(&mut self, _max_entries: usize) -> Result<Vec<AuditEntry>, RBusError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn useradd_userdel_sudo_and_eject_enforce_roles_and_verify_admin() {
        let mut bus = MockM27Bus {
            is_admin: false,
            admin_pass: "RootPass!26",
            created: Vec::new(),
            deleted: Vec::new(),
            ejected: false,
            status_override: None,
        };
        let mut out = Vec::new();

        // Standard user blocked from direct useradd without sudo elevation.
        let denied = cmd_useradd(
            &[String::from("bob"), String::from("BobPass1!")],
            false,
            &mut bus,
            &mut out,
        );
        assert!(denied.is_err());
        assert!(denied.unwrap_err().contains("sudo"));

        // Wrong sudo password rejected.
        assert!(verify_sudo_admin("WrongPass", &mut bus).is_err());

        // Correct sudo password verifies as `joe` and allows elevated useradd/userdel.
        assert_eq!(
            verify_sudo_admin("RootPass!26", &mut bus).as_deref(),
            Ok("joe")
        );
        cmd_useradd(
            &[
                String::from("bob"),
                String::from("BobPass1!"),
                String::from("standard"),
            ],
            true,
            &mut bus,
            &mut out,
        )
        .unwrap();
        assert_eq!(bus.created.len(), 1);
        cmd_userdel(&[String::from("bob")], true, &mut bus, &mut out).unwrap();
        assert_eq!(bus.deleted, vec![String::from("bob")]);

        // Safe USB eject request.
        cmd_eject(&[], &mut bus, &mut out).unwrap();
        assert!(bus.ejected);
        let text = core::str::from_utf8(&out).unwrap();
        assert!(text.contains("eject requested path=/mnt/usb"));
    }

    #[test]
    fn keyring_set_forwards_host_bound_credential_options() {
        struct CaptureKeyringBus {
            last_req: Option<CallRequest>,
        }
        impl ShellRBus for CaptureKeyringBus {
            fn available(&self) -> bool {
                true
            }
            fn mcp_pid(&self) -> u64 {
                0
            }
            fn clock_ticks(&self) -> u64 {
                10
            }
            fn list(&mut self) -> Result<Vec<String>, RBusError> {
                Ok(Vec::new())
            }
            fn describe(&mut self, _: &str) -> Result<ServiceDesc, RBusError> {
                Err(RBusError::NotFound)
            }
            fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
                self.last_req = Some(req.clone());
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("count"), Value::U64(1))]),
                    audit_seq: 1,
                })
            }
            fn grant_issue(&mut self, _: &GrantIssuePayload) -> Result<GrantId, RBusError> {
                Ok(GrantId(1))
            }
            fn grant_revoke(&mut self, _: GrantId) -> Result<(), RBusError> {
                Ok(())
            }
            fn revoke_subject(&mut self, _: SubjectId) -> Result<u64, RBusError> {
                Ok(0)
            }
            fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
                Ok(Vec::new())
            }
            fn audit_tail(&mut self, _: usize) -> Result<Vec<AuditEntry>, RBusError> {
                Ok(Vec::new())
            }
        }

        let mut bus = CaptureKeyringBus { last_req: None };
        let mut out = Vec::new();
        cmd_keyring(
            &[
                String::from("set"),
                String::from("credentials"),
                String::from("openai"),
                String::from("sk-secret-123"),
                String::from("hosts=api.openai.com"),
                String::from("header=Authorization: Bearer <secret>"),
            ],
            &mut bus,
            &mut out,
        )
        .unwrap();
        let req = bus.last_req.unwrap();
        assert_eq!(req.service, "keyring");
        assert_eq!(req.action, "set");
        assert_eq!(
            req.arg("allowed_hosts").and_then(Value::as_str),
            Some("api.openai.com")
        );
        assert_eq!(
            req.arg("header_format").and_then(Value::as_str),
            Some("Authorization: Bearer <secret>")
        );
    }

    #[test]
    fn require_active_admin_fails_closed_on_status_errors_or_missing_is_admin() {
        let mut bus = MockM27Bus {
            is_admin: true,
            admin_pass: "RootPass!26",
            created: Vec::new(),
            deleted: Vec::new(),
            ejected: false,
            status_override: Some(Err(RBusError::Io)),
        };
        assert!(require_active_admin(&mut bus, false, "useradd").is_err());

        bus.status_override = Some(Ok(CallResponse {
            status: Err(RBusError::Denied),
            new_version: None,
            payload: Value::Map(vec![(
                String::from("error"),
                Value::Str(String::from("session_unavailable")),
            )]),
            audit_seq: 1,
        }));
        assert!(require_active_admin(&mut bus, false, "useradd").is_err());

        bus.status_override = Some(Ok(CallResponse {
            status: Ok(()),
            new_version: None,
            payload: Value::Map(vec![(
                String::from("user"),
                Value::Str(String::from("joe")),
            )]),
            audit_seq: 1,
        }));
        assert!(require_active_admin(&mut bus, false, "useradd").is_err());

        assert!(require_active_admin(&mut bus, false, "useradd").is_ok());
    }

    #[test]
    fn serial_login_required_handles_installed_missing_and_io_fail_closed() {
        use crate::fs_cmds::ExecVmoBundle;
        use rustic_sdk::vfs::{
            DiffEntry, DirEntry, FileKind, FsStats, SnapshotInfo, Stat, VfsError,
        };

        struct MarkerVfs {
            available: bool,
            stat_result: Result<(), VfsError>,
        }
        impl ShellVfs for MarkerVfs {
            fn available(&self) -> bool {
                self.available
            }
            fn read_to_vec(&mut self, _: &str) -> Result<Vec<u8>, VfsError> {
                Err(VfsError::NotFound)
            }
            fn write_all(&mut self, _: &str, _: &[u8], _: bool) -> Result<(), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
                assert_eq!(path, "/etc/sys/installed.txt");
                self.stat_result.map(|()| Stat {
                    ino: 1,
                    kind: FileKind::File,
                    size: 12,
                    blocks: 1,
                    mode: 0o644,
                    links: 1,
                    generation: 1,
                    created_tick: 0,
                    modified_tick: 0,
                })
            }
            fn readdir(&mut self, _: &str) -> Result<Vec<DirEntry>, VfsError> {
                Ok(Vec::new())
            }
            fn mkdir(&mut self, _: &str) -> Result<u64, VfsError> {
                Err(VfsError::Unsupported)
            }
            fn unlink(&mut self, _: &str) -> Result<(), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn rmdir(&mut self, _: &str) -> Result<(), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn rename(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn sync_path(&mut self, _: &str) -> Result<(), VfsError> {
                Ok(())
            }
            fn statfs(&mut self, _: &str) -> Result<FsStats, VfsError> {
                Err(VfsError::Unsupported)
            }
            fn snap_create(&mut self, _: &str, _: &str) -> Result<(u64, u64), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn snap_list(&mut self, _: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
                Ok(Vec::new())
            }
            fn snap_rollback(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn snap_delete(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn snap_diff(
                &mut self,
                _: &str,
                _: Option<&str>,
                _: Option<&str>,
            ) -> Result<Vec<DiffEntry>, VfsError> {
                Ok(Vec::new())
            }
            fn prepare_exec_vmos(
                &mut self,
                _: &str,
                _: Option<&[u8]>,
            ) -> Result<ExecVmoBundle, VfsError> {
                Err(VfsError::Unsupported)
            }
        }

        let mut no_vfs = MarkerVfs {
            available: false,
            stat_result: Ok(()),
        };
        assert!(!serial_login_required(&mut no_vfs));

        let mut live_iso = MarkerVfs {
            available: true,
            stat_result: Err(VfsError::NotFound),
        };
        assert!(!serial_login_required(&mut live_iso));

        let mut installed = MarkerVfs {
            available: true,
            stat_result: Ok(()),
        };
        assert!(serial_login_required(&mut installed));

        let mut io_fault = MarkerVfs {
            available: true,
            stat_result: Err(VfsError::Io),
        };
        assert!(serial_login_required(&mut io_fault));

        assert_eq!(serial_login_backoff_ms(0), 0);
        assert_eq!(serial_login_backoff_ms(1), 500);
        assert_eq!(serial_login_backoff_ms(2), 1_000);
        assert_eq!(serial_login_backoff_ms(3), 2_000);
        assert_eq!(serial_login_backoff_ms(4), 4_000);
        assert_eq!(serial_login_backoff_ms(5), 8_000);
        assert_eq!(serial_login_backoff_ms(99), 8_000);
    }

    #[test]
    fn verify_serial_credentials_calls_verify_user_and_handles_outcomes() {
        struct MockVerifyBus {
            available: bool,
            calls: usize,
            shadow_corrupt: bool,
        }
        impl ShellRBus for MockVerifyBus {
            fn available(&self) -> bool {
                self.available
            }
            fn mcp_pid(&self) -> u64 {
                0
            }
            fn clock_ticks(&self) -> u64 {
                10
            }
            fn list(&mut self) -> Result<Vec<String>, RBusError> {
                Ok(Vec::new())
            }
            fn describe(&mut self, _: &str) -> Result<ServiceDesc, RBusError> {
                Err(RBusError::NotFound)
            }
            fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
                self.calls += 1;
                assert_eq!(req.service, "session");
                assert_eq!(req.action, "verify_user");
                if self.shadow_corrupt {
                    return Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("shadow_corrupt")),
                        )]),
                        audit_seq: 1,
                    });
                }
                let user = req.arg("username").and_then(Value::as_str).unwrap_or("");
                let pass = req.arg("password").and_then(Value::as_str).unwrap_or("");
                match (user, pass) {
                    ("joe", "mi-clave-segura!") => Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("verified"), Value::Bool(true)),
                            (String::from("user"), Value::Str(String::from("joe"))),
                            (String::from("role"), Value::Str(String::from("admin"))),
                            (String::from("is_admin"), Value::Bool(true)),
                        ]),
                        audit_seq: 2,
                    }),
                    ("alice", "AlicePass#1") => Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("verified"), Value::Bool(true)),
                            (String::from("user"), Value::Str(String::from("alice"))),
                            (String::from("role"), Value::Str(String::from("standard"))),
                            (String::from("is_admin"), Value::Bool(false)),
                        ]),
                        audit_seq: 3,
                    }),
                    ("spoof_role", "Pass#1") => Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("verified"), Value::Bool(true)),
                            (String::from("user"), Value::Str(String::from("spoof_role"))),
                            (String::from("role"), Value::Str(String::from("admin"))),
                            (String::from("is_admin"), Value::Bool(false)),
                        ]),
                        audit_seq: 3,
                    }),
                    ("spoof_flag", "Pass#1") => Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("verified"), Value::Bool(true)),
                            (String::from("user"), Value::Str(String::from("spoof_flag"))),
                            (String::from("role"), Value::Str(String::from("standard"))),
                            (String::from("is_admin"), Value::Bool(true)),
                        ]),
                        audit_seq: 3,
                    }),
                    _ => Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("invalid_credentials")),
                        )]),
                        audit_seq: 4,
                    }),
                }
            }
            fn grant_issue(&mut self, _: &GrantIssuePayload) -> Result<GrantId, RBusError> {
                Ok(GrantId(1))
            }
            fn grant_revoke(&mut self, _: GrantId) -> Result<(), RBusError> {
                Ok(())
            }
            fn revoke_subject(&mut self, _: SubjectId) -> Result<u64, RBusError> {
                Ok(0)
            }
            fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
                Ok(Vec::new())
            }
            fn audit_tail(&mut self, _: usize) -> Result<Vec<AuditEntry>, RBusError> {
                Ok(Vec::new())
            }
        }

        let mut offline = MockVerifyBus {
            available: false,
            calls: 0,
            shadow_corrupt: false,
        };
        assert_eq!(
            verify_serial_credentials(&mut offline, "joe", "mi-clave-segura!"),
            Err("rbus_unavailable")
        );

        let mut bus = MockVerifyBus {
            available: true,
            calls: 0,
            shadow_corrupt: false,
        };
        assert_eq!(
            verify_serial_credentials(&mut bus, "   ", "mi-clave-segura!"),
            Err("invalid_username")
        );
        assert_eq!(
            verify_serial_credentials(&mut bus, "joe", "   "),
            Err("empty_password_denied")
        );
        assert_eq!(bus.calls, 0);

        assert_eq!(
            verify_serial_credentials(&mut bus, "joe", "bad-serial-pass!"),
            Err("invalid_credentials")
        );
        assert_eq!(
            verify_serial_credentials(&mut bus, " joe ", "mi-clave-segura!"),
            Ok((String::from("joe"), String::from("admin")))
        );
        assert_eq!(
            verify_serial_credentials(&mut bus, "alice", "AlicePass#1"),
            Err("admin_required")
        );
        assert_eq!(
            verify_serial_credentials(&mut bus, "spoof_role", "Pass#1"),
            Err("admin_required")
        );
        assert_eq!(
            verify_serial_credentials(&mut bus, "spoof_flag", "Pass#1"),
            Err("admin_required")
        );

        bus.shadow_corrupt = true;
        assert_eq!(
            verify_serial_credentials(&mut bus, "joe", "mi-clave-segura!"),
            Err("shadow_corrupt")
        );
    }
}
