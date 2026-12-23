// SPDX-License-Identifier: Apache-2.0
//! M22/M23 shell commands: `session <status|lock|unlock|login|logout|users>`, `passwd`, `whoami`, and `keyring`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use crate::rbus_cmds::ShellRBus;

fn require_rbus(rbus: &impl ShellRBus) -> Result<(), String> {
    if rbus.available() {
        Ok(())
    } else {
        Err(String::from("error: rbus service unavailable"))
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
            let req = CallRequest {
                service: String::from("session"),
                action: String::from("status"),
                resource: String::from("service:session"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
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
                    "session user={user} home={home} locked={locked} vault_unlocked={vault} theme={theme} has_password={has_pw}\n"
                )
                .as_bytes(),
            );
            Ok(())
        }
        "lock" => {
            let req = CallRequest {
                service: String::from("session"),
                action: String::from("lock"),
                resource: String::from("service:session"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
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
            let req = CallRequest {
                service: String::from("session"),
                action: String::from("unlock"),
                resource: String::from("service:session"),
                args: vec![(String::from("passphrase"), Value::Str(pass))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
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
            let req = CallRequest {
                service: String::from("session"),
                action: String::from("login"),
                resource: String::from("service:session"),
                args: vec![
                    (String::from("username"), Value::Str(username)),
                    (String::from("password"), Value::Str(password)),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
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
            out.extend_from_slice(
                format!("session login ok user={user} home={home} vault_unlocked={vault}\n")
                    .as_bytes(),
            );
            Ok(())
        }
        "logout" => {
            if !rest.is_empty() {
                return Err(String::from("usage: session logout"));
            }
            let req = CallRequest {
                service: String::from("session"),
                action: String::from("logout"),
                resource: String::from("service:session"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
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
            let req = CallRequest {
                service: String::from("session"),
                action: String::from("users"),
                resource: String::from("service:session"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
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
                            format!("  {u} home={home} has_password={has_pw}\n").as_bytes(),
                        );
                    }
                }
            }
            Ok(())
        }
        _ => Err(format!(
            "session: unknown subcommand '{sub}' (use status|lock|unlock|login|logout|users)"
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
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("set_password"),
        resource: String::from("service:session"),
        args: call_args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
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
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("status"),
        resource: String::from("service:session"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("whoami: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("whoami: {}", err_detail(&resp, err)));
    }
    let user = resp
        .payload
        .get("user")
        .and_then(Value::as_str)
        .unwrap_or("user");
    out.extend_from_slice(format!("{user}\n").as_bytes());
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
                return Err(String::from("usage: keyring set <app> <key> <val>"));
            }
            let app = rest[0].clone();
            let key = rest[1].clone();
            let val = rest[2..].join(" ");
            let req = CallRequest {
                service: String::from("keyring"),
                action: String::from("set"),
                resource: String::from("service:keyring"),
                args: vec![
                    (String::from("app"), Value::Str(app.clone())),
                    (String::from("key"), Value::Str(key.clone())),
                    (String::from("value"), Value::Str(val)),
                ],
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
