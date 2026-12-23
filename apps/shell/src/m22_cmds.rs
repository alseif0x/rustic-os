// SPDX-License-Identifier: Apache-2.0
//! M22 shell commands: `session <status|lock|unlock>` and `keyring <set|get|list|del>`.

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

/// Executes `session <status|lock|unlock <passphrase>>` over `RBus`.
pub fn cmd_session(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: session <status|lock|unlock <passphrase>>",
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
            out.extend_from_slice(
                format!("session locked={locked} vault_unlocked={vault} theme={theme}\n")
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
        _ => Err(format!(
            "session: unknown subcommand '{sub}' (use status|lock|unlock)"
        )),
    }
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
