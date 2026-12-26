// SPDX-License-Identifier: Apache-2.0
//! M88 shell command: `sshd <status|start [port]|stop|add-key <key>|keys|rm-key <index>>`
//! over `RBus` (`service:ssh`).
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const USAGE: &str =
    "usage: sshd <status|start [port]|stop|add-key <ssh-ed25519 ...>|keys|rm-key <index>>";

fn call_ssh(
    rbus: &mut impl ShellRBus,
    action: &str,
    label: &str,
    args: Vec<(String, Value)>,
) -> Result<Value, String> {
    let resp = rbus
        .call(&CallRequest {
            service: String::from("ssh"),
            action: String::from(action),
            resource: String::from("service:ssh"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        })
        .map_err(|e| format!("sshd {label}: {e}"))?;
    match resp.status {
        Ok(()) => Ok(resp.payload),
        Err(err) => Err(format!("sshd {label}: {}", call_error_detail(&resp, err))),
    }
}

/// Executes `sshd <status|start [port]|stop|add-key <key>|keys|rm-key <index>>` over `service:ssh`.
pub(crate) fn cmd_sshd(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }

    let sub = args.first().map(String::as_str).unwrap_or("status");
    let text = match sub {
        "status" if args.len() <= 1 => {
            let p = call_ssh(rbus, "status", "status", Vec::new())?;
            let enabled = u8::from(p.get("enabled").and_then(Value::as_bool).unwrap_or(false));
            let running = u8::from(p.get("running").and_then(Value::as_bool).unwrap_or(false));
            let port = p.get("port").and_then(Value::as_u64).unwrap_or(22);
            let pid = p.get("pid").and_then(Value::as_u64).unwrap_or(0);
            let keys = p
                .get("authorized_keys_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let sessions = p
                .get("active_sessions")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let logins = p.get("total_logins").and_then(Value::as_u64).unwrap_or(0);
            let failed = p.get("failed_auths").and_then(Value::as_u64).unwrap_or(0);
            let fp = p
                .get("host_fingerprint")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("none");
            format!(
                "ssh enabled={enabled} running={running} port={port} pid={pid} keys={keys} sessions={sessions} logins={logins} failed={failed} fp={fp}\n"
            )
        }
        "start" if args.len() <= 2 => {
            let (call_args, requested_port) = if let Some(raw_port) = args.get(1) {
                let port = raw_port
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or_else(|| format!("sshd start: invalid port '{raw_port}'"))?;
                (
                    vec![(String::from("port"), Value::U64(u64::from(port)))],
                    u64::from(port),
                )
            } else {
                (Vec::new(), 22)
            };
            let p = call_ssh(rbus, "enable", "start", call_args)?;
            let port = p
                .get("port")
                .and_then(Value::as_u64)
                .unwrap_or(requested_port);
            format!("ssh enabled port={port}\n")
        }
        "stop" if args.len() == 1 => {
            let _ = call_ssh(rbus, "disable", "stop", Vec::new())?;
            String::from("ssh disabled\n")
        }
        "add-key" if args.len() >= 2 => {
            let key = args[1..].join(" ");
            if key.trim().is_empty() {
                return Err(String::from(USAGE));
            }
            let p = call_ssh(
                rbus,
                "add_key",
                "add-key",
                vec![(String::from("key"), Value::Str(key))],
            )?;
            let count = p.get("count").and_then(Value::as_u64).unwrap_or(0);
            format!("ssh key added count={count}\n")
        }
        "keys" if args.len() == 1 => {
            let p = call_ssh(rbus, "list_keys", "keys", Vec::new())?;
            let items = match p.get("keys") {
                Some(Value::List(list)) => list.as_slice(),
                _ => &[],
            };
            let mut buf = String::new();
            for (idx, item) in items.iter().enumerate() {
                if let Some(key) = item.as_str() {
                    buf.push_str(&format!("{idx}: {key}\n"));
                }
            }
            if buf.is_empty() {
                String::from("no authorized keys\n")
            } else {
                buf
            }
        }
        "rm-key" if args.len() == 2 => {
            let idx = args[1]
                .parse::<u64>()
                .map_err(|_| format!("sshd rm-key: invalid index '{}'", args[1]))?;
            let p = call_ssh(
                rbus,
                "remove_key",
                "rm-key",
                vec![(String::from("index"), Value::U64(idx))],
            )?;
            let count = p.get("count").and_then(Value::as_u64).unwrap_or(0);
            format!("ssh key removed count={count}\n")
        }
        _ => return Err(String::from(USAGE)),
    };

    out.extend_from_slice(text.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_sdk::rbus::{
        AuditEntry, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc,
        SubjectId,
    };

    struct MockSshBus {
        available: bool,
        enabled: bool,
        running: bool,
        port: u64,
        pid: u64,
        fp: String,
        sessions: u64,
        logins: u64,
        failed: u64,
        keys: Vec<String>,
    }

    impl MockSshBus {
        fn new() -> Self {
            Self {
                available: true,
                enabled: false,
                running: false,
                port: 22,
                pid: 0,
                fp: String::new(),
                sessions: 0,
                logins: 0,
                failed: 0,
                keys: Vec::new(),
            }
        }
    }

    impl ShellRBus for MockSshBus {
        fn available(&self) -> bool {
            self.available
        }
        fn mcp_pid(&self) -> u64 {
            1
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(vec![String::from("ssh")])
        }
        fn describe(&mut self, _: &str) -> Result<ServiceDesc, RBusError> {
            Err(RBusError::NotFound)
        }
        fn grant_issue(&mut self, _: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            Err(RBusError::Unsupported)
        }
        fn grant_revoke(&mut self, _: GrantId) -> Result<(), RBusError> {
            Err(RBusError::Unsupported)
        }
        fn revoke_subject(&mut self, _: SubjectId) -> Result<u64, RBusError> {
            Err(RBusError::Unsupported)
        }
        fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            Ok(Vec::new())
        }
        fn audit_tail(&mut self, _: usize) -> Result<Vec<AuditEntry>, RBusError> {
            Ok(Vec::new())
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            assert_eq!(req.service, "ssh");
            assert_eq!(req.resource, "service:ssh");
            let (status, payload) = match req.action.as_str() {
                "status" => (
                    Ok(()),
                    Value::Map(vec![
                        (String::from("enabled"), Value::Bool(self.enabled)),
                        (String::from("running"), Value::Bool(self.running)),
                        (String::from("port"), Value::U64(self.port)),
                        (String::from("pid"), Value::U64(self.pid)),
                        (
                            String::from("host_fingerprint"),
                            Value::Str(self.fp.clone()),
                        ),
                        (
                            String::from("authorized_keys_count"),
                            Value::U64(self.keys.len() as u64),
                        ),
                        (String::from("active_sessions"), Value::U64(self.sessions)),
                        (String::from("total_logins"), Value::U64(self.logins)),
                        (String::from("failed_auths"), Value::U64(self.failed)),
                    ]),
                ),
                "enable" => {
                    self.enabled = true;
                    self.running = true;
                    self.port = req.arg("port").and_then(Value::as_u64).unwrap_or(22);
                    self.pid = 42;
                    self.fp = String::from("SHA256:rusticHostKeyFp");
                    (
                        Ok(()),
                        Value::Map(vec![
                            (String::from("enabled"), Value::Bool(true)),
                            (String::from("port"), Value::U64(self.port)),
                            (
                                String::from("action"),
                                Value::Str(format!("start:{}", self.port)),
                            ),
                        ]),
                    )
                }
                "disable" => {
                    self.enabled = false;
                    self.running = false;
                    self.pid = 0;
                    (
                        Ok(()),
                        Value::Map(vec![
                            (String::from("enabled"), Value::Bool(false)),
                            (String::from("port"), Value::U64(self.port)),
                            (String::from("action"), Value::Str(String::from("stop"))),
                        ]),
                    )
                }
                "add_key" => {
                    let key = req.arg("key").and_then(Value::as_str).unwrap_or("");
                    if !key.starts_with("ssh-ed25519 ") {
                        (
                            Err(RBusError::Invalid),
                            Value::Map(vec![(
                                String::from("error"),
                                Value::Str(String::from("invalid_ssh_ed25519_key")),
                            )]),
                        )
                    } else {
                        self.keys.push(String::from(key));
                        (
                            Ok(()),
                            Value::Map(vec![
                                (String::from("count"), Value::U64(self.keys.len() as u64)),
                                (String::from("added"), Value::Bool(true)),
                            ]),
                        )
                    }
                }
                "list_keys" => (
                    Ok(()),
                    Value::Map(vec![
                        (String::from("count"), Value::U64(self.keys.len() as u64)),
                        (
                            String::from("keys"),
                            Value::List(self.keys.iter().cloned().map(Value::Str).collect()),
                        ),
                    ]),
                ),
                "remove_key" => {
                    let idx = req.arg("index").and_then(Value::as_u64).unwrap_or(u64::MAX) as usize;
                    if idx >= self.keys.len() {
                        (
                            Err(RBusError::NotFound),
                            Value::Map(vec![(
                                String::from("error"),
                                Value::Str(String::from("key_index_out_of_range")),
                            )]),
                        )
                    } else {
                        self.keys.remove(idx);
                        (
                            Ok(()),
                            Value::Map(vec![
                                (String::from("count"), Value::U64(self.keys.len() as u64)),
                                (String::from("removed"), Value::Bool(true)),
                                (String::from("index"), Value::U64(idx as u64)),
                            ]),
                        )
                    }
                }
                _ => (Err(RBusError::NotFound), Value::Null),
            };
            Ok(CallResponse {
                status,
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }
    }

    fn run_sshd(bus: &mut MockSshBus, raw: &str) -> Result<String, String> {
        let args: Vec<String> = raw.split_whitespace().map(String::from).collect();
        let mut out = Vec::new();
        cmd_sshd(&args, bus, &mut out).map(|()| String::from_utf8(out).unwrap())
    }

    #[test]
    fn sshd_status_start_stop_and_key_lifecycle() {
        let mut bus = MockSshBus::new();

        // Default status (bare `sshd` and explicit `sshd status`) when disabled.
        let initial =
            "ssh enabled=0 running=0 port=22 pid=0 keys=0 sessions=0 logins=0 failed=0 fp=none\n";
        assert_eq!(run_sshd(&mut bus, "").as_deref(), Ok(initial));
        assert_eq!(run_sshd(&mut bus, "status").as_deref(), Ok(initial));
        assert_eq!(
            run_sshd(&mut bus, "keys").as_deref(),
            Ok("no authorized keys\n")
        );

        // Start on custom port 2222 and add keys.
        assert_eq!(
            run_sshd(&mut bus, "start 2222").as_deref(),
            Ok("ssh enabled port=2222\n")
        );
        let key1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyOne00000000000000000001 joe@host";
        let key2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyTwo00000000000000000002 ci@host";
        assert_eq!(
            run_sshd(&mut bus, &format!("add-key {key1}")).as_deref(),
            Ok("ssh key added count=1\n")
        );
        assert_eq!(
            run_sshd(&mut bus, &format!("add-key {key2}")).as_deref(),
            Ok("ssh key added count=2\n")
        );
        assert_eq!(
            run_sshd(&mut bus, "keys").as_deref(),
            Ok(format!("0: {key1}\n1: {key2}\n").as_str())
        );

        bus.sessions = 1;
        bus.logins = 3;
        bus.failed = 2;
        assert_eq!(
            run_sshd(&mut bus, "status").as_deref(),
            Ok(
                "ssh enabled=1 running=1 port=2222 pid=42 keys=2 sessions=1 logins=3 failed=2 fp=SHA256:rusticHostKeyFp\n"
            )
        );

        // Remove first key and verify updated list.
        assert_eq!(
            run_sshd(&mut bus, "rm-key 0").as_deref(),
            Ok("ssh key removed count=1\n")
        );
        assert_eq!(
            run_sshd(&mut bus, "keys").as_deref(),
            Ok(format!("0: {key2}\n").as_str())
        );

        // Start without port defaults to 22; stop disables.
        assert_eq!(
            run_sshd(&mut bus, "start").as_deref(),
            Ok("ssh enabled port=22\n")
        );
        assert_eq!(run_sshd(&mut bus, "stop").as_deref(), Ok("ssh disabled\n"));
        assert!(!bus.enabled);
        assert!(!bus.running);
    }

    #[test]
    fn sshd_rejects_invalid_usage_and_surfaces_broker_errors() {
        let mut bus = MockSshBus::new();

        assert_eq!(run_sshd(&mut bus, "unknown").unwrap_err(), USAGE);
        assert_eq!(run_sshd(&mut bus, "status extra").unwrap_err(), USAGE);
        assert_eq!(run_sshd(&mut bus, "stop extra").unwrap_err(), USAGE);
        assert_eq!(run_sshd(&mut bus, "keys extra").unwrap_err(), USAGE);
        assert_eq!(run_sshd(&mut bus, "start 22 extra").unwrap_err(), USAGE);
        assert_eq!(run_sshd(&mut bus, "add-key").unwrap_err(), USAGE);
        assert_eq!(run_sshd(&mut bus, "rm-key").unwrap_err(), USAGE);
        assert_eq!(run_sshd(&mut bus, "rm-key 0 extra").unwrap_err(), USAGE);

        assert_eq!(
            run_sshd(&mut bus, "start 0").unwrap_err(),
            "sshd start: invalid port '0'"
        );
        assert_eq!(
            run_sshd(&mut bus, "start nope").unwrap_err(),
            "sshd start: invalid port 'nope'"
        );
        assert_eq!(
            run_sshd(&mut bus, "rm-key nope").unwrap_err(),
            "sshd rm-key: invalid index 'nope'"
        );
        assert_eq!(
            run_sshd(&mut bus, "rm-key 9").unwrap_err(),
            "sshd rm-key: key_index_out_of_range"
        );
        assert_eq!(
            run_sshd(&mut bus, "add-key ssh-rsa AAAAB3").unwrap_err(),
            "sshd add-key: invalid_ssh_ed25519_key"
        );

        bus.available = false;
        assert_eq!(
            run_sshd(&mut bus, "status").unwrap_err(),
            "error: rbus service unavailable"
        );
    }
}
