// SPDX-License-Identifier: Apache-2.0
//! M87 bare-metal diagnostic shell commands: `dmesg [lines]` (`sys.dmesg`)
//! and `lspci` (`sys.lspci`) over `RBus`.
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const DMESG_USAGE: &str = "usage: dmesg [lines]";
const LSPCI_USAGE: &str = "usage: lspci";

fn call_sys(
    rbus: &mut impl ShellRBus,
    action: &str,
    args: Vec<(String, Value)>,
    label: &str,
) -> Result<Value, String> {
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from(action),
        resource: String::from("service:sys"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("{label}: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("{label}: {}", call_error_detail(&resp, err)));
    }
    Ok(resp.payload)
}

/// Executes `dmesg [lines]` (also accepting `dmesg -n <lines>`) via `sys.dmesg`.
pub(crate) fn cmd_dmesg(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    let call_args = match args {
        [] => Vec::new(),
        [raw] => {
            let n = raw
                .parse::<u64>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| String::from(DMESG_USAGE))?;
            vec![(String::from("lines"), Value::U64(n))]
        }
        [flag, raw] if flag == "-n" => {
            let n = raw
                .parse::<u64>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| String::from(DMESG_USAGE))?;
            vec![(String::from("lines"), Value::U64(n))]
        }
        _ => return Err(String::from(DMESG_USAGE)),
    };
    let payload = call_sys(rbus, "dmesg", call_args, "dmesg")?;
    let text = payload.get("text").and_then(Value::as_str).unwrap_or("");
    if text.is_empty() {
        out.extend_from_slice(b"(kernel log empty)\n");
    } else {
        out.extend_from_slice(text.as_bytes());
        if !text.ends_with('\n') {
            out.push(b'\n');
        }
    }
    Ok(())
}

/// Executes `lspci` via `sys.lspci`.
pub(crate) fn cmd_lspci(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    if !args.is_empty() {
        return Err(String::from(LSPCI_USAGE));
    }
    let payload = call_sys(rbus, "lspci", Vec::new(), "lspci")?;
    let count = payload.get("count").and_then(Value::as_u64).unwrap_or(0);
    let text = payload.get("text").and_then(Value::as_str).unwrap_or("");
    if text.is_empty() {
        out.extend_from_slice(format!("pci_devices={count} (none)\n").as_bytes());
    } else {
        out.extend_from_slice(text.as_bytes());
        if !text.ends_with('\n') {
            out.push(b'\n');
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_sdk::rbus::{
        AuditEntry, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc,
        SubjectId,
    };

    struct MockDiagBus {
        available: bool,
        dmesg: String,
        pci_text: String,
        pci_count: u64,
        last_lines_arg: Option<u64>,
        force_denied: bool,
    }

    impl MockDiagBus {
        fn new() -> Self {
            Self {
                available: true,
                dmesg: String::from(
                    "[boot] SMP online\n[pcie] ECAM ready\n[fs] RusticFS mounted\n",
                ),
                pci_text: String::from(
                    "00:00.0 8086:29c0 class=06:00:00 [Host Bridge] bar0=none@0x0(0) free\n\
                     00:04.0 8086:100e class=02:00:00 [Ethernet Controller] bar0=mem32@0xfebc0000(128K) claimed\n",
                ),
                pci_count: 2,
                last_lines_arg: None,
                force_denied: false,
            }
        }
    }

    impl ShellRBus for MockDiagBus {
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
            Ok(Vec::new())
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
            assert_eq!(req.service, "sys");
            assert_eq!(req.resource, "service:sys");
            if self.force_denied {
                return Ok(CallResponse {
                    status: Err(RBusError::Denied),
                    new_version: None,
                    payload: Value::Null,
                    audit_seq: 1,
                });
            }
            let payload = match req.action.as_str() {
                "dmesg" => {
                    self.last_lines_arg = req.arg("lines").and_then(Value::as_u64);
                    let text = match self.last_lines_arg {
                        Some(n) if n > 0 => {
                            let all: Vec<&str> = self.dmesg.lines().collect();
                            let start = all.len().saturating_sub(n as usize);
                            let mut joined = all[start..].join("\n");
                            if !joined.is_empty() {
                                joined.push('\n');
                            }
                            joined
                        }
                        _ => self.dmesg.clone(),
                    };
                    let bytes = text.len() as u64;
                    let lines = text.lines().count() as u64;
                    Value::Map(vec![
                        (String::from("text"), Value::Str(text)),
                        (String::from("bytes"), Value::U64(bytes)),
                        (String::from("lines"), Value::U64(lines)),
                    ])
                }
                "lspci" => Value::Map(vec![
                    (String::from("count"), Value::U64(self.pci_count)),
                    (String::from("text"), Value::Str(self.pci_text.clone())),
                ]),
                _ => return Err(RBusError::NotFound),
            };
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }
    }

    #[test]
    fn dmesg_prints_full_tail_empty_and_rejects_bad_args() {
        let mut bus = MockDiagBus::new();
        let mut out = Vec::new();
        cmd_dmesg(&[], &mut bus, &mut out).unwrap();
        assert_eq!(bus.last_lines_arg, None);
        assert_eq!(
            String::from_utf8_lossy(&out),
            "[boot] SMP online\n[pcie] ECAM ready\n[fs] RusticFS mounted\n"
        );

        out.clear();
        cmd_dmesg(&[String::from("2")], &mut bus, &mut out).unwrap();
        assert_eq!(bus.last_lines_arg, Some(2));
        assert_eq!(
            String::from_utf8_lossy(&out),
            "[pcie] ECAM ready\n[fs] RusticFS mounted\n"
        );

        out.clear();
        cmd_dmesg(&[String::from("-n"), String::from("1")], &mut bus, &mut out).unwrap();
        assert_eq!(bus.last_lines_arg, Some(1));
        assert_eq!(String::from_utf8_lossy(&out), "[fs] RusticFS mounted\n");

        assert_eq!(
            cmd_dmesg(&[String::from("0")], &mut bus, &mut out),
            Err(String::from(DMESG_USAGE))
        );
        assert_eq!(
            cmd_dmesg(&[String::from("abc")], &mut bus, &mut out),
            Err(String::from(DMESG_USAGE))
        );

        bus.dmesg.clear();
        out.clear();
        cmd_dmesg(&[], &mut bus, &mut out).unwrap();
        assert_eq!(String::from_utf8_lossy(&out), "(kernel log empty)\n");

        bus.force_denied = true;
        assert!(cmd_dmesg(&[], &mut bus, &mut out).is_err());

        bus.available = false;
        assert_eq!(
            cmd_dmesg(&[], &mut bus, &mut out),
            Err(String::from("error: rbus service unavailable"))
        );
    }

    #[test]
    fn lspci_prints_inventory_handles_empty_and_rejects_args() {
        let mut bus = MockDiagBus::new();
        let mut out = Vec::new();
        cmd_lspci(&[], &mut bus, &mut out).unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("00:00.0 8086:29c0"));
        assert!(s.contains("8086:100e"));

        assert_eq!(
            cmd_lspci(&[String::from("-v")], &mut bus, &mut out),
            Err(String::from(LSPCI_USAGE))
        );

        bus.pci_text.clear();
        bus.pci_count = 0;
        out.clear();
        cmd_lspci(&[], &mut bus, &mut out).unwrap();
        assert_eq!(String::from_utf8_lossy(&out), "pci_devices=0 (none)\n");

        bus.available = false;
        assert_eq!(
            cmd_lspci(&[], &mut bus, &mut out),
            Err(String::from("error: rbus service unavailable"))
        );
    }
}
