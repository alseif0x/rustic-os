// SPDX-License-Identifier: Apache-2.0
//! M77 shell command: `tpm [status|seal-check]` over `RBus` (`sys.tpm_info` / `sys.tpm_seal_check`).

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const USAGE: &str = "usage: tpm [status|seal-check]";

fn call_sys(rbus: &mut impl ShellRBus, action: &str, label: &str) -> Result<Value, String> {
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from(action),
        resource: String::from("service:sys"),
        args: Vec::new(),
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

fn flag(p: &Value, key: &str) -> u8 {
    u8::from(p.get(key).and_then(Value::as_bool).unwrap_or(false))
}

fn str_or<'a>(p: &'a Value, key: &str, fallback: &'a str) -> &'a str {
    p.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
}

/// Executes `tpm [status|seal-check]` via `sys.tpm_info` and `sys.tpm_seal_check`.
pub(crate) fn cmd_tpm(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    let sub = match args {
        [] => "status",
        [only] => only.as_str(),
        _ => return Err(String::from(USAGE)),
    };
    let line = match sub {
        "status" => {
            let p = call_sys(rbus, "tpm_info", "tpm status")?;
            let u = |k| p.get(k).and_then(Value::as_u64).unwrap_or(0);
            format!(
                "tpm present={} acpi={} iface={} startup={} pcr0_hw={} vendor=0x{:04x} device=0x{:04x} pcr0={}\n",
                flag(&p, "hw_present"),
                flag(&p, "acpi_present"),
                str_or(&p, "interface", "none"),
                flag(&p, "startup_ok"),
                flag(&p, "pcr0_hw"),
                u("vendor_id"),
                u("device_id"),
                str_or(&p, "pcr0_hex", ""),
            )
        }
        "seal-check" => {
            let p = call_sys(rbus, "tpm_seal_check", "tpm seal-check")?;
            format!(
                "tpm seal_check ok={} tamper_rejected={} sealed_bytes={} pcr0_hw={} pcr0={}\n",
                flag(&p, "unseal_ok"),
                flag(&p, "tamper_rejected"),
                p.get("sealed_bytes").and_then(Value::as_u64).unwrap_or(0),
                flag(&p, "pcr0_hw"),
                str_or(&p, "pcr0_hex", ""),
            )
        }
        _ => return Err(String::from(USAGE)),
    };
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use rustic_sdk::rbus::{
        AuditEntry, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc,
        SubjectId,
    };

    struct MockTpmBus;

    fn kv(k: &str, v: Value) -> (String, Value) {
        (String::from(k), v)
    }

    impl ShellRBus for MockTpmBus {
        fn available(&self) -> bool {
            true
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
            let pcr = Value::Str("ab".repeat(32));
            let payload = match req.action.as_str() {
                "tpm_info" => Value::Map(vec![
                    kv("hw_present", Value::Bool(true)),
                    kv("acpi_present", Value::Bool(true)),
                    kv("interface", Value::Str(String::from("crb"))),
                    kv("startup_ok", Value::Bool(true)),
                    kv("pcr0_hw", Value::Bool(true)),
                    kv("vendor_id", Value::U64(0x1014)),
                    kv("device_id", Value::U64(0x0001)),
                    kv("pcr0_hex", pcr),
                ]),
                "tpm_seal_check" => Value::Map(vec![
                    kv("unseal_ok", Value::Bool(true)),
                    kv("tamper_rejected", Value::Bool(true)),
                    kv("sealed_bytes", Value::U64(48)),
                    kv("pcr0_hw", Value::Bool(true)),
                    kv("pcr0_hex", pcr),
                ]),
                _ => Value::Null,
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
    fn tpm_status_seal_check_and_usage() {
        let mut bus = MockTpmBus;
        let mut out = Vec::new();
        cmd_tpm(&[], &mut bus, &mut out).unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("tpm present=1 acpi=1 iface=crb startup=1 pcr0_hw=1 vendor=0x1014"));
        out.clear();
        cmd_tpm(&[String::from("seal-check")], &mut bus, &mut out).unwrap();
        let s2 = String::from_utf8_lossy(&out);
        assert!(s2.contains("tpm seal_check ok=1 tamper_rejected=1 sealed_bytes=48 pcr0_hw=1"));
        assert_eq!(
            cmd_tpm(&[String::from("bad")], &mut bus, &mut out),
            Err(String::from(USAGE))
        );
    }
}
