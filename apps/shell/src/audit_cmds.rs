// SPDX-License-Identifier: Apache-2.0
//! Shell command for cryptographically verifying the broker's SHA-256 hash-chained
//! audit trail (`audit verify` -> `audit.verify`).

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

/// Executes `audit verify` via `audit.verify` on `RBus`.
pub fn cmd_audit_verify(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    if !args.is_empty() {
        return Err(String::from("usage: audit verify"));
    }
    let req = CallRequest {
        service: String::from("audit"),
        action: String::from("verify"),
        resource: String::from("audit"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("audit verify: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("audit verify: {}", call_error_detail(&resp, err)));
    }
    let ok = resp
        .payload
        .get("ok")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let entries = resp
        .payload
        .get("entries_checked")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let tip_seq = resp
        .payload
        .get("tip_seq")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let tip_hash = resp
        .payload
        .get("tip_hash")
        .and_then(Value::as_str)
        .unwrap_or("");
    let rollbacks = resp
        .payload
        .get("rollback_events")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if ok {
        let line = format!(
            "audit verify: OK entries={entries} tip_seq={tip_seq} tip_hash={tip_hash} rollbacks={rollbacks}\n"
        );
        out.extend_from_slice(line.as_bytes());
        Ok(())
    } else {
        let tampered_seq = resp
            .payload
            .get("tampered_seq")
            .and_then(Value::as_u64)
            .map_or(String::from("?"), |n| format!("{n}"));
        let err = resp
            .payload
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("tampered");
        let line = format!(
            "audit verify: FAIL tampered_seq={tampered_seq} error={err} entries={entries} tip_seq={tip_seq} tip_hash={tip_hash} rollbacks={rollbacks}\n"
        );
        out.extend_from_slice(line.as_bytes());
        Err(format!(
            "audit verify: FAIL tampered_seq={tampered_seq} error={err}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use rustic_sdk::rbus::{
        AuditEntry, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc,
        SubjectId,
    };

    struct MockAuditRBus {
        payload: Value,
    }

    impl ShellRBus for MockAuditRBus {
        fn available(&self) -> bool {
            true
        }
        fn mcp_pid(&self) -> u64 {
            0
        }
        fn clock_ticks(&self) -> u64 {
            1
        }
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(Vec::new())
        }
        fn describe(&mut self, _: &str) -> Result<ServiceDesc, RBusError> {
            Err(RBusError::NotFound)
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            assert_eq!(req.service, "audit");
            assert_eq!(req.action, "verify");
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: self.payload.clone(),
                audit_seq: 1,
            })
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
    }

    #[test]
    fn audit_verify_formats_ok_with_rollbacks_and_rejects_tampered_chain() {
        let mut rbus = MockAuditRBus {
            payload: Value::Map(vec![
                (String::from("ok"), Value::Bool(true)),
                (String::from("entries_checked"), Value::U64(12)),
                (String::from("tip_seq"), Value::U64(14)),
                (
                    String::from("tip_hash"),
                    Value::Str(String::from("abcd1234")),
                ),
                (String::from("rollback_events"), Value::U64(1)),
                (String::from("tampered_seq"), Value::Null),
                (String::from("error"), Value::Null),
            ]),
        };
        let mut out = Vec::new();
        cmd_audit_verify(&[], &mut rbus, &mut out).expect("intact verify");
        let text = core::str::from_utf8(&out).unwrap();
        assert!(text.contains("audit verify: OK"));
        assert!(text.contains("entries=12"));
        assert!(text.contains("tip_seq=14"));
        assert!(text.contains("tip_hash=abcd1234"));
        assert!(text.contains("rollbacks=1"));

        let mut bad_rbus = MockAuditRBus {
            payload: Value::Map(vec![
                (String::from("ok"), Value::Bool(false)),
                (String::from("entries_checked"), Value::U64(4)),
                (String::from("tip_seq"), Value::U64(4)),
                (
                    String::from("tip_hash"),
                    Value::Str(String::from("deadbeef")),
                ),
                (String::from("rollback_events"), Value::U64(0)),
                (String::from("tampered_seq"), Value::U64(5)),
                (
                    String::from("error"),
                    Value::Str(String::from("entry_hash_mismatch")),
                ),
            ]),
        };
        let mut bad_out = Vec::new();
        let err = cmd_audit_verify(&[], &mut bad_rbus, &mut bad_out).unwrap_err();
        assert!(err.contains("tampered_seq=5"));
        assert!(err.contains("entry_hash_mismatch"));
        let bad_text = core::str::from_utf8(&bad_out).unwrap();
        assert!(bad_text.contains("audit verify: FAIL"));
    }
}
