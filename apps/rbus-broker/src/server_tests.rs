// SPDX-License-Identifier: Apache-2.0
//! Host unit tests for `server.rs` wire dispatch and client capacity slicing.

use super::*;
use crate::engine::{BOOT_GEN, mock_fs::MockFs};
use alloc::{string::String, vec};
use rustic_rbus::{
    ActionMask, AutonomyMode, CallResponse, ConfirmationPolicy, ResourceScope, ServiceDesc, Value,
    decode_entries, decode_grant_records, decode_service_list,
};

const ADMIN: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 2),
    is_admin: true,
};
const AGENT: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 9),
    is_admin: false,
};

fn test_engine() -> BrokerEngine<MockFs> {
    let mut fs = MockFs::new();
    fs.seed_file("/work/alpha/doc.txt", b"initial alpha content\n");
    fs.seed_file("/work/beta/secret.txt", b"top secret beta\n");
    BrokerEngine::new(fs)
}

#[test]
fn dispatches_wire_requests_over_shared_vmo() {
    let mut engine = test_engine();
    let mut vmo = vec![0u8; 65_536];

    // List services (non-admin discovery allowed).
    let list_reply = dispatch_request(
        &mut engine,
        AGENT,
        RBusRequest {
            request_id: 1,
            payload: RBusRequestPayload::List {
                out_offset: 0,
                out_capacity: vmo.len() as u64,
            },
        },
        100,
        Some(&mut vmo),
    );
    let expected_services = vec![
        "vfs",
        "snap",
        "audit",
        "pkg",
        "net",
        "ui",
        "approval",
        "audio",
        "index",
        #[cfg(feature = "llm-bridge")]
        "llm",
        "workflow",
        "keyring",
        "session",
        "sys",
        "pty",
        "js",
        "mission",
        #[cfg(feature = "ai-local")]
        "ai",
        "ssh",
        "agent",
        "run",
        "apps",
        "context",
    ];
    assert_eq!(list_reply.status, Ok(()));
    assert_eq!(list_reply.value0, expected_services.len() as u64);
    let services =
        decode_service_list(&vmo[..list_reply.bytes_written as usize]).expect("decode list");
    assert_eq!(services, expected_services);

    // Describe "vfs".
    vmo[..3].copy_from_slice(b"vfs");
    let desc_reply = dispatch_request(
        &mut engine,
        AGENT,
        RBusRequest {
            request_id: 2,
            payload: RBusRequestPayload::Describe {
                name_offset: 0,
                name_len: 3,
                out_offset: 256,
                out_capacity: (vmo.len() - 256) as u64,
            },
        },
        100,
        Some(&mut vmo),
    );
    assert_eq!(desc_reply.status, Ok(()));
    let desc = ServiceDesc::decode(&vmo[256..256 + desc_reply.bytes_written as usize]).unwrap();
    assert_eq!(desc.name, "vfs");
    assert_eq!(desc.actions.len(), 14);

    // GrantIssue by admin.
    let grant_bytes = GrantIssuePayload {
        subject: AGENT.subject,
        scope: ResourceScope::workspace("/work/alpha").unwrap(),
        actions: ActionMask::READ | ActionMask::WRITE,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: Some(5000),
        snapshot_name: Some(String::from("wire-snap")),
    }
    .encode()
    .unwrap();
    vmo[..grant_bytes.len()].copy_from_slice(&grant_bytes);
    let grant_reply = dispatch_request(
        &mut engine,
        ADMIN,
        RBusRequest {
            request_id: 3,
            payload: RBusRequestPayload::GrantIssue {
                req_offset: 0,
                req_len: grant_bytes.len() as u64,
                tick: 100,
            },
        },
        100,
        Some(&mut vmo),
    );
    assert_eq!(grant_reply.status, Ok(()));
    assert_eq!(grant_reply.value0, 1);

    // GrantList by admin vs denied for non-admin.
    let denied_list = dispatch_request(
        &mut engine,
        AGENT,
        RBusRequest {
            request_id: 4,
            payload: RBusRequestPayload::GrantList {
                out_offset: 0,
                out_capacity: vmo.len() as u64,
            },
        },
        100,
        Some(&mut vmo),
    );
    assert_eq!(denied_list.status, Err(RBusError::Denied));

    let admin_list = dispatch_request(
        &mut engine,
        ADMIN,
        RBusRequest {
            request_id: 5,
            payload: RBusRequestPayload::GrantList {
                out_offset: 0,
                out_capacity: vmo.len() as u64,
            },
        },
        100,
        Some(&mut vmo),
    );
    assert_eq!(admin_list.status, Ok(()));
    let grants = decode_grant_records(&vmo[..admin_list.bytes_written as usize]).unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].snapshot_name.as_deref(), Some("wire-snap"));

    // Call vfs.read by agent over VMO.
    let call_bytes = CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: String::from("/work/alpha/doc.txt"),
        args: vec![(
            String::from("path"),
            Value::Str(String::from("/work/alpha/doc.txt")),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
    .encode()
    .unwrap();
    vmo[..call_bytes.len()].copy_from_slice(&call_bytes);
    let call_reply = dispatch_request(
        &mut engine,
        AGENT,
        RBusRequest {
            request_id: 6,
            payload: RBusRequestPayload::Call {
                req_offset: 0,
                req_len: call_bytes.len() as u64,
                out_offset: 32_768,
                out_capacity: 32_768,
                tick: 101,
            },
        },
        100,
        Some(&mut vmo),
    );
    assert_eq!(call_reply.status, Ok(()));
    let resp =
        CallResponse::decode(&vmo[32_768..32_768 + call_reply.bytes_written as usize]).unwrap();
    assert_eq!(resp.status, Ok(()));
    assert_eq!(resp.new_version, Some(1));

    // RevokeSubject + AuditTail by admin.
    let revoke_reply = dispatch_request(
        &mut engine,
        ADMIN,
        RBusRequest {
            request_id: 7,
            payload: RBusRequestPayload::RevokeSubject {
                boot_gen: BOOT_GEN,
                pid: AGENT.subject.pid,
                tick: 102,
            },
        },
        100,
        Some(&mut vmo),
    );
    assert_eq!(revoke_reply.status, Ok(()));
    assert_eq!(revoke_reply.value0, 1);

    let audit_reply = dispatch_request(
        &mut engine,
        ADMIN,
        RBusRequest {
            request_id: 8,
            payload: RBusRequestPayload::AuditTail {
                max_entries: 10,
                out_offset: 0,
                out_capacity: vmo.len() as u64,
            },
        },
        100,
        Some(&mut vmo),
    );
    assert_eq!(audit_reply.status, Ok(()));
    let entries = decode_entries(&vmo[..audit_reply.bytes_written as usize]).unwrap();
    assert!(entries.len() >= 3);

    // Unsupported ops and missing VMO return explicit errors.
    let state_reply = dispatch_request(
        &mut engine,
        ADMIN,
        RBusRequest {
            request_id: 9,
            payload: RBusRequestPayload::State {
                req_offset: 0,
                req_len: 0,
                out_offset: 0,
                out_capacity: 0,
                tick: 103,
            },
        },
        100,
        None,
    );
    assert_eq!(state_reply.status, Err(RBusError::Unsupported));

    let no_vmo_list = dispatch_request(
        &mut engine,
        ADMIN,
        RBusRequest {
            request_id: 10,
            payload: RBusRequestPayload::List {
                out_offset: 0,
                out_capacity: 64,
            },
        },
        100,
        None,
    );
    assert_eq!(no_vmo_list.status, Err(RBusError::Invalid));
}

#[test]
fn client_supplied_ticks_do_not_move_broker_time() {
    let mut engine = test_engine();
    let mut vmo = vec![0u8; 65_536];
    let grant = GrantIssuePayload {
        subject: AGENT.subject,
        scope: ResourceScope::workspace("/work/alpha").unwrap(),
        actions: ActionMask::READ,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: Some(5000),
        snapshot_name: None,
    };
    engine.handle_grant_issue(ADMIN, grant, 100).unwrap();
    let read = CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: String::from("/work/alpha/doc.txt"),
        args: vec![(
            String::from("path"),
            Value::Str(String::from("/work/alpha/doc.txt")),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
    .encode()
    .unwrap();
    // (broker clock, tick claimed by the client, expected outcome)
    for (now, claimed, expected) in [
        (6000, 0, Err(RBusError::Expired)),
        (6000, 4000, Err(RBusError::Expired)),
        (4000, u64::MAX, Ok(())),
    ] {
        vmo[..read.len()].copy_from_slice(&read);
        let reply = dispatch_request(
            &mut engine,
            AGENT,
            RBusRequest {
                request_id: 1,
                payload: RBusRequestPayload::Call {
                    req_offset: 0,
                    req_len: read.len() as u64,
                    out_offset: 32_768,
                    out_capacity: 32_768,
                    tick: claimed,
                },
            },
            now,
            Some(&mut vmo),
        );
        assert_eq!(reply.status, Ok(()));
        let resp =
            CallResponse::decode(&vmo[32_768..32_768 + reply.bytes_written as usize]).unwrap();
        assert_eq!(resp.status, expected, "now={now} claimed={claimed}");
        assert_eq!(engine.audit_log().entries().last().unwrap().tick, now);
    }
}

#[test]
fn broker_client_capacity_supports_64_clients_with_wait_set_slicing() {
    assert_eq!(MAX_CLIENTS, 64);
    assert_eq!(rustic_sdk::abi::runtime::MAX_WAIT_HANDLES, 32);
    let mut cursor = 0usize;
    assert_eq!(wait_slice_range(12, 32, &mut cursor), 0..12);
    assert_eq!(cursor, 0);
    assert_eq!(wait_slice_range(64, 32, &mut cursor), 0..32);
    assert_eq!(wait_slice_range(64, 32, &mut cursor), 32..64);
    assert_eq!(wait_slice_range(64, 32, &mut cursor), 0..32);
}
