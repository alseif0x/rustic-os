// SPDX-License-Identifier: Apache-2.0
//! Tier-1 host tests for `RBus` 64-byte control frames, shared-VMO codecs, schema registry,
//! and append-only audit log serialization.

use rustic_rbus::{
    AUDIT_WIRE_VERSION, AUDIT_WIRE_VERSION_V1, ActionDesc, ActionMask, AuditEntry, AuditLog,
    AuditMeta, AuditOutcome, AutonomyMode, CallRequest, CallResponse, ConfirmationPolicy,
    ForwardedCall, GrantId, GrantIssuePayload, GrantRecord, GrantSummary, JsonValue, ParamDesc,
    ParamType, RBUS_FRAME_BYTES, RBUS_WIRE_VERSION, RBusError, RBusOp, RBusReply, RBusRequest,
    RBusRequestPayload, ResourceScope, SchemaRegistry, ServiceDesc, SubjectId, Value,
    WIRE_MAX_VALUE_DEPTH, decode_entries, decode_grant_records, decode_grant_summaries,
    decode_service_list, encode_entries, encode_entries_v1, encode_grant_records,
    encode_grant_summaries, encode_service_list, format_entries_jsonl, parse_json,
};

#[test]
fn error_codes_round_trip_and_display() {
    for code in 1..=14u16 {
        let err = RBusError::from_code(code).expect("valid error code");
        assert_eq!(err.code(), code);
        assert!(!err.as_str().is_empty());
        assert!(!format!("{err}").is_empty());
    }
    assert_eq!(RBusError::from_code(0), None);
    assert_eq!(RBusError::from_code(15), None);
    assert_eq!(RBusError::from_code(u16::MAX), None);
}

#[test]
fn control_frames_round_trip_all_ops_and_reject_malformed() {
    let requests = [
        RBusRequest {
            request_id: 1,
            payload: RBusRequestPayload::AttachVmo {
                vmo_handle: 7,
                vmo_bytes: 65_536,
            },
        },
        RBusRequest {
            request_id: 2,
            payload: RBusRequestPayload::List {
                out_offset: 0,
                out_capacity: 4096,
            },
        },
        RBusRequest {
            request_id: 3,
            payload: RBusRequestPayload::Describe {
                name_offset: 0,
                name_len: 3,
                out_offset: 64,
                out_capacity: 4096,
            },
        },
        RBusRequest {
            request_id: 4,
            payload: RBusRequestPayload::Call {
                req_offset: 0,
                req_len: 128,
                out_offset: 4096,
                out_capacity: 8192,
                tick: 1234,
            },
        },
        RBusRequest {
            request_id: 5,
            payload: RBusRequestPayload::State {
                req_offset: 16,
                req_len: 64,
                out_offset: 2048,
                out_capacity: 2048,
                tick: 1235,
            },
        },
        RBusRequest {
            request_id: 6,
            payload: RBusRequestPayload::Events {
                since_seq: 10,
                max_events: 32,
                out_offset: 0,
                out_capacity: 4096,
            },
        },
        RBusRequest {
            request_id: 7,
            payload: RBusRequestPayload::GrantIssue {
                req_offset: 0,
                req_len: 96,
                tick: 500,
            },
        },
        RBusRequest {
            request_id: 8,
            payload: RBusRequestPayload::GrantRevoke {
                grant_id: 9,
                tick: 501,
            },
        },
        RBusRequest {
            request_id: 9,
            payload: RBusRequestPayload::GrantList {
                out_offset: 0,
                out_capacity: 8192,
            },
        },
        RBusRequest {
            request_id: 10,
            payload: RBusRequestPayload::AuditTail {
                max_entries: 50,
                out_offset: 0,
                out_capacity: 16_384,
            },
        },
        RBusRequest {
            request_id: 11,
            payload: RBusRequestPayload::RevokeSubject {
                boot_gen: 2,
                pid: 42,
                tick: 700,
            },
        },
        RBusRequest {
            request_id: 12,
            payload: RBusRequestPayload::RegisterClient {
                endpoint_token: 0xABCD,
                boot_gen: 2,
                pid: 42,
                is_admin: true,
            },
        },
        RBusRequest {
            request_id: 13,
            payload: RBusRequestPayload::RegisterService {
                desc_offset: 64,
                desc_len: 512,
            },
        },
        RBusRequest {
            request_id: 14,
            payload: RBusRequestPayload::UnregisterService {
                name_offset: 0,
                name_len: 12,
            },
        },
        RBusRequest {
            request_id: 15,
            payload: RBusRequestPayload::PollForward {
                out_offset: 0,
                out_capacity: 65_536,
            },
        },
        RBusRequest {
            request_id: 16,
            payload: RBusRequestPayload::CompleteForward {
                forward_id: 77,
                resp_offset: 0,
                resp_len: 256,
            },
        },
    ];

    for req in requests {
        let frame = req.encode();
        assert_eq!(frame.len(), RBUS_FRAME_BYTES);
        assert_eq!(RBusRequest::decode(&frame), Ok(req));
        assert_eq!(
            RBusOp::from_u16(req.payload.op().code()),
            Some(req.payload.op())
        );
    }

    // Wrong frame lengths rejected.
    assert_eq!(RBusRequest::decode(&[0u8; 63]), Err(RBusError::ParseError));
    assert_eq!(RBusRequest::decode(&[0u8; 65]), Err(RBusError::ParseError));

    // Wrong wire version rejected with BadVersion.
    let mut bad_ver = requests[1].encode_words();
    bad_ver[0] = (bad_ver[0] & !0xFFFF) | u64::from(RBUS_WIRE_VERSION + 1);
    assert_eq!(
        RBusRequest::decode_words(bad_ver),
        Err(RBusError::BadVersion)
    );

    // Unknown opcode rejected.
    let mut bad_op = requests[1].encode_words();
    bad_op[0] = u64::from(RBUS_WIRE_VERSION) | (99u64 << 16);
    assert_eq!(
        RBusRequest::decode_words(bad_op),
        Err(RBusError::ParseError)
    );

    // Non-zero unused flags and non-zero trailing padding rejected.
    let mut bad_flags = requests[1].encode_words();
    bad_flags[0] |= 1u64 << 32;
    assert_eq!(
        RBusRequest::decode_words(bad_flags),
        Err(RBusError::ParseError)
    );

    let mut bad_pad = requests[1].encode_words();
    bad_pad[7] = 1;
    assert_eq!(
        RBusRequest::decode_words(bad_pad),
        Err(RBusError::ParseError)
    );

    // RegisterClient rejects unknown flag bits beyond bit 0.
    let mut bad_reg_flags = requests[11].encode_words();
    bad_reg_flags[0] |= 2u64 << 32;
    assert_eq!(
        RBusRequest::decode_words(bad_reg_flags),
        Err(RBusError::ParseError)
    );

    // AttachVmo rejects zero handle or zero size.
    let zero_vmo = RBusRequest {
        request_id: 99,
        payload: RBusRequestPayload::AttachVmo {
            vmo_handle: 0,
            vmo_bytes: 4096,
        },
    };
    assert_eq!(
        RBusRequest::decode(&zero_vmo.encode()),
        Err(RBusError::Invalid)
    );

    // Reply round-trip for Ok and Err, plus malformed status/padding checks.
    let ok_reply = RBusReply::ok(42, 512, 10, 20, 99);
    assert_eq!(RBusReply::decode(&ok_reply.encode()), Ok(ok_reply));

    let err_reply = RBusReply::err(43, RBusError::Revoked, 100);
    assert_eq!(RBusReply::decode(&err_reply.encode()), Ok(err_reply));

    let mut bad_reply = ok_reply.encode_words();
    bad_reply[0] = u64::from(RBUS_WIRE_VERSION) | (999u64 << 16);
    assert_eq!(
        RBusReply::decode_words(bad_reply),
        Err(RBusError::ParseError)
    );

    let mut bad_reply_pad = ok_reply.encode_words();
    bad_reply_pad[6] = 1;
    assert_eq!(
        RBusReply::decode_words(bad_reply_pad),
        Err(RBusError::ParseError)
    );
}

#[test]
fn value_call_request_response_round_trip_and_bomb_rejection() {
    let complex = Value::Map(vec![
        (String::from("null"), Value::Null),
        (String::from("flag"), Value::Bool(true)),
        (String::from("count"), Value::U64(0xDEAD_BEEF_CAFE_BABE)),
        (
            String::from("text"),
            Value::Str(String::from("hello rustic")),
        ),
        (String::from("raw"), Value::Bytes(vec![0, 1, 2, 255])),
        (
            String::from("nested"),
            Value::List(vec![Value::U64(1), Value::Bool(false)]),
        ),
    ]);
    let encoded_val = complex.encode().expect("encode complex value");
    assert_eq!(Value::decode(&encoded_val), Ok(complex.clone()));

    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: String::from("/work/a/doc.txt"),
        args: vec![
            (
                String::from("path"),
                Value::Str(String::from("/work/a/doc.txt")),
            ),
            (String::from("data"), Value::Bytes(b"updated".to_vec())),
            (String::from("meta"), complex.clone()),
        ],
        expected_version: Some(4),
        idempotency_key: Some(777),
        confirmed: true,
    };
    let req_bytes = req.encode().expect("encode call request");
    assert_eq!(CallRequest::decode(&req_bytes), Ok(req.clone()));

    // Truncated and trailing-garbage CallRequest rejected.
    assert_eq!(
        CallRequest::decode(&req_bytes[..req_bytes.len() - 1]),
        Err(RBusError::ParseError)
    );
    let mut with_trailer = req_bytes.clone();
    with_trailer.push(0);
    assert_eq!(
        CallRequest::decode(&with_trailer),
        Err(RBusError::ParseError)
    );

    let resp_ok = CallResponse {
        status: Ok(()),
        new_version: Some(5),
        payload: complex,
        audit_seq: 12,
    };
    let resp_bytes = resp_ok.encode().expect("encode call response");
    assert_eq!(CallResponse::decode(&resp_bytes), Ok(resp_ok));

    let resp_err = CallResponse {
        status: Err(RBusError::Conflict),
        new_version: None,
        payload: Value::Str(String::from("stale expected_version")),
        audit_seq: 13,
    };
    let resp_err_bytes = resp_err.encode().expect("encode error call response");
    assert_eq!(CallResponse::decode(&resp_err_bytes), Ok(resp_err));

    // Depth boundary: exactly MAX_VALUE_DEPTH (32) succeeds; depth 33 fails with TooLarge.
    let mut depth_32 = Value::Null;
    for _ in 0..WIRE_MAX_VALUE_DEPTH {
        depth_32 = Value::List(vec![depth_32]);
    }
    let encoded_32 = depth_32.encode().expect("depth 32 allowed");
    assert_eq!(Value::decode(&encoded_32), Ok(depth_32.clone()));

    let depth_33 = Value::List(vec![depth_32]);
    assert_eq!(depth_33.encode(), Err(RBusError::TooLarge));

    // Hand-crafted raw binary depth bomb (33 nested Value::List headers).
    let mut depth_bomb = Vec::new();
    for _ in 0..=WIRE_MAX_VALUE_DEPTH {
        depth_bomb.push(5u8); // VALUE_TAG_LIST
        depth_bomb.extend_from_slice(&1u32.to_le_bytes());
    }
    depth_bomb.push(0u8); // VALUE_TAG_NULL
    assert_eq!(Value::decode(&depth_bomb), Err(RBusError::TooLarge));

    // Hand-crafted OOM allocation bombs (huge list count in tiny buffer).
    let mut oom_bomb_huge = vec![5u8]; // VALUE_TAG_LIST
    oom_bomb_huge.extend_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(Value::decode(&oom_bomb_huge), Err(RBusError::TooLarge));

    let mut oom_bomb_trunc = vec![5u8]; // VALUE_TAG_LIST
    oom_bomb_trunc.extend_from_slice(&1000u32.to_le_bytes());
    assert_eq!(Value::decode(&oom_bomb_trunc), Err(RBusError::ParseError));

    // Invalid UTF-8 string payload and invalid bool tag rejected cleanly.
    let mut bad_utf8 = vec![3u8]; // VALUE_TAG_STR
    bad_utf8.extend_from_slice(&2u32.to_le_bytes());
    bad_utf8.extend_from_slice(&[0xFF, 0xFE]);
    assert_eq!(Value::decode(&bad_utf8), Err(RBusError::ParseError));
    assert_eq!(Value::decode(&[1u8, 2u8]), Err(RBusError::ParseError));
}

#[test]
fn grant_and_schema_vmo_codecs_round_trip() {
    let issue = GrantIssuePayload {
        subject: SubjectId::new(4, 19),
        scope: ResourceScope::Workspace(String::from("/work/a")),
        actions: ActionMask::READ | ActionMask::WRITE | ActionMask::SNAPSHOT,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::Required,
        expires_tick: Some(50_000),
        snapshot_name: Some(String::from("snap-init")),
    };
    let issue_bytes = issue.encode().expect("encode grant issue");
    assert_eq!(GrantIssuePayload::decode(&issue_bytes), Ok(issue));

    let records = vec![
        GrantRecord {
            id: GrantId(1),
            subject: SubjectId::new(4, 19),
            scope: ResourceScope::Workspace(String::from("/work/a")),
            actions: ActionMask::READ | ActionMask::WRITE,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            issued_tick: 100,
            expires_tick: Some(500),
            generation: 1,
            revoked: false,
            revoked_tick: None,
            snapshot_name: Some(String::from("snap-1")),
        },
        GrantRecord {
            id: GrantId(2),
            subject: SubjectId::new(4, 20),
            scope: ResourceScope::Service(String::from("audit")),
            actions: ActionMask::AUDIT_READ,
            autonomy: AutonomyMode::Manual,
            confirmation: ConfirmationPolicy::Required,
            issued_tick: 105,
            expires_tick: None,
            generation: 2,
            revoked: true,
            revoked_tick: Some(250),
            snapshot_name: None,
        },
        GrantRecord {
            id: GrantId(3),
            subject: SubjectId::new(4, 1),
            scope: ResourceScope::Process(42),
            actions: ActionMask::EXEC,
            autonomy: AutonomyMode::Manual,
            confirmation: ConfirmationPolicy::None,
            issued_tick: 110,
            expires_tick: None,
            generation: 3,
            revoked: false,
            revoked_tick: None,
            snapshot_name: None,
        },
        GrantRecord {
            id: GrantId(4),
            subject: SubjectId::new(4, 1),
            scope: ResourceScope::Global,
            actions: ActionMask::ALL,
            autonomy: AutonomyMode::Manual,
            confirmation: ConfirmationPolicy::None,
            issued_tick: 111,
            expires_tick: None,
            generation: 4,
            revoked: false,
            revoked_tick: None,
            snapshot_name: None,
        },
    ];

    let encoded_records = encode_grant_records(&records).expect("encode grant records");
    assert_eq!(decode_grant_records(&encoded_records), Ok(records.clone()));

    let summaries: Vec<GrantSummary> = records.iter().map(GrantSummary::from).collect();
    let encoded_summaries = encode_grant_summaries(&summaries).expect("encode summaries");
    assert_eq!(encoded_summaries, encoded_records);
    assert_eq!(
        decode_grant_summaries(&encoded_summaries),
        Ok(summaries.clone())
    );

    let single = summaries[0].encode().expect("encode single summary");
    assert_eq!(GrantSummary::decode(&single), Ok(summaries[0].clone()));

    // SchemaRegistry & service list binary round-trip.
    let mut reg = SchemaRegistry::new();
    let vfs_desc = ServiceDesc {
        name: String::from("vfs"),
        version: String::from("0.1.0"),
        description: String::from("Virtual filesystem service"),
        actions: vec![ActionDesc {
            name: String::from("read"),
            description: String::from("Read file contents"),
            required_action: ActionMask::READ,
            params: vec![
                ParamDesc {
                    name: String::from("path"),
                    kind: ParamType::Str,
                    required: true,
                    description: String::from("Absolute path"),
                },
                ParamDesc {
                    name: String::from("max_bytes"),
                    kind: ParamType::U64,
                    required: false,
                    description: String::from("Byte limit"),
                },
            ],
        }],
    };
    reg.register(vfs_desc.clone());

    let svc_bytes = vfs_desc.encode().expect("encode ServiceDesc");
    assert_eq!(ServiceDesc::decode(&svc_bytes), Ok(vfs_desc));

    let list_bytes = encode_service_list(&reg.list_services()).expect("encode service list");
    assert_eq!(
        decode_service_list(&list_bytes),
        Ok(vec![String::from("vfs")])
    );

    let reg_bytes = reg.encode().expect("encode SchemaRegistry");
    assert_eq!(SchemaRegistry::decode(&reg_bytes), Ok(reg));
}

#[test]
fn audit_log_monotonic_tail_binary_codec_and_jsonl() {
    let mut log = AuditLog::with_capacity(3);
    let subject = SubjectId::new(2, 42);

    let s1 = log.record(
        10,
        subject,
        Some(GrantId(1)),
        "vfs",
        "read",
        "/work/a/readme.txt",
        AuditOutcome::Allowed,
        "ok",
    );
    let s2 = log.record(
        11,
        subject,
        None,
        "vfs",
        "read",
        "/work/b/secret.txt",
        AuditOutcome::Denied,
        "outside workspace \"/work/a\"\nblocked",
    );
    let s3 = log.record(
        12,
        subject,
        Some(GrantId(1)),
        "vfs",
        "write",
        "/work/a/readme.txt",
        AuditOutcome::Conflict,
        "expected_version=1 actual=2",
    );
    let s4 = log.record(
        13,
        subject,
        Some(GrantId(1)),
        "vfs",
        "write",
        "/work/a/readme.txt",
        AuditOutcome::Revoked,
        "grant revoked by owner",
    );

    assert_eq!((s1, s2, s3, s4), (1, 2, 3, 4));
    assert_eq!(log.len(), 3);
    assert_eq!(log.last_seq(), 4);

    // Oldest entry (seq 1) evicted, monotonic sequence preserved (2, 3, 4).
    let tail2 = log.tail(2);
    assert_eq!(tail2.len(), 2);
    assert_eq!(tail2[0].seq, 3);
    assert_eq!(tail2[1].seq, 4);
    assert_eq!(log.tail(0).len(), 0);

    // Binary VMO/file persistence codec round-trip.
    let encoded = encode_entries(log.entries()).expect("encode audit entries");
    let decoded = decode_entries(&encoded).expect("decode audit entries");
    assert_eq!(decoded, log.entries());

    // Bad magic, bad version, and truncated audit buffer rejected.
    let mut bad_magic = encoded.clone();
    bad_magic[0] = b'X';
    assert_eq!(decode_entries(&bad_magic), Err(RBusError::ParseError));

    let mut bad_ver = encoded.clone();
    bad_ver[4] = 9;
    assert_eq!(decode_entries(&bad_ver), Err(RBusError::BadVersion));

    assert_eq!(
        decode_entries(&encoded[..encoded.len() - 3]),
        Err(RBusError::ParseError)
    );

    // JSON-lines output escapes quotes and newlines and parses back as valid RFC 8259 JSON.
    let jsonl = format_entries_jsonl(log.entries());
    let lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(lines.len(), 3);
    let parsed_denied = parse_json(lines[0]).expect("valid JSON line");
    assert_eq!(
        parsed_denied.get("seq").and_then(JsonValue::as_u64),
        Some(2)
    );
    assert_eq!(
        parsed_denied.get("outcome").and_then(JsonValue::as_str),
        Some("denied")
    );
    assert_eq!(
        parsed_denied.get("detail").and_then(JsonValue::as_str),
        Some("outside workspace \"/work/a\"\nblocked")
    );
    assert_eq!(AuditEntry::to_json_line(&log.entries()[2]), lines[2]);
}

#[test]
fn wire_string_limit_supports_128k_streaming_payloads() {
    assert_eq!(rustic_rbus::WIRE_MAX_STRING_BYTES, 131_072);
    assert_eq!(rustic_rbus::MAX_JSON_STRING_BYTES, 131_072);
    let body = "a".repeat(131_072);
    let val = Value::Str(body.clone());
    let encoded = val.encode().expect("128 KiB string must encode");
    assert_eq!(Value::decode(&encoded), Ok(val));

    let too_big = Value::Str("b".repeat(131_073));
    assert_eq!(too_big.encode(), Err(RBusError::TooLarge));
}

#[test]
fn forwarded_call_codec_round_trips_and_rejects_malformed() {
    let fwd = ForwardedCall {
        forward_id: 42,
        correlation_id: 9001,
        caller_subject: SubjectId::new(1, 77),
        caller_is_admin: false,
        tick: 12_345,
        request: CallRequest {
            service: String::from("metrics"),
            action: String::from("query"),
            resource: String::from("service:metrics"),
            args: vec![(String::from("window"), Value::U64(60))],
            expected_version: Some(3),
            idempotency_key: Some(88),
            confirmed: false,
        },
    };
    let encoded = fwd.encode().expect("encode ForwardedCall");
    assert_eq!(ForwardedCall::decode(&encoded), Ok(fwd.clone()));

    let mut bad_magic = encoded.clone();
    bad_magic[0] = b'Z';
    assert_eq!(
        ForwardedCall::decode(&bad_magic),
        Err(RBusError::ParseError)
    );

    let mut bad_ver = encoded.clone();
    bad_ver[4] = 9;
    assert_eq!(ForwardedCall::decode(&bad_ver), Err(RBusError::BadVersion));

    assert_eq!(
        ForwardedCall::decode(&encoded[..encoded.len() - 1]),
        Err(RBusError::ParseError)
    );
    let mut with_trailer = encoded;
    with_trailer.push(0);
    assert_eq!(
        ForwardedCall::decode(&with_trailer),
        Err(RBusError::ParseError)
    );
}

#[test]
fn audit_v2_codec_and_jsonl_preserve_v1_backward_compatibility() {
    assert_eq!(AUDIT_WIRE_VERSION_V1, 1);
    assert_eq!(AUDIT_WIRE_VERSION, 2);

    let mut log = AuditLog::new();
    let subj = SubjectId::new(1, 20);
    let delegator = SubjectId::new(1, 5);

    // Default v1-style record omits all v2 JSON keys and carries default v2 fields.
    let s1 = log.record(
        100,
        subj,
        Some(GrantId(3)),
        "vfs",
        "read",
        "/work/a.txt",
        AuditOutcome::Allowed,
        "ok",
    );
    assert_eq!(s1, 1);
    let e1 = &log.entries()[0];
    assert!(!e1.has_v2_fields());
    let j1 = e1.to_json_line();
    assert!(!j1.contains("correlation_id"));
    assert!(!j1.contains("delegated_origin"));
    assert!(!j1.contains("resource_class"));

    // v2 record carries all additive observability fields.
    let s2 = log.record_with_meta(
        101,
        subj,
        Some(GrantId(4)),
        "metrics",
        "emit",
        "service:metrics",
        AuditOutcome::Allowed,
        "forwarded_ok",
        AuditMeta {
            correlation_id: 777,
            delegated_origin: Some(delegator),
            resource_class: String::from("dynamic_forward"),
            byte_count: 4096,
            space_id: 2,
            dropped_since_last: 5,
        },
    );
    assert_eq!(s2, 2);
    let e2 = &log.entries()[1];
    assert!(e2.has_v2_fields());

    // Wire v2 round-trips all fields losslessly.
    let v2_bytes = encode_entries(log.entries()).expect("encode v2");
    assert_eq!(u16::from_le_bytes([v2_bytes[4], v2_bytes[5]]), 2);
    let decoded_v2 = decode_entries(&v2_bytes).expect("decode v2");
    assert_eq!(decoded_v2, log.entries());

    // Wire v1 decodes cleanly with default v2 fields.
    let v1_bytes = encode_entries_v1(log.entries()).expect("encode v1");
    assert_eq!(u16::from_le_bytes([v1_bytes[4], v1_bytes[5]]), 1);
    let decoded_v1 = decode_entries(&v1_bytes).expect("decode v1");
    assert_eq!(decoded_v1.len(), 2);
    assert_eq!(decoded_v1[0], log.entries()[0]);
    assert_eq!(decoded_v1[1].seq, 2);
    assert_eq!(decoded_v1[1].correlation_id, 0);
    assert_eq!(decoded_v1[1].delegated_origin, None);
    assert!(decoded_v1[1].resource_class.is_empty());
    assert_eq!(decoded_v1[1].byte_count, 0);
    assert_eq!(decoded_v1[1].space_id, 0);
    assert_eq!(decoded_v1[1].dropped_since_last, 0);

    // v2 JSON line parses cleanly as RFC 8259 JSON with all v1 and v2 keys intact.
    let parsed_v2 = parse_json(&e2.to_json_line()).expect("valid v2 JSON");
    assert_eq!(parsed_v2.get("seq").and_then(JsonValue::as_u64), Some(2));
    assert_eq!(
        parsed_v2.get("correlation_id").and_then(JsonValue::as_u64),
        Some(777)
    );
    assert_eq!(
        parsed_v2
            .get("delegated_origin")
            .and_then(|o| o.get("pid"))
            .and_then(JsonValue::as_u64),
        Some(5)
    );
    assert_eq!(
        parsed_v2.get("resource_class").and_then(JsonValue::as_str),
        Some("dynamic_forward")
    );
    assert_eq!(
        parsed_v2.get("byte_count").and_then(JsonValue::as_u64),
        Some(4096)
    );
    assert_eq!(
        parsed_v2.get("space_id").and_then(JsonValue::as_u64),
        Some(2)
    );
    assert_eq!(
        parsed_v2
            .get("dropped_since_last")
            .and_then(JsonValue::as_u64),
        Some(5)
    );
}
