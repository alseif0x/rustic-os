// SPDX-License-Identifier: Apache-2.0
//! Host unit tests for `rustic-agent-tools` 20-tool catalog, grant filtering,
//! deterministic execution/translation (`fs_edit`, `fs_search`, `permission_request`),
//! and MCP / OpenAI / Anthropic schema exporters.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionMask, AutonomyMode, CallRequest, CallResponse, ConfirmationPolicy, GrantId, GrantRecord,
    JsonValue, McpId, RBusError, ResourceScope, SubjectId, Value, parse_json,
};

use crate::{
    CANONICAL_TOOL_COUNT, CANONICAL_TOOLS, ToolExecError, ToolExecutor, ToolGroup,
    decode_self_grants_payload, encode_mcp_tools_list, execute_tool, filter_tools_for_grants,
    find_tool, is_wait_resolved, is_wait_tool, query_self_grants, requested_wait_seconds,
    tools_to_anthropic_json, tools_to_mcp_json, tools_to_openai_json,
};

const SUBJ: SubjectId = SubjectId::new(1, 7);

fn make_grant(
    id: u64,
    scope: ResourceScope,
    actions: ActionMask,
    expires_tick: Option<u64>,
    revoked: bool,
) -> GrantRecord {
    GrantRecord {
        id: GrantId(id),
        subject: SUBJ,
        scope,
        actions,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        issued_tick: 10,
        expires_tick,
        generation: id,
        revoked,
        revoked_tick: revoked.then_some(50),
        snapshot_name: None,
    }
}

#[test]
fn canonical_catalog_contains_exact_20_tools_grouped_cleanly() {
    assert_eq!(CANONICAL_TOOLS.len(), CANONICAL_TOOL_COUNT);
    assert_eq!(CANONICAL_TOOLS.len(), 20);

    let names: Vec<&str> = CANONICAL_TOOLS.iter().map(|t| t.name).collect();
    assert_eq!(
        names,
        vec![
            // Session (1)
            "session_info",
            // Mission (7)
            "mission_open",
            "mission_status",
            "mission_diff",
            "mission_submit",
            "mission_wait",
            "mission_refresh",
            "mission_abandon",
            // Files (7)
            "fs_list",
            "fs_read",
            "fs_search",
            "fs_write",
            "fs_edit",
            "fs_move",
            "fs_delete",
            // Runs (3)
            "run_start",
            "run_wait",
            "run_cancel",
            // Permissions (2)
            "permission_request",
            "permission_wait",
        ]
    );

    let count_group = |g: ToolGroup| CANONICAL_TOOLS.iter().filter(|t| t.group == g).count();
    assert_eq!(count_group(ToolGroup::Session), 1);
    assert_eq!(count_group(ToolGroup::Mission), 7);
    assert_eq!(count_group(ToolGroup::Files), 7);
    assert_eq!(count_group(ToolGroup::Runs), 3);
    assert_eq!(count_group(ToolGroup::Permissions), 2);

    // Every tool is discoverable by name, has a non-empty description, and builds a valid object schema.
    for tool in &CANONICAL_TOOLS {
        assert_eq!(find_tool(tool.name).map(|t| t.name), Some(tool.name));
        assert!(!tool.description.is_empty());
        let schema = tool.input_schema();
        assert_eq!(
            schema.get("type").and_then(JsonValue::as_str),
            Some("object")
        );
        assert!(
            schema
                .get("properties")
                .and_then(JsonValue::as_object)
                .is_some()
        );
        assert!(
            schema
                .get("required")
                .and_then(JsonValue::as_array)
                .is_some()
        );
    }

    // Raw internal broker services must NEVER exist in the canonical catalog.
    for forbidden in [
        "vfs.read",
        "vfs.write",
        "snap.rollback",
        "sys.power",
        "pkg.install",
        "keyring.get",
        "ui.action",
    ] {
        assert!(
            find_tool(forbidden).is_none(),
            "{forbidden} must not be in catalog"
        );
    }

    assert!(is_wait_tool("permission_wait"));
    assert!(is_wait_tool("mission_wait"));
    assert!(is_wait_tool("run_wait"));
    assert!(!is_wait_tool("fs_read"));
}

#[test]
fn grant_filtering_exposes_only_live_permitted_tools() {
    // 0 grants: only session_info, permission_request, permission_wait.
    let zero: Vec<&str> = filter_tools_for_grants(&[], 100)
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert_eq!(
        zero,
        vec!["session_info", "permission_request", "permission_wait"]
    );

    // Workspace READ only: adds fs_list, fs_read, fs_search.
    let read_only = vec![make_grant(
        1,
        ResourceScope::workspace("/work/alpha").unwrap(),
        ActionMask::READ,
        Some(1_000),
        false,
    )];
    let names: Vec<&str> = filter_tools_for_grants(&read_only, 100)
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert_eq!(
        names,
        vec![
            "session_info",
            "fs_list",
            "fs_read",
            "fs_search",
            "permission_request",
            "permission_wait",
        ]
    );

    // Expired grant at tick 1_000 exposes only the 3 base tools again!
    let expired_names: Vec<&str> = filter_tools_for_grants(&read_only, 1_000)
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert_eq!(expired_names, zero);

    // Revoked grant exposes only the 3 base tools!
    let revoked = vec![make_grant(
        2,
        ResourceScope::workspace("/work/alpha").unwrap(),
        ActionMask::READ | ActionMask::WRITE | ActionMask::DELETE,
        Some(5_000),
        true,
    )];
    assert_eq!(
        filter_tools_for_grants(&revoked, 100)
            .into_iter()
            .map(|t| t.name)
            .collect::<Vec<_>>(),
        zero
    );

    // mode=rbus style grant: /work/alpha read,write,snapshot (no DELETE, no service:mission/run).
    let rbus_grants = vec![make_grant(
        3,
        ResourceScope::workspace("/work/alpha").unwrap(),
        ActionMask::READ | ActionMask::WRITE | ActionMask::SNAPSHOT,
        Some(60_000),
        false,
    )];
    let rbus_names: Vec<&str> = filter_tools_for_grants(&rbus_grants, 100)
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert_eq!(
        rbus_names,
        vec![
            "session_info",
            "fs_list",
            "fs_read",
            "fs_search",
            "fs_write",
            "fs_edit",
            "permission_request",
            "permission_wait",
        ]
    );

    // Mission-isolated grants (workspace READ|SNAPSHOT + service:mission READ|SNAPSHOT + service:run READ|WRITE|EXEC):
    // unlocks ALL 20 tools without needing live workspace WRITE/DELETE!
    let mission_grants = vec![
        make_grant(
            4,
            ResourceScope::workspace("/work/tienda").unwrap(),
            ActionMask::READ | ActionMask::SNAPSHOT,
            Some(50_000),
            false,
        ),
        make_grant(
            5,
            ResourceScope::service("mission").unwrap(),
            ActionMask::READ | ActionMask::SNAPSHOT,
            Some(50_000),
            false,
        ),
        make_grant(
            6,
            ResourceScope::service("run").unwrap(),
            ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC,
            Some(50_000),
            false,
        ),
    ];
    let all_names: Vec<&str> = filter_tools_for_grants(&mission_grants, 100)
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert_eq!(all_names.len(), 20);
}

#[test]
fn exporters_emit_valid_mcp_openai_and_anthropic_schemas() {
    let all: Vec<_> = CANONICAL_TOOLS.iter().collect();

    // MCP JSON-RPC tools/list
    let mcp_line = encode_mcp_tools_list(&McpId::Int(7), &all);
    let mcp_doc = parse_json(&mcp_line).expect("valid JSON");
    assert_eq!(mcp_doc.get("id").and_then(JsonValue::as_i64), Some(7));
    let mcp_tools = mcp_doc
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .expect("tools array");
    assert_eq!(mcp_tools.len(), 20);
    assert_eq!(
        mcp_tools[0].get("name").and_then(JsonValue::as_str),
        Some("session_info")
    );
    assert!(mcp_tools[0].get("inputSchema").is_some());
    assert_eq!(
        tools_to_mcp_json(&all).as_array().map(<[JsonValue]>::len),
        Some(20)
    );

    // OpenAI function-calling schema
    let openai = tools_to_openai_json(&all);
    let openai_arr = openai.as_array().expect("openai array");
    assert_eq!(openai_arr.len(), 20);
    for (idx, item) in openai_arr.iter().enumerate() {
        assert_eq!(
            item.get("type").and_then(JsonValue::as_str),
            Some("function")
        );
        let func = item.get("function").expect("function obj");
        assert_eq!(
            func.get("name").and_then(JsonValue::as_str),
            Some(CANONICAL_TOOLS[idx].name)
        );
        assert!(
            func.get("description")
                .and_then(JsonValue::as_str)
                .is_some()
        );
        assert_eq!(
            func.get("parameters")
                .and_then(|p| p.get("type"))
                .and_then(JsonValue::as_str),
            Some("object")
        );
    }

    // Anthropic Messages API tool schema
    let anthropic = tools_to_anthropic_json(&all);
    let anth_arr = anthropic.as_array().expect("anthropic array");
    assert_eq!(anth_arr.len(), 20);
    for (idx, item) in anth_arr.iter().enumerate() {
        assert_eq!(
            item.get("name").and_then(JsonValue::as_str),
            Some(CANONICAL_TOOLS[idx].name)
        );
        assert!(
            item.get("description")
                .and_then(JsonValue::as_str)
                .is_some()
        );
        assert_eq!(
            item.get("input_schema")
                .and_then(|p| p.get("type"))
                .and_then(JsonValue::as_str),
            Some("object")
        );
    }
}

struct MockFsExecutor {
    files: BTreeMap<String, (String, u64)>,
    dirs: BTreeMap<String, Vec<(String, String)>>,
    calls: Vec<CallRequest>,
    bump_before_write: bool,
    audit_seq: u64,
}

impl MockFsExecutor {
    fn new() -> Self {
        let mut files = BTreeMap::new();
        files.insert(
            String::from("/work/alpha/a.txt"),
            (String::from("alpha line\ntarget one\nend\n"), 3),
        );
        files.insert(
            String::from("/work/alpha/dup.txt"),
            (String::from("repeat\nrepeat\n"), 2),
        );
        files.insert(
            String::from("/work/alpha/sub/b.txt"),
            (String::from("nested target match\n"), 1),
        );
        files.insert(
            String::from("/work/beta/secret.txt"),
            (String::from("secret target\n"), 1),
        );

        let mut dirs = BTreeMap::new();
        dirs.insert(
            String::from("/work/alpha"),
            vec![
                (String::from("sub"), String::from("dir")),
                (String::from("dup.txt"), String::from("file")),
                (String::from("a.txt"), String::from("file")),
                (String::from("link.txt"), String::from("symlink")),
            ],
        );
        dirs.insert(
            String::from("/work/alpha/sub"),
            vec![(String::from("b.txt"), String::from("file"))],
        );

        Self {
            files,
            dirs,
            calls: Vec::new(),
            bump_before_write: false,
            audit_seq: 0,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.audit_seq += 1;
        self.audit_seq
    }
}

impl ToolExecutor for MockFsExecutor {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        self.calls.push(req.clone());
        let seq = self.next_seq();
        match (req.service.as_str(), req.action.as_str()) {
            ("vfs", "read") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                if !path.starts_with("/work/alpha") || path.contains("..") {
                    return Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: seq,
                    });
                }
                match self.files.get(path) {
                    Some((content, ver)) => Ok(CallResponse {
                        status: Ok(()),
                        new_version: Some(*ver),
                        payload: Value::Map(vec![
                            (String::from("path"), Value::Str(String::from(path))),
                            (String::from("content"), Value::Str(content.clone())),
                            (String::from("version"), Value::U64(*ver)),
                        ]),
                        audit_seq: seq,
                    }),
                    None => Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: seq,
                    }),
                }
            }
            ("vfs", "write") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                let content = req.arg("content").and_then(Value::as_str).unwrap_or("");
                if self.bump_before_write
                    && let Some((_, ver)) = self.files.get_mut(path)
                {
                    *ver += 10;
                    self.bump_before_write = false;
                }
                let current_ver = self.files.get(path).map_or(0, |(_, v)| *v);
                if let Some(exp) = req.expected_version
                    && exp != current_ver
                {
                    return Ok(CallResponse {
                        status: Err(RBusError::Conflict),
                        new_version: Some(current_ver),
                        payload: Value::Map(vec![
                            (String::from("current_version"), Value::U64(current_ver)),
                            (String::from("expected_version"), Value::U64(exp)),
                        ]),
                        audit_seq: seq,
                    });
                }
                let new_ver = current_ver + 1;
                self.files
                    .insert(String::from(path), (String::from(content), new_ver));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(new_ver),
                    payload: Value::Map(vec![
                        (String::from("path"), Value::Str(String::from(path))),
                        (String::from("version"), Value::U64(new_ver)),
                    ]),
                    audit_seq: seq,
                })
            }
            ("vfs", "list") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                if !path.starts_with("/work/alpha") || path.contains("..") {
                    return Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: seq,
                    });
                }
                match self.dirs.get(path) {
                    Some(entries) => {
                        let items = entries
                            .iter()
                            .map(|(name, kind)| {
                                Value::Map(vec![
                                    (String::from("name"), Value::Str(name.clone())),
                                    (String::from("kind"), Value::Str(kind.clone())),
                                    (String::from("size"), Value::U64(10)),
                                ])
                            })
                            .collect();
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("path"), Value::Str(String::from(path))),
                                (String::from("entries"), Value::List(items)),
                            ]),
                            audit_seq: seq,
                        })
                    }
                    None => Ok(CallResponse {
                        status: Err(RBusError::Invalid),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: seq,
                    }),
                }
            }
            ("agent", "session_info") => Ok(CallResponse {
                status: Err(RBusError::Denied),
                new_version: None,
                payload: Value::Null,
                audit_seq: seq,
            }),
            ("agent", "grants") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("subject_pid"), Value::U64(7)),
                    (String::from("boot_gen"), Value::U64(1)),
                    (String::from("now_tick"), Value::U64(200)),
                    (String::from("has_session"), Value::Bool(false)),
                    (String::from("compositor_available"), Value::Bool(false)),
                    (
                        String::from("grants"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("id"), Value::U64(1)),
                            (
                                String::from("scope"),
                                Value::Str(String::from("/work/alpha")),
                            ),
                            (
                                String::from("actions"),
                                Value::U64(u64::from(
                                    (ActionMask::READ | ActionMask::WRITE).bits(),
                                )),
                            ),
                            (String::from("expires_tick"), Value::U64(60_000)),
                            (String::from("revoked"), Value::Bool(false)),
                        ])]),
                    ),
                ]),
                audit_seq: seq,
            }),
            ("approval", "request") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("approval_id"), Value::U64(9)),
                    (String::from("status"), Value::Str(String::from("pending"))),
                ]),
                audit_seq: seq,
            }),
            _ => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("service"), Value::Str(req.service.clone())),
                    (String::from("action"), Value::Str(req.action.clone())),
                ]),
                audit_seq: seq,
            }),
        }
    }
}

#[test]
fn fs_edit_enforces_exact_match_ambiguity_and_optimistic_concurrency() {
    let mut exec = MockFsExecutor::new();

    // 1. Unique exact match succeeds with expected_version = read.version (3) -> version 4.
    let ok = execute_tool(
        &mut exec,
        "fs_edit",
        &parse_json(r#"{"path":"/work/alpha/a.txt","old_text":"target one","new_text":"target TWO","mission_id":5}"#).unwrap(),
    )
    .expect("fs_edit ok");
    assert_eq!(ok.status, Ok(()));
    assert_eq!(ok.new_version, Some(4));
    assert_eq!(
        exec.files.get("/work/alpha/a.txt").unwrap().0,
        "alpha line\ntarget TWO\nend\n"
    );
    let write_call = exec.calls.last().unwrap();
    assert_eq!(write_call.service, "vfs");
    assert_eq!(write_call.action, "write");
    assert_eq!(write_call.expected_version, Some(3));
    assert_eq!(
        write_call.arg("mission_id").and_then(Value::as_u64),
        Some(5)
    );

    // 2. Not-found old_text returns NotFound cleanly without writing.
    let calls_before = exec.calls.len();
    let missing = execute_tool(
        &mut exec,
        "fs_edit",
        &parse_json(r#"{"path":"/work/alpha/a.txt","old_text":"nope","new_text":"x"}"#).unwrap(),
    )
    .unwrap();
    assert_eq!(missing.status, Err(RBusError::NotFound));
    assert_eq!(
        missing.payload.get("error").and_then(Value::as_str),
        Some("old_text_not_found")
    );
    assert_eq!(exec.calls.len(), calls_before + 1); // read only, no write

    // 3. Ambiguous old_text returns Conflict with match count and does NOT write.
    let calls_before = exec.calls.len();
    let ambig = execute_tool(
        &mut exec,
        "fs_edit",
        &parse_json(r#"{"path":"/work/alpha/dup.txt","old_text":"repeat","new_text":"once"}"#)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ambig.status, Err(RBusError::Conflict));
    assert_eq!(
        ambig.payload.get("error").and_then(Value::as_str),
        Some("old_text_ambiguous")
    );
    assert_eq!(
        ambig.payload.get("matches").and_then(Value::as_u64),
        Some(2)
    );
    assert_eq!(exec.calls.len(), calls_before + 1);

    // 4. Caller-supplied stale expected_version conflicts before write.
    let stale_caller = execute_tool(
        &mut exec,
        "fs_edit",
        &parse_json(
            r#"{"path":"/work/alpha/a.txt","old_text":"target TWO","new_text":"x","expected_version":1}"#,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(stale_caller.status, Err(RBusError::Conflict));
    assert_eq!(
        stale_caller
            .payload
            .get("current_version")
            .and_then(Value::as_u64),
        Some(4)
    );

    // 5. Concurrent edit between vfs.read and vfs.write hits broker Conflict via expected_version!
    exec.bump_before_write = true;
    let concurrent = execute_tool(
        &mut exec,
        "fs_edit",
        &parse_json(r#"{"path":"/work/alpha/a.txt","old_text":"target TWO","new_text":"lost"}"#)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(concurrent.status, Err(RBusError::Conflict));
    assert_eq!(
        exec.files.get("/work/alpha/a.txt").unwrap().0,
        "alpha line\ntarget TWO\nend\n"
    );
}

#[test]
fn fs_search_is_deterministic_scoped_and_propagates_denials() {
    let mut exec = MockFsExecutor::new();

    let resp = execute_tool(
        &mut exec,
        "fs_search",
        &parse_json(r#"{"path":"/work/alpha","query":"target","mission_id":3}"#).unwrap(),
    )
    .unwrap();
    assert_eq!(resp.status, Ok(()));
    assert_eq!(resp.payload.get("count").and_then(Value::as_u64), Some(2));
    assert_eq!(
        resp.payload.get("files_scanned").and_then(Value::as_u64),
        Some(3)
    );
    assert_eq!(
        resp.payload.get("truncated").and_then(Value::as_bool),
        Some(false)
    );
    let Value::List(matches) = resp.payload.get("matches").unwrap() else {
        panic!("expected matches list");
    };
    // Deterministic lexicographic order: a.txt comes before sub/b.txt; symlink skipped; beta untouched!
    assert_eq!(
        matches[0].get("path").and_then(Value::as_str),
        Some("/work/alpha/a.txt")
    );
    assert_eq!(matches[0].get("line").and_then(Value::as_u64), Some(2));
    assert_eq!(
        matches[1].get("path").and_then(Value::as_str),
        Some("/work/alpha/sub/b.txt")
    );
    assert_eq!(matches[1].get("line").and_then(Value::as_u64), Some(1));
    // Every broker call forwarded mission_id=3.
    assert!(
        exec.calls
            .iter()
            .all(|c| c.arg("mission_id").and_then(Value::as_u64) == Some(3))
    );

    // max_results caps cleanly and sets truncated=true.
    let capped = execute_tool(
        &mut exec,
        "fs_search",
        &parse_json(r#"{"path":"/work/alpha","query":"target","max_results":1}"#).unwrap(),
    )
    .unwrap();
    assert_eq!(capped.payload.get("count").and_then(Value::as_u64), Some(1));
    assert_eq!(
        capped.payload.get("truncated").and_then(Value::as_bool),
        Some(true)
    );

    // Out-of-scope search propagates broker Denial immediately.
    let denied = execute_tool(
        &mut exec,
        "fs_search",
        &parse_json(r#"{"path":"/work/beta","query":"secret"}"#).unwrap(),
    )
    .unwrap();
    assert_eq!(denied.status, Err(RBusError::Denied));
}

#[test]
fn translates_all_remaining_canonical_tools_and_decodes_self_grants() {
    let mut exec = MockFsExecutor::new();

    // session_info falls back to agent.grants when no formal AgentSession is active.
    let info = execute_tool(&mut exec, "session_info", &JsonValue::Object(Vec::new())).unwrap();
    assert_eq!(info.status, Ok(()));
    let decoded = decode_self_grants_payload(&info.payload).unwrap();
    assert_eq!(decoded.grants.len(), 1);
    assert_eq!(decoded.now_tick, 200);
    assert_eq!(query_self_grants(&mut exec).unwrap().grants.len(), 1);

    // permission_request -> approval.request (including kind=service and ttl_ms/host/port/ip)
    let perm = execute_tool(
        &mut exec,
        "permission_request",
        &parse_json(
            r#"{"kind":"egress","resource":"api.example.com:443","action":"https_get","reason":"fetch docs","mission_id":2,"ttl_ms":60000,"host":"api.example.com","port":443,"ip":"198.51.100.42"}"#,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(perm.status, Ok(()));
    assert_eq!(
        perm.payload.get("approval_id").and_then(Value::as_u64),
        Some(9)
    );
    let last = exec.calls.last().unwrap();
    assert_eq!(last.service, "approval");
    assert_eq!(last.action, "request");
    assert_eq!(last.arg("ttl_ms").and_then(Value::as_u64), Some(60_000));
    assert_eq!(
        last.arg("host").and_then(Value::as_str),
        Some("api.example.com")
    );
    assert_eq!(last.arg("port").and_then(Value::as_u64), Some(443));
    assert_eq!(
        last.arg("ip").and_then(Value::as_str),
        Some("198.51.100.42")
    );
    let perm_schema = find_tool("permission_request").unwrap().input_schema();
    assert!(
        perm_schema
            .get("properties")
            .and_then(|p| p.get("ip"))
            .is_some(),
        "permission_request schema must include optional ip property"
    );

    let svc_perm = execute_tool(
        &mut exec,
        "permission_request",
        &parse_json(
            r#"{"kind":"service","resource":"service:index","action":"read","reason":"search workspace"}"#,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(svc_perm.status, Ok(()));
    assert_eq!(
        exec.calls
            .last()
            .unwrap()
            .arg("kind")
            .and_then(Value::as_str),
        Some("service")
    );

    // Unknown tool fails cleanly with UnknownTool.
    assert_eq!(
        execute_tool(&mut exec, "snap.rollback", &JsonValue::Object(Vec::new())),
        Err(ToolExecError::UnknownTool(String::from("snap.rollback")))
    );

    // Wait helpers clamp to 45s cap.
    assert_eq!(
        requested_wait_seconds(
            "permission_wait",
            &parse_json(r#"{"id":1,"max_wait_s":120}"#).unwrap()
        ),
        Ok(45)
    );
    assert_eq!(
        requested_wait_seconds("run_wait", &parse_json(r#"{"run_id":1}"#).unwrap()),
        Ok(45)
    );
    assert!(!is_wait_resolved(
        "permission_wait",
        &CallResponse {
            status: Ok(()),
            new_version: None,
            payload: Value::Map(vec![(String::from("resolved"), Value::Bool(false))]),
            audit_seq: 0,
        }
    ));
    assert!(is_wait_resolved(
        "run_wait",
        &CallResponse {
            status: Ok(()),
            new_version: None,
            payload: Value::Map(vec![(String::from("done"), Value::Bool(true))]),
            audit_seq: 0,
        }
    ));
}
