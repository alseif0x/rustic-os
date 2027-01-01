// SPDX-License-Identifier: Apache-2.0
//! Mock `GuardBus` and scene validation harness for the Aurora Forge **Agents** app unit tests.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use super::GuardBus;

#[derive(Clone)]
pub(super) struct MockEvent {
    pub(super) node_id: u64,
    pub(super) action: &'static str,
    pub(super) arg: String,
    pub(super) origin: &'static str,
    pub(super) synthetic_admin: bool,
}

impl MockEvent {
    pub(super) fn hw(node_id: u64, action: &'static str, arg: &str) -> Self {
        Self {
            node_id,
            action,
            arg: String::from(arg),
            origin: "hardware",
            synthetic_admin: false,
        }
    }

    pub(super) fn syn(node_id: u64, action: &'static str, arg: &str, admin: bool) -> Self {
        Self {
            node_id,
            action,
            arg: String::from(arg),
            origin: "synthetic",
            synthetic_admin: admin,
        }
    }
}

#[derive(Clone)]
pub(super) struct MockTicket {
    pub(super) id: u64,
    pub(super) state: &'static str,
    pub(super) short_code: &'static str,
    pub(super) resource: String,
    pub(super) preview: String,
    pub(super) full_content: Option<String>,
    pub(super) content_truncated: bool,
    pub(super) reason: Option<String>,
    pub(super) precondition: Option<String>,
    pub(super) mission_id: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RecordedTrustedPrompt {
    pub(super) prompt_id: u64,
    pub(super) title: String,
    pub(super) actor: String,
    pub(super) action_summary: String,
    pub(super) digest_short: String,
    pub(super) agent_reason: Option<String>,
    pub(super) detail_lines: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MockTrustedPoll {
    Pending,
    Allow,
    Approved,
    Deny,
    Denied,
    Dismissed,
    Error(RBusError),
}

pub(super) struct MockAgentsBus {
    pub(super) events: VecDeque<MockEvent>,
    pub(super) opened_title: String,
    pub(super) shell_config: Option<Value>,
    pub(super) session_state: String,
    pub(super) session_stop_stage: Option<String>,
    pub(super) session_pending_runs: Vec<u64>,
    pub(super) mission_state: String,
    pub(super) mission_comment: String,
    pub(super) mission_digest: String,
    pub(super) mission_diff_digest_override: Option<String>,
    pub(super) mission_diff_fail: bool,
    pub(super) mission_diff_calls: usize,
    pub(super) mutate_digest_on_refresh: Option<String>,
    pub(super) diff_rows_count: usize,
    pub(super) run_state: String,
    pub(super) run_truncated: bool,
    pub(super) run_output_lines: usize,
    pub(super) run_list_filters: Vec<Option<u64>>,
    pub(super) approval_tickets: Vec<MockTicket>,
    pub(super) ticket_service_override: Option<(&'static str, &'static str)>,
    pub(super) approval_show_calls: Vec<(u64, u64, u64)>,
    pub(super) approval_show_fail: bool,
    pub(super) audit_verify_ok: bool,
    pub(super) audit_rollback_events: u64,
    pub(super) audit_tampered_seq: Option<u64>,
    pub(super) policy_status: &'static str,
    pub(super) calls: Vec<(String, String, String)>,
    pub(super) last_scene_nodes: Vec<Value>,
    pub(super) last_scene_cmds: Vec<Value>,
    pub(super) last_scene_wire_bytes: usize,
    // Compositor Trusted System Prompt simulation (P1 #8)
    pub(super) trusted_prompt_show_error: Option<RBusError>,
    pub(super) trusted_prompt_polls: VecDeque<MockTrustedPoll>,
    pub(super) trusted_prompt_active: bool,
    pub(super) trusted_prompt_id: u64,
    pub(super) next_prompt_id: u64,
    pub(super) trusted_prompts_shown: Vec<RecordedTrustedPrompt>,
    pub(super) trusted_poll_calls: usize,
    pub(super) hold_events_while_prompt_active: bool,
    pub(super) observed_status_during_pending_prompt: Option<String>,
    pub(super) observed_exec_calls_during_pending_prompt: usize,
}

impl MockAgentsBus {
    pub(super) fn new(events: impl Into<VecDeque<MockEvent>>) -> Self {
        Self {
            events: events.into(),
            opened_title: String::new(),
            shell_config: None,
            session_state: String::from("active"),
            session_stop_stage: None,
            session_pending_runs: Vec::new(),
            mission_state: String::from("submitted"),
            mission_comment: String::new(),
            mission_digest: String::from("abcdef1234567890fedcba0987654321"),
            mission_diff_digest_override: None,
            mission_diff_fail: false,
            mission_diff_calls: 0,
            mutate_digest_on_refresh: None,
            diff_rows_count: 36,
            run_state: String::from("running"),
            run_truncated: true,
            run_output_lines: 24,
            run_list_filters: Vec::new(),
            approval_tickets: vec![MockTicket {
                id: 1,
                state: "pending",
                short_code: "a1b2c3",
                resource: String::from("https://api.example.test/v1/rates"),
                preview: String::from("GET https://api.example.test/v1/rates (host egress)"),
                full_content: None,
                content_truncated: false,
                reason: Some(String::from("Fetch live discount rates for unit test")),
                precondition: Some(String::from("/work/store/price.js gen=4")),
                mission_id: Some(1),
            }],
            ticket_service_override: None,
            approval_show_calls: Vec::new(),
            approval_show_fail: false,
            audit_verify_ok: true,
            audit_rollback_events: 0,
            audit_tampered_seq: None,
            policy_status: "loaded",
            calls: Vec::new(),
            last_scene_nodes: Vec::new(),
            last_scene_cmds: Vec::new(),
            last_scene_wire_bytes: 0,
            trusted_prompt_show_error: None,
            trusted_prompt_polls: VecDeque::new(),
            trusted_prompt_active: false,
            trusted_prompt_id: 0,
            next_prompt_id: 1,
            trusted_prompts_shown: Vec::new(),
            trusted_poll_calls: 0,
            hold_events_while_prompt_active: true,
            observed_status_during_pending_prompt: None,
            observed_exec_calls_during_pending_prompt: 0,
        }
    }

    pub(super) fn encode_ticket_with_kind(
        t: &MockTicket,
        window: Option<(usize, usize)>,
        kind_override: Option<(&'static str, &'static str)>,
    ) -> Value {
        let (svc, act) = kind_override.unwrap_or(("net", "http_get"));
        let pre = match &t.precondition {
            Some(s) => Value::Map(vec![
                (
                    String::from("kind"),
                    Value::Str(String::from("file_generation")),
                ),
                (String::from("summary"), Value::Str(s.clone())),
            ]),
            None => Value::Null,
        };
        let mut fields = vec![
            (String::from("id"), Value::U64(t.id)),
            (String::from("pid"), Value::U64(42)),
            (String::from("session_id"), Value::U64(1)),
            (String::from("state"), Value::Str(String::from(t.state))),
            (String::from("status"), Value::Str(String::from(t.state))),
            (String::from("service"), Value::Str(String::from(svc))),
            (String::from("action"), Value::Str(String::from(act))),
            (String::from("resource"), Value::Str(t.resource.clone())),
            (
                String::from("short_code"),
                Value::Str(String::from(t.short_code)),
            ),
            (
                String::from("request_digest"),
                Value::Str(String::from("7692c3ad3540bb80deadbeef12345678")),
            ),
            (String::from("preview"), Value::Str(t.preview.clone())),
            (
                String::from("agent_reason"),
                t.reason
                    .as_ref()
                    .map_or(Value::Null, |r| Value::Str(r.clone())),
            ),
            (
                String::from("agent_reason_untrusted"),
                Value::Bool(t.reason.is_some()),
            ),
            (String::from("precondition"), pre),
            (
                String::from("mission_id"),
                t.mission_id.map_or(Value::Null, Value::U64),
            ),
            (String::from("expires_tick"), Value::U64(900_000)),
        ];
        if let Some((offset, max_bytes)) = window {
            let full = t.full_content.as_deref().unwrap_or(&t.preview);
            let total = full.len();
            let (slice, next_offset, slice_truncated) = if offset >= total || max_bytes == 0 {
                let clamped = offset.min(total);
                ("", clamped, clamped < total)
            } else {
                let mut start = offset;
                while start < total && !full.is_char_boundary(start) {
                    start += 1;
                }
                let mut end = start.saturating_add(max_bytes).min(total);
                while end > start && !full.is_char_boundary(end) {
                    end -= 1;
                }
                (&full[start..end], end, end < total)
            };
            fields.push((
                String::from("full_content"),
                Value::Str(String::from(slice)),
            ));
            fields.push((
                String::from("content_preview"),
                Value::Str(String::from(slice)),
            ));
            fields.push((String::from("content_bytes"), Value::U64(total as u64)));
            fields.push((String::from("offset"), Value::U64(offset as u64)));
            fields.push((String::from("next_offset"), Value::U64(next_offset as u64)));
            fields.push((
                String::from("truncated"),
                Value::Bool(slice_truncated || t.content_truncated),
            ));
        }
        Value::Map(fields)
    }

    pub(super) fn rendered_text(&self) -> String {
        self.last_scene_cmds
            .iter()
            .filter_map(|c| c.get("text").and_then(Value::as_str))
            .collect::<Vec<&str>>()
            .join(" ")
    }

    pub(super) fn node_text(&self, name: &str) -> &str {
        self.last_scene_nodes
            .iter()
            .find(|n| n.get("name").and_then(Value::as_str) == Some(name))
            .and_then(|n| n.get("text").and_then(Value::as_str))
            .unwrap_or("")
    }

    pub(super) fn has_node(&self, name: &str) -> bool {
        self.last_scene_nodes
            .iter()
            .any(|n| n.get("name").and_then(Value::as_str) == Some(name))
    }
}

impl GuardBus for MockAgentsBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        let ok = |payload: Value| {
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        };
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "shell_config") => {
                if let Some(cfg) = self.shell_config.clone() {
                    ok(cfg)
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("ui", "open") => {
                self.opened_title =
                    String::from(req.arg("title").and_then(Value::as_str).unwrap_or(""));
                ok(Value::Map(vec![(String::from("window_id"), Value::U64(7))]))
            }
            ("ui", "set_scene") => {
                self.last_scene_wire_bytes = req.encode().map(|b| b.len()).unwrap_or(usize::MAX);
                if let Some(nodes) = req.arg("nodes").and_then(Value::as_list) {
                    self.last_scene_nodes = nodes.to_vec();
                }
                if let Some(Value::Bytes(bin)) = req.arg("scene_bin") {
                    self.last_scene_cmds = super::tests_v6::decode_scene_bin(bin);
                } else if let Some(cmds) = req.arg("cmds").and_then(Value::as_list) {
                    self.last_scene_cmds = cmds.to_vec();
                }
                ok(Value::Null)
            }
            ("ui", "close") => ok(Value::Null),
            ("ui", "trusted_prompt_show") => {
                if let Some(err) = self.trusted_prompt_show_error {
                    return Err(err);
                }
                let pid = self.next_prompt_id;
                self.next_prompt_id = self.next_prompt_id.saturating_add(1);
                self.trusted_prompt_active = true;
                self.trusted_prompt_id = pid;
                let title = String::from(req.arg("title").and_then(Value::as_str).unwrap_or(""));
                let actor = String::from(req.arg("actor").and_then(Value::as_str).unwrap_or(""));
                let action_summary = String::from(
                    req.arg("action_summary")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                );
                let digest_short = String::from(
                    req.arg("digest_short")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                );
                let agent_reason = req
                    .arg("agent_reason")
                    .and_then(Value::as_str)
                    .map(String::from);
                let detail_lines = req
                    .arg("detail_lines")
                    .and_then(Value::as_list)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                self.trusted_prompts_shown.push(RecordedTrustedPrompt {
                    prompt_id: pid,
                    title: title.clone(),
                    actor,
                    action_summary,
                    digest_short,
                    agent_reason,
                    detail_lines,
                });
                self.calls.push((
                    String::from("ui"),
                    String::from("trusted_prompt_show"),
                    format!("{pid}:{title}"),
                ));
                ok(Value::Map(vec![
                    (String::from("prompt_id"), Value::U64(pid)),
                    (String::from("created_ms"), Value::U64(10_000)),
                    (String::from("blits"), Value::U64(1)),
                    (String::from("arming_delay_ms"), Value::U64(800)),
                ]))
            }
            ("ui", "trusted_prompt_poll") => {
                self.trusted_poll_calls += 1;
                let step = self
                    .trusted_prompt_polls
                    .pop_front()
                    .unwrap_or(MockTrustedPoll::Approved);
                match step {
                    MockTrustedPoll::Pending => {
                        if self.observed_status_during_pending_prompt.is_none() {
                            self.observed_status_during_pending_prompt =
                                Some(String::from(self.node_text("status")));
                            self.observed_exec_calls_during_pending_prompt = self
                                .calls
                                .iter()
                                .filter(|(s, a, _)| {
                                    (s == "approval" && a == "approve")
                                        || (s == "mission" && a == "merge")
                                })
                                .count();
                        }
                        ok(Value::Map(vec![
                            (String::from("active"), Value::Bool(true)),
                            (
                                String::from("active_prompt_id"),
                                Value::U64(self.trusted_prompt_id),
                            ),
                            (String::from("armed"), Value::Bool(false)),
                            (String::from("remaining_arming_ms"), Value::U64(400)),
                            (String::from("has_decision"), Value::Bool(false)),
                            (String::from("decision_prompt_id"), Value::U64(0)),
                            (String::from("decision"), Value::Str(String::from("none"))),
                        ]))
                    }
                    MockTrustedPoll::Allow
                    | MockTrustedPoll::Approved
                    | MockTrustedPoll::Deny
                    | MockTrustedPoll::Denied
                    | MockTrustedPoll::Dismissed => {
                        self.trusted_prompt_active = false;
                        let dec = match step {
                            MockTrustedPoll::Allow => "allow",
                            MockTrustedPoll::Approved => "approved",
                            MockTrustedPoll::Deny => "deny",
                            MockTrustedPoll::Denied => "denied",
                            MockTrustedPoll::Dismissed => "dismissed",
                            _ => unreachable!(),
                        };
                        ok(Value::Map(vec![
                            (String::from("active"), Value::Bool(false)),
                            (String::from("active_prompt_id"), Value::U64(0)),
                            (String::from("armed"), Value::Bool(true)),
                            (String::from("remaining_arming_ms"), Value::U64(0)),
                            (String::from("has_decision"), Value::Bool(true)),
                            (
                                String::from("decision_prompt_id"),
                                Value::U64(self.trusted_prompt_id),
                            ),
                            (String::from("decision"), Value::Str(String::from(dec))),
                        ]))
                    }
                    MockTrustedPoll::Error(err) => {
                        self.trusted_prompt_active = false;
                        Err(err)
                    }
                }
            }
            ("ui", "trusted_prompt_dismiss") => {
                self.trusted_prompt_active = false;
                ok(Value::Map(vec![(
                    String::from("dismissed"),
                    Value::Bool(true),
                )]))
            }
            ("ui", "poll_event") => {
                if self.hold_events_while_prompt_active && self.trusted_prompt_active {
                    return ok(Value::Map(vec![(
                        String::from("has_event"),
                        Value::Bool(false),
                    )]));
                }
                if let Some(ev) = self.events.pop_front() {
                    ok(Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("node_id"), Value::U64(ev.node_id)),
                        (String::from("action"), Value::Str(String::from(ev.action))),
                        (String::from("arg"), Value::Str(ev.arg)),
                        (String::from("origin"), Value::Str(String::from(ev.origin))),
                        (
                            String::from("synthetic_admin"),
                            Value::Bool(ev.synthetic_admin),
                        ),
                    ]))
                } else {
                    ok(Value::Map(vec![(
                        String::from("has_event"),
                        Value::Bool(false),
                    )]))
                }
            }

            // Agent sessions & policy
            ("agent", "session_list") => {
                let stop_val = match &self.session_stop_stage {
                    Some(stage) => Value::Map(vec![
                        (String::from("stage"), Value::Str(stage.clone())),
                        (String::from("access_revoked"), Value::Bool(true)),
                        (String::from("missions_suspended"), Value::Bool(true)),
                        (
                            String::from("pending_run_ids"),
                            Value::List(
                                self.session_pending_runs
                                    .iter()
                                    .map(|&r| Value::U64(r))
                                    .collect(),
                            ),
                        ),
                    ]),
                    None => Value::Null,
                };
                ok(Value::Map(vec![
                    (
                        String::from("sessions"),
                        Value::List(vec![
                            Value::Map(vec![
                                (String::from("session_id"), Value::U64(1)),
                                (
                                    String::from("name"),
                                    Value::Str(String::from("claude-code")),
                                ),
                                (
                                    String::from("kind"),
                                    Value::Str(String::from("external_mcp")),
                                ),
                                (
                                    String::from("state"),
                                    Value::Str(self.session_state.clone()),
                                ),
                                (String::from("subject_pid"), Value::U64(42)),
                                (String::from("created_tick"), Value::U64(100)),
                                (String::from("expires_tick"), Value::U64(3_600_100)),
                                (String::from("active_mission_id"), Value::U64(1)),
                                (String::from("active_grants"), Value::U64(3)),
                                (String::from("stop"), stop_val),
                            ]),
                            Value::Map(vec![
                                (String::from("session_id"), Value::U64(2)),
                                (String::from("name"), Value::Str(String::from("copilot"))),
                                (
                                    String::from("kind"),
                                    Value::Str(String::from("internal_assistant")),
                                ),
                                (String::from("state"), Value::Str(String::from("expired"))),
                                (String::from("subject_pid"), Value::U64(18)),
                                (String::from("created_tick"), Value::U64(10)),
                                (String::from("expires_tick"), Value::U64(50)),
                                (String::from("active_mission_id"), Value::Null),
                                (String::from("active_grants"), Value::U64(0)),
                                (String::from("stop"), Value::Null),
                            ]),
                        ]),
                    ),
                    (String::from("count"), Value::U64(2)),
                ]))
            }
            ("agent", "session_stop") => {
                let sid = req.arg("session_id").and_then(Value::as_u64).unwrap_or(0);
                self.calls.push((
                    String::from("agent"),
                    String::from("session_stop"),
                    format!("{sid}"),
                ));
                let stage = if !self.session_pending_runs.is_empty() {
                    self.session_state = String::from("stopping");
                    "terminating_runs"
                } else {
                    self.session_state = String::from("stopped");
                    "stopped"
                };
                self.session_stop_stage = Some(String::from(stage));
                ok(Value::Map(vec![
                    (String::from("session_id"), Value::U64(sid)),
                    (
                        String::from("state"),
                        Value::Str(self.session_state.clone()),
                    ),
                    (String::from("stage"), Value::Str(String::from(stage))),
                    (String::from("access_revoked"), Value::Bool(true)),
                    (String::from("missions_suspended"), Value::Bool(true)),
                    (
                        String::from("pending_run_ids"),
                        Value::List(
                            self.session_pending_runs
                                .iter()
                                .map(|&r| Value::U64(r))
                                .collect(),
                        ),
                    ),
                    (String::from("revoked_grants"), Value::U64(3)),
                    (String::from("suspended_missions"), Value::U64(1)),
                ]))
            }
            ("agent", "policy_show") => ok(Value::Map(vec![
                (
                    String::from("status"),
                    Value::Str(String::from(self.policy_status)),
                ),
                (String::from("rule_count"), Value::U64(1)),
                (String::from("error_code"), Value::Str(String::new())),
                (String::from("error"), Value::Str(String::new())),
                (
                    String::from("rules"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("label"), Value::Str(String::from("dev-mcp"))),
                        (
                            String::from("agent"),
                            Value::Str(String::from("claude-code")),
                        ),
                        (
                            String::from("kind"),
                            Value::Str(String::from("external_mcp")),
                        ),
                        (
                            String::from("scope"),
                            Value::Str(String::from("/work/tienda")),
                        ),
                        (
                            String::from("actions"),
                            Value::Str(String::from("read,snapshot")),
                        ),
                        (
                            String::from("confirmation"),
                            Value::Str(String::from("none")),
                        ),
                        (String::from("max_ttl_ms"), Value::U64(3_600_000)),
                    ])]),
                ),
            ])),
            ("agent", "policy_reload") => {
                self.calls.push((
                    String::from("agent"),
                    String::from("policy_reload"),
                    String::new(),
                ));
                ok(Value::Map(vec![(
                    String::from("status"),
                    Value::Str(String::from("loaded")),
                )]))
            }

            // Missions
            ("mission", "list") => {
                if self.mission_diff_calls > 0
                    && let Some(next_digest) = self.mutate_digest_on_refresh.take()
                {
                    self.mission_digest = next_digest;
                }
                ok(Value::Map(vec![
                    (
                        String::from("missions"),
                        Value::List(vec![
                            Value::Map(vec![
                                (String::from("mission_id"), Value::U64(1)),
                                (
                                    String::from("name"),
                                    Value::Str(String::from("Fix discounts")),
                                ),
                                (
                                    String::from("scope"),
                                    Value::Str(String::from("/work/tienda")),
                                ),
                                (
                                    String::from("display_branch"),
                                    Value::Str(String::from("mission/1")),
                                ),
                                (String::from("subject_pid"), Value::U64(42)),
                                (String::from("session_id"), Value::U64(1)),
                                (
                                    String::from("state"),
                                    Value::Str(self.mission_state.clone()),
                                ),
                                (
                                    String::from("review_digest"),
                                    Value::Str(self.mission_digest.clone()),
                                ),
                                (
                                    String::from("comment"),
                                    Value::Str(self.mission_comment.clone()),
                                ),
                                (String::from("steps_used"), Value::U64(3)),
                                (String::from("max_steps"), Value::U64(16)),
                                (String::from("changes"), Value::U64(2)),
                                (String::from("conflicts"), Value::U64(0)),
                                (
                                    String::from("egress_policy"),
                                    Value::Str(String::from("deny")),
                                ),
                                (String::from("active_grants"), Value::U64(2)),
                                (
                                    String::from("reconcile_status"),
                                    Value::Str(String::from("ok")),
                                ),
                                (
                                    String::from("undo_available"),
                                    Value::Bool(self.mission_state == "merged"),
                                ),
                            ]),
                            Value::Map(vec![
                                (String::from("mission_id"), Value::U64(2)),
                                (
                                    String::from("name"),
                                    Value::Str(String::from("Old cleanup")),
                                ),
                                (
                                    String::from("scope"),
                                    Value::Str(String::from("/work/docs")),
                                ),
                                (
                                    String::from("display_branch"),
                                    Value::Str(String::from("mission/2")),
                                ),
                                (String::from("subject_pid"), Value::U64(18)),
                                (String::from("session_id"), Value::U64(2)),
                                (String::from("state"), Value::Str(String::from("merged"))),
                                (String::from("changes"), Value::U64(1)),
                                (String::from("conflicts"), Value::U64(0)),
                                (
                                    String::from("reconcile_status"),
                                    Value::Str(String::from("ok")),
                                ),
                                (String::from("undo_available"), Value::Bool(true)),
                            ]),
                        ]),
                    ),
                    (String::from("orphans"), Value::List(Vec::new())),
                ]))
            }
            ("mission", "diff") => {
                self.mission_diff_calls += 1;
                if self.mission_diff_fail {
                    return Err(RBusError::Io);
                }
                let mut rows = Vec::new();
                for i in 1..=self.diff_rows_count {
                    let kind = if i == 2 || i == 34 {
                        "chg"
                    } else if i == 35 {
                        "add"
                    } else {
                        "same"
                    };
                    rows.push(Value::Map(vec![
                        (String::from("kind"), Value::Str(String::from(kind))),
                        (
                            String::from("left_no"),
                            Value::U64(if kind == "add" { 0 } else { i as u64 }),
                        ),
                        (
                            String::from("left"),
                            Value::Str(if kind == "add" {
                                String::new()
                            } else {
                                format!("old_line_{i}();")
                            }),
                        ),
                        (String::from("right_no"), Value::U64(i as u64)),
                        (
                            String::from("right"),
                            Value::Str(format!("new_line_{i}_hunk();")),
                        ),
                    ]));
                }
                let diff_digest = self
                    .mission_diff_digest_override
                    .clone()
                    .unwrap_or_else(|| self.mission_digest.clone());
                ok(Value::Map(vec![
                    (String::from("mission_id"), Value::U64(1)),
                    (
                        String::from("display_branch"),
                        Value::Str(String::from("mission/1")),
                    ),
                    (
                        String::from("name"),
                        Value::Str(String::from("Fix discounts")),
                    ),
                    (
                        String::from("state"),
                        Value::Str(self.mission_state.clone()),
                    ),
                    (String::from("review_digest"), Value::Str(diff_digest)),
                    (String::from("conflicts"), Value::U64(0)),
                    (
                        String::from("files"),
                        Value::List(vec![
                            Value::Map(vec![
                                (
                                    String::from("path"),
                                    Value::Str(String::from("/work/tienda/price.js")),
                                ),
                                (String::from("kind"), Value::Str(String::from("modified"))),
                                (String::from("conflict"), Value::Bool(false)),
                                (String::from("added_lines"), Value::U64(3)),
                                (String::from("removed_lines"), Value::U64(2)),
                                (String::from("rows"), Value::List(rows)),
                            ]),
                            Value::Map(vec![
                                (
                                    String::from("path"),
                                    Value::Str(String::from("/work/tienda/test.js")),
                                ),
                                (String::from("kind"), Value::Str(String::from("added"))),
                                (String::from("conflict"), Value::Bool(false)),
                                (String::from("added_lines"), Value::U64(1)),
                                (String::from("removed_lines"), Value::U64(0)),
                                (
                                    String::from("rows"),
                                    Value::List(vec![Value::Map(vec![
                                        (String::from("kind"), Value::Str(String::from("add"))),
                                        (String::from("left_no"), Value::U64(0)),
                                        (String::from("left"), Value::Str(String::new())),
                                        (String::from("right_no"), Value::U64(1)),
                                        (
                                            String::from("right"),
                                            Value::Str(String::from(
                                                "assert(discount(100) === 90);",
                                            )),
                                        ),
                                    ])]),
                                ),
                            ]),
                        ]),
                    ),
                ]))
            }
            ("mission", "submit") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                self.mission_state = String::from("submitted");
                if self.mission_digest.is_empty() {
                    self.mission_digest = String::from("sealeddigest00001111222233334444");
                }
                self.calls.push((
                    String::from("mission"),
                    String::from("submit"),
                    format!("{mid}"),
                ));
                ok(Value::Map(vec![
                    (String::from("mission_id"), Value::U64(mid)),
                    (String::from("state"), Value::Str(String::from("submitted"))),
                    (
                        String::from("review_digest"),
                        Value::Str(self.mission_digest.clone()),
                    ),
                ]))
            }
            ("mission", "merge") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                let dig = req
                    .arg("expected_review_digest")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                self.calls.push((
                    String::from("mission"),
                    String::from("merge"),
                    format!("{mid}:{dig}"),
                ));
                if self.mission_state != "submitted" {
                    return Ok(CallResponse {
                        status: Err(RBusError::Invalid),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 1,
                    });
                }
                if dig.is_empty() || dig != self.mission_digest {
                    return Ok(CallResponse {
                        status: Err(RBusError::Conflict),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 1,
                    });
                }
                self.mission_state = String::from("merged");
                ok(Value::Map(vec![
                    (String::from("applied"), Value::U64(2)),
                    (String::from("revoked_grants"), Value::U64(2)),
                ]))
            }
            ("mission", "request_changes") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                let note = req.arg("comment").and_then(Value::as_str).unwrap_or("");
                self.mission_state = String::from("open");
                self.mission_digest.clear();
                self.mission_comment = String::from(note);
                self.calls.push((
                    String::from("mission"),
                    String::from("request_changes"),
                    format!("{mid}:{note}"),
                ));
                ok(Value::Map(vec![
                    (String::from("mission_id"), Value::U64(mid)),
                    (String::from("state"), Value::Str(String::from("open"))),
                ]))
            }
            ("mission", "refresh") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                self.calls.push((
                    String::from("mission"),
                    String::from("refresh"),
                    format!("{mid}"),
                ));
                ok(Value::Map(vec![(
                    String::from("mission_id"),
                    Value::U64(mid),
                )]))
            }
            ("mission", "undo") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                if mid == 1 {
                    self.mission_state = String::from("undone");
                }
                self.calls.push((
                    String::from("mission"),
                    String::from("undo"),
                    format!("{mid}"),
                ));
                ok(Value::Map(vec![(
                    String::from("state"),
                    Value::Str(String::from("undone")),
                )]))
            }
            ("mission", "abandon") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                self.mission_state = String::from("discarded");
                self.calls.push((
                    String::from("mission"),
                    String::from("abandon"),
                    format!("{mid}"),
                ));
                ok(Value::Map(vec![(
                    String::from("discarded"),
                    Value::Bool(true),
                )]))
            }
            ("mission", "suspend") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                self.mission_state = String::from("suspended");
                self.calls.push((
                    String::from("mission"),
                    String::from("suspend"),
                    format!("{mid}"),
                ));
                ok(Value::Map(vec![(
                    String::from("state"),
                    Value::Str(String::from("suspended")),
                )]))
            }
            ("mission", "resume") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                self.mission_state = String::from("open");
                self.calls.push((
                    String::from("mission"),
                    String::from("resume"),
                    format!("{mid}"),
                ));
                ok(Value::Map(vec![(
                    String::from("state"),
                    Value::Str(String::from("open")),
                )]))
            }

            // Isolated runs
            ("run", "list") => {
                let mid_filter = req.arg("mission_id").and_then(Value::as_u64);
                self.run_list_filters.push(mid_filter);
                let mut runs = vec![Value::Map(vec![
                    (String::from("run_id"), Value::U64(11)),
                    (String::from("mission_id"), Value::U64(1)),
                    (String::from("kind"), Value::Str(String::from("js"))),
                    (
                        String::from("entry"),
                        Value::Str(String::from("/work/tienda/test.js")),
                    ),
                    (String::from("state"), Value::Str(self.run_state.clone())),
                    (
                        String::from("done"),
                        Value::Bool(!matches!(self.run_state.as_str(), "queued" | "running")),
                    ),
                    (String::from("exit_code"), Value::U64(0)),
                    (String::from("output_bytes"), Value::U64(262_144)),
                    (String::from("truncated"), Value::Bool(self.run_truncated)),
                ])];
                if mid_filter.is_none() {
                    runs.push(Value::Map(vec![
                        (String::from("run_id"), Value::U64(12)),
                        (String::from("mission_id"), Value::U64(2)),
                        (String::from("kind"), Value::Str(String::from("wasm"))),
                        (
                            String::from("entry"),
                            Value::Str(String::from("/work/docs/check.wasm")),
                        ),
                        (String::from("state"), Value::Str(String::from("completed"))),
                        (String::from("done"), Value::Bool(true)),
                        (String::from("exit_code"), Value::U64(0)),
                        (String::from("output_bytes"), Value::U64(128)),
                        (String::from("truncated"), Value::Bool(false)),
                    ]));
                }
                ok(Value::Map(vec![
                    (String::from("runs"), Value::List(runs)),
                    (String::from("count"), Value::U64(1)),
                ]))
            }
            ("run", "output") => {
                let rid = req.arg("run_id").and_then(Value::as_u64).unwrap_or(0);
                let mut text = String::new();
                for i in 1..=self.run_output_lines {
                    text.push_str(&format!("test line {i}: PASS\n"));
                }
                ok(Value::Map(vec![
                    (String::from("run_id"), Value::U64(rid)),
                    (String::from("output"), Value::Str(text)),
                    (String::from("output_bytes"), Value::U64(262_144)),
                    (String::from("truncated"), Value::Bool(self.run_truncated)),
                ]))
            }
            ("run", "cancel") => {
                let rid = req.arg("run_id").and_then(Value::as_u64).unwrap_or(0);
                self.run_state = String::from("cancelled");
                self.calls.push((
                    String::from("run"),
                    String::from("cancel"),
                    format!("{rid}"),
                ));
                ok(Value::Map(vec![
                    (String::from("run_id"), Value::U64(rid)),
                    (String::from("state"), Value::Str(String::from("cancelled"))),
                    (String::from("done"), Value::Bool(true)),
                ]))
            }

            // Exact-content approvals
            ("approval", "list") => {
                let kind_ov = self.ticket_service_override;
                let entries = self
                    .approval_tickets
                    .iter()
                    .map(|t| Self::encode_ticket_with_kind(t, None, kind_ov))
                    .collect();
                ok(Value::Map(vec![(
                    String::from("entries"),
                    Value::List(entries),
                )]))
            }
            ("approval", "show") => {
                let id = req.arg("id").and_then(Value::as_u64).unwrap_or(0);
                let offset = req.arg("offset").and_then(Value::as_u64).unwrap_or(0);
                let max_bytes = req
                    .arg("max_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(8_192);
                self.approval_show_calls.push((id, offset, max_bytes));
                if self.approval_show_fail {
                    return Err(RBusError::Io);
                }
                let kind_ov = self.ticket_service_override;
                if let Some(t) = self.approval_tickets.iter().find(|t| t.id == id) {
                    ok(Self::encode_ticket_with_kind(
                        t,
                        Some((offset as usize, max_bytes as usize)),
                        kind_ov,
                    ))
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("approval", "approve") => {
                let id = req.arg("id").and_then(Value::as_u64).unwrap_or(0);
                let mode = req.arg("mode").and_then(Value::as_str).unwrap_or("once");
                let code = req.arg("code").and_then(Value::as_str).unwrap_or("");
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                if let Some(t) = self.approval_tickets.iter_mut().find(|t| t.id == id) {
                    t.state = "approved";
                }
                self.calls.push((
                    String::from("approval"),
                    String::from("approve"),
                    format!("{id}:{mode}:{mid}:{code}"),
                ));
                ok(Value::Map(vec![(
                    String::from("state"),
                    Value::Str(String::from("approved")),
                )]))
            }
            ("approval", "deny") => {
                let id = req.arg("id").and_then(Value::as_u64).unwrap_or(0);
                let code = req.arg("code").and_then(Value::as_str).unwrap_or("");
                if let Some(t) = self.approval_tickets.iter_mut().find(|t| t.id == id) {
                    t.state = "denied";
                }
                self.calls.push((
                    String::from("approval"),
                    String::from("deny"),
                    format!("{id}:{code}"),
                ));
                ok(Value::Map(vec![(
                    String::from("state"),
                    Value::Str(String::from("denied")),
                )]))
            }

            // Snapshots, Audit & Firewall
            ("snap", "list") => ok(Value::Map(vec![(
                String::from("snapshots"),
                Value::List(vec![Value::Map(vec![(
                    String::from("name"),
                    Value::Str(String::from("ai-pre-1")),
                )])]),
            )])),
            ("snap", "diff") => ok(Value::Map(vec![(
                String::from("entries"),
                Value::List(vec![Value::Map(vec![
                    (String::from("kind"), Value::Str(String::from("modified"))),
                    (
                        String::from("path"),
                        Value::Str(String::from("/work/tienda/price.js")),
                    ),
                ])]),
            )])),
            ("snap", "rollback") => {
                let snap = req.arg("name").and_then(Value::as_str).unwrap_or("");
                self.calls.push((
                    String::from("snap"),
                    String::from("rollback"),
                    String::from(snap),
                ));
                ok(Value::Map(vec![(
                    String::from("rolled_back"),
                    Value::Bool(true),
                )]))
            }
            ("audit", "grants") => ok(Value::Map(vec![(
                String::from("grants"),
                Value::List(vec![Value::Map(vec![
                    (String::from("id"), Value::U64(1)),
                    (String::from("pid"), Value::U64(42)),
                    (
                        String::from("scope"),
                        Value::Str(String::from("/work/tienda")),
                    ),
                    (String::from("revoked"), Value::Bool(false)),
                ])]),
            )])),
            ("audit", "tail") => ok(Value::Map(vec![(
                String::from("entries"),
                Value::List(vec![Value::Map(vec![
                    (String::from("seq"), Value::U64(42)),
                    (String::from("pid"), Value::U64(42)),
                    (String::from("outcome"), Value::Str(String::from("denied"))),
                    (String::from("service"), Value::Str(String::from("vfs"))),
                    (String::from("action"), Value::Str(String::from("read"))),
                    (String::from("resource"), Value::Str(String::from("/vault"))),
                ])]),
            )])),
            ("audit", "verify") => {
                self.calls
                    .push((String::from("audit"), String::from("verify"), String::new()));
                ok(Value::Map(vec![
                    (String::from("ok"), Value::Bool(self.audit_verify_ok)),
                    (String::from("entries_checked"), Value::U64(42)),
                    (String::from("tip_seq"), Value::U64(42)),
                    (
                        String::from("tip_hash"),
                        Value::Str(String::from("0123456789abcdef")),
                    ),
                    (
                        String::from("rollback_events"),
                        Value::U64(self.audit_rollback_events),
                    ),
                    (
                        String::from("tampered_seq"),
                        self.audit_tampered_seq.map_or(Value::Null, Value::U64),
                    ),
                    (
                        String::from("error"),
                        if self.audit_verify_ok {
                            Value::Null
                        } else {
                            Value::Str(String::from("entry_hash_mismatch"))
                        },
                    ),
                ]))
            }
            ("audit", "revoke_pid") => {
                let pid = req.arg("pid").and_then(Value::as_u64).unwrap_or(0);
                self.calls.push((
                    String::from("audit"),
                    String::from("revoke_pid"),
                    format!("{pid}"),
                ));
                ok(Value::Map(vec![
                    (String::from("pid"), Value::U64(pid)),
                    (String::from("revoked_count"), Value::U64(1)),
                ]))
            }
            ("net", "list_app_policies") => ok(Value::Map(vec![
                (String::from("total_allowed"), Value::U64(3)),
                (String::from("total_blocked"), Value::U64(2)),
                (
                    String::from("policies"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("target"), Value::Str(String::from("mcp"))),
                        (String::from("kind"), Value::Str(String::from("role"))),
                        (String::from("policy"), Value::Str(String::from("deny"))),
                        (String::from("host"), Value::Str(String::new())),
                        (String::from("port"), Value::U64(0)),
                        (String::from("allowed"), Value::U64(0)),
                        (String::from("blocked"), Value::U64(2)),
                    ])]),
                ),
            ])),
            ("net", "set_app_policy") => {
                let target = req.arg("target").and_then(Value::as_str).unwrap_or("");
                let policy = req.arg("policy").and_then(Value::as_str).unwrap_or("");
                self.calls.push((
                    String::from("net"),
                    String::from("set_app_policy"),
                    format!("{target}:{policy}"),
                ));
                ok(Value::Map(vec![(String::from("ok"), Value::Bool(true))]))
            }
            _ => Err(RBusError::NotFound),
        }
    }

    fn clock_ticks(&self) -> u64 {
        1_000
    }

    fn sleep_briefly(&mut self) {}
}

pub(super) fn assert_scene_valid(
    nodes: &[Value],
    cmds: &[Value],
    wire_bytes: usize,
    w: u64,
    h: u64,
) {
    assert!(!nodes.is_empty(), "scene must contain semantic nodes");
    assert_eq!(
        nodes[0].get("name").and_then(Value::as_str),
        Some("Agents"),
        "root document title must be Agents"
    );
    assert!(
        wire_bytes < 32_768,
        "set_scene wire payload {wire_bytes} exceeded CALL_IN_CAP (32768)"
    );
    assert!(
        cmds.len() < 320,
        "expected compact draw cmd count < 320, got {}",
        cmds.len()
    );
    let mut interactive: Vec<(&str, u64, u64, u64, u64)> = Vec::new();
    for node in nodes {
        let nx = node.get("x").and_then(Value::as_u64).unwrap_or(0);
        let ny = node.get("y").and_then(Value::as_u64).unwrap_or(0);
        let nw = node.get("w").and_then(Value::as_u64).unwrap_or(0);
        let nh = node.get("h").and_then(Value::as_u64).unwrap_or(0);
        let name = node.get("name").and_then(Value::as_str).unwrap_or("?");
        let role = node.get("role").and_then(Value::as_str).unwrap_or("");
        assert!(
            nx + nw <= w && ny + nh <= h,
            "node '{name}' bounds ({nx},{ny},{nw},{nh}) exceed viewport {w}x{h}"
        );
        if matches!(role, "button" | "text_input") && nw > 0 && nh > 0 {
            for &(oname, ox, oy, ow, oh) in &interactive {
                let sep_x = nx + nw <= ox || ox + ow <= nx;
                let sep_y = ny + nh <= oy || oy + oh <= ny;
                assert!(
                    sep_x || sep_y,
                    "interactive controls '{name}' ({nx},{ny},{nw},{nh}) and '{oname}' ({ox},{oy},{ow},{oh}) overlap in {w}x{h}"
                );
            }
            interactive.push((name, nx, ny, nw, nh));
        }
    }
}
