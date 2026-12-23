// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and semantic scene renderer for the graphical
//! AI Copilot (`/bin/assistant.elf`) enforcing transactional CoW snapshots and
//! `ADR-0002` `ConfirmationPolicy::Required` human approvals via Agent Guard.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_ui::{Rect, WindowChrome};

use crate::client::{EndpointSpec, ToolCall, encode_chat_request, parse_chat_response};

const DEFAULT_WIN_X: u64 = 64;
const DEFAULT_WIN_Y: u64 = 52;
const DEFAULT_WIN_W: u64 = 600;
const DEFAULT_WIN_H: u64 = 430;
const DEFAULT_MODEL: &str = "rustic-copilot";
const MAX_TRANSCRIPT_LINES: usize = 12;

pub const NODE_PROMPT_INPUT: u64 = 1;
pub const NODE_ASK: u64 = 2;
pub const NODE_APPLY_APPROVED: u64 = 3;
pub const NODE_INSPECT_UI: u64 = 4;
pub const NODE_STATUS: u64 = 5;
const NODE_LINE_BASE: u64 = 100;

const BG_COLOR: u32 = 0xFF10_1826;
const HEADER_BG: u32 = 0xFF1E_293B;
const INPUT_BG: u32 = 0xFF0B_1220;
const BORDER_COLOR: u32 = 0xFF33_4155;
const FOCUS_BORDER: u32 = 0xFF38_BDF8;
const TEXT_PRIMARY: u32 = 0xFFF1_F5F9;
const TEXT_MUTED: u32 = 0xFF94_A3B8;
const TEXT_ACCENT: u32 = 0xFF38_BDF8;
const ASK_BG: u32 = 0xFF25_63EB;
const APPLY_BG: u32 = 0xFF15_803D;
const INSPECT_BG: u32 = 0xFF47_5569;
const STATUS_BG: u32 = 0xFF09_0F1A;

/// Abstract `RBus` backend consumed by [`execute`].
pub trait AssistantBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn clock_ticks(&self) -> u64;
    fn sleep_briefly(&mut self);
}

/// Invocation parameters for `/bin/assistant.elf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantConfig {
    pub endpoint: EndpointSpec,
    pub ip: Option<String>,
    pub model: String,
    pub win_x: u64,
    pub win_y: u64,
    pub win_w: u64,
    pub win_h: u64,
    pub max_events: usize,
}

impl AssistantConfig {
    /// Parses space-separated `key=value` tokens (`url=https://... [ip=...] [model=...] [win_x=...]`).
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut endpoint = EndpointSpec {
            host: String::from("fixture.rustic.test"),
            port: 443,
            path: String::from("/v1/chat/completions"),
            use_vsock: false,
        };
        let mut ip: Option<String> = None;
        let mut model = String::from(DEFAULT_MODEL);
        let mut win_x = DEFAULT_WIN_X;
        let mut win_y = DEFAULT_WIN_Y;
        let mut win_w = DEFAULT_WIN_W;
        let mut win_h = DEFAULT_WIN_H;
        let mut max_events = 0usize;

        for tok in raw.split_whitespace() {
            let Some((k, v)) = tok.split_once('=') else {
                return Err("malformed_arg");
            };
            match k {
                "url" => endpoint = EndpointSpec::parse_https_url(v)?,
                "ip" => ip = Some(String::from(v)),
                "model" => model = String::from(v),
                "win_x" => win_x = v.parse().map_err(|_| "invalid_win_x")?,
                "win_y" => win_y = v.parse().map_err(|_| "invalid_win_y")?,
                "win_w" => win_w = v.parse().map_err(|_| "invalid_win_w")?,
                "win_h" => win_h = v.parse().map_err(|_| "invalid_win_h")?,
                "max_events" => max_events = v.parse().map_err(|_| "invalid_max_events")?,
                _ => return Err("unknown_arg"),
            }
        }
        Ok(Self {
            endpoint,
            ip,
            model,
            win_x,
            win_y,
            win_w,
            win_h,
            max_events,
        })
    }
}

/// Summary emitted when `/bin/assistant.elf` exits cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantReport {
    pub window_id: u64,
    pub prompts_sent: usize,
    pub approved_mutations: usize,
    pub events_handled: usize,
}

impl AssistantReport {
    pub fn format_line(&self) -> String {
        format!(
            "ASSISTANT ok window_id={} prompts={} mutations={} events={}\r\n",
            self.window_id, self.prompts_sent, self.approved_mutations, self.events_handled
        )
    }
}

/// Failure report emitted when `/bin/assistant.elf` cannot start or loses IPC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantFailure {
    pub stage: &'static str,
    pub reason: String,
    pub exit_code: u64,
}

impl AssistantFailure {
    pub fn format_line(&self) -> String {
        format!(
            "ASSISTANT err stage={} reason={}\r\n",
            self.stage, self.reason
        )
    }
}

#[derive(Clone, Debug)]
struct PendingMutation {
    req: CallRequest,
    path: String,
    approval_id: u64,
    snapshot: String,
}

struct AssistantState {
    client_w: u32,
    client_h: u32,
    prompt: String,
    transcript: Vec<String>,
    status_line: String,
    snap_seq: u64,
    pending: Option<PendingMutation>,
    prompts_sent: usize,
    approved_mutations: usize,
}

impl AssistantState {
    fn new(client_w: u32, client_h: u32, config: &AssistantConfig) -> Self {
        let intro = if config.endpoint.use_vsock {
            String::from("Connected via zero-TCP vsock://local LLM bridge")
        } else {
            format!(
                "Connected to https://{}:{}{}",
                config.endpoint.host, config.endpoint.port, config.endpoint.path
            )
        };
        Self {
            client_w,
            client_h,
            prompt: String::from("Update /work/welcome.txt with M14 AI note"),
            transcript: vec![
                intro,
                String::from("Mutations auto-snapshot /work and require Agent Guard approval."),
            ],
            status_line: String::from("Ready — type prompt and click Ask AI"),
            snap_seq: 0,
            pending: None,
            prompts_sent: 0,
            approved_mutations: 0,
        }
    }

    fn push_line(&mut self, line: String) {
        if self.transcript.len() >= MAX_TRANSCRIPT_LINES {
            self.transcript.remove(0);
        }
        self.transcript.push(line);
    }

    fn inspect_desktop_ui(&mut self, bus: &mut impl AssistantBus) {
        let req = ui_req("windows", Vec::new());
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let wins = resp
                    .payload
                    .get("windows")
                    .and_then(Value::as_list)
                    .unwrap_or(&[]);
                let mut titles = Vec::new();
                for w in wins {
                    if let Some(t) = w.get("title").and_then(Value::as_str) {
                        titles.push(t);
                    }
                }
                let joined = titles.join(", ");
                self.push_line(format!("UI windows ({}): {}", wins.len(), joined));
                self.status_line = format!("Inspected {} open semantic windows", wins.len());
            }
            _ => {
                self.status_line = String::from("ui.windows unavailable");
            }
        }
    }

    fn ask_llm(&mut self, config: &AssistantConfig, bus: &mut impl AssistantBus) {
        let prompt = self.prompt.trim();
        if prompt.is_empty() {
            self.status_line = String::from("Enter a prompt first");
            return;
        }
        self.prompts_sent += 1;
        let prompt_owned = String::from(prompt);
        self.push_line(format!("You: {prompt_owned}"));

        let body = encode_chat_request(&config.model, &prompt_owned, "workspace=/work");
        let req = if config.endpoint.use_vsock {
            CallRequest {
                service: String::from("llm"),
                action: String::from("complete"),
                resource: String::from("service:llm"),
                args: vec![(String::from("body"), Value::Str(body))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            }
        } else {
            let mut args = vec![
                (
                    String::from("host"),
                    Value::Str(config.endpoint.host.clone()),
                ),
                (
                    String::from("port"),
                    Value::U64(u64::from(config.endpoint.port)),
                ),
                (
                    String::from("path"),
                    Value::Str(config.endpoint.path.clone()),
                ),
                (String::from("body"), Value::Str(body)),
            ];
            if let Some(ref ip) = config.ip {
                args.push((String::from("ip"), Value::Str(ip.clone())));
            }
            CallRequest {
                service: String::from("net"),
                action: String::from("https_post"),
                resource: String::from("service:net"),
                args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            }
        };
        let resp = match bus.call(&req) {
            Ok(r) => r,
            Err(err) => {
                self.status_line = format!("LLM call error: {}", err.as_str());
                return;
            }
        };
        if let Err(err) = resp.status {
            let detail = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| err.as_str());
            self.status_line = format!("LLM denied/failed: {detail}");
            return;
        }
        let status_code = resp
            .payload
            .get("status")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let resp_body = resp
            .payload
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("");
        if status_code != 200 {
            self.status_line = format!("LLM HTTP status {status_code}");
            return;
        }

        let parsed = match parse_chat_response(resp_body) {
            Ok(p) => p,
            Err(reason) => {
                self.status_line = format!("LLM parse error: {reason}");
                return;
            }
        };
        if !parsed.reply.is_empty() {
            self.push_line(format!("AI: {}", parsed.reply));
        }

        match parsed.tool {
            None => {
                self.status_line = String::from("AI reply complete (no tool call)");
            }
            Some(ToolCall::VfsRead { path }) => self.exec_read(&path, bus),
            Some(ToolCall::UiWindows) => self.inspect_desktop_ui(bus),
            Some(ToolCall::UiTree { window_id }) => self.exec_ui_tree(window_id, bus),
            Some(ToolCall::SnapDiff { from }) => self.exec_snap_diff(&from, bus),
            Some(ToolCall::IndexSearch { query }) => self.exec_index_search(&query, bus),
            Some(ToolCall::BranchStage {
                branch,
                path,
                content,
            }) => self.exec_branch_stage(&branch, &path, &content, bus),
            Some(ToolCall::VfsWrite { path, content }) => {
                self.exec_transactional_write(&path, &content, bus);
            }
        }
    }

    fn exec_read(&mut self, path: &str, bus: &mut impl AssistantBus) {
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("read"),
            resource: String::from(path),
            args: vec![(String::from("path"), Value::Str(String::from(path)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let text = resp
                    .payload
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let first_line = text.lines().next().unwrap_or("");
                self.push_line(format!("Read {path}: {first_line}"));
                self.status_line = format!("Read {path} ({} bytes)", text.len());
            }
            Ok(resp) => {
                let err = resp.status.err().map_or("failed", RBusError::as_str);
                self.status_line = format!("vfs.read {path} failed: {err}");
            }
            Err(err) => {
                self.status_line = format!("vfs.read IPC error: {}", err.as_str());
            }
        }
    }

    fn exec_ui_tree(&mut self, window_id: u64, bus: &mut impl AssistantBus) {
        let req = ui_req(
            "tree",
            vec![(String::from("window_id"), Value::U64(window_id))],
        );
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let count = resp
                    .payload
                    .get("nodes")
                    .and_then(Value::as_list)
                    .map_or(0, <[Value]>::len);
                self.push_line(format!("UI tree win={window_id}: {count} semantic nodes"));
                self.status_line = format!("Inspected win={window_id} ({count} nodes)");
            }
            _ => {
                self.status_line = format!("ui.tree win={window_id} failed");
            }
        }
    }

    fn exec_snap_diff(&mut self, from: &str, bus: &mut impl AssistantBus) {
        let req = CallRequest {
            service: String::from("snap"),
            action: String::from("diff"),
            resource: String::from("/work"),
            args: vec![(String::from("from"), Value::Str(String::from(from)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let count = resp
                    .payload
                    .get("entries")
                    .and_then(Value::as_list)
                    .map_or(0, <[Value]>::len);
                self.push_line(format!("Diff from {from}: {count} changed entries"));
                self.status_line = format!("Diff {from}: {count} changes");
            }
            _ => {
                self.status_line = format!("snap.diff {from} failed");
            }
        }
    }

    fn exec_index_search(&mut self, query: &str, bus: &mut impl AssistantBus) {
        let req = CallRequest {
            service: String::from("index"),
            action: String::from("search"),
            resource: String::from("/work"),
            args: vec![
                (String::from("query"), Value::Str(String::from(query))),
                (String::from("path"), Value::Str(String::from("/work"))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let hits = resp
                    .payload
                    .get("hits")
                    .and_then(Value::as_list)
                    .unwrap_or(&[]);
                let top = hits
                    .first()
                    .and_then(|h| h.get("path"))
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                self.push_line(format!("Index '{query}': {} hits (top={top})", hits.len()));
                self.status_line = format!("Search '{query}': {} hits", hits.len());
            }
            _ => {
                self.status_line = format!("index.search '{query}' failed");
            }
        }
    }

    fn exec_branch_stage(
        &mut self,
        branch: &str,
        path: &str,
        content: &str,
        bus: &mut impl AssistantBus,
    ) {
        let create_req = CallRequest {
            service: String::from("branch"),
            action: String::from("create"),
            resource: String::from("/work"),
            args: vec![
                (String::from("name"), Value::Str(String::from(branch))),
                (String::from("scope"), Value::Str(String::from("/work"))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let _ = bus.call(&create_req);

        let write_req = CallRequest {
            service: String::from("branch"),
            action: String::from("write"),
            resource: String::from(path),
            args: vec![
                (String::from("branch"), Value::Str(String::from(branch))),
                (String::from("path"), Value::Str(String::from(path))),
                (String::from("content"), Value::Str(String::from(content))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&write_req) {
            Ok(resp) if resp.status.is_ok() => {
                self.push_line(format!(
                    "Staged {path} in branch '{branch}' (review in Agent Guard)"
                ));
                self.status_line = format!("Staged in branch {branch}");
            }
            Ok(resp) => {
                let err = resp.status.err().map_or("denied", RBusError::as_str);
                self.status_line = format!("Branch stage blocked: {err}");
            }
            Err(err) => {
                self.status_line = format!("Branch IPC error: {}", err.as_str());
            }
        }
    }

    fn exec_transactional_write(&mut self, path: &str, content: &str, bus: &mut impl AssistantBus) {
        // 1. Always take an automatic pre-action CoW snapshot before attempting a workspace write.
        self.snap_seq += 1;
        let snap_name = format!("ai-pre-{}", self.snap_seq);
        let snap_req = CallRequest {
            service: String::from("snap"),
            action: String::from("create"),
            resource: String::from("/work"),
            args: vec![(String::from("name"), Value::Str(snap_name.clone()))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let snap_ok = matches!(bus.call(&snap_req), Ok(resp) if resp.status.is_ok());
        if snap_ok {
            self.push_line(format!("Snapshot created: {snap_name}"));
        } else {
            self.push_line(format!("Warning: snapshot {snap_name} skipped"));
        }

        // 2. Submit `vfs.write` strictly with `confirmed: false` so `ConfirmationPolicy::Required`
        // queues an unforgeable ticket for Agent Guard human approval.
        let write_req = CallRequest {
            service: String::from("vfs"),
            action: String::from("write"),
            resource: String::from(path),
            args: vec![
                (String::from("path"), Value::Str(String::from(path))),
                (String::from("content"), Value::Str(String::from(content))),
            ],
            expected_version: None,
            idempotency_key: Some(self.snap_seq),
            confirmed: false,
        };

        match bus.call(&write_req) {
            Ok(resp) if resp.status.is_ok() => {
                self.approved_mutations += 1;
                self.push_line(format!("Applied vfs.write {path} (snap={snap_name})"));
                self.status_line = format!("Applied vfs.write {path} (snap={snap_name})");
            }
            Ok(resp) if resp.status == Err(RBusError::ConfirmationRequired) => {
                let approval_id = resp
                    .payload
                    .get("approval_id")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                self.push_line(format!(
                    "Approval #{approval_id} required for vfs.write {path} (snap={snap_name})"
                ));
                self.status_line = format!("Waiting approval #{approval_id} (snap={snap_name})");
                self.pending = Some(PendingMutation {
                    req: write_req,
                    path: String::from(path),
                    approval_id,
                    snapshot: snap_name,
                });
            }
            Ok(resp) => {
                let err = resp.status.err().map_or("denied", RBusError::as_str);
                self.push_line(format!("Blocked vfs.write {path}: {err}"));
                self.status_line = format!("Write blocked: {err}");
            }
            Err(err) => {
                self.status_line = format!("Write IPC error: {}", err.as_str());
            }
        }
    }

    fn apply_approved(&mut self, bus: &mut impl AssistantBus) {
        let Some(pending) = self.pending.clone() else {
            self.status_line = String::from("No pending approved action");
            return;
        };
        // Retry with `confirmed: false`: `rbus-broker` consumes the single-use ticket ONLY if
        // the human actually approved ticket `pending.approval_id` in Agent Guard / shell!
        match bus.call(&pending.req) {
            Ok(resp) if resp.status.is_ok() => {
                self.pending = None;
                self.approved_mutations += 1;
                self.push_line(format!(
                    "Approved #{}: wrote {} (snap={})",
                    pending.approval_id, pending.path, pending.snapshot
                ));
                self.status_line = format!(
                    "Applied vfs.write {} (snap={})",
                    pending.path, pending.snapshot
                );
            }
            Ok(resp) if resp.status == Err(RBusError::ConfirmationRequired) => {
                self.status_line = format!(
                    "Still waiting approval #{} in Agent Guard",
                    pending.approval_id
                );
            }
            Ok(resp) => {
                let err = resp.status.err().map_or("denied", RBusError::as_str);
                self.pending = None;
                self.push_line(format!("Action #{} rejected: {err}", pending.approval_id));
                self.status_line = format!("Action rejected: {err}");
            }
            Err(err) => {
                self.status_line = format!("Apply IPC error: {}", err.as_str());
            }
        }
    }

    fn render_scene(&self) -> (Vec<Value>, Vec<Value>) {
        let w = u64::from(self.client_w);
        let h = u64::from(self.client_h);
        let mut child_ids = vec![
            Value::U64(NODE_PROMPT_INPUT),
            Value::U64(NODE_ASK),
            Value::U64(NODE_APPLY_APPROVED),
            Value::U64(NODE_INSPECT_UI),
            Value::U64(NODE_STATUS),
        ];
        let mut cmds = vec![
            cmd_rect("fill_rect", 0, 0, w, h, BG_COLOR),
            cmd_rect("fill_rect", 0, 0, w, 34, HEADER_BG),
            cmd_text(10, 9, TEXT_PRIMARY, "RusticOS Copilot - Scoped AI"),
        ];

        // Toolbar / Prompt Input row
        let input_y = 42u64;
        let input_w = w.saturating_sub(110).max(160);
        cmds.push(cmd_rect("fill_rect", 10, input_y, input_w, 26, INPUT_BG));
        cmds.push(cmd_rect("border", 10, input_y, input_w, 26, FOCUS_BORDER));
        let max_in_chars = (input_w.saturating_sub(12) / 8).max(12) as usize;
        let prompt_clip: String = self.prompt.chars().take(max_in_chars).collect();
        cmds.push(cmd_text(16, input_y + 5, TEXT_PRIMARY, &prompt_clip));

        let ask_x = 18 + input_w;
        let ask_w = w.saturating_sub(ask_x + 10).max(76);
        cmds.push(cmd_rect("fill_rect", ask_x, input_y, ask_w, 26, ASK_BG));
        cmds.push(cmd_text(ask_x + 12, input_y + 5, TEXT_PRIMARY, "Ask AI"));

        // Action row: [Apply Approved] + [Inspect UI]
        let btn_y = 76u64;
        cmds.push(cmd_rect("fill_rect", 10, btn_y, 132, 24, APPLY_BG));
        cmds.push(cmd_text(18, btn_y + 4, TEXT_PRIMARY, "Apply Approved"));
        cmds.push(cmd_rect("fill_rect", 150, btn_y, 108, 24, INSPECT_BG));
        cmds.push(cmd_text(160, btn_y + 4, TEXT_PRIMARY, "Inspect UI"));

        // Transcript area
        let log_y = 108u64;
        let log_h = h.saturating_sub(log_y + 30);
        cmds.push(cmd_rect(
            "fill_rect",
            10,
            log_y,
            w.saturating_sub(20),
            log_h,
            INPUT_BG,
        ));
        cmds.push(cmd_rect(
            "border",
            10,
            log_y,
            w.saturating_sub(20),
            log_h,
            BORDER_COLOR,
        ));

        let max_line_chars = (w.saturating_sub(36) / 8).max(20) as usize;
        let mut line_nodes = Vec::new();
        for (idx, line) in self.transcript.iter().enumerate() {
            let y = log_y + 6 + (idx as u64) * 20;
            if y + 18 > log_y + log_h {
                break;
            }
            let color = if line.starts_with("AI:") || line.starts_with("Approved") {
                TEXT_ACCENT
            } else {
                TEXT_PRIMARY
            };
            let clipped: String = line.chars().take(max_line_chars).collect();
            cmds.push(cmd_text(16, y, color, &clipped));

            let nid = NODE_LINE_BASE + idx as u64;
            child_ids.push(Value::U64(nid));
            line_nodes.push(make_node(
                nid,
                "paragraph",
                &format!("line_{idx}"),
                line,
                "",
                false,
                (16, y, w.saturating_sub(32), 18),
                &[],
                Vec::new(),
            ));
        }

        // Status bar
        let status_y = h.saturating_sub(24);
        cmds.push(cmd_rect("fill_rect", 0, status_y, w, 24, STATUS_BG));
        cmds.push(cmd_text(10, status_y + 4, TEXT_MUTED, &self.status_line));

        let mut nodes = vec![
            make_node(
                0,
                "window",
                "RusticOS Copilot",
                &self.status_line,
                "",
                false,
                (0, 0, w, h),
                &[],
                child_ids,
            ),
            make_node(
                NODE_PROMPT_INPUT,
                "text_input",
                "prompt",
                "",
                &self.prompt,
                true,
                (10, input_y, input_w, 26),
                &["focus", "set_value", "submit"],
                Vec::new(),
            ),
            make_node(
                NODE_ASK,
                "button",
                "ask",
                "Ask AI",
                "",
                false,
                (ask_x, input_y, ask_w, 26),
                &["focus", "click"],
                Vec::new(),
            ),
            make_node(
                NODE_APPLY_APPROVED,
                "button",
                "apply_approved",
                "Apply Approved",
                "",
                false,
                (10, btn_y, 132, 24),
                &["focus", "click"],
                Vec::new(),
            ),
            make_node(
                NODE_INSPECT_UI,
                "button",
                "inspect_ui",
                "Inspect UI",
                "",
                false,
                (150, btn_y, 108, 24),
                &["focus", "click"],
                Vec::new(),
            ),
            make_node(
                NODE_STATUS,
                "label",
                "status",
                &self.status_line,
                "",
                false,
                (10, status_y + 4, w.saturating_sub(20), 18),
                &[],
                Vec::new(),
            ),
        ];
        nodes.extend(line_nodes);
        (nodes, cmds)
    }
}

/// Runs the RusticOS Copilot GUI event loop over `bus`.
pub fn execute(
    config: &AssistantConfig,
    bus: &mut impl AssistantBus,
) -> Result<AssistantReport, AssistantFailure> {
    let win_rect = Rect::new(
        i32::try_from(config.win_x).unwrap_or(0),
        i32::try_from(config.win_y).unwrap_or(0),
        u32::try_from(config.win_w).unwrap_or(DEFAULT_WIN_W as u32),
        u32::try_from(config.win_h).unwrap_or(DEFAULT_WIN_H as u32),
    );
    let client = WindowChrome::client_rect(win_rect);

    let open_req = ui_req(
        "open",
        vec![
            (
                String::from("title"),
                Value::Str(String::from("RusticOS Copilot")),
            ),
            (String::from("x"), Value::U64(config.win_x)),
            (String::from("y"), Value::U64(config.win_y)),
            (String::from("w"), Value::U64(config.win_w)),
            (String::from("h"), Value::U64(config.win_h)),
        ],
    );
    let open_resp = bus.call(&open_req).map_err(|e| AssistantFailure {
        stage: "ui_open",
        reason: String::from(e.as_str()),
        exit_code: 2,
    })?;
    if let Err(err) = open_resp.status {
        return Err(AssistantFailure {
            stage: "ui_open",
            reason: String::from(err.as_str()),
            exit_code: 2,
        });
    }
    let window_id = open_resp
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
        .ok_or_else(|| AssistantFailure {
            stage: "ui_open",
            reason: String::from("missing_window_id"),
            exit_code: 2,
        })?;

    let mut state = AssistantState::new(client.w.max(240), client.h.max(180), config);
    push_scene(window_id, &state, bus)?;

    let mut events_handled = 0usize;
    loop {
        if config.max_events > 0 && events_handled >= config.max_events {
            close_window(window_id, bus);
            break;
        }
        let poll_req = ui_req(
            "poll_event",
            vec![(String::from("window_id"), Value::U64(window_id))],
        );
        let Ok(poll_resp) = bus.call(&poll_req) else {
            break;
        };
        if poll_resp.status.is_err() {
            close_window(window_id, bus);
            break;
        }
        let has_event = poll_resp
            .payload
            .get("has_event")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_event {
            bus.sleep_briefly();
            continue;
        }

        events_handled += 1;
        let node_id = poll_resp
            .payload
            .get("node_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let action = poll_resp
            .payload
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("");
        let arg = poll_resp
            .payload
            .get("arg")
            .and_then(Value::as_str)
            .unwrap_or("");

        match action {
            "close" => {
                close_window(window_id, bus);
                break;
            }
            "resize" => {
                if let Some((w_s, h_s)) = arg.trim().split_once('x')
                    && let (Ok(nw), Ok(nh)) = (w_s.parse::<u32>(), h_s.parse::<u32>())
                {
                    state.client_w = nw.max(240);
                    state.client_h = nh.max(180);
                    let _ = push_scene(window_id, &state, bus);
                }
            }
            "set_value" if node_id == NODE_PROMPT_INPUT => {
                state.prompt = String::from(arg);
                let _ = push_scene(window_id, &state, bus);
            }
            "submit" if node_id == NODE_PROMPT_INPUT => {
                if !arg.is_empty() {
                    state.prompt = String::from(arg);
                }
                state.ask_llm(config, bus);
                let _ = push_scene(window_id, &state, bus);
            }
            "click" => {
                match node_id {
                    NODE_ASK => state.ask_llm(config, bus),
                    NODE_APPLY_APPROVED => state.apply_approved(bus),
                    NODE_INSPECT_UI => state.inspect_desktop_ui(bus),
                    _ => {}
                }
                let _ = push_scene(window_id, &state, bus);
            }
            _ => {}
        }
    }

    Ok(AssistantReport {
        window_id,
        prompts_sent: state.prompts_sent,
        approved_mutations: state.approved_mutations,
        events_handled,
    })
}

fn push_scene(
    window_id: u64,
    state: &AssistantState,
    bus: &mut impl AssistantBus,
) -> Result<(), AssistantFailure> {
    let (nodes, cmds) = state.render_scene();
    let req = ui_req(
        "set_scene",
        vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("nodes"), Value::List(nodes)),
            (String::from("cmds"), Value::List(cmds)),
        ],
    );
    let resp = bus.call(&req).map_err(|e| AssistantFailure {
        stage: "ui_scene",
        reason: String::from(e.as_str()),
        exit_code: 3,
    })?;
    if let Err(err) = resp.status {
        return Err(AssistantFailure {
            stage: "ui_scene",
            reason: String::from(err.as_str()),
            exit_code: 3,
        });
    }
    Ok(())
}

fn close_window(window_id: u64, bus: &mut impl AssistantBus) {
    let _ = bus.call(&ui_req(
        "close",
        vec![(String::from("window_id"), Value::U64(window_id))],
    ));
}

fn ui_req(action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("ui"),
        action: String::from(action),
        resource: String::from("service:ui"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn cmd_rect(kind: &str, x: u64, y: u64, w: u64, h: u64, color: u32) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(u64::from(color))),
    ])
}

fn cmd_text(x: u64, y: u64, color: u32, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(u64::from(color))),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

#[allow(clippy::too_many_arguments)]
fn make_node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    value: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
    children: Vec<Value>,
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from(role))),
        (String::from("name"), Value::Str(String::from(name))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::from(value))),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(focused)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (
            String::from("actions"),
            Value::List(
                actions
                    .iter()
                    .map(|&a| Value::Str(String::from(a)))
                    .collect(),
            ),
        ),
        (String::from("children"), Value::List(children)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    struct MockAssistantBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        approved: bool,
        snapshots: Vec<String>,
        writes: Vec<(String, String)>,
    }

    impl AssistantBus for MockAssistantBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("window_id"), Value::U64(11))]),
                    audit_seq: 1,
                }),
                ("ui", "set_scene") | ("ui", "close") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Null,
                    audit_seq: 2,
                }),
                ("ui", "windows") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("windows"),
                        Value::List(vec![Value::Map(vec![(
                            String::from("title"),
                            Value::Str(String::from("RusticOS Copilot")),
                        )])]),
                    )]),
                    audit_seq: 2,
                }),
                ("ui", "poll_event") => {
                    if let Some((node_id, action, arg)) = self.events.pop_front() {
                        if node_id == NODE_APPLY_APPROVED {
                            // Simulate human operator approving ticket #1 in Agent Guard before click.
                            self.approved = true;
                        }
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("node_id"), Value::U64(node_id)),
                                (String::from("action"), Value::Str(String::from(action))),
                                (String::from("arg"), Value::Str(String::from(arg))),
                            ]),
                            audit_seq: 3,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![(
                                String::from("has_event"),
                                Value::Bool(false),
                            )]),
                            audit_seq: 3,
                        })
                    }
                }
                ("net", "https_post") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("status"), Value::U64(200)),
                        (
                            String::from("body"),
                            Value::Str(String::from(
                                r#"{"choices":[{"message":{"content":"Writing note.","tool_calls":[{"function":{"name":"vfs.write","arguments":"{\"path\":\"/work/welcome.txt\",\"content\":\"AI Approved Update\\n\"}"}}]}}]}"#,
                            )),
                        ),
                    ]),
                    audit_seq: 4,
                }),
                ("snap", "create") => {
                    let name = req.arg("name").and_then(Value::as_str).unwrap_or("");
                    self.snapshots.push(String::from(name));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 5,
                    })
                }
                ("vfs", "write") => {
                    assert!(!req.confirmed, "Copilot must never self-confirm writes");
                    if !self.approved {
                        Ok(CallResponse {
                            status: Err(RBusError::ConfirmationRequired),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("approval_id"), Value::U64(1)),
                                (String::from("state"), Value::Str(String::from("pending"))),
                            ]),
                            audit_seq: 6,
                        })
                    } else {
                        let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                        let content = req.arg("content").and_then(Value::as_str).unwrap_or("");
                        self.writes
                            .push((String::from(path), String::from(content)));
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: Some(2),
                            payload: Value::Null,
                            audit_seq: 7,
                        })
                    }
                }
                _ => Err(RBusError::NotFound),
            }
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn sleep_briefly(&mut self) {}
    }

    #[test]
    fn copilot_takes_pre_snapshot_waits_for_guard_approval_and_applies_write() {
        let mut bus = MockAssistantBus {
            events: VecDeque::from([
                (NODE_INSPECT_UI, "click", ""),
                (NODE_ASK, "click", ""),
                (NODE_APPLY_APPROVED, "click", ""),
                (0, "close", ""),
            ]),
            approved: false,
            snapshots: Vec::new(),
            writes: Vec::new(),
        };
        let cfg = AssistantConfig::parse(
            "url=https://fixture.rustic.test:8443/v1/chat/completions ip=10.0.2.2",
        )
        .unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.window_id, 11);
        assert_eq!(report.prompts_sent, 1);
        assert_eq!(report.approved_mutations, 1);
        assert_eq!(bus.snapshots, vec![String::from("ai-pre-1")]);
        assert_eq!(
            bus.writes,
            vec![(
                String::from("/work/welcome.txt"),
                String::from("AI Approved Update\n"),
            )]
        );
    }
}
