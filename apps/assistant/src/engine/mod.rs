// SPDX-License-Identifier: Apache-2.0
//! Modular, step-driven non-blocking agent engine for the RusticOS internal assistant.
//!
//! Decoupled from windowing and scene rendering in [`crate::app`] so the UI polls input
//! every tick, renders live streaming deltas and budgets, and responds immediately to
//! `[Cancel]` and `[Resume]`.

pub mod budget;
pub mod prompt;
pub mod turn;

#[cfg(test)]
mod tests;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, RBusError, Value};

use crate::app::{AssistantBus, AssistantConfig};
use crate::client::{EndpointSpec, ToolCall};
use crate::providers::{AgentMessage, LlmProvider};
use crate::tools::{MissionContext, PendingApproval, execute_os_tool};

pub use budget::{
    BudgetExceeded, DEFAULT_MAX_SECONDS, DEFAULT_MAX_TOKENS, DEFAULT_MAX_TURNS, TICKS_PER_SEC,
    TurnBudget,
};
pub use prompt::{
    ASSISTANT_CONFIG_PATH, ASSISTANT_MODEL_PATH, UNTRUSTED_DATA_RULE, build_system_prompt,
    parse_persisted_model, resolve_model, tool_returns_untrusted_data, wrap_untrusted_data,
};
pub use turn::{BusToolAdapter, EngineStepResult, PauseReason, TurnPhase};

const MAX_TRANSCRIPT_LINES: usize = 24;
const MAX_HISTORY_ITEMS: usize = 24;

/// Decoupled agent loop state owned by the assistant UI controller (or tests directly).
pub struct AssistantEngine {
    pub provider: LlmProvider,
    pub model: String,
    pub model_explicit: bool,
    pub endpoint: EndpointSpec,
    pub ip: Option<String>,
    pub offline_fixture: bool,
    pub budget: TurnBudget,
    pub phase: TurnPhase,
    pub history: Vec<AgentMessage>,
    pub transcript: Vec<String>,
    pub mission: MissionContext,
    pub pending: Option<PendingApproval>,
    pub status_line: String,
    pub snap_seq: u64,
    pub prompts_sent: usize,
    pub approved_mutations: usize,
    pub streamed_chunks: usize,
}

impl AssistantEngine {
    /// Creates a new decoupled engine initialized from `config` and optional persisted model config.
    pub fn new(config: &AssistantConfig, persisted_model: Option<&str>) -> Self {
        let model_explicit = config.model.is_some();
        let model = resolve_model(config.model.as_deref(), persisted_model, config.provider);
        let intro = if config.offline_fixture {
            String::from("Offline mock fixture mode enabled (explicit opt-in)")
        } else if config.endpoint.use_vsock {
            format!("Connected via vsock://local ({model})")
        } else {
            format!(
                "Connected [{} / {model}] https://{}:{}{}",
                config.provider.label(),
                config.endpoint.host,
                config.endpoint.port,
                config.endpoint.path
            )
        };
        Self {
            provider: config.provider,
            model,
            model_explicit,
            endpoint: config.endpoint.clone(),
            ip: config.ip.clone(),
            offline_fixture: config.offline_fixture,
            budget: TurnBudget::new(config.max_turns, config.max_seconds, config.max_tokens),
            phase: TurnPhase::Idle,
            history: Vec::new(),
            transcript: vec![
                intro,
                String::from("20-tool RusticOS Copilot: edits stage in CoW Missions or Guard."),
            ],
            mission: MissionContext::default(),
            pending: None,
            status_line: format!(
                "Ready [{}] — type prompt and click Send",
                config.provider.label()
            ),
            snap_seq: 0,
            prompts_sent: 0,
            approved_mutations: 0,
            streamed_chunks: 0,
        }
    }

    /// Attempts to read persisted model configuration from `/etc/assistant/model.txt` or
    /// `/etc/assistant/config` over VFS (ignoring missing/denied errors cleanly).
    pub fn load_persisted_model(bus: &mut impl AssistantBus) -> Option<String> {
        for path in [ASSISTANT_MODEL_PATH, ASSISTANT_CONFIG_PATH] {
            let req = CallRequest {
                service: String::from("vfs"),
                action: String::from("read"),
                resource: String::from(path),
                args: vec![(String::from("path"), Value::Str(String::from(path)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            if let Ok(resp) = bus.call(&req)
                && resp.status.is_ok()
                && let Some(text) = resp.payload.get("content").and_then(Value::as_str)
                && let Some(model) = parse_persisted_model(text)
            {
                return Some(model);
            }
        }
        None
    }

    /// Returns `true` when the engine has an in-flight turn step to advance.
    pub fn is_active(&self) -> bool {
        matches!(
            self.phase,
            TurnPhase::StartingRequest
                | TurnPhase::Streaming { .. }
                | TurnPhase::ExecutingTools { .. }
        )
    }

    /// Returns `true` when the turn is paused (cancelled or budget exceeded) and resumable.
    pub fn is_paused(&self) -> bool {
        matches!(self.phase, TurnPhase::Paused(_))
    }

    /// Short human-readable phase label for UI rendering.
    pub fn phase_label(&self) -> &'static str {
        match self.phase {
            TurnPhase::Idle => "Idle",
            TurnPhase::StartingRequest => "Sending",
            TurnPhase::Streaming { headers_ready, .. } => {
                if headers_ready {
                    "Streaming"
                } else {
                    "Waiting"
                }
            }
            TurnPhase::ExecutingTools { .. } => "Running Tools",
            TurnPhase::WaitingApproval => "Awaiting Guard",
            TurnPhase::Paused(_) => "Paused",
            TurnPhase::Completed => "Ready",
            TurnPhase::Failed(_) => "Error",
        }
    }

    /// Queues a new user prompt and transitions into [`TurnPhase::StartingRequest`] without blocking.
    pub fn start_prompt(&mut self, raw_prompt: &str, now_tick: u64) -> bool {
        let prompt = raw_prompt.trim();
        if prompt.is_empty() {
            self.status_line = String::from("Enter a prompt first");
            return false;
        }
        self.prompts_sent += 1;
        let prompt_owned = String::from(prompt);
        self.push_line(format!("You: {prompt_owned}"));
        self.history.push(AgentMessage::User(prompt_owned));
        self.trim_history();
        self.budget.reset_and_start(now_tick);
        self.phase = TurnPhase::StartingRequest;
        self.status_line = format!("Starting {} [{}]...", self.provider.label(), self.model);
        true
    }

    /// Immediately cancels an active turn (leaving conversation history intact for `[Resume]`).
    pub fn cancel(&mut self, now_tick: u64) -> bool {
        if !self.is_active() {
            self.status_line = String::from("No active turn to cancel");
            return false;
        }
        self.pause_with(PauseReason::UserCancelled, now_tick);
        true
    }

    /// Resumes a paused/cancelled turn (extending exhausted budget ceilings if needed).
    pub fn resume(&mut self, now_tick: u64) -> bool {
        if !matches!(self.phase, TurnPhase::Paused(_)) {
            self.status_line = String::from("No paused turn to resume");
            return false;
        }
        self.budget.resume(now_tick);
        self.phase = TurnPhase::StartingRequest;
        self.push_line(String::from("[Resumed] Continuing conversation..."));
        self.status_line = format!(
            "Resumed {} [{}] ({})",
            self.provider.label(),
            self.model,
            self.budget.format_summary()
        );
        true
    }

    /// Switches active provider cleanly: updates default model if not explicitly pinned,
    /// and switches away from another provider's canonical host so credentials never cross hosts.
    pub fn switch_provider(&mut self, next: LlmProvider, now_tick: u64) {
        if self.is_active() {
            self.budget.pause(now_tick);
            self.phase = TurnPhase::Paused(PauseReason::UserCancelled);
        }
        let prev = self.provider;
        self.provider = next;
        if !self.model_explicit || LlmProvider::is_any_default_model(&self.model) {
            self.model = String::from(next.default_model());
        }
        // If current endpoint belongs to another provider's canonical host (or vsock),
        // switch endpoint to the new provider's canonical endpoint and drop pinned fixture IP.
        if prev != next
            && (prev.matches_canonical_host(&self.endpoint.host) || self.endpoint.use_vsock)
        {
            self.endpoint = next.default_endpoint(&self.model);
            self.ip = None;
        }
        self.status_line = format!("Provider switched: {} [{}]", next.label(), self.model);
    }

    /// Clears chat transcript, conversation history, and active turn state.
    pub fn clear_chat(&mut self, now_tick: u64) {
        self.budget.pause(now_tick);
        self.phase = TurnPhase::Idle;
        self.transcript.clear();
        self.history.clear();
        self.pending = None;
        self.status_line = format!(
            "Conversation cleared [{} / {}]",
            self.provider.label(),
            self.model
        );
    }

    /// Retries a queued human-approval mutation once approved in Agent Guard.
    pub fn apply_approved(&mut self, bus: &mut impl AssistantBus) {
        let Some(pending) = self.pending.clone() else {
            self.status_line = String::from("No pending approved action");
            return;
        };
        match bus.call(&pending.req) {
            Ok(resp) if resp.status.is_ok() => {
                self.pending = None;
                self.approved_mutations += 1;
                self.push_line(format!("Approved #{}: {}", pending.id, pending.effect));
                self.status_line = format!("Applied {}", pending.effect);
                if matches!(self.phase, TurnPhase::WaitingApproval) {
                    self.phase = TurnPhase::Completed;
                }
            }
            Ok(resp) if resp.status == Err(RBusError::ConfirmationRequired) => {
                self.status_line = format!("Still waiting approval #{} in Agent Guard", pending.id);
            }
            Ok(resp) => {
                let err = resp.status.err().map_or("denied", RBusError::as_str);
                self.pending = None;
                self.push_line(format!("Action #{} rejected: {err}", pending.id));
                self.status_line = format!("Action rejected: {err}");
                if matches!(self.phase, TurnPhase::WaitingApproval) {
                    self.phase =
                        TurnPhase::Failed(format!("Approval #{} rejected: {err}", pending.id));
                }
            }
            Err(err) => {
                self.status_line = format!("Apply IPC error: {}", err.as_str());
            }
        }
    }

    /// Runs the quick desktop window inspector button action.
    pub fn inspect_desktop_ui(&mut self, bus: &mut impl AssistantBus) {
        let out = execute_os_tool(&ToolCall::UiWindows, &mut self.mission, bus);
        self.push_line(out.trace_line);
        self.status_line = out.status;
    }

    pub(crate) fn push_line(&mut self, line: String) {
        if self.transcript.len() >= MAX_TRANSCRIPT_LINES {
            self.transcript.remove(0);
        }
        self.transcript.push(line);
    }

    pub(crate) fn update_streaming_line(&mut self, idx: usize, text: &str) {
        let formatted = format!("AI: {text}");
        if idx < self.transcript.len() {
            self.transcript[idx] = formatted;
        } else {
            self.push_line(formatted);
        }
    }

    pub(crate) fn trim_history(&mut self) {
        while self.history.len() > MAX_HISTORY_ITEMS {
            self.history.remove(0);
        }
    }
}
