// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` window controller and non-blocking event loop for the graphical
//! RusticOS Copilot (`/bin/assistant.elf`).
//!
//! All model turns, budget accounting, untrusted-data framing, host-bound credential
//! resolution, and canonical 20-tool execution live in [`crate::engine`], so this module
//! strictly owns configuration parsing, UI events, and scene pushing.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::{
    ShellThemeSnapshot, TextFieldOutcome, TextFieldState, encode_cmds_to_binary,
    set_scene_binary_request,
};
use rustic_ui::{Rect, WindowChrome};

use crate::client::EndpointSpec;
use crate::engine::{AssistantEngine, DEFAULT_MAX_SECONDS, DEFAULT_MAX_TOKENS, DEFAULT_MAX_TURNS};
use crate::providers::LlmProvider;
use crate::render::{
    PROMPT_PLACEHOLDER, SceneSnapshot, render_copilot_scene_with_field, sync_copilot_theme, ui_req,
};

const DEFAULT_WIN_X: u64 = 64;
const DEFAULT_WIN_Y: u64 = 52;
const DEFAULT_WIN_W: u64 = 680;
const DEFAULT_WIN_H: u64 = 460;

pub const NODE_PROMPT_INPUT: u64 = 1;
pub const NODE_ASK: u64 = 2;
pub const NODE_APPLY_APPROVED: u64 = 3;
pub const NODE_INSPECT_UI: u64 = 4;
pub const NODE_STATUS: u64 = 5;
pub const NODE_PROV_OPENAI: u64 = 6;
pub const NODE_PROV_ANTHROPIC: u64 = 7;
pub const NODE_PROV_GEMINI: u64 = 8;
pub const NODE_PROV_OLLAMA: u64 = 9;
pub const NODE_MISSION_BADGE: u64 = 10;
pub const NODE_CLEAR: u64 = 11;
pub const NODE_CANCEL: u64 = 12;
pub const NODE_RESUME: u64 = 13;
pub const NODE_BUDGET_BADGE: u64 = 14;

/// Abstract `RBus` backend consumed by [`execute`] and [`AssistantEngine`].
pub trait AssistantBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn clock_ticks(&self) -> u64;
    fn sleep_briefly(&mut self);
}

/// Invocation parameters for `/bin/assistant.elf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantConfig {
    pub endpoint: EndpointSpec,
    pub provider: LlmProvider,
    pub ip: Option<String>,
    pub model: Option<String>,
    pub offline_fixture: bool,
    pub max_turns: usize,
    pub max_seconds: u64,
    pub max_tokens: usize,
    pub win_x: u64,
    pub win_y: u64,
    pub win_w: u64,
    pub win_h: u64,
    pub max_events: usize,
}

impl AssistantConfig {
    /// Parses space-separated `key=value` tokens:
    /// `url=https://... [provider=...] [ip=...] [model=...] [max_turns=...] [max_seconds=...] [max_tokens=...] [offline_fixture=1]`.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut endpoint = EndpointSpec {
            host: String::from("fixture.rustic.test"),
            port: 443,
            path: String::from("/v1/chat/completions"),
            use_vsock: false,
        };
        let mut explicit_provider: Option<LlmProvider> = None;
        let mut ip: Option<String> = None;
        let mut model: Option<String> = None;
        let mut offline_fixture = false;
        let mut max_turns = DEFAULT_MAX_TURNS;
        let mut max_seconds = DEFAULT_MAX_SECONDS;
        let mut max_tokens = DEFAULT_MAX_TOKENS;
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
                "provider" => {
                    if v.eq_ignore_ascii_case("mock") {
                        offline_fixture = true;
                        explicit_provider = Some(LlmProvider::OpenAi);
                    } else {
                        explicit_provider = Some(LlmProvider::parse(v).ok_or("invalid_provider")?);
                    }
                }
                "offline_fixture" => {
                    offline_fixture = matches!(v, "1" | "true" | "yes");
                }
                "ip" => ip = Some(String::from(v)),
                "model" => {
                    if v.trim().is_empty() {
                        return Err("invalid_model");
                    }
                    model = Some(String::from(v.trim()));
                }
                "max_turns" => {
                    max_turns = v.parse().map_err(|_| "invalid_max_turns")?;
                }
                "max_seconds" => {
                    max_seconds = v.parse().map_err(|_| "invalid_max_seconds")?;
                }
                "max_tokens" => {
                    max_tokens = v.parse().map_err(|_| "invalid_max_tokens")?;
                }
                "win_x" => win_x = v.parse().map_err(|_| "invalid_win_x")?,
                "win_y" => win_y = v.parse().map_err(|_| "invalid_win_y")?,
                "win_w" => win_w = v.parse().map_err(|_| "invalid_win_w")?,
                "win_h" => win_h = v.parse().map_err(|_| "invalid_win_h")?,
                "max_events" => max_events = v.parse().map_err(|_| "invalid_max_events")?,
                _ => return Err("unknown_arg"),
            }
        }
        let provider = explicit_provider.unwrap_or_else(|| LlmProvider::detect(&endpoint));
        Ok(Self {
            endpoint,
            provider,
            ip,
            model,
            offline_fixture,
            max_turns,
            max_seconds,
            max_tokens,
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

pub(crate) struct AssistantUiState {
    pub(crate) client_w: u32,
    pub(crate) client_h: u32,
    pub(crate) prompt_field: TextFieldState,
    pub(crate) window_focused: bool,
    pub(crate) scroll_from_bottom_px: u64,
    pub(crate) last_max_scroll_px: u64,
    pub(crate) theme: ShellThemeSnapshot,
    pub(crate) engine: AssistantEngine,
}

impl AssistantUiState {
    pub(crate) fn new(
        client_w: u32,
        client_h: u32,
        config: &AssistantConfig,
        persisted_model: Option<&str>,
    ) -> Self {
        let mut prompt_field = TextFieldState::new(PROMPT_PLACEHOLDER);
        prompt_field.focused = true;
        Self {
            client_w,
            client_h,
            prompt_field,
            window_focused: true,
            scroll_from_bottom_px: 0,
            last_max_scroll_px: 0,
            theme: ShellThemeSnapshot::default(),
            engine: AssistantEngine::new(config, persisted_model),
        }
    }

    pub(crate) fn render_scene(&mut self) -> (Vec<Value>, Vec<Value>) {
        let badge = self.engine.mission.badge_text();
        let budget_summary = self.engine.budget.format_summary();
        let mut field = core::mem::take(&mut self.prompt_field);
        let focused = self.window_focused && field.focused;
        field.focused = focused;
        let prompt_copy = field.text.clone();
        let snap = SceneSnapshot {
            client_w: self.client_w,
            client_h: self.client_h,
            provider: self.engine.provider,
            model: &self.engine.model,
            prompt: &prompt_copy,
            prompt_focused: focused,
            transcript: &self.engine.transcript,
            scroll_offset: self.scroll_from_bottom_px as usize,
            mission_id: self.engine.mission.mission_id,
            mission_badge: &badge,
            budget_summary: &budget_summary,
            phase_label: self.engine.phase_label(),
            is_active: self.engine.is_active(),
            is_paused: self.engine.is_paused(),
            status_line: &self.engine.status_line,
            theme: &self.theme,
        };
        let (nodes, cmds, max_scroll_px) = render_copilot_scene_with_field(&snap, &mut field);
        self.prompt_field = field;
        self.last_max_scroll_px = max_scroll_px;
        self.scroll_from_bottom_px = self.scroll_from_bottom_px.min(max_scroll_px);
        (nodes, cmds)
    }

    fn submit_prompt(&mut self, now: u64) {
        let raw = self.prompt_field.text.trim();
        if raw.is_empty()
            && self.engine.prompts_sent == 0
            && self
                .engine
                .endpoint
                .host
                .eq_ignore_ascii_case("fixture.rustic.test")
        {
            let _ = self
                .engine
                .start_prompt("Check /work/welcome.txt status", now);
            self.scroll_from_bottom_px = 0;
            return;
        }
        let owned = String::from(raw);
        if self.engine.start_prompt(&owned, now) {
            self.prompt_field.set_text("");
            self.scroll_from_bottom_px = 0;
        }
    }
}

fn clipboard_get(bus: &mut impl AssistantBus) -> Option<String> {
    let resp = bus.call(&ui_req("clipboard_get", Vec::new())).ok()?;
    if resp.status.is_err() {
        return None;
    }
    resp.payload
        .get("text")
        .and_then(Value::as_str)
        .map(String::from)
}

fn clipboard_set(bus: &mut impl AssistantBus, text: &str) {
    let _ = bus.call(&ui_req(
        "clipboard_set",
        vec![(String::from("text"), Value::Str(String::from(text)))],
    ));
}

fn dispatch_prompt_field(
    field: &mut TextFieldState,
    action: &str,
    arg: &str,
    bus: &mut impl AssistantBus,
) -> TextFieldOutcome {
    let needs_clip = matches!(action, "paste" | "clipboard_paste")
        || (matches!(action, "key" | "key_down" | "shortcut")
            && arg.to_ascii_lowercase().ends_with("ctrl+v"));
    let pre_clip = if (needs_clip && arg.is_empty())
        || (needs_clip && action != "paste" && action != "clipboard_paste")
    {
        clipboard_get(bus)
    } else {
        None
    };
    let mut copied: Option<String> = None;
    let out = field.handle_action(
        action,
        arg,
        || pre_clip.clone(),
        |s| copied = Some(String::from(s)),
    );
    if let Some(c) = copied {
        clipboard_set(bus, &c);
    }
    out
}

/// Runs the non-blocking RusticOS Copilot GUI event loop over `bus`.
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

    let persisted_model = if config.model.is_none() {
        AssistantEngine::load_persisted_model(bus)
    } else {
        None
    };
    let mut state = AssistantUiState::new(
        client.w.max(280),
        client.h.max(220),
        config,
        persisted_model.as_deref(),
    );
    sync_copilot_theme(bus, &mut state.theme);
    push_scene(window_id, &mut state, bus)?;

    let mut events_handled = 0usize;
    let mut idle_polls = 0u32;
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

        if has_event {
            idle_polls = 0;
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
            let now = bus.clock_ticks();

            let mut scene_dirty = false;
            match action {
                "close" => {
                    close_window(window_id, bus);
                    break;
                }
                "shell_config_changed" => {
                    let _ = sync_copilot_theme(bus, &mut state.theme);
                    scene_dirty = true;
                }
                "resize" => {
                    if let Some((w_s, h_s)) = arg.trim().split_once('x')
                        && let (Ok(nw), Ok(nh)) = (w_s.parse::<u32>(), h_s.parse::<u32>())
                    {
                        state.client_w = nw.max(280);
                        state.client_h = nh.max(220);
                        scene_dirty = true;
                    }
                }
                "window_blur" => {
                    if state.window_focused || state.prompt_field.focused {
                        state.window_focused = false;
                        state.prompt_field.focused = false;
                        state.prompt_field.anchor = None;
                        scene_dirty = true;
                    }
                }
                "focus_changed" => {
                    let fid = arg.trim().parse::<u64>().unwrap_or(0);
                    let was_unfocused = !state.window_focused;
                    state.window_focused = fid != 0;
                    let next = fid == NODE_PROMPT_INPUT;
                    if next != state.prompt_field.focused {
                        state.prompt_field.focused = next;
                        if !next {
                            state.prompt_field.anchor = None;
                        }
                        scene_dirty = true;
                    }
                    if state.window_focused
                        && was_unfocused
                        && sync_copilot_theme(bus, &mut state.theme)
                    {
                        scene_dirty = true;
                    }
                }
                "scroll" | "scroll_up" | "scroll_down" | "page_up" | "page_down" => {
                    let max_off = state.last_max_scroll_px;
                    let step = 48u64;
                    let page = u64::from(state.client_h).saturating_sub(200).max(96);
                    let prev = state.scroll_from_bottom_px;
                    match action {
                        "scroll" => {
                            if let Ok(delta) = arg.trim().parse::<i64>() {
                                if delta > 0 {
                                    state.scroll_from_bottom_px = state
                                        .scroll_from_bottom_px
                                        .saturating_add(delta.unsigned_abs().saturating_mul(step))
                                        .min(max_off);
                                } else if delta < 0 {
                                    state.scroll_from_bottom_px = state
                                        .scroll_from_bottom_px
                                        .saturating_sub(delta.unsigned_abs().saturating_mul(step));
                                }
                            }
                        }
                        "scroll_up" => {
                            state.scroll_from_bottom_px = state
                                .scroll_from_bottom_px
                                .saturating_add(step)
                                .min(max_off);
                        }
                        "scroll_down" => {
                            state.scroll_from_bottom_px =
                                state.scroll_from_bottom_px.saturating_sub(step);
                        }
                        "page_up" => {
                            state.scroll_from_bottom_px = state
                                .scroll_from_bottom_px
                                .saturating_add(page)
                                .min(max_off);
                        }
                        "page_down" => {
                            state.scroll_from_bottom_px =
                                state.scroll_from_bottom_px.saturating_sub(page);
                        }
                        _ => {}
                    }
                    scene_dirty = state.scroll_from_bottom_px != prev;
                }
                "focus" | "blur" | "set_value" | "submit" | "text" | "key" | "key_down"
                | "double_click" | "triple_click" | "drag" | "paste" | "clipboard_paste"
                | "copy" | "clipboard_copy" | "cut" | "clipboard_cut" | "select_all"
                | "shortcut"
                    if node_id == NODE_PROMPT_INPUT
                        || (state.window_focused
                            && state.prompt_field.focused
                            && !matches!(
                                action,
                                "focus" | "blur" | "double_click" | "triple_click" | "drag"
                            )) =>
                {
                    if action == "submit" {
                        if !arg.is_empty() {
                            state.prompt_field.set_text(arg);
                        }
                        state.submit_prompt(now);
                        scene_dirty = true;
                    } else {
                        if action != "blur" {
                            state.window_focused = true;
                            state.prompt_field.focused = true;
                        }
                        let out = dispatch_prompt_field(&mut state.prompt_field, action, arg, bus);
                        if out == TextFieldOutcome::Submitted {
                            state.submit_prompt(now);
                            scene_dirty = true;
                        } else if out.needs_redraw() {
                            scene_dirty = true;
                        }
                    }
                }
                "click" => {
                    match node_id {
                        NODE_PROMPT_INPUT => {
                            state.window_focused = true;
                            state.prompt_field.focused = true;
                            let _ =
                                dispatch_prompt_field(&mut state.prompt_field, "click", arg, bus);
                        }
                        NODE_ASK => {
                            state.submit_prompt(now);
                        }
                        NODE_CANCEL => {
                            state.engine.cancel(now);
                        }
                        NODE_RESUME => {
                            state.engine.resume(now);
                            state.scroll_from_bottom_px = 0;
                        }
                        NODE_APPLY_APPROVED => state.engine.apply_approved(bus),
                        NODE_INSPECT_UI => state.engine.inspect_desktop_ui(bus),
                        NODE_PROV_OPENAI => state.engine.switch_provider(LlmProvider::OpenAi, now),
                        NODE_PROV_ANTHROPIC => {
                            state.engine.switch_provider(LlmProvider::Anthropic, now);
                        }
                        NODE_PROV_GEMINI => state.engine.switch_provider(LlmProvider::Gemini, now),
                        NODE_PROV_OLLAMA => state.engine.switch_provider(LlmProvider::Ollama, now),
                        NODE_CLEAR => {
                            state.engine.clear_chat(now);
                            state.scroll_from_bottom_px = 0;
                        }
                        _ => {}
                    }
                    scene_dirty = true;
                }
                _ => {}
            }
            if scene_dirty {
                let _ = push_scene(window_id, &mut state, bus);
            }
            // Do not step the engine on the same tick as a Cancel/Clear click.
            if !state.engine.is_active() {
                continue;
            }
        }

        if state.engine.is_active() {
            let step = state.engine.step(bus);
            if step.dirty {
                state.scroll_from_bottom_px = 0;
                let _ = push_scene(window_id, &mut state, bus);
            }
            if !has_event && step.wait_for_io {
                bus.sleep_briefly();
            }
        } else {
            idle_polls = idle_polls.saturating_add(1);
            if idle_polls >= 24 {
                idle_polls = 0;
                if sync_copilot_theme(bus, &mut state.theme) {
                    let _ = push_scene(window_id, &mut state, bus);
                }
            }
            bus.sleep_briefly();
        }
    }

    Ok(AssistantReport {
        window_id,
        prompts_sent: state.engine.prompts_sent,
        approved_mutations: state.engine.approved_mutations,
        events_handled,
    })
}

fn push_scene(
    window_id: u64,
    state: &mut AssistantUiState,
    bus: &mut impl AssistantBus,
) -> Result<(), AssistantFailure> {
    let (nodes, cmds) = state.render_scene();
    let bin = encode_cmds_to_binary(&cmds);
    let req = set_scene_binary_request(window_id, nodes, bin);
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

#[cfg(test)]
#[path = "tests_v6.rs"]
mod tests_v6;
