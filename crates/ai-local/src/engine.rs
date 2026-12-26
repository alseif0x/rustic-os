// SPDX-License-Identifier: Apache-2.0
//! High-level offline inference and CoW mission planning API over the Q8 MLP.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::model::{
    HIDDEN_DIM, INPUT_DIM, Intent, MACS_PER_INFER, NUM_INTENTS, PARAM_COUNT, extract_features,
    forward_q8,
};

/// Engine identifier reported by `ai.info` and `ai.infer`.
pub const ENGINE_NAME: &str = "rustic-ai-local-q8";
/// Quantization format tag (`Q8_0`: 8-bit signed weights, 32-bit integer accumulation).
pub const QUANT_FORMAT: &str = "Q8_0";

/// Static model metadata returned by [`model_info`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAiModelInfo {
    pub engine: &'static str,
    pub quant_format: &'static str,
    pub params: usize,
    pub input_dim: usize,
    pub hidden_dim: usize,
    pub intents: usize,
    pub macs_per_infer: usize,
    pub offline: bool,
}

/// Deterministic offline inference output returned by [`infer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAiInference {
    pub intent: Intent,
    pub confidence_pct: u8,
    pub reply: String,
    pub suggested_tool: Option<String>,
    pub tokens_generated: usize,
    pub macs: usize,
    pub quant_format: &'static str,
    pub offline: bool,
}

/// Structured CoW mission plan returned by [`plan_mission`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalMissionPlan {
    pub goal: String,
    pub scope: String,
    pub intent: Intent,
    pub confidence_pct: u8,
    pub steps: Vec<String>,
    pub summary: String,
    pub macs: usize,
}

/// Returns metadata describing the embedded quantized Q8 on-device model.
pub const fn model_info() -> LocalAiModelInfo {
    LocalAiModelInfo {
        engine: ENGINE_NAME,
        quant_format: QUANT_FORMAT,
        params: PARAM_COUNT,
        input_dim: INPUT_DIM,
        hidden_dim: HIDDEN_DIM,
        intents: NUM_INTENTS,
        macs_per_infer: MACS_PER_INFER,
        offline: true,
    }
}

fn first_path_hint(prompt: &str) -> Option<&str> {
    prompt
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| matches!(c, ',' | '.' | ';' | ':' | '"' | '\'' | ')')))
        .find(|w| w.starts_with('/') && w.len() > 1 && w.len() <= 96)
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn build_reply_and_tool(intent: Intent, prompt: &str) -> (String, Option<String>) {
    let path = first_path_hint(prompt).unwrap_or("/work");
    match intent {
        Intent::MissionPlan => (
            format!(
                "Stage workspace edits inside a CoW mission on {path}: create a pre-snapshot via `mission create`, stage changes with `mission step`, review `mission diff`, then approve merge in Agent Guard."
            ),
            Some(String::from("mission.create")),
        ),
        Intent::FileInspect => {
            if contains_ascii_ci(prompt, "search") || contains_ascii_ci(prompt, "index") {
                (
                    format!(
                        "Query the local workspace index over {path} via `index search` (vault-excluded) or inspect directory entries with `vfs.list`."
                    ),
                    Some(String::from("index.search")),
                )
            } else {
                (
                    format!(
                        "Inspect files under {path} using scoped `vfs.list` / `vfs.read` over RBus; take a CoW snapshot before mutating live files."
                    ),
                    Some(String::from("vfs.list")),
                )
            }
        }
        Intent::SystemDiag => {
            if !contains_ascii_ci(prompt, "telemetry")
                && (contains_ascii_ci(prompt, "power")
                    || contains_ascii_ci(prompt, "acpi")
                    || contains_ascii_ci(prompt, "battery")
                    || contains_ascii_ci(prompt, "thermal"))
            {
                (
                    String::from(
                        "Inspect live ACPI power, thermal zones, HWP mode, and S3 readiness via `power status` (`sys.power_info`) or launch `hwdiag`.",
                    ),
                    Some(String::from("sys.power_info")),
                )
            } else {
                (
                    String::from(
                        "Check live CPU, physical frames, heap pages, drivers, and TPM/ACPI state via `sys.telemetry` (`top`, `mem`, `tpm status`, or `hwdiag`).",
                    ),
                    Some(String::from("sys.telemetry")),
                )
            }
        }
        Intent::SecurityAudit => (
            String::from(
                "Audit ADR-0002 capability grants, Agent Guard approvals, ChaCha20 `/vault` lock state, and `/var/audit.log` via `audit.tail` (`grants`, `approvals`, `vault status`).",
            ),
            Some(String::from("audit.tail")),
        ),
        Intent::NetworkDiag => {
            if contains_ascii_ci(prompt, "dns")
                || contains_ascii_ci(prompt, "tls")
                || contains_ascii_ci(prompt, "https")
                || contains_ascii_ci(prompt, "doh")
            {
                (
                    String::from(
                        "Check capability-scoped TLS 1.3 / HTTP/2 pools, DNS cache, and DoH settings via `net stats` and `net info` (`net.stats`).",
                    ),
                    Some(String::from("net.stats")),
                )
            } else {
                (
                    String::from(
                        "Inspect VT-d driver-domain Wi-Fi, Bluetooth HCI, DHCP, and egress allowlists via `wifi status` (`net.wifi_status`), `bt status`, and `net info`.",
                    ),
                    Some(String::from("net.wifi_status")),
                )
            }
        }
        Intent::UiAssist => (
            String::from(
                "Adjust SemanticTree accessibility (WCAG high contrast, screen reader, magnifier), HiDPI scale (`100|150|200`), or monitors via `ui a11y` / `ui scale` (`ui.a11y_status`).",
            ),
            Some(String::from("ui.a11y_status")),
        ),
        Intent::CodeBuild => (
            format!(
                "Build native Ring-3 C programs with `cc <src.c> -o <out.elf>`, run static-PIE Linux binaries via `linux-run`, or inspect artifacts in {path} via `vfs.list`."
            ),
            Some(String::from("vfs.list")),
        ),
        Intent::GeneralHelp => (
            String::from(
                "RusticOS offline Q8 local AI ready. Try `ai info`, `ai infer <prompt>`, `ai plan <goal>`, or ask about CoW missions, `/work` files, telemetry, security audits, networking, accessibility, or building code.",
            ),
            None,
        ),
    }
}

/// Runs pure `#![no_std]` on-device quantized Q8 inference on `prompt` and optional `context`.
pub fn infer(prompt: &str, context: Option<&str>) -> LocalAiInference {
    let features = extract_features(prompt, context);
    let out = forward_q8(&features);
    let (reply, suggested_tool) = build_reply_and_tool(out.intent, prompt);
    let tokens_generated = reply.split_whitespace().count();
    LocalAiInference {
        intent: out.intent,
        confidence_pct: out.confidence_pct,
        reply,
        suggested_tool,
        tokens_generated,
        macs: out.macs,
        quant_format: QUANT_FORMAT,
        offline: true,
    }
}

/// Generates a structured Copy-on-Write mission plan for `goal` scoped to `scope`.
pub fn plan_mission(goal: &str, scope: &str) -> LocalMissionPlan {
    let clean_goal = goal.trim();
    let effective_goal = if clean_goal.is_empty() {
        "Inspect and verify workspace state"
    } else {
        clean_goal
    };
    let clean_scope = scope.trim();
    let effective_scope = if clean_scope.is_empty() {
        "/work"
    } else {
        clean_scope
    };

    let features = extract_features(effective_goal, Some(effective_scope));
    let out = forward_q8(&features);

    let domain_step = match out.intent {
        Intent::MissionPlan => format!(
            "Stage bounded edits inside CoW mission overlay under {effective_scope} via `mission.step`"
        ),
        Intent::FileInspect => format!(
            "List and index target files under {effective_scope} via `vfs.list` and `index.search`"
        ),
        Intent::SystemDiag => String::from(
            "Collect live `sys.telemetry` and `sys.power_info` diagnostics and stage report in mission",
        ),
        Intent::SecurityAudit => String::from(
            "Inspect `audit.tail` and active ADR-0002 grants without accessing locked `/vault` secrets",
        ),
        Intent::NetworkDiag => String::from(
            "Capture `net.wifi_status` and `net.stats` telemetry without opening unapproved egress",
        ),
        Intent::UiAssist => String::from(
            "Verify `ui.a11y_status` and compositor SemanticTree state before updating UI config",
        ),
        Intent::CodeBuild => format!(
            "Compile and validate target ELF/WASM artifacts under {effective_scope} via `cc` / `linux-run`"
        ),
        Intent::GeneralHelp => format!(
            "Inspect {effective_scope} layout via `vfs.list` and confirm concrete target files"
        ),
    };

    let steps = vec![
        format!(
            "Create CoW mission sandbox scoped to {effective_scope} with baseline RusticFS snapshot"
        ),
        domain_step,
        format!("Review staged delta for \"{effective_goal}\" using `mission.diff`"),
        String::from(
            "Request human confirmation in Agent Guard and commit atomically via `mission.merge` (or `mission.rollback`)",
        ),
    ];

    let summary = format!(
        "Offline Q8 CoW plan ({}, {}% conf) for \"{}\" in {} ({} steps)",
        out.intent.as_str(),
        out.confidence_pct,
        effective_goal,
        effective_scope,
        steps.len()
    );

    LocalMissionPlan {
        goal: String::from(effective_goal),
        scope: String::from(effective_scope),
        intent: out.intent,
        confidence_pct: out.confidence_pct,
        steps,
        summary,
        macs: out.macs,
    }
}
