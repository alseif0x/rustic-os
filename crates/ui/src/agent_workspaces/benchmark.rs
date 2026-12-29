// SPDX-License-Identifier: Apache-2.0
//! Deterministic `#![no_std]` contention and semantic-vs-virtual-pointer dispatch benchmark
//! (`#254`).
//!
//! Runs continuous human typing inside a human editor alongside TWO concurrent agent workers
//! operating separate isolated windows, verifying zero stolen focus, zero misplaced keystrokes,
//! zero clipboard crossovers, responsive `Stop`, 100% deterministic memory reclamation, and
//! comparing [`InputDispatchMode::SemanticActionDefault`] against
//! [`InputDispatchMode::SurfaceScopedVirtualPointer`].
//!
//! Note: Because `rustic-ui` is `#![no_std]`, microsecond figures reported here reflect the
//! deterministic compositor cost model (not bare-metal TSC wall-clock measurements).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::input::{InputOrigin, Modifiers, MouseButton};
use crate::surface::Rect;

use super::{
    AGENT_WORKSPACES_SCHEMA, AgentSyntheticEvent, AgentWorkspaceManager, HumanInputEvent,
    InputDispatchMode,
};

/// Aggregated dispatch-cost telemetry for one [`InputDispatchMode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchModeMetrics {
    pub mode: InputDispatchMode,
    pub operations: usize,
    pub avg_frame_time_us: u64,
    pub max_frame_time_us: u64,
    pub avg_input_latency_us: u64,
    pub total_dispatch_cost_us: u64,
}

/// Complete contention and dispatch comparison report (`#254`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentionBenchmarkReport {
    pub schema_version: &'static str,
    pub human_keystrokes_typed: usize,
    pub human_editor_text: String,
    pub concurrent_agent_workers: usize,
    pub agent_operations_completed: usize,
    pub stolen_focus_count: u64,
    pub misplaced_keystrokes: u64,
    pub clipboard_crossovers: u64,
    pub human_avg_input_latency_us: u64,
    pub human_max_input_latency_us: u64,
    pub avg_frame_time_us: u64,
    pub max_frame_time_us: u64,
    pub stop_responsiveness_us: u64,
    pub allocated_bytes: usize,
    pub reclaimed_bytes: usize,
    pub reclaim_ratio_pct: u8,
    pub semantic_dispatch: DispatchModeMetrics,
    pub virtual_pointer_dispatch: DispatchModeMetrics,
    pub semantic_is_lower_overhead: bool,
}

/// Runs the `#254` continuous-typing contention benchmark with 1 human editor + 2 concurrent
/// agent workers (one using semantic actions, one using surface-scoped virtual pointers), plus
/// paired operation counts to compare both dispatch modes cleanly.
pub fn measure_contention_and_dispatch(
    human_text: &str,
    agent_steps_per_worker: usize,
) -> ContentionBenchmarkReport {
    let steps = agent_steps_per_worker.max(1);
    let mut mgr = AgentWorkspaceManager::new();

    let human_ws = mgr
        .create_human_workspace(1, 0, "Human Personal")
        .expect("human workspace");
    let worker_a = mgr
        .create_agent_workspace(2, 101, 501, 1, "Agent Semantic Builder")
        .expect("worker A");
    let worker_b = mgr
        .create_agent_workspace(3, 102, 502, 2, "Agent Pointer QA")
        .expect("worker B");

    let human_win = 10;
    let win_a = 20;
    let win_b = 30;
    let surface_bytes = 640 * 400 * 4;
    mgr.attach_surface(
        human_ws,
        human_win,
        Rect::new(40, 40, 640, 400),
        surface_bytes,
        false,
    )
    .expect("human surface");
    mgr.attach_surface(
        worker_a,
        win_a,
        Rect::new(0, 0, 640, 400),
        surface_bytes,
        true,
    )
    .expect("worker A surface");
    mgr.attach_surface(
        worker_b,
        win_b,
        Rect::new(0, 0, 640, 400),
        surface_bytes,
        true,
    )
    .expect("worker B surface");

    mgr.dispatch_human_input(
        human_ws,
        HumanInputEvent::ClipboardCopy {
            text: String::from("HUMAN_CLIPBOARD_TOKEN"),
        },
        InputOrigin::Hardware,
        1,
    )
    .expect("human clipboard");

    let chars: Vec<char> = human_text.chars().collect();
    let total_ticks = chars.len().max(steps);
    let mut human_latencies = Vec::with_capacity(chars.len());
    let mut sem_frames = Vec::with_capacity(steps);
    let mut sem_latencies = Vec::with_capacity(steps);
    let mut ptr_frames = Vec::with_capacity(steps);
    let mut ptr_latencies = Vec::with_capacity(steps);
    let mut all_frames = Vec::with_capacity(steps * 2);
    let mut agent_ops = 0usize;

    for i in 0..total_ticks {
        let tick = 10 + (i as u64 * 10);

        if let Some(&ch) = chars.get(i) {
            let out = mgr
                .dispatch_human_input(
                    human_ws,
                    HumanInputEvent::TypeChar {
                        ch,
                        modifiers: Modifiers::default(),
                    },
                    InputOrigin::Hardware,
                    tick,
                )
                .expect("human keystroke");
            human_latencies.push(out.input_latency_us);
        }

        if i < steps {
            let sem_out = mgr
                .dispatch_agent_input(
                    worker_a,
                    win_a,
                    AgentSyntheticEvent::SemanticAction {
                        action: String::from("files.edit"),
                        target_node: (i as u32) + 1,
                        arg: format!("step-{i}"),
                        target_resource: format!("/missions/501/file_{i}.rs"),
                    },
                    tick + 1,
                )
                .expect("semantic dispatch");
            sem_frames.push(sem_out.frame_time_us);
            sem_latencies.push(sem_out.input_latency_us);
            all_frames.push(sem_out.frame_time_us);
            agent_ops += 1;

            let ptr_out = mgr
                .dispatch_agent_input(
                    worker_b,
                    win_b,
                    AgentSyntheticEvent::VirtualPointerClick {
                        x: 20 + ((i as i32 * 13) % 500),
                        y: 20 + ((i as i32 * 17) % 300),
                        button: MouseButton::Left,
                    },
                    tick + 2,
                )
                .expect("virtual pointer dispatch");
            ptr_frames.push(ptr_out.frame_time_us);
            ptr_latencies.push(ptr_out.input_latency_us);
            all_frames.push(ptr_out.frame_time_us);
            agent_ops += 1;

            // Agent writes to its own isolated clipboard must never leak into human clipboard.
            let _ = mgr.dispatch_agent_input(
                worker_a,
                win_a,
                AgentSyntheticEvent::ClipboardWrite {
                    text: format!("AGENT_A_CLIP_{i}"),
                },
                tick + 3,
            );
            // Cross-workspace interference attempts fail closed without touching human state.
            let _ = mgr.attempt_cross_workspace_clipboard(worker_a, human_ws, tick + 4);
            let _ = mgr.dispatch_agent_input(
                worker_b,
                human_win,
                AgentSyntheticEvent::VirtualPointerClick {
                    x: 80,
                    y: 80,
                    button: MouseButton::Left,
                },
                tick + 5,
            );
        }
    }

    let final_editor = String::from(mgr.workspace_editor_text(human_ws).unwrap_or_default());
    let human_clip = mgr.workspace_clipboard(human_ws).unwrap_or_default();
    let human_focus = mgr.workspace_focused_window(human_ws);

    let stolen_focus_count = mgr.stolen_focus_count() + u64::from(human_focus != Some(human_win));
    let misplaced_keystrokes = mgr.misplaced_keystrokes() + u64::from(final_editor != human_text);
    let clipboard_crossovers =
        mgr.clipboard_crossovers() + u64::from(human_clip != "HUMAN_CLIPBOARD_TOKEN");

    let stop_a = mgr
        .stop_workspace(worker_a, InputOrigin::Hardware, 50_000)
        .expect("stop worker A");
    let stop_b = mgr
        .stop_workspace(worker_b, InputOrigin::Hardware, 50_010)
        .expect("stop worker B");

    let allocated_bytes = stop_a.allocated_bytes + stop_b.allocated_bytes;
    let reclaimed_bytes = stop_a.reclaimed_bytes + stop_b.reclaimed_bytes;
    let reclaim_ratio_pct = if allocated_bytes == 0 || reclaimed_bytes == allocated_bytes {
        100
    } else {
        ((reclaimed_bytes * 100) / allocated_bytes).min(100) as u8
    };

    let semantic_dispatch = build_mode_metrics(
        InputDispatchMode::SemanticActionDefault,
        &sem_frames,
        &sem_latencies,
    );
    let virtual_pointer_dispatch = build_mode_metrics(
        InputDispatchMode::SurfaceScopedVirtualPointer,
        &ptr_frames,
        &ptr_latencies,
    );
    let semantic_is_lower_overhead =
        semantic_dispatch.total_dispatch_cost_us < virtual_pointer_dispatch.total_dispatch_cost_us;

    ContentionBenchmarkReport {
        schema_version: AGENT_WORKSPACES_SCHEMA,
        human_keystrokes_typed: chars.len(),
        human_editor_text: final_editor,
        concurrent_agent_workers: 2,
        agent_operations_completed: agent_ops,
        stolen_focus_count,
        misplaced_keystrokes,
        clipboard_crossovers,
        human_avg_input_latency_us: avg_u64(&human_latencies),
        human_max_input_latency_us: max_u64(&human_latencies),
        avg_frame_time_us: avg_u64(&all_frames),
        max_frame_time_us: max_u64(&all_frames),
        stop_responsiveness_us: stop_a.stop_latency_us.max(stop_b.stop_latency_us),
        allocated_bytes,
        reclaimed_bytes,
        reclaim_ratio_pct,
        semantic_dispatch,
        virtual_pointer_dispatch,
        semantic_is_lower_overhead,
    }
}

fn build_mode_metrics(
    mode: InputDispatchMode,
    frames: &[u64],
    latencies: &[u64],
) -> DispatchModeMetrics {
    let total_dispatch_cost_us: u64 = frames
        .iter()
        .copied()
        .chain(latencies.iter().copied())
        .sum();
    DispatchModeMetrics {
        mode,
        operations: frames.len(),
        avg_frame_time_us: avg_u64(frames),
        max_frame_time_us: max_u64(frames),
        avg_input_latency_us: avg_u64(latencies),
        total_dispatch_cost_us,
    }
}

fn avg_u64(values: &[u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    values.iter().copied().sum::<u64>() / (values.len() as u64)
}

fn max_u64(values: &[u64]) -> u64 {
    values.iter().copied().max().unwrap_or(0)
}
