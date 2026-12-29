// SPDX-License-Identifier: Apache-2.0
//! Ambient Desktop 9 fixture panels, deterministic offline NL preview, idle wakeup/traffic
//! scaling benchmark, and fault-isolation verifier (`#299`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::universal_clipboard::SpaceId;

use super::ambient::{
    AmbientDesktop, AmbientHealthStatus, AmbientPanelKind, AmbientPanelLayout, AmbientPanelSpec,
    AmbientPollObservation, AmbientSourceBinding,
};
use super::{
    AMBIENT_SCHEMA, ComposableError, MAX_TOTAL_AMBIENT_MEMORY_BYTES, MIN_PANEL_REFRESH_INTERVAL_MS,
    contains_secret_or_cred_marker,
};

/// Preview-only offline natural-language ambient panel proposal (`#299`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmbientPanelPreview {
    pub prompt: String,
    pub spec: AmbientPanelSpec,
    pub preview_only: bool,
    pub deterministic_offline: bool,
    pub credentials_embedded: bool,
}

/// Deterministically parses an offline NL prompt into a read-only `AmbientPanelSpec` preview.
pub fn propose_ambient_panel_from_text(
    prompt: &str,
    space_id: SpaceId,
) -> Result<AmbientPanelPreview, ComposableError> {
    if prompt.trim().is_empty() {
        return Err(ComposableError::InvalidPanelSpec("empty panel prompt"));
    }
    if contains_secret_or_cred_marker(prompt) {
        return Err(ComposableError::EmbeddedCredentialsForbidden {
            panel_id: String::from("nl_preview"),
        });
    }
    let lo = prompt.to_ascii_lowercase();
    if lo.contains("write")
        || lo.contains("auto-restart")
        || lo.contains("auto-approve")
        || lo.contains("delete")
    {
        return Err(ComposableError::WriteConnectorForbidden {
            panel_id: String::from("nl_preview"),
        });
    }
    let kind = if lo.contains("backup") {
        AmbientPanelKind::Backups
    } else if lo.contains("pull request") || lo.contains("pr ") || lo.ends_with(" pr") {
        AmbientPanelKind::PullRequests
    } else if lo.contains("odoo") {
        AmbientPanelKind::OdooTasks
    } else if lo.contains("build") || lo.contains("ci") {
        AmbientPanelKind::Builds
    } else if lo.contains("agent") {
        AmbientPanelKind::Agents
    } else if lo.contains("calendar") || lo.contains("rehearsal") || lo.contains("event") {
        AmbientPanelKind::CalendarEvents
    } else if lo.contains("device") || lo.contains("usb") {
        AmbientPanelKind::Devices
    } else if lo.contains("resource") || lo.contains("cpu") || lo.contains("memory") {
        AmbientPanelKind::ResourceConsumption
    } else {
        AmbientPanelKind::ServiceHealth
    };
    let spec = AmbientPanelSpec {
        schema: AMBIENT_SCHEMA,
        panel_id: format!("panel.{}", kind.as_str()),
        kind,
        title: String::from(kind.default_title()),
        a11y_label: format!("{} ambient status panel (read-only)", kind.default_title()),
        layout: AmbientPanelLayout {
            col: 0,
            row: 0,
            width_cols: 4,
            height_rows: 2,
            compact: lo.contains("compact"),
        },
        source: AmbientSourceBinding {
            connector_id: String::from(kind.default_connector_id()),
            resource_scope: String::from(kind.default_scope()),
            read_only: true,
            credentials_embedded: false,
            allowed_offline_snapshot: !lo.contains("no offline"),
            space_id: space_id.clone(),
        },
        refresh_interval_ms: 15_000,
        update_deadline_ms: 45_000,
        visible_spaces: vec![space_id],
        max_memory_bytes: 4_096,
        max_network_bytes_per_poll: 2_048,
    };
    spec.validate()?;
    Ok(AmbientPanelPreview {
        prompt: String::from(prompt),
        spec,
        preview_only: true,
        deterministic_offline: true,
        credentials_embedded: false,
    })
}

/// Builds all 9 fixture [`AmbientPanelSpec`] entries scoped across `work_space` & `personal_space`.
pub fn fixture_ambient_panels(
    work_space: &SpaceId,
    personal_space: &SpaceId,
) -> Vec<AmbientPanelSpec> {
    AmbientPanelKind::ALL
        .into_iter()
        .enumerate()
        .map(|(idx, kind)| {
            let (space_id, visible_spaces, allow_offline) = match kind {
                AmbientPanelKind::PullRequests
                | AmbientPanelKind::OdooTasks
                | AmbientPanelKind::Builds
                | AmbientPanelKind::Agents => (work_space.clone(), vec![work_space.clone()], false),
                AmbientPanelKind::CalendarEvents => {
                    (personal_space.clone(), vec![personal_space.clone()], true)
                }
                AmbientPanelKind::ServiceHealth
                | AmbientPanelKind::Backups
                | AmbientPanelKind::Devices
                | AmbientPanelKind::ResourceConsumption => (
                    work_space.clone(),
                    vec![work_space.clone(), personal_space.clone()],
                    true,
                ),
            };
            AmbientPanelSpec {
                schema: AMBIENT_SCHEMA,
                panel_id: format!("fixture.{}", kind.as_str()),
                kind,
                title: String::from(kind.default_title()),
                a11y_label: format!("{} ambient panel (read-only)", kind.default_title()),
                layout: AmbientPanelLayout {
                    col: ((idx % 3) * 4) as u8,
                    row: ((idx / 3) * 2) as u8,
                    width_cols: 4,
                    height_rows: 2,
                    compact: false,
                },
                source: AmbientSourceBinding {
                    connector_id: String::from(kind.default_connector_id()),
                    resource_scope: String::from(kind.default_scope()),
                    read_only: true,
                    credentials_embedded: false,
                    allowed_offline_snapshot: allow_offline,
                    space_id,
                },
                refresh_interval_ms: 10_000,
                update_deadline_ms: 30_000,
                visible_spaces,
                max_memory_bytes: 4_096,
                max_network_bytes_per_poll: 1_024,
            }
        })
        .collect()
}

/// One row of the idle wakeup & traffic scaling benchmark across panel counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmbientScalingSample {
    pub active_panels: usize,
    pub hidden_panels: usize,
    pub total_wakeups: u64,
    pub unbatched_wakeups: u64,
    pub coalescing_saved_wakeups: u64,
    pub total_network_bytes: u64,
    pub total_memory_bytes: usize,
}

/// Idle wakeup & traffic scaling benchmark report (`#299`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmbientScalingBenchmarkReport {
    pub duration_ms: u64,
    pub cadence_ms: u64,
    pub samples: Vec<AmbientScalingSample>,
    pub hidden_panels_cost_zero: bool,
    pub all_within_memory_budget: bool,
}

/// Measures coalesced idle wakeups, traffic, and memory scaling across `panel_counts`.
pub fn benchmark_idle_scaling(
    panel_counts: &[usize],
    hidden_panels: usize,
    duration_ms: u64,
    cadence_ms: u64,
) -> AmbientScalingBenchmarkReport {
    let work = SpaceId::new("work").unwrap();
    let hidden_sp = SpaceId::new("private_space").unwrap();
    let step = cadence_ms.max(MIN_PANEL_REFRESH_INTERVAL_MS);
    let mut samples = Vec::with_capacity(panel_counts.len());
    let mut all_within_mem = true;

    for &count in panel_counts {
        let mut desktop = AmbientDesktop::new(work.clone());
        desktop.batch_cadence_ms = step;
        for i in 0..count {
            let kind = AmbientPanelKind::ALL[i % AmbientPanelKind::ALL.len()];
            let _ = desktop.add_panel(bench_spec(
                format!("bench.active.{i}"),
                kind,
                format!("connector.bench.{i}"),
                &work,
                step,
                true,
            ));
        }
        for j in 0..hidden_panels {
            let kind = AmbientPanelKind::ALL[j % AmbientPanelKind::ALL.len()];
            let _ = desktop.add_panel(bench_spec(
                format!("bench.hidden.{j}"),
                kind,
                format!("connector.hidden.{j}"),
                &hidden_sp,
                step,
                false,
            ));
        }

        let ids: Vec<String> = desktop
            .panels
            .iter()
            .map(|p| p.spec.panel_id.clone())
            .collect();
        let mut now = step;
        while now <= duration_ms {
            let obs: Vec<(&str, AmbientPollObservation)> = ids
                .iter()
                .map(|id| {
                    (
                        id.as_str(),
                        AmbientPollObservation::Ok {
                            summary: format!("ok@{now}"),
                            payload_bytes: 128,
                            elapsed_ms: 4,
                        },
                    )
                })
                .collect();
            let _ = desktop.tick_batched(now, &obs);
            now = now.saturating_add(step);
        }

        let unbatched = desktop.batched_polls;
        let mem = desktop.total_memory_bytes();
        all_within_mem &= mem <= MAX_TOTAL_AMBIENT_MEMORY_BYTES;
        samples.push(AmbientScalingSample {
            active_panels: count,
            hidden_panels,
            total_wakeups: desktop.total_wakeups,
            unbatched_wakeups: unbatched,
            coalescing_saved_wakeups: unbatched.saturating_sub(desktop.total_wakeups),
            total_network_bytes: desktop.total_network_bytes,
            total_memory_bytes: mem,
        });
    }

    let hidden_zero = samples
        .iter()
        .find(|s| s.active_panels == 0)
        .is_none_or(|s| s.total_wakeups == 0 && s.total_network_bytes == 0);

    AmbientScalingBenchmarkReport {
        duration_ms,
        cadence_ms: step,
        samples,
        hidden_panels_cost_zero: hidden_zero,
        all_within_memory_budget: all_within_mem,
    }
}

fn bench_spec(
    panel_id: String,
    kind: AmbientPanelKind,
    connector_id: String,
    space: &SpaceId,
    step: u64,
    allow_offline: bool,
) -> AmbientPanelSpec {
    AmbientPanelSpec {
        schema: AMBIENT_SCHEMA,
        panel_id,
        kind,
        title: String::from(kind.default_title()),
        a11y_label: format!("{} benchmark panel", kind.default_title()),
        layout: AmbientPanelLayout {
            col: 0,
            row: 0,
            width_cols: 4,
            height_rows: 2,
            compact: true,
        },
        source: AmbientSourceBinding {
            connector_id,
            resource_scope: String::from(kind.default_scope()),
            read_only: true,
            credentials_embedded: false,
            allowed_offline_snapshot: allow_offline,
            space_id: space.clone(),
        },
        refresh_interval_ms: step,
        update_deadline_ms: step.saturating_mul(3),
        visible_spaces: vec![space.clone()],
        max_memory_bytes: 2_048,
        max_network_bytes_per_poll: 512,
    }
}

/// Fault-isolation verification report proving broken/slow panels never stall desktop input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmbientFaultIsolationReport {
    pub healthy_panel_status: AmbientHealthStatus,
    pub broken_panel_status: AmbientHealthStatus,
    pub slow_panel_status: AmbientHealthStatus,
    pub fault_isolated_count: usize,
    pub desktop_input_stalled: bool,
    pub desktop_inputs_processed: u64,
}

/// Exercises a broken connector + a slow (>50ms budget) connector alongside a healthy sibling.
pub fn verify_ambient_fault_isolation(work_space: &SpaceId) -> AmbientFaultIsolationReport {
    let mut desktop = AmbientDesktop::new(work_space.clone());
    let personal = SpaceId::new("personal").unwrap();
    for spec in fixture_ambient_panels(work_space, &personal)
        .into_iter()
        .take(3)
    {
        let _ = desktop.add_panel(spec);
    }
    let id_ok = desktop.panels[0].spec.panel_id.clone();
    let id_broken = desktop.panels[1].spec.panel_id.clone();
    let id_slow = desktop.panels[2].spec.panel_id.clone();

    let obs = [
        (
            id_ok.as_str(),
            AmbientPollObservation::Ok {
                summary: String::from("all services up"),
                payload_bytes: 96,
                elapsed_ms: 3,
            },
        ),
        (
            id_broken.as_str(),
            AmbientPollObservation::Fault {
                reason: String::from("malformed JSON payload"),
                elapsed_ms: 2,
            },
        ),
        (
            id_slow.as_str(),
            AmbientPollObservation::Ok {
                summary: String::from("delayed response"),
                payload_bytes: 96,
                elapsed_ms: 5_000,
            },
        ),
    ];
    let tick = desktop.tick_batched(10_000, &obs);
    let inp1 = desktop.dispatch_desktop_input("key:Tab");
    let inp2 = desktop.dispatch_desktop_input("pointer:click");

    AmbientFaultIsolationReport {
        healthy_panel_status: desktop.panels[0].effective_status(10_000, work_space, false),
        broken_panel_status: desktop.panels[1].effective_status(10_000, work_space, false),
        slow_panel_status: desktop.panels[2].effective_status(10_000, work_space, false),
        fault_isolated_count: tick.fault_isolated_panels,
        desktop_input_stalled: tick.desktop_input_stalled || inp1.stalled || inp2.stalled,
        desktop_inputs_processed: inp2.processed_total,
    }
}
