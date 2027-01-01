// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 calm tonal semantic scene builder for `/bin/sysmon.elf`.
//!
//! Renders a 4-card top KPI strip (`CPU`, `Memory`, `Processes`, `Uptime`) with smooth `4dp`
//! rounded usage bars in calm green/amber/red tones, a clean subsystem telemetry card, and a
//! clipped alternating-row Ring-3 process table with a `4dp` floating overlay scrollbar across
//! `320x240`..`3840x2160`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, RADIUS_LG, RADIUS_SM, SceneBuilder,
    ScrollState, TEXT_ALIGN_LEFT, TYPE_CAPTION, TYPE_HEADING, TYPE_SMALL, ThemePalette, UiRect,
    WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y, icon, text_width,
};

use crate::app::{
    MAX_VISIBLE_PROCS, NODE_AUDIO, NODE_BTN_CLOSE, NODE_BTN_KILL, NODE_BTN_REFRESH,
    NODE_BTN_RESTART_AUDIO, NODE_DESKTOP, NODE_HEADING, NODE_NET, NODE_PROC_ROW_BASE, NODE_STATUS,
    NODE_UPTIME, NODE_VAULT, TelemetrySnapshot,
};

#[allow(clippy::too_many_arguments)]
fn draw_text(
    sb: &mut SceneBuilder,
    x: u64,
    y: u64,
    max_w: u64,
    px: u16,
    weight: u64,
    family: u64,
    color: u32,
    text: &str,
) {
    let mw = max_w.min(u64::from(u16::MAX)) as u16;
    if mw > 0 && !text.is_empty() {
        sb.text_v6(
            x,
            y,
            mw,
            px,
            weight,
            family,
            TEXT_ALIGN_LEFT,
            true,
            color,
            text,
        );
    }
}

fn usage_tone(pct: u64) -> BadgeTone {
    if pct >= 80 {
        BadgeTone::Danger
    } else if pct >= 55 {
        BadgeTone::Warning
    } else {
        BadgeTone::Success
    }
}

fn usage_bar_color(pct: u8, pal: &ThemePalette) -> u32 {
    if pct >= 80 {
        pal.danger
    } else if pct >= 55 {
        pal.warning
    } else {
        pal.success
    }
}

/// Draws a smooth `4dp` rounded KPI usage bar in calm green/amber/red tones (zero neon borders).
fn draw_usage_bar(sb: &mut SceneBuilder, pct: u8, x: u64, y: u64, w: u64, pal: &ThemePalette) {
    const BAR_H: u64 = 4;
    if w == 0 {
        return;
    }
    sb.rounded_rect(x, y, w, BAR_H, 2, pal.bg_elevated);
    let clamped = pct.min(100);
    let fill_w = w.saturating_mul(u64::from(clamped)) / 100;
    if fill_w > 0 {
        sb.rounded_rect(
            x,
            y,
            fill_w.max(BAR_H.min(w)),
            BAR_H,
            2,
            usage_bar_color(clamped, pal),
        );
    }
}

fn set_last_node_value(sb: &mut SceneBuilder, val: String) {
    if let Some(Value::Map(fields)) = sb.nodes.last_mut() {
        for (k, v) in fields.iter_mut() {
            if k == "value" {
                *v = Value::Str(val);
                return;
            }
        }
    }
}

struct MetricSummary {
    cpu_pct: u64,
    cores: u64,
    used_pct: u64,
    used_mib: u64,
    total_mib: u64,
    uptime_secs: u64,
    user_procs: usize,
    core_summary: String,
    mem_line: String,
    desktop_line: String,
    sub_line: String,
    aslr_badge: String,
}

fn compute_metrics(snap: &TelemetrySnapshot) -> MetricSummary {
    let free_mib = (snap.free_frames * 4) / 1024;
    let total_mib = (snap.total_frames.max(snap.free_frames) * 4) / 1024;
    let used_frames = snap.total_frames.saturating_sub(snap.free_frames);
    let used_mib = total_mib.saturating_sub(free_mib);
    let used_pct = used_frames
        .saturating_mul(100)
        .checked_div(snap.total_frames)
        .unwrap_or(0)
        .min(100);
    let cpu_pct = snap.cpu_usage_pct.min(100);
    let cores = snap.cpu_cores.max(1);
    let core_display: Vec<u64> = if !snap.cpu_core_pcts.is_empty() {
        snap.cpu_core_pcts.clone()
    } else {
        vec![cpu_pct; cores.min(4) as usize]
    };
    let core_summary = if core_display.len() >= 2 {
        let mut s = String::new();
        for (i, pct) in core_display.iter().take(4).enumerate() {
            if i > 0 {
                s.push(' ');
            }
            s.push_str(&format!("C{i}:{pct}%"));
        }
        s
    } else {
        format!("CPU ({cores}c): {cpu_pct}%")
    };
    let mem_line = format!(
        "{core_summary} | RAM: {used_mib}/{total_mib}MiB ({used_pct}%) | IPC: {} | mig:{}",
        snap.ipc_channels, snap.smp_migrations
    );
    let sub_line = format!(
        "{} | {} | {}",
        snap.net_summary, snap.audio_summary, snap.vault_summary
    );
    let aslr_badge = if snap.aslr_source.contains("RDRAND") {
        String::from("ASLR RDRAND")
    } else {
        String::from("ASLR TSC")
    };
    let cpu_brand = rustic_sdk::cpuid::detect().brand;
    let desktop_line = if cpu_brand.is_empty() {
        snap.fb_summary.clone()
    } else {
        format!("{} | {}", snap.fb_summary, cpu_brand)
    };
    let user_procs = snap.procs.iter().filter(|p| p.killable).count();

    MetricSummary {
        cpu_pct,
        cores,
        used_pct,
        used_mib,
        total_mib,
        uptime_secs: snap.uptime_ticks / 100,
        user_procs,
        core_summary,
        mem_line,
        desktop_line,
        sub_line,
        aslr_badge,
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_metric_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
    icon_id: u16,
    title: &str,
    pill_label: &str,
    pill_tone: BadgeTone,
    bar_pct: Option<u8>,
    subtext: &str,
) {
    sb.card(pal, x, y, w, h, RADIUS_LG);
    let ultra_compact = h < 44;
    let icon_sz: u16 = if ultra_compact { 14 } else { 15 };
    let top_y = y + if ultra_compact { 9 } else { 10 };
    sb.icon(x + 10, top_y, icon_sz, icon_id, pal.accent);

    let pill_w = text_width(pill_label, TYPE_CAPTION, WEIGHT_MEDIUM)
        .saturating_add(14)
        .clamp(38, 66);
    let title_x = x + 10 + u64::from(icon_sz) + 6;
    let title_w = w.saturating_sub((title_x - x) + pill_w + 14);
    if title_w >= 24 {
        draw_text(
            sb,
            title_x,
            top_y,
            title_w,
            TYPE_SMALL,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_primary,
            title,
        );
    }
    if w >= pill_w + 28 {
        let pill_x = x + w.saturating_sub(pill_w + 8);
        sb.badge(
            pill_label,
            pill_tone,
            pill_x,
            top_y.saturating_sub(2),
            pill_w,
            18,
            pal,
        );
    }

    if ultra_compact {
        return;
    }

    let inner_w = w.saturating_sub(20);
    if let Some(pct) = bar_pct {
        draw_usage_bar(sb, pct, x + 10, y + 35, inner_w, pal);
    }
    if h >= 54 {
        let sub_y = if bar_pct.is_some() { y + 47 } else { y + 36 };
        draw_text(
            sb,
            x + 10,
            sub_y,
            inner_w,
            TYPE_CAPTION,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_secondary,
            subtext,
        );
    }
}

fn render_header(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    snap: &TelemetrySnapshot,
    ms: &MetricSummary,
    cw: u64,
    hdr_h: u64,
) {
    sb.fill_rect(0, 0, cw, hdr_h, pal.bg_window);
    sb.divider(pal, 0, hdr_h.saturating_sub(1), cw);

    let icon_sz: u16 = if hdr_h <= 34 { 15 } else { 17 };
    sb.icon(
        12,
        hdr_h.saturating_sub(u64::from(icon_sz)) / 2,
        icon_sz,
        icon::SYSMON,
        pal.accent,
    );
    let title_lbl = if cw >= 420 {
        "System Monitor"
    } else {
        "SysMon"
    };
    let ref_pill = format!("#{}", snap.refreshes);
    let ref_w = text_width(&ref_pill, TYPE_CAPTION, WEIGHT_MEDIUM)
        .saturating_add(16)
        .clamp(38, 64);
    let pill_y = hdr_h.saturating_sub(20) / 2;
    let right_reserve = ref_w + 18 + if cw >= 380 { 104 } else { 0 };
    draw_text(
        sb,
        36,
        center_text_y(0, hdr_h, TYPE_HEADING),
        cw.saturating_sub(36 + right_reserve).max(40),
        TYPE_HEADING,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        pal.text_primary,
        title_lbl,
    );
    sb.push_node(
        NODE_HEADING,
        "heading",
        "Title",
        "RusticOS System Monitor",
        "",
        false,
        (12, 6, 220, hdr_h.saturating_sub(12)),
        &[],
    );

    sb.badge(
        &ref_pill,
        BadgeTone::Neutral,
        cw.saturating_sub(ref_w + 12),
        pill_y,
        ref_w,
        20,
        pal,
    );
    if cw >= 380 {
        let aslr_w = 96u64;
        sb.badge(
            &ms.aslr_badge,
            BadgeTone::Success,
            cw.saturating_sub(ref_w + aslr_w + 18),
            pill_y,
            aslr_w,
            20,
            pal,
        );
    }
}

fn render_metric_cards(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    snap: &TelemetrySnapshot,
    ms: &MetricSummary,
    cw: u64,
    ch: u64,
    top_y: u64,
) -> u64 {
    let pad = 12u64;
    let gap = 8u64;
    let avail_w = cw.saturating_sub(pad * 2);

    let cpu_pill = format!("{}%", ms.cpu_pct);
    let cpu_sub = if ms.cores >= 2 {
        ms.core_summary.clone()
    } else {
        format!("{} core · mig:{}", ms.cores, snap.smp_migrations)
    };
    let ram_pill = format!("{}%", ms.used_pct);
    let ram_sub = format!("{}/{} MiB", ms.used_mib, ms.total_mib);
    let proc_pill = format!("{}", snap.procs.len());
    let proc_sub = format!("{} user · IPC {}", ms.user_procs, snap.ipc_channels);
    let up_pill = format!("{}s", ms.uptime_secs);
    let up_sub = if snap.driver_recoveries == 0 {
        String::from("Watchdog OK")
    } else {
        format!("{} recoveries", snap.driver_recoveries)
    };

    if cw >= 520 {
        // Wide layout: 4 calm KPI cards in one crisp row (`CPU`, `Memory`, `Processes`, `Uptime`).
        let card_h = if ch >= 360 { 68u64 } else { 54u64 };
        let card_w = avail_w.saturating_sub(gap * 3) / 4;
        draw_metric_card(
            sb,
            pal,
            pad,
            top_y,
            card_w,
            card_h,
            icon::BOLT,
            "CPU",
            &cpu_pill,
            usage_tone(ms.cpu_pct),
            Some(ms.cpu_pct as u8),
            &cpu_sub,
        );
        draw_metric_card(
            sb,
            pal,
            pad + (card_w + gap),
            top_y,
            card_w,
            card_h,
            icon::PACKAGE,
            "Memory",
            &ram_pill,
            usage_tone(ms.used_pct),
            Some(ms.used_pct as u8),
            &ram_sub,
        );
        draw_metric_card(
            sb,
            pal,
            pad + (card_w + gap) * 2,
            top_y,
            card_w,
            card_h,
            icon::CODE,
            if card_w >= 136 { "Processes" } else { "Procs" },
            &proc_pill,
            BadgeTone::Info,
            None,
            &proc_sub,
        );
        let last_x = pad + (card_w + gap) * 3;
        let last_w = (pad + avail_w).saturating_sub(last_x);
        draw_metric_card(
            sb,
            pal,
            last_x,
            top_y,
            last_w,
            card_h,
            icon::CALENDAR,
            "Uptime",
            &up_pill,
            BadgeTone::Accent,
            None,
            &up_sub,
        );
        top_y + card_h + 8
    } else {
        // Compact / Auto-Tiling split pane: 2x2 grid.
        let row_h = if ch >= 320 { 52u64 } else { 32u64 };
        let row_gap = 6u64;
        let card_w = avail_w.saturating_sub(gap) / 2;
        let right_x = pad + card_w + gap;
        let right_w = (pad + avail_w).saturating_sub(right_x);
        draw_metric_card(
            sb,
            pal,
            pad,
            top_y,
            card_w,
            row_h,
            icon::BOLT,
            "CPU",
            &cpu_pill,
            usage_tone(ms.cpu_pct),
            if row_h >= 44 {
                Some(ms.cpu_pct as u8)
            } else {
                None
            },
            &cpu_sub,
        );
        draw_metric_card(
            sb,
            pal,
            right_x,
            top_y,
            right_w,
            row_h,
            icon::PACKAGE,
            "Memory",
            &ram_pill,
            usage_tone(ms.used_pct),
            if row_h >= 44 {
                Some(ms.used_pct as u8)
            } else {
                None
            },
            &ram_sub,
        );
        let r2_y = top_y + row_h + row_gap;
        draw_metric_card(
            sb,
            pal,
            pad,
            r2_y,
            card_w,
            row_h,
            icon::CODE,
            "Procs",
            &proc_pill,
            BadgeTone::Info,
            None,
            &proc_sub,
        );
        draw_metric_card(
            sb,
            pal,
            right_x,
            r2_y,
            right_w,
            row_h,
            icon::CALENDAR,
            "Uptime",
            &up_pill,
            BadgeTone::Accent,
            None,
            &up_sub,
        );
        r2_y + row_h + 6
    }
}

fn render_subsystems_strip(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    snap: &TelemetrySnapshot,
    ms: &MetricSummary,
    cw: u64,
    ch: u64,
    top_y: u64,
) -> u64 {
    let pad = 12u64;
    let card_w = cw.saturating_sub(pad * 2);

    // Always keep semantic nodes for Memory / Desktop / Subsystems / Drivers intact.
    sb.push_node(
        NODE_UPTIME,
        "label",
        "Memory",
        &ms.mem_line,
        "",
        false,
        (pad, top_y, card_w, 16),
        &[],
    );

    if ch < 330 {
        sb.push_node(
            NODE_DESKTOP,
            "label",
            "Desktop",
            &ms.desktop_line,
            "",
            false,
            (pad, top_y, card_w, 14),
            &[],
        );
        sb.push_node(
            NODE_NET,
            "label",
            "Subsystems",
            &ms.sub_line,
            "",
            false,
            (pad, top_y, card_w, 14),
            &[],
        );
        sb.push_node(
            NODE_AUDIO,
            "label",
            "Drivers",
            &snap.drivers_summary,
            "",
            false,
            (pad, top_y, card_w, 14),
            &[],
        );
        return top_y;
    }

    let strip_h = 66u64;
    sb.card(pal, pad, top_y, card_w, strip_h, RADIUS_LG);

    let badge_w = 88u64;
    let text_w = card_w.saturating_sub(badge_w + 28);
    draw_text(
        sb,
        pad + 10,
        top_y + 8,
        text_w,
        TYPE_SMALL,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_primary,
        &ms.desktop_line,
    );
    sb.push_node(
        NODE_DESKTOP,
        "label",
        "Desktop",
        &ms.desktop_line,
        "",
        false,
        (pad + 10, top_y + 6, text_w, 18),
        &[],
    );

    let (wd_lbl, wd_tone) = if snap.driver_recoveries == 0 {
        ("Watchdog OK", BadgeTone::Success)
    } else {
        ("Recovered", BadgeTone::Warning)
    };
    if card_w >= 260 {
        sb.badge(
            wd_lbl,
            wd_tone,
            pad + card_w.saturating_sub(badge_w + 10),
            top_y + 8,
            badge_w,
            18,
            pal,
        );
    }

    let full_w = card_w.saturating_sub(20);
    draw_text(
        sb,
        pad + 10,
        top_y + 27,
        full_w,
        TYPE_CAPTION,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &ms.sub_line,
    );
    sb.push_node(
        NODE_NET,
        "label",
        "Subsystems",
        &ms.sub_line,
        "",
        false,
        (pad + 10, top_y + 26, full_w, 16),
        &[],
    );

    draw_text(
        sb,
        pad + 10,
        top_y + 45,
        full_w,
        TYPE_CAPTION,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &snap.drivers_summary,
    );
    sb.push_node(
        NODE_AUDIO,
        "label",
        "Drivers",
        &snap.drivers_summary,
        "",
        false,
        (pad + 10, top_y + 44, full_w, 16),
        &[],
    );

    top_y + strip_h + 8
}

fn render_process_table(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    snap: &TelemetrySnapshot,
    cw: u64,
    table_y: u64,
    table_h: u64,
) {
    let pad = 12u64;
    let card_w = cw.saturating_sub(pad * 2);
    sb.card(pal, pad, table_y, card_w, table_h, RADIUS_LG);

    let hdr_text = format!("Active Ring-3 Processes ({} total)", snap.procs.len());
    draw_text(
        sb,
        pad + 12,
        table_y + 8,
        card_w.saturating_sub(110),
        TYPE_SMALL,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        pal.text_primary,
        &hdr_text,
    );
    sb.push_node(
        NODE_VAULT,
        "label",
        "ProcHeader",
        &format!("Active Ring-3 Processes ({} total):", snap.procs.len()),
        "",
        false,
        (pad + 12, table_y + 6, card_w.saturating_sub(24), 20),
        &[],
    );

    if card_w >= 340 {
        let count_pill = if snap.selected_pid > 0 {
            format!("PID {} sel", snap.selected_pid)
        } else {
            format!("{} running", snap.procs.len())
        };
        let pw = text_width(&count_pill, TYPE_CAPTION, WEIGHT_MEDIUM)
            .saturating_add(16)
            .clamp(68, 92);
        sb.badge(
            &count_pill,
            if snap.selected_pid > 0 {
                BadgeTone::Accent
            } else {
                BadgeTone::Neutral
            },
            pad + card_w.saturating_sub(pw + 10),
            table_y + 7,
            pw,
            18,
            pal,
        );
    }

    sb.divider(pal, pad + 8, table_y + 30, card_w.saturating_sub(16));

    let rows_top = table_y + 34;
    let row_h = if table_h < 110 { 20u64 } else { 24u64 };
    let row_stride = row_h + 2;
    let max_fit = ((table_h.saturating_sub(38)) / row_stride).max(1) as usize;
    let visible_procs = snap.procs.len().min(MAX_VISIBLE_PROCS).min(max_fit);
    let max_scroll = snap.procs.len().saturating_sub(visible_procs);
    let scroll = snap.proc_scroll.min(max_scroll);

    let vp = UiRect::new(
        pad + 1,
        rows_top,
        card_w.saturating_sub(2),
        table_h.saturating_sub(36),
    );
    if vp.is_empty() {
        return;
    }

    let mut scroll_state = ScrollState {
        offset_y: (scroll as u64).saturating_mul(row_stride),
        offset_x: 0,
        content_h: (snap.procs.len() as u64).saturating_mul(row_stride),
        content_w: vp.w,
        viewport_h: vp.h,
        viewport_w: vp.w,
    };
    scroll_state.clamp();

    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);

    if visible_procs == 0 {
        draw_text(
            sb,
            pad + 12,
            rows_top + 6,
            card_w.saturating_sub(24),
            TYPE_SMALL,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            "Telemetry pending — click Refresh.",
        );
        sb.pop_clip();
        return;
    }

    let sb_gutter = if scroll_state.can_scroll_y() {
        8u64
    } else {
        0u64
    };
    let row_x = pad + 8;
    let row_w = card_w.saturating_sub(16 + sb_gutter).max(80);
    let show_type_pill = row_w >= 320;
    for (idx, p) in snap
        .procs
        .iter()
        .skip(scroll)
        .take(visible_procs)
        .enumerate()
    {
        let ry = rows_top + (idx as u64) * row_stride;
        let row_id = NODE_PROC_ROW_BASE + idx as u64;
        let is_sel = p.pid == snap.selected_pid;

        // Calm tonal selection highlight & alternating rows (ZERO neon borders!).
        if is_sel {
            sb.rounded_rect(row_x, ry, row_w, row_h, RADIUS_SM, pal.accent_soft);
        } else if idx % 2 == 1 {
            sb.rounded_rect(row_x, ry, row_w, row_h, RADIUS_SM, pal.bg_row_alt);
        }

        let tag = if p.killable { "[User]" } else { "[Sys] " };
        let node_label = format!(
            "PID {:<3} {:>3}% {tag} {:<17} ({})",
            p.pid, p.cpu_pct, p.name, p.role
        );

        let ty = center_text_y(ry, row_h, TYPE_SMALL);
        let row_fg = if is_sel || p.killable {
            pal.text_primary
        } else {
            pal.text_secondary
        };

        if show_type_pill {
            let pid_cpu = format!("PID {:<3} {:>3}%", p.pid, p.cpu_pct);
            draw_text(
                sb,
                row_x + 8,
                ty,
                94,
                TYPE_SMALL,
                WEIGHT_MEDIUM,
                FAMILY_MONO,
                if is_sel { pal.accent } else { pal.text_muted },
                &pid_cpu,
            );
            let pill_x = row_x + 106;
            let (badge_lbl, badge_tone) = if p.killable {
                ("User", BadgeTone::Accent)
            } else {
                ("Sys", BadgeTone::Neutral)
            };
            sb.badge(
                badge_lbl,
                badge_tone,
                pill_x,
                ry + row_h.saturating_sub(18) / 2,
                44,
                18,
                pal,
            );
            let name_x = pill_x + 52;
            let name_w = (row_x + row_w).saturating_sub(name_x + 8);
            let name_role = format!("{}  ·  {}", p.name, p.role);
            draw_text(
                sb,
                name_x,
                ty,
                name_w,
                TYPE_SMALL,
                if is_sel || p.killable {
                    WEIGHT_MEDIUM
                } else {
                    WEIGHT_REGULAR
                },
                FAMILY_SANS,
                row_fg,
                &name_role,
            );
        } else {
            draw_text(
                sb,
                row_x + 6,
                center_text_y(ry, row_h, TYPE_CAPTION),
                row_w.saturating_sub(12),
                TYPE_CAPTION,
                WEIGHT_REGULAR,
                FAMILY_MONO,
                row_fg,
                &node_label,
            );
        }

        sb.push_node(
            row_id,
            "button",
            &format!("ProcRow{idx}"),
            &node_label,
            &format!("{}", p.pid),
            false,
            (row_x, ry, row_w, row_h),
            &["focus", "click"],
        );
        set_last_node_value(sb, format!("{}", p.pid));
    }

    sb.pop_clip();
    scroll_state.draw_scrollbar(sb, vp, pal);
}

fn render_footer(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    snap: &TelemetrySnapshot,
    cw: u64,
    footer_y: u64,
    footer_h: u64,
) {
    sb.fill_rect(0, footer_y, cw, footer_h, pal.bg_window);
    sb.divider(pal, 0, footer_y, cw);

    let btn_h = 26u64;
    let btn_y = footer_y + footer_h.saturating_sub(btn_h) / 2;
    let compact = cw < 480;
    let gap = if compact { 4u64 } else { 6u64 };

    let ref_w = if compact { 58 } else { 74 };
    let kill_w = if compact { 54 } else { 76 };
    let aud_w = if compact { 68 } else { 112 };
    let close_w = if compact { 52 } else { 64 };

    let mut x = 12u64;
    sb.button(
        NODE_BTN_REFRESH,
        "Refresh",
        if compact { "Sync" } else { "Refresh" },
        ButtonStyle::Primary,
        x,
        btn_y,
        ref_w,
        btn_h,
        pal,
    );
    x += ref_w + gap;

    let selected_protected = snap.selected_pid > 0
        && snap
            .procs
            .iter()
            .find(|p| p.pid == snap.selected_pid)
            .is_some_and(|p| !p.killable);
    sb.button(
        NODE_BTN_KILL,
        "EndApp",
        if compact { "Kill" } else { "End App" },
        if selected_protected {
            ButtonStyle::Secondary
        } else {
            ButtonStyle::Danger
        },
        x,
        btn_y,
        kill_w,
        btn_h,
        pal,
    );
    x += kill_w + gap;

    sb.button(
        NODE_BTN_RESTART_AUDIO,
        "RestartAudio",
        if compact { "Audio" } else { "Restart Audio" },
        ButtonStyle::Secondary,
        x,
        btn_y,
        aud_w,
        btn_h,
        pal,
    );
    x += aud_w + 8;

    let close_x = cw.saturating_sub(close_w + 12);
    let status_w = close_x.saturating_sub(x + 8);
    let status_col = if snap.status_line.starts_with("Refused")
        || snap.status_line.contains("error")
        || snap.status_line.contains("protected")
    {
        pal.danger
    } else if snap.status_line.starts_with("Ended PID")
        || snap.status_line.starts_with("Audio driver")
    {
        pal.success
    } else {
        pal.text_secondary
    };
    if status_w >= 48 {
        draw_text(
            sb,
            x,
            center_text_y(footer_y, footer_h, TYPE_SMALL),
            status_w,
            TYPE_SMALL,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            status_col,
            &snap.status_line,
        );
    }
    sb.push_node(
        NODE_STATUS,
        "label",
        "Status",
        &snap.status_line,
        "",
        false,
        (x, btn_y + 4, status_w.max(1), 18),
        &[],
    );

    sb.button(
        NODE_BTN_CLOSE,
        "Close",
        "Close",
        ButtonStyle::Ghost,
        close_x,
        btn_y,
        close_w,
        btn_h,
        pal,
    );
}

/// Returns the number of process rows visible in the table for outer window dimensions `(w, h)`.
pub fn visible_proc_capacity(w: u64, h: u64) -> usize {
    let cw = w.saturating_sub(2).clamp(320, 3840);
    let ch = h.saturating_sub(35).clamp(240, 2160);
    let hdr_h = if ch < 300 { 32u64 } else { 38u64 };
    let footer_y = ch.saturating_sub(36);
    let top_y = hdr_h + 8;
    let after_metrics = if cw >= 520 {
        let card_h = if ch >= 360 { 68u64 } else { 54u64 };
        top_y + card_h + 8
    } else {
        let row_h = if ch >= 320 { 52u64 } else { 32u64 };
        top_y + row_h + 6 + row_h + 6
    };
    let table_y = if ch < 330 {
        after_metrics
    } else {
        after_metrics + 66 + 8
    };
    let table_h = footer_y.saturating_sub(table_y + 8).max(60);
    let row_h = if table_h < 110 { 20u64 } else { 24u64 };
    let row_stride = row_h + 2;
    let max_fit = ((table_h.saturating_sub(38)) / row_stride).max(1) as usize;
    MAX_VISIBLE_PROCS.min(max_fit)
}

/// Builds the Desktop v6 calm tonal semantic tree and draw commands for System Monitor.
pub fn build_scene(snap: &TelemetrySnapshot, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(2).clamp(320, 3840);
    let ch = h.saturating_sub(35).clamp(240, 2160);
    let pal = snap.effective_shell_theme().palette();
    let ms = compute_metrics(snap);

    let hdr_h = if ch < 300 { 32u64 } else { 38u64 };
    let footer_h = 36u64;
    let footer_y = ch.saturating_sub(footer_h);

    let mut sb = SceneBuilder::new();
    // Must remain cmds[0] with `pal.bg_window` for theme-sync tests.
    sb.window_bg(&pal, cw, ch);

    render_header(&mut sb, &pal, snap, &ms, cw, hdr_h);
    let after_metrics = render_metric_cards(&mut sb, &pal, snap, &ms, cw, ch, hdr_h + 8);
    let table_y = render_subsystems_strip(&mut sb, &pal, snap, &ms, cw, ch, after_metrics);
    let table_h = footer_y.saturating_sub(table_y + 8).max(60);
    render_process_table(&mut sb, &pal, snap, cw, table_y, table_h);
    render_footer(&mut sb, &pal, snap, cw, footer_y, footer_h);

    sb.finish("SystemMonitor", cw, ch)
}
