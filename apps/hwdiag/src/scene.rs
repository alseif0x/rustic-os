// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 responsive hardware card grid renderer for `/bin/hwdiag.elf` (`M93`).
//!
//! Displays elevated hardware subsystem cards (CPU, GPU/Display, HID Input, Audio,
//! Network/PCI, Storage/Vault, ACPI Power, Wi-Fi/DriverVM, TPM 2.0) with vector icons,
//! semantic status badges, and a Refresh/Export/Self-Test toolbar across `320x240`..`3840x2160`.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD, WEIGHT_MEDIUM,
    WEIGHT_REGULAR, center_text_y, icon,
};

use crate::app::{
    DiagReport, NODE_AUDIO, NODE_BTN_CLOSE, NODE_BTN_EXPORT_USB, NODE_BTN_REFRESH,
    NODE_BTN_SELFTEST, NODE_CPU, NODE_DISPLAY, NODE_HEADING, NODE_INPUT, NODE_NET, NODE_POWER,
    NODE_SELFTEST_STATUS, NODE_STORAGE, NODE_TPM, NODE_WIFI,
};

struct HwCardSpec<'a> {
    node_id: u64,
    node_name: &'static str,
    title: &'static str,
    short_title: &'static str,
    icon_id: u16,
    raw_line: &'a str,
}

fn fit_line(text: &str, max_px: u64) -> String {
    let max_chars = (max_px / 7) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn parse_status_badge(line: &str) -> (&'static str, BadgeTone) {
    if line.starts_with("[OK]") {
        ("OK", BadgeTone::Success)
    } else if line.starts_with("[WARN]") {
        ("WARN", BadgeTone::Warning)
    } else if line.starts_with("[FAIL]") {
        ("FAIL", BadgeTone::Danger)
    } else {
        ("INFO", BadgeTone::Neutral)
    }
}

fn strip_diag_prefix(line: &str) -> &str {
    let after_tag = if let Some(rest) = line.strip_prefix("[OK]") {
        rest.trim_start()
    } else if let Some(rest) = line.strip_prefix("[INFO]") {
        rest.trim_start()
    } else if let Some(rest) = line.strip_prefix("[WARN]") {
        rest.trim_start()
    } else if let Some(rest) = line.strip_prefix("[FAIL]") {
        rest.trim_start()
    } else {
        line
    };
    if let Some((_, detail)) = after_tag.split_once(':') {
        detail.trim_start()
    } else {
        after_tag
    }
}

fn icon_color_for_tone(pal: &ThemePalette, tone: BadgeTone) -> u32 {
    match tone {
        BadgeTone::Success => pal.success,
        BadgeTone::Warning => pal.warning,
        BadgeTone::Danger => pal.danger,
        BadgeTone::Info => pal.info,
        BadgeTone::Accent => pal.accent,
        BadgeTone::Neutral => pal.text_secondary,
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_hw_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    spec: &HwCardSpec<'_>,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
) {
    let (badge_lbl, tone) = parse_status_badge(spec.raw_line);
    let detail = strip_diag_prefix(spec.raw_line);
    let ic_col = icon_color_for_tone(pal, tone);

    sb.card(pal, x, y, w, h, 10);

    let single_row = h < 42;
    let narrow_tile = w < 150;
    let icon_sz: u16 = if single_row || narrow_tile { 14 } else { 16 };
    let badge_w = if badge_lbl.len() <= 2 { 34u64 } else { 44u64 };

    if single_row {
        let mid_y = center_text_y(y, h, 12);
        let iy = y + h.saturating_sub(u64::from(icon_sz)) / 2;
        sb.icon(x + 8, iy, icon_sz, spec.icon_id, ic_col);
        let title_x = x + 10 + u64::from(icon_sz) + 4;
        let badge_x = x + w.saturating_sub(badge_w + 8);
        let combined = format!("{}: {}", spec.short_title, detail);
        let txt_w = badge_x.saturating_sub(title_x + 6);
        sb.text_px(
            title_x,
            mid_y,
            12,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_primary,
            &fit_line(&combined, txt_w),
        );
        sb.badge(
            badge_lbl,
            tone,
            badge_x,
            y + h.saturating_sub(18) / 2,
            badge_w,
            18,
            pal,
        );
    } else if narrow_tile {
        // Ultra-compact 3x3 split-pane tile (`320x240`): icon + short title on row 1, status pill below
        sb.icon(x + 8, y + 7, icon_sz, spec.icon_id, ic_col);
        let tx = x + 8 + u64::from(icon_sz) + 4;
        let tw = (x + w).saturating_sub(tx + 6);
        sb.text_px(
            tx,
            y + 7,
            11,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            &fit_line(spec.short_title, tw),
        );
        let pill_w = badge_w.min(w.saturating_sub(16));
        sb.badge(
            badge_lbl,
            tone,
            x + 8,
            y + h.saturating_sub(22),
            pill_w,
            16,
            pal,
        );
    } else {
        // Elevated desktop hardware card: icon + title + semantic pill on top, detail text below
        let head_y = y + 9;
        sb.icon(x + 10, head_y, icon_sz, spec.icon_id, ic_col);
        let tx = x + 10 + u64::from(icon_sz) + 6;
        let badge_x = x + w.saturating_sub(badge_w + 10);
        let title_w = badge_x.saturating_sub(tx + 6);
        let title = if title_w >= 86 {
            spec.title
        } else {
            spec.short_title
        };
        sb.text_px(
            tx,
            head_y + 1,
            13,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            &fit_line(title, title_w),
        );
        sb.badge(badge_lbl, tone, badge_x, head_y - 1, badge_w, 18, pal);

        let body_y = y + if h >= 64 { 34 } else { 30 };
        sb.text_px(
            x + 10,
            body_y,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_secondary,
            &fit_line(detail, w.saturating_sub(20)),
        );
    }

    sb.push_node(
        spec.node_id,
        "label",
        spec.node_name,
        spec.raw_line,
        "",
        false,
        (x, y, w, h),
        &[],
    );
}

fn render_toolbar(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    rep: &DiagReport,
    cw: u64,
    bar_h: u64,
) {
    sb.fill_rect(0, 0, cw, bar_h, pal.bg_surface);
    sb.divider(pal, 0, bar_h.saturating_sub(1), cw);

    let compact = cw < 480;
    let icon_sz: u16 = if bar_h <= 34 { 16 } else { 18 };
    sb.icon(
        12,
        bar_h.saturating_sub(u64::from(icon_sz)) / 2,
        icon_sz,
        icon::HWDIAG,
        pal.accent,
    );

    let title_lbl = if cw >= 520 {
        "Hardware Diagnostics"
    } else if cw >= 380 {
        "HW Diagnostics"
    } else {
        "HW Diag"
    };
    sb.text_px(
        36,
        center_text_y(0, bar_h, 14),
        14,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        title_lbl,
    );
    sb.push_node(
        NODE_HEADING,
        "heading",
        "Title",
        "RusticOS Hardware Diagnostics",
        "",
        false,
        (12, 6, 220, bar_h.saturating_sub(12)),
        &[],
    );

    let btn_h = if bar_h <= 34 { 22u64 } else { 26u64 };
    let btn_y = bar_h.saturating_sub(btn_h) / 2;
    let exp_w = if compact { 58u64 } else { 112u64 };
    let exp_lbl = if compact { "Export" } else { "Export USB" };
    let ref_w = if compact { 54u64 } else { 70u64 };
    let ref_lbl = if compact { "Sync" } else { "Refresh" };

    let exp_x = cw.saturating_sub(exp_w + 12);
    let ref_x = exp_x.saturating_sub(ref_w + 6);

    if cw >= 420 {
        let pass_lbl = format!("{}/9 OK", rep.passed_count);
        let pass_w = 56u64;
        let pass_tone = if rep.passed_count >= 9 {
            BadgeTone::Success
        } else if rep.passed_count >= 6 {
            BadgeTone::Warning
        } else {
            BadgeTone::Danger
        };
        let pass_x = ref_x.saturating_sub(pass_w + 8);
        if pass_x >= 168 {
            sb.badge(
                &pass_lbl,
                pass_tone,
                pass_x,
                bar_h.saturating_sub(20) / 2,
                pass_w,
                20,
                pal,
            );
        }
    }

    sb.button(
        NODE_BTN_REFRESH,
        "RefreshDiag",
        ref_lbl,
        ButtonStyle::Secondary,
        ref_x,
        btn_y,
        ref_w,
        btn_h,
        pal,
    );
    sb.button(
        NODE_BTN_EXPORT_USB,
        "ExportUsbReport",
        exp_lbl,
        ButtonStyle::Secondary,
        exp_x,
        btn_y,
        exp_w,
        btn_h,
        pal,
    );
}

fn render_footer(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    rep: &DiagReport,
    cw: u64,
    footer_y: u64,
    footer_h: u64,
) {
    sb.fill_rect(0, footer_y, cw, footer_h, pal.bg_surface);
    sb.divider(pal, 0, footer_y, cw);

    let compact = cw < 440;
    let btn_h = if footer_h <= 34 { 24u64 } else { 26u64 };
    let btn_y = footer_y + footer_h.saturating_sub(btn_h) / 2;

    let test_w = if compact { 84u64 } else { 120u64 };
    let test_lbl = if compact {
        "Self-Test"
    } else {
        "Run Self-Test"
    };
    let close_w = if compact { 52u64 } else { 68u64 };

    sb.button(
        NODE_BTN_SELFTEST,
        "RunSelfTest",
        test_lbl,
        ButtonStyle::Primary,
        12,
        btn_y,
        test_w,
        btn_h,
        pal,
    );

    let close_x = cw.saturating_sub(close_w + 12);
    let status_x = 12 + test_w + 10;
    let status_w = close_x.saturating_sub(status_x + 8);
    let status_col = if rep.status_line.contains("failed") || rep.status_line.contains("FAIL") {
        pal.danger
    } else if rep.status_line.contains("PASS") || rep.status_line.contains("Exported") {
        pal.success
    } else {
        pal.text_secondary
    };
    if status_w >= 48 {
        sb.text_px(
            status_x,
            center_text_y(footer_y, footer_h, 12),
            12,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            status_col,
            &fit_line(&rep.status_line, status_w),
        );
    }
    sb.push_node(
        NODE_SELFTEST_STATUS,
        "label",
        "DiagStatus",
        &rep.status_line,
        "",
        false,
        (status_x, btn_y + 4, status_w.max(1), 18),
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

/// Builds the Aurora Forge v5 responsive hardware card grid scene for `/bin/hwdiag.elf`.
pub fn build_scene(rep: &DiagReport, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(2).clamp(320, 3840);
    let ch = h.saturating_sub(35).clamp(240, 2160);
    let pal = rep.effective_shell_theme().palette();

    let bar_h = if ch < 300 { 34u64 } else { 42u64 };
    let footer_h = if ch < 300 { 34u64 } else { 40u64 };
    let footer_y = ch.saturating_sub(footer_h);

    let mut sb = SceneBuilder::new();
    sb.window_bg(&pal, cw, ch);

    render_toolbar(&mut sb, &pal, rep, cw, bar_h);

    let cards = [
        HwCardSpec {
            node_id: NODE_CPU,
            node_name: "CpuDiag",
            title: "CPU",
            short_title: "CPU",
            icon_id: icon::HWDIAG,
            raw_line: &rep.cpu_line,
        },
        HwCardSpec {
            node_id: NODE_DISPLAY,
            node_name: "DisplayDiag",
            title: "GPU & Display",
            short_title: "GPU",
            icon_id: icon::VIEWER,
            raw_line: &rep.display_line,
        },
        HwCardSpec {
            node_id: NODE_INPUT,
            node_name: "InputDiag",
            title: "HID Input",
            short_title: "Input",
            icon_id: icon::KEYBOARD,
            raw_line: &rep.input_line,
        },
        HwCardSpec {
            node_id: NODE_AUDIO,
            node_name: "AudioDiag",
            title: "Audio",
            short_title: "Audio",
            icon_id: icon::VOLUME,
            raw_line: &rep.audio_line,
        },
        HwCardSpec {
            node_id: NODE_NET,
            node_name: "NetDiag",
            title: "Network & PCI",
            short_title: "Net",
            icon_id: icon::ETHERNET,
            raw_line: &rep.net_line,
        },
        HwCardSpec {
            node_id: NODE_STORAGE,
            node_name: "StorageDiag",
            title: "Storage & Vault",
            short_title: "Storage",
            icon_id: icon::FOLDER,
            raw_line: &rep.storage_line,
        },
        HwCardSpec {
            node_id: NODE_POWER,
            node_name: "PowerDiag",
            title: "ACPI Power",
            short_title: "ACPI",
            icon_id: icon::BATTERY,
            raw_line: &rep.power_line,
        },
        HwCardSpec {
            node_id: NODE_WIFI,
            node_name: "DriverVmDiag",
            title: "Wi-Fi & DriverVM",
            short_title: "Wi-Fi",
            icon_id: icon::WIFI,
            raw_line: &rep.wifi_line,
        },
        HwCardSpec {
            node_id: NODE_TPM,
            node_name: "TpmDiag",
            title: "TPM 2.0 Security",
            short_title: "TPM",
            icon_id: icon::SHIELD_CHECK,
            raw_line: &rep.tpm_line,
        },
    ];

    let pad = if cw < 420 { 8u64 } else { 12u64 };
    let gap = if cw < 420 || ch < 300 { 6u64 } else { 8u64 };
    let grid_y = bar_h + pad;
    let grid_w = cw.saturating_sub(pad * 2);
    let grid_h = footer_y.saturating_sub(grid_y + pad).max(120);

    // Choose responsive columns: 3x3 on wide screens OR compact 320x240 split panes,
    // 2x5 on medium panes (with TPM spanning bottom row), 1x9 on tall narrow panes.
    let cols: u64 = if cw >= 760 || (cw < 440 && ch < 320) {
        3
    } else if cw >= 440 {
        2
    } else {
        1
    };
    let rows = (cards.len() as u64).div_ceil(cols);
    let max_card_h = match cols {
        3 if cw >= 760 => 116u64,
        2 => 84u64,
        1 => 46u64,
        _ => 56u64,
    };
    let card_h = (grid_h.saturating_sub(gap.saturating_mul(rows.saturating_sub(1))) / rows)
        .clamp(24, max_card_h);
    let col_w = grid_w.saturating_sub(gap.saturating_mul(cols.saturating_sub(1))) / cols;

    for (idx, spec) in cards.iter().enumerate() {
        let i = idx as u64;
        let r = i / cols;
        let c = i % cols;
        let y = grid_y + r * (card_h + gap);
        let x = pad + c * (col_w + gap);
        let is_solo_last = cols == 2 && idx + 1 == cards.len() && c == 0;
        let card_w = if is_solo_last {
            grid_w
        } else if c + 1 == cols {
            (pad + grid_w).saturating_sub(x)
        } else {
            col_w
        };
        draw_hw_card(&mut sb, &pal, spec, x, y, card_w, card_h);
    }

    render_footer(&mut sb, &pal, rep, cw, footer_y, footer_h);

    sb.finish("HardwareDiagnostics", cw, ch)
}
