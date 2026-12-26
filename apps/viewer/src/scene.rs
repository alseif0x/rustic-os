// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 semantic tree and 2D draw-command renderer for `/bin/viewer.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, SHADOW_CARD, SceneBuilder, ThemePalette,
    WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR, center_text_y, icon,
};

use crate::app::{
    MediaContent, NODE_BTN_MUTE, NODE_BTN_NEXT, NODE_BTN_OPEN, NODE_BTN_PREV, NODE_BTN_PRIMARY,
    NODE_BTN_RELOAD, NODE_BTN_SECONDARY, NODE_BTN_TERTIARY, NODE_HEADING, NODE_META,
    NODE_PATH_INPUT, NODE_STATUS, ViewerState, WavMetadata, scale_image_for_scene,
};

fn fit_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if text.chars().count() <= max_chars {
        return String::from(text);
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn format_badge(state: &ViewerState) -> (&'static str, BadgeTone) {
    match &state.content {
        MediaContent::Image { format, .. } => (*format, BadgeTone::Info),
        MediaContent::Audio(_) => {
            if state.master_muted {
                ("MUTED", BadgeTone::Danger)
            } else {
                ("WAV", BadgeTone::Success)
            }
        }
        MediaContent::Error(_) => ("ERR", BadgeTone::Danger),
    }
}

pub fn build_scene(state: &ViewerState, win_w: u64, win_h: u64) -> (Vec<Value>, Vec<Value>) {
    let pal = state.shell_theme.palette();
    let cw = win_w.saturating_sub(4).clamp(320, 3840);
    let ch = win_h.saturating_sub(28).clamp(240, 2160);

    let mut sb = SceneBuilder::new();
    sb.window_bg(&pal, cw, ch);

    // 1. Sleek Aurora Forge rounded top header bar.
    let bar_x = 10u64;
    let bar_y = 8u64;
    let bar_w = cw.saturating_sub(20);
    let bar_h = 38u64;
    render_header_bar(&mut sb, &pal, state, cw, bar_x, bar_y, bar_w, bar_h);

    // Optional rounded Open path input bar below header.
    let mut content_top = bar_y + bar_h + 8;
    if state.open_bar_visible {
        sb.input_field(
            NODE_PATH_INPUT,
            "MediaPathInput",
            &state.open_path_input,
            "/home/joe/image.png or /home/joe/chime.wav",
            true,
            false,
            bar_x,
            content_top,
            bar_w,
            28,
            &pal,
        );
        content_top += 34;
    }

    // 2. Maximized responsive full-canvas viewport area.
    let status_h = 22u64;
    let status_y = ch.saturating_sub(status_h);
    let meta_h = 16u64;
    let meta_y = status_y.saturating_sub(meta_h + 4);
    let viewport_h = meta_y.saturating_sub(content_top + 4).max(80);

    let meta_text = match &state.content {
        MediaContent::Image {
            format,
            image,
            file_bytes,
        } => render_image_viewport(
            &mut sb,
            &pal,
            state,
            format,
            image,
            *file_bytes,
            bar_x,
            content_top,
            bar_w,
            viewport_h,
        ),
        MediaContent::Audio(meta) => render_audio_workspace(
            &mut sb,
            &pal,
            state,
            meta,
            cw,
            bar_x,
            content_top,
            bar_w,
            viewport_h,
        ),
        MediaContent::Error(err) => {
            render_error_viewport(&mut sb, &pal, err, bar_x, content_top, bar_w, viewport_h);
            err.clone()
        }
    };

    // 3. Compact metadata line + Aurora Forge status footer.
    let max_meta_chars = (bar_w / 6).max(20) as usize;
    sb.text_px(
        bar_x + 2,
        meta_y,
        11,
        WEIGHT_REGULAR,
        FAMILY_MONO,
        pal.text_muted,
        &fit_chars(&meta_text, max_meta_chars),
    );
    sb.push_node(
        NODE_META,
        "label",
        "MediaMeta",
        &meta_text,
        "",
        false,
        (bar_x, meta_y, bar_w, meta_h),
        &[],
    );

    sb.fill_rect(0, status_y, cw, status_h, pal.bg_surface);
    sb.divider(&pal, 0, status_y, cw);
    let status_color = if state.status_is_error {
        pal.danger
    } else {
        pal.text_secondary
    };
    let max_status_chars = (bar_w / 7).max(20) as usize;
    sb.text_px(
        bar_x + 2,
        center_text_y(status_y, status_h, 11),
        11,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        status_color,
        &fit_chars(&state.status_line, max_status_chars),
    );
    sb.push_node(
        NODE_STATUS,
        "status_bar",
        "ViewerStatus",
        &state.status_line,
        "",
        false,
        (0, status_y, cw, status_h),
        &[],
    );

    sb.finish("Viewer", cw, ch)
}

#[allow(clippy::too_many_arguments)]
fn render_header_bar(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &ViewerState,
    cw: u64,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
) {
    sb.card(pal, x, y, w, h, 10);
    sb.icon(x + 10, y + (h - 18) / 2, 18, icon::VIEWER, pal.accent);

    let compact = cw < 440;
    let btn_sz: u64 = if compact { 24 } else { 28 };
    let gap: u64 = if compact { 3 } else { 5 };
    let by = y + (h.saturating_sub(btn_sz)) / 2;

    // Right-to-left header action controls: Reload, Open, Next, Prev (+ Zoom controls for images).
    let mut cursor = x + w.saturating_sub(8);

    cursor = cursor.saturating_sub(btn_sz);
    sb.icon_button(
        NODE_BTN_RELOAD,
        "Reload",
        "Reload",
        icon::REFRESH,
        false,
        cursor,
        by,
        btn_sz,
        btn_sz,
        pal,
    );

    cursor = cursor.saturating_sub(gap + btn_sz);
    sb.icon_button(
        NODE_BTN_OPEN,
        "OpenMedia",
        "Open",
        icon::FOLDER,
        state.open_bar_visible,
        cursor,
        by,
        btn_sz,
        btn_sz,
        pal,
    );

    cursor = cursor.saturating_sub(gap + btn_sz);
    sb.icon_button(
        NODE_BTN_NEXT,
        "NextMedia",
        "Next",
        icon::CHEVRON_RIGHT,
        false,
        cursor,
        by,
        btn_sz,
        btn_sz,
        pal,
    );

    cursor = cursor.saturating_sub(gap + btn_sz);
    sb.icon_button(
        NODE_BTN_PREV,
        "PrevMedia",
        "Prev",
        icon::CHEVRON_LEFT,
        false,
        cursor,
        by,
        btn_sz,
        btn_sz,
        pal,
    );

    if !state.is_audio() {
        let fit_w: u64 = if compact { 38 } else { 46 };
        cursor = cursor.saturating_sub(gap + fit_w);
        let zoom_lbl = format!("{}%", state.zoom_pct());
        sb.button(
            NODE_BTN_TERTIARY,
            "ZoomFit",
            &zoom_lbl,
            if state.zoom_idx == 1 {
                ButtonStyle::ActivePill
            } else {
                ButtonStyle::Secondary
            },
            cursor,
            by,
            fit_w,
            btn_sz,
            pal,
        );

        cursor = cursor.saturating_sub(gap + btn_sz);
        sb.icon_button(
            NODE_BTN_SECONDARY,
            "ZoomIn",
            "Zoom +",
            icon::PLUS,
            false,
            cursor,
            by,
            btn_sz,
            btn_sz,
            pal,
        );

        cursor = cursor.saturating_sub(gap + btn_sz);
        sb.icon_button(
            NODE_BTN_PRIMARY,
            "ZoomOut",
            "Zoom -",
            icon::MINUS,
            false,
            cursor,
            by,
            btn_sz,
            btn_sz,
            pal,
        );
    }

    // Left filename + format badge cleanly clipped before buttons.
    let title_x = x + 34;
    let avail = cursor.saturating_sub(title_x + 8);
    let (fmt_lbl, fmt_tone) = format_badge(state);
    let show_badge = avail >= 112;
    let badge_w = if show_badge { 48u64 } else { 0 };
    let name_w = avail.saturating_sub(badge_w + if show_badge { 8 } else { 0 });

    let display_name = state.path.rsplit('/').next().unwrap_or(&state.path);
    let name_chars = (name_w / 8).max(4) as usize;
    if name_w >= 28 {
        sb.text_px(
            title_x,
            center_text_y(y, h, 13),
            13,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            &fit_chars(display_name, name_chars),
        );
    }
    if show_badge {
        let bx = cursor.saturating_sub(badge_w + 8);
        sb.badge(fmt_lbl, fmt_tone, bx, y + (h - 20) / 2, badge_w, 20, pal);
    }
    sb.push_node(
        NODE_HEADING,
        "heading",
        "MediaPath",
        &state.path,
        "",
        false,
        (title_x, y + 4, avail.max(40), h.saturating_sub(8)),
        &[],
    );
}

#[allow(clippy::too_many_arguments)]
fn render_image_viewport(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &ViewerState,
    format: &'static str,
    image: &rustic_web::DecodedImage,
    file_bytes: usize,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
) -> String {
    sb.rounded_rect(x, y, w, h, 12, pal.bg_input);
    sb.rounded_border(x, y, w, h, 12, 1, pal.border_subtle);

    let max_img_w = w.saturating_sub(24).max(32) as u32;
    let max_img_h = h.saturating_sub(24).max(32) as u32;
    let (vw, vh, argb) = scale_image_for_scene(image, state.zoom_pct(), max_img_w, max_img_h);
    let ix = x + w.saturating_sub(u64::from(vw)) / 2;
    let iy = y + h.saturating_sub(u64::from(vh)) / 2;

    sb.shadow(
        ix.saturating_sub(2),
        iy.saturating_sub(2),
        u64::from(vw) + 4,
        u64::from(vh) + 4,
        4,
        SHADOW_CARD,
    );
    sb.rounded_border(
        ix.saturating_sub(2),
        iy.saturating_sub(2),
        u64::from(vw) + 4,
        u64::from(vh) + 4,
        4,
        1,
        pal.accent,
    );
    sb.cmds.push(Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("image"))),
        (String::from("x"), Value::U64(ix)),
        (String::from("y"), Value::U64(iy)),
        (String::from("w"), Value::U64(u64::from(vw))),
        (String::from("h"), Value::U64(u64::from(vh))),
        (String::from("argb"), Value::Bytes(argb)),
    ]));

    format!(
        "{format} | Orig: {}x{} | View: {vw}x{vh} | Zoom: {}% | {file_bytes} B",
        image.width,
        image.height,
        state.zoom_pct()
    )
}

#[allow(clippy::too_many_arguments)]
fn render_audio_workspace(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &ViewerState,
    meta: &WavMetadata,
    cw: u64,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
) -> String {
    let ctrl_h: u64 = if h >= 148 { 70 } else { 58 };
    let wave_h = h.saturating_sub(ctrl_h + 8).max(52);
    let ctrl_y = y + wave_h + 8;

    // Upper elevated waveform & 4-channel mixer card.
    sb.card(pal, x, y, w, wave_h, 12);
    let show_badge = w >= 340;
    let title_max = (w.saturating_sub(if show_badge { 112 } else { 32 }) / 8).max(12) as usize;
    let track_hdr = format!(
        "4-Ch PCM Mixer | {} Hz {}ch {}-bit",
        meta.sample_rate, meta.channels, meta.bits_per_sample
    );
    sb.text_px(
        x + 14,
        y + 10,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_chars(&track_hdr, title_max),
    );
    if show_badge {
        let (lbl, tone) = if state.master_muted {
            ("MUTED", BadgeTone::Danger)
        } else if meta.play_count > 0 {
            ("PLAYED", BadgeTone::Accent)
        } else {
            ("READY", BadgeTone::Success)
        };
        sb.badge(lbl, tone, x + w.saturating_sub(74), y + 8, 60, 20, pal);
    }

    // Peak-amplitude rounded waveform bars.
    let bars: u64 = if w >= 500 {
        20
    } else if w >= 360 {
        14
    } else {
        10
    };
    let bar_area_w = w.saturating_sub(28);
    let bar_step = (bar_area_w / bars).max(10);
    let bar_w = bar_step.saturating_sub(4).max(4);
    let wave_max_half: u64 = if wave_h >= 140 { 22 } else { 12 };
    let wave_mid_y = y + 34 + wave_max_half;
    for i in 0..bars {
        let sample_idx = ((i as usize) * meta.waveform.len().max(1)) / (bars as usize);
        let amp_pct = meta
            .waveform
            .get(sample_idx)
            .copied()
            .map(u64::from)
            .unwrap_or_else(|| {
                ((i.wrapping_mul(17) ^ meta.source_frames.wrapping_add(i * 7)) % 70) + 15
            });
        let half_h = 3 + ((amp_pct * wave_max_half) / 100);
        let bar_color = if state.master_muted {
            pal.border_strong
        } else if meta.play_count > 0 {
            pal.accent
        } else {
            pal.info
        };
        sb.rounded_rect(
            x + 14 + i * bar_step,
            wave_mid_y.saturating_sub(half_h),
            bar_w,
            half_h * 2,
            2,
            bar_color,
        );
    }

    // Compact 4-channel mixer strip when height permits.
    let strip_y = wave_mid_y + wave_max_half + 12;
    if strip_y + 52 <= y + wave_h {
        sb.divider(pal, x + 14, strip_y, w.saturating_sub(28));
        let strip_w = w.saturating_sub(28);
        let cols: u64 = if w >= 420 { 4 } else { 2 };
        let col_w = (strip_w / cols).max(80);
        for idx in 0..cols {
            let cx = x + 14 + idx * col_w;
            let cw_inner = col_w.saturating_sub(10);
            let ch = state.mixer_channels.get(idx as usize);
            let (vol, muted, written) = match ch {
                Some(c) => (c.volume, c.muted, c.frames_written),
                None => (100, false, 0),
            };
            let head = format!("CH{idx} {vol}%");
            sb.text_px(
                cx,
                strip_y + 8,
                11,
                WEIGHT_MEDIUM,
                FAMILY_MONO,
                if muted { pal.danger } else { pal.text_primary },
                &fit_chars(&head, (cw_inner / 7).max(6) as usize),
            );
            let meter_y = strip_y + 26;
            sb.rounded_rect(cx, meter_y, cw_inner, 6, 3, pal.bg_elevated);
            let fill_w = (cw_inner * vol.min(100)) / 100;
            if fill_w > 0 {
                let meter_col = if muted || state.master_muted {
                    pal.border_strong
                } else if written > 0 {
                    pal.success
                } else {
                    pal.accent
                };
                sb.rounded_rect(cx, meter_y, fill_w.max(4), 6, 3, meter_col);
            }
            let f_line = if muted {
                String::from("muted")
            } else {
                format!("{written}f")
            };
            sb.text_px(
                cx,
                strip_y + 36,
                10,
                WEIGHT_REGULAR,
                FAMILY_MONO,
                pal.text_muted,
                &fit_chars(&f_line, (cw_inner / 6).max(5) as usize),
            );
        }
    } else if strip_y + 16 <= y + wave_h {
        let play_hint = if meta.play_count > 0 || state.streams_mixed > 0 {
            format!(
                "Plays: {} | Mixed: {} frames ({} passes)",
                meta.play_count, state.mixed_frames, state.streams_mixed
            )
        } else {
            String::from("Press Play WAV or Space to stream via 4-ch PCM mixer")
        };
        sb.text_px(
            x + 14,
            strip_y,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_secondary,
            &fit_chars(&play_hint, (w.saturating_sub(28) / 7).max(16) as usize),
        );
    }

    // Bottom sleek audio waveform/mixer control card.
    render_audio_control_card(sb, pal, state, meta, cw, x, ctrl_y, w, ctrl_h);

    format!(
        "{} Hz | {} ch | {}-bit PCM | {} ms ({} B) | Plays: {}",
        meta.sample_rate,
        meta.channels,
        meta.bits_per_sample,
        meta.duration_ms,
        meta.bytes,
        meta.play_count
    )
}

#[allow(clippy::too_many_arguments)]
fn render_audio_control_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &ViewerState,
    meta: &WavMetadata,
    cw: u64,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
) {
    sb.card(pal, x, y, w, h, 12);

    // Rounded progress bar row.
    let prog_pct: u8 = if meta.play_count == 0 {
        0
    } else {
        meta.last_played_frames
            .saturating_mul(100)
            .checked_div(meta.source_frames)
            .map_or(100, |pct| pct.clamp(15, 100) as u8)
    };
    let time_lbl = format!("{} ms", meta.duration_ms);
    let time_w = 54u64;
    let prog_w = w.saturating_sub(28 + time_w + 8).max(80);
    sb.progress_bar(prog_pct, x + 14, y + 12, prog_w, 6, pal);
    sb.text_px(
        x + 14 + prog_w + 8,
        y + 8,
        11,
        WEIGHT_REGULAR,
        FAMILY_MONO,
        pal.text_muted,
        &fit_chars(&time_lbl, 8),
    );

    // Transport + volume rounded controls row.
    let compact = cw < 420;
    let btn_h: u64 = if h >= 68 { 28 } else { 24 };
    let btn_y = y + h.saturating_sub(btn_h + 9);
    let play_w: u64 = if compact { 68 } else { 96 };
    let play_lbl = if compact { "Play" } else { "Play WAV" };
    sb.button(
        NODE_BTN_PRIMARY,
        "PlayWav",
        play_lbl,
        ButtonStyle::Primary,
        x + 14,
        btn_y,
        play_w,
        btn_h,
        pal,
    );

    let gap: u64 = if compact { 4 } else { 6 };
    let vol_btn_w: u64 = if compact { 46 } else { 56 };
    let mute_w: u64 = if compact { 52 } else { 66 };
    let mut rx = x + w.saturating_sub(14);

    rx = rx.saturating_sub(vol_btn_w);
    sb.button(
        NODE_BTN_TERTIARY,
        "VolUp",
        "Vol +",
        ButtonStyle::Secondary,
        rx,
        btn_y,
        vol_btn_w,
        btn_h,
        pal,
    );

    rx = rx.saturating_sub(gap + vol_btn_w);
    sb.button(
        NODE_BTN_SECONDARY,
        "VolDown",
        "Vol -",
        ButtonStyle::Secondary,
        rx,
        btn_y,
        vol_btn_w,
        btn_h,
        pal,
    );

    rx = rx.saturating_sub(gap + mute_w);
    let mute_lbl = if state.master_muted { "Unmute" } else { "Mute" };
    sb.button(
        NODE_BTN_MUTE,
        "ToggleMute",
        mute_lbl,
        if state.master_muted {
            ButtonStyle::Danger
        } else {
            ButtonStyle::Secondary
        },
        rx,
        btn_y,
        mute_w,
        btn_h,
        pal,
    );

    // Volume icon + numeric readout beside volume buttons.
    let vol_icon = if state.master_muted {
        icon::VOLUME_MUTE
    } else {
        icon::VOLUME
    };
    let vol_icon_color = if state.master_muted {
        pal.danger
    } else {
        pal.accent
    };
    let vol_text_w: u64 = if cw >= 460 { 38 } else { 0 };
    if vol_text_w > 0 && rx > x + 14 + play_w + 64 {
        rx = rx.saturating_sub(vol_text_w + 4);
        let v_lbl = format!("{}%", state.volume_pct);
        sb.text_px(
            rx,
            center_text_y(btn_y, btn_h, 12),
            12,
            WEIGHT_MEDIUM,
            FAMILY_MONO,
            pal.text_secondary,
            &v_lbl,
        );
    }
    if rx > x + 14 + play_w + 26 {
        let icon_x = rx.saturating_sub(22);
        sb.icon(
            icon_x,
            btn_y + (btn_h - 16) / 2,
            16,
            vol_icon,
            vol_icon_color,
        );
    }
}

fn render_error_viewport(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    err: &str,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
) {
    sb.card(pal, x, y, w, h, 12);
    let cy = y + h / 2;
    sb.badge(
        "Media Error",
        BadgeTone::Danger,
        x + 18,
        cy.saturating_sub(28),
        92,
        20,
        pal,
    );
    sb.text_px(
        x + 18,
        cy + 2,
        13,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.danger,
        &fit_chars(err, (w.saturating_sub(36) / 8).max(16) as usize),
    );
}
