// SPDX-License-Identifier: Apache-2.0
//! Semantic tree and 2D draw-command renderer for `/bin/viewer.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use crate::app::{
    MediaContent, NODE_BTN_PRIMARY, NODE_BTN_RELOAD, NODE_BTN_SECONDARY, NODE_BTN_TERTIARY,
    NODE_HEADING, NODE_META, NODE_STATUS, NODE_WINDOW, ViewerState, scale_image_for_scene,
};

struct Palette {
    bg: u64,
    toolbar: u64,
    canvas: u64,
    card: u64,
    border: u64,
    accent: u64,
    active: u64,
    danger: u64,
    text: u64,
    muted: u64,
    btn_text: u64,
    wave_hi: u64,
    wave_lo: u64,
}

fn palette_for(theme: &str) -> Palette {
    if theme == "light" {
        Palette {
            bg: 0xFFF2_F5FA,
            toolbar: 0xFFE6_EDF7,
            canvas: 0xFFDF_E7F2,
            card: 0xFFFF_FFFF,
            border: 0xFFB8_C7DC,
            accent: 0xFF2B_6CB0,
            active: 0xFF1F_8A5B,
            danger: 0xFFC5_3030,
            text: 0xFF14_2030,
            muted: 0xFF4A_607A,
            btn_text: 0xFFFF_FFFF,
            wave_hi: 0xFF25_63EB,
            wave_lo: 0xFF93_C5FD,
        }
    } else {
        Palette {
            bg: 0xFF0E_1622,
            toolbar: 0xFF16_2232,
            canvas: 0xFF0B_111B,
            card: 0xFF15_2234,
            border: 0xFF2E_4663,
            accent: 0xFF2D_74C4,
            active: 0xFF24_8256,
            danger: 0xFFB8_3B4A,
            text: 0xFFEA_F2FB,
            muted: 0xFF8F_A8C4,
            btn_text: 0xFFFF_FFFF,
            wave_hi: 0xFF38_BDF8,
            wave_lo: 0xFF1E_3A5F,
        }
    }
}

fn fit_line(text: &str, max_px: u64) -> String {
    let max_chars = (max_px / 8) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

#[allow(clippy::too_many_arguments)]
fn node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    value: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
    children: &[u64],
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
        (
            String::from("children"),
            Value::List(children.iter().map(|&c| Value::U64(c)).collect()),
        ),
    ])
}

fn cmd_rect(kind: &str, x: u64, y: u64, w: u64, h: u64, color: u64) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(color)),
    ])
}

fn cmd_text(x: u64, y: u64, text: &str, color: u64) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("color"), Value::U64(color)),
    ])
}

#[allow(clippy::too_many_arguments)]
fn push_button(
    nodes: &mut Vec<Value>,
    cmds: &mut Vec<Value>,
    children: &mut Vec<u64>,
    id: u64,
    name: &str,
    label: &str,
    bounds: (u64, u64, u64, u64),
    bg: u64,
    fg: u64,
) {
    let (x, y, w, h) = bounds;
    cmds.push(cmd_rect("fill_rect", x, y, w, h, bg));
    cmds.push(cmd_text(x + 8, y + 6, label, fg));
    nodes.push(node(
        id,
        "button",
        name,
        label,
        "",
        false,
        bounds,
        &["focus", "click"],
        &[],
    ));
    children.push(id);
}

pub fn build_scene(state: &ViewerState, win_w: u64, win_h: u64) -> (Vec<Value>, Vec<Value>) {
    let pal = palette_for(&state.theme);
    let cw = win_w.saturating_sub(4).max(320);
    let ch = win_h.saturating_sub(28).max(220);

    let mut cmds = Vec::new();
    let mut nodes = Vec::new();
    let mut children = Vec::new();

    // Background + toolbar
    cmds.push(cmd_rect("fill_rect", 0, 0, cw, ch, pal.bg));
    cmds.push(cmd_rect("fill_rect", 0, 0, cw, 40, pal.toolbar));
    cmds.push(cmd_rect("border", 0, 39, cw, 1, pal.border));

    let title_str = fit_line(&state.path, cw.saturating_sub(320));
    cmds.push(cmd_text(12, 12, &title_str, pal.text));
    nodes.push(node(
        NODE_HEADING,
        "heading",
        "MediaPath",
        &state.path,
        "",
        false,
        (12, 8, cw.saturating_sub(320).max(80), 24),
        &[],
        &[],
    ));
    children.push(NODE_HEADING);

    // Right-aligned toolbar action buttons
    let btn_y = 7u64;
    let reload_x = cw.saturating_sub(78);
    let b3_x = reload_x.saturating_sub(74);
    let b2_x = b3_x.saturating_sub(78);
    let b1_x = b2_x.saturating_sub(88);

    if state.is_audio() {
        push_button(
            &mut nodes,
            &mut cmds,
            &mut children,
            NODE_BTN_PRIMARY,
            "PlayWav",
            "Play WAV",
            (b1_x, btn_y, 82, 26),
            pal.active,
            pal.btn_text,
        );
        push_button(
            &mut nodes,
            &mut cmds,
            &mut children,
            NODE_BTN_SECONDARY,
            "VolDown",
            "Vol -",
            (b2_x, btn_y, 72, 26),
            pal.accent,
            pal.btn_text,
        );
        push_button(
            &mut nodes,
            &mut cmds,
            &mut children,
            NODE_BTN_TERTIARY,
            "VolUp",
            "Vol +",
            (b3_x, btn_y, 68, 26),
            pal.accent,
            pal.btn_text,
        );
    } else {
        push_button(
            &mut nodes,
            &mut cmds,
            &mut children,
            NODE_BTN_PRIMARY,
            "ZoomOut",
            "Zoom -",
            (b1_x, btn_y, 82, 26),
            pal.accent,
            pal.btn_text,
        );
        push_button(
            &mut nodes,
            &mut cmds,
            &mut children,
            NODE_BTN_SECONDARY,
            "ZoomIn",
            "Zoom +",
            (b2_x, btn_y, 72, 26),
            pal.accent,
            pal.btn_text,
        );
        push_button(
            &mut nodes,
            &mut cmds,
            &mut children,
            NODE_BTN_TERTIARY,
            "ZoomFit",
            "100%",
            (b3_x, btn_y, 68, 26),
            pal.active,
            pal.btn_text,
        );
    }
    push_button(
        &mut nodes,
        &mut cmds,
        &mut children,
        NODE_BTN_RELOAD,
        "Reload",
        "Reload",
        (reload_x, btn_y, 68, 26),
        pal.border,
        pal.text,
    );

    // Main viewport canvas
    let canvas_x = 12u64;
    let canvas_y = 50u64;
    let canvas_w = cw.saturating_sub(24);
    let canvas_h = ch.saturating_sub(104).max(120);
    cmds.push(cmd_rect(
        "fill_rect",
        canvas_x,
        canvas_y,
        canvas_w,
        canvas_h,
        pal.canvas,
    ));
    cmds.push(cmd_rect(
        "border", canvas_x, canvas_y, canvas_w, canvas_h, pal.border,
    ));

    let meta_text = match &state.content {
        MediaContent::Image {
            format,
            image,
            file_bytes,
        } => {
            let max_img_w = canvas_w.saturating_sub(24).min(240) as u32;
            let max_img_h = canvas_h.saturating_sub(42).min(180) as u32;
            let (vw, vh, argb) =
                scale_image_for_scene(image, state.zoom_pct(), max_img_w, max_img_h);
            let ix = canvas_x + canvas_w.saturating_sub(u64::from(vw)) / 2;
            let iy = canvas_y + canvas_h.saturating_sub(u64::from(vh) + 20) / 2;
            cmds.push(cmd_rect(
                "border",
                ix.saturating_sub(2),
                iy.saturating_sub(2),
                u64::from(vw) + 4,
                u64::from(vh) + 4,
                pal.accent,
            ));
            cmds.push(Value::Map(vec![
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
        MediaContent::Audio(meta) => {
            let card_w = canvas_w.saturating_sub(48).min(460);
            let card_h = canvas_h.saturating_sub(36).min(190);
            let card_x = canvas_x + canvas_w.saturating_sub(card_w) / 2;
            let card_y = canvas_y + canvas_h.saturating_sub(card_h) / 2;
            cmds.push(cmd_rect(
                "fill_rect",
                card_x,
                card_y,
                card_w,
                card_h,
                pal.card,
            ));
            cmds.push(cmd_rect(
                "border", card_x, card_y, card_w, card_h, pal.accent,
            ));
            let badge = format!("RIFF/WAVE PCM Audio  |  Volume: {}%", state.volume_pct);
            cmds.push(cmd_text(card_x + 16, card_y + 14, &badge, pal.text));

            // Stylized deterministic waveform equalizer bars inside the audio player card.
            let bars = 24u64;
            let bar_area_w = card_w.saturating_sub(32);
            let bar_step = (bar_area_w / bars).max(10);
            let bar_w = bar_step.saturating_sub(4).max(4);
            let wave_mid_y = card_y + 78;
            for i in 0..bars {
                let seed = (i.wrapping_mul(17) ^ meta.source_frames.wrapping_add(i * 7)) % 28;
                let half_h = 8 + seed;
                let bar_color = if meta.play_count > 0 {
                    pal.wave_hi
                } else {
                    pal.wave_lo
                };
                cmds.push(cmd_rect(
                    "fill_rect",
                    card_x + 16 + i * bar_step,
                    wave_mid_y.saturating_sub(half_h),
                    bar_w,
                    half_h * 2,
                    bar_color,
                ));
            }

            let details = format!(
                "{} Hz | {} ch | {}-bit PCM | {} ms ({} bytes)",
                meta.sample_rate, meta.channels, meta.bits_per_sample, meta.duration_ms, meta.bytes
            );
            cmds.push(cmd_text(
                card_x + 16,
                card_y + card_h.saturating_sub(46),
                &fit_line(&details, card_w.saturating_sub(32)),
                pal.muted,
            ));
            let plays = if meta.play_count > 0 {
                format!(
                    "Plays: {} (last {} stereo frames @ 48 kHz)",
                    meta.play_count, meta.last_played_frames
                )
            } else {
                String::from("Press [Play WAV] or Space/Enter to stream over Ring-3 audio")
            };
            cmds.push(cmd_text(
                card_x + 16,
                card_y + card_h.saturating_sub(24),
                &fit_line(&plays, card_w.saturating_sub(32)),
                pal.text,
            ));
            details
        }
        MediaContent::Error(err) => {
            cmds.push(cmd_text(
                canvas_x + 20,
                canvas_y + canvas_h / 2,
                &fit_line(err, canvas_w.saturating_sub(40)),
                pal.danger,
            ));
            err.clone()
        }
    };

    // Metadata line + footer status bar
    let meta_y = canvas_y + canvas_h + 6;
    cmds.push(cmd_text(
        14,
        meta_y,
        &fit_line(&meta_text, cw.saturating_sub(28)),
        pal.muted,
    ));
    nodes.push(node(
        NODE_META,
        "label",
        "MediaMeta",
        &meta_text,
        "",
        false,
        (14, meta_y, cw.saturating_sub(28), 18),
        &[],
        &[],
    ));
    children.push(NODE_META);

    let status_y = ch.saturating_sub(24);
    cmds.push(cmd_rect("fill_rect", 0, status_y, cw, 24, pal.toolbar));
    let status_color = if state.status_is_error {
        pal.danger
    } else {
        pal.text
    };
    cmds.push(cmd_text(
        12,
        status_y + 4,
        &fit_line(&state.status_line, cw.saturating_sub(24)),
        status_color,
    ));
    nodes.push(node(
        NODE_STATUS,
        "status_bar",
        "ViewerStatus",
        &state.status_line,
        "",
        false,
        (0, status_y, cw, 24),
        &[],
        &[],
    ));
    children.push(NODE_STATUS);

    let mut all_nodes = Vec::with_capacity(nodes.len() + 1);
    all_nodes.push(node(
        NODE_WINDOW,
        "window",
        "Viewer",
        &state.path,
        "",
        false,
        (0, 0, cw, ch),
        &[],
        &children,
    ));
    all_nodes.extend(nodes);
    (all_nodes, cmds)
}
