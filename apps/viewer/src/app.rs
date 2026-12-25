// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and `RBus` controller for `/bin/viewer.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_web::{DecodedImage, decode_image, parse_html, rasterize_svg_node};

use crate::scene::build_scene;

pub const NODE_WINDOW: u64 = 0;
pub const NODE_HEADING: u64 = 1;
pub const NODE_BTN_PRIMARY: u64 = 2; // Zoom Out (image) / Play WAV (audio)
pub const NODE_BTN_SECONDARY: u64 = 3; // Zoom In (image) / Vol - (audio)
pub const NODE_BTN_TERTIARY: u64 = 4; // Fit 100% (image) / Vol + (audio)
pub const NODE_BTN_RELOAD: u64 = 5;
pub const NODE_META: u64 = 6;
pub const NODE_STATUS: u64 = 7;
pub const NODE_BTN_MUTE: u64 = 8;

/// Discrete viewer zoom presets (percent).
pub const ZOOM_STEPS: [u32; 4] = [50, 100, 150, 200];

/// Maximum inline ARGB payload bytes embedded inside one `ui.set_scene` call (~20 KiB,
/// leaving ample headroom inside `RBusClient`'s 32 KiB `CALL_IN_CAP`).
pub const MAX_SCENE_IMAGE_BYTES: usize = 20_480;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewerConfig {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
    pub path: String,
    pub max_idle_polls: u64,
}

impl Default for ViewerConfig {
    fn default() -> Self {
        Self {
            x: 190,
            y: 66,
            w: 600,
            h: 440,
            path: String::from("/work/sample.png"),
            max_idle_polls: 0,
        }
    }
}

impl ViewerConfig {
    pub fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        for tok in raw.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                if k == "path" && v.starts_with('/') && !v.contains("..") {
                    cfg.path = String::from(v);
                } else if let Ok(n) = v.parse::<u64>() {
                    match k {
                        "win_x" => cfg.x = n,
                        "win_y" => cfg.y = n,
                        "win_w" => cfg.w = n.clamp(420, 1280),
                        "win_h" => cfg.h = n.clamp(300, 900),
                        "max_polls" => cfg.max_idle_polls = n,
                        _ => {}
                    }
                }
            }
        }
        cfg
    }
}

pub trait ViewerBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn sleep_briefly(&mut self);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MixerChannelView {
    pub id: u64,
    pub label: String,
    pub volume: u64,
    pub muted: bool,
    pub frames_written: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WavMetadata {
    pub sample_rate: u64,
    pub channels: u64,
    pub bits_per_sample: u64,
    pub duration_ms: u64,
    pub bytes: u64,
    pub source_frames: u64,
    pub last_played_frames: u64,
    pub play_count: u64,
    pub waveform: Vec<u8>,
}

#[derive(Clone, Debug)]
pub enum MediaContent {
    Image {
        format: &'static str,
        image: DecodedImage,
        file_bytes: usize,
    },
    Audio(WavMetadata),
    Error(String),
}

#[derive(Clone, Debug)]
pub struct ViewerState {
    pub theme: String,
    pub path: String,
    pub content: MediaContent,
    pub zoom_idx: usize,
    pub volume_pct: u64,
    pub master_muted: bool,
    pub mixer_channels: Vec<MixerChannelView>,
    pub mixed_frames: u64,
    pub streams_mixed: u64,
    pub multi_stream_mixes: u64,
    pub status_line: String,
    pub status_is_error: bool,
}

impl ViewerState {
    fn new(path: String) -> Self {
        Self {
            theme: String::from("dark"),
            path,
            content: MediaContent::Error(String::from("Loading media...")),
            zoom_idx: 1, // 100%
            volume_pct: 80,
            master_muted: false,
            mixer_channels: Vec::new(),
            mixed_frames: 0,
            streams_mixed: 0,
            multi_stream_mixes: 0,
            status_line: String::from("Loading media..."),
            status_is_error: false,
        }
    }

    pub fn zoom_pct(&self) -> u32 {
        ZOOM_STEPS[self.zoom_idx.min(ZOOM_STEPS.len() - 1)]
    }

    pub fn is_audio(&self) -> bool {
        is_wav_path(&self.path) || matches!(self.content, MediaContent::Audio(_))
    }
}

pub fn is_wav_path(path: &str) -> bool {
    path.rsplit('.')
        .next()
        .is_some_and(|e| e.eq_ignore_ascii_case("wav"))
}

pub fn is_svg_path(path: &str) -> bool {
    path.rsplit('.')
        .next()
        .is_some_and(|e| e.eq_ignore_ascii_case("svg"))
}

pub fn detect_image_format(path: &str, bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "PNG"
    } else if bytes.starts_with(&[0xFF, 0xD8]) {
        "JPEG"
    } else if bytes.starts_with(b"P6") || bytes.starts_with(b"P3") {
        "PPM"
    } else if bytes.starts_with(b"BM") {
        "BMP"
    } else if is_svg_path(path) {
        "SVG"
    } else {
        "IMAGE"
    }
}

/// Nearest-neighbor aspect-preserving rescaler fitting `img` inside `(max_w, max_h)` and
/// `MAX_SCENE_IMAGE_BYTES`, encoded as little-endian ARGB32 bytes for `ui.set_scene`.
pub fn scale_image_for_scene(
    img: &DecodedImage,
    zoom_pct: u32,
    max_w: u32,
    max_h: u32,
) -> (u32, u32, Vec<u8>) {
    let src_w = img.width.max(1);
    let src_h = img.height.max(1);

    // Base preview target around 64px on longest edge at 100%, scaling cleanly across 50..200%.
    let base_long = 64u64;
    let zoomed_long = (base_long * u64::from(zoom_pct)) / 100;
    let src_long = u64::from(src_w.max(src_h));
    let mut dst_w =
        ((u64::from(src_w) * zoomed_long).div_ceil(src_long)).clamp(1, u64::from(max_w)) as u32;
    let mut dst_h =
        ((u64::from(src_h) * zoomed_long).div_ceil(src_long)).clamp(1, u64::from(max_h)) as u32;

    // Enforce strict inline RBus byte cap (MAX_SCENE_IMAGE_BYTES / 4 pixels).
    let max_pixels = (MAX_SCENE_IMAGE_BYTES / 4) as u64;
    while u64::from(dst_w).saturating_mul(u64::from(dst_h)) > max_pixels && (dst_w > 1 || dst_h > 1)
    {
        dst_w = ((u64::from(dst_w) * 9) / 10).max(1) as u32;
        dst_h = ((u64::from(dst_h) * 9) / 10).max(1) as u32;
    }

    let mut argb = Vec::with_capacity((dst_w as usize) * (dst_h as usize) * 4);
    for dy in 0..dst_h {
        let sy = ((u64::from(dy) * u64::from(src_h)) / u64::from(dst_h)) as usize;
        let row_base = sy * (src_w as usize);
        for dx in 0..dst_w {
            let sx = ((u64::from(dx) * u64::from(src_w)) / u64::from(dst_w)) as usize;
            let px = img
                .pixels_argb
                .get(row_base + sx)
                .copied()
                .unwrap_or(0xFF00_0000);
            argb.extend_from_slice(&px.to_le_bytes());
        }
    }
    (dst_w, dst_h, argb)
}

fn rbus_req(
    service: &str,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn refresh_session_and_audio(bus: &mut impl ViewerBus, state: &mut ViewerState) {
    if let Ok(resp) = bus.call(&rbus_req(
        "session",
        "status",
        "service:session",
        Vec::new(),
    )) && resp.status.is_ok()
    {
        if let Some(t) = resp.payload.get("theme").and_then(Value::as_str) {
            state.theme = String::from(t);
        }
        if let Some(v) = resp.payload.get("volume").and_then(Value::as_u64) {
            state.volume_pct = v.min(100);
        }
    }
    if state.is_audio() {
        refresh_mixer(bus, state);
    }
}

fn refresh_mixer(bus: &mut impl ViewerBus, state: &mut ViewerState) {
    if let Ok(resp) = bus.call(&rbus_req(
        "audio",
        "mixer_info",
        "service:audio",
        Vec::new(),
    )) && resp.status.is_ok()
    {
        if let Some(v) = resp.payload.get("master_volume").and_then(Value::as_u64) {
            state.volume_pct = v.min(100);
        }
        if let Some(m) = resp.payload.get("master_muted").and_then(Value::as_bool) {
            state.master_muted = m;
        }
        if let Some(f) = resp.payload.get("mixed_frames").and_then(Value::as_u64) {
            state.mixed_frames = f;
        }
        if let Some(s) = resp.payload.get("streams_mixed").and_then(Value::as_u64) {
            state.streams_mixed = s;
        }
        if let Some(ms) = resp
            .payload
            .get("multi_stream_mixes")
            .and_then(Value::as_u64)
        {
            state.multi_stream_mixes = ms;
        }
        if let Some(Value::List(chs)) = resp.payload.get("channels") {
            let mut parsed = Vec::with_capacity(chs.len());
            for c in chs {
                parsed.push(MixerChannelView {
                    id: c.get("id").and_then(Value::as_u64).unwrap_or(0),
                    label: String::from(c.get("label").and_then(Value::as_str).unwrap_or("ch")),
                    volume: c
                        .get("volume")
                        .and_then(Value::as_u64)
                        .unwrap_or(100)
                        .min(100),
                    muted: c.get("muted").and_then(Value::as_bool).unwrap_or(false),
                    frames_written: c.get("frames_written").and_then(Value::as_u64).unwrap_or(0),
                });
            }
            state.mixer_channels = parsed;
        }
    } else if let Ok(resp) = bus.call(&rbus_req("audio", "info", "service:audio", Vec::new()))
        && resp.status.is_ok()
        && let Some(v) = resp.payload.get("volume").and_then(Value::as_u64)
    {
        state.volume_pct = v.min(100);
    }
}

fn load_media(bus: &mut impl ViewerBus, state: &mut ViewerState) {
    if is_wav_path(&state.path) {
        load_wav(bus, state);
    } else {
        load_image(bus, state);
    }
}

fn load_wav(bus: &mut impl ViewerBus, state: &mut ViewerState) {
    let req = rbus_req(
        "audio",
        "wav_info",
        "service:audio",
        vec![(String::from("path"), Value::Str(state.path.clone()))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            let meta = WavMetadata {
                sample_rate: resp
                    .payload
                    .get("sample_rate")
                    .and_then(Value::as_u64)
                    .unwrap_or(48_000),
                channels: resp
                    .payload
                    .get("channels")
                    .and_then(Value::as_u64)
                    .unwrap_or(2),
                bits_per_sample: resp
                    .payload
                    .get("bits_per_sample")
                    .and_then(Value::as_u64)
                    .unwrap_or(16),
                duration_ms: resp
                    .payload
                    .get("duration_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                bytes: resp
                    .payload
                    .get("bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                source_frames: resp
                    .payload
                    .get("source_frames")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                last_played_frames: 0,
                play_count: 0,
                waveform: match resp.payload.get("waveform") {
                    Some(Value::List(bars)) => bars
                        .iter()
                        .filter_map(Value::as_u64)
                        .map(|v| v.min(100) as u8)
                        .collect(),
                    _ => Vec::new(),
                },
            };
            state.status_is_error = false;
            state.status_line = format!(
                "WAV ready: {} Hz, {}ch, {}-bit ({} ms) — click [Play WAV]",
                meta.sample_rate, meta.channels, meta.bits_per_sample, meta.duration_ms
            );
            state.content = MediaContent::Audio(meta);
        }
        Ok(resp) => {
            let err = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| resp.status.err().map_or("wav_error", |e| e.as_str()));
            state.status_is_error = true;
            state.status_line = format!("Failed to inspect WAV: {err}");
            state.content = MediaContent::Error(state.status_line.clone());
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("IPC error inspecting WAV");
            state.content = MediaContent::Error(state.status_line.clone());
        }
    }
}

fn play_wav(bus: &mut impl ViewerBus, state: &mut ViewerState) {
    let req = rbus_req(
        "audio",
        "play_wav",
        "service:audio",
        vec![(String::from("path"), Value::Str(state.path.clone()))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            let frames = resp
                .payload
                .get("frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ms = resp
                .payload
                .get("duration_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if let MediaContent::Audio(ref mut meta) = state.content {
                meta.last_played_frames = frames;
                meta.play_count = meta.play_count.saturating_add(1);
            }
            state.status_is_error = false;
            state.status_line = format!(
                "Played {} frames ({} ms) at {}% volume{}",
                frames,
                ms,
                state.volume_pct,
                if state.master_muted { " [MUTED]" } else { "" }
            );
            refresh_mixer(bus, state);
        }
        Ok(resp) => {
            let err = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| resp.status.err().map_or("play_failed", |e| e.as_str()));
            state.status_is_error = true;
            state.status_line = format!("Audio playback failed: {err}");
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("IPC error playing WAV");
        }
    }
}

fn adjust_volume(bus: &mut impl ViewerBus, state: &mut ViewerState, delta: i64) {
    let next = (state.volume_pct as i64 + delta).clamp(0, 100) as u64;
    let req = rbus_req(
        "audio",
        "volume",
        "service:audio",
        vec![(String::from("level"), Value::U64(next))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            state.volume_pct = resp
                .payload
                .get("volume")
                .and_then(Value::as_u64)
                .unwrap_or(next)
                .min(100);
            state.status_is_error = false;
            state.status_line = format!("Master volume set to {}%", state.volume_pct);
            refresh_mixer(bus, state);
        }
        Ok(resp) => {
            let err = resp.status.err().map_or("volume_error", |e| e.as_str());
            state.status_is_error = true;
            state.status_line = format!("Volume update failed: {err}");
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("IPC error setting volume");
        }
    }
}

fn toggle_mute(bus: &mut impl ViewerBus, state: &mut ViewerState) {
    let req = rbus_req(
        "audio",
        "mute",
        "service:audio",
        vec![(String::from("muted"), Value::Bool(!state.master_muted))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            state.master_muted = resp
                .payload
                .get("muted")
                .and_then(Value::as_bool)
                .unwrap_or(!state.master_muted);
            state.status_is_error = false;
            state.status_line = if state.master_muted {
                String::from("Master audio output MUTED")
            } else {
                format!("Master audio output UNMUTED ({}%)", state.volume_pct)
            };
            refresh_mixer(bus, state);
        }
        Ok(resp) => {
            let err = resp.status.err().map_or("mute_error", |e| e.as_str());
            state.status_is_error = true;
            state.status_line = format!("Mute toggle failed: {err}");
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("IPC error toggling mute");
        }
    }
}

fn decode_svg_document(raw_svg: &[u8]) -> Option<DecodedImage> {
    let text = core::str::from_utf8(raw_svg).ok()?;
    let dom = parse_html(text);
    for idx in 0..dom.nodes().len() {
        if let rustic_web::NodeKind::Element(ref el) = dom.nodes()[idx].kind
            && el.tag.eq_ignore_ascii_case("svg")
        {
            return rasterize_svg_node(&dom, idx);
        }
    }
    None
}

fn load_image(bus: &mut impl ViewerBus, state: &mut ViewerState) {
    let req = rbus_req(
        "vfs",
        "read",
        &state.path,
        vec![(String::from("path"), Value::Str(state.path.clone()))],
    );
    let resp = match bus.call(&req) {
        Ok(r) => r,
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("IPC error reading image");
            state.content = MediaContent::Error(state.status_line.clone());
            return;
        }
    };
    if let Err(err) = resp.status {
        state.status_is_error = true;
        state.status_line = format!("Failed to open {}: {}", state.path, err.as_str());
        state.content = MediaContent::Error(state.status_line.clone());
        return;
    }
    let bytes: Vec<u8> = match resp.payload.get("content") {
        Some(Value::Bytes(b)) => b.clone(),
        Some(Value::Str(s)) => s.as_bytes().to_vec(),
        _ => Vec::new(),
    };
    let fmt = detect_image_format(&state.path, &bytes);
    let decoded = if is_svg_path(&state.path) {
        decode_svg_document(&bytes).or_else(|| decode_image(&bytes).ok())
    } else {
        decode_image(&bytes).ok()
    };
    match decoded {
        Some(img) => {
            state.status_is_error = false;
            state.status_line = format!(
                "Loaded {} {}x{} ({} bytes) | Zoom {}%",
                fmt,
                img.width,
                img.height,
                bytes.len(),
                state.zoom_pct()
            );
            state.content = MediaContent::Image {
                format: fmt,
                image: img,
                file_bytes: bytes.len(),
            };
        }
        None => {
            state.status_is_error = true;
            state.status_line = format!("Unsupported or corrupt image ({} bytes)", bytes.len());
            state.content = MediaContent::Error(state.status_line.clone());
        }
    }
}

fn push_scene(
    bus: &mut impl ViewerBus,
    window_id: u64,
    state: &ViewerState,
    w: u64,
    h: u64,
) -> Result<(), &'static str> {
    let (nodes, cmds) = build_scene(state, w, h);
    let resp = bus
        .call(&rbus_req(
            "ui",
            "set_scene",
            "service:ui",
            vec![
                (String::from("window_id"), Value::U64(window_id)),
                (String::from("nodes"), Value::List(nodes)),
                (String::from("cmds"), Value::List(cmds)),
            ],
        ))
        .map_err(|_| "set_scene_ipc")?;
    if resp.status.is_err() {
        return Err("set_scene_err");
    }
    Ok(())
}

fn parse_resize_arg(arg: &str) -> Option<(u64, u64)> {
    let (w, h) = arg.split_once('x')?;
    let pw = w.parse::<u64>().ok()?;
    let ph = h.parse::<u64>().ok()?;
    Some((pw.saturating_add(4), ph.saturating_add(28)))
}

pub fn execute(bus: &mut impl ViewerBus, cfg: &ViewerConfig) -> Result<(), &'static str> {
    let mut state = ViewerState::new(cfg.path.clone());
    refresh_session_and_audio(bus, &mut state);
    load_media(bus, &mut state);

    let file_name = state.path.rsplit('/').next().unwrap_or(&state.path);
    let title = format!("RusticOS Viewer — {file_name}");
    let open = bus
        .call(&rbus_req(
            "ui",
            "open",
            "service:ui",
            vec![
                (String::from("title"), Value::Str(title)),
                (String::from("x"), Value::U64(cfg.x)),
                (String::from("y"), Value::U64(cfg.y)),
                (String::from("w"), Value::U64(cfg.w)),
                (String::from("h"), Value::U64(cfg.h)),
            ],
        ))
        .map_err(|_| "ui_open_ipc")?;
    if open.status.is_err() {
        return Err("ui_open_err");
    }
    let window_id = open
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
        .ok_or("missing_window_id")?;

    let mut cur_w = cfg.w;
    let mut cur_h = cfg.h;
    push_scene(bus, window_id, &state, cur_w, cur_h)?;

    let mut idle_polls = 0u64;
    loop {
        let poll = bus
            .call(&rbus_req(
                "ui",
                "poll_event",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ))
            .map_err(|_| "poll_ipc")?;
        if poll.status.is_err() {
            break;
        }
        let has_event = poll
            .payload
            .get("has_event")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_event {
            idle_polls = idle_polls.saturating_add(1);
            if cfg.max_idle_polls > 0 && idle_polls >= cfg.max_idle_polls {
                let _ = bus.call(&rbus_req(
                    "ui",
                    "close",
                    "service:ui",
                    vec![(String::from("window_id"), Value::U64(window_id))],
                ));
                break;
            }
            bus.sleep_briefly();
            continue;
        }
        idle_polls = 0;

        let action = poll
            .payload
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("");
        let node_id = poll
            .payload
            .get("node_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let arg = poll
            .payload
            .get("arg")
            .and_then(Value::as_str)
            .unwrap_or("");

        if action == "close" || (action == "key" && arg == "Escape") {
            let _ = bus.call(&rbus_req(
                "ui",
                "close",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ));
            break;
        }

        let mut dirty = false;
        if action == "drop_file" && arg.starts_with('/') && !arg.contains("..") {
            state.path = String::from(arg);
            state.zoom_idx = 2;
            load_media(bus, &mut state);
            dirty = true;
        } else if action == "resize"
            && let Some((nw, nh)) = parse_resize_arg(arg)
        {
            cur_w = nw.clamp(360, 1920);
            cur_h = nh.clamp(260, 1200);
            dirty = true;
        } else if action == "click" {
            match node_id {
                NODE_BTN_PRIMARY => {
                    if state.is_audio() {
                        play_wav(bus, &mut state);
                    } else if state.zoom_idx > 0 {
                        state.zoom_idx -= 1;
                        state.status_line = format!("Zoom {}%", state.zoom_pct());
                    }
                    dirty = true;
                }
                NODE_BTN_SECONDARY => {
                    if state.is_audio() {
                        adjust_volume(bus, &mut state, -15);
                    } else if state.zoom_idx + 1 < ZOOM_STEPS.len() {
                        state.zoom_idx += 1;
                        state.status_line = format!("Zoom {}%", state.zoom_pct());
                    }
                    dirty = true;
                }
                NODE_BTN_TERTIARY => {
                    if state.is_audio() {
                        adjust_volume(bus, &mut state, 15);
                    } else {
                        state.zoom_idx = 1;
                        state.status_line = format!("Zoom reset to {}%", state.zoom_pct());
                    }
                    dirty = true;
                }
                NODE_BTN_MUTE if state.is_audio() => {
                    toggle_mute(bus, &mut state);
                    dirty = true;
                }
                NODE_BTN_RELOAD => {
                    refresh_session_and_audio(bus, &mut state);
                    load_media(bus, &mut state);
                    dirty = true;
                }
                _ => {}
            }
        } else if action == "key" {
            match arg {
                "+" | "=" if !state.is_audio() && state.zoom_idx + 1 < ZOOM_STEPS.len() => {
                    state.zoom_idx += 1;
                    state.status_line = format!("Zoom {}%", state.zoom_pct());
                    dirty = true;
                }
                "-" if !state.is_audio() && state.zoom_idx > 0 => {
                    state.zoom_idx -= 1;
                    state.status_line = format!("Zoom {}%", state.zoom_pct());
                    dirty = true;
                }
                " " | "Enter" if state.is_audio() => {
                    play_wav(bus, &mut state);
                    dirty = true;
                }
                "m" | "M" if state.is_audio() => {
                    toggle_mute(bus, &mut state);
                    dirty = true;
                }
                _ => {}
            }
        }

        if dirty {
            push_scene(bus, window_id, &state, cur_w, cur_h)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    struct MockViewerBus {
        events: VecDeque<(&'static str, u64, &'static str)>,
        file_bytes: Vec<u8>,
        played_wav: usize,
        scenes_pushed: usize,
        last_image_dims: Option<(u64, u64)>,
    }

    impl ViewerBus for MockViewerBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let ok = |payload: Value| {
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 1,
                })
            };
            match (req.service.as_str(), req.action.as_str()) {
                ("session", "status") => ok(Value::Map(vec![
                    (String::from("theme"), Value::Str(String::from("dark"))),
                    (String::from("volume"), Value::U64(80)),
                ])),
                ("ui", "open") => ok(Value::Map(vec![(String::from("window_id"), Value::U64(7))])),
                ("ui", "set_scene") => {
                    self.scenes_pushed += 1;
                    if let Some(Value::List(cmds)) = req.arg("cmds") {
                        for c in cmds {
                            if c.get("kind").and_then(Value::as_str) == Some("image") {
                                let w = c.get("w").and_then(Value::as_u64).unwrap_or(0);
                                let h = c.get("h").and_then(Value::as_u64).unwrap_or(0);
                                self.last_image_dims = Some((w, h));
                            }
                        }
                    }
                    ok(Value::Map(Vec::new()))
                }
                ("ui", "close") => ok(Value::Map(Vec::new())),
                ("ui", "poll_event") => {
                    if let Some((action, node_id, arg)) = self.events.pop_front() {
                        ok(Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("action"), Value::Str(String::from(action))),
                            (String::from("node_id"), Value::U64(node_id)),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ]))
                    } else {
                        ok(Value::Map(vec![(
                            String::from("has_event"),
                            Value::Bool(false),
                        )]))
                    }
                }
                ("vfs", "read") => ok(Value::Map(vec![(
                    String::from("content"),
                    Value::Bytes(self.file_bytes.clone()),
                )])),
                ("audio", "info") => ok(Value::Map(vec![(String::from("volume"), Value::U64(80))])),
                ("audio", "mixer_info") => ok(Value::Map(vec![
                    (String::from("master_volume"), Value::U64(80)),
                    (String::from("master_muted"), Value::Bool(false)),
                    (String::from("mixed_frames"), Value::U64(12_000)),
                    (
                        String::from("streams_mixed"),
                        Value::U64(self.played_wav as u64),
                    ),
                    (String::from("multi_stream_mixes"), Value::U64(0)),
                    (
                        String::from("channels"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("id"), Value::U64(0)),
                            (String::from("label"), Value::Str(String::from("chime.wav"))),
                            (String::from("volume"), Value::U64(100)),
                            (String::from("muted"), Value::Bool(false)),
                            (String::from("frames_written"), Value::U64(12_000)),
                        ])]),
                    ),
                ])),
                ("audio", "mute") => ok(Value::Map(vec![(
                    String::from("muted"),
                    req.arg("muted").cloned().unwrap_or(Value::Bool(true)),
                )])),
                ("audio", "wav_info") => ok(Value::Map(vec![
                    (String::from("sample_rate"), Value::U64(44_100)),
                    (String::from("channels"), Value::U64(2)),
                    (String::from("bits_per_sample"), Value::U64(16)),
                    (String::from("duration_ms"), Value::U64(250)),
                    (String::from("bytes"), Value::U64(44_144)),
                    (String::from("source_frames"), Value::U64(11_025)),
                    (
                        String::from("waveform"),
                        Value::List((0..24).map(|i| Value::U64(20 + (i * 3) % 70)).collect()),
                    ),
                ])),
                ("audio", "play_wav") => {
                    self.played_wav += 1;
                    ok(Value::Map(vec![
                        (String::from("frames"), Value::U64(12_000)),
                        (String::from("duration_ms"), Value::U64(250)),
                    ]))
                }
                ("audio", "volume") => ok(Value::Map(vec![(
                    String::from("volume"),
                    req.arg("level").cloned().unwrap_or(Value::U64(80)),
                )])),
                _ => ok(Value::Map(Vec::new())),
            }
        }

        fn sleep_briefly(&mut self) {}
    }

    #[test]
    fn views_ppm_image_and_zooms_in_within_rbus_budget() {
        let mut ppm = b"P6\n16 12\n255\n".to_vec();
        for _ in 0..(16 * 12) {
            ppm.extend_from_slice(&[0x20, 0x80, 0xE0]);
        }
        let mut bus = MockViewerBus {
            events: VecDeque::from([
                ("click", NODE_BTN_SECONDARY, ""), // Zoom + -> 150%
                ("click", NODE_BTN_SECONDARY, ""), // Zoom + -> 200%
                ("close", 0, ""),
            ]),
            file_bytes: ppm,
            played_wav: 0,
            scenes_pushed: 0,
            last_image_dims: None,
        };
        let cfg = ViewerConfig::parse("path=/home/joe/demo.ppm");
        execute(&mut bus, &cfg).unwrap();
        assert_eq!(bus.scenes_pushed, 3);
        let (w, h) = bus.last_image_dims.expect("image blit rendered");
        assert!(w >= 64 && h >= 48);
        assert!((w * h * 4) as usize <= MAX_SCENE_IMAGE_BYTES);
    }

    #[test]
    fn plays_wav_audio_and_adjusts_volume() {
        let mut bus = MockViewerBus {
            events: VecDeque::from([
                ("click", NODE_BTN_PRIMARY, ""),  // Play WAV
                ("click", NODE_BTN_MUTE, ""),     // Mute toggle
                ("click", NODE_BTN_TERTIARY, ""), // Vol +
                ("close", 0, ""),
            ]),
            file_bytes: Vec::new(),
            played_wav: 0,
            scenes_pushed: 0,
            last_image_dims: None,
        };
        let cfg = ViewerConfig::parse("path=/home/joe/chime.wav");
        execute(&mut bus, &cfg).unwrap();
        assert_eq!(bus.played_wav, 1);
        assert_eq!(bus.scenes_pushed, 4);
    }
}
