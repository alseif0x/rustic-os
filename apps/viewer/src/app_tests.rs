// SPDX-License-Identifier: Apache-2.0
//! Unit tests for RusticOS Graphical Media & Image Viewer (`/bin/viewer.elf`).

use super::*;
use alloc::collections::VecDeque;
use rustic_sdk::ui_kit::{AccentKind, ThemePalette, icon};

struct MockViewerBus {
    events: VecDeque<(&'static str, u64, &'static str)>,
    file_bytes: Vec<u8>,
    played_wav: usize,
    master_muted: bool,
    scenes_pushed: usize,
    last_image_dims: Option<(u64, u64)>,
    last_nodes: Vec<Value>,
    last_cmds: Vec<Value>,
    max_cmds_seen: usize,
    shell_config: Option<Value>,
    ui_theme: Option<&'static str>,
    dir_entries: Vec<&'static str>,
}

impl MockViewerBus {
    fn new(events: Vec<(&'static str, u64, &'static str)>, file_bytes: Vec<u8>) -> Self {
        Self {
            events: events.into(),
            file_bytes,
            played_wav: 0,
            master_muted: false,
            scenes_pushed: 0,
            last_image_dims: None,
            last_nodes: Vec::new(),
            last_cmds: Vec::new(),
            max_cmds_seen: 0,
            shell_config: None,
            ui_theme: None,
            dir_entries: Vec::new(),
        }
    }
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
            ("ui", "shell_config") => {
                if let Some(cfg) = self.shell_config.clone() {
                    ok(cfg)
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("ui", "theme") => {
                if let Some(t) = self.ui_theme {
                    ok(Value::Map(vec![(
                        String::from("theme"),
                        Value::Str(String::from(t)),
                    )]))
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("session", "status") => ok(Value::Map(vec![
                (String::from("theme"), Value::Str(String::from("dark"))),
                (String::from("volume"), Value::U64(80)),
            ])),
            ("ui", "open") => ok(Value::Map(vec![(String::from("window_id"), Value::U64(7))])),
            ("ui", "set_scene") => {
                self.scenes_pushed += 1;
                if let Some(Value::List(nodes)) = req.arg("nodes") {
                    self.last_nodes = nodes.clone();
                }
                if let Some(Value::List(cmds)) = req.arg("cmds") {
                    self.max_cmds_seen = self.max_cmds_seen.max(cmds.len());
                    for c in cmds {
                        if c.get("kind").and_then(Value::as_str) == Some("image") {
                            let w = c.get("w").and_then(Value::as_u64).unwrap_or(0);
                            let h = c.get("h").and_then(Value::as_u64).unwrap_or(0);
                            self.last_image_dims = Some((w, h));
                        }
                    }
                    self.last_cmds = cmds.clone();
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
            ("vfs", "list") => {
                let entries = self
                    .dir_entries
                    .iter()
                    .map(|name| {
                        Value::Map(vec![
                            (String::from("name"), Value::Str(String::from(*name))),
                            (String::from("is_dir"), Value::Bool(false)),
                        ])
                    })
                    .collect();
                ok(Value::Map(vec![(
                    String::from("entries"),
                    Value::List(entries),
                )]))
            }
            ("audio", "info") => ok(Value::Map(vec![(String::from("volume"), Value::U64(80))])),
            ("audio", "mixer_info") => ok(Value::Map(vec![
                (String::from("master_volume"), Value::U64(80)),
                (String::from("master_muted"), Value::Bool(self.master_muted)),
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
            ("audio", "mute") => {
                let muted = req.arg("muted").and_then(Value::as_bool).unwrap_or(true);
                self.master_muted = muted;
                ok(Value::Map(vec![(
                    String::from("muted"),
                    Value::Bool(muted),
                )]))
            }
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

fn sample_ppm() -> Vec<u8> {
    let mut ppm = b"P6\n16 12\n255\n".to_vec();
    for _ in 0..(16 * 12) {
        ppm.extend_from_slice(&[0x20, 0x80, 0xE0]);
    }
    ppm
}

#[test]
fn views_ppm_image_and_zooms_in_within_rbus_budget() {
    let mut bus = MockViewerBus::new(
        vec![
            ("click", NODE_BTN_SECONDARY, ""), // Zoom + -> 150%
            ("click", NODE_BTN_SECONDARY, ""), // Zoom + -> 200%
            ("close", 0, ""),
        ],
        sample_ppm(),
    );
    let cfg = ViewerConfig::parse("path=/home/joe/demo.ppm");
    execute(&mut bus, &cfg).unwrap();
    assert_eq!(bus.scenes_pushed, 3);
    let (w, h) = bus.last_image_dims.expect("image blit rendered");
    assert!(w >= 64 && h >= 48);
    assert!((w * h * 4) as usize <= MAX_SCENE_IMAGE_BYTES);
    assert!(
        bus.max_cmds_seen < 160,
        "image scene must stay < 160 cmds, got {}",
        bus.max_cmds_seen
    );
}

#[test]
fn plays_wav_audio_and_adjusts_volume() {
    let mut bus = MockViewerBus::new(
        vec![
            ("click", NODE_BTN_PRIMARY, ""),  // Play WAV
            ("click", NODE_BTN_MUTE, ""),     // Mute toggle
            ("click", NODE_BTN_TERTIARY, ""), // Vol +
            ("close", 0, ""),
        ],
        Vec::new(),
    );
    let cfg = ViewerConfig::parse("path=/home/joe/chime.wav");
    execute(&mut bus, &cfg).unwrap();
    assert_eq!(bus.played_wav, 1);
    assert_eq!(bus.scenes_pushed, 4);
    assert!(
        bus.max_cmds_seen < 160,
        "audio scene must stay < 160 cmds, got {}",
        bus.max_cmds_seen
    );
    assert!(
        bus.last_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("icon")
                && c.get("icon_id").and_then(Value::as_u64) == Some(u64::from(icon::VOLUME_MUTE))
        }),
        "muted audio control card must render volume-mute vector icon"
    );
}

#[test]
fn syncs_light_theme_accent_open_input_siblings_and_responsive_resize() {
    let mut bus = MockViewerBus::new(
        vec![
            ("click", NODE_BTN_OPEN, ""),
            ("set_value", NODE_PATH_INPUT, "/home/joe/chime.wav"),
            ("submit", NODE_PATH_INPUT, "/home/joe/chime.wav"),
            ("resize", 0, "320x240"),
            ("resize", 0, "3840x2160"),
            ("click", NODE_BTN_NEXT, ""),
            ("click", NODE_BTN_OPEN, ""),
            ("close", 0, ""),
        ],
        sample_ppm(),
    );
    bus.shell_config = Some(Value::Map(vec![(
        String::from("accent"),
        Value::Str(String::from("emerald")),
    )]));
    bus.ui_theme = Some("light");
    bus.dir_entries = vec!["chime.wav", "demo.ppm"];

    let cfg = ViewerConfig::parse("path=/home/joe/demo.ppm");
    execute(&mut bus, &cfg).unwrap();

    let expected_pal = ThemePalette::for_theme(false, AccentKind::Emerald);
    assert_eq!(
        bus.last_cmds[0].get("color").and_then(Value::as_u64),
        Some(u64::from(expected_pal.bg_window)),
        "viewer canvas must sync to Alabaster Mist Light palette"
    );
    assert!(
        bus.last_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("icon")
                && c.get("icon_id").and_then(Value::as_u64) == Some(u64::from(icon::VIEWER))
        }),
        "header bar must render icon::VIEWER"
    );
    let path_input = bus
        .last_nodes
        .iter()
        .find(|n| n.get("name").and_then(Value::as_str) == Some("MediaPathInput"))
        .expect("OpenMedia must expose MediaPathInput text_input");
    assert_eq!(
        path_input.get("role").and_then(Value::as_str),
        Some("text_input")
    );
    assert!(
        bus.last_nodes.iter().any(
            |n| n.get("name").and_then(Value::as_str) == Some("MediaPath")
                && n.get("text").and_then(Value::as_str) == Some("/home/joe/demo.ppm")
        ),
        "NextMedia must advance from chime.wav back to demo.ppm"
    );
    assert!(
        bus.max_cmds_seen < 160,
        "all frames across 320x240..3840x2160 must stay < 160 cmds, got {}",
        bus.max_cmds_seen
    );
}

#[test]
fn audio_unmuted_card_renders_volume_icon_copper_primary_and_resizes() {
    let mut bus = MockViewerBus::new(
        vec![
            ("click", NODE_BTN_PRIMARY, ""), // Play WAV
            ("resize", 0, "320x240"),
            ("resize", 0, "1920x1080"),
            ("close", 0, ""),
        ],
        Vec::new(),
    );
    let cfg = ViewerConfig::parse("path=/home/joe/chime.wav");
    execute(&mut bus, &cfg).unwrap();

    let dark_pal = ThemePalette::dark();
    assert_eq!(
        bus.last_cmds[0].get("color").and_then(Value::as_u64),
        Some(u64::from(dark_pal.bg_window)),
        "default fallback must use Obsidian Mist Dark"
    );
    assert!(
        bus.last_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("rounded_rect")
                && c.get("color").and_then(Value::as_u64) == Some(u64::from(dark_pal.accent))
        }),
        "Play WAV primary button and progress bar must use Copper accent"
    );
    assert!(
        bus.last_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("icon")
                && c.get("icon_id").and_then(Value::as_u64) == Some(u64::from(icon::VOLUME))
        }),
        "unmuted audio control card must render icon::VOLUME"
    );
    assert!(
        bus.max_cmds_seen < 160,
        "audio frames across 320x240..1920x1080 must stay < 160 cmds, got {}",
        bus.max_cmds_seen
    );
}
