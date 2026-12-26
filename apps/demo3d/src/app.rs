// SPDX-License-Identifier: Apache-2.0
//! Interactive Ring-3 `demo3d` state machine, argument parser, `RBus` UI lifecycle,
//! and host unit tests (`#![no_std]`, `#![forbid(unsafe_code)]`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use crate::renderer::{
    PRESENT_H, PRESENT_W, RENDER_H, RENDER_W, build_present_surface, render_cube_frame,
};
use crate::virgl_cmd::build_cube_frame_stream;

pub const DEFAULT_WIN_X: u64 = 40;
pub const DEFAULT_WIN_Y: u64 = 40;
pub const DEFAULT_WIN_W: u64 = 380;
pub const DEFAULT_WIN_H: u64 = 330;
pub const DEFAULT_ANGLE: i32 = 32;
pub const ROTATE_STEP_DEG: i32 = 18;

pub const WINDOW_TITLE: &str = "RusticOS 3D Demo";
pub const NODE_ROOT: u64 = 0;
pub const NODE_STATUS: u64 = 1;
pub const NODE_ROTATE: u64 = 2;
pub const NODE_RESET: u64 = 3;
pub const NODE_CLOSE: u64 = 4;

const CHROME_BORDER: u32 = 2;
const CHROME_TITLE_H: u32 = 24;

/// Parsed space-separated `key=value` configuration for `/bin/demo3d.elf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Demo3dConfig {
    pub win_x: u64,
    pub win_y: u64,
    pub win_w: u64,
    pub win_h: u64,
    pub angle: i32,
    pub max_events: usize,
}

impl Default for Demo3dConfig {
    fn default() -> Self {
        Self {
            win_x: DEFAULT_WIN_X,
            win_y: DEFAULT_WIN_Y,
            win_w: DEFAULT_WIN_W,
            win_h: DEFAULT_WIN_H,
            angle: DEFAULT_ANGLE,
            max_events: 0,
        }
    }
}

impl Demo3dConfig {
    /// Parses optional space-separated `win_x=.. win_y=.. win_w=.. win_h=.. angle=.. max_events=..`.
    pub fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        for tok in raw.split_ascii_whitespace() {
            let Some((k, v)) = tok.split_once('=') else {
                continue;
            };
            match k {
                "win_x" => {
                    if let Ok(n) = v.parse::<u64>() {
                        cfg.win_x = n;
                    }
                }
                "win_y" => {
                    if let Ok(n) = v.parse::<u64>() {
                        cfg.win_y = n;
                    }
                }
                "win_w" => {
                    if let Ok(n) = v.parse::<u64>() {
                        cfg.win_w = n.clamp(160, 1280);
                    }
                }
                "win_h" => {
                    if let Ok(n) = v.parse::<u64>() {
                        cfg.win_h = n.clamp(120, 960);
                    }
                }
                "angle" => {
                    if let Ok(n) = v.parse::<i32>() {
                        cfg.angle = n.rem_euclid(360);
                    }
                }
                "max_events" => {
                    if let Ok(n) = v.parse::<usize>() {
                        cfg.max_events = n.min(256);
                    }
                }
                _ => {}
            }
        }
        cfg
    }
}

/// Abstract `RBus` client interface consumed by [`execute`].
pub trait Demo3dBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn sleep_briefly(&mut self);
}

/// Observable execution report returned on clean exit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Demo3dReport {
    pub window_id: u64,
    pub virgl: bool,
    pub final_angle: i32,
    pub frames_presented: usize,
    pub events_handled: usize,
    pub virgl_stream_bytes: usize,
}

fn client_dims(win_w: u64, win_h: u64) -> (u32, u32) {
    let cw = (win_w as u32)
        .saturating_sub(CHROME_BORDER * 2)
        .max(PRESENT_W);
    let ch = (win_h as u32)
        .saturating_sub(CHROME_TITLE_H + CHROME_BORDER * 2)
        .max(PRESENT_H);
    (cw, ch)
}

fn pipeline_label(virgl: bool) -> &'static str {
    if virgl {
        "VirGL 3D"
    } else {
        "SW-3D (VirtIO-GPU 2D)"
    }
}

fn build_semantic_nodes(
    client_w: u32,
    client_h: u32,
    scale: u32,
    angle: i32,
    virgl: bool,
    virgl_bytes: usize,
    focused: u64,
) -> Vec<Value> {
    let s = u64::from(scale.max(1));
    let mode = pipeline_label(virgl);
    let status_text = format!(
        "Mode: {mode} | angle={} | virgl_bytes={virgl_bytes} | faces=6",
        angle.rem_euclid(360)
    );
    vec![
        Value::Map(vec![
            (String::from("id"), Value::U64(NODE_ROOT)),
            (String::from("role"), Value::Str(String::from("window"))),
            (String::from("name"), Value::Str(String::from(WINDOW_TITLE))),
            (String::from("text"), Value::Str(String::new())),
            (String::from("value"), Value::Str(String::new())),
            (String::from("href"), Value::Str(String::new())),
            (String::from("focused"), Value::Bool(false)),
            (String::from("x"), Value::U64(0)),
            (String::from("y"), Value::U64(0)),
            (String::from("w"), Value::U64(u64::from(client_w))),
            (String::from("h"), Value::U64(u64::from(client_h))),
            (String::from("actions"), Value::List(Vec::new())),
            (
                String::from("children"),
                Value::List(vec![
                    Value::U64(NODE_STATUS),
                    Value::U64(NODE_ROTATE),
                    Value::U64(NODE_RESET),
                    Value::U64(NODE_CLOSE),
                ]),
            ),
        ]),
        semantic_leaf(
            NODE_STATUS,
            "status_bar",
            "status",
            &status_text,
            false,
            (0, 0, u64::from(PRESENT_W) * s, 8 * s),
            &[],
        ),
        semantic_leaf(
            NODE_ROTATE,
            "button",
            "Rotate",
            "Rotate",
            focused == NODE_ROTATE,
            (2 * s, 62 * s, 27 * s, 9 * s),
            &["focus", "click"],
        ),
        semantic_leaf(
            NODE_RESET,
            "button",
            "Reset",
            "Reset",
            focused == NODE_RESET,
            (32 * s, 62 * s, 26 * s, 9 * s),
            &["focus", "click"],
        ),
        semantic_leaf(
            NODE_CLOSE,
            "button",
            "Close",
            "Close",
            focused == NODE_CLOSE,
            (61 * s, 62 * s, 27 * s, 9 * s),
            &["focus", "click"],
        ),
    ]
}

fn semantic_leaf(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from(role))),
        (String::from("name"), Value::Str(String::from(name))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::new())),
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
        (String::from("children"), Value::List(Vec::new())),
    ])
}

fn query_ui_virgl(bus: &mut impl Demo3dBus) -> bool {
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from("info"),
        resource: String::from("service:ui"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(resp) = bus.call(&req) else {
        return false;
    };
    if resp.status.is_err() {
        return false;
    }
    resp.payload
        .get("virgl")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn open_window(bus: &mut impl Demo3dBus, cfg: &Demo3dConfig) -> Result<u64, &'static str> {
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from("open"),
        resource: String::from("service:ui"),
        args: vec![
            (
                String::from("title"),
                Value::Str(String::from(WINDOW_TITLE)),
            ),
            (String::from("x"), Value::U64(cfg.win_x)),
            (String::from("y"), Value::U64(cfg.win_y)),
            (String::from("w"), Value::U64(cfg.win_w)),
            (String::from("h"), Value::U64(cfg.win_h)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(|_| "ui_open_rpc")?;
    if resp.status.is_err() {
        return Err("ui_open_failed");
    }
    resp.payload
        .get("window_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
        .ok_or("missing_window_id")
}

fn close_window(bus: &mut impl Demo3dBus, window_id: u64) {
    let _ = bus.call(&CallRequest {
        service: String::from("ui"),
        action: String::from("close"),
        resource: String::from("service:ui"),
        args: vec![(String::from("window_id"), Value::U64(window_id))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

#[allow(clippy::too_many_arguments)]
fn render_and_present(
    bus: &mut impl Demo3dBus,
    window_id: u64,
    client_w: u32,
    client_h: u32,
    angle: i32,
    virgl: bool,
    focused: u64,
) -> Result<usize, &'static str> {
    let virgl_stream = build_cube_frame_stream(RENDER_W, RENDER_H, angle);
    let virgl_bytes = virgl_stream.len();
    let (cube_fb, _stats) = render_cube_frame(RENDER_W, RENDER_H, angle);
    let surface_argb = build_present_surface(&cube_fb, angle, virgl, focused);

    let scale = (client_w / PRESENT_W).min(client_h / PRESENT_H).clamp(1, 4);
    let nodes = build_semantic_nodes(
        client_w,
        client_h,
        scale,
        angle,
        virgl,
        virgl_bytes,
        focused,
    );

    // 1. Update SemanticTree with empty `cmds` so `client_surface` is preserved/untouched.
    let scene_req = CallRequest {
        service: String::from("ui"),
        action: String::from("set_scene"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("nodes"), Value::List(nodes)),
            (String::from("cmds"), Value::List(Vec::new())),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let scene_resp = bus.call(&scene_req).map_err(|_| "ui_set_scene_rpc")?;
    if scene_resp.status.is_err() {
        return Err("ui_set_scene_failed");
    }

    // 2. Present zero-copy shared-VMO ARGB surface via `ui.present_surface`.
    let present_req = CallRequest {
        service: String::from("ui"),
        action: String::from("present_surface"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("width"), Value::U64(u64::from(PRESENT_W))),
            (String::from("height"), Value::U64(u64::from(PRESENT_H))),
            (String::from("stride"), Value::U64(u64::from(PRESENT_W))),
            (String::from("scale"), Value::U64(u64::from(scale))),
            (String::from("argb"), Value::Bytes(surface_argb)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let present_resp = bus.call(&present_req).map_err(|_| "ui_present_rpc")?;
    if present_resp.status.is_err() {
        return Err("ui_present_failed");
    }
    Ok(virgl_bytes)
}

fn parse_size_arg(arg: &str) -> Option<(u32, u32)> {
    let (w_s, h_s) = arg.trim().split_once('x')?;
    let w = w_s.parse::<u32>().ok()?.max(PRESENT_W);
    let h = h_s.parse::<u32>().ok()?.max(PRESENT_H);
    Some((w, h))
}

/// Runs the interactive `/bin/demo3d.elf` lifecycle over `bus`.
pub fn execute(bus: &mut impl Demo3dBus, cfg: &Demo3dConfig) -> Result<Demo3dReport, &'static str> {
    let virgl = query_ui_virgl(bus);
    let window_id = open_window(bus, cfg)?;
    let (mut client_w, mut client_h) = client_dims(cfg.win_w, cfg.win_h);
    let mut angle = cfg.angle.rem_euclid(360);
    let mut focused = NODE_ROTATE;

    let mut virgl_stream_bytes =
        match render_and_present(bus, window_id, client_w, client_h, angle, virgl, focused) {
            Ok(bytes) => bytes,
            Err(err) => {
                close_window(bus, window_id);
                return Err(err);
            }
        };
    let mut frames_presented = 1usize;
    let mut events_handled = 0usize;
    let mut closed_cleanly = false;

    while cfg.max_events == 0 || events_handled < cfg.max_events {
        let poll_req = CallRequest {
            service: String::from("ui"),
            action: String::from("poll_event"),
            resource: String::from("service:ui"),
            args: vec![(String::from("window_id"), Value::U64(window_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = match bus.call(&poll_req) {
            Ok(r) => r,
            Err(_) => break,
        };
        if let Err(err) = resp.status {
            if err == RBusError::NotFound {
                closed_cleanly = true;
            }
            break;
        }
        let has_event = resp
            .payload
            .get("has_event")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_event {
            bus.sleep_briefly();
            continue;
        }

        events_handled += 1;
        let node_id = resp
            .payload
            .get("node_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let action = resp
            .payload
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("");
        let arg = resp
            .payload
            .get("arg")
            .and_then(Value::as_str)
            .unwrap_or("");

        let mut redraw = false;
        match action {
            "close" => {
                close_window(bus, window_id);
                closed_cleanly = true;
                break;
            }
            "click" => match node_id {
                NODE_ROTATE => {
                    angle = (angle + ROTATE_STEP_DEG).rem_euclid(360);
                    focused = NODE_ROTATE;
                    redraw = true;
                }
                NODE_RESET => {
                    angle = DEFAULT_ANGLE;
                    focused = NODE_RESET;
                    redraw = true;
                }
                NODE_CLOSE => {
                    close_window(bus, window_id);
                    closed_cleanly = true;
                    break;
                }
                _ => {}
            },
            "focus" => {
                if matches!(node_id, NODE_ROTATE | NODE_RESET | NODE_CLOSE) {
                    focused = node_id;
                    redraw = true;
                }
            }
            "key" => match arg {
                "ArrowRight" | "Right" | "r" | "R" | " " => {
                    angle = (angle + ROTATE_STEP_DEG).rem_euclid(360);
                    redraw = true;
                }
                "ArrowLeft" | "Left" => {
                    angle = (angle - ROTATE_STEP_DEG).rem_euclid(360);
                    redraw = true;
                }
                "0" => {
                    angle = DEFAULT_ANGLE;
                    redraw = true;
                }
                "Escape" | "q" | "Q" => {
                    close_window(bus, window_id);
                    closed_cleanly = true;
                    break;
                }
                _ => {}
            },
            "resize" => {
                if let Some((nw, nh)) = parse_size_arg(arg) {
                    client_w = nw;
                    client_h = nh;
                    redraw = true;
                }
            }
            _ => {}
        }

        if redraw {
            match render_and_present(bus, window_id, client_w, client_h, angle, virgl, focused) {
                Ok(bytes) => {
                    virgl_stream_bytes = bytes;
                    frames_presented += 1;
                }
                Err(err) => {
                    close_window(bus, window_id);
                    return Err(err);
                }
            }
        }
    }

    if !closed_cleanly {
        close_window(bus, window_id);
    }

    Ok(Demo3dReport {
        window_id,
        virgl,
        final_angle: angle,
        frames_presented,
        events_handled,
        virgl_stream_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    struct MockDemoBus {
        virgl: bool,
        events: VecDeque<(u64, &'static str, &'static str)>,
        last_nodes: Vec<Value>,
        last_present_bytes: Vec<u8>,
        present_count: usize,
        closed: bool,
    }

    impl MockDemoBus {
        fn new(virgl: bool) -> Self {
            Self {
                virgl,
                events: VecDeque::new(),
                last_nodes: Vec::new(),
                last_present_bytes: Vec::new(),
                present_count: 0,
                closed: false,
            }
        }
    }

    impl Demo3dBus for MockDemoBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "info") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("virgl"), Value::Bool(self.virgl))]),
                    audit_seq: 1,
                }),
                ("ui", "open") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("window_id"), Value::U64(7))]),
                    audit_seq: 2,
                }),
                ("ui", "set_scene") => {
                    if let Some(Value::List(nodes)) = req.arg("nodes") {
                        self.last_nodes = nodes.clone();
                    }
                    assert_eq!(req.arg("cmds"), Some(&Value::List(Vec::new())));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                        audit_seq: 3,
                    })
                }
                ("ui", "present_surface") => {
                    self.present_count += 1;
                    if let Some(Value::Bytes(raw)) = req.arg("argb") {
                        self.last_present_bytes = raw.clone();
                    }
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("ok"), Value::Bool(true)),
                            (String::from("blits"), Value::U64(self.present_count as u64)),
                        ]),
                        audit_seq: 4,
                    })
                }
                ("ui", "poll_event") => {
                    if let Some((nid, act, arg)) = self.events.pop_front() {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("node_id"), Value::U64(nid)),
                                (String::from("action"), Value::Str(String::from(act))),
                                (String::from("arg"), Value::Str(String::from(arg))),
                            ]),
                            audit_seq: 5,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![(
                                String::from("has_event"),
                                Value::Bool(false),
                            )]),
                            audit_seq: 5,
                        })
                    }
                }
                ("ui", "close") => {
                    self.closed = true;
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("closed"), Value::Bool(true))]),
                        audit_seq: 6,
                    })
                }
                _ => Err(RBusError::Unsupported),
            }
        }

        fn sleep_briefly(&mut self) {}
    }

    #[test]
    fn parses_args_and_runs_interactive_rotate_reset_close_loop() {
        let cfg =
            Demo3dConfig::parse("win_x=60 win_y=50 win_w=380 win_h=330 angle=32 max_events=8");
        assert_eq!(cfg.win_x, 60);
        assert_eq!(cfg.angle, 32);

        let mut bus = MockDemoBus::new(false);
        bus.events.push_back((NODE_ROTATE, "click", ""));
        bus.events.push_back((NODE_ROTATE, "click", ""));
        bus.events.push_back((NODE_RESET, "click", ""));
        bus.events.push_back((NODE_ROTATE, "click", ""));
        bus.events.push_back((0, "close", ""));

        let report = execute(&mut bus, &cfg).unwrap();
        assert_eq!(report.window_id, 7);
        assert!(!report.virgl);
        assert_eq!(report.final_angle, 50); // reset to 32 + 18 = 50
        assert_eq!(report.frames_presented, 5);
        assert_eq!(report.events_handled, 5);
        assert!(report.virgl_stream_bytes > 0);
        assert!(bus.closed);
        assert_eq!(
            bus.last_present_bytes.len(),
            (PRESENT_W * PRESENT_H * 4) as usize
        );

        let status = bus
            .last_nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_STATUS))
            .and_then(|n| n.get("text").and_then(Value::as_str))
            .unwrap();
        assert!(status.contains("SW-3D (VirtIO-GPU 2D)"));
        assert!(status.contains("angle=50"));
        assert!(status.contains("faces=6"));
    }

    #[test]
    fn honestly_labels_virgl_when_hardware_reports_virgl_true() {
        let cfg = Demo3dConfig::parse("max_events=1");
        let mut bus = MockDemoBus::new(true);
        bus.events.push_back((NODE_CLOSE, "click", ""));
        let report = execute(&mut bus, &cfg).unwrap();
        assert!(report.virgl);
        assert!(bus.closed);
        let status = bus
            .last_nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_STATUS))
            .and_then(|n| n.get("text").and_then(Value::as_str))
            .unwrap();
        assert!(status.contains("Mode: VirGL 3D"));
    }
}
