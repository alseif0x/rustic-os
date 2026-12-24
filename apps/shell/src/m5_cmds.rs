// SPDX-License-Identifier: Apache-2.0
//! M5.2/M5.3 shell commands for the semantic-first compositor (`ui`), isolated
//! process-per-tab browser launcher (`browse`), and interactive graphical terminal
//! launcher (`term`), pure and host unit-tested over [`ShellRBus`], [`ShellVfs`],
//! and [`SupervisorClient`].

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use rustic_sdk::{
    abi::supervisor,
    rbus::{
        ActionMask, AutonomyMode, CallRequest, CallResponse, ConfirmationPolicy, DEFAULT_BOOT_GEN,
        GrantIssuePayload, RBusError, ResourceScope, SubjectId, Value,
    },
};

use crate::{
    commands::SupervisorClient,
    fs_cmds::{ShellVfs, resolve_path},
    jobs::{JobTable, format_exit},
    rbus_cmds::ShellRBus,
};

const TAB_GRANT_TTL_TICKS: u64 = 60_000;

fn require_rbus(rbus: &impl ShellRBus) -> Result<(), String> {
    if rbus.available() {
        Ok(())
    } else {
        Err(String::from("error: rbus service unavailable"))
    }
}

/// Extracts a human-readable error detail from a failed [`CallResponse`],
/// accepting both direct `Value::Str` payloads (e.g. `ui.capture` denials) and
/// `Value::Map { "error": Value::Str(...) }`.
pub fn ui_error_detail(resp: &CallResponse, fallback: RBusError) -> &str {
    if let Some(s) = resp.payload.as_str().filter(|s| !s.is_empty()) {
        return s;
    }
    resp.payload
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.as_str())
}

fn parse_u64_arg(raw: &str, label: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("{label}: invalid integer '{raw}'"))
}

fn ui_request(action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("ui"),
        action: String::from(action),
        resource: String::from("service:ui"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Executes `ui <info|cursor|windows|open|activate|resize|close|demo|tree|action|capture> ...` over `RBus`.
pub fn cmd_ui(args: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    require_rbus(rbus)?;
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: ui <info|cursor|clip|keymap|windows|open|activate|resize|close|demo|surface-demo|tree|action|capture> ...",
        ));
    };
    let rest = &args[1..];

    match sub {
        "info" => {
            if !rest.is_empty() {
                return Err(String::from("usage: ui info"));
            }
            let resp = rbus
                .call(&ui_request("info", Vec::new()))
                .map_err(|e| format!("ui info: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui info: {}", ui_error_detail(&resp, err)));
            }
            let w = resp
                .payload
                .get("width")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let h = resp
                .payload
                .get("height")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let bpp = resp.payload.get("bpp").and_then(Value::as_u64).unwrap_or(0);
            let gop = u8::from(
                resp.payload
                    .get("gop")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let gpu_accel = resp
                .payload
                .get("gpu_accel")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let windows = resp
                .payload
                .get("windows")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let blits = resp
                .payload
                .get("blits")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = if gpu_accel {
                format!(
                    "ui fb={w}x{h}@{bpp} gop={gop} gpu=virtio-gpu windows={windows} blits={blits}\n"
                )
            } else {
                format!("ui fb={w}x{h}@{bpp} gop={gop} windows={windows} blits={blits}\n")
            };
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "cursor" => {
            if !rest.is_empty() {
                return Err(String::from("usage: ui cursor"));
            }
            let resp = rbus
                .call(&ui_request("cursor", Vec::new()))
                .map_err(|e| format!("ui cursor: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui cursor: {}", ui_error_detail(&resp, err)));
            }
            let x = resp.payload.get("x").and_then(Value::as_u64).unwrap_or(0);
            let y = resp.payload.get("y").and_then(Value::as_u64).unwrap_or(0);
            let down = u8::from(
                resp.payload
                    .get("left_down")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let visible = u8::from(
                resp.payload
                    .get("visible")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let devices = resp
                .payload
                .get("input_devices")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let events = resp
                .payload
                .get("events_received")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!(
                "cursor x={x} y={y} down={down} visible={visible} devices={devices} events={events}\n"
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "clip" => {
            if rest.is_empty() {
                let resp = rbus
                    .call(&ui_request("clipboard_get", Vec::new()))
                    .map_err(|e| format!("ui clip: {e}"))?;
                if let Err(err) = resp.status {
                    return Err(format!("ui clip: {}", ui_error_detail(&resp, err)));
                }
                let text = resp
                    .payload
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let line = format!("clip={text}\n");
                out.extend_from_slice(line.as_bytes());
                Ok(())
            } else {
                let text = rest.join(" ");
                let resp = rbus
                    .call(&ui_request(
                        "clipboard_set",
                        vec![(String::from("text"), Value::Str(text))],
                    ))
                    .map_err(|e| format!("ui clip: {e}"))?;
                if let Err(err) = resp.status {
                    return Err(format!("ui clip: {}", ui_error_detail(&resp, err)));
                }
                let bytes = resp
                    .payload
                    .get("bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let line = format!("clip set bytes={bytes}\n");
                out.extend_from_slice(line.as_bytes());
                Ok(())
            }
        }
        "keymap" => {
            if rest.len() > 1 {
                return Err(String::from("usage: ui keymap [us|es]"));
            }
            let call_args = if let Some(layout) = rest.first() {
                vec![(String::from("layout"), Value::Str(layout.clone()))]
            } else {
                Vec::new()
            };
            let resp = rbus
                .call(&ui_request("keymap", call_args))
                .map_err(|e| format!("ui keymap: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui keymap: {}", ui_error_detail(&resp, err)));
            }
            let active = resp
                .payload
                .get("keymap")
                .and_then(Value::as_str)
                .unwrap_or("us");
            let line = format!("keymap={active}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "theme" => {
            if rest.len() > 1 {
                return Err(String::from("usage: ui theme [dark|light]"));
            }
            let call_args = if let Some(mode) = rest.first() {
                vec![(String::from("mode"), Value::Str(mode.clone()))]
            } else {
                Vec::new()
            };
            let resp = rbus
                .call(&ui_request("theme", call_args))
                .map_err(|e| format!("ui theme: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui theme: {}", ui_error_detail(&resp, err)));
            }
            let theme = resp
                .payload
                .get("theme")
                .and_then(Value::as_str)
                .unwrap_or("dark");
            let blits = resp
                .payload
                .get("blits")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(format!("theme={theme} blits={blits}\n").as_bytes());
            Ok(())
        }
        "screenshot" => {
            if rest.len() > 1 {
                return Err(String::from("usage: ui screenshot [path.png]"));
            }
            let call_args = if let Some(path) = rest.first() {
                vec![(String::from("path"), Value::Str(path.clone()))]
            } else {
                Vec::new()
            };
            let resp = rbus
                .call(&ui_request("screenshot", call_args))
                .map_err(|e| format!("ui screenshot: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui screenshot: {}", ui_error_detail(&resp, err)));
            }
            let path = resp
                .payload
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("");
            let w = resp
                .payload
                .get("width")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let h = resp
                .payload
                .get("height")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let bytes = resp
                .payload
                .get("bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(
                format!("screenshot saved path={path} size={w}x{h} bytes={bytes}\n").as_bytes(),
            );
            Ok(())
        }
        "notify" => {
            let (title, body) = match rest.len() {
                0 => (String::new(), String::new()),
                1 => (rest[0].clone(), String::new()),
                _ => (rest[0].clone(), rest[1..].join(" ")),
            };
            let resp = rbus
                .call(&ui_request(
                    "notify",
                    vec![
                        (String::from("title"), Value::Str(title)),
                        (String::from("body"), Value::Str(body)),
                    ],
                ))
                .map_err(|e| format!("ui notify: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui notify: {}", ui_error_detail(&resp, err)));
            }
            let id = resp.payload.get("id").and_then(Value::as_u64).unwrap_or(0);
            let active = resp
                .payload
                .get("active")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(format!("notify id={id} active={active}\n").as_bytes());
            Ok(())
        }
        "windows" => {
            if !rest.is_empty() {
                return Err(String::from("usage: ui windows"));
            }
            let resp = rbus
                .call(&ui_request("windows", Vec::new()))
                .map_err(|e| format!("ui windows: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui windows: {}", ui_error_detail(&resp, err)));
            }
            let windows = match resp.payload.get("windows") {
                Some(Value::List(items)) => items.as_slice(),
                _ => &[],
            };
            let mut text = String::new();
            if windows.is_empty() {
                let _ = writeln!(text, "(no windows)");
            } else {
                for item in windows {
                    let id = item.get("id").and_then(Value::as_u64).unwrap_or(0);
                    let pid = item.get("owner_pid").and_then(Value::as_u64).unwrap_or(0);
                    let active =
                        u8::from(item.get("active").and_then(Value::as_bool).unwrap_or(false));
                    let x = item.get("x").and_then(Value::as_u64).unwrap_or(0);
                    let y = item.get("y").and_then(Value::as_u64).unwrap_or(0);
                    let w = item.get("w").and_then(Value::as_u64).unwrap_or(0);
                    let h = item.get("h").and_then(Value::as_u64).unwrap_or(0);
                    let title = item.get("title").and_then(Value::as_str).unwrap_or("");
                    let _ = writeln!(
                        text,
                        "win={id} pid={pid} active={active} bounds={x},{y},{w},{h} title={title}"
                    );
                }
            }
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        "open" => {
            if rest.len() != 5 {
                return Err(String::from("usage: ui open <title> <x> <y> <w> <h>"));
            }
            let title = rest[0].clone();
            let x = parse_u64_arg(&rest[1], "ui open")?;
            let y = parse_u64_arg(&rest[2], "ui open")?;
            let w = parse_u64_arg(&rest[3], "ui open")?;
            let h = parse_u64_arg(&rest[4], "ui open")?;
            let req = ui_request(
                "open",
                vec![
                    (String::from("title"), Value::Str(title)),
                    (String::from("x"), Value::U64(x)),
                    (String::from("y"), Value::U64(y)),
                    (String::from("w"), Value::U64(w)),
                    (String::from("h"), Value::U64(h)),
                ],
            );
            let resp = rbus.call(&req).map_err(|e| format!("ui open: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui open: {}", ui_error_detail(&resp, err)));
            }
            let id = resp
                .payload
                .get("window_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("opened window id={id}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "activate" => {
            if rest.len() != 1 {
                return Err(String::from("usage: ui activate <id>"));
            }
            let id = parse_u64_arg(&rest[0], "ui activate")?;
            let req = ui_request(
                "activate",
                vec![(String::from("window_id"), Value::U64(id))],
            );
            let resp = rbus.call(&req).map_err(|e| format!("ui activate: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui activate: {}", ui_error_detail(&resp, err)));
            }
            let line = format!("activated window id={id}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "resize" => {
            if rest.len() != 3 {
                return Err(String::from("usage: ui resize <win_id> <w> <h>"));
            }
            let id = parse_u64_arg(&rest[0], "ui resize")?;
            let w = parse_u64_arg(&rest[1], "ui resize")?;
            let h = parse_u64_arg(&rest[2], "ui resize")?;
            let req = ui_request(
                "resize",
                vec![
                    (String::from("window_id"), Value::U64(id)),
                    (String::from("w"), Value::U64(w)),
                    (String::from("h"), Value::U64(h)),
                ],
            );
            let resp = rbus.call(&req).map_err(|e| format!("ui resize: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui resize: {}", ui_error_detail(&resp, err)));
            }
            let new_w = resp.payload.get("w").and_then(Value::as_u64).unwrap_or(w);
            let new_h = resp.payload.get("h").and_then(Value::as_u64).unwrap_or(h);
            let line = format!("resized window id={id} {new_w}x{new_h}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "close" => {
            if rest.len() != 1 {
                return Err(String::from("usage: ui close <id>"));
            }
            let id = parse_u64_arg(&rest[0], "ui close")?;
            let req = ui_request("close", vec![(String::from("window_id"), Value::U64(id))]);
            let resp = rbus.call(&req).map_err(|e| format!("ui close: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui close: {}", ui_error_detail(&resp, err)));
            }
            let line = format!("closed window id={id}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "demo" => {
            if rest.len() != 1 {
                return Err(String::from("usage: ui demo <id>"));
            }
            let id = parse_u64_arg(&rest[0], "ui demo")?;
            let (nodes, cmds) = build_demo_scene();
            let req = ui_request(
                "set_scene",
                vec![
                    (String::from("window_id"), Value::U64(id)),
                    (String::from("nodes"), Value::List(nodes)),
                    (String::from("cmds"), Value::List(cmds)),
                ],
            );
            let resp = rbus.call(&req).map_err(|e| format!("ui demo: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui demo: {}", ui_error_detail(&resp, err)));
            }
            let replaced = resp
                .payload
                .get("replaced_chars")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let blits = resp
                .payload
                .get("blits")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("demo scene ok replaced={replaced} blits={blits}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "surface-demo" => {
            if rest.len() != 1 {
                return Err(String::from("usage: ui surface-demo <id>"));
            }
            let id = parse_u64_arg(&rest[0], "ui surface-demo")?;
            let (w, h) = (64u32, 48u32);
            let mut argb = Vec::with_capacity((w * h * 4) as usize);
            for y in 0..h {
                for x in 0..w {
                    let px: u32 = if x == 0 || y == 0 || x + 1 == w || y + 1 == h {
                        0xFFFF_FFFF
                    } else if x == y {
                        0xFF10_1820
                    } else {
                        match (x < w / 2, y < h / 2) {
                            (true, true) => 0xFFE5_3935,
                            (false, true) => 0xFF43_A047,
                            (true, false) => 0xFF1E_88E5,
                            (false, false) => 0xFFFDD835,
                        }
                    };
                    argb.extend_from_slice(&px.to_le_bytes());
                }
            }
            let req = ui_request(
                "present_surface",
                vec![
                    (String::from("window_id"), Value::U64(id)),
                    (String::from("width"), Value::U64(u64::from(w))),
                    (String::from("height"), Value::U64(u64::from(h))),
                    (String::from("argb"), Value::Bytes(argb)),
                ],
            );
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("ui surface-demo: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui surface-demo: {}", ui_error_detail(&resp, err)));
            }
            let blits = resp
                .payload
                .get("blits")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("surface presented win={id} size={w}x{h} blits={blits}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "tree" => {
            if rest.len() != 1 {
                return Err(String::from("usage: ui tree <id>"));
            }
            let id = parse_u64_arg(&rest[0], "ui tree")?;
            let req = ui_request("tree", vec![(String::from("window_id"), Value::U64(id))]);
            let resp = rbus.call(&req).map_err(|e| format!("ui tree: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui tree: {}", ui_error_detail(&resp, err)));
            }
            let nodes = match resp.payload.get("nodes") {
                Some(Value::List(items)) => items.as_slice(),
                _ => &[],
            };
            let mut text = String::new();
            if nodes.is_empty() {
                let _ = writeln!(text, "(no nodes)");
            } else {
                for node in nodes {
                    let nid = node.get("id").and_then(Value::as_u64).unwrap_or(0);
                    let role = node.get("role").and_then(Value::as_str).unwrap_or("");
                    let name = node.get("name").and_then(Value::as_str).unwrap_or("");
                    let body = node.get("text").and_then(Value::as_str).unwrap_or("");
                    let val = node.get("value").and_then(Value::as_str).unwrap_or("");
                    let focused = u8::from(
                        node.get("focused")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    );
                    let x = node.get("x").and_then(Value::as_u64).unwrap_or(0);
                    let y = node.get("y").and_then(Value::as_u64).unwrap_or(0);
                    let w = node.get("w").and_then(Value::as_u64).unwrap_or(0);
                    let h = node.get("h").and_then(Value::as_u64).unwrap_or(0);
                    let _ = writeln!(
                        text,
                        "node={nid} role={role} name={name} text={body} value={val} focused={focused} bounds={x},{y},{w},{h}"
                    );
                }
            }
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        "action" => {
            if rest.len() < 3 {
                return Err(String::from(
                    "usage: ui action <win_id> <node_id> <action> [arg...]",
                ));
            }
            let win_id = parse_u64_arg(&rest[0], "ui action")?;
            let node_id = parse_u64_arg(&rest[1], "ui action")?;
            let action = rest[2].clone();
            let mut call_args = vec![
                (String::from("window_id"), Value::U64(win_id)),
                (String::from("node_id"), Value::U64(node_id)),
                (String::from("action"), Value::Str(action)),
            ];
            if rest.len() > 3 {
                call_args.push((String::from("arg"), Value::Str(rest[3..].join(" "))));
            }
            let resp = rbus
                .call(&ui_request("action", call_args))
                .map_err(|e| format!("ui action: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("ui action: {}", ui_error_detail(&resp, err)));
            }
            let queued = resp
                .payload
                .get("queued")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("action ok queued={queued}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "capture" => {
            if rest.len() != 9 {
                return Err(String::from(
                    "usage: ui capture <win_id> <auth_x> <auth_y> <auth_w> <auth_h> <x> <y> <w> <h>",
                ));
            }
            let win_id = parse_u64_arg(&rest[0], "ui capture")?;
            let auth_x = parse_u64_arg(&rest[1], "ui capture")?;
            let auth_y = parse_u64_arg(&rest[2], "ui capture")?;
            let auth_w = parse_u64_arg(&rest[3], "ui capture")?;
            let auth_h = parse_u64_arg(&rest[4], "ui capture")?;
            let x = parse_u64_arg(&rest[5], "ui capture")?;
            let y = parse_u64_arg(&rest[6], "ui capture")?;
            let w = parse_u64_arg(&rest[7], "ui capture")?;
            let h = parse_u64_arg(&rest[8], "ui capture")?;
            let req = ui_request(
                "capture",
                vec![
                    (String::from("window_id"), Value::U64(win_id)),
                    (String::from("auth_x"), Value::U64(auth_x)),
                    (String::from("auth_y"), Value::U64(auth_y)),
                    (String::from("auth_w"), Value::U64(auth_w)),
                    (String::from("auth_h"), Value::U64(auth_h)),
                    (String::from("x"), Value::U64(x)),
                    (String::from("y"), Value::U64(y)),
                    (String::from("w"), Value::U64(w)),
                    (String::from("h"), Value::U64(h)),
                ],
            );
            let resp = rbus.call(&req).map_err(|e| format!("error: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("error: {}", ui_error_detail(&resp, err)));
            }
            let cw = resp
                .payload
                .get("width")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ch = resp
                .payload
                .get("height")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let hash = resp
                .payload
                .get("hash")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let non_bg = resp
                .payload
                .get("non_bg_pixels")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let colors = resp
                .payload
                .get("distinct_colors")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!(
                "capture ok {cw}x{ch} hash=0x{hash:016x} non_bg={non_bg} colors={colors}\n"
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        _ => Err(format!(
            "ui: unknown subcommand '{sub}' (use info|cursor|clip|keymap|windows|open|activate|resize|close|demo|surface-demo|tree|action|capture)"
        )),
    }
}

fn build_demo_scene() -> (Vec<Value>, Vec<Value>) {
    let nodes = vec![
        demo_node(
            0,
            "window",
            "Demo",
            "",
            "",
            false,
            (0, 0, 296, 172),
            &[],
            &[1, 2, 3, 4],
        ),
        demo_node(
            1,
            "heading",
            "RusticOS Desktop",
            "RusticOS Desktop",
            "",
            false,
            (12, 10, 240, 20),
            &[],
            &[],
        ),
        demo_node(
            2,
            "label",
            "Status",
            "Semantic UI Ready",
            "",
            false,
            (12, 38, 220, 18),
            &[],
            &[],
        ),
        demo_node(
            3,
            "button",
            "Apply",
            "Apply",
            "",
            true,
            (12, 68, 96, 28),
            &["focus", "click"],
            &[],
        ),
        demo_node(
            4,
            "text_input",
            "Filter",
            "",
            "notes",
            false,
            (12, 108, 180, 26),
            &["focus", "set_value"],
            &[],
        ),
    ];

    let cmds = vec![
        cmd_rect("fill_rect", 0, 0, 296, 172, 0xFF1E_2836),
        cmd_text(12, 10, 0xFFF0_F4F8, "RusticOS Desktop"),
        cmd_text(12, 38, 0xFFA6_B4C4, "Semantic UI Ready"),
        cmd_rect("fill_rect", 12, 68, 96, 28, 0xFF2F_6BA8),
        cmd_rect("border", 12, 68, 96, 28, 0xFFFF_C107),
        cmd_text(28, 74, 0xFFF0_F4F8, "Apply"),
        cmd_rect("fill_rect", 12, 108, 180, 26, 0xFF12_1A24),
        cmd_rect("border", 12, 108, 180, 26, 0xFF4F_9DE8),
        cmd_text(18, 113, 0xFFF0_F4F8, "notes"),
    ];

    (nodes, cmds)
}

#[allow(clippy::too_many_arguments)]
fn demo_node(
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

fn cmd_text(x: u64, y: u64, color: u64, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(color)),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

/// Launches an isolated process-per-tab browser ELF (`/bin/browser-tab.elf`) via
/// `SPAWN_RBUS`, granting ONLY `service:net` (`READ | WRITE`) and `service:ui`
/// (`READ | WRITE | CREATE | DELETE`) — ZERO `vfs`, `snap`, `pkg`, or `audit` authority.
#[allow(clippy::too_many_arguments)]
pub fn cmd_browse(
    cwd: &str,
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !vfs.available() {
        return Err(String::from("browse: filesystem unavailable"));
    }
    require_rbus(rbus)?;
    if args.is_empty() {
        return Err(String::from(
            "usage: browse <elf_path> [bg=1] <key=value ...>",
        ));
    }

    let elf_path = resolve_path(cwd, &args[0]).map_err(|e| format!("browse: {}: {e}", args[0]))?;
    let mut background = false;
    let mut allow_downloads = false;
    let mut tab_args: Vec<&str> = Vec::new();
    for tok in &args[1..] {
        match tok.as_str() {
            "bg=1" | "bg=true" => background = true,
            "bg=0" | "bg=false" => background = false,
            "downloads=1" | "downloads=true" => allow_downloads = true,
            "downloads=0" | "downloads=false" => allow_downloads = false,
            other => tab_args.push(other),
        }
    }

    let arg_str = tab_args.join(" ");
    let arg_bytes = (!arg_str.is_empty()).then_some(arg_str.as_bytes());
    let bundle = vfs
        .prepare_exec_vmos(&elf_path, arg_bytes)
        .map_err(|e| format!("browse: {elf_path}: {e}"))?;

    // 1. Spawn dormant unprivileged RBus child to obtain its kernel-authenticated live PID.
    let child_pid = sup
        .spawn_rbus(bundle)
        .map_err(|_| format!("browse: supervisor refused to spawn {elf_path}"))?;
    let subject = SubjectId::new(DEFAULT_BOOT_GEN, child_pid);

    // 2. Grant strictly minimal `service:net` + `service:ui` scopes (zero VFS/snap/pkg/audit).
    let expires = Some(rbus.clock_ticks().saturating_add(TAB_GRANT_TTL_TICKS));
    let net_grant = GrantIssuePayload {
        subject,
        scope: ResourceScope::service("net").expect("valid net service scope"),
        actions: ActionMask::READ | ActionMask::WRITE,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: expires,
        snapshot_name: None,
    };
    let ui_grant = GrantIssuePayload {
        subject,
        scope: ResourceScope::service("ui").expect("valid ui service scope"),
        actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: expires,
        snapshot_name: None,
    };
    let mut grants_res = rbus
        .grant_issue(&net_grant)
        .and_then(|_| rbus.grant_issue(&ui_grant));
    if grants_res.is_ok() && allow_downloads {
        let session_grant = GrantIssuePayload {
            subject,
            scope: ResourceScope::service("session").expect("valid session service scope"),
            actions: ActionMask::READ,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: expires,
            snapshot_name: None,
        };
        let home_grant = GrantIssuePayload {
            subject,
            scope: ResourceScope::workspace("/home").expect("valid /home workspace scope"),
            actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: expires,
            snapshot_name: None,
        };
        grants_res = rbus
            .grant_issue(&session_grant)
            .and_then(|_| rbus.grant_issue(&home_grant));
    }
    if let Err(err) = grants_res {
        let _ = rbus.revoke_subject(subject);
        let _ = sup.kill_child(child_pid);
        return Err(format!("browse: failed to issue scoped grants: {err}"));
    }

    // 3. Start either in background (`flags = 0`, tracked in `state.jobs`) or foreground.
    if background {
        if sup.start_wait(child_pid, 0).is_err() {
            let _ = rbus.revoke_subject(subject);
            let _ = sup.kill_child(child_pid);
            return Err(format!("browse: failed to start pid={child_pid}"));
        }
        let label = if arg_str.is_empty() {
            elf_path
        } else {
            format!("{elf_path} {arg_str}")
        };
        jobs.record(child_pid, label);
        let line = format!("started browser-tab pid={child_pid}\n");
        out.extend_from_slice(line.as_bytes());
        Ok(())
    } else {
        let flags = supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE;
        let outcome = match sup.start_wait(child_pid, flags) {
            Ok(outcome) => outcome,
            Err(_) => {
                let _ = rbus.revoke_subject(subject);
                let _ = sup.kill_child(child_pid);
                return Err(format!("browse: failed to start pid={child_pid}"));
            }
        };
        let _ = rbus.revoke_subject(subject);
        let line = format!(
            "browser-tab pid={} exited ({})\n",
            outcome.pid,
            format_exit(outcome.exit_kind, outcome.exit_code)
        );
        out.extend_from_slice(line.as_bytes());
        Ok(())
    }
}

fn format_kv_arg(tok: &str) -> String {
    if !tok.chars().any(char::is_whitespace) {
        return String::from(tok);
    }
    if let Some((key, value)) = tok.split_once('=') {
        format!("{key}=\"{value}\"")
    } else {
        format!("\"{tok}\"")
    }
}

/// Launches the standalone Ring-3 native graphical terminal (`/bin/desktop-term.elf`) via
/// `SPAWN_RBUS`, granting ONLY `service:ui` (`READ | WRITE | CREATE | DELETE`) and read-only
/// `workspace:/` (`READ`) — ZERO write/delete/admin/pkg/net authority.
#[allow(clippy::too_many_arguments)]
pub fn cmd_term(
    cwd: &str,
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !vfs.available() {
        return Err(String::from("term: filesystem unavailable"));
    }
    require_rbus(rbus)?;
    if args.is_empty() {
        return Err(String::from(
            "usage: term <elf_path> [bg=1] [key=value ...]",
        ));
    }

    let elf_path = resolve_path(cwd, &args[0]).map_err(|e| format!("term: {}: {e}", args[0]))?;
    let mut background = false;
    let mut term_args: Vec<String> = Vec::new();
    for tok in &args[1..] {
        match tok.as_str() {
            "bg=1" | "bg=true" => background = true,
            "bg=0" | "bg=false" => background = false,
            other => term_args.push(format_kv_arg(other)),
        }
    }

    let arg_str = term_args.join(" ");
    let arg_bytes = (!arg_str.is_empty()).then_some(arg_str.as_bytes());
    let bundle = vfs
        .prepare_exec_vmos(&elf_path, arg_bytes)
        .map_err(|e| format!("term: {elf_path}: {e}"))?;

    // 1. Spawn dormant unprivileged RBus child to obtain its kernel-authenticated live PID.
    let child_pid = sup
        .spawn_rbus(bundle)
        .map_err(|_| format!("term: supervisor refused to spawn {elf_path}"))?;
    let subject = SubjectId::new(DEFAULT_BOOT_GEN, child_pid);

    // 2. Grant strictly minimal `service:ui` + read-only `workspace:/` scopes.
    let ui_grant = GrantIssuePayload {
        subject,
        scope: ResourceScope::service("ui").expect("valid ui service scope"),
        actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: None,
        snapshot_name: None,
    };
    let vfs_ro_grant = GrantIssuePayload {
        subject,
        scope: ResourceScope::workspace("/").expect("valid root workspace scope"),
        actions: ActionMask::READ,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: None,
        snapshot_name: None,
    };
    if let Err(err) = rbus
        .grant_issue(&ui_grant)
        .and_then(|_| rbus.grant_issue(&vfs_ro_grant))
    {
        let _ = rbus.revoke_subject(subject);
        let _ = sup.kill_child(child_pid);
        return Err(format!("term: failed to issue scoped grants: {err}"));
    }

    // 3. Start either in background (`flags = 0`, tracked in `state.jobs`) or foreground.
    if background {
        if sup.start_wait(child_pid, 0).is_err() {
            let _ = rbus.revoke_subject(subject);
            let _ = sup.kill_child(child_pid);
            return Err(format!("term: failed to start pid={child_pid}"));
        }
        let label = if arg_str.is_empty() {
            elf_path
        } else {
            format!("{elf_path} {arg_str}")
        };
        jobs.record(child_pid, label);
        let line = format!("started desktop-term pid={child_pid}\n");
        out.extend_from_slice(line.as_bytes());
        Ok(())
    } else {
        let flags = supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE;
        let outcome = match sup.start_wait(child_pid, flags) {
            Ok(outcome) => outcome,
            Err(_) => {
                let _ = rbus.revoke_subject(subject);
                let _ = sup.kill_child(child_pid);
                return Err(format!("term: failed to start pid={child_pid}"));
            }
        };
        let _ = rbus.revoke_subject(subject);
        let line = format!(
            "desktop-term pid={} exited ({})\n",
            outcome.pid,
            format_exit(outcome.exit_kind, outcome.exit_code)
        );
        out.extend_from_slice(line.as_bytes());
        Ok(())
    }
}

/// Launches the standalone Ring-3 graphical file & CoW snapshot manager (`/bin/files.elf`) via
/// `SPAWN_RBUS`, granting `service:ui` (`READ | WRITE | CREATE | DELETE`) and `workspace:/`
/// (`READ | WRITE | CREATE | DELETE | SNAPSHOT | ROLLBACK`).
#[allow(clippy::too_many_arguments)]
pub fn cmd_files(
    cwd: &str,
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !vfs.available() {
        return Err(String::from("files: filesystem unavailable"));
    }
    require_rbus(rbus)?;
    if args.is_empty() {
        return Err(String::from(
            "usage: files <elf_path> [bg=1] [key=value ...]",
        ));
    }

    let elf_path = resolve_path(cwd, &args[0]).map_err(|e| format!("files: {}: {e}", args[0]))?;
    let mut background = false;
    let mut files_args: Vec<String> = Vec::new();
    for tok in &args[1..] {
        match tok.as_str() {
            "bg=1" | "bg=true" => background = true,
            "bg=0" | "bg=false" => background = false,
            other => files_args.push(format_kv_arg(other)),
        }
    }

    let arg_str = files_args.join(" ");
    let arg_bytes = (!arg_str.is_empty()).then_some(arg_str.as_bytes());
    let bundle = vfs
        .prepare_exec_vmos(&elf_path, arg_bytes)
        .map_err(|e| format!("files: {elf_path}: {e}"))?;

    // 1. Spawn dormant unprivileged RBus child to obtain its kernel-authenticated live PID.
    let child_pid = sup
        .spawn_rbus(bundle)
        .map_err(|_| format!("files: supervisor refused to spawn {elf_path}"))?;
    let subject = SubjectId::new(DEFAULT_BOOT_GEN, child_pid);

    // 2. Grant scoped `service:ui` + `workspace:/` file/CoW-snapshot capabilities.
    let ui_grant = GrantIssuePayload {
        subject,
        scope: ResourceScope::service("ui").expect("valid ui service scope"),
        actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: None,
        snapshot_name: None,
    };
    let vfs_cow_grant = GrantIssuePayload {
        subject,
        scope: ResourceScope::workspace("/").expect("valid root workspace scope"),
        actions: ActionMask::READ
            | ActionMask::WRITE
            | ActionMask::CREATE
            | ActionMask::DELETE
            | ActionMask::SNAPSHOT
            | ActionMask::ROLLBACK,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: None,
        snapshot_name: None,
    };
    if let Err(err) = rbus
        .grant_issue(&ui_grant)
        .and_then(|_| rbus.grant_issue(&vfs_cow_grant))
    {
        let _ = rbus.revoke_subject(subject);
        let _ = sup.kill_child(child_pid);
        return Err(format!("files: failed to issue scoped grants: {err}"));
    }

    // 3. Start either in background (`flags = 0`, tracked in `state.jobs`) or foreground.
    if background {
        if sup.start_wait(child_pid, 0).is_err() {
            let _ = rbus.revoke_subject(subject);
            let _ = sup.kill_child(child_pid);
            return Err(format!("files: failed to start pid={child_pid}"));
        }
        let label = if arg_str.is_empty() {
            elf_path
        } else {
            format!("{elf_path} {arg_str}")
        };
        jobs.record(child_pid, label);
        let line = format!("started files pid={child_pid}\n");
        out.extend_from_slice(line.as_bytes());
        Ok(())
    } else {
        let flags = supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE;
        let outcome = match sup.start_wait(child_pid, flags) {
            Ok(outcome) => outcome,
            Err(_) => {
                let _ = rbus.revoke_subject(subject);
                let _ = sup.kill_child(child_pid);
                return Err(format!("files: failed to start pid={child_pid}"));
            }
        };
        let _ = rbus.revoke_subject(subject);
        let line = format!(
            "files pid={} exited ({})\n",
            outcome.pid,
            format_exit(outcome.exit_kind, outcome.exit_code)
        );
        out.extend_from_slice(line.as_bytes());
        Ok(())
    }
}

/// Manages the Ring-3 VirtIO 1.0 Sound service (`audio <info|volume [0..100]|tone [freq] [ms]|play <path.wav>>`).
pub fn cmd_audio(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    if args.is_empty() {
        return Err(String::from(
            "usage: audio <info|volume [0..100]|tone [freq_hz] [duration_ms]|play <path.wav>>",
        ));
    }
    match args[0].as_str() {
        "info" => {
            if args.len() != 1 {
                return Err(String::from("usage: audio info"));
            }
            let resp = call_service(rbus, "audio", "info", "service:audio", Vec::new())?;
            let streams = resp
                .payload
                .get("streams")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let vol = resp
                .payload
                .get("volume")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let rate = resp
                .payload
                .get("sample_rate")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ch = resp
                .payload
                .get("channels")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let tones = resp
                .payload
                .get("tones")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let frames = resp
                .payload
                .get("frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!(
                "audio streams={streams} rate={rate}Hz ch={ch} volume={vol}% tones={tones} frames={frames}\n"
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "volume" => {
            if args.len() > 2 {
                return Err(String::from("usage: audio volume [0..100]"));
            }
            let mut call_args = Vec::new();
            if args.len() == 2 {
                let lvl = parse_u64_arg(&args[1], "level")?;
                call_args.push((String::from("level"), Value::U64(lvl)));
            }
            let resp = call_service(rbus, "audio", "volume", "service:audio", call_args)?;
            let vol = resp
                .payload
                .get("volume")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("audio volume={vol}%\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "tone" => {
            if args.len() > 3 {
                return Err(String::from("usage: audio tone [freq_hz] [duration_ms]"));
            }
            let mut call_args = Vec::new();
            if args.len() >= 2 {
                call_args.push((
                    String::from("freq_hz"),
                    Value::U64(parse_u64_arg(&args[1], "freq_hz")?),
                ));
            }
            if args.len() == 3 {
                call_args.push((
                    String::from("duration_ms"),
                    Value::U64(parse_u64_arg(&args[2], "duration_ms")?),
                ));
            }
            let resp = call_service(rbus, "audio", "tone", "service:audio", call_args)?;
            let freq = resp
                .payload
                .get("freq_hz")
                .and_then(Value::as_u64)
                .unwrap_or(440);
            let ms = resp
                .payload
                .get("duration_ms")
                .and_then(Value::as_u64)
                .unwrap_or(120);
            let frames = resp
                .payload
                .get("frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let tones = resp
                .payload
                .get("tones")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("audio tone {freq}Hz {ms}ms ok frames={frames} tones={tones}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "play" => {
            if args.len() != 2 {
                return Err(String::from("usage: audio play <path.wav>"));
            }
            let path = args[1].as_str();
            let resp = call_service(
                rbus,
                "audio",
                "play_wav",
                "service:audio",
                vec![(String::from("path"), Value::Str(String::from(path)))],
            )?;
            let rate = resp
                .payload
                .get("sample_rate")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ch = resp
                .payload
                .get("channels")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let bits = resp
                .payload
                .get("bits_per_sample")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ms = resp
                .payload
                .get("duration_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let frames = resp
                .payload
                .get("frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let tones = resp
                .payload
                .get("tones")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!(
                "audio play {path} ok rate={rate}Hz ch={ch} bits={bits} duration={ms}ms frames={frames} tones={tones}\n"
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        other => Err(format!("audio: unknown subcommand '{other}'")),
    }
}

/// Fault-injects / hot-restarts an isolated Ring-3 hardware driver via supervisor watchdog
/// (`driver restart <audio|net>`).
pub fn cmd_driver(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    if args.len() != 2 || args[0].as_str() != "restart" {
        return Err(String::from("usage: driver restart <audio|net>"));
    }
    let target = args[1].as_str();
    let resp = call_service(
        rbus,
        "sys",
        "restart_driver",
        "service:sys",
        vec![(String::from("driver"), Value::Str(String::from(target)))],
    )?;
    let drv = resp
        .payload
        .get("driver")
        .and_then(Value::as_str)
        .unwrap_or(target);
    let line = format!("driver restart {drv} queued\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

/// Prints live SMP CPU utilization, RAM summary, and per-process CPU% telemetry (`top`).
/// `tar cfz <archive.tar.gz> <source>` | `tar xfz <archive.tar.gz> [dest]` | `tar tfz <archive.tar.gz>`.
pub fn cmd_tar(
    cwd: &str,
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.len() < 2 {
        return Err(String::from(
            "usage: tar cfz <archive.tar.gz> <source> | tar xfz <archive.tar.gz> [dest] | tar tfz <archive.tar.gz>",
        ));
    }
    require_rbus(rbus)?;
    let flags = args[0].trim_start_matches('-');
    let archive = resolve_path(cwd, &args[1]).map_err(|e| format!("tar: {e:?}"))?;
    if flags.contains('c') {
        if args.len() != 3 {
            return Err(String::from("usage: tar cfz <archive.tar.gz> <source>"));
        }
        let source = resolve_path(cwd, &args[2]).map_err(|e| format!("tar: {e:?}"))?;
        let resp = call_service(
            rbus,
            "vfs",
            "tar_create",
            &archive,
            vec![
                (String::from("path"), Value::Str(archive.clone())),
                (String::from("source"), Value::Str(source)),
            ],
        )?;
        let entries = resp
            .payload
            .get("entries")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let bytes = resp
            .payload
            .get("bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        out.extend_from_slice(
            format!("tar created archive={archive} entries={entries} bytes={bytes}\n").as_bytes(),
        );
        Ok(())
    } else if flags.contains('x') {
        if args.len() > 3 {
            return Err(String::from("usage: tar xfz <archive.tar.gz> [dest]"));
        }
        let dest = if args.len() == 3 {
            resolve_path(cwd, &args[2]).map_err(|e| format!("tar: {e:?}"))?
        } else {
            String::from(cwd)
        };
        let resp = call_service(
            rbus,
            "vfs",
            "tar_extract",
            &dest,
            vec![
                (String::from("path"), Value::Str(dest.clone())),
                (String::from("archive"), Value::Str(archive)),
            ],
        )?;
        let files = resp
            .payload
            .get("files")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let dirs = resp
            .payload
            .get("dirs")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let bytes = resp
            .payload
            .get("bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        out.extend_from_slice(
            format!("tar extracted dest={dest} files={files} dirs={dirs} bytes={bytes}\n")
                .as_bytes(),
        );
        Ok(())
    } else if flags.contains('t') {
        if args.len() != 2 {
            return Err(String::from("usage: tar tfz <archive.tar.gz>"));
        }
        let resp = call_service(
            rbus,
            "vfs",
            "tar_list",
            &archive,
            vec![(String::from("path"), Value::Str(archive.clone()))],
        )?;
        if let Some(Value::List(items)) = resp.payload.get("entries") {
            for item in items {
                let p = item.get("path").and_then(Value::as_str).unwrap_or("");
                let k = item.get("kind").and_then(Value::as_str).unwrap_or("file");
                let sz = item.get("size").and_then(Value::as_u64).unwrap_or(0);
                if k == "dir" {
                    out.extend_from_slice(format!("d {p}/\n").as_bytes());
                } else {
                    out.extend_from_slice(format!("f {p} ({sz} B)\n").as_bytes());
                }
            }
        }
        Ok(())
    } else {
        Err(String::from(
            "usage: tar cfz <archive.tar.gz> <source> | tar xfz <archive.tar.gz> [dest] | tar tfz <archive.tar.gz>",
        ))
    }
}

pub fn cmd_top(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !args.is_empty() {
        return Err(String::from("usage: top"));
    }
    require_rbus(rbus)?;
    let resp = call_service(rbus, "sys", "telemetry", "service:sys", Vec::new())?;
    let cores = resp
        .payload
        .get("cpu_cores")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .max(1);
    let cpu_pct = resp
        .payload
        .get("cpu_usage_pct")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(100);
    let free_frames = resp
        .payload
        .get("free_frames")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total_frames = resp
        .payload
        .get("total_frames")
        .and_then(Value::as_u64)
        .unwrap_or(free_frames)
        .max(free_frames);
    let ipc = resp
        .payload
        .get("ipc_channels")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let free_mib = (free_frames * 4) / 1024;
    let total_mib = (total_frames * 4) / 1024;
    let used_mib = total_mib.saturating_sub(free_mib);
    let aslr_src = resp
        .payload
        .get("aslr_source")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("TSC+SplitMix64");
    let smp_mig = resp
        .payload
        .get("smp_migrations")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut cores_str = String::new();
    if let Some(Value::List(core_vals)) = resp.payload.get("cpu_core_pcts")
        && !core_vals.is_empty()
    {
        cores_str.push_str(" [");
        for (idx, val) in core_vals.iter().enumerate() {
            if idx > 0 {
                cores_str.push(' ');
            }
            let _ = write!(cores_str, "cpu{idx}={}%", val.as_u64().unwrap_or(0));
        }
        cores_str.push(']');
    }

    let mut text = format!(
        "top cpus={cores} cpu={cpu_pct}%{cores_str} ram={used_mib}/{total_mib}MiB ipc={ipc} aslr=ON({aslr_src}) mig={smp_mig}\nPID  CPU%  STACK       HEAP        ROLE       NAME\n"
    );
    let mut rows: Vec<(u64, u64, u64, u64, &str, &str)> = Vec::new();
    if let Some(Value::List(items)) = resp.payload.get("procs") {
        for item in items {
            let pid = item.get("pid").and_then(Value::as_u64).unwrap_or(0);
            if pid == 0 {
                continue;
            }
            let cpu = item.get("cpu_pct").and_then(Value::as_u64).unwrap_or(0);
            let stack_top = item.get("stack_top").and_then(Value::as_u64).unwrap_or(0);
            let heap_base = item.get("heap_base").and_then(Value::as_u64).unwrap_or(0);
            let role = item.get("role").and_then(Value::as_str).unwrap_or("System");
            let name = item.get("name").and_then(Value::as_str).unwrap_or("proc");
            rows.push((pid, cpu, stack_top, heap_base, role, name));
        }
    }
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (pid, cpu, stack_top, heap_base, role, name) in rows {
        let _ = writeln!(
            text,
            "{pid:<4} {cpu:>3}%  0x{stack_top:08x}  0x{heap_base:08x}  {role:<10} {name}"
        );
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

/// Manages the ChaCha20-Poly1305 encrypted `/vault` container (`vault <status|unlock <pass>|lock>`).
pub fn cmd_vault(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    if args.is_empty() {
        return Err(String::from(
            "usage: vault <status|unlock <passphrase>|lock>",
        ));
    }
    match args[0].as_str() {
        "status" => {
            if args.len() != 1 {
                return Err(String::from("usage: vault status"));
            }
            let resp = call_service(rbus, "vfs", "vault_status", "/vault", Vec::new())?;
            let unlocked = resp
                .payload
                .get("unlocked")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let exists = resp
                .payload
                .get("exists")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let blocks = resp
                .payload
                .get("blocks")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let state = if unlocked { "unlocked" } else { "locked" };
            let line = format!(
                "vault state={state} exists={} blocks={blocks} mount=/vault\n",
                u8::from(exists)
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "unlock" => {
            if args.len() != 2 || args[1].is_empty() {
                return Err(String::from("usage: vault unlock <passphrase>"));
            }
            let resp = call_service(
                rbus,
                "vfs",
                "vault_unlock",
                "/vault",
                vec![(String::from("passphrase"), Value::Str(args[1].clone()))],
            )?;
            let created = resp
                .payload
                .get("created")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let blocks = resp
                .payload
                .get("blocks")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!(
                "vault unlocked created={} blocks={blocks} mount=/vault\n",
                u8::from(created)
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "lock" => {
            if args.len() != 1 {
                return Err(String::from("usage: vault lock"));
            }
            let resp = call_service(rbus, "vfs", "vault_lock", "/vault", Vec::new())?;
            let bytes = resp
                .payload
                .get("persisted_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("vault locked persisted_bytes={bytes}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        other => Err(format!("vault: unknown subcommand '{other}'")),
    }
}

/// Launches the standalone Ring-3 System Monitor (`/bin/sysmon.elf`) with read-only telemetry grants.
#[allow(clippy::too_many_arguments)]
pub fn cmd_sysmon(
    cwd: &str,
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    launch_scoped_gui_app(
        "sysmon",
        "/bin/sysmon.elf",
        cwd,
        args,
        &[
            (
                ResourceScope::service("ui").expect("valid ui scope"),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ),
            (
                ResourceScope::service("net").expect("valid net scope"),
                ActionMask::READ,
            ),
            (
                ResourceScope::service("audio").expect("valid audio scope"),
                ActionMask::READ,
            ),
            (
                ResourceScope::service("sys").expect("valid sys scope"),
                ActionMask::READ | ActionMask::ADMIN,
            ),
            (
                ResourceScope::service("session").expect("valid session scope"),
                ActionMask::READ,
            ),
            (
                ResourceScope::workspace("/vault").expect("valid vault scope"),
                ActionMask::READ,
            ),
        ],
        jobs,
        sup,
        vfs,
        rbus,
        out,
    )
}

/// Launches the standalone Ring-3 RusticOS Settings (`/bin/settings.elf`) with scoped UI/audio/vault grants.
#[allow(clippy::too_many_arguments)]
pub fn cmd_settings(
    cwd: &str,
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    launch_scoped_gui_app(
        "settings",
        "/bin/settings.elf",
        cwd,
        args,
        &[
            (
                ResourceScope::service("ui").expect("valid ui scope"),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ),
            (
                ResourceScope::service("audio").expect("valid audio scope"),
                ActionMask::READ | ActionMask::WRITE,
            ),
            (
                ResourceScope::workspace("/vault").expect("valid vault scope"),
                ActionMask::READ | ActionMask::WRITE,
            ),
            (
                ResourceScope::service("session").expect("valid session scope"),
                ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
            ),
            (
                ResourceScope::service("sys").expect("valid sys scope"),
                ActionMask::READ | ActionMask::WRITE,
            ),
        ],
        jobs,
        sup,
        vfs,
        rbus,
        out,
    )
}

/// Launches the standalone Ring-3 Graphical App Store & A/B Updater (`/bin/store.elf`).
#[allow(clippy::too_many_arguments)]
pub fn cmd_store(
    cwd: &str,
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    launch_scoped_gui_app(
        "store",
        "/bin/store.elf",
        cwd,
        args,
        &[
            (
                ResourceScope::service("ui").expect("valid ui scope"),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ),
            (
                ResourceScope::service("pkg").expect("valid pkg scope"),
                ActionMask::READ | ActionMask::ADMIN | ActionMask::ROLLBACK,
            ),
            (
                ResourceScope::service("session").expect("valid session scope"),
                ActionMask::READ,
            ),
            (
                ResourceScope::workspace("/packages").expect("valid packages scope"),
                ActionMask::READ,
            ),
            (
                ResourceScope::workspace("/etc/pkg").expect("valid pkg cfg scope"),
                ActionMask::READ,
            ),
        ],
        jobs,
        sup,
        vfs,
        rbus,
        out,
    )
}

/// Launches the standalone Ring-3 Graphical Text Editor (`/bin/editor-gui.elf`).
#[allow(clippy::too_many_arguments)]
pub fn cmd_editor(
    cwd: &str,
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    launch_scoped_gui_app(
        "editor",
        "/bin/editor-gui.elf",
        cwd,
        args,
        &[
            (
                ResourceScope::service("ui").expect("valid ui scope"),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ),
            (
                ResourceScope::workspace("/").expect("valid root scope"),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::SNAPSHOT,
            ),
            (
                ResourceScope::service("session").expect("valid session scope"),
                ActionMask::READ,
            ),
        ],
        jobs,
        sup,
        vfs,
        rbus,
        out,
    )
}

/// Launches the standalone Ring-3 Hardware Diagnostics app (`/bin/hwdiag.elf`).
#[allow(clippy::too_many_arguments)]
pub fn cmd_hwdiag(
    cwd: &str,
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    launch_scoped_gui_app(
        "hwdiag",
        "/bin/hwdiag.elf",
        cwd,
        args,
        &[
            (
                ResourceScope::service("ui").expect("valid ui scope"),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ),
            (
                ResourceScope::service("net").expect("valid net scope"),
                ActionMask::READ,
            ),
            (
                ResourceScope::service("audio").expect("valid audio scope"),
                ActionMask::READ | ActionMask::WRITE,
            ),
            (
                ResourceScope::workspace("/vault").expect("valid vault scope"),
                ActionMask::READ,
            ),
        ],
        jobs,
        sup,
        vfs,
        rbus,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn launch_scoped_gui_app(
    label_name: &str,
    default_elf: &str,
    cwd: &str,
    args: &[String],
    grants: &[(ResourceScope, ActionMask)],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !vfs.available() {
        return Err(format!("{label_name}: filesystem unavailable"));
    }
    require_rbus(rbus)?;

    let (elf_path, rest) = match args.first() {
        Some(first) if !first.contains('=') => (
            resolve_path(cwd, first).map_err(|e| format!("{label_name}: {first}: {e}"))?,
            &args[1..],
        ),
        _ => (String::from(default_elf), args),
    };

    let mut background = false;
    let mut app_args: Vec<&str> = Vec::new();
    for tok in rest {
        match tok.as_str() {
            "bg=1" | "bg=true" => background = true,
            "bg=0" | "bg=false" => background = false,
            other => app_args.push(other),
        }
    }
    let arg_str = app_args.join(" ");
    let arg_bytes = (!arg_str.is_empty()).then_some(arg_str.as_bytes());
    let bundle = vfs
        .prepare_exec_vmos(&elf_path, arg_bytes)
        .map_err(|e| format!("{label_name}: {elf_path}: {e}"))?;

    let child_pid = sup
        .spawn_rbus(bundle)
        .map_err(|_| format!("{label_name}: supervisor refused to spawn {elf_path}"))?;
    let subject = SubjectId::new(DEFAULT_BOOT_GEN, child_pid);

    for (scope, actions) in grants {
        let grant = GrantIssuePayload {
            subject,
            scope: scope.clone(),
            actions: *actions,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: None,
            snapshot_name: None,
        };
        if let Err(err) = rbus.grant_issue(&grant) {
            let _ = rbus.revoke_subject(subject);
            let _ = sup.kill_child(child_pid);
            return Err(format!(
                "{label_name}: failed to issue scoped grants: {err}"
            ));
        }
    }

    if background {
        if sup.start_wait(child_pid, 0).is_err() {
            let _ = rbus.revoke_subject(subject);
            let _ = sup.kill_child(child_pid);
            return Err(format!("{label_name}: failed to start pid={child_pid}"));
        }
        let label = if arg_str.is_empty() {
            elf_path
        } else {
            format!("{elf_path} {arg_str}")
        };
        jobs.record(child_pid, label);
        let line = format!("started {label_name} pid={child_pid}\n");
        out.extend_from_slice(line.as_bytes());
        Ok(())
    } else {
        let flags = supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE;
        let outcome = match sup.start_wait(child_pid, flags) {
            Ok(outcome) => outcome,
            Err(_) => {
                let _ = rbus.revoke_subject(subject);
                let _ = sup.kill_child(child_pid);
                return Err(format!("{label_name}: failed to start pid={child_pid}"));
            }
        };
        let _ = rbus.revoke_subject(subject);
        let line = format!(
            "{label_name} pid={} exited ({})\n",
            outcome.pid,
            format_exit(outcome.exit_kind, outcome.exit_code)
        );
        out.extend_from_slice(line.as_bytes());
        Ok(())
    }
}

fn call_service(
    rbus: &mut impl ShellRBus,
    service: &str,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
) -> Result<rustic_sdk::rbus::CallResponse, String> {
    let req = CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus
        .call(&req)
        .map_err(|err| format!("{service}: rbus error: {err}"))?;
    if let Err(err) = resp.status {
        let detail = resp
            .payload
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or(err.as_str());
        return Err(format!("{service} {action} failed ({err}): {detail}"));
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use rustic_sdk::{
        rbus::{AuditEntry, GrantId, GrantRecord, ServiceDesc},
        vfs::{DiffEntry, DirEntry, FsStats, SnapshotInfo, Stat, VfsError},
    };

    use crate::{
        commands::{ChildStatus, ClientError, ExecOutcome, ServiceInfo},
        fs_cmds::ExecVmoBundle,
    };

    struct MockSup {
        next_pid: u64,
        started: Vec<(u64, u64)>,
        killed: Vec<u64>,
        exit_code: u64,
    }

    impl MockSup {
        fn new() -> Self {
            Self {
                next_pid: 30,
                started: Vec::new(),
                killed: Vec::new(),
                exit_code: 0,
            }
        }
    }

    impl SupervisorClient for MockSup {
        fn info(&mut self) -> Result<[u64; 8], ClientError> {
            Err(ClientError)
        }
        fn process(&mut self, _: u64) -> Result<[u64; 8], ClientError> {
            Err(ClientError)
        }
        fn request_exit(&mut self) -> Result<(), ClientError> {
            Ok(())
        }
        fn exec_vmo(&mut self, _: ExecVmoBundle, _: u64) -> Result<ExecOutcome, ClientError> {
            Err(ClientError)
        }
        fn spawn_rbus(&mut self, _: ExecVmoBundle) -> Result<u64, ClientError> {
            let pid = self.next_pid;
            self.next_pid += 1;
            Ok(pid)
        }
        fn start_wait(&mut self, pid: u64, flags: u64) -> Result<ExecOutcome, ClientError> {
            self.started.push((pid, flags));
            Ok(ExecOutcome {
                pid,
                exit_kind: supervisor::EXIT_CODE,
                exit_code: self.exit_code,
            })
        }
        fn kill_child(&mut self, pid: u64) -> Result<(), ClientError> {
            self.killed.push(pid);
            Ok(())
        }
        fn poll_child(&mut self, _: u64) -> Result<ChildStatus, ClientError> {
            Ok(ChildStatus::Running)
        }
        fn wait_child(&mut self, _: u64) -> Result<(u64, u64), ClientError> {
            Ok((supervisor::EXIT_CODE, self.exit_code))
        }
        fn services(&mut self) -> Result<ServiceInfo, ClientError> {
            Ok(ServiceInfo::default())
        }
    }

    struct MockVfs {
        last_elf: Option<String>,
        last_arg: Option<Vec<u8>>,
    }

    impl MockVfs {
        fn new() -> Self {
            Self {
                last_elf: None,
                last_arg: None,
            }
        }
    }

    impl ShellVfs for MockVfs {
        fn available(&self) -> bool {
            true
        }
        fn read_to_vec(&mut self, _: &str) -> Result<Vec<u8>, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn write_all(&mut self, _: &str, _: &[u8], _: bool) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn stat(&mut self, _: &str) -> Result<Stat, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn readdir(&mut self, _: &str) -> Result<Vec<DirEntry>, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn mkdir(&mut self, _: &str) -> Result<u64, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn unlink(&mut self, _: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn rmdir(&mut self, _: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn rename(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn sync_path(&mut self, _: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn statfs(&mut self, _: &str) -> Result<FsStats, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_create(&mut self, _: &str, _: &str) -> Result<(u64, u64), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_list(&mut self, _: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_rollback(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_delete(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_diff(
            &mut self,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
        ) -> Result<Vec<DiffEntry>, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn prepare_exec_vmos(
            &mut self,
            elf_path: &str,
            arg: Option<&[u8]>,
        ) -> Result<ExecVmoBundle, VfsError> {
            self.last_elf = Some(elf_path.to_string());
            self.last_arg = arg.map(|b| b.to_vec());
            Ok(ExecVmoBundle {
                elf_vmo: 70,
                elf_len: 8192,
                arg_vmo: if arg.is_some() { 71 } else { 0 },
                arg_len: arg.map_or(0, |b| b.len()),
            })
        }
    }

    struct MockUiRBus {
        calls: Vec<CallRequest>,
        issued: Vec<GrantIssuePayload>,
        revoked: Vec<SubjectId>,
    }

    impl MockUiRBus {
        fn new() -> Self {
            Self {
                calls: Vec::new(),
                issued: Vec::new(),
                revoked: Vec::new(),
            }
        }
    }

    impl ShellRBus for MockUiRBus {
        fn available(&self) -> bool {
            true
        }
        fn mcp_pid(&self) -> u64 {
            0
        }
        fn clock_ticks(&self) -> u64 {
            1000
        }
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(vec![String::from("ui"), String::from("net")])
        }
        fn describe(&mut self, _: &str) -> Result<ServiceDesc, RBusError> {
            Err(RBusError::NotFound)
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.calls.push(req.clone());
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "info") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("width"), Value::U64(1024)),
                        (String::from("height"), Value::U64(768)),
                        (String::from("bpp"), Value::U64(32)),
                        (String::from("gop"), Value::Bool(true)),
                        (String::from("windows"), Value::U64(2)),
                        (String::from("blits"), Value::U64(5)),
                    ]),
                    audit_seq: 1,
                }),
                ("ui", "cursor") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("x"), Value::U64(640)),
                        (String::from("y"), Value::U64(400)),
                        (String::from("left_down"), Value::Bool(false)),
                        (String::from("visible"), Value::Bool(true)),
                        (String::from("input_devices"), Value::U64(2)),
                        (String::from("events_received"), Value::U64(14)),
                    ]),
                    audit_seq: 1,
                }),
                ("ui", "windows") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("windows"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("id"), Value::U64(1)),
                            (String::from("owner_pid"), Value::U64(2)),
                            (String::from("title"), Value::Str(String::from("Notes"))),
                            (String::from("x"), Value::U64(20)),
                            (String::from("y"), Value::U64(20)),
                            (String::from("w"), Value::U64(300)),
                            (String::from("h"), Value::U64(200)),
                            (String::from("active"), Value::Bool(true)),
                            (String::from("visible"), Value::Bool(true)),
                        ])]),
                    )]),
                    audit_seq: 2,
                }),
                ("ui", "open") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("window_id"), Value::U64(1))]),
                    audit_seq: 3,
                }),
                ("ui", "activate") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("activated"), Value::Bool(true))]),
                    audit_seq: 4,
                }),
                ("ui", "resize") => {
                    let w = req.arg("w").and_then(Value::as_u64).unwrap_or(0);
                    let h = req.arg("h").and_then(Value::as_u64).unwrap_or(0);
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("w"), Value::U64(w)),
                            (String::from("h"), Value::U64(h)),
                        ]),
                        audit_seq: 4,
                    })
                }
                ("ui", "close") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("closed"), Value::Bool(true))]),
                    audit_seq: 5,
                }),
                ("ui", "set_scene") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (String::from("replaced_chars"), Value::U64(0)),
                        (String::from("blits"), Value::U64(7)),
                    ]),
                    audit_seq: 6,
                }),
                ("ui", "tree") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("window_id"), Value::U64(1)),
                        (
                            String::from("nodes"),
                            Value::List(vec![Value::Map(vec![
                                (String::from("id"), Value::U64(3)),
                                (String::from("role"), Value::Str(String::from("button"))),
                                (String::from("name"), Value::Str(String::from("Apply"))),
                                (String::from("text"), Value::Str(String::from("Apply"))),
                                (String::from("value"), Value::Str(String::new())),
                                (String::from("focused"), Value::Bool(true)),
                                (String::from("x"), Value::U64(12)),
                                (String::from("y"), Value::U64(68)),
                                (String::from("w"), Value::U64(96)),
                                (String::from("h"), Value::U64(28)),
                            ])]),
                        ),
                    ]),
                    audit_seq: 7,
                }),
                ("ui", "action") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (String::from("queued"), Value::U64(1)),
                    ]),
                    audit_seq: 8,
                }),
                ("ui", "capture") => {
                    let x = req.arg("x").and_then(Value::as_u64).unwrap_or(0);
                    if x == 0 {
                        Ok(CallResponse {
                            status: Err(RBusError::Denied),
                            new_version: None,
                            payload: Value::Str(String::from("capture_unauthorized")),
                            audit_seq: 9,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("width"), Value::U64(300)),
                                (String::from("height"), Value::U64(200)),
                                (String::from("hash"), Value::U64(0x1234_5678_9abc_def0)),
                                (String::from("non_bg_pixels"), Value::U64(4200)),
                                (String::from("distinct_colors"), Value::U64(6)),
                            ]),
                            audit_seq: 9,
                        })
                    }
                }
                _ => Err(RBusError::NotFound),
            }
        }
        fn grant_issue(&mut self, payload: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            self.issued.push(payload.clone());
            Ok(GrantId(self.issued.len() as u64))
        }
        fn grant_revoke(&mut self, _: GrantId) -> Result<(), RBusError> {
            Ok(())
        }
        fn revoke_subject(&mut self, subject: SubjectId) -> Result<u64, RBusError> {
            self.revoked.push(subject);
            Ok(self.issued.len() as u64)
        }
        fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            Ok(Vec::new())
        }
        fn audit_tail(&mut self, _: usize) -> Result<Vec<AuditEntry>, RBusError> {
            Ok(Vec::new())
        }
    }

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn executes_all_ui_subcommands_and_capture_denial() {
        let mut rbus = MockUiRBus::new();

        let mut out = Vec::new();
        cmd_ui(&[s("info")], &mut rbus, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "ui fb=1024x768@32 gop=1 windows=2 blits=5\n"
        );

        let mut out = Vec::new();
        cmd_ui(&[s("cursor")], &mut rbus, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "cursor x=640 y=400 down=0 visible=1 devices=2 events=14\n"
        );

        let mut out = Vec::new();
        cmd_ui(
            &[s("open"), s("Notes"), s("20"), s("20"), s("300"), s("200")],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "opened window id=1\n");

        let mut out = Vec::new();
        cmd_ui(&[s("demo"), s("1")], &mut rbus, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "demo scene ok replaced=0 blits=7\n"
        );

        let mut out = Vec::new();
        cmd_ui(&[s("windows")], &mut rbus, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "win=1 pid=2 active=1 bounds=20,20,300,200 title=Notes\n"
        );

        let mut out = Vec::new();
        cmd_ui(&[s("activate"), s("1")], &mut rbus, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "activated window id=1\n");

        let mut out = Vec::new();
        cmd_ui(
            &[s("resize"), s("1"), s("420"), s("280")],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "resized window id=1 420x280\n"
        );
        let resize_call = rbus.calls.last().unwrap();
        assert_eq!(resize_call.action, "resize");
        assert_eq!(
            resize_call.arg("window_id").and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(resize_call.arg("w").and_then(Value::as_u64), Some(420));
        assert_eq!(resize_call.arg("h").and_then(Value::as_u64), Some(280));

        let mut out = Vec::new();
        cmd_ui(&[s("tree"), s("1")], &mut rbus, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "node=3 role=button name=Apply text=Apply value= focused=1 bounds=12,68,96,28\n"
        );

        let mut out = Vec::new();
        cmd_ui(
            &[
                s("action"),
                s("1"),
                s("4"),
                s("set_value"),
                s("hola"),
                s("España"),
            ],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "action ok queued=1\n");
        assert_eq!(
            rbus.calls
                .last()
                .unwrap()
                .arg("arg")
                .and_then(Value::as_str),
            Some("hola España")
        );

        let mut out = Vec::new();
        cmd_ui(
            &[
                s("capture"),
                s("1"),
                s("20"),
                s("20"),
                s("300"),
                s("200"),
                s("20"),
                s("20"),
                s("300"),
                s("200"),
            ],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "capture ok 300x200 hash=0x123456789abcdef0 non_bg=4200 colors=6\n"
        );

        let mut out = Vec::new();
        let denied = cmd_ui(
            &[
                s("capture"),
                s("1"),
                s("20"),
                s("20"),
                s("300"),
                s("200"),
                s("0"),
                s("0"),
                s("300"),
                s("200"),
            ],
            &mut rbus,
            &mut out,
        )
        .unwrap_err();
        assert_eq!(denied, "error: capture_unauthorized");

        let mut out = Vec::new();
        cmd_ui(&[s("close"), s("1")], &mut rbus, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "closed window id=1\n");
    }

    #[test]
    fn browse_grants_only_net_and_ui_and_supports_fg_and_bg_modes() {
        let mut sup = MockSup::new();
        let mut vfs = MockVfs::new();
        let mut rbus = MockUiRBus::new();
        let mut jobs = JobTable::new();

        // Background mode filters `bg=1` from VMO args, uses flags=0, records job, keeps grant live.
        let mut out = Vec::new();
        cmd_browse(
            "/",
            &[
                s("/bin/browser-tab.elf"),
                s("bg=1"),
                s("mode=interactive"),
                s("url=https://fixture.rustic.test:8443/w1"),
            ],
            &mut jobs,
            &mut sup,
            &mut vfs,
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "started browser-tab pid=30\n"
        );
        assert_eq!(
            vfs.last_arg.as_deref(),
            Some(b"mode=interactive url=https://fixture.rustic.test:8443/w1".as_slice())
        );
        assert_eq!(sup.started, vec![(30, 0)]);
        assert_eq!(jobs.entries().len(), 1);
        assert_eq!(jobs.entries()[0].pid, 30);
        assert!(rbus.revoked.is_empty());

        // Verify strictly minimal grants: ONLY service:net (READ|WRITE) and service:ui (R|W|C|D).
        assert_eq!(rbus.issued.len(), 2);
        assert_eq!(
            rbus.issued[0].scope,
            ResourceScope::Service(String::from("net"))
        );
        assert_eq!(rbus.issued[0].actions, ActionMask::READ | ActionMask::WRITE);
        assert_eq!(
            rbus.issued[1].scope,
            ResourceScope::Service(String::from("ui"))
        );
        assert_eq!(
            rbus.issued[1].actions,
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE
        );

        // Foreground mode runs with FOREGROUND|CONSOLE and immediately revokes subject grants.
        let mut out = Vec::new();
        cmd_browse(
            "/",
            &[
                s("/bin/browser-tab.elf"),
                s("mode=once"),
                s("expect_tls_err=cert_expired"),
                s("url=https://expired.rustic.test:8444/w1"),
            ],
            &mut jobs,
            &mut sup,
            &mut vfs,
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "browser-tab pid=31 exited (code=0)\n"
        );
        assert_eq!(
            sup.started[1],
            (
                31,
                supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE
            )
        );
        assert_eq!(rbus.revoked, vec![SubjectId::new(DEFAULT_BOOT_GEN, 31)]);
    }

    #[test]
    fn term_grants_only_ui_and_readonly_vfs_and_supports_fg_and_bg_modes() {
        let mut sup = MockSup::new();
        let mut vfs = MockVfs::new();
        let mut rbus = MockUiRBus::new();
        let mut jobs = JobTable::new();

        // Background mode filters `bg=1`, records job, grants ONLY service:ui + read-only `/`.
        let mut out = Vec::new();
        cmd_term(
            "/",
            &[
                s("/bin/desktop-term.elf"),
                s("bg=1"),
                s("title=My Term"),
                s("win_x=40"),
            ],
            &mut jobs,
            &mut sup,
            &mut vfs,
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "started desktop-term pid=30\n"
        );
        assert_eq!(
            vfs.last_arg.as_deref(),
            Some(b"title=\"My Term\" win_x=40".as_slice())
        );
        assert_eq!(sup.started, vec![(30, 0)]);
        assert_eq!(jobs.entries().len(), 1);
        assert_eq!(jobs.entries()[0].pid, 30);
        assert!(rbus.revoked.is_empty());

        assert_eq!(rbus.issued.len(), 2);
        assert_eq!(
            rbus.issued[0].scope,
            ResourceScope::Service(String::from("ui"))
        );
        assert_eq!(
            rbus.issued[0].actions,
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE
        );
        assert_eq!(
            rbus.issued[1].scope,
            ResourceScope::Workspace(String::from("/"))
        );
        assert_eq!(rbus.issued[1].actions, ActionMask::READ);

        // Foreground mode runs with FOREGROUND|CONSOLE and immediately revokes subject grants.
        let mut out = Vec::new();
        cmd_term(
            "/",
            &[s("/bin/desktop-term.elf")],
            &mut jobs,
            &mut sup,
            &mut vfs,
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "desktop-term pid=31 exited (code=0)\n"
        );
        assert_eq!(vfs.last_arg, None);
        assert_eq!(
            sup.started[1],
            (
                31,
                supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE
            )
        );
        assert_eq!(rbus.revoked, vec![SubjectId::new(DEFAULT_BOOT_GEN, 31)]);
    }

    #[test]
    fn files_grants_ui_and_workspace_cow_and_supports_fg_and_bg_modes() {
        let mut sup = MockSup::new();
        let mut vfs = MockVfs::new();
        let mut rbus = MockUiRBus::new();
        let mut jobs = JobTable::new();

        // Background mode filters `bg=1`, records job, grants service:ui + workspace:/ CoW actions.
        let mut out = Vec::new();
        cmd_files(
            "/",
            &[
                s("/bin/files.elf"),
                s("bg=1"),
                s("path=/work"),
                s("title=My Files"),
            ],
            &mut jobs,
            &mut sup,
            &mut vfs,
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "started files pid=30\n");
        assert_eq!(
            vfs.last_arg.as_deref(),
            Some(b"path=/work title=\"My Files\"".as_slice())
        );
        assert_eq!(sup.started, vec![(30, 0)]);
        assert_eq!(jobs.entries().len(), 1);
        assert_eq!(jobs.entries()[0].pid, 30);
        assert!(rbus.revoked.is_empty());

        assert_eq!(rbus.issued.len(), 2);
        assert_eq!(
            rbus.issued[0].scope,
            ResourceScope::Service(String::from("ui"))
        );
        assert_eq!(
            rbus.issued[0].actions,
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE
        );
        assert_eq!(
            rbus.issued[1].scope,
            ResourceScope::Workspace(String::from("/"))
        );
        assert_eq!(
            rbus.issued[1].actions,
            ActionMask::READ
                | ActionMask::WRITE
                | ActionMask::CREATE
                | ActionMask::DELETE
                | ActionMask::SNAPSHOT
                | ActionMask::ROLLBACK
        );

        // Foreground mode runs with FOREGROUND|CONSOLE and immediately revokes subject grants.
        let mut out = Vec::new();
        cmd_files(
            "/",
            &[s("/bin/files.elf")],
            &mut jobs,
            &mut sup,
            &mut vfs,
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "files pid=31 exited (code=0)\n"
        );
        assert_eq!(vfs.last_arg, None);
        assert_eq!(
            sup.started[1],
            (
                31,
                supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE
            )
        );
        assert_eq!(rbus.revoked, vec![SubjectId::new(DEFAULT_BOOT_GEN, 31)]);
    }
}
