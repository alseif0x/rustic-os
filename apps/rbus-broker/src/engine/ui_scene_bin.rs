// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 `scene_bin` fast-path submission and v6 map draw-command parsers
//! (`push_clip`, `pop_clip`, `circle`, `circle_stroke`, `line`, `text_v6`) for `ui.set_scene`.

use alloc::format;
use alloc::string::String;
use alloc::vec;

use rustic_rbus::{CallRequest, RBusError, Value};

use crate::ui_client::{
    TEXT_ALIGN_CENTER, TEXT_ALIGN_LEFT, TEXT_ALIGN_RIGHT, TEXT_FLAG_ELLIPSIS, UiNode, UiSceneCmd,
    encode_scene_payload_raw_cmds,
};

use super::ui_ops::{map_req_i32, map_req_u32};
use super::ui_surface_ops::{
    map_opt_u8_default, map_opt_u16_default, map_req_u16, parse_font_family, parse_font_weight,
};
use super::*;

/// Attempts to dispatch `ui.set_scene` via the zero-map-decode `scene_bin` fast-path when
/// `"scene_bin": Value::Bytes(buf)` is present in `req`.
///
/// Returns `Ok(None)` when `"scene_bin"` is omitted or `Value::Null` so callers fall back
/// cleanly to legacy `"cmds": Value::List(...)`.
pub(super) fn try_exec_scene_bin<F: BrokerFs>(
    engine: &mut BrokerEngine<F>,
    caller: CallerContext,
    window_id: u32,
    nodes: &[UiNode],
    req: &CallRequest,
) -> Result<Option<ExecSuccess>, ExecFailure> {
    let raw_bin = match req.arg("scene_bin") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Bytes(bytes)) => bytes.as_slice(),
        Some(_) => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_scene_bin",
            ));
        }
    };
    // Encode & validate once (`len >= 4`, `cmd_count <= 2048`, `nodes + scene_bin <= IN_CAP`)
    // and submit the pre-encoded bytes directly without double-encoding in `CompositorClient`.
    let encoded = encode_scene_payload_raw_cmds(nodes, raw_bin).map_err(ExecFailure::from_ui)?;

    let ui = engine
        .ui
        .as_deref_mut()
        .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
    let res = ui
        .set_scene_encoded(
            window_id,
            caller.subject.pid,
            caller.is_admin,
            nodes,
            raw_bin,
            &encoded,
        )
        .map_err(ExecFailure::from_ui)?;
    let payload = Value::Map(vec![
        (String::from("ok"), Value::Bool(true)),
        (
            String::from("replaced_chars"),
            Value::U64(res.replaced_chars),
        ),
        (String::from("blits"), Value::U64(res.blits)),
    ]);
    Ok(Some((None, payload, format!("ui:window:{window_id}"))))
}

/// Parses one Desktop v6 map draw command (`push_clip`, `pop_clip`, `circle`,
/// `circle_stroke`, `line`, `text_v6`) for backwards-compatible `Value::List` scenes.
pub(super) fn parse_v6_ui_cmd(kind: &str, val: &Value) -> Result<UiSceneCmd, ExecFailure> {
    match kind {
        "push_clip" => Ok(UiSceneCmd::PushClip {
            x: map_req_i32(val, "x")?,
            y: map_req_i32(val, "y")?,
            w: map_req_u32(val, "w")?,
            h: map_req_u32(val, "h")?,
            radius: map_opt_u16_default(val, "radius", 0)?,
        }),
        "pop_clip" => Ok(UiSceneCmd::PopClip),
        "circle" => Ok(UiSceneCmd::Circle {
            cx: map_req_i32(val, "cx")?,
            cy: map_req_i32(val, "cy")?,
            radius: map_req_u16(val, "radius")?,
            color: map_req_u32(val, "color")?,
        }),
        "circle_stroke" => Ok(UiSceneCmd::CircleStroke {
            cx: map_req_i32(val, "cx")?,
            cy: map_req_i32(val, "cy")?,
            radius: map_req_u16(val, "radius")?,
            thickness: map_opt_u8_default(val, "thickness", 1)?,
            color: map_req_u32(val, "color")?,
        }),
        "line" => Ok(UiSceneCmd::Line {
            x0: map_req_i32(val, "x0")?,
            y0: map_req_i32(val, "y0")?,
            x1: map_req_i32(val, "x1")?,
            y1: map_req_i32(val, "y1")?,
            thickness: map_opt_u8_default(val, "thickness", 1)?,
            color: map_req_u32(val, "color")?,
        }),
        "text_v6" => {
            let text = match val.get("text") {
                Some(Value::Str(s)) => s.clone(),
                _ => {
                    return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_text"));
                }
            };
            let flags = parse_text_flags(val)?;
            Ok(UiSceneCmd::TextV6 {
                x: map_req_i32(val, "x")?,
                y: map_req_i32(val, "y")?,
                max_w: map_opt_u16_default(val, "max_w", 0)?,
                px_size: map_opt_u16_default(val, "px_size", 13)?,
                weight: parse_font_weight(val)?,
                family: parse_font_family(val)?,
                align: parse_text_align(val)?,
                flags,
                color: map_req_u32(val, "color")?,
                text,
            })
        }
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "unknown_cmd_kind",
        )),
    }
}

fn parse_text_align(map: &Value) -> Result<u8, ExecFailure> {
    match map.get("align") {
        None | Some(Value::Null) => Ok(TEXT_ALIGN_LEFT),
        Some(Value::U64(n)) if *n <= u64::from(TEXT_ALIGN_RIGHT) => Ok(*n as u8),
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("left") => Ok(TEXT_ALIGN_LEFT),
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("center") => Ok(TEXT_ALIGN_CENTER),
        Some(Value::Str(s)) if s.eq_ignore_ascii_case("right") => Ok(TEXT_ALIGN_RIGHT),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_align",
        )),
    }
}

fn parse_text_flags(map: &Value) -> Result<u8, ExecFailure> {
    let mut flags = match map.get("flags") {
        None | Some(Value::Null) => 0u8,
        Some(Value::U64(n)) if (*n & !u64::from(TEXT_FLAG_ELLIPSIS)) == 0 => *n as u8,
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_text_flags",
            ));
        }
    };
    if let Some(Value::Bool(true)) = map.get("ellipsis") {
        flags |= TEXT_FLAG_ELLIPSIS;
    }
    Ok(flags)
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec::Vec;

    use rustic_rbus::{
        ActionMask, AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    use super::*;
    use crate::engine::mock_fs::MockFs;
    use crate::engine::ui_surface_ops::parse_ui_cmd;
    use crate::ui_client::{
        CMD_CIRCLE, CMD_POP_CLIP, CMD_PUSH_CLIP, CursorInfo, FONT_WEIGHT_SEMIBOLD, UiBackend,
        UiCallError, UiCapture, UiEvent, UiInfo, UiInputOrigin, UiSceneResult, UiWindowSummary,
    };

    struct SpySceneUi {
        opened_flags: Vec<u8>,
        raw_bins: Vec<Vec<u8>>,
        blits: u64,
    }

    impl SpySceneUi {
        fn new() -> Self {
            Self {
                opened_flags: Vec::new(),
                raw_bins: Vec::new(),
                blits: 1,
            }
        }
    }

    type R<T> = Result<T, UiCallError>;

    impl UiBackend for SpySceneUi {
        fn info(&mut self) -> R<UiInfo> {
            Err(UiCallError::new(RBusError::Unsupported, "unused"))
        }
        fn list_windows(&mut self) -> R<Vec<UiWindowSummary>> {
            Ok(Vec::new())
        }
        fn open_window(&mut self, _: u64, _: &str, _: i32, _: i32, _: u32, _: u32) -> R<u32> {
            self.opened_flags.push(0);
            Ok(1)
        }
        fn open_window_with_flags(
            &mut self,
            _: u64,
            _: &str,
            _: i32,
            _: i32,
            _: u32,
            _: u32,
            flags: u8,
        ) -> R<u32> {
            self.opened_flags.push(flags);
            Ok(1)
        }
        fn activate_window(&mut self, _: u32) -> R<()> {
            Ok(())
        }
        fn close_window(&mut self, _: u32, _: u64, _: bool) -> R<()> {
            Ok(())
        }
        fn set_scene(
            &mut self,
            _: u32,
            _: u64,
            _: bool,
            _: &[UiNode],
            _: &[UiSceneCmd],
        ) -> R<UiSceneResult> {
            self.blits += 1;
            Ok(UiSceneResult {
                replaced_chars: 0,
                blits: self.blits,
            })
        }
        fn set_scene_raw_cmds(
            &mut self,
            _: u32,
            _: u64,
            _: bool,
            nodes: &[UiNode],
            cmds_bin: &[u8],
        ) -> R<UiSceneResult> {
            let _ = encode_scene_payload_raw_cmds(nodes, cmds_bin)?;
            self.raw_bins.push(cmds_bin.to_vec());
            self.blits += 1;
            Ok(UiSceneResult {
                replaced_chars: 0,
                blits: self.blits,
            })
        }
        fn get_tree(&mut self, _: u32) -> R<Vec<UiNode>> {
            Ok(Vec::new())
        }
        fn dispatch_action(&mut self, _: u32, _: u32, _: &str, _: &str) -> R<u64> {
            Ok(0)
        }
        fn poll_event(&mut self, _: u32, _: u64, _: bool) -> R<UiEvent> {
            Ok(UiEvent {
                has_event: false,
                node_id: 0,
                action: String::new(),
                arg: String::new(),
                origin: UiInputOrigin::Hardware,
                synthetic_admin: false,
            })
        }
        fn capture(
            &mut self,
            _: u32,
            _: i32,
            _: i32,
            _: u32,
            _: u32,
            _: i32,
            _: i32,
            _: u32,
            _: u32,
        ) -> R<UiCapture> {
            Err(UiCallError::new(RBusError::Unsupported, "unused"))
        }
        fn cursor(&mut self) -> R<CursorInfo> {
            Err(UiCallError::new(RBusError::Unsupported, "unused"))
        }
        fn resize_window(&mut self, _: u32, w: u32, h: u32) -> R<(u32, u32)> {
            Ok((w, h))
        }
        fn poll_launch(&mut self) -> R<Option<String>> {
            Ok(None)
        }
        fn clipboard_set(&mut self, _: &str) -> R<u64> {
            Ok(0)
        }
        fn clipboard_get(&mut self) -> R<String> {
            Ok(String::new())
        }
        fn present_surface(
            &mut self,
            _: u32,
            _: u64,
            _: bool,
            _: u32,
            _: u32,
            _: u32,
            _: u32,
            _: &[u8],
        ) -> R<u64> {
            Ok(self.blits)
        }
        fn keymap(&mut self, _: Option<&str>) -> R<String> {
            Ok(String::from("us"))
        }
    }

    #[test]
    fn parse_v6_map_cmds_and_semibold_weight() {
        let s = |v: &str| Value::Str(String::from(v));
        assert!(matches!(
            parse_ui_cmd(&Value::Map(vec![
                (String::from("kind"), s("push_clip")),
                (String::from("x"), Value::U64(4)),
                (String::from("y"), Value::U64(8)),
                (String::from("w"), Value::U64(100)),
                (String::from("h"), Value::U64(80)),
                (String::from("radius"), Value::U64(12)),
            ])),
            Ok(UiSceneCmd::PushClip { radius: 12, .. })
        ));
        assert!(matches!(
            parse_ui_cmd(&Value::Map(vec![(String::from("kind"), s("pop_clip"))])),
            Ok(UiSceneCmd::PopClip)
        ));
        assert!(matches!(
            parse_ui_cmd(&Value::Map(vec![
                (String::from("kind"), s("circle")),
                (String::from("cx"), Value::U64(20)),
                (String::from("cy"), Value::U64(20)),
                (String::from("radius"), Value::U64(8)),
                (String::from("color"), Value::U64(0xFF11_2233)),
            ])),
            Ok(UiSceneCmd::Circle { radius: 8, .. })
        ));
        assert!(matches!(
            parse_ui_cmd(&Value::Map(vec![
                (String::from("kind"), s("circle_stroke")),
                (String::from("cx"), Value::U64(20)),
                (String::from("cy"), Value::U64(20)),
                (String::from("radius"), Value::U64(8)),
                (String::from("thickness"), Value::U64(2)),
                (String::from("color"), Value::U64(0xFF11_2233)),
            ])),
            Ok(UiSceneCmd::CircleStroke { thickness: 2, .. })
        ));
        assert!(matches!(
            parse_ui_cmd(&Value::Map(vec![
                (String::from("kind"), s("line")),
                (String::from("x0"), Value::U64(0)),
                (String::from("y0"), Value::U64(0)),
                (String::from("x1"), Value::U64(40)),
                (String::from("y1"), Value::U64(20)),
                (String::from("thickness"), Value::U64(3)),
                (String::from("color"), Value::U64(0xFF11_2233)),
            ])),
            Ok(UiSceneCmd::Line { thickness: 3, .. })
        ));
        assert!(matches!(
            parse_ui_cmd(&Value::Map(vec![
                (String::from("kind"), s("text_v6")),
                (String::from("x"), Value::U64(10)),
                (String::from("y"), Value::U64(12)),
                (String::from("max_w"), Value::U64(200)),
                (String::from("px_size"), Value::U64(14)),
                (String::from("weight"), s("semibold")),
                (String::from("align"), s("center")),
                (String::from("flags"), Value::U64(1)),
                (String::from("color"), Value::U64(0xFFFF_FFFF)),
                (String::from("text"), s("Header")),
            ])),
            Ok(UiSceneCmd::TextV6 {
                weight: FONT_WEIGHT_SEMIBOLD,
                align: TEXT_ALIGN_CENTER,
                flags: TEXT_FLAG_ELLIPSIS,
                ..
            })
        ));
    }

    #[test]
    fn scene_bin_fast_path_and_unified_header_flag_for_non_admin() {
        let admin = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 1),
            is_admin: true,
        };
        let app = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 77),
            is_admin: false,
        };
        let mut engine = BrokerEngine::new(MockFs::new());
        engine.attach_ui(Box::new(SpySceneUi::new()));
        engine
            .handle_grant_issue(
                admin,
                GrantIssuePayload {
                    subject: app.subject,
                    scope: ResourceScope::Service(String::from("ui")),
                    actions: ActionMask::CREATE | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(10_000),
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();

        // Non-admin app passes WIN_FLAG_UNIFIED_HEADER (1<<5) plus admin-only WIN_FLAG_OVERLAY (1<<2):
        // UNIFIED_HEADER must survive while OVERLAY is stripped.
        let open_req = CallRequest {
            service: String::from("ui"),
            action: String::from("open"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("title"), Value::Str(String::from("Settings"))),
                (String::from("x"), Value::U64(40)),
                (String::from("y"), Value::U64(40)),
                (String::from("w"), Value::U64(640)),
                (String::from("h"), Value::U64(480)),
                (String::from("flags"), Value::U64((1 << 5) | (1 << 2))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let open_resp = engine.handle_call(app, &open_req, 2);
        assert_eq!(open_resp.status, Ok(()));

        // Build binary scene_bin: PushClip + Circle + PopClip (3 cmds).
        let mut bin = Vec::new();
        bin.extend_from_slice(&3u32.to_le_bytes());
        bin.push(CMD_PUSH_CLIP);
        bin.extend_from_slice(&0i32.to_le_bytes());
        bin.extend_from_slice(&0i32.to_le_bytes());
        bin.extend_from_slice(&100u32.to_le_bytes());
        bin.extend_from_slice(&100u32.to_le_bytes());
        bin.extend_from_slice(&8u16.to_le_bytes());
        bin.push(CMD_CIRCLE);
        bin.extend_from_slice(&50i32.to_le_bytes());
        bin.extend_from_slice(&50i32.to_le_bytes());
        bin.extend_from_slice(&12u16.to_le_bytes());
        bin.extend_from_slice(&0xFF35_84E4u32.to_le_bytes());
        bin.push(CMD_POP_CLIP);

        let set_req = CallRequest {
            service: String::from("ui"),
            action: String::from("set_scene"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("window_id"), Value::U64(1)),
                (String::from("nodes"), Value::List(Vec::new())),
                (String::from("scene_bin"), Value::Bytes(bin)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let set_resp = engine.handle_call(app, &set_req, 3);
        assert_eq!(set_resp.status, Ok(()));
        assert_eq!(set_resp.payload.get("ok"), Some(&Value::Bool(true)));

        // Reject invalid scene_bin (< 4 bytes and > 2048 cmds).
        for bad in [vec![1, 2], 2049u32.to_le_bytes().to_vec()] {
            let bad_req = CallRequest {
                service: String::from("ui"),
                action: String::from("set_scene"),
                resource: String::from("service:ui"),
                args: vec![
                    (String::from("window_id"), Value::U64(1)),
                    (String::from("nodes"), Value::List(Vec::new())),
                    (String::from("scene_bin"), Value::Bytes(bad)),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            assert!(engine.handle_call(app, &bad_req, 4).status.is_err());
        }
    }
}
