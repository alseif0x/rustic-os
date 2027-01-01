// SPDX-License-Identifier: Apache-2.0
//! Native HiDPI logical-dp <-> physical-pixel boundary conversions for [`super::CompositorService`].
//!
//! Keeps [`super::CompositorService`] compact while scaling client `SceneCmd` payloads,
//! pixel surfaces, dirty-tile uploads, action event coordinates, and 2x2 downsampled PNG
//! screenshots cleanly across 1x (`display_scale = 1`) and native 2x (`display_scale = 2`).

use alloc::format;
use alloc::vec::Vec;

use rustic_ui::compositor::hidpi::{
    downsample_surface_2x, scale_i32, scale_u8, scale_u16, scale_u32, unscale_i32, unscale_u32,
};
use rustic_ui::{ActionEvent, Color, Desktop, Rect, Surface};

use crate::wire::SceneCmd;

use super::{MAX_DESKTOP_HEIGHT, MAX_DESKTOP_WIDTH};

/// Nearest-neighbor upscales an `argb` buffer `(w x h)` by `ds x ds` when within desktop bounds.
pub(super) fn upscale_argb(w: u32, h: u32, argb: &[u32], ds: u8) -> Option<(u32, u32, Vec<u32>)> {
    let f = u32::from(ds.max(1));
    if f <= 1 {
        return Some((w, h, argb.to_vec()));
    }
    let sw = w.checked_mul(f)?;
    let sh = h.checked_mul(f)?;
    if sw > MAX_DESKTOP_WIDTH || sh > MAX_DESKTOP_HEIGHT {
        return None;
    }
    let total = (sw as usize).checked_mul(sh as usize)?;
    let mut out = Vec::with_capacity(total);
    for sy in 0..sh {
        let src_row = ((sy / f) as usize).saturating_mul(w as usize);
        for sx in 0..sw {
            let idx = src_row + (sx / f) as usize;
            out.push(*argb.get(idx)?);
        }
    }
    Some((sw, sh, out))
}

/// Scales one client-supplied [`SceneCmd`] from logical dp into physical pixels.
///
/// When `ds <= 1`, returns `cmd` unchanged with zero extra allocations.
pub(super) fn scale_scene_cmd(cmd: SceneCmd, ds: u8) -> SceneCmd {
    if ds <= 1 {
        return cmd;
    }
    match cmd {
        SceneCmd::FillRect { x, y, w, h, color } => SceneCmd::FillRect {
            x: scale_i32(x, ds),
            y: scale_i32(y, ds),
            w: scale_u32(w, ds),
            h: scale_u32(h, ds),
            color,
        },
        SceneCmd::Border { x, y, w, h, color } => SceneCmd::Border {
            x: scale_i32(x, ds),
            y: scale_i32(y, ds),
            w: scale_u32(w, ds),
            h: scale_u32(h, ds),
            color,
        },
        SceneCmd::Text { x, y, color, text } => SceneCmd::Text {
            x: scale_i32(x, ds),
            y: scale_i32(y, ds),
            color,
            text,
        },
        SceneCmd::TextScaled {
            x,
            y,
            color,
            scale,
            text,
        } => SceneCmd::TextScaled {
            x: scale_i32(x, ds),
            y: scale_i32(y, ds),
            color,
            scale,
            text,
        },
        SceneCmd::TextMono { x, y, color, text } => SceneCmd::TextMono {
            x: scale_i32(x, ds),
            y: scale_i32(y, ds),
            color,
            text,
        },
        SceneCmd::Image { x, y, w, h, argb } => {
            if let Some((sw, sh, scaled)) = upscale_argb(w, h, &argb, ds) {
                SceneCmd::Image {
                    x: scale_i32(x, ds),
                    y: scale_i32(y, ds),
                    w: sw,
                    h: sh,
                    argb: scaled,
                }
            } else {
                SceneCmd::Image {
                    x: scale_i32(x, ds),
                    y: scale_i32(y, ds),
                    w,
                    h,
                    argb,
                }
            }
        }
        SceneCmd::RoundedRect {
            x,
            y,
            w,
            h,
            radius,
            color,
        } => SceneCmd::RoundedRect {
            x: scale_i32(x, ds),
            y: scale_i32(y, ds),
            w: scale_u32(w, ds),
            h: scale_u32(h, ds),
            radius: scale_u16(radius, ds),
            color,
        },
        SceneCmd::RoundedBorder {
            x,
            y,
            w,
            h,
            radius,
            thickness,
            color,
        } => SceneCmd::RoundedBorder {
            x: scale_i32(x, ds),
            y: scale_i32(y, ds),
            w: scale_u32(w, ds),
            h: scale_u32(h, ds),
            radius: scale_u16(radius, ds),
            thickness: scale_u8(thickness, ds),
            color,
        },
        SceneCmd::Gradient {
            x,
            y,
            w,
            h,
            radius,
            dir,
            c0,
            c1,
        } => SceneCmd::Gradient {
            x: scale_i32(x, ds),
            y: scale_i32(y, ds),
            w: scale_u32(w, ds),
            h: scale_u32(h, ds),
            radius: scale_u16(radius, ds),
            dir,
            c0,
            c1,
        },
        SceneCmd::Shadow {
            x,
            y,
            w,
            h,
            radius,
            elevation,
        } => SceneCmd::Shadow {
            x: scale_i32(x, ds),
            y: scale_i32(y, ds),
            w: scale_u32(w, ds),
            h: scale_u32(h, ds),
            radius: scale_u16(radius, ds),
            elevation,
        },
        SceneCmd::Icon {
            x,
            y,
            size,
            icon_id,
            color,
        } => SceneCmd::Icon {
            x: scale_i32(x, ds),
            y: scale_i32(y, ds),
            size: scale_u16(size, ds),
            icon_id,
            color,
        },
        SceneCmd::TextPx {
            x,
            y,
            px_size,
            weight,
            family,
            color,
            text,
        } => SceneCmd::TextPx {
            x: scale_i32(x, ds),
            y: scale_i32(y, ds),
            px_size: scale_u16(px_size, ds),
            weight,
            family,
            color,
            text,
        },
        SceneCmd::PushClip { x, y, w, h, radius } => SceneCmd::PushClip {
            x: scale_i32(x, ds),
            y: scale_i32(y, ds),
            w: scale_u32(w, ds),
            h: scale_u32(h, ds),
            radius: scale_u16(radius, ds),
        },
        SceneCmd::PopClip => SceneCmd::PopClip,
        SceneCmd::Circle {
            cx,
            cy,
            radius,
            color,
        } => SceneCmd::Circle {
            cx: scale_i32(cx, ds),
            cy: scale_i32(cy, ds),
            radius: scale_u16(radius, ds),
            color,
        },
        SceneCmd::CircleStroke {
            cx,
            cy,
            radius,
            thickness,
            color,
        } => SceneCmd::CircleStroke {
            cx: scale_i32(cx, ds),
            cy: scale_i32(cy, ds),
            radius: scale_u16(radius, ds),
            thickness: scale_u8(thickness, ds),
            color,
        },
        SceneCmd::Line {
            x0,
            y0,
            x1,
            y1,
            thickness,
            color,
        } => SceneCmd::Line {
            x0: scale_i32(x0, ds),
            y0: scale_i32(y0, ds),
            x1: scale_i32(x1, ds),
            y1: scale_i32(y1, ds),
            thickness: scale_u8(thickness, ds),
            color,
        },
        SceneCmd::TextV6 {
            x,
            y,
            max_w,
            px_size,
            weight,
            family,
            align,
            flags,
            color,
            text,
        } => SceneCmd::TextV6 {
            x: scale_i32(x, ds),
            y: scale_i32(y, ds),
            max_w: scale_u16(max_w, ds),
            px_size: scale_u16(px_size, ds),
            weight,
            family,
            align,
            flags,
            color,
            text,
        },
    }
}

/// Computes the effective pixel scale factor for `UI_OP_PRESENT_SURFACE` / `PresentSurfaceZc`.
pub(super) const fn effective_surface_scale(
    width: u32,
    height: u32,
    requested_scale: u32,
    client_rect: Rect,
    display_scale: u8,
) -> u32 {
    let req = if requested_scale <= 1 {
        1
    } else if requested_scale > 4 {
        4
    } else {
        requested_scale
    };
    let ds = display_scale as u32;
    if ds > 1
        && width.saturating_mul(req).saturating_mul(ds) <= client_rect.w
        && height.saturating_mul(req).saturating_mul(ds) <= client_rect.h
    {
        let prod = req.saturating_mul(ds);
        if prod > 4 { 4 } else { prod }
    } else {
        req
    }
}

/// Blits `argb` (`width x height`) onto a newly allocated client [`Surface`] using `factor` and `bg`.
pub(super) fn build_presented_surface(
    client_rect: Rect,
    width: u32,
    height: u32,
    argb: &[u32],
    factor: u32,
    bg: Color,
) -> Surface {
    let mut surface = Surface::new(client_rect.w, client_rect.h, bg);
    if factor <= 1 {
        surface.blit_argb_slice(0, 0, width, height, argb, None);
    } else if let Some((sw, sh, scaled)) = upscale_argb(width, height, argb, factor as u8) {
        surface.blit_argb_slice(0, 0, sw, sh, &scaled, None);
    } else {
        surface.blit_argb_slice(0, 0, width, height, argb, None);
    }
    surface
}

/// Scales a dirty-tile upload (`PresentSurfaceRect`) from logical dp to physical pixels when `ds > 1`.
pub(super) fn scale_surface_rect_tile(
    dst_x: u32,
    dst_y: u32,
    width: u32,
    height: u32,
    argb: Vec<u32>,
    ds: u8,
) -> Option<(u32, u32, u32, u32, Vec<u32>)> {
    if ds <= 1 {
        return Some((dst_x, dst_y, width, height, argb));
    }
    let (sw, sh, scaled) = upscale_argb(width, height, &argb, ds)?;
    Some((scale_u32(dst_x, ds), scale_u32(dst_y, ds), sw, sh, scaled))
}

/// Converts physical coordinate/size payloads in compositor-generated [`ActionEvent`]s back to
/// logical dp before queueing for Ring-3 applications.
pub(super) fn unscale_action_event(ev: &mut ActionEvent, ds: u8) {
    if ds <= 1 || ev.arg.is_empty() {
        return;
    }
    match ev.action.as_str() {
        "resize" => {
            if let Some((w_s, h_s)) = ev.arg.split_once('x')
                && let (Ok(w), Ok(h)) = (w_s.parse::<u32>(), h_s.parse::<u32>())
            {
                ev.arg = format!("{}x{}", unscale_u32(w, ds), unscale_u32(h, ds));
            }
        }
        "click" | "double_click" | "triple_click" | "drag" | "context_menu" | "mouse_move" => {
            let mut parts = ev.arg.splitn(3, ',');
            if let (Some(xs), Some(ys)) = (parts.next(), parts.next())
                && let (Ok(x), Ok(y)) = (xs.parse::<i32>(), ys.parse::<i32>())
            {
                let lx = unscale_i32(x, ds);
                let ly = unscale_i32(y, ds);
                ev.arg = match parts.next() {
                    Some(rest) if !rest.is_empty() => format!("{lx},{ly},{rest}"),
                    _ => format!("{lx},{ly}"),
                };
            }
        }
        _ => {}
    }
}

/// Encodes the live desktop surface as PNG, downsampling 2x2 to logical resolution on 2x HiDPI
/// so screenshots remain compact inside `rbus-broker`'s `192 KiB` VMO output cap.
pub(super) fn encode_screenshot_png(desktop: &Desktop, cap: usize) -> Option<(u32, u32, Vec<u8>)> {
    if desktop.display_scale() > 1 {
        let logical = downsample_surface_2x(desktop.surface());
        rustic_ui::encode_surface_png(&logical, Some(cap))
    } else {
        rustic_ui::encode_surface_png(desktop.surface(), Some(cap))
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};
    use rustic_ui::compositor::ThemePack;
    use rustic_ui::{Color, InputEvent, Rect, Role, SemanticNode, ThemeMode};

    use super::super::{CompositorService, HeadlessSink};
    use crate::wire::{
        ExtRequest, Request, SHELL_CFG_MASK_THEME, SHELL_CFG_MASK_THEME_PACK, SceneCmd,
        UI_STATUS_INVALID, UI_STATUS_OK, decode_action_payload, encode_scene, pack_shell_config,
    };

    #[test]
    fn hidpi_2x_service_boundary_scales_windows_scenes_cursor_resize_and_screenshot() {
        let mut svc = CompositorService::new_hidpi(2560, 1600, 2, HeadlessSink);
        let mut vmo = vec![0u8; 262_144];

        // 1. UI_OP_INFO exposes logical 1280x800 plus physical 2560x1600 @ 2x in w3.
        let info = svc.dispatch(Request::Info, None);
        assert_eq!((info.status, info.w1, info.w2), (UI_STATUS_OK, 1280, 800));
        assert_eq!(info.w3 & 0xFF, 32);
        assert_eq!((info.w3 >> 8) & 0xFF, 2);
        assert_eq!((info.w3 >> 16) & 0xFFFF, 2560);
        assert_eq!((info.w3 >> 32) & 0xFFFF, 1600);

        // 1x service preserves w3 == bpp for backwards compatibility.
        let mut svc1x = CompositorService::new(1280, 800, HeadlessSink);
        let info1x = svc1x.dispatch(Request::Info, None);
        assert_eq!((info1x.w1, info1x.w2, info1x.w3), (1280, 800, 32));

        // 2. OpenWindow logical (100, 80, 400, 300) -> physical (200, 160, 800, 600).
        vmo[..6].copy_from_slice(b"Editor");
        let open = svc.dispatch(
            Request::OpenWindow {
                owner_pid: 11,
                title_offset: 0,
                title_len: 6,
                bounds: Rect::new(100, 80, 400, 300),
                flags: 0,
            },
            Some(&mut vmo),
        );
        assert_eq!(open.status, UI_STATUS_OK);
        let wid = open.w1 as u32;
        assert_eq!(
            svc.desktop().window(wid).unwrap().bounds,
            Rect::new(200, 160, 800, 600)
        );

        // 3. SetScene scales nodes and draw commands 2x into crisp physical client surface.
        let mut root = SemanticNode::new(0, Role::Window, "Editor", Rect::new(0, 0, 398, 265));
        root.children = vec![1];
        let btn = SemanticNode::new(1, Role::Button, "Save", Rect::new(10, 12, 80, 28));
        let scene = encode_scene(
            &[root, btn],
            &[SceneCmd::FillRect {
                x: 10,
                y: 12,
                w: 80,
                h: 28,
                color: 0xFF35_84E4,
            }],
        )
        .unwrap();
        vmo[..scene.len()].copy_from_slice(&scene);
        let set = svc.dispatch(
            Request::SetScene {
                window_id: wid,
                caller_pid: 11,
                is_admin: false,
                in_offset: 0,
                in_len: scene.len() as u64,
            },
            Some(&mut vmo),
        );
        assert_eq!(set.status, UI_STATUS_OK);
        let phys_win = svc.desktop().window(wid).unwrap();
        assert_eq!(phys_win.tree.nodes[1].bounds, Rect::new(20, 24, 160, 56));
        let surf = phys_win.client_surface.as_ref().unwrap();
        assert_eq!(surf.get_pixel(25, 30), Some(Color::rgb(0x35, 0x84, 0xE4)));
        assert_eq!(surf.get_pixel(175, 75), Some(Color::rgb(0x35, 0x84, 0xE4)));

        // 4. ResizeWindow scales input 2x and emits logical resize event.
        let rsz = svc.dispatch(
            Request::ResizeWindow {
                window_id: wid,
                w: 500,
                h: 360,
            },
            None,
        );
        assert_eq!((rsz.status, rsz.w1, rsz.w2), (UI_STATUS_OK, 500, 360));
        let ev = svc.dispatch(
            Request::PollEvent {
                window_id: wid,
                caller_pid: 11,
                is_admin: false,
                out_offset: 0,
                out_cap: 1024,
            },
            Some(&mut vmo),
        );
        assert_eq!((ev.status, ev.w1), (UI_STATUS_OK, 1));
        let (act, arg) = decode_action_payload(&vmo[..ev.w3 as usize]).unwrap();
        assert_eq!(act, "resize");
        assert!(arg.starts_with("499x") || arg.starts_with("500x"));

        // 5. Relative pointer movement scales 2x in physical space, Cursor reports logical dp.
        let c0 = svc.dispatch(Request::Cursor, None);
        let x0 = c0.w1 as i32;
        let y0 = c0.w2 as i32;
        svc.handle_input_event(InputEvent::PointerMoveRel { dx: 12, dy: 8 });
        let c1 = svc.dispatch(Request::Cursor, None);
        assert_eq!((c1.w1 as i32 - x0, c1.w2 as i32 - y0), (12, 8));
        assert_eq!(
            (svc.desktop().pointer().x, svc.desktop().pointer().y),
            ((x0 + 12) * 2, (y0 + 8) * 2)
        );
        svc.handle_input_event(InputEvent::PointerMoveRel { dx: -4, dy: -3 });
        let c2 = svc.dispatch(Request::Cursor, None);
        assert_eq!((c2.w1 as i32 - x0, c2.w2 as i32 - y0), (8, 5));

        // 6. Screenshot downsamples 2x2 from 2560x1600 to logical 1280x800 and always fits in 192 KiB VMO cap.
        let (full_w, full_h, full_png) =
            super::encode_screenshot_png(svc.desktop(), 2_000_000).unwrap();
        assert_eq!((full_w, full_h), (1280, 800));
        assert_eq!(&full_png[..8], b"\x89PNG\r\n\x1a\n");
        let shot = svc.dispatch(
            Request::Screenshot {
                out_offset: 65_536,
                out_cap: 196_608,
            },
            Some(&mut vmo),
        );
        assert_eq!(shot.status, UI_STATUS_OK);
        assert!(shot.w1 > 0 && shot.w1 <= 1280 && shot.w2 > 0 && shot.w2 <= 800);
        assert!(shot.w3 > 8 && shot.w3 <= 196_608);
        assert_eq!(&vmo[65_536..65_544], b"\x89PNG\r\n\x1a\n");

        // 7. ThemePack switching across all 5 curated packs via SHELL_CFG_MASK_THEME_PACK.
        for pack in ThemePack::ALL {
            let patch = pack_shell_config(0, 0, 0, 0, 0, pack as u8, SHELL_CFG_MASK_THEME_PACK);
            let rep = svc.dispatch(Request::Ext(ExtRequest::SetShellConfig(patch)), None);
            assert_eq!(rep.status, UI_STATUS_OK);
            assert_eq!(svc.desktop().shell_config().theme_pack, pack);
            assert_eq!(
                svc.desktop().theme(),
                if pack.is_dark() {
                    ThemeMode::Dark
                } else {
                    ThemeMode::Light
                }
            );
        }
        // Reject out-of-range pack (5) and simultaneous THEME + THEME_PACK bits.
        for bad in [
            pack_shell_config(0, 0, 0, 0, 0, 5, SHELL_CFG_MASK_THEME_PACK),
            pack_shell_config(
                0,
                0,
                0,
                0,
                0,
                1,
                SHELL_CFG_MASK_THEME | SHELL_CFG_MASK_THEME_PACK,
            ),
        ] {
            assert_eq!(
                svc.dispatch(Request::Ext(ExtRequest::SetShellConfig(bad)), None)
                    .status,
                UI_STATUS_INVALID
            );
        }

        // Action event coordinate unscaling helper covers resize & click/drag/context_menu.
        let mut click_ev = rustic_ui::ActionEvent {
            window_id: 1,
            node_id: 2,
            action: String::from("click"),
            arg: String::from("240,120,shift"),
        };
        super::unscale_action_event(&mut click_ev, 2);
        assert_eq!(click_ev.arg, "120,60,shift");
    }
}
