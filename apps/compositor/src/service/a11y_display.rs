// SPDX-License-Identifier: Apache-2.0
//! M84 compositor handlers for accessibility (`A11yConfig`, screen-reader log, focus cycle),
//! multi-monitor scanout queries, HiDPI scaling, and zero-copy shared-VMO surface present.

use alloc::string::String;
use rustic_ui::{
    QuickDrawerTab, SemanticTree, ShellOverlayKind, ShellTelemetry, UiError, WindowId,
};

/// Encodes `tree` for `ui.tree`, redacting values on private/password semantic nodes.
pub(super) fn encode_redacted_tree(
    tree: &SemanticTree,
) -> Result<(alloc::vec::Vec<u8>, usize), u64> {
    if !tree.nodes.iter().any(rustic_ui::is_private_semantic_node) {
        return crate::wire::encode_tree(tree);
    }
    let mut redacted = tree.clone();
    for node in &mut redacted.nodes {
        if rustic_ui::is_private_semantic_node(node) && !node.value.is_empty() {
            node.value = String::from("[REDACTED]");
        }
    }
    crate::wire::encode_tree(&redacted)
}

use crate::wire::{
    ExtRequest, PresentZcArgs, Reply, SHELL_CTRL_QUERY, SHELL_CTRL_QUERY_PERF,
    SHELL_CTRL_SET_BRIGHTNESS, SHELL_CTRL_SET_DND, SHELL_CTRL_SET_OVERLAY, SHELL_CTRL_SET_PERF_HUD,
    SHELL_CTRL_SET_REDUCED_MOTION, SHELL_CTRL_SET_TILING, SHELL_CTRL_WIPE_SESSION,
    UI_STATUS_BOUNDS, UI_STATUS_INVALID, UI_STATUS_NO_VMO, UI_STATUS_NOT_FOUND,
    UI_STATUS_UNAUTHORIZED, encode_a11y_log, encode_monitors, is_valid_shell_config_packed,
    is_valid_shell_telemetry_packed, pack_shell_state, reply_a11y_status, reply_focus_cycle,
    reply_present_zc, reply_set_scale, validate_vmo_range,
};

use super::{BlitSink, CompositorService, MAX_DESKTOP_HEIGHT, MAX_DESKTOP_WIDTH};

const fn apply_tri_state(current: bool, mode: u64) -> bool {
    match mode {
        1 => false,
        2 => true,
        _ => current,
    }
}

fn vmo_slice(vmo: Option<&mut [u8]>, off: u64, len: u64) -> Result<&mut [u8], u64> {
    let buf = vmo.ok_or(UI_STATUS_NO_VMO)?;
    let (start, count) = validate_vmo_range(off, len, buf.len())?;
    Ok(&mut buf[start..start + count])
}

fn write_vmo(vmo: Option<&mut [u8]>, off: u64, cap: u64, data: &[u8]) -> Result<(), u64> {
    let dst = vmo_slice(vmo, off, cap)?;
    if data.len() > dst.len() {
        return Err(UI_STATUS_BOUNDS);
    }
    dst[..data.len()].copy_from_slice(data);
    Ok(())
}

impl<S: BlitSink> CompositorService<S> {
    fn a11y_status_reply(&self) -> Reply {
        reply_a11y_status(
            self.desktop.a11y_config(),
            self.desktop.scale_pct(),
            self.desktop.screen_reader_log().len() as u64,
            self.zero_copy_presents,
            self.desktop.monitors().len() as u64,
        )
    }

    /// Dispatches M84/M91/M92 extended IPC requests (opcodes `25..=35`).
    pub(super) fn dispatch_ext(&mut self, request: ExtRequest, vmo: Option<&mut [u8]>) -> Reply {
        match request {
            ExtRequest::A11yStatus => self.a11y_status_reply(),
            ExtRequest::A11yConfig(hc_mode, sr_mode, mag, fr_mode) => {
                let mut cfg = self.desktop.a11y_config();
                cfg.high_contrast = apply_tri_state(cfg.high_contrast, hc_mode);
                cfg.screen_reader = apply_tri_state(cfg.screen_reader, sr_mode);
                cfg.focus_ring = apply_tri_state(cfg.focus_ring, fr_mode);
                if mag != 0 {
                    if !(100..=200).contains(&mag) {
                        return Reply::error(UI_STATUS_INVALID);
                    }
                    cfg.magnifier_pct = mag as u16;
                }
                self.desktop.set_a11y_config(cfg);
                self.render_and_blit();
                self.a11y_status_reply()
            }
            ExtRequest::A11yLog(out_offset, out_cap, limit) => {
                let lim = usize::try_from(limit).unwrap_or(usize::MAX);
                let (encoded, count) = match encode_a11y_log(self.desktop.screen_reader_log(), lim)
                {
                    Ok(res) => res,
                    Err(st) => return Reply::error(st),
                };
                match write_vmo(vmo, out_offset, out_cap, &encoded) {
                    Ok(()) => Reply::list_ok(encoded.len() as u64, count as u64),
                    Err(st) => Reply::error(st),
                }
            }
            ExtRequest::FocusCycle(wid, rev, off, cap) => {
                self.handle_focus_cycle(wid, rev, off, cap, vmo)
            }
            ExtRequest::Monitors(off, cap, mode, sw, sh, sc) => {
                self.handle_monitors(off, cap, mode, sw, sh, sc, vmo)
            }
            ExtRequest::SetScale(scale_pct) => {
                if scale_pct != 0 {
                    if self.desktop.set_scale_pct(scale_pct).is_err() {
                        return Reply::error(UI_STATUS_INVALID);
                    }
                    let wids: alloc::vec::Vec<_> = self
                        .desktop
                        .list_windows()
                        .into_iter()
                        .map(|w| w.id)
                        .collect();
                    for wid in wids {
                        self.push_window_resize_event(wid);
                    }
                    self.render_and_blit();
                }
                reply_set_scale(self.desktop.scale_pct(), self.blits)
            }
            ExtRequest::PresentSurfaceZc(args) => self.handle_present_surface_zc(args, vmo),
            ExtRequest::SetShellConfig(packed) => self.handle_set_shell_config(packed),
            ExtRequest::GetShellConfig => {
                self.shell_cfg_packed = self.desktop.shell_config().pack_u64();
                Reply::shell_config(self.shell_cfg_packed)
            }
            ExtRequest::SetTelemetry(packed) => self.handle_set_telemetry(packed),
            ExtRequest::ShellControl(sub_op, arg1, arg2) => {
                self.handle_shell_control(sub_op, arg1, arg2)
            }
            ExtRequest::TrustedPromptShow(in_off, in_len) => {
                self.handle_trusted_prompt_show(in_off, in_len, vmo)
            }
            ExtRequest::TrustedPromptPoll => self.handle_trusted_prompt_poll(),
            ExtRequest::TrustedPromptDismiss(prompt_id) => {
                self.handle_trusted_prompt_dismiss(prompt_id)
            }
            ExtRequest::SetWifiSsid(in_off, in_len) => {
                self.handle_set_wifi_ssid(in_off, in_len, vmo)
            }
        }
    }

    fn pack_m92_shell_state(&self) -> u64 {
        pack_shell_state(
            self.desktop.active_overlay(),
            self.desktop.drawer_tab(),
            self.desktop.workspace_tiling_enabled(),
            self.desktop.perf_hud_enabled(),
            self.desktop.do_not_disturb(),
            self.desktop.reduced_motion(),
        )
    }

    fn handle_set_telemetry(&mut self, packed: u64) -> Reply {
        if !is_valid_shell_telemetry_packed(packed) {
            return Reply::error(UI_STATUS_INVALID);
        }
        let Some(telemetry) = ShellTelemetry::unpack_u64(packed) else {
            return Reply::error(UI_STATUS_INVALID);
        };
        self.desktop.set_shell_telemetry(telemetry);
        self.render_and_blit();
        Reply::shell_telemetry(self.desktop.shell_telemetry().pack_u64(), self.blits)
    }

    fn handle_set_wifi_ssid(&mut self, in_off: u64, in_len: u64, vmo: Option<&mut [u8]>) -> Reply {
        if in_len == 0 {
            self.desktop.set_wifi_ssid("");
            self.render_and_blit();
            return Reply::ok();
        }
        let bytes = match vmo_slice(vmo, in_off, in_len) {
            Ok(slice) => slice,
            Err(st) => return Reply::error(st),
        };
        let Ok(ssid) = core::str::from_utf8(bytes) else {
            return Reply::error(UI_STATUS_INVALID);
        };
        self.desktop.set_wifi_ssid(ssid);
        self.render_and_blit();
        Reply::ok()
    }

    fn handle_shell_control(&mut self, sub_op: u64, arg1: u64, arg2: u64) -> Reply {
        match sub_op {
            SHELL_CTRL_QUERY if arg1 == 0 && arg2 == 0 => {
                return Reply::shell_state(self.pack_m92_shell_state());
            }
            SHELL_CTRL_SET_OVERLAY if arg2 <= 4 => {
                let Some(kind) = u8::try_from(arg1).ok().and_then(ShellOverlayKind::from_u8) else {
                    return Reply::error(UI_STATUS_INVALID);
                };
                if arg2 >= 1 {
                    let Some(tab) = QuickDrawerTab::from_u8((arg2 - 1) as u8) else {
                        return Reply::error(UI_STATUS_INVALID);
                    };
                    self.desktop.set_drawer_tab(tab);
                }
                self.desktop.set_shell_overlay(kind);
            }
            SHELL_CTRL_SET_TILING if arg2 == 0 => {
                let before: alloc::vec::Vec<_> = self
                    .desktop
                    .list_windows()
                    .into_iter()
                    .map(|w| (w.id, w.bounds))
                    .collect();
                match arg1 {
                    0 => self.desktop.set_workspace_tiling(false),
                    1 => self.desktop.set_workspace_tiling(true),
                    2 => {
                        let _ = self.desktop.toggle_workspace_tiling();
                    }
                    _ => return Reply::error(UI_STATUS_INVALID),
                }
                let after = self.desktop.list_windows();
                for w in after {
                    let changed = before
                        .iter()
                        .find(|&&(id, _)| id == w.id)
                        .is_none_or(|&(_, b)| b != w.bounds);
                    if changed {
                        self.push_window_resize_event(w.id);
                    }
                }
            }
            SHELL_CTRL_SET_PERF_HUD if arg1 <= 1 && arg2 == 0 => {
                self.desktop.set_perf_hud_enabled(arg1 == 1);
            }
            SHELL_CTRL_SET_DND if arg1 <= 1 && arg2 == 0 => {
                self.desktop.set_do_not_disturb(arg1 == 1);
            }
            SHELL_CTRL_SET_REDUCED_MOTION if arg1 <= 1 && arg2 == 0 => {
                self.desktop.set_reduced_motion(arg1 == 1);
            }
            SHELL_CTRL_SET_BRIGHTNESS if (15..=100).contains(&arg1) && arg2 == 0 => {
                let pct = arg1 as u8;
                self.brightness_pct = pct;
                self.desktop.set_brightness_pct(pct);
                self.sink.set_brightness_pct(pct);
                self.desktop.mark_full_dirty();
            }
            SHELL_CTRL_WIPE_SESSION if arg1 == 0 && arg2 == 0 => {
                self.desktop.wipe_session_state();
            }
            SHELL_CTRL_QUERY_PERF if arg1 == 0 && arg2 == 0 => {
                let avg_us = self
                    .perf_total_frame_us
                    .checked_div(u64::from(self.perf_frames_rendered))
                    .map_or(0, |v| v.min(u64::from(u32::MAX)) as u32);
                return Reply::shell_perf(
                    avg_us,
                    self.perf_last_frame_us,
                    self.perf_frames_rendered,
                    self.perf_last_dirty_pct,
                    rustic_ui::active_simd_level(),
                );
            }
            _ => return Reply::error(UI_STATUS_INVALID),
        }
        self.render_and_blit();
        Reply::shell_state(self.pack_m92_shell_state())
    }

    fn handle_set_shell_config(&mut self, packed: u64) -> Reply {
        if !is_valid_shell_config_packed(packed) {
            return Reply::error(UI_STATUS_INVALID);
        }
        let mask = ((packed >> 48) & 0xFF) as u8;
        if mask != 0 {
            self.desktop.set_shell_config_packed(packed);
            self.shell_cfg_packed = self.desktop.shell_config().pack_u64();
            let wids: alloc::vec::Vec<_> = self
                .desktop
                .list_windows()
                .into_iter()
                .map(|w| w.id)
                .collect();
            for wid in wids {
                self.enqueue_lifecycle_event(
                    wid,
                    "shell_config_changed",
                    rustic_ui::InputOrigin::Synthetic,
                );
                self.push_window_resize_event(wid);
            }
            self.render_and_blit();
        } else {
            self.shell_cfg_packed = self.desktop.shell_config().pack_u64();
        }
        Reply::shell_config(self.shell_cfg_packed)
    }

    fn handle_focus_cycle(
        &mut self,
        window_id: WindowId,
        reverse: bool,
        out_offset: u64,
        out_cap: u64,
        vmo: Option<&mut [u8]>,
    ) -> Reply {
        let dst = match vmo_slice(vmo, out_offset, out_cap) {
            Ok(s) => s,
            Err(st) => return Reply::error(st),
        };
        match self.desktop.focus_cycle(window_id, reverse) {
            Ok(Some(entry)) => {
                self.sync_active_window_focus_events(rustic_ui::InputOrigin::Synthetic);
                let bytes = entry.announcement.as_bytes();
                if bytes.len() > dst.len() {
                    return Reply::error(UI_STATUS_BOUNDS);
                }
                dst[..bytes.len()].copy_from_slice(bytes);
                self.render_and_blit();
                reply_focus_cycle(true, entry.node_id, bytes.len() as u64, self.blits)
            }
            Ok(None) => {
                self.sync_active_window_focus_events(rustic_ui::InputOrigin::Synthetic);
                self.render_and_blit();
                reply_focus_cycle(false, 0, 0, self.blits)
            }
            Err(UiError::WindowNotFound) => Reply::error(UI_STATUS_NOT_FOUND),
            Err(_) => Reply::error(UI_STATUS_INVALID),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_monitors(
        &mut self,
        out_offset: u64,
        out_cap: u64,
        secondary_mode: u64,
        sec_width: u32,
        sec_height: u32,
        sec_scale: u16,
        vmo: Option<&mut [u8]>,
    ) -> Reply {
        match secondary_mode {
            0 => {}
            1 => {
                let _ = self.desktop.set_secondary_monitor(false, 0, 0, 100);
            }
            2 => {
                if self
                    .desktop
                    .set_secondary_monitor(true, sec_width, sec_height, sec_scale)
                    .is_err()
                {
                    return Reply::error(UI_STATUS_INVALID);
                }
            }
            _ => return Reply::error(UI_STATUS_INVALID),
        }
        let (encoded, count) = match encode_monitors(self.desktop.monitors()) {
            Ok(res) => res,
            Err(st) => return Reply::error(st),
        };
        match write_vmo(vmo, out_offset, out_cap, &encoded) {
            Ok(()) => Reply::list_ok(encoded.len() as u64, count as u64),
            Err(st) => Reply::error(st),
        }
    }

    /// Zero-copy shared-VMO pixel presentation directly into `window_id`'s client `Surface`.
    fn handle_present_surface_zc(&mut self, p: PresentZcArgs, vmo: Option<&mut [u8]>) -> Reply {
        let Some(win) = self.desktop.window(p.window_id) else {
            return Reply::error(UI_STATUS_NOT_FOUND);
        };
        if !p.is_admin && win.owner_pid != p.caller_pid {
            return Reply::error(UI_STATUS_UNAUTHORIZED);
        }
        let stride = if p.stride_pixels == 0 {
            p.width
        } else {
            p.stride_pixels
        };
        let client_rect = self.desktop.window_client_rect(win);
        if client_rect.is_empty()
            || p.width == 0
            || p.height == 0
            || p.width > MAX_DESKTOP_WIDTH
            || p.height > MAX_DESKTOP_HEIGHT
            || stride < p.width
            || stride > MAX_DESKTOP_WIDTH
        {
            return Reply::error(UI_STATUS_INVALID);
        }
        let raw_slice = match vmo_slice(vmo, p.in_offset, p.in_len) {
            Ok(s) => s,
            Err(st) => return Reply::error(st),
        };
        let Some(req_bytes) = (stride as usize)
            .checked_mul(p.height as usize)
            .and_then(|px| px.checked_mul(4))
        else {
            return Reply::error(UI_STATUS_BOUNDS);
        };
        if raw_slice.len() < req_bytes {
            return Reply::error(UI_STATUS_BOUNDS);
        }
        let eff_scale = super::hidpi::effective_surface_scale(
            p.width,
            p.height,
            p.scale,
            client_rect,
            self.desktop.display_scale(),
        );
        let px_n = match self.desktop.present_surface_zero_copy(
            p.window_id,
            &raw_slice[..req_bytes],
            p.width,
            p.height,
            stride,
            eff_scale,
        ) {
            Ok(n) => n,
            Err(UiError::WindowNotFound) => return Reply::error(UI_STATUS_NOT_FOUND),
            Err(UiError::OutOfBounds) => return Reply::error(UI_STATUS_BOUNDS),
            Err(_) => return Reply::error(UI_STATUS_INVALID),
        };
        self.zero_copy_presents = self.zero_copy_presents.saturating_add(1);
        self.render_and_blit();
        reply_present_zc(px_n as u64, self.blits, self.zero_copy_presents)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};
    use rustic_ui::{Color, Rect, Role, SemanticNode};

    use super::super::HeadlessSink;
    use super::*;
    use crate::wire::{
        A11Y_FLAG_FOCUS_RING, A11Y_FLAG_HIGH_CONTRAST, A11Y_FLAG_SCREEN_READER, Request,
        UI_STATUS_OK, encode_scene,
    };

    fn zc_args(wid: u32, pid: u64, is_admin: bool) -> PresentZcArgs {
        PresentZcArgs {
            window_id: wid,
            caller_pid: pid,
            is_admin,
            in_offset: 0,
            in_len: 64,
            width: 4,
            height: 4,
            stride_pixels: 4,
            scale: 2,
        }
    }

    #[test]
    fn ext_wire_opcodes_round_trip_and_dispatch_end_to_end() {
        for req in [
            ExtRequest::A11yStatus,
            ExtRequest::A11yConfig(2, 2, 150, 2),
            ExtRequest::A11yLog(65_536, 65_536, 16),
            ExtRequest::FocusCycle(1, true, 65_536, 4096),
            ExtRequest::Monitors(65_536, 4096, 2, 1280, 800, 150),
            ExtRequest::SetScale(150),
            ExtRequest::PresentSurfaceZc(zc_args(1, 7, true)),
        ] {
            let wrapped = Request::Ext(req);
            assert_eq!(Request::decode(&wrapped.encode()), Ok(wrapped));
        }

        let mut svc = CompositorService::new(800, 600, HeadlessSink);
        let mut vmo = vec![0u8; 131_072];
        let ext = |s: &mut CompositorService<HeadlessSink>, v: &mut [u8], r| {
            s.dispatch(Request::Ext(r), Some(v))
        };

        vmo[..4].copy_from_slice(b"A11y");
        let wid = svc
            .dispatch(
                Request::OpenWindow {
                    owner_pid: 7,
                    title_offset: 0,
                    title_len: 4,
                    bounds: Rect::new(10, 10, 320, 220),
                    flags: 0,
                },
                Some(&mut vmo),
            )
            .w1 as u32;

        let mut root = SemanticNode::new(0, Role::Window, "A11y", Rect::new(0, 0, 316, 192));
        root.children = vec![1, 2];
        let mut btn = SemanticNode::new(1, Role::Button, "Apply", Rect::new(10, 10, 80, 24));
        btn.text = String::from("Apply");
        let mut inp = SemanticNode::new(2, Role::TextInput, "Filter", Rect::new(10, 44, 140, 24));
        inp.value = String::from("notes");
        let scene = encode_scene(&[root, btn, inp], &[]).unwrap();
        vmo[..scene.len()].copy_from_slice(&scene);
        let set = svc.dispatch(
            Request::SetScene {
                window_id: wid,
                caller_pid: 7,
                is_admin: false,
                in_offset: 0,
                in_len: scene.len() as u64,
            },
            Some(&mut vmo),
        );
        assert_eq!(set.status, UI_STATUS_OK);

        let cfg = ext(&mut svc, &mut vmo, ExtRequest::A11yConfig(2, 2, 150, 2));
        let all_flags = A11Y_FLAG_HIGH_CONTRAST | A11Y_FLAG_SCREEN_READER | A11Y_FLAG_FOCUS_RING;
        assert_eq!((cfg.status, cfg.w1, cfg.w2), (UI_STATUS_OK, all_flags, 150));
        assert_eq!(ext(&mut svc, &mut vmo, ExtRequest::SetScale(125)).w1, 125);
        assert_eq!(ext(&mut svc, &mut vmo, ExtRequest::SetScale(150)).w1, 150);
        assert_eq!(
            ext(&mut svc, &mut vmo, ExtRequest::SetScale(133)).status,
            UI_STATUS_INVALID
        );

        let fc = ext(
            &mut svc,
            &mut vmo,
            ExtRequest::FocusCycle(wid, false, 65_536, 1024),
        );
        assert_eq!((fc.status, fc.w1, fc.w2), (UI_STATUS_OK, 1, 1));
        assert_eq!(
            core::str::from_utf8(&vmo[65_536..65_536 + fc.w3 as usize]).unwrap(),
            "button: Apply"
        );
        assert_eq!(
            ext(&mut svc, &mut vmo, ExtRequest::A11yLog(65_536, 4096, 8)).w2,
            1
        );
        assert_eq!(
            ext(
                &mut svc,
                &mut vmo,
                ExtRequest::Monitors(65_536, 4096, 2, 1280, 800, 150)
            )
            .w2,
            2
        );

        for i in 0..16 {
            vmo[i * 4..(i + 1) * 4].copy_from_slice(&0xFF22_4466u32.to_le_bytes());
        }
        assert_eq!(
            ext(
                &mut svc,
                &mut vmo,
                ExtRequest::PresentSurfaceZc(zc_args(wid, 99, false))
            )
            .status,
            UI_STATUS_UNAUTHORIZED
        );
        let zc = ext(
            &mut svc,
            &mut vmo,
            ExtRequest::PresentSurfaceZc(zc_args(wid, 7, false)),
        );
        assert_eq!((zc.status, zc.w1, zc.w3), (UI_STATUS_OK, 16, 1));
        let px = svc
            .desktop()
            .window(wid)
            .unwrap()
            .client_surface
            .as_ref()
            .unwrap()
            .get_pixel(6, 6);
        assert_eq!(px, Some(Color::rgb(0x22, 0x44, 0x66)));
        let st = ext(&mut svc, &mut vmo, ExtRequest::A11yStatus);
        assert_eq!((st.status, st.w3, st.w4, st.w5, st.w6), (0, 150, 1, 1, 2));
    }

    #[test]
    fn shell_ctrl_wipe_session_query_perf_and_config_scale_broadcasts() {
        let mut svc = CompositorService::new(800, 600, HeadlessSink);
        let mut vmo = vec![0u8; 65_536];
        vmo[..4].copy_from_slice(b"Term");
        let wid = svc
            .dispatch(
                Request::OpenWindow {
                    owner_pid: 9,
                    title_offset: 0,
                    title_len: 4,
                    bounds: Rect::new(20, 40, 400, 300),
                    flags: 0,
                },
                Some(&mut vmo),
            )
            .w1 as u32;

        // Populate clipboard + clipboard history + notification inbox + M92 overlay.
        vmo[..5].copy_from_slice(b"hello");
        assert_eq!(
            svc.dispatch(
                Request::ClipboardSet {
                    in_offset: 0,
                    in_len: 5,
                },
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );
        vmo[..7].copy_from_slice(b"Title\nB");
        assert_eq!(
            svc.dispatch(
                Request::Notify {
                    in_offset: 0,
                    in_len: 7,
                },
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );
        assert_eq!(
            svc.dispatch(
                Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_SET_OVERLAY, 1, 0)),
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );
        assert!(!svc.desktop().clipboard().is_empty());
        assert!(!svc.desktop().clipboard_history().is_empty());
        assert!(!svc.desktop().notification_inbox().is_empty());
        assert_eq!(
            svc.desktop().active_overlay(),
            ShellOverlayKind::ControlCenter
        );

        // SHELL_CTRL_WIPE_SESSION wire roundtrip & full session state wipe.
        let wipe_req = Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_WIPE_SESSION, 0, 0));
        assert_eq!(Request::decode(&wipe_req.encode()), Ok(wipe_req));
        assert_eq!(svc.dispatch(wipe_req, Some(&mut vmo)).status, UI_STATUS_OK);
        assert!(svc.desktop().clipboard().is_empty());
        assert!(svc.desktop().clipboard_history().is_empty());
        assert!(svc.desktop().notification_inbox().is_empty());
        assert!(svc.desktop().notifications().is_empty());
        assert_eq!(svc.desktop().active_overlay(), ShellOverlayKind::None);

        // SHELL_CTRL_QUERY_PERF wire roundtrip & valid fields (frames > 0, dirty_pct <= 100, simd <= 2).
        let perf_req = Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_QUERY_PERF, 0, 0));
        assert_eq!(Request::decode(&perf_req.encode()), Ok(perf_req));
        let perf = svc.dispatch(perf_req, Some(&mut vmo));
        assert_eq!(perf.status, UI_STATUS_OK);
        let frames = (perf.w2 & 0xFFFF_FFFF) as u32;
        let dirty_pct = ((perf.w2 >> 32) & 0xFF) as u8;
        let simd_lvl = ((perf.w2 >> 40) & 0xFF) as u8;
        assert!(frames >= 2);
        assert!(dirty_pct <= 100);
        assert_eq!(simd_lvl, rustic_ui::active_simd_level());

        // SetShellConfig broadcasts `"shell_config_changed"` and `"resize"` to open windows.
        let cfg_packed =
            crate::wire::pack_shell_config(1, 0, 0, 0, 0, 0, crate::wire::SHELL_CFG_MASK_ACCENT);
        assert_eq!(
            svc.dispatch(
                Request::Ext(ExtRequest::SetShellConfig(cfg_packed)),
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );
        let mut seen = alloc::vec::Vec::new();
        for _ in 0..4 {
            let ev = svc.dispatch(
                Request::PollEvent {
                    window_id: wid,
                    caller_pid: 9,
                    is_admin: false,
                    out_offset: 0,
                    out_cap: 1024,
                },
                Some(&mut vmo),
            );
            if ev.w1 == 0 {
                break;
            }
            let (act, _) = crate::wire::decode_action_payload(&vmo[..ev.w3 as usize]).unwrap();
            seen.push(act);
        }
        assert!(seen.iter().any(|a| a == "shell_config_changed"));
        assert!(seen.iter().any(|a| a == "resize"));

        // SetScale broadcasts `"resize"` to open windows.
        assert_eq!(
            svc.dispatch(Request::Ext(ExtRequest::SetScale(125)), Some(&mut vmo))
                .status,
            UI_STATUS_OK
        );
        let ev = svc.dispatch(
            Request::PollEvent {
                window_id: wid,
                caller_pid: 9,
                is_admin: false,
                out_offset: 0,
                out_cap: 1024,
            },
            Some(&mut vmo),
        );
        assert_eq!(ev.w1, 1);
        let (act, _) = crate::wire::decode_action_payload(&vmo[..ev.w3 as usize]).unwrap();
        assert_eq!(act, "resize");
    }

    #[test]
    fn event_queue_coalesces_drag_and_never_evicts_lifecycle_events() {
        use super::super::QueuedEvent;
        use super::super::lifecycle::push_bounded_event;
        use alloc::collections::VecDeque;
        use rustic_ui::{ActionEvent, InputOrigin};

        let mut q = VecDeque::new();
        // Push protected lifecycle event first.
        push_bounded_event(
            &mut q,
            QueuedEvent {
                event: ActionEvent {
                    window_id: 1,
                    node_id: 0,
                    action: String::from("window_focus"),
                    arg: String::new(),
                },
                origin: InputOrigin::Hardware,
                admin_synthetic: false,
            },
        );
        // Flood with 40 non-lifecycle events: `window_focus` must survive!
        for i in 0..40u32 {
            push_bounded_event(
                &mut q,
                QueuedEvent {
                    event: ActionEvent {
                        window_id: 1,
                        node_id: 2,
                        action: String::from("click"),
                        arg: alloc::format!("{i}"),
                    },
                    origin: InputOrigin::Hardware,
                    admin_synthetic: false,
                },
            );
        }
        assert_eq!(q.len(), super::super::MAX_EVENTS_PER_WINDOW);
        assert!(q.iter().any(|e| e.event.action == "window_focus"));

        // Consecutive `"drag"` events on the same node coalesce in-place.
        let before = q.len();
        push_bounded_event(
            &mut q,
            QueuedEvent {
                event: ActionEvent {
                    window_id: 1,
                    node_id: 5,
                    action: String::from("drag"),
                    arg: String::from("10,20"),
                },
                origin: InputOrigin::Hardware,
                admin_synthetic: false,
            },
        );
        push_bounded_event(
            &mut q,
            QueuedEvent {
                event: ActionEvent {
                    window_id: 1,
                    node_id: 5,
                    action: String::from("drag"),
                    arg: String::from("30,40"),
                },
                origin: InputOrigin::Hardware,
                admin_synthetic: false,
            },
        );
        assert_eq!(q.len(), before);
        assert_eq!(q.back().unwrap().event.action, "drag");
        assert_eq!(q.back().unwrap().event.arg, "30,40");
        assert!(q.iter().any(|e| e.event.action == "window_focus"));
    }
}
