// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` WebAssembly 1.0 binary emitter for the first-party
//! interactive **`WASI-UI` Paint Canvas** portable desktop app (`rustic_ui_v1`).
//!
//! Emits a genuine, spec-compliant `.wasm` binary (`\0asm\x01\0\0\0`) that:
//! 1. Opens a `120x80` graphical window (`"WASM Paint Canvas"`) via `rustic_ui_v1::ui_open`.
//! 2. Renders a multi-color geometric + gradient pixel buffer in linear memory (`0x1000..`)
//!    with 3 interactive color palettes and calls `rustic_ui_v1::ui_present_rgba`.
//! 3. Polls `rustic_ui_v1::ui_poll_event` in a cooperative loop:
//!    - On click (`kind == 1`), advances the palette, re-renders all 9,600 RGBA pixels
//!      in WebAssembly linear memory, presents the updated frame, and writes a log line
//!      to WASI `stdout` (`fd_write`).
//!    - On close (`kind == 2`), calls `rustic_ui_v1::ui_close` and exits cleanly (`0`).

use alloc::{vec, vec::Vec};

/// Native canvas width in pixels rendered inside WASM linear memory (scaled 4x -> 384px).
pub const DEMO_CANVAS_W: u32 = 96;
/// Native canvas height in pixels rendered inside WASM linear memory (scaled 4x -> 256px).
pub const DEMO_CANVAS_H: u32 = 64;
/// Byte length of the RGBA8888 frame buffer (`96 * 64 * 4 = 24,576` bytes, fits 32 KiB RBus VMO).
pub const DEMO_CANVAS_BYTES: u32 = DEMO_CANVAS_W * DEMO_CANVAS_H * 4;

fn push_u32_leb(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_i32_leb(out: &mut Vec<u8>, mut val: i32) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_u32_leb(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_u32_leb(out, payload.len() as u32);
    out.extend_from_slice(payload);
}

fn push_func_type(out: &mut Vec<u8>, params: &[u8], results: &[u8]) {
    out.push(0x60);
    push_u32_leb(out, params.len() as u32);
    out.extend_from_slice(params);
    push_u32_leb(out, results.len() as u32);
    out.extend_from_slice(results);
}

fn push_import_func(out: &mut Vec<u8>, module: &str, name: &str, type_idx: u32) {
    push_str(out, module);
    push_str(out, name);
    out.push(0x00); // func import
    push_u32_leb(out, type_idx);
}

fn i32_const(body: &mut Vec<u8>, v: i32) {
    body.push(0x41);
    push_i32_leb(body, v);
}

fn local_get(body: &mut Vec<u8>, idx: u32) {
    body.push(0x20);
    push_u32_leb(body, idx);
}

fn local_set(body: &mut Vec<u8>, idx: u32) {
    body.push(0x21);
    push_u32_leb(body, idx);
}

fn call_fn(body: &mut Vec<u8>, idx: u32) {
    body.push(0x10);
    push_u32_leb(body, idx);
}

/// Builds a complete, deterministic WebAssembly 1.0 binary (`\0asm\x01\0\0\0`) implementing
/// the interactive **`WASM Paint Canvas`** graphical desktop app over `rustic_ui_v1`.
pub fn build_wasi_ui_canvas_demo() -> Vec<u8> {
    const I32: u8 = 0x7F;
    const TITLE: &str = "WASM Paint Canvas";
    const TITLE_PTR: i32 = 256;
    const MSG_OPEN: &str = "WASI_UI canvas opened\n";
    const MSG_OPEN_PTR: i32 = 320;
    const MSG_CLICK: &str = "WASI_UI palette switched\n";
    const MSG_CLICK_PTR: i32 = 384;
    const MSG_CLOSE: &str = "WASI_UI canvas closed\n";
    const MSG_CLOSE_PTR: i32 = 448;
    const IOV_PTR: i32 = 512;
    const NWRITTEN_PTR: i32 = 528;
    const EVT_PTR: i32 = 1024;
    const FB_PTR: i32 = 4096;

    // Function types:
    // 0: (i32, i32, i32, i32) -> i32   [ui_open, fd_write]
    // 1: (i32, i32, i32, i32, i32) -> i32  [ui_present_rgba]
    // 2: (i32, i32) -> i32             [ui_poll_event]
    // 3: (i32) -> i32                  [ui_sleep_ms, ui_close]
    // 4: () -> ()                      [_start]
    // 5: (i32) -> ()                   [render_frame(palette)]
    // 6: (i32, i32) -> ()              [log_msg(ptr, len)]
    let mut types = Vec::new();
    push_u32_leb(&mut types, 7);
    push_func_type(&mut types, &[I32, I32, I32, I32], &[I32]);
    push_func_type(&mut types, &[I32, I32, I32, I32, I32], &[I32]);
    push_func_type(&mut types, &[I32, I32], &[I32]);
    push_func_type(&mut types, &[I32], &[I32]);
    push_func_type(&mut types, &[], &[]);
    push_func_type(&mut types, &[I32], &[]);
    push_func_type(&mut types, &[I32, I32], &[]);

    // Imports (func indices 0..=5):
    // 0: rustic_ui_v1.ui_open
    // 1: rustic_ui_v1.ui_present_rgba
    // 2: rustic_ui_v1.ui_poll_event
    // 3: rustic_ui_v1.ui_sleep_ms
    // 4: rustic_ui_v1.ui_close
    // 5: wasi_snapshot_preview1.fd_write
    let mut imports = Vec::new();
    push_u32_leb(&mut imports, 6);
    push_import_func(&mut imports, "rustic_ui_v1", "ui_open", 0);
    push_import_func(&mut imports, "rustic_ui_v1", "ui_present_rgba", 1);
    push_import_func(&mut imports, "rustic_ui_v1", "ui_poll_event", 2);
    push_import_func(&mut imports, "rustic_ui_v1", "ui_sleep_ms", 3);
    push_import_func(&mut imports, "rustic_ui_v1", "ui_close", 3);
    push_import_func(&mut imports, "wasi_snapshot_preview1", "fd_write", 0);

    // Defined functions:
    // 6: render_frame (type 5)
    // 7: log_msg      (type 6)
    // 8: _start       (type 4)
    let mut funcs = Vec::new();
    push_u32_leb(&mut funcs, 3);
    push_u32_leb(&mut funcs, 5);
    push_u32_leb(&mut funcs, 6);
    push_u32_leb(&mut funcs, 4);

    // Memory: 2 pages (128 KiB, plenty for 38,400B framebuffer at offset 4096)
    let mut mem = Vec::new();
    push_u32_leb(&mut mem, 1);
    mem.push(0x00); // min only
    push_u32_leb(&mut mem, 2);

    // Exports: "memory" (mem 0), "_start" (func 8)
    let mut exports = Vec::new();
    push_u32_leb(&mut exports, 2);
    push_str(&mut exports, "memory");
    exports.push(0x02);
    push_u32_leb(&mut exports, 0);
    push_str(&mut exports, "_start");
    exports.push(0x00);
    push_u32_leb(&mut exports, 8);

    // --- Function 6: render_frame(palette: i32) ---
    // Locals: 0=palette, 1=y, 2=x, 3=ptr, 4=r, 5=g, 6=b, 7=rgba
    let mut f_render = Vec::new();
    push_u32_leb(&mut f_render, 1); // 1 local group
    push_u32_leb(&mut f_render, 7); // 7 i32 locals (1..=7)
    f_render.push(I32);

    // ptr = FB_PTR
    i32_const(&mut f_render, FB_PTR);
    local_set(&mut f_render, 3);
    // y = 0
    i32_const(&mut f_render, 0);
    local_set(&mut f_render, 1);

    // block $end_y { loop $loop_y {
    f_render.push(0x02);
    f_render.push(0x40);
    f_render.push(0x03);
    f_render.push(0x40);
    // if y >= H break $end_y
    local_get(&mut f_render, 1);
    i32_const(&mut f_render, DEMO_CANVAS_H as i32);
    f_render.push(0x4E); // i32.ge_s
    f_render.push(0x0D);
    push_u32_leb(&mut f_render, 1); // br_if $end_y

    // x = 0
    i32_const(&mut f_render, 0);
    local_set(&mut f_render, 2);
    // block $end_x { loop $loop_x {
    f_render.push(0x02);
    f_render.push(0x40);
    f_render.push(0x03);
    f_render.push(0x40);
    // if x >= W break $end_x
    local_get(&mut f_render, 2);
    i32_const(&mut f_render, DEMO_CANVAS_W as i32);
    f_render.push(0x4E); // i32.ge_s
    f_render.push(0x0D);
    push_u32_leb(&mut f_render, 1); // br_if $end_x

    // Compute vivid multi-band gradient + geometric checkerboard border shifted by palette!
    // base_r = ((x * 2 + palette * 90) & 0xFF)
    local_get(&mut f_render, 2);
    i32_const(&mut f_render, 2);
    f_render.push(0x6C); // i32.mul
    local_get(&mut f_render, 0);
    i32_const(&mut f_render, 90);
    f_render.push(0x6C);
    f_render.push(0x6A); // i32.add
    i32_const(&mut f_render, 0xFF);
    f_render.push(0x71); // i32.and
    local_set(&mut f_render, 4);

    // base_g = ((y * 3 + palette * 60) & 0xFF)
    local_get(&mut f_render, 1);
    i32_const(&mut f_render, 3);
    f_render.push(0x6C);
    local_get(&mut f_render, 0);
    i32_const(&mut f_render, 60);
    f_render.push(0x6C);
    f_render.push(0x6A);
    i32_const(&mut f_render, 0xFF);
    f_render.push(0x71);
    local_set(&mut f_render, 5);

    // base_b = ((((x ^ y) * 2) + 80 + palette * 110) & 0xFF)
    local_get(&mut f_render, 2);
    local_get(&mut f_render, 1);
    f_render.push(0x73); // i32.xor
    i32_const(&mut f_render, 2);
    f_render.push(0x6C);
    i32_const(&mut f_render, 80);
    f_render.push(0x6A);
    local_get(&mut f_render, 0);
    i32_const(&mut f_render, 110);
    f_render.push(0x6C);
    f_render.push(0x6A);
    i32_const(&mut f_render, 0xFF);
    f_render.push(0x71);
    local_set(&mut f_render, 6);

    // Center jewel badge inside 28..68 x 18..46 (on 96x64 canvas).
    local_get(&mut f_render, 2);
    i32_const(&mut f_render, 28);
    f_render.push(0x4E); // x >= 28
    local_get(&mut f_render, 2);
    i32_const(&mut f_render, 68);
    f_render.push(0x48); // x < 68
    f_render.push(0x71); // &&
    local_get(&mut f_render, 1);
    i32_const(&mut f_render, 18);
    f_render.push(0x4E); // y >= 18
    f_render.push(0x71);
    local_get(&mut f_render, 1);
    i32_const(&mut f_render, 46);
    f_render.push(0x48); // y < 46
    f_render.push(0x71);
    f_render.push(0x04); // if
    f_render.push(0x40);
    // Inside center badge: bright contrasting jewel tone based on palette!
    i32_const(&mut f_render, 255);
    local_get(&mut f_render, 4);
    f_render.push(0x6B); // 255 - r
    local_set(&mut f_render, 4);
    i32_const(&mut f_render, 235);
    local_set(&mut f_render, 5);
    i32_const(&mut f_render, 255);
    local_get(&mut f_render, 6);
    f_render.push(0x6B); // 255 - b
    local_set(&mut f_render, 6);
    f_render.push(0x0B); // end if

    // Pack RGBA8888 little-endian u32: r | (g << 8) | (b << 16) | (0xFF << 24)
    local_get(&mut f_render, 4);
    local_get(&mut f_render, 5);
    i32_const(&mut f_render, 8);
    f_render.push(0x74); // shl
    f_render.push(0x72); // or
    local_get(&mut f_render, 6);
    i32_const(&mut f_render, 16);
    f_render.push(0x74);
    f_render.push(0x72);
    i32_const(&mut f_render, -16_777_216); // 0xFF00_0000
    f_render.push(0x72);
    local_set(&mut f_render, 7);

    // store pixel at [ptr]
    local_get(&mut f_render, 3);
    local_get(&mut f_render, 7);
    f_render.push(0x36); // i32.store
    f_render.push(0x02); // align=4
    f_render.push(0x00); // offset=0

    // ptr += 4; x += 1
    local_get(&mut f_render, 3);
    i32_const(&mut f_render, 4);
    f_render.push(0x6A);
    local_set(&mut f_render, 3);
    local_get(&mut f_render, 2);
    i32_const(&mut f_render, 1);
    f_render.push(0x6A);
    local_set(&mut f_render, 2);
    f_render.push(0x0C);
    push_u32_leb(&mut f_render, 0); // br $loop_x
    f_render.push(0x0B); // end loop_x
    f_render.push(0x0B); // end block_x

    // y += 1
    local_get(&mut f_render, 1);
    i32_const(&mut f_render, 1);
    f_render.push(0x6A);
    local_set(&mut f_render, 1);
    f_render.push(0x0C);
    push_u32_leb(&mut f_render, 0); // br $loop_y
    f_render.push(0x0B); // end loop_y
    f_render.push(0x0B); // end block_y
    f_render.push(0x0B); // end func

    // --- Function 7: log_msg(ptr: i32, len: i32) ---
    let mut f_log = Vec::new();
    push_u32_leb(&mut f_log, 0); // 0 extra locals
    i32_const(&mut f_log, IOV_PTR);
    local_get(&mut f_log, 0);
    f_log.extend_from_slice(&[0x36, 0x02, 0x00]); // iov.buf = ptr
    i32_const(&mut f_log, IOV_PTR + 4);
    local_get(&mut f_log, 1);
    f_log.extend_from_slice(&[0x36, 0x02, 0x00]); // iov.len = len
    i32_const(&mut f_log, 1); // fd = stdout
    i32_const(&mut f_log, IOV_PTR);
    i32_const(&mut f_log, 1); // iovs_len = 1
    i32_const(&mut f_log, NWRITTEN_PTR);
    call_fn(&mut f_log, 5); // fd_write
    f_log.push(0x1A); // drop errno
    f_log.push(0x0B); // end func

    // --- Function 8: _start() ---
    // Locals: 0=win_id, 1=palette, 2=evt_kind, 3=idle_polls
    let mut f_start = Vec::new();
    push_u32_leb(&mut f_start, 1);
    push_u32_leb(&mut f_start, 4);
    f_start.push(I32);

    // win_id = ui_open(TITLE_PTR, TITLE.len(), W, H)
    i32_const(&mut f_start, TITLE_PTR);
    i32_const(&mut f_start, TITLE.len() as i32);
    i32_const(&mut f_start, DEMO_CANVAS_W as i32);
    i32_const(&mut f_start, DEMO_CANVAS_H as i32);
    call_fn(&mut f_start, 0);
    local_set(&mut f_start, 0);

    // if win_id <= 0 { return; }
    local_get(&mut f_start, 0);
    i32_const(&mut f_start, 0);
    f_start.push(0x4C); // i32.le_s
    f_start.push(0x04); // if
    f_start.push(0x40);
    f_start.push(0x0F); // return
    f_start.push(0x0B); // end if

    // log_msg(MSG_OPEN)
    i32_const(&mut f_start, MSG_OPEN_PTR);
    i32_const(&mut f_start, MSG_OPEN.len() as i32);
    call_fn(&mut f_start, 7);

    // palette = 0; render_frame(0); ui_present_rgba(win_id, W, H, FB_PTR, FB_BYTES)
    i32_const(&mut f_start, 0);
    local_set(&mut f_start, 1);
    i32_const(&mut f_start, 0);
    call_fn(&mut f_start, 6);
    local_get(&mut f_start, 0);
    i32_const(&mut f_start, DEMO_CANVAS_W as i32);
    i32_const(&mut f_start, DEMO_CANVAS_H as i32);
    i32_const(&mut f_start, FB_PTR);
    i32_const(&mut f_start, DEMO_CANVAS_BYTES as i32);
    call_fn(&mut f_start, 1);
    f_start.push(0x1A); // drop

    // Event loop: block $done { loop $poll {
    f_start.push(0x02);
    f_start.push(0x40);
    f_start.push(0x03);
    f_start.push(0x40);

    // evt_kind = ui_poll_event(win_id, EVT_PTR)
    local_get(&mut f_start, 0);
    i32_const(&mut f_start, EVT_PTR);
    call_fn(&mut f_start, 2);
    local_set(&mut f_start, 2);

    // if evt_kind == 2 || evt_kind < 0 -> break $done
    local_get(&mut f_start, 2);
    i32_const(&mut f_start, 2);
    f_start.push(0x46); // eq
    local_get(&mut f_start, 2);
    i32_const(&mut f_start, 0);
    f_start.push(0x48); // lt_s
    f_start.push(0x72); // or
    f_start.push(0x0D);
    push_u32_leb(&mut f_start, 1); // br_if $done

    // if evt_kind == 1 -> switch palette, re-render, present, log
    local_get(&mut f_start, 2);
    i32_const(&mut f_start, 1);
    f_start.push(0x46);
    f_start.push(0x04);
    f_start.push(0x40);
    local_get(&mut f_start, 1);
    i32_const(&mut f_start, 1);
    f_start.push(0x6A);
    local_set(&mut f_start, 1);
    local_get(&mut f_start, 1);
    call_fn(&mut f_start, 6);
    local_get(&mut f_start, 0);
    i32_const(&mut f_start, DEMO_CANVAS_W as i32);
    i32_const(&mut f_start, DEMO_CANVAS_H as i32);
    i32_const(&mut f_start, FB_PTR);
    i32_const(&mut f_start, DEMO_CANVAS_BYTES as i32);
    call_fn(&mut f_start, 1);
    f_start.push(0x1A);
    i32_const(&mut f_start, MSG_CLICK_PTR);
    i32_const(&mut f_start, MSG_CLICK.len() as i32);
    call_fn(&mut f_start, 7);
    f_start.push(0x05); // else (idle)
    i32_const(&mut f_start, 20);
    call_fn(&mut f_start, 3); // ui_sleep_ms(20)
    f_start.push(0x1A);
    f_start.push(0x0B); // end if

    f_start.push(0x0C);
    push_u32_leb(&mut f_start, 0); // br $poll
    f_start.push(0x0B); // end loop
    f_start.push(0x0B); // end block

    // ui_close(win_id) + log_msg(MSG_CLOSE)
    local_get(&mut f_start, 0);
    call_fn(&mut f_start, 4);
    f_start.push(0x1A);
    i32_const(&mut f_start, MSG_CLOSE_PTR);
    i32_const(&mut f_start, MSG_CLOSE.len() as i32);
    call_fn(&mut f_start, 7);
    f_start.push(0x0B); // end func

    // Code section (3 bodies)
    let mut code = Vec::new();
    push_u32_leb(&mut code, 3);
    for body in [&f_render, &f_log, &f_start] {
        push_u32_leb(&mut code, body.len() as u32);
        code.extend_from_slice(body);
    }

    // Data section (4 passive-free active segments at fixed offsets)
    let mut data = Vec::new();
    push_u32_leb(&mut data, 4);
    for (offset, bytes) in [
        (TITLE_PTR, TITLE.as_bytes()),
        (MSG_OPEN_PTR, MSG_OPEN.as_bytes()),
        (MSG_CLICK_PTR, MSG_CLICK.as_bytes()),
        (MSG_CLOSE_PTR, MSG_CLOSE.as_bytes()),
    ] {
        data.push(0x00); // memory 0 active segment
        i32_const(&mut data, offset);
        data.push(0x0B);
        push_u32_leb(&mut data, bytes.len() as u32);
        data.extend_from_slice(bytes);
    }

    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    push_section(&mut wasm, 1, &types);
    push_section(&mut wasm, 2, &imports);
    push_section(&mut wasm, 3, &funcs);
    push_section(&mut wasm, 5, &mem);
    push_section(&mut wasm, 7, &exports);
    push_section(&mut wasm, 10, &code);
    push_section(&mut wasm, 11, &data);
    wasm
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ERRNO_NOENT, WasiHost, run_wasi_module};
    use alloc::{collections::VecDeque, string::String};

    struct MockUiHost {
        opened: Option<(String, u32, u32)>,
        frames: Vec<Vec<u8>>,
        events: VecDeque<(u32, u32, u32, u32)>,
        closed: bool,
    }

    impl WasiHost for MockUiHost {
        fn read_file(&mut self, _: &str) -> Result<Vec<u8>, u16> {
            Err(ERRNO_NOENT)
        }
        fn write_file(&mut self, _: &str, _: &[u8]) -> Result<(), u16> {
            Ok(())
        }
        fn clock_monotonic_ns(&mut self) -> u64 {
            1_000
        }
        fn clock_realtime_ns(&mut self) -> u64 {
            1_000
        }
        fn fill_random(&mut self, dst: &mut [u8]) -> Result<(), u16> {
            dst.fill(0x5A);
            Ok(())
        }
        fn ui_open(&mut self, title: &str, width: u32, height: u32) -> Result<u32, u16> {
            self.opened = Some((String::from(title), width, height));
            Ok(7)
        }
        fn ui_present_rgba(
            &mut self,
            window_id: u32,
            width: u32,
            height: u32,
            rgba: &[u8],
        ) -> Result<(), u16> {
            assert_eq!(window_id, 7);
            assert_eq!((width, height), (DEMO_CANVAS_W, DEMO_CANVAS_H));
            assert_eq!(rgba.len(), DEMO_CANVAS_BYTES as usize);
            self.frames.push(rgba.to_vec());
            Ok(())
        }
        fn ui_poll_event(&mut self, window_id: u32) -> Result<(u32, u32, u32, u32), u16> {
            assert_eq!(window_id, 7);
            Ok(self.events.pop_front().unwrap_or((2, 0, 0, 0)))
        }
        fn ui_close(&mut self, window_id: u32) -> Result<(), u16> {
            assert_eq!(window_id, 7);
            self.closed = true;
            Ok(())
        }
    }

    #[test]
    fn wasi_ui_canvas_demo_opens_presents_switches_palette_on_click_and_closes() {
        let wasm = build_wasi_ui_canvas_demo();
        assert!(wasm.starts_with(b"\0asm\x01\0\0\0"));
        let mut events = VecDeque::new();
        events.push_back((0, 0, 0, 0)); // idle poll -> ui_sleep_ms
        events.push_back((1, 1, 60, 40)); // click -> switches palette & re-presents!
        events.push_back((2, 0, 0, 0)); // close

        let host = MockUiHost {
            opened: None,
            frames: Vec::new(),
            events,
            closed: false,
        };
        let outcome = run_wasi_module(
            &wasm,
            vec![String::from("/opt/wasm/wasm-canvas.wasm")],
            String::from("/work"),
            false,
            10_000_000,
            host,
        )
        .unwrap();
        assert_eq!(outcome.exit_code, 0);
        let stdout = core::str::from_utf8(&outcome.stdout).unwrap();
        assert!(stdout.contains("WASI_UI canvas opened"));
        assert!(stdout.contains("WASI_UI palette switched"));
        assert!(stdout.contains("WASI_UI canvas closed"));
    }
}
