// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` WebAssembly 1.0 binary emitter for the
//! interactive **`WASM Synth Studio`** graphical + VirtIO-Snd audio desktop app
//! (`rustic_ui_v1` + `rustic_audio_v1` + extended `wasi_snapshot_preview1`).
//!
//! Emits a genuine, spec-compliant `.wasm` binary (`\0asm\x01\0\0\0`) that:
//! 1. Opens a `96x64` (4x-scaled `384x256`) window `"WASM Synth Studio"` via `rustic_ui_v1::ui_open`.
//! 2. Registers 4 interactive semantic synth pad buttons (`PadC4`, `PadE4`, `PadG4`, `PadC5`)
//!    via `rustic_ui_v1::ui_set_button`.
//! 3. Renders a studio header, 4 vivid colored synth pads (with active white border flash),
//!    and a frequency-reactive bottom waveform bar in WASM linear memory (`0x1000..`),
//!    presenting it via `rustic_ui_v1::ui_present_rgba` and playing a startup chime via
//!    `rustic_audio_v1::audio_tone(440, 80)`.
//! 4. On clicking Pad 1..4 (`kind == 1`, `code == 1..=4`):
//!    - Switches active pad, re-renders all 6,144 RGBA pixels in WASM linear memory, presents
//!      the updated frame, plays the pad's note (262 / 330 / 392 / 523 Hz, 140 ms) via
//!      `rustic_audio_v1::audio_tone`, writes a WASI stdout log, and persists `"wasm-synth-ok\n"`
//!      to `wasm-synth.log` inside the sandbox's preopened home directory via WASI
//!      `path_open` + `fd_write` + `fd_close`.
//! 5. On close (`kind == 2`), calls `rustic_ui_v1::ui_close` and exits cleanly (`0`).

use alloc::{vec, vec::Vec};

use crate::ui_demo::{DEMO_CANVAS_BYTES, DEMO_CANVAS_H, DEMO_CANVAS_W};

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

fn push_i64_leb(out: &mut Vec<u8>, mut val: i64) {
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
    out.push(0x00);
    push_u32_leb(out, type_idx);
}

fn i32_const(body: &mut Vec<u8>, v: i32) {
    body.push(0x41);
    push_i32_leb(body, v);
}

fn i64_const(body: &mut Vec<u8>, v: i64) {
    body.push(0x42);
    push_i64_leb(body, v);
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
/// the interactive **`WASM Synth Studio`** graphical + audio desktop application.
pub fn build_wasi_synth_studio_demo() -> Vec<u8> {
    const I32: u8 = 0x7F;
    const I64: u8 = 0x7E;
    const TITLE: &str = "WASM Synth Studio";
    const TITLE_PTR: i32 = 256;
    const PAD1: &str = "PadC4";
    const PAD1_PTR: i32 = 304;
    const PAD2: &str = "PadE4";
    const PAD2_PTR: i32 = 320;
    const PAD3: &str = "PadG4";
    const PAD3_PTR: i32 = 336;
    const PAD4: &str = "PadC5";
    const PAD4_PTR: i32 = 352;
    const MSG_OPEN: &str = "WASM_SYNTH studio opened\n";
    const MSG_OPEN_PTR: i32 = 384;
    const MSG_NOTE: &str = "WASM_SYNTH pad tone played\n";
    const MSG_NOTE_PTR: i32 = 432;
    const MSG_CLOSE: &str = "WASM_SYNTH studio closed\n";
    const MSG_CLOSE_PTR: i32 = 480;
    const LOG_FILE: &str = "wasm-synth.log";
    const LOG_FILE_PTR: i32 = 528;
    const LOG_DATA: &str = "wasm-synth-ok\n";
    const LOG_DATA_PTR: i32 = 560;
    const IOV_PTR: i32 = 640;
    const NWRITTEN_PTR: i32 = 656;
    const FD_OUT_PTR: i32 = 672;
    const EVT_PTR: i32 = 1024;
    const FB_PTR: i32 = 4096;

    // Function types:
    // 0: (i32, i32, i32, i32) -> i32                      [ui_open, fd_write]
    // 1: (i32, i32, i32, i32, i32) -> i32                 [ui_present_rgba]
    // 2: (i32, i32) -> i32                                [ui_poll_event, audio_tone]
    // 3: (i32) -> i32                                     [ui_sleep_ms, ui_close, fd_close]
    // 4: (i32, i32, i32, i32, i32, i32, i32, i32) -> i32  [ui_set_button]
    // 5: (i32, i32, i32, i32, i32, i64, i64, i32, i32) -> i32 [path_open]
    // 6: () -> ()                                         [_start, save_log]
    // 7: (i32) -> ()                                      [render_synth(active_pad)]
    // 8: (i32, i32) -> ()                                 [log_stdout(ptr, len)]
    let mut types = Vec::new();
    push_u32_leb(&mut types, 9);
    push_func_type(&mut types, &[I32, I32, I32, I32], &[I32]);
    push_func_type(&mut types, &[I32, I32, I32, I32, I32], &[I32]);
    push_func_type(&mut types, &[I32, I32], &[I32]);
    push_func_type(&mut types, &[I32], &[I32]);
    push_func_type(
        &mut types,
        &[I32, I32, I32, I32, I32, I32, I32, I32],
        &[I32],
    );
    push_func_type(
        &mut types,
        &[I32, I32, I32, I32, I32, I64, I64, I32, I32],
        &[I32],
    );
    push_func_type(&mut types, &[], &[]);
    push_func_type(&mut types, &[I32], &[]);
    push_func_type(&mut types, &[I32, I32], &[]);

    // Imports (func indices 0..=9):
    // 0: rustic_ui_v1.ui_open
    // 1: rustic_ui_v1.ui_present_rgba
    // 2: rustic_ui_v1.ui_poll_event
    // 3: rustic_ui_v1.ui_sleep_ms
    // 4: rustic_ui_v1.ui_close
    // 5: rustic_ui_v1.ui_set_button
    // 6: rustic_audio_v1.audio_tone
    // 7: wasi_snapshot_preview1.fd_write
    // 8: wasi_snapshot_preview1.path_open
    // 9: wasi_snapshot_preview1.fd_close
    let mut imports = Vec::new();
    push_u32_leb(&mut imports, 10);
    push_import_func(&mut imports, "rustic_ui_v1", "ui_open", 0);
    push_import_func(&mut imports, "rustic_ui_v1", "ui_present_rgba", 1);
    push_import_func(&mut imports, "rustic_ui_v1", "ui_poll_event", 2);
    push_import_func(&mut imports, "rustic_ui_v1", "ui_sleep_ms", 3);
    push_import_func(&mut imports, "rustic_ui_v1", "ui_close", 3);
    push_import_func(&mut imports, "rustic_ui_v1", "ui_set_button", 4);
    push_import_func(&mut imports, "rustic_audio_v1", "audio_tone", 2);
    push_import_func(&mut imports, "wasi_snapshot_preview1", "fd_write", 0);
    push_import_func(&mut imports, "wasi_snapshot_preview1", "path_open", 5);
    push_import_func(&mut imports, "wasi_snapshot_preview1", "fd_close", 3);

    // Defined functions:
    // 10: render_synth (type 7)
    // 11: log_stdout   (type 8)
    // 12: save_log     (type 6)
    // 13: _start       (type 6)
    let mut funcs = Vec::new();
    push_u32_leb(&mut funcs, 4);
    push_u32_leb(&mut funcs, 7);
    push_u32_leb(&mut funcs, 8);
    push_u32_leb(&mut funcs, 6);
    push_u32_leb(&mut funcs, 6);

    // Memory: 2 pages (128 KiB)
    let mut mem = Vec::new();
    push_u32_leb(&mut mem, 1);
    mem.push(0x00);
    push_u32_leb(&mut mem, 2);

    // Exports: "memory", "_start"
    let mut exports = Vec::new();
    push_u32_leb(&mut exports, 2);
    push_str(&mut exports, "memory");
    exports.push(0x02);
    push_u32_leb(&mut exports, 0);
    push_str(&mut exports, "_start");
    exports.push(0x00);
    push_u32_leb(&mut exports, 13);

    // --- Function 10: render_synth(active_pad: i32) ---
    // Locals: 0=active_pad, 1=y, 2=x, 3=ptr, 4=rgba, 5=pad_idx, 6=bar_w
    let mut f_render = Vec::new();
    push_u32_leb(&mut f_render, 1);
    push_u32_leb(&mut f_render, 6);
    f_render.push(I32);

    i32_const(&mut f_render, FB_PTR);
    local_set(&mut f_render, 3);
    // bar_w = 18 + active_pad * 18
    i32_const(&mut f_render, 18);
    local_get(&mut f_render, 0);
    i32_const(&mut f_render, 18);
    f_render.push(0x6C); // mul
    f_render.push(0x6A); // add
    local_set(&mut f_render, 6);

    i32_const(&mut f_render, 0);
    local_set(&mut f_render, 1);
    // block $end_y { loop $loop_y {
    f_render.push(0x02);
    f_render.push(0x40);
    f_render.push(0x03);
    f_render.push(0x40);
    local_get(&mut f_render, 1);
    i32_const(&mut f_render, DEMO_CANVAS_H as i32);
    f_render.push(0x4E);
    f_render.push(0x0D);
    push_u32_leb(&mut f_render, 1);

    i32_const(&mut f_render, 0);
    local_set(&mut f_render, 2);
    // block $end_x { loop $loop_x {
    f_render.push(0x02);
    f_render.push(0x40);
    f_render.push(0x03);
    f_render.push(0x40);
    local_get(&mut f_render, 2);
    i32_const(&mut f_render, DEMO_CANVAS_W as i32);
    f_render.push(0x4E);
    f_render.push(0x0D);
    push_u32_leb(&mut f_render, 1);

    // Default dark studio chassis color: RGBA(14, 22, 34, 255) = 0xFF22160E
    i32_const(&mut f_render, 0xFF22_160Eu32 as i32);
    local_set(&mut f_render, 4);

    // Top studio header strip (y < 12): RGBA(30, 48, 74, 255) = 0xFF4A301E
    local_get(&mut f_render, 1);
    i32_const(&mut f_render, 12);
    f_render.push(0x48); // y < 12
    f_render.push(0x04);
    f_render.push(0x40);
    i32_const(&mut f_render, 0xFF4A_301Eu32 as i32);
    local_set(&mut f_render, 4);
    f_render.push(0x0B);

    // 4 interactive Synth Pads in y = 16..50, 4 columns of width 24 (x / 24 + 1 -> pad 1..4)
    local_get(&mut f_render, 1);
    i32_const(&mut f_render, 16);
    f_render.push(0x4E); // y >= 16
    local_get(&mut f_render, 1);
    i32_const(&mut f_render, 50);
    f_render.push(0x48); // y < 50
    f_render.push(0x71);
    // Leave 2px gutter around each 24px pad column: (x % 24) >= 2 && (x % 24) < 22
    local_get(&mut f_render, 2);
    i32_const(&mut f_render, 24);
    f_render.push(0x6F); // i32.rem_s
    i32_const(&mut f_render, 2);
    f_render.push(0x4E);
    f_render.push(0x71);
    local_get(&mut f_render, 2);
    i32_const(&mut f_render, 24);
    f_render.push(0x6F);
    i32_const(&mut f_render, 22);
    f_render.push(0x48);
    f_render.push(0x71);
    f_render.push(0x04); // if inside pad rect
    f_render.push(0x40);

    // pad_idx = (x / 24) + 1
    local_get(&mut f_render, 2);
    i32_const(&mut f_render, 24);
    f_render.push(0x6D); // i32.div_s
    i32_const(&mut f_render, 1);
    f_render.push(0x6A);
    local_set(&mut f_render, 5);

    // Pad base colors (RGBA little-endian: 0xAA_BB_GG_RR)
    // Pad 1 (C4): Cyan   #06B6D4 -> 0xFFD4B606
    // Pad 2 (E4): Green  #10B981 -> 0xFF81B910
    // Pad 3 (G4): Amber  #F59E0B -> 0xFF0B9EF5
    // Pad 4 (C5): Pink   #EC4899 -> 0xFF9948EC
    for (pidx, color) in [
        (1i32, 0xFFD4_B606u32 as i32),
        (2i32, 0xFF81_B910u32 as i32),
        (3i32, 0xFF0B_9EF5u32 as i32),
        (4i32, 0xFF99_48ECu32 as i32),
    ] {
        local_get(&mut f_render, 5);
        i32_const(&mut f_render, pidx);
        f_render.push(0x46);
        f_render.push(0x04);
        f_render.push(0x40);
        i32_const(&mut f_render, color);
        local_set(&mut f_render, 4);
        f_render.push(0x0B);
    }

    // Active pad bright highlight flash on border + top inner glow!
    local_get(&mut f_render, 5);
    local_get(&mut f_render, 0);
    f_render.push(0x46); // pad_idx == active_pad
    f_render.push(0x04);
    f_render.push(0x40);
    // White highlight border when y < 19 || y >= 47 || (x%24) < 5 || (x%24) >= 19
    local_get(&mut f_render, 1);
    i32_const(&mut f_render, 19);
    f_render.push(0x48);
    local_get(&mut f_render, 1);
    i32_const(&mut f_render, 47);
    f_render.push(0x4E);
    f_render.push(0x72);
    local_get(&mut f_render, 2);
    i32_const(&mut f_render, 24);
    f_render.push(0x6F);
    i32_const(&mut f_render, 5);
    f_render.push(0x48);
    f_render.push(0x72);
    local_get(&mut f_render, 2);
    i32_const(&mut f_render, 24);
    f_render.push(0x6F);
    i32_const(&mut f_render, 19);
    f_render.push(0x4E);
    f_render.push(0x72);
    f_render.push(0x04);
    f_render.push(0x40);
    i32_const(&mut f_render, 0xFFFF_FFFFu32 as i32);
    local_set(&mut f_render, 4);
    f_render.push(0x0B);
    f_render.push(0x0B); // end if active_pad
    f_render.push(0x0B); // end if pad rect

    // Bottom frequency meter bar (y in 54..61, x in 4..bar_w): bright emerald #4ADE80 -> 0xFF80DE4A
    local_get(&mut f_render, 1);
    i32_const(&mut f_render, 54);
    f_render.push(0x4E);
    local_get(&mut f_render, 1);
    i32_const(&mut f_render, 61);
    f_render.push(0x48);
    f_render.push(0x71);
    local_get(&mut f_render, 2);
    i32_const(&mut f_render, 4);
    f_render.push(0x4E);
    f_render.push(0x71);
    local_get(&mut f_render, 2);
    local_get(&mut f_render, 6);
    f_render.push(0x48);
    f_render.push(0x71);
    f_render.push(0x04);
    f_render.push(0x40);
    i32_const(&mut f_render, 0xFF80_DE4Au32 as i32);
    local_set(&mut f_render, 4);
    f_render.push(0x0B);

    // store pixel
    local_get(&mut f_render, 3);
    local_get(&mut f_render, 4);
    f_render.extend_from_slice(&[0x36, 0x02, 0x00]);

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
    push_u32_leb(&mut f_render, 0);
    f_render.push(0x0B);
    f_render.push(0x0B);

    local_get(&mut f_render, 1);
    i32_const(&mut f_render, 1);
    f_render.push(0x6A);
    local_set(&mut f_render, 1);
    f_render.push(0x0C);
    push_u32_leb(&mut f_render, 0);
    f_render.push(0x0B);
    f_render.push(0x0B);
    f_render.push(0x0B);

    // --- Function 11: log_stdout(ptr: i32, len: i32) ---
    let mut f_log = Vec::new();
    push_u32_leb(&mut f_log, 0);
    i32_const(&mut f_log, IOV_PTR);
    local_get(&mut f_log, 0);
    f_log.extend_from_slice(&[0x36, 0x02, 0x00]);
    i32_const(&mut f_log, IOV_PTR + 4);
    local_get(&mut f_log, 1);
    f_log.extend_from_slice(&[0x36, 0x02, 0x00]);
    i32_const(&mut f_log, 1);
    i32_const(&mut f_log, IOV_PTR);
    i32_const(&mut f_log, 1);
    i32_const(&mut f_log, NWRITTEN_PTR);
    call_fn(&mut f_log, 7); // fd_write
    f_log.push(0x1A);
    f_log.push(0x0B);

    // --- Function 12: save_log() ---
    // Opens `wasm-synth.log` inside PREOPEN_FD (3) with OFLAGS_CREAT|OFLAGS_TRUNC (9), writes LOG_DATA, closes fd.
    let mut f_save = Vec::new();
    push_u32_leb(&mut f_save, 1);
    push_u32_leb(&mut f_save, 1);
    f_save.push(I32); // local 0 = fd
    i32_const(&mut f_save, 3); // PREOPEN_FD
    i32_const(&mut f_save, 0); // dirflags
    i32_const(&mut f_save, LOG_FILE_PTR);
    i32_const(&mut f_save, LOG_FILE.len() as i32);
    i32_const(&mut f_save, 9); // CREAT | TRUNC
    i64_const(&mut f_save, 66); // RIGHT_FD_READ | RIGHT_FD_WRITE
    i64_const(&mut f_save, 66);
    i32_const(&mut f_save, 0); // fdflags
    i32_const(&mut f_save, FD_OUT_PTR);
    call_fn(&mut f_save, 8); // path_open
    i32_const(&mut f_save, 0);
    f_save.push(0x46); // errno == 0
    f_save.push(0x04);
    f_save.push(0x40);
    i32_const(&mut f_save, FD_OUT_PTR);
    f_save.extend_from_slice(&[0x28, 0x02, 0x00]); // i32.load fd
    local_set(&mut f_save, 0);
    i32_const(&mut f_save, IOV_PTR);
    i32_const(&mut f_save, LOG_DATA_PTR);
    f_save.extend_from_slice(&[0x36, 0x02, 0x00]);
    i32_const(&mut f_save, IOV_PTR + 4);
    i32_const(&mut f_save, LOG_DATA.len() as i32);
    f_save.extend_from_slice(&[0x36, 0x02, 0x00]);
    local_get(&mut f_save, 0);
    i32_const(&mut f_save, IOV_PTR);
    i32_const(&mut f_save, 1);
    i32_const(&mut f_save, NWRITTEN_PTR);
    call_fn(&mut f_save, 7); // fd_write
    f_save.push(0x1A);
    local_get(&mut f_save, 0);
    call_fn(&mut f_save, 9); // fd_close
    f_save.push(0x1A);
    f_save.push(0x0B); // end if
    f_save.push(0x0B); // end func

    // --- Function 13: _start() ---
    // Locals: 0=win_id, 1=active_pad, 2=evt_kind, 3=evt_code, 4=freq
    let mut f_start = Vec::new();
    push_u32_leb(&mut f_start, 1);
    push_u32_leb(&mut f_start, 5);
    f_start.push(I32);

    // win_id = ui_open(TITLE, 96, 64)
    i32_const(&mut f_start, TITLE_PTR);
    i32_const(&mut f_start, TITLE.len() as i32);
    i32_const(&mut f_start, DEMO_CANVAS_W as i32);
    i32_const(&mut f_start, DEMO_CANVAS_H as i32);
    call_fn(&mut f_start, 0);
    local_set(&mut f_start, 0);

    local_get(&mut f_start, 0);
    i32_const(&mut f_start, 0);
    f_start.push(0x4C);
    f_start.push(0x04);
    f_start.push(0x40);
    f_start.push(0x0F);
    f_start.push(0x0B);

    // Register 4 interactive semantic synth pad buttons covering the 4 pads!
    for (slot, x, ptr, len) in [
        (1i32, 2i32, PAD1_PTR, PAD1.len() as i32),
        (2i32, 26i32, PAD2_PTR, PAD2.len() as i32),
        (3i32, 50i32, PAD3_PTR, PAD3.len() as i32),
        (4i32, 74i32, PAD4_PTR, PAD4.len() as i32),
    ] {
        local_get(&mut f_start, 0);
        i32_const(&mut f_start, slot);
        i32_const(&mut f_start, x);
        i32_const(&mut f_start, 16);
        i32_const(&mut f_start, 20);
        i32_const(&mut f_start, 34);
        i32_const(&mut f_start, ptr);
        i32_const(&mut f_start, len);
        call_fn(&mut f_start, 5); // ui_set_button
        f_start.push(0x1A);
    }

    i32_const(&mut f_start, MSG_OPEN_PTR);
    i32_const(&mut f_start, MSG_OPEN.len() as i32);
    call_fn(&mut f_start, 11);

    // Startup chime 440Hz 80ms + initial frame (active_pad = 1)
    i32_const(&mut f_start, 440);
    i32_const(&mut f_start, 80);
    call_fn(&mut f_start, 6); // audio_tone
    f_start.push(0x1A);

    i32_const(&mut f_start, 1);
    local_set(&mut f_start, 1);
    local_get(&mut f_start, 1);
    call_fn(&mut f_start, 10);
    local_get(&mut f_start, 0);
    i32_const(&mut f_start, DEMO_CANVAS_W as i32);
    i32_const(&mut f_start, DEMO_CANVAS_H as i32);
    i32_const(&mut f_start, FB_PTR);
    i32_const(&mut f_start, DEMO_CANVAS_BYTES as i32);
    call_fn(&mut f_start, 1);
    f_start.push(0x1A);

    // Event loop: block $done { loop $poll {
    f_start.push(0x02);
    f_start.push(0x40);
    f_start.push(0x03);
    f_start.push(0x40);

    local_get(&mut f_start, 0);
    i32_const(&mut f_start, EVT_PTR);
    call_fn(&mut f_start, 2); // ui_poll_event
    local_set(&mut f_start, 2);

    local_get(&mut f_start, 2);
    i32_const(&mut f_start, 2);
    f_start.push(0x46);
    local_get(&mut f_start, 2);
    i32_const(&mut f_start, 0);
    f_start.push(0x48);
    f_start.push(0x72);
    f_start.push(0x0D);
    push_u32_leb(&mut f_start, 1); // break $done

    // if evt_kind == 1 -> read pad code from [EVT_PTR + 4], play tone, re-render, save WASI log!
    local_get(&mut f_start, 2);
    i32_const(&mut f_start, 1);
    f_start.push(0x46);
    f_start.push(0x04);
    f_start.push(0x40);

    i32_const(&mut f_start, EVT_PTR + 4);
    f_start.extend_from_slice(&[0x28, 0x02, 0x00]); // i32.load code
    local_set(&mut f_start, 3);
    // Clamp code into 1..=4 (if outside, cycle active_pad)
    local_get(&mut f_start, 3);
    i32_const(&mut f_start, 1);
    f_start.push(0x4E);
    local_get(&mut f_start, 3);
    i32_const(&mut f_start, 4);
    f_start.push(0x4C);
    f_start.push(0x71);
    f_start.push(0x04);
    f_start.push(0x40);
    local_get(&mut f_start, 3);
    local_set(&mut f_start, 1);
    f_start.push(0x05);
    local_get(&mut f_start, 1);
    i32_const(&mut f_start, 4);
    f_start.push(0x6F);
    i32_const(&mut f_start, 1);
    f_start.push(0x6A);
    local_set(&mut f_start, 1);
    f_start.push(0x0B);

    // Map active_pad 1..=4 -> C4 (262), E4 (330), G4 (392), C5 (523) Hz
    i32_const(&mut f_start, 262);
    local_set(&mut f_start, 4);
    for (pad, hz) in [(2i32, 330), (3i32, 392), (4i32, 523)] {
        local_get(&mut f_start, 1);
        i32_const(&mut f_start, pad);
        f_start.push(0x46);
        f_start.push(0x04);
        f_start.push(0x40);
        i32_const(&mut f_start, hz);
        local_set(&mut f_start, 4);
        f_start.push(0x0B);
    }

    local_get(&mut f_start, 1);
    call_fn(&mut f_start, 10); // render_synth(active_pad)
    local_get(&mut f_start, 0);
    i32_const(&mut f_start, DEMO_CANVAS_W as i32);
    i32_const(&mut f_start, DEMO_CANVAS_H as i32);
    i32_const(&mut f_start, FB_PTR);
    i32_const(&mut f_start, DEMO_CANVAS_BYTES as i32);
    call_fn(&mut f_start, 1); // ui_present_rgba
    f_start.push(0x1A);

    local_get(&mut f_start, 4);
    i32_const(&mut f_start, 140);
    call_fn(&mut f_start, 6); // audio_tone(freq, 140)
    f_start.push(0x1A);

    call_fn(&mut f_start, 12); // save_log()

    i32_const(&mut f_start, MSG_NOTE_PTR);
    i32_const(&mut f_start, MSG_NOTE.len() as i32);
    call_fn(&mut f_start, 11);

    f_start.push(0x05); // else idle
    i32_const(&mut f_start, 20);
    call_fn(&mut f_start, 3);
    f_start.push(0x1A);
    f_start.push(0x0B); // end if evt_kind == 1

    f_start.push(0x0C);
    push_u32_leb(&mut f_start, 0);
    f_start.push(0x0B);
    f_start.push(0x0B);

    local_get(&mut f_start, 0);
    call_fn(&mut f_start, 4); // ui_close
    f_start.push(0x1A);
    i32_const(&mut f_start, MSG_CLOSE_PTR);
    i32_const(&mut f_start, MSG_CLOSE.len() as i32);
    call_fn(&mut f_start, 11);
    f_start.push(0x0B);

    let mut code = Vec::new();
    push_u32_leb(&mut code, 4);
    for body in [&f_render, &f_log, &f_save, &f_start] {
        push_u32_leb(&mut code, body.len() as u32);
        code.extend_from_slice(body);
    }

    let segments = [
        (TITLE_PTR, TITLE.as_bytes()),
        (PAD1_PTR, PAD1.as_bytes()),
        (PAD2_PTR, PAD2.as_bytes()),
        (PAD3_PTR, PAD3.as_bytes()),
        (PAD4_PTR, PAD4.as_bytes()),
        (MSG_OPEN_PTR, MSG_OPEN.as_bytes()),
        (MSG_NOTE_PTR, MSG_NOTE.as_bytes()),
        (MSG_CLOSE_PTR, MSG_CLOSE.as_bytes()),
        (LOG_FILE_PTR, LOG_FILE.as_bytes()),
        (LOG_DATA_PTR, LOG_DATA.as_bytes()),
    ];
    let mut data = Vec::new();
    push_u32_leb(&mut data, segments.len() as u32);
    for (offset, bytes) in segments {
        data.push(0x00);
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
    use crate::{ERRNO_NOENT, WasiHost};
    use alloc::{
        collections::{BTreeMap, VecDeque},
        string::String,
    };

    struct MockSynthHost {
        buttons: Vec<(u32, String)>,
        tones: Vec<(u32, u32)>,
        frames: Vec<Vec<u8>>,
        files: BTreeMap<String, Vec<u8>>,
        events: VecDeque<(u32, u32, u32, u32)>,
        closed: bool,
    }

    impl WasiHost for MockSynthHost {
        fn read_file(&mut self, abs_path: &str) -> Result<Vec<u8>, u16> {
            self.files.get(abs_path).cloned().ok_or(ERRNO_NOENT)
        }
        fn write_file(&mut self, abs_path: &str, data: &[u8]) -> Result<(), u16> {
            self.files.insert(String::from(abs_path), data.to_vec());
            Ok(())
        }
        fn clock_monotonic_ns(&mut self) -> u64 {
            1_000_000
        }
        fn clock_realtime_ns(&mut self) -> u64 {
            1_780_000_000_000_000_000
        }
        fn fill_random(&mut self, dst: &mut [u8]) -> Result<(), u16> {
            dst.fill(0xA5);
            Ok(())
        }
        fn audio_tone(&mut self, freq_hz: u32, duration_ms: u32) -> Result<(), u16> {
            self.tones.push((freq_hz, duration_ms));
            Ok(())
        }
        fn ui_open(&mut self, title: &str, width: u32, height: u32) -> Result<u32, u16> {
            assert_eq!(title, "WASM Synth Studio");
            assert_eq!((width, height), (DEMO_CANVAS_W, DEMO_CANVAS_H));
            Ok(5)
        }
        fn ui_set_button(
            &mut self,
            win_id: u32,
            slot: u32,
            _x: u32,
            _y: u32,
            _w: u32,
            _h: u32,
            label: &str,
        ) -> Result<(), u16> {
            assert_eq!(win_id, 5);
            self.buttons.push((slot, String::from(label)));
            Ok(())
        }
        fn ui_present_rgba(
            &mut self,
            win_id: u32,
            width: u32,
            height: u32,
            rgba: &[u8],
        ) -> Result<(), u16> {
            assert_eq!(win_id, 5);
            assert_eq!((width, height), (DEMO_CANVAS_W, DEMO_CANVAS_H));
            assert_eq!(rgba.len(), DEMO_CANVAS_BYTES as usize);
            self.frames.push(rgba.to_vec());
            Ok(())
        }
        fn ui_poll_event(&mut self, _win_id: u32) -> Result<(u32, u32, u32, u32), u16> {
            Ok(self.events.pop_front().unwrap_or((2, 0, 0, 0)))
        }
        fn ui_close(&mut self, _win_id: u32) -> Result<(), u16> {
            self.closed = true;
            Ok(())
        }
    }

    #[test]
    fn wasm_synth_studio_renders_4_pads_plays_audio_tones_and_writes_wasi_log() {
        let wasm = build_wasi_synth_studio_demo();
        assert!(wasm.starts_with(b"\0asm\x01\0\0\0"));
        let host = MockSynthHost {
            buttons: Vec::new(),
            tones: Vec::new(),
            frames: Vec::new(),
            files: BTreeMap::new(),
            events: VecDeque::from([(1, 2, 0, 0), (1, 4, 0, 0), (2, 0, 0, 0)]),
            closed: false,
        };
        let mut wasi = crate::WasiContext::new(
            host,
            vec![String::from("/apps/wasm-synth.wasm")],
            String::from("/home/user"),
            true,
        );
        let module = crate::Module::parse(&wasm).unwrap();
        let mut inst = crate::Instance::instantiate(&module, 20_000_000, &mut wasi).unwrap();
        let entry = module.find_export_func("_start").unwrap();
        inst.call_func_idx(entry, &[], &mut wasi).unwrap();
        let stdout = core::str::from_utf8(wasi.stdout()).unwrap();
        assert!(stdout.contains("WASM_SYNTH studio opened"));
        assert!(stdout.contains("WASM_SYNTH pad tone played"));
        assert!(stdout.contains("WASM_SYNTH studio closed"));
        let host = wasi.into_host();
        assert_eq!(host.buttons.len(), 4);
        assert_eq!(host.tones, vec![(440, 80), (330, 140), (523, 140)]);
        assert_eq!(host.frames.len(), 3);
        assert_ne!(host.frames[0], host.frames[1]);
        assert_ne!(host.frames[1], host.frames[2]);
        assert_eq!(
            host.files
                .get("/home/user/wasm-synth.log")
                .map(Vec::as_slice),
            Some(b"wasm-synth-ok\n".as_slice())
        );
        assert!(host.closed);
    }
}
