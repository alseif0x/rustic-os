// SPDX-License-Identifier: Apache-2.0
//! Standalone disk-resident Ring-3 WebAssembly 1.0 + WASI-over-`RBus` sandbox runner (`/bin/wasm-run.elf`).
//!
//! Zero `CAP_DEVICE`, zero direct VFS, zero raw network: executes compiled `.wasm`
//! binaries strictly inside kernel-authenticated `ADR-0002` `RBus` grants with a
//! bounded instruction fuel budget and deterministic WASI capability confinement.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::{format, string::String, vec, vec::Vec};
use rustic_rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_wasm::{
    ERRNO_ACCES, ERRNO_EINVAL, ERRNO_IO, ERRNO_NOENT, WasiDirEntry, WasiHost, WasmError,
    run_wasi_module_with_env,
};

/// Default instruction fuel budget for standard CLI WASI binaries (including `rustc wasm32-wasip1`).
pub const DEFAULT_CLI_FUEL: u64 = 10_000_000;
/// Default instruction fuel budget for interactive `WASI-UI` graphical apps.
pub const DEFAULT_UI_FUEL: u64 = 30_000_000;
/// Maximum bytes forwarded per `run.append_output` fallback chunk (`16 KiB`).
pub const MAX_RUN_OUTPUT_CHUNK: usize = 16_384;

/// Parsed command-line configuration passed via the bootstrap argument VMO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerConfig {
    pub module_path: String,
    pub scope_dir: String,
    pub allow_write: bool,
    pub allow_ui: bool,
    pub allow_audio: bool,
    pub fuel_limit: u64,
    pub wasm_args: Vec<String>,
    pub wasm_env: Vec<String>,
}

impl RunnerConfig {
    /// Parses space-delimited `key=value` tokens (`module=... scope=... write=0|1 ui=0|1 audio=0|1 fuel=... env=K=V arg=...`).
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut module_path = None;
        let mut scope_dir = String::from("/work");
        let mut allow_write = false;
        let mut allow_ui = false;
        let mut audio_override = None;
        let mut fuel_override = None;
        let mut wasm_args = Vec::new();
        let mut wasm_env = Vec::new();

        for tok in raw.split_whitespace() {
            if let Some(v) = tok.strip_prefix("module=") {
                if !v.starts_with('/') {
                    return Err("module_path_must_be_absolute");
                }
                module_path = Some(String::from(v));
            } else if let Some(v) = tok.strip_prefix("scope=") {
                if !v.starts_with('/') {
                    return Err("scope_must_be_absolute");
                }
                scope_dir = String::from(v);
            } else if let Some(v) = tok.strip_prefix("write=") {
                allow_write = v == "1" || v == "true";
            } else if let Some(v) = tok.strip_prefix("ui=") {
                allow_ui = v == "1" || v == "true";
            } else if let Some(v) = tok.strip_prefix("audio=") {
                audio_override = Some(v == "1" || v == "true");
            } else if let Some(v) = tok.strip_prefix("fuel=") {
                fuel_override = Some(
                    v.parse::<u64>()
                        .map_err(|_| "invalid_fuel")?
                        .clamp(100, 200_000_000),
                );
            } else if let Some(v) = tok.strip_prefix("env=") {
                if v.contains('=') {
                    wasm_env.push(String::from(v));
                }
            } else if let Some(v) = tok.strip_prefix("arg=") {
                wasm_args.push(String::from(v));
            }
        }

        let module_path = module_path.ok_or("missing_module_path")?;
        let allow_audio = audio_override.unwrap_or(allow_ui);
        let fuel_limit = fuel_override.unwrap_or(if allow_ui {
            DEFAULT_UI_FUEL
        } else {
            DEFAULT_CLI_FUEL
        });
        if wasm_args.is_empty() {
            wasm_args.push(module_path.clone());
        } else {
            wasm_args.insert(0, module_path.clone());
        }
        if !wasm_env.iter().any(|e| e.starts_with("PWD=")) {
            wasm_env.push(format!("PWD={scope_dir}"));
        }
        Ok(Self {
            module_path,
            scope_dir,
            allow_write,
            allow_ui,
            allow_audio,
            fuel_limit,
            wasm_args,
            wasm_env,
        })
    }
}

/// Abstract `RBus` client used by the WASM runner (backed by `RBusClient` in Ring 3
/// and mocked in host unit tests).
pub trait RunnerRBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn monotonic_ns(&self) -> u64;
    fn wall_ns(&self) -> u64;
    fn sleep_ms(&mut self, _ms: u32) {}
}

#[derive(Clone, Debug)]
struct UiButtonSlot {
    id: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    label: String,
}

/// WASI + `rustic_ui_v1` + `rustic_audio_v1` host implementation forwarding file,
/// UI, and VirtIO-Snd audio operations strictly over scoped `RBus` calls.
pub struct RBusWasiHost<'a, R: RunnerRBus> {
    rbus: &'a mut R,
    prng_state: u64,
    allow_ui: bool,
    allow_audio: bool,
    ui_scale: u32,
    ui_client_w: u32,
    ui_client_h: u32,
    ui_title: String,
    ui_buttons: Vec<UiButtonSlot>,
}

impl<'a, R: RunnerRBus> RBusWasiHost<'a, R> {
    pub fn new(rbus: &'a mut R, allow_ui: bool, allow_audio: bool) -> Self {
        let seed = rbus.monotonic_ns() ^ rbus.wall_ns() ^ 0x5255_5354_4943_5741;
        Self {
            rbus,
            prng_state: if seed == 0 { 1 } else { seed },
            allow_ui,
            allow_audio,
            ui_scale: 1,
            ui_client_w: 160,
            ui_client_h: 100,
            ui_title: String::new(),
            ui_buttons: Vec::new(),
        }
    }

    fn push_ui_semantic_tree(&mut self, wid: u32) {
        let mut child_ids = Vec::new();
        let mut nodes = Vec::new();
        if self.ui_buttons.is_empty() {
            child_ids.push(Value::U64(1));
            nodes.push(Value::Map(vec![
                (String::from("id"), Value::U64(1)),
                (String::from("role"), Value::Str(String::from("button"))),
                (String::from("name"), Value::Str(String::from("WasmCanvas"))),
                (
                    String::from("text"),
                    Value::Str(String::from("Click canvas to interact")),
                ),
                (String::from("value"), Value::Str(String::new())),
                (String::from("href"), Value::Str(String::new())),
                (String::from("focused"), Value::Bool(false)),
                (String::from("x"), Value::U64(0)),
                (String::from("y"), Value::U64(0)),
                (String::from("w"), Value::U64(u64::from(self.ui_client_w))),
                (String::from("h"), Value::U64(u64::from(self.ui_client_h))),
                (
                    String::from("actions"),
                    Value::List(vec![
                        Value::Str(String::from("focus")),
                        Value::Str(String::from("click")),
                    ]),
                ),
                (String::from("children"), Value::List(Vec::new())),
            ]));
        } else {
            let s = u64::from(self.ui_scale.max(1));
            for b in &self.ui_buttons {
                child_ids.push(Value::U64(u64::from(b.id)));
                nodes.push(Value::Map(vec![
                    (String::from("id"), Value::U64(u64::from(b.id))),
                    (String::from("role"), Value::Str(String::from("button"))),
                    (String::from("name"), Value::Str(b.label.clone())),
                    (String::from("text"), Value::Str(b.label.clone())),
                    (String::from("value"), Value::Str(String::new())),
                    (String::from("href"), Value::Str(String::new())),
                    (String::from("focused"), Value::Bool(false)),
                    (String::from("x"), Value::U64(u64::from(b.x) * s)),
                    (String::from("y"), Value::U64(u64::from(b.y) * s)),
                    (String::from("w"), Value::U64(u64::from(b.w) * s)),
                    (String::from("h"), Value::U64(u64::from(b.h) * s)),
                    (
                        String::from("actions"),
                        Value::List(vec![
                            Value::Str(String::from("focus")),
                            Value::Str(String::from("click")),
                        ]),
                    ),
                    (String::from("children"), Value::List(Vec::new())),
                ]));
            }
        }
        let mut all_nodes = Vec::with_capacity(nodes.len() + 1);
        all_nodes.push(Value::Map(vec![
            (String::from("id"), Value::U64(0)),
            (String::from("role"), Value::Str(String::from("window"))),
            (String::from("name"), Value::Str(self.ui_title.clone())),
            (String::from("text"), Value::Str(String::new())),
            (String::from("value"), Value::Str(String::new())),
            (String::from("href"), Value::Str(String::new())),
            (String::from("focused"), Value::Bool(false)),
            (String::from("x"), Value::U64(0)),
            (String::from("y"), Value::U64(0)),
            (String::from("w"), Value::U64(u64::from(self.ui_client_w))),
            (String::from("h"), Value::U64(u64::from(self.ui_client_h))),
            (String::from("actions"), Value::List(Vec::new())),
            (String::from("children"), Value::List(child_ids)),
        ]));
        all_nodes.extend(nodes);
        let _ = self.rbus.call(&CallRequest {
            service: String::from("ui"),
            action: String::from("set_scene"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("window_id"), Value::U64(u64::from(wid))),
                (String::from("nodes"), Value::List(all_nodes)),
                (String::from("cmds"), Value::List(Vec::new())),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        });
    }
}

fn map_rbus_err(err: RBusError) -> u16 {
    match err {
        RBusError::Denied
        | RBusError::Revoked
        | RBusError::Expired
        | RBusError::ConfirmationRequired => ERRNO_ACCES,
        RBusError::NotFound => ERRNO_NOENT,
        _ => ERRNO_IO,
    }
}

impl<R: RunnerRBus> WasiHost for RBusWasiHost<'_, R> {
    fn read_file(&mut self, abs_path: &str) -> Result<Vec<u8>, u16> {
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("read"),
            resource: String::from(abs_path),
            args: vec![(String::from("path"), Value::Str(String::from(abs_path)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = self.rbus.call(&req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        match resp.payload.get("content") {
            Some(Value::Bytes(b)) => Ok(b.clone()),
            Some(Value::Str(s)) => Ok(s.as_bytes().to_vec()),
            _ => Err(ERRNO_IO),
        }
    }

    fn write_file(&mut self, abs_path: &str, data: &[u8]) -> Result<(), u16> {
        const WRITE_CHUNK: usize = 24_576;
        if data.len() <= WRITE_CHUNK {
            let req = CallRequest {
                service: String::from("vfs"),
                action: String::from("write"),
                resource: String::from(abs_path),
                args: vec![
                    (String::from("path"), Value::Str(String::from(abs_path))),
                    (String::from("content"), Value::Bytes(data.to_vec())),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = self.rbus.call(&req).map_err(map_rbus_err)?;
            if let Err(err) = resp.status {
                return Err(map_rbus_err(err));
            }
            return Ok(());
        }
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + WRITE_CHUNK).min(data.len());
            let append = offset > 0;
            let req = CallRequest {
                service: String::from("vfs"),
                action: String::from("write"),
                resource: String::from(abs_path),
                args: vec![
                    (String::from("path"), Value::Str(String::from(abs_path))),
                    (
                        String::from("content"),
                        Value::Bytes(data[offset..end].to_vec()),
                    ),
                    (String::from("append"), Value::Bool(append)),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = self.rbus.call(&req).map_err(map_rbus_err)?;
            if let Err(err) = resp.status {
                return Err(map_rbus_err(err));
            }
            offset = end;
        }
        Ok(())
    }

    fn clock_monotonic_ns(&mut self) -> u64 {
        self.rbus.monotonic_ns()
    }

    fn clock_realtime_ns(&mut self) -> u64 {
        self.rbus.wall_ns()
    }

    fn fill_random(&mut self, dst: &mut [u8]) -> Result<(), u16> {
        // Non-cryptographic splitmix64 seeded from kernel monotonic/RTC clocks for
        // general WASI PRNG calls (cryptographic RNG remains on `service:crypto`/`virtio-rng`).
        for b in dst {
            self.prng_state = self.prng_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.prng_state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *b = (z ^ (z >> 31)) as u8;
        }
        Ok(())
    }

    fn stat_file(&mut self, abs_path: &str) -> Result<(u64, bool), u16> {
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("stat"),
            resource: String::from(abs_path),
            args: vec![(String::from("path"), Value::Str(String::from(abs_path)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = self.rbus.call(&req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        let size = resp
            .payload
            .get("size")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let is_dir = resp.payload.get("kind").and_then(Value::as_str) == Some("dir");
        Ok((size, is_dir))
    }

    fn list_dir(&mut self, abs_path: &str) -> Result<Vec<WasiDirEntry>, u16> {
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("list"),
            resource: String::from(abs_path),
            args: vec![(String::from("path"), Value::Str(String::from(abs_path)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = self.rbus.call(&req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        let Some(Value::List(items)) = resp.payload.get("entries") else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            let ino = item.get("ino").and_then(Value::as_u64).unwrap_or(1);
            let is_dir = item.get("kind").and_then(Value::as_str) == Some("dir");
            out.push(WasiDirEntry {
                name: String::from(name),
                ino,
                is_dir,
            });
        }
        Ok(out)
    }

    fn mkdir(&mut self, abs_path: &str) -> Result<(), u16> {
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("mkdir"),
            resource: String::from(abs_path),
            args: vec![(String::from("path"), Value::Str(String::from(abs_path)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = self.rbus.call(&req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        Ok(())
    }

    fn unlink(&mut self, abs_path: &str) -> Result<(), u16> {
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("unlink"),
            resource: String::from(abs_path),
            args: vec![(String::from("path"), Value::Str(String::from(abs_path)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = self.rbus.call(&req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        Ok(())
    }

    fn rmdir(&mut self, abs_path: &str) -> Result<(), u16> {
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("rmdir"),
            resource: String::from(abs_path),
            args: vec![(String::from("path"), Value::Str(String::from(abs_path)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = self.rbus.call(&req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        Ok(())
    }

    fn rename(&mut self, old_abs: &str, new_abs: &str) -> Result<(), u16> {
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("rename"),
            resource: String::from(old_abs),
            args: vec![
                (String::from("path"), Value::Str(String::from(old_abs))),
                (String::from("dest"), Value::Str(String::from(new_abs))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = self.rbus.call(&req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        Ok(())
    }

    fn audio_tone(&mut self, freq_hz: u32, duration_ms: u32) -> Result<(), u16> {
        if !self.allow_audio {
            return Err(ERRNO_ACCES);
        }
        let req = CallRequest {
            service: String::from("audio"),
            action: String::from("tone"),
            resource: String::from("service:audio"),
            args: vec![
                (String::from("freq_hz"), Value::U64(u64::from(freq_hz))),
                (
                    String::from("duration_ms"),
                    Value::U64(u64::from(duration_ms)),
                ),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = self.rbus.call(&req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        Ok(())
    }

    fn audio_pcm_write(
        &mut self,
        channel: u32,
        pcm_s16le_48k_stereo: &[u8],
        flush: bool,
    ) -> Result<u32, u16> {
        if !self.allow_audio {
            return Err(ERRNO_ACCES);
        }
        if channel >= 4
            || pcm_s16le_48k_stereo.is_empty()
            || !pcm_s16le_48k_stereo.len().is_multiple_of(4)
        {
            return Err(ERRNO_EINVAL);
        }
        const MAX_CHUNK: usize = 16_384;
        let mut offset = 0usize;
        let mut total_frames = 0u32;
        while offset < pcm_s16le_48k_stereo.len() {
            let end = (offset + MAX_CHUNK).min(pcm_s16le_48k_stereo.len());
            let is_last = end == pcm_s16le_48k_stereo.len();
            let chunk = &pcm_s16le_48k_stereo[offset..end];
            let req = CallRequest {
                service: String::from("audio"),
                action: String::from("pcm_write"),
                resource: String::from("service:audio"),
                args: vec![
                    (String::from("channel"), Value::U64(u64::from(channel))),
                    (String::from("pcm"), Value::Bytes(chunk.to_vec())),
                    (String::from("flush"), Value::Bool(flush && is_last)),
                    (String::from("label"), Value::Str(String::from("wasm-pcm"))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = self.rbus.call(&req).map_err(map_rbus_err)?;
            if let Err(err) = resp.status {
                return Err(map_rbus_err(err));
            }
            total_frames = total_frames.saturating_add((chunk.len() / 4) as u32);
            offset = end;
        }
        Ok(total_frames)
    }

    fn ui_open(&mut self, title: &str, width: u32, height: u32) -> Result<u32, u16> {
        if !self.allow_ui {
            return Err(ERRNO_ACCES);
        }
        let scale = if width <= 104 && height <= 80 {
            4u32
        } else if width <= 128 && height <= 96 {
            3u32
        } else if width <= 160 && height <= 120 {
            2u32
        } else {
            1u32
        };
        self.ui_scale = scale;
        let client_w = width.saturating_mul(scale).max(160);
        let client_h = height.saturating_mul(scale).max(100);
        self.ui_client_w = client_w;
        self.ui_client_h = client_h;
        self.ui_title = String::from(title);
        self.ui_buttons.clear();
        let win_w = u64::from(client_w).saturating_add(4);
        let win_h = u64::from(client_h).saturating_add(28);
        let open_req = CallRequest {
            service: String::from("ui"),
            action: String::from("open"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("title"), Value::Str(String::from(title))),
                (String::from("x"), Value::U64(220)),
                (String::from("y"), Value::U64(96)),
                (String::from("w"), Value::U64(win_w)),
                (String::from("h"), Value::U64(win_h)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = self.rbus.call(&open_req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        let wid = resp
            .payload
            .get("window_id")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0)
            .ok_or(ERRNO_IO)?;

        self.push_ui_semantic_tree(wid);
        Ok(wid)
    }

    fn ui_set_button(
        &mut self,
        window_id: u32,
        slot: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        label: &str,
    ) -> Result<(), u16> {
        if !self.allow_ui {
            return Err(ERRNO_ACCES);
        }
        let entry = UiButtonSlot {
            id: slot,
            x,
            y,
            w,
            h,
            label: String::from(label),
        };
        if let Some(existing) = self.ui_buttons.iter_mut().find(|b| b.id == slot) {
            *existing = entry;
        } else {
            self.ui_buttons.push(entry);
        }
        self.push_ui_semantic_tree(window_id);
        Ok(())
    }

    fn ui_present_rgba(
        &mut self,
        window_id: u32,
        width: u32,
        height: u32,
        rgba: &[u8],
    ) -> Result<(), u16> {
        if !self.allow_ui {
            return Err(ERRNO_ACCES);
        }
        if rgba.len() > 131_072 || !rgba.len().is_multiple_of(4) {
            return Err(ERRNO_EINVAL);
        }
        // Convert WASI-UI RGBA8888 `[R, G, B, A]` bytes into compositor little-endian
        // `0xAARRGGBB` (`[B, G, R, A]`) bytes.
        let mut argb = Vec::with_capacity(rgba.len());
        for px in rgba.as_chunks::<4>().0 {
            argb.push(px[2]);
            argb.push(px[1]);
            argb.push(px[0]);
            argb.push(px[3]);
        }
        let req = CallRequest {
            service: String::from("ui"),
            action: String::from("present_surface"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("window_id"), Value::U64(u64::from(window_id))),
                (String::from("width"), Value::U64(u64::from(width))),
                (String::from("height"), Value::U64(u64::from(height))),
                (String::from("scale"), Value::U64(u64::from(self.ui_scale))),
                (String::from("argb"), Value::Bytes(argb)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = self.rbus.call(&req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        Ok(())
    }

    fn ui_poll_event(&mut self, window_id: u32) -> Result<(u32, u32, u32, u32), u16> {
        if !self.allow_ui {
            return Err(ERRNO_ACCES);
        }
        let req = CallRequest {
            service: String::from("ui"),
            action: String::from("poll_event"),
            resource: String::from("service:ui"),
            args: vec![(String::from("window_id"), Value::U64(u64::from(window_id)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = self.rbus.call(&req).map_err(map_rbus_err)?;
        if resp.status.is_err() {
            return Ok((2, 0, 0, 0));
        }
        if resp.payload.get("has_event").and_then(Value::as_bool) != Some(true) {
            return Ok((0, 0, 0, 0));
        }
        let action = resp
            .payload
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("");
        let node_id = resp
            .payload
            .get("node_id")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        if action == "close" {
            Ok((2, 0, 0, 0))
        } else if action == "click" || action == "submit" {
            Ok((1, node_id, 0, 0))
        } else {
            Ok((0, 0, 0, 0))
        }
    }

    fn ui_sleep_ms(&mut self, ms: u32) -> Result<(), u16> {
        self.rbus.sleep_ms(ms);
        Ok(())
    }

    fn ui_close(&mut self, window_id: u32) -> Result<(), u16> {
        if !self.allow_ui {
            return Err(ERRNO_ACCES);
        }
        let _ = self.rbus.call(&CallRequest {
            service: String::from("ui"),
            action: String::from("close"),
            resource: String::from("service:ui"),
            args: vec![(String::from("window_id"), Value::U64(u64::from(window_id)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        });
        Ok(())
    }
}

/// Complete execution result produced by [`execute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunReport {
    pub exit_code: u64,
    pub output_text: String,
}

/// Loads `config.module_path` via `RBus` `vfs.read`, executes it inside the WASI
/// capability sandbox, and formats stdout + structured `WASM_RUN` summary line.
pub fn execute(config: &RunnerConfig, rbus: &mut impl RunnerRBus) -> RunReport {
    let read_req = CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: config.module_path.clone(),
        args: vec![(String::from("path"), Value::Str(config.module_path.clone()))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let wasm_bytes = match rbus.call(&read_req) {
        Ok(resp) if resp.status.is_ok() => match resp.payload.get("content") {
            Some(Value::Bytes(b)) => b.clone(),
            Some(Value::Str(s)) => s.as_bytes().to_vec(),
            _ => {
                return RunReport {
                    exit_code: 2,
                    output_text: format!(
                        "WASM_RUN error module={} reason=empty_module\n",
                        config.module_path
                    ),
                };
            }
        },
        Ok(resp) => {
            let reason = resp.status.err().map_or("read_failed", RBusError::as_str);
            return RunReport {
                exit_code: 2,
                output_text: format!(
                    "WASM_RUN error module={} reason={reason}\n",
                    config.module_path
                ),
            };
        }
        Err(err) => {
            return RunReport {
                exit_code: 2,
                output_text: format!(
                    "WASM_RUN error module={} reason={}\n",
                    config.module_path,
                    err.as_str()
                ),
            };
        }
    };

    let host = RBusWasiHost::new(rbus, config.allow_ui, config.allow_audio);
    match run_wasi_module_with_env(
        &wasm_bytes,
        config.wasm_args.clone(),
        config.wasm_env.clone(),
        config.scope_dir.clone(),
        config.allow_write,
        config.fuel_limit,
        host,
    ) {
        Ok(outcome) => {
            let mut text = String::new();
            if !outcome.stdout.is_empty() {
                text.push_str(&String::from_utf8_lossy(&outcome.stdout));
                if !text.ends_with('\n') {
                    text.push('\n');
                }
            }
            if !outcome.stderr.is_empty() {
                text.push_str("stderr: ");
                text.push_str(&String::from_utf8_lossy(&outcome.stderr));
                if !text.ends_with('\n') {
                    text.push('\n');
                }
            }
            text.push_str(&format!(
                "WASM_RUN ok module={} exit={} fuel_used={} stdout_bytes={}\n",
                config.module_path,
                outcome.exit_code,
                outcome.fuel_used,
                outcome.stdout.len(),
            ));
            RunReport {
                exit_code: u64::from(outcome.exit_code),
                output_text: text,
            }
        }
        Err(WasmError::Trap(trap)) => RunReport {
            exit_code: 101,
            output_text: format!(
                "WASM_RUN trap module={} reason={}\n",
                config.module_path,
                trap.as_str()
            ),
        },
        Err(WasmError::Decode(_)) => RunReport {
            exit_code: 102,
            output_text: format!(
                "WASM_RUN error module={} reason=invalid_wasm\n",
                config.module_path
            ),
        },
        Err(WasmError::MissingEntryPoint) => RunReport {
            exit_code: 103,
            output_text: format!(
                "WASM_RUN error module={} reason=missing_start_export\n",
                config.module_path
            ),
        },
    }
}

/// Forwards captured WASM stdout/stderr bytes over `RBus` `run.append_output` in chunks
/// `<= 16 KiB`, stopping immediately on `Full`, `Denied`, `NotFound`, `Revoked`, or `Expired`.
pub fn emit_run_output(rbus: &mut impl RunnerRBus, bytes: &[u8]) -> usize {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let end = (offset + MAX_RUN_OUTPUT_CHUNK).min(bytes.len());
        let req = CallRequest {
            service: String::from("run"),
            action: String::from("append_output"),
            resource: String::from("service:run"),
            args: vec![(
                String::from("data"),
                Value::Bytes(bytes[offset..end].to_vec()),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let status = match rbus.call(&req) {
            Ok(resp) => resp.status,
            Err(err) => Err(err),
        };
        if let Err(err) = status {
            let _ = err;
            return offset;
        }
        offset = end;
    }
    offset
}

/// Decodes the UTF-8 invocation argument string from the bootstrap argument VMO.
pub fn decode_arg_vmo(vmo_bytes: &[u8], arg_len: u64) -> Option<String> {
    let len = usize::try_from(arg_len).ok()?;
    if len == 0 || len > vmo_bytes.len() {
        return None;
    }
    let raw = core::str::from_utf8(&vmo_bytes[..len]).ok()?.trim();
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(String::from(raw))
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::{RunnerConfig, RunnerRBus, decode_arg_vmo, emit_run_output, execute};
    use alloc::format;
    use rustic_rbus::{CallRequest, CallResponse, RBusError};
    use rustic_sdk::{ipc::Endpoint, rbus::RBusClient, runtime, time, vmo::Vmo};

    struct GuestRBus(RBusClient);

    impl RunnerRBus for GuestRBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.0.call(req)
        }
        fn monotonic_ns(&self) -> u64 {
            time::monotonic_ns()
        }
        fn wall_ns(&self) -> u64 {
            time::wall_ns()
        }
        fn sleep_ms(&mut self, ms: u32) {
            let ticks = u64::from((ms / 10).max(1));
            let ep = self.0.endpoint_token();
            if ep != 0 {
                let _ = runtime::wait_set(&[ep], ticks);
            } else {
                rustic_sdk::thread::yield_now();
            }
        }
    }

    pub fn run(rbus_ep: u64, arg_vmo_handle: u64, arg_len: u64) -> u64 {
        let arg_string = if arg_vmo_handle != 0 {
            let vmo = Vmo::from_handle(arg_vmo_handle);
            let decoded = match vmo.map(false) {
                Ok(mapping) => {
                    let res = decode_arg_vmo(mapping.as_slice(), arg_len);
                    let _ = mapping.unmap();
                    res
                }
                Err(_) => None,
            };
            let _ = vmo.close();
            decoded
        } else {
            None
        };

        if rbus_ep == 0 {
            let _ = runtime::console_write(b"WASM_RUN error module=- reason=missing_rbus_ep\n");
            return 1;
        }
        let Some(raw_args) = arg_string else {
            let _ = Endpoint::from_bootstrap(rbus_ep).close();
            let _ = runtime::console_write(b"WASM_RUN error module=- reason=missing_args\n");
            return 1;
        };
        let config = match RunnerConfig::parse(&raw_args) {
            Ok(cfg) => cfg,
            Err(reason) => {
                let _ = Endpoint::from_bootstrap(rbus_ep).close();
                let line = format!("WASM_RUN error module=- reason={reason}\n");
                let _ = runtime::console_write(line.as_bytes());
                return 1;
            }
        };
        let Ok(client) = RBusClient::connect(rbus_ep) else {
            let _ = runtime::console_write(b"WASM_RUN error module=- reason=rbus_connect_failed\n");
            return 1;
        };
        let mut adapter = GuestRBus(client);
        let report = execute(&config, &mut adapter);
        let out_bytes = report.output_text.as_bytes();
        if !out_bytes.is_empty() && runtime::console_write(out_bytes).is_err() {
            let _ = emit_run_output(&mut adapter, out_bytes);
        }
        drop(adapter);
        report.exit_code
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_runner_config_and_rejects_relative_paths() {
        let cfg = RunnerConfig::parse(
            "module=/opt/wasm/app.wasm scope=/work/wasm write=1 fuel=50000 arg=hello",
        )
        .unwrap();
        assert_eq!(cfg.module_path, "/opt/wasm/app.wasm");
        assert_eq!(cfg.scope_dir, "/work/wasm");
        assert!(cfg.allow_write);
        assert_eq!(cfg.fuel_limit, 50_000);
        assert_eq!(cfg.wasm_args, vec!["/opt/wasm/app.wasm", "hello"]);

        assert!(RunnerConfig::parse("module=rel.wasm").is_err());
        assert!(RunnerConfig::parse("scope=/work").is_err());
    }

    #[test]
    fn executes_wasi_ui_canvas_demo_over_rbus_present_surface() {
        use alloc::collections::VecDeque;

        struct MockUiRBus {
            wasm: Vec<u8>,
            presented: usize,
            events: VecDeque<(&'static str, u64)>,
            closed: bool,
        }

        impl RunnerRBus for MockUiRBus {
            fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
                let payload = match (req.service.as_str(), req.action.as_str()) {
                    ("vfs", "read") => Value::Map(vec![(
                        String::from("content"),
                        Value::Bytes(self.wasm.clone()),
                    )]),
                    ("ui", "open") => Value::Map(vec![(String::from("window_id"), Value::U64(9))]),
                    ("ui", "set_scene") => Value::Null,
                    ("ui", "present_surface") => {
                        assert_eq!(req.arg("scale").and_then(Value::as_u64), Some(4));
                        self.presented += 1;
                        Value::Map(vec![(String::from("ok"), Value::Bool(true))])
                    }
                    ("ui", "poll_event") => {
                        if let Some((act, nid)) = self.events.pop_front() {
                            Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("action"), Value::Str(String::from(act))),
                                (String::from("node_id"), Value::U64(nid)),
                            ])
                        } else {
                            Value::Map(vec![(String::from("has_event"), Value::Bool(false))])
                        }
                    }
                    ("ui", "close") => {
                        self.closed = true;
                        Value::Null
                    }
                    _ => Value::Null,
                };
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 1,
                })
            }
            fn monotonic_ns(&self) -> u64 {
                1_000
            }
            fn wall_ns(&self) -> u64 {
                1_000
            }
        }

        let mut events = VecDeque::new();
        events.push_back(("click", 1));
        events.push_back(("close", 0));
        let mut rbus = MockUiRBus {
            wasm: rustic_wasm::build_wasi_ui_canvas_demo(),
            presented: 0,
            events,
            closed: false,
        };
        let cfg = RunnerConfig::parse("module=/opt/wasm/canvas.wasm scope=/work ui=1").unwrap();
        let report = execute(&cfg, &mut rbus);
        assert_eq!(report.exit_code, 0);
        assert_eq!(rbus.presented, 2);
        assert!(rbus.closed);
        assert!(report.output_text.contains("WASI_UI palette switched"));
    }

    #[test]
    fn executes_wasi_synth_studio_with_ui_buttons_audio_tones_and_wasi_file_io() {
        use alloc::collections::VecDeque;

        struct MockSynthRBus {
            wasm: Vec<u8>,
            tones: Vec<(u64, u64)>,
            written: Vec<(String, Vec<u8>)>,
            presented: usize,
            events: VecDeque<(&'static str, u64)>,
            closed: bool,
        }

        impl RunnerRBus for MockSynthRBus {
            fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
                let payload = match (req.service.as_str(), req.action.as_str()) {
                    ("vfs", "read") => Value::Map(vec![(
                        String::from("content"),
                        Value::Bytes(self.wasm.clone()),
                    )]),
                    ("vfs", "write") => {
                        let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                        let bytes = match req.arg("content") {
                            Some(Value::Bytes(b)) => b.clone(),
                            Some(Value::Str(s)) => s.as_bytes().to_vec(),
                            _ => Vec::new(),
                        };
                        self.written.push((String::from(path), bytes));
                        Value::Map(vec![(String::from("ok"), Value::Bool(true))])
                    }
                    ("audio", "tone") => {
                        let hz = req.arg("freq_hz").and_then(Value::as_u64).unwrap_or(0);
                        let ms = req.arg("duration_ms").and_then(Value::as_u64).unwrap_or(0);
                        self.tones.push((hz, ms));
                        Value::Map(vec![(String::from("ok"), Value::Bool(true))])
                    }
                    ("ui", "open") => Value::Map(vec![(String::from("window_id"), Value::U64(11))]),
                    ("ui", "set_scene") => Value::Null,
                    ("ui", "present_surface") => {
                        self.presented += 1;
                        Value::Map(vec![(String::from("ok"), Value::Bool(true))])
                    }
                    ("ui", "poll_event") => {
                        if let Some((act, nid)) = self.events.pop_front() {
                            Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("action"), Value::Str(String::from(act))),
                                (String::from("node_id"), Value::U64(nid)),
                            ])
                        } else {
                            Value::Map(vec![(String::from("has_event"), Value::Bool(false))])
                        }
                    }
                    ("ui", "close") => {
                        self.closed = true;
                        Value::Null
                    }
                    _ => Value::Null,
                };
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 1,
                })
            }
            fn monotonic_ns(&self) -> u64 {
                2_000
            }
            fn wall_ns(&self) -> u64 {
                2_000
            }
        }

        let mut rbus = MockSynthRBus {
            wasm: rustic_wasm::build_wasi_synth_studio_demo(),
            tones: Vec::new(),
            written: Vec::new(),
            presented: 0,
            events: VecDeque::from([("click", 3), ("close", 0)]),
            closed: false,
        };
        let cfg = RunnerConfig::parse(
            "module=/apps/wasm-synth.wasm scope=/home/user write=1 ui=1 audio=1",
        )
        .unwrap();
        let report = execute(&cfg, &mut rbus);
        assert_eq!(report.exit_code, 0);
        assert_eq!(rbus.presented, 2);
        assert_eq!(rbus.tones, vec![(440, 80), (392, 140)]);
        assert!(
            rbus.written
                .iter()
                .any(|(p, b)| p == "/home/user/wasm-synth.log" && b == b"wasm-synth-ok\n")
        );
        assert!(rbus.closed);
    }

    #[test]
    fn wasi_host_streams_pcm_over_rbus_and_enforces_audio_capability() {
        struct MockPcmRBus {
            calls: Vec<(u64, usize, bool)>,
        }
        impl RunnerRBus for MockPcmRBus {
            fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
                assert_eq!(req.service, "audio");
                assert_eq!(req.action, "pcm_write");
                let ch = req.arg("channel").and_then(Value::as_u64).unwrap_or(99);
                let len = match req.arg("pcm") {
                    Some(Value::Bytes(b)) => b.len(),
                    _ => 0,
                };
                let flush = req.arg("flush").and_then(Value::as_bool).unwrap_or(false);
                self.calls.push((ch, len, flush));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(Vec::new()),
                    audit_seq: 1,
                })
            }
            fn monotonic_ns(&self) -> u64 {
                1
            }
            fn wall_ns(&self) -> u64 {
                1
            }
        }

        // Denied when allow_audio == false.
        let mut denied_bus = MockPcmRBus { calls: Vec::new() };
        let mut denied_host = RBusWasiHost::new(&mut denied_bus, false, false);
        assert_eq!(
            denied_host.audio_pcm_write(0, &[0, 0, 0, 0], true),
            Err(ERRNO_ACCES)
        );

        // Multi-chunk streaming when allow_audio == true.
        let mut bus = MockPcmRBus { calls: Vec::new() };
        let mut host = RBusWasiHost::new(&mut bus, false, true);
        let buf = vec![0x20u8; 16_400];
        let frames = host.audio_pcm_write(2, &buf, true).unwrap();
        assert_eq!(frames, 4_100);
        assert_eq!(bus.calls, vec![(2, 16_384, false), (2, 16, true)]);
    }

    #[test]
    fn emit_run_output_chunks_and_stops_on_full_or_denied() {
        struct MockOutBus {
            chunk_lens: Vec<usize>,
            fail_after: Option<(usize, RBusError)>,
        }
        impl RunnerRBus for MockOutBus {
            fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
                assert_eq!(req.service, "run");
                assert_eq!(req.action, "append_output");
                let len = match req.arg("data") {
                    Some(Value::Bytes(b)) => b.len(),
                    _ => 0,
                };
                self.chunk_lens.push(len);
                let status = if let Some((limit, err)) = self.fail_after
                    && self.chunk_lens.len() >= limit
                {
                    Err(err)
                } else {
                    Ok(())
                };
                Ok(CallResponse {
                    status,
                    new_version: None,
                    payload: Value::Null,
                    audit_seq: 0,
                })
            }
            fn monotonic_ns(&self) -> u64 {
                1
            }
            fn wall_ns(&self) -> u64 {
                1
            }
        }

        let mut ok_bus = MockOutBus {
            chunk_lens: Vec::new(),
            fail_after: None,
        };
        let buf = vec![b'w'; 33_000];
        assert_eq!(emit_run_output(&mut ok_bus, &buf), 33_000);
        assert_eq!(ok_bus.chunk_lens, vec![16_384, 16_384, 232]);

        let mut full_bus = MockOutBus {
            chunk_lens: Vec::new(),
            fail_after: Some((2, RBusError::Full)),
        };
        assert_eq!(emit_run_output(&mut full_bus, &buf), 16_384);
        assert_eq!(full_bus.chunk_lens, vec![16_384, 16_384]);

        let mut denied_bus = MockOutBus {
            chunk_lens: Vec::new(),
            fail_after: Some((1, RBusError::Denied)),
        };
        assert_eq!(emit_run_output(&mut denied_bus, b"hello"), 0);
        assert_eq!(denied_bus.chunk_lens, vec![5]);
    }
}
