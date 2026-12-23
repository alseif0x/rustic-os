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
    DEFAULT_FUEL, ERRNO_ACCES, ERRNO_IO, ERRNO_NOENT, WasiHost, WasmError, run_wasi_module,
};

/// Parsed command-line configuration passed via the bootstrap argument VMO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerConfig {
    pub module_path: String,
    pub scope_dir: String,
    pub allow_write: bool,
    pub fuel_limit: u64,
    pub wasm_args: Vec<String>,
}

impl RunnerConfig {
    /// Parses space-delimited `key=value` tokens (`module=... scope=... write=0|1 fuel=... arg=...`).
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut module_path = None;
        let mut scope_dir = String::from("/work");
        let mut allow_write = false;
        let mut fuel_limit = DEFAULT_FUEL;
        let mut wasm_args = Vec::new();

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
            } else if let Some(v) = tok.strip_prefix("fuel=") {
                fuel_limit = v
                    .parse::<u64>()
                    .map_err(|_| "invalid_fuel")?
                    .clamp(100, 10_000_000);
            } else if let Some(v) = tok.strip_prefix("arg=") {
                wasm_args.push(String::from(v));
            }
        }

        let module_path = module_path.ok_or("missing_module_path")?;
        if wasm_args.is_empty() {
            wasm_args.push(module_path.clone());
        } else {
            wasm_args.insert(0, module_path.clone());
        }
        Ok(Self {
            module_path,
            scope_dir,
            allow_write,
            fuel_limit,
            wasm_args,
        })
    }
}

/// Abstract `RBus` client used by the WASM runner (backed by `RBusClient` in Ring 3
/// and mocked in host unit tests).
pub trait RunnerRBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn monotonic_ns(&self) -> u64;
    fn wall_ns(&self) -> u64;
}

/// WASI host implementation forwarding file reads/writes strictly over scoped `RBus` calls.
pub struct RBusWasiHost<'a, R: RunnerRBus> {
    rbus: &'a mut R,
    prng_state: u64,
}

impl<'a, R: RunnerRBus> RBusWasiHost<'a, R> {
    pub fn new(rbus: &'a mut R) -> Self {
        let seed = rbus.monotonic_ns() ^ rbus.wall_ns() ^ 0x5255_5354_4943_5741;
        Self {
            rbus,
            prng_state: if seed == 0 { 1 } else { seed },
        }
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

    let host = RBusWasiHost::new(rbus);
    match run_wasi_module(
        &wasm_bytes,
        config.wasm_args.clone(),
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
    use super::{RunnerConfig, RunnerRBus, decode_arg_vmo, execute};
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
        drop(adapter);
        let _ = runtime::console_write(report.output_text.as_bytes());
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
}
