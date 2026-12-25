// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` + `#![forbid(unsafe_code)]` WebAssembly 1.0 interpreter and
//! capability-sandboxed WASI (`wasi_snapshot_preview1`) runtime for RusticOS.
//!
//! Zero third-party dependencies. Designed to run compiled third-party `.wasm`
//! modules inside isolated Ring-3 processes with every file, clock, and entropy
//! operation mapped onto explicit `ADR-0002` `RBus` capabilities.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod leb128;
pub mod module;
pub mod synth_demo;
pub mod ui_demo;
pub mod vm;
pub mod wasi;

use alloc::{string::String, vec::Vec};

pub use leb128::DecodeError;
pub use module::{Export, ExportKind, Module, ValType};
pub use synth_demo::build_wasi_synth_studio_demo;
pub use ui_demo::{DEMO_CANVAS_BYTES, DEMO_CANVAS_H, DEMO_CANVAS_W, build_wasi_ui_canvas_demo};
pub use vm::{DEFAULT_FUEL, HostDispatcher, Instance, NoopHost, Trap, Val};
pub use wasi::{
    ERRNO_ACCES, ERRNO_BADF, ERRNO_EINVAL, ERRNO_EXIST, ERRNO_FBIG, ERRNO_IO, ERRNO_ISDIR,
    ERRNO_NOENT, ERRNO_NOSYS, ERRNO_NOTDIR, ERRNO_NOTEMPTY, ERRNO_PERM, ERRNO_SUCCESS,
    FDFLAGS_APPEND, OFLAGS_CREAT, OFLAGS_DIRECTORY, OFLAGS_EXCL, OFLAGS_TRUNC, PREOPEN_FD,
    RIGHT_FD_READ, RIGHT_FD_WRITE, WasiContext, WasiDirEntry, WasiHost, resolve_wasi_path,
};

/// Top-level error returned by [`run_wasi_module`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WasmError {
    Decode(DecodeError),
    Trap(Trap),
    MissingEntryPoint,
}

/// Completed WASI module execution summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasiOutcome {
    pub exit_code: u32,
    pub fuel_used: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Parses, instantiates, and executes a WASI `_start` WebAssembly 1.0 module under
/// a strict instruction fuel limit and capability-scoped [`WasiHost`].
pub fn run_wasi_module<H: WasiHost>(
    wasm_bytes: &[u8],
    args: Vec<String>,
    preopen_dir: String,
    allow_write: bool,
    fuel_limit: u64,
    host: H,
) -> Result<WasiOutcome, WasmError> {
    run_wasi_module_with_env(
        wasm_bytes,
        args,
        Vec::new(),
        preopen_dir,
        allow_write,
        fuel_limit,
        host,
    )
}

/// Parses, instantiates, and executes a WASI `_start` WebAssembly 1.0 module with
/// explicit `KEY=VALUE` environment variables, fuel budget, and capability-scoped [`WasiHost`].
pub fn run_wasi_module_with_env<H: WasiHost>(
    wasm_bytes: &[u8],
    args: Vec<String>,
    env: Vec<String>,
    preopen_dir: String,
    allow_write: bool,
    fuel_limit: u64,
    host: H,
) -> Result<WasiOutcome, WasmError> {
    let module = Module::parse(wasm_bytes).map_err(WasmError::Decode)?;
    let mut wasi = WasiContext::with_env(host, args, env, preopen_dir, allow_write);
    let mut inst =
        Instance::instantiate(&module, fuel_limit, &mut wasi).map_err(WasmError::Trap)?;

    let entry = module
        .find_export_func("_start")
        .or_else(|| module.find_export_func("main"))
        .ok_or(WasmError::MissingEntryPoint)?;

    let exit_code = match inst.call_func_idx(entry, &[], &mut wasi) {
        Ok(vals) => match vals.first() {
            Some(Val::I32(code)) => *code as u32,
            _ => 0,
        },
        Err(Trap::Exit(code)) => code,
        Err(trap) => return Err(WasmError::Trap(trap)),
    };

    Ok(WasiOutcome {
        exit_code,
        fuel_used: inst.fuel_used(),
        stdout: wasi.stdout().to_vec(),
        stderr: wasi.stderr().to_vec(),
    })
}
