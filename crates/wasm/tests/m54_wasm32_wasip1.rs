// SPDX-License-Identifier: Apache-2.0
//! M54 WebAssembly 1.0 + bulk-memory + saturating-truncation + full WASI Preview 1
//! compatibility tests, including verbatim `rustc --target wasm32-wasip1` execution.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;

use rustic_wasm::{
    ERRNO_NOENT, ERRNO_NOTEMPTY, Instance, Module, NoopHost, Trap, Val, WasiDirEntry, WasiHost,
    run_wasi_module_with_env,
};

fn uleb(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn section(id: u8, payload: &[u8], out: &mut Vec<u8>) {
    out.push(id);
    uleb(payload.len() as u32, out);
    out.extend_from_slice(payload);
}

#[test]
fn executes_float_unary_i64_trunc_and_passive_memory_init_data_drop() {
    // Module with:
    // - func 0: () -> i64 exercising f64.sqrt/floor/ceil/trunc/nearest + f32.sqrt + i64.trunc_f64_s + i64.trunc_sat_f64_u
    // - func 1: () -> i32 exercising passive data segment `memory.init` + `data.drop`
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Type section: type 0 = () -> i64, type 1 = () -> i32
    let mut types = vec![2];
    types.extend_from_slice(&[0x60, 0, 1, 0x7e]);
    types.extend_from_slice(&[0x60, 0, 1, 0x7f]);
    section(1, &types, &mut wasm);

    // Function section: func 0 -> type 0, func 1 -> type 1
    section(3, &[2, 0, 1], &mut wasm);

    // Memory section: 1 page
    section(5, &[1, 0x00, 1], &mut wasm);

    // Export section
    let mut exps = vec![2];
    exps.push(4);
    exps.extend_from_slice(b"math");
    exps.extend_from_slice(&[0x00, 0]);
    exps.push(4);
    exps.extend_from_slice(b"init");
    exps.extend_from_slice(&[0x00, 1]);
    section(7, &exps, &mut wasm);

    // DataCount section (bulk memory): 1 segment
    section(12, &[1], &mut wasm);

    // Code section
    let mut code = vec![2];

    // Body 0 (`math`):
    // f64.const 19.36 -> f64.sqrt (4.4) -> f64.floor (4.0) -> i64.trunc_f64_s (4)
    // + f64.const 2.5 -> f64.nearest (2.0) -> i64.trunc_sat_f64_u (2)
    // + f64.const -2.3 -> f64.ceil (-2.0) -> i64.trunc_f64_s (-2)
    // + f64.const 1e30 -> i64.trunc_sat_f64_s (i64::MAX) == i64::MAX -> compare == i64::MAX (1)
    // + f32.const 9.0 -> f32.sqrt (3.0) -> f32.trunc (3.0) -> i64.trunc_f32_s (3)
    // Total = 4 + 2 + (-2) + 1 + 3 = 8
    let mut b0 = vec![0]; // 0 locals
    b0.push(0x44);
    b0.extend_from_slice(&19.36_f64.to_le_bytes());
    b0.extend_from_slice(&[0x9f, 0x9c, 0xb0]); // f64.sqrt, f64.floor, i64.trunc_f64_s -> 4

    b0.push(0x44);
    b0.extend_from_slice(&2.5_f64.to_le_bytes());
    b0.extend_from_slice(&[0x9e, 0xfc, 7, 0x7c]); // f64.nearest, i64.trunc_sat_f64_u, i64.add -> 6

    b0.push(0x44);
    b0.extend_from_slice(&(-2.3_f64).to_le_bytes());
    b0.extend_from_slice(&[0x9b, 0xb0, 0x7c]); // f64.ceil, i64.trunc_f64_s, i64.add -> 4

    b0.push(0x44);
    b0.extend_from_slice(&1e30_f64.to_le_bytes());
    b0.extend_from_slice(&[0xfc, 6]); // i64.trunc_sat_f64_s -> i64::MAX
    b0.extend_from_slice(&[
        0x42, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
    ]); // wait: use -1 & 0x7fff.. instead
    // Replace the last literal cleanly: pop & push exact saturating check via i64.const 0 + sub? Better: push i64::MAX with i64.const -1 then shr_u 1!
    b0.truncate(b0.len() - 11);
    b0.extend_from_slice(&[0x42, 0x7f, 0x42, 1, 0x88, 0x51, 0xac, 0x7c]); // (i64::MAX == (-1u64 >> 1)) -> 1 -> extend_i32_s -> add -> 5

    b0.push(0x43);
    b0.extend_from_slice(&9.0_f32.to_le_bytes());
    b0.extend_from_slice(&[0x91, 0x8f, 0xae, 0x7c]); // f32.sqrt, f32.trunc, i64.trunc_f32_s, i64.add -> 8
    b0.push(0x0b);

    uleb(b0.len() as u32, &mut code);
    code.extend_from_slice(&b0);

    // Body 1 (`init`): memory.init seg=0 (dst=16, src=0, len=4), data.drop seg=0, i32.load 16
    let mut b1 = vec![0];
    b1.extend_from_slice(&[0x41, 16, 0x41, 0, 0x41, 4, 0xfc, 8, 0, 0]); // memory.init 0 0
    b1.extend_from_slice(&[0xfc, 9, 0]); // data.drop 0
    b1.extend_from_slice(&[0x41, 16, 0x28, 2, 0]); // i32.load align=2 offset=0
    b1.push(0x0b);
    uleb(b1.len() as u32, &mut code);
    code.extend_from_slice(&b1);

    section(10, &code, &mut wasm);

    // Data section: 1 passive segment (flag=1) containing 0x12345678u32 LE
    let mut data = vec![1, 1, 4];
    data.extend_from_slice(&0x1234_5678_u32.to_le_bytes());
    section(11, &data, &mut wasm);

    let module = Module::parse(&wasm).expect("parse bulk-memory + float module");
    let mut inst = Instance::instantiate(&module, 100_000, &mut NoopHost).expect("instantiate");
    assert_eq!(
        inst.call_export("math", &[], &mut NoopHost).unwrap(),
        vec![Val::I64(8)]
    );
    assert_eq!(
        inst.call_export("init", &[], &mut NoopHost).unwrap(),
        vec![Val::I32(0x1234_5678)]
    );
    // Second call to `init` must trap OOB because segment 0 was dropped by `data.drop`!
    assert_eq!(
        inst.call_export("init", &[], &mut NoopHost),
        Err(Trap::MemoryOutOfBounds)
    );
}

struct FullMockWasiHost {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
    clock_ns: u64,
    rng_seed: u64,
}

impl FullMockWasiHost {
    fn new(root: &str) -> Self {
        let mut dirs = BTreeSet::new();
        dirs.insert(String::from("/"));
        dirs.insert(String::from(root));
        Self {
            files: BTreeMap::new(),
            dirs,
            clock_ns: 1_000_000,
            rng_seed: 0x1234_5678_9abc_def0,
        }
    }
}

impl WasiHost for FullMockWasiHost {
    fn read_file(&mut self, abs_path: &str) -> Result<Vec<u8>, u16> {
        self.files.get(abs_path).cloned().ok_or(ERRNO_NOENT)
    }

    fn write_file(&mut self, abs_path: &str, data: &[u8]) -> Result<(), u16> {
        self.files.insert(String::from(abs_path), data.to_vec());
        Ok(())
    }

    fn stat_file(&mut self, abs_path: &str) -> Result<(u64, bool), u16> {
        if let Some(b) = self.files.get(abs_path) {
            Ok((b.len() as u64, false))
        } else if self.dirs.contains(abs_path) {
            Ok((0, true))
        } else {
            Err(ERRNO_NOENT)
        }
    }

    fn list_dir(&mut self, abs_path: &str) -> Result<Vec<WasiDirEntry>, u16> {
        if !self.dirs.contains(abs_path) {
            return Err(ERRNO_NOENT);
        }
        let prefix = if abs_path == "/" {
            String::from("/")
        } else {
            format!("{abs_path}/")
        };
        let mut out = Vec::new();
        let mut ino = 100u64;
        for d in &self.dirs {
            if let Some(rest) = d.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(WasiDirEntry {
                    name: String::from(rest),
                    ino,
                    is_dir: true,
                });
                ino += 1;
            }
        }
        for k in self.files.keys() {
            if let Some(rest) = k.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(WasiDirEntry {
                    name: String::from(rest),
                    ino,
                    is_dir: false,
                });
                ino += 1;
            }
        }
        Ok(out)
    }

    fn mkdir(&mut self, abs_path: &str) -> Result<(), u16> {
        self.dirs.insert(String::from(abs_path));
        Ok(())
    }

    fn unlink(&mut self, abs_path: &str) -> Result<(), u16> {
        self.files.remove(abs_path).map(|_| ()).ok_or(ERRNO_NOENT)
    }

    fn rmdir(&mut self, abs_path: &str) -> Result<(), u16> {
        if !self.dirs.contains(abs_path) {
            return Err(ERRNO_NOENT);
        }
        let prefix = format!("{abs_path}/");
        if self.files.keys().any(|k| k.starts_with(&prefix))
            || self.dirs.iter().any(|d| d.starts_with(&prefix))
        {
            return Err(ERRNO_NOTEMPTY);
        }
        self.dirs.remove(abs_path);
        Ok(())
    }

    fn rename(&mut self, old_abs: &str, new_abs: &str) -> Result<(), u16> {
        if let Some(bytes) = self.files.remove(old_abs) {
            self.files.insert(String::from(new_abs), bytes);
            return Ok(());
        }
        if self.dirs.remove(old_abs) {
            self.dirs.insert(String::from(new_abs));
            return Ok(());
        }
        Err(ERRNO_NOENT)
    }

    fn clock_monotonic_ns(&mut self) -> u64 {
        self.clock_ns += 50_000;
        self.clock_ns
    }

    fn clock_realtime_ns(&mut self) -> u64 {
        1_780_000_000_000_000_000
    }

    fn fill_random(&mut self, dst: &mut [u8]) -> Result<(), u16> {
        for b in dst {
            self.rng_seed = self
                .rng_seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1);
            *b = (self.rng_seed >> 32) as u8;
        }
        Ok(())
    }
}

#[test]
fn executes_real_rustc_wasm32_wasip1_rust_std_application_unmodified() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("repo root")
        .to_path_buf();
    let app_manifest = repo_root.join("examples/wasm-rust-notes/Cargo.toml");
    assert!(app_manifest.is_file(), "missing {}", app_manifest.display());

    // Check if `wasm32-wasip1` target is installed in this rustup toolchain.
    let installed = Command::new("rustup")
        .args(["target", "list", "--installed"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("wasm32-wasip1"))
        .unwrap_or(false);
    if !installed {
        return;
    }

    let wasm_target_dir = repo_root.join("target/wasm32-examples");
    let status = Command::new("cargo")
        .args([
            "build",
            "--manifest-path",
            app_manifest.to_str().unwrap(),
            "--target-dir",
            wasm_target_dir.to_str().unwrap(),
            "--target",
            "wasm32-wasip1",
            "--release",
        ])
        .status()
        .expect("invoke cargo for wasm32-wasip1");
    assert!(
        status.success(),
        "cargo build --target wasm32-wasip1 failed"
    );

    let wasm_path = wasm_target_dir.join("wasm32-wasip1/release/rustic-wasi-notes.wasm");
    let wasm_bytes = std::fs::read(&wasm_path).expect("read compiled wasm32-wasip1 binary");

    let host = FullMockWasiHost::new("/work");
    let outcome = run_wasi_module_with_env(
        &wasm_bytes,
        vec![String::from("rustic-wasi-notes"), String::from("m54check")],
        vec![
            String::from("PWD=/work"),
            String::from("USER=rustic"),
            String::from("MODE=verify"),
        ],
        String::from("/work"),
        true,
        10_000_000,
        host,
    )
    .expect("execute real rustc wasm32-wasip1 binary unmodified");

    let stdout = String::from_utf8_lossy(&outcome.stdout);
    let stderr = String::from_utf8_lossy(&outcome.stderr);
    assert_eq!(
        outcome.exit_code, 0,
        "non-zero exit: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("RUST_WASIP1_OK argc=2 tag=m54check user=rustic mode=verify math=452 f32=3 entries=final.txt escape_blocked=1"),
        "unexpected stdout: {stdout}"
    );
    assert!(
        outcome.fuel_used > 1_000 && outcome.fuel_used < 10_000_000,
        "unexpected fuel_used={}",
        outcome.fuel_used
    );
}
