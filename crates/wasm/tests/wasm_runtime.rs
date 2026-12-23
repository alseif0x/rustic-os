// SPDX-License-Identifier: Apache-2.0
//! Host integration tests for `crates/wasm`: WebAssembly 1.0 interpreter,
//! fuel/memory trap containment, WASI capability confinement, and real
//! `clang --target=wasm32` C11 compilation interop.

use std::collections::BTreeMap;
use std::process::Command;

use rustic_wasm::{
    DEFAULT_FUEL, ERRNO_ACCES, ERRNO_NOENT, Instance, Module, NoopHost, Trap, Val, WasiHost,
    WasmError, resolve_wasi_path, run_wasi_module,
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

fn enc_str(s: &str, out: &mut Vec<u8>) {
    uleb(s.len() as u32, out);
    out.extend_from_slice(s.as_bytes());
}

fn build_module(sections: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    for (id, payload) in sections {
        section(*id, payload, &mut out);
    }
    out
}

#[test]
fn executes_recursive_fibonacci_and_bulk_memory_copy_fill() {
    // Type 0: (i32) -> (i32)
    // Func 0 (`fib`): if n <= 1 return n else fib(n-1) + fib(n-2)
    // Func 1 (`mem_test`): memory.fill(0, 0x41, 4); memory.copy(16, 0, 4); return i32.load(16)
    let mut types = vec![2]; // 2 types
    types.extend_from_slice(&[0x60, 1, 0x7f, 1, 0x7f]); // (i32) -> i32
    types.extend_from_slice(&[0x60, 0, 1, 0x7f]); // () -> i32

    let funcs = vec![2, 0, 1];
    let mems = vec![1, 0x00, 1]; // 1 page min

    let mut exports = vec![2];
    enc_str("fib", &mut exports);
    exports.extend_from_slice(&[0x00, 0]);
    enc_str("mem_test", &mut exports);
    exports.extend_from_slice(&[0x00, 1]);

    // fib body:
    // local.get 0; i32.const 1; i32.le_s; if (i32) local.get 0 else
    //   local.get 0; i32.const 1; i32.sub; call 0;
    //   local.get 0; i32.const 2; i32.sub; call 0; i32.add
    // end; end
    let fib_code = vec![
        0x00, // 0 local decls
        0x20, 0, 0x41, 1, 0x4c, 0x04, 0x7f, 0x20, 0, 0x05, 0x20, 0, 0x41, 1, 0x6b, 0x10, 0, 0x20,
        0, 0x41, 2, 0x6b, 0x10, 0, 0x6a, 0x0b, 0x0b,
    ];
    // mem_test body (signed LEB128 for +0x41 = [0xc1, 0x00]):
    // i32.const 0; i32.const 0x41; i32.const 4; memory.fill(0)
    // i32.const 16; i32.const 0; i32.const 4; memory.copy(0, 0)
    // i32.const 16; i32.load(2, 0); end
    let mem_code = vec![
        0x00, 0x41, 0, 0x41, 0xc1, 0x00, 0x41, 4, 0xfc, 11, 0, 0x41, 16, 0x41, 0, 0x41, 4, 0xfc,
        10, 0, 0, 0x41, 16, 0x28, 2, 0, 0x0b,
    ];

    let mut code = vec![2];
    uleb(fib_code.len() as u32, &mut code);
    code.extend_from_slice(&fib_code);
    uleb(mem_code.len() as u32, &mut code);
    code.extend_from_slice(&mem_code);

    let wasm = build_module(&[(1, types), (3, funcs), (5, mems), (7, exports), (10, code)]);
    let module = Module::parse(&wasm).unwrap();
    let mut host = NoopHost;
    let mut inst = Instance::instantiate(&module, DEFAULT_FUEL, &mut host).unwrap();

    let res = inst.call_export("fib", &[Val::I32(10)], &mut host).unwrap();
    assert_eq!(res, vec![Val::I32(55)]);

    let m = inst.call_export("mem_test", &[], &mut host).unwrap();
    assert_eq!(m, vec![Val::I32(0x4141_4141)]);
}

#[test]
fn traps_on_infinite_loop_fuel_and_oob_memory() {
    let types = vec![1, 0x60, 0, 0];
    let funcs = vec![2, 0, 0];
    let mems = vec![1, 0x00, 1];
    let mut exports = vec![2];
    enc_str("spin", &mut exports);
    exports.extend_from_slice(&[0x00, 0]);
    enc_str("oob", &mut exports);
    exports.extend_from_slice(&[0x00, 1]);

    // spin: loop (empty) br 0 end end
    let spin_code = vec![0x00, 0x03, 0x40, 0x0c, 0, 0x0b, 0x0b];
    // oob: i32.const 70000; i32.load; drop; end
    let mut oob_code = vec![0x00, 0x41];
    // 70000 signed LEB128 = [0xf0, 0xa2, 0x04]
    oob_code.extend_from_slice(&[0xf0, 0xa2, 0x04, 0x28, 2, 0, 0x1a, 0x0b]);

    let mut code = vec![2];
    uleb(spin_code.len() as u32, &mut code);
    code.extend_from_slice(&spin_code);
    uleb(oob_code.len() as u32, &mut code);
    code.extend_from_slice(&oob_code);

    let wasm = build_module(&[(1, types), (3, funcs), (5, mems), (7, exports), (10, code)]);
    let module = Module::parse(&wasm).unwrap();
    let mut host = NoopHost;
    let mut inst = Instance::instantiate(&module, 500, &mut host).unwrap();

    assert_eq!(
        inst.call_export("spin", &[], &mut host),
        Err(Trap::OutOfFuel)
    );

    let mut inst2 = Instance::instantiate(&module, 500, &mut host).unwrap();
    assert_eq!(
        inst2.call_export("oob", &[], &mut host),
        Err(Trap::MemoryOutOfBounds)
    );
}

#[derive(Default)]
struct MockWasiHost {
    files: BTreeMap<String, Vec<u8>>,
    allowed_prefix: String,
    allow_write: bool,
}

impl WasiHost for MockWasiHost {
    fn read_file(&mut self, abs_path: &str) -> Result<Vec<u8>, u16> {
        if !abs_path.starts_with(&self.allowed_prefix) {
            return Err(ERRNO_ACCES);
        }
        self.files.get(abs_path).cloned().ok_or(ERRNO_NOENT)
    }

    fn write_file(&mut self, abs_path: &str, data: &[u8]) -> Result<(), u16> {
        if !self.allow_write || !abs_path.starts_with(&self.allowed_prefix) {
            return Err(ERRNO_ACCES);
        }
        self.files.insert(String::from(abs_path), data.to_vec());
        Ok(())
    }

    fn clock_monotonic_ns(&mut self) -> u64 {
        123_456_789
    }

    fn clock_realtime_ns(&mut self) -> u64 {
        1_750_000_000_000_000_000
    }

    fn fill_random(&mut self, dst: &mut [u8]) -> Result<(), u16> {
        for (i, b) in dst.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        Ok(())
    }
}

#[test]
fn wasi_path_confinement_blocks_traversal_and_executes_fd_write_and_file_io() {
    assert_eq!(
        resolve_wasi_path("/work", "note.txt"),
        Ok(String::from("/work/note.txt"))
    );
    assert_eq!(
        resolve_wasi_path("/work", "./sub/file.txt"),
        Ok(String::from("/work/sub/file.txt"))
    );
    assert_eq!(
        resolve_wasi_path("/work", "../etc/passwd"),
        Err(ERRNO_ACCES)
    );
    assert_eq!(
        resolve_wasi_path("/work", "/vault/key.txt"),
        Err(ERRNO_ACCES)
    );
    assert_eq!(resolve_wasi_path("/work", "a/../b"), Err(ERRNO_ACCES));

    // Build a minimal WASI module that imports:
    //   0: fd_write(i32, i32, i32, i32) -> i32
    //   1: path_open(i32, i32, i32, i32, i32, i64, i64, i32, i32) -> i32
    //   2: proc_exit(i32) -> ()
    // And exports `_start` + `memory`:
    //   - Writes "hello-wasi\n" to fd 1 (stdout)
    //   - Attempts `path_open(3, 0, "../etc/shadow", ...)` -> stores errno at addr 500 (must be ERRNO_ACCES = 2)
    //   - Calls `path_open(3, 0, "out.txt", CREAT|TRUNC, WRITE, ...)` -> writes "ok\n" -> proc_exit(errno_from_escape)
    let mut types = vec![4];
    types.extend_from_slice(&[0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]); // 0: fd_write
    types.extend_from_slice(&[
        0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f,
    ]); // 1: path_open
    types.extend_from_slice(&[0x60, 1, 0x7f, 0]); // 2: proc_exit
    types.extend_from_slice(&[0x60, 0, 0]); // 3: _start

    let mut imports = vec![3];
    for (name, ty) in [("fd_write", 0u8), ("path_open", 1u8), ("proc_exit", 2u8)] {
        enc_str("wasi_snapshot_preview1", &mut imports);
        enc_str(name, &mut imports);
        imports.extend_from_slice(&[0x00, ty]);
    }

    let funcs = vec![1, 3]; // 1 defined func (`_start`) of type 3
    let mems = vec![1, 0x00, 1];

    let mut exports = vec![2];
    enc_str("_start", &mut exports);
    exports.extend_from_slice(&[0x00, 3]);
    enc_str("memory", &mut exports);
    exports.extend_from_slice(&[0x02, 0]);

    // Data layout in page 0:
    //   0..11:  "hello-wasi\n" (11 bytes)
    //   16..24: iov { ptr=0, len=11 }
    //   32..45: "../etc/shadow" (13 bytes)
    //   48..55: "out.txt" (7 bytes)
    //   64..72: iov { ptr=0, len=11 }
    //   100:    nwritten / opened_fd scratch
    let mut data_sec = vec![3];
    // seg 0 at offset 0: "hello-wasi\n" + pad + iov(0, 11)
    let mut seg0 = b"hello-wasi\n\0\0\0\0\0".to_vec();
    seg0.extend_from_slice(&0u32.to_le_bytes());
    seg0.extend_from_slice(&11u32.to_le_bytes());
    data_sec.extend_from_slice(&[0x00, 0x41, 0, 0x0b]);
    uleb(seg0.len() as u32, &mut data_sec);
    data_sec.extend_from_slice(&seg0);
    // seg 1 at offset 32: "../etc/shadow"
    let bad_path = b"../etc/shadow";
    data_sec.extend_from_slice(&[0x00, 0x41, 32, 0x0b]);
    uleb(bad_path.len() as u32, &mut data_sec);
    data_sec.extend_from_slice(bad_path);
    // seg 2 at offset 48: "out.txt"
    let good_path = b"out.txt";
    data_sec.extend_from_slice(&[0x00, 0x41, 48, 0x0b]);
    uleb(good_path.len() as u32, &mut data_sec);
    data_sec.extend_from_slice(good_path);

    // _start body (1 i32 local: local 0 = escape_errno, local 1 = opened_fd):
    let mut body = vec![0x01, 0x02, 0x7f];
    // fd_write(1, 16, 1, 100); drop
    body.extend_from_slice(&[0x41, 1, 0x41, 16, 0x41, 1, 0x41, 0xe4, 0x00, 0x10, 0, 0x1a]);
    // path_open(3, 0, 32, 13, 0, 2, 2, 0, 104) -> local.set 0
    body.extend_from_slice(&[
        0x41, 3, 0x41, 0, 0x41, 32, 0x41, 13, 0x41, 0, 0x42, 2, 0x42, 2, 0x41, 0, 0x41, 0xe8, 0x00,
        0x10, 1, 0x21, 0,
    ]);
    // path_open(3, 0, 48, 7, 9 (CREAT|TRUNC), 64 (WRITE), 64, 0, 108) -> if == 0 { fd_write(mem[108], 16, 1, 100) }
    body.extend_from_slice(&[
        0x41, 3, 0x41, 0, 0x41, 48, 0x41, 7, 0x41, 9, 0x42, 0xc0, 0x00, 0x42, 0xc0, 0x00, 0x41, 0,
        0x41, 0xec, 0x00, 0x10, 1, 0x45, // == 0
        0x04, 0x40, // if
        0x41, 0xec, 0x00, 0x28, 2, 0, // load opened_fd
        0x41, 16, 0x41, 1, 0x41, 0xe4, 0x00, 0x10, 0, 0x1a, // fd_write
        0x0b, // end if
    ]);
    // proc_exit(local.get 0)
    body.extend_from_slice(&[0x20, 0, 0x10, 2, 0x0b]);

    let mut code = vec![1];
    uleb(body.len() as u32, &mut code);
    code.extend_from_slice(&body);

    let wasm = build_module(&[
        (1, types),
        (2, imports),
        (3, funcs),
        (5, mems),
        (7, exports),
        (10, code),
        (11, data_sec),
    ]);

    // 1. With write enabled in `/work`: escape fails with ERRNO_ACCES (2), `out.txt` succeeds!
    let mut host = MockWasiHost {
        files: BTreeMap::new(),
        allowed_prefix: String::from("/work"),
        allow_write: true,
    };
    let out = run_wasi_module(
        &wasm,
        vec![String::from("demo.wasm")],
        String::from("/work"),
        true,
        DEFAULT_FUEL,
        host,
    )
    .unwrap();
    assert_eq!(out.exit_code, u32::from(ERRNO_ACCES));
    assert_eq!(out.stdout, b"hello-wasi\n");

    // 2. With write disabled (`allow_write = false`): file write is refused without panicking.
    host = MockWasiHost {
        files: BTreeMap::new(),
        allowed_prefix: String::from("/work"),
        allow_write: false,
    };
    let ro_out = run_wasi_module(
        &wasm,
        vec![String::from("demo.wasm")],
        String::from("/work"),
        false,
        DEFAULT_FUEL,
        host,
    )
    .unwrap();
    assert_eq!(ro_out.exit_code, u32::from(ERRNO_ACCES));
    assert_eq!(ro_out.stdout, b"hello-wasi\n");
}

#[test]
fn runs_real_clang_compiled_c11_wasi_module_when_toolchain_available() {
    let has_clang = Command::new("clang")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let has_wasm_ld = Command::new("wasm-ld")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_clang || !has_wasm_ld {
        return;
    }

    let tmp = std::env::temp_dir().join("rustic-wasm-c11-test");
    let _ = std::fs::create_dir_all(&tmp);
    let src_path = tmp.join("app.c");
    let wasm_path = tmp.join("app.wasm");

    let c_src = r#"
typedef unsigned int u32;
typedef unsigned long long u64;
struct iovec { u32 ptr; u32 len; };

__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_write")))
extern u32 wasi_fd_write(u32 fd, const struct iovec *iovs, u32 iovs_len, u32 *nwritten);

__attribute__((import_module("wasi_snapshot_preview1"), import_name("proc_exit")))
extern void wasi_proc_exit(u32 code);

static u32 fib(u32 n) {
    u32 a = 0, b = 1;
    for (u32 i = 0; i < n; i++) {
        u32 t = a + b;
        a = b;
        b = t;
    }
    return a;
}

__attribute__((export_name("_start")))
void _start(void) {
    u32 f = fib(12); // 144
    char msg[16] = "C11 fib12=144\n";
    if (f != 144) {
        msg[10] = 'X';
    }
    struct iovec iv = { (u32)(unsigned long)msg, 14 };
    u32 nw = 0;
    wasi_fd_write(1, &iv, 1, &nw);
    wasi_proc_exit(f == 144 ? 0 : 1);
}
"#;
    std::fs::write(&src_path, c_src).unwrap();

    let status = Command::new("clang")
        .args([
            "--target=wasm32",
            "-O2",
            "-nostdlib",
            "-Wl,--no-entry",
            "-Wl,--export=_start",
            "-Wl,--allow-undefined",
            "-o",
        ])
        .arg(&wasm_path)
        .arg(&src_path)
        .status()
        .unwrap();
    assert!(status.success(), "clang --target=wasm32 compilation failed");

    let wasm_bytes = std::fs::read(&wasm_path).unwrap();
    let _ = std::fs::remove_dir_all(&tmp);

    let host = MockWasiHost {
        files: BTreeMap::new(),
        allowed_prefix: String::from("/work"),
        allow_write: false,
    };
    let outcome = run_wasi_module(
        &wasm_bytes,
        vec![String::from("app.wasm")],
        String::from("/work"),
        false,
        DEFAULT_FUEL,
        host,
    )
    .unwrap();
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.stdout, b"C11 fib12=144\n");
    assert!(outcome.fuel_used > 10);

    // Ensure invalid magic is rejected cleanly.
    assert!(matches!(
        run_wasi_module(
            b"not-wasm",
            vec![],
            String::from("/work"),
            false,
            100,
            MockWasiHost::default()
        ),
        Err(WasmError::Decode(_))
    ));
}
