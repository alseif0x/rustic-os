// SPDX-License-Identifier: Apache-2.0
//! RusticOS Self-Hosting Typed C-to-x86_64-ELF64 Compiler (`rcc` v2, `M82`).
//!
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` compiler executing natively inside
//! RusticOS Ring 3 over scoped `RBus` VFS grants. Compiles typed C source files
//! (headers, structs, pointers, arrays, globals) into strict W^X static `x86_64`
//! ELF64 executables runnable directly via `exec`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod codegen;
mod codegen_expr;
pub mod elf_emit;
pub mod lexer;
pub mod parser;
pub mod preproc;
pub mod types;

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

/// Summary of a successful C -> ELF64 compilation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompileOutput {
    pub elf_bytes: Vec<u8>,
    pub text_bytes: usize,
    pub rodata_bytes: usize,
    pub data_bytes: usize,
    pub bss_bytes: usize,
    pub function_count: usize,
}

/// Compiles self-contained C source text directly into a strict W^X `x86_64` RusticOS ELF64 binary.
pub fn compile_c_to_elf(source: &str) -> Result<CompileOutput, String> {
    compile_c_to_elf_with_resolver(source, "<input>", &mut preproc::NoopResolver)
}

/// Preprocesses and compiles C source text using `resolver` to load `#include "..."` headers.
pub fn compile_c_to_elf_with_resolver(
    source: &str,
    source_path: &str,
    resolver: &mut impl preproc::HeaderResolver,
) -> Result<CompileOutput, String> {
    let expanded = preproc::preprocess_with_resolver(source, source_path, resolver)?;
    let tokens = lexer::tokenize(&expanded)?;
    let ast = parser::parse(&tokens)?;
    let cg = codegen::generate(&ast)?;
    let elf_bytes = elf_emit::emit_elf64_sections(&cg.text, &cg.rodata, &cg.data, cg.bss_size);
    Ok(CompileOutput {
        elf_bytes,
        text_bytes: cg.text.len(),
        rodata_bytes: cg.rodata.len(),
        data_bytes: cg.data.len(),
        bss_bytes: cg.bss_size,
        function_count: cg.function_count,
    })
}

/// Parsed CLI invocation arguments (`src=/work/hello.c out=/work/hello.elf`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RccArgs {
    pub src_path: String,
    pub out_path: String,
}

impl RccArgs {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut src_path = None;
        let mut out_path = None;
        let tokens: Vec<&str> = raw.split_whitespace().collect();
        let mut idx = 0usize;
        while idx < tokens.len() {
            let tok = tokens[idx];
            if let Some(v) = tok.strip_prefix("src=") {
                src_path = Some(String::from(v));
            } else if let Some(v) = tok.strip_prefix("out=") {
                out_path = Some(String::from(v));
            } else if tok == "-o" {
                idx += 1;
                let Some(&next) = tokens.get(idx) else {
                    return Err("missing output path after -o");
                };
                out_path = Some(String::from(next));
            } else if src_path.is_none() {
                src_path = Some(String::from(tok));
            } else if out_path.is_none() {
                out_path = Some(String::from(tok));
            }
            idx += 1;
        }
        let src = src_path.ok_or("usage: cc <source.c> [-o <output.elf>]")?;
        if !src.starts_with('/') || src.contains("..") {
            return Err("source path must be canonical absolute path");
        }
        let out = out_path.unwrap_or_else(|| {
            let stem = src.strip_suffix(".c").unwrap_or(&src);
            format!("{stem}.elf")
        });
        if !out.starts_with('/') || out.contains("..") {
            return Err("output path must be canonical absolute path");
        }
        Ok(Self {
            src_path: src,
            out_path: out,
        })
    }
}

/// Abstract `RBus` transport used by [`run_compile_job`] so the CLI workflow is host-testable.
pub trait RccBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
}

struct RBusHeaderResolver<'a, B: RccBus> {
    bus: &'a mut B,
}

impl<B: RccBus> preproc::HeaderResolver for RBusHeaderResolver<'_, B> {
    fn read_header(&mut self, path: &str) -> Option<String> {
        if !path.starts_with('/') || path.contains("..") {
            return None;
        }
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("read"),
            resource: String::from(path),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = self.bus.call(&req).ok()?;
        if resp.status.is_err() {
            return None;
        }
        match resp.payload.get("content") {
            Some(Value::Bytes(b)) => core::str::from_utf8(b).ok().map(String::from),
            Some(Value::Str(s)) => Some(s.clone()),
            _ => None,
        }
    }
}

/// Reads `args.src_path` (plus any `#include "..."` headers) over scoped `RBus` VFS,
/// compiles it to strict W^X ELF64, and writes `args.out_path`.
pub fn run_compile_job(bus: &mut impl RccBus, args: &RccArgs) -> Result<String, String> {
    let read_req = CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: args.src_path.clone(),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let read_resp = bus
        .call(&read_req)
        .map_err(|e| format!("rcc: failed to read {}: {e:?}", args.src_path))?;
    if let Err(err) = read_resp.status {
        return Err(format!("rcc: read {} denied: {:?}", args.src_path, err));
    }
    let src_bytes: Vec<u8> = match read_resp.payload.get("content") {
        Some(Value::Bytes(b)) => b.clone(),
        Some(Value::Str(s)) => s.as_bytes().to_vec(),
        _ => {
            return Err(format!(
                "rcc: missing content payload for {}",
                args.src_path
            ));
        }
    };
    let source = core::str::from_utf8(&src_bytes)
        .map_err(|_| format!("rcc: {} is not valid UTF-8", args.src_path))?;

    let mut header_resolver = RBusHeaderResolver { bus };
    let compiled = compile_c_to_elf_with_resolver(source, &args.src_path, &mut header_resolver)?;

    let write_req = CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: args.out_path.clone(),
        args: vec![(
            String::from("content"),
            Value::Bytes(compiled.elf_bytes.clone()),
        )],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let write_resp = bus
        .call(&write_req)
        .map_err(|e| format!("rcc: failed to write {}: {e:?}", args.out_path))?;
    if let Err(err) = write_resp.status {
        return Err(format!("rcc: write {} denied: {:?}", args.out_path, err));
    }

    Ok(format!(
        "rcc ok: {} -> {} ({} bytes, funcs={}, text={}B, rodata={}B, data={}B, bss={}B)\n",
        args.src_path,
        args.out_path,
        compiled.elf_bytes.len(),
        compiled.function_count,
        compiled.text_bytes,
        compiled.rodata_bytes,
        compiled.data_bytes,
        compiled.bss_bytes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{boxed::Box, collections::BTreeMap};
    use rustic_kernel::process::elf::Image;
    use types::{CType, TypeTable, is_char};

    struct MapResolver(BTreeMap<String, String>);

    impl preproc::HeaderResolver for MapResolver {
        fn read_header(&mut self, path: &str) -> Option<String> {
            self.0.get(path).cloned()
        }
    }

    #[test]
    fn compiles_recursive_c_program_into_kernel_validated_wx_elf64() {
        let src = r#"
            #include <rustic_libc.h>
            #define TARGET 10

            int fib(int n) {
                if (n <= 1) {
                    return n;
                }
                return fib(n - 1) + fib(n - 2);
            }

            int main(void) {
                int sum = 0;
                for (int i = 1; i <= 5; i += 1) {
                    sum += i;
                }
                puts("Hello from self-hosted RusticOS rcc!");
                print("fib(10)=");
                print_int(fib(TARGET));
                print(" sum=");
                print_int(sum);
                puts("");
                return 0;
            }
        "#;
        let out = compile_c_to_elf(src).expect("compile recursive C program");
        assert_eq!(out.function_count, 2);
        assert!(out.text_bytes > 100);
        assert!(out.rodata_bytes > 30);
        assert_eq!(out.data_bytes, 0);
        assert_eq!(out.bss_bytes, 0);

        // Validate emitted ELF64 directly with RusticOS's real Ring-0 ELF64 W^X parser!
        let parsed = Image::parse(&out.elf_bytes).expect("kernel ELF64 W^X parse must succeed");
        assert_eq!(parsed.entry(), codegen::TEXT_VADDR);
        assert_eq!(parsed.segments().len(), 2);
        assert!(parsed.segments()[0].executable && !parsed.segments()[0].writable);
        assert!(!parsed.segments()[1].executable && !parsed.segments()[1].writable);
    }

    #[test]
    fn parses_cli_args_and_rejects_path_traversal() {
        let a = RccArgs::parse("src=/work/hi.c out=/work/hi.elf").unwrap();
        assert_eq!(a.src_path, "/work/hi.c");
        assert_eq!(a.out_path, "/work/hi.elf");

        let b = RccArgs::parse("/work/demo.c -o /work/demo.elf").unwrap();
        assert_eq!(b.src_path, "/work/demo.c");
        assert_eq!(b.out_path, "/work/demo.elf");

        let c = RccArgs::parse("/work/demo.c").unwrap();
        assert_eq!(c.out_path, "/work/demo.elf");

        assert!(RccArgs::parse("/work/../etc/passwd").is_err());
        assert!(RccArgs::parse("relative.c").is_err());
    }

    #[test]
    fn rejects_undefined_variable_and_missing_main() {
        assert!(compile_c_to_elf("int helper(void) { return 1; }").is_err());
        assert!(compile_c_to_elf("int main(void) { return ghost; }").is_err());
    }

    #[test]
    fn rcc_compile_job_reads_and_writes_elf_via_scoped_rbus() {
        struct MockBus {
            written_path: String,
            written_bytes: Vec<u8>,
        }
        impl RccBus for MockBus {
            fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
                match (req.service.as_str(), req.action.as_str()) {
                    ("vfs", "read") => Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("content"),
                            Value::Str(String::from("int main(void) { puts(\"ok\"); return 0; }")),
                        )]),
                        audit_seq: 1,
                    }),
                    ("vfs", "write") => {
                        self.written_path = req.resource.clone();
                        if let Some(Value::Bytes(b)) = req.arg("content") {
                            self.written_bytes = b.clone();
                        }
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Null,
                            audit_seq: 2,
                        })
                    }
                    _ => Err(RBusError::Unsupported),
                }
            }
        }
        let mut bus = MockBus {
            written_path: String::new(),
            written_bytes: Vec::new(),
        };
        let args = RccArgs::parse("/work/t.c -o /work/t.elf").unwrap();
        let msg = run_compile_job(&mut bus, &args).unwrap();
        assert!(msg.contains("rcc ok: /work/t.c -> /work/t.elf"));
        assert_eq!(bus.written_path, "/work/t.elf");
        assert!(Image::parse(&bus.written_bytes).is_ok());
    }

    #[test]
    fn type_table_computes_aligned_struct_layouts_and_strides() {
        let mut tt = TypeTable::new();
        let def = tt
            .register_struct(
                String::from("Point"),
                &[
                    (String::from("tag"), CType::Char),
                    (String::from("x"), CType::Int),
                    (String::from("y"), CType::Long),
                    (String::from("tail"), CType::Char),
                ],
            )
            .expect("register Point");
        // tag@0 (1B), pad 7B, x@8 (8B), y@16 (8B), tail@24 (1B) -> rounded to 32B.
        assert_eq!(def.size, 32);
        assert_eq!(tt.field_info("Point", "tag").unwrap(), (0, CType::Char));
        assert_eq!(tt.field_info("Point", "x").unwrap(), (8, CType::Int));
        assert_eq!(tt.field_info("Point", "y").unwrap(), (16, CType::Long));
        assert_eq!(tt.field_info("Point", "tail").unwrap(), (24, CType::Char));
        assert_eq!(
            tt.sizeof(&CType::Struct(String::from("Point"))).unwrap(),
            32
        );
        assert_eq!(
            tt.stride(&CType::Ptr(Box::new(CType::Struct(String::from("Point")))))
                .unwrap(),
            32
        );
        assert_eq!(
            tt.stride(&CType::Array(Box::new(CType::Char), 16)).unwrap(),
            1
        );
        assert!(is_char(&CType::Char));
        assert!(!TypeTable::is_char(&CType::Int));

        // Self-referential pointer field works cleanly.
        tt.register_struct(
            String::from("Node"),
            &[
                (String::from("val"), CType::Int),
                (
                    String::from("next"),
                    CType::Ptr(Box::new(CType::Struct(String::from("Node")))),
                ),
            ],
        )
        .expect("self-referential struct pointer");
        assert_eq!(tt.sizeof(&CType::Struct(String::from("Node"))).unwrap(), 16);
    }

    #[test]
    fn preprocessor_handles_includes_conditionals_cycles_and_max_depth() {
        let mut files = BTreeMap::new();
        files.insert(
            String::from("/work/defs.h"),
            String::from(
                "#ifndef DEFS_H\n#define DEFS_H\n#define BASE 100\n#include \"sys.h\"\n#endif\n",
            ),
        );
        files.insert(
            String::from("/include/sys.h"),
            String::from("#define BONUS 23\n"),
        );
        files.insert(
            String::from("/work/a.h"),
            String::from("#include \"b.h\"\n"),
        );
        files.insert(
            String::from("/work/b.h"),
            String::from("#include \"a.h\"\n"),
        );
        for d in 0..=9 {
            files.insert(
                format!("/work/d{d}.h"),
                format!("#include \"d{}.h\"\n", d + 1),
            );
        }
        files.insert(String::from("/work/d10.h"), String::from("#define END 1\n"));

        let mut resolver = MapResolver(files);
        let src = r#"
            #include <rustic_libc.h>
            #include "defs.h"
            #ifdef DEFS_H
            #define PICK BASE
            #else
            #define PICK 0
            #endif
            int x = PICK + BONUS;
        "#;
        let out = preproc::preprocess_with_resolver(src, "/work/app.c", &mut resolver)
            .expect("preprocess relative + /include fallback");
        assert!(out.contains("int x = 100 + 23;"));

        // Cycle detection
        let cyc =
            preproc::preprocess_with_resolver("#include \"a.h\"\n", "/work/app.c", &mut resolver);
        assert!(cyc.unwrap_err().contains("cycle"));

        // Depth > MAX_INCLUDE_DEPTH (8) rejected
        let deep =
            preproc::preprocess_with_resolver("#include \"d0.h\"\n", "/work/app.c", &mut resolver);
        assert!(deep.unwrap_err().contains("max #include depth"));
    }

    #[test]
    fn compiles_typed_v2_c_program_into_three_segment_kernel_validated_wx_elf64() {
        let mut files = BTreeMap::new();
        files.insert(
            String::from("/work/defs.h"),
            String::from(
                r#"
                #ifndef DEFS_H
                #define DEFS_H
                #define ARR_LEN 4
                #define ENABLE_BONUS
                struct Point {
                    char tag;
                    int x;
                    int y;
                };
                int sum_point(struct Point *p);
                #endif
                "#,
            ),
        );
        let mut resolver = MapResolver(files);

        let src = r#"
            #include <rustic_libc.h>
            #include "defs.h"

            int g_seed = 42;
            int g_tbl[3] = { 10, 20, 30 };
            char g_flag = 'R';
            int g_bss_acc;
            char g_bss_buf[16];
            struct Point g_pt;

            int sum_array(int *a, int n) {
                int total = 0;
                int *p = a;
                int *end = a + n;
                while (p < end) {
                    total += *p++;
                }
                return total + (int)(end - a);
            }

            int sum_point(struct Point *p) {
                p->x++;
                ++p->y;
                return p->x + p->y + (int)p->tag;
            }

            int main(void) {
                int arr[ARR_LEN];
                for (int i = 0; i < ARR_LEN; i++) {
                    arr[i] = g_seed + i;
                }
                char msg[8];
                msg[0] = g_flag;
                msg[1] = (char)('0' + 2);
                msg[2] = '\0';
                puts("rcc v2 ok");
                puts(msg);
                print_char('\n');

                struct Point pt;
                pt.tag = 'P';
                pt.x = 5;
                pt.y = 7;
                struct Point *pp = &pt;
                g_pt = pt;

                int sp = sum_point(pp);
                int sa = sum_array(arr, ARR_LEN);
                long sz_pt = sizeof(struct Point);
                long sz_arr = sizeof(arr);

                #ifdef ENABLE_BONUS
                g_bss_acc = (sp > 0 ? sp : 0) + sa + g_tbl[2] + (int)sz_pt + (int)sz_arr;
                #else
                g_bss_acc = 0;
                #endif
                g_bss_buf[0] = (char)g_bss_acc;
                g_bss_acc--;
                --g_bss_acc;
                print_int(g_bss_acc);
                return g_bss_acc == 0 ? 1 : 0;
            }
        "#;

        let out = compile_c_to_elf_with_resolver(src, "/work/demo.c", &mut resolver)
            .expect("compile full typed v2 C program");
        assert_eq!(out.function_count, 3);
        assert!(out.text_bytes > 200);
        // `.data`: g_seed(8) + g_tbl(24) + g_flag(1) = 33 bytes
        assert_eq!(out.data_bytes, 33);
        // `.bss`: pad 7B to align g_bss_acc(8) + g_bss_buf(16) + g_pt(24) = 55 bytes
        assert_eq!(out.bss_bytes, 55);

        let parsed = Image::parse(&out.elf_bytes).expect("kernel ELF64 W^X 3-segment parse");
        assert_eq!(parsed.entry(), codegen::TEXT_VADDR);
        assert!(out.rodata_bytes > 0);
        assert_eq!(parsed.segments().len(), 3);
        let seg_text = parsed.segments()[0];
        let seg_ro = parsed.segments()[1];
        let seg_rw = parsed.segments()[2];
        assert!(seg_text.executable && !seg_text.writable);
        assert!(!seg_ro.executable && !seg_ro.writable);
        assert!(!seg_rw.executable && seg_rw.writable);
        assert_eq!(seg_rw.file_size, out.data_bytes);
        assert_eq!(seg_rw.memory_size as usize, out.data_bytes + out.bss_bytes);

        // Verify initialized `.data` bytes inside the ELF image (`g_seed = 42`, `g_tbl = [10,20,30]`, `g_flag = 'R'`).
        let data_slice = &out.elf_bytes[seg_rw.offset..seg_rw.offset + seg_rw.file_size];
        assert_eq!(&data_slice[0..8], &42i64.to_le_bytes());
        assert_eq!(&data_slice[8..16], &10i64.to_le_bytes());
        assert_eq!(&data_slice[16..24], &20i64.to_le_bytes());
        assert_eq!(&data_slice[24..32], &30i64.to_le_bytes());
        assert_eq!(data_slice[32], b'R');
    }

    #[test]
    fn compiles_three_segment_rx_ro_rw_and_bss_only_elfs_strict_wx() {
        let src_3seg = r#"
            #include <rustic_libc.h>
            struct Pair { int a; int b; };
            int g_init = 7;
            struct Pair g_zero;
            int main(void) {
                puts("three segments!");
                g_zero.a = g_init;
                g_zero.b = sizeof(struct Pair);
                print_int(g_zero.a + g_zero.b);
                return 0;
            }
        "#;
        let out3 = compile_c_to_elf(src_3seg).expect("compile 3-segment program");
        assert!(out3.rodata_bytes > 0);
        assert_eq!(out3.data_bytes, 8);
        assert_eq!(out3.bss_bytes, 16);
        let parsed3 = Image::parse(&out3.elf_bytes).expect("3-segment ELF64 W^X parse");
        assert_eq!(parsed3.segments().len(), 3);
        // Segment 0: .text (RX)
        assert!(parsed3.segments()[0].executable && !parsed3.segments()[0].writable);
        // Segment 1: .rodata (RO)
        assert!(!parsed3.segments()[1].executable && !parsed3.segments()[1].writable);
        // Segment 2: .data + .bss (RW, strictly non-executable)
        assert!(!parsed3.segments()[2].executable && parsed3.segments()[2].writable);
        assert_eq!(parsed3.segments()[2].file_size, 8);
        assert_eq!(parsed3.segments()[2].memory_size, 24);

        // Pure `.bss`-only global (no `.rodata`, no `.data`) -> 2 segments: RX + RW (filesz=0, memsz=8).
        let src_bss = "int g_only_bss; int main(void) { g_only_bss = 9; return g_only_bss; }";
        let out_bss = compile_c_to_elf(src_bss).expect("compile bss-only program");
        assert_eq!(out_bss.rodata_bytes, 0);
        assert_eq!(out_bss.data_bytes, 0);
        assert_eq!(out_bss.bss_bytes, 8);
        let parsed_bss = Image::parse(&out_bss.elf_bytes).expect("bss-only ELF64 W^X parse");
        assert_eq!(parsed_bss.segments().len(), 2);
        assert!(parsed_bss.segments()[0].executable && !parsed_bss.segments()[0].writable);
        assert!(!parsed_bss.segments()[1].executable && parsed_bss.segments()[1].writable);
        assert_eq!(parsed_bss.segments()[1].file_size, 0);
        assert_eq!(parsed_bss.segments()[1].memory_size, 8);
    }

    #[test]
    fn rcc_compile_job_resolves_headers_over_scoped_rbus() {
        struct MultiFileBus {
            files: BTreeMap<String, String>,
            written: Vec<u8>,
        }
        impl RccBus for MultiFileBus {
            fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
                match (req.service.as_str(), req.action.as_str()) {
                    ("vfs", "read") => {
                        if let Some(content) = self.files.get(&req.resource) {
                            Ok(CallResponse {
                                status: Ok(()),
                                new_version: None,
                                payload: Value::Map(vec![(
                                    String::from("content"),
                                    Value::Str(content.clone()),
                                )]),
                                audit_seq: 1,
                            })
                        } else {
                            Ok(CallResponse {
                                status: Err(RBusError::NotFound),
                                new_version: None,
                                payload: Value::Null,
                                audit_seq: 1,
                            })
                        }
                    }
                    ("vfs", "write") => {
                        if let Some(Value::Bytes(b)) = req.arg("content") {
                            self.written = b.clone();
                        }
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Null,
                            audit_seq: 2,
                        })
                    }
                    _ => Err(RBusError::Unsupported),
                }
            }
        }
        let mut files = BTreeMap::new();
        files.insert(
            String::from("/work/defs.h"),
            String::from("struct Vec2 { int x; int y; };\n#define INIT_X 11\n"),
        );
        files.insert(
            String::from("/include/extra.h"),
            String::from("#define INIT_Y 31\n"),
        );
        files.insert(
            String::from("/work/app.c"),
            String::from(
                r#"
                #include "defs.h"
                #include "extra.h"
                int g_val = INIT_X;
                struct Vec2 g_vec;
                int main(void) {
                    puts("rbus include ok");
                    g_vec.x = g_val;
                    g_vec.y = INIT_Y;
                    return g_vec.x + g_vec.y - 42;
                }
                "#,
            ),
        );
        let mut bus = MultiFileBus {
            files,
            written: Vec::new(),
        };
        let args = RccArgs::parse("/work/app.c -o /work/app.elf").unwrap();
        let summary = run_compile_job(&mut bus, &args).expect("rbus compile with #include");
        assert!(summary.contains("rcc ok: /work/app.c -> /work/app.elf"));
        assert!(summary.contains("data=8B, bss=16B"));
        let parsed = Image::parse(&bus.written).expect("rbus-compiled 3-segment ELF64 W^X parse");
        assert_eq!(parsed.segments().len(), 3);
    }

    #[test]
    fn compiles_nested_structs_pointer_diff_and_multilevel_pointers() {
        let src = r#"
            struct Point { char tag; int x; int y; };
            struct Rect { struct Point tl; struct Point br; };
            char g_msg[16] = "abc";
            struct Point g_pts[3];

            int main(void) {
                struct Point pts[3];
                pts[2].x = 30;
                struct Point *p0 = pts;
                struct Point *p2 = 2 + pts;
                long diff = p2 - p0;
                struct Rect r;
                r.tl.x = 3;
                r.br.y = 12;
                struct Rect *rp = &r;
                int val = 10;
                int *pv = &val;
                int **ppv = &pv;
                **ppv += (int)diff + rp->br.y + (int)g_msg[0] + (int)sizeof(struct Rect);
                g_pts[1] = pts[2];
                return val + g_pts[1].x;
            }
        "#;
        let out = compile_c_to_elf(src).expect("compile nested structs and pointer arithmetic");
        assert_eq!(out.data_bytes, 16);
        assert_eq!(out.bss_bytes, 72);
        let parsed = Image::parse(&out.elf_bytes).expect("ELF64 W^X parse");
        assert_eq!(parsed.segments().len(), 2);
        assert!(parsed.segments()[0].executable && !parsed.segments()[0].writable);
        assert!(!parsed.segments()[1].executable && parsed.segments()[1].writable);
    }
}
