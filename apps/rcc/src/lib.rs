// SPDX-License-Identifier: Apache-2.0
//! RusticOS Self-Hosting C-to-x86_64-ELF64 Compiler (`rcc`, `M73`).
//!
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` compiler executing natively inside
//! RusticOS Ring 3 over scoped `RBus` VFS grants. Compiles C source files into
//! strict W^X static `x86_64` ELF64 executables runnable directly via `exec`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod codegen;
pub mod elf_emit;
pub mod lexer;
pub mod parser;

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

/// Summary of a successful C -> ELF64 compilation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompileOutput {
    pub elf_bytes: Vec<u8>,
    pub text_bytes: usize,
    pub rodata_bytes: usize,
    pub function_count: usize,
}

/// Compiles C source text directly into a strict W^X `x86_64` RusticOS ELF64 binary.
pub fn compile_c_to_elf(source: &str) -> Result<CompileOutput, String> {
    let tokens = lexer::tokenize(source)?;
    let ast = parser::parse(&tokens)?;
    let cg = codegen::generate(&ast)?;
    let elf_bytes = elf_emit::emit_elf64(&cg.text, &cg.rodata);
    Ok(CompileOutput {
        elf_bytes,
        text_bytes: cg.text.len(),
        rodata_bytes: cg.rodata.len(),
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

/// Reads `args.src_path` over scoped `RBus` VFS, compiles it to W^X ELF64, and writes `args.out_path`.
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

    let compiled = compile_c_to_elf(source)?;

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
        "rcc ok: {} -> {} ({} bytes, funcs={}, text={}B, rodata={}B)\n",
        args.src_path,
        args.out_path,
        compiled.elf_bytes.len(),
        compiled.function_count,
        compiled.text_bytes,
        compiled.rodata_bytes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_kernel::process::elf::Image;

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
}
