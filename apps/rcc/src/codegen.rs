// SPDX-License-Identifier: Apache-2.0
//! Native `x86_64` SysV AMD64 machine-code generator targeting RusticOS Ring-3 syscalls (`M73`).

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use crate::parser::{BinOp, Expr, Function, Program, Stmt, UnOp};

/// Compiled machine-code sections ready for W^X ELF64 emission.
pub struct CodegenOutput {
    pub text: Vec<u8>,
    pub rodata: Vec<u8>,
    pub function_count: usize,
}

struct CallFixup {
    /// Byte offset of the 4-byte `rel32` displacement inside `text`.
    disp_offset: usize,
    target: String,
}

struct RodataFixup {
    /// Byte offset of the 8-byte `imm64` absolute address inside `text`.
    imm_offset: usize,
    /// Offset into `rodata`.
    rodata_offset: usize,
}

struct LoopCtx {
    break_patches: Vec<usize>,
    continue_patches: Vec<usize>,
}

/// Virtual load address of `.text` in emitted static `ET_EXEC` ELF64 images.
pub const TEXT_VADDR: u64 = 0x0040_1000;

pub fn generate(program: &Program) -> Result<CodegenOutput, String> {
    let mut cg = Codegen {
        text: Vec::with_capacity(2048),
        rodata: Vec::new(),
        symbols: BTreeMap::new(),
        call_fixups: Vec::new(),
        rodata_fixups: Vec::new(),
    };

    // 1. `_start` at offset 0 (`e_entry = TEXT_VADDR`): call `main`, then RusticOS `EXIT` (syscall 1).
    cg.emit_start();

    // 2. Built-in Ring-3 RusticOS runtime helpers (`print`, `puts`, `print_int`, `exit`, `getpid`, `monotonic_ns`).
    cg.emit_rt_print();
    cg.emit_rt_puts();
    cg.emit_rt_print_int();
    cg.emit_rt_exit();
    cg.emit_rt_getpid();
    cg.emit_rt_monotonic_ns();

    // 3. User-defined functions.
    for func in &program.functions {
        if cg.symbols.contains_key(&func.name) {
            return Err(format!("duplicate function definition '{}'", func.name));
        }
        let off = cg.text.len();
        cg.symbols.insert(func.name.clone(), off);
        cg.emit_function(func)?;
    }

    if !cg.symbols.contains_key("main") {
        return Err(String::from("missing required 'main' function"));
    }

    // 4. Patch all `call rel32` function references.
    for fix in &cg.call_fixups {
        let &target_off = cg
            .symbols
            .get(&fix.target)
            .ok_or_else(|| format!("undefined function '{}'", fix.target))?;
        let next_ip = (fix.disp_offset + 4) as i64;
        let rel = (target_off as i64) - next_ip;
        let rel32 = i32::try_from(rel)
            .map_err(|_| format!("call displacement out of range for '{}'", fix.target))?;
        cg.text[fix.disp_offset..fix.disp_offset + 4].copy_from_slice(&rel32.to_le_bytes());
    }

    // 5. Compute page-aligned `.rodata` VADDR after `.text` and patch string literal addresses.
    let text_pages = (cg.text.len() as u64).div_ceil(4096).max(1);
    let rodata_vaddr = TEXT_VADDR + text_pages * 4096;
    for fix in &cg.rodata_fixups {
        let addr = rodata_vaddr + fix.rodata_offset as u64;
        cg.text[fix.imm_offset..fix.imm_offset + 8].copy_from_slice(&addr.to_le_bytes());
    }

    Ok(CodegenOutput {
        text: cg.text,
        rodata: cg.rodata,
        function_count: program.functions.len(),
    })
}

struct Codegen {
    text: Vec<u8>,
    rodata: Vec<u8>,
    symbols: BTreeMap<String, usize>,
    call_fixups: Vec<CallFixup>,
    rodata_fixups: Vec<RodataFixup>,
}

impl Codegen {
    fn emit(&mut self, bytes: &[u8]) {
        self.text.extend_from_slice(bytes);
    }

    fn emit_call(&mut self, target: &str) {
        self.text.push(0xE8);
        let disp_offset = self.text.len();
        self.emit(&[0, 0, 0, 0]);
        self.call_fixups.push(CallFixup {
            disp_offset,
            target: String::from(target),
        });
    }

    fn emit_jmp_placeholder(&mut self) -> usize {
        self.text.push(0xE9);
        let pos = self.text.len();
        self.emit(&[0, 0, 0, 0]);
        pos
    }

    fn emit_jcc_placeholder(&mut self, opcode2: u8) -> usize {
        self.emit(&[0x0F, opcode2]);
        let pos = self.text.len();
        self.emit(&[0, 0, 0, 0]);
        pos
    }

    fn patch_rel32(&mut self, patch_pos: usize, target_offset: usize) {
        let rel = (target_offset as i64) - ((patch_pos + 4) as i64);
        let rel32 = rel as i32;
        self.text[patch_pos..patch_pos + 4].copy_from_slice(&rel32.to_le_bytes());
    }

    fn intern_string(&mut self, bytes: &[u8]) -> usize {
        let off = self.rodata.len();
        self.rodata.extend_from_slice(bytes);
        self.rodata.push(0);
        off
    }

    fn emit_start(&mut self) {
        // call main ; mov rdi, rax ; mov eax, 1 (EXIT) ; xor esi, esi ; xor edx, edx ; syscall ; ud2
        self.emit_call("main");
        self.emit(&[
            0x48, 0x89, 0xC7, // mov rdi, rax
            0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (EXIT)
            0x31, 0xF6, // xor esi, esi
            0x31, 0xD2, // xor edx, edx
            0x0F, 0x05, // syscall
            0x0F, 0x0B, // ud2
        ]);
    }

    /// `print(const char *s)`: computes NUL-terminated length and invokes `CONSOLE_WRITE = 16`.
    fn emit_rt_print(&mut self) {
        let off = self.text.len();
        self.symbols.insert(String::from("print"), off);
        self.emit(&[
            0x57, // push rdi
            0x48, 0x31, 0xF6, // xor rsi, rsi (len = 0)
            // loop:
            0x80, 0x3C, 0x37, 0x00, // cmp byte ptr [rdi + rsi], 0
            0x74, 0x05, // je done (+5 bytes past inc + jmp)
            0x48, 0xFF, 0xC6, // inc rsi
            0xEB, 0xF5, // jmp -11 back to cmp
            // done:
            0x5F, // pop rdi
            0x48, 0x85, 0xF6, // test rsi, rsi
            0x74, 0x09, // jz ret_zero (+9 bytes: mov+xor+syscall)
            0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax, 16 (CONSOLE_WRITE)
            0x31, 0xD2, // xor edx, edx
            0x0F, 0x05, // syscall
            // ret_zero:
            0x31, 0xC0, // xor eax, eax
            0xC3, // ret
        ]);
    }

    /// `puts(const char *s)`: prints `s` followed by `\n`.
    fn emit_rt_puts(&mut self) {
        let off = self.text.len();
        self.symbols.insert(String::from("puts"), off);
        self.emit_call("print");
        self.emit(&[
            0x6A, 0x0A, // push 10 ('\n')
            0x48, 0x89, 0xE7, // mov rdi, rsp
            0xBE, 0x01, 0x00, 0x00, 0x00, // mov esi, 1
            0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax, 16 (CONSOLE_WRITE)
            0x31, 0xD2, // xor edx, edx
            0x0F, 0x05, // syscall
            0x48, 0x83, 0xC4, 0x08, // add rsp, 8
            0x31, 0xC0, // xor eax, eax
            0xC3, // ret
        ]);
    }

    /// `print_int(long n)`: formats signed 64-bit decimal into stack buffer and writes via `CONSOLE_WRITE`.
    fn emit_rt_print_int(&mut self) {
        let off = self.text.len();
        self.symbols.insert(String::from("print_int"), off);
        // Save callee-saved rbx; allocate 32-byte buffer at [rsp..rsp+32]
        self.emit(&[
            0x53, // push rbx
            0x48, 0x83, 0xEC, 0x20, // sub rsp, 32
            0x48, 0x8D, 0x5C, 0x24, 0x20, // lea rbx, [rsp + 32] (cursor = end)
            0x48, 0x89, 0xF8, // mov rax, rdi
            0x45, 0x31, 0xC0, // xor r8d, r8d (is_neg = 0)
            0x48, 0x85, 0xC0, // test rax, rax
        ]);
        let jns_nonneg = self.emit_jcc_placeholder(0x89); // jns nonneg
        self.emit(&[
            0x41, 0xB0, 0x01, // mov r8b, 1
            0x48, 0xF7, 0xD8, // neg rax (unsigned magnitude; works for i64::MIN too!)
        ]);
        let nonneg_lbl = self.text.len();
        self.patch_rel32(jns_nonneg, nonneg_lbl);

        // mov r9d, 10 (divisor)
        self.emit(&[0x41, 0xB9, 0x0A, 0x00, 0x00, 0x00]);
        let digit_loop = self.text.len();
        self.emit(&[
            0x31, 0xD2, // xor edx, edx
            0x49, 0xF7, 0xF1, // div r9 (unsigned rax/10, rem in rdx)
            0x80, 0xC2, 0x30, // add dl, '0'
            0x48, 0xFF, 0xCB, // dec rbx
            0x88, 0x13, // mov [rbx], dl
            0x48, 0x85, 0xC0, // test rax, rax
        ]);
        let jnz_loop = self.emit_jcc_placeholder(0x85); // jnz digit_loop
        self.patch_rel32(jnz_loop, digit_loop);

        // If is_neg != 0, prepend '-'
        self.emit(&[0x45, 0x84, 0xC0]); // test r8b, r8b
        let jz_sign = self.emit_jcc_placeholder(0x84); // jz write_out
        self.emit(&[
            0x48, 0xFF, 0xCB, // dec rbx
            0xC6, 0x03, 0x2D, // mov byte ptr [rbx], '-'
        ]);
        let write_out = self.text.len();
        self.patch_rel32(jz_sign, write_out);

        // rdi = rbx, rsi = (rsp + 32) - rbx, eax = 16 (CONSOLE_WRITE)
        self.emit(&[
            0x48, 0x89, 0xDF, // mov rdi, rbx
            0x48, 0x8D, 0x74, 0x24, 0x20, // lea rsi, [rsp + 32]
            0x48, 0x29, 0xDE, // sub rsi, rbx
            0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax, 16
            0x31, 0xD2, // xor edx, edx
            0x0F, 0x05, // syscall
            0x48, 0x83, 0xC4, 0x20, // add rsp, 32
            0x5B, // pop rbx
            0x31, 0xC0, // xor eax, eax
            0xC3, // ret
        ]);
    }

    fn emit_rt_exit(&mut self) {
        let off = self.text.len();
        self.symbols.insert(String::from("exit"), off);
        self.emit(&[
            0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (EXIT)
            0x31, 0xF6, // xor esi, esi
            0x31, 0xD2, // xor edx, edx
            0x0F, 0x05, // syscall
            0x0F, 0x0B, // ud2
        ]);
    }

    fn emit_rt_getpid(&mut self) {
        let off = self.text.len();
        self.symbols.insert(String::from("getpid"), off);
        self.emit(&[
            0xB8, 0x03, 0x00, 0x00, 0x00, // mov eax, 3 (GET_PID)
            0x31, 0xFF, // xor edi, edi
            0x31, 0xF6, // xor esi, esi
            0x31, 0xD2, // xor edx, edx
            0x0F, 0x05, // syscall
            0xC3, // ret
        ]);
    }

    fn emit_rt_monotonic_ns(&mut self) {
        let off = self.text.len();
        self.symbols.insert(String::from("monotonic_ns"), off);
        self.emit(&[
            0xB8, 0x2C, 0x00, 0x00, 0x00, // mov eax, 44 (MONOTONIC_NS)
            0x31, 0xFF, // xor edi, edi
            0x31, 0xF6, // xor esi, esi
            0x31, 0xD2, // xor edx, edx
            0x0F, 0x05, // syscall
            0xC3, // ret
        ]);
    }

    fn emit_function(&mut self, func: &Function) -> Result<(), String> {
        let mut locals: BTreeMap<String, i32> = BTreeMap::new();
        let mut next_slot = 0i32;

        for p in &func.params {
            next_slot += 1;
            locals.insert(p.clone(), -8 * next_slot);
        }
        collect_locals(&func.body, &mut locals, &mut next_slot);

        let raw_bytes = (next_slot as u32) * 8;
        let frame_size = raw_bytes.div_ceil(16) * 16;

        // Prologue: push rbp ; mov rbp, rsp ; sub rsp, frame_size
        self.emit(&[0x55, 0x48, 0x89, 0xE5]);
        if frame_size > 0 {
            self.emit(&[0x48, 0x81, 0xEC]);
            self.emit(&frame_size.to_le_bytes());
        }

        // Spill SysV AMD64 parameter registers into parameter slots.
        for (idx, p) in func.params.iter().enumerate() {
            let disp = locals[p];
            match idx {
                0 => self.emit(&[0x48, 0x89, 0xBD]), // mov [rbp+disp32], rdi
                1 => self.emit(&[0x48, 0x89, 0xB5]), // mov [rbp+disp32], rsi
                2 => self.emit(&[0x48, 0x89, 0x95]), // mov [rbp+disp32], rdx
                3 => self.emit(&[0x48, 0x89, 0x8D]), // mov [rbp+disp32], rcx
                4 => self.emit(&[0x4C, 0x89, 0x85]), // mov [rbp+disp32], r8
                5 => self.emit(&[0x4C, 0x89, 0x8D]), // mov [rbp+disp32], r9
                _ => unreachable!(),
            }
            self.emit(&disp.to_le_bytes());
        }

        let mut ret_patches = Vec::new();
        let mut loops = Vec::new();
        for stmt in &func.body {
            self.emit_stmt(stmt, &locals, &mut ret_patches, &mut loops)?;
        }

        // Default implicit return 0 at end of function.
        self.emit(&[0x31, 0xC0]); // xor eax, eax

        let epilogue_off = self.text.len();
        for patch in ret_patches {
            self.patch_rel32(patch, epilogue_off);
        }
        // Epilogue: mov rsp, rbp ; pop rbp ; ret
        self.emit(&[0x48, 0x89, 0xEC, 0x5D, 0xC3]);
        Ok(())
    }

    fn emit_stmt(
        &mut self,
        stmt: &Stmt,
        locals: &BTreeMap<String, i32>,
        ret_patches: &mut Vec<usize>,
        loops: &mut Vec<LoopCtx>,
    ) -> Result<(), String> {
        match stmt {
            Stmt::Decl { name, init } => {
                let disp = *locals
                    .get(name)
                    .ok_or_else(|| format!("internal: missing slot for '{name}'"))?;
                if let Some(expr) = init {
                    self.emit_expr(expr, locals)?;
                } else {
                    self.emit(&[0x31, 0xC0]); // xor eax, eax
                }
                self.emit_store_local(disp);
            }
            Stmt::Expr(expr) => {
                self.emit_expr(expr, locals)?;
            }
            Stmt::Return(expr) => {
                if let Some(e) = expr {
                    self.emit_expr(e, locals)?;
                } else {
                    self.emit(&[0x31, 0xC0]);
                }
                let patch = self.emit_jmp_placeholder();
                ret_patches.push(patch);
            }
            Stmt::Block(stmts) => {
                for s in stmts {
                    self.emit_stmt(s, locals, ret_patches, loops)?;
                }
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
            } => {
                self.emit_expr(cond, locals)?;
                self.emit(&[0x48, 0x85, 0xC0]); // test rax, rax
                let jz_else = self.emit_jcc_placeholder(0x84);
                self.emit_stmt(then_branch, locals, ret_patches, loops)?;
                if let Some(eb) = else_branch {
                    let jmp_end = self.emit_jmp_placeholder();
                    let else_off = self.text.len();
                    self.patch_rel32(jz_else, else_off);
                    self.emit_stmt(eb, locals, ret_patches, loops)?;
                    let end_off = self.text.len();
                    self.patch_rel32(jmp_end, end_off);
                } else {
                    let end_off = self.text.len();
                    self.patch_rel32(jz_else, end_off);
                }
            }
            Stmt::While { cond, body } => {
                let loop_start = self.text.len();
                self.emit_expr(cond, locals)?;
                self.emit(&[0x48, 0x85, 0xC0]);
                let jz_end = self.emit_jcc_placeholder(0x84);
                loops.push(LoopCtx {
                    break_patches: Vec::new(),
                    continue_patches: Vec::new(),
                });
                self.emit_stmt(body, locals, ret_patches, loops)?;
                let ctx = loops.pop().expect("loop ctx");
                for p in ctx.continue_patches {
                    self.patch_rel32(p, loop_start);
                }
                let jmp_back = self.emit_jmp_placeholder();
                self.patch_rel32(jmp_back, loop_start);
                let end_off = self.text.len();
                self.patch_rel32(jz_end, end_off);
                for p in ctx.break_patches {
                    self.patch_rel32(p, end_off);
                }
            }
            Stmt::For {
                init,
                cond,
                step,
                body,
            } => {
                if let Some(init_stmt) = init {
                    self.emit_stmt(init_stmt, locals, ret_patches, loops)?;
                }
                let cond_off = self.text.len();
                let jz_end = if let Some(c) = cond {
                    self.emit_expr(c, locals)?;
                    self.emit(&[0x48, 0x85, 0xC0]);
                    Some(self.emit_jcc_placeholder(0x84))
                } else {
                    None
                };
                loops.push(LoopCtx {
                    break_patches: Vec::new(),
                    continue_patches: Vec::new(),
                });
                self.emit_stmt(body, locals, ret_patches, loops)?;
                let ctx = loops.pop().expect("loop ctx");
                let step_off = self.text.len();
                for p in ctx.continue_patches {
                    self.patch_rel32(p, step_off);
                }
                if let Some(s) = step {
                    self.emit_expr(s, locals)?;
                }
                let jmp_back = self.emit_jmp_placeholder();
                self.patch_rel32(jmp_back, cond_off);
                let end_off = self.text.len();
                if let Some(jz) = jz_end {
                    self.patch_rel32(jz, end_off);
                }
                for p in ctx.break_patches {
                    self.patch_rel32(p, end_off);
                }
            }
            Stmt::Break => {
                let p = self.emit_jmp_placeholder();
                let ctx = loops
                    .last_mut()
                    .ok_or_else(|| String::from("'break' outside loop"))?;
                ctx.break_patches.push(p);
            }
            Stmt::Continue => {
                let p = self.emit_jmp_placeholder();
                let ctx = loops
                    .last_mut()
                    .ok_or_else(|| String::from("'continue' outside loop"))?;
                ctx.continue_patches.push(p);
            }
        }
        Ok(())
    }

    fn emit_load_local(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8B, 0x85]); // mov rax, [rbp + disp32]
        self.emit(&disp.to_le_bytes());
    }

    fn emit_store_local(&mut self, disp: i32) {
        self.emit(&[0x48, 0x89, 0x85]); // mov [rbp + disp32], rax
        self.emit(&disp.to_le_bytes());
    }

    fn emit_expr(&mut self, expr: &Expr, locals: &BTreeMap<String, i32>) -> Result<(), String> {
        match expr {
            Expr::Int(v) => {
                self.emit(&[0x48, 0xB8]); // mov rax, imm64
                self.emit(&v.to_le_bytes());
            }
            Expr::Str(bytes) => {
                let rodata_offset = self.intern_string(bytes);
                self.emit(&[0x48, 0xB8]); // mov rax, imm64 (patched to rodata VADDR)
                let imm_offset = self.text.len();
                self.emit(&[0; 8]);
                self.rodata_fixups.push(RodataFixup {
                    imm_offset,
                    rodata_offset,
                });
            }
            Expr::Var(name) => {
                let &disp = locals
                    .get(name)
                    .ok_or_else(|| format!("undefined variable '{name}'"))?;
                self.emit_load_local(disp);
            }
            Expr::Assign(name, rhs) => {
                let &disp = locals
                    .get(name)
                    .ok_or_else(|| format!("undefined variable '{name}'"))?;
                self.emit_expr(rhs, locals)?;
                self.emit_store_local(disp);
            }
            Expr::Unary(op, inner) => {
                self.emit_expr(inner, locals)?;
                match op {
                    UnOp::Neg => self.emit(&[0x48, 0xF7, 0xD8]), // neg rax
                    UnOp::BitNot => self.emit(&[0x48, 0xF7, 0xD0]), // not rax
                    UnOp::Not => {
                        self.emit(&[
                            0x48, 0x85, 0xC0, // test rax, rax
                            0x0F, 0x94, 0xC0, // sete al
                            0x48, 0x0F, 0xB6, 0xC0, // movzx rax, al
                        ]);
                    }
                }
            }
            Expr::Binary(BinOp::LogAnd, lhs, rhs) => {
                self.emit_expr(lhs, locals)?;
                self.emit(&[0x48, 0x85, 0xC0]);
                let jz_false = self.emit_jcc_placeholder(0x84);
                self.emit_expr(rhs, locals)?;
                self.emit(&[0x48, 0x85, 0xC0, 0x0F, 0x95, 0xC0, 0x48, 0x0F, 0xB6, 0xC0]);
                let jmp_end = self.emit_jmp_placeholder();
                let false_off = self.text.len();
                self.patch_rel32(jz_false, false_off);
                self.emit(&[0x31, 0xC0]); // xor eax, eax
                let end_off = self.text.len();
                self.patch_rel32(jmp_end, end_off);
            }
            Expr::Binary(BinOp::LogOr, lhs, rhs) => {
                self.emit_expr(lhs, locals)?;
                self.emit(&[0x48, 0x85, 0xC0]);
                let jnz_true = self.emit_jcc_placeholder(0x85);
                self.emit_expr(rhs, locals)?;
                self.emit(&[0x48, 0x85, 0xC0, 0x0F, 0x95, 0xC0, 0x48, 0x0F, 0xB6, 0xC0]);
                let jmp_end = self.emit_jmp_placeholder();
                let true_off = self.text.len();
                self.patch_rel32(jnz_true, true_off);
                self.emit(&[0xB8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1
                let end_off = self.text.len();
                self.patch_rel32(jmp_end, end_off);
            }
            Expr::Binary(op, lhs, rhs) => {
                self.emit_expr(lhs, locals)?;
                self.text.push(0x50); // push rax
                self.emit_expr(rhs, locals)?;
                self.emit(&[0x48, 0x89, 0xC1, 0x58]); // mov rcx, rax ; pop rax
                match op {
                    BinOp::Add => self.emit(&[0x48, 0x01, 0xC8]),
                    BinOp::Sub => self.emit(&[0x48, 0x29, 0xC8]),
                    BinOp::Mul => self.emit(&[0x48, 0x0F, 0xAF, 0xC1]),
                    BinOp::Div => self.emit(&[0x48, 0x99, 0x48, 0xF7, 0xF9]),
                    BinOp::Rem => self.emit(&[0x48, 0x99, 0x48, 0xF7, 0xF9, 0x48, 0x89, 0xD0]),
                    BinOp::BitAnd => self.emit(&[0x48, 0x21, 0xC8]),
                    BinOp::BitOr => self.emit(&[0x48, 0x09, 0xC8]),
                    BinOp::BitXor => self.emit(&[0x48, 0x31, 0xC8]),
                    BinOp::Shl => self.emit(&[0x48, 0xD3, 0xE0]),
                    BinOp::Shr => self.emit(&[0x48, 0xD3, 0xF8]),
                    BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        let setcc = match op {
                            BinOp::Eq => 0x94,
                            BinOp::Ne => 0x95,
                            BinOp::Lt => 0x9C,
                            BinOp::Le => 0x9E,
                            BinOp::Gt => 0x9F,
                            BinOp::Ge => 0x9D,
                            _ => unreachable!(),
                        };
                        self.emit(&[
                            0x48, 0x39, 0xC8, // cmp rax, rcx
                            0x0F, setcc, 0xC0, // setcc al
                            0x48, 0x0F, 0xB6, 0xC0, // movzx rax, al
                        ]);
                    }
                    BinOp::LogAnd | BinOp::LogOr => unreachable!(),
                }
            }
            Expr::Call { callee, args } => {
                for arg in args {
                    self.emit_expr(arg, locals)?;
                    self.text.push(0x50); // push rax
                }
                for idx in (0..args.len()).rev() {
                    match idx {
                        0 => self.text.push(0x5F),     // pop rdi
                        1 => self.text.push(0x5E),     // pop rsi
                        2 => self.text.push(0x5A),     // pop rdx
                        3 => self.text.push(0x59),     // pop rcx
                        4 => self.emit(&[0x41, 0x58]), // pop r8
                        5 => self.emit(&[0x41, 0x59]), // pop r9
                        _ => unreachable!(),
                    }
                }
                self.emit_call(callee);
            }
        }
        Ok(())
    }
}

fn collect_locals(stmts: &[Stmt], locals: &mut BTreeMap<String, i32>, next_slot: &mut i32) {
    for stmt in stmts {
        match stmt {
            Stmt::Decl { name, .. } => {
                if !locals.contains_key(name) {
                    *next_slot += 1;
                    locals.insert(name.clone(), -8 * *next_slot);
                }
            }
            Stmt::Block(inner) => collect_locals(inner, locals, next_slot),
            Stmt::If {
                then_branch,
                else_branch,
                ..
            } => {
                collect_locals(core::slice::from_ref(then_branch), locals, next_slot);
                if let Some(eb) = else_branch {
                    collect_locals(core::slice::from_ref(eb), locals, next_slot);
                }
            }
            Stmt::While { body, .. } => {
                collect_locals(core::slice::from_ref(body), locals, next_slot);
            }
            Stmt::For { init, body, .. } => {
                if let Some(i) = init {
                    collect_locals(core::slice::from_ref(i), locals, next_slot);
                }
                collect_locals(core::slice::from_ref(body), locals, next_slot);
            }
            _ => {}
        }
    }
}
