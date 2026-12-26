// SPDX-License-Identifier: Apache-2.0
//! Native `x86_64` SysV AMD64 machine-code generator targeting RusticOS Ring-3 syscalls (`M82`).

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use crate::elf_emit;
use crate::parser::{Expr, Function, GlobalDecl, GlobalInit, Program, Stmt};
use crate::types::{CType, TypeTable};

/// Compiled machine-code and data sections ready for strict W^X ELF64 emission.
pub struct CodegenOutput {
    pub text: Vec<u8>,
    pub rodata: Vec<u8>,
    pub data: Vec<u8>,
    pub bss_size: usize,
    pub function_count: usize,
}

pub(crate) struct LocalVar {
    pub(crate) offset: i32,
    pub(crate) ty: CType,
}

pub(crate) struct GlobalSym {
    pub(crate) offset: usize,
    pub(crate) ty: CType,
}

pub(crate) struct CallFixup {
    pub(crate) disp_offset: usize,
    pub(crate) target: String,
}

pub(crate) struct RodataFixup {
    pub(crate) imm_offset: usize,
    pub(crate) rodata_offset: usize,
}

pub(crate) struct DataFixup {
    pub(crate) imm_offset: usize,
    pub(crate) data_offset: usize,
}

pub(crate) struct DataRodataFixup {
    pub(crate) data_offset: usize,
    pub(crate) rodata_offset: usize,
}

struct LoopCtx {
    break_patches: Vec<usize>,
    continue_patches: Vec<usize>,
}

/// Virtual load address of `.text` in emitted static `ET_EXEC` ELF64 images.
pub const TEXT_VADDR: u64 = 0x0040_1000;

fn align_up(n: usize, align: usize) -> usize {
    if align <= 1 {
        n
    } else {
        n.div_ceil(align) * align
    }
}

pub fn generate(program: &Program) -> Result<CodegenOutput, String> {
    let mut cg = Codegen {
        text: Vec::with_capacity(2048),
        rodata: Vec::new(),
        data: Vec::new(),
        bss_size: 0,
        types: TypeTable::new(),
        globals: BTreeMap::new(),
        func_ret_types: BTreeMap::new(),
        symbols: BTreeMap::new(),
        call_fixups: Vec::new(),
        rodata_fixups: Vec::new(),
        data_fixups: Vec::new(),
        data_rodata_fixups: Vec::new(),
    };

    // 1. Register struct layouts.
    for st in &program.structs {
        cg.types.register_struct(st.name.clone(), &st.fields)?;
    }

    // 2. Register built-in and user function return types.
    cg.register_function_signatures(&program.functions)?;

    // 3. Lay out initialized globals in `.data` and zeroed globals in `.bss`.
    cg.layout_globals(&program.globals)?;

    // 4. `_start` at offset 0 (`e_entry = TEXT_VADDR`): call `main`, then RusticOS `EXIT` (syscall 1).
    cg.emit_start();

    // 5. Built-in Ring-3 RusticOS runtime helpers.
    cg.emit_rt_print();
    cg.emit_rt_puts();
    cg.emit_rt_print_int();
    cg.emit_rt_print_char();
    cg.emit_rt_exit();
    cg.emit_rt_getpid();
    cg.emit_rt_monotonic_ns();

    // 6. User-defined functions.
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

    // 7. Patch all `call rel32` function references.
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

    // 8. Compute page-aligned `.rodata` and `.data`/`.bss` VADDRs and patch absolute addresses.
    let (rodata_vaddr, data_vaddr) = elf_emit::section_vaddrs(cg.text.len(), cg.rodata.len());
    for fix in &cg.rodata_fixups {
        let addr = rodata_vaddr + fix.rodata_offset as u64;
        cg.text[fix.imm_offset..fix.imm_offset + 8].copy_from_slice(&addr.to_le_bytes());
    }
    for fix in &cg.data_fixups {
        let addr = data_vaddr + fix.data_offset as u64;
        cg.text[fix.imm_offset..fix.imm_offset + 8].copy_from_slice(&addr.to_le_bytes());
    }
    for fix in &cg.data_rodata_fixups {
        let addr = rodata_vaddr + fix.rodata_offset as u64;
        cg.data[fix.data_offset..fix.data_offset + 8].copy_from_slice(&addr.to_le_bytes());
    }

    Ok(CodegenOutput {
        text: cg.text,
        rodata: cg.rodata,
        data: cg.data,
        bss_size: cg.bss_size,
        function_count: program.functions.len(),
    })
}

pub(crate) struct Codegen {
    pub(crate) text: Vec<u8>,
    pub(crate) rodata: Vec<u8>,
    pub(crate) data: Vec<u8>,
    pub(crate) bss_size: usize,
    pub(crate) types: TypeTable,
    pub(crate) globals: BTreeMap<String, GlobalSym>,
    pub(crate) func_ret_types: BTreeMap<String, CType>,
    pub(crate) symbols: BTreeMap<String, usize>,
    pub(crate) call_fixups: Vec<CallFixup>,
    pub(crate) rodata_fixups: Vec<RodataFixup>,
    pub(crate) data_fixups: Vec<DataFixup>,
    pub(crate) data_rodata_fixups: Vec<DataRodataFixup>,
}

impl Codegen {
    fn register_function_signatures(&mut self, functions: &[Function]) -> Result<(), String> {
        for (name, ret) in [
            ("print", CType::Int),
            ("puts", CType::Int),
            ("print_int", CType::Int),
            ("print_char", CType::Int),
            ("exit", CType::Void),
            ("getpid", CType::Long),
            ("monotonic_ns", CType::Long),
        ] {
            self.func_ret_types.insert(String::from(name), ret);
        }
        for func in functions {
            if self.func_ret_types.contains_key(&func.name) {
                return Err(format!("duplicate function definition '{}'", func.name));
            }
            self.func_ret_types
                .insert(func.name.clone(), func.ret_ty.clone());
        }
        Ok(())
    }

    fn layout_globals(&mut self, globals: &[GlobalDecl]) -> Result<(), String> {
        // First lay out all initialized globals in `.data`.
        for g in globals.iter().filter(|g| g.init.is_some()) {
            if self.globals.contains_key(&g.name) {
                return Err(format!("duplicate global variable '{}'", g.name));
            }
            let align = self.types.alignof(&g.ty)?;
            let size = self.types.sizeof(&g.ty)?;
            let aligned = align_up(self.data.len(), align);
            self.data.resize(aligned, 0);
            let offset = self.data.len();
            self.emit_global_init(g, offset, size)?;
            self.globals.insert(
                g.name.clone(),
                GlobalSym {
                    offset,
                    ty: g.ty.clone(),
                },
            );
        }

        // Then lay out all uninitialized globals in `.bss` (immediately after `.data` in memory).
        for g in globals.iter().filter(|g| g.init.is_none()) {
            if self.globals.contains_key(&g.name) {
                return Err(format!("duplicate global variable '{}'", g.name));
            }
            let align = self.types.alignof(&g.ty)?;
            let size = self.types.sizeof(&g.ty)?;
            let base = self.data.len() + self.bss_size;
            let aligned = align_up(base, align);
            self.bss_size = aligned + size - self.data.len();
            self.globals.insert(
                g.name.clone(),
                GlobalSym {
                    offset: aligned,
                    ty: g.ty.clone(),
                },
            );
        }
        Ok(())
    }

    fn emit_global_init(
        &mut self,
        g: &GlobalDecl,
        offset: usize,
        size: usize,
    ) -> Result<(), String> {
        let Some(init) = &g.init else {
            return Ok(());
        };
        match (&g.ty, init) {
            (CType::Char, GlobalInit::Int(v)) => {
                self.data.push(*v as u8);
            }
            (CType::Int | CType::Long | CType::Ptr(_), GlobalInit::Int(v)) => {
                self.data.extend_from_slice(&v.to_le_bytes());
            }
            (CType::Ptr(inner), GlobalInit::Str(bytes)) if inner.is_char() => {
                let rodata_offset = self.intern_string(bytes);
                self.data.extend_from_slice(&[0u8; 8]);
                self.data_rodata_fixups.push(DataRodataFixup {
                    data_offset: offset,
                    rodata_offset,
                });
            }
            (CType::Array(elem, len), GlobalInit::Str(bytes)) if elem.is_char() => {
                if bytes.len() > *len {
                    return Err(format!(
                        "string initializer too long for global '{}'",
                        g.name
                    ));
                }
                self.data.extend_from_slice(bytes);
                self.data.resize(offset + size, 0);
            }
            (CType::Array(elem, len), GlobalInit::IntList(vals)) => {
                if vals.len() > *len {
                    return Err(format!("too many initializers for global '{}'", g.name));
                }
                for &v in vals {
                    if elem.is_char() {
                        self.data.push(v as u8);
                    } else if elem.is_scalar() {
                        self.data.extend_from_slice(&v.to_le_bytes());
                    } else {
                        return Err(format!(
                            "unsupported array element initializer for global '{}'",
                            g.name
                        ));
                    }
                }
                self.data.resize(offset + size, 0);
            }
            _ => {
                return Err(format!(
                    "incompatible initializer for global '{}' of type {:?}",
                    g.name, g.ty
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn emit(&mut self, bytes: &[u8]) {
        self.text.extend_from_slice(bytes);
    }

    pub(crate) fn emit_call(&mut self, target: &str) {
        self.text.push(0xE8);
        let disp_offset = self.text.len();
        self.emit(&[0, 0, 0, 0]);
        self.call_fixups.push(CallFixup {
            disp_offset,
            target: String::from(target),
        });
    }

    pub(crate) fn emit_jmp_placeholder(&mut self) -> usize {
        self.text.push(0xE9);
        let pos = self.text.len();
        self.emit(&[0, 0, 0, 0]);
        pos
    }

    pub(crate) fn emit_jcc_placeholder(&mut self, opcode2: u8) -> usize {
        self.emit(&[0x0F, opcode2]);
        let pos = self.text.len();
        self.emit(&[0, 0, 0, 0]);
        pos
    }

    pub(crate) fn patch_rel32(&mut self, patch_pos: usize, target_offset: usize) {
        let rel = (target_offset as i64) - ((patch_pos + 4) as i64);
        let rel32 = rel as i32;
        self.text[patch_pos..patch_pos + 4].copy_from_slice(&rel32.to_le_bytes());
    }

    pub(crate) fn intern_string(&mut self, bytes: &[u8]) -> usize {
        let off = self.rodata.len();
        self.rodata.extend_from_slice(bytes);
        self.rodata.push(0);
        off
    }

    pub(crate) fn emit_rodata_addr_rax(&mut self, rodata_offset: usize) {
        self.emit(&[0x48, 0xB8]); // movabs rax, imm64
        let imm_offset = self.text.len();
        self.emit(&[0; 8]);
        self.rodata_fixups.push(RodataFixup {
            imm_offset,
            rodata_offset,
        });
    }

    pub(crate) fn emit_data_addr_rax(&mut self, data_offset: usize) {
        self.emit(&[0x48, 0xB8]); // movabs rax, imm64
        let imm_offset = self.text.len();
        self.emit(&[0; 8]);
        self.data_fixups.push(DataFixup {
            imm_offset,
            data_offset,
        });
    }

    pub(crate) fn emit_lea_rax_local(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8D, 0x85]); // lea rax, [rbp + disp32]
        self.emit(&disp.to_le_bytes());
    }

    fn emit_lea_rdi_local(&mut self, disp: i32) {
        self.emit(&[0x48, 0x8D, 0xBD]); // lea rdi, [rbp + disp32]
        self.emit(&disp.to_le_bytes());
    }

    fn emit_store_local_typed(&mut self, disp: i32, ty: &CType) -> Result<(), String> {
        if ty.is_char() {
            self.emit(&[0x88, 0x85]); // mov byte ptr [rbp + disp32], al
            self.emit(&disp.to_le_bytes());
            Ok(())
        } else if ty.is_scalar() {
            self.emit(&[0x48, 0x89, 0x85]); // mov qword ptr [rbp + disp32], rax
            self.emit(&disp.to_le_bytes());
            Ok(())
        } else {
            Err(format!("cannot store scalar into local of type {ty:?}"))
        }
    }

    pub(crate) fn emit_load_from_rax(&mut self, ty: &CType) -> Result<(), String> {
        if ty.is_char() {
            self.emit(&[0x48, 0x0F, 0xB6, 0x00]); // movzx rax, byte ptr [rax]
            Ok(())
        } else if ty.is_scalar() {
            self.emit(&[0x48, 0x8B, 0x00]); // mov rax, qword ptr [rax]
            Ok(())
        } else {
            Err(format!("cannot load non-scalar type {ty:?}"))
        }
    }

    pub(crate) fn emit_store_to_rcx(&mut self, ty: &CType) -> Result<(), String> {
        if ty.is_char() {
            self.emit(&[0x88, 0x01]); // mov byte ptr [rcx], al
            Ok(())
        } else if ty.is_scalar() {
            self.emit(&[0x48, 0x89, 0x01]); // mov qword ptr [rcx], rax
            Ok(())
        } else {
            Err(format!("cannot store non-scalar type {ty:?}"))
        }
    }

    pub(crate) fn emit_add_rax_const(&mut self, delta: usize) {
        if delta > 0 {
            self.emit(&[0x48, 0x05]); // add rax, imm32
            self.emit(&(delta as i32).to_le_bytes());
        }
    }

    pub(crate) fn emit_sub_rax_const(&mut self, delta: usize) {
        if delta > 0 {
            self.emit(&[0x48, 0x2D]); // sub rax, imm32
            self.emit(&(delta as i32).to_le_bytes());
        }
    }

    pub(crate) fn emit_mul_rax_const(&mut self, factor: usize) {
        if factor <= 1 {
            return;
        }
        if factor.is_power_of_two() {
            let shift = factor.trailing_zeros() as u8;
            self.emit(&[0x48, 0xC1, 0xE0, shift]); // shl rax, shift
        } else {
            self.emit(&[0x48, 0x69, 0xC0]); // imul rax, rax, imm32
            self.emit(&(factor as i32).to_le_bytes());
        }
    }

    pub(crate) fn emit_mul_rcx_const(&mut self, factor: usize) {
        if factor <= 1 {
            return;
        }
        if factor.is_power_of_two() {
            let shift = factor.trailing_zeros() as u8;
            self.emit(&[0x48, 0xC1, 0xE1, shift]); // shl rcx, shift
        } else {
            self.emit(&[0x48, 0x69, 0xC9]); // imul rcx, rcx, imm32
            self.emit(&(factor as i32).to_le_bytes());
        }
    }

    pub(crate) fn emit_div_rax_const(&mut self, divisor: usize) {
        if divisor <= 1 {
            return;
        }
        self.text.push(0xB9); // mov ecx, imm32 (zero-extends to rcx)
        self.emit(&(divisor as u32).to_le_bytes());
        self.emit(&[0x48, 0x99, 0x48, 0xF7, 0xF9]); // cqo ; idiv rcx
    }

    fn emit_zero_local(&mut self, disp: i32, size: usize) {
        if size == 0 {
            return;
        }
        self.emit_lea_rdi_local(disp);
        self.emit(&[0x31, 0xC0]); // xor eax, eax
        self.text.push(0xB9); // mov ecx, size
        self.emit(&(size as u32).to_le_bytes());
        self.emit(&[0xFC, 0xF3, 0xAA]); // cld ; rep stosb
    }

    pub(crate) fn emit_copy_bytes(&mut self, size: usize) {
        if size == 0 {
            return;
        }
        self.text.push(0xB9); // mov ecx, size
        self.emit(&(size as u32).to_le_bytes());
        self.emit(&[0xFC, 0xF3, 0xA4]); // cld ; rep movsb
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
        self.emit(&[
            0x53, // push rbx
            0x48, 0x83, 0xEC, 0x20, // sub rsp, 32
            0x48, 0x8D, 0x5C, 0x24, 0x20, // lea rbx, [rsp + 32]
            0x48, 0x89, 0xF8, // mov rax, rdi
            0x45, 0x31, 0xC0, // xor r8d, r8d (is_neg = 0)
            0x48, 0x85, 0xC0, // test rax, rax
        ]);
        let jns_nonneg = self.emit_jcc_placeholder(0x89);
        self.emit(&[
            0x41, 0xB0, 0x01, // mov r8b, 1
            0x48, 0xF7, 0xD8, // neg rax
        ]);
        let nonneg_lbl = self.text.len();
        self.patch_rel32(jns_nonneg, nonneg_lbl);

        self.emit(&[0x41, 0xB9, 0x0A, 0x00, 0x00, 0x00]); // mov r9d, 10
        let digit_loop = self.text.len();
        self.emit(&[
            0x31, 0xD2, // xor edx, edx
            0x49, 0xF7, 0xF1, // div r9
            0x80, 0xC2, 0x30, // add dl, '0'
            0x48, 0xFF, 0xCB, // dec rbx
            0x88, 0x13, // mov [rbx], dl
            0x48, 0x85, 0xC0, // test rax, rax
        ]);
        let jnz_loop = self.emit_jcc_placeholder(0x85);
        self.patch_rel32(jnz_loop, digit_loop);

        self.emit(&[0x45, 0x84, 0xC0]); // test r8b, r8b
        let jz_sign = self.emit_jcc_placeholder(0x84);
        self.emit(&[
            0x48, 0xFF, 0xCB, // dec rbx
            0xC6, 0x03, 0x2D, // mov byte ptr [rbx], '-'
        ]);
        let write_out = self.text.len();
        self.patch_rel32(jz_sign, write_out);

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

    /// `print_char(int c)`: writes a single ASCII/UTF-8 byte via `CONSOLE_WRITE = 16`.
    fn emit_rt_print_char(&mut self) {
        let off = self.text.len();
        self.symbols.insert(String::from("print_char"), off);
        self.emit(&[
            0x57, // push rdi (low byte at [rsp])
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
        let mut locals: BTreeMap<String, LocalVar> = BTreeMap::new();
        let mut stack_bytes = 0usize;

        for (pname, pty) in &func.params {
            if matches!(pty, CType::Void) {
                return Err(format!(
                    "parameter '{pname}' in '{}' cannot be void",
                    func.name
                ));
            }
            stack_bytes += 8;
            locals.insert(
                pname.clone(),
                LocalVar {
                    offset: -(stack_bytes as i32),
                    ty: pty.clone(),
                },
            );
        }
        collect_locals(&func.body, &self.types, &mut locals, &mut stack_bytes)?;

        let frame_size = align_up(stack_bytes, 16) as u32;

        // Prologue: push rbp ; mov rbp, rsp ; sub rsp, frame_size
        self.emit(&[0x55, 0x48, 0x89, 0xE5]);
        if frame_size > 0 {
            self.emit(&[0x48, 0x81, 0xEC]);
            self.emit(&frame_size.to_le_bytes());
        }

        // Spill SysV AMD64 parameter registers into parameter slots.
        for (idx, (pname, _)) in func.params.iter().enumerate() {
            let disp = locals[pname].offset;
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
        locals: &BTreeMap<String, LocalVar>,
        ret_patches: &mut Vec<usize>,
        loops: &mut Vec<LoopCtx>,
    ) -> Result<(), String> {
        match stmt {
            Stmt::Decl { name, ty: _, init } => {
                let local = locals
                    .get(name)
                    .ok_or_else(|| format!("internal: missing slot for '{name}'"))?;
                match (&local.ty, init) {
                    (CType::Struct(_) | CType::Array(_, _), None) => {
                        let size = self.types.sizeof(&local.ty)?;
                        self.emit_zero_local(local.offset, size);
                    }
                    (CType::Array(elem, len), Some(Expr::Str(bytes))) if elem.is_char() => {
                        if bytes.len() > *len {
                            return Err(format!("string initializer too long for local '{name}'"));
                        }
                        self.emit_zero_local(local.offset, *len);
                        if !bytes.is_empty() {
                            let rodata_off = self.intern_string(bytes);
                            self.emit_rodata_addr_rax(rodata_off);
                            self.emit(&[0x48, 0x89, 0xC6]); // mov rsi, rax
                            self.emit_lea_rdi_local(local.offset);
                            self.emit_copy_bytes(bytes.len());
                        }
                    }
                    (CType::Array(_, _), Some(_)) => {
                        return Err(format!("unsupported initializer for local array '{name}'"));
                    }
                    (CType::Struct(_), Some(expr)) => {
                        let size = self.types.sizeof(&local.ty)?;
                        let src_ty = self.emit_lvalue_addr(expr, locals)?;
                        if src_ty != local.ty {
                            return Err(format!(
                                "type mismatch initializing struct '{name}': expected {:?}, got {src_ty:?}",
                                local.ty
                            ));
                        }
                        self.emit(&[0x48, 0x89, 0xC6]); // mov rsi, rax
                        self.emit_lea_rdi_local(local.offset);
                        self.emit_copy_bytes(size);
                    }
                    (_, Some(expr)) => {
                        self.emit_expr(expr, locals)?;
                        self.emit_store_local_typed(local.offset, &local.ty)?;
                    }
                    (_, None) => {
                        self.emit(&[0x31, 0xC0]); // xor eax, eax
                        self.emit_store_local_typed(local.offset, &local.ty)?;
                    }
                }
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
}

fn collect_locals(
    stmts: &[Stmt],
    types: &TypeTable,
    locals: &mut BTreeMap<String, LocalVar>,
    stack_bytes: &mut usize,
) -> Result<(), String> {
    for stmt in stmts {
        match stmt {
            Stmt::Decl { name, ty, .. } => {
                if let Some(existing) = locals.get(name) {
                    if existing.ty != *ty {
                        return Err(format!(
                            "conflicting redeclaration of local '{name}' with type {ty:?}"
                        ));
                    }
                    continue;
                }
                let size = types.sizeof(ty)?;
                let alloc_size = align_up(size.max(1), 8);
                *stack_bytes += alloc_size;
                locals.insert(
                    name.clone(),
                    LocalVar {
                        offset: -(*stack_bytes as i32),
                        ty: ty.clone(),
                    },
                );
            }
            Stmt::Block(inner) => collect_locals(inner, types, locals, stack_bytes)?,
            Stmt::If {
                then_branch,
                else_branch,
                ..
            } => {
                collect_locals(
                    core::slice::from_ref(then_branch),
                    types,
                    locals,
                    stack_bytes,
                )?;
                if let Some(eb) = else_branch {
                    collect_locals(core::slice::from_ref(eb), types, locals, stack_bytes)?;
                }
            }
            Stmt::While { body, .. } => {
                collect_locals(core::slice::from_ref(body), types, locals, stack_bytes)?;
            }
            Stmt::For { init, body, .. } => {
                if let Some(i) = init {
                    collect_locals(core::slice::from_ref(i), types, locals, stack_bytes)?;
                }
                collect_locals(core::slice::from_ref(body), types, locals, stack_bytes)?;
            }
            _ => {}
        }
    }
    Ok(())
}
