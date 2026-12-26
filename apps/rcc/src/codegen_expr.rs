// SPDX-License-Identifier: Apache-2.0
//! Typed expression and lvalue `x86_64` code generation for RusticOS `rcc` v2 (`M82`).

use alloc::{boxed::Box, collections::BTreeMap, format, string::String};

use crate::codegen::{Codegen, LocalVar};
use crate::parser::{BinOp, Expr, UnOp};
use crate::types::CType;

fn promote_int(a: &CType, b: &CType) -> CType {
    if matches!(a, CType::Long) || matches!(b, CType::Long) {
        CType::Long
    } else {
        CType::Int
    }
}

impl Codegen {
    /// Emits code that places the address of lvalue `expr` into `rax`, returning its un-decayed [`CType`].
    pub(crate) fn emit_lvalue_addr(
        &mut self,
        expr: &Expr,
        locals: &BTreeMap<String, LocalVar>,
    ) -> Result<CType, String> {
        match expr {
            Expr::Var(name) => {
                if let Some(local) = locals.get(name) {
                    self.emit_lea_rax_local(local.offset);
                    Ok(local.ty.clone())
                } else if let Some(global) = self.globals.get(name) {
                    let offset = global.offset;
                    let ty = global.ty.clone();
                    self.emit_data_addr_rax(offset);
                    Ok(ty)
                } else {
                    Err(format!("undefined variable '{name}'"))
                }
            }
            Expr::Unary(UnOp::Deref, inner) => {
                let ptr_ty = self.emit_expr(inner, locals)?;
                match ptr_ty {
                    CType::Ptr(elem) => Ok(*elem),
                    other => Err(format!("cannot dereference non-pointer type {other:?}")),
                }
            }
            Expr::Index(base, idx) => {
                let ptr_ty = self.emit_expr(base, locals)?;
                let CType::Ptr(elem) = ptr_ty else {
                    return Err(format!("cannot index non-pointer/array type {ptr_ty:?}"));
                };
                let elem_size = self.types.sizeof(&elem)?;
                self.text.push(0x50); // push rax (base ptr)
                self.emit_expr(idx, locals)?;
                self.emit_mul_rax_const(elem_size);
                self.text.push(0x59); // pop rcx (base ptr)
                self.emit(&[0x48, 0x01, 0xC8]); // add rax, rcx
                Ok(*elem)
            }
            Expr::Member {
                base,
                field,
                through_ptr,
            } => {
                let struct_name = if *through_ptr {
                    let ptr_ty = self.emit_expr(base, locals)?;
                    match ptr_ty {
                        CType::Ptr(inner) => match *inner {
                            CType::Struct(name) => name,
                            other => {
                                return Err(format!(
                                    "'->' requires pointer to struct, got pointer to {other:?}"
                                ));
                            }
                        },
                        other => {
                            return Err(format!("'->' requires pointer to struct, got {other:?}"));
                        }
                    }
                } else {
                    let base_ty = self.emit_lvalue_addr(base, locals)?;
                    match base_ty {
                        CType::Struct(name) => name,
                        other => {
                            return Err(format!("'.' requires struct lvalue, got {other:?}"));
                        }
                    }
                };
                let (field_off, field_ty) = self.types.field_info(&struct_name, field)?;
                self.emit_add_rax_const(field_off);
                Ok(field_ty)
            }
            _ => Err(String::from("expression is not an assignable lvalue")),
        }
    }

    /// Emits code evaluating `expr` into `rax`, returning its evaluated (array-decayed) [`CType`].
    pub(crate) fn emit_expr(
        &mut self,
        expr: &Expr,
        locals: &BTreeMap<String, LocalVar>,
    ) -> Result<CType, String> {
        match expr {
            Expr::Int(v) => {
                self.emit(&[0x48, 0xB8]); // movabs rax, imm64
                self.emit(&v.to_le_bytes());
                Ok(CType::Int)
            }
            Expr::Char(v) => {
                self.emit(&[0x48, 0xB8]); // movabs rax, imm64
                self.emit(&v.to_le_bytes());
                Ok(CType::Char)
            }
            Expr::Str(bytes) => {
                let rodata_offset = self.intern_string(bytes);
                self.emit_rodata_addr_rax(rodata_offset);
                Ok(CType::Ptr(Box::new(CType::Char)))
            }
            Expr::Var(_) | Expr::Index(_, _) | Expr::Member { .. } => {
                let ty = self.emit_lvalue_addr(expr, locals)?;
                self.finish_rvalue_load(ty)
            }
            Expr::Unary(UnOp::AddrOf, inner) => {
                let ty = self.emit_lvalue_addr(inner, locals)?;
                Ok(CType::Ptr(Box::new(ty)))
            }
            Expr::Unary(UnOp::Deref, inner) => {
                let ptr_ty = self.emit_expr(inner, locals)?;
                let CType::Ptr(elem) = ptr_ty else {
                    return Err(format!("cannot dereference non-pointer type {ptr_ty:?}"));
                };
                self.finish_rvalue_load(*elem)
            }
            Expr::Unary(UnOp::PreInc, inner) => self.emit_inc_dec(inner, locals, true, true),
            Expr::Unary(UnOp::PreDec, inner) => self.emit_inc_dec(inner, locals, false, true),
            Expr::PostInc(inner) => self.emit_inc_dec(inner, locals, true, false),
            Expr::PostDec(inner) => self.emit_inc_dec(inner, locals, false, false),
            Expr::Unary(op, inner) => {
                let ty = self.emit_expr(inner, locals)?;
                match op {
                    UnOp::Neg => {
                        self.emit(&[0x48, 0xF7, 0xD8]); // neg rax
                        Ok(promote_int(&ty, &CType::Int))
                    }
                    UnOp::BitNot => {
                        self.emit(&[0x48, 0xF7, 0xD0]); // not rax
                        Ok(promote_int(&ty, &CType::Int))
                    }
                    UnOp::Not => {
                        self.emit(&[
                            0x48, 0x85, 0xC0, // test rax, rax
                            0x0F, 0x94, 0xC0, // sete al
                            0x48, 0x0F, 0xB6, 0xC0, // movzx rax, al
                        ]);
                        Ok(CType::Int)
                    }
                    UnOp::AddrOf | UnOp::Deref | UnOp::PreInc | UnOp::PreDec => unreachable!(),
                }
            }
            Expr::Assign { target, value } => {
                let dst_ty = self.emit_lvalue_addr(target, locals)?;
                if matches!(dst_ty, CType::Struct(_)) {
                    let size = self.types.sizeof(&dst_ty)?;
                    self.text.push(0x50); // push rax (dst)
                    let src_ty = self.emit_lvalue_addr(value, locals)?;
                    if src_ty != dst_ty {
                        return Err(format!(
                            "incompatible struct assignment: expected {dst_ty:?}, got {src_ty:?}"
                        ));
                    }
                    self.emit(&[0x48, 0x89, 0xC6]); // mov rsi, rax
                    self.text.push(0x5F); // pop rdi (dst)
                    self.text.push(0x57); // push rdi (preserve dst addr as expr value)
                    self.emit_copy_bytes(size);
                    self.text.push(0x58); // pop rax
                    return Ok(dst_ty);
                }
                if !dst_ty.is_scalar() {
                    return Err(format!("cannot assign to lvalue of type {dst_ty:?}"));
                }
                self.text.push(0x50); // push rax (dst addr)
                self.emit_expr(value, locals)?;
                if dst_ty.is_char() {
                    self.emit(&[0x48, 0x0F, 0xB6, 0xC0]); // movzx rax, al
                }
                self.text.push(0x59); // pop rcx (dst addr)
                self.emit_store_to_rcx(&dst_ty)?;
                Ok(dst_ty)
            }
            Expr::CompoundAssign { op, target, value } => {
                let dst_ty = self.emit_lvalue_addr(target, locals)?;
                if !dst_ty.is_scalar() {
                    return Err(format!("cannot compound-assign lvalue of type {dst_ty:?}"));
                }
                self.text.push(0x50); // push rax (dst addr)
                self.emit_load_from_rax(&dst_ty)?;
                self.text.push(0x50); // push rax (old value)
                let rhs_ty = self.emit_expr(value, locals)?;
                self.emit(&[0x48, 0x89, 0xC1, 0x58]); // mov rcx, rax ; pop rax (rax=old, rcx=rhs)
                self.emit_binary_alu(*op, &dst_ty, &rhs_ty)?;
                if dst_ty.is_char() {
                    self.emit(&[0x48, 0x0F, 0xB6, 0xC0]); // movzx rax, al
                }
                self.text.push(0x59); // pop rcx (dst addr)
                self.emit_store_to_rcx(&dst_ty)?;
                Ok(dst_ty)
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
                Ok(CType::Int)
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
                Ok(CType::Int)
            }
            Expr::Binary(op, lhs, rhs) => {
                let lhs_ty = self.emit_expr(lhs, locals)?;
                self.text.push(0x50); // push rax
                let rhs_ty = self.emit_expr(rhs, locals)?;
                self.emit(&[0x48, 0x89, 0xC1, 0x58]); // mov rcx, rax ; pop rax
                self.emit_binary_alu(*op, &lhs_ty, &rhs_ty)
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                self.emit_expr(cond, locals)?;
                self.emit(&[0x48, 0x85, 0xC0]); // test rax, rax
                let jz_else = self.emit_jcc_placeholder(0x84);
                let then_ty = self.emit_expr(then_expr, locals)?;
                let jmp_end = self.emit_jmp_placeholder();
                let else_off = self.text.len();
                self.patch_rel32(jz_else, else_off);
                let else_ty = self.emit_expr(else_expr, locals)?;
                let end_off = self.text.len();
                self.patch_rel32(jmp_end, end_off);
                if then_ty.is_ptr() {
                    Ok(then_ty)
                } else if else_ty.is_ptr() {
                    Ok(else_ty)
                } else {
                    Ok(promote_int(&then_ty, &else_ty))
                }
            }
            Expr::SizeofType(ty) => {
                let sz = self.types.sizeof(ty)? as i64;
                self.emit(&[0x48, 0xB8]); // movabs rax, imm64
                self.emit(&sz.to_le_bytes());
                Ok(CType::Long)
            }
            Expr::SizeofExpr(inner) => {
                let ty = self.type_of_expr(inner, locals)?;
                let sz = self.types.sizeof(&ty)? as i64;
                self.emit(&[0x48, 0xB8]); // movabs rax, imm64
                self.emit(&sz.to_le_bytes());
                Ok(CType::Long)
            }
            Expr::Cast(target_ty, inner) => {
                self.emit_expr(inner, locals)?;
                if target_ty.is_char() {
                    self.emit(&[0x48, 0x0F, 0xB6, 0xC0]); // movzx rax, al
                }
                Ok(target_ty.clone())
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
                Ok(self
                    .func_ret_types
                    .get(callee)
                    .cloned()
                    .unwrap_or(CType::Int))
            }
        }
    }

    fn finish_rvalue_load(&mut self, ty: CType) -> Result<CType, String> {
        match ty {
            CType::Array(elem, _) => Ok(CType::Ptr(elem)), // array decays to pointer in rax
            CType::Struct(_) => Ok(ty),
            scalar => {
                self.emit_load_from_rax(&scalar)?;
                Ok(scalar)
            }
        }
    }

    fn emit_inc_dec(
        &mut self,
        inner: &Expr,
        locals: &BTreeMap<String, LocalVar>,
        is_inc: bool,
        is_pre: bool,
    ) -> Result<CType, String> {
        let ty = self.emit_lvalue_addr(inner, locals)?;
        if !ty.is_scalar() {
            return Err(format!("cannot increment/decrement type {ty:?}"));
        }
        let step = if ty.is_ptr() {
            self.types.stride(&ty)?
        } else {
            1
        };
        self.text.push(0x50); // push rax (addr)
        self.emit_load_from_rax(&ty)?;
        if !is_pre {
            self.emit(&[0x48, 0x89, 0xC2]); // mov rdx, rax (save old value)
        }
        if is_inc {
            self.emit_add_rax_const(step);
        } else {
            self.emit_sub_rax_const(step);
        }
        if ty.is_char() {
            self.emit(&[0x48, 0x0F, 0xB6, 0xC0]); // movzx rax, al
        }
        self.text.push(0x59); // pop rcx (addr)
        self.emit_store_to_rcx(&ty)?;
        if !is_pre {
            self.emit(&[0x48, 0x89, 0xD0]); // mov rax, rdx (return old value)
        }
        Ok(ty)
    }

    fn emit_binary_alu(
        &mut self,
        op: BinOp,
        lhs_ty: &CType,
        rhs_ty: &CType,
    ) -> Result<CType, String> {
        match op {
            BinOp::Add => match (lhs_ty.is_ptr(), rhs_ty.is_ptr()) {
                (true, true) => Err(String::from("cannot add two pointers")),
                (true, false) => {
                    let stride = self.types.stride(lhs_ty)?;
                    self.emit_mul_rcx_const(stride);
                    self.emit(&[0x48, 0x01, 0xC8]); // add rax, rcx
                    Ok(lhs_ty.clone())
                }
                (false, true) => {
                    let stride = self.types.stride(rhs_ty)?;
                    self.emit_mul_rax_const(stride);
                    self.emit(&[0x48, 0x01, 0xC8]); // add rax, rcx
                    Ok(rhs_ty.clone())
                }
                (false, false) => {
                    self.emit(&[0x48, 0x01, 0xC8]); // add rax, rcx
                    Ok(promote_int(lhs_ty, rhs_ty))
                }
            },
            BinOp::Sub => match (lhs_ty.is_ptr(), rhs_ty.is_ptr()) {
                (true, false) => {
                    let stride = self.types.stride(lhs_ty)?;
                    self.emit_mul_rcx_const(stride);
                    self.emit(&[0x48, 0x29, 0xC8]); // sub rax, rcx
                    Ok(lhs_ty.clone())
                }
                (true, true) => {
                    let stride = self.types.stride(lhs_ty)?;
                    self.emit(&[0x48, 0x29, 0xC8]); // sub rax, rcx
                    self.emit_div_rax_const(stride);
                    Ok(CType::Long)
                }
                (false, true) => Err(String::from("cannot subtract pointer from integer")),
                (false, false) => {
                    self.emit(&[0x48, 0x29, 0xC8]); // sub rax, rcx
                    Ok(promote_int(lhs_ty, rhs_ty))
                }
            },
            BinOp::Mul => {
                self.emit(&[0x48, 0x0F, 0xAF, 0xC1]);
                Ok(promote_int(lhs_ty, rhs_ty))
            }
            BinOp::Div => {
                self.emit(&[0x48, 0x99, 0x48, 0xF7, 0xF9]);
                Ok(promote_int(lhs_ty, rhs_ty))
            }
            BinOp::Rem => {
                self.emit(&[0x48, 0x99, 0x48, 0xF7, 0xF9, 0x48, 0x89, 0xD0]);
                Ok(promote_int(lhs_ty, rhs_ty))
            }
            BinOp::BitAnd => {
                self.emit(&[0x48, 0x21, 0xC8]);
                Ok(promote_int(lhs_ty, rhs_ty))
            }
            BinOp::BitOr => {
                self.emit(&[0x48, 0x09, 0xC8]);
                Ok(promote_int(lhs_ty, rhs_ty))
            }
            BinOp::BitXor => {
                self.emit(&[0x48, 0x31, 0xC8]);
                Ok(promote_int(lhs_ty, rhs_ty))
            }
            BinOp::Shl => {
                self.emit(&[0x48, 0xD3, 0xE0]);
                Ok(promote_int(lhs_ty, rhs_ty))
            }
            BinOp::Shr => {
                self.emit(&[0x48, 0xD3, 0xF8]);
                Ok(promote_int(lhs_ty, rhs_ty))
            }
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
                Ok(CType::Int)
            }
            BinOp::LogAnd | BinOp::LogOr => unreachable!(),
        }
    }

    /// Computes the static [`CType`] of `expr` without emitting machine code (for `sizeof(expr)`).
    fn type_of_expr(
        &self,
        expr: &Expr,
        locals: &BTreeMap<String, LocalVar>,
    ) -> Result<CType, String> {
        match expr {
            Expr::Int(_) => Ok(CType::Int),
            Expr::Char(_) => Ok(CType::Char),
            Expr::Str(bytes) => Ok(CType::Array(Box::new(CType::Char), bytes.len() + 1)),
            Expr::Var(name) => locals
                .get(name)
                .map(|l| l.ty.clone())
                .or_else(|| self.globals.get(name).map(|g| g.ty.clone()))
                .ok_or_else(|| format!("undefined variable '{name}'")),
            Expr::Unary(UnOp::AddrOf, inner) => {
                Ok(CType::Ptr(Box::new(self.type_of_expr(inner, locals)?)))
            }
            Expr::Unary(UnOp::Deref, inner) => match self.type_of_expr(inner, locals)?.decay() {
                CType::Ptr(elem) => Ok(*elem),
                other => Err(format!("cannot dereference non-pointer type {other:?}")),
            },
            Expr::Unary(UnOp::PreInc | UnOp::PreDec, inner)
            | Expr::PostInc(inner)
            | Expr::PostDec(inner) => self.type_of_expr(inner, locals),
            Expr::Unary(UnOp::Not, _) => Ok(CType::Int),
            Expr::Unary(UnOp::Neg | UnOp::BitNot, inner) => {
                let ty = self.type_of_expr(inner, locals)?;
                Ok(promote_int(&ty, &CType::Int))
            }
            Expr::Index(base, _) => match self.type_of_expr(base, locals)?.decay() {
                CType::Ptr(elem) => Ok(*elem),
                other => Err(format!("cannot index non-pointer/array type {other:?}")),
            },
            Expr::Member {
                base,
                field,
                through_ptr,
            } => {
                let sname = if *through_ptr {
                    match self.type_of_expr(base, locals)?.decay() {
                        CType::Ptr(inner) => match *inner {
                            CType::Struct(n) => n,
                            other => return Err(format!("'->' on non-struct pointer {other:?}")),
                        },
                        other => return Err(format!("'->' on non-pointer {other:?}")),
                    }
                } else {
                    match self.type_of_expr(base, locals)? {
                        CType::Struct(n) => n,
                        other => return Err(format!("'.' on non-struct {other:?}")),
                    }
                };
                Ok(self.types.field_info(&sname, field)?.1)
            }
            Expr::Assign { target, .. } | Expr::CompoundAssign { target, .. } => {
                self.type_of_expr(target, locals)
            }
            Expr::Ternary {
                then_expr,
                else_expr,
                ..
            } => {
                let t = self.type_of_expr(then_expr, locals)?.decay();
                let e = self.type_of_expr(else_expr, locals)?.decay();
                if t.is_ptr() {
                    Ok(t)
                } else if e.is_ptr() {
                    Ok(e)
                } else {
                    Ok(promote_int(&t, &e))
                }
            }
            Expr::Binary(op, l, r) => {
                let lt = self.type_of_expr(l, locals)?.decay();
                let rt = self.type_of_expr(r, locals)?.decay();
                match op {
                    BinOp::Add if lt.is_ptr() => Ok(lt),
                    BinOp::Add if rt.is_ptr() => Ok(rt),
                    BinOp::Sub if lt.is_ptr() && rt.is_ptr() => Ok(CType::Long),
                    BinOp::Sub if lt.is_ptr() => Ok(lt),
                    BinOp::Eq
                    | BinOp::Ne
                    | BinOp::Lt
                    | BinOp::Le
                    | BinOp::Gt
                    | BinOp::Ge
                    | BinOp::LogAnd
                    | BinOp::LogOr => Ok(CType::Int),
                    _ => Ok(promote_int(&lt, &rt)),
                }
            }
            Expr::SizeofType(_) | Expr::SizeofExpr(_) => Ok(CType::Long),
            Expr::Cast(ty, _) => Ok(ty.clone()),
            Expr::Call { callee, .. } => Ok(self
                .func_ret_types
                .get(callee)
                .cloned()
                .unwrap_or(CType::Int)),
        }
    }
}
