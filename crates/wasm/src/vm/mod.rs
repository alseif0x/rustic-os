// SPDX-License-Identifier: Apache-2.0
//! Fuel-bounded, `#![no_std]`, `#![forbid(unsafe_code)]` WebAssembly 1.0 interpreter.

mod ops;

use alloc::{vec, vec::Vec};

use crate::{
    leb128::Cursor,
    module::{BlockType, ConstExpr, MAX_MEMORY_PAGES, Module, PAGE_SIZE, ValType, read_block_type},
};

use self::ops::{exec_fc_prefix, exec_load, exec_numeric, exec_store};

/// Default per-execution instruction fuel limit.
pub const DEFAULT_FUEL: u64 = 2_000_000;
/// Maximum nested function call depth.
pub const MAX_CALL_DEPTH: usize = 256;
/// Maximum operand stack height.
pub const MAX_VALUE_STACK: usize = 8192;

/// Runtime WebAssembly scalar value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Val {
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
}

impl Val {
    pub const fn default_for(ty: ValType) -> Self {
        match ty {
            ValType::I32 => Self::I32(0),
            ValType::I64 => Self::I64(0),
            ValType::F32 => Self::F32(0.0),
            ValType::F64 => Self::F64(0.0),
        }
    }

    pub fn as_i32(self) -> Result<i32, Trap> {
        match self {
            Self::I32(v) => Ok(v),
            _ => Err(Trap::TypeMismatch),
        }
    }

    pub fn as_i64(self) -> Result<i64, Trap> {
        match self {
            Self::I64(v) => Ok(v),
            _ => Err(Trap::TypeMismatch),
        }
    }

    pub fn as_f32(self) -> Result<f32, Trap> {
        match self {
            Self::F32(v) => Ok(v),
            _ => Err(Trap::TypeMismatch),
        }
    }

    pub fn as_f64(self) -> Result<f64, Trap> {
        match self {
            Self::F64(v) => Ok(v),
            _ => Err(Trap::TypeMismatch),
        }
    }
}

/// Deterministic execution trap or clean `proc_exit` signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trap {
    /// Clean process termination initiated by WASI `proc_exit(code)`.
    Exit(u32),
    Unreachable,
    OutOfFuel,
    StackOverflow,
    StackUnderflow,
    CallDepthExceeded,
    MemoryOutOfBounds,
    IntegerDivideByZero,
    IntegerOverflow,
    InvalidConversion,
    UndefinedElement,
    IndirectCallTypeMismatch,
    TypeMismatch,
    UnknownImport,
    InvalidFunctionIndex,
    InvalidLocalIndex,
    InvalidGlobalIndex,
    ImmutableGlobal,
    UnsupportedOpcode(u8),
    MalformedBytecode,
}

impl Trap {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exit(_) => "exit",
            Self::Unreachable => "unreachable",
            Self::OutOfFuel => "out_of_fuel",
            Self::StackOverflow => "stack_overflow",
            Self::StackUnderflow => "stack_underflow",
            Self::CallDepthExceeded => "call_depth_exceeded",
            Self::MemoryOutOfBounds => "memory_oob",
            Self::IntegerDivideByZero => "div_by_zero",
            Self::IntegerOverflow => "int_overflow",
            Self::InvalidConversion => "invalid_conversion",
            Self::UndefinedElement => "undefined_element",
            Self::IndirectCallTypeMismatch => "indirect_type_mismatch",
            Self::TypeMismatch => "type_mismatch",
            Self::UnknownImport => "unknown_import",
            Self::InvalidFunctionIndex => "invalid_func_idx",
            Self::InvalidLocalIndex => "invalid_local_idx",
            Self::InvalidGlobalIndex => "invalid_global_idx",
            Self::ImmutableGlobal => "immutable_global",
            Self::UnsupportedOpcode(_) => "unsupported_opcode",
            Self::MalformedBytecode => "malformed_bytecode",
        }
    }
}

/// Host import dispatcher invoked whenever a module calls an imported function.
pub trait HostDispatcher {
    fn call_import(
        &mut self,
        module: &str,
        name: &str,
        args: &[Val],
        memory: &mut [u8],
    ) -> Result<Option<Val>, Trap>;
}

/// Empty dispatcher that rejects all imports (useful for pure compute modules).
pub struct NoopHost;

impl HostDispatcher for NoopHost {
    fn call_import(
        &mut self,
        _module: &str,
        _name: &str,
        _args: &[Val],
        _memory: &mut [u8],
    ) -> Result<Option<Val>, Trap> {
        Err(Trap::UnknownImport)
    }
}

#[derive(Clone, Copy, Debug)]
struct Label {
    stack_height: usize,
    arity: usize,
    branch_pc: usize,
    is_loop: bool,
}

struct CallFrame {
    body_idx: usize,
    pc: usize,
    locals: Vec<Val>,
    stack_base: usize,
    label_base: usize,
    result_arity: usize,
}

/// Instantiated WebAssembly 1.0 module with isolated linear memory, globals, table, and fuel.
pub struct Instance<'m> {
    module: &'m Module,
    memory: Vec<u8>,
    max_pages: u32,
    globals: Vec<Val>,
    table: Vec<Option<u32>>,
    dropped_data: Vec<bool>,
    fuel_limit: u64,
    fuel_used: u64,
}

impl<'m> Instance<'m> {
    /// Instantiates a parsed [`Module`], initializes globals, table elements,
    /// active linear-memory data segments, and runs the optional `start` function.
    pub fn instantiate(
        module: &'m Module,
        fuel_limit: u64,
        host: &mut impl HostDispatcher,
    ) -> Result<Self, Trap> {
        let mut globals = Vec::with_capacity(module.globals.len());
        for g in &module.globals {
            let val = eval_const(&g.init, &globals)?;
            globals.push(val);
        }

        let (init_pages, max_pages) = match module.memory {
            Some(lim) => {
                let max = lim.max.unwrap_or(MAX_MEMORY_PAGES).min(MAX_MEMORY_PAGES);
                if lim.min > max {
                    return Err(Trap::MemoryOutOfBounds);
                }
                (lim.min, max)
            }
            None => (0, 0),
        };
        let mut memory = vec![0u8; (init_pages as usize) * PAGE_SIZE];

        let mut dropped_data = Vec::with_capacity(module.data.len());
        for seg in &module.data {
            if let Some(ref expr) = seg.offset {
                let off = eval_const(expr, &globals)?.as_i32()? as u32 as usize;
                let end = off
                    .checked_add(seg.data.len())
                    .ok_or(Trap::MemoryOutOfBounds)?;
                if end > memory.len() {
                    return Err(Trap::MemoryOutOfBounds);
                }
                memory[off..end].copy_from_slice(&seg.data);
                // Active data segments are implicitly dropped after instantiation (bulk-memory spec).
                dropped_data.push(true);
            } else {
                dropped_data.push(false);
            }
        }

        let table_len = module.table.map_or(0, |t| t.min as usize);
        let mut table = vec![None; table_len];
        for seg in &module.elements {
            let Some(ref offset_expr) = seg.offset else {
                continue;
            };
            let off = eval_const(offset_expr, &globals)?.as_i32()? as u32 as usize;
            let end = off
                .checked_add(seg.func_indices.len())
                .ok_or(Trap::UndefinedElement)?;
            if end > table.len() {
                return Err(Trap::UndefinedElement);
            }
            for (i, &fidx) in seg.func_indices.iter().enumerate() {
                table[off + i] = Some(fidx);
            }
        }

        let mut inst = Self {
            module,
            memory,
            max_pages,
            globals,
            table,
            dropped_data,
            fuel_limit,
            fuel_used: 0,
        };
        if let Some(start_idx) = module.start {
            let _ = inst.call_func_idx(start_idx, &[], host)?;
        }
        Ok(inst)
    }

    pub fn memory(&self) -> &[u8] {
        &self.memory
    }

    pub fn memory_mut(&mut self) -> &mut [u8] {
        &mut self.memory
    }

    pub const fn fuel_used(&self) -> u64 {
        self.fuel_used
    }

    /// Invokes a named exported function with `args` and returns its result values.
    pub fn call_export(
        &mut self,
        name: &str,
        args: &[Val],
        host: &mut impl HostDispatcher,
    ) -> Result<Vec<Val>, Trap> {
        let fidx = self
            .module
            .find_export_func(name)
            .ok_or(Trap::InvalidFunctionIndex)?;
        self.call_func_idx(fidx, args, host)
    }

    /// Invokes a function by module function index.
    pub fn call_func_idx(
        &mut self,
        func_idx: u32,
        args: &[Val],
        host: &mut impl HostDispatcher,
    ) -> Result<Vec<Val>, Trap> {
        let sig = self
            .module
            .func_type(func_idx)
            .ok_or(Trap::InvalidFunctionIndex)?;
        if sig.params.len() != args.len() {
            return Err(Trap::TypeMismatch);
        }

        let mut vstack: Vec<Val> = Vec::with_capacity(64);
        let mut labels: Vec<Label> = Vec::with_capacity(32);
        let mut frames: Vec<CallFrame> = Vec::with_capacity(16);

        let import_count = self.module.func_imports.len();
        if (func_idx as usize) < import_count {
            let imp = &self.module.func_imports[func_idx as usize];
            let ret = host.call_import(&imp.module, &imp.name, args, &mut self.memory)?;
            return Ok(ret.into_iter().collect());
        }

        let body_idx = (func_idx as usize) - import_count;
        push_frame(self.module, body_idx, args, &vstack, &labels, &mut frames)?;

        while let Some(frame) = frames.last_mut() {
            self.fuel_used = self.fuel_used.saturating_add(1);
            if self.fuel_used > self.fuel_limit {
                return Err(Trap::OutOfFuel);
            }

            let body = &self.module.bodies[frame.body_idx];
            if frame.pc >= body.code.len() {
                return Err(Trap::MalformedBytecode);
            }

            let op_pc = frame.pc;
            let mut cur = Cursor::new(&body.code[op_pc..]);
            let op = cur.read_u8().map_err(|_| Trap::MalformedBytecode)?;

            match op {
                0x00 => return Err(Trap::Unreachable),
                0x01 => {
                    frame.pc = op_pc + cur.pos();
                }
                0x02 => {
                    // block
                    let bt = read_block_type(&mut cur).map_err(|_| Trap::MalformedBytecode)?;
                    let (param_n, res_n) = block_arity(self.module, bt)?;
                    let target = body.control.get(&op_pc).ok_or(Trap::MalformedBytecode)?;
                    let next_pc = op_pc + cur.pos();
                    let stack_height = vstack
                        .len()
                        .checked_sub(param_n)
                        .ok_or(Trap::StackUnderflow)?;
                    labels.push(Label {
                        stack_height,
                        arity: res_n,
                        branch_pc: target.end_pc,
                        is_loop: false,
                    });
                    frame.pc = next_pc;
                }
                0x03 => {
                    // loop
                    let bt = read_block_type(&mut cur).map_err(|_| Trap::MalformedBytecode)?;
                    let (param_n, _res_n) = block_arity(self.module, bt)?;
                    let _ = body.control.get(&op_pc).ok_or(Trap::MalformedBytecode)?;
                    let next_pc = op_pc + cur.pos();
                    let stack_height = vstack
                        .len()
                        .checked_sub(param_n)
                        .ok_or(Trap::StackUnderflow)?;
                    labels.push(Label {
                        stack_height,
                        arity: param_n,
                        branch_pc: next_pc,
                        is_loop: true,
                    });
                    frame.pc = next_pc;
                }
                0x04 => {
                    // if
                    let bt = read_block_type(&mut cur).map_err(|_| Trap::MalformedBytecode)?;
                    let (param_n, res_n) = block_arity(self.module, bt)?;
                    let target = body.control.get(&op_pc).ok_or(Trap::MalformedBytecode)?;
                    let cond = pop_i32(&mut vstack)?;
                    let next_pc = op_pc + cur.pos();
                    let stack_height = vstack
                        .len()
                        .checked_sub(param_n)
                        .ok_or(Trap::StackUnderflow)?;
                    if cond != 0 {
                        labels.push(Label {
                            stack_height,
                            arity: res_n,
                            branch_pc: target.end_pc,
                            is_loop: false,
                        });
                        frame.pc = next_pc;
                    } else if let Some(else_body_pc) = target.else_pc {
                        labels.push(Label {
                            stack_height,
                            arity: res_n,
                            branch_pc: target.end_pc,
                            is_loop: false,
                        });
                        frame.pc = else_body_pc;
                    } else {
                        frame.pc = target.end_pc;
                    }
                }
                0x05 => {
                    // else (reached at end of `then` branch -> jump past `end`)
                    let target = body.control.get(&op_pc).ok_or(Trap::MalformedBytecode)?;
                    let _ = labels.pop().ok_or(Trap::MalformedBytecode)?;
                    frame.pc = target.end_pc;
                }
                0x0b => {
                    // end
                    let next_pc = op_pc + cur.pos();
                    if labels.len() > frame.label_base {
                        let _ = labels.pop();
                        frame.pc = next_pc;
                    } else {
                        let finished = frames.pop().ok_or(Trap::MalformedBytecode)?;
                        let res = pop_n(&mut vstack, finished.result_arity)?;
                        vstack.truncate(finished.stack_base);
                        vstack.extend_from_slice(&res);
                    }
                }
                0x0c => {
                    // br
                    let depth = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)? as usize;
                    do_branch(depth, &mut vstack, &mut labels, &mut frames)?;
                }
                0x0d => {
                    // br_if
                    let depth = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)? as usize;
                    let next_pc = op_pc + cur.pos();
                    let cond = pop_i32(&mut vstack)?;
                    if cond != 0 {
                        do_branch(depth, &mut vstack, &mut labels, &mut frames)?;
                    } else {
                        frame.pc = next_pc;
                    }
                }
                0x0e => {
                    // br_table
                    let count = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)? as usize;
                    let mut targets = Vec::with_capacity(count);
                    for _ in 0..count {
                        targets.push(
                            cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)? as usize,
                        );
                    }
                    let default_target =
                        cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)? as usize;
                    let idx = pop_i32(&mut vstack)? as u32 as usize;
                    let depth = targets.get(idx).copied().unwrap_or(default_target);
                    do_branch(depth, &mut vstack, &mut labels, &mut frames)?;
                }
                0x0f => {
                    // return
                    let finished = frames.pop().ok_or(Trap::MalformedBytecode)?;
                    labels.truncate(finished.label_base);
                    let res = pop_n(&mut vstack, finished.result_arity)?;
                    vstack.truncate(finished.stack_base);
                    vstack.extend_from_slice(&res);
                }
                0x10 => {
                    // call
                    let callee = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)?;
                    frame.pc = op_pc + cur.pos();
                    invoke_callee(
                        self.module,
                        callee,
                        &mut vstack,
                        &labels,
                        &mut frames,
                        &mut self.memory,
                        host,
                    )?;
                }
                0x11 => {
                    // call_indirect
                    let expected_type = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)?;
                    let _table_idx = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)?;
                    frame.pc = op_pc + cur.pos();
                    let elem_idx = pop_i32(&mut vstack)? as u32 as usize;
                    let callee = self
                        .table
                        .get(elem_idx)
                        .and_then(|slot| *slot)
                        .ok_or(Trap::UndefinedElement)?;
                    let exp_sig = self
                        .module
                        .types
                        .get(expected_type as usize)
                        .ok_or(Trap::IndirectCallTypeMismatch)?;
                    let got_sig = self
                        .module
                        .func_type(callee)
                        .ok_or(Trap::InvalidFunctionIndex)?;
                    if exp_sig != got_sig {
                        return Err(Trap::IndirectCallTypeMismatch);
                    }
                    invoke_callee(
                        self.module,
                        callee,
                        &mut vstack,
                        &labels,
                        &mut frames,
                        &mut self.memory,
                        host,
                    )?;
                }
                0x1a => {
                    // drop
                    let _ = pop_val(&mut vstack)?;
                    frame.pc = op_pc + cur.pos();
                }
                0x1b | 0x1c => {
                    // select / typed select
                    if op == 0x1c {
                        let n = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)? as usize;
                        let _ = cur.read_bytes(n).map_err(|_| Trap::MalformedBytecode)?;
                    }
                    let c = pop_i32(&mut vstack)?;
                    let v2 = pop_val(&mut vstack)?;
                    let v1 = pop_val(&mut vstack)?;
                    push_val(&mut vstack, if c != 0 { v1 } else { v2 })?;
                    frame.pc = op_pc + cur.pos();
                }
                0x20 => {
                    // local.get
                    let idx = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)? as usize;
                    let v = *frame.locals.get(idx).ok_or(Trap::InvalidLocalIndex)?;
                    push_val(&mut vstack, v)?;
                    frame.pc = op_pc + cur.pos();
                }
                0x21 => {
                    // local.set
                    let idx = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)? as usize;
                    let v = pop_val(&mut vstack)?;
                    let slot = frame.locals.get_mut(idx).ok_or(Trap::InvalidLocalIndex)?;
                    *slot = v;
                    frame.pc = op_pc + cur.pos();
                }
                0x22 => {
                    // local.tee
                    let idx = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)? as usize;
                    let v = *vstack.last().ok_or(Trap::StackUnderflow)?;
                    let slot = frame.locals.get_mut(idx).ok_or(Trap::InvalidLocalIndex)?;
                    *slot = v;
                    frame.pc = op_pc + cur.pos();
                }
                0x23 => {
                    // global.get
                    let idx = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)? as usize;
                    let v = *self.globals.get(idx).ok_or(Trap::InvalidGlobalIndex)?;
                    push_val(&mut vstack, v)?;
                    frame.pc = op_pc + cur.pos();
                }
                0x24 => {
                    // global.set
                    let idx = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)? as usize;
                    let def = self
                        .module
                        .globals
                        .get(idx)
                        .ok_or(Trap::InvalidGlobalIndex)?;
                    if !def.mutable {
                        return Err(Trap::ImmutableGlobal);
                    }
                    let v = pop_val(&mut vstack)?;
                    self.globals[idx] = v;
                    frame.pc = op_pc + cur.pos();
                }
                0x28..=0x35 => {
                    // Loads
                    let _align = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)?;
                    let offset = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)?;
                    let base = pop_i32(&mut vstack)? as u32;
                    let addr = effective_addr(base, offset)?;
                    let val = exec_load(op, &self.memory, addr)?;
                    push_val(&mut vstack, val)?;
                    frame.pc = op_pc + cur.pos();
                }
                0x36..=0x3e => {
                    // Stores
                    let _align = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)?;
                    let offset = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)?;
                    let val = pop_val(&mut vstack)?;
                    let base = pop_i32(&mut vstack)? as u32;
                    let addr = effective_addr(base, offset)?;
                    exec_store(op, &mut self.memory, addr, val)?;
                    frame.pc = op_pc + cur.pos();
                }
                0x3f => {
                    // memory.size
                    let _mem = cur.read_u8().map_err(|_| Trap::MalformedBytecode)?;
                    let pages = (self.memory.len() / PAGE_SIZE) as i32;
                    push_val(&mut vstack, Val::I32(pages))?;
                    frame.pc = op_pc + cur.pos();
                }
                0x40 => {
                    // memory.grow
                    let _mem = cur.read_u8().map_err(|_| Trap::MalformedBytecode)?;
                    let delta = pop_i32(&mut vstack)? as u32;
                    let old_pages = (self.memory.len() / PAGE_SIZE) as u32;
                    let result = match old_pages.checked_add(delta) {
                        Some(new_pages) if new_pages <= self.max_pages => {
                            self.memory.resize((new_pages as usize) * PAGE_SIZE, 0);
                            old_pages as i32
                        }
                        _ => -1,
                    };
                    push_val(&mut vstack, Val::I32(result))?;
                    frame.pc = op_pc + cur.pos();
                }
                0x41 => {
                    let v = cur.read_i32_leb().map_err(|_| Trap::MalformedBytecode)?;
                    push_val(&mut vstack, Val::I32(v))?;
                    frame.pc = op_pc + cur.pos();
                }
                0x42 => {
                    let v = cur.read_i64_leb().map_err(|_| Trap::MalformedBytecode)?;
                    push_val(&mut vstack, Val::I64(v))?;
                    frame.pc = op_pc + cur.pos();
                }
                0x43 => {
                    let v = cur.read_f32_le().map_err(|_| Trap::MalformedBytecode)?;
                    push_val(&mut vstack, Val::F32(v))?;
                    frame.pc = op_pc + cur.pos();
                }
                0x44 => {
                    let v = cur.read_f64_le().map_err(|_| Trap::MalformedBytecode)?;
                    push_val(&mut vstack, Val::F64(v))?;
                    frame.pc = op_pc + cur.pos();
                }
                0x45..=0xc4 => {
                    exec_numeric(op, &mut vstack)?;
                    frame.pc = op_pc + cur.pos();
                }
                0xfc => {
                    let sub = cur.read_u32_leb().map_err(|_| Trap::MalformedBytecode)?;
                    exec_fc_prefix(
                        sub,
                        &mut cur,
                        &mut vstack,
                        &mut self.memory,
                        &self.module.data,
                        &mut self.dropped_data,
                    )?;
                    frame.pc = op_pc + cur.pos();
                }
                other => return Err(Trap::UnsupportedOpcode(other)),
            }
        }

        Ok(vstack)
    }
}

fn eval_const(expr: &ConstExpr, globals: &[Val]) -> Result<Val, Trap> {
    match *expr {
        ConstExpr::I32(v) => Ok(Val::I32(v)),
        ConstExpr::I64(v) => Ok(Val::I64(v)),
        ConstExpr::F32(v) => Ok(Val::F32(v)),
        ConstExpr::F64(v) => Ok(Val::F64(v)),
        ConstExpr::GlobalGet(idx) => globals
            .get(idx as usize)
            .copied()
            .ok_or(Trap::InvalidGlobalIndex),
    }
}

fn block_arity(module: &Module, bt: BlockType) -> Result<(usize, usize), Trap> {
    match bt {
        BlockType::Empty => Ok((0, 0)),
        BlockType::Val(_) => Ok((0, 1)),
        BlockType::TypeIdx(idx) => {
            let sig = module
                .types
                .get(idx as usize)
                .ok_or(Trap::MalformedBytecode)?;
            Ok((sig.params.len(), sig.results.len()))
        }
    }
}

fn push_frame(
    module: &Module,
    body_idx: usize,
    args: &[Val],
    vstack: &[Val],
    labels: &[Label],
    frames: &mut Vec<CallFrame>,
) -> Result<(), Trap> {
    if frames.len() >= MAX_CALL_DEPTH {
        return Err(Trap::CallDepthExceeded);
    }
    let type_idx = *module
        .func_type_indices
        .get(body_idx)
        .ok_or(Trap::InvalidFunctionIndex)?;
    let sig = module
        .types
        .get(type_idx as usize)
        .ok_or(Trap::InvalidFunctionIndex)?;
    let body = module
        .bodies
        .get(body_idx)
        .ok_or(Trap::InvalidFunctionIndex)?;
    let mut locals = Vec::with_capacity(args.len() + body.locals.len());
    locals.extend_from_slice(args);
    for &ty in &body.locals {
        locals.push(Val::default_for(ty));
    }
    frames.push(CallFrame {
        body_idx,
        pc: 0,
        locals,
        stack_base: vstack.len(),
        label_base: labels.len(),
        result_arity: sig.results.len(),
    });
    Ok(())
}

fn invoke_callee(
    module: &Module,
    callee: u32,
    vstack: &mut Vec<Val>,
    labels: &[Label],
    frames: &mut Vec<CallFrame>,
    memory: &mut [u8],
    host: &mut impl HostDispatcher,
) -> Result<(), Trap> {
    let sig = module.func_type(callee).ok_or(Trap::InvalidFunctionIndex)?;
    let args = pop_n(vstack, sig.params.len())?;
    let import_count = module.func_imports.len();
    if (callee as usize) < import_count {
        let imp = &module.func_imports[callee as usize];
        if let Some(ret) = host.call_import(&imp.module, &imp.name, &args, memory)? {
            push_val(vstack, ret)?;
        }
        return Ok(());
    }
    let body_idx = (callee as usize) - import_count;
    push_frame(module, body_idx, &args, vstack, labels, frames)
}

fn do_branch(
    depth: usize,
    vstack: &mut Vec<Val>,
    labels: &mut Vec<Label>,
    frames: &mut Vec<CallFrame>,
) -> Result<(), Trap> {
    let frame = frames.last_mut().ok_or(Trap::MalformedBytecode)?;
    let local_labels = labels.len() - frame.label_base;
    if depth == local_labels {
        let finished = frames.pop().ok_or(Trap::MalformedBytecode)?;
        labels.truncate(finished.label_base);
        let res = pop_n(vstack, finished.result_arity)?;
        vstack.truncate(finished.stack_base);
        vstack.extend_from_slice(&res);
        return Ok(());
    }
    if depth > local_labels {
        return Err(Trap::MalformedBytecode);
    }
    let target_idx = labels.len() - 1 - depth;
    let target = labels[target_idx];
    let kept = pop_n(vstack, target.arity)?;
    vstack.truncate(target.stack_height);
    vstack.extend_from_slice(&kept);
    if target.is_loop {
        labels.truncate(target_idx + 1);
    } else {
        labels.truncate(target_idx);
    }
    frame.pc = target.branch_pc;
    Ok(())
}

pub(super) fn push_val(vstack: &mut Vec<Val>, val: Val) -> Result<(), Trap> {
    if vstack.len() >= MAX_VALUE_STACK {
        return Err(Trap::StackOverflow);
    }
    vstack.push(val);
    Ok(())
}

pub(super) fn pop_val(vstack: &mut Vec<Val>) -> Result<Val, Trap> {
    vstack.pop().ok_or(Trap::StackUnderflow)
}

pub(super) fn pop_i32(vstack: &mut Vec<Val>) -> Result<i32, Trap> {
    pop_val(vstack)?.as_i32()
}

pub(super) fn pop_i64(vstack: &mut Vec<Val>) -> Result<i64, Trap> {
    pop_val(vstack)?.as_i64()
}

pub(super) fn pop_f32(vstack: &mut Vec<Val>) -> Result<f32, Trap> {
    pop_val(vstack)?.as_f32()
}

pub(super) fn pop_f64(vstack: &mut Vec<Val>) -> Result<f64, Trap> {
    pop_val(vstack)?.as_f64()
}

fn pop_n(vstack: &mut Vec<Val>, n: usize) -> Result<Vec<Val>, Trap> {
    if vstack.len() < n {
        return Err(Trap::StackUnderflow);
    }
    let start = vstack.len() - n;
    Ok(vstack.drain(start..).collect())
}

fn effective_addr(base: u32, offset: u32) -> Result<usize, Trap> {
    let sum = u64::from(base) + u64::from(offset);
    usize::try_from(sum).map_err(|_| Trap::MemoryOutOfBounds)
}

pub(super) fn mem_slice(memory: &[u8], addr: usize, len: usize) -> Result<&[u8], Trap> {
    let end = addr.checked_add(len).ok_or(Trap::MemoryOutOfBounds)?;
    memory.get(addr..end).ok_or(Trap::MemoryOutOfBounds)
}

pub(super) fn mem_slice_mut(memory: &mut [u8], addr: usize, len: usize) -> Result<&mut [u8], Trap> {
    let end = addr.checked_add(len).ok_or(Trap::MemoryOutOfBounds)?;
    memory.get_mut(addr..end).ok_or(Trap::MemoryOutOfBounds)
}
