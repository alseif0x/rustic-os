// SPDX-License-Identifier: Apache-2.0
//! Fuel-bounded, `#![no_std]`, `#![forbid(unsafe_code)]` WebAssembly 1.0 interpreter.

use alloc::{vec, vec::Vec};

use crate::{
    leb128::Cursor,
    module::{BlockType, ConstExpr, MAX_MEMORY_PAGES, Module, PAGE_SIZE, ValType, read_block_type},
};

/// Default per-execution instruction fuel limit.
pub const DEFAULT_FUEL: u64 = 2_000_000;
/// Maximum nested function call depth.
pub const MAX_CALL_DEPTH: usize = 128;
/// Maximum operand stack height.
pub const MAX_VALUE_STACK: usize = 4096;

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
            }
        }

        let table_len = module.table.map_or(0, |t| t.min as usize);
        let mut table = vec![None; table_len];
        for seg in &module.elements {
            let off = eval_const(&seg.offset, &globals)?.as_i32()? as u32 as usize;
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
                        // Function end: return `result_arity` values.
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
                    exec_fc_prefix(sub, &mut cur, &mut vstack, &mut self.memory)?;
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
        // Branch targeting the function frame itself == `return`.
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

fn push_val(vstack: &mut Vec<Val>, val: Val) -> Result<(), Trap> {
    if vstack.len() >= MAX_VALUE_STACK {
        return Err(Trap::StackOverflow);
    }
    vstack.push(val);
    Ok(())
}

fn pop_val(vstack: &mut Vec<Val>) -> Result<Val, Trap> {
    vstack.pop().ok_or(Trap::StackUnderflow)
}

fn pop_i32(vstack: &mut Vec<Val>) -> Result<i32, Trap> {
    pop_val(vstack)?.as_i32()
}

fn pop_i64(vstack: &mut Vec<Val>) -> Result<i64, Trap> {
    pop_val(vstack)?.as_i64()
}

fn pop_f32(vstack: &mut Vec<Val>) -> Result<f32, Trap> {
    pop_val(vstack)?.as_f32()
}

fn pop_f64(vstack: &mut Vec<Val>) -> Result<f64, Trap> {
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

fn mem_slice(memory: &[u8], addr: usize, len: usize) -> Result<&[u8], Trap> {
    let end = addr.checked_add(len).ok_or(Trap::MemoryOutOfBounds)?;
    memory.get(addr..end).ok_or(Trap::MemoryOutOfBounds)
}

fn mem_slice_mut(memory: &mut [u8], addr: usize, len: usize) -> Result<&mut [u8], Trap> {
    let end = addr.checked_add(len).ok_or(Trap::MemoryOutOfBounds)?;
    memory.get_mut(addr..end).ok_or(Trap::MemoryOutOfBounds)
}

fn exec_load(op: u8, memory: &[u8], addr: usize) -> Result<Val, Trap> {
    Ok(match op {
        0x28 => {
            let b = mem_slice(memory, addr, 4)?;
            Val::I32(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }
        0x29 => {
            let b = mem_slice(memory, addr, 8)?;
            Val::I64(i64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
        0x2a => {
            let b = mem_slice(memory, addr, 4)?;
            Val::F32(f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }
        0x2b => {
            let b = mem_slice(memory, addr, 8)?;
            Val::F64(f64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
        0x2c => Val::I32(i32::from(mem_slice(memory, addr, 1)?[0] as i8)),
        0x2d => Val::I32(i32::from(mem_slice(memory, addr, 1)?[0])),
        0x2e => {
            let b = mem_slice(memory, addr, 2)?;
            Val::I32(i32::from(i16::from_le_bytes([b[0], b[1]])))
        }
        0x2f => {
            let b = mem_slice(memory, addr, 2)?;
            Val::I32(i32::from(u16::from_le_bytes([b[0], b[1]])))
        }
        0x30 => Val::I64(i64::from(mem_slice(memory, addr, 1)?[0] as i8)),
        0x31 => Val::I64(i64::from(mem_slice(memory, addr, 1)?[0])),
        0x32 => {
            let b = mem_slice(memory, addr, 2)?;
            Val::I64(i64::from(i16::from_le_bytes([b[0], b[1]])))
        }
        0x33 => {
            let b = mem_slice(memory, addr, 2)?;
            Val::I64(i64::from(u16::from_le_bytes([b[0], b[1]])))
        }
        0x34 => {
            let b = mem_slice(memory, addr, 4)?;
            Val::I64(i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]])))
        }
        0x35 => {
            let b = mem_slice(memory, addr, 4)?;
            Val::I64(i64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
        }
        other => return Err(Trap::UnsupportedOpcode(other)),
    })
}

fn exec_store(op: u8, memory: &mut [u8], addr: usize, val: Val) -> Result<(), Trap> {
    match op {
        0x36 => mem_slice_mut(memory, addr, 4)?.copy_from_slice(&val.as_i32()?.to_le_bytes()),
        0x37 => mem_slice_mut(memory, addr, 8)?.copy_from_slice(&val.as_i64()?.to_le_bytes()),
        0x38 => mem_slice_mut(memory, addr, 4)?.copy_from_slice(&val.as_f32()?.to_le_bytes()),
        0x39 => mem_slice_mut(memory, addr, 8)?.copy_from_slice(&val.as_f64()?.to_le_bytes()),
        0x3a => mem_slice_mut(memory, addr, 1)?[0] = val.as_i32()? as u8,
        0x3b => {
            mem_slice_mut(memory, addr, 2)?.copy_from_slice(&(val.as_i32()? as u16).to_le_bytes())
        }
        0x3c => mem_slice_mut(memory, addr, 1)?[0] = val.as_i64()? as u8,
        0x3d => {
            mem_slice_mut(memory, addr, 2)?.copy_from_slice(&(val.as_i64()? as u16).to_le_bytes())
        }
        0x3e => {
            mem_slice_mut(memory, addr, 4)?.copy_from_slice(&(val.as_i64()? as u32).to_le_bytes())
        }
        other => return Err(Trap::UnsupportedOpcode(other)),
    }
    Ok(())
}

fn exec_fc_prefix(
    sub: u32,
    cur: &mut Cursor<'_>,
    vstack: &mut Vec<Val>,
    memory: &mut [u8],
) -> Result<(), Trap> {
    match sub {
        0 => {
            // i32.trunc_sat_f32_s
            let x = pop_f32(vstack)?;
            let r = if x.is_nan() {
                0
            } else if x >= 2_147_483_648.0 {
                i32::MAX
            } else if x <= -2_147_483_648.0 {
                i32::MIN
            } else {
                x as i32
            };
            push_val(vstack, Val::I32(r))
        }
        1 => {
            // i32.trunc_sat_f32_u
            let x = pop_f32(vstack)?;
            let r = if x.is_nan() || x <= 0.0 {
                0u32
            } else if x >= 4_294_967_296.0 {
                u32::MAX
            } else {
                x as u32
            };
            push_val(vstack, Val::I32(r as i32))
        }
        2 => {
            // i32.trunc_sat_f64_s
            let x = pop_f64(vstack)?;
            let r = if x.is_nan() {
                0
            } else if x >= 2_147_483_647.0 {
                i32::MAX
            } else if x <= -2_147_483_648.0 {
                i32::MIN
            } else {
                x as i32
            };
            push_val(vstack, Val::I32(r))
        }
        3 => {
            // i32.trunc_sat_f64_u
            let x = pop_f64(vstack)?;
            let r = if x.is_nan() || x <= 0.0 {
                0u32
            } else if x >= 4_294_967_295.0 {
                u32::MAX
            } else {
                x as u32
            };
            push_val(vstack, Val::I32(r as i32))
        }
        10 => {
            // memory.copy
            let _dst_mem = cur.read_u8().map_err(|_| Trap::MalformedBytecode)?;
            let _src_mem = cur.read_u8().map_err(|_| Trap::MalformedBytecode)?;
            let len = pop_i32(vstack)? as u32 as usize;
            let src = pop_i32(vstack)? as u32 as usize;
            let dst = pop_i32(vstack)? as u32 as usize;
            let src_end = src.checked_add(len).ok_or(Trap::MemoryOutOfBounds)?;
            let dst_end = dst.checked_add(len).ok_or(Trap::MemoryOutOfBounds)?;
            if src_end > memory.len() || dst_end > memory.len() {
                return Err(Trap::MemoryOutOfBounds);
            }
            memory.copy_within(src..src_end, dst);
            Ok(())
        }
        11 => {
            // memory.fill
            let _mem = cur.read_u8().map_err(|_| Trap::MalformedBytecode)?;
            let len = pop_i32(vstack)? as u32 as usize;
            let byte = pop_i32(vstack)? as u8;
            let dst = pop_i32(vstack)? as u32 as usize;
            let dst_end = dst.checked_add(len).ok_or(Trap::MemoryOutOfBounds)?;
            if dst_end > memory.len() {
                return Err(Trap::MemoryOutOfBounds);
            }
            memory[dst..dst_end].fill(byte);
            Ok(())
        }
        _ => Err(Trap::UnsupportedOpcode(0xfc)),
    }
}

fn exec_numeric(op: u8, vstack: &mut Vec<Val>) -> Result<(), Trap> {
    let out = match op {
        // i32 comparisons
        0x45 => Val::I32(i32::from(pop_i32(vstack)? == 0)),
        0x46 => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(i32::from(a == b))
        }
        0x47 => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(i32::from(a != b))
        }
        0x48 => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(i32::from(a < b))
        }
        0x49 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(i32::from(a < b))
        }
        0x4a => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(i32::from(a > b))
        }
        0x4b => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(i32::from(a > b))
        }
        0x4c => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(i32::from(a <= b))
        }
        0x4d => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(i32::from(a <= b))
        }
        0x4e => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(i32::from(a >= b))
        }
        0x4f => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(i32::from(a >= b))
        }

        // i64 comparisons
        0x50 => Val::I32(i32::from(pop_i64(vstack)? == 0)),
        0x51 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I32(i32::from(a == b))
        }
        0x52 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I32(i32::from(a != b))
        }
        0x53 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I32(i32::from(a < b))
        }
        0x54 => {
            let (b, a) = (pop_i64(vstack)? as u64, pop_i64(vstack)? as u64);
            Val::I32(i32::from(a < b))
        }
        0x55 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I32(i32::from(a > b))
        }
        0x56 => {
            let (b, a) = (pop_i64(vstack)? as u64, pop_i64(vstack)? as u64);
            Val::I32(i32::from(a > b))
        }
        0x57 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I32(i32::from(a <= b))
        }
        0x58 => {
            let (b, a) = (pop_i64(vstack)? as u64, pop_i64(vstack)? as u64);
            Val::I32(i32::from(a <= b))
        }
        0x59 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I32(i32::from(a >= b))
        }
        0x5a => {
            let (b, a) = (pop_i64(vstack)? as u64, pop_i64(vstack)? as u64);
            Val::I32(i32::from(a >= b))
        }

        // f32 comparisons
        0x5b => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::I32(i32::from(a == b))
        }
        0x5c => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::I32(i32::from(a != b))
        }
        0x5d => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::I32(i32::from(a < b))
        }
        0x5e => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::I32(i32::from(a > b))
        }
        0x5f => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::I32(i32::from(a <= b))
        }
        0x60 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::I32(i32::from(a >= b))
        }

        // f64 comparisons
        0x61 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::I32(i32::from(a == b))
        }
        0x62 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::I32(i32::from(a != b))
        }
        0x63 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::I32(i32::from(a < b))
        }
        0x64 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::I32(i32::from(a > b))
        }
        0x65 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::I32(i32::from(a <= b))
        }
        0x66 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::I32(i32::from(a >= b))
        }

        // i32 arithmetic & bitwise
        0x67 => Val::I32(pop_i32(vstack)?.leading_zeros() as i32),
        0x68 => Val::I32(pop_i32(vstack)?.trailing_zeros() as i32),
        0x69 => Val::I32(pop_i32(vstack)?.count_ones() as i32),
        0x6a => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(a.wrapping_add(b))
        }
        0x6b => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(a.wrapping_sub(b))
        }
        0x6c => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(a.wrapping_mul(b))
        }
        0x6d => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            if a == i32::MIN && b == -1 {
                return Err(Trap::IntegerOverflow);
            }
            Val::I32(a.wrapping_div(b))
        }
        0x6e => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            Val::I32((a / b) as i32)
        }
        0x6f => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            Val::I32(if a == i32::MIN && b == -1 {
                0
            } else {
                a.wrapping_rem(b)
            })
        }
        0x70 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            Val::I32((a % b) as i32)
        }
        0x71 => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(a & b)
        }
        0x72 => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(a | b)
        }
        0x73 => {
            let (b, a) = (pop_i32(vstack)?, pop_i32(vstack)?);
            Val::I32(a ^ b)
        }
        0x74 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)?);
            Val::I32(a.wrapping_shl(b))
        }
        0x75 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)?);
            Val::I32(a.wrapping_shr(b))
        }
        0x76 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(a.wrapping_shr(b) as i32)
        }
        0x77 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(a.rotate_left(b) as i32)
        }
        0x78 => {
            let (b, a) = (pop_i32(vstack)? as u32, pop_i32(vstack)? as u32);
            Val::I32(a.rotate_right(b) as i32)
        }

        // i64 arithmetic & bitwise
        0x79 => Val::I64(i64::from(pop_i64(vstack)?.leading_zeros())),
        0x7a => Val::I64(i64::from(pop_i64(vstack)?.trailing_zeros())),
        0x7b => Val::I64(i64::from(pop_i64(vstack)?.count_ones())),
        0x7c => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I64(a.wrapping_add(b))
        }
        0x7d => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I64(a.wrapping_sub(b))
        }
        0x7e => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I64(a.wrapping_mul(b))
        }
        0x7f => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            if a == i64::MIN && b == -1 {
                return Err(Trap::IntegerOverflow);
            }
            Val::I64(a.wrapping_div(b))
        }
        0x80 => {
            let (b, a) = (pop_i64(vstack)? as u64, pop_i64(vstack)? as u64);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            Val::I64((a / b) as i64)
        }
        0x81 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            Val::I64(if a == i64::MIN && b == -1 {
                0
            } else {
                a.wrapping_rem(b)
            })
        }
        0x82 => {
            let (b, a) = (pop_i64(vstack)? as u64, pop_i64(vstack)? as u64);
            if b == 0 {
                return Err(Trap::IntegerDivideByZero);
            }
            Val::I64((a % b) as i64)
        }
        0x83 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I64(a & b)
        }
        0x84 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I64(a | b)
        }
        0x85 => {
            let (b, a) = (pop_i64(vstack)?, pop_i64(vstack)?);
            Val::I64(a ^ b)
        }
        0x86 => {
            let (b, a) = (pop_i64(vstack)? as u32, pop_i64(vstack)?);
            Val::I64(a.wrapping_shl(b))
        }
        0x87 => {
            let (b, a) = (pop_i64(vstack)? as u32, pop_i64(vstack)?);
            Val::I64(a.wrapping_shr(b))
        }
        0x88 => {
            let (b, a) = (pop_i64(vstack)? as u32, pop_i64(vstack)? as u64);
            Val::I64(a.wrapping_shr(b) as i64)
        }
        0x89 => {
            let (b, a) = (pop_i64(vstack)? as u32, pop_i64(vstack)? as u64);
            Val::I64(a.rotate_left(b) as i64)
        }
        0x8a => {
            let (b, a) = (pop_i64(vstack)? as u32, pop_i64(vstack)? as u64);
            Val::I64(a.rotate_right(b) as i64)
        }

        // f32 arithmetic (pure core no_std)
        0x8b => Val::F32(f32::from_bits(pop_f32(vstack)?.to_bits() & 0x7fff_ffff)),
        0x8c => Val::F32(-pop_f32(vstack)?),
        0x92 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(a + b)
        }
        0x93 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(a - b)
        }
        0x94 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(a * b)
        }
        0x95 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(a / b)
        }
        0x96 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(if a.is_nan() || b.is_nan() {
                f32::NAN
            } else if a < b {
                a
            } else {
                b
            })
        }
        0x97 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(if a.is_nan() || b.is_nan() {
                f32::NAN
            } else if a > b {
                a
            } else {
                b
            })
        }
        0x98 => {
            let (b, a) = (pop_f32(vstack)?, pop_f32(vstack)?);
            Val::F32(f32::from_bits(
                (a.to_bits() & 0x7fff_ffff) | (b.to_bits() & 0x8000_0000),
            ))
        }

        // f64 arithmetic (pure core no_std)
        0x99 => Val::F64(f64::from_bits(
            pop_f64(vstack)?.to_bits() & 0x7fff_ffff_ffff_ffff,
        )),
        0x9a => Val::F64(-pop_f64(vstack)?),
        0xa0 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(a + b)
        }
        0xa1 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(a - b)
        }
        0xa2 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(a * b)
        }
        0xa3 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(a / b)
        }
        0xa4 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(if a.is_nan() || b.is_nan() {
                f64::NAN
            } else if a < b {
                a
            } else {
                b
            })
        }
        0xa5 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(if a.is_nan() || b.is_nan() {
                f64::NAN
            } else if a > b {
                a
            } else {
                b
            })
        }
        0xa6 => {
            let (b, a) = (pop_f64(vstack)?, pop_f64(vstack)?);
            Val::F64(f64::from_bits(
                (a.to_bits() & 0x7fff_ffff_ffff_ffff) | (b.to_bits() & 0x8000_0000_0000_0000),
            ))
        }

        // Conversions & sign-extensions
        0xa7 => Val::I32(pop_i64(vstack)? as i32),
        0xa8 => {
            let x = pop_f32(vstack)?;
            if x.is_nan() || !(-2_147_483_648.0..2_147_483_648.0).contains(&x) {
                return Err(Trap::InvalidConversion);
            }
            Val::I32(x as i32)
        }
        0xa9 => {
            let x = pop_f32(vstack)?;
            if x.is_nan() || !(0.0..4_294_967_296.0).contains(&x) {
                return Err(Trap::InvalidConversion);
            }
            Val::I32((x as u32) as i32)
        }
        0xaa => {
            let x = pop_f64(vstack)?;
            if x.is_nan() || !(-2_147_483_649.0..2_147_483_648.0).contains(&x) {
                return Err(Trap::InvalidConversion);
            }
            Val::I32(x as i32)
        }
        0xab => {
            let x = pop_f64(vstack)?;
            if x.is_nan() || !(-1.0..4_294_967_296.0).contains(&x) {
                return Err(Trap::InvalidConversion);
            }
            Val::I32((x as u32) as i32)
        }
        0xac => Val::I64(i64::from(pop_i32(vstack)?)),
        0xad => Val::I64(i64::from(pop_i32(vstack)? as u32)),
        0xb2 => Val::F32(pop_i32(vstack)? as f32),
        0xb3 => Val::F32((pop_i32(vstack)? as u32) as f32),
        0xb4 => Val::F32(pop_i64(vstack)? as f32),
        0xb5 => Val::F32((pop_i64(vstack)? as u64) as f32),
        0xb6 => Val::F32(pop_f64(vstack)? as f32),
        0xb7 => Val::F64(f64::from(pop_i32(vstack)?)),
        0xb8 => Val::F64(f64::from(pop_i32(vstack)? as u32)),
        0xb9 => Val::F64(pop_i64(vstack)? as f64),
        0xba => Val::F64((pop_i64(vstack)? as u64) as f64),
        0xbb => Val::F64(f64::from(pop_f32(vstack)?)),
        0xbc => Val::I32(pop_f32(vstack)?.to_bits() as i32),
        0xbd => Val::I64(pop_f64(vstack)?.to_bits() as i64),
        0xbe => Val::F32(f32::from_bits(pop_i32(vstack)? as u32)),
        0xbf => Val::F64(f64::from_bits(pop_i64(vstack)? as u64)),
        0xc0 => Val::I32(i32::from(pop_i32(vstack)? as i8)),
        0xc1 => Val::I32(i32::from(pop_i32(vstack)? as i16)),
        0xc2 => Val::I64(i64::from(pop_i64(vstack)? as i8)),
        0xc3 => Val::I64(i64::from(pop_i64(vstack)? as i16)),
        0xc4 => Val::I64(i64::from(pop_i64(vstack)? as i32)),
        other => return Err(Trap::UnsupportedOpcode(other)),
    };
    push_val(vstack, out)
}
