// SPDX-License-Identifier: Apache-2.0
//! Sandboxed, step-budgeted JavaScript subset lexer, AST parser, and DOM interpreter.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::css::parse_selector;
use crate::dom::{Dom, NodeId, NodeKind};
use crate::js_json::{parse_json, stringify_json};

/// Capability-bounded host bridge for browser JavaScript `fetch(url)` calls.
pub trait JsFetchHandler {
    /// Fetches `url` (which may be relative to the page base URL) and returns `(status, body)`.
    fn fetch(&mut self, url: &str) -> Result<(u16, String), String>;
}

/// Hard execution step limit per script/event invocation to prevent infinite-loop hangs.
pub const MAX_STEPS: usize = 20_000;
/// Hard call-stack depth limit to prevent unbounded recursion.
pub const MAX_CALL_DEPTH: usize = 32;
/// Hard AST parser nesting limit to protect against pathological syntax.
const MAX_PARSE_DEPTH: usize = 64;

/// Error produced during JavaScript lexing, parsing, or execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsError {
    Syntax(String),
    Runtime(String),
    BudgetExceeded,
}

impl fmt::Display for JsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(msg) => write!(f, "JS syntax error: {msg}"),
            Self::Runtime(msg) => write!(f, "JS runtime error: {msg}"),
            Self::BudgetExceeded => write!(f, "JS execution budget exceeded"),
        }
    }
}

impl core::error::Error for JsError {}

/// Runtime value in the sandboxed JavaScript subset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsValue {
    Undefined,
    Null,
    Bool(bool),
    Number(i64),
    Str(String),
    Array(Vec<JsValue>),
    Object(BTreeMap<String, JsValue>),
    Document,
    Json,
    LocalStorage,
    Element(NodeId),
    ClassList(NodeId),
    Function(usize),
    Promise(Box<JsValue>),
    Response { status: i64, body: String },
}

impl JsValue {
    fn is_truthy(&self) -> bool {
        match self {
            Self::Undefined | Self::Null => false,
            Self::Bool(b) => *b,
            Self::Number(n) => *n != 0,
            Self::Str(s) => !s.is_empty(),
            Self::Array(_)
            | Self::Object(_)
            | Self::Document
            | Self::Json
            | Self::LocalStorage
            | Self::Element(_)
            | Self::ClassList(_)
            | Self::Function(_)
            | Self::Promise(_)
            | Self::Response { .. } => true,
        }
    }

    fn to_js_string(&self) -> String {
        match self {
            Self::Undefined => String::from("undefined"),
            Self::Null => String::from("null"),
            Self::Bool(true) => String::from("true"),
            Self::Bool(false) => String::from("false"),
            Self::Number(n) => n.to_string(),
            Self::Str(s) => s.clone(),
            Self::Array(items) => {
                let parts: Vec<String> = items.iter().map(Self::to_js_string).collect();
                parts.join(",")
            }
            Self::Object(_) => String::from("[object Object]"),
            Self::Document => String::from("[object Document]"),
            Self::Json => String::from("[object JSON]"),
            Self::LocalStorage => String::from("[object Storage]"),
            Self::Element(_) => String::from("[object Element]"),
            Self::ClassList(_) => String::from("[object DOMTokenList]"),
            Self::Function(_) => String::from("[function]"),
            Self::Promise(_) => String::from("[object Promise]"),
            Self::Response { .. } => String::from("[object Response]"),
        }
    }

    fn to_i64(&self) -> i64 {
        match self {
            Self::Undefined | Self::Null => 0,
            Self::Bool(b) => i64::from(*b),
            Self::Number(n) => *n,
            Self::Str(s) => s.trim().parse::<i64>().unwrap_or(0),
            Self::Array(_)
            | Self::Object(_)
            | Self::Document
            | Self::Json
            | Self::LocalStorage
            | Self::Element(_)
            | Self::ClassList(_)
            | Self::Function(_)
            | Self::Promise(_)
            | Self::Response { .. } => 0,
        }
    }

    fn strict_eq(&self, other: &Self) -> bool {
        self == other
    }

    fn loose_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Undefined) | (Self::Undefined, Self::Null) => true,
            (Self::Number(_), Self::Str(_))
            | (Self::Str(_), Self::Number(_))
            | (Self::Number(_), Self::Bool(_))
            | (Self::Bool(_), Self::Number(_))
            | (Self::Bool(_), Self::Str(_))
            | (Self::Str(_), Self::Bool(_)) => self.to_i64() == other.to_i64(),
            _ => self == other,
        }
    }
}

type EnvId = usize;

#[derive(Clone, Debug)]
struct EnvFrame {
    parent: Option<EnvId>,
    vars: BTreeMap<String, JsValue>,
}

#[derive(Clone, Debug)]
struct JsFunction {
    params: Vec<String>,
    body: Vec<Stmt>,
    env: EnvId,
}

/// Persistent sandboxed JavaScript runtime attached to a single page/tab.
#[derive(Clone, Debug)]
pub struct JsRuntime {
    envs: Vec<EnvFrame>,
    functions: Vec<JsFunction>,
    click_listeners: BTreeMap<NodeId, Vec<usize>>,
    storage: BTreeMap<String, String>,
    steps: usize,
    call_depth: usize,
}

impl JsRuntime {
    /// Creates a new runtime with an empty global environment containing `document`, `JSON`, and `localStorage`.
    pub fn new() -> Self {
        let mut globals = BTreeMap::new();
        globals.insert(String::from("document"), JsValue::Document);
        globals.insert(String::from("JSON"), JsValue::Json);
        globals.insert(String::from("localStorage"), JsValue::LocalStorage);
        Self {
            envs: vec![EnvFrame {
                parent: None,
                vars: globals,
            }],
            functions: Vec::new(),
            click_listeners: BTreeMap::new(),
            storage: BTreeMap::new(),
            steps: 0,
            call_depth: 0,
        }
    }

    /// Parses and executes `src` in the global scope with a fresh [`MAX_STEPS`] budget.
    pub fn exec_script(&mut self, dom: &mut Dom, src: &str) -> Result<(), JsError> {
        self.exec_script_with_fetcher(dom, src, None)
    }

    /// Parses and executes `src` with an optional `fetch()` host bridge.
    pub fn exec_script_with_fetcher<'a>(
        &mut self,
        dom: &mut Dom,
        src: &str,
        mut fetcher: Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Result<(), JsError> {
        self.steps = 0;
        self.call_depth = 0;
        let tokens = tokenize(src)?;
        let stmts = Parser::new(&tokens).parse_program()?;
        self.hoist_functions(&stmts, 0);
        let mut slot: Option<&mut (dyn JsFetchHandler + 'a)> = fetcher.take();
        match self.exec_block_in_env(&stmts, 0, dom, &mut slot)? {
            Flow::Normal | Flow::Return(_) | Flow::Break | Flow::Continue => Ok(()),
        }
    }

    /// Dispatches a click event to `node_id`, running inline `onclick="..."` (if present)
    /// and all listeners registered via `addEventListener("click", ...)`.
    /// Returns `Ok(true)` if at least one handler executed.
    pub fn dispatch_click(&mut self, dom: &mut Dom, node_id: NodeId) -> Result<bool, JsError> {
        self.dispatch_click_with_fetcher(dom, node_id, None)
    }

    /// Dispatches a click event to `node_id` with an optional `fetch()` host bridge.
    pub fn dispatch_click_with_fetcher<'a>(
        &mut self,
        dom: &mut Dom,
        node_id: NodeId,
        mut fetcher: Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Result<bool, JsError> {
        self.steps = 0;
        self.call_depth = 0;
        let mut ran = false;
        let mut slot: Option<&mut (dyn JsFetchHandler + 'a)> = fetcher.take();

        if let Some(inline_src) = dom.attr(node_id, "onclick").map(ToString::to_string) {
            let trimmed = inline_src.trim();
            if !trimmed.is_empty() {
                ran = true;
                let tokens = tokenize(trimmed)?;
                let stmts = Parser::new(&tokens).parse_program()?;
                let env = self.push_env(0);
                self.declare_var(env, "this", JsValue::Element(node_id));
                self.hoist_functions(&stmts, env);
                let _ = self.exec_block_in_env(&stmts, env, dom, &mut slot)?;
            }
        }

        let listener_ids = self
            .click_listeners
            .get(&node_id)
            .cloned()
            .unwrap_or_default();
        for fn_id in listener_ids {
            ran = true;
            let _ = self.call_function(fn_id, &[JsValue::Element(node_id)], dom, &mut slot)?;
        }

        Ok(ran)
    }

    /// Returns `true` if `node_id` has an inline `onclick` attribute or registered click listener.
    pub fn has_click_handler(&self, dom: &Dom, node_id: NodeId) -> bool {
        let has_inline = dom
            .attr(node_id, "onclick")
            .is_some_and(|s| !s.trim().is_empty());
        let has_listener = self
            .click_listeners
            .get(&node_id)
            .is_some_and(|v| !v.is_empty());
        has_inline || has_listener
    }

    fn tick(&mut self) -> Result<(), JsError> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err(JsError::BudgetExceeded);
        }
        Ok(())
    }

    fn push_env(&mut self, parent: EnvId) -> EnvId {
        let id = self.envs.len();
        self.envs.push(EnvFrame {
            parent: Some(parent),
            vars: BTreeMap::new(),
        });
        id
    }

    fn declare_var(&mut self, env: EnvId, name: &str, val: JsValue) {
        if let Some(frame) = self.envs.get_mut(env) {
            frame.vars.insert(name.to_string(), val);
        }
    }

    fn get_var(&self, env: EnvId, name: &str) -> JsValue {
        let mut cur = Some(env);
        while let Some(id) = cur {
            if let Some(frame) = self.envs.get(id) {
                if let Some(val) = frame.vars.get(name) {
                    return val.clone();
                }
                cur = frame.parent;
            } else {
                break;
            }
        }
        JsValue::Undefined
    }

    fn set_var(&mut self, env: EnvId, name: &str, val: JsValue) {
        let mut cur = Some(env);
        while let Some(id) = cur {
            if let Some(frame) = self.envs.get_mut(id) {
                if frame.vars.contains_key(name) {
                    frame.vars.insert(name.to_string(), val);
                    return;
                }
                cur = frame.parent;
            } else {
                break;
            }
        }
        self.declare_var(0, name, val);
    }

    fn hoist_functions(&mut self, stmts: &[Stmt], env: EnvId) {
        for stmt in stmts {
            if let Stmt::FunctionDecl { name, params, body } = stmt {
                let fn_id = self.functions.len();
                self.functions.push(JsFunction {
                    params: params.clone(),
                    body: body.clone(),
                    env,
                });
                self.declare_var(env, name, JsValue::Function(fn_id));
            }
        }
    }

    fn exec_block_in_env<'a>(
        &mut self,
        stmts: &[Stmt],
        env: EnvId,
        dom: &mut Dom,
        fetcher: &mut Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Result<Flow, JsError> {
        for stmt in stmts {
            let flow = self.exec_stmt(stmt, env, dom, fetcher)?;
            if !matches!(flow, Flow::Normal) {
                return Ok(flow);
            }
        }
        Ok(Flow::Normal)
    }

    fn exec_stmt<'a>(
        &mut self,
        stmt: &Stmt,
        env: EnvId,
        dom: &mut Dom,
        fetcher: &mut Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Result<Flow, JsError> {
        self.tick()?;
        match stmt {
            Stmt::Empty => Ok(Flow::Normal),
            Stmt::VarDecls(decls) => {
                for (name, init) in decls {
                    let val = match init {
                        Some(expr) => self.eval_expr(expr, env, dom, fetcher)?,
                        None => JsValue::Undefined,
                    };
                    self.declare_var(env, name, val);
                }
                Ok(Flow::Normal)
            }
            Stmt::FunctionDecl { name, params, body } => {
                let fn_id = self.functions.len();
                self.functions.push(JsFunction {
                    params: params.clone(),
                    body: body.clone(),
                    env,
                });
                self.declare_var(env, name, JsValue::Function(fn_id));
                Ok(Flow::Normal)
            }
            Stmt::Block(stmts) => {
                let child_env = self.push_env(env);
                self.hoist_functions(stmts, child_env);
                self.exec_block_in_env(stmts, child_env, dom, fetcher)
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
            } => {
                let cond_val = self.eval_expr(cond, env, dom, fetcher)?;
                if cond_val.is_truthy() {
                    self.exec_stmt(then_branch, env, dom, fetcher)
                } else if let Some(else_stmt) = else_branch {
                    self.exec_stmt(else_stmt, env, dom, fetcher)
                } else {
                    Ok(Flow::Normal)
                }
            }
            Stmt::While { cond, body } => {
                loop {
                    self.tick()?;
                    if !self.eval_expr(cond, env, dom, fetcher)?.is_truthy() {
                        break;
                    }
                    match self.exec_stmt(body, env, dom, fetcher)? {
                        Flow::Normal | Flow::Continue => {}
                        Flow::Break => break,
                        ret @ Flow::Return(_) => return Ok(ret),
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::For {
                init,
                cond,
                update,
                body,
            } => {
                let loop_env = self.push_env(env);
                if let Some(init_stmt) = init {
                    self.exec_stmt(init_stmt, loop_env, dom, fetcher)?;
                }
                loop {
                    self.tick()?;
                    if let Some(cond_expr) = cond
                        && !self
                            .eval_expr(cond_expr, loop_env, dom, fetcher)?
                            .is_truthy()
                    {
                        break;
                    }
                    match self.exec_stmt(body, loop_env, dom, fetcher)? {
                        Flow::Normal | Flow::Continue => {}
                        Flow::Break => break,
                        ret @ Flow::Return(_) => return Ok(ret),
                    }
                    if let Some(update_expr) = update {
                        let _ = self.eval_expr(update_expr, loop_env, dom, fetcher)?;
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::Return(expr) => {
                let val = match expr {
                    Some(e) => self.eval_expr(e, env, dom, fetcher)?,
                    None => JsValue::Undefined,
                };
                Ok(Flow::Return(val))
            }
            Stmt::Break => Ok(Flow::Break),
            Stmt::Continue => Ok(Flow::Continue),
            Stmt::Expr(expr) => {
                let _ = self.eval_expr(expr, env, dom, fetcher)?;
                Ok(Flow::Normal)
            }
        }
    }

    fn eval_expr<'a>(
        &mut self,
        expr: &Expr,
        env: EnvId,
        dom: &mut Dom,
        fetcher: &mut Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Result<JsValue, JsError> {
        self.tick()?;
        match expr {
            Expr::Literal(val) => Ok(val.clone()),
            Expr::Ident(name) => Ok(self.get_var(env, name)),
            Expr::ArrayLit(elems) => {
                let mut out = Vec::with_capacity(elems.len());
                for e in elems {
                    out.push(self.eval_expr(e, env, dom, fetcher)?);
                }
                Ok(JsValue::Array(out))
            }
            Expr::ObjectLit(entries) => {
                let mut map = BTreeMap::new();
                for (k, e) in entries {
                    let v = self.eval_expr(e, env, dom, fetcher)?;
                    map.insert(k.clone(), v);
                }
                Ok(JsValue::Object(map))
            }
            Expr::Function { params, body } => {
                let fn_id = self.functions.len();
                self.functions.push(JsFunction {
                    params: params.clone(),
                    body: body.clone(),
                    env,
                });
                Ok(JsValue::Function(fn_id))
            }
            Expr::Unary { op, operand } => {
                let v = self.eval_expr(operand, env, dom, fetcher)?;
                match op {
                    UnaryOp::Not => Ok(JsValue::Bool(!v.is_truthy())),
                    UnaryOp::Neg => Ok(JsValue::Number(v.to_i64().wrapping_neg())),
                    UnaryOp::Pos => Ok(JsValue::Number(v.to_i64())),
                }
            }
            Expr::Update {
                target,
                delta,
                prefix,
            } => self.eval_update(target, *delta, *prefix, env, dom, fetcher),
            Expr::Binary { op, left, right } => {
                self.eval_binary(*op, left, right, env, dom, fetcher)
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                if self.eval_expr(cond, env, dom, fetcher)?.is_truthy() {
                    self.eval_expr(then_expr, env, dom, fetcher)
                } else {
                    self.eval_expr(else_expr, env, dom, fetcher)
                }
            }
            Expr::Assign { target, op, value } => {
                self.eval_assign(target, *op, value, env, dom, fetcher)
            }
            Expr::Member { object, property } => {
                let obj = self.eval_expr(object, env, dom, fetcher)?;
                Ok(read_property(&obj, property, dom))
            }
            Expr::Index { object, index } => {
                let obj = self.eval_expr(object, env, dom, fetcher)?;
                let idx = self.eval_expr(index, env, dom, fetcher)?;
                Ok(read_index(&obj, &idx, dom))
            }
            Expr::Call { callee, args } => self.eval_call(callee, args, env, dom, fetcher),
        }
    }

    fn eval_update<'a>(
        &mut self,
        target: &AssignTarget,
        delta: i64,
        prefix: bool,
        env: EnvId,
        dom: &mut Dom,
        fetcher: &mut Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Result<JsValue, JsError> {
        match target {
            AssignTarget::Ident(name) => {
                let old = self.get_var(env, name).to_i64();
                let new_val = old.wrapping_add(delta);
                self.set_var(env, name, JsValue::Number(new_val));
                Ok(JsValue::Number(if prefix { new_val } else { old }))
            }
            AssignTarget::Member { object, property } => {
                let obj = self.eval_expr(object, env, dom, fetcher)?;
                let old = read_property(&obj, property, dom).to_i64();
                let new_val = old.wrapping_add(delta);
                write_property(&obj, property, &JsValue::Number(new_val), dom)?;
                Ok(JsValue::Number(if prefix { new_val } else { old }))
            }
            AssignTarget::Index { object, index } => {
                let obj = self.eval_expr(object, env, dom, fetcher)?;
                let idx = self.eval_expr(index, env, dom, fetcher)?;
                let old = read_index(&obj, &idx, dom).to_i64();
                let new_val = old.wrapping_add(delta);
                self.write_index_target(object, &idx, JsValue::Number(new_val), env)?;
                Ok(JsValue::Number(if prefix { new_val } else { old }))
            }
        }
    }

    fn eval_binary<'a>(
        &mut self,
        op: BinaryOp,
        left: &Expr,
        right: &Expr,
        env: EnvId,
        dom: &mut Dom,
        fetcher: &mut Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Result<JsValue, JsError> {
        match op {
            BinaryOp::And => {
                let lv = self.eval_expr(left, env, dom, fetcher)?;
                if !lv.is_truthy() {
                    return Ok(lv);
                }
                return self.eval_expr(right, env, dom, fetcher);
            }
            BinaryOp::Or => {
                let lv = self.eval_expr(left, env, dom, fetcher)?;
                if lv.is_truthy() {
                    return Ok(lv);
                }
                return self.eval_expr(right, env, dom, fetcher);
            }
            _ => {}
        }

        let lv = self.eval_expr(left, env, dom, fetcher)?;
        let rv = self.eval_expr(right, env, dom, fetcher)?;

        match op {
            BinaryOp::Add => Ok(js_add(&lv, &rv)),
            BinaryOp::Sub => Ok(JsValue::Number(lv.to_i64().wrapping_sub(rv.to_i64()))),
            BinaryOp::Mul => Ok(JsValue::Number(lv.to_i64().wrapping_mul(rv.to_i64()))),
            BinaryOp::Div => {
                let denom = rv.to_i64();
                if denom == 0 {
                    return Err(JsError::Runtime(String::from("division by zero")));
                }
                Ok(JsValue::Number(lv.to_i64().wrapping_div(denom)))
            }
            BinaryOp::Rem => {
                let denom = rv.to_i64();
                if denom == 0 {
                    return Err(JsError::Runtime(String::from("remainder by zero")));
                }
                Ok(JsValue::Number(lv.to_i64().wrapping_rem(denom)))
            }
            BinaryOp::Eq => Ok(JsValue::Bool(lv.loose_eq(&rv))),
            BinaryOp::StrictEq => Ok(JsValue::Bool(lv.strict_eq(&rv))),
            BinaryOp::Neq => Ok(JsValue::Bool(!lv.loose_eq(&rv))),
            BinaryOp::StrictNeq => Ok(JsValue::Bool(!lv.strict_eq(&rv))),
            BinaryOp::Lt => Ok(JsValue::Bool(js_cmp(&lv, &rv).is_lt())),
            BinaryOp::Le => Ok(JsValue::Bool(js_cmp(&lv, &rv).is_le())),
            BinaryOp::Gt => Ok(JsValue::Bool(js_cmp(&lv, &rv).is_gt())),
            BinaryOp::Ge => Ok(JsValue::Bool(js_cmp(&lv, &rv).is_ge())),
            BinaryOp::And | BinaryOp::Or => unreachable!(),
        }
    }

    fn eval_assign<'a>(
        &mut self,
        target: &AssignTarget,
        op: AssignOp,
        value_expr: &Expr,
        env: EnvId,
        dom: &mut Dom,
        fetcher: &mut Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Result<JsValue, JsError> {
        let rhs = self.eval_expr(value_expr, env, dom, fetcher)?;
        match target {
            AssignTarget::Ident(name) => {
                let final_val = apply_assign_op(&self.get_var(env, name), op, &rhs)?;
                self.set_var(env, name, final_val.clone());
                Ok(final_val)
            }
            AssignTarget::Member { object, property } => {
                let obj = self.eval_expr(object, env, dom, fetcher)?;
                let final_val = apply_assign_op(&read_property(&obj, property, dom), op, &rhs)?;
                if let JsValue::Object(mut map) = obj {
                    if let Expr::Ident(var_name) = object.as_ref() {
                        map.insert(property.clone(), final_val.clone());
                        self.set_var(env, var_name, JsValue::Object(map));
                    }
                    return Ok(final_val);
                }
                write_property(&obj, property, &final_val, dom)?;
                Ok(final_val)
            }
            AssignTarget::Index { object, index } => {
                let obj = self.eval_expr(object, env, dom, fetcher)?;
                let idx = self.eval_expr(index, env, dom, fetcher)?;
                let final_val = apply_assign_op(&read_index(&obj, &idx, dom), op, &rhs)?;
                self.write_index_target(object, &idx, final_val.clone(), env)?;
                Ok(final_val)
            }
        }
    }

    fn write_index_target(
        &mut self,
        object: &Expr,
        idx: &JsValue,
        val: JsValue,
        env: EnvId,
    ) -> Result<(), JsError> {
        let Expr::Ident(var_name) = object else {
            return Err(JsError::Runtime(String::from(
                "index assignment requires variable target",
            )));
        };
        match self.get_var(env, var_name) {
            JsValue::Array(mut items) => {
                let i = idx.to_i64();
                if i < 0 || (i as usize) > 1024 {
                    return Err(JsError::Runtime(String::from("array index out of bounds")));
                }
                let ui = i as usize;
                if ui >= items.len() {
                    items.resize(ui + 1, JsValue::Undefined);
                }
                items[ui] = val;
                self.set_var(env, var_name, JsValue::Array(items));
                Ok(())
            }
            JsValue::Object(mut map) => {
                map.insert(idx.to_js_string(), val);
                self.set_var(env, var_name, JsValue::Object(map));
                Ok(())
            }
            _ => Err(JsError::Runtime(String::from(
                "cannot index non-array/object",
            ))),
        }
    }

    fn eval_call<'a>(
        &mut self,
        callee: &Expr,
        arg_exprs: &[Expr],
        env: EnvId,
        dom: &mut Dom,
        fetcher: &mut Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Result<JsValue, JsError> {
        // Method call on an object (document / JSON / Array / Promise / Response / Element / Str).
        if let Expr::Member { object, property } = callee {
            let receiver = self.eval_expr(object, env, dom, fetcher)?;
            let mut args = Vec::with_capacity(arg_exprs.len());
            for arg_expr in arg_exprs {
                args.push(self.eval_expr(arg_expr, env, dom, fetcher)?);
            }
            // Special in-place mutation for `arr.push(...)` on an identifier variable.
            if property == "push"
                && let JsValue::Array(mut items) = receiver
            {
                items.extend(args);
                let new_len = items.len() as i64;
                if let Expr::Ident(var_name) = object.as_ref() {
                    self.set_var(env, var_name, JsValue::Array(items));
                }
                return Ok(JsValue::Number(new_len));
            }
            return self.call_method(&receiver, property, &args, dom, fetcher);
        }

        // Built-in global helpers when not shadowed in lexical scope.
        if let Expr::Ident(name) = callee
            && matches!(self.get_var(env, name), JsValue::Undefined)
        {
            if name == "fetch" {
                let mut args = Vec::with_capacity(arg_exprs.len());
                for arg_expr in arg_exprs {
                    args.push(self.eval_expr(arg_expr, env, dom, fetcher)?);
                }
                let url = args.first().map(JsValue::to_js_string).unwrap_or_default();
                let Some(bridge) = fetcher.as_deref_mut() else {
                    return Err(JsError::Runtime(String::from(
                        "fetch unavailable without network bridge",
                    )));
                };
                let (status, body) = bridge.fetch(&url).map_err(JsError::Runtime)?;
                return Ok(JsValue::Promise(Box::new(JsValue::Response {
                    status: i64::from(status),
                    body,
                })));
            }
            if matches!(name.as_str(), "Number" | "parseInt" | "String") {
                let mut args = Vec::with_capacity(arg_exprs.len());
                for arg_expr in arg_exprs {
                    args.push(self.eval_expr(arg_expr, env, dom, fetcher)?);
                }
                return Ok(call_builtin(name, &args));
            }
        }

        let func_val = self.eval_expr(callee, env, dom, fetcher)?;
        let mut args = Vec::with_capacity(arg_exprs.len());
        for arg_expr in arg_exprs {
            args.push(self.eval_expr(arg_expr, env, dom, fetcher)?);
        }
        match func_val {
            JsValue::Function(fn_id) => self.call_function(fn_id, &args, dom, fetcher),
            _ => Err(JsError::Runtime(String::from("callee is not a function"))),
        }
    }

    fn call_method<'a>(
        &mut self,
        receiver: &JsValue,
        method: &str,
        args: &[JsValue],
        dom: &mut Dom,
        fetcher: &mut Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Result<JsValue, JsError> {
        match (receiver, method) {
            (JsValue::Document, "getElementById") => {
                let id_str = args.first().map(JsValue::to_js_string).unwrap_or_default();
                Ok(dom
                    .get_element_by_id(&id_str)
                    .map(JsValue::Element)
                    .unwrap_or(JsValue::Null))
            }
            (JsValue::Document, "querySelector") => {
                let sel = args.first().map(JsValue::to_js_string).unwrap_or_default();
                Ok(query_selector_in(dom, Dom::ROOT_ID, &sel)
                    .into_iter()
                    .next()
                    .map(JsValue::Element)
                    .unwrap_or(JsValue::Null))
            }
            (JsValue::Document, "querySelectorAll") => {
                let sel = args.first().map(JsValue::to_js_string).unwrap_or_default();
                let nodes = query_selector_in(dom, Dom::ROOT_ID, &sel)
                    .into_iter()
                    .map(JsValue::Element)
                    .collect();
                Ok(JsValue::Array(nodes))
            }
            (JsValue::Document, "createElement") => {
                let tag = args.first().map(JsValue::to_js_string).unwrap_or_default();
                if tag.trim().is_empty() {
                    return Err(JsError::Runtime(String::from("empty element tag")));
                }
                let id = dom.create_element(tag.trim(), Vec::new());
                Ok(JsValue::Element(id))
            }
            (JsValue::Json, "parse") => {
                let raw = args.first().map(JsValue::to_js_string).unwrap_or_default();
                parse_json(&raw)
            }
            (JsValue::Json, "stringify") => {
                let val = args.first().unwrap_or(&JsValue::Undefined);
                Ok(JsValue::Str(stringify_json(val)))
            }
            (JsValue::LocalStorage, "setItem") => {
                let k = args.first().map(JsValue::to_js_string).unwrap_or_default();
                let v = args.get(1).map(JsValue::to_js_string).unwrap_or_default();
                if self.storage.len() < 128 || self.storage.contains_key(&k) {
                    self.storage.insert(k, v);
                }
                Ok(JsValue::Undefined)
            }
            (JsValue::LocalStorage, "getItem") => {
                let k = args.first().map(JsValue::to_js_string).unwrap_or_default();
                Ok(self
                    .storage
                    .get(&k)
                    .cloned()
                    .map(JsValue::Str)
                    .unwrap_or(JsValue::Null))
            }
            (JsValue::LocalStorage, "removeItem") => {
                let k = args.first().map(JsValue::to_js_string).unwrap_or_default();
                self.storage.remove(&k);
                Ok(JsValue::Undefined)
            }
            (JsValue::LocalStorage, "clear") => {
                self.storage.clear();
                Ok(JsValue::Undefined)
            }
            (JsValue::ClassList(node_id), "contains") => {
                let cls = args.first().map(JsValue::to_js_string).unwrap_or_default();
                let has = dom
                    .attr(*node_id, "class")
                    .is_some_and(|c| c.split_whitespace().any(|t| t == cls));
                Ok(JsValue::Bool(has))
            }
            (JsValue::ClassList(node_id), "add") => {
                let cls = args.first().map(JsValue::to_js_string).unwrap_or_default();
                if !cls.trim().is_empty() {
                    let mut list: Vec<String> = dom
                        .attr(*node_id, "class")
                        .unwrap_or("")
                        .split_whitespace()
                        .map(String::from)
                        .collect();
                    if !list.iter().any(|t| t == cls.trim()) {
                        list.push(cls.trim().to_string());
                        dom.set_attr(*node_id, "class", &list.join(" "));
                    }
                }
                Ok(JsValue::Undefined)
            }
            (JsValue::ClassList(node_id), "remove") => {
                let cls = args.first().map(JsValue::to_js_string).unwrap_or_default();
                let list: Vec<String> = dom
                    .attr(*node_id, "class")
                    .unwrap_or("")
                    .split_whitespace()
                    .filter(|t| *t != cls.trim())
                    .map(String::from)
                    .collect();
                dom.set_attr(*node_id, "class", &list.join(" "));
                Ok(JsValue::Undefined)
            }
            (JsValue::ClassList(node_id), "toggle") => {
                let cls = args.first().map(JsValue::to_js_string).unwrap_or_default();
                let target = cls.trim();
                let mut list: Vec<String> = dom
                    .attr(*node_id, "class")
                    .unwrap_or("")
                    .split_whitespace()
                    .map(String::from)
                    .collect();
                let present = if let Some(pos) = list.iter().position(|t| t == target) {
                    list.remove(pos);
                    false
                } else {
                    if !target.is_empty() {
                        list.push(target.to_string());
                    }
                    true
                };
                dom.set_attr(*node_id, "class", &list.join(" "));
                Ok(JsValue::Bool(present))
            }
            (JsValue::Promise(inner), "then") => {
                let Some(JsValue::Function(fn_id)) = args.first() else {
                    return Ok(JsValue::Promise(inner.clone()));
                };
                let next = self.call_function(
                    *fn_id,
                    core::slice::from_ref(inner.as_ref()),
                    dom,
                    fetcher,
                )?;
                match next {
                    p @ JsValue::Promise(_) => Ok(p),
                    other => Ok(JsValue::Promise(Box::new(other))),
                }
            }
            (JsValue::Response { body, .. }, "text") => Ok(JsValue::Str(body.clone())),
            (JsValue::Response { body, .. }, "json") => parse_json(body),
            (JsValue::Array(items), "map") => {
                let Some(JsValue::Function(fn_id)) = args.first() else {
                    return Err(JsError::Runtime(String::from(
                        "Array.map requires a callback",
                    )));
                };
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.iter().enumerate() {
                    let mapped = self.call_function(
                        *fn_id,
                        &[item.clone(), JsValue::Number(i as i64)],
                        dom,
                        fetcher,
                    )?;
                    out.push(mapped);
                }
                Ok(JsValue::Array(out))
            }
            (JsValue::Array(items), "filter") => {
                let Some(JsValue::Function(fn_id)) = args.first() else {
                    return Err(JsError::Runtime(String::from(
                        "Array.filter requires a callback",
                    )));
                };
                let mut out = Vec::new();
                for (i, item) in items.iter().enumerate() {
                    let keep = self.call_function(
                        *fn_id,
                        &[item.clone(), JsValue::Number(i as i64)],
                        dom,
                        fetcher,
                    )?;
                    if keep.is_truthy() {
                        out.push(item.clone());
                    }
                }
                Ok(JsValue::Array(out))
            }
            (JsValue::Array(items), "join") => {
                let sep = args
                    .first()
                    .map(JsValue::to_js_string)
                    .unwrap_or_else(|| String::from(","));
                let parts: Vec<String> = items.iter().map(JsValue::to_js_string).collect();
                Ok(JsValue::Str(parts.join(&sep)))
            }
            (JsValue::Element(node_id), "getAttribute") => {
                let attr_name = args.first().map(JsValue::to_js_string).unwrap_or_default();
                Ok(dom
                    .attr(*node_id, &attr_name)
                    .map(|v| JsValue::Str(v.to_string()))
                    .unwrap_or(JsValue::Null))
            }
            (JsValue::Element(node_id), "setAttribute") => {
                let attr_name = args.first().map(JsValue::to_js_string).unwrap_or_default();
                let attr_val = args.get(1).map(JsValue::to_js_string).unwrap_or_default();
                dom.set_attr(*node_id, &attr_name, &attr_val);
                Ok(JsValue::Undefined)
            }
            (JsValue::Element(node_id), "appendChild") => {
                let Some(JsValue::Element(child_id)) = args.first() else {
                    return Err(JsError::Runtime(String::from(
                        "appendChild requires an Element",
                    )));
                };
                dom.append_child(*node_id, *child_id);
                Ok(JsValue::Element(*child_id))
            }
            (JsValue::Element(node_id), "querySelector") => {
                let sel = args.first().map(JsValue::to_js_string).unwrap_or_default();
                Ok(query_selector_in(dom, *node_id, &sel)
                    .into_iter()
                    .next()
                    .map(JsValue::Element)
                    .unwrap_or(JsValue::Null))
            }
            (JsValue::Element(node_id), "querySelectorAll") => {
                let sel = args.first().map(JsValue::to_js_string).unwrap_or_default();
                let nodes = query_selector_in(dom, *node_id, &sel)
                    .into_iter()
                    .map(JsValue::Element)
                    .collect();
                Ok(JsValue::Array(nodes))
            }
            (JsValue::Element(node_id), "addEventListener") => {
                let event = args.first().map(JsValue::to_js_string).unwrap_or_default();
                if event == "click"
                    && let Some(JsValue::Function(fn_id)) = args.get(1)
                {
                    self.click_listeners
                        .entry(*node_id)
                        .or_default()
                        .push(*fn_id);
                }
                Ok(JsValue::Undefined)
            }
            (JsValue::Str(s), "trim") => Ok(JsValue::Str(s.trim().to_string())),
            _ => Err(JsError::Runtime(format!("unsupported method '{method}'"))),
        }
    }

    fn call_function<'a>(
        &mut self,
        fn_id: usize,
        args: &[JsValue],
        dom: &mut Dom,
        fetcher: &mut Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Result<JsValue, JsError> {
        self.tick()?;
        if self.call_depth >= MAX_CALL_DEPTH {
            return Err(JsError::BudgetExceeded);
        }
        let func = self
            .functions
            .get(fn_id)
            .cloned()
            .ok_or_else(|| JsError::Runtime(String::from("invalid function handle")))?;

        self.call_depth += 1;
        let call_env = self.push_env(func.env);
        for (idx, param) in func.params.iter().enumerate() {
            let val = args.get(idx).cloned().unwrap_or(JsValue::Undefined);
            self.declare_var(call_env, param, val);
        }
        self.hoist_functions(&func.body, call_env);
        let result = self.exec_block_in_env(&func.body, call_env, dom, fetcher);
        self.call_depth -= 1;

        match result? {
            Flow::Return(val) => Ok(val),
            Flow::Normal | Flow::Break | Flow::Continue => Ok(JsValue::Undefined),
        }
    }
}

impl Default for JsRuntime {
    fn default() -> Self {
        Self::new()
    }
}

fn call_builtin(name: &str, args: &[JsValue]) -> JsValue {
    match name {
        "Number" => JsValue::Number(args.first().map_or(0, JsValue::to_i64)),
        "String" => JsValue::Str(args.first().map_or_else(String::new, JsValue::to_js_string)),
        "parseInt" => {
            let s = args.first().map_or_else(String::new, JsValue::to_js_string);
            let radix = args
                .get(1)
                .map(JsValue::to_i64)
                .filter(|&r| (2..=36).contains(&r))
                .map_or(10u32, |r| r as u32);
            JsValue::Number(parse_int_js(&s, radix))
        }
        _ => JsValue::Undefined,
    }
}

fn parse_int_js(s: &str, radix: u32) -> i64 {
    let trimmed = s.trim_start();
    let (neg, rest) = if let Some(r) = trimmed.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix('+') {
        (false, r)
    } else {
        (false, trimmed)
    };
    let (radix, rest) = if radix == 10
        && let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X"))
    {
        (16, hex)
    } else {
        (radix, rest)
    };

    let mut acc: i64 = 0;
    let mut found = false;
    for ch in rest.chars() {
        let Some(digit) = ch.to_digit(radix) else {
            break;
        };
        found = true;
        acc = acc
            .saturating_mul(i64::from(radix))
            .saturating_add(i64::from(digit));
    }
    if !found {
        return 0;
    }
    if neg { acc.wrapping_neg() } else { acc }
}

fn js_add(lhs: &JsValue, rhs: &JsValue) -> JsValue {
    if matches!(lhs, JsValue::Str(_)) || matches!(rhs, JsValue::Str(_)) {
        let mut out = lhs.to_js_string();
        out.push_str(&rhs.to_js_string());
        JsValue::Str(out)
    } else {
        JsValue::Number(lhs.to_i64().wrapping_add(rhs.to_i64()))
    }
}

fn js_cmp(lhs: &JsValue, rhs: &JsValue) -> core::cmp::Ordering {
    match (lhs, rhs) {
        (JsValue::Str(a), JsValue::Str(b)) => a.cmp(b),
        _ => lhs.to_i64().cmp(&rhs.to_i64()),
    }
}

fn apply_assign_op(cur: &JsValue, op: AssignOp, rhs: &JsValue) -> Result<JsValue, JsError> {
    match op {
        AssignOp::Assign => Ok(rhs.clone()),
        AssignOp::AddAssign => Ok(js_add(cur, rhs)),
        AssignOp::SubAssign => Ok(JsValue::Number(cur.to_i64().wrapping_sub(rhs.to_i64()))),
        AssignOp::MulAssign => Ok(JsValue::Number(cur.to_i64().wrapping_mul(rhs.to_i64()))),
        AssignOp::DivAssign => {
            let denom = rhs.to_i64();
            if denom == 0 {
                return Err(JsError::Runtime(String::from("division by zero")));
            }
            Ok(JsValue::Number(cur.to_i64().wrapping_div(denom)))
        }
    }
}

fn query_selector_in(dom: &Dom, root_id: NodeId, selector_text: &str) -> Vec<NodeId> {
    let selectors: Vec<_> = selector_text
        .split(',')
        .filter_map(|s| parse_selector(s.trim()))
        .collect();
    if selectors.is_empty() {
        return Vec::new();
    }
    let mut matches = Vec::new();
    let mut stack = Vec::new();
    if let Some(root) = dom.get(root_id) {
        for &child in root.children.iter().rev() {
            stack.push(child);
        }
    }
    while let Some(id) = stack.pop() {
        let Some(node) = dom.get(id) else {
            continue;
        };
        if matches!(node.kind, NodeKind::Element(_))
            && selectors.iter().any(|sel| sel.matches(dom, id))
        {
            matches.push(id);
        }
        for &child in node.children.iter().rev() {
            stack.push(child);
        }
    }
    matches
}

fn read_index(obj: &JsValue, idx: &JsValue, dom: &Dom) -> JsValue {
    match obj {
        JsValue::Array(items) => {
            let i = idx.to_i64();
            if i >= 0 {
                items.get(i as usize).cloned().unwrap_or(JsValue::Undefined)
            } else {
                JsValue::Undefined
            }
        }
        JsValue::Object(map) => map
            .get(&idx.to_js_string())
            .cloned()
            .unwrap_or(JsValue::Undefined),
        JsValue::Str(s) => {
            let i = idx.to_i64();
            if i >= 0 {
                s.chars()
                    .nth(i as usize)
                    .map(|c| JsValue::Str(c.to_string()))
                    .unwrap_or(JsValue::Undefined)
            } else {
                JsValue::Undefined
            }
        }
        other => read_property(other, &idx.to_js_string(), dom),
    }
}

fn read_property(obj: &JsValue, property: &str, dom: &Dom) -> JsValue {
    match obj {
        JsValue::Element(node_id) => match property {
            "textContent" | "innerText" => JsValue::Str(dom.text_content(*node_id)),
            "value" => JsValue::Str(dom.attr(*node_id, "value").unwrap_or("").to_string()),
            "id" => JsValue::Str(dom.attr(*node_id, "id").unwrap_or("").to_string()),
            "className" => JsValue::Str(dom.attr(*node_id, "class").unwrap_or("").to_string()),
            "classList" => JsValue::ClassList(*node_id),
            "tagName" => JsValue::Str(dom.tag_name(*node_id).unwrap_or("").to_ascii_uppercase()),
            _ => JsValue::Undefined,
        },
        JsValue::Str(s) if property == "length" => JsValue::Number(s.chars().count() as i64),
        JsValue::Array(items) if property == "length" => JsValue::Number(items.len() as i64),
        JsValue::Object(map) => map.get(property).cloned().unwrap_or(JsValue::Undefined),
        JsValue::Response { status, .. } => match property {
            "status" => JsValue::Number(*status),
            "ok" => JsValue::Bool((200..300).contains(status)),
            _ => JsValue::Undefined,
        },
        _ => JsValue::Undefined,
    }
}

fn write_property(
    obj: &JsValue,
    property: &str,
    val: &JsValue,
    dom: &mut Dom,
) -> Result<(), JsError> {
    match obj {
        JsValue::Element(node_id) => {
            let text = val.to_js_string();
            match property {
                "textContent" | "innerText" => {
                    dom.set_text_content(*node_id, &text);
                    Ok(())
                }
                "value" => {
                    dom.set_attr(*node_id, "value", &text);
                    if dom.tag_name(*node_id) == Some("textarea") {
                        dom.set_text_content(*node_id, &text);
                    }
                    Ok(())
                }
                "id" => {
                    dom.set_attr(*node_id, "id", &text);
                    Ok(())
                }
                "className" => {
                    dom.set_attr(*node_id, "class", &text);
                    Ok(())
                }
                _ => Ok(()),
            }
        }
        _ => Err(JsError::Runtime(format!(
            "cannot assign property '{property}' on non-element"
        ))),
    }
}

enum Flow {
    Normal,
    Return(JsValue),
    Break,
    Continue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Let,
    Const,
    Var,
    If,
    Else,
    While,
    For,
    Function,
    Return,
    Break,
    Continue,
    True,
    False,
    Null,
    Undefined,
    Ident(String),
    Number(i64),
    Str(String),
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Assign,
    PlusAssign,
    MinusAssign,
    StarAssign,
    SlashAssign,
    PlusPlus,
    MinusMinus,
    Arrow,
    Eq,
    StrictEq,
    Neq,
    StrictNeq,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Bang,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Semicolon,
    Comma,
    Dot,
    Question,
    Colon,
}

fn tokenize(src: &str) -> Result<Vec<Token>, JsError> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut tokens = Vec::new();

    while pos < len {
        let b = bytes[pos];
        if b.is_ascii_whitespace() {
            pos += 1;
            continue;
        }

        // Single-line comment
        if b == b'/' && pos + 1 < len && bytes[pos + 1] == b'/' {
            pos += 2;
            while pos < len && bytes[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        // Multi-line comment
        if b == b'/' && pos + 1 < len && bytes[pos + 1] == b'*' {
            pos += 2;
            while pos + 1 < len && !(bytes[pos] == b'*' && bytes[pos + 1] == b'/') {
                pos += 1;
            }
            if pos + 1 < len {
                pos += 2;
            } else {
                return Err(JsError::Syntax(String::from("unterminated block comment")));
            }
            continue;
        }

        // String literal
        if b == b'"' || b == b'\'' || b == b'`' {
            let (s, next_pos) = lex_string(src, pos)?;
            tokens.push(Token::Str(s));
            pos = next_pos;
            continue;
        }

        // Numeric literal
        if b.is_ascii_digit() {
            let (num, next_pos) = lex_number(src, pos)?;
            tokens.push(Token::Number(num));
            pos = next_pos;
            continue;
        }

        // Identifier / keyword
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = pos;
            while pos < len
                && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_' || bytes[pos] == b'$')
            {
                pos += 1;
            }
            let ident = &src[start..pos];
            tokens.push(match ident {
                "let" => Token::Let,
                "const" => Token::Const,
                "var" => Token::Var,
                "if" => Token::If,
                "else" => Token::Else,
                "while" => Token::While,
                "for" => Token::For,
                "function" => Token::Function,
                "return" => Token::Return,
                "break" => Token::Break,
                "continue" => Token::Continue,
                "true" => Token::True,
                "false" => Token::False,
                "null" => Token::Null,
                "undefined" => Token::Undefined,
                _ => Token::Ident(ident.to_string()),
            });
            continue;
        }

        // 3-character operators
        if pos + 2 < len {
            match &bytes[pos..pos + 3] {
                b"===" => {
                    tokens.push(Token::StrictEq);
                    pos += 3;
                    continue;
                }
                b"!==" => {
                    tokens.push(Token::StrictNeq);
                    pos += 3;
                    continue;
                }
                _ => {}
            }
        }

        // 2-character operators
        if pos + 1 < len {
            let two = match &bytes[pos..pos + 2] {
                b"==" => Some(Token::Eq),
                b"!=" => Some(Token::Neq),
                b"<=" => Some(Token::Le),
                b">=" => Some(Token::Ge),
                b"&&" => Some(Token::And),
                b"||" => Some(Token::Or),
                b"+=" => Some(Token::PlusAssign),
                b"-=" => Some(Token::MinusAssign),
                b"*=" => Some(Token::StarAssign),
                b"/=" => Some(Token::SlashAssign),
                b"++" => Some(Token::PlusPlus),
                b"--" => Some(Token::MinusMinus),
                b"=>" => Some(Token::Arrow),
                _ => None,
            };
            if let Some(tok) = two {
                tokens.push(tok);
                pos += 2;
                continue;
            }
        }

        // Single-character operators and punctuation
        let single = match b {
            b'+' => Token::Plus,
            b'-' => Token::Minus,
            b'*' => Token::Star,
            b'/' => Token::Slash,
            b'%' => Token::Percent,
            b'=' => Token::Assign,
            b'<' => Token::Lt,
            b'>' => Token::Gt,
            b'!' => Token::Bang,
            b'(' => Token::LParen,
            b')' => Token::RParen,
            b'{' => Token::LBrace,
            b'}' => Token::RBrace,
            b'[' => Token::LBracket,
            b']' => Token::RBracket,
            b';' => Token::Semicolon,
            b',' => Token::Comma,
            b'.' => Token::Dot,
            b'?' => Token::Question,
            b':' => Token::Colon,
            _ => {
                return Err(JsError::Syntax(format!(
                    "unexpected character '{}'",
                    b as char
                )));
            }
        };
        tokens.push(single);
        pos += 1;
    }

    Ok(tokens)
}

fn lex_string(src: &str, start: usize) -> Result<(String, usize), JsError> {
    let quote = src.as_bytes()[start];
    let mut out = String::new();
    let mut chars = src[start + 1..].char_indices();

    while let Some((rel, ch)) = chars.next() {
        if ch as u32 == u32::from(quote) {
            return Ok((out, start + 1 + rel + ch.len_utf8()));
        }
        if ch == '\\' {
            let Some((_, esc)) = chars.next() else {
                return Err(JsError::Syntax(String::from("unterminated string escape")));
            };
            match esc {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '\'' => out.push('\''),
                '`' => out.push('`'),
                '0' => out.push('\0'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        if let Some((_, h)) = chars.next() {
                            hex.push(h);
                        } else {
                            return Err(JsError::Syntax(String::from("incomplete unicode escape")));
                        }
                    }
                    let cp = u32::from_str_radix(&hex, 16)
                        .map_err(|_| JsError::Syntax(String::from("invalid unicode escape")))?;
                    let decoded = char::from_u32(cp)
                        .ok_or_else(|| JsError::Syntax(String::from("invalid unicode scalar")))?;
                    out.push(decoded);
                }
                other => out.push(other),
            }
        } else {
            out.push(ch);
        }
    }

    Err(JsError::Syntax(String::from("unterminated string literal")))
}

fn lex_number(src: &str, start: usize) -> Result<(i64, usize), JsError> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut pos = start;

    if bytes[pos] == b'0' && pos + 1 < len && (bytes[pos + 1] == b'x' || bytes[pos + 1] == b'X') {
        pos += 2;
        let hex_start = pos;
        while pos < len && bytes[pos].is_ascii_hexdigit() {
            pos += 1;
        }
        if pos == hex_start {
            return Err(JsError::Syntax(String::from("invalid hex literal")));
        }
        let val = i64::from_str_radix(&src[hex_start..pos], 16)
            .map_err(|_| JsError::Syntax(String::from("numeric literal overflow")))?;
        return Ok((val, pos));
    }

    while pos < len && bytes[pos].is_ascii_digit() {
        pos += 1;
    }
    let int_slice = &src[start..pos];
    // Gracefully skip fractional digits if present.
    if pos + 1 < len && bytes[pos] == b'.' && bytes[pos + 1].is_ascii_digit() {
        pos += 1;
        while pos < len && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
    }
    let val = int_slice
        .parse::<i64>()
        .map_err(|_| JsError::Syntax(String::from("numeric literal overflow")))?;
    Ok((val, pos))
}

#[derive(Clone, Debug)]
enum Stmt {
    Empty,
    VarDecls(Vec<(String, Option<Expr>)>),
    FunctionDecl {
        name: String,
        params: Vec<String>,
        body: Vec<Stmt>,
    },
    Block(Vec<Stmt>),
    If {
        cond: Expr,
        then_branch: Box<Stmt>,
        else_branch: Option<Box<Stmt>>,
    },
    While {
        cond: Expr,
        body: Box<Stmt>,
    },
    For {
        init: Option<Box<Stmt>>,
        cond: Option<Expr>,
        update: Option<Expr>,
        body: Box<Stmt>,
    },
    Return(Option<Expr>),
    Break,
    Continue,
    Expr(Expr),
}

#[derive(Clone, Copy, Debug)]
enum UnaryOp {
    Not,
    Neg,
    Pos,
}

#[derive(Clone, Copy, Debug)]
enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    StrictEq,
    Neq,
    StrictNeq,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

#[derive(Clone, Copy, Debug)]
enum AssignOp {
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
}

#[derive(Clone, Debug)]
enum AssignTarget {
    Ident(String),
    Member { object: Box<Expr>, property: String },
    Index { object: Box<Expr>, index: Box<Expr> },
}

#[derive(Clone, Debug)]
enum Expr {
    Literal(JsValue),
    Ident(String),
    ArrayLit(Vec<Expr>),
    ObjectLit(Vec<(String, Expr)>),
    Function {
        params: Vec<String>,
        body: Vec<Stmt>,
    },
    Unary {
        op: UnaryOp,
        operand: Box<Expr>,
    },
    Update {
        target: AssignTarget,
        delta: i64,
        prefix: bool,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Ternary {
        cond: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    Assign {
        target: AssignTarget,
        op: AssignOp,
        value: Box<Expr>,
    },
    Member {
        object: Box<Expr>,
        property: String,
    },
    Index {
        object: Box<Expr>,
        index: Box<Expr>,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
    },
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [Token]) -> Self {
        Self {
            tokens,
            pos: 0,
            depth: 0,
        }
    }

    fn parse_program(&mut self) -> Result<Vec<Stmt>, JsError> {
        let mut stmts = Vec::new();
        while !self.at_end() {
            stmts.push(self.parse_stmt()?);
        }
        Ok(stmts)
    }

    fn enter(&mut self) -> Result<(), JsError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(JsError::Syntax(String::from("nesting depth exceeded")));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth -= 1;
    }

    fn at_end(&self) -> bool {
        self.pos >= self.tokens.len()
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_offset(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.pos + offset)
    }

    fn advance(&mut self) -> Option<&Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn eat(&mut self, expected: &Token) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &Token, msg: &str) -> Result<(), JsError> {
        if self.eat(expected) {
            Ok(())
        } else {
            Err(JsError::Syntax(msg.to_string()))
        }
    }

    fn expect_ident(&mut self) -> Result<String, JsError> {
        match self.advance() {
            Some(Token::Ident(name)) => Ok(name.clone()),
            _ => Err(JsError::Syntax(String::from("expected identifier"))),
        }
    }

    fn parse_stmt(&mut self) -> Result<Stmt, JsError> {
        self.enter()?;
        let res = self.parse_stmt_inner();
        self.leave();
        res
    }

    fn parse_stmt_inner(&mut self) -> Result<Stmt, JsError> {
        match self.peek() {
            Some(Token::Semicolon) => {
                self.advance();
                Ok(Stmt::Empty)
            }
            Some(Token::Let | Token::Const | Token::Var) => {
                self.advance();
                let decl = self.parse_var_decl()?;
                self.eat(&Token::Semicolon);
                Ok(decl)
            }
            Some(Token::Function) => self.parse_function_decl(),
            Some(Token::LBrace) => Ok(Stmt::Block(self.parse_block()?)),
            Some(Token::If) => self.parse_if_stmt(),
            Some(Token::While) => self.parse_while_stmt(),
            Some(Token::For) => self.parse_for_stmt(),
            Some(Token::Return) => {
                self.advance();
                let val = if self.at_end()
                    || matches!(self.peek(), Some(Token::Semicolon | Token::RBrace))
                {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.eat(&Token::Semicolon);
                Ok(Stmt::Return(val))
            }
            Some(Token::Break) => {
                self.advance();
                self.eat(&Token::Semicolon);
                Ok(Stmt::Break)
            }
            Some(Token::Continue) => {
                self.advance();
                self.eat(&Token::Semicolon);
                Ok(Stmt::Continue)
            }
            _ => {
                let expr = self.parse_expr()?;
                self.eat(&Token::Semicolon);
                Ok(Stmt::Expr(expr))
            }
        }
    }

    fn parse_var_decl(&mut self) -> Result<Stmt, JsError> {
        let mut decls = Vec::new();
        loop {
            let name = self.expect_ident()?;
            let init = if self.eat(&Token::Assign) {
                Some(self.parse_expr()?)
            } else {
                None
            };
            decls.push((name, init));
            if !self.eat(&Token::Comma) {
                break;
            }
        }
        Ok(Stmt::VarDecls(decls))
    }

    fn parse_function_decl(&mut self) -> Result<Stmt, JsError> {
        self.expect(&Token::Function, "expected 'function'")?;
        let name = self.expect_ident()?;
        let params = self.parse_param_list()?;
        let body = self.parse_block()?;
        Ok(Stmt::FunctionDecl { name, params, body })
    }

    fn parse_param_list(&mut self) -> Result<Vec<String>, JsError> {
        self.expect(&Token::LParen, "expected '('")?;
        let mut params = Vec::new();
        if !self.eat(&Token::RParen) {
            loop {
                params.push(self.expect_ident()?);
                if self.eat(&Token::RParen) {
                    break;
                }
                self.expect(&Token::Comma, "expected ',' or ')' in parameter list")?;
            }
        }
        Ok(params)
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>, JsError> {
        self.expect(&Token::LBrace, "expected '{'")?;
        let mut stmts = Vec::new();
        while !self.at_end() && !self.eat(&Token::RBrace) {
            stmts.push(self.parse_stmt()?);
        }
        Ok(stmts)
    }

    fn parse_if_stmt(&mut self) -> Result<Stmt, JsError> {
        self.expect(&Token::If, "expected 'if'")?;
        self.expect(&Token::LParen, "expected '(' after 'if'")?;
        let cond = self.parse_expr()?;
        self.expect(&Token::RParen, "expected ')' after if condition")?;
        let then_branch = Box::new(self.parse_stmt()?);
        let else_branch = if self.eat(&Token::Else) {
            Some(Box::new(self.parse_stmt()?))
        } else {
            None
        };
        Ok(Stmt::If {
            cond,
            then_branch,
            else_branch,
        })
    }

    fn parse_while_stmt(&mut self) -> Result<Stmt, JsError> {
        self.expect(&Token::While, "expected 'while'")?;
        self.expect(&Token::LParen, "expected '(' after 'while'")?;
        let cond = self.parse_expr()?;
        self.expect(&Token::RParen, "expected ')' after while condition")?;
        let body = Box::new(self.parse_stmt()?);
        Ok(Stmt::While { cond, body })
    }

    fn parse_for_stmt(&mut self) -> Result<Stmt, JsError> {
        self.expect(&Token::For, "expected 'for'")?;
        self.expect(&Token::LParen, "expected '(' after 'for'")?;

        let init = if self.eat(&Token::Semicolon) {
            None
        } else if matches!(self.peek(), Some(Token::Let | Token::Const | Token::Var)) {
            self.advance();
            let decl = self.parse_var_decl()?;
            self.expect(&Token::Semicolon, "expected ';' after for initializer")?;
            Some(Box::new(decl))
        } else {
            let expr = self.parse_expr()?;
            self.expect(&Token::Semicolon, "expected ';' after for initializer")?;
            Some(Box::new(Stmt::Expr(expr)))
        };

        let cond = if self.eat(&Token::Semicolon) {
            None
        } else {
            let expr = self.parse_expr()?;
            self.expect(&Token::Semicolon, "expected ';' after for condition")?;
            Some(expr)
        };

        let update = if self.eat(&Token::RParen) {
            None
        } else {
            let expr = self.parse_expr()?;
            self.expect(&Token::RParen, "expected ')' after for update")?;
            Some(expr)
        };

        let body = Box::new(self.parse_stmt()?);
        Ok(Stmt::For {
            init,
            cond,
            update,
            body,
        })
    }

    fn parse_expr(&mut self) -> Result<Expr, JsError> {
        self.enter()?;
        let res = self.parse_assignment();
        self.leave();
        res
    }

    fn parse_assignment(&mut self) -> Result<Expr, JsError> {
        if let Some(arrow) = self.try_parse_arrow()? {
            return Ok(arrow);
        }

        let left = self.parse_ternary()?;
        let assign_op = match self.peek() {
            Some(Token::Assign) => Some(AssignOp::Assign),
            Some(Token::PlusAssign) => Some(AssignOp::AddAssign),
            Some(Token::MinusAssign) => Some(AssignOp::SubAssign),
            Some(Token::StarAssign) => Some(AssignOp::MulAssign),
            Some(Token::SlashAssign) => Some(AssignOp::DivAssign),
            _ => None,
        };

        if let Some(op) = assign_op {
            self.advance();
            let target = expr_to_assign_target(left)?;
            let value = Box::new(self.parse_assignment()?);
            return Ok(Expr::Assign { target, op, value });
        }

        Ok(left)
    }

    fn try_parse_arrow(&mut self) -> Result<Option<Expr>, JsError> {
        // Single-parameter arrow: `x => ...`
        if matches!(self.peek(), Some(Token::Ident(_)))
            && self.peek_offset(1) == Some(&Token::Arrow)
        {
            let param = self.expect_ident()?;
            self.advance(); // consume '=>'
            let body = self.parse_arrow_body()?;
            return Ok(Some(Expr::Function {
                params: vec![param],
                body,
            }));
        }

        // Parenthesized arrow: `() => ...` or `(a, b) => ...`
        if self.peek() == Some(&Token::LParen) && self.looks_like_arrow_params() {
            let params = self.parse_param_list()?;
            self.expect(&Token::Arrow, "expected '=>'")?;
            let body = self.parse_arrow_body()?;
            return Ok(Some(Expr::Function { params, body }));
        }

        Ok(None)
    }

    fn looks_like_arrow_params(&self) -> bool {
        let mut idx = self.pos + 1; // after '('
        if self.tokens.get(idx) == Some(&Token::RParen) {
            return self.tokens.get(idx + 1) == Some(&Token::Arrow);
        }
        loop {
            if !matches!(self.tokens.get(idx), Some(Token::Ident(_))) {
                return false;
            }
            idx += 1;
            match self.tokens.get(idx) {
                Some(Token::Comma) => idx += 1,
                Some(Token::RParen) => return self.tokens.get(idx + 1) == Some(&Token::Arrow),
                _ => return false,
            }
        }
    }

    fn parse_arrow_body(&mut self) -> Result<Vec<Stmt>, JsError> {
        if self.peek() == Some(&Token::LBrace) {
            self.parse_block()
        } else {
            let expr = self.parse_assignment()?;
            Ok(vec![Stmt::Return(Some(expr))])
        }
    }

    fn parse_ternary(&mut self) -> Result<Expr, JsError> {
        let cond = self.parse_or()?;
        if self.eat(&Token::Question) {
            let then_expr = self.parse_assignment()?;
            self.expect(&Token::Colon, "expected ':' in ternary expression")?;
            let else_expr = self.parse_assignment()?;
            return Ok(Expr::Ternary {
                cond: Box::new(cond),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_expr),
            });
        }
        Ok(cond)
    }

    fn parse_or(&mut self) -> Result<Expr, JsError> {
        let mut expr = self.parse_and()?;
        while self.eat(&Token::Or) {
            let right = self.parse_and()?;
            expr = Expr::Binary {
                op: BinaryOp::Or,
                left: Box::new(expr),
                right: Box::new(right),
            };
        }
        Ok(expr)
    }

    fn parse_and(&mut self) -> Result<Expr, JsError> {
        let mut expr = self.parse_equality()?;
        while self.eat(&Token::And) {
            let right = self.parse_equality()?;
            expr = Expr::Binary {
                op: BinaryOp::And,
                left: Box::new(expr),
                right: Box::new(right),
            };
        }
        Ok(expr)
    }

    fn parse_equality(&mut self) -> Result<Expr, JsError> {
        let mut expr = self.parse_relational()?;
        loop {
            let op = match self.peek() {
                Some(Token::Eq) => BinaryOp::Eq,
                Some(Token::StrictEq) => BinaryOp::StrictEq,
                Some(Token::Neq) => BinaryOp::Neq,
                Some(Token::StrictNeq) => BinaryOp::StrictNeq,
                _ => break,
            };
            self.advance();
            let right = self.parse_relational()?;
            expr = Expr::Binary {
                op,
                left: Box::new(expr),
                right: Box::new(right),
            };
        }
        Ok(expr)
    }

    fn parse_relational(&mut self) -> Result<Expr, JsError> {
        let mut expr = self.parse_additive()?;
        loop {
            let op = match self.peek() {
                Some(Token::Lt) => BinaryOp::Lt,
                Some(Token::Le) => BinaryOp::Le,
                Some(Token::Gt) => BinaryOp::Gt,
                Some(Token::Ge) => BinaryOp::Ge,
                _ => break,
            };
            self.advance();
            let right = self.parse_additive()?;
            expr = Expr::Binary {
                op,
                left: Box::new(expr),
                right: Box::new(right),
            };
        }
        Ok(expr)
    }

    fn parse_additive(&mut self) -> Result<Expr, JsError> {
        let mut expr = self.parse_multiplicative()?;
        loop {
            let op = match self.peek() {
                Some(Token::Plus) => BinaryOp::Add,
                Some(Token::Minus) => BinaryOp::Sub,
                _ => break,
            };
            self.advance();
            let right = self.parse_multiplicative()?;
            expr = Expr::Binary {
                op,
                left: Box::new(expr),
                right: Box::new(right),
            };
        }
        Ok(expr)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr, JsError> {
        let mut expr = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Some(Token::Star) => BinaryOp::Mul,
                Some(Token::Slash) => BinaryOp::Div,
                Some(Token::Percent) => BinaryOp::Rem,
                _ => break,
            };
            self.advance();
            let right = self.parse_unary()?;
            expr = Expr::Binary {
                op,
                left: Box::new(expr),
                right: Box::new(right),
            };
        }
        Ok(expr)
    }

    fn parse_unary(&mut self) -> Result<Expr, JsError> {
        match self.peek() {
            Some(Token::Bang) => {
                self.advance();
                Ok(Expr::Unary {
                    op: UnaryOp::Not,
                    operand: Box::new(self.parse_unary()?),
                })
            }
            Some(Token::Minus) => {
                self.advance();
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    operand: Box::new(self.parse_unary()?),
                })
            }
            Some(Token::Plus) => {
                self.advance();
                Ok(Expr::Unary {
                    op: UnaryOp::Pos,
                    operand: Box::new(self.parse_unary()?),
                })
            }
            Some(Token::PlusPlus) => {
                self.advance();
                let operand = self.parse_postfix()?;
                Ok(Expr::Update {
                    target: expr_to_assign_target(operand)?,
                    delta: 1,
                    prefix: true,
                })
            }
            Some(Token::MinusMinus) => {
                self.advance();
                let operand = self.parse_postfix()?;
                Ok(Expr::Update {
                    target: expr_to_assign_target(operand)?,
                    delta: -1,
                    prefix: true,
                })
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> Result<Expr, JsError> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                Some(Token::Dot) => {
                    self.advance();
                    let property = self.expect_ident()?;
                    expr = Expr::Member {
                        object: Box::new(expr),
                        property,
                    };
                }
                Some(Token::LBracket) => {
                    self.advance();
                    let index = self.parse_expr()?;
                    self.expect(&Token::RBracket, "expected ']' after index")?;
                    expr = Expr::Index {
                        object: Box::new(expr),
                        index: Box::new(index),
                    };
                }
                Some(Token::LParen) => {
                    self.advance();
                    let mut args = Vec::new();
                    if !self.eat(&Token::RParen) {
                        loop {
                            args.push(self.parse_expr()?);
                            if self.eat(&Token::RParen) {
                                break;
                            }
                            self.expect(&Token::Comma, "expected ',' or ')' in call arguments")?;
                        }
                    }
                    expr = Expr::Call {
                        callee: Box::new(expr),
                        args,
                    };
                }
                Some(Token::PlusPlus) => {
                    self.advance();
                    expr = Expr::Update {
                        target: expr_to_assign_target(expr)?,
                        delta: 1,
                        prefix: false,
                    };
                }
                Some(Token::MinusMinus) => {
                    self.advance();
                    expr = Expr::Update {
                        target: expr_to_assign_target(expr)?,
                        delta: -1,
                        prefix: false,
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, JsError> {
        match self.advance().cloned() {
            Some(Token::Number(n)) => Ok(Expr::Literal(JsValue::Number(n))),
            Some(Token::Str(s)) => Ok(Expr::Literal(JsValue::Str(s))),
            Some(Token::True) => Ok(Expr::Literal(JsValue::Bool(true))),
            Some(Token::False) => Ok(Expr::Literal(JsValue::Bool(false))),
            Some(Token::Null) => Ok(Expr::Literal(JsValue::Null)),
            Some(Token::Undefined) => Ok(Expr::Literal(JsValue::Undefined)),
            Some(Token::Ident(name)) => Ok(Expr::Ident(name)),
            Some(Token::Function) => {
                // Optional name for function expression.
                if matches!(self.peek(), Some(Token::Ident(_))) {
                    self.advance();
                }
                let params = self.parse_param_list()?;
                let body = self.parse_block()?;
                Ok(Expr::Function { params, body })
            }
            Some(Token::LBracket) => {
                let mut elems = Vec::new();
                if !self.eat(&Token::RBracket) {
                    loop {
                        if self.eat(&Token::RBracket) {
                            break;
                        }
                        elems.push(self.parse_expr()?);
                        if self.eat(&Token::RBracket) {
                            break;
                        }
                        self.expect(&Token::Comma, "expected ',' or ']' in array literal")?;
                    }
                }
                Ok(Expr::ArrayLit(elems))
            }
            Some(Token::LBrace) => {
                let mut entries = Vec::new();
                if !self.eat(&Token::RBrace) {
                    loop {
                        if self.eat(&Token::RBrace) {
                            break;
                        }
                        let key = match self.advance().cloned() {
                            Some(Token::Ident(k)) | Some(Token::Str(k)) => k,
                            Some(Token::Number(n)) => n.to_string(),
                            _ => {
                                return Err(JsError::Syntax(String::from(
                                    "expected object property key",
                                )));
                            }
                        };
                        self.expect(&Token::Colon, "expected ':' in object literal")?;
                        let val = self.parse_expr()?;
                        entries.push((key, val));
                        if self.eat(&Token::RBrace) {
                            break;
                        }
                        self.expect(&Token::Comma, "expected ',' or '}' in object literal")?;
                    }
                }
                Ok(Expr::ObjectLit(entries))
            }
            Some(Token::LParen) => {
                let inner = self.parse_expr()?;
                self.expect(&Token::RParen, "expected ')'")?;
                Ok(inner)
            }
            _ => Err(JsError::Syntax(String::from(
                "unexpected token in expression",
            ))),
        }
    }
}

fn expr_to_assign_target(expr: Expr) -> Result<AssignTarget, JsError> {
    match expr {
        Expr::Ident(name) => Ok(AssignTarget::Ident(name)),
        Expr::Member { object, property } => Ok(AssignTarget::Member { object, property }),
        Expr::Index { object, index } => Ok(AssignTarget::Index { object, index }),
        _ => Err(JsError::Syntax(String::from("invalid assignment target"))),
    }
}
