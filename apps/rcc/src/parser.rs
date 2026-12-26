// SPDX-License-Identifier: Apache-2.0
//! Recursive-descent typed C-subset parser for RusticOS `rcc` v2 (`M82`).

use alloc::{boxed::Box, format, string::String, vec::Vec};

use crate::lexer::{Token, TokenKind};
use crate::types::CType;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    pub structs: Vec<StructDecl>,
    pub globals: Vec<GlobalDecl>,
    pub functions: Vec<Function>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructDecl {
    pub name: String,
    pub fields: Vec<(String, CType)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GlobalInit {
    Int(i64),
    Str(Vec<u8>),
    IntList(Vec<i64>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalDecl {
    pub name: String,
    pub ty: CType,
    pub init: Option<GlobalInit>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub name: String,
    pub ret_ty: CType,
    pub params: Vec<(String, CType)>,
    pub body: Vec<Stmt>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    Decl {
        name: String,
        ty: CType,
        init: Option<Expr>,
    },
    Expr(Expr),
    Return(Option<Expr>),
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
        step: Option<Expr>,
        body: Box<Stmt>,
    },
    Break,
    Continue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    Not,
    BitNot,
    AddrOf,
    Deref,
    PreInc,
    PreDec,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    LogAnd,
    LogOr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    Int(i64),
    Char(i64),
    Str(Vec<u8>),
    Var(String),
    Unary(UnOp, Box<Expr>),
    PostInc(Box<Expr>),
    PostDec(Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Assign {
        target: Box<Expr>,
        value: Box<Expr>,
    },
    CompoundAssign {
        op: BinOp,
        target: Box<Expr>,
        value: Box<Expr>,
    },
    Index(Box<Expr>, Box<Expr>),
    Member {
        base: Box<Expr>,
        field: String,
        through_ptr: bool,
    },
    Ternary {
        cond: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    SizeofType(CType),
    SizeofExpr(Box<Expr>),
    Cast(CType, Box<Expr>),
    Call {
        callee: String,
        args: Vec<Expr>,
    },
}

pub fn parse(tokens: &[Token]) -> Result<Program, String> {
    let mut p = Parser { tokens, pos: 0 };
    let mut structs = Vec::new();
    let mut globals = Vec::new();
    let mut functions = Vec::new();

    while !p.at(&TokenKind::Eof) {
        if p.is_struct_def_start() {
            structs.push(p.parse_struct_decl()?);
            continue;
        }
        let base_ty = p.parse_type()?;
        let name = p.expect_ident()?;
        if p.at(&TokenKind::LParen) {
            if let Some(func) = p.parse_function_rest(base_ty, name)? {
                functions.push(func);
            }
        } else {
            globals.push(p.parse_global_rest(base_ty, name)?);
        }
    }
    if functions.is_empty() {
        return Err(String::from("empty translation unit"));
    }
    Ok(Program {
        structs,
        globals,
        functions,
    })
}

fn is_lvalue(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Var(_) | Expr::Unary(UnOp::Deref, _) | Expr::Index(_, _) | Expr::Member { .. }
    )
}

fn eval_const_expr(expr: &Expr) -> Result<i64, String> {
    match expr {
        Expr::Int(v) | Expr::Char(v) => Ok(*v),
        Expr::Unary(UnOp::Neg, e) => Ok(eval_const_expr(e)?.wrapping_neg()),
        Expr::Unary(UnOp::BitNot, e) => Ok(!eval_const_expr(e)?),
        Expr::Unary(UnOp::Not, e) => Ok(i64::from(eval_const_expr(e)? == 0)),
        Expr::Cast(CType::Char, e) => Ok(eval_const_expr(e)? & 0xFF),
        Expr::Cast(_, e) => eval_const_expr(e),
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            if eval_const_expr(cond)? != 0 {
                eval_const_expr(then_expr)
            } else {
                eval_const_expr(else_expr)
            }
        }
        Expr::Binary(op, l, r) => {
            let a = eval_const_expr(l)?;
            let b = eval_const_expr(r)?;
            match op {
                BinOp::Add => Ok(a.wrapping_add(b)),
                BinOp::Sub => Ok(a.wrapping_sub(b)),
                BinOp::Mul => Ok(a.wrapping_mul(b)),
                BinOp::Div => a
                    .checked_div(b)
                    .ok_or_else(|| String::from("constant division by zero")),
                BinOp::Rem => a
                    .checked_rem(b)
                    .ok_or_else(|| String::from("constant remainder by zero")),
                BinOp::BitAnd => Ok(a & b),
                BinOp::BitOr => Ok(a | b),
                BinOp::BitXor => Ok(a ^ b),
                BinOp::Shl => Ok(a.wrapping_shl(b as u32)),
                BinOp::Shr => Ok(a.wrapping_shr(b as u32)),
                BinOp::Eq => Ok(i64::from(a == b)),
                BinOp::Ne => Ok(i64::from(a != b)),
                BinOp::Lt => Ok(i64::from(a < b)),
                BinOp::Le => Ok(i64::from(a <= b)),
                BinOp::Gt => Ok(i64::from(a > b)),
                BinOp::Ge => Ok(i64::from(a >= b)),
                BinOp::LogAnd => Ok(i64::from(a != 0 && b != 0)),
                BinOp::LogOr => Ok(i64::from(a != 0 || b != 0)),
            }
        }
        _ => Err(String::from("expected constant integer expression")),
    }
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &'a Token {
        self.peek_at(self.pos)
    }

    fn peek_at(&self, idx: usize) -> &'a Token {
        self.tokens
            .get(idx)
            .unwrap_or_else(|| self.tokens.last().expect("eof token"))
    }

    fn at(&self, kind: &TokenKind) -> bool {
        &self.peek().kind == kind
    }

    fn bump(&mut self) -> &'a Token {
        let tok = self.peek();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: TokenKind) -> Result<(), String> {
        let tok = self.peek();
        if tok.kind == expected {
            self.bump();
            Ok(())
        } else {
            Err(format!(
                "line {}: expected {:?}, found {:?}",
                tok.line, expected, tok.kind
            ))
        }
    }

    fn is_type_start(&self) -> bool {
        self.is_type_start_at(self.pos)
    }

    fn is_type_start_at(&self, idx: usize) -> bool {
        matches!(
            self.peek_at(idx).kind,
            TokenKind::KwInt
                | TokenKind::KwLong
                | TokenKind::KwVoid
                | TokenKind::KwChar
                | TokenKind::KwConst
                | TokenKind::KwStruct
        )
    }

    fn is_struct_def_start(&self) -> bool {
        self.at(&TokenKind::KwStruct)
            && matches!(self.peek_at(self.pos + 1).kind, TokenKind::Ident(_))
            && self.peek_at(self.pos + 2).kind == TokenKind::LBrace
    }

    fn parse_type(&mut self) -> Result<CType, String> {
        while self.at(&TokenKind::KwConst) {
            self.bump();
        }
        let mut ty = match self.peek().kind {
            TokenKind::KwStruct => {
                self.bump();
                CType::Struct(self.expect_ident()?)
            }
            TokenKind::KwVoid => {
                self.bump();
                CType::Void
            }
            TokenKind::KwChar => {
                self.bump();
                CType::Char
            }
            TokenKind::KwInt => {
                self.bump();
                CType::Int
            }
            TokenKind::KwLong => {
                self.bump();
                while matches!(self.peek().kind, TokenKind::KwLong | TokenKind::KwInt) {
                    self.bump();
                }
                CType::Long
            }
            _ => {
                return Err(format!(
                    "line {}: expected type specifier, found {:?}",
                    self.peek().line,
                    self.peek().kind
                ));
            }
        };
        while self.at(&TokenKind::KwConst) {
            self.bump();
        }
        while self.at(&TokenKind::Star) {
            self.bump();
            ty = CType::Ptr(Box::new(ty));
            while self.at(&TokenKind::KwConst) {
                self.bump();
            }
        }
        Ok(ty)
    }

    fn expect_ident(&mut self) -> Result<String, String> {
        let tok = self.peek().clone();
        if let TokenKind::Ident(name) = tok.kind {
            self.bump();
            Ok(name)
        } else {
            Err(format!(
                "line {}: expected identifier, found {:?}",
                tok.line, tok.kind
            ))
        }
    }

    fn parse_array_suffix(&mut self, ty: CType) -> Result<CType, String> {
        if !self.at(&TokenKind::LBracket) {
            return Ok(ty);
        }
        let line = self.peek().line;
        self.bump();
        let len_expr = self.parse_expr()?;
        self.expect(TokenKind::RBracket)?;
        let len = eval_const_expr(&len_expr)?;
        if len <= 0 {
            return Err(format!("line {line}: array length must be positive"));
        }
        Ok(CType::Array(Box::new(ty), len as usize))
    }

    fn parse_struct_decl(&mut self) -> Result<StructDecl, String> {
        self.expect(TokenKind::KwStruct)?;
        let name = self.expect_ident()?;
        self.expect(TokenKind::LBrace)?;
        let mut fields = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.at(&TokenKind::Eof) {
            let fbase = self.parse_type()?;
            let fname = self.expect_ident()?;
            let fty = self.parse_array_suffix(fbase)?;
            self.expect(TokenKind::Semi)?;
            fields.push((fname, fty));
        }
        self.expect(TokenKind::RBrace)?;
        self.expect(TokenKind::Semi)?;
        Ok(StructDecl { name, fields })
    }

    fn parse_global_rest(&mut self, base_ty: CType, name: String) -> Result<GlobalDecl, String> {
        let line = self.peek().line;
        let mut inferred_array = false;
        let mut ty = if self.at(&TokenKind::LBracket)
            && self.peek_at(self.pos + 1).kind == TokenKind::RBracket
        {
            self.bump();
            self.bump();
            inferred_array = true;
            base_ty
        } else {
            self.parse_array_suffix(base_ty)?
        };

        let init = if self.at(&TokenKind::Eq) {
            self.bump();
            if self.at(&TokenKind::LBrace) {
                self.bump();
                let mut vals = Vec::new();
                while !self.at(&TokenKind::RBrace) && !self.at(&TokenKind::Eof) {
                    let e = self.parse_expr()?;
                    vals.push(eval_const_expr(&e)?);
                    if self.at(&TokenKind::Comma) {
                        self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RBrace)?;
                if inferred_array {
                    if vals.is_empty() {
                        return Err(format!("line {line}: empty array initializer"));
                    }
                    ty = CType::Array(Box::new(ty), vals.len());
                }
                Some(GlobalInit::IntList(vals))
            } else if let TokenKind::StrLit(bytes) = self.peek().kind.clone() {
                self.bump();
                if inferred_array {
                    ty = CType::Array(Box::new(ty), bytes.len() + 1);
                }
                Some(GlobalInit::Str(bytes))
            } else {
                if inferred_array {
                    return Err(format!(
                        "line {line}: unsized array '{name}' needs brace or string initializer"
                    ));
                }
                let e = self.parse_expr()?;
                Some(GlobalInit::Int(eval_const_expr(&e)?))
            }
        } else {
            if inferred_array {
                return Err(format!("line {line}: array '{name}' missing length"));
            }
            None
        };
        self.expect(TokenKind::Semi)?;
        Ok(GlobalDecl { name, ty, init })
    }

    fn parse_function_rest(
        &mut self,
        ret_ty: CType,
        name: String,
    ) -> Result<Option<Function>, String> {
        self.expect(TokenKind::LParen)?;
        let mut params = Vec::new();
        if self.at(&TokenKind::KwVoid) && self.peek_at(self.pos + 1).kind == TokenKind::RParen {
            self.bump();
        } else if !self.at(&TokenKind::RParen) {
            loop {
                let mut pty = self.parse_type()?;
                let pname = if matches!(self.peek().kind, TokenKind::Ident(_)) {
                    self.expect_ident()?
                } else {
                    String::new()
                };
                if self.at(&TokenKind::LBracket) {
                    self.bump();
                    if !self.at(&TokenKind::RBracket) {
                        let _ = self.parse_expr()?;
                    }
                    self.expect(TokenKind::RBracket)?;
                    pty = CType::Ptr(Box::new(pty));
                }
                if params.len() >= 6 {
                    return Err(format!(
                        "line {}: function '{name}' exceeds 6-parameter limit",
                        self.peek().line
                    ));
                }
                params.push((pname, pty));
                if self.at(&TokenKind::Comma) {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        self.expect(TokenKind::RParen)?;
        if self.at(&TokenKind::Semi) {
            self.bump();
            return Ok(None);
        }
        if params.iter().any(|(n, _)| n.is_empty()) {
            return Err(format!(
                "line {}: missing parameter name in definition of '{name}'",
                self.peek().line
            ));
        }
        let body = self.parse_block_stmts()?;
        Ok(Some(Function {
            name,
            ret_ty,
            params,
            body,
        }))
    }

    fn parse_block_stmts(&mut self) -> Result<Vec<Stmt>, String> {
        self.expect(TokenKind::LBrace)?;
        let mut stmts = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.at(&TokenKind::Eof) {
            stmts.push(self.parse_stmt()?);
        }
        self.expect(TokenKind::RBrace)?;
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        if self.at(&TokenKind::LBrace) {
            return Ok(Stmt::Block(self.parse_block_stmts()?));
        }
        if self.at(&TokenKind::KwReturn) {
            self.bump();
            let val = if self.at(&TokenKind::Semi) {
                None
            } else {
                Some(self.parse_expr()?)
            };
            self.expect(TokenKind::Semi)?;
            return Ok(Stmt::Return(val));
        }
        if self.at(&TokenKind::KwIf) {
            self.bump();
            self.expect(TokenKind::LParen)?;
            let cond = self.parse_expr()?;
            self.expect(TokenKind::RParen)?;
            let then_branch = Box::new(self.parse_stmt()?);
            let else_branch = if self.at(&TokenKind::KwElse) {
                self.bump();
                Some(Box::new(self.parse_stmt()?))
            } else {
                None
            };
            return Ok(Stmt::If {
                cond,
                then_branch,
                else_branch,
            });
        }
        if self.at(&TokenKind::KwWhile) {
            self.bump();
            self.expect(TokenKind::LParen)?;
            let cond = self.parse_expr()?;
            self.expect(TokenKind::RParen)?;
            let body = Box::new(self.parse_stmt()?);
            return Ok(Stmt::While { cond, body });
        }
        if self.at(&TokenKind::KwFor) {
            self.bump();
            self.expect(TokenKind::LParen)?;
            let init = if self.at(&TokenKind::Semi) {
                self.bump();
                None
            } else if self.is_type_start() {
                Some(Box::new(self.parse_decl_stmt()?))
            } else {
                let e = self.parse_expr()?;
                self.expect(TokenKind::Semi)?;
                Some(Box::new(Stmt::Expr(e)))
            };
            let cond = if self.at(&TokenKind::Semi) {
                None
            } else {
                Some(self.parse_expr()?)
            };
            self.expect(TokenKind::Semi)?;
            let step = if self.at(&TokenKind::RParen) {
                None
            } else {
                Some(self.parse_expr()?)
            };
            self.expect(TokenKind::RParen)?;
            let body = Box::new(self.parse_stmt()?);
            return Ok(Stmt::For {
                init,
                cond,
                step,
                body,
            });
        }
        if self.at(&TokenKind::KwBreak) {
            self.bump();
            self.expect(TokenKind::Semi)?;
            return Ok(Stmt::Break);
        }
        if self.at(&TokenKind::KwContinue) {
            self.bump();
            self.expect(TokenKind::Semi)?;
            return Ok(Stmt::Continue);
        }
        if self.is_type_start() {
            return self.parse_decl_stmt();
        }
        let expr = self.parse_expr()?;
        self.expect(TokenKind::Semi)?;
        Ok(Stmt::Expr(expr))
    }

    fn parse_decl_stmt(&mut self) -> Result<Stmt, String> {
        let base_ty = self.parse_type()?;
        let name = self.expect_ident()?;
        let ty = self.parse_array_suffix(base_ty)?;
        let init = if self.at(&TokenKind::Eq) {
            self.bump();
            Some(self.parse_expr()?)
        } else {
            None
        };
        self.expect(TokenKind::Semi)?;
        Ok(Stmt::Decl { name, ty, init })
    }

    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.parse_assign()
    }

    fn parse_assign(&mut self) -> Result<Expr, String> {
        let lhs = self.parse_ternary()?;
        let op = match self.peek().kind {
            TokenKind::Eq => Some(None),
            TokenKind::PlusEq => Some(Some(BinOp::Add)),
            TokenKind::MinusEq => Some(Some(BinOp::Sub)),
            TokenKind::StarEq => Some(Some(BinOp::Mul)),
            _ => None,
        };
        if let Some(compound) = op {
            let line = self.peek().line;
            self.bump();
            let rhs = self.parse_assign()?;
            if !is_lvalue(&lhs) {
                return Err(format!(
                    "line {line}: left side of assignment must be lvalue"
                ));
            }
            return Ok(match compound {
                None => Expr::Assign {
                    target: Box::new(lhs),
                    value: Box::new(rhs),
                },
                Some(bop) => Expr::CompoundAssign {
                    op: bop,
                    target: Box::new(lhs),
                    value: Box::new(rhs),
                },
            });
        }
        Ok(lhs)
    }

    fn parse_ternary(&mut self) -> Result<Expr, String> {
        let cond = self.parse_log_or()?;
        if self.at(&TokenKind::Question) {
            self.bump();
            let then_expr = self.parse_expr()?;
            self.expect(TokenKind::Colon)?;
            let else_expr = self.parse_ternary()?;
            return Ok(Expr::Ternary {
                cond: Box::new(cond),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_expr),
            });
        }
        Ok(cond)
    }

    fn parse_binop_chain(
        &mut self,
        next: fn(&mut Self) -> Result<Expr, String>,
        match_op: fn(&TokenKind) -> Option<BinOp>,
    ) -> Result<Expr, String> {
        let mut lhs = next(self)?;
        while let Some(op) = match_op(&self.peek().kind) {
            self.bump();
            let rhs = next(self)?;
            lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_log_or(&mut self) -> Result<Expr, String> {
        self.parse_binop_chain(Self::parse_log_and, |k| {
            (*k == TokenKind::OrOr).then_some(BinOp::LogOr)
        })
    }

    fn parse_log_and(&mut self) -> Result<Expr, String> {
        self.parse_binop_chain(Self::parse_bit_or, |k| {
            (*k == TokenKind::AndAnd).then_some(BinOp::LogAnd)
        })
    }

    fn parse_bit_or(&mut self) -> Result<Expr, String> {
        self.parse_binop_chain(Self::parse_bit_xor, |k| {
            (*k == TokenKind::Pipe).then_some(BinOp::BitOr)
        })
    }

    fn parse_bit_xor(&mut self) -> Result<Expr, String> {
        self.parse_binop_chain(Self::parse_bit_and, |k| {
            (*k == TokenKind::Caret).then_some(BinOp::BitXor)
        })
    }

    fn parse_bit_and(&mut self) -> Result<Expr, String> {
        self.parse_binop_chain(Self::parse_equality, |k| {
            (*k == TokenKind::Amp).then_some(BinOp::BitAnd)
        })
    }

    fn parse_equality(&mut self) -> Result<Expr, String> {
        self.parse_binop_chain(Self::parse_relational, |k| match k {
            TokenKind::EqEq => Some(BinOp::Eq),
            TokenKind::BangEq => Some(BinOp::Ne),
            _ => None,
        })
    }

    fn parse_relational(&mut self) -> Result<Expr, String> {
        self.parse_binop_chain(Self::parse_shift, |k| match k {
            TokenKind::Lt => Some(BinOp::Lt),
            TokenKind::LtEq => Some(BinOp::Le),
            TokenKind::Gt => Some(BinOp::Gt),
            TokenKind::GtEq => Some(BinOp::Ge),
            _ => None,
        })
    }

    fn parse_shift(&mut self) -> Result<Expr, String> {
        self.parse_binop_chain(Self::parse_additive, |k| match k {
            TokenKind::Shl => Some(BinOp::Shl),
            TokenKind::Shr => Some(BinOp::Shr),
            _ => None,
        })
    }

    fn parse_additive(&mut self) -> Result<Expr, String> {
        self.parse_binop_chain(Self::parse_multiplicative, |k| match k {
            TokenKind::Plus => Some(BinOp::Add),
            TokenKind::Minus => Some(BinOp::Sub),
            _ => None,
        })
    }

    fn parse_multiplicative(&mut self) -> Result<Expr, String> {
        self.parse_binop_chain(Self::parse_unary, |k| match k {
            TokenKind::Star => Some(BinOp::Mul),
            TokenKind::Slash => Some(BinOp::Div),
            TokenKind::Percent => Some(BinOp::Rem),
            _ => None,
        })
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        if self.at(&TokenKind::LParen) && self.is_type_start_at(self.pos + 1) {
            self.bump();
            let ty = self.parse_type()?;
            self.expect(TokenKind::RParen)?;
            let inner = self.parse_unary()?;
            return Ok(Expr::Cast(ty, Box::new(inner)));
        }
        match self.peek().kind {
            TokenKind::KwSizeof => {
                self.bump();
                if self.at(&TokenKind::LParen) && self.is_type_start_at(self.pos + 1) {
                    self.bump();
                    let base = self.parse_type()?;
                    let ty = self.parse_array_suffix(base)?;
                    self.expect(TokenKind::RParen)?;
                    Ok(Expr::SizeofType(ty))
                } else {
                    Ok(Expr::SizeofExpr(Box::new(self.parse_unary()?)))
                }
            }
            TokenKind::Minus => {
                self.bump();
                Ok(Expr::Unary(UnOp::Neg, Box::new(self.parse_unary()?)))
            }
            TokenKind::Plus => {
                self.bump();
                self.parse_unary()
            }
            TokenKind::Bang => {
                self.bump();
                Ok(Expr::Unary(UnOp::Not, Box::new(self.parse_unary()?)))
            }
            TokenKind::Tilde => {
                self.bump();
                Ok(Expr::Unary(UnOp::BitNot, Box::new(self.parse_unary()?)))
            }
            TokenKind::Amp => {
                let line = self.peek().line;
                self.bump();
                let inner = self.parse_unary()?;
                if !is_lvalue(&inner) {
                    return Err(format!("line {line}: cannot take address of non-lvalue"));
                }
                Ok(Expr::Unary(UnOp::AddrOf, Box::new(inner)))
            }
            TokenKind::Star => {
                self.bump();
                Ok(Expr::Unary(UnOp::Deref, Box::new(self.parse_unary()?)))
            }
            TokenKind::PlusPlus => {
                let line = self.peek().line;
                self.bump();
                let inner = self.parse_unary()?;
                if !is_lvalue(&inner) {
                    return Err(format!("line {line}: operand of '++' must be lvalue"));
                }
                Ok(Expr::Unary(UnOp::PreInc, Box::new(inner)))
            }
            TokenKind::MinusMinus => {
                let line = self.peek().line;
                self.bump();
                let inner = self.parse_unary()?;
                if !is_lvalue(&inner) {
                    return Err(format!("line {line}: operand of '--' must be lvalue"));
                }
                Ok(Expr::Unary(UnOp::PreDec, Box::new(inner)))
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek().kind {
                TokenKind::LBracket => {
                    self.bump();
                    let idx = self.parse_expr()?;
                    self.expect(TokenKind::RBracket)?;
                    expr = Expr::Index(Box::new(expr), Box::new(idx));
                }
                TokenKind::Dot => {
                    self.bump();
                    let field = self.expect_ident()?;
                    expr = Expr::Member {
                        base: Box::new(expr),
                        field,
                        through_ptr: false,
                    };
                }
                TokenKind::Arrow => {
                    self.bump();
                    let field = self.expect_ident()?;
                    expr = Expr::Member {
                        base: Box::new(expr),
                        field,
                        through_ptr: true,
                    };
                }
                TokenKind::PlusPlus => {
                    let line = self.peek().line;
                    self.bump();
                    if !is_lvalue(&expr) {
                        return Err(format!("line {line}: operand of '++' must be lvalue"));
                    }
                    expr = Expr::PostInc(Box::new(expr));
                }
                TokenKind::MinusMinus => {
                    let line = self.peek().line;
                    self.bump();
                    if !is_lvalue(&expr) {
                        return Err(format!("line {line}: operand of '--' must be lvalue"));
                    }
                    expr = Expr::PostDec(Box::new(expr));
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::IntLit(v) => {
                self.bump();
                Ok(Expr::Int(v))
            }
            TokenKind::CharLit(v) => {
                self.bump();
                Ok(Expr::Char(v))
            }
            TokenKind::StrLit(bytes) => {
                self.bump();
                Ok(Expr::Str(bytes))
            }
            TokenKind::LParen => {
                self.bump();
                let inner = self.parse_expr()?;
                self.expect(TokenKind::RParen)?;
                Ok(inner)
            }
            TokenKind::Ident(name) => {
                self.bump();
                if self.at(&TokenKind::LParen) {
                    self.bump();
                    let mut args = Vec::new();
                    if !self.at(&TokenKind::RParen) {
                        loop {
                            args.push(self.parse_expr()?);
                            if args.len() > 6 {
                                return Err(format!(
                                    "line {}: call to '{name}' exceeds 6-argument limit",
                                    tok.line
                                ));
                            }
                            if self.at(&TokenKind::Comma) {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(TokenKind::RParen)?;
                    Ok(Expr::Call { callee: name, args })
                } else {
                    Ok(Expr::Var(name))
                }
            }
            _ => Err(format!(
                "line {}: unexpected token {:?} in expression",
                tok.line, tok.kind
            )),
        }
    }
}
