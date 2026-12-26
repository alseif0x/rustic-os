// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` C preprocessor (`#include`, `#define`, `#ifdef`/`#ifndef`) for `rcc` v2 (`M82`).

use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};

/// Maximum nested `#include "..."` expansion depth.
pub const MAX_INCLUDE_DEPTH: usize = 8;
const MAX_MACRO_DEPTH: usize = 8;

/// Abstract header file loader used by [`preprocess_with_resolver`].
pub trait HeaderResolver {
    fn read_header(&mut self, path: &str) -> Option<String>;
}

/// Default resolver that supplies no external header files (for self-contained source strings).
pub struct NoopResolver;

impl HeaderResolver for NoopResolver {
    fn read_header(&mut self, _path: &str) -> Option<String> {
        None
    }
}

struct Preproc<'a, R: HeaderResolver> {
    defs: BTreeMap<String, String>,
    stack: Vec<String>,
    resolver: &'a mut R,
    out: String,
}

/// Preprocesses `source` originating at `source_path`, expanding `#include "..."`,
/// `#define NAME VALUE`, and `#ifdef`/`#ifndef`/`#else`/`#endif` blocks.
pub fn preprocess_with_resolver(
    source: &str,
    source_path: &str,
    resolver: &mut impl HeaderResolver,
) -> Result<String, String> {
    let mut pp = Preproc {
        defs: BTreeMap::new(),
        stack: vec![String::from(source_path)],
        resolver,
        out: String::with_capacity(source.len()),
    };
    pp.unit(source, source_path, 0)?;
    Ok(pp.out)
}

impl<R: HeaderResolver> Preproc<'_, R> {
    fn unit(&mut self, src: &str, path: &str, depth: usize) -> Result<(), String> {
        let (mut conds, mut blk): (Vec<(bool, bool, bool)>, bool) = (Vec::new(), false);
        for (i, raw) in src.split('\n').enumerate() {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            let active = conds.last().is_none_or(|c| c.1);
            if !blk && let Some(rest) = line.trim_start().strip_prefix('#') {
                self.dir(rest.trim(), path, i + 1, depth, active, &mut conds)?;
            } else {
                expand(line, active, &self.defs, 0, &mut blk, &mut self.out);
            }
            self.out.push('\n');
        }
        conds
            .is_empty()
            .then_some(())
            .ok_or_else(|| format!("{path}: unterminated #ifdef/#ifndef"))
    }

    fn dir(
        &mut self,
        dir: &str,
        path: &str,
        ln: usize,
        depth: usize,
        active: bool,
        conds: &mut Vec<(bool, bool, bool)>,
    ) -> Result<(), String> {
        let mut sp = strip_comment(dir).trim().splitn(2, char::is_whitespace);
        let (kw, arg) = (sp.next().unwrap_or(""), sp.next().unwrap_or("").trim());
        let err = |m: &str| format!("{path}:{ln}: {m}");
        match kw {
            "" | "pragma" => Ok(()),
            "ifdef" | "ifndef" => {
                let name = arg
                    .split_whitespace()
                    .next()
                    .ok_or_else(|| err("no macro"))?;
                let hit = self.defs.contains_key(name);
                conds.push((active, active && (hit == (kw == "ifdef")), false));
                Ok(())
            }
            "else" => {
                let c = conds.last_mut().ok_or_else(|| err("unexpected #else"))?;
                if c.2 {
                    return Err(err("duplicate #else"));
                }
                *c = (c.0, c.0 && !c.1, true);
                Ok(())
            }
            "endif" => conds
                .pop()
                .map(|_| ())
                .ok_or_else(|| err("unexpected #endif")),
            _ if !active => Ok(()),
            "define" => {
                let mut dp = arg.splitn(2, char::is_whitespace);
                let name = dp
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| err("bad #define"))?;
                let val = dp.next().unwrap_or("").trim();
                self.defs.insert(String::from(name), String::from(val));
                Ok(())
            }
            "undef" => {
                if let Some(n) = arg.split_whitespace().next() {
                    self.defs.remove(n);
                }
                Ok(())
            }
            "include" => self.include(arg, path, ln, depth),
            other => Err(format!("{path}:{ln}: unsupported directive '#{other}'")),
        }
    }

    fn include(&mut self, arg: &str, path: &str, ln: usize, depth: usize) -> Result<(), String> {
        if arg.starts_with('<') && arg.ends_with('>') {
            return Ok(());
        }
        let hdr = arg
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .filter(|h| !h.is_empty() && !h.contains(".."))
            .ok_or_else(|| format!("{path}:{ln}: invalid #include '{arg}'"))?;
        if depth >= MAX_INCLUDE_DEPTH {
            return Err(format!(
                "{path}:{ln}: max #include depth ({MAX_INCLUDE_DEPTH}) exceeded"
            ));
        }
        let (resolved, txt) = self
            .resolve(path, hdr)
            .ok_or_else(|| format!("{path}:{ln}: include not found: \"{hdr}\""))?;
        if self.stack.iter().any(|p| p == &resolved) {
            return Err(format!(
                "{path}:{ln}: #include cycle detected: '{resolved}'"
            ));
        }
        self.stack.push(resolved.clone());
        let res = self.unit(&txt, &resolved, depth + 1);
        self.stack.pop();
        res
    }

    fn resolve(&mut self, cur: &str, hdr: &str) -> Option<(String, String)> {
        let primary = if hdr.starts_with('/') {
            String::from(hdr)
        } else if let Some(s) = cur.rfind('/') {
            format!("{}/{hdr}", &cur[..s])
        } else {
            String::from(hdr)
        };
        self.resolver
            .read_header(&primary)
            .map(|t| (primary.clone(), t))
            .or_else(|| {
                let fb = format!("/include/{hdr}");
                (!hdr.starts_with('/') && fb != primary)
                    .then(|| self.resolver.read_header(&fb).map(|t| (fb, t)))
                    .flatten()
            })
    }
}

fn scan_quoted(b: &[u8], start: usize) -> usize {
    let (q, mut i) = (b[start], start + 1);
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            i += 2;
        } else if b[i] == q {
            return i + 1;
        } else {
            i += 1;
        }
    }
    i
}

fn strip_comment(s: &str) -> &str {
    let (b, mut i) = (s.as_bytes(), 0);
    while i < b.len() {
        if b[i] == b'"' || b[i] == b'\'' {
            i = scan_quoted(b, i);
        } else if b[i..].starts_with(b"//") {
            return &s[..i];
        } else {
            i += 1;
        }
    }
    s
}

fn expand(
    s: &str,
    active: bool,
    defs: &BTreeMap<String, String>,
    depth: usize,
    blk: &mut bool,
    out: &mut String,
) {
    let (b, mut i) = (s.as_bytes(), 0);
    while i < b.len() {
        if *blk && b[i..].starts_with(b"*/") {
            if active {
                out.push_str("*/");
            }
            (*blk, i) = (false, i + 2);
        } else if !*blk && b[i..].starts_with(b"//") {
            if active {
                out.push_str(&s[i..]);
            }
            return;
        } else if !*blk && b[i..].starts_with(b"/*") {
            if active {
                out.push_str("/*");
            }
            (*blk, i) = (true, i + 2);
        } else if !*blk && active && (b[i] == b'"' || b[i] == b'\'') {
            let end = scan_quoted(b, i);
            out.push_str(&s[i..end]);
            i = end;
        } else if !*blk && active && (b[i].is_ascii_alphabetic() || b[i] == b'_') {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let id = &s[start..i];
            if depth < MAX_MACRO_DEPTH
                && let Some(v) = defs.get(id)
                && v != id
            {
                expand(v, true, defs, depth + 1, &mut false, out);
            } else {
                out.push_str(id);
            }
        } else {
            let n = s[i..].chars().next().map_or(1, char::len_utf8);
            if active {
                out.push_str(&s[i..i + n]);
            }
            i += n;
        }
    }
}
