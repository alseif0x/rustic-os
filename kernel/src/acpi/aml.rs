// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` ACPI 6.5 AML bytecode parser, namespace builder, and bounded
//! method evaluator (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering::{Equal, Greater, Less};

use super::{AcpiError, AmlPowerSummary, EcBatteryMap, S5SleepType, SDT_HEADER_LEN, validate_sdt};

pub const MAX_AML_STEPS: usize = 4096;
pub const MAX_AML_DEPTH: usize = 8;
pub const AML_REGION_EMBEDDED_CONTROL: u8 = 0x03;

const MAX_PARSE_DEPTH: usize = 16;
const MAX_AML_OBJECTS: usize = 2048;
const MAX_BUFFER_LEN: usize = 4096;
const HID_BAT: u32 = 0x0A0C_D041;
const HID_EC: u32 = 0x090C_D041;

type ParsedName = (bool, usize, Vec<String>);
type AmlRes<T> = Result<T, AmlError>;

/// Evaluated runtime value produced by AML expressions and control methods.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AmlValue {
    Integer(u64),
    String(String),
    Buffer(Vec<u8>),
    Package(Vec<AmlValue>),
}

impl AmlValue {
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Integer(v) => Some(*v),
            _ => None,
        }
    }

    pub fn is_truthy(&self) -> bool {
        match self {
            Self::Integer(v) => *v != 0,
            Self::String(s) => !s.is_empty(),
            Self::Buffer(b) => !b.is_empty(),
            Self::Package(p) => !p.is_empty(),
        }
    }
}

/// Namespace object parsed from an ACPI `DSDT`/`SSDT` AML stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AmlObject {
    Integer(u64),
    String(String),
    Buffer(Vec<u8>),
    Package(Vec<AmlValue>),
    Device,
    ThermalZone,
    OpRegion {
        space: u8,
        offset: u64,
        length: u64,
    },
    Field {
        region: String,
        bit_offset: usize,
        bit_width: usize,
    },
    Method {
        arg_count: u8,
        body: Vec<u8>,
    },
    Alias(String),
}

/// Errors returned while evaluating AML methods or reading region-backed fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmlError {
    NotFound,
    StepBudgetExceeded,
    DepthLimitExceeded,
    DivideByZero,
    InvalidType,
    MalformedBytecode,
    RegionIoFailed,
}

/// Hardware/mock `OperationRegion` read/write callback for [`AmlEvaluator`].
pub trait AmlRegionIo {
    fn read(&mut self, space: u8, offset: u64, width_bits: u8) -> Option<u64>;
    fn write(&mut self, space: u8, offset: u64, width_bits: u8, val: u64) -> bool;
}

/// No-op [`AmlRegionIo`] rejecting all hardware region accesses cleanly.
pub struct NoopRegionIo;

impl AmlRegionIo for NoopRegionIo {
    fn read(&mut self, _: u8, _: u64, _: u8) -> Option<u64> {
        None
    }
    fn write(&mut self, _: u8, _: u64, _: u8, _: u64) -> bool {
        false
    }
}

/// Parsed ACPI AML namespace keyed by canonical paths (`\_S5_`, `\_SB_.PCI0.BAT0._HID`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AmlNamespace {
    objects: BTreeMap<String, AmlObject>,
}

impl AmlNamespace {
    pub fn parse_aml(aml: &[u8]) -> Self {
        let mut ns = Self::default();
        ns.merge_aml(aml);
        ns
    }

    pub fn parse_sdt(table: &[u8]) -> Result<Self, AcpiError> {
        let h = validate_sdt(table)?;
        let ok = &h.signature == b"DSDT" || &h.signature == b"SSDT";
        ok.then(|| Self::parse_aml(&table[SDT_HEADER_LEN..h.length as usize]))
            .ok_or(AcpiError::InvalidSignature)
    }

    pub fn merge_aml(&mut self, aml: &[u8]) {
        self.parse_block(aml, &[], 0);
    }

    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    pub fn get(&self, path: &str) -> Option<&AmlObject> {
        self.objects.get(path)
    }

    /// Evaluates `_S5_` or `_S3_` whether `Name` or `Method`, at root or nested scope.
    pub fn evaluate_sleep_state(&self, name: &[u8; 4]) -> Option<S5SleepType> {
        let seg = core::str::from_utf8(name).ok()?;
        let AmlValue::Package(e) = self.evaluate_method(seg, &[], &mut NoopRegionIo).ok()? else {
            return None;
        };
        let u7 = |v: &AmlValue| u8::try_from(v.as_u64()?).ok().filter(|&x| x <= 7);
        let slp_typa = u7(e.first()?)?;
        let slp_typb = e.get(1).map_or(Some(slp_typa), u7)?;
        Some(S5SleepType { slp_typa, slp_typb })
    }

    /// Evaluates an AML method or named object by exact canonical path or suffix.
    pub fn evaluate_method(
        &self,
        path: &str,
        args: &[AmlValue],
        io: &mut dyn AmlRegionIo,
    ) -> AmlRes<AmlValue> {
        AmlEvaluator::new(self, io).evaluate(path, args)
    }

    /// Summarizes ACPI power/thermal devices (`ACPI0003`, `PNP0C0A`, `PNP0C09`,
    /// `ThermalZone`, `_BCL`/`_BCM`, EC `Field` map, `_S5_`, `_S3_`).
    pub fn summarize_power_devices(&self) -> AmlPowerSummary {
        use AmlObject as O;
        use AmlValue::{Integer, String as S};
        let mut out = AmlPowerSummary {
            aml_objects: self.objects.len().min(u16::MAX as usize) as u16,
            s5: self.evaluate_sleep_state(b"_S5_"),
            s3: self.evaluate_sleep_state(b"_S3_"),
            ..AmlPowerSummary::default()
        };
        let (mut ec, mut io) = (EcBatteryMap::default(), NoopRegionIo);
        for (path, obj) in &self.objects {
            let leaf = path.rsplit(['.', '\\']).next().unwrap_or("");
            if leaf == "_HID" {
                let hid = match obj {
                    O::String(s) => Some(S(s.clone())),
                    O::Integer(v) => Some(Integer(*v)),
                    O::Method { arg_count: 0, .. } => self.evaluate_method(path, &[], &mut io).ok(),
                    _ => None,
                };
                let dst = match hid.as_ref() {
                    Some(S(s)) if s == "ACPI0003" => &mut out.ac_adapters,
                    Some(S(s)) if s == "PNP0C0A" => &mut out.batteries,
                    Some(S(s)) if s == "PNP0C09" => &mut out.embedded_controllers,
                    Some(Integer(v)) if *v as u32 == HID_BAT => &mut out.batteries,
                    Some(Integer(v)) if *v as u32 == HID_EC => &mut out.embedded_controllers,
                    _ => continue,
                };
                *dst = dst.saturating_add(1);
                continue;
            }
            match obj {
                O::ThermalZone => out.thermal_zones = out.thermal_zones.saturating_add(1),
                O::Method { .. } if matches!(leaf, "_BCL" | "_BCM") => ec.has_acpi_backlight = true,
                O::Field {
                    region: r,
                    bit_offset: o,
                    bit_width: w,
                } if o.is_multiple_of(8) && *o < 2040 => {
                    if let Some(O::OpRegion { space, .. }) = self.objects.get(r)
                        && *space != AML_REGION_EMBEDDED_CONTROL
                    {
                        continue;
                    }
                    let slot = match (leaf, *w) {
                        ("B1RC" | "B0RC" | "BRMC", 16) => &mut ec.rem_cap_off,
                        ("B1FC" | "B0FC" | "BFCC", 16) => &mut ec.full_cap_off,
                        ("B1ST" | "B0ST" | "BSTS", 8) => &mut ec.state_off,
                        ("ACST" | "ACAD" | "ADP1", 8) => &mut ec.ac_off,
                        ("BRTN" | "BCTL", 8) => &mut ec.backlight_off,
                        _ => continue,
                    };
                    slot.get_or_insert((*o / 8) as u8);
                }
                _ => {}
            }
        }
        out.ec_map = ec;
        out
    }

    fn insert(&mut self, path: String, obj: AmlObject) {
        if self.objects.len() < MAX_AML_OBJECTS || self.objects.contains_key(&path) {
            self.objects.insert(path, obj);
        }
    }

    fn follow(&self, mut p: String) -> Option<String> {
        for _ in 0..4 {
            match self.objects.get(&p)? {
                AmlObject::Alias(t) => p = t.clone(),
                _ => return Some(p),
            }
        }
        None
    }

    fn resolve_query(&self, q: &str) -> Option<String> {
        let rooted = alloc::format!("\\{}", q.trim_start_matches('\\'));
        let tail = |k: &&String| k.strip_suffix(q).is_some_and(|p| p.ends_with(['.', '\\']));
        self.follow(String::from(q))
            .or_else(|| self.follow(rooted))
            .or_else(|| self.follow(self.objects.keys().find(tail)?.clone()))
    }

    fn resolve_scoped(&self, nm: &ParsedName, sc: &[String]) -> Option<String> {
        if !nm.0 && nm.1 == 0 && nm.2.len() == 1 {
            let seg = &nm.2[0];
            for d in (0..=sc.len()).rev() {
                let p = fmt_path(&[&sc[..d], core::slice::from_ref(seg)].concat());
                if let Some(hit) = self.follow(p) {
                    return Some(hit);
                }
            }
            return self.resolve_query(seg);
        }
        self.follow(fmt_path(&resolve_segs(sc, nm)))
            .or_else(|| self.follow(fmt_path(&nm.2)))
    }

    fn parse_block(&mut self, bytes: &[u8], sc: &[String], depth: usize) {
        let mut pos = 0;
        while depth <= MAX_PARSE_DEPTH && pos < bytes.len() {
            pos += self.parse_stmt(&bytes[pos..], sc, depth).unwrap_or(1);
        }
    }

    fn parse_container(&mut self, r: &[u8], sc: &[String], depth: usize, tag: u8) -> Option<usize> {
        let (p, t) = next_pkg(r)?;
        let (nm, nl) = parse_name(p, tag == 0x10)?;
        let skip = match tag {
            0x83 => 6,
            0x84 => 3,
            _ => 0,
        };
        let body = p.get(nl + skip..)?;
        let ch = resolve_segs(sc, &nm);
        if tag == 0x82 {
            self.insert(fmt_path(&ch), AmlObject::Device);
        } else if tag == 0x85 {
            self.insert(fmt_path(&ch), AmlObject::ThermalZone);
        }
        self.parse_block(body, &ch, depth + 1);
        Some(t)
    }

    fn parse_stmt(&mut self, b: &[u8], sc: &[String], depth: usize) -> Option<usize> {
        match *b.first()? {
            0x10 => Some(1 + self.parse_container(&b[1..], sc, depth, 0x10)?),
            0x08 => {
                let (nm, nl) = parse_name(&b[1..], false)?;
                let (val, dl) = parse_data(&b[1 + nl..])?;
                let obj = match val {
                    AmlValue::Integer(x) => AmlObject::Integer(x),
                    AmlValue::String(s) => AmlObject::String(s),
                    AmlValue::Buffer(v) => AmlObject::Buffer(v),
                    AmlValue::Package(p) => AmlObject::Package(p),
                };
                self.insert(fmt_path(&resolve_segs(sc, &nm)), obj);
                Some(1 + nl + dl)
            }
            0x06 => {
                let (src, sl) = parse_name(&b[1..], false)?;
                let (al, al_l) = parse_name(&b[1 + sl..], false)?;
                let tgt = fmt_path(&resolve_segs(sc, &src));
                self.insert(fmt_path(&resolve_segs(sc, &al)), AmlObject::Alias(tgt));
                Some(1 + sl + al_l)
            }
            0x14 => {
                let (p, t) = next_pkg(&b[1..])?;
                let (nm, nl) = parse_name(p, false)?;
                let (arg_count, body) = (*p.get(nl)? & 7, p[nl + 1..].to_vec());
                let path = fmt_path(&resolve_segs(sc, &nm));
                self.insert(path, AmlObject::Method { arg_count, body });
                Some(1 + t)
            }
            0x15 => Some(3 + parse_name(&b[1..], false)?.1).filter(|&n| n <= b.len()),
            0x5B if b.len() >= 2 => self.parse_ext(b[1], &b[2..], sc, depth).map(|n| 2 + n),
            _ => None,
        }
    }

    fn parse_ext(&mut self, ext: u8, r: &[u8], sc: &[String], depth: usize) -> Option<usize> {
        match ext {
            0x01 => Some(1 + parse_name(r, false)?.1).filter(|&n| n <= r.len()),
            0x80 => {
                let (nm, n) = parse_name(r, false)?;
                let space = *r.get(n)?;
                let (offset, ol) = parse_int(&r[n + 1..])?;
                let (length, ll) = parse_int(&r[n + 1 + ol..])?;
                let path = fmt_path(&resolve_segs(sc, &nm));
                self.insert(
                    path,
                    AmlObject::OpRegion {
                        space,
                        offset,
                        length,
                    },
                );
                Some(n + 1 + ol + ll)
            }
            0x81 => {
                let (p, t) = next_pkg(r)?;
                let (rn, nl) = parse_name(p, false)?;
                let mut cur = p.get(nl + 1..)?;
                let reg = self
                    .resolve_scoped(&rn, sc)
                    .unwrap_or_else(|| fmt_path(&resolve_segs(sc, &rn)));
                let mut bit = 0usize;
                while let Some(&tag) = cur.first() {
                    if tag == 0
                        && let Some((h, bits)) = decode_pkg_raw(&cur[1..])
                    {
                        bit = bit.saturating_add(bits);
                        cur = &cur[1 + h..];
                    } else if (tag == 1 && cur.len() >= 3) || (tag == 3 && cur.len() >= 4) {
                        cur = &cur[if tag == 1 { 3 } else { 4 }..];
                    } else if let Some(s) = cur.get(..4).filter(|s| is_nameseg(s))
                        && let Some((h, bit_width)) = decode_pkg_raw(&cur[4..])
                    {
                        let seg = String::from(core::str::from_utf8(s).unwrap_or(""));
                        let path = fmt_path(&[sc, core::slice::from_ref(&seg)].concat());
                        let obj = AmlObject::Field {
                            region: reg.clone(),
                            bit_offset: bit,
                            bit_width,
                        };
                        self.insert(path, obj);
                        bit = bit.saturating_add(bit_width);
                        cur = &cur[4 + h..];
                    } else {
                        break;
                    }
                }
                Some(t)
            }
            0x82..=0x85 => self.parse_container(r, sc, depth, ext),
            _ => None,
        }
    }
}

/// Bounded ACPI AML control-method interpreter.
pub struct AmlEvaluator<'a> {
    ns: &'a AmlNamespace,
    io: &'a mut dyn AmlRegionIo,
    steps: usize,
    depth: usize,
}

struct Frame(
    Vec<String>,
    [AmlValue; 8],
    [AmlValue; 7],
    BTreeMap<String, AmlValue>,
);

enum Flow {
    Next,
    Break,
    Return(AmlValue),
}

enum Target {
    Null,
    Local(usize),
    Arg(usize),
    Name(String),
    Field(String),
    Index(Box<Target>, usize),
}

impl<'a> AmlEvaluator<'a> {
    pub fn new(ns: &'a AmlNamespace, io: &'a mut dyn AmlRegionIo) -> Self {
        Self {
            ns,
            io,
            steps: 0,
            depth: 0,
        }
    }

    pub fn steps_used(&self) -> usize {
        self.steps
    }

    pub fn evaluate(&mut self, path: &str, args: &[AmlValue]) -> AmlRes<AmlValue> {
        let p = self.ns.resolve_query(path).ok_or(AmlError::NotFound)?;
        self.eval_obj(&p, args)
    }

    fn tick(&mut self) -> AmlRes<()> {
        (self.steps < MAX_AML_STEPS)
            .then_some(())
            .ok_or(AmlError::StepBudgetExceeded)?;
        self.steps += 1;
        Ok(())
    }

    fn eval_obj(&mut self, path: &str, call_args: &[AmlValue]) -> AmlRes<AmlValue> {
        use AmlObject as O;
        use AmlValue as V;
        self.tick()?;
        match self.ns.objects.get(path).ok_or(AmlError::NotFound)? {
            O::Integer(x) => Ok(V::Integer(*x)),
            O::String(s) => Ok(V::String(s.clone())),
            O::Buffer(b) => Ok(V::Buffer(b.clone())),
            O::Package(p) => Ok(V::Package(p.clone())),
            O::Field {
                region: r,
                bit_offset: o,
                bit_width: w,
            } => self.field_io(r, *o, *w, None),
            O::Method { body, .. } => {
                (self.depth < MAX_AML_DEPTH)
                    .then_some(())
                    .ok_or(AmlError::DepthLimitExceeded)?;
                self.depth += 1;
                let sc = path
                    .trim_start_matches('\\')
                    .rsplit_once('.')
                    .map_or_else(Vec::new, |(p, _)| p.split('.').map(String::from).collect());
                let z = || V::Integer(0);
                let args = core::array::from_fn(|i| call_args.get(i).cloned().unwrap_or_else(z));
                let mut f = Frame(sc, core::array::from_fn(|_| z()), args, BTreeMap::new());
                let r = self.exec_block(body, &mut f).map(|fl| match fl {
                    Flow::Return(v) => v,
                    _ => z(),
                });
                self.depth -= 1;
                r
            }
            O::Alias(t) => self.eval_obj(t, call_args),
            _ => Ok(V::Integer(0)),
        }
    }

    fn exec_block(&mut self, code: &[u8], f: &mut Frame) -> AmlRes<Flow> {
        let mut pos = 0;
        while pos < code.len() {
            self.tick()?;
            match code[pos] {
                0xA3 => pos += 1,
                0xA5 => return Ok(Flow::Break),
                0xA4 => {
                    pos += 1;
                    if pos >= code.len() {
                        return Ok(Flow::Return(AmlValue::Integer(0)));
                    }
                    return Ok(Flow::Return(self.eval_expr(code, &mut pos, f)?));
                }
                0xA0 => {
                    pos += 1;
                    let (ip, mut ep, mut c) = (pkg_at(code, &mut pos)?, None, 0);
                    if code.get(pos) == Some(&0xA1) {
                        pos += 1;
                        ep = Some(pkg_at(code, &mut pos)?);
                    }
                    let cond = self.eval_expr(ip, &mut c, f)?.is_truthy();
                    if let Some(b) = if cond { Some(&ip[c..]) } else { ep } {
                        match self.exec_block(b, f)? {
                            Flow::Next => {}
                            fl => return Ok(fl),
                        }
                    }
                }
                0xA2 => {
                    pos += 1;
                    let p = pkg_at(code, &mut pos)?;
                    loop {
                        self.tick()?;
                        let mut c = 0;
                        if !self.eval_expr(p, &mut c, f)?.is_truthy() {
                            break;
                        }
                        match self.exec_block(&p[c..], f)? {
                            Flow::Next => {}
                            Flow::Break => break,
                            fl => return Ok(fl),
                        }
                    }
                }
                0x08 => {
                    pos += 1;
                    let nm = name_at(code, &mut pos)?;
                    let v = self.eval_expr(code, &mut pos, f)?;
                    if let Some(seg) = nm.2.into_iter().last() {
                        f.3.insert(seg, v);
                    }
                }
                _ => {
                    let _ = self.eval_expr(code, &mut pos, f)?;
                }
            }
        }
        Ok(Flow::Next)
    }

    fn eval_int(&mut self, c: &[u8], p: &mut usize, f: &mut Frame) -> AmlRes<u64> {
        let v = self.eval_expr(c, p, f)?;
        v.as_u64().ok_or(AmlError::InvalidType)
    }

    fn put(&mut self, c: &[u8], p: &mut usize, f: &mut Frame, v: AmlValue) -> AmlRes<AmlValue> {
        let t = self.parse_target(c, p, f)?;
        self.store_target(&t, v.clone(), f)?;
        Ok(v)
    }

    fn eval_expr(&mut self, c: &[u8], p: &mut usize, f: &mut Frame) -> AmlRes<AmlValue> {
        use AmlError::*;
        use AmlValue::*;
        self.tick()?;
        let r = c.get(*p..).ok_or(MalformedBytecode)?;
        if let Some((v, n)) = parse_int(r) {
            *p += n;
            return Ok(Integer(v));
        }
        let op = *r.first().ok_or(MalformedBytecode)?;
        *p += 1;
        match op {
            0x0D => {
                let (s, n) = parse_str(r).ok_or(MalformedBytecode)?;
                *p += n - 1;
                Ok(String(s))
            }
            0x11 => {
                let (b, mut i) = (pkg_at(c, p)?, 0);
                let sz = self.eval_int(b, &mut i, f)? as usize;
                Ok(Buffer(build_buf(sz, &b[i..])))
            }
            0x12 | 0x13 => {
                let (b, mut i) = (pkg_at(c, p)?, usize::from(op == 0x12));
                if op == 0x12 {
                    b.first().ok_or(MalformedBytecode)?;
                } else {
                    let _ = self.eval_expr(b, &mut i, f)?;
                }
                let mut elems = Vec::new();
                while i < b.len() {
                    elems.push(self.eval_expr(b, &mut i, f)?);
                }
                Ok(Package(elems))
            }
            0x60..=0x67 => Ok(f.1[usize::from(op - 0x60)].clone()),
            0x68..=0x6E => Ok(f.2[usize::from(op - 0x68)].clone()),
            0x70 => {
                let v = self.eval_expr(c, p, f)?;
                self.put(c, p, f, v)
            }
            0x72 | 0x74 | 0x77 | 0x79 | 0x7A | 0x7B | 0x7D | 0x7F => {
                let (a, b) = (self.eval_int(c, p, f)?, self.eval_int(c, p, f)?);
                let sh = u32::try_from(b).unwrap_or(64);
                let out = match op {
                    0x72 => a.wrapping_add(b),
                    0x74 => a.wrapping_sub(b),
                    0x77 => a.wrapping_mul(b),
                    0x79 => a.checked_shl(sh).unwrap_or(0),
                    0x7A => a.checked_shr(sh).unwrap_or(0),
                    0x7B => a & b,
                    0x7D => a | b,
                    _ => a ^ b,
                };
                self.put(c, p, f, Integer(out))
            }
            0x75 | 0x76 => {
                let t = self.parse_target(c, p, f)?;
                let cur = self.read_target(&t, f)?.as_u64().ok_or(InvalidType)?;
                let v = Integer(cur.wrapping_add(if op == 0x75 { 1 } else { u64::MAX }));
                self.store_target(&t, v.clone(), f)?;
                Ok(v)
            }
            0x78 => {
                let (a, b) = (self.eval_int(c, p, f)?, self.eval_int(c, p, f)?);
                let (rt, qt) = (self.parse_target(c, p, f)?, self.parse_target(c, p, f)?);
                (b != 0).then_some(()).ok_or(DivideByZero)?;
                self.store_target(&rt, Integer(a % b), f)?;
                let q = Integer(a / b);
                self.store_target(&qt, q.clone(), f)?;
                Ok(q)
            }
            0x80 => {
                let a = self.eval_int(c, p, f)?;
                self.put(c, p, f, Integer(!a))
            }
            0x83 => self.eval_expr(c, p, f),
            0x87 => Ok(Integer(match self.eval_expr(c, p, f)? {
                String(s) => s.len() as u64,
                Buffer(b) => b.len() as u64,
                Package(v) => v.len() as u64,
                Integer(_) => 8,
            })),
            0x88 => {
                let (obj, idx) = (self.eval_expr(c, p, f)?, self.eval_int(c, p, f)? as usize);
                let e = index_val(&obj, idx)?;
                self.put(c, p, f, e)
            }
            0x92 => Ok(Integer(u64::from(!self.eval_expr(c, p, f)?.is_truthy()))),
            0x90 | 0x91 => {
                let a = self.eval_expr(c, p, f)?.is_truthy();
                let b = self.eval_expr(c, p, f)?.is_truthy();
                Ok(Integer(u64::from(if op == 0x90 { a && b } else { a || b })))
            }
            0x93..=0x95 => {
                let (a, b) = (self.eval_expr(c, p, f)?, self.eval_expr(c, p, f)?);
                let ord = match (&a, &b) {
                    (Integer(x), Integer(y)) => x.cmp(y),
                    (String(x), String(y)) => x.cmp(y),
                    (Buffer(x), Buffer(y)) => x.cmp(y),
                    _ => return Err(InvalidType),
                };
                let ok = matches!((op, ord), (0x93, Equal) | (0x94, Greater) | (0x95, Less));
                Ok(Integer(u64::from(ok)))
            }
            _ => {
                *p -= 1;
                let nm = name_at(c, p)?;
                if !nm.0
                    && nm.1 == 0
                    && nm.2.len() == 1
                    && let Some(v) = f.3.get(&nm.2[0])
                {
                    return Ok(v.clone());
                }
                let path = self.ns.resolve_scoped(&nm, &f.0).ok_or(NotFound)?;
                let argc = match self.ns.objects.get(&path) {
                    Some(AmlObject::Method { arg_count, .. }) => *arg_count,
                    _ => 0,
                };
                let cargs: AmlRes<Vec<_>> = (0..argc).map(|_| self.eval_expr(c, p, f)).collect();
                self.eval_obj(&path, &cargs?)
            }
        }
    }

    fn parse_target(&mut self, c: &[u8], p: &mut usize, f: &mut Frame) -> AmlRes<Target> {
        use Target::*;
        while c.get(*p) == Some(&0x83) {
            *p += 1;
        }
        let op = *c.get(*p).ok_or(AmlError::MalformedBytecode)?;
        match op {
            0 | 0x60..=0x6E => {
                *p += 1;
                Ok(match op {
                    0 => Null,
                    0x60..=0x67 => Local(usize::from(op - 0x60)),
                    _ => Arg(usize::from(op - 0x68)),
                })
            }
            0x88 => {
                *p += 1;
                let base = self.parse_target(c, p, f)?;
                let idx = self.eval_int(c, p, f)? as usize;
                let _ = self.parse_target(c, p, f)?;
                Ok(Index(Box::new(base), idx))
            }
            _ => {
                let nm = name_at(c, p)?;
                if !nm.0 && nm.1 == 0 && nm.2.len() == 1 && f.3.contains_key(&nm.2[0]) {
                    return Ok(Name(nm.2[0].clone()));
                }
                if let Some(path) = self.ns.resolve_scoped(&nm, &f.0)
                    && matches!(self.ns.objects.get(&path), Some(AmlObject::Field { .. }))
                {
                    return Ok(Field(path));
                }
                Ok(Null)
            }
        }
    }

    fn read_target(&mut self, t: &Target, f: &Frame) -> AmlRes<AmlValue> {
        match t {
            Target::Null => Ok(AmlValue::Integer(0)),
            Target::Local(i) => Ok(f.1[*i].clone()),
            Target::Arg(i) => Ok(f.2[*i].clone()),
            Target::Name(n) => f.3.get(n).cloned().ok_or(AmlError::NotFound),
            Target::Field(p) => self.eval_obj(p, &[]),
            Target::Index(b, i) => index_val(&self.read_target(b, f)?, *i),
        }
    }

    fn store_target(&mut self, t: &Target, v: AmlValue, f: &mut Frame) -> AmlRes<()> {
        use AmlError::{InvalidType as Bad, NotFound};
        use AmlObject::Field as F;
        use AmlValue::{Buffer, Package};
        match t {
            Target::Null => {}
            Target::Local(i) => f.1[*i] = v,
            Target::Arg(i) => f.2[*i] = v,
            Target::Name(n) => {
                f.3.insert(n.clone(), v);
            }
            Target::Field(p) => match self.ns.objects.get(p) {
                Some(F {
                    region: r,
                    bit_offset: o,
                    bit_width: w,
                }) => {
                    self.field_io(r, *o, *w, Some(v.as_u64().ok_or(Bad)?))?;
                }
                _ => return Err(NotFound),
            },
            Target::Index(b, i) => {
                let slot = match b.as_ref() {
                    Target::Local(k) => &mut f.1[*k],
                    Target::Arg(k) => &mut f.2[*k],
                    Target::Name(n) => f.3.get_mut(n).ok_or(NotFound)?,
                    _ => return Err(NotFound),
                };
                match slot {
                    Package(p) => *p.get_mut(*i).ok_or(Bad)? = v,
                    Buffer(b) => *b.get_mut(*i).ok_or(Bad)? = v.as_u64().ok_or(Bad)? as u8,
                    _ => return Err(Bad),
                }
            }
        }
        Ok(())
    }

    fn field_io(&mut self, reg: &str, off: usize, w: usize, wval: Option<u64>) -> AmlRes<AmlValue> {
        use AmlError::{InvalidType, NotFound, RegionIoFailed};
        let Some(AmlObject::OpRegion { space, offset, .. }) = self.ns.objects.get(reg) else {
            return Err(NotFound);
        };
        (w > 0 && w <= 64).then_some(()).ok_or(InvalidType)?;
        let (sp, addr, bi) = (*space, offset.saturating_add((off / 8) as u64), off % 8);
        let mask = if w >= 64 { u64::MAX } else { (1u64 << w) - 1 };
        let std = bi == 0 && matches!(w, 8 | 16 | 32 | 64);
        let n = (bi + w).div_ceil(8).min(8);
        if let Some(val) = wval {
            let mv = val & mask;
            if std && self.io.write(sp, addr, w as u8, mv) {
                return Ok(AmlValue::Integer(mv));
            }
            let sm = mask.checked_shl(bi as u32).unwrap_or(0);
            let next = (read_le_bytes(self.io, sp, addr, n)? & !sm) | ((mv << bi) & sm);
            for b in 0..n {
                let byte = (next >> (b * 8)) & 0xFF;
                if !self.io.write(sp, addr + b as u64, 8, byte) {
                    return Err(RegionIoFailed);
                }
            }
            return Ok(AmlValue::Integer(mv));
        }
        if std && let Some(raw) = self.io.read(sp, addr, w as u8) {
            return Ok(AmlValue::Integer(raw & mask));
        }
        let raw = read_le_bytes(self.io, sp, addr, n)?;
        Ok(AmlValue::Integer((raw >> bi) & mask))
    }
}

fn read_le_bytes(io: &mut dyn AmlRegionIo, sp: u8, addr: u64, n: usize) -> AmlRes<u64> {
    use AmlError::RegionIoFailed;
    (0..n).try_fold(0u64, |acc, b| {
        let byte = io.read(sp, addr + b as u64, 8).ok_or(RegionIoFailed)?;
        Ok(acc | ((byte & 0xFF) << (b * 8)))
    })
}

fn pkg_at<'a>(c: &'a [u8], p: &mut usize) -> AmlRes<&'a [u8]> {
    let err = AmlError::MalformedBytecode;
    let (b, t) = next_pkg(c.get(*p..).ok_or(err)?).ok_or(err)?;
    *p += t;
    Ok(b)
}

fn name_at(c: &[u8], p: &mut usize) -> AmlRes<ParsedName> {
    let err = AmlError::MalformedBytecode;
    let (nm, nl) = parse_name(c.get(*p..).ok_or(err)?, false).ok_or(err)?;
    *p += nl;
    Ok(nm)
}

fn index_val(c: &AmlValue, i: usize) -> AmlRes<AmlValue> {
    match c {
        AmlValue::Package(p) => p.get(i).cloned(),
        AmlValue::Buffer(b) => b.get(i).map(|&v| AmlValue::Integer(v.into())),
        AmlValue::String(s) => s.as_bytes().get(i).map(|&v| AmlValue::Integer(v.into())),
        AmlValue::Integer(_) => None,
    }
    .ok_or(AmlError::InvalidType)
}

fn build_buf(sz: usize, init: &[u8]) -> Vec<u8> {
    let cap = sz.min(MAX_BUFFER_LEN);
    let mut buf = init[..init.len().min(cap)].to_vec();
    buf.resize(cap, 0);
    buf
}

fn is_nameseg(s: &[u8]) -> bool {
    let ok = |b: u8| b.is_ascii_uppercase() || b == b'_';
    s.len() == 4 && ok(s[0]) && s[1..].iter().all(|&b| ok(b) || b.is_ascii_digit())
}

fn decode_pkg_raw(b: &[u8]) -> Option<(usize, usize)> {
    let lead = *b.first()?;
    let extra = usize::from(lead >> 6);
    let mut val = usize::from(lead & if extra == 0 { 0x3F } else { 0x0F });
    for (i, &x) in b.get(1..=extra)?.iter().enumerate() {
        val |= usize::from(x) << (4 + i * 8);
    }
    Some((1 + extra, val))
}

fn next_pkg(b: &[u8]) -> Option<(&[u8], usize)> {
    let (h, t) = decode_pkg_raw(b)?;
    (t >= h && t <= b.len()).then(|| (&b[h..t], t))
}

fn parse_str(b: &[u8]) -> Option<(String, usize)> {
    let tail = (*b.first()? == 0x0D).then(|| &b[1..])?;
    let nul = tail.iter().position(|&x| x == 0)?;
    Some((String::from_utf8_lossy(&tail[..nul]).into_owned(), 2 + nul))
}

fn parse_name(b: &[u8], allow_empty: bool) -> Option<(ParsedName, usize)> {
    let root = *b.first()? == b'\\';
    let parents = if root {
        0
    } else {
        b.iter().take_while(|&&x| x == b'^').count()
    };
    let mut pos = usize::from(root) + parents;
    let (skip, count) = match *b.get(pos)? {
        0x00 if allow_empty && pos > 0 => (1, 0),
        0x00 => return None,
        0x2E => (1, 2),
        0x2F => (2, usize::from(*b.get(pos + 1)?).checked_sub(1)? + 1),
        _ => (0, 1),
    };
    pos += skip;
    let raw = b.get(pos..pos + count * 4)?;
    let mut segs = Vec::with_capacity(count);
    for s in raw.as_chunks::<4>().0 {
        segs.push(
            is_nameseg(s)
                .then(|| core::str::from_utf8(s).ok())
                .flatten()?
                .into(),
        );
    }
    Some(((root, parents, segs), pos + count * 4))
}

fn parse_int(b: &[u8]) -> Option<(u64, usize)> {
    let n = match *b.first()? {
        0x00 => return Some((0, 1)),
        0x01 => return Some((1, 1)),
        0xFF => return Some((u64::MAX, 1)),
        0x0A => 1,
        0x0B => 2,
        0x0C => 4,
        0x0E => 8,
        _ => return None,
    };
    let s = b.get(1..1 + n)?;
    let v = s.iter().rev().fold(0u64, |a, &x| (a << 8) | u64::from(x));
    Some((v, 1 + n))
}

fn parse_data(b: &[u8]) -> Option<(AmlValue, usize)> {
    use AmlValue::*;
    if let Some((v, n)) = parse_int(b) {
        return Some((Integer(v), n));
    }
    if let Some((s, n)) = parse_str(b) {
        return Some((String(s), n));
    }
    match *b.first()? {
        0x11 => {
            let (p, t) = next_pkg(&b[1..])?;
            let (sz, sl) = parse_int(p)?;
            Some((Buffer(build_buf(sz as usize, &p[sl..])), 1 + t))
        }
        0x12 | 0x13 => {
            let (p, t) = next_pkg(&b[1..])?;
            let mut pos = if b[0] == 0x12 {
                p.first().map(|_| 1)?
            } else {
                parse_int(p)?.1
            };
            let mut elems = Vec::new();
            let nm_str = |s| parse_name(s, false).map(|(nm, n)| (String(fmt_path(&nm.2)), n));
            while let Some((v, n)) = parse_data(&p[pos..]).or_else(|| nm_str(&p[pos..])) {
                elems.push(v);
                pos += n;
            }
            Some((Package(elems), 1 + t))
        }
        _ => None,
    }
}

fn resolve_segs(sc: &[String], nm: &ParsedName) -> Vec<String> {
    let keep = usize::from(!nm.0) * sc.len().saturating_sub(nm.1);
    [&sc[..keep], &nm.2].concat()
}

fn fmt_path(segs: &[String]) -> String {
    alloc::format!("\\{}", segs.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn c(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    fn pkg(pre: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = pre.to_vec();
        if body.len() + 1 < 64 {
            out.push((body.len() + 1) as u8);
        } else {
            let t = body.len() + 2;
            out.extend_from_slice(&[0x40 | ((t & 0xF) as u8), (t >> 4) as u8]);
        }
        out.extend_from_slice(body);
        out
    }

    fn sdt(sig: &[u8; 4], aml: &[u8]) -> Vec<u8> {
        let mut t = vec![0u8; SDT_HEADER_LEN];
        t[0..4].copy_from_slice(sig);
        t.extend_from_slice(aml);
        let len = t.len() as u32;
        t[4..8].copy_from_slice(&len.to_le_bytes());
        t[9] = 0u8.wrapping_sub(t.iter().fold(0u8, |a, &b| a.wrapping_add(b)));
        t
    }

    struct MockEc([u8; 256]);
    impl AmlRegionIo for MockEc {
        fn read(&mut self, sp: u8, off: u64, w: u8) -> Option<u64> {
            let ok = sp == AML_REGION_EMBEDDED_CONTROL && w == 8;
            ok.then(|| self.0.get(off as usize).copied().map(u64::from))
                .flatten()
        }
        fn write(&mut self, sp: u8, off: u64, w: u8, v: u64) -> bool {
            let ok = sp == AML_REGION_EMBEDDED_CONTROL && w == 8 && (off as usize) < 256;
            if ok {
                self.0[off as usize] = v as u8;
            }
            ok
        }
    }

    #[test]
    fn parses_qemu_dsdt_and_evaluates_power_methods() {
        let (p, ex) = (|o, b: &[u8]| pkg(&[o], b), |o, b: &[u8]| pkg(&[0x5B, o], b));
        let sta = p(0x14, b"_STA\0\xA4\x0A\x0F");
        let ac0 = c(&[b"AC0_\x08_HID\x0DACPI0003\0", &sta]);
        let sb = c(&[b"\\_SB_", &ex(0x82, &c(&[b"PCI0", &ex(0x82, &ac0)]))]);
        let tmp = c(&[b"_TMP\0\xA4\x0B", &3132u16.to_le_bytes()]);
        let tz = c(&[b"\\_TZ_", &ex(0x85, &c(&[b"TZ00", &p(0x14, &tmp)]))]);
        let bif = p(0x14, &c(&[b"_BIF\0\xA4", &p(0x12, b"\x02\x01B1FC")]));
        let bp = p(0x12, &[4, 0, 0, 0, 0]);
        let bb = b"\x70B1ST\x88PBST\0\0\x70B1RC\x88PBST\x0A\x02\0\xA4PBST";
        let bst = p(0x14, &c(&[b"_BST\0\x08PBST", &bp, bb]));
        let bclp = p(0x12, &[2, 0x0A, 100, 0x0A, 50]);
        let bcl = p(0x14, &c(&[b"_BCL\0\xA4", &bclp]));
        let bat = c(&[b"BAT0\x08_HID\x0C\x41\xD0\x0C\x0A", &bif, &bst, &bcl]);
        let fb = b"ECOR\x01\0\x40\x08ACST\x08B1ST\x08B1RC\x10B1FC\x10BRTN\x08";
        let eh = b"EC0_\x08_HID\x0C\x41\xD0\x0C\x09\x5B\x80ECOR\x03\0\x0B\0\x01";
        let ec = c(&[eh, &ex(0x81, fb), &ex(0x82, &bat)]);
        let hdr = b"\xA3\xFF\x08\\_S5_\x12\x06\x04\0\0\0\0\x08\\_S3_\x12\x06\x04\x01\x01\0\0";
        let aml = c(&[hdr, &p(0x10, &sb), &p(0x10, &tz), &ex(0x82, &ec)]);

        let ns = AmlNamespace::parse_sdt(&sdt(b"DSDT", &aml)).unwrap();
        let s = ns.summarize_power_devices();
        let em = s.ec_map;
        assert_eq!((s.ac_adapters, s.batteries), (1, 1));
        assert_eq!((s.embedded_controllers, s.thermal_zones), (1, 1));
        assert!(em.has_acpi_backlight && em.ac_off == Some(16));
        assert_eq!((em.rem_cap_off, em.full_cap_off), (Some(18), Some(20)));
        let ss = |k| ns.evaluate_sleep_state(k).map(|x| (x.slp_typa, x.slp_typb));
        assert_eq!((ss(b"_S5_"), ss(b"_S3_")), (Some((0, 0)), Some((1, 1))));

        let mut io = MockEc([0; 256]);
        io.0[0x11] = 1;
        io.0[0x12..0x14].copy_from_slice(&3500u16.to_le_bytes());
        io.0[0x14..0x16].copy_from_slice(&5000u16.to_le_bytes());
        let i = AmlValue::Integer;
        let pv = |v: &[u64]| Ok(AmlValue::Package(v.iter().copied().map(i).collect()));
        let run = |k, io: &mut MockEc| ns.evaluate_method(k, &[], io);
        let ac_hid = AmlValue::String("ACPI0003".into());
        assert_eq!(run("\\_SB_.PCI0.AC0_._HID", &mut io), Ok(ac_hid));
        assert_eq!(run("_STA", &mut io), Ok(i(0x0F)));
        assert_eq!(run("_TMP", &mut io), Ok(i(3132)));
        assert_eq!(run("_BIF", &mut io), pv(&[1, 5000]));
        assert_eq!(run("_BST", &mut io), pv(&[1, 0, 3500, 0]));
    }

    #[test]
    fn evaluates_control_flow_ops_aliases_budgets_and_writes() {
        let (p, ex) = (|o, b: &[u8]| pkg(&[o], b), |o, b: &[u8]| pkg(&[0x5B, o], b));
        let sum = c(&[
            b"SUMN\x01\x70\0\x60\x70\x01\x61",
            &p(0xA2, b"\x92\x94\x61\x68\x70ADD2\x60\x61\x60\x75\x61"),
            &p(0xA0, b"\x93\x60\x0A\x0F\xA4\x77\x60\x0A\x02\0"),
            &p(0xA1, b"\xA4\x60"),
        ]);
        let spin = c(&[b"SPIN\0", &p(0xA2, &[1, 0xA3])]);
        let s3m = c(&[b"_S3_\0\xA4", &p(0x12, &[2, 0x0A, 3, 0x0A, 3])]);
        let ob = b"OPS_\x02\x78\x68\x69\x60\x61\x79\x61\x0A\x02\x62\x7A\x62\x01\x62\x7D\x62\x60\x62\x7F\x62\x0A\x0F\x63\x7B\x63\x0A\xFF\x63\x76\x63\x80\0\x64\x70\x87BUF0\x65\x70\x83\x88VPK0\x01\0\x66";
        let oif = p(0xA0, b"\x90\x91\0\x01\x95\x65\x66\xA4\x72\x63\x66\0");
        let aml = [
            p(0x14, b"ADD2\x02\xA4\x72\x68\x69\0"),
            p(0x14, &sum),
            p(0x14, &spin),
            p(0x14, b"REC_\0\xA4REC_"),
            p(0x14, &s3m),
            p(0x14, &c(&[ob, &oif])),
            ex(0x83, b"CPU0\0\0\0\0\0\0\x08CVAL\x0A\x2A"),
            ex(0x84, b"PWR0\0\0\0\x08PVAL\x0A\x07"),
            p(0x10, b"\\\x2F\x03AAA_BBB_CCC_\x08^UPV_\x0A\x09"),
            c(&[
                b"\x5B\x01MTX0\0\x06\\\x2ECPU0CVAL\\CALI\x08BUF0",
                &p(0x11, &[0x0A, 4, 1, 2]),
            ]),
            c(&[b"\x08VPK0", &p(0x13, &[0x0A, 2, 0x0A, 10, 0x0A, 20])]),
        ]
        .concat();
        let mut ns = AmlNamespace::parse_aml(&aml);
        let bcm = p(0x14, b"_BCM\x01\x70\x68BRTN\xA4BRTN");
        let f2 = ex(0x81, b"ECR0\x01BRTN\x08");
        ns.merge_aml(&c(&[b"\x5B\x80ECR0\x03\0\x0A\x40", &f2, &bcm]));

        let (mut ec, i) = (MockEc([0; 256]), AmlValue::Integer);
        let ok = |k, a: &[AmlValue], ec: &mut MockEc| ns.evaluate_method(k, a, ec);
        assert_eq!(ok("SUMN", &[i(5)], &mut ec), Ok(i(30)));
        assert_eq!(ok("SUMN", &[i(4)], &mut ec), Ok(i(10)));
        assert_eq!(ok("SPIN", &[], &mut ec), Err(AmlError::StepBudgetExceeded));
        assert_eq!(ok("REC_", &[], &mut ec), Err(AmlError::DepthLimitExceeded));
        assert_eq!(ns.evaluate_sleep_state(b"_S3_").unwrap().slp_typa, 3);
        assert_eq!(ok("\\CALI", &[], &mut ec), Ok(i(42)));
        assert_eq!(ok("\\AAA_.BBB_.UPV_", &[], &mut ec), Ok(i(9)));
        assert_eq!(ok("OPS_", &[i(17), i(5)], &mut ec), Ok(i(28)));
        assert_eq!(
            ok("OPS_", &[i(10), i(0)], &mut ec),
            Err(AmlError::DivideByZero)
        );
        assert_eq!(ok("_BCM", &[i(75)], &mut ec), Ok(i(75)));
        assert_eq!(ec.0[0], 75);
    }
}
