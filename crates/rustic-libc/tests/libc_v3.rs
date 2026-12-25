// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `rustic-libc` v3 (`M55`): IEEE-754 `<math.h>`, `strtod`/`strtoll`/`strtoull`,
//! `qsort`/`bsearch`, calendar `time_cal`, `format_double`, quoted cmdline tokenization,
//! and expanded `PosixState` (`stat`/`mkdir`/`rmdir`/`unlink`/`rename`/`ftruncate`/`pread`/
//! `pwrite`/`getcwd`/`chdir`/chunked `vfs.write`).

use std::collections::BTreeMap;

use rustic_libc::math;
use rustic_libc::posix::{PosixState, S_IFDIR, S_IFREG};
use rustic_libc::stdio_fmt::{FMT_ALT, FMT_PLUS, format_double, parse_cmdline_tokens};
use rustic_libc::stdlib_extra::{
    ERANGE, rustic_bsearch, rustic_qsort, rustic_strtod, rustic_strtoll, rustic_strtoull,
};
use rustic_libc::time_cal::{format_strftime, tm_to_unix, unix_to_tm};
use rustic_libc::ui::UiRBus;
use rustic_libc::{EACCES, ENOENT, O_CREAT, O_RDWR, O_TRUNC, c_char, c_int, c_void, errno};
use rustic_rbus::{CallRequest, CallResponse, RBusError, Value};

fn assert_close(got: f64, want: f64, tol: f64, label: &str) {
    assert!(
        (got - want).abs() <= tol,
        "{label}: got {got}, expected {want} (diff={}, tol={tol})",
        (got - want).abs()
    );
}

#[test]
fn math_transcendentals_and_special_values_match_ieee754() {
    assert_close(math::fabs(-3.5), 3.5, 0.0, "fabs");
    assert_close(math::floor(-2.2), -3.0, 0.0, "floor");
    assert_close(math::ceil(2.2), 3.0, 0.0, "ceil");
    assert_close(math::trunc(-2.9), -2.0, 0.0, "trunc");
    assert_close(math::round(2.5), 3.0, 0.0, "round");
    assert_close(math::round(-2.5), -3.0, 0.0, "round neg");
    assert_close(math::sqrt(2.0), core::f64::consts::SQRT_2, 1e-14, "sqrt");
    assert_close(math::fmod(5.5, 2.0), 1.5, 1e-15, "fmod");
    assert_close(math::ldexp(1.5, 4), 24.0, 0.0, "ldexp");

    let (m, e) = math::frexp_split(12.0);
    assert_close(m, 0.75, 1e-15, "frexp mant");
    assert_eq!(e, 4);

    let (frac, int_part) = math::modf_split(-3.75);
    assert_close(frac, -0.75, 1e-15, "modf frac");
    assert_close(int_part, -3.0, 0.0, "modf int");

    assert_close(math::exp(1.0), core::f64::consts::E, 1e-12, "exp(1)");
    assert_close(math::exp2(10.0), 1024.0, 1e-10, "exp2(10)");
    assert_close(math::log(core::f64::consts::E), 1.0, 1e-12, "log(e)");
    assert_close(math::log2(1024.0), 10.0, 1e-12, "log2(1024)");
    assert_close(math::log10(1000.0), 3.0, 1e-12, "log10(1000)");
    assert_close(math::log1p(1e-6), 1e-6 - 0.5e-12, 1e-14, "log1p");
    assert_close(math::expm1(1e-6), 1e-6 + 0.5e-12, 1e-14, "expm1");
    assert_close(math::pow(2.0, 10.0), 1024.0, 1e-12, "pow(2,10)");
    assert_close(math::pow(9.0, 0.5), 3.0, 1e-12, "pow(9,0.5)");
    assert_close(math::cbrt(-27.0), -3.0, 1e-12, "cbrt(-27)");

    assert_close(math::sin(core::f64::consts::FRAC_PI_2), 1.0, 1e-12, "sin");
    assert_close(math::cos(core::f64::consts::PI), -1.0, 1e-12, "cos");
    assert_close(math::tan(core::f64::consts::FRAC_PI_4), 1.0, 1e-12, "tan");
    assert_close(math::asin(0.5), core::f64::consts::FRAC_PI_6, 1e-12, "asin");
    assert_close(math::acos(0.5), core::f64::consts::FRAC_PI_3, 1e-12, "acos");
    assert_close(math::atan(1.0), core::f64::consts::FRAC_PI_4, 1e-12, "atan");
    assert_close(
        math::atan2(-1.0, -1.0),
        -3.0 * core::f64::consts::FRAC_PI_4,
        1e-12,
        "atan2",
    );
    assert_close(math::sinh(0.0), 0.0, 1e-15, "sinh(0)");
    assert_close(math::cosh(0.0), 1.0, 1e-15, "cosh(0)");
    assert_close(math::tanh(1.0), 0.761_594_155_955_764_9, 1e-12, "tanh(1)");
    assert_close(math::asinh(math::sinh(1.5)), 1.5, 1e-11, "asinh");
    assert_close(math::acosh(math::cosh(1.5)), 1.5, 1e-11, "acosh");
    assert_close(math::atanh(math::tanh(0.5)), 0.5, 1e-11, "atanh");
    assert_close(math::hypot(3.0, 4.0), 5.0, 1e-14, "hypot");
    assert_eq!(math::fmax(f64::NAN, 4.0), 4.0);
    assert_eq!(math::fmin(f64::NAN, 4.0), 4.0);
    assert!(math::sqrt(-1.0).is_nan());
    assert!(math::log(-1.0).is_nan());
}

#[test]
fn stdlib_strto_qsort_and_bsearch_behave_per_c11() {
    let mut end: *mut c_char = core::ptr::null_mut();

    let s1 = b"  -0x2a!\0";
    // SAFETY: NUL-terminated buffer.
    let v1 = unsafe { rustic_strtoll(s1.as_ptr().cast(), &raw mut end, 0) };
    assert_eq!(v1, -42);
    // SAFETY: `end` points inside `s1`.
    assert_eq!(unsafe { *end as u8 }, b'!');

    let ovf = b"9999999999999999999999999999\0";
    // SAFETY: NUL-terminated buffer.
    let v_ovf = unsafe { rustic_strtoull(ovf.as_ptr().cast(), core::ptr::null_mut(), 10) };
    assert_eq!(v_ovf, u64::MAX);
    assert_eq!(errno(), ERANGE);

    // Decimal, scientific, and C99 hex floats (used by Lua 5.4).
    let d1 = b" -123.45e2tail\0";
    // SAFETY: NUL-terminated buffer.
    let f1 = unsafe { rustic_strtod(d1.as_ptr().cast(), &raw mut end) };
    assert_close(f1, -12345.0, 1e-9, "strtod sci");
    // SAFETY: `end` points inside `d1`.
    assert_eq!(unsafe { *end as u8 }, b't');

    let hx = b"0x1.8p+3\0";
    // SAFETY: NUL-terminated buffer.
    let fh = unsafe { rustic_strtod(hx.as_ptr().cast(), core::ptr::null_mut()) };
    assert_close(fh, 12.0, 1e-12, "strtod hex float");

    let inf_s = b"-Infinity\0";
    // SAFETY: NUL-terminated buffer.
    let finf = unsafe { rustic_strtod(inf_s.as_ptr().cast(), core::ptr::null_mut()) };
    assert!(finf.is_infinite() && finf.is_sign_negative());

    extern "C" fn cmp_i32(a: *const c_void, b: *const c_void) -> c_int {
        // SAFETY: Valid `i32` pointer `a` passed by `rustic_qsort`/`rustic_bsearch`.
        let va = unsafe { *(a.cast::<i32>()) };
        // SAFETY: Valid `i32` pointer `b` passed by `rustic_qsort`/`rustic_bsearch`.
        let vb = unsafe { *(b.cast::<i32>()) };
        va.cmp(&vb) as c_int
    }

    let mut data = [9i32, -3, 7, 1, 7, 0, -100, 42, 3, 2, -1];
    // SAFETY: Contiguous array of `data.len()` `i32` elements.
    unsafe {
        rustic_qsort(
            data.as_mut_ptr().cast(),
            data.len(),
            core::mem::size_of::<i32>(),
            cmp_i32,
        );
    }
    assert_eq!(data, [-100, -3, -1, 0, 1, 2, 3, 7, 7, 9, 42]);

    let key_hit = 7i32;
    let key_miss = 8i32;
    // SAFETY: `data` is sorted; `key_*` is valid.
    let hit = unsafe {
        rustic_bsearch(
            (&raw const key_hit).cast(),
            data.as_ptr().cast(),
            data.len(),
            core::mem::size_of::<i32>(),
            cmp_i32,
        )
    };
    assert!(!hit.is_null());
    // SAFETY: Non-null match points to an element in `data`.
    assert_eq!(unsafe { *(hit.cast::<i32>()) }, 7);

    // SAFETY: `data` is sorted; `key_miss` is valid.
    let miss = unsafe {
        rustic_bsearch(
            (&raw const key_miss).cast(),
            data.as_ptr().cast(),
            data.len(),
            core::mem::size_of::<i32>(),
            cmp_i32,
        )
    };
    assert!(miss.is_null());
}

#[test]
fn calendar_time_and_double_formatting_roundtrip() {
    let mut epoch = unix_to_tm(0);
    assert_eq!(epoch.tm_year, 70);
    assert_eq!(epoch.tm_mon, 0);
    assert_eq!(epoch.tm_mday, 1);
    assert_eq!(epoch.tm_wday, 4);
    assert_eq!(tm_to_unix(&mut epoch), 0);

    // 2024-02-29T12:34:56Z (leap day).
    let leap_ts = 1_709_210_096_i64;
    let mut leap = unix_to_tm(leap_ts);
    assert_eq!(
        (
            leap.tm_year + 1900,
            leap.tm_mon + 1,
            leap.tm_mday,
            leap.tm_hour,
            leap.tm_min,
            leap.tm_sec
        ),
        (2024, 2, 29, 12, 34, 56)
    );
    assert_eq!(tm_to_unix(&mut leap), leap_ts);
    assert_eq!(
        format_strftime("%Y-%m-%d %H:%M:%S %a %b %%", &leap),
        "2024-02-29 12:34:56 Thu Feb %"
    );

    assert_eq!(format_double(core::f64::consts::PI, b'f', 2, 0), "3.14");
    assert_eq!(format_double(42.0, b'f', 0, FMT_PLUS | FMT_ALT), "+42.");
    assert_eq!(format_double(1234.5, b'e', 2, 0), "1.23e+03");
    assert_eq!(format_double(0.00025, b'g', 4, 0), "0.00025");
    assert_eq!(format_double(12.0, b'a', -1, 0), "0x1.8p+3");
    assert_eq!(format_double(f64::NAN, b'F', -1, 0), "NAN");
    assert_eq!(format_double(f64::NEG_INFINITY, b'f', -1, 0), "-inf");

    assert_eq!(
        parse_cmdline_tokens(r#"/apps/sqlite3.elf /work/app.db "SELECT 'hi', 1 + 2;""#),
        vec!["/apps/sqlite3.elf", "/work/app.db", "SELECT 'hi', 1 + 2;"]
    );
}

struct MockV3Bus {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeMap<String, ()>,
    write_chunks: Vec<(String, usize, bool)>,
}

impl MockV3Bus {
    fn new() -> Self {
        let mut dirs = BTreeMap::new();
        dirs.insert(String::from("/"), ());
        dirs.insert(String::from("/work"), ());
        Self {
            files: BTreeMap::new(),
            dirs,
            write_chunks: Vec::new(),
        }
    }

    fn ok(payload: Value) -> CallResponse {
        CallResponse {
            status: Ok(()),
            new_version: None,
            payload,
            audit_seq: 0,
        }
    }

    fn err(e: RBusError) -> CallResponse {
        CallResponse {
            status: Err(e),
            new_version: None,
            payload: Value::Null,
            audit_seq: 0,
        }
    }
}

impl UiRBus for MockV3Bus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
        if path.starts_with("/etc") {
            return Ok(Self::err(RBusError::Denied));
        }
        match (req.service.as_str(), req.action.as_str()) {
            ("vfs", "read") => match self.files.get(path) {
                Some(b) => Ok(Self::ok(Value::Map(vec![(
                    String::from("content"),
                    Value::Bytes(b.clone()),
                )]))),
                None => Ok(Self::err(RBusError::NotFound)),
            },
            ("vfs", "write") => {
                let data = match req.arg("content") {
                    Some(Value::Bytes(b)) => b.clone(),
                    Some(Value::Str(s)) => s.as_bytes().to_vec(),
                    _ => Vec::new(),
                };
                let append = req.arg("append").and_then(Value::as_bool).unwrap_or(false);
                self.write_chunks
                    .push((String::from(path), data.len(), append));
                if append {
                    self.files
                        .entry(String::from(path))
                        .or_default()
                        .extend(data);
                } else {
                    self.files.insert(String::from(path), data);
                }
                Ok(Self::ok(Value::Null))
            }
            ("vfs", "stat") => {
                if let Some(b) = self.files.get(path) {
                    Ok(Self::ok(Value::Map(vec![
                        (String::from("ino"), Value::U64(42)),
                        (String::from("kind"), Value::Str(String::from("file"))),
                        (String::from("size"), Value::U64(b.len() as u64)),
                    ])))
                } else if self.dirs.contains_key(path) {
                    Ok(Self::ok(Value::Map(vec![
                        (String::from("ino"), Value::U64(7)),
                        (String::from("kind"), Value::Str(String::from("dir"))),
                        (String::from("size"), Value::U64(0)),
                    ])))
                } else {
                    Ok(Self::err(RBusError::NotFound))
                }
            }
            ("vfs", "mkdir") => {
                self.dirs.insert(String::from(path), ());
                Ok(Self::ok(Value::Null))
            }
            ("vfs", "rmdir") => {
                if self.dirs.remove(path).is_some() {
                    Ok(Self::ok(Value::Null))
                } else {
                    Ok(Self::err(RBusError::NotFound))
                }
            }
            ("vfs", "unlink") => {
                if self.files.remove(path).is_some() {
                    Ok(Self::ok(Value::Null))
                } else {
                    Ok(Self::err(RBusError::NotFound))
                }
            }
            ("vfs", "rename") => {
                let from = req.arg("path").and_then(Value::as_str).unwrap_or("");
                let to = req.arg("dest").and_then(Value::as_str).unwrap_or("");
                if from.starts_with("/etc") || to.starts_with("/etc") {
                    return Ok(Self::err(RBusError::Denied));
                }
                if let Some(data) = self.files.remove(from) {
                    self.files.insert(String::from(to), data);
                    Ok(Self::ok(Value::Null))
                } else {
                    Ok(Self::err(RBusError::NotFound))
                }
            }
            _ => Ok(Self::err(RBusError::NotFound)),
        }
    }

    fn sleep_ticks(&mut self, _ticks: u64) {}
}

#[test]
fn posix_v3_stat_rename_unlink_pread_pwrite_ftruncate_cwd_and_chunked_write() {
    let mut bus = MockV3Bus::new();
    let mut st = PosixState::new();

    assert_eq!(st.cwd(), "/work");
    st.mkdir(&mut bus, "sub").unwrap();
    let st_dir = st.stat(&mut bus, "/work/sub").unwrap();
    assert_eq!(st_dir.st_mode & S_IFDIR, S_IFDIR);

    st.chdir("sub").unwrap();
    assert_eq!(st.cwd(), "/work/sub");

    // Relative open + pwrite + pread + ftruncate + fstat.
    let fd = st
        .open(&mut bus, "db.bin", O_RDWR | O_CREAT | O_TRUNC)
        .unwrap();
    assert_eq!(st.pwrite(fd, b"HEADER", 0).unwrap(), 6);
    assert_eq!(st.pwrite(fd, b"TAIL", 16).unwrap(), 4);
    let mut got = [0u8; 20];
    assert_eq!(st.pread(fd, &mut got, 0).unwrap(), 20);
    assert_eq!(&got[..6], b"HEADER");
    assert_eq!(&got[6..16], &[0u8; 10]);
    assert_eq!(&got[16..20], b"TAIL");

    st.ftruncate(fd, 10).unwrap();
    let fstat_res = st.fstat(fd).unwrap();
    assert_eq!(fstat_res.st_size, 10);
    assert_eq!(fstat_res.st_mode & S_IFREG, S_IFREG);
    st.close(&mut bus, fd).unwrap();

    // Rename & unlink via relative paths + fail-closed /etc denial.
    st.rename(&mut bus, "db.bin", "db2.bin").unwrap();
    assert_eq!(st.stat(&mut bus, "db.bin"), Err(ENOENT));
    assert_eq!(st.stat(&mut bus, "db2.bin").unwrap().st_size, 10);
    assert_eq!(st.rename(&mut bus, "db2.bin", "/etc/escape"), Err(EACCES));
    st.unlink(&mut bus, "db2.bin").unwrap();
    st.chdir("/work").unwrap();
    st.rmdir(&mut bus, "/work/sub").unwrap();

    // Verify large file (> 24 KiB) persists via chunked vfs.write with append=true.
    bus.write_chunks.clear();
    let big_fd = st
        .open(&mut bus, "/work/big.db", O_RDWR | O_CREAT | O_TRUNC)
        .unwrap();
    let payload: Vec<u8> = (0..60_000u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(st.write(big_fd, &payload).unwrap(), payload.len());
    st.close(&mut bus, big_fd).unwrap();
    assert_eq!(bus.files.get("/work/big.db").unwrap(), &payload);
    assert!(bus.write_chunks.len() >= 3);
    assert!(!bus.write_chunks[0].2);
    assert!(bus.write_chunks[1].2);
}
