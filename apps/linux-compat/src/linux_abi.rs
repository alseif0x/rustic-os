// SPDX-License-Identifier: Apache-2.0
//! Pure `#![forbid(unsafe_code)]` Linux `x86_64` syscall numbers, errno values,
//! and binary struct encoders (`stat`, `new_utsname`, `timespec`, `linux_dirent64`).
#![forbid(unsafe_code)]

use alloc::vec::Vec;

// Linux x86_64 syscall numbers
pub const SYS_READ: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_CLOSE: u64 = 3;
pub const SYS_STAT: u64 = 4;
pub const SYS_FSTAT: u64 = 5;
pub const SYS_LSEEK: u64 = 8;
pub const SYS_MMAP: u64 = 9;
pub const SYS_MPROTECT: u64 = 10;
pub const SYS_MUNMAP: u64 = 11;
pub const SYS_BRK: u64 = 12;
pub const SYS_RT_SIGACTION: u64 = 13;
pub const SYS_RT_SIGPROCMASK: u64 = 14;
pub const SYS_IOCTL: u64 = 16;
pub const SYS_WRITEV: u64 = 20;
pub const SYS_ACCESS: u64 = 21;
pub const SYS_GETPID: u64 = 39;
pub const SYS_EXIT: u64 = 60;
pub const SYS_UNAME: u64 = 63;
pub const SYS_FCNTL: u64 = 72;
pub const SYS_GETCWD: u64 = 79;
pub const SYS_CHDIR: u64 = 80;
pub const SYS_MKDIR: u64 = 83;
pub const SYS_UNLINK: u64 = 87;
pub const SYS_ARCH_PRCTL: u64 = 158;
pub const SYS_GETTID: u64 = 186;
pub const SYS_FUTEX: u64 = 202;
pub const SYS_GETDENTS64: u64 = 217;
pub const SYS_SET_TID_ADDRESS: u64 = 218;
pub const SYS_CLOCK_GETTIME: u64 = 228;
pub const SYS_EXIT_GROUP: u64 = 231;
pub const SYS_OPENAT: u64 = 257;
pub const SYS_NEWFSTATAT: u64 = 262;
pub const SYS_SET_ROBUST_LIST: u64 = 273;
pub const SYS_PRLIMIT64: u64 = 302;
pub const SYS_GETRANDOM: u64 = 318;
pub const SYS_RSEQ: u64 = 334;

// Linux errno constants
pub const EPERM: i64 = 1;
pub const ENOENT: i64 = 2;
pub const ESRCH: i64 = 3;
pub const EIO: i64 = 5;
pub const EBADF: i64 = 9;
pub const EAGAIN: i64 = 11;
pub const ENOMEM: i64 = 12;
pub const EACCES: i64 = 13;
pub const EFAULT: i64 = 14;
pub const EEXIST: i64 = 17;
pub const ENOTDIR: i64 = 20;
pub const EISDIR: i64 = 21;
pub const EINVAL: i64 = 22;
pub const EMFILE: i64 = 24;
pub const ENOTTY: i64 = 25;
pub const ENOSPC: i64 = 28;
pub const ESPIPE: i64 = 29;
pub const ERANGE: i64 = 34;
pub const ENAMETOOLONG: i64 = 36;
pub const ENOSYS: i64 = 38;
pub const ENOTEMPTY: i64 = 39;

// Open / seek / stat / mmap / fcntl / arch_prctl / clock / futex flags
pub const AT_FDCWD: i32 = -100;
pub const AT_EMPTY_PATH: u64 = 0x1000;
pub const O_ACCMODE: u64 = 0x3;
pub const O_RDONLY: u64 = 0;
pub const O_WRONLY: u64 = 1;
pub const O_RDWR: u64 = 2;
pub const O_CREAT: u64 = 0o100;
pub const O_EXCL: u64 = 0o200;
pub const O_TRUNC: u64 = 0o1000;
pub const O_APPEND: u64 = 0o2000;
pub const O_DIRECTORY: u64 = 0o200_000;
pub const O_CLOEXEC: u64 = 0o2_000_000;

pub const SEEK_SET: u64 = 0;
pub const SEEK_CUR: u64 = 1;
pub const SEEK_END: u64 = 2;

pub const PROT_READ: u64 = 1;
pub const PROT_WRITE: u64 = 2;
pub const PROT_EXEC: u64 = 4;
pub const MAP_PRIVATE: u64 = 0x02;
pub const MAP_FIXED: u64 = 0x10;
pub const MAP_ANONYMOUS: u64 = 0x20;

pub const F_DUPFD: u64 = 0;
pub const F_GETFD: u64 = 1;
pub const F_SETFD: u64 = 2;
pub const F_GETFL: u64 = 3;
pub const F_SETFL: u64 = 4;
pub const F_DUPFD_CLOEXEC: u64 = 1030;

pub const ARCH_SET_FS: u64 = 0x1002;
pub const ARCH_GET_FS: u64 = 0x1003;

pub const FUTEX_WAIT: u64 = 0;
pub const FUTEX_WAKE: u64 = 1;
pub const FUTEX_WAIT_BITSET: u64 = 9;
pub const FUTEX_WAKE_BITSET: u64 = 10;
pub const FUTEX_CMD_MASK: u64 = 0x7f;

pub const CLOCK_REALTIME: u64 = 0;
pub const CLOCK_MONOTONIC: u64 = 1;
pub const CLOCK_MONOTONIC_RAW: u64 = 4;
pub const CLOCK_REALTIME_COARSE: u64 = 5;
pub const CLOCK_MONOTONIC_COARSE: u64 = 6;

pub const RLIMIT_STACK: u64 = 3;
pub const RLIMIT_NOFILE: u64 = 7;
pub const RLIMIT_AS: u64 = 9;

pub const S_IFCHR: u32 = 0o020_000;
pub const S_IFDIR: u32 = 0o040_000;
pub const S_IFREG: u32 = 0o100_000;
pub const DT_DIR: u8 = 4;
pub const DT_REG: u8 = 8;

pub const LINUX_STAT_BYTES: usize = 144;
pub const LINUX_UTSNAME_BYTES: usize = 390;
pub const LINUX_TIMESPEC_BYTES: usize = 16;

/// Linux `x86_64` `struct stat` (144 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
}

impl LinuxStat {
    pub fn to_bytes(self) -> [u8; LINUX_STAT_BYTES] {
        let mut b = [0u8; LINUX_STAT_BYTES];
        b[0..8].copy_from_slice(&self.st_dev.to_le_bytes());
        b[8..16].copy_from_slice(&self.st_ino.to_le_bytes());
        b[16..24].copy_from_slice(&self.st_nlink.to_le_bytes());
        b[24..28].copy_from_slice(&self.st_mode.to_le_bytes());
        b[28..32].copy_from_slice(&self.st_uid.to_le_bytes());
        b[32..36].copy_from_slice(&self.st_gid.to_le_bytes());
        b[40..48].copy_from_slice(&self.st_rdev.to_le_bytes());
        b[48..56].copy_from_slice(&self.st_size.to_le_bytes());
        b[56..64].copy_from_slice(&self.st_blksize.to_le_bytes());
        b[64..72].copy_from_slice(&self.st_blocks.to_le_bytes());
        b
    }
}

/// Linux `x86_64` `struct new_utsname` (6 × 65 = 390 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxUtsname {
    pub sysname: &'static str,
    pub nodename: &'static str,
    pub release: &'static str,
    pub version: &'static str,
    pub machine: &'static str,
    pub domainname: &'static str,
}

impl LinuxUtsname {
    pub const RUSTIC_SANDBOX: Self = Self {
        sysname: "Linux",
        nodename: "rusticos",
        release: "6.6.0-rustic-compat",
        version: "#1 SMP RusticOS Ring-3 Sandbox",
        machine: "x86_64",
        domainname: "(none)",
    };

    pub fn to_bytes(self) -> [u8; LINUX_UTSNAME_BYTES] {
        let mut out = [0u8; LINUX_UTSNAME_BYTES];
        let fields = [
            self.sysname,
            self.nodename,
            self.release,
            self.version,
            self.machine,
            self.domainname,
        ];
        for (i, s) in fields.into_iter().enumerate() {
            let n = s.len().min(64);
            out[i * 65..i * 65 + n].copy_from_slice(&s.as_bytes()[..n]);
        }
        out
    }
}

/// Linux `struct timespec` (16 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxTimespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

impl LinuxTimespec {
    pub fn from_nanos(ns: u64) -> Self {
        Self {
            tv_sec: (ns / 1_000_000_000) as i64,
            tv_nsec: (ns % 1_000_000_000) as i64,
        }
    }

    pub fn to_bytes(self) -> [u8; LINUX_TIMESPEC_BYTES] {
        let mut b = [0u8; LINUX_TIMESPEC_BYTES];
        b[0..8].copy_from_slice(&self.tv_sec.to_le_bytes());
        b[8..16].copy_from_slice(&self.tv_nsec.to_le_bytes());
        b
    }
}

/// Encodes one Linux `struct linux_dirent64` record into `out` if it fits within `limit`.
pub fn encode_dirent64(
    out: &mut Vec<u8>,
    limit: usize,
    ino: u64,
    next_off: i64,
    d_type: u8,
    name: &str,
) -> bool {
    let raw_len = 19usize.saturating_add(name.len()).saturating_add(1);
    let reclen = (raw_len + 7) & !7;
    if reclen > u16::MAX as usize || out.len().saturating_add(reclen) > limit {
        return false;
    }
    let start = out.len();
    out.extend_from_slice(&ino.to_le_bytes());
    out.extend_from_slice(&next_off.to_le_bytes());
    out.extend_from_slice(&(reclen as u16).to_le_bytes());
    out.push(d_type);
    out.extend_from_slice(name.as_bytes());
    out.resize(start + reclen, 0);
    true
}
