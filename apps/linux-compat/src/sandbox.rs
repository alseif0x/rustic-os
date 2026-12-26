// SPDX-License-Identifier: Apache-2.0
//! Pure `#![forbid(unsafe_code)]` capability-confined Linux `x86_64` syscall emulator.
//!
//! All filesystem syscalls pass through [`resolve_confined_path`] so a Linux binary can
//! never read, write, list, stat, or traverse outside its granted `scope_root` workspace.
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::abi::process::SyscallTrapFrame;

use crate::linux_abi::*;

#[path = "sandbox_fs.rs"]
mod fs_ops;

#[cfg(test)]
#[path = "sandbox_tests.rs"]
mod tests;

pub const MAX_FDS: usize = 32;
pub const BRK_ARENA_PAGES: u64 = 64;
pub(crate) const PAGE_SIZE: u64 = 4096;
pub(crate) const MAX_PATH_BYTES: usize = 512;
pub(crate) const MAX_RW_CHUNK: usize = 65_536;
const MAX_MMAP_PAGES: u64 = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsError {
    NotFound,
    Denied,
    AlreadyExists,
    IsDir,
    NotDir,
    NotEmpty,
    NoSpace,
    Io,
}

impl VfsError {
    pub const fn to_errno(self) -> i64 {
        match self {
            Self::NotFound => -ENOENT,
            Self::Denied => -EACCES,
            Self::AlreadyExists => -EEXIST,
            Self::IsDir => -EISDIR,
            Self::NotDir => -ENOTDIR,
            Self::NotEmpty => -ENOTEMPTY,
            Self::NoSpace => -ENOSPC,
            Self::Io => -EIO,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VfsStat {
    pub ino: u64,
    pub size: u64,
    pub is_dir: bool,
    pub mode: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsDirEntry {
    pub name: String,
    pub ino: u64,
    pub is_dir: bool,
    pub size: u64,
}

/// Abstract scoped filesystem backend (implemented over `RBus` on guest, mock in tests).
pub trait LinuxVfs {
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError>;
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), VfsError>;
    fn list_dir(&mut self, path: &str) -> Result<Vec<VfsDirEntry>, VfsError>;
    fn stat_file(&mut self, path: &str) -> Result<VfsStat, VfsError>;
    fn mkdir(&mut self, path: &str) -> Result<(), VfsError>;
    fn delete_file(&mut self, path: &str) -> Result<(), VfsError>;
}

/// Abstract guest address-space, clock, console, TLS, and entropy boundary.
pub trait LinuxMem {
    fn read(&self, addr: u64, out: &mut [u8]) -> bool;
    fn write(&mut self, addr: u64, data: &[u8]) -> bool;
    fn mmap_anon(&mut self, hint: u64, pages: u64, writable: bool) -> Option<u64>;
    fn munmap(&mut self, addr: u64, pages: u64) -> bool;
    fn mprotect(&mut self, addr: u64, pages: u64, writable: bool, exec: bool) -> bool;
    fn set_fs_base(&mut self, addr: u64) -> bool;
    fn console_write(&mut self, data: &[u8]) -> bool;
    fn clock_monotonic_ns(&self) -> u64;
    fn clock_realtime_ns(&self) -> u64;
    fn fill_random(&mut self, out: &mut [u8]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchResult {
    Continue,
    Exit(i32),
}

#[derive(Clone, Debug)]
pub(crate) enum FdEntry {
    Stdin,
    Stdout,
    Stderr,
    File {
        path: String,
        data: Vec<u8>,
        cursor: usize,
        flags: u64,
        dirty: bool,
        ino: u64,
    },
    Dir {
        path: String,
        entries: Vec<VfsDirEntry>,
        cursor: usize,
        ino: u64,
    },
}

/// Normalizes `path` against `cwd` and enforces strict confinement within `scope_root`.
/// Any path outside `scope_root` (not equal to `scope_root` and not under `"{scope_root}/"`)
/// is unconditionally rejected with `-EACCES`.
pub fn resolve_confined_path(scope_root: &str, cwd: &str, path: &str) -> Result<String, i64> {
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err(-ENOENT);
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(-ENAMETOOLONG);
    }
    let scope = normalize_abs(scope_root).ok_or(-EACCES)?;
    if scope == "/" {
        return Err(-EACCES);
    }
    let combined = if path.starts_with('/') {
        String::from(path)
    } else {
        format!("{cwd}/{path}")
    };
    let norm = normalize_abs(&combined).ok_or(-ENOENT)?;
    let in_scope = norm == scope
        || (norm.starts_with(&scope) && norm.as_bytes().get(scope.len()) == Some(&b'/'));
    if !in_scope {
        return Err(-EACCES);
    }
    Ok(norm)
}

fn normalize_abs(raw: &str) -> Option<String> {
    if !raw.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Some(String::from("/"))
    } else {
        Some(format!("/{}", parts.join("/")))
    }
}

pub struct LinuxSandbox<V: LinuxVfs> {
    pub(crate) vfs: V,
    pub(crate) scope_root: String,
    pub(crate) cwd: String,
    pid: u64,
    fs_base: u64,
    clear_child_tid: u64,
    robust_list_head: u64,
    pub(crate) fds: Vec<Option<FdEntry>>,
    brk_base: u64,
    brk_cur: u64,
    brk_cap: u64,
    anon_mmaps: Vec<(u64, u64)>,
}

impl<V: LinuxVfs> LinuxSandbox<V> {
    pub fn new(vfs: V, scope_root: &str, pid: u64) -> Self {
        let norm_scope = normalize_abs(scope_root)
            .filter(|s| s != "/")
            .unwrap_or_else(|| String::from("/work"));
        let mut fds = vec![None; MAX_FDS];
        fds[0] = Some(FdEntry::Stdin);
        fds[1] = Some(FdEntry::Stdout);
        fds[2] = Some(FdEntry::Stderr);
        Self {
            vfs,
            cwd: norm_scope.clone(),
            scope_root: norm_scope,
            pid: pid.max(1),
            fs_base: 0,
            clear_child_tid: 0,
            robust_list_head: 0,
            fds,
            brk_base: 0,
            brk_cur: 0,
            brk_cap: 0,
            anon_mmaps: Vec::new(),
        }
    }

    pub fn scope_root(&self) -> &str {
        &self.scope_root
    }

    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    pub fn vfs(&self) -> &V {
        &self.vfs
    }

    pub fn vfs_mut(&mut self) -> &mut V {
        &mut self.vfs
    }

    /// Returns all sandbox-allocated anonymous page ranges `(base, pages)` for cleanup on exit.
    pub fn allocated_spans(&self) -> Vec<(u64, u64)> {
        let mut spans = self.anon_mmaps.clone();
        if self.brk_base != 0 {
            spans.push((self.brk_base, BRK_ARENA_PAGES));
        }
        spans
    }

    pub fn resolve_confined(&self, cwd: &str, path: &str) -> Result<String, i64> {
        resolve_confined_path(&self.scope_root, cwd, path)
    }

    /// Dispatches one trapped Linux `x86_64` `syscall`, updating `frame.rax/rcx/r11`.
    pub fn dispatch_syscall(
        &mut self,
        frame: &mut SyscallTrapFrame,
        mem: &mut impl LinuxMem,
    ) -> DispatchResult {
        let nr = frame.rax;
        let (a1, a2, a3, a4, a5, _a6) = (
            frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9,
        );
        if nr == SYS_EXIT || nr == SYS_EXIT_GROUP {
            self.flush_all_dirty();
            return DispatchResult::Exit(a1 as i32);
        }
        let ret = match nr {
            SYS_READ => self.sys_read(a1, a2, a3, mem),
            SYS_WRITE => self.sys_write(a1, a2, a3, mem),
            SYS_CLOSE => self.sys_close(a1),
            SYS_STAT => self.sys_newfstatat(AT_FDCWD as i64 as u64, a1, a2, 0, mem),
            SYS_FSTAT => self.sys_fstat(a1, a2, mem),
            SYS_LSEEK => self.sys_lseek(a1, a2 as i64, a3),
            SYS_MMAP => self.sys_mmap(a1, a2, a3, a4, a5 as i64, mem),
            SYS_MPROTECT => self.sys_mprotect(a1, a2, a3, mem),
            SYS_MUNMAP => self.sys_munmap(a1, a2, mem),
            SYS_BRK => self.sys_brk(a1, mem),
            SYS_RT_SIGACTION => 0,
            SYS_RT_SIGPROCMASK => self.sys_rt_sigprocmask(a3, a4, mem),
            SYS_IOCTL => -ENOTTY,
            SYS_WRITEV => self.sys_writev(a1, a2, a3, mem),
            SYS_ACCESS => self.sys_access(a1, mem),
            SYS_GETPID | SYS_GETTID => self.pid as i64,
            SYS_UNAME => self.sys_uname(a1, mem),
            SYS_FCNTL => self.sys_fcntl(a1, a2, a3),
            SYS_GETCWD => self.sys_getcwd(a1, a2, mem),
            SYS_CHDIR => self.sys_chdir(a1, mem),
            SYS_MKDIR => self.sys_mkdir(a1, mem),
            SYS_UNLINK => self.sys_unlink(a1, mem),
            SYS_ARCH_PRCTL => self.sys_arch_prctl(a1, a2, mem),
            SYS_FUTEX => self.sys_futex(a1, a2, a3, mem),
            SYS_GETDENTS64 => self.sys_getdents64(a1, a2, a3, mem),
            SYS_SET_TID_ADDRESS => {
                self.clear_child_tid = a1;
                self.pid as i64
            }
            SYS_CLOCK_GETTIME => self.sys_clock_gettime(a1, a2, mem),
            SYS_OPENAT => self.sys_openat(a1 as i32, a2, a3, mem),
            SYS_NEWFSTATAT => self.sys_newfstatat(a1, a2, a3, a4, mem),
            SYS_SET_ROBUST_LIST => {
                if a2 != 24 {
                    -EINVAL
                } else {
                    self.robust_list_head = a1;
                    0
                }
            }
            SYS_PRLIMIT64 => self.sys_prlimit64(a1, a2, a4, mem),
            SYS_GETRANDOM => self.sys_getrandom(a1, a2, mem),
            SYS_RSEQ => -ENOSYS,
            _ => -ENOSYS,
        };
        frame.rax = ret as u64;
        frame.rcx = frame.rip;
        frame.r11 = frame.rflags;
        DispatchResult::Continue
    }

    fn sys_mmap(
        &mut self,
        addr: u64,
        len: u64,
        prot: u64,
        flags: u64,
        fd: i64,
        mem: &mut impl LinuxMem,
    ) -> i64 {
        if len == 0 {
            return -EINVAL;
        }
        if (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0 {
            return -EACCES;
        }
        if (flags & MAP_ANONYMOUS) == 0 || (flags & MAP_PRIVATE) == 0 || (fd != -1 && fd != 0) {
            return -ENOSYS;
        }
        let pages = len.div_ceil(PAGE_SIZE);
        if pages == 0 || pages > MAX_MMAP_PAGES {
            return -ENOMEM;
        }
        let hint = if (flags & MAP_FIXED) != 0 {
            if !addr.is_multiple_of(PAGE_SIZE) || addr < PAGE_SIZE {
                return -EINVAL;
            }
            addr
        } else {
            0
        };
        let writable = (prot & PROT_WRITE) != 0;
        let exec = (prot & PROT_EXEC) != 0;
        let Some(base) = mem.mmap_anon(hint, pages, writable) else {
            return -ENOMEM;
        };
        if exec && !mem.mprotect(base, pages, false, true) {
            let _ = mem.munmap(base, pages);
            return -EACCES;
        }
        self.anon_mmaps.push((base, pages));
        base as i64
    }

    fn sys_mprotect(&self, addr: u64, len: u64, prot: u64, mem: &mut impl LinuxMem) -> i64 {
        if !addr.is_multiple_of(PAGE_SIZE) || addr < PAGE_SIZE {
            return -EINVAL;
        }
        if len == 0 {
            return 0;
        }
        if (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0 {
            return -EACCES;
        }
        let pages = len.div_ceil(PAGE_SIZE);
        if mem.mprotect(
            addr,
            pages,
            (prot & PROT_WRITE) != 0,
            (prot & PROT_EXEC) != 0,
        ) {
            0
        } else {
            -ENOMEM
        }
    }

    fn sys_munmap(&mut self, addr: u64, len: u64, mem: &mut impl LinuxMem) -> i64 {
        if !addr.is_multiple_of(PAGE_SIZE) || addr < PAGE_SIZE || len == 0 {
            return -EINVAL;
        }
        let pages = len.div_ceil(PAGE_SIZE);
        if !mem.munmap(addr, pages) {
            return -EINVAL;
        }
        self.anon_mmaps.retain(|&(b, p)| !(b == addr && p == pages));
        0
    }

    fn sys_brk(&mut self, req: u64, mem: &mut impl LinuxMem) -> i64 {
        if self.brk_base == 0 {
            let Some(base) = mem.mmap_anon(0, BRK_ARENA_PAGES, true) else {
                return -ENOMEM;
            };
            self.brk_base = base;
            self.brk_cur = base;
            self.brk_cap = base.saturating_add(BRK_ARENA_PAGES * PAGE_SIZE);
        }
        if req >= self.brk_base && req <= self.brk_cap {
            self.brk_cur = req;
        }
        self.brk_cur as i64
    }

    fn sys_rt_sigprocmask(&self, oldset: u64, sigsetsize: u64, mem: &mut impl LinuxMem) -> i64 {
        if oldset != 0 {
            let n = usize::try_from(sigsetsize).unwrap_or(8).min(8);
            if !mem.write(oldset, &[0u8; 8][..n]) {
                return -EFAULT;
            }
        }
        0
    }

    fn sys_uname(&self, buf: u64, mem: &mut impl LinuxMem) -> i64 {
        if mem.write(buf, &LinuxUtsname::RUSTIC_SANDBOX.to_bytes()) {
            0
        } else {
            -EFAULT
        }
    }

    fn sys_arch_prctl(&mut self, code: u64, addr: u64, mem: &mut impl LinuxMem) -> i64 {
        match code {
            ARCH_SET_FS => {
                if mem.set_fs_base(addr) {
                    self.fs_base = addr;
                    0
                } else {
                    -EINVAL
                }
            }
            ARCH_GET_FS => {
                if mem.write(addr, &self.fs_base.to_le_bytes()) {
                    0
                } else {
                    -EFAULT
                }
            }
            _ => -EINVAL,
        }
    }

    fn sys_futex(&self, uaddr: u64, op: u64, val: u64, mem: &impl LinuxMem) -> i64 {
        match op & FUTEX_CMD_MASK {
            FUTEX_WAKE | FUTEX_WAKE_BITSET => 0,
            FUTEX_WAIT | FUTEX_WAIT_BITSET => {
                let mut cur = [0u8; 4];
                if !mem.read(uaddr, &mut cur) {
                    return -EFAULT;
                }
                if u32::from_le_bytes(cur) != (val as u32) {
                    -EAGAIN
                } else {
                    0
                }
            }
            _ => -ENOSYS,
        }
    }

    fn sys_clock_gettime(&self, clock_id: u64, tp_ptr: u64, mem: &mut impl LinuxMem) -> i64 {
        let ns = match clock_id {
            CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE => {
                mem.clock_monotonic_ns()
            }
            CLOCK_REALTIME | CLOCK_REALTIME_COARSE => mem.clock_realtime_ns(),
            _ => return -EINVAL,
        };
        let ts = LinuxTimespec::from_nanos(ns);
        if mem.write(tp_ptr, &ts.to_bytes()) {
            0
        } else {
            -EFAULT
        }
    }

    fn sys_prlimit64(
        &self,
        pid: u64,
        resource: u64,
        old_limit: u64,
        mem: &mut impl LinuxMem,
    ) -> i64 {
        if pid != 0 && pid != self.pid {
            return -ESRCH;
        }
        if old_limit != 0 {
            let (cur, max) = match resource {
                RLIMIT_STACK => (65_536u64, 65_536u64),
                RLIMIT_NOFILE => (MAX_FDS as u64, MAX_FDS as u64),
                RLIMIT_AS => (64 * 1024 * 1024, 64 * 1024 * 1024),
                _ => (1024 * 1024, 1024 * 1024),
            };
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&cur.to_le_bytes());
            raw[8..16].copy_from_slice(&max.to_le_bytes());
            if !mem.write(old_limit, &raw) {
                return -EFAULT;
            }
        }
        0
    }

    fn sys_getrandom(&self, buf: u64, buflen: u64, mem: &mut impl LinuxMem) -> i64 {
        let n = usize::try_from(buflen).unwrap_or(4096).min(4096);
        let mut tmp = vec![0u8; n];
        mem.fill_random(&mut tmp);
        if mem.write(buf, &tmp) {
            n as i64
        } else {
            -EFAULT
        }
    }
}
