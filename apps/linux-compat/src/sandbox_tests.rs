// SPDX-License-Identifier: Apache-2.0
//! Host unit tests for [`LinuxSandbox`] syscall emulation and workspace confinement.
#![forbid(unsafe_code)]

use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use rustic_sdk::abi::process::SyscallTrapFrame;

use super::*;

struct MockVfs {
    files: BTreeMap<String, Vec<u8>>,
    dirs: Vec<String>,
}

impl MockVfs {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            dirs: vec![
                String::from("/work"),
                String::from("/etc"),
                String::from("/vault"),
            ],
        }
    }
}

impl LinuxVfs for MockVfs {
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
        self.files.get(path).cloned().ok_or(VfsError::NotFound)
    }
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), VfsError> {
        self.files.insert(String::from(path), data.to_vec());
        Ok(())
    }
    fn list_dir(&mut self, path: &str) -> Result<Vec<VfsDirEntry>, VfsError> {
        if !self.dirs.iter().any(|d| d == path) {
            return Err(VfsError::NotFound);
        }
        let prefix = format!("{path}/");
        let mut out = Vec::new();
        for (k, v) in &self.files {
            if let Some(rest) = k.strip_prefix(&prefix)
                && !rest.contains('/')
            {
                out.push(VfsDirEntry {
                    name: String::from(rest),
                    ino: 100 + out.len() as u64,
                    is_dir: false,
                    size: v.len() as u64,
                });
            }
        }
        Ok(out)
    }
    fn stat_file(&mut self, path: &str) -> Result<VfsStat, VfsError> {
        if self.dirs.iter().any(|d| d == path) {
            return Ok(VfsStat {
                ino: 2,
                size: 4096,
                is_dir: true,
                mode: S_IFDIR | 0o755,
            });
        }
        self.files
            .get(path)
            .map(|v| VfsStat {
                ino: 42,
                size: v.len() as u64,
                is_dir: false,
                mode: S_IFREG | 0o644,
            })
            .ok_or(VfsError::NotFound)
    }
    fn mkdir(&mut self, path: &str) -> Result<(), VfsError> {
        if self.dirs.iter().any(|d| d == path) {
            return Err(VfsError::AlreadyExists);
        }
        self.dirs.push(String::from(path));
        Ok(())
    }
    fn delete_file(&mut self, path: &str) -> Result<(), VfsError> {
        self.files
            .remove(path)
            .map(|_| ())
            .ok_or(VfsError::NotFound)
    }
}

struct MockMem {
    regions: BTreeMap<u64, Vec<u8>>,
    next_va: u64,
    fs_base: u64,
    console: Vec<u8>,
}

impl MockMem {
    fn new() -> Self {
        let mut regions = BTreeMap::new();
        regions.insert(0x1000_0000, vec![0u8; 0x2_0000]);
        Self {
            regions,
            next_va: 0x2000_0000,
            fs_base: 0,
            console: Vec::new(),
        }
    }
    fn put_cstr(&mut self, va: u64, s: &str) {
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        assert!(self.write(va, &b));
    }
}

impl LinuxMem for MockMem {
    fn read(&self, addr: u64, out: &mut [u8]) -> bool {
        for (&base, buf) in &self.regions {
            let end = base + buf.len() as u64;
            if addr >= base && addr.saturating_add(out.len() as u64) <= end {
                let off = (addr - base) as usize;
                out.copy_from_slice(&buf[off..off + out.len()]);
                return true;
            }
        }
        false
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> bool {
        for (&base, buf) in &mut self.regions {
            let end = base + buf.len() as u64;
            if addr >= base && addr.saturating_add(data.len() as u64) <= end {
                let off = (addr - base) as usize;
                buf[off..off + data.len()].copy_from_slice(data);
                return true;
            }
        }
        false
    }
    fn mmap_anon(&mut self, hint: u64, pages: u64, _w: bool) -> Option<u64> {
        let base = if hint != 0 {
            hint
        } else {
            let b = self.next_va;
            self.next_va += (pages + 1) * PAGE_SIZE;
            b
        };
        self.regions
            .insert(base, vec![0u8; (pages * PAGE_SIZE) as usize]);
        Some(base)
    }
    fn munmap(&mut self, addr: u64, _pages: u64) -> bool {
        self.regions.remove(&addr).is_some()
    }
    fn mprotect(&mut self, addr: u64, _pages: u64, _w: bool, _x: bool) -> bool {
        self.regions.contains_key(&addr)
    }
    fn set_fs_base(&mut self, addr: u64) -> bool {
        self.fs_base = addr;
        true
    }
    fn console_write(&mut self, data: &[u8]) -> bool {
        self.console.extend_from_slice(data);
        true
    }
    fn clock_monotonic_ns(&self) -> u64 {
        1_234_567_890
    }
    fn clock_realtime_ns(&self) -> u64 {
        1_700_000_000_500_000_000
    }
    fn fill_random(&mut self, out: &mut [u8]) {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37) ^ 0x5A;
        }
    }
}

fn call(
    sb: &mut LinuxSandbox<MockVfs>,
    mem: &mut MockMem,
    nr: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
) -> i64 {
    let mut f = SyscallTrapFrame {
        rax: nr,
        rdi: a1,
        rsi: a2,
        rdx: a3,
        r10: a4,
        r8: u64::MAX,
        rip: 0x401002,
        rflags: 0x202,
        ..Default::default()
    };
    assert_eq!(sb.dispatch_syscall(&mut f, mem), DispatchResult::Continue);
    assert_eq!((f.rcx, f.r11), (0x401002, 0x202));
    f.rax as i64
}

#[test]
fn syscalls_uname_pid_clock_random_brk_mmap_writev_and_arch_prctl() {
    let mut sb = LinuxSandbox::new(MockVfs::new(), "/work", 77);
    let mut mem = MockMem::new();

    assert_eq!(call(&mut sb, &mut mem, SYS_GETPID, 0, 0, 0, 0), 77);
    assert_eq!(call(&mut sb, &mut mem, SYS_GETTID, 0, 0, 0, 0), 77);
    assert_eq!(call(&mut sb, &mut mem, SYS_RSEQ, 0, 0, 0, 0), -ENOSYS);
    assert_eq!(call(&mut sb, &mut mem, 999, 0, 0, 0, 0), -ENOSYS);
    assert_eq!(call(&mut sb, &mut mem, SYS_UNAME, 0x1000_1000, 0, 0, 0), 0);
    let mut uts = [0u8; LINUX_UTSNAME_BYTES];
    assert!(mem.read(0x1000_1000, &mut uts));
    assert_eq!(&uts[0..5], b"Linux");
    assert_eq!(&uts[65..73], b"rusticos");

    assert_eq!(
        call(
            &mut sb,
            &mut mem,
            SYS_CLOCK_GETTIME,
            CLOCK_MONOTONIC,
            0x1000_2000,
            0,
            0
        ),
        0
    );
    let mut ts = [0u8; 16];
    mem.read(0x1000_2000, &mut ts);
    assert_eq!(i64::from_le_bytes(ts[0..8].try_into().unwrap()), 1);
    assert_eq!(
        i64::from_le_bytes(ts[8..16].try_into().unwrap()),
        234_567_890
    );

    assert_eq!(
        call(&mut sb, &mut mem, SYS_GETRANDOM, 0x1000_2100, 16, 0, 0),
        16
    );
    let brk0 = call(&mut sb, &mut mem, SYS_BRK, 0, 0, 0, 0) as u64;
    assert_eq!(
        call(&mut sb, &mut mem, SYS_BRK, brk0 + 4096, 0, 0, 0) as u64,
        brk0 + 4096
    );

    let va = call(
        &mut sb,
        &mut mem,
        SYS_MMAP,
        0,
        8192,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
    ) as u64;
    assert!(va >= 0x2000_0000);
    assert_eq!(
        call(
            &mut sb,
            &mut mem,
            SYS_MMAP,
            0,
            4096,
            PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS
        ),
        -EACCES
    );
    assert_eq!(
        call(
            &mut sb,
            &mut mem,
            SYS_MPROTECT,
            va,
            8192,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            0
        ),
        -EACCES
    );
    assert_eq!(
        call(&mut sb, &mut mem, SYS_MPROTECT, va, 8192, PROT_READ, 0),
        0
    );
    assert_eq!(call(&mut sb, &mut mem, SYS_MUNMAP, va, 8192, 0, 0), 0);
    assert_eq!(
        call(
            &mut sb,
            &mut mem,
            SYS_ARCH_PRCTL,
            ARCH_SET_FS,
            0x1000_3000,
            0,
            0
        ),
        0
    );
    assert_eq!(mem.fs_base, 0x1000_3000);

    // writev to stdout
    mem.write(0x1000_7000, b"hi ");
    mem.write(0x1000_7010, b"linux");
    let mut iov = [0u8; 32];
    iov[0..8].copy_from_slice(&0x1000_7000u64.to_le_bytes());
    iov[8..16].copy_from_slice(&3u64.to_le_bytes());
    iov[16..24].copy_from_slice(&0x1000_7010u64.to_le_bytes());
    iov[24..32].copy_from_slice(&5u64.to_le_bytes());
    mem.write(0x1000_7100, &iov);
    assert_eq!(call(&mut sb, &mut mem, SYS_WRITEV, 1, 0x1000_7100, 2, 0), 8);
    assert_eq!(mem.console, b"hi linux");
}

#[test]
fn confined_fs_roundtrip_and_strict_eacces_escape_denials() {
    let mut vfs = MockVfs::new();
    vfs.files
        .insert(String::from("/etc/shadow.cfg"), b"secret".to_vec());
    vfs.files
        .insert(String::from("/vault/key"), b"key".to_vec());
    let mut sb = LinuxSandbox::new(vfs, "/work", 88);
    let mut mem = MockMem::new();

    for bad in [
        "/etc/shadow.cfg",
        "/vault/key",
        "/work/../../etc/shadow.cfg",
        "/work2/x",
        "../etc/shadow.cfg",
    ] {
        mem.put_cstr(0x1000_4000, bad);
        assert_eq!(
            call(
                &mut sb,
                &mut mem,
                SYS_OPENAT,
                AT_FDCWD as i64 as u64,
                0x1000_4000,
                O_RDONLY,
                0
            ),
            -EACCES,
            "{bad}"
        );
        assert_eq!(
            call(&mut sb, &mut mem, SYS_CHDIR, 0x1000_4000, 0, 0, 0),
            -EACCES
        );
        assert_eq!(
            call(&mut sb, &mut mem, SYS_MKDIR, 0x1000_4000, 0, 0, 0),
            -EACCES
        );
        assert_eq!(
            call(&mut sb, &mut mem, SYS_UNLINK, 0x1000_4000, 0, 0, 0),
            -EACCES
        );
    }

    mem.put_cstr(0x1000_4000, "/work/hello.txt");
    let fd = call(
        &mut sb,
        &mut mem,
        SYS_OPENAT,
        AT_FDCWD as i64 as u64,
        0x1000_4000,
        O_RDWR | O_CREAT | O_TRUNC,
        0,
    );
    assert!(fd >= 3);
    mem.write(0x1000_5000, b"linux-ok!");
    assert_eq!(
        call(&mut sb, &mut mem, SYS_WRITE, fd as u64, 0x1000_5000, 9, 0),
        9
    );
    assert_eq!(
        call(&mut sb, &mut mem, SYS_LSEEK, fd as u64, 0, SEEK_SET, 0),
        0
    );
    assert_eq!(
        call(&mut sb, &mut mem, SYS_READ, fd as u64, 0x1000_5100, 16, 0),
        9
    );
    let mut got = [0u8; 9];
    mem.read(0x1000_5100, &mut got);
    assert_eq!(&got, b"linux-ok!");
    assert_eq!(
        call(&mut sb, &mut mem, SYS_FSTAT, fd as u64, 0x1000_5200, 0, 0),
        0
    );
    let mut st = [0u8; LINUX_STAT_BYTES];
    mem.read(0x1000_5200, &mut st);
    assert_eq!(i64::from_le_bytes(st[48..56].try_into().unwrap()), 9);
    assert_eq!(call(&mut sb, &mut mem, SYS_CLOSE, fd as u64, 0, 0, 0), 0);

    assert_eq!(
        call(&mut sb, &mut mem, SYS_GETCWD, 0x1000_5300, 64, 0, 0),
        6
    );
    let mut cwd = [0u8; 6];
    mem.read(0x1000_5300, &mut cwd);
    assert_eq!(&cwd, b"/work\0");

    mem.put_cstr(0x1000_4000, "/work");
    let dfd = call(
        &mut sb,
        &mut mem,
        SYS_OPENAT,
        AT_FDCWD as i64 as u64,
        0x1000_4000,
        O_RDONLY | O_DIRECTORY,
        0,
    );
    assert!(dfd >= 3);
    let dbytes = call(
        &mut sb,
        &mut mem,
        SYS_GETDENTS64,
        dfd as u64,
        0x1000_6000,
        256,
        0,
    );
    assert!(dbytes > 0);
    let mut dbuf = vec![0u8; dbytes as usize];
    mem.read(0x1000_6000, &mut dbuf);
    assert!(dbuf.windows(9).any(|w| w == b"hello.txt"));
    assert_eq!(call(&mut sb, &mut mem, SYS_CLOSE, dfd as u64, 0, 0, 0), 0);

    let mut exit_frame = SyscallTrapFrame {
        rax: SYS_EXIT_GROUP,
        rdi: 0,
        ..Default::default()
    };
    assert_eq!(
        sb.dispatch_syscall(&mut exit_frame, &mut mem),
        DispatchResult::Exit(0)
    );
}
