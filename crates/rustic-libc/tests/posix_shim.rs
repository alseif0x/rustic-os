// SPDX-License-Identifier: Apache-2.0
//! Host integration tests for `crates/rustic-libc` (Servo Readiness Gate G3).

use core::ptr;
use rustic_libc::{
    CLOCK_MONOTONIC, CLOCK_REALTIME, EACCES, EAGAIN, EBADF, EBUSY, EntropyProvider, FD_BASE,
    FdTable, MAP_ANONYMOUS, MAP_PRIVATE, O_CREAT, O_RDWR, O_TRUNC, PROT_EXEC, PROT_READ,
    PROT_WRITE, PTHREAD_COND_INITIALIZER, PTHREAD_MUTEX_INITIALIZER, SEEK_SET, c_char, c_int,
    c_void, errno, mman, rustic_calloc, rustic_clock_gettime, rustic_free, rustic_getrandom,
    rustic_malloc, rustic_memcmp, rustic_memcpy, rustic_memmove, rustic_memset, rustic_mmap,
    rustic_mprotect, rustic_munmap, rustic_pthread_cond_broadcast, rustic_pthread_cond_destroy,
    rustic_pthread_cond_init, rustic_pthread_cond_signal, rustic_pthread_mutex_destroy,
    rustic_pthread_mutex_init, rustic_pthread_mutex_lock, rustic_pthread_mutex_trylock,
    rustic_pthread_mutex_unlock, rustic_realloc, rustic_strlen, rustic_strnlen, timespec,
};
use rustic_rusticfs::{MemoryBlockDevice, RusticFs};
use rustic_std::fs::{self, FsTransport};
use rustic_vfs::{
    CapabilityRoot, ClientId, Fd, OpenFlags, RusticFsBackend, Vfs, VfsError, VfsRights,
};

use std::sync::Mutex;

static TEST_GUARD: Mutex<()> = Mutex::new(());

#[test]
fn malloc_calloc_realloc_free_and_string_helpers() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let p = rustic_malloc(64);
    assert!(!p.is_null());
    assert_eq!((p as usize) % 16, 0, "C11 malloc must be 16-byte aligned");

    // SAFETY: `p` has 64 writable bytes.
    unsafe {
        rustic_memset(p, b'A' as c_int, 64);
        assert_eq!(*p.cast::<u8>().add(63), b'A');
    }

    // SAFETY: `p` is live from `rustic_malloc`.
    let grown = unsafe { rustic_realloc(p, 256) };
    assert!(!grown.is_null());
    // SAFETY: `grown` preserves the original 64 `'A'` bytes and holds 256 bytes.
    unsafe {
        for i in 0..64 {
            assert_eq!(*grown.cast::<u8>().add(i), b'A');
        }
        rustic_free(grown);
    }

    // Overflowing calloc fails cleanly with null.
    assert!(rustic_calloc(usize::MAX, 2).is_null());

    // Zero-initialized calloc.
    let zeroed = rustic_calloc(32, 4);
    assert!(!zeroed.is_null());
    // SAFETY: `zeroed` holds 128 zeroed bytes.
    unsafe {
        let slice = core::slice::from_raw_parts(zeroed.cast::<u8>(), 128);
        assert!(slice.iter().all(|&b| b == 0));
        rustic_free(zeroed);
    }

    // String & overlapping memmove checks.
    let mut buf = *b"hello world\0";
    // SAFETY: `buf` is a valid NUL-terminated byte array.
    unsafe {
        assert_eq!(rustic_strlen(buf.as_ptr().cast::<c_char>()), 11);
        assert_eq!(rustic_strnlen(buf.as_ptr().cast::<c_char>(), 5), 5);
        rustic_memmove(
            buf.as_mut_ptr().add(2).cast::<c_void>(),
            buf.as_ptr().cast::<c_void>(),
            5,
        );
        assert_eq!(&buf[..7], b"hehello");
        let mut copy = [0u8; 7];
        rustic_memcpy(copy.as_mut_ptr().cast(), buf.as_ptr().cast(), 7);
        assert_eq!(
            rustic_memcmp(copy.as_ptr().cast(), buf.as_ptr().cast(), 7),
            0
        );
    }
}

#[test]
fn mmap_and_mprotect_strictly_enforce_wx_and_reclaim() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    // W^X violation (PROT_WRITE | PROT_EXEC) MUST be rejected with EACCES.
    let wx = rustic_mmap(
        ptr::null_mut(),
        4096,
        PROT_READ | PROT_WRITE | PROT_EXEC,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    assert!(mman::is_map_failed(wx));
    assert_eq!(errno(), EACCES);

    // Anonymous executable mapping is also rejected in interpreter-mode Stage 2.
    let rx = rustic_mmap(
        ptr::null_mut(),
        4096,
        PROT_READ | PROT_EXEC,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    assert!(mman::is_map_failed(rx));
    assert_eq!(errno(), EACCES);

    // Anonymous RW mapping succeeds, is zeroed, and blocks mprotect(+EXEC).
    let rw = rustic_mmap(
        ptr::null_mut(),
        8192,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    assert!(!mman::is_map_failed(rw));
    assert_eq!(mman::active_mapping_count(), 1);
    // SAFETY: `rw` is a live 8192-byte mapping from `rustic_mmap`.
    unsafe {
        let slice = core::slice::from_raw_parts_mut(rw.cast::<u8>(), 8192);
        assert!(slice.iter().all(|&b| b == 0));
        slice[4096] = 0x5A;
        assert_eq!(rustic_mprotect(rw, 8192, PROT_READ | PROT_EXEC), -1);
        assert_eq!(errno(), EACCES);
        assert_eq!(rustic_mprotect(rw, 8192, PROT_READ), 0);
        assert_eq!(rustic_munmap(rw, 8192), 0);
    }
    assert_eq!(mman::active_mapping_count(), 0);
}

#[test]
fn pthread_mutex_cond_clock_and_fail_closed_getrandom() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let mut mtx = PTHREAD_MUTEX_INITIALIZER;
    let mut cond = PTHREAD_COND_INITIALIZER;
    // SAFETY: Local stack `pthread_mutex_t` and `pthread_cond_t` are valid and non-null.
    unsafe {
        assert_eq!(rustic_pthread_mutex_init(&mut mtx), 0);
        assert_eq!(rustic_pthread_mutex_lock(&mut mtx), 0);
        assert_eq!(rustic_pthread_mutex_trylock(&mut mtx), EBUSY);
        assert_eq!(rustic_pthread_mutex_destroy(&mut mtx), EBUSY);
        assert_eq!(rustic_pthread_mutex_unlock(&mut mtx), 0);
        assert_eq!(rustic_pthread_mutex_destroy(&mut mtx), 0);

        assert_eq!(rustic_pthread_cond_init(&mut cond), 0);
        assert_eq!(rustic_pthread_cond_signal(&mut cond), 0);
        assert_eq!(rustic_pthread_cond_broadcast(&mut cond), 0);
        assert_eq!(rustic_pthread_cond_destroy(&mut cond), 0);

        let mut mono = timespec::default();
        let mut real = timespec::default();
        assert_eq!(rustic_clock_gettime(CLOCK_MONOTONIC, &mut mono), 0);
        assert_eq!(rustic_clock_gettime(CLOCK_REALTIME, &mut real), 0);
        assert!(mono.tv_sec >= 1);
        assert!(real.tv_sec >= 1_700_000_000);
        assert_eq!(rustic_clock_gettime(99, &mut mono), -1);

        // Fail-closed getrandom when no entropy provider capability is attached.
        struct MockRng(u8);
        impl EntropyProvider for MockRng {
            fn fill_random(&mut self, out: &mut [u8]) -> Result<(), c_int> {
                for b in out {
                    self.0 = self.0.wrapping_add(17);
                    *b = self.0;
                }
                Ok(())
            }
        }
        let mut out = [0u8; 16];
        let none_rng: Option<&mut MockRng> = None;
        assert_eq!(
            rustic_getrandom(none_rng, out.as_mut_ptr().cast(), 16, 0),
            -1
        );
        assert_eq!(errno(), EAGAIN);

        let mut rng = MockRng(1);
        assert_eq!(
            rustic_getrandom(Some(&mut rng), out.as_mut_ptr().cast(), 16, 0),
            16
        );
        assert_ne!(out, [0u8; 16]);
    }
}

#[test]
fn scoped_fd_table_open_write_seek_read_close() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    struct MemoryVfsTransport {
        vfs: Vfs,
        client: ClientId,
    }

    impl MemoryVfsTransport {
        fn new(root: &str, rights: VfsRights) -> Self {
            let dev = MemoryBlockDevice::new(512);
            let fs = RusticFs::format(dev, 512).unwrap();
            let mut vfs = Vfs::new();
            vfs.mount("/", Box::new(RusticFsBackend::new(fs))).unwrap();
            let client = ClientId(1);
            vfs.register_client(client, CapabilityRoot::new(root, rights).unwrap())
                .unwrap();
            Self { vfs, client }
        }
    }

    impl FsTransport for MemoryVfsTransport {
        fn open(&mut self, path: &str, flags: OpenFlags) -> Result<Fd, VfsError> {
            self.vfs.open(self.client, path, flags)
        }
        fn read(&mut self, fd: Fd, out: &mut [u8]) -> Result<usize, VfsError> {
            self.vfs.read(self.client, fd, out)
        }
        fn write(&mut self, fd: Fd, data: &[u8]) -> Result<usize, VfsError> {
            self.vfs.write(self.client, fd, data, 1)
        }
        fn seek(&mut self, fd: Fd, from: rustic_sdk::vfs::SeekFrom) -> Result<u64, VfsError> {
            self.vfs.seek(self.client, fd, from)
        }
        fn fsync(&mut self, fd: Fd) -> Result<(), VfsError> {
            self.vfs.fsync(self.client, fd)
        }
        fn close(&mut self, fd: Fd) -> Result<(), VfsError> {
            self.vfs.close(self.client, fd)
        }
        fn stat(&mut self, path: &str) -> Result<fs::Stat, VfsError> {
            self.vfs.stat(self.client, path)
        }
        fn readdir(&mut self, path: &str) -> Result<Vec<fs::DirEntry>, VfsError> {
            self.vfs.readdir(self.client, path)
        }
        fn mkdir(&mut self, path: &str) -> Result<(), VfsError> {
            self.vfs.mkdir(self.client, path, 1).map(|_| ())
        }
        fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
            self.vfs.unlink(self.client, path, 1)
        }
    }

    let transport = MemoryVfsTransport::new("/", VfsRights::ALL);
    let mut table = FdTable::new(transport);
    let fd = table.open("/shim.txt", O_RDWR | O_CREAT | O_TRUNC);
    assert_eq!(fd, FD_BASE);
    assert_eq!(table.write(fd, b"servo-g3"), 8);
    assert_eq!(table.lseek(fd, 0, SEEK_SET), 0);
    let mut read_buf = [0u8; 16];
    assert_eq!(table.read(fd, &mut read_buf), 8);
    assert_eq!(&read_buf[..8], b"servo-g3");
    assert_eq!(table.close(fd), 0);
    assert_eq!(table.open_count(), 0);
    assert_eq!(table.read(fd, &mut read_buf), -1);
    assert_eq!(errno(), EBADF);

    // Capability isolation: a read-only FdTable rejects write/create with EACCES.
    let ro_transport = MemoryVfsTransport::new("/", VfsRights::READ);
    let mut ro_table = FdTable::new(ro_transport);
    assert_eq!(ro_table.open("/denied.txt", O_RDWR | O_CREAT), -1);
    assert_eq!(errno(), EACCES);
}
