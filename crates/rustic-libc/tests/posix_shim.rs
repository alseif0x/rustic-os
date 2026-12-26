// SPDX-License-Identifier: Apache-2.0
//! Host integration tests for `crates/rustic-libc` (Servo Readiness Gate G3).

use core::ptr;
use rustic_libc::{
    CLOCK_MONOTONIC, CLOCK_REALTIME, EACCES, EAGAIN, EBADF, EBUSY, EINVAL, EntropyProvider,
    FD_BASE, FdTable, MAP_ANONYMOUS, MAP_PRIVATE, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY,
    PROT_EXEC, PROT_READ, PROT_WRITE, PTHREAD_COND_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
    SEEK_SET, c_char, c_int, c_void, errno, mman, posix, pthread, pthread_t, rustic_calloc,
    rustic_clock_gettime, rustic_free, rustic_getrandom, rustic_malloc, rustic_memcmp,
    rustic_memcpy, rustic_memmove, rustic_memset, rustic_mmap, rustic_mprotect, rustic_munmap,
    rustic_pthread_cond_broadcast, rustic_pthread_cond_destroy, rustic_pthread_cond_init,
    rustic_pthread_cond_signal, rustic_pthread_create, rustic_pthread_join,
    rustic_pthread_mutex_destroy, rustic_pthread_mutex_init, rustic_pthread_mutex_lock,
    rustic_pthread_mutex_trylock, rustic_pthread_mutex_unlock, rustic_realloc, rustic_strlen,
    rustic_strnlen, timespec, ui::UiRBus,
};
use rustic_rbus::{CallRequest, CallResponse, RBusError, Value};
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
        assert_eq!(mman::mapping_prot(rw), Some(PROT_READ));
        assert_eq!(rustic_mprotect(rw, 8192, PROT_READ | PROT_WRITE), 0);
        assert_eq!(mman::mapping_prot(rw), Some(PROT_READ | PROT_WRITE));
        assert_eq!(rustic_munmap(rw, 8192), 0);
    }
    assert_eq!(mman::active_mapping_count(), 0);
}

#[test]
fn file_backed_mmap_reads_offsets_zero_fills_and_rejects_invalid_args() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());

    struct MemBus {
        files: std::collections::BTreeMap<String, Vec<u8>>,
    }
    impl UiRBus for MemBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
            match (req.service.as_str(), req.action.as_str()) {
                ("vfs", "read") => match self.files.get(path) {
                    Some(b) => Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("content"),
                            Value::Bytes(b.clone()),
                        )]),
                        audit_seq: 0,
                    }),
                    None => Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 0,
                    }),
                },
                ("vfs", "write") => {
                    let data = match req.arg("content") {
                        Some(Value::Bytes(b)) => b.clone(),
                        Some(Value::Str(s)) => s.as_bytes().to_vec(),
                        _ => Vec::new(),
                    };
                    self.files.insert(String::from(path), data);
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 0,
                    })
                }
                _ => Ok(CallResponse {
                    status: Err(RBusError::NotFound),
                    new_version: None,
                    payload: Value::Null,
                    audit_seq: 0,
                }),
            }
        }
        fn sleep_ticks(&mut self, _ticks: u64) {}
    }

    let mut payload = vec![0u8; 5000];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i * 37 + 11) & 0xFF) as u8;
    }
    let mut bus = MemBus {
        files: std::collections::BTreeMap::new(),
    };
    bus.files
        .insert(String::from("/work/map.bin"), payload.clone());

    let fd = posix::with_host_posix(|st| st.open(&mut bus, "/work/map.bin", O_RDONLY)).unwrap();
    let wo_fd = posix::with_host_posix(|st| {
        st.open(&mut bus, "/work/wo.bin", O_WRONLY | O_CREAT | O_TRUNC)
    })
    .unwrap();

    // W^X rejected on file-backed mapping.
    let wx = rustic_mmap(
        ptr::null_mut(),
        4096,
        PROT_WRITE | PROT_EXEC,
        MAP_PRIVATE,
        fd,
        0,
    );
    assert!(mman::is_map_failed(wx));
    assert_eq!(errno(), EACCES);

    // Unaligned and negative offsets rejected with EINVAL.
    let unaligned = rustic_mmap(ptr::null_mut(), 4096, PROT_READ, MAP_PRIVATE, fd, 128);
    assert!(mman::is_map_failed(unaligned));
    assert_eq!(errno(), EINVAL);
    let neg_off = rustic_mmap(ptr::null_mut(), 4096, PROT_READ, MAP_PRIVATE, fd, -4096);
    assert!(mman::is_map_failed(neg_off));
    assert_eq!(errno(), EINVAL);

    // Bad fd rejected with EBADF; write-only fd rejected with EACCES.
    let bad_neg = rustic_mmap(ptr::null_mut(), 4096, PROT_READ, MAP_PRIVATE, -1, 0);
    assert!(mman::is_map_failed(bad_neg));
    assert_eq!(errno(), EBADF);
    let bad_num = rustic_mmap(ptr::null_mut(), 4096, PROT_READ, MAP_PRIVATE, 99, 0);
    assert!(mman::is_map_failed(bad_num));
    assert_eq!(errno(), EBADF);
    let wo_map = rustic_mmap(ptr::null_mut(), 4096, PROT_READ, MAP_PRIVATE, wo_fd, 0);
    assert!(mman::is_map_failed(wo_map));
    assert_eq!(errno(), EACCES);

    // Offset 0 read-only mapping: exact 5000 bytes + zero-filled final page tail.
    let map0 = rustic_mmap(ptr::null_mut(), 5000, PROT_READ, MAP_PRIVATE, fd, 0);
    assert!(!mman::is_map_failed(map0));
    assert_eq!(mman::mapping_prot(map0), Some(PROT_READ));
    // SAFETY: `map0` owns 2 full pages (8192 bytes) returned by `rustic_mmap`.
    unsafe {
        let bytes = core::slice::from_raw_parts(map0.cast::<u8>(), 8192);
        assert_eq!(&bytes[..5000], &payload[..]);
        assert!(bytes[5000..8192].iter().all(|&b| b == 0));
        // Transition RO -> RW -> RO via mprotect.
        assert_eq!(rustic_mprotect(map0, 5000, PROT_READ | PROT_WRITE), 0);
        assert_eq!(mman::mapping_prot(map0), Some(PROT_READ | PROT_WRITE));
        assert_eq!(rustic_mprotect(map0, 5000, PROT_READ), 0);
        assert_eq!(mman::mapping_prot(map0), Some(PROT_READ));
        assert_eq!(rustic_munmap(map0, 5000), 0);
    }

    // Page-aligned offset 4096 mapping: exact trailing 904 bytes + zero-filled tail.
    let map4k = rustic_mmap(ptr::null_mut(), 904, PROT_READ, MAP_PRIVATE, fd, 4096);
    assert!(!mman::is_map_failed(map4k));
    // SAFETY: `map4k` owns 1 full page (4096 bytes) returned by `rustic_mmap`.
    unsafe {
        let bytes = core::slice::from_raw_parts(map4k.cast::<u8>(), 4096);
        assert_eq!(&bytes[..904], &payload[4096..5000]);
        assert!(bytes[904..4096].iter().all(|&b| b == 0));
        assert_eq!(rustic_munmap(map4k, 904), 0);
    }

    posix::with_host_posix(|st| {
        st.close(&mut bus, fd).unwrap();
        st.close(&mut bus, wo_fd).unwrap();
    });
    assert_eq!(mman::active_mapping_count(), 0);
}

#[test]
fn pthread_create_join_propagates_retval_and_rejects_invalid_or_double_join() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());

    extern "C" fn triple_plus_one(arg: *mut c_void) -> *mut c_void {
        let x = arg as usize;
        (x * 3 + 1) as *mut c_void
    }

    let mut tid: pthread_t = 0;
    let mut retval: *mut c_void = ptr::null_mut();

    // SAFETY: Valid pointers and pure integer-cast worker routine.
    unsafe {
        // Null thread out-pointer rejected.
        assert_eq!(
            rustic_pthread_create(
                ptr::null_mut(),
                ptr::null(),
                triple_plus_one,
                ptr::null_mut()
            ),
            EINVAL
        );

        assert_eq!(
            rustic_pthread_create(
                &mut tid,
                ptr::null(),
                triple_plus_one,
                14usize as *mut c_void
            ),
            0
        );
        assert_ne!(tid, 0);
        assert_eq!(pthread::active_pthread_count(), 1);

        assert_eq!(rustic_pthread_join(tid, &mut retval), 0);
        assert_eq!(retval as usize, 43);
        assert_eq!(pthread::active_pthread_count(), 0);

        // Double join and invalid thread IDs rejected with EINVAL.
        assert_eq!(rustic_pthread_join(tid, ptr::null_mut()), EINVAL);
        assert_eq!(rustic_pthread_join(0, ptr::null_mut()), EINVAL);
        assert_eq!(rustic_pthread_join(999_999, ptr::null_mut()), EINVAL);

        // Null retval out-pointer accepted cleanly.
        let mut tid2: pthread_t = 0;
        assert_eq!(
            rustic_pthread_create(
                &mut tid2,
                ptr::null(),
                triple_plus_one,
                5usize as *mut c_void
            ),
            0
        );
        assert_ne!(tid2, tid);
        assert_eq!(rustic_pthread_join(tid2, ptr::null_mut()), 0);
        assert_eq!(pthread::active_pthread_count(), 0);
    }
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
