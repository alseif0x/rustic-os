// SPDX-License-Identifier: Apache-2.0
use rustic_rusticfs::{MemoryBlockDevice, RusticFs};
use rustic_std::{
    fs::{self, FsTransport},
    io::{Cursor, ErrorKind, Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, format_ipv4, parse_ipv4},
    sync::{Arc, Barrier, OnceLock, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use rustic_vfs::{
    CapabilityRoot, ClientId, Fd, OpenFlags, RusticFsBackend, Vfs, VfsError, VfsRights,
};

struct MemoryVfsTransport {
    vfs: Vfs,
    client: ClientId,
}

impl MemoryVfsTransport {
    fn new(rights: VfsRights) -> Self {
        let dev = MemoryBlockDevice::new(512);
        let fs = RusticFs::format(dev, 512).unwrap();
        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(RusticFsBackend::new(fs))).unwrap();
        let client = ClientId(1);
        vfs.register_client(client, CapabilityRoot::new("/", rights).unwrap())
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

#[test]
fn instant_and_system_time_arithmetic_and_ordering() {
    let t0 = Instant::now();
    let t1 = Instant::now();
    assert!(t1 >= t0);
    assert!(t1.checked_duration_since(t0).is_some());
    assert!(t0.checked_duration_since(t1).is_none() || t0 == t1);
    let later = t0.checked_add(Duration::from_millis(250)).unwrap();
    assert_eq!(later.duration_since(t0), Duration::from_millis(250));
    assert_eq!(later.checked_sub(Duration::from_millis(250)), Some(t0));

    let now = SystemTime::now();
    let since_epoch = now.duration_since(UNIX_EPOCH).unwrap();
    assert!(since_epoch.as_secs() > 1_700_000_000);
    let future = now.checked_add(Duration::from_secs(60)).unwrap();
    assert_eq!(future.duration_since(now).unwrap(), Duration::from_secs(60));
    assert_eq!(
        now.duration_since(future).unwrap_err().duration(),
        Duration::from_secs(60)
    );
}

#[test]
fn rwlock_barrier_and_once_lock_enforce_synchronization_contracts() {
    let lock = Arc::new(RwLock::new(10u64));
    {
        let r1 = lock.read();
        let r2 = lock.try_read().expect("concurrent readers allowed");
        assert_eq!((*r1, *r2), (10, 10));
        assert!(lock.try_write().is_none(), "writer must wait for readers");
    }
    {
        let mut w = lock.write();
        assert!(lock.try_read().is_none(), "readers must wait for writer");
        assert!(lock.try_write().is_none(), "second writer blocked");
        *w = 42;
    }
    assert_eq!(*lock.read(), 42);

    let barrier = Barrier::new(1);
    assert!(barrier.wait().is_leader());

    let once = OnceLock::new();
    assert_eq!(once.get(), None);
    assert_eq!(once.set(7u32), Ok(()));
    assert_eq!(once.set(9u32), Err(9u32));
    assert_eq!(once.get(), Some(&7u32));
    assert_eq!(*once.get_or_init(|| 99u32), 7u32);
}

#[test]
fn cursor_and_capability_scoped_fs_round_trip_and_deny_writes_when_readonly() {
    let mut cur = Cursor::new(Vec::new());
    cur.write_all(b"rustic-std").unwrap();
    cur.seek(SeekFrom::Start(7)).unwrap();
    let mut tail = [0u8; 3];
    cur.read_exact(&mut tail).unwrap();
    assert_eq!(&tail, b"std");

    let mut rw = MemoryVfsTransport::new(VfsRights::ALL);
    fs::create_dir(&mut rw, "/work").unwrap();
    fs::write(&mut rw, "/work/std.txt", b"hello std\n").unwrap();
    assert_eq!(
        fs::read_to_string(&mut rw, "/work/std.txt").unwrap(),
        "hello std\n"
    );
    let meta = fs::metadata(&mut rw, "/work/std.txt").unwrap();
    assert!(meta.is_file() && meta.len() == 10);
    assert_eq!(fs::read_dir(&mut rw, "/work").unwrap().len(), 1);
    fs::remove_file(&mut rw, "/work/std.txt").unwrap();
    assert_eq!(
        fs::read(&mut rw, "/work/std.txt").unwrap_err().kind(),
        ErrorKind::NotFound
    );

    let mut ro = MemoryVfsTransport::new(VfsRights::READ);
    assert_eq!(
        fs::write(&mut ro, "/denied.txt", b"x").unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
}

#[test]
fn ipv4_parsing_and_formatting() {
    assert_eq!(parse_ipv4("10.0.2.15"), Some(Ipv4Addr::new(10, 0, 2, 15)));
    assert_eq!(parse_ipv4("256.0.0.1"), None);
    assert_eq!(parse_ipv4("10.0.2"), None);
    assert_eq!(format_ipv4(Ipv4Addr::new(127, 0, 0, 1)), "127.0.0.1");
}
