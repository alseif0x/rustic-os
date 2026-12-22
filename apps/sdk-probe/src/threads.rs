// SPDX-License-Identifier: Apache-2.0
//! Multi-threaded execution, `IA32_FS_BASE` TLS, monotonic/RTC time, and futex sync verification in Ring 3.
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rustic_sdk::{
    sync::{Condvar, Mutex},
    thread::{self, Error, abi},
    time,
};

const WORKER1_ARG: u64 = 10;
const WORKER2_ARG: u64 = 20;
const ITERATIONS: u64 = 8;

const MAIN_TLS_MAGIC: u64 = 0x9999_aaaa_bbbb_cccc;
const WORKER1_TLS_MAGIC: u64 = 0x1111_2222_3333_4444;
const WORKER2_TLS_MAGIC: u64 = 0x5555_6666_7777_8888;

const WORKER1_EXIT: u64 = 0x100 + WORKER1_ARG + 1;
const WORKER2_EXIT: u64 = 0x100 + WORKER2_ARG + 2;
const FUTEX_WORKERS: u64 = 2;
const FUTEX_ITERS: u64 = 32;
/// 2025-01-01T00:00:00Z in nanoseconds (sanity floor for hardware CMOS RTC).
const MIN_VALID_WALL_NS: u64 = 1_735_689_600 * time::NANOS_PER_SEC;

static SHARED_COUNTER: AtomicU64 = AtomicU64::new(0);
static MUTEX_STATE: Mutex<(u64, u64)> = Mutex::new((0, 0));
static START_GATE: Condvar = Condvar::new();
static READY_COUNT: AtomicU32 = AtomicU32::new(0);
static GO_FLAG: Mutex<bool> = Mutex::new(false);

#[repr(C, align(16))]
struct TlsBlock {
    magic: u64,
    slot_id: u64,
}

/// Read the 64-bit word at `fs:[0]`.
///
/// # Safety
/// The calling thread's `IA32_FS_BASE` must point to a live, readable,
/// 8-byte-aligned `TlsBlock` in user memory.
unsafe fn read_fs_magic() -> u64 {
    let value: u64;
    // SAFETY: Caller guarantees `IA32_FS_BASE` points to a live `TlsBlock`.
    unsafe {
        core::arch::asm!(
            "mov {}, qword ptr fs:[0]",
            out(reg) value,
            options(nostack, readonly, preserves_flags),
        );
    }
    value
}

/// Read the 64-bit word at `fs:[8]`.
///
/// # Safety
/// The calling thread's `IA32_FS_BASE` must point to a live, readable,
/// 8-byte-aligned `TlsBlock` in user memory.
unsafe fn read_fs_slot() -> u64 {
    let value: u64;
    // SAFETY: Caller guarantees `IA32_FS_BASE + 8` points to a live `u64`.
    unsafe {
        core::arch::asm!(
            "mov {}, qword ptr fs:[8]",
            out(reg) value,
            options(nostack, readonly, preserves_flags),
        );
    }
    value
}

extern "C" fn worker_entry(arg: u64) -> ! {
    if thread::id() == abi::MAIN_TID {
        thread::exit(0xbad1);
    }
    let (expected_magic, expected_slot) = match arg {
        WORKER1_ARG => (WORKER1_TLS_MAGIC, 1u64),
        WORKER2_ARG => (WORKER2_TLS_MAGIC, 2u64),
        _ => thread::exit(0xbad2),
    };
    // SAFETY: Main thread passed `&tls1` / `&tls2` via `FS_BASE` and keeps both
    // stack allocations live until after `join()` completes.
    let magic = unsafe { read_fs_magic() };
    // SAFETY: Same live `TlsBlock` invariant as `read_fs_magic`.
    let slot = unsafe { read_fs_slot() };
    if magic != expected_magic || slot != expected_slot {
        thread::exit(0xbad3);
    }
    // Non-canonical and kernel FS_BASE updates must be refused without changing TLS.
    if thread::set_fs_base(0xffff_8000_0000_0000) != Err(Error::Address) {
        thread::exit(0xbad4);
    }
    for _ in 0..ITERATIONS {
        SHARED_COUNTER.fetch_add(arg, Ordering::AcqRel);
        thread::yield_now();
        // SAFETY: `TlsBlock` remains live; verify FS_BASE survived sibling switches.
        if unsafe { read_fs_magic() } != expected_magic {
            thread::exit(0xbad5);
        }
    }
    // Phase 2: Condvar start barrier + futex-backed Mutex contended updates.
    {
        let guard = GO_FLAG.lock();
        READY_COUNT.fetch_add(1, Ordering::Release);
        let _ = thread::futex_wake(&READY_COUNT, 1);
        let _guard = START_GATE.wait_while(guard, |go| !*go);
    }
    for _ in 0..FUTEX_ITERS {
        let mut guard = MUTEX_STATE.lock();
        guard.0 += 1;
        guard.1 += expected_slot;
        drop(guard);
        thread::yield_now();
    }
    thread::exit(0x100 + arg + slot)
}

pub(super) fn run() -> Result<(), u64> {
    verify_time_and_futex_basics()?;

    SHARED_COUNTER.store(0, Ordering::Release);
    READY_COUNT.store(0, Ordering::Release);
    *GO_FLAG.lock() = false;
    *MUTEX_STATE.lock() = (0, 0);
    let main_tid = thread::id();
    if main_tid != abi::MAIN_TID {
        return Err(30);
    }

    // Kernel, non-canonical, and null-guard addresses must be refused.
    for bad in [100u64, 1u64 << 47, 0xffff_8000_0000_0000] {
        if thread::set_fs_base(bad) != Err(Error::Address) {
            return Err(31);
        }
    }
    if thread::spawn(worker_entry, WORKER1_ARG, 0xffff_8000_0000_0000).err() != Some(Error::Address)
    {
        return Err(32);
    }

    let main_tls = TlsBlock {
        magic: MAIN_TLS_MAGIC,
        slot_id: 0,
    };
    let tls1 = TlsBlock {
        magic: WORKER1_TLS_MAGIC,
        slot_id: 1,
    };
    let tls2 = TlsBlock {
        magic: WORKER2_TLS_MAGIC,
        slot_id: 2,
    };

    thread::set_fs_base(&raw const main_tls as u64).map_err(|_| 33u64)?;
    // SAFETY: `main_tls` lives on this stack frame until after `set_fs_base(0)`.
    if unsafe { read_fs_magic() } != MAIN_TLS_MAGIC {
        return Err(34);
    }

    let h1 = thread::spawn(worker_entry, WORKER1_ARG, &raw const tls1 as u64).map_err(|_| 35u64)?;
    let h2 = thread::spawn(worker_entry, WORKER2_ARG, &raw const tls2 as u64).map_err(|_| 36u64)?;
    if h1.tid() == main_tid || h2.tid() == main_tid || h1.tid() == h2.tid() {
        return Err(37);
    }

    // Yield once while workers run, then confirm main thread's FS_BASE is intact.
    thread::yield_now();
    // SAFETY: `main_tls` remains live on this stack frame.
    if unsafe { read_fs_magic() } != MAIN_TLS_MAGIC {
        return Err(38);
    }

    // Wait for both workers to finish TLS phase and reach the Condvar barrier, then release them.
    loop {
        let ready = READY_COUNT.load(Ordering::Acquire);
        if ready >= FUTEX_WORKERS as u32 {
            break;
        }
        let _ = thread::futex_wait(&READY_COUNT, ready, 50 * time::NANOS_PER_MILLI);
    }
    thread::yield_now();
    {
        let mut go = GO_FLAG.lock();
        *go = true;
    }
    START_GATE.notify_all();

    let code1 = h1.join().map_err(|_| 39u64)?;
    let code2 = h2.join().map_err(|_| 40u64)?;
    if code1 != WORKER1_EXIT || code2 != WORKER2_EXIT {
        return Err(41);
    }
    let expected_sum = ITERATIONS * (WORKER1_ARG + WORKER2_ARG);
    if SHARED_COUNTER.load(Ordering::Acquire) != expected_sum {
        return Err(42);
    }
    let final_state = *MUTEX_STATE.lock();
    if final_state != (FUTEX_WORKERS * FUTEX_ITERS, (1 + 2) * FUTEX_ITERS) {
        return Err(56);
    }
    // SAFETY: `main_tls` remains live on this stack frame.
    if unsafe { read_fs_magic() } != MAIN_TLS_MAGIC {
        return Err(43);
    }
    thread::set_fs_base(0).map_err(|_| 44u64)?;
    // Keep stack TLS blocks live past both joins and `set_fs_base(0)`.
    core::hint::black_box(&tls1);
    core::hint::black_box(&tls2);
    core::hint::black_box(&main_tls);
    verify_rustic_std()?;
    Ok(())
}

/// Verifies the M8.2 `rustic-std` PAL runtime live in Ring 3:
/// `Instant`/`SystemTime`, `thread::spawn` returning a typed `JoinHandle<u64>`,
/// `thread::sleep`, `Arc`, `RwLock`, `Barrier`, `OnceLock`, `io::Cursor`, and `Ipv4Addr`.
fn verify_rustic_std() -> Result<(), u64> {
    use alloc::vec::Vec;
    use rustic_std::{
        io::{Cursor, Read, Seek, SeekFrom, Write},
        net::{Ipv4Addr, SocketAddrV4},
        sync::{Arc, Barrier, OnceLock, RwLock},
        thread as std_thread,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    let start = Instant::now();
    std_thread::sleep(Duration::from_millis(2));
    let elapsed = start.elapsed();
    if elapsed.is_zero() {
        return Err(60);
    }

    let now = SystemTime::now();
    let since_epoch = now.duration_since(UNIX_EPOCH).map_err(|_| 61u64)?;
    if since_epoch.as_secs() < 1_735_689_600 {
        return Err(62);
    }

    let barrier = Arc::new(Barrier::new(2));
    let rw = Arc::new(RwLock::new(10u64));
    let once = Arc::new(OnceLock::<u64>::new());

    let b_worker = Arc::clone(&barrier);
    let rw_worker = Arc::clone(&rw);
    let once_worker = Arc::clone(&once);
    let main_tid = std_thread::current_id();

    let handle = std_thread::spawn(move || -> u64 {
        let worker_tid = std_thread::current_id();
        if worker_tid == main_tid {
            return 0;
        }
        let init_val = *once_worker.get_or_init(|| 0x57d0);
        let initial_read = *rw_worker.read();
        let res1 = b_worker.wait();
        let res2 = b_worker.wait();
        let updated = *rw_worker.read();
        let leader_bits = u64::from(res1.is_leader()) + u64::from(res2.is_leader());
        init_val + initial_read + updated + leader_bits
    })
    .map_err(|_| 63u64)?;

    let main_once = *once.get_or_init(|| 0x57d0);
    let main_res1 = barrier.wait();
    {
        let mut w = rw.write();
        *w += 32;
    }
    let main_res2 = barrier.wait();

    let worker_sum = handle.join().map_err(|_| 64u64)?;
    let main_leaders = u64::from(main_res1.is_leader()) + u64::from(main_res2.is_leader());
    // Both generations must have exactly 1 leader total (2 across main + worker).
    let expected_sum = 0x57d0 + 10 + 42 + (2 - main_leaders);
    if main_once != 0x57d0 || worker_sum != expected_sum {
        return Err(65);
    }

    let mut cursor = Cursor::new(Vec::<u8>::new());
    cursor.write_all(b"rustic-std").map_err(|_| 66u64)?;
    cursor.seek(SeekFrom::Start(0)).map_err(|_| 67u64)?;
    let mut buf = [0u8; 10];
    cursor.read_exact(&mut buf).map_err(|_| 68u64)?;
    if &buf != b"rustic-std" {
        return Err(69);
    }

    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080);
    if !addr.ip().is_loopback() || addr.port() != 8080 {
        return Err(70);
    }

    // M13.2 (Gate G1): Exercise `rustic_std::poll::Poll` non-blocking readiness multiplexing.
    {
        use rustic_std::poll::{Events, Interest, Poll, Source, Token};
        struct ReadyFlag(bool);
        impl Source for ReadyFlag {
            fn readiness(&self) -> (bool, bool) {
                (self.0, true)
            }
        }
        let mut poll = Poll::new();
        let tok = Token(42);
        poll.register(tok, Interest::READABLE | Interest::WRITABLE)
            .map_err(|_| 71u64)?;
        let src = ReadyFlag(true);
        let mut events = Events::with_capacity(4);
        let ready = poll
            .poll(&mut events, &[(tok, &src)], Some(Duration::ZERO))
            .map_err(|_| 72u64)?;
        if ready != 1
            || !events
                .iter()
                .next()
                .is_some_and(|e| e.token() == tok && e.is_readable() && e.is_writable())
        {
            return Err(73);
        }
    }
    Ok(())
}

fn verify_time_and_futex_basics() -> Result<(), u64> {
    // 1. High-res monotonic TSC clock must be non-zero and monotonically non-decreasing.
    let t0 = time::monotonic_ns();
    for _ in 0..64 {
        core::hint::spin_loop();
    }
    let t1 = time::monotonic_ns();
    if t0 == 0 || t1 < t0 {
        return Err(45);
    }

    // 2. Real hardware CMOS RTC wall clock must report a modern UTC timestamp (>= 2025).
    let wall0 = time::wall_ns();
    let wall1 = time::wall_ns();
    if wall0 < MIN_VALID_WALL_NS || wall1 < wall0 {
        return Err(46);
    }

    // 3. Futex address validation, mismatch (Busy), and bounded timeout (WouldBlock).
    for bad in [0u64, 4097, 0xffff_8000_0000_0000] {
        if thread::futex_wait_raw(bad, 0, 0) != Err(Error::Address) {
            return Err(47);
        }
    }
    let atom = AtomicU32::new(7);
    if thread::futex_wait(&atom, 6, 0) != Err(Error::Busy) {
        return Err(48);
    }
    let before_to = time::monotonic_ns();
    if thread::futex_wait(&atom, 7, 5 * time::NANOS_PER_MILLI) != Err(Error::WouldBlock) {
        return Err(49);
    }
    if time::monotonic_ns() < before_to {
        return Err(50);
    }
    Ok(())
}
