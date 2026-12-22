// SPDX-License-Identifier: Apache-2.0
//! Multi-threaded execution and per-thread `IA32_FS_BASE` TLS verification in Ring 3.
use core::sync::atomic::{AtomicU64, Ordering};
use rustic_sdk::thread::{self, Error, abi};

const WORKER1_ARG: u64 = 10;
const WORKER2_ARG: u64 = 20;
const ITERATIONS: u64 = 8;

const MAIN_TLS_MAGIC: u64 = 0x9999_aaaa_bbbb_cccc;
const WORKER1_TLS_MAGIC: u64 = 0x1111_2222_3333_4444;
const WORKER2_TLS_MAGIC: u64 = 0x5555_6666_7777_8888;

const WORKER1_EXIT: u64 = 0x100 + WORKER1_ARG + 1;
const WORKER2_EXIT: u64 = 0x100 + WORKER2_ARG + 2;

static SHARED_COUNTER: AtomicU64 = AtomicU64::new(0);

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
    thread::exit(0x100 + arg + slot)
}

pub(super) fn run() -> Result<(), u64> {
    SHARED_COUNTER.store(0, Ordering::Release);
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

    let code1 = h1.join().map_err(|_| 39u64)?;
    let code2 = h2.join().map_err(|_| 40u64)?;
    if code1 != WORKER1_EXIT || code2 != WORKER2_EXIT {
        return Err(41);
    }
    let expected_sum = ITERATIONS * (WORKER1_ARG + WORKER2_ARG);
    if SHARED_COUNTER.load(Ordering::Acquire) != expected_sum {
        return Err(42);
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
    Ok(())
}
