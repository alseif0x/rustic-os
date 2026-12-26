// SPDX-License-Identifier: Apache-2.0
use super::super::application::{self, Error};
use super::{Exit, Manager, Memory, State};
use alloc::vec::Vec;
use rustic_abi::{application as abi, thread as thread_abi};
use sha2::{Digest, Sha256};

static ELF: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/sdk-probe.elf"
));
static MANIFEST: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/app.manifest"
));

pub(super) fn verify(manager: &mut Manager, memory: &mut Memory) {
    let before = memory.free_frames();
    for (offset, expected) in [
        (0, abi::Error::Magic),
        (8, abi::Error::Version),
        (12, abi::Error::Abi),
        (16, abi::Error::Ipc),
        (32, abi::Error::Identity),
        (64, abi::Error::Executable),
        (31, abi::Error::Capabilities),
    ] {
        let mut bad = [0; abi::SIZE];
        bad.copy_from_slice(MANIFEST);
        bad[offset] = 255;
        assert!(
            matches!(application::launch(manager, memory, &bad, "sdk-probe.elf", ELF, abi::KNOWN), Err(Error::Manifest(e)) if e == expected)
        );
    }
    assert!(matches!(
        application::launch(
            manager,
            memory,
            &MANIFEST[..127],
            "sdk-probe.elf",
            ELF,
            abi::KNOWN
        ),
        Err(Error::Manifest(abi::Error::Length))
    ));
    assert!(matches!(
        application::launch(manager, memory, MANIFEST, "other.elf", ELF, abi::KNOWN),
        Err(Error::Executable)
    ));
    assert!(matches!(
        application::launch(manager, memory, MANIFEST, "sdk-probe.elf", ELF, 0),
        Err(Error::Denied)
    ));
    let pids_before: Vec<_> = (0..rustic_kernel::process::lifecycle::CAPACITY)
        .map(|slot| manager.table.pid_at(slot))
        .collect();
    let mut mismatched = [0; abi::SIZE];
    mismatched.copy_from_slice(MANIFEST);
    mismatched[96] ^= 1;
    assert!(matches!(
        application::launch(
            manager,
            memory,
            &mismatched,
            "sdk-probe.elf",
            ELF,
            abi::KNOWN
        ),
        Err(Error::ArtifactDigest)
    ));
    assert_eq!(memory.free_frames(), before);
    let pids_after: Vec<_> = (0..rustic_kernel::process::lifecycle::CAPACITY)
        .map(|slot| manager.table.pid_at(slot))
        .collect();
    assert_eq!(pids_after, pids_before);
    let mut empty_elf_manifest = [0; abi::SIZE];
    empty_elf_manifest.copy_from_slice(MANIFEST);
    empty_elf_manifest[96..128].copy_from_slice(&Sha256::digest([]));
    assert!(matches!(
        application::launch(
            manager,
            memory,
            &empty_elf_manifest,
            "sdk-probe.elf",
            &[],
            abi::KNOWN
        ),
        Err(Error::Process(super::super::Error::Elf(_)))
    ));
    assert_eq!(memory.free_frames(), before);
    let a =
        application::launch(manager, memory, MANIFEST, "sdk-probe.elf", ELF, abi::KNOWN).unwrap();
    let b =
        application::launch(manager, memory, MANIFEST, "sdk-probe.elf", ELF, abi::KNOWN).unwrap();
    let peak_frames = before - memory.free_frames();
    // Actual authority comes from these trusted launcher operations, never the manifest.
    let (ha, hb) = manager.connect(a, b).unwrap();
    manager.bootstrap(a, [ha, 0, b.0]);
    manager.bootstrap(b, [hb, 1, a.0]);
    // Covers IPC exchange, 64 KiB VMO+SharedRing streaming, 2-worker TLS + futex/Mutex/Condvar
    // threads, monotonic/RTC time, and the bounded-memory + global-allocator phase in each app.
    let mut idle_ticks = 0u32;
    for _ in 0..16384 {
        if [a, b]
            .iter()
            .all(|pid| matches!(manager.state(*pid).unwrap(), State::Exited(_)))
        {
            break;
        }
        if manager.step(memory).unwrap().is_none() {
            idle_ticks += 1;
            assert!(idle_ticks <= 200, "sdk-probe deadlocked in timed wait");
            let _ = crate::arch::interrupts::wait_next_tick();
        }
    }
    for pid in [a, b] {
        assert_eq!(manager.state(pid).unwrap(), State::Exited(Exit::Code(0)));
    }
    let spawned_workers = {
        let process_a = manager.process(a).unwrap();
        assert_eq!(
            process_a.threads.len(),
            1,
            "all worker thread TCBs must be joined before exit"
        );
        assert_eq!(
            process_a.thread_stacks.active_count(),
            0,
            "all worker stack slots must be reclaimed on join"
        );
        process_a.next_tid - (thread_abi::MAIN_TID + 1)
    };
    assert_eq!(spawned_workers, 3);
    let mut summary = None;
    for pid in [a, b] {
        let process = manager.process(pid).unwrap();
        // The exchange marker first, the bounded memory summary last.
        assert_eq!(process.reports, 2);
        let heap = memory_summary(process.last_report);
        assert_eq!(*summary.get_or_insert(heap), heap);
        assert_eq!(manager.wait(memory, pid).unwrap(), Some(Exit::Code(0)));
    }
    let heap = summary.expect("memory summary from both applications");
    assert_eq!(manager.broker.counts(), (0, 0));
    assert_eq!(manager.vmos.live_counts(), (0, 0, 0));

    // Exercise privileged Ring-3 Intel VT-x hypervisor syscalls (`52..=56`) with
    // explicit `allow_device` capability, verifying zero frame/VMO/VM leaks on exit.
    let vmm =
        application::launch(manager, memory, MANIFEST, "sdk-probe.elf", ELF, abi::KNOWN).unwrap();
    manager.grant_device_cap(vmm).unwrap();
    manager.bootstrap(vmm, [0, 2, 0]);
    for _ in 0..4096 {
        if matches!(manager.state(vmm).unwrap(), State::Exited(_)) {
            break;
        }
        assert!(manager.step(memory).unwrap().is_some());
    }
    assert_eq!(manager.state(vmm).unwrap(), State::Exited(Exit::Code(0)));
    let vmm_report = manager.process(vmm).unwrap().last_report;
    let vmx_supported = crate::arch::vmx::is_supported();
    if vmx_supported {
        assert_eq!(vmm_report, 0x56_CAFE, "Ring-3 VT-x guest report mismatch");
    } else {
        assert_eq!(
            vmm_report, 0x5600_0000,
            "Ring-3 VT-x non-VMX fallback mismatch"
        );
    }
    assert_eq!(manager.wait(memory, vmm).unwrap(), Some(Exit::Code(0)));
    assert_eq!(manager.vms.live_count(), 0);
    assert_eq!(manager.vmos.live_counts(), (0, 0, 0));

    // Both applications and the Ring-3 VMM released all VMO, VM, thread-stack, and heap pages.
    assert_eq!(memory.free_frames(), before);
    let mut serial = crate::arch::Serial::take().unwrap();
    use core::fmt::Write;
    writeln!(
        serial,
        "RUSTIC VMX_RING3 supported={} report=0x{vmm_report:x} reclaimed=1 free_before={before} free_after={}",
        u8::from(vmx_supported),
        memory.free_frames()
    )
    .unwrap();
    writeln!(serial, "RUSTIC SDK verified=1 ring=3 applications=2 exchanges=4 admission_rejected=12 parameters_rejected=4 reports=4 reclaimed=1 vmo=1 vmo_quota=1 ring_bytes=65536 threads={spawned_workers} futex=1 rtc=1 elf_bytes={} peak_frames={peak_frames} heap_limit={} heap_peak_pages={} heap_peak_bytes={} heap_full=1 heap_reuse=1 heap_zeroed=1 heap_guarded=1 heap_final_pages=0 free_before={before} free_after={}", ELF.len(), heap.limit, heap.peak_pages, heap.peak_bytes, memory.free_frames()).unwrap();
    serial.flush();
}

/// Bounded dynamic-memory facts the guest observed for itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Summary {
    limit: u64,
    peak_pages: u64,
    peak_bytes: u64,
}

/// Decodes one packed report word; the layout is documented in
/// `apps/sdk-probe/src/heap.rs` and is not an ABI.
fn memory_summary(report: u64) -> Summary {
    assert_eq!(report >> 56, 0x48, "memory summary tag");
    assert_eq!(report >> 24 & 0xff, 0, "user pages still mapped at exit");
    assert_eq!(
        report & 0x3f,
        0x3f,
        "over-limit growth refused, block reused, fresh pages zeroed, foreign unmap refused, global alloc verified, VMO quota enforced"
    );
    let summary = Summary {
        limit: report >> 40 & 0xffff,
        peak_pages: report >> 32 & 0xff,
        peak_bytes: report >> 6 & 0x3_ffff,
    };
    assert!(summary.peak_pages > 1, "the heap never grew");
    assert!(summary.limit >= summary.peak_pages, "peak above the limit");
    assert!(summary.peak_bytes > 0, "no bytes were allocated");
    summary
}
