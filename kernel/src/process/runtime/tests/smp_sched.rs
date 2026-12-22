// SPDX-License-Identifier: Apache-2.0
//! Live M7.3 multi-core SMP scheduler verification inside `BootMode::Ok`.
//!
//! Launches two `sdk-probe` Ring-3 applications (6 concurrent user threads total,
//! exercising IPC, shared VMOs, per-thread TLS, futex `Mutex`/`Condvar`, RTC/TSC,
//! and heap growth) on the true SMP scheduler across BSP (CPU 0) and AP (CPU 1),
//! proving genuine simultaneous Ring-3 execution (`max_concurrent_user >= 2`,
//! `bsp_slices > 0`, `ap_slices > 0`) and zero leaked frames after AP parking.
use super::super::{application, smp_sched};
use super::{Exit, Manager, Memory, State};
use crate::arch::{Serial, smp};
use core::fmt::Write;
use rustic_abi::{application as abi, thread as thread_abi};

static ELF: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/sdk-probe.elf"
));
static MANIFEST: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/app.manifest"
));

pub(super) fn verify(manager: &mut Manager, memory: &mut Memory) {
    assert!(
        smp::online_cpus() >= 2,
        "SMP scheduler verification requires at least 2 online CPUs"
    );
    let before = memory.free_frames();

    // Launch two Ring-3 compute spinners (`arg0 = 1` -> `.Lspin`) so both CPUs
    // genuinely overlap in Ring 3, plus two full multi-threaded `sdk-probe` apps!
    let c0 = manager
        .create(memory, super::image(false), [1, 0, 111])
        .unwrap();
    let c1 = manager
        .create(memory, super::image(true), [1, 0, 222])
        .unwrap();
    let a =
        application::launch(manager, memory, MANIFEST, "sdk-probe.elf", ELF, abi::KNOWN).unwrap();
    let b =
        application::launch(manager, memory, MANIFEST, "sdk-probe.elf", ELF, abi::KNOWN).unwrap();
    let (ha, hb) = manager.connect(a, b).unwrap();
    manager.bootstrap(a, [ha, 0, b.0]);
    manager.bootstrap(b, [hb, 1, a.0]);

    let stats = smp_sched::run_until(manager, memory, |mgr| {
        let probes_done = [a, b]
            .iter()
            .all(|pid| matches!(mgr.state(*pid), Ok(State::Exited(_))));
        let fixtures_ran = [c0, c1]
            .iter()
            .all(|pid| mgr.process(*pid).is_ok_and(|p| p.preemptions >= 2));
        probes_done && fixtures_ran
    });

    for (pid, expected_workers) in [(a, 2), (b, 0)] {
        assert_eq!(
            manager.state(pid).unwrap(),
            State::Exited(Exit::Code(0)),
            "SMP sdk-probe exited abnormally"
        );
        let process = manager.process(pid).unwrap();
        assert_eq!(process.threads.len(), 1);
        assert_eq!(process.thread_stacks.active_count(), 0);
        assert_eq!(
            process.next_tid - (thread_abi::MAIN_TID + 1),
            expected_workers
        );
        assert_eq!(manager.wait(memory, pid).unwrap(), Some(Exit::Code(0)));
    }
    for pid in [c0, c1] {
        if !matches!(manager.state(pid).unwrap(), State::Exited(_)) {
            manager.kill(pid).unwrap();
        }
        assert_eq!(manager.wait(memory, pid).unwrap(), Some(Exit::Killed));
    }

    assert_eq!(manager.broker.counts(), (0, 0));
    assert_eq!(manager.vmos.live_counts(), (0, 0, 0));
    assert_eq!(
        memory.free_frames(),
        before,
        "SMP scheduler leaked physical frames"
    );
    assert!(
        stats.bsp_slices > 0 && stats.ap_slices > 0,
        "expected both BSP and AP to execute Ring-3 slices: {stats:?}"
    );
    assert!(
        stats.max_concurrent_user >= 2,
        "expected simultaneous Ring-3 execution on >= 2 CPUs: {stats:?}"
    );
    assert!(
        stats.lapic_timer_ticks > 0,
        "expected AP periodic LAPIC timer preemption ticks: {stats:?}"
    );

    let mut serial = Serial::take().expect("smp_sched diagnostic owner");
    writeln!(
        serial,
        "RUSTIC SMP_SCHED verified=1 cpus={} bsp_slices={} ap_slices={} max_concurrent_user={} lapic_ticks={} resched_ipis={} reclaimed=1 free_before={before} free_after={}",
        stats.online_cpus,
        stats.bsp_slices,
        stats.ap_slices,
        stats.max_concurrent_user,
        stats.lapic_timer_ticks,
        stats.resched_ipis,
        memory.free_frames()
    )
    .unwrap();
    serial.flush();
}
