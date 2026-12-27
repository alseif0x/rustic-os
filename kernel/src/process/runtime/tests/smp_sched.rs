// SPDX-License-Identifier: Apache-2.0
//! Live multi-core SMP scheduler, fine-grained ordered locking (`M48`), and
//! per-CPU idle `HLT` + targeted `VECTOR_RESCHED` IPI verification inside `BootMode::Ok`.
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

    // Phase 1: Two Ring-3 compute spinners (`arg0 = 1` -> `.Lspin`) saturating both
    // BSP and AP simultaneously, proving genuine dual-core Ring-3 parallelism and
    // AP periodic LAPIC timer preemption.
    let c0 = manager
        .create(memory, super::image(false), [1, 0, 111])
        .unwrap();
    let c1 = manager
        .create(memory, super::image(true), [1, 0, 222])
        .unwrap();

    let p1 = smp_sched::run_until(manager, memory, |mgr| {
        [c0, c1]
            .iter()
            .all(|pid| mgr.process(*pid).is_ok_and(|p| p.preemptions >= 2))
    });

    for pid in [c0, c1] {
        if !matches!(manager.state(pid).unwrap(), State::Exited(_)) {
            manager.kill(pid).unwrap();
        }
        assert_eq!(manager.wait(memory, pid).unwrap(), Some(Exit::Killed));
    }

    // Phase 2: Two full multi-threaded `sdk-probe` apps (6 user threads total,
    // exercising IPC, shared VMOs, TLS, futex Mutex/Condvar, RTC/TSC fast-path
    // syscalls, and heap growth) without compute spinners so idle CPUs halt in
    // `HLT` and wake cleanly via targeted `VECTOR_RESCHED` IPIs.
    let a =
        application::launch(manager, memory, MANIFEST, "sdk-probe.elf", ELF, abi::KNOWN).unwrap();
    let b =
        application::launch(manager, memory, MANIFEST, "sdk-probe.elf", ELF, abi::KNOWN).unwrap();
    let (ha, hb) = manager.connect(a, b).unwrap();
    manager.bootstrap(a, [ha, 0, b.0]);
    manager.bootstrap(b, [hb, 1, a.0]);

    let p2 = smp_sched::run_until(manager, memory, |mgr| {
        [a, b]
            .iter()
            .all(|pid| matches!(mgr.state(*pid), Ok(State::Exited(_))))
    });

    for (pid, expected_workers) in [(a, 3), (b, 0)] {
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

    verify_unusable_stack_on_fast_path(manager, memory);

    let bsp_slices = p1.bsp_slices + p2.bsp_slices;
    let ap_slices = p1.ap_slices + p2.ap_slices;
    let max_concurrent_user = p1.max_concurrent_user.max(p2.max_concurrent_user);
    let lapic_timer_ticks = p1.lapic_timer_ticks + p2.lapic_timer_ticks;
    let resched_ipis = p1.resched_ipis + p2.resched_ipis;
    let idle_halts = p1.idle_halts + p2.idle_halts;
    let idle_wakes = p1.idle_wakes + p2.idle_wakes;
    let fast_syscalls = p1.fast_syscalls + p2.fast_syscalls;
    let lock_checks = p1.lock_checks + p2.lock_checks;
    let lock_violations = p1.lock_violations + p2.lock_violations;

    assert_eq!(manager.broker.counts(), (0, 0));
    assert_eq!(manager.vmos.live_counts(), (0, 0, 0));
    assert_eq!(
        memory.free_frames(),
        before,
        "SMP scheduler leaked physical frames"
    );
    assert!(
        bsp_slices > 0 && ap_slices > 0,
        "expected both BSP and AP to execute Ring-3 slices (bsp={bsp_slices}, ap={ap_slices})"
    );
    assert!(
        max_concurrent_user >= 2,
        "expected simultaneous Ring-3 execution on >= 2 CPUs ({max_concurrent_user})"
    );
    assert!(
        lapic_timer_ticks > 0,
        "expected AP periodic LAPIC timer preemption ticks ({lapic_timer_ticks})"
    );
    assert!(
        lock_checks > 0 && lock_violations == 0,
        "expected ordered fine-grained lock checks with zero violations ({lock_checks}/{lock_violations})"
    );
    assert!(
        fast_syscalls > 0,
        "expected lock-free fast-path syscalls ({fast_syscalls})"
    );
    assert!(
        idle_halts > 0,
        "expected per-CPU idle HLT parks during blocked waits ({idle_halts})"
    );

    let mut serial = Serial::take().expect("smp_sched diagnostic owner");
    writeln!(
        serial,
        "RUSTIC SMP_SCHED verified=1 cpus={} bsp_slices={bsp_slices} ap_slices={ap_slices} max_concurrent_user={max_concurrent_user} lapic_ticks={lapic_timer_ticks} resched_ipis={resched_ipis} fine_locks=1 lock_order_ok=1 lock_checks={lock_checks} fast_syscalls={fast_syscalls} idle_halts={idle_halts} idle_wakes={idle_wakes} reclaimed=1 free_before={before} free_after={}",
        p1.online_cpus,
        memory.free_frames()
    )
    .unwrap();
    serial.flush();
}

/// A zero-argument syscall issued with a stack pointer that can never be resumed must
/// terminate its own process. Re-entering Ring 3 with that frame trips the entry
/// assertion in `arch::interrupts::user::run`, which would take the whole kernel down.
fn verify_unusable_stack_on_fast_path(manager: &mut Manager, memory: &mut Memory) {
    for stack in [0, 4095, 1 << 47, u64::MAX] {
        let offender = manager
            .create(memory, super::image(false), [14, stack, 333])
            .unwrap();
        let bystander = manager
            .create(memory, super::image(true), [1, 0, 444])
            .unwrap();

        let _stats = smp_sched::run_until(manager, memory, |mgr| {
            matches!(mgr.state(offender), Ok(State::Exited(_)))
                && mgr.process(bystander).is_ok_and(|p| p.preemptions >= 1)
        });

        assert_eq!(
            manager.wait(memory, offender).unwrap(),
            Some(Exit::Fault {
                vector: 13,
                error: 0,
                address: 0
            }),
            "stack {stack:#x} must fault only its own process"
        );
        assert!(
            !matches!(manager.state(bystander).unwrap(), State::Exited(_)),
            "an unrelated process must keep running"
        );
        manager.kill(bystander).unwrap();
        assert_eq!(manager.wait(memory, bystander).unwrap(), Some(Exit::Killed));
    }
}
