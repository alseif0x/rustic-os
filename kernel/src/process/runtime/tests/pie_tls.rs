// SPDX-License-Identifier: Apache-2.0
//! Live M8.1 + M13.1 Ring-3 verification of `ET_DYN` PIE `R_X86_64_RELATIVE` relocation,
//! Variant-II `PT_TLS` initialization across main + worker threads, and **real `#PF`
//! demand-paged** shared read-only `.text` physical-frame deduplication across concurrent
//! SMP processes (Servo Readiness Gate G2).
use super::super::smp_sched;
use super::{Exit, Manager, Memory, State};
use crate::arch::Serial;
use core::fmt::Write;

pub(super) fn verify(manager: &mut Manager, memory: &mut Memory) {
    let before = memory.free_frames();
    assert_eq!(manager.text_cache.live_counts(), (0, 0));

    let pie_bytes = super::pie_tls_image();
    let p1 = manager.create(memory, pie_bytes, [0; 3]).unwrap();
    let p2 = manager.create(memory, pie_bytes, [0; 3]).unwrap();

    // Demand-paged PIEs must allocate ZERO read-only `.text` physical frames upfront!
    assert_eq!(
        manager.text_cache.live_counts(),
        (1, 0),
        "demand-paged PIEs must not eagerly materialize RO .text frames before #PF"
    );
    let relocs = manager.process(p1).unwrap().relocations_applied;
    let p1_base = manager.process(p1).unwrap().load_bias;
    let p2_base = manager.process(p2).unwrap().load_bias;
    let p1_stack = manager.process(p1).unwrap().stack_top;
    let p2_stack = manager.process(p2).unwrap().stack_top;
    let p1_heap = manager.process(p1).unwrap().heap.aslr_base();
    let p2_heap = manager.process(p2).unwrap().heap.aslr_base();
    assert_eq!(relocs, 1, "expected 1 R_X86_64_RELATIVE PIE relocation");
    assert_ne!(
        p1_base, p2_base,
        "Ring-0 ASLR must assign distinct PIE load bases ({p1_base:#x} vs {p2_base:#x})"
    );
    assert_ne!(
        p1_heap, p2_heap,
        "Ring-0 ASLR must assign distinct heap bases ({p1_heap:#x} vs {p2_heap:#x})"
    );
    assert!(
        p1_stack <= rustic_kernel::process::elf::STACK_TOP
            && p2_stack <= rustic_kernel::process::elf::STACK_TOP,
        "ASLR stack tops must remain bounded below STACK_TOP"
    );
    assert_eq!(manager.process(p1).unwrap().demand_faults, 0);
    assert_eq!(manager.process(p2).unwrap().demand_faults, 0);

    let _stats = smp_sched::run_until(manager, memory, |mgr| {
        [p1, p2]
            .iter()
            .all(|pid| matches!(mgr.state(*pid), Ok(State::Exited(_))))
    });

    let p1_faults = manager.process(p1).unwrap().demand_faults;
    let p2_faults = manager.process(p2).unwrap().demand_faults;
    let demand_faults = p1_faults + p2_faults;
    let shared_text_frames = manager.process(p1).unwrap().shared_text_reused
        + manager.process(p2).unwrap().shared_text_reused;
    assert!(
        p1_faults >= 1 && p2_faults >= 1,
        "both concurrent PIE processes must fault in RO .text on demand ({p1_faults}, {p2_faults})"
    );
    assert!(
        shared_text_frames >= 1,
        "second PIE process must reuse cached physical .text frame on #PF even under ASLR"
    );

    for pid in [p1, p2] {
        assert_eq!(
            manager.state(pid).unwrap(),
            State::Exited(Exit::Code(0)),
            "PIE/PT_TLS fixture exited with failure"
        );
        assert_eq!(manager.wait(memory, pid).unwrap(), Some(Exit::Code(0)));
    }

    assert_eq!(manager.text_cache.live_counts(), (0, 0));
    assert_eq!(
        memory.free_frames(),
        before,
        "PIE/PT_TLS demand-paged shared text leaked physical frames"
    );

    let mut serial = Serial::take().expect("pie_tls diagnostic owner");
    writeln!(
        serial,
        "RUSTIC PIE_TLS verified=1 pie=1 aslr=1 p1_base={p1_base} p2_base={p2_base} relocs={relocs} tls_main=1 tls_worker=1 demand_faults={demand_faults} shared_text_frames={shared_text_frames} reclaimed=1 free_before={before} free_after={}",
        memory.free_frames()
    )
    .unwrap();
    serial.flush();
}
