// SPDX-License-Identifier: Apache-2.0
use super::{clock, frame::Frame, pic, segments, user};
use crate::{
    arch::{self, Serial},
    diagnostic,
};
use core::{
    fmt::Write,
    sync::atomic::{AtomicU64, Ordering},
};

pub(crate) const VECTOR_MSIX_BASE: u8 = 64;
pub(crate) const VECTOR_MSIX_COUNT: usize = 32;
pub(crate) const VECTOR_RESCHED: u8 = 251;
pub(crate) const VECTOR_LAPIC_TIMER: u8 = 252;
pub(crate) const VECTOR_PING: u8 = 253;
pub(crate) const VECTOR_TLB_SHOOTDOWN: u8 = 254;
pub(crate) const VECTOR_LAPIC_SPURIOUS: u8 = 255;

pub(super) static BREAKPOINTS: AtomicU64 = AtomicU64::new(0);
pub(super) static SPURIOUS: AtomicU64 = AtomicU64::new(0);
pub(crate) static PING_ACKS: AtomicU64 = AtomicU64::new(0);
pub(crate) static SHOOTDOWN_ACKS: AtomicU64 = AtomicU64::new(0);
pub(crate) static LAPIC_SPURIOUS: AtomicU64 = AtomicU64::new(0);
pub(crate) static RESCHED_IPIS: AtomicU64 = AtomicU64::new(0);
pub(crate) static LAPIC_TIMER_TICKS: AtomicU64 = AtomicU64::new(0);
static MSIX_COUNTS: [AtomicU64; VECTOR_MSIX_COUNT] =
    [const { AtomicU64::new(0) }; VECTOR_MSIX_COUNT];
static MSIX_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Return the cumulative hardware MSI-X interrupt count observed on `slot` (`0..32`).
pub(crate) fn msix_count(slot: u8) -> u64 {
    MSIX_COUNTS
        .get(usize::from(slot))
        .map_or(0, |counter| counter.load(Ordering::Acquire))
}

/// Reset the MSI-X interrupt counter for freed vector `slot` (`0..32`).
pub(crate) fn reset_msix_slot(slot: u8) {
    if let Some(counter) = MSIX_COUNTS.get(usize::from(slot)) {
        counter.store(0, Ordering::Release);
    }
}

/// Return the total count of MSI-X hardware interrupts delivered since boot.
pub(crate) fn msix_total() -> u64 {
    MSIX_TOTAL.load(Ordering::Acquire)
}

// SAFETY: Unique assembly entry symbol. Stub supplies an aligned live frame and
// preserves all GPRs, DF, IF and the target's no-SIMD ABI. User transitions use the scoped exchange bridge.
#[unsafe(no_mangle)]
extern "C" fn rustic_interrupt(frame: &mut Frame) {
    if arch::memory::hardening_status().smap {
        // SAFETY: Ring 0 interrupt/exception entry; CPUID leaf 7 EBX[20] confirmed
        // SMAP support so `clac` is valid. Hardware IDT delivery does not clear
        // `RFLAGS.AC`, so clear it here in case Ring 3 set AC=1 before trapping.
        unsafe { core::arch::asm!("clac", options(nomem, nostack)) };
    }
    // Handle LAPIC IPI and spurious vectors first so APs never touch PIC or BSP user bridge state.
    if frame.vector == u64::from(VECTOR_PING) {
        if let Some(cpu) = super::super::percpu::current() {
            cpu.ping_ipis.fetch_add(1, Ordering::Relaxed);
        }
        super::super::apic::eoi();
        PING_ACKS.fetch_add(1, Ordering::Release);
        return;
    }
    if frame.vector == u64::from(VECTOR_TLB_SHOOTDOWN) {
        super::super::smp::handle_tlb_shootdown_ipi();
        if let Some(cpu) = super::super::percpu::current() {
            cpu.tlb_shootdowns.fetch_add(1, Ordering::Relaxed);
        }
        super::super::apic::eoi();
        SHOOTDOWN_ACKS.fetch_add(1, Ordering::Release);
        return;
    }
    if frame.vector == u64::from(VECTOR_RESCHED) {
        RESCHED_IPIS.fetch_add(1, Ordering::Relaxed);
        super::super::apic::eoi();
        let _ = user::dispatch(frame);
        return;
    }
    if frame.vector == u64::from(VECTOR_LAPIC_TIMER) {
        LAPIC_TIMER_TICKS.fetch_add(1, Ordering::Relaxed);
        super::super::apic::eoi();
        let _ = user::dispatch(frame);
        return;
    }
    if (u64::from(VECTOR_MSIX_BASE)..u64::from(VECTOR_MSIX_BASE) + VECTOR_MSIX_COUNT as u64)
        .contains(&frame.vector)
    {
        let slot = (frame.vector - u64::from(VECTOR_MSIX_BASE)) as usize;
        MSIX_COUNTS[slot].fetch_add(1, Ordering::Release);
        MSIX_TOTAL.fetch_add(1, Ordering::Relaxed);
        super::super::apic::eoi();
        let _ = user::dispatch(frame);
        return;
    }
    if frame.vector == u64::from(VECTOR_LAPIC_SPURIOUS) {
        // Spurious LAPIC interrupts must never trigger an EOI write.
        LAPIC_SPURIOUS.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if (32..=47).contains(&frame.vector) {
        if !pic::acknowledge(frame.vector) {
            SPURIOUS.fetch_add(1, Ordering::Relaxed);
        } else if frame.vector == 32 {
            clock::advance();
        } else {
            fatal(frame);
        }
        if user::dispatch(frame) {
            return;
        }
        return;
    }
    if user::dispatch(frame) {
        return;
    }
    match frame.vector {
        3 => {
            BREAKPOINTS.fetch_add(1, Ordering::Relaxed);
        }
        _ => fatal(frame),
    }
}

fn fatal(frame: &Frame) -> ! {
    let cr2: u64;
    // SAFETY: Ring 0; CR2 is read-only here and useful for page-fault diagnosis.
    unsafe {
        core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags))
    };
    if let Some(mut serial) = Serial::take() {
        let _ = writeln!(
            serial,
            "RUSTIC EXCEPTION build={} vector={} error={:#x} rip={:#x} rsp={:#x} cr2={:#x} emergency={}",
            diagnostic::BUILD,
            frame.vector,
            frame.error,
            frame.rip,
            frame.rsp,
            cr2,
            u8::from(segments::emergency_contains(frame as *const Frame as usize))
        );
        serial.flush();
    }
    arch::test_exit(0x13)
}
