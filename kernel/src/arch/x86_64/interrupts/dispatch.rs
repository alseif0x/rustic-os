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

pub(crate) const VECTOR_PING: u8 = 253;
pub(crate) const VECTOR_TLB_SHOOTDOWN: u8 = 254;
pub(crate) const VECTOR_LAPIC_SPURIOUS: u8 = 255;

pub(super) static BREAKPOINTS: AtomicU64 = AtomicU64::new(0);
pub(super) static SPURIOUS: AtomicU64 = AtomicU64::new(0);
pub(crate) static PING_ACKS: AtomicU64 = AtomicU64::new(0);
pub(crate) static SHOOTDOWN_ACKS: AtomicU64 = AtomicU64::new(0);
pub(crate) static LAPIC_SPURIOUS: AtomicU64 = AtomicU64::new(0);

// SAFETY: Unique assembly entry symbol. Stub supplies an aligned live frame and
// preserves all GPRs, DF, IF and the target's no-SIMD ABI. User transitions use the scoped exchange bridge.
#[unsafe(no_mangle)]
extern "C" fn rustic_interrupt(frame: &mut Frame) {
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
