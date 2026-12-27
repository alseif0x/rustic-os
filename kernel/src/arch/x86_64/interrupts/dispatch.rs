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
pub(crate) const VECTOR_BSP_TICK: u8 = 250;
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

/// Mask legacy 8259 PIC IRQ0 once the BSP Local APIC periodic timer owns the
/// 100 Hz system clock (`VECTOR_BSP_TICK`).
pub(crate) fn mask_pic_timer() {
    let _guard = super::Mask::acquire();
    pic::mask_timer();
}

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
    if frame.vector == u64::from(VECTOR_BSP_TICK) {
        clock::advance();
        super::super::apic::eoi();
        // Normalize to timer vector 32 before Ring-3 preemption handoff so `manager.rs`
        // and `smp_sched.rs` account BSP timer ticks identically without touching
        // `LAPIC_TIMER_TICKS` (which tracks AP `VECTOR_LAPIC_TIMER = 252`).
        frame.vector = 32;
        let _ = user::dispatch(frame);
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
            // Stray laptop EC, PS/2, or SCI legacy PIC IRQ during early boot:
            // EOI was already sent above; mask this line and resume cleanly.
            let irq = (frame.vector - 32) as u8;
            pic::mask_irq(irq);
            log_stray_pic_irq(irq, frame.vector);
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

struct StackText<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> StackText<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Write for StackText<'_> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        for ch in text.chars() {
            let encoded = ch.len_utf8();
            if self.buf.len() - self.len < encoded {
                break;
            }
            let mut tmp = [0u8; 4];
            let bytes = ch.encode_utf8(&mut tmp).as_bytes();
            self.buf[self.len..self.len + encoded].copy_from_slice(bytes);
            self.len += encoded;
        }
        Ok(())
    }
}

fn log_stray_pic_irq(irq: u8, vector: u64) {
    let mut buf = [0u8; 96];
    let mut writer = StackText::new(&mut buf);
    let _ = writeln!(
        writer,
        "[irq] masked stray legacy PIC IRQ {} (vector {})",
        irq, vector
    );
    let text = writer.as_str();
    if let Some(mut serial) = Serial::take() {
        let _ = serial.write_str(text);
    } else {
        crate::drivers::klog::record(text.as_bytes());
    }
}

fn exception_name(vector: u64) -> &'static str {
    match vector {
        0 => "#DE Divide Error",
        1 => "#DB Debug",
        2 => "NMI",
        3 => "#BP Breakpoint",
        4 => "#OF Overflow",
        5 => "#BR Bound Range",
        6 => "#UD Invalid Opcode",
        7 => "#NM Device Not Available",
        8 => "#DF Double Fault",
        10 => "#TS Invalid TSS",
        11 => "#NP Segment Not Present",
        12 => "#SS Stack-Segment Fault",
        13 => "#GP General Protection",
        14 => "#PF Page Fault",
        16 => "#MF x87 FPU Error",
        17 => "#AC Alignment Check",
        18 => "#MC Machine Check",
        19 => "#XM SIMD Floating-Point",
        20 => "#VE Virtualization",
        21 => "#CP Control Protection",
        _ => "CPU Exception",
    }
}

fn fatal(frame: &Frame) -> ! {
    let cr2: u64;
    // SAFETY: Ring 0; CR2 is read-only here and useful for page-fault diagnosis.
    unsafe {
        core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags))
    };
    let emergency = segments::emergency_contains(frame as *const Frame as usize);
    let logged_serial = if let Some(mut serial) = Serial::take() {
        let _ = writeln!(
            serial,
            "RUSTIC EXCEPTION build={} vector={} error={:#x} rip={:#x} rsp={:#x} cr2={:#x} emergency={}",
            diagnostic::BUILD,
            frame.vector,
            frame.error,
            frame.rip,
            frame.rsp,
            cr2,
            u8::from(emergency)
        );
        serial.flush();
        true
    } else {
        false
    };
    let mut buf = [0u8; 256];
    let mut writer = StackText::new(&mut buf);
    let _ = write!(
        writer,
        "vector={} ({}) error={:#x}\nrip={:#018x} cs={:#x}\ncr2={:#018x} rsp={:#018x}\nemergency={}",
        frame.vector,
        exception_name(frame.vector),
        frame.error,
        frame.rip,
        frame.cs,
        cr2,
        frame.rsp,
        u8::from(emergency)
    );
    let summary = writer.as_str();
    if !logged_serial {
        crate::drivers::klog::record(summary.as_bytes());
        crate::drivers::klog::record(b"\n");
    }
    crate::drivers::fb_console::render_panic(
        diagnostic::BUILD,
        "RUSTICOS RING-0 CPU EXCEPTION - BARE-METAL DIAGNOSTIC",
        summary,
    );
    arch::test_exit(0x13)
}
