// SPDX-License-Identifier: Apache-2.0
//! x86_64 Local APIC (xAPIC MMIO), I/O APIC MMIO probe, IPIs, and PIT-calibrated TSC.
use super::{
    interrupts::{self, Mask, PIT_DIVISOR, PIT_INPUT_HZ, dispatch::VECTOR_LAPIC_SPURIOUS},
    memory::Memory,
    msr, percpu,
};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rustic_kernel::{acpi::Madt, memory::PAGE_SIZE};

const IA32_APIC_BASE: u32 = 0x0000_001b;
const APIC_BASE_X2APIC: u64 = 1 << 10;
const APIC_BASE_ENABLE: u64 = 1 << 11;

const LAPIC_ID: usize = 0x020;
const LAPIC_VER: usize = 0x030;
const LAPIC_TPR: usize = 0x080;
const LAPIC_EOI: usize = 0x0b0;
const LAPIC_SVR: usize = 0x0f0;
const LAPIC_ESR: usize = 0x280;
const LAPIC_ICR_LOW: usize = 0x300;
const LAPIC_ICR_HIGH: usize = 0x310;
const LAPIC_LVT_TIMER: usize = 0x320;
const LAPIC_TIMER_INIT_COUNT: usize = 0x380;
const LAPIC_TIMER_CURRENT_COUNT: usize = 0x390;
const LAPIC_TIMER_DIVIDE_CONFIG: usize = 0x3e0;

const SVR_APIC_ENABLE: u32 = 1 << 8;
const LVT_MASKED: u32 = 1 << 16;
const LVT_TIMER_PERIODIC: u32 = 1 << 17;
const TIMER_DIV_16: u32 = 0x3;
const ICR_DELIVERY_PENDING: u32 = 1 << 12;
const ICR_LEVEL_ASSERT: u32 = 1 << 14;
const ICR_DEST_ALL_EXCL_SELF: u32 = 0b11 << 18;

const IOAPIC_REG_ID: u32 = 0x00;
const IOAPIC_REG_VER: u32 = 0x01;
const IOAPIC_IOWIN_OFFSET: usize = 0x10;

const CALIBRATION_TICKS: u64 = 2;

static LAPIC_VA: AtomicU64 = AtomicU64::new(0);
static IOAPIC_VA: AtomicU64 = AtomicU64::new(0);
static TSC_HZ: AtomicU64 = AtomicU64::new(0);
static BOOT_TSC: AtomicU64 = AtomicU64::new(0);
static TSC_BASE_NS: AtomicU64 = AtomicU64::new(0);
static MONOTONIC_FLOOR_NS: AtomicU64 = AtomicU64::new(0);
static LAPIC_TICKS_PER_MS: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, Debug)]
pub(crate) struct ApicInfo {
    pub(crate) bsp_apic_id: u32,
    pub(crate) lapic_version: u8,
    pub(crate) ioapic_id: u8,
    pub(crate) ioapic_version: u8,
    pub(crate) ioapic_redirections: u16,
    pub(crate) tsc_hz: u64,
}

fn read_lapic(va: u64, offset: usize) -> u32 {
    debug_assert!(va != 0 && offset < PAGE_SIZE as usize && offset.is_multiple_of(16));
    // SAFETY: `va` was mapped uncached via `Memory::map_mmio` for the 4 KiB
    // xAPIC register page and remains mapped for the kernel lifetime.
    unsafe { ((va as usize + offset) as *const u32).read_volatile() }
}

fn write_lapic(va: u64, offset: usize, value: u32) {
    debug_assert!(va != 0 && offset < PAGE_SIZE as usize && offset.is_multiple_of(16));
    // SAFETY: `va` is the mapped uncached 4 KiB xAPIC page and `offset` names
    // an aligned writable 32-bit Local APIC register on the executing CPU.
    unsafe { ((va as usize + offset) as *mut u32).write_volatile(value) }
}

fn read_ioapic(va: u64, register: u32) -> u32 {
    debug_assert!(va != 0);
    // SAFETY: `va` is the mapped uncached 4 KiB I/O APIC MMIO page. Callers
    // hold `Mask::acquire()` on the BSP so no IRQ interleaves IOREGSEL/IOWIN.
    unsafe {
        let regsel = (va as usize) as *mut u32;
        let win = (va as usize + IOAPIC_IOWIN_OFFSET) as *const u32;
        regsel.write_volatile(register);
        win.read_volatile()
    }
}

fn wait_icr_idle(va: u64) {
    for _ in 0..1_000_000 {
        if read_lapic(va, LAPIC_ICR_LOW) & ICR_DELIVERY_PENDING == 0 {
            return;
        }
        core::hint::spin_loop();
    }
}

/// Map LAPIC and first I/O APIC MMIO pages from MADT, enable BSP LAPIC,
/// validate live I/O APIC registers without disturbing PIC IRQ0, and calibrate TSC.
pub(crate) fn initialize(memory: &mut Memory, madt: &Madt) -> Result<ApicInfo, &'static str> {
    if madt.lapic_address == 0 || !madt.lapic_address.is_multiple_of(PAGE_SIZE) {
        return Err("invalid_lapic_address");
    }
    let lapic_va = memory
        .map_mmio(madt.lapic_address, 1)
        .map_err(|_| "map_lapic_mmio")?;
    LAPIC_VA.store(lapic_va, Ordering::Release);
    enable_local();

    let bsp_apic_id = lapic_id();
    let lapic_version = (read_lapic(lapic_va, LAPIC_VER) & 0xff) as u8;
    if lapic_version == 0 {
        return Err("invalid_lapic_version");
    }
    percpu::set_bsp_apic_id(bsp_apic_id);

    let ioapic = madt.io_apics.first().ok_or("missing_ioapic")?;
    if ioapic.address == 0 || !ioapic.address.is_multiple_of(PAGE_SIZE) {
        return Err("invalid_ioapic_address");
    }
    let ioapic_va = memory
        .map_mmio(ioapic.address, 1)
        .map_err(|_| "map_ioapic_mmio")?;
    IOAPIC_VA.store(ioapic_va, Ordering::Release);

    let (ioapic_id, ioapic_version, ioapic_redirections) = {
        let _guard = Mask::acquire();
        let raw_id = read_ioapic(ioapic_va, IOAPIC_REG_ID);
        let raw_ver = read_ioapic(ioapic_va, IOAPIC_REG_VER);
        let id = ((raw_id >> 24) & 0x0f) as u8;
        let version = (raw_ver & 0xff) as u8;
        let redirections = ((raw_ver >> 16) & 0xff) as u16 + 1;
        (id, version, redirections)
    };
    if ioapic_version == 0 || ioapic_redirections == 0 {
        return Err("invalid_ioapic_registers");
    }

    let (calibrated, lapic_per_ms) = calibrate_timers(lapic_va);
    if calibrated == 0 {
        return Err("tsc_calibration_failed");
    }
    let base_ns = interrupts::nanos().max(MONOTONIC_FLOOR_NS.load(Ordering::Acquire));
    let base_tsc = read_tsc();
    TSC_BASE_NS.store(base_ns, Ordering::Release);
    BOOT_TSC.store(base_tsc, Ordering::Release);
    TSC_HZ.store(calibrated, Ordering::Release);
    LAPIC_TICKS_PER_MS.store(lapic_per_ms, Ordering::Release);

    Ok(ApicInfo {
        bsp_apic_id,
        lapic_version,
        ioapic_id,
        ioapic_version,
        ioapic_redirections,
        tsc_hz: calibrated,
    })
}

/// Software-enable the calling CPU's Local APIC in xAPIC MMIO mode.
///
/// Leaves `LVT_LINT0`/`LVT_LINT1` untouched so Virtual Wire Mode PIC IRQ0 stays
/// intact on the BSP, while ensuring `LVT_TIMER` stays masked and `SVR` points
/// spurious interrupts to vector `255`.
pub(crate) fn enable_local() {
    let va = LAPIC_VA.load(Ordering::Acquire);
    assert!(va != 0, "LAPIC MMIO not mapped");
    // SAFETY: Ring-0 caller; IA32_APIC_BASE exists on every x86_64 CPU. Ensure
    // xAPIC global enable (bit 11) is set without enabling x2APIC (bit 10).
    unsafe {
        let base = msr::read(IA32_APIC_BASE);
        if base & APIC_BASE_ENABLE == 0 {
            msr::write(
                IA32_APIC_BASE,
                (base | APIC_BASE_ENABLE) & !APIC_BASE_X2APIC,
            );
        }
    }
    write_lapic(va, LAPIC_TPR, 0);
    write_lapic(va, LAPIC_ESR, 0);
    let timer = read_lapic(va, LAPIC_LVT_TIMER);
    write_lapic(va, LAPIC_LVT_TIMER, timer | LVT_MASKED);
    let svr =
        (read_lapic(va, LAPIC_SVR) & !0xff) | SVR_APIC_ENABLE | u32::from(VECTOR_LAPIC_SPURIOUS);
    write_lapic(va, LAPIC_SVR, svr);
    let _ = read_lapic(va, LAPIC_SVR);
}

/// Return the calling CPU's 8-bit xAPIC ID.
pub(crate) fn lapic_id() -> u32 {
    let va = LAPIC_VA.load(Ordering::Acquire);
    if va == 0 {
        return 0;
    }
    (read_lapic(va, LAPIC_ID) >> 24) & 0xff
}

/// Signal End Of Interrupt to the calling CPU's Local APIC.
pub(crate) fn eoi() {
    let va = LAPIC_VA.load(Ordering::Acquire);
    if va != 0 {
        write_lapic(va, LAPIC_EOI, 0);
    }
}

/// Send a fixed-delivery edge-triggered IPI with `vector` to one target APIC ID.
pub(crate) fn send_ipi(dest_apic_id: u32, vector: u8) {
    let va = LAPIC_VA.load(Ordering::Acquire);
    assert!(va != 0, "LAPIC MMIO not mapped");
    let _guard = Mask::acquire();
    wait_icr_idle(va);
    write_lapic(va, LAPIC_ESR, 0);
    write_lapic(va, LAPIC_ICR_HIGH, (dest_apic_id & 0xff) << 24);
    write_lapic(va, LAPIC_ICR_LOW, u32::from(vector) | ICR_LEVEL_ASSERT);
    wait_icr_idle(va);
}

/// Broadcast a fixed-delivery IPI with `vector` to all CPUs excluding the sender.
pub(crate) fn broadcast_ipi_others(vector: u8) {
    let va = LAPIC_VA.load(Ordering::Acquire);
    assert!(va != 0, "LAPIC MMIO not mapped");
    let _guard = Mask::acquire();
    wait_icr_idle(va);
    write_lapic(va, LAPIC_ESR, 0);
    write_lapic(va, LAPIC_ICR_HIGH, 0);
    write_lapic(
        va,
        LAPIC_ICR_LOW,
        u32::from(vector) | ICR_LEVEL_ASSERT | ICR_DEST_ALL_EXCL_SELF,
    );
    wait_icr_idle(va);
}

/// Serialized read of the architectural x86_64 Time Stamp Counter.
pub(crate) fn read_tsc() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: `lfence` and `rdtsc` are baseline x86_64 instructions.
    unsafe {
        core::arch::asm!(
            "lfence",
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    u64::from(low) | (u64::from(high) << 32)
}

/// Start this CPU's Local APIC timer in periodic preemption mode firing `vector`
/// every `interval_ms` milliseconds (calibrated against PIT during boot).
pub(crate) fn start_periodic_timer(vector: u8, interval_ms: u32) {
    let va = LAPIC_VA.load(Ordering::Acquire);
    if va == 0 {
        return;
    }
    let per_ms = u64::from(LAPIC_TICKS_PER_MS.load(Ordering::Acquire)).max(5_000);
    let init = per_ms
        .saturating_mul(u64::from(interval_ms.max(1)))
        .clamp(10_000, u64::from(u32::MAX)) as u32;
    let _guard = Mask::acquire();
    write_lapic(va, LAPIC_TIMER_DIVIDE_CONFIG, TIMER_DIV_16);
    write_lapic(va, LAPIC_LVT_TIMER, LVT_TIMER_PERIODIC | u32::from(vector));
    write_lapic(va, LAPIC_TIMER_INIT_COUNT, init);
}

/// Mask and stop this CPU's Local APIC timer.
pub(crate) fn stop_timer() {
    let va = LAPIC_VA.load(Ordering::Acquire);
    if va == 0 {
        return;
    }
    let _guard = Mask::acquire();
    write_lapic(va, LAPIC_LVT_TIMER, LVT_MASKED);
    write_lapic(va, LAPIC_TIMER_INIT_COUNT, 0);
}

fn calibrate_timers(lapic_va: u64) -> (u64, u32) {
    write_lapic(lapic_va, LAPIC_TIMER_DIVIDE_CONFIG, TIMER_DIV_16);
    write_lapic(lapic_va, LAPIC_LVT_TIMER, LVT_MASKED);
    let start_tick = interrupts::wait_next_tick();
    let tsc_start = read_tsc();
    write_lapic(lapic_va, LAPIC_TIMER_INIT_COUNT, u32::MAX);
    let target_tick = start_tick.saturating_add(CALIBRATION_TICKS);
    let mut end_tick = start_tick;
    while end_tick < target_tick {
        end_tick = interrupts::wait_next_tick();
    }
    let tsc_end = read_tsc();
    let lapic_cur = read_lapic(lapic_va, LAPIC_TIMER_CURRENT_COUNT);
    write_lapic(lapic_va, LAPIC_TIMER_INIT_COUNT, 0);
    let elapsed_ticks = end_tick.saturating_sub(start_tick);
    let delta_tsc = tsc_end.saturating_sub(tsc_start);
    if elapsed_ticks == 0 || delta_tsc == 0 {
        return (0, 0);
    }
    let numerator = u128::from(delta_tsc) * u128::from(PIT_INPUT_HZ);
    let denominator = u128::from(elapsed_ticks) * u128::from(PIT_DIVISOR);
    let tsc_hz = (numerator / denominator) as u64;
    let delta_lapic = u64::from(u32::MAX - lapic_cur);
    let lapic_hz = (u128::from(delta_lapic) * u128::from(PIT_INPUT_HZ)) / denominator;
    let lapic_per_ms = (lapic_hz / 1_000).clamp(1_000, u128::from(u32::MAX)) as u32;
    (tsc_hz, lapic_per_ms)
}

/// Return the calibrated TSC frequency in Hz (0 before `initialize`).
pub(crate) fn tsc_hz() -> u64 {
    TSC_HZ.load(Ordering::Acquire)
}

/// Return the calibrated TSC frequency in kHz (nonzero whenever `tsc_hz() > 0`).
pub(crate) fn tsc_khz() -> u64 {
    let hz = tsc_hz();
    (hz / 1_000).max(u64::from(hz > 0))
}

/// Return monotonic nanoseconds since kernel boot, backed by calibrated `TSC`
/// when available and PIT ticks otherwise, clamped to never step backwards.
pub(crate) fn monotonic_ns() -> u64 {
    let hz = TSC_HZ.load(Ordering::Acquire);
    let candidate = if hz != 0 {
        let base_tsc = BOOT_TSC.load(Ordering::Acquire);
        let base_ns = TSC_BASE_NS.load(Ordering::Acquire);
        let delta = read_tsc().saturating_sub(base_tsc);
        base_ns.saturating_add(rustic_kernel::time::rtc::tsc_delta_to_ns(delta, hz))
    } else {
        interrupts::nanos()
    };
    let mut prev = MONOTONIC_FLOOR_NS.load(Ordering::Acquire);
    loop {
        if candidate <= prev {
            return prev;
        }
        match MONOTONIC_FLOOR_NS.compare_exchange_weak(
            prev,
            candidate,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return candidate,
            Err(actual) => prev = actual,
        }
    }
}
