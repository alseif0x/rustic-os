// SPDX-License-Identifier: Apache-2.0
//! x86_64 Local APIC (xAPIC MMIO & native x2APIC MSR), I/O APIC MMIO probe, IPIs,
//! PIC-independent 3-tier TSC/LAPIC timer calibration, and 100 Hz BSP periodic clock.
use super::{
    interrupts::{
        self, Mask, PIT_DIVISOR, PIT_INPUT_HZ,
        dispatch::{self, VECTOR_BSP_TICK, VECTOR_LAPIC_SPURIOUS},
    },
    io,
    memory::Memory,
    msr, percpu,
};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use rustic_kernel::{acpi::Madt, memory::PAGE_SIZE};

const IA32_APIC_BASE: u32 = 0x0000_001b;
const APIC_BASE_X2APIC: u64 = 1 << 10;
const APIC_BASE_ENABLE: u64 = 1 << 11;
const CPUID_FEAT_ECX_X2APIC: u32 = 1 << 21;

/// Base MSR for x2APIC register bank (`MSR = 0x800 + (xapic_offset >> 4)`).
const X2APIC_MSR_BASE: u32 = 0x800;
const X2APIC_MSR_ID: u32 = 0x802;
const X2APIC_MSR_EOI: u32 = 0x80b;
const X2APIC_MSR_ESR: u32 = 0x828;
const X2APIC_MSR_ICR: u32 = 0x830;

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

const PIT_CH2_PORT: u16 = 0x42;
const PIT_CMD_PORT: u16 = 0x43;
const PC_SPEAKER_PORT: u16 = 0x61;
const PIT_CH2_MODE0_LOHI: u8 = 0xb0;
const PC_SPK_GATE2: u8 = 0x01;
const PC_SPK_OUT2: u8 = 0x20;
const PC_SPK_NMI_MASK: u8 = 0x0c;

const MAX_TSC_CALIB_SPINS: u64 = 50_000_000;
const MAX_PIT_POLL_ITERS: u32 = 20_000_000;
const MIN_VALID_TSC_HZ: u64 = 10_000_000;
const MAX_VALID_TSC_HZ: u64 = 20_000_000_000;
const FALLBACK_TSC_HZ: u64 = 2_000_000_000;
const FALLBACK_LAPIC_TICKS_PER_10MS: u32 = 10_000;
const BSP_TICK_INTERVAL_MS: u32 = 10;

static LAPIC_VA: AtomicU64 = AtomicU64::new(0);
static X2APIC_ENABLED: AtomicBool = AtomicBool::new(false);
static IOAPIC_VA: AtomicU64 = AtomicU64::new(0);
static TSC_HZ: AtomicU64 = AtomicU64::new(0);
static BOOT_TSC: AtomicU64 = AtomicU64::new(0);
static TSC_BASE_NS: AtomicU64 = AtomicU64::new(0);
static MONOTONIC_FLOOR_NS: AtomicU64 = AtomicU64::new(0);
static LAPIC_TICKS_PER_10MS: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, Debug)]
pub(crate) struct ApicInfo {
    pub(crate) bsp_apic_id: u32,
    pub(crate) lapic_version: u8,
    pub(crate) x2apic: bool,
    pub(crate) ioapic_id: u8,
    pub(crate) ioapic_version: u8,
    pub(crate) ioapic_redirections: u16,
    pub(crate) tsc_hz: u64,
}

/// Returns `true` when the CPU advertises native x2APIC support (`CPUID.01H:ECX[21]`).
fn cpu_supports_x2apic() -> bool {
    let leaf0 = core::arch::x86_64::__cpuid(0);
    if leaf0.eax < 1 {
        return false;
    }
    let leaf1 = core::arch::x86_64::__cpuid(1);
    (leaf1.ecx & CPUID_FEAT_ECX_X2APIC) != 0
}

/// Returns `true` when the kernel has activated native x2APIC MSR mode.
pub(crate) fn is_x2apic() -> bool {
    X2APIC_ENABLED.load(Ordering::Acquire)
}

fn read_lapic_reg(offset: usize) -> u32 {
    debug_assert!(offset < PAGE_SIZE as usize && offset.is_multiple_of(16));
    if X2APIC_ENABLED.load(Ordering::Acquire) {
        let reg_msr = X2APIC_MSR_BASE + (offset >> 4) as u32;
        // SAFETY: Ring-0 caller with `IA32_APIC_BASE.EXTD == 1` (x2APIC active);
        // `offset` names an architectural Local APIC register mapped to `0x800..0x83F`.
        return unsafe { msr::read(reg_msr) as u32 };
    }
    let va = LAPIC_VA.load(Ordering::Acquire);
    assert!(va != 0, "LAPIC MMIO not mapped");
    // SAFETY: `va` was mapped uncached via `Memory::map_mmio` for the 4 KiB
    // xAPIC register page and remains mapped for the kernel lifetime.
    unsafe { ((va as usize + offset) as *const u32).read_volatile() }
}

fn write_lapic_reg(offset: usize, value: u32) {
    debug_assert!(offset < PAGE_SIZE as usize && offset.is_multiple_of(16));
    if X2APIC_ENABLED.load(Ordering::Acquire) {
        let reg_msr = X2APIC_MSR_BASE + (offset >> 4) as u32;
        // SAFETY: Ring-0 caller with `IA32_APIC_BASE.EXTD == 1` (x2APIC active);
        // `offset` names a writable 32-bit architectural x2APIC register.
        unsafe { msr::write(reg_msr, u64::from(value)) };
        return;
    }
    let va = LAPIC_VA.load(Ordering::Acquire);
    assert!(va != 0, "LAPIC MMIO not mapped");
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

fn wait_icr_idle() {
    if X2APIC_ENABLED.load(Ordering::Acquire) {
        return;
    }
    for _ in 0..1_000_000 {
        if read_lapic_reg(LAPIC_ICR_LOW) & ICR_DELIVERY_PENDING == 0 {
            return;
        }
        core::hint::spin_loop();
    }
}

/// Map LAPIC (for xAPIC) and first I/O APIC MMIO pages from MADT, enable BSP LAPIC
/// (activating native `x2APIC` MSR mode automatically when supported by CPUID or firmware),
/// validate live I/O APIC registers, calibrate TSC/LAPIC without legacy PIC IRQ0, and
/// migrate the 100 Hz BSP system clock to `VECTOR_BSP_TICK` (250).
pub(crate) fn initialize(memory: &mut Memory, madt: &Madt) -> Result<ApicInfo, &'static str> {
    // SAFETY: Ring-0 BSP read of architectural `IA32_APIC_BASE` MSR (`0x1B`).
    let fw_x2apic = unsafe { (msr::read(IA32_APIC_BASE) & APIC_BASE_X2APIC) != 0 };
    let use_x2apic = fw_x2apic || cpu_supports_x2apic();

    if !use_x2apic {
        if madt.lapic_address == 0 || !madt.lapic_address.is_multiple_of(PAGE_SIZE) {
            return Err("invalid_lapic_address");
        }
        let lapic_va = memory
            .map_mmio(madt.lapic_address, 1)
            .map_err(|_| "map_lapic_mmio")?;
        LAPIC_VA.store(lapic_va, Ordering::Release);
    } else if madt.lapic_address != 0
        && madt.lapic_address.is_multiple_of(PAGE_SIZE)
        && let Ok(lapic_va) = memory.map_mmio(madt.lapic_address, 1)
    {
        LAPIC_VA.store(lapic_va, Ordering::Release);
    }
    X2APIC_ENABLED.store(use_x2apic, Ordering::Release);
    enable_local();

    let bsp_apic_id = lapic_id();
    let lapic_version = (read_lapic_reg(LAPIC_VER) & 0xff) as u8;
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

    let (calibrated, lapic_per_10ms) = calibrate_timers();
    if calibrated == 0 {
        return Err("tsc_calibration_failed");
    }
    let base_ns = interrupts::nanos().max(MONOTONIC_FLOOR_NS.load(Ordering::Acquire));
    let base_tsc = read_tsc();
    TSC_BASE_NS.store(base_ns, Ordering::Release);
    BOOT_TSC.store(base_tsc, Ordering::Release);
    TSC_HZ.store(calibrated, Ordering::Release);
    LAPIC_TICKS_PER_10MS.store(lapic_per_10ms, Ordering::Release);

    // Start the 100 Hz BSP Local APIC periodic clock on `VECTOR_BSP_TICK` (250)
    // and mask legacy 8259 PIC IRQ0 so `clock::ticks()` advances exclusively via
    // LAPIC without double-ticking (critical on modern S0ix/x2APIC laptops).
    start_periodic_timer(VECTOR_BSP_TICK, BSP_TICK_INTERVAL_MS);
    dispatch::mask_pic_timer();

    Ok(ApicInfo {
        bsp_apic_id,
        lapic_version,
        x2apic: use_x2apic,
        ioapic_id,
        ioapic_version,
        ioapic_redirections,
        tsc_hz: calibrated,
    })
}

/// Software-enable the calling CPU's Local APIC in x2APIC MSR or xAPIC MMIO mode.
///
/// Leaves `LVT_LINT0`/`LVT_LINT1` untouched so Virtual Wire Mode PIC IRQ0 stays
/// intact on the BSP, while ensuring `LVT_TIMER` stays masked and `SVR` points
/// spurious interrupts to vector `255`.
pub(crate) fn enable_local() {
    let use_x2apic = X2APIC_ENABLED.load(Ordering::Acquire);
    // SAFETY: Ring-0 caller; `IA32_APIC_BASE` exists on every x86_64 CPU.
    // Intel SDM §10.12.5.1 requires transitioning disabled -> xAPIC -> x2APIC in order.
    unsafe {
        let base = msr::read(IA32_APIC_BASE);
        if use_x2apic {
            if base & APIC_BASE_ENABLE == 0 {
                msr::write(IA32_APIC_BASE, base | APIC_BASE_ENABLE);
            }
            if base & APIC_BASE_X2APIC == 0 {
                msr::write(IA32_APIC_BASE, base | APIC_BASE_ENABLE | APIC_BASE_X2APIC);
            }
        } else {
            assert!(
                LAPIC_VA.load(Ordering::Acquire) != 0,
                "LAPIC MMIO not mapped"
            );
            if base & APIC_BASE_ENABLE == 0 {
                msr::write(
                    IA32_APIC_BASE,
                    (base | APIC_BASE_ENABLE) & !APIC_BASE_X2APIC,
                );
            }
        }
    }
    write_lapic_reg(LAPIC_TPR, 0);
    write_lapic_reg(LAPIC_ESR, 0);
    let timer = read_lapic_reg(LAPIC_LVT_TIMER);
    write_lapic_reg(LAPIC_LVT_TIMER, timer | LVT_MASKED);
    let svr =
        (read_lapic_reg(LAPIC_SVR) & !0xff) | SVR_APIC_ENABLE | u32::from(VECTOR_LAPIC_SPURIOUS);
    write_lapic_reg(LAPIC_SVR, svr);
    let _ = read_lapic_reg(LAPIC_SVR);
}

/// Return the calling CPU's Local APIC ID (full 32-bit in x2APIC mode, 8-bit in xAPIC mode).
pub(crate) fn lapic_id() -> u32 {
    if X2APIC_ENABLED.load(Ordering::Acquire) {
        // SAFETY: x2APIC mode active on this CPU; `0x802` returns the 32-bit x2APIC ID.
        return unsafe { msr::read(X2APIC_MSR_ID) as u32 };
    }
    let va = LAPIC_VA.load(Ordering::Acquire);
    if va == 0 {
        return 0;
    }
    (read_lapic_reg(LAPIC_ID) >> 24) & 0xff
}

/// Signal End Of Interrupt to the calling CPU's Local APIC.
pub(crate) fn eoi() {
    if X2APIC_ENABLED.load(Ordering::Acquire) {
        // SAFETY: x2APIC mode active on this CPU; writing 0 to MSR `0x80B` signals EOI.
        unsafe { msr::write(X2APIC_MSR_EOI, 0) };
        return;
    }
    if LAPIC_VA.load(Ordering::Acquire) != 0 {
        write_lapic_reg(LAPIC_EOI, 0);
    }
}

/// Send a fixed-delivery edge-triggered IPI with `vector` to one target APIC ID.
pub(crate) fn send_ipi(dest_apic_id: u32, vector: u8) {
    let _guard = Mask::acquire();
    if X2APIC_ENABLED.load(Ordering::Acquire) {
        let icr = (u64::from(dest_apic_id) << 32) | u64::from(vector) | u64::from(ICR_LEVEL_ASSERT);
        // SAFETY: Intel SDM §10.12.3 requires `mfence; lfence` before x2APIC ICR WRMSR (`0x830`)
        // to ensure prior memory stores (e.g. IPI payloads / shootdown slots) are globally visible.
        unsafe {
            core::arch::asm!("mfence", "lfence", options(nostack, preserves_flags));
            msr::write(X2APIC_MSR_ESR, 0);
            msr::write(X2APIC_MSR_ICR, icr);
        }
        return;
    }
    wait_icr_idle();
    write_lapic_reg(LAPIC_ESR, 0);
    write_lapic_reg(LAPIC_ICR_HIGH, (dest_apic_id & 0xff) << 24);
    write_lapic_reg(LAPIC_ICR_LOW, u32::from(vector) | ICR_LEVEL_ASSERT);
    wait_icr_idle();
}

/// Broadcast a fixed-delivery IPI with `vector` to all CPUs excluding the sender.
pub(crate) fn broadcast_ipi_others(vector: u8) {
    let _guard = Mask::acquire();
    if X2APIC_ENABLED.load(Ordering::Acquire) {
        let icr = u64::from(vector) | u64::from(ICR_LEVEL_ASSERT | ICR_DEST_ALL_EXCL_SELF);
        // SAFETY: Same x2APIC `mfence; lfence` + ICR WRMSR (`0x830`) ordering invariant as `send_ipi`.
        unsafe {
            core::arch::asm!("mfence", "lfence", options(nostack, preserves_flags));
            msr::write(X2APIC_MSR_ESR, 0);
            msr::write(X2APIC_MSR_ICR, icr);
        }
        return;
    }
    wait_icr_idle();
    write_lapic_reg(LAPIC_ESR, 0);
    write_lapic_reg(LAPIC_ICR_HIGH, 0);
    write_lapic_reg(
        LAPIC_ICR_LOW,
        u32::from(vector) | ICR_LEVEL_ASSERT | ICR_DEST_ALL_EXCL_SELF,
    );
    wait_icr_idle();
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

/// Start this CPU's Local APIC timer in periodic mode firing `vector` every
/// `interval_ms` milliseconds using the boot-calibrated LAPIC timer rate.
pub(crate) fn start_periodic_timer(vector: u8, interval_ms: u32) {
    if !X2APIC_ENABLED.load(Ordering::Acquire) && LAPIC_VA.load(Ordering::Acquire) == 0 {
        return;
    }
    let per_10ms = match LAPIC_TICKS_PER_10MS.load(Ordering::Acquire) {
        0 => u64::from(FALLBACK_LAPIC_TICKS_PER_10MS),
        v => u64::from(v),
    };
    let init = ((u128::from(per_10ms) * u128::from(interval_ms.max(1))) / 10)
        .clamp(1_000, u128::from(u32::MAX)) as u32;
    let _guard = Mask::acquire();
    write_lapic_reg(LAPIC_TIMER_DIVIDE_CONFIG, TIMER_DIV_16);
    write_lapic_reg(LAPIC_LVT_TIMER, LVT_TIMER_PERIODIC | u32::from(vector));
    write_lapic_reg(LAPIC_TIMER_INIT_COUNT, init);
}

/// Mask and stop this CPU's Local APIC timer.
pub(crate) fn stop_timer() {
    if !X2APIC_ENABLED.load(Ordering::Acquire) && LAPIC_VA.load(Ordering::Acquire) == 0 {
        return;
    }
    let _guard = Mask::acquire();
    write_lapic_reg(LAPIC_LVT_TIMER, LVT_MASKED);
    write_lapic_reg(LAPIC_TIMER_INIT_COUNT, 0);
}

/// Tier 1 calibration: derive TSC frequency directly from `CPUID.15H` (with
/// `CPUID.16H` base-MHz crystal inference when `15H.ECX == 0`) and measure the
/// LAPIC timer countdown rate over a 10 ms `rdtsc` spin window. Zero PIC IRQs.
fn calibrate_via_cpuid() -> Option<(u64, u32)> {
    let max_leaf = core::arch::x86_64::__cpuid(0).eax;
    if max_leaf < 0x15 {
        return None;
    }
    let leaf15 = core::arch::x86_64::__cpuid(0x15);
    let denom = u128::from(leaf15.eax);
    let numer = u128::from(leaf15.ebx);
    if denom == 0 || numer == 0 {
        return None;
    }
    let crystal_hz = if leaf15.ecx != 0 {
        u128::from(leaf15.ecx)
    } else {
        if max_leaf < 0x16 {
            return None;
        }
        let leaf16 = core::arch::x86_64::__cpuid(0x16);
        let base_mhz = u128::from(leaf16.eax & 0xffff);
        if base_mhz == 0 {
            return None;
        }
        (base_mhz * 1_000_000 * denom) / numer
    };
    if crystal_hz == 0 {
        return None;
    }
    let tsc_hz = ((crystal_hz * numer) / denom) as u64;
    if !(MIN_VALID_TSC_HZ..=MAX_VALID_TSC_HZ).contains(&tsc_hz) {
        return None;
    }
    let tsc_window = tsc_hz / 100;
    if tsc_window == 0 {
        return None;
    }

    let _guard = Mask::acquire();
    write_lapic_reg(LAPIC_TIMER_DIVIDE_CONFIG, TIMER_DIV_16);
    write_lapic_reg(LAPIC_LVT_TIMER, LVT_MASKED);
    let tsc_start = read_tsc();
    write_lapic_reg(LAPIC_TIMER_INIT_COUNT, u32::MAX);
    let mut reached = false;
    for _ in 0..MAX_TSC_CALIB_SPINS {
        if read_tsc().wrapping_sub(tsc_start) >= tsc_window {
            reached = true;
            break;
        }
        core::hint::spin_loop();
    }
    let lapic_cur = read_lapic_reg(LAPIC_TIMER_CURRENT_COUNT);
    let tsc_end = read_tsc();
    write_lapic_reg(LAPIC_TIMER_INIT_COUNT, 0);
    if !reached {
        return None;
    }
    let delta_tsc = tsc_end.wrapping_sub(tsc_start);
    let delta_lapic = u32::MAX - lapic_cur;
    if delta_tsc == 0 || delta_lapic < 100 {
        return None;
    }
    let lapic_per_10ms = ((u128::from(delta_lapic) * u128::from(tsc_window))
        / u128::from(delta_tsc))
    .clamp(1_000, u128::from(u32::MAX)) as u32;
    Some((tsc_hz, lapic_per_10ms))
}

/// Tier 2 calibration: polled 8254 PIT Channel 2 one-shot (`0x61`/`0x42`/`0x43`)
/// for 10 ms (`PIT_DIVISOR = 11_932` at `1_193_182 Hz`) with a bounded poll
/// ceiling, measuring TSC and LAPIC timer simultaneously with zero PIC IRQs.
fn calibrate_via_pit_ch2() -> Option<(u64, u32)> {
    let _guard = Mask::acquire();
    // SAFETY: Ring-0 BSP with IF=0 exclusively accesses legacy PIT Channel 2
    // ports (`0x42`/`0x43`) and Port B (`0x61`) with speaker data bit 1 cleared.
    unsafe {
        let orig_61 = io::read_u8(PC_SPEAKER_PORT);
        if orig_61 == 0xff {
            return None;
        }
        let base_61 = orig_61 & PC_SPK_NMI_MASK;
        io::write_u8(PC_SPEAKER_PORT, base_61);
        io::write_u8(PIT_CMD_PORT, PIT_CH2_MODE0_LOHI);
        io::write_u8(PIT_CH2_PORT, (PIT_DIVISOR & 0xff) as u8);
        io::write_u8(PIT_CH2_PORT, (PIT_DIVISOR >> 8) as u8);
        // Mode 0 holds OUT2 (bit 5) low until terminal count; reject floating/stuck ports.
        let pre_status = io::read_u8(PC_SPEAKER_PORT);
        if pre_status == 0xff || (pre_status & PC_SPK_OUT2) != 0 {
            return None;
        }

        write_lapic_reg(LAPIC_TIMER_DIVIDE_CONFIG, TIMER_DIV_16);
        write_lapic_reg(LAPIC_LVT_TIMER, LVT_MASKED);
        let tsc_start = read_tsc();
        write_lapic_reg(LAPIC_TIMER_INIT_COUNT, u32::MAX);
        io::write_u8(PC_SPEAKER_PORT, base_61 | PC_SPK_GATE2);

        let mut completed = false;
        for _ in 0..MAX_PIT_POLL_ITERS {
            if (io::read_u8(PC_SPEAKER_PORT) & PC_SPK_OUT2) != 0 {
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        let lapic_cur = read_lapic_reg(LAPIC_TIMER_CURRENT_COUNT);
        let tsc_end = read_tsc();
        write_lapic_reg(LAPIC_TIMER_INIT_COUNT, 0);
        io::write_u8(PC_SPEAKER_PORT, base_61);

        if !completed {
            return None;
        }
        let delta_tsc = tsc_end.wrapping_sub(tsc_start);
        let delta_lapic = u32::MAX - lapic_cur;
        if delta_tsc == 0 || delta_lapic < 100 {
            return None;
        }
        let pit_hz = u128::from(PIT_INPUT_HZ);
        let pit_div = u128::from(PIT_DIVISOR);
        let tsc_hz = ((u128::from(delta_tsc) * pit_hz) / pit_div) as u64;
        if !(MIN_VALID_TSC_HZ..=MAX_VALID_TSC_HZ).contains(&tsc_hz) {
            return None;
        }
        let lapic_hz = (u128::from(delta_lapic) * pit_hz) / pit_div;
        let lapic_per_10ms = (lapic_hz / 100).clamp(1_000, u128::from(u32::MAX)) as u32;
        Some((tsc_hz, lapic_per_10ms))
    }
}

/// 3-tier PIC-independent calibration returning `(tsc_hz, lapic_ticks_per_10ms)`:
/// 1. `CPUID.15H`/`16H` + 10 ms TSC spin (native Intel Alder Lake & modern CPUs),
/// 2. Polled PIT Channel 2 (`0x61`/`0x42`/`0x43`) bounded 10 ms one-shot (QEMU/legacy),
/// 3. Deterministic conservative fallback (`2 GHz` TSC / `10_000` LAPIC ticks per 10 ms).
fn calibrate_timers() -> (u64, u32) {
    if let Some(calibrated) = calibrate_via_cpuid() {
        return calibrated;
    }
    if let Some(calibrated) = calibrate_via_pit_ch2() {
        return calibrated;
    }
    (FALLBACK_TSC_HZ, FALLBACK_LAPIC_TICKS_PER_10MS)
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
