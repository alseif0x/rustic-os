// SPDX-License-Identifier: Apache-2.0
//! Emulated x86 Local APIC (xAPIC MMIO + x2APIC MSRs + One-Shot/Periodic/TSC-Deadline timers)
//! and 24-entry I/O APIC (`M95`).

/// Standard Local APIC MMIO base guest physical address (`4 KiB`).
pub const LAPIC_BASE: u64 = 0xFEE0_0000;
/// Local APIC MMIO window size (`4 KiB`).
pub const LAPIC_SIZE: u64 = 0x1000;
/// Standard I/O APIC MMIO base guest physical address (`4 KiB`).
pub const IOAPIC_BASE: u64 = 0xFEC0_0000;
/// I/O APIC MMIO window size (`4 KiB`).
pub const IOAPIC_SIZE: u64 = 0x1000;

/// Architectural `IA32_TSC_DEADLINE` MSR (`0x6E0`).
pub const IA32_TSC_DEADLINE_MSR: u32 = 0x0000_06E0;
/// First x2APIC MSR (`0x800`).
pub const X2APIC_MSR_BASE: u32 = 0x0000_0800;
/// Last x2APIC MSR (`0x83F`, `SELF_IPI`).
pub const X2APIC_MSR_END: u32 = 0x0000_083F;

/// LAPIC Version Register (`0x0005_0014`: version 0x14, max LVT entry = 5 -> 6 LVT entries).
pub const LAPIC_VERSION_VALUE: u32 = 0x0005_0014;
/// IOAPIC Version Register (`0x0017_0011`: version 0x11, max redir entry = 23 -> 24 entries).
pub const IOAPIC_VERSION_VALUE: u32 = 0x0017_0011;
/// Number of IOAPIC redirection table entries (`0..24`).
pub const IOAPIC_NUM_REDIR: usize = 24;

/// Virtual LAPIC bus clock frequency (`1 GHz` = 1 tick per ns before divide configuration).
pub const LAPIC_BUS_FREQ_HZ: u64 = 1_000_000_000;
/// Default virtual TSC frequency used for TSC-Deadline remaining-ns estimation (`1 GHz`).
pub const DEFAULT_TSC_FREQ_HZ: u64 = 1_000_000_000;

const LVT_MASK_BIT: u32 = 1 << 16;
const SVR_ENABLE_BIT: u32 = 1 << 8;
const TIMER_MODE_SHIFT: u32 = 17;
const TIMER_MODE_ONESHOT: u32 = 0;
const TIMER_MODE_PERIODIC: u32 = 1;
const TIMER_MODE_TSC_DEADLINE: u32 = 2;

/// Pure-Rust Ring-3 Local APIC supporting both xAPIC MMIO and x2APIC MSR interfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalApic {
    id: u32,
    tpr: u32,
    ldr: u32,
    dfr: u32,
    svr: u32,
    isr: [u32; 8],
    tmr: [u32; 8],
    irr: [u32; 8],
    esr: u32,
    esr_pending: u32,
    icr_lo: u32,
    icr_hi: u32,
    lvt_timer: u32,
    lvt_thermal: u32,
    lvt_perf: u32,
    lvt_lint0: u32,
    lvt_lint1: u32,
    lvt_error: u32,
    timer_init: u32,
    timer_current: u32,
    timer_div: u32,
    timer_armed: bool,
    timer_accum_ns: u64,
    tsc_deadline: u64,
    last_tsc: u64,
    tsc_hz: u64,
}

impl Default for LocalApic {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalApic {
    /// Creates a reset BSP Local APIC (ID=0, SVR software-enabled `0x1FF`, all LVTs masked).
    pub const fn new() -> Self {
        Self {
            id: 0,
            tpr: 0,
            ldr: 0,
            dfr: 0xFFFF_FFFF,
            svr: 0x0000_01FF,
            isr: [0; 8],
            tmr: [0; 8],
            irr: [0; 8],
            esr: 0,
            esr_pending: 0,
            icr_lo: 0,
            icr_hi: 0,
            lvt_timer: LVT_MASK_BIT,
            lvt_thermal: LVT_MASK_BIT,
            lvt_perf: LVT_MASK_BIT,
            lvt_lint0: LVT_MASK_BIT,
            lvt_lint1: LVT_MASK_BIT,
            lvt_error: LVT_MASK_BIT,
            timer_init: 0,
            timer_current: 0,
            timer_div: 0,
            timer_armed: false,
            timer_accum_ns: 0,
            tsc_deadline: 0,
            last_tsc: 0,
            tsc_hz: DEFAULT_TSC_FREQ_HZ,
        }
    }

    /// Reads a 32-bit Local APIC register at 4 KiB-relative MMIO `offset`.
    pub fn mmio_read(&self, offset: u64) -> u32 {
        match offset & 0xFF0 {
            0x020 => self.id,
            0x030 => LAPIC_VERSION_VALUE,
            0x080 => self.tpr,
            0x0A0 => self.ppr(),
            0x0D0 => self.ldr,
            0x0E0 => self.dfr,
            0x0F0 => self.svr,
            0x100..=0x170 => self.isr[((offset - 0x100) >> 4) as usize],
            0x180..=0x1F0 => self.tmr[((offset - 0x180) >> 4) as usize],
            0x200..=0x270 => self.irr[((offset - 0x200) >> 4) as usize],
            0x280 => self.esr,
            0x300 => self.icr_lo,
            0x310 => self.icr_hi,
            0x320 => self.lvt_timer,
            0x330 => self.lvt_thermal,
            0x340 => self.lvt_perf,
            0x350 => self.lvt_lint0,
            0x360 => self.lvt_lint1,
            0x370 => self.lvt_error,
            0x380 => self.timer_init,
            0x390 => {
                if self.timer_mode() == TIMER_MODE_TSC_DEADLINE {
                    0
                } else {
                    self.timer_current
                }
            }
            0x3E0 => self.timer_div,
            _ => 0,
        }
    }

    /// Writes a 32-bit value to a Local APIC register at 4 KiB-relative MMIO `offset`.
    pub fn mmio_write(&mut self, offset: u64, val: u32) {
        match offset & 0xFF0 {
            0x020 => self.id = val & 0xFF00_0000,
            0x080 => self.tpr = val & 0xFF,
            0x0B0 => self.eoi(),
            0x0D0 => self.ldr = val & 0xFF00_0000,
            0x0E0 => self.dfr = val | 0x0FFF_FFFF,
            0x0F0 => {
                self.svr = val & 0x0000_13FF;
                if (self.svr & SVR_ENABLE_BIT) == 0 {
                    // Intel SDM: software disabling masks all LVT entries.
                    self.lvt_timer |= LVT_MASK_BIT;
                    self.lvt_thermal |= LVT_MASK_BIT;
                    self.lvt_perf |= LVT_MASK_BIT;
                    self.lvt_lint0 |= LVT_MASK_BIT;
                    self.lvt_lint1 |= LVT_MASK_BIT;
                    self.lvt_error |= LVT_MASK_BIT;
                }
            }
            0x280 => {
                self.esr = self.esr_pending;
                self.esr_pending = 0;
            }
            0x300 => {
                // Delivery status (bit 12) clears immediately on virtual delivery.
                self.icr_lo = val & !(1 << 12);
                let shorthand = (val >> 18) & 0x3;
                let delivery_mode = (val >> 8) & 0x7;
                if (shorthand == 1 || shorthand == 2) && delivery_mode == 0 {
                    self.raise_vector((val & 0xFF) as u8);
                }
            }
            0x310 => self.icr_hi = val & 0xFF00_0000,
            0x320 => {
                let prev_mode = self.timer_mode();
                self.lvt_timer = val & 0x0007_00FF;
                let next_mode = self.timer_mode();
                if prev_mode != next_mode {
                    self.tsc_deadline = 0;
                    self.timer_current = 0;
                    self.timer_armed = false;
                    self.timer_accum_ns = 0;
                }
            }
            0x330 => self.lvt_thermal = val & 0x0001_07FF,
            0x340 => self.lvt_perf = val & 0x0001_07FF,
            0x350 => self.lvt_lint0 = val & 0x0001_FFFF,
            0x360 => self.lvt_lint1 = val & 0x0001_FFFF,
            0x370 => self.lvt_error = val & 0x0001_00FF,
            0x380 => {
                self.timer_init = val;
                if self.timer_mode() != TIMER_MODE_TSC_DEADLINE {
                    self.timer_current = val;
                    self.timer_accum_ns = 0;
                    self.timer_armed = val != 0;
                }
            }
            0x3E0 => self.timer_div = val & 0x0B,
            _ => {}
        }
    }

    /// Reads an x2APIC MSR (`0x800..=0x83F`) or `IA32_TSC_DEADLINE` (`0x6E0`).
    pub fn msr_read(&self, msr: u32) -> Option<u64> {
        if msr == IA32_TSC_DEADLINE_MSR {
            return Some(self.tsc_deadline);
        }
        if !(X2APIC_MSR_BASE..=X2APIC_MSR_END).contains(&msr) {
            return None;
        }
        match msr {
            0x802 => Some(u64::from(self.id >> 24)),
            0x830 => Some((u64::from(self.icr_hi) << 32) | u64::from(self.icr_lo)),
            _ => {
                let off = u64::from(msr - X2APIC_MSR_BASE) << 4;
                Some(u64::from(self.mmio_read(off)))
            }
        }
    }

    /// Writes an x2APIC MSR (`0x800..=0x83F`) or `IA32_TSC_DEADLINE` (`0x6E0`).
    /// Returns `true` if `msr` belonged to the Local APIC bank.
    pub fn msr_write(&mut self, msr: u32, val: u64) -> bool {
        if msr == IA32_TSC_DEADLINE_MSR {
            if self.timer_mode() == TIMER_MODE_TSC_DEADLINE {
                self.tsc_deadline = val;
            }
            return true;
        }
        if !(X2APIC_MSR_BASE..=X2APIC_MSR_END).contains(&msr) {
            return false;
        }
        match msr {
            0x802 => {} // x2APIC ID is read-only.
            0x80B => self.eoi(),
            0x830 => {
                self.icr_hi = (val >> 32) as u32;
                self.mmio_write(0x300, val as u32);
            }
            0x83F => self.raise_vector((val & 0xFF) as u8),
            _ => {
                let off = u64::from(msr - X2APIC_MSR_BASE) << 4;
                self.mmio_write(off, val as u32);
            }
        }
        true
    }

    /// Advances the Local APIC timer by `delta_ns` nanoseconds at monotonic guest TSC `tsc_now`,
    /// raising the programmed `LVT_TIMER` interrupt vector on expiry if unmasked.
    pub fn advance_ns(&mut self, delta_ns: u64, tsc_now: u64) {
        self.last_tsc = tsc_now;
        let vec = (self.lvt_timer & 0xFF) as u8;
        let unmasked = (self.lvt_timer & LVT_MASK_BIT) == 0;

        match self.timer_mode() {
            TIMER_MODE_TSC_DEADLINE => {
                if self.tsc_deadline != 0 && tsc_now >= self.tsc_deadline {
                    self.tsc_deadline = 0;
                    if unmasked {
                        self.raise_vector(vec);
                    }
                }
            }
            TIMER_MODE_ONESHOT => {
                if !self.timer_armed || self.timer_current == 0 || delta_ns == 0 {
                    return;
                }
                let div = self.timer_divider();
                let total_ns = self.timer_accum_ns.saturating_add(delta_ns);
                let ticks = total_ns / div;
                self.timer_accum_ns = total_ns % div;
                if ticks >= u64::from(self.timer_current) {
                    self.timer_current = 0;
                    self.timer_armed = false;
                    self.timer_accum_ns = 0;
                    if unmasked {
                        self.raise_vector(vec);
                    }
                } else {
                    self.timer_current -= ticks as u32;
                }
            }
            TIMER_MODE_PERIODIC => {
                if !self.timer_armed || self.timer_init == 0 || delta_ns == 0 {
                    return;
                }
                let div = self.timer_divider();
                let total_ns = self.timer_accum_ns.saturating_add(delta_ns);
                let ticks = total_ns / div;
                self.timer_accum_ns = total_ns % div;
                if ticks >= u64::from(self.timer_current) {
                    if unmasked {
                        self.raise_vector(vec);
                    }
                    let period = u64::from(self.timer_init);
                    let overshoot = ticks - u64::from(self.timer_current);
                    let rem = overshoot % period;
                    self.timer_current = (period - rem) as u32;
                } else {
                    self.timer_current -= ticks as u32;
                }
            }
            _ => {}
        }
    }

    /// Returns nanoseconds until the next unmasked LAPIC timer expiration, if armed.
    pub fn next_deadline_ns(&self) -> Option<u64> {
        if (self.lvt_timer & LVT_MASK_BIT) != 0 {
            return None;
        }
        match self.timer_mode() {
            TIMER_MODE_ONESHOT | TIMER_MODE_PERIODIC => {
                if !self.timer_armed || self.timer_current == 0 {
                    return None;
                }
                let div = self.timer_divider();
                let total = u64::from(self.timer_current).saturating_mul(div);
                Some(total.saturating_sub(self.timer_accum_ns))
            }
            TIMER_MODE_TSC_DEADLINE => {
                if self.tsc_deadline == 0 {
                    return None;
                }
                let rem_tsc = self.tsc_deadline.saturating_sub(self.last_tsc);
                let ns = (u128::from(rem_tsc).saturating_mul(1_000_000_000))
                    / u128::from(self.tsc_hz.max(1));
                Some(u64::try_from(ns).unwrap_or(u64::MAX))
            }
            _ => None,
        }
    }

    /// Marks vector `vec` (`16..=255`) pending in the Interrupt Request Register (`IRR`).
    pub fn raise_vector(&mut self, vec: u8) {
        if vec < 16 {
            // Bit 6: Received Illegal Vector.
            self.esr_pending |= 1 << 6;
            return;
        }
        let word = usize::from(vec >> 5);
        let bit = 1u32 << (vec & 31);
        self.irr[word] |= bit;
    }

    /// Returns `true` if a pending `IRR` vector currently outranks both `TPR` and `ISR`
    /// while the APIC is software-enabled.
    pub fn has_deliverable_vector(&self) -> bool {
        self.peek_deliverable_vector().is_some()
    }

    /// Returns the highest-priority pending vector eligible for CPU delivery without
    /// modifying `IRR` or `ISR`.
    pub fn peek_deliverable_vector(&self) -> Option<u8> {
        if (self.svr & SVR_ENABLE_BIT) == 0 {
            return None;
        }
        let irr_vec = highest_set_bit(&self.irr)?;
        let irr_prio = irr_vec >> 4;
        let tpr_prio = ((self.tpr & 0xFF) as u8) >> 4;
        if irr_prio <= tpr_prio {
            return None;
        }
        if let Some(isr_vec) = highest_set_bit(&self.isr)
            && irr_prio <= (isr_vec >> 4)
        {
            return None;
        }
        Some(irr_vec)
    }

    /// Pops the highest-priority deliverable vector from `IRR`, moves its bit into `ISR`,
    /// and returns it for VM-Entry interrupt injection.
    pub fn pop_deliverable_vector(&mut self) -> Option<u8> {
        let vec = self.peek_deliverable_vector()?;
        let word = usize::from(vec >> 5);
        let bit = 1u32 << (vec & 31);
        self.irr[word] &= !bit;
        self.isr[word] |= bit;
        Some(vec)
    }

    /// End-Of-Interrupt: clears the highest-priority set bit in `ISR`.
    pub fn eoi(&mut self) {
        if let Some(isr_vec) = highest_set_bit(&self.isr) {
            let word = usize::from(isr_vec >> 5);
            let bit = 1u32 << (isr_vec & 31);
            self.isr[word] &= !bit;
        }
    }

    fn ppr(&self) -> u32 {
        let tpr_class = self.tpr & 0xF0;
        let isr_class = highest_set_bit(&self.isr).map_or(0, |v| u32::from(v & 0xF0));
        tpr_class.max(isr_class)
    }

    const fn timer_mode(&self) -> u32 {
        (self.lvt_timer >> TIMER_MODE_SHIFT) & 0x3
    }

    /// Decodes Intel SDM `TIMER_DIV` (`0x3E0`) bits `[3, 1, 0]` into `{1, 2, 4, 8, 16, 32, 64, 128}`.
    pub const fn timer_divider(&self) -> u64 {
        let enc = ((self.timer_div & 0x8) >> 1) | (self.timer_div & 0x3);
        match enc {
            0 => 2,
            1 => 4,
            2 => 8,
            3 => 16,
            4 => 32,
            5 => 64,
            6 => 128,
            _ => 1,
        }
    }
}

fn highest_set_bit(regs: &[u32; 8]) -> Option<u8> {
    for idx in (0..8).rev() {
        let word = regs[idx];
        if word != 0 {
            let bit = 31 - word.leading_zeros() as u8;
            return Some((idx as u8) * 32 + bit);
        }
    }
    None
}

/// Pure-Rust Ring-3 24-pin Intel 82093AA I/O APIC emulator (`0xFEC0_0000`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoApic {
    id: u32,
    ioregsel: u32,
    redir: [u64; IOAPIC_NUM_REDIR],
}

impl Default for IoApic {
    fn default() -> Self {
        Self::new()
    }
}

impl IoApic {
    /// Creates a reset I/O APIC (ID=1 matching MADT, all 24 redirection entries masked).
    pub const fn new() -> Self {
        Self {
            id: 1 << 24,
            ioregsel: 0,
            redir: [1 << 16; IOAPIC_NUM_REDIR],
        }
    }

    /// Reads an I/O APIC register at 4 KiB-relative MMIO `offset` (`0x00` IOREGSEL, `0x10` IOWIN).
    pub fn mmio_read(&self, offset: u64) -> u32 {
        match offset & 0xFF {
            0x00 => self.ioregsel,
            0x10 => match self.ioregsel {
                0x00 => self.id,
                0x01 => IOAPIC_VERSION_VALUE,
                0x02 => self.id,
                0x10..=0x3F => {
                    let idx = ((self.ioregsel - 0x10) >> 1) as usize;
                    let entry = self.redir[idx];
                    if (self.ioregsel & 1) == 0 {
                        entry as u32
                    } else {
                        (entry >> 32) as u32
                    }
                }
                _ => 0,
            },
            _ => 0,
        }
    }

    /// Writes an I/O APIC register at 4 KiB-relative MMIO `offset` (`0x00` IOREGSEL, `0x10` IOWIN).
    pub fn mmio_write(&mut self, offset: u64, val: u32) {
        match offset & 0xFF {
            0x00 => self.ioregsel = val & 0xFF,
            0x10 => match self.ioregsel {
                0x00 => self.id = val & 0x0F00_0000,
                0x10..=0x3F => {
                    let idx = ((self.ioregsel - 0x10) >> 1) as usize;
                    if (self.ioregsel & 1) == 0 {
                        self.redir[idx] =
                            (self.redir[idx] & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                    } else {
                        self.redir[idx] =
                            (self.redir[idx] & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    /// Returns the raw 64-bit redirection entry for `gsi` (`0..24`), if valid.
    pub fn redir_entry(&self, gsi: u8) -> Option<u64> {
        self.redir.get(usize::from(gsi)).copied()
    }

    /// Routes Global System Interrupt `gsi` (`0..24`) into `lapic` if unmasked (`bit 16 == 0`).
    /// Returns `true` when an interrupt vector was delivered to `lapic`.
    pub fn raise_gsi(&self, gsi: u8, lapic: &mut LocalApic) -> bool {
        let Some(&entry) = self.redir.get(usize::from(gsi)) else {
            return false;
        };
        if (entry & (1 << 16)) != 0 {
            return false;
        }
        let vec = (entry & 0xFF) as u8;
        if vec < 16 {
            return false;
        }
        lapic.raise_vector(vec);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lapic_registers_priority_tpr_and_eoi_work() {
        let mut apic = LocalApic::new();
        assert_eq!(apic.mmio_read(0x020), 0);
        assert_eq!(apic.mmio_read(0x030), LAPIC_VERSION_VALUE);
        assert_eq!(apic.mmio_read(0x0F0), 0x0000_01FF);

        // Raise two vectors in different priority classes (0x32 < 0x51).
        apic.raise_vector(0x32);
        apic.raise_vector(0x51);
        assert_ne!(apic.mmio_read(0x210) & (1 << (0x32 - 32)), 0);
        assert_ne!(apic.mmio_read(0x220) & (1 << (0x51 - 64)), 0);

        // TPR = 0x50 masks 0x51 (same class 5 <= 5).
        apic.mmio_write(0x080, 0x50);
        assert_eq!(apic.pop_deliverable_vector(), None);

        // Lower TPR to 0x40 -> 0x51 delivers first, moves IRR -> ISR.
        apic.mmio_write(0x080, 0x40);
        assert_eq!(apic.pop_deliverable_vector(), Some(0x51));
        assert_eq!(apic.mmio_read(0x220) & (1 << (0x51 - 64)), 0);
        assert_ne!(apic.mmio_read(0x120) & (1 << (0x51 - 64)), 0);

        // Lower-priority 0x32 cannot preempt 0x51 even with TPR=0 until EOI.
        apic.mmio_write(0x080, 0x00);
        assert_eq!(apic.pop_deliverable_vector(), None);

        // EOI clears 0x51 from ISR -> 0x32 becomes deliverable.
        apic.mmio_write(0x0B0, 0);
        assert_eq!(apic.mmio_read(0x120), 0);
        assert_eq!(apic.pop_deliverable_vector(), Some(0x32));
        apic.eoi();
        assert_eq!(apic.pop_deliverable_vector(), None);

        // Software disable via SVR bit 8 prevents delivery.
        apic.mmio_write(0x0F0, 0x0000_00FF);
        apic.raise_vector(0x60);
        assert_eq!(apic.pop_deliverable_vector(), None);
        apic.mmio_write(0x0F0, 0x0000_01FF);
        assert_eq!(apic.pop_deliverable_vector(), Some(0x60));
    }

    #[test]
    fn lapic_oneshot_periodic_and_tsc_deadline_timers_plus_x2apic_msrs() {
        let mut apic = LocalApic::new();

        // --- One-Shot mode with divider 4 (enc = 0x1), initial count = 100 (400 ns) ---
        apic.mmio_write(0x3E0, 0x01); // div = 4
        assert_eq!(apic.timer_divider(), 4);
        apic.mmio_write(0x320, 0x0000_00EC); // vector 0xEC, One-Shot, unmasked
        apic.mmio_write(0x380, 100);
        assert_eq!(apic.next_deadline_ns(), Some(400));

        apic.advance_ns(150, 150); // 37 ticks elapsed (2 ns fractional remainder)
        assert_eq!(apic.mmio_read(0x390), 63);
        assert_eq!(apic.next_deadline_ns(), Some(250));
        assert_eq!(apic.pop_deliverable_vector(), None);

        apic.advance_ns(250, 400); // fires!
        assert_eq!(apic.mmio_read(0x390), 0);
        assert_eq!(apic.next_deadline_ns(), None);
        assert_eq!(apic.pop_deliverable_vector(), Some(0xEC));
        apic.eoi();

        // --- Periodic mode with divider 1 (enc = 0xB), initial count = 50 (50 ns) ---
        apic.mmio_write(0x3E0, 0x0B); // div = 1
        assert_eq!(apic.timer_divider(), 1);
        apic.mmio_write(0x320, (1 << 17) | 0x0000_00EF); // vector 0xEF, Periodic
        apic.mmio_write(0x380, 50);
        assert_eq!(apic.next_deadline_ns(), Some(50));

        apic.advance_ns(65, 465); // fires once and reloads to 35
        assert_eq!(apic.pop_deliverable_vector(), Some(0xEF));
        apic.eoi();
        assert_eq!(apic.mmio_read(0x390), 35);
        assert_eq!(apic.next_deadline_ns(), Some(35));

        apic.advance_ns(35, 500); // fires again and reloads to 50
        assert_eq!(apic.pop_deliverable_vector(), Some(0xEF));
        apic.eoi();
        assert_eq!(apic.mmio_read(0x390), 50);

        // --- TSC-Deadline mode via x2APIC MSRs + IA32_TSC_DEADLINE ---
        assert!(apic.msr_write(0x832, (2 << 17) | 0xF0)); // LVT_TIMER = TSC-Deadline, vec 0xF0
        assert_eq!(apic.msr_read(0x803), Some(u64::from(LAPIC_VERSION_VALUE)));
        assert!(apic.msr_write(IA32_TSC_DEADLINE_MSR, 1_500));
        assert_eq!(apic.msr_read(IA32_TSC_DEADLINE_MSR), Some(1_500));
        assert_eq!(apic.next_deadline_ns(), Some(1_000));

        apic.advance_ns(500, 1_000);
        assert_eq!(apic.pop_deliverable_vector(), None);
        assert_eq!(apic.next_deadline_ns(), Some(500));

        apic.advance_ns(500, 1_500);
        assert_eq!(apic.pop_deliverable_vector(), Some(0xF0));
        assert_eq!(apic.msr_read(IA32_TSC_DEADLINE_MSR), Some(0));
        assert!(apic.msr_write(0x80B, 0)); // x2APIC EOI
        assert_eq!(apic.msr_read(0x817), Some(0)); // ISR7 cleared
    }

    #[test]
    fn ioapic_24_entry_redirection_routes_unmasked_gsi_to_lapic() {
        let mut ioapic = IoApic::new();
        let mut lapic = LocalApic::new();

        // Check ID, VER, ARB
        ioapic.mmio_write(0x00, 0x00);
        assert_eq!(ioapic.mmio_read(0x10), 1 << 24);
        ioapic.mmio_write(0x00, 0x01);
        assert_eq!(ioapic.mmio_read(0x10), IOAPIC_VERSION_VALUE);
        ioapic.mmio_write(0x00, 0x02);
        assert_eq!(ioapic.mmio_read(0x10), 1 << 24);

        // GSI 5 starts masked -> does not deliver.
        assert!(!ioapic.raise_gsi(5, &mut lapic));
        assert_eq!(lapic.pop_deliverable_vector(), None);

        // Program IOREDTBL[5] (regs 0x1A low, 0x1B high) -> vector 0x35, unmasked, dest APIC 0.
        ioapic.mmio_write(0x00, 0x10 + 5 * 2);
        ioapic.mmio_write(0x10, 0x0000_0035);
        ioapic.mmio_write(0x00, 0x10 + 5 * 2 + 1);
        ioapic.mmio_write(0x10, 0x0000_0000);

        assert_eq!(ioapic.redir_entry(5), Some(0x35));
        assert!(ioapic.raise_gsi(5, &mut lapic));
        assert_eq!(lapic.pop_deliverable_vector(), Some(0x35));
        lapic.eoi();

        // Program last entry GSI 23 (regs 0x3E/0x3F) -> vector 0x47.
        ioapic.mmio_write(0x00, 0x3E);
        ioapic.mmio_write(0x10, 0x0000_0047);
        assert!(ioapic.raise_gsi(23, &mut lapic));
        assert_eq!(lapic.pop_deliverable_vector(), Some(0x47));
        // Out-of-range GSI 24 returns false.
        assert!(!ioapic.raise_gsi(24, &mut lapic));
    }
}
