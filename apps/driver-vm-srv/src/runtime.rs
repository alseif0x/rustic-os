// SPDX-License-Identifier: Apache-2.0
//! Persistent event-driven Driver-Domain VMM runtime (`M95`).
//!
//! Coordinates vCPU execution slices over scatter-gather [`GuestMem`], routes platform
//! MMIO (`VirtIO-MMIO`, `LocalApic`, `IoApic`, `PCIe ECAM`), synchronizes live guest MSI
//! bindings via [`PciIrqForwarder`], injects LAPIC interrupts respecting `RFLAGS.IF` and
//! `VCPU_FLAG_IRQ_WINDOW`, and supports clean non-busy `HLT` idle/resume cycles.

use alloc::string::String;
use rustic_sdk::vm::{
    EXIT_CPUID, EXIT_CR_ACCESS, EXIT_EPT_VIOLATION, EXIT_EXTERNAL_INTERRUPT, EXIT_HLT,
    EXIT_INTERRUPT_WINDOW, EXIT_IO, EXIT_MSR_READ, EXIT_MSR_WRITE, EXIT_PREEMPTION_TIMER,
    EXIT_XSETBV, VCPU_FLAG_IRQ_WINDOW, VmVcpuState,
};

use crate::{
    dataplane::{DriverControlMsg, WifiDataPlaneBridge},
    devices::PlatformDevices,
    guest_mem::GuestMem,
    mmio_decode::handle_platform_mmio_exit,
    protocol::DriverDomainReport,
    virtio_mmio::{VIRTIO_NET_GSI, VirtioMmioBus},
    vmm::VcpuRunner,
};

const RFLAGS_IF: u64 = 1 << 9;

/// Callback boundary invoked when a guest enables, retargets, or disables MSI on a
/// passthrough PCIe slot so the host VMM can bind hardware PCIe IRQs to guest vectors.
pub trait PciIrqForwarder {
    fn bind_guest_vector(&mut self, slot: u8, vector: u8);
    fn unbind_slot(&mut self, slot: u8);
}

/// No-op [`PciIrqForwarder`] used when hardware PCIe IRQ forwarding is unbound or mocked.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopIrqForwarder;

impl PciIrqForwarder for NoopIrqForwarder {
    fn bind_guest_vector(&mut self, _slot: u8, _vector: u8) {}
    fn unbind_slot(&mut self, _slot: u8) {}
}

/// Outcome of one vCPU execution step in [`DriverDomainRuntime::step_once`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    /// Exit serviced cleanly; vCPU is runnable for the next step.
    Continue,
    /// Host external interrupt preempted vCPU; re-enter without charging step budget.
    ExternalInterrupt,
    /// Guest executed `HLT` and is idle until an interrupt or timer deadline wakes it.
    Halted { next_deadline_ns: Option<u64> },
    /// Fatal/unhandled VM-Exit or runner termination.
    Stopped,
}

/// Outcome of one bounded execution slice in [`DriverDomainRuntime::run_slice_budget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunSliceResult {
    /// Guest halted cleanly; caller may sleep until `next_deadline_ns` or external wakeup.
    Halted { next_deadline_ns: Option<u64> },
    /// Step or external-interrupt budget exhausted; vCPU remains runnable.
    BudgetExhausted,
    /// Fatal/unhandled VM-Exit or runner stopped.
    Stopped,
}

/// Encapsulated Ring-3 Driver-Domain VM runtime state for both one-shot microguest
/// validation and persistent Linux Driver-Domain execution.
#[derive(Clone, Debug)]
pub struct DriverDomainRuntime {
    pub vcpu: VmVcpuState,
    pub bus: VirtioMmioBus,
    pub devices: PlatformDevices,
    pub bridge: WifiDataPlaneBridge,
    pub report: DriverDomainReport,
    pub last_exit: u32,
    pub halted: bool,
}

impl DriverDomainRuntime {
    pub fn new(
        vcpu: VmVcpuState,
        bus: VirtioMmioBus,
        devices: PlatformDevices,
        report: DriverDomainReport,
    ) -> Self {
        Self {
            vcpu,
            bus,
            devices,
            bridge: WifiDataPlaneBridge::new(),
            report,
            last_exit: 0,
            halted: false,
        }
    }

    /// Advances Local APIC timers by `delta_ns` nanoseconds at guest TSC `tsc_now`.
    pub fn tick_timers(&mut self, delta_ns: u64, tsc_now: u64) {
        self.devices.lapic.advance_ns(delta_ns, tsc_now);
    }

    /// Checks whether the Local APIC has a deliverable interrupt vector and queues it into
    /// `vcpu.inject_irq_vector` / `vcpu.inject_irq_pending` when `RFLAGS.IF == 1`.
    ///
    /// When a vector is pending while `RFLAGS.IF == 0`, sets [`VCPU_FLAG_IRQ_WINDOW`] so the
    /// hypervisor exits on `EXIT_INTERRUPT_WINDOW` as soon as interrupts become unmasked.
    pub fn inject_pending_lapic_irq(&mut self) -> bool {
        if self.vcpu.inject_irq_pending != 0 {
            self.halted = false;
            return true;
        }
        if !self.devices.lapic.has_deliverable_vector() {
            self.vcpu.flags &= !VCPU_FLAG_IRQ_WINDOW;
            return false;
        }
        if (self.vcpu.rflags & RFLAGS_IF) == 0 {
            self.vcpu.flags |= VCPU_FLAG_IRQ_WINDOW;
            return false;
        }
        if let Some(vec) = self.devices.lapic.pop_deliverable_vector() {
            self.vcpu.queue_irq(vec);
            self.vcpu.flags &= !VCPU_FLAG_IRQ_WINDOW;
            self.halted = false;
            return true;
        }
        false
    }

    /// Flushes pending guest PCIe MSI enable/retarget/disable writes into `forwarder`.
    pub fn sync_pci_msi_bindings(&mut self, forwarder: &mut impl PciIrqForwarder) {
        for upd in self.devices.pci_bus.take_msi_updates() {
            if upd.enabled && upd.vector >= 0x20 {
                forwarder.bind_guest_vector(upd.slot, upd.vector);
            } else {
                forwarder.unbind_slot(upd.slot);
            }
        }
    }

    /// Drains VirtIO-Net TX frames into [`WifiDataPlaneBridge`], applies any Wi-Fi/BT
    /// control-plane scan updates to [`Self::report`], and flushes host RX frames back
    /// into guest RAM, asserting IOAPIC GSI 5 if new RX interrupts are pending.
    pub fn pump_dataplane(&mut self, mem: &mut dyn GuestMem) {
        self.bridge.pump_from_bus(&mut self.bus);
        while let Some(msg) = self.bridge.pop_ctrl() {
            match msg {
                DriverControlMsg::WifiScanResp(aps) => {
                    self.report.networks_encoded = aps;
                }
                DriverControlMsg::BtScanResp(devs) => {
                    self.report.bt_devices_encoded = devs;
                    self.report.bt_enabled = true;
                    if self.report.bt_backend.is_empty() || self.report.bt_backend == "hci-standby"
                    {
                        self.report.bt_backend = String::from("rdrv-hci");
                    }
                }
                _ => {}
            }
        }
        let delivered = self.bridge.flush_to_bus(&mut self.bus, mem);
        if delivered > 0 && self.bus.net_irq_pending() {
            let _ = self.devices.raise_gsi(VIRTIO_NET_GSI);
        }
    }

    /// Synchronizes VirtIO, dataplane, serial, and `vmresume_count` counters into [`Self::report`].
    /// Preserves any fatal exit diagnostic already recorded in `self.report.guest_log`.
    pub fn sync_report_snapshot(&mut self) {
        let stats = self.bus.stats();
        let bstats = self.bridge.stats();
        let has_diag = self.report.guest_log.contains("|exit=")
            || self.report.guest_log.contains("|ept_violation");
        if !has_diag {
            self.report.guest_log = self.devices.serial_text();
        }
        self.report.virtio_mmio_exits = stats.mmio_reads.saturating_add(stats.mmio_writes);
        self.report.tx_frames = stats.tx_frames;
        self.report.rx_frames = stats.rx_frames;
        self.report.l2_bridged_tx = bstats.l2_tx_frames;
        self.report.l2_bridged_rx = bstats.l2_rx_frames;
        self.report.vmresume_count = u64::from(self.vcpu.vmresume_count);
        self.report.virtio_mac = VirtioMmioBus::format_mac(stats.mac);
        ensure_honest_bt_defaults(&mut self.report);
    }

    /// Executes a single VM-Run step, handling MMIO, PIO, CPUID, MSRs, interrupts, and `HLT`.
    pub fn step_once(
        &mut self,
        runner: &mut impl VcpuRunner,
        mem: &mut dyn GuestMem,
        forwarder: &mut impl PciIrqForwarder,
    ) -> StepOutcome {
        let has_irq = self.inject_pending_lapic_irq();
        if self.halted && !has_irq {
            return StepOutcome::Halted {
                next_deadline_ns: self.devices.lapic.next_deadline_ns(),
            };
        }

        let Some(exit) = runner.run_slice(&mut self.vcpu) else {
            return StepOutcome::Stopped;
        };
        self.last_exit = exit;
        if exit == EXIT_EXTERNAL_INTERRUPT {
            return StepOutcome::ExternalInterrupt;
        }
        self.report.guest_exits = self.report.guest_exits.saturating_add(1);

        match exit {
            EXIT_EPT_VIOLATION => {
                match handle_platform_mmio_exit(
                    mem,
                    &mut self.vcpu,
                    &mut self.bus,
                    &mut self.devices,
                ) {
                    Ok(true) => {
                        self.sync_pci_msi_bindings(forwarder);
                        self.pump_dataplane(mem);
                        StepOutcome::Continue
                    }
                    Ok(false) | Err(_) => {
                        self.report.guest_log = alloc::format!(
                            "{}|ept_violation gpa=0x{:x} rip=0x{:x}",
                            self.devices.serial_text(),
                            self.vcpu.guest_phys_addr,
                            self.vcpu.rip,
                        );
                        StepOutcome::Stopped
                    }
                }
            }
            EXIT_IO => {
                self.devices.handle_io(&mut self.vcpu);
                self.sync_pci_msi_bindings(forwarder);
                StepOutcome::Continue
            }
            EXIT_CPUID => {
                self.devices.handle_cpuid(&mut self.vcpu);
                StepOutcome::Continue
            }
            EXIT_MSR_READ => {
                self.devices.handle_msr(&mut self.vcpu, false);
                StepOutcome::Continue
            }
            EXIT_MSR_WRITE => {
                self.devices.handle_msr(&mut self.vcpu, true);
                StepOutcome::Continue
            }
            EXIT_INTERRUPT_WINDOW => {
                self.vcpu.flags &= !VCPU_FLAG_IRQ_WINDOW;
                StepOutcome::Continue
            }
            EXIT_PREEMPTION_TIMER => StepOutcome::Continue,
            EXIT_CR_ACCESS => {
                handle_cr_access(&mut self.vcpu);
                StepOutcome::Continue
            }
            EXIT_XSETBV => {
                let ilen = if self.vcpu.exit_instr_len != 0 {
                    u64::from(self.vcpu.exit_instr_len)
                } else {
                    3
                };
                self.vcpu.rip = self.vcpu.rip.wrapping_add(ilen);
                StepOutcome::Continue
            }
            EXIT_HLT => {
                let ilen = if self.vcpu.exit_instr_len != 0 {
                    u64::from(self.vcpu.exit_instr_len)
                } else {
                    1
                };
                self.vcpu.rip = self.vcpu.rip.wrapping_add(ilen);
                self.halted = true;
                self.pump_dataplane(mem);
                self.sync_report_snapshot();
                StepOutcome::Halted {
                    next_deadline_ns: self.devices.lapic.next_deadline_ns(),
                }
            }
            _ => {
                self.report.guest_log = alloc::format!(
                    "{}|exit={},rip=0x{:x},rax=0x{:x},qual=0x{:x},gpa=0x{:x},vmerr={}",
                    self.devices.serial_text(),
                    exit,
                    self.vcpu.rip,
                    self.vcpu.rax,
                    self.vcpu.exit_qualification,
                    self.vcpu.guest_phys_addr,
                    self.vcpu.vm_instr_error,
                );
                StepOutcome::Stopped
            }
        }
    }

    /// Runs up to `max_steps` non-external-interrupt exits (and at most `max_ext_intr`
    /// external-interrupt preemptions), returning early on `HLT` or fatal exit.
    pub fn run_slice_budget(
        &mut self,
        runner: &mut impl VcpuRunner,
        mem: &mut dyn GuestMem,
        forwarder: &mut impl PciIrqForwarder,
        max_steps: u32,
        max_ext_intr: u32,
    ) -> RunSliceResult {
        let mut steps = 0u32;
        let mut ext_intr = 0u32;

        while steps < max_steps && ext_intr < max_ext_intr {
            match self.step_once(runner, mem, forwarder) {
                StepOutcome::Continue => {
                    steps = steps.saturating_add(1);
                }
                StepOutcome::ExternalInterrupt => {
                    ext_intr = ext_intr.saturating_add(1);
                }
                StepOutcome::Halted { next_deadline_ns } => {
                    return RunSliceResult::Halted { next_deadline_ns };
                }
                StepOutcome::Stopped => {
                    return RunSliceResult::Stopped;
                }
            }
        }
        self.pump_dataplane(mem);
        self.sync_report_snapshot();
        RunSliceResult::BudgetExhausted
    }
}

fn read_vcpu_gpr(vcpu: &VmVcpuState, reg: u8) -> u64 {
    match reg & 0xF {
        0 => vcpu.rax,
        1 => vcpu.rcx,
        2 => vcpu.rdx,
        3 => vcpu.rbx,
        4 => vcpu.rsp,
        5 => vcpu.rbp,
        6 => vcpu.rsi,
        7 => vcpu.rdi,
        8 => vcpu.r8,
        9 => vcpu.r9,
        10 => vcpu.r10,
        11 => vcpu.r11,
        12 => vcpu.r12,
        13 => vcpu.r13,
        14 => vcpu.r14,
        _ => vcpu.r15,
    }
}

fn write_vcpu_gpr(vcpu: &mut VmVcpuState, reg: u8, val: u64) {
    match reg & 0xF {
        0 => vcpu.rax = val,
        1 => vcpu.rcx = val,
        2 => vcpu.rdx = val,
        3 => vcpu.rbx = val,
        4 => vcpu.rsp = val,
        5 => vcpu.rbp = val,
        6 => vcpu.rsi = val,
        7 => vcpu.rdi = val,
        8 => vcpu.r8 = val,
        9 => vcpu.r9 = val,
        10 => vcpu.r10 = val,
        11 => vcpu.r11 = val,
        12 => vcpu.r12 = val,
        13 => vcpu.r13 = val,
        14 => vcpu.r14 = val,
        _ => vcpu.r15 = val,
    }
}

/// Emulates Intel VMX `EXIT_CR_ACCESS` (`28`) for host-owned CR0/CR4 bits (`CR4.VMXE`,
/// `CR0.NE/NW/CD`) so Linux 64-bit `startup_64` and kernel CR updates never `#GP`.
fn handle_cr_access(vcpu: &mut VmVcpuState) {
    const CR0_PG: u64 = 1 << 31;
    const CR0_TS: u64 = 1 << 3;
    const CR4_VMXE: u64 = 1 << 13;
    const EFER_LME: u64 = 1 << 8;
    const EFER_LMA: u64 = 1 << 10;

    let qual = vcpu.exit_qualification;
    let cr_num = (qual & 0xF) as u8;
    let access_type = ((qual >> 4) & 0x3) as u8;
    let gpr = ((qual >> 8) & 0xF) as u8;

    match access_type {
        0 => {
            let val = read_vcpu_gpr(vcpu, gpr);
            match cr_num {
                0 => {
                    vcpu.cr0 = val;
                    if (val & CR0_PG) != 0 && (vcpu.efer & EFER_LME) != 0 {
                        vcpu.efer |= EFER_LMA;
                    } else if (val & CR0_PG) == 0 {
                        vcpu.efer &= !EFER_LMA;
                    }
                }
                3 => vcpu.cr3 = val,
                4 => vcpu.cr4 = val & !CR4_VMXE,
                _ => {}
            }
        }
        1 => {
            let val = match cr_num {
                0 => vcpu.cr0,
                3 => vcpu.cr3,
                4 => vcpu.cr4 & !CR4_VMXE,
                _ => 0,
            };
            write_vcpu_gpr(vcpu, gpr, val);
        }
        2 => vcpu.cr0 &= !CR0_TS,
        _ => {
            let src = (qual >> 16) & 0xFFFF;
            vcpu.cr0 = (vcpu.cr0 & !0xFFFF) | src;
        }
    }

    let ilen = if vcpu.exit_instr_len != 0 {
        u64::from(vcpu.exit_instr_len)
    } else {
        3
    };
    vcpu.rip = vcpu.rip.wrapping_add(ilen);
}

pub(crate) fn ensure_honest_bt_defaults(report: &mut DriverDomainReport) {
    if report.bt_backend.is_empty() {
        report.bt_backend = String::from("hci-standby");
    }
    if report.bt_controller_addr.is_empty() {
        report.bt_controller_addr = String::from("00:00:00:00:00:00");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        guest_mem::{ChunkedGuestMem, SliceGuestMem},
        pci_bus::{PCI_ECAM_BASE, VirtualPciBus, VirtualPciDevice},
        virtio_mmio::{VIRTIO_MMIO_NET_BASE, VIRTIO_NET_HDR_LEN},
    };
    use alloc::{collections::VecDeque, vec, vec::Vec};

    struct ScriptedRunner {
        exits: VecDeque<(u32, u64, Option<u64>)>,
        observed_irqs: Vec<(u8, u8)>,
        observed_flags: Vec<u16>,
        run_calls: u32,
    }

    impl ScriptedRunner {
        fn new() -> Self {
            Self {
                exits: VecDeque::new(),
                observed_irqs: Vec::new(),
                observed_flags: Vec::new(),
                run_calls: 0,
            }
        }
    }

    impl VcpuRunner for ScriptedRunner {
        fn run_slice(&mut self, state: &mut VmVcpuState) -> Option<u32> {
            self.run_calls += 1;
            self.observed_irqs
                .push((state.inject_irq_pending, state.inject_irq_vector));
            self.observed_flags.push(state.flags);
            // Simulate hardware consuming a queued IRQ on VM-Entry.
            if state.inject_irq_pending != 0 {
                state.inject_irq_pending = 0;
                state.inject_irq_vector = 0;
            }
            let (reason, gpa, next_rflags) = self.exits.pop_front()?;
            state.exit_reason = reason;
            state.guest_phys_addr = gpa;
            if let Some(rf) = next_rflags {
                state.rflags = rf;
            }
            Some(reason)
        }
    }

    #[derive(Default)]
    struct RecordingForwarder {
        events: Vec<(bool, u8, u8)>,
    }

    impl PciIrqForwarder for RecordingForwarder {
        fn bind_guest_vector(&mut self, slot: u8, vector: u8) {
            self.events.push((true, slot, vector));
        }

        fn unbind_slot(&mut self, slot: u8) {
            self.events.push((false, slot, 0));
        }
    }

    #[test]
    fn runtime_executes_across_8mib_chunked_ram_and_injects_virtio_gsi_via_ioapic_lapic() {
        let mut c0 = vec![0u8; 4 * 1024 * 1024];
        let mut c1 = vec![0u8; 4 * 1024 * 1024];
        let mut chunks: [&mut [u8]; 2] = [&mut c0, &mut c1];
        let mut mem = ChunkedGuestMem::new(&mut chunks);

        let mut bus = VirtioMmioBus::new();
        let mut devices = PlatformDevices::new();

        // Program IOAPIC GSI 5 -> vector 0x35 (unmasked).
        devices
            .ioapic
            .mmio_write(0x00, 0x10 + u32::from(VIRTIO_NET_GSI) * 2);
        devices.ioapic.mmio_write(0x10, 0x35);

        // Configure VirtIO-Net RX/TX rings in chunk 1 (above 4 MiB @ 0x0041_0000 / 0x0042_0000).
        for (q, base) in [(0u32, 0x0041_0000u32), (1u32, 0x0042_0000u32)] {
            for (off, val) in [
                (0x30, q),
                (0x38, 4),
                (0x80, base),
                (0x90, base + 0x1000),
                (0xA0, base + 0x2000),
                (0x44, 1),
            ] {
                assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + off, 4, val, &mut mem));
            }
        }
        assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + 0x70, 4, 0x04, &mut mem));

        // RX buffer at 0x0045_0000; TX buffer at 0x0044_0000 (both strictly > 4 MiB!).
        assert!(mem.write_u64(0x0041_0000, 0x0045_0000));
        assert!(mem.write_u32(0x0041_0008, 128));
        assert!(mem.write_u16(0x0041_000C, 2));
        assert!(mem.write_u16(0x0041_1002, 1));

        let tx_buf = 0x0044_0000u64;
        assert!(mem.write_bytes(tx_buf + VIRTIO_NET_HDR_LEN as u64, &[0xFF; 6]));
        assert!(mem.write_bytes(
            tx_buf + VIRTIO_NET_HDR_LEN as u64 + 12,
            &0x0806u16.to_be_bytes()
        ));
        assert!(mem.write_u64(0x0042_0000, tx_buf));
        assert!(mem.write_u32(0x0042_0008, (VIRTIO_NET_HDR_LEN + 60) as u32));
        assert!(mem.write_u16(0x0042_1002, 1));

        // Guest code in chunk 1 at GPA 0x0046_0000: `mov [0xD0000050], eax` (A3 50 00 00 D0).
        assert!(mem.write_bytes(0x0046_0000, &[0xA3, 0x50, 0x00, 0x00, 0xD0]));

        let mut vcpu = VmVcpuState::new_protected_mode(0x0046_0000, 0x0047_0000);
        vcpu.rax = 1;
        vcpu.rflags = 0x2; // IF=0 initially to exercise IRQ_WINDOW!

        let mut rt = DriverDomainRuntime::new(vcpu, bus, devices, DriverDomainReport::default());
        let mut runner = ScriptedRunner::new();
        // Step 1: EPT violation for VirtIO QueueNotify (IF=0 -> raises GSI 5 -> IRR[0x35]).
        runner
            .exits
            .push_back((EXIT_EPT_VIOLATION, VIRTIO_MMIO_NET_BASE + 0x50, None));
        // Step 2: Guest executes STI -> EXIT_INTERRUPT_WINDOW with IF=1!
        runner
            .exits
            .push_back((EXIT_INTERRUPT_WINDOW, 0, Some(0x2 | RFLAGS_IF)));
        // Step 3: Guest receives injected 0x35 and halts.
        runner.exits.push_back((EXIT_HLT, 0, None));

        let mut fwd = NoopIrqForwarder;
        let res = rt.run_slice_budget(&mut runner, &mut mem, &mut fwd, 16, 16);
        assert_eq!(
            res,
            RunSliceResult::Halted {
                next_deadline_ns: None
            }
        );
        assert_eq!(rt.report.tx_frames, 1);
        assert_eq!(rt.report.rx_frames, 1);

        // Verify step 2 requested IRQ_WINDOW while IF=0, and step 3 injected vector 0x35!
        assert_ne!(runner.observed_flags[1] & VCPU_FLAG_IRQ_WINDOW, 0);
        assert_eq!(runner.observed_irqs[1], (0, 0));
        assert_eq!(runner.observed_irqs[2], (1, 0x35));
    }

    #[test]
    fn runtime_captures_ecam_msi_binding_and_supports_clean_hlt_timer_idle_resume() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut mem = SliceGuestMem::new(&mut ram);

        let mut pci = VirtualPciBus::new();
        assert!(pci.add_device(VirtualPciDevice::new(2, 0x8086, 0x51F0)));
        let mut devices = PlatformDevices::with_pci_bus(pci);

        // Arm LAPIC One-Shot timer: div=1, vector 0xEC, initial count = 500 (500 ns).
        devices.lapic.mmio_write(0x3E0, 0x0B);
        devices.lapic.mmio_write(0x320, 0x0000_00EC);
        devices.lapic.mmio_write(0x380, 500);

        // Guest code at 0x1000:
        // 1) `66 C7 07 41 40`    : mov word ptr [edi], 0x4041  (ECAM MSI data = 0x41)
        // 2) `66 C7 07 81 00`    : mov word ptr [edi], 0x0081  (ECAM MSI enable = 1)
        // 3) `F4`                : hlt                         (at 0x100A -> rip advances to 0x100B)
        // 4) `66 C7 07 80 00`    : mov word ptr [edi], 0x0080  (ECAM MSI disable after wake!)
        assert!(mem.write_bytes(
            0x1000,
            &[
                0x66, 0xC7, 0x07, 0x41, 0x40, // 0x1000..0x1005
                0x66, 0xC7, 0x07, 0x81, 0x00, // 0x1005..0x100A
                0xF4, // 0x100A (HLT)
                0x66, 0xC7, 0x07, 0x80, 0x00, // 0x100B..0x1010
            ]
        ));

        let mut vcpu = VmVcpuState::new_protected_mode(0x1000, 0x8000);
        vcpu.rflags = 0x2 | RFLAGS_IF;
        let mut rt = DriverDomainRuntime::new(
            vcpu,
            VirtioMmioBus::new(),
            devices,
            DriverDomainReport::default(),
        );
        let mut fwd = RecordingForwarder::default();
        let mut runner = ScriptedRunner::new();

        let ecam_slot2 = PCI_ECAM_BASE + (2u64 << 15);
        runner
            .exits
            .push_back((EXIT_EPT_VIOLATION, ecam_slot2 + 0x5C, None));
        runner
            .exits
            .push_back((EXIT_EPT_VIOLATION, ecam_slot2 + 0x52, None));
        runner.exits.push_back((EXIT_HLT, 0, None));

        let r1 = rt.run_slice_budget(&mut runner, &mut mem, &mut fwd, 16, 16);
        assert_eq!(
            r1,
            RunSliceResult::Halted {
                next_deadline_ns: Some(500)
            }
        );
        assert!(rt.halted);
        assert_eq!(rt.vcpu.rip, 0x100B);
        assert_eq!(fwd.events, [(true, 2, 0x41)]);

        // Stepping while still halted before timer expires must NOT invoke VM-Run.
        let calls_before = runner.run_calls;
        rt.tick_timers(200, 200);
        assert_eq!(
            rt.step_once(&mut runner, &mut mem, &mut fwd),
            StepOutcome::Halted {
                next_deadline_ns: Some(300)
            }
        );
        assert_eq!(runner.run_calls, calls_before);

        // Advance remaining 300 ns -> LAPIC timer expires -> wakes cleanly and injects 0xEC!
        rt.tick_timers(300, 500);
        runner
            .exits
            .push_back((EXIT_EPT_VIOLATION, ecam_slot2 + 0x52, None));
        runner.exits.push_back((EXIT_HLT, 0, None));

        let r2 = rt.run_slice_budget(&mut runner, &mut mem, &mut fwd, 16, 16);
        assert_eq!(
            r2,
            RunSliceResult::Halted {
                next_deadline_ns: None
            }
        );
        assert_eq!(runner.observed_irqs[calls_before as usize], (1, 0xEC));
        assert_eq!(rt.vcpu.rip, 0x1011);
        assert_eq!(fwd.events, [(true, 2, 0x41), (false, 2, 0)]);
    }

    #[test]
    fn cr_access_emulation_strips_vmxe_updates_lma_and_handles_clts() {
        let mut vcpu = VmVcpuState::new_protected_mode(0x10027E, 0x9000);
        vcpu.efer = 1 << 8; // LME
        vcpu.cr0 = (1 << 0) | (1 << 3); // PE | TS
        vcpu.rax = (1 << 5) | (1 << 13); // PAE | VMXE
        vcpu.exit_qualification = 4; // MOV to CR4 from RAX
        vcpu.exit_instr_len = 3;
        handle_cr_access(&mut vcpu);
        assert_eq!(vcpu.cr4, 1 << 5); // VMXE stripped
        assert_eq!(vcpu.rip, 0x100281);

        // MOV to CR0 with PG=1 while EFER.LME=1 latches EFER.LMA.
        vcpu.rax = (1 << 0) | (1 << 31);
        vcpu.exit_qualification = 0; // MOV to CR0 from RAX
        handle_cr_access(&mut vcpu);
        assert_ne!(vcpu.efer & (1 << 10), 0);

        // CLTS clears CR0.TS (bit 3).
        vcpu.cr0 |= 1 << 3;
        vcpu.exit_qualification = 2 << 4;
        handle_cr_access(&mut vcpu);
        assert_eq!(vcpu.cr0 & (1 << 3), 0);
    }
}
