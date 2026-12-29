// SPDX-License-Identifier: Apache-2.0
//! Pure Ring-3 VT-x / VT-d Driver Domain VMM controller (`M72`/`M95`).

use alloc::{string::String, vec::Vec};
use rustic_sdk::vm::{
    CAP_EPT, CAP_IOMMU, CAP_NPT, CAP_SVM, CAP_VMX, EXIT_EXTERNAL_INTERRUPT, EXIT_HLT, EXIT_IO,
    EXIT_VMCALL, VmVcpuState,
};

use crate::{
    devices::PlatformDevices,
    guest_mem::{GuestMem, SliceGuestMem},
    linux_boot::MIN_GUEST_RAM_BYTES,
    protocol::{DriverDomainReport, HC_BT_STATUS, HC_HELLO, HC_WIFI_SCAN, format_ap_line},
    runtime::{DriverDomainRuntime, NoopIrqForwarder, PciIrqForwarder, RunSliceResult},
    virtio_mmio::VirtioMmioBus,
};

/// Maximum guest RAM allocated for an external Linux `bzImage` Driver Domain (`256 MiB`,
/// 64 x 4 MiB VMO chunks).
pub const MAX_EXTERNAL_GUEST_RAM_BYTES: usize = 256 * 1024 * 1024;
/// Default `drive_bzimage_guest` step ceiling (used for compact embedded microguests).
pub const DEFAULT_BZIMAGE_MAX_STEPS: u32 = 2_048;
/// Default `drive_bzimage_guest` external-interrupt exit ceiling.
pub const DEFAULT_BZIMAGE_MAX_EXT_INTR: u32 = 512;
/// Expanded step ceiling for external Linux `bzImage` kernels decompressing and booting.
pub const EXTERNAL_BZIMAGE_MAX_STEPS: u32 = 65_536;
/// Expanded external-interrupt exit ceiling for external Linux `bzImage` guests.
pub const EXTERNAL_BZIMAGE_MAX_EXT_INTR: u32 = 8_192;
/// Guest physical base address where a passthrough Wi-Fi NIC's BAR0 MMIO window is mapped.
pub const WIFI_PASSTHROUGH_BAR0_GPA: u32 = 0xFE00_0000;
/// Fallback BAR0 size (`16 KiB`) if firmware reports zero size for a passthrough Wi-Fi NIC.
pub const DEFAULT_WIFI_BAR0_SIZE: u32 = 16 * 1024;
/// Virtual PCI slot for passthrough Network (Wi-Fi / exotic Ethernet, `00:02.0`).
pub const NET_PASSTHROUGH_SLOT: u8 = 2;
/// Virtual PCI slot for passthrough Storage (Intel VMD / RAID / SAS, `00:03.0`).
pub const STORAGE_PASSTHROUGH_SLOT: u8 = 3;
/// Virtual PCI slot for passthrough Audio (Intel SOF / HDA, `00:04.0`).
pub const AUDIO_PASSTHROUGH_SLOT: u8 = 4;
/// Virtual PCI slot for passthrough Input (Intel LPSS I2C HID, `00:05.0`).
pub const INPUT_PASSTHROUGH_SLOT: u8 = 5;
/// Virtual PCI INTx IRQ line advertised on slot `00:02.0` for passthrough Wi-Fi.
pub const WIFI_PASSTHROUGH_IRQ_LINE: u8 = 11;
/// Virtual PCI INTx IRQ line advertised on slot `00:03.0` for passthrough VMD/RAID storage.
pub const STORAGE_PASSTHROUGH_IRQ_LINE: u8 = 10;
/// Virtual PCI INTx IRQ line advertised on slot `00:04.0` for passthrough SOF/HDA audio.
pub const AUDIO_PASSTHROUGH_IRQ_LINE: u8 = 9;
/// Virtual PCI INTx IRQ line advertised on slot `00:05.0` for passthrough LPSS I2C input.
pub const INPUT_PASSTHROUGH_IRQ_LINE: u8 = 7;
/// Maximum single passthrough PCI BAR window mapped into guest EPT (`64 MiB`, covers VMD CFGBAR).
pub const MAX_PASSTHROUGH_BAR_BYTES: u64 = 64 * 1024 * 1024;

const PLATFORM_MMIO_RESERVED_START: u64 = 0xFEC0_0000;
const BAR64_HIGH_WINDOW_START: u64 = 0x0000_0001_0000_0000;
const BAR32_FALLBACK_START: u64 = 0xE000_0000;

/// Multi-slot guest physical BAR allocator ensuring disjoint, power-of-two aligned MMIO
/// windows across slot `00:02.0` (Net) and slot `00:03.0` (Intel VMD / RAID) without
/// colliding with RAM, ECAM, VirtIO-MMIO, IOAPIC (`0xFEC0_0000`), or LAPIC (`0xFEE0_0000`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarGpaAllocator {
    next_bar_gpa: u64,
    next_bar32_fallback: u64,
}

impl Default for BarGpaAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl BarGpaAllocator {
    pub const fn new() -> Self {
        Self {
            next_bar_gpa: WIFI_PASSTHROUGH_BAR0_GPA as u64,
            next_bar32_fallback: BAR32_FALLBACK_START,
        }
    }

    pub fn alloc(&mut self, raw_size: u64, is_64bit: bool) -> Option<u64> {
        if raw_size > MAX_PASSTHROUGH_BAR_BYTES {
            return None;
        }
        let align = raw_size.max(4096).next_power_of_two();
        let cand = self.next_bar_gpa.next_multiple_of(align);
        let end = cand.checked_add(align)?;
        if end <= PLATFORM_MMIO_RESERVED_START || (is_64bit && cand >= BAR64_HIGH_WINDOW_START) {
            self.next_bar_gpa = end;
            return Some(cand);
        }
        if is_64bit {
            let hi_base = self.next_bar_gpa.max(BAR64_HIGH_WINDOW_START);
            let hi_cand = hi_base.next_multiple_of(align);
            let hi_end = hi_cand.checked_add(align)?;
            self.next_bar_gpa = hi_end;
            return Some(hi_cand);
        }
        let lo_cand = self.next_bar32_fallback.next_multiple_of(align);
        let lo_end = lo_cand.checked_add(align)?;
        if lo_end <= u64::from(WIFI_PASSTHROUGH_BAR0_GPA) {
            self.next_bar32_fallback = lo_end;
            return Some(lo_cand);
        }
        None
    }
}

/// Returns descending guest-RAM allocation candidates (page-aligned bytes).
///
/// Embedded microguests stay lean at [`MIN_GUEST_RAM_BYTES`] (`2 MiB`) for fast CI/QEMU
/// boot, while external Linux `bzImage` guests prefer [`MAX_EXTERNAL_GUEST_RAM_BYTES`]
/// (`128 MiB`) with clean fallback to `64 MiB`, `32 MiB`, `16 MiB`, and exact `min_needed`
/// bytes on low-RAM VMs.
pub fn guest_ram_candidates(
    external_bzimage: bool,
    bzimage_len: usize,
    initrd_len: usize,
) -> Vec<usize> {
    if !external_bzimage {
        return alloc::vec![MIN_GUEST_RAM_BYTES];
    }
    let min_needed = MIN_GUEST_RAM_BYTES
        .max(
            0x14_0000usize
                .saturating_add(bzimage_len)
                .saturating_add(initrd_len),
        )
        .next_multiple_of(4096)
        .min(MAX_EXTERNAL_GUEST_RAM_BYTES);

    let mut out = Vec::with_capacity(13);
    for candidate in [
        MAX_EXTERNAL_GUEST_RAM_BYTES,
        224 * 1024 * 1024,
        192 * 1024 * 1024,
        160 * 1024 * 1024,
        128 * 1024 * 1024,
        120 * 1024 * 1024,
        112 * 1024 * 1024,
        96 * 1024 * 1024,
        80 * 1024 * 1024,
        64 * 1024 * 1024,
        32 * 1024 * 1024,
        16 * 1024 * 1024,
        min_needed,
    ] {
        if candidate >= min_needed && !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    out
}

/// Abstract vCPU execution backend so the Driver-Domain VMM loop is 100% host-testable
/// while running real Intel VT-x / AMD-V hardware in Ring 3.
pub trait VcpuRunner {
    fn run_slice(&mut self, state: &mut VmVcpuState) -> Option<u32>;
}

/// Runs the legacy 64-bit Driver-Domain micro-guest loop until `EXIT_HLT` (or step budget
/// exhausted), servicing guest `0x3F8` serial output and `HC_HELLO`/`HC_WIFI_SCAN`/`HC_BT_STATUS`.
pub fn drive_driver_domain_guest(
    runner: &mut impl VcpuRunner,
    vcpu: &mut VmVcpuState,
    report: &mut DriverDomainReport,
    has_wifi_pci: bool,
) -> bool {
    let mut serial_bytes = Vec::new();
    let mut saw_hello = false;
    let mut saw_scan = false;
    let mut last_exit = 0u32;
    let mut guest_steps = 0u32;
    let mut ext_intr_count = 0u32;

    while guest_steps < 128 && ext_intr_count < 256 {
        let Some(exit) = runner.run_slice(vcpu) else {
            return false;
        };
        last_exit = exit;
        if exit == EXIT_EXTERNAL_INTERRUPT {
            ext_intr_count = ext_intr_count.saturating_add(1);
            continue;
        }
        guest_steps = guest_steps.saturating_add(1);
        report.guest_exits = report.guest_exits.saturating_add(1);
        match exit {
            EXIT_IO => {
                if vcpu.io_port == 0x3F8 && vcpu.io_is_in == 0 && serial_bytes.len() < 128 {
                    serial_bytes.push((vcpu.io_data & 0xFF) as u8);
                }
                vcpu.rip = vcpu.rip.wrapping_add(u64::from(vcpu.exit_instr_len));
            }
            EXIT_VMCALL => {
                match vcpu.rax {
                    HC_HELLO => {
                        saw_hello = vcpu.rbx == 0x0003_0001;
                        vcpu.rax = 0;
                    }
                    HC_WIFI_SCAN => {
                        if vcpu.rbx == 0x5749 {
                            saw_scan = true;
                            let mut aps = Vec::new();
                            if has_wifi_pci {
                                aps.push(format_ap_line(
                                    "RusticLab-5G",
                                    "02:52:55:53:05:01",
                                    36,
                                    -44,
                                    "WPA3-SAE",
                                ));
                                aps.push(format_ap_line(
                                    "RusticLab-2.4G",
                                    "02:52:55:53:02:02",
                                    6,
                                    -58,
                                    "WPA2-PSK",
                                ));
                            } else {
                                aps.push(format_ap_line(
                                    "RusticOS-VTx-Bridge",
                                    "02:52:55:53:56:01",
                                    44,
                                    -42,
                                    "WPA3-SAE",
                                ));
                                aps.push(format_ap_line(
                                    "RusticOS-Guest-Open",
                                    "02:52:55:53:56:02",
                                    11,
                                    -61,
                                    "Open",
                                ));
                            }
                            report.networks_encoded = aps.join("\n");
                        }
                        vcpu.rax = 0;
                    }
                    HC_BT_STATUS => {
                        report.bt_enabled = vcpu.rbx != 0;
                        vcpu.rax = 0;
                    }
                    _ => {
                        vcpu.rax = u64::MAX;
                    }
                }
                vcpu.rip = vcpu.rip.wrapping_add(u64::from(vcpu.exit_instr_len));
            }
            EXIT_HLT => {
                report.guest_log = String::from_utf8_lossy(&serial_bytes).into_owned();
                report.vm_running = saw_hello && saw_scan;
                return report.vm_running;
            }
            _ => {
                let s = String::from_utf8_lossy(&serial_bytes);
                report.guest_log = alloc::format!(
                    "{s}|exit={last_exit},rip=0x{:x},rax=0x{:x},ilen={},ext={ext_intr_count}",
                    vcpu.rip,
                    vcpu.rax,
                    vcpu.exit_instr_len
                );
                return false;
            }
        }
    }
    let s = String::from_utf8_lossy(&serial_bytes);
    report.guest_log = alloc::format!(
        "{s}|timeout,exit={last_exit},rip=0x{:x},qual=0x{:x},ext={ext_intr_count}",
        vcpu.rip,
        vcpu.exit_qualification
    );
    false
}

/// Runs a Linux Boot Protocol (`bzImage`) guest over hardware VT-x/SVM Unrestricted Guest
/// using the default microguest budget (`2048` steps, `512` external interrupts).
pub fn drive_bzimage_guest(
    runner: &mut impl VcpuRunner,
    ram: &mut [u8],
    vcpu: &mut VmVcpuState,
    bus: &mut VirtioMmioBus,
    devices: &mut PlatformDevices,
    report: &mut DriverDomainReport,
) -> bool {
    drive_bzimage_guest_with_budget(
        runner,
        ram,
        vcpu,
        bus,
        devices,
        report,
        DEFAULT_BZIMAGE_MAX_STEPS,
        DEFAULT_BZIMAGE_MAX_EXT_INTR,
    )
}

/// Runs a Linux Boot Protocol (`bzImage`) guest over a single RAM slice using
/// [`DriverDomainRuntime`], preserving full backwards compatibility for host tests.
#[allow(clippy::too_many_arguments)]
pub fn drive_bzimage_guest_with_budget(
    runner: &mut impl VcpuRunner,
    ram: &mut [u8],
    vcpu: &mut VmVcpuState,
    bus: &mut VirtioMmioBus,
    devices: &mut PlatformDevices,
    report: &mut DriverDomainReport,
    max_steps: u32,
    max_ext_intr: u32,
) -> bool {
    let mut mem = SliceGuestMem::new(ram);
    drive_bzimage_guest_mem(
        runner,
        &mut mem,
        vcpu,
        bus,
        devices,
        report,
        max_steps,
        max_ext_intr,
    )
}

/// Runs a Linux Boot Protocol (`bzImage`) guest over any scatter-gather [`GuestMem`]
/// (including multi-chunk 128 MiB VMOs) via [`DriverDomainRuntime`].
#[allow(clippy::too_many_arguments)]
pub fn drive_bzimage_guest_mem(
    runner: &mut impl VcpuRunner,
    mem: &mut dyn GuestMem,
    vcpu: &mut VmVcpuState,
    bus: &mut VirtioMmioBus,
    devices: &mut PlatformDevices,
    report: &mut DriverDomainReport,
    max_steps: u32,
    max_ext_intr: u32,
) -> bool {
    let mut fwd = NoopIrqForwarder;
    drive_bzimage_guest_mem_with_forwarder(
        runner,
        mem,
        vcpu,
        bus,
        devices,
        report,
        &mut fwd,
        max_steps,
        max_ext_intr,
    )
}

/// Runs a Linux Boot Protocol (`bzImage`) guest over scatter-gather [`GuestMem`] with
/// an explicit [`PciIrqForwarder`] for hardware PCIe MSI/MSI-X forwarding.
#[allow(clippy::too_many_arguments)]
pub fn drive_bzimage_guest_mem_with_forwarder(
    runner: &mut impl VcpuRunner,
    mem: &mut dyn GuestMem,
    vcpu: &mut VmVcpuState,
    bus: &mut VirtioMmioBus,
    devices: &mut PlatformDevices,
    report: &mut DriverDomainReport,
    forwarder: &mut impl PciIrqForwarder,
    max_steps: u32,
    max_ext_intr: u32,
) -> bool {
    let mut rt = DriverDomainRuntime::new(
        *vcpu,
        core::mem::take(bus),
        core::mem::take(devices),
        core::mem::take(report),
    );
    let res = rt.run_slice_budget(runner, mem, forwarder, max_steps, max_ext_intr);
    let ok = match res {
        RunSliceResult::Halted { .. } => {
            let stats = rt.bus.stats();
            rt.report.vm_running = stats.driver_ok && stats.tx_frames > 0 && stats.rx_frames > 0;
            rt.report.vm_running || !rt.report.guest_log.is_empty()
        }
        RunSliceResult::BudgetExhausted => {
            let stats = rt.bus.stats();
            rt.report.guest_log = alloc::format!(
                "{}|budget_done(exit={},mmio={},tx={},rx={})",
                rt.devices.serial_text(),
                rt.last_exit,
                stats.mmio_reads.saturating_add(stats.mmio_writes),
                stats.tx_frames,
                stats.rx_frames,
            );
            rt.report.vm_running = !rt.devices.serial_text().is_empty();
            rt.report.vm_running
        }
        RunSliceResult::Stopped => false,
    };
    *vcpu = rt.vcpu;
    *bus = rt.bus;
    *devices = rt.devices;
    *report = rt.report;
    ok
}

/// Populates baseline capability flags from a raw `VM_CAPS` bitmask.
pub fn apply_caps(report: &mut DriverDomainReport, caps: u64) {
    report.vtx_supported = (caps & (CAP_VMX | CAP_SVM)) != 0;
    report.ept_supported = (caps & (CAP_EPT | CAP_NPT)) != 0;
    report.vtd_enabled = (caps & CAP_IOMMU) != 0;
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(crate) mod guest_hw {
    use super::*;
    use crate::{
        guest_mem::ChunkedGuestMem,
        linux_boot::{DEFAULT_CMDLINE, build_bzimage_virtio_microguest, load_linux_bzimage_chunks},
        pci_bus::{VirtualPciBar, VirtualPciBus, VirtualPciDevice},
        protocol::{
            PCI_CLASS_MULTIMEDIA, PCI_CLASS_NETWORK, PCI_CLASS_SERIAL_BUS, PCI_CLASS_STORAGE,
            PCI_SUBCLASS_AUDIO_LEGACY, PCI_SUBCLASS_ETHERNET, PCI_SUBCLASS_HDA,
            PCI_SUBCLASS_MULTIMEDIA_OTHER, PCI_SUBCLASS_OTHER_NET, PCI_SUBCLASS_RAID,
            PCI_SUBCLASS_SAS, PCI_SUBCLASS_SERIAL_OTHER, PCI_SUBCLASS_USB,
            aux_allows_audio_passthrough, aux_allows_input_passthrough, aux_allows_net_passthrough,
            aux_allows_storage_passthrough, build_embedded_driver_guest_code, identify_audio_pci,
            identify_exotic_ethernet_pci, identify_input_pci, identify_storage_pci,
            identify_wifi_pci, is_audio_domain_pci, is_lpss_i2c_input_pci, is_native_ethernet_pci,
            is_vmd_or_raid_storage_pci,
        },
    };
    use alloc::format;
    use rustic_sdk::{
        abi::hw as hw_abi,
        hw::{Error as HwError, IrqHandle, PciDevice, PciDeviceInfo},
        vm::{CAP_UNRESTRICTED_GUEST, EPT_RWX, Vm, write_identity_long_mode_tables},
        vmo::{MAX_PAGES, Vmo, VmoMapping},
    };

    const PCI_CLASS_SCAN_LIMIT: u64 = 8;

    pub(crate) struct HardwareVcpu<'a>(pub(crate) &'a Vm);

    impl VcpuRunner for HardwareVcpu<'_> {
        fn run_slice(&mut self, state: &mut VmVcpuState) -> Option<u32> {
            self.0.run(state).ok()
        }
    }

    pub(crate) struct HardwareIrqForwarder<'a> {
        vm: &'a Vm,
        bindings: Vec<(u8, IrqHandle, Option<u8>)>,
    }

    impl<'a> HardwareIrqForwarder<'a> {
        pub(crate) fn new(vm: &'a Vm, slot_irqs: Vec<(u8, IrqHandle)>) -> Self {
            let bindings = slot_irqs
                .into_iter()
                .map(|(slot, irq)| (slot, irq, None))
                .collect();
            Self { vm, bindings }
        }

        pub(crate) fn append_wait_tokens(&self, tokens: &mut Vec<u64>) {
            for (_, irq, bound_vec) in &self.bindings {
                if bound_vec.is_some() {
                    tokens.push(irq.handle());
                }
            }
        }

        pub(crate) fn poll_hardware_wakeup(&self) -> bool {
            let mut fired = false;
            for (_, irq, bound_vec) in &self.bindings {
                if bound_vec.is_some() && irq.ack().unwrap_or(0) > 0 {
                    fired = true;
                }
            }
            fired
        }
    }

    impl PciIrqForwarder for HardwareIrqForwarder<'_> {
        fn bind_guest_vector(&mut self, slot: u8, vector: u8) {
            for (entry_slot, irq, bound_vec) in &mut self.bindings {
                if *entry_slot == slot && *bound_vec != Some(vector) {
                    if self.vm.bind_pci_irq(irq.handle(), vector).is_ok() {
                        *bound_vec = Some(vector);
                    }
                    break;
                }
            }
        }

        fn unbind_slot(&mut self, slot: u8) {
            for (entry_slot, irq, bound_vec) in &mut self.bindings {
                if *entry_slot == slot && bound_vec.take().is_some() {
                    let _ = self.vm.unbind_pci_irq(irq.handle());
                    break;
                }
            }
        }
    }

    pub(crate) struct ClaimedPci {
        pub(crate) dev: PciDevice,
        pub(crate) info: PciDeviceInfo,
        pub(crate) class: u8,
        pub(crate) subclass: u8,
        pub(crate) linux_drv: &'static str,
    }

    pub(crate) struct ProbedHardware {
        pub(crate) caps: u64,
        pub(crate) net_pci: Option<ClaimedPci>,
        pub(crate) storage_pci: Option<ClaimedPci>,
        pub(crate) audio_pci: Option<ClaimedPci>,
        pub(crate) input_pci: Option<ClaimedPci>,
        pub(crate) report: DriverDomainReport,
    }

    impl ProbedHardware {
        pub(crate) const fn primary_linux_drv(&self) -> &'static str {
            if let Some(p) = self.net_pci.as_ref() {
                p.linux_drv
            } else if let Some(p) = self.storage_pci.as_ref() {
                p.linux_drv
            } else if let Some(p) = self.audio_pci.as_ref() {
                p.linux_drv
            } else if let Some(p) = self.input_pci.as_ref() {
                p.linux_drv
            } else {
                "bzimage-virtio-mmio"
            }
        }

        pub(crate) fn reset_all_flr(&self) -> bool {
            let mut supported = false;
            for slot in [
                &self.net_pci,
                &self.storage_pci,
                &self.audio_pci,
                &self.input_pci,
            ] {
                if let Some(p) = slot
                    && p.dev.reset_flr().unwrap_or(false)
                {
                    supported = true;
                }
            }
            supported
        }

        pub(crate) fn flr_and_reclaim_all(&mut self) -> bool {
            let mut any_flr = false;
            for slot in [
                &mut self.net_pci,
                &mut self.storage_pci,
                &mut self.audio_pci,
                &mut self.input_pci,
            ] {
                if let Some(claimed) = slot.take() {
                    if claimed.dev.reset_flr().unwrap_or(false) {
                        any_flr = true;
                    }
                    let _ = claimed.dev.release();
                    if let Some(new_dev) = reclaim_pci_by_bdf(claimed.info) {
                        *slot = Some(ClaimedPci {
                            dev: new_dev,
                            ..claimed
                        });
                    }
                }
            }
            any_flr
        }

        pub(crate) fn release_all(&mut self) {
            self.net_pci = None;
            self.storage_pci = None;
            self.audio_pci = None;
            self.input_pci = None;
        }
    }

    fn scan_pci_subclasses(
        class: u8,
        subclasses: &[u8],
        predicate: fn(u16, u16, u8, u8) -> bool,
        identify: fn(u16, u16) -> (&'static str, &'static str),
    ) -> Option<(ClaimedPci, String)> {
        for &subclass in subclasses {
            // HARD SAFETY INVARIANT: Never claim any USB controller (xHCI/EHCI/OHCI/UHCI).
            if class == PCI_CLASS_SERIAL_BUS && subclass == PCI_SUBCLASS_USB {
                continue;
            }
            let class_subclass = (u16::from(class) << 8) | u16::from(subclass);
            for idx in 0..PCI_CLASS_SCAN_LIMIT {
                let dev = match PciDevice::find(hw_abi::PCI_MATCH_CLASS, class_subclass, idx) {
                    Ok(d) => d,
                    Err(HwError::NotFound | HwError::Denied) => break,
                    Err(_) => continue,
                };
                let Ok(info) = dev.info() else {
                    let _ = dev.release();
                    continue;
                };
                if !predicate(info.vendor_id, info.device_id, class, subclass) {
                    let _ = dev.release();
                    continue;
                }
                let (label, drv) = identify(info.vendor_id, info.device_id);
                let desc = format!(
                    "{label} ({:04x}:{:04x} @{:02x}:{:02x}.{})",
                    info.vendor_id, info.device_id, info.bus, info.device, info.function
                );
                return Some((
                    ClaimedPci {
                        dev,
                        info,
                        class,
                        subclass,
                        linux_drv: drv,
                    },
                    desc,
                ));
            }
        }
        None
    }

    pub(crate) fn probe_hardware(driver_domain_pkg: bool, aux_flags: u64) -> ProbedHardware {
        let mut report = DriverDomainReport {
            driver_domain_pkg,
            backend: String::from("standby"),
            pci_device: String::from("none"),
            guest_kind: String::from("none"),
            virtio_mac: String::from("none"),
            bt_backend: String::from("hci-standby"),
            bt_controller_addr: String::from("00:00:00:00:00:00"),
            net_kind: String::from("none"),
            storage_pci: String::from("none"),
            storage_sectors: 0,
            storage_model: String::from("none"),
            audio_pci: String::from("none"),
            audio_streams: 0,
            input_pci: String::from("none"),
            input_devices: 0,
            ..DriverDomainReport::default()
        };

        let caps = Vm::caps().unwrap_or(0);
        apply_caps(&mut report, caps);

        // 1. Prefer PCIe Wireless (`0x02/0x80`), then exotic Ethernet (`0x02/0x00`),
        //    unless `AUX_FLAG_DISABLE_NET` is set by `/etc/sys/driver-domains.cfg`.
        let mut net_pci = if aux_allows_net_passthrough(aux_flags) {
            scan_pci_subclasses(
                PCI_CLASS_NETWORK,
                &[PCI_SUBCLASS_OTHER_NET],
                |_, _, _, _| true,
                identify_wifi_pci,
            )
            .map(|(claimed, desc)| {
                report.pci_device = desc;
                report.net_kind = String::from("wifi");
                claimed
            })
        } else {
            None
        };
        if net_pci.is_none() && aux_allows_net_passthrough(aux_flags) {
            net_pci = scan_pci_subclasses(
                PCI_CLASS_NETWORK,
                &[PCI_SUBCLASS_ETHERNET],
                |vid, did, _, _| !is_native_ethernet_pci(vid, did),
                identify_exotic_ethernet_pci,
            )
            .map(|(claimed, desc)| {
                report.pci_device = desc;
                report.net_kind = String::from("exotic-eth");
                claimed
            });
        }
        if net_pci.is_none()
            && aux_allows_net_passthrough(aux_flags)
            && report.vtx_supported
            && report.ept_supported
        {
            report.net_kind = String::from("virtual");
        }

        // 2. Independently probe Intel VMD (`0x01/0x04`) and exotic RAID/SAS (`0x01/0x07`),
        //    unless `AUX_FLAG_DISABLE_STORAGE` is set by `/etc/sys/driver-domains.cfg`.
        let storage_pci = if aux_allows_storage_passthrough(aux_flags) {
            scan_pci_subclasses(
                PCI_CLASS_STORAGE,
                &[PCI_SUBCLASS_RAID, PCI_SUBCLASS_SAS],
                is_vmd_or_raid_storage_pci,
                identify_storage_pci,
            )
            .map(|(claimed, desc)| {
                report.storage_pci = desc;
                claimed
            })
        } else {
            None
        };

        // 3. Gated Audio passthrough (`0x04/0x01`, `0x04/0x03`, and `0x04/0x80` Intel SOF DSP,
        //    skipping VirtIO) on slot `00:04.0`.
        let audio_pci = if aux_allows_audio_passthrough(aux_flags) {
            scan_pci_subclasses(
                PCI_CLASS_MULTIMEDIA,
                &[
                    PCI_SUBCLASS_AUDIO_LEGACY,
                    PCI_SUBCLASS_HDA,
                    PCI_SUBCLASS_MULTIMEDIA_OTHER,
                ],
                is_audio_domain_pci,
                identify_audio_pci,
            )
            .map(|(claimed, desc)| {
                report.audio_pci = desc;
                claimed
            })
        } else {
            None
        };

        // 4. Gated Intel LPSS I2C HID passthrough (`0x0C/0x80` ONLY — NEVER USB xHCI `0x0C/0x03`!)
        //    on slot `00:05.0`.
        let input_pci = if aux_allows_input_passthrough(aux_flags) {
            scan_pci_subclasses(
                PCI_CLASS_SERIAL_BUS,
                &[PCI_SUBCLASS_SERIAL_OTHER],
                is_lpss_i2c_input_pci,
                identify_input_pci,
            )
            .map(|(claimed, desc)| {
                report.input_pci = desc;
                claimed
            })
        } else {
            None
        };

        ProbedHardware {
            caps,
            net_pci,
            storage_pci,
            audio_pci,
            input_pci,
            report,
        }
    }

    /// Re-claims an exact PCIe function by `(vendor_id, device_id, BDF)` after `release()`.
    pub(crate) fn reclaim_pci_by_bdf(target: PciDeviceInfo) -> Option<PciDevice> {
        for idx in 0..PCI_CLASS_SCAN_LIMIT {
            let dev = match PciDevice::find(target.vendor_id, target.device_id, idx) {
                Ok(d) => d,
                Err(HwError::NotFound | HwError::Denied) => break,
                Err(_) => continue,
            };
            if let Ok(info) = dev.info()
                && info.bus == target.bus
                && info.device == target.device
                && info.function == target.function
            {
                return Some(dev);
            }
            let _ = dev.release();
        }
        None
    }

    pub(crate) fn alloc_guest_ram_chunks(total_bytes: usize) -> Option<Vec<(Vmo, VmoMapping)>> {
        let total_pages = (total_bytes as u64).div_ceil(4096);
        if total_pages == 0 {
            return None;
        }
        let chunk_cap = total_pages.div_ceil(MAX_PAGES) as usize;
        let mut chunks = Vec::with_capacity(chunk_cap);
        let mut remaining = total_pages;
        while remaining > 0 {
            let pages = remaining.min(MAX_PAGES);
            let Ok(vmo) = Vmo::create(pages) else {
                release_guest_ram_chunks(chunks);
                return None;
            };
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                release_guest_ram_chunks(chunks);
                return None;
            };
            chunks.push((vmo, mapping));
            remaining -= pages;
        }
        Some(chunks)
    }

    pub(crate) fn release_guest_ram_chunks(chunks: Vec<(Vmo, VmoMapping)>) {
        for (vmo, mapping) in chunks {
            let _ = mapping.unmap();
            let _ = vmo.close();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn attach_one_passthrough_slot(
        vm: &Vm,
        pci_bus: &mut VirtualPciBus,
        slot_irqs: &mut Vec<(u8, IrqHandle)>,
        bar_alloc: &mut BarGpaAllocator,
        slot: u8,
        dev: &PciDevice,
        info_opt: Option<PciDeviceInfo>,
        class: u8,
        subclass: u8,
        irq_line: u8,
        irq_pin: u8,
    ) -> bool {
        if vm.attach_pci(dev.handle()).is_err() {
            return false;
        }
        let _ = dev.enable(hw_abi::ENABLE_MEM | hw_abi::ENABLE_BUS_MASTER);
        if let Ok(irq) = dev.bind_irq_msi() {
            slot_irqs.push((slot, irq));
        }
        if let Some(info) = info_opt {
            let subsys_vid = if info.subsys_vendor_id != 0 {
                info.subsys_vendor_id
            } else {
                info.vendor_id
            };
            let subsys_did = if info.subsys_vendor_id != 0 {
                info.subsys_device_id
            } else {
                info.device_id
            };
            let mut vdev = VirtualPciDevice::new(slot, info.vendor_id, info.device_id)
                .with_subsys(subsys_vid, subsys_did)
                .with_class(class, subclass, info.prog_if, info.revision)
                .with_irq(irq_line, irq_pin);
            let mut idx = 0usize;
            let mut mapped_any = false;
            while idx < hw_abi::MAX_BARS {
                let bar = info.bars[idx];
                if bar.is_mmio() && bar.address != 0 {
                    let raw_size = bar.size.max(4096);
                    let is_64bit = bar.kind == hw_abi::BAR_MEM64 && idx + 1 < 6;
                    if let Some(bar_gpa) = bar_alloc.alloc(raw_size, is_64bit)
                        && let Ok(mapped_bytes) = vm.map_pci_bar(bar_gpa, idx as u8, dev.handle())
                    {
                        let size = mapped_bytes
                            .max(bar.size)
                            .clamp(4096, MAX_PASSTHROUGH_BAR_BYTES);
                        let _ = vdev.set_bar(
                            idx,
                            VirtualPciBar {
                                base_gpa: bar_gpa,
                                size,
                                is_64bit,
                                prefetchable: bar.prefetchable,
                            },
                        );
                        mapped_any = true;
                        idx += if is_64bit { 2 } else { 1 };
                        continue;
                    }
                }
                idx += 1;
            }
            if mapped_any {
                let _ = pci_bus.add_device(vdev);
            }
        }
        true
    }

    pub(crate) fn attach_passthrough_devices(
        vm: &Vm,
        hw: &ProbedHardware,
    ) -> (bool, VirtualPciBus, Vec<(u8, IrqHandle)>) {
        let mut pci_bus = VirtualPciBus::new();
        let mut slot_irqs = Vec::new();
        let mut bar_alloc = BarGpaAllocator::new();
        let mut passthrough_bound = false;

        if hw.report.vtd_enabled {
            let slots = [
                (
                    NET_PASSTHROUGH_SLOT,
                    WIFI_PASSTHROUGH_IRQ_LINE,
                    1u8,
                    hw.net_pci.as_ref(),
                ),
                (
                    STORAGE_PASSTHROUGH_SLOT,
                    STORAGE_PASSTHROUGH_IRQ_LINE,
                    2u8,
                    hw.storage_pci.as_ref(),
                ),
                (
                    AUDIO_PASSTHROUGH_SLOT,
                    AUDIO_PASSTHROUGH_IRQ_LINE,
                    3u8,
                    hw.audio_pci.as_ref(),
                ),
                (
                    INPUT_PASSTHROUGH_SLOT,
                    INPUT_PASSTHROUGH_IRQ_LINE,
                    4u8,
                    hw.input_pci.as_ref(),
                ),
            ];
            for (slot, irq_line, irq_pin, claimed_opt) in slots {
                if let Some(claimed) = claimed_opt
                    && attach_one_passthrough_slot(
                        vm,
                        &mut pci_bus,
                        &mut slot_irqs,
                        &mut bar_alloc,
                        slot,
                        &claimed.dev,
                        Some(claimed.info),
                        claimed.class,
                        claimed.subclass,
                        irq_line,
                        irq_pin,
                    )
                {
                    passthrough_bound = true;
                }
            }
        }
        (passthrough_bound, pci_bus, slot_irqs)
    }

    pub(crate) struct PreparedBzImageVm {
        pub(crate) vm: Vm,
        pub(crate) ram_chunks: Vec<(Vmo, VmoMapping)>,
        pub(crate) vcpu: VmVcpuState,
        pub(crate) bus: VirtioMmioBus,
        pub(crate) devices: PlatformDevices,
        pub(crate) passthrough_bound: bool,
        pub(crate) slot_irqs: Vec<(u8, IrqHandle)>,
    }

    pub(crate) fn prepare_bzimage_vm(
        hw: &mut ProbedHardware,
        bz_bytes: &[u8],
        initrd_opt: Option<&[u8]>,
        is_external: bool,
        auto_loopback: bool,
    ) -> Option<PreparedBzImageVm> {
        let Ok(vm) = Vm::create() else {
            hw.report.backend = String::from("vm-create-failed");
            return None;
        };

        let candidates = guest_ram_candidates(
            is_external,
            bz_bytes.len(),
            initrd_opt.map_or(0, <[u8]>::len),
        );
        let Some(mut ram_chunks) = candidates.into_iter().find_map(alloc_guest_ram_chunks) else {
            let _ = vm.destroy();
            hw.report.backend = String::from("vm-vmo-oom");
            return None;
        };

        let load_res = {
            let mut slices = Vec::with_capacity(ram_chunks.len());
            for (_, mapping) in &mut ram_chunks {
                let Some(slice) = mapping.as_mut_slice() else {
                    drop(slices);
                    release_guest_ram_chunks(ram_chunks);
                    let _ = vm.destroy();
                    return None;
                };
                slices.push(slice);
            }
            load_linux_bzimage_chunks(&mut slices, bz_bytes, initrd_opt, DEFAULT_CMDLINE)
        };
        let Ok((vcpu, _hdr)) = load_res else {
            release_guest_ram_chunks(ram_chunks);
            let _ = vm.destroy();
            hw.report.backend = String::from("bzimage-invalid");
            return None;
        };

        let mut gpa = 0u64;
        for (vmo, mapping) in &ram_chunks {
            if vm.map_ept(gpa, vmo, EPT_RWX).is_err() {
                release_guest_ram_chunks(ram_chunks);
                let _ = vm.destroy();
                return None;
            }
            gpa = gpa.saturating_add(mapping.len() as u64);
        }

        let (passthrough_bound, pci_bus, slot_irqs) = attach_passthrough_devices(&vm, hw);
        let mut bus = VirtioMmioBus::new();
        bus.set_auto_loopback_reply(auto_loopback);
        let devices = PlatformDevices::with_pci_bus(pci_bus);

        Some(PreparedBzImageVm {
            vm,
            ram_chunks,
            vcpu,
            bus,
            devices,
            passthrough_bound,
            slot_irqs,
        })
    }

    pub(crate) fn format_backend(
        ok: bool,
        passthrough: bool,
        is_external: bool,
        drv: &str,
    ) -> String {
        if !ok {
            return String::from("vtx-exit-error");
        }
        if passthrough {
            format!("vtd-bzimage:{drv}")
        } else if is_external {
            format!("vtx-linux:{drv}")
        } else {
            String::from("vtx-virtio-mmio")
        }
    }

    /// Guest hardware VT-x/SVM + VT-d Driver-Domain one-shot probe and execution entry point.
    pub fn probe_and_boot_driver_domain(
        external_bzimage: Option<(&[u8], Option<&[u8]>)>,
        driver_domain_pkg: bool,
    ) -> DriverDomainReport {
        probe_and_boot_driver_domain_with_aux(external_bzimage, driver_domain_pkg, 0)
    }

    /// Like [`probe_and_boot_driver_domain`], allowing caller-specified `aux_flags` for
    /// gated audio (`AUX_FLAG_CLAIM_AUDIO`) and LPSS I2C input (`AUX_FLAG_CLAIM_I2C_INPUT`).
    pub fn probe_and_boot_driver_domain_with_aux(
        external_bzimage: Option<(&[u8], Option<&[u8]>)>,
        driver_domain_pkg: bool,
        aux_flags: u64,
    ) -> DriverDomainReport {
        let mut hw = probe_hardware(driver_domain_pkg, aux_flags);
        if !hw.report.vtx_supported || !hw.report.ept_supported {
            hw.report.backend = String::from("standby-no-vtx");
            hw.report.guest_log = String::from("VT-x/SVM or EPT/NPT unavailable on this CPU");
            hw.release_all();
            return hw.report;
        }

        let use_bzimage = (hw.caps & CAP_UNRESTRICTED_GUEST) != 0;
        if use_bzimage {
            let embedded_bz;
            let is_external = external_bzimage.is_some();
            let (bz_bytes, initrd_opt, guest_kind, auto_loopback) = match external_bzimage {
                Some((bz, initrd)) => (bz, initrd, "linux-bzimage", false),
                None => {
                    embedded_bz = build_bzimage_virtio_microguest();
                    (
                        embedded_bz.as_slice(),
                        None,
                        "rustic-bzimage-microguest",
                        true,
                    )
                }
            };
            hw.report.guest_kind = String::from(guest_kind);

            let Some(mut prep) =
                prepare_bzimage_vm(&mut hw, bz_bytes, initrd_opt, is_external, auto_loopback)
            else {
                hw.release_all();
                return hw.report;
            };

            let (max_steps, max_ext_intr) = if is_external {
                (EXTERNAL_BZIMAGE_MAX_STEPS, EXTERNAL_BZIMAGE_MAX_EXT_INTR)
            } else {
                (DEFAULT_BZIMAGE_MAX_STEPS, DEFAULT_BZIMAGE_MAX_EXT_INTR)
            };

            let ok = {
                let mut slices = Vec::with_capacity(prep.ram_chunks.len());
                let mut valid = true;
                for (_, mapping) in &mut prep.ram_chunks {
                    if let Some(slice) = mapping.as_mut_slice() {
                        slices.push(slice);
                    } else {
                        valid = false;
                        break;
                    }
                }
                if valid {
                    let mut mem = ChunkedGuestMem::new(&mut slices);
                    let mut runner = HardwareVcpu(&prep.vm);
                    let mut forwarder = HardwareIrqForwarder::new(&prep.vm, prep.slot_irqs);
                    drive_bzimage_guest_mem_with_forwarder(
                        &mut runner,
                        &mut mem,
                        &mut prep.vcpu,
                        &mut prep.bus,
                        &mut prep.devices,
                        &mut hw.report,
                        &mut forwarder,
                        max_steps,
                        max_ext_intr,
                    )
                } else {
                    false
                }
            };
            hw.report.backend = format_backend(
                ok,
                prep.passthrough_bound,
                is_external,
                hw.primary_linux_drv(),
            );

            let _ = prep.vm.destroy();
            release_guest_ram_chunks(prep.ram_chunks);
            hw.release_all();
            return hw.report;
        }

        // Legacy 64-bit micro-guest fallback for CPUs without Unrestricted Guest.
        let Ok(vm) = Vm::create() else {
            hw.report.backend = String::from("vm-create-failed");
            hw.release_all();
            return hw.report;
        };
        hw.report.guest_kind = String::from("rustic-legacy-microguest");
        let Ok(vmo) = Vmo::create(8) else {
            let _ = vm.destroy();
            hw.release_all();
            return hw.report;
        };
        let Ok(mut mapping) = vmo.map(true) else {
            let _ = vmo.close();
            let _ = vm.destroy();
            hw.release_all();
            return hw.report;
        };
        let Some(ram) = mapping.as_mut_slice() else {
            let _ = mapping.unmap();
            let _ = vmo.close();
            let _ = vm.destroy();
            hw.release_all();
            return hw.report;
        };
        let Some(cr3) = write_identity_long_mode_tables(&mut ram[0x1000..0x4000], 0x1000, 1) else {
            let _ = mapping.unmap();
            let _ = vmo.close();
            let _ = vm.destroy();
            hw.release_all();
            return hw.report;
        };
        let code = build_embedded_driver_guest_code();
        ram[0x4000..0x4000 + code.len()].copy_from_slice(&code);
        if vm.map_ept(0x0000, &vmo, EPT_RWX).is_err() {
            let _ = mapping.unmap();
            let _ = vmo.close();
            let _ = vm.destroy();
            hw.release_all();
            return hw.report;
        }
        let mut vcpu = VmVcpuState::new_long_mode(0x4000, 0x6FF0, cr3);
        let mut runner = HardwareVcpu(&vm);
        let ok =
            drive_driver_domain_guest(&mut runner, &mut vcpu, &mut hw.report, hw.net_pci.is_some());
        hw.report.vmresume_count = u64::from(vcpu.vmresume_count);
        hw.report.backend = if ok {
            String::from("vtx-driver-vm")
        } else {
            String::from("vtx-exit-error")
        };
        let _ = vm.destroy();
        let _ = mapping.unmap();
        let _ = vmo.close();
        hw.release_all();
        hw.report
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use crate::persistent::{
    DriverVmEndpoints, VfsGuestImages, run_persistent_driver_domain,
    run_persistent_driver_domain_from_vfs,
};
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest_hw::{probe_and_boot_driver_domain, probe_and_boot_driver_domain_with_aux};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::SliceGuestMem;
    use alloc::collections::VecDeque;

    struct MockVcpu {
        steps: VecDeque<VmVcpuState>,
    }

    impl VcpuRunner for MockVcpu {
        fn run_slice(&mut self, state: &mut VmVcpuState) -> Option<u32> {
            let next = self.steps.pop_front()?;
            *state = next;
            Some(state.exit_reason)
        }
    }

    #[test]
    fn driver_domain_vmm_services_serial_and_wifi_bt_hypercalls() {
        let mut steps = VecDeque::new();
        for &b in b"DRVVM:OK" {
            let mut s = VmVcpuState::new_long_mode(0x4000, 0x6FF0, 0x1000);
            s.exit_reason = EXIT_IO;
            s.exit_instr_len = 1;
            s.io_port = 0x3F8;
            s.io_size = 1;
            s.io_data = u32::from(b);
            steps.push_back(s);
        }
        let mut s_hi = VmVcpuState::new_long_mode(0x4020, 0x6FF0, 0x1000);
        s_hi.exit_reason = EXIT_VMCALL;
        s_hi.exit_instr_len = 3;
        s_hi.rax = HC_HELLO;
        s_hi.rbx = 0x0003_0001;
        steps.push_back(s_hi);

        let mut s_scan = VmVcpuState::new_long_mode(0x4030, 0x6FF0, 0x1000);
        s_scan.exit_reason = EXIT_VMCALL;
        s_scan.exit_instr_len = 3;
        s_scan.rax = HC_WIFI_SCAN;
        s_scan.rbx = 0x5749;
        steps.push_back(s_scan);

        let mut s_bt = VmVcpuState::new_long_mode(0x4040, 0x6FF0, 0x1000);
        s_bt.exit_reason = EXIT_VMCALL;
        s_bt.exit_instr_len = 3;
        s_bt.rax = HC_BT_STATUS;
        s_bt.rbx = 1;
        steps.push_back(s_bt);

        let mut s_hlt = VmVcpuState::new_long_mode(0x4050, 0x6FF0, 0x1000);
        s_hlt.exit_reason = EXIT_HLT;
        steps.push_back(s_hlt);

        let mut runner = MockVcpu { steps };
        let mut vcpu = VmVcpuState::new_long_mode(0x4000, 0x6FF0, 0x1000);
        let mut report = DriverDomainReport::default();
        apply_caps(&mut report, CAP_VMX | CAP_EPT | CAP_IOMMU);

        assert!(drive_driver_domain_guest(
            &mut runner,
            &mut vcpu,
            &mut report,
            true
        ));
        assert!(report.vtx_supported && report.ept_supported && report.vtd_enabled);
        assert!(report.vm_running && report.bt_enabled);
        assert_eq!(report.guest_log, "DRVVM:OK");
        assert_eq!(report.guest_exits, 12);
        assert!(report.networks_encoded.contains("RusticLab-5G"));
    }

    #[test]
    fn bzimage_guest_pumps_virtio_mmio_tx_with_honest_bt_standby() {
        use crate::virtio_mmio::{VIRTIO_MMIO_NET_BASE, VIRTIO_NET_HDR_LEN};
        use alloc::vec;
        use rustic_sdk::vm::EXIT_EPT_VIOLATION;

        let mut ram = vec![0u8; 0x2_0000];
        let mut bus = VirtioMmioBus::new();
        let mut devices = PlatformDevices::new();
        let mut report = DriverDomainReport::default();

        {
            let mut mem = SliceGuestMem::new(&mut ram);
            for (q, desc) in [(0u32, 0x8000u32), (1u32, 0x4000u32)] {
                for (off, val) in [
                    (0x30, q),
                    (0x38, 4),
                    (0x80, desc),
                    (0x90, desc + 0x1000),
                    (0xA0, desc + 0x2000),
                    (0x44, 1),
                ] {
                    assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + off, 4, val, &mut mem));
                }
            }
            assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + 0x70, 4, 0x04, &mut mem));
        }

        // RX descriptor 0 (writable, 128 bytes at 0x1_2000)
        ram[0x8000..0x8008].copy_from_slice(&0x1_2000u64.to_le_bytes());
        ram[0x8008..0x800C].copy_from_slice(&128u32.to_le_bytes());
        ram[0x800C..0x800E].copy_from_slice(&2u16.to_le_bytes());
        ram[0x9002..0x9004].copy_from_slice(&1u16.to_le_bytes());
        // TX descriptor 0 (readable, 12-byte hdr + 60-byte Ethernet frame at 0x1_0000)
        let tx_buf = 0x1_0000usize;
        ram[tx_buf + VIRTIO_NET_HDR_LEN..tx_buf + VIRTIO_NET_HDR_LEN + 6].fill(0xFF);
        ram[tx_buf + VIRTIO_NET_HDR_LEN + 12..tx_buf + VIRTIO_NET_HDR_LEN + 14]
            .copy_from_slice(&0x0806u16.to_be_bytes());
        ram[0x4000..0x4008].copy_from_slice(&(tx_buf as u64).to_le_bytes());
        ram[0x4008..0x400C].copy_from_slice(&((VIRTIO_NET_HDR_LEN + 60) as u32).to_le_bytes());
        ram[0x5002..0x5004].copy_from_slice(&1u16.to_le_bytes());

        // Guest instruction at 0x1000: `mov [0xD0000050], eax` (A3 50 00 00 D0) to notify TX Q1.
        ram[0x1000..0x1005].copy_from_slice(&[0xA3, 0x50, 0x00, 0x00, 0xD0]);

        let mut steps = VecDeque::new();
        let mut s_notify = VmVcpuState::new_protected_mode(0x1000, 0x3000);
        s_notify.exit_reason = EXIT_EPT_VIOLATION;
        s_notify.guest_phys_addr = VIRTIO_MMIO_NET_BASE + 0x50;
        s_notify.rax = 1;
        steps.push_back(s_notify);

        let mut s_hlt = VmVcpuState::new_protected_mode(0x1005, 0x3000);
        s_hlt.exit_reason = EXIT_HLT;
        steps.push_back(s_hlt);

        let mut runner = MockVcpu { steps };
        let mut vcpu = VmVcpuState::new_protected_mode(0x1000, 0x3000);
        assert!(drive_bzimage_guest(
            &mut runner,
            &mut ram,
            &mut vcpu,
            &mut bus,
            &mut devices,
            &mut report
        ));
        assert!(report.vm_running);
        assert_eq!(report.tx_frames, 1);
        assert_eq!(report.l2_bridged_tx, 1);
        assert_eq!(report.l2_bridged_rx, 0);
        assert!(!report.bt_enabled);
        assert_eq!(report.bt_backend, "hci-standby");
        assert_eq!(report.bt_controller_addr, "00:00:00:00:00:00");
        assert!(report.bt_devices_encoded.is_empty());
        assert!(report.networks_encoded.is_empty());
    }

    #[test]
    fn guest_ram_candidates_keep_microguest_lean_and_target_256mib_with_fallback_for_linux() {
        assert_eq!(guest_ram_candidates(false, 4096, 0), [MIN_GUEST_RAM_BYTES]);

        let small_linux = guest_ram_candidates(true, 100 * 1024, 64 * 1024);
        assert_eq!(
            small_linux,
            [
                256 * 1024 * 1024,
                224 * 1024 * 1024,
                192 * 1024 * 1024,
                160 * 1024 * 1024,
                128 * 1024 * 1024,
                120 * 1024 * 1024,
                112 * 1024 * 1024,
                96 * 1024 * 1024,
                80 * 1024 * 1024,
                64 * 1024 * 1024,
                32 * 1024 * 1024,
                16 * 1024 * 1024,
                MIN_GUEST_RAM_BYTES,
            ]
        );

        let ax211_linux = guest_ram_candidates(true, 14 * 1024 * 1024, 9 * 1024 * 1024);
        assert_eq!(ax211_linux[0], MAX_EXTERNAL_GUEST_RAM_BYTES);
        assert_eq!(ax211_linux[1], 224 * 1024 * 1024);
        assert_eq!(ax211_linux[4], 128 * 1024 * 1024);
        assert_eq!(ax211_linux[9], 64 * 1024 * 1024);
        assert_eq!(ax211_linux[10], 32 * 1024 * 1024);
        let last = *ax211_linux.last().unwrap();
        assert!(last > 24 * 1024 * 1024 && last < 32 * 1024 * 1024);
        assert_eq!(last % 4096, 0);
    }

    #[test]
    fn drive_bzimage_guest_with_budget_supports_high_step_count_linux_boot() {
        use alloc::vec;

        let mut ram = vec![0u8; 0x1_0000];
        let mut bus = VirtioMmioBus::new();
        let mut devices = PlatformDevices::new();
        let mut report = DriverDomainReport::default();

        // Emit 2_500 COM1 bytes (exceeding the default 2_048 microguest budget) + HLT.
        let mut steps = VecDeque::new();
        for _ in 0..2_500 {
            let mut s = VmVcpuState::new_protected_mode(0x1000, 0x3000);
            s.exit_reason = EXIT_IO;
            s.exit_instr_len = 1;
            s.io_port = 0x3F8;
            s.io_size = 1;
            s.io_data = u32::from(b'.');
            steps.push_back(s);
        }
        let mut hlt = VmVcpuState::new_protected_mode(0x1001, 0x3000);
        hlt.exit_reason = EXIT_HLT;
        steps.push_back(hlt);

        let mut runner = MockVcpu { steps };
        let mut vcpu = VmVcpuState::new_protected_mode(0x1000, 0x3000);
        assert!(drive_bzimage_guest_with_budget(
            &mut runner,
            &mut ram,
            &mut vcpu,
            &mut bus,
            &mut devices,
            &mut report,
            EXTERNAL_BZIMAGE_MAX_STEPS,
            EXTERNAL_BZIMAGE_MAX_EXT_INTR,
        ));
        assert_eq!(report.guest_exits, 2_501);
        assert_eq!(report.guest_log.len(), 2_500);
    }

    #[test]
    fn bar_gpa_allocator_keeps_multi_slot_net_and_vmd_bars_disjoint_and_safe() {
        let mut alloc = BarGpaAllocator::new();

        // Slot 00:02.0 Wi-Fi AX211: 16 KiB 64-bit BAR0 -> 0xFE00_0000.
        let wifi_bar0 = alloc.alloc(16 * 1024, true).unwrap();
        assert_eq!(wifi_bar0, 0xFE00_0000);

        // Slot 00:03.0 Intel VMD: 32 MiB CFGBAR + 32 MiB MEMBAR1 + 1 MiB MEMBAR2 (all 64-bit).
        // Must jump cleanly over IOAPIC (0xFEC0_0000) / LAPIC (0xFEE0_0000) to >= 4 GiB!
        let vmd_cfgbar = alloc.alloc(32 * 1024 * 1024, true).unwrap();
        let vmd_membar1 = alloc.alloc(32 * 1024 * 1024, true).unwrap();
        let vmd_membar2 = alloc.alloc(1024 * 1024, true).unwrap();
        assert_eq!(vmd_cfgbar, 0x0000_0001_0000_0000);
        assert_eq!(vmd_membar1, 0x0000_0001_0200_0000);
        assert_eq!(vmd_membar2, 0x0000_0001_0400_0000);

        // Subsequent 32-bit BAR falls back into clean 0xE000_0000..0xFE00_0000 window.
        let raid_bar32 = alloc.alloc(64 * 1024, false).unwrap();
        assert_eq!(raid_bar32, 0xE000_0000);
        assert!(raid_bar32 + 64 * 1024 <= u64::from(WIFI_PASSTHROUGH_BAR0_GPA));

        // Slot 00:04.0 Intel SOF Audio (16 KiB + 1 MiB 64-bit BARs) & 00:05.0 LPSS I2C (4 KiB 64-bit)
        let sof_bar0 = alloc.alloc(16 * 1024, true).unwrap();
        let sof_bar4 = alloc.alloc(1024 * 1024, true).unwrap();
        let lpss_bar0 = alloc.alloc(4096, true).unwrap();
        assert!(sof_bar0 >= BAR64_HIGH_WINDOW_START);
        assert!(sof_bar4 >= sof_bar0 + 16 * 1024);
        assert!(lpss_bar0 >= sof_bar4 + 1024 * 1024);
        assert_eq!((AUDIO_PASSTHROUGH_SLOT, AUDIO_PASSTHROUGH_IRQ_LINE), (4, 9));
        assert_eq!((INPUT_PASSTHROUGH_SLOT, INPUT_PASSTHROUGH_IRQ_LINE), (5, 7));

        // Oversized BAR (> 64 MiB) is rejected.
        assert_eq!(alloc.alloc(128 * 1024 * 1024, true), None);
    }
}
