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

/// Maximum guest RAM allocated for an external Linux `bzImage` Driver Domain (`128 MiB`,
/// 32 x 4 MiB VMO chunks).
pub const MAX_EXTERNAL_GUEST_RAM_BYTES: usize = 128 * 1024 * 1024;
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
/// Virtual PCI INTx IRQ line advertised on slot `00:02.0` for passthrough Wi-Fi.
pub const WIFI_PASSTHROUGH_IRQ_LINE: u8 = 11;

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

    let mut out = Vec::with_capacity(9);
    for candidate in [
        MAX_EXTERNAL_GUEST_RAM_BYTES,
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
mod guest_hw {
    use super::*;
    use crate::{
        guest_mem::ChunkedGuestMem,
        linux_boot::{
            DEFAULT_CMDLINE, StreamSection, build_bzimage_virtio_microguest,
            load_linux_bzimage_chunks, load_linux_bzimage_stream, parse_bzimage_header_sized,
        },
        pci_bus::{VirtualPciBar, VirtualPciBus, VirtualPciDevice},
        protocol::{
            DRV_VM_OP_EXIT, DRV_VM_OP_READY, PCI_CLASS_NETWORK, PCI_SUBCLASS_OTHER_NET,
            build_embedded_driver_guest_code, identify_wifi_pci,
        },
    };
    use alloc::{format, vec};
    use rustic_sdk::{
        Error,
        abi::{hw as hw_abi, ipc, runtime as abi},
        hw::{IrqHandle, PciDevice, PciDeviceInfo},
        ipc::{Endpoint, Message},
        runtime as sdk_runtime, time,
        vfs::{OpenFlags, SeekFrom, VfsClient},
        vm::{CAP_UNRESTRICTED_GUEST, EPT_RWX, Vm, write_identity_long_mode_tables},
        vmo::{MAX_PAGES, Vmo, VmoMapping},
    };

    const PERSISTENT_SLICE_MAX_STEPS: u32 = 4_096;
    const PERSISTENT_SLICE_MAX_EXT_INTR: u32 = 512;
    const DEFAULT_IDLE_SLEEP_NS: u64 = 50_000_000;
    const MIN_IDLE_SLEEP_NS: u64 = 1_000_000;
    const MAX_IDLE_SLEEP_NS: u64 = 50_000_000;
    const TICK_NS: u64 = 10_000_000;
    const MAX_PASSTHROUGH_BAR_BYTES: u64 = 64 * 1024 * 1024;

    struct HardwareVcpu<'a>(&'a Vm);

    impl VcpuRunner for HardwareVcpu<'_> {
        fn run_slice(&mut self, state: &mut VmVcpuState) -> Option<u32> {
            self.0.run(state).ok()
        }
    }

    struct HardwareIrqForwarder<'a> {
        vm: &'a Vm,
        bindings: Vec<(u8, IrqHandle, Option<u8>)>,
    }

    impl<'a> HardwareIrqForwarder<'a> {
        fn new(vm: &'a Vm, slot_irqs: Vec<(u8, IrqHandle)>) -> Self {
            let bindings = slot_irqs
                .into_iter()
                .map(|(slot, irq)| (slot, irq, None))
                .collect();
            Self { vm, bindings }
        }

        fn append_wait_tokens(&self, tokens: &mut Vec<u64>) {
            for (_, irq, bound_vec) in &self.bindings {
                if bound_vec.is_some() {
                    tokens.push(irq.handle());
                }
            }
        }

        fn poll_hardware_wakeup(&self) -> bool {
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

    struct ProbedHardware {
        caps: u64,
        wifi_pci: Option<PciDevice>,
        wifi_pci_info: Option<PciDeviceInfo>,
        wifi_linux_drv: &'static str,
        report: DriverDomainReport,
    }

    fn probe_hardware(driver_domain_pkg: bool) -> ProbedHardware {
        let mut report = DriverDomainReport {
            driver_domain_pkg,
            backend: String::from("standby"),
            pci_device: String::from("none"),
            guest_kind: String::from("none"),
            virtio_mac: String::from("none"),
            bt_backend: String::from("hci-standby"),
            bt_controller_addr: String::from("00:00:00:00:00:00"),
            ..DriverDomainReport::default()
        };

        let caps = Vm::caps().unwrap_or(0);
        apply_caps(&mut report, caps);

        let mut wifi_pci: Option<PciDevice> = None;
        let mut wifi_pci_info: Option<PciDeviceInfo> = None;
        let mut wifi_linux_drv = "bzimage-virtio-mmio";
        let wifi_class_subclass =
            (u16::from(PCI_CLASS_NETWORK) << 8) | u16::from(PCI_SUBCLASS_OTHER_NET);
        if let Ok(dev) = PciDevice::find(hw_abi::PCI_MATCH_CLASS, wifi_class_subclass, 0)
            && let Ok(info) = dev.info()
        {
            let (label, drv) = identify_wifi_pci(info.vendor_id, info.device_id);
            report.pci_device = format!(
                "{label} ({:04x}:{:04x} @{:02x}:{:02x}.{})",
                info.vendor_id, info.device_id, info.bus, info.device, info.function
            );
            wifi_linux_drv = drv;
            wifi_pci_info = Some(info);
            wifi_pci = Some(dev);
        }

        ProbedHardware {
            caps,
            wifi_pci,
            wifi_pci_info,
            wifi_linux_drv,
            report,
        }
    }

    fn alloc_guest_ram_chunks(total_bytes: usize) -> Option<Vec<(Vmo, VmoMapping)>> {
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

    fn release_guest_ram_chunks(chunks: Vec<(Vmo, VmoMapping)>) {
        for (vmo, mapping) in chunks {
            let _ = mapping.unmap();
            let _ = vmo.close();
        }
    }

    fn attach_passthrough_wifi(
        vm: &Vm,
        vtd_enabled: bool,
        wifi_pci: Option<&PciDevice>,
        wifi_pci_info: Option<PciDeviceInfo>,
    ) -> (bool, VirtualPciBus, Vec<(u8, IrqHandle)>) {
        let mut pci_bus = VirtualPciBus::new();
        let mut slot_irqs = Vec::new();
        let mut passthrough_bound = false;
        if let Some(dev) = wifi_pci
            && vtd_enabled
            && vm.attach_pci(dev.handle()).is_ok()
        {
            let _ = dev.enable(hw_abi::ENABLE_MEM | hw_abi::ENABLE_BUS_MASTER);
            passthrough_bound = true;
            if let Ok(irq) = dev.bind_irq(0) {
                slot_irqs.push((2u8, irq));
            }
            if let Some(info) = wifi_pci_info {
                let mut vdev = VirtualPciDevice::new(2, info.vendor_id, info.device_id)
                    .with_subsys(info.vendor_id, info.device_id)
                    .with_class(PCI_CLASS_NETWORK, PCI_SUBCLASS_OTHER_NET, 0, 0)
                    .with_irq(WIFI_PASSTHROUGH_IRQ_LINE, 1);
                let mut next_bar_gpa = u64::from(WIFI_PASSTHROUGH_BAR0_GPA);
                let mut idx = 0usize;
                let mut mapped_any = false;
                while idx < hw_abi::MAX_BARS {
                    let bar = info.bars[idx];
                    if bar.is_mmio() && bar.address != 0 {
                        let raw_size = bar.size.max(4096);
                        if raw_size <= MAX_PASSTHROUGH_BAR_BYTES {
                            let align = raw_size.next_power_of_two();
                            let bar_gpa = next_bar_gpa.next_multiple_of(align);
                            if let Ok(mapped_bytes) =
                                vm.map_pci_bar(bar_gpa, idx as u8, dev.handle())
                            {
                                let size = mapped_bytes
                                    .max(bar.size)
                                    .clamp(4096, MAX_PASSTHROUGH_BAR_BYTES);
                                let is_64bit = bar.kind == hw_abi::BAR_MEM64 && idx + 1 < 6;
                                let _ = vdev.set_bar(
                                    idx,
                                    VirtualPciBar {
                                        base_gpa: bar_gpa,
                                        size,
                                        is_64bit,
                                        prefetchable: bar.prefetchable,
                                    },
                                );
                                next_bar_gpa = bar_gpa.saturating_add(size.next_power_of_two());
                                mapped_any = true;
                                idx += if is_64bit { 2 } else { 1 };
                                continue;
                            }
                        }
                    }
                    idx += 1;
                }
                if mapped_any {
                    let _ = pci_bus.add_device(vdev);
                }
            }
        }
        (passthrough_bound, pci_bus, slot_irqs)
    }

    struct PreparedBzImageVm {
        vm: Vm,
        ram_chunks: Vec<(Vmo, VmoMapping)>,
        vcpu: VmVcpuState,
        bus: VirtioMmioBus,
        devices: PlatformDevices,
        passthrough_bound: bool,
        slot_irqs: Vec<(u8, IrqHandle)>,
    }

    fn prepare_bzimage_vm(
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

        let (passthrough_bound, pci_bus, slot_irqs) = attach_passthrough_wifi(
            &vm,
            hw.report.vtd_enabled,
            hw.wifi_pci.as_ref(),
            hw.wifi_pci_info,
        );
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

    fn format_backend(ok: bool, passthrough: bool, is_external: bool, drv: &str) -> String {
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
        let mut hw = probe_hardware(driver_domain_pkg);
        if !hw.report.vtx_supported || !hw.report.ept_supported {
            hw.report.backend = String::from("standby-no-vtx");
            hw.report.guest_log = String::from("VT-x/SVM or EPT/NPT unavailable on this CPU");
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
                drop(hw.wifi_pci);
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
            hw.report.backend =
                format_backend(ok, prep.passthrough_bound, is_external, hw.wifi_linux_drv);

            let _ = prep.vm.destroy();
            release_guest_ram_chunks(prep.ram_chunks);
            drop(hw.wifi_pci);
            return hw.report;
        }

        // Legacy 64-bit micro-guest fallback for CPUs without Unrestricted Guest.
        let Ok(vm) = Vm::create() else {
            hw.report.backend = String::from("vm-create-failed");
            return hw.report;
        };
        hw.report.guest_kind = String::from("rustic-legacy-microguest");
        let Ok(vmo) = Vmo::create(8) else {
            let _ = vm.destroy();
            return hw.report;
        };
        let Ok(mut mapping) = vmo.map(true) else {
            let _ = vmo.close();
            let _ = vm.destroy();
            return hw.report;
        };
        let Some(ram) = mapping.as_mut_slice() else {
            let _ = mapping.unmap();
            let _ = vmo.close();
            let _ = vm.destroy();
            return hw.report;
        };
        let Some(cr3) = write_identity_long_mode_tables(&mut ram[0x1000..0x4000], 0x1000, 1) else {
            let _ = mapping.unmap();
            let _ = vmo.close();
            let _ = vm.destroy();
            return hw.report;
        };
        let code = build_embedded_driver_guest_code();
        ram[0x4000..0x4000 + code.len()].copy_from_slice(&code);
        if vm.map_ept(0x0000, &vmo, EPT_RWX).is_err() {
            let _ = mapping.unmap();
            let _ = vmo.close();
            let _ = vm.destroy();
            return hw.report;
        }
        let mut vcpu = VmVcpuState::new_long_mode(0x4000, 0x6FF0, cr3);
        let mut runner = HardwareVcpu(&vm);
        let ok = drive_driver_domain_guest(
            &mut runner,
            &mut vcpu,
            &mut hw.report,
            hw.wifi_pci.is_some(),
        );
        hw.report.vmresume_count = u64::from(vcpu.vmresume_count);
        hw.report.backend = if ok {
            String::from("vtx-driver-vm")
        } else {
            String::from("vtx-exit-error")
        };
        let _ = vm.destroy();
        let _ = mapping.unmap();
        let _ = vmo.close();
        drop(hw.wifi_pci);
        hw.report
    }

    fn send_ready_signal(ctrl_ep: &Endpoint) -> bool {
        let payload = abi::encode([DRV_VM_OP_READY, 0, 0, 0, 0, 0, 0, 0]);
        let Ok(msg) = Message::new(1, &payload) else {
            return false;
        };
        ctrl_ep.send(&msg).is_ok()
    }

    fn poll_ctrl_exit(ctrl_ep: &Endpoint) -> bool {
        loop {
            match ctrl_ep.receive() {
                Ok(msg) => {
                    if let Ok(words) = abi::decode(msg.payload())
                        && words[0] == DRV_VM_OP_EXIT
                    {
                        return true;
                    }
                }
                Err(Error::Ipc(ipc::Error::WouldBlock)) => return false,
                Err(_) => return true,
            }
        }
    }

    fn stream_vfs_file_to_guest(
        vfs: &mut VfsClient,
        path: &str,
        file_offset: u64,
        mem: &mut dyn GuestMem,
        mut dst_gpa: u64,
        mut remaining: usize,
        scratch: &mut [u8],
    ) -> bool {
        let Ok(fd) = vfs.open(path, OpenFlags::READ) else {
            return false;
        };
        if file_offset != 0 && vfs.seek(fd, SeekFrom::Start(file_offset)).is_err() {
            let _ = vfs.close(fd);
            return false;
        }
        let mut ok = true;
        while remaining > 0 {
            let want = remaining.min(scratch.len());
            match vfs.read(fd, &mut scratch[..want]) {
                Ok(0) => {
                    ok = false;
                    break;
                }
                Ok(n) => {
                    if !mem.write_bytes(dst_gpa, &scratch[..n]) {
                        ok = false;
                        break;
                    }
                    dst_gpa = dst_gpa.saturating_add(n as u64);
                    remaining -= n;
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        let _ = vfs.close(fd);
        ok
    }

    fn prepare_bzimage_vm_from_vfs(
        hw: &mut ProbedHardware,
        vfs: &mut VfsClient,
        bz_path: &str,
        bz_len: usize,
        initrd_path: Option<&str>,
        initrd_len: usize,
    ) -> Option<PreparedBzImageVm> {
        let mut header = [0u8; 1024];
        {
            let Ok(fd) = vfs.open(bz_path, OpenFlags::READ) else {
                hw.report.backend = String::from("bzimage-open-failed");
                return None;
            };
            let mut got = 0usize;
            while got < header.len() {
                match vfs.read(fd, &mut header[got..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got += n,
                }
            }
            let _ = vfs.close(fd);
            if got < header.len() {
                hw.report.backend = String::from("bzimage-invalid");
                return None;
            }
        }
        let Ok(hdr) = parse_bzimage_header_sized(&header, bz_len) else {
            hw.report.backend = String::from("bzimage-invalid");
            return None;
        };

        let Ok(vm) = Vm::create() else {
            hw.report.backend = String::from("vm-create-failed");
            return None;
        };
        let candidates = guest_ram_candidates(true, bz_len, initrd_len);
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
            let mut mem = ChunkedGuestMem::new(&mut slices);
            let mut scratch = vec![0u8; 64 * 1024];
            load_linux_bzimage_stream(
                &mut mem,
                &header,
                bz_len,
                initrd_len,
                DEFAULT_CMDLINE,
                |section, dst, gpa, len| match section {
                    StreamSection::KernelPayload => stream_vfs_file_to_guest(
                        vfs,
                        bz_path,
                        hdr.payload_offset as u64,
                        dst,
                        gpa,
                        len,
                        &mut scratch,
                    ),
                    StreamSection::Initrd => match initrd_path {
                        Some(p) if len > 0 => {
                            stream_vfs_file_to_guest(vfs, p, 0, dst, gpa, len, &mut scratch)
                        }
                        _ => true,
                    },
                },
            )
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

        let (passthrough_bound, pci_bus, slot_irqs) = attach_passthrough_wifi(
            &vm,
            hw.report.vtd_enabled,
            hw.wifi_pci.as_ref(),
            hw.wifi_pci_info,
        );
        let mut bus = VirtioMmioBus::new();
        bus.set_auto_loopback_reply(false);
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

    /// VFS image descriptors streamed directly into guest VMO RAM without heap buffering.
    pub struct VfsGuestImages<'a> {
        pub bz_path: &'a str,
        pub bz_len: usize,
        pub initrd_path: Option<&'a str>,
        pub initrd_len: usize,
    }

    /// Streams `/var/pkg/bzImage` (and optional `/var/pkg/initramfs.cpio.gz`) directly from
    /// VFS into guest VMO RAM (64 KiB heap scratch instead of buffering 28+ MiB on the heap)
    /// and executes the persistent event-driven Driver Domain VM lifecycle.
    pub fn run_persistent_driver_domain_from_vfs(
        vfs: &mut VfsClient,
        images: VfsGuestImages<'_>,
        driver_domain_pkg: bool,
        ctrl_ep: Endpoint,
        mut on_report: impl FnMut(&DriverDomainReport),
    ) {
        let mut hw = probe_hardware(driver_domain_pkg);
        hw.report.guest_kind = String::from("linux-bzimage");
        if !hw.report.vtx_supported
            || !hw.report.ept_supported
            || (hw.caps & CAP_UNRESTRICTED_GUEST) == 0
        {
            hw.report.backend = String::from("standby-no-vtx");
            hw.report.guest_log = String::from("VT-x/SVM unrestricted guest unavailable");
            on_report(&hw.report);
            let _ = ctrl_ep.close();
            return;
        }

        let Some(prep) = prepare_bzimage_vm_from_vfs(
            &mut hw,
            vfs,
            images.bz_path,
            images.bz_len,
            images.initrd_path,
            images.initrd_len,
        ) else {
            on_report(&hw.report);
            let _ = ctrl_ep.close();
            drop(hw.wifi_pci);
            return;
        };
        drive_prepared_persistent_vm(hw, prep, ctrl_ep, on_report);
    }

    /// Boots an external Linux `bzImage` Driver Domain in persistent event-driven mode:
    /// publishes RBus telemetry, signals [`DRV_VM_OP_READY`] to `supervisor`, and runs
    /// non-busy timer/IRQ/VirtIO event slices across all allocated VMO chunks until
    /// `supervisor` delivers [`DRV_VM_OP_EXIT`].
    pub fn run_persistent_driver_domain(
        external_bzimage: (&[u8], Option<&[u8]>),
        driver_domain_pkg: bool,
        ctrl_ep: Endpoint,
        mut on_report: impl FnMut(&DriverDomainReport),
    ) {
        let mut hw = probe_hardware(driver_domain_pkg);
        hw.report.guest_kind = String::from("linux-bzimage");
        if !hw.report.vtx_supported
            || !hw.report.ept_supported
            || (hw.caps & CAP_UNRESTRICTED_GUEST) == 0
        {
            hw.report.backend = String::from("standby-no-vtx");
            hw.report.guest_log = String::from("VT-x/SVM unrestricted guest unavailable");
            on_report(&hw.report);
            let _ = ctrl_ep.close();
            return;
        }

        let (bz_bytes, initrd_opt) = external_bzimage;
        let Some(prep) = prepare_bzimage_vm(&mut hw, bz_bytes, initrd_opt, true, false) else {
            on_report(&hw.report);
            let _ = ctrl_ep.close();
            drop(hw.wifi_pci);
            return;
        };
        drive_prepared_persistent_vm(hw, prep, ctrl_ep, on_report);
    }

    fn drive_prepared_persistent_vm(
        hw: ProbedHardware,
        mut prep: PreparedBzImageVm,
        ctrl_ep: Endpoint,
        mut on_report: impl FnMut(&DriverDomainReport),
    ) {
        let mut rt = DriverDomainRuntime::new(prep.vcpu, prep.bus, prep.devices, hw.report);
        let mut forwarder = HardwareIrqForwarder::new(&prep.vm, prep.slot_irqs);
        {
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

                let boot_res = rt.run_slice_budget(
                    &mut runner,
                    &mut mem,
                    &mut forwarder,
                    EXTERNAL_BZIMAGE_MAX_STEPS,
                    EXTERNAL_BZIMAGE_MAX_EXT_INTR,
                );
                let boot_ok = !matches!(boot_res, RunSliceResult::Stopped);
                rt.sync_report_snapshot();
                rt.report.vm_running = boot_ok;
                rt.report.backend =
                    format_backend(boot_ok, prep.passthrough_bound, true, hw.wifi_linux_drv);
                on_report(&rt.report);

                if boot_ok && send_ready_signal(&ctrl_ep) {
                    const REPORT_REFRESH_NS: u64 = 250_000_000;
                    let mut last_ns = time::monotonic_ns();
                    let mut last_report_ns = last_ns;
                    let mut last_serial_total = rt.devices.serial_total_bytes;
                    let mut last_net = rt.report.networks_encoded.clone();
                    let mut last_bt = rt.report.bt_devices_encoded.clone();
                    let mut last_dd_ready = rt.report.dd_agent_ready;
                    let mut wait_tokens = Vec::with_capacity(4);

                    loop {
                        if poll_ctrl_exit(&ctrl_ep) {
                            let _ = rt.request_graceful_shutdown(
                                &mut runner,
                                &mut mem,
                                &mut forwarder,
                                64,
                            );
                            break;
                        }
                        let now_ns = time::monotonic_ns();
                        let delta_ns = now_ns.saturating_sub(last_ns);
                        last_ns = now_ns;
                        rt.tick_timers(delta_ns, now_ns);
                        rt.pump_dataplane(&mut mem);

                        let has_lapic_irq = rt.inject_pending_lapic_irq();
                        let has_hw_irq = forwarder.poll_hardware_wakeup();
                        if has_hw_irq {
                            rt.halted = false;
                        }
                        if rt.halted && !has_lapic_irq && !has_hw_irq {
                            let sleep_ns = rt
                                .devices
                                .lapic
                                .next_deadline_ns()
                                .unwrap_or(DEFAULT_IDLE_SLEEP_NS)
                                .clamp(MIN_IDLE_SLEEP_NS, MAX_IDLE_SLEEP_NS);
                            let wait_ticks = sleep_ns.div_ceil(TICK_NS).clamp(1, 5);
                            wait_tokens.clear();
                            wait_tokens.push(ctrl_ep.token());
                            forwarder.append_wait_tokens(&mut wait_tokens);
                            if matches!(
                                sdk_runtime::wait_set(&wait_tokens, wait_ticks),
                                Err(abi::Error::Closed)
                            ) {
                                break;
                            }
                            continue;
                        }

                        match rt.run_slice_budget(
                            &mut runner,
                            &mut mem,
                            &mut forwarder,
                            PERSISTENT_SLICE_MAX_STEPS,
                            PERSISTENT_SLICE_MAX_EXT_INTR,
                        ) {
                            RunSliceResult::Stopped => {
                                rt.sync_report_snapshot();
                                rt.report.vm_running = false;
                                rt.report.backend = String::from("vtx-exit-error");
                                on_report(&rt.report);
                                break;
                            }
                            RunSliceResult::Halted { .. } | RunSliceResult::BudgetExhausted => {}
                        }

                        let net_bt_changed = rt.report.networks_encoded != last_net
                            || rt.report.bt_devices_encoded != last_bt
                            || rt.report.dd_agent_ready != last_dd_ready;
                        let serial_changed = rt.devices.serial_total_bytes != last_serial_total
                            && now_ns.saturating_sub(last_report_ns) >= REPORT_REFRESH_NS;
                        if net_bt_changed || serial_changed {
                            rt.sync_report_snapshot();
                            on_report(&rt.report);
                            last_report_ns = now_ns;
                            last_serial_total = rt.devices.serial_total_bytes;
                            last_net = rt.report.networks_encoded.clone();
                            last_bt = rt.report.bt_devices_encoded.clone();
                            last_dd_ready = rt.report.dd_agent_ready;
                        }
                    }
                }
            }
        }

        let _ = prep.vm.destroy();
        release_guest_ram_chunks(prep.ram_chunks);
        let _ = ctrl_ep.close();
        drop(hw.wifi_pci);
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest_hw::{
    VfsGuestImages, probe_and_boot_driver_domain, run_persistent_driver_domain,
    run_persistent_driver_domain_from_vfs,
};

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
    fn guest_ram_candidates_keep_microguest_lean_and_target_128mib_with_fallback_for_linux() {
        assert_eq!(guest_ram_candidates(false, 4096, 0), [MIN_GUEST_RAM_BYTES]);

        let small_linux = guest_ram_candidates(true, 100 * 1024, 64 * 1024);
        assert_eq!(
            small_linux,
            [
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
        assert_eq!(ax211_linux[1], 120 * 1024 * 1024);
        assert_eq!(ax211_linux[5], 64 * 1024 * 1024);
        assert_eq!(ax211_linux[6], 32 * 1024 * 1024);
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
}
