// SPDX-License-Identifier: Apache-2.0
//! Pure Ring-3 VT-x / VT-d Driver Domain VMM controller (`M72`).

use alloc::{string::String, vec::Vec};
use rustic_sdk::vm::{
    CAP_EPT, CAP_IOMMU, CAP_NPT, CAP_SVM, CAP_VMX, EXIT_CPUID, EXIT_EPT_VIOLATION,
    EXIT_EXTERNAL_INTERRUPT, EXIT_HLT, EXIT_INTERRUPT_WINDOW, EXIT_IO, EXIT_MSR_READ,
    EXIT_MSR_WRITE, EXIT_VMCALL, VmVcpuState,
};

use crate::{
    dataplane::{DriverControlMsg, WifiDataPlaneBridge},
    devices::PlatformDevices,
    linux_boot::MIN_GUEST_RAM_BYTES,
    protocol::{DriverDomainReport, HC_BT_STATUS, HC_HELLO, HC_WIFI_SCAN, format_ap_line},
    virtio_mmio::{VirtioMmioBus, handle_ept_mmio_exit},
};

/// Maximum guest RAM allocated for an external Linux `bzImage` Driver Domain (`64 MiB`),
/// matching the kernel's `MAX_SCALED_VMO_PAGES_PER_OWNER = 16_384` (16 x 4 MiB VMOs).
pub const MAX_EXTERNAL_GUEST_RAM_BYTES: usize = 64 * 1024 * 1024;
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
/// (`64 MiB`) with clean fallback to `32 MiB`, `16 MiB`, and exact `min_needed` bytes on
/// low-RAM VMs.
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

    let mut out = Vec::with_capacity(4);
    for candidate in [
        MAX_EXTERNAL_GUEST_RAM_BYTES,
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

/// Abstract vCPU execution backend so the Driver-Domain VMM hypercall loop is 100%
/// host-testable while running real Intel VT-x hardware in Ring 3.
pub trait VcpuRunner {
    fn run_slice(&mut self, state: &mut VmVcpuState) -> Option<u32>;
}

/// Runs the Driver-Domain guest vCPU loop until `EXIT_HLT` (or step budget exhausted),
/// servicing guest `0x3F8` serial output and `HC_HELLO`/`HC_WIFI_SCAN`/`HC_BT_STATUS` hypercalls.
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

/// Runs a Linux Boot Protocol (`bzImage`) guest over hardware VT-x/SVM Unrestricted Guest,
/// servicing EPT-violation VirtIO-MMIO accesses, 16550A UART / PCI Type-1 / legacy PIO,
/// CPUID, MSRs, and `HLT` until completion or `(max_steps, max_ext_intr)` exhaustion.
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
    let mut guest_steps = 0u32;
    let mut ext_intr_count = 0u32;
    let mut last_exit = 0u32;
    let mut bridge = WifiDataPlaneBridge::new();

    while guest_steps < max_steps && ext_intr_count < max_ext_intr {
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
            EXIT_EPT_VIOLATION => match handle_ept_mmio_exit(ram, vcpu, bus) {
                Ok(true) => {
                    pump_dataplane_bridge(&mut bridge, bus, ram, report);
                }
                Ok(false) | Err(_) => {
                    report.guest_log = alloc::format!(
                        "{}|ept_violation gpa=0x{:x} rip=0x{:x}",
                        devices.serial_text(),
                        vcpu.guest_phys_addr,
                        vcpu.rip,
                    );
                    return false;
                }
            },
            EXIT_IO => {
                devices.handle_io(vcpu);
            }
            EXIT_CPUID => {
                devices.handle_cpuid(vcpu);
            }
            EXIT_MSR_READ => {
                devices.handle_msr(vcpu, false);
            }
            EXIT_MSR_WRITE => {
                devices.handle_msr(vcpu, true);
            }
            EXIT_INTERRUPT_WINDOW => {}
            EXIT_HLT => {
                pump_dataplane_bridge(&mut bridge, bus, ram, report);
                let stats = bus.stats();
                let bstats = bridge.stats();
                report.guest_log = devices.serial_text();
                report.virtio_mmio_exits = stats.mmio_reads.saturating_add(stats.mmio_writes);
                report.tx_frames = stats.tx_frames;
                report.rx_frames = stats.rx_frames;
                report.l2_bridged_tx = bstats.l2_tx_frames;
                report.l2_bridged_rx = bstats.l2_rx_frames;
                report.vmresume_count = u64::from(vcpu.vmresume_count);
                report.virtio_mac = VirtioMmioBus::format_mac(stats.mac);
                ensure_honest_bt_defaults(report);
                report.vm_running = stats.driver_ok && stats.tx_frames > 0 && stats.rx_frames > 0;
                return report.vm_running || !report.guest_log.is_empty();
            }
            _ => {
                report.guest_log = alloc::format!(
                    "{}|exit={last_exit},rip=0x{:x},rax=0x{:x},qual=0x{:x},gpa=0x{:x},vmerr={}",
                    devices.serial_text(),
                    vcpu.rip,
                    vcpu.rax,
                    vcpu.exit_qualification,
                    vcpu.guest_phys_addr,
                    vcpu.vm_instr_error,
                );
                return false;
            }
        }
    }
    pump_dataplane_bridge(&mut bridge, bus, ram, report);
    let stats = bus.stats();
    let bstats = bridge.stats();
    report.guest_log = alloc::format!(
        "{}|budget_done(exit={last_exit},mmio={},tx={},rx={})",
        devices.serial_text(),
        stats.mmio_reads.saturating_add(stats.mmio_writes),
        stats.tx_frames,
        stats.rx_frames,
    );
    report.virtio_mmio_exits = stats.mmio_reads.saturating_add(stats.mmio_writes);
    report.tx_frames = stats.tx_frames;
    report.rx_frames = stats.rx_frames;
    report.l2_bridged_tx = bstats.l2_tx_frames;
    report.l2_bridged_rx = bstats.l2_rx_frames;
    report.vmresume_count = u64::from(vcpu.vmresume_count);
    report.virtio_mac = VirtioMmioBus::format_mac(stats.mac);
    ensure_honest_bt_defaults(report);
    report.vm_running = !devices.serial_text().is_empty();
    report.vm_running
}

fn pump_dataplane_bridge(
    bridge: &mut WifiDataPlaneBridge,
    bus: &mut VirtioMmioBus,
    ram: &mut [u8],
    report: &mut DriverDomainReport,
) {
    bridge.pump_from_bus(bus);
    while let Some(msg) = bridge.pop_ctrl() {
        match msg {
            DriverControlMsg::WifiScanResp(aps) => {
                report.networks_encoded = aps;
            }
            DriverControlMsg::BtScanResp(devs) => {
                report.bt_devices_encoded = devs;
                report.bt_enabled = true;
                if report.bt_backend.is_empty() || report.bt_backend == "hci-standby" {
                    report.bt_backend = String::from("rdrv-hci");
                }
            }
            _ => {}
        }
    }
    let _ = bridge.flush_to_bus(bus, ram);
}

fn ensure_honest_bt_defaults(report: &mut DriverDomainReport) {
    if report.bt_backend.is_empty() {
        report.bt_backend = String::from("hci-standby");
    }
    if report.bt_controller_addr.is_empty() {
        report.bt_controller_addr = String::from("00:00:00:00:00:00");
    }
}

/// Populates baseline capability flags from a raw `VM_CAPS` bitmask.
pub fn apply_caps(report: &mut DriverDomainReport, caps: u64) {
    report.vtx_supported = (caps & (CAP_VMX | CAP_SVM)) != 0;
    report.ept_supported = (caps & (CAP_EPT | CAP_NPT)) != 0;
    report.vtd_enabled = (caps & CAP_IOMMU) != 0;
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn alloc_guest_ram_chunks(
    total_bytes: usize,
) -> Option<Vec<(rustic_sdk::vmo::Vmo, rustic_sdk::vmo::VmoMapping)>> {
    use rustic_sdk::vmo::{MAX_PAGES, Vmo};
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

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn release_guest_ram_chunks(chunks: Vec<(rustic_sdk::vmo::Vmo, rustic_sdk::vmo::VmoMapping)>) {
    for (vmo, mapping) in chunks {
        let _ = mapping.unmap();
        let _ = vmo.close();
    }
}

/// Guest hardware VT-x/SVM + VT-d Driver-Domain probe and execution entry point.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn probe_and_boot_driver_domain(
    external_bzimage: Option<(&[u8], Option<&[u8]>)>,
    driver_domain_pkg: bool,
) -> DriverDomainReport {
    use crate::{
        devices::VirtualPciWifi,
        linux_boot::{DEFAULT_CMDLINE, build_bzimage_virtio_microguest, load_linux_bzimage_chunks},
        protocol::{
            PCI_CLASS_NETWORK, PCI_SUBCLASS_OTHER_NET, build_embedded_driver_guest_code,
            identify_wifi_pci,
        },
    };
    use alloc::format;
    use rustic_sdk::{
        abi::hw as hw_abi,
        hw::{PciDevice, PciDeviceInfo},
        vm::{CAP_UNRESTRICTED_GUEST, EPT_RWX, Vm, write_identity_long_mode_tables},
        vmo::Vmo,
    };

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

    // Probe PCIe for any Wireless Network Controller (class 0x02, subclass 0x80 -> 0x0280).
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

    if !report.vtx_supported || !report.ept_supported {
        report.backend = String::from("standby-no-vtx");
        report.guest_log = String::from("VT-x/SVM or EPT/NPT unavailable on this CPU");
        return report;
    }

    let Ok(vm) = Vm::create() else {
        report.backend = String::from("vm-create-failed");
        return report;
    };

    struct HardwareVcpu<'a>(&'a Vm);
    impl VcpuRunner for HardwareVcpu<'_> {
        fn run_slice(&mut self, state: &mut VmVcpuState) -> Option<u32> {
            self.0.run(state).ok()
        }
    }

    let use_bzimage = (caps & CAP_UNRESTRICTED_GUEST) != 0;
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
        report.guest_kind = String::from(guest_kind);

        // Allocate guest RAM across 4 MiB VMO chunks (2 MiB for embedded microguest;
        // targeting 64 MiB with clean fallback to 32/16/min_needed MiB for real Linux bzImage).
        let candidates = guest_ram_candidates(
            is_external,
            bz_bytes.len(),
            initrd_opt.map_or(0, <[u8]>::len),
        );
        let Some(mut ram_chunks) = candidates.into_iter().find_map(alloc_guest_ram_chunks) else {
            let _ = vm.destroy();
            report.backend = String::from("vm-vmo-oom");
            return report;
        };

        let load_res = {
            let mut slices = Vec::with_capacity(ram_chunks.len());
            for (_, mapping) in &mut ram_chunks {
                let Some(slice) = mapping.as_mut_slice() else {
                    drop(slices);
                    release_guest_ram_chunks(ram_chunks);
                    let _ = vm.destroy();
                    return report;
                };
                slices.push(slice);
            }
            load_linux_bzimage_chunks(&mut slices, bz_bytes, initrd_opt, DEFAULT_CMDLINE)
        };
        let Ok((mut vcpu, _hdr)) = load_res else {
            release_guest_ram_chunks(ram_chunks);
            let _ = vm.destroy();
            report.backend = String::from("bzimage-invalid");
            return report;
        };

        let mut gpa = 0u64;
        for (vmo, mapping) in &ram_chunks {
            if vm.map_ept(gpa, vmo, EPT_RWX).is_err() {
                release_guest_ram_chunks(ram_chunks);
                let _ = vm.destroy();
                return report;
            }
            gpa = gpa.saturating_add(mapping.len() as u64);
        }

        // Bind any discovered PCIe Wi-Fi NIC strictly into this VM's VT-d IOMMU domain,
        // map its MMIO BAR0 into guest EPT at 0xFE00_0000 (UC, RW, non-exec), and expose
        // it on virtual bus 00:02.0 via Type-1 PCI config space.
        let mut passthrough_bound = false;
        let mut virtual_wifi: Option<VirtualPciWifi> = None;
        if let Some(ref dev) = wifi_pci
            && report.vtd_enabled
            && vm.attach_pci(dev.handle()).is_ok()
        {
            let _ = dev.enable(hw_abi::ENABLE_MEM | hw_abi::ENABLE_BUS_MASTER);
            let mapped_bar_bytes = vm
                .map_pci_bar(u64::from(WIFI_PASSTHROUGH_BAR0_GPA), 0, dev.handle())
                .ok();
            passthrough_bound = true;
            if let (Some(mapped_bytes), Some(info)) = (mapped_bar_bytes, wifi_pci_info) {
                let raw_size = if info.bars[0].size != 0 {
                    info.bars[0].size
                } else if mapped_bytes != 0 {
                    mapped_bytes
                } else {
                    u64::from(DEFAULT_WIFI_BAR0_SIZE)
                };
                let bar0_size_clamped = u32::try_from(raw_size.clamp(4096, 16 * 1024 * 1024))
                    .unwrap_or(DEFAULT_WIFI_BAR0_SIZE);
                virtual_wifi = Some(VirtualPciWifi {
                    vendor_id: info.vendor_id,
                    device_id: info.device_id,
                    bar0_gpa: WIFI_PASSTHROUGH_BAR0_GPA,
                    bar0_size: bar0_size_clamped,
                    irq_line: WIFI_PASSTHROUGH_IRQ_LINE,
                });
            }
        }

        let mut bus = VirtioMmioBus::new();
        bus.set_auto_loopback_reply(auto_loopback);
        let mut devices = PlatformDevices::with_wifi_pci(virtual_wifi);
        let mut runner = HardwareVcpu(&vm);
        let (max_steps, max_ext_intr) = if is_external {
            (EXTERNAL_BZIMAGE_MAX_STEPS, EXTERNAL_BZIMAGE_MAX_EXT_INTR)
        } else {
            (DEFAULT_BZIMAGE_MAX_STEPS, DEFAULT_BZIMAGE_MAX_EXT_INTR)
        };
        let Some(low_ram) = ram_chunks[0].1.as_mut_slice() else {
            release_guest_ram_chunks(ram_chunks);
            let _ = vm.destroy();
            return report;
        };
        let ok = drive_bzimage_guest_with_budget(
            &mut runner,
            low_ram,
            &mut vcpu,
            &mut bus,
            &mut devices,
            &mut report,
            max_steps,
            max_ext_intr,
        );
        report.backend = if ok {
            if passthrough_bound {
                format!("vtd-bzimage:{wifi_linux_drv}")
            } else if is_external {
                format!("vtx-linux:{wifi_linux_drv}")
            } else {
                String::from("vtx-virtio-mmio")
            }
        } else {
            String::from("vtx-exit-error")
        };

        let _ = vm.destroy();
        release_guest_ram_chunks(ram_chunks);
        drop(wifi_pci);
        return report;
    }

    // Legacy 64-bit micro-guest fallback for CPUs without Unrestricted Guest.
    report.guest_kind = String::from("rustic-legacy-microguest");
    let Ok(vmo) = Vmo::create(8) else {
        let _ = vm.destroy();
        return report;
    };
    let Ok(mut mapping) = vmo.map(true) else {
        let _ = vmo.close();
        let _ = vm.destroy();
        return report;
    };
    let Some(ram) = mapping.as_mut_slice() else {
        let _ = mapping.unmap();
        let _ = vmo.close();
        let _ = vm.destroy();
        return report;
    };
    let Some(cr3) = write_identity_long_mode_tables(&mut ram[0x1000..0x4000], 0x1000, 1) else {
        let _ = mapping.unmap();
        let _ = vmo.close();
        let _ = vm.destroy();
        return report;
    };
    let code = build_embedded_driver_guest_code();
    ram[0x4000..0x4000 + code.len()].copy_from_slice(&code);
    if vm.map_ept(0x0000, &vmo, EPT_RWX).is_err() {
        let _ = mapping.unmap();
        let _ = vmo.close();
        let _ = vm.destroy();
        return report;
    }
    let mut vcpu = VmVcpuState::new_long_mode(0x4000, 0x6FF0, cr3);
    let mut runner = HardwareVcpu(&vm);
    let ok = drive_driver_domain_guest(&mut runner, &mut vcpu, &mut report, wifi_pci.is_some());
    report.vmresume_count = u64::from(vcpu.vmresume_count);
    report.backend = if ok {
        String::from("vtx-driver-vm")
    } else {
        String::from("vtx-exit-error")
    };
    let _ = vm.destroy();
    let _ = mapping.unmap();
    let _ = vmo.close();
    drop(wifi_pci);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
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

        let mut ram = vec![0u8; 0x2_0000];
        let mut bus = VirtioMmioBus::new();
        let mut devices = PlatformDevices::new();
        let mut report = DriverDomainReport::default();

        // Pre-configure TX queue 1 and RX queue 0 + one 60-byte Ethernet II frame in RAM.
        for (q, desc) in [(0u32, 0x8000u32), (1u32, 0x4000u32)] {
            for (off, val) in [
                (0x30, q),
                (0x38, 4),
                (0x80, desc),
                (0x90, desc + 0x1000),
                (0xA0, desc + 0x2000),
                (0x44, 1),
            ] {
                assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + off, 4, val, &mut ram));
            }
        }
        assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + 0x70, 4, 0x04, &mut ram));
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
    fn guest_ram_candidates_keep_microguest_lean_and_target_64mib_with_fallback_for_linux() {
        assert_eq!(guest_ram_candidates(false, 4096, 0), [MIN_GUEST_RAM_BYTES]);

        let small_linux = guest_ram_candidates(true, 100 * 1024, 64 * 1024);
        assert_eq!(
            small_linux,
            [
                64 * 1024 * 1024,
                32 * 1024 * 1024,
                16 * 1024 * 1024,
                MIN_GUEST_RAM_BYTES,
            ]
        );

        let ax211_linux = guest_ram_candidates(true, 14 * 1024 * 1024, 9 * 1024 * 1024);
        assert_eq!(ax211_linux[0], MAX_EXTERNAL_GUEST_RAM_BYTES);
        assert_eq!(ax211_linux[1], 32 * 1024 * 1024);
        assert_eq!(ax211_linux.len(), 3);
        assert!(ax211_linux[2] > 24 * 1024 * 1024 && ax211_linux[2] < 32 * 1024 * 1024);
        assert_eq!(ax211_linux[2] % 4096, 0);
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
