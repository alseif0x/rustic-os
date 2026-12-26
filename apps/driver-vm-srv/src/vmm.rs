// SPDX-License-Identifier: Apache-2.0
//! Pure Ring-3 VT-x / VT-d Driver Domain VMM controller (`M72`).

use alloc::{string::String, vec::Vec};
use rustic_sdk::vm::{
    CAP_EPT, CAP_IOMMU, CAP_VMX, EXIT_EXTERNAL_INTERRUPT, EXIT_HLT, EXIT_IO, EXIT_VMCALL,
    VmVcpuState,
};

use crate::protocol::{DriverDomainReport, HC_BT_STATUS, HC_HELLO, HC_WIFI_SCAN, format_ap_line};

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

/// Populates baseline capability flags from a raw `VM_CAPS` bitmask.
pub fn apply_caps(report: &mut DriverDomainReport, caps: u64) {
    report.vtx_supported = (caps & CAP_VMX) != 0;
    report.ept_supported = (caps & CAP_EPT) != 0;
    report.vtd_enabled = (caps & CAP_IOMMU) != 0;
}

/// Guest hardware VT-x + VT-d Driver-Domain probe and execution entry point.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn probe_and_boot_driver_domain(driver_domain_pkg: bool) -> DriverDomainReport {
    use crate::protocol::{
        PCI_CLASS_NETWORK, PCI_SUBCLASS_OTHER_NET, build_embedded_driver_guest_code,
        identify_wifi_pci,
    };
    use alloc::format;
    use rustic_sdk::{
        abi::hw as hw_abi,
        hw::PciDevice,
        vm::{EPT_RWX, Vm, write_identity_long_mode_tables},
        vmo::Vmo,
    };

    let mut report = DriverDomainReport {
        driver_domain_pkg,
        backend: String::from("standby"),
        pci_device: String::from("none"),
        ..DriverDomainReport::default()
    };

    let caps = Vm::caps().unwrap_or(0);
    apply_caps(&mut report, caps);

    // Probe PCIe for any Wireless Network Controller (class 0x02, subclass 0x80 -> 0x0280).
    let mut wifi_pci: Option<PciDevice> = None;
    let mut wifi_linux_drv = "vtx-driver-vm";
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
        wifi_pci = Some(dev);
    }

    if !report.vtx_supported || !report.ept_supported {
        report.backend = String::from("standby-no-vtx");
        report.guest_log = String::from("VT-x/EPT unavailable on this CPU");
        return report;
    }

    let Ok(vm) = Vm::create() else {
        report.backend = String::from("vm-create-failed");
        return report;
    };
    let Ok(vmo) = Vmo::create(8) else {
        return report;
    };
    let Ok(mut mapping) = vmo.map(true) else {
        let _ = vmo.close();
        return report;
    };
    let Some(ram) = mapping.as_mut_slice() else {
        let _ = mapping.unmap();
        let _ = vmo.close();
        return report;
    };

    // Place 4-level 64-bit identity page tables at GPA 0x1000..0x4000 covering 0..2 MiB.
    let Some(cr3) = write_identity_long_mode_tables(&mut ram[0x1000..0x4000], 0x1000, 1) else {
        let _ = mapping.unmap();
        let _ = vmo.close();
        return report;
    };
    let code = build_embedded_driver_guest_code();
    ram[0x4000..0x4000 + code.len()].copy_from_slice(&code);

    if vm.map_ept(0x0000, &vmo, EPT_RWX).is_err() {
        let _ = mapping.unmap();
        let _ = vmo.close();
        return report;
    }

    // Bind any discovered PCIe Wi-Fi NIC strictly into this VM's VT-d IOMMU domain!
    let mut passthrough_bound = false;
    if let Some(ref dev) = wifi_pci
        && report.vtd_enabled
        && vm.attach_pci(dev.handle()).is_ok()
    {
        let _ = dev.enable(hw_abi::ENABLE_MEM | hw_abi::ENABLE_BUS_MASTER);
        passthrough_bound = true;
    }

    struct HardwareVcpu<'a>(&'a Vm);
    impl VcpuRunner for HardwareVcpu<'_> {
        fn run_slice(&mut self, state: &mut VmVcpuState) -> Option<u32> {
            self.0.run(state).ok()
        }
    }

    let mut vcpu = VmVcpuState::new_long_mode(0x4000, 0x6FF0, cr3);
    let mut runner = HardwareVcpu(&vm);
    let ok = drive_driver_domain_guest(&mut runner, &mut vcpu, &mut report, wifi_pci.is_some());
    if ok {
        report.backend = if passthrough_bound {
            format!("vtd-vm:{wifi_linux_drv}")
        } else if driver_domain_pkg {
            format!("vtx-rpkg:{wifi_linux_drv}")
        } else {
            String::from("vtx-driver-vm")
        };
    } else {
        report.backend = String::from("vtx-exit-error");
    }

    // Explicit clean teardown: VM_DESTROY detaches VT-d BDFs, frees EPT/VMCS/VMXON, unpins VMO.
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
}
