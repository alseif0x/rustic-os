// SPDX-License-Identifier: Apache-2.0
//! PCIe passthrough slot allocation, BAR GPA allocator, VT-d attachment, and FLR lifecycle
//! for `driver-vm-srv` (`00:02.0..00:07.0`: Net, Storage, Audio, LPSS I2C, USB xHCI, SDHCI).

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
/// Virtual PCI slot for passthrough Input / Audio I2C (Intel LPSS I2C, `00:05.0`).
pub const INPUT_PASSTHROUGH_SLOT: u8 = 5;
/// Virtual PCI slot for passthrough USB xHCI (CNVi Bluetooth + USB hotplug, `00:06.0`).
pub const USB_PASSTHROUGH_SLOT: u8 = 6;
/// Virtual PCI slot for passthrough SD/MMC Host Controller (`sdhci-pci`, `00:07.0`).
pub const SDHCI_PASSTHROUGH_SLOT: u8 = 7;
/// Virtual PCI INTx IRQ line advertised on slot `00:02.0` for passthrough Wi-Fi.
pub const WIFI_PASSTHROUGH_IRQ_LINE: u8 = 11;
/// Virtual PCI INTx IRQ line advertised on slot `00:03.0` for passthrough VMD/RAID storage.
pub const STORAGE_PASSTHROUGH_IRQ_LINE: u8 = 10;
/// Virtual PCI INTx IRQ line advertised on slot `00:04.0` for passthrough SOF/HDA audio.
pub const AUDIO_PASSTHROUGH_IRQ_LINE: u8 = 9;
/// Virtual PCI INTx IRQ line advertised on slot `00:05.0` for passthrough LPSS I2C.
pub const INPUT_PASSTHROUGH_IRQ_LINE: u8 = 7;
/// Virtual PCI INTx IRQ line advertised on slot `00:06.0` for passthrough USB xHCI.
pub const USB_PASSTHROUGH_IRQ_LINE: u8 = 12;
/// Virtual PCI INTx IRQ line advertised on slot `00:07.0` for passthrough SD/MMC Host.
pub const SDHCI_PASSTHROUGH_IRQ_LINE: u8 = 8;
/// Maximum single passthrough PCI BAR window mapped into guest EPT (`64 MiB`, covers VMD CFGBAR).
pub const MAX_PASSTHROUGH_BAR_BYTES: u64 = 64 * 1024 * 1024;

const PLATFORM_MMIO_RESERVED_START: u64 = 0xFEC0_0000;
const BAR64_HIGH_WINDOW_START: u64 = 0x0000_0001_0000_0000;
const BAR32_FALLBACK_START: u64 = 0xE000_0000;

/// Multi-slot guest physical BAR allocator ensuring disjoint, power-of-two aligned MMIO
/// windows across slots `00:02.0..00:07.0` without colliding with RAM, ECAM, VirtIO-MMIO,
/// IOAPIC (`0xFEC0_0000`), or LAPIC (`0xFEE0_0000`).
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

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(crate) mod hw {
    use super::*;
    use crate::{
        pci_bus::{VirtualPciBar, VirtualPciBus, VirtualPciDevice},
        protocol::{
            DriverDomainReport, PCI_CLASS_BASE_PERIPHERAL, PCI_CLASS_MULTIMEDIA, PCI_CLASS_NETWORK,
            PCI_CLASS_SERIAL_BUS, PCI_CLASS_STORAGE, PCI_SUBCLASS_AUDIO_LEGACY,
            PCI_SUBCLASS_ETHERNET, PCI_SUBCLASS_HDA, PCI_SUBCLASS_MULTIMEDIA_OTHER,
            PCI_SUBCLASS_OTHER_NET, PCI_SUBCLASS_RAID, PCI_SUBCLASS_SAS, PCI_SUBCLASS_SD_HOST,
            PCI_SUBCLASS_SERIAL_OTHER, PCI_SUBCLASS_USB, aux_allows_audio_i2c_passthrough,
            aux_allows_audio_passthrough, aux_allows_input_passthrough, aux_allows_net_passthrough,
            aux_allows_sdhci_passthrough, aux_allows_storage_passthrough,
            aux_allows_usb_bt_passthrough, identify_audio_pci, identify_exotic_ethernet_pci,
            identify_input_pci, identify_sdhci_pci, identify_storage_pci, identify_usb_pci,
            identify_wifi_pci, is_audio_domain_pci, is_lpss_i2c_input_pci, is_native_ethernet_pci,
            is_preferred_pch_xhci_pci, is_sdhci_pci, is_usb_bt_xhci_pci,
            is_vmd_or_raid_storage_pci,
        },
        vmm::apply_caps,
    };
    use alloc::{format, string::String, vec::Vec};
    use rustic_sdk::{
        abi::hw as hw_abi,
        hw::{Error as HwError, IrqHandle, PciDevice, PciDeviceInfo},
        vm::Vm,
    };

    const PCI_CLASS_SCAN_LIMIT: u64 = 8;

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
        pub(crate) usb_pci: Option<ClaimedPci>,
        pub(crate) sdhci_pci: Option<ClaimedPci>,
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
            } else if let Some(p) = self.usb_pci.as_ref() {
                p.linux_drv
            } else if let Some(p) = self.sdhci_pci.as_ref() {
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
                &self.usb_pci,
                &self.sdhci_pci,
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
                &mut self.usb_pci,
                &mut self.sdhci_pci,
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
            self.usb_pci = None;
            self.sdhci_pci = None;
        }
    }

    fn format_pci_desc(label: &str, info: PciDeviceInfo) -> String {
        format!(
            "{label} ({:04x}:{:04x} @{:02x}:{:02x}.{})",
            info.vendor_id, info.device_id, info.bus, info.device, info.function
        )
    }

    fn scan_pci_subclasses(
        class: u8,
        subclasses: &[u8],
        predicate: fn(u16, u16, u8, u8) -> bool,
        identify: fn(u16, u16) -> (&'static str, &'static str),
    ) -> Option<(ClaimedPci, String)> {
        for &subclass in subclasses {
            // HARD SAFETY INVARIANT: General subclass scanner NEVER claims USB (`0x0C/0x03`).
            // USB xHCI passthrough is strictly gated through `scan_usb_xhci_pci()` under
            // `AUX_FLAG_CLAIM_USB_BT`.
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
                let desc = format_pci_desc(label, info);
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

    /// Scans unclaimed PCIe USB xHCI (`0x0C/0x03`, `prog_if == 0x30`) controllers ONLY when
    /// explicitly enabled by `AUX_FLAG_CLAIM_USB_BT`, preferring Intel PCH xHCI (e.g. `8086:51ed`,
    /// skipping Thunderbolt/USB4 `8086:461e` first) and falling back to any unclaimed xHCI.
    fn scan_usb_xhci_pci() -> Option<(ClaimedPci, String)> {
        let class_subclass = (u16::from(PCI_CLASS_SERIAL_BUS) << 8) | u16::from(PCI_SUBCLASS_USB);
        let mut fallback: Option<(PciDevice, PciDeviceInfo)> = None;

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
            if !is_usb_bt_xhci_pci(
                info.vendor_id,
                info.device_id,
                PCI_CLASS_SERIAL_BUS,
                PCI_SUBCLASS_USB,
                info.prog_if,
            ) {
                let _ = dev.release();
                continue;
            }
            if is_preferred_pch_xhci_pci(info.vendor_id, info.device_id) {
                if let Some((fb_dev, _)) = fallback.take() {
                    let _ = fb_dev.release();
                }
                let (label, drv) = identify_usb_pci(info.vendor_id, info.device_id);
                let desc = format_pci_desc(label, info);
                return Some((
                    ClaimedPci {
                        dev,
                        info,
                        class: PCI_CLASS_SERIAL_BUS,
                        subclass: PCI_SUBCLASS_USB,
                        linux_drv: drv,
                    },
                    desc,
                ));
            }
            if fallback.is_none() {
                fallback = Some((dev, info));
            } else {
                let _ = dev.release();
            }
        }

        fallback.map(|(dev, info)| {
            let (label, drv) = identify_usb_pci(info.vendor_id, info.device_id);
            let desc = format_pci_desc(label, info);
            (
                ClaimedPci {
                    dev,
                    info,
                    class: PCI_CLASS_SERIAL_BUS,
                    subclass: PCI_SUBCLASS_USB,
                    linux_drv: drv,
                },
                desc,
            )
        })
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
            usb_pci: String::from("none"),
            sdhci_pci: String::from("none"),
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

        // 4. Gated Intel LPSS I2C passthrough (`0x0C/0x80` ONLY) on slot `00:05.0`:
        //    probed when EITHER `AUX_FLAG_CLAIM_I2C_INPUT` OR `AUX_FLAG_CLAIM_AUDIO_I2C` is set.
        //    `PciDevice::find` automatically skips any already-claimed controller (e.g. `00:15.0`
        //    touchpad owned by native `i2c-hid-drv`), claiming only free `00:15.1` (CS35L41 amp).
        let input_pci = if aux_allows_input_passthrough(aux_flags)
            || aux_allows_audio_i2c_passthrough(aux_flags)
        {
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

        // 5. Explicitly gated USB xHCI passthrough (`0x0C/0x03`, `prog_if == 0x30`) on slot
        //    `00:06.0` (IRQ 12) for Intel CNVi Bluetooth (`btusb`/`btintel`) + USB hotplug.
        let usb_pci = if aux_allows_usb_bt_passthrough(aux_flags) {
            scan_usb_xhci_pci().map(|(claimed, desc)| {
                report.usb_pci = desc;
                claimed
            })
        } else {
            None
        };

        // 6. Explicitly gated PCIe SD/MMC Host Controller (`0x08/0x05`) on slot `00:07.0` (IRQ 8).
        let sdhci_pci = if aux_allows_sdhci_passthrough(aux_flags) {
            scan_pci_subclasses(
                PCI_CLASS_BASE_PERIPHERAL,
                &[PCI_SUBCLASS_SD_HOST],
                is_sdhci_pci,
                identify_sdhci_pci,
            )
            .map(|(claimed, desc)| {
                report.sdhci_pci = desc;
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
            usb_pci,
            sdhci_pci,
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
                (
                    USB_PASSTHROUGH_SLOT,
                    USB_PASSTHROUGH_IRQ_LINE,
                    1u8,
                    hw.usb_pci.as_ref(),
                ),
                (
                    SDHCI_PASSTHROUGH_SLOT,
                    SDHCI_PASSTHROUGH_IRQ_LINE,
                    2u8,
                    hw.sdhci_pci.as_ref(),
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bar_gpa_allocator_keeps_all_six_passthrough_slots_disjoint_and_safe() {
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

        // Slots 00:04.0 Audio, 00:05.0 LPSS I2C, 00:06.0 USB xHCI (64 KiB 64-bit),
        // and 00:07.0 SDHCI (4 KiB 32-bit) all receive disjoint aligned GPA windows.
        let sof_bar0 = alloc.alloc(16 * 1024, true).unwrap();
        let sof_bar4 = alloc.alloc(1024 * 1024, true).unwrap();
        let lpss_bar0 = alloc.alloc(4096, true).unwrap();
        let xhci_bar0 = alloc.alloc(64 * 1024, true).unwrap();
        let sdhci_bar0 = alloc.alloc(4096, false).unwrap();
        assert!(sof_bar0 >= BAR64_HIGH_WINDOW_START);
        assert!(sof_bar4 >= sof_bar0 + 16 * 1024);
        assert!(lpss_bar0 >= sof_bar4 + 1024 * 1024);
        assert!(xhci_bar0 >= lpss_bar0 + 4096);
        assert_eq!(xhci_bar0 % (64 * 1024), 0);
        assert!(sdhci_bar0 >= raid_bar32 + 64 * 1024);
        assert!(sdhci_bar0 + 4096 <= u64::from(WIFI_PASSTHROUGH_BAR0_GPA));

        assert_eq!((AUDIO_PASSTHROUGH_SLOT, AUDIO_PASSTHROUGH_IRQ_LINE), (4, 9));
        assert_eq!((INPUT_PASSTHROUGH_SLOT, INPUT_PASSTHROUGH_IRQ_LINE), (5, 7));
        assert_eq!((USB_PASSTHROUGH_SLOT, USB_PASSTHROUGH_IRQ_LINE), (6, 12));
        assert_eq!((SDHCI_PASSTHROUGH_SLOT, SDHCI_PASSTHROUGH_IRQ_LINE), (7, 8));

        // Oversized BAR (> 64 MiB) is rejected.
        assert_eq!(alloc.alloc(128 * 1024 * 1024, true), None);
    }
}
