// SPDX-License-Identifier: Apache-2.0
//! Driver-Domain hypercall wire protocol, Wi-Fi PCIe ID catalog, and scan table codec (`M72`).

use alloc::{format, string::String, vec::Vec};

/// Driver-Domain VMCALL hypercall opcodes issued by the isolated guest micro-VM.
pub const HC_HELLO: u64 = 0xD001;
pub const HC_WIFI_SCAN: u64 = 0xD002;
pub const HC_BT_STATUS: u64 = 0xD003;

/// Supervisor <-> `driver-vm-srv` persistent lifecycle control-channel opcodes
/// (mirrored in `apps/supervisor/src/services/driver_vm.rs`).
pub const DRV_VM_OP_READY: u64 = 1;
pub const DRV_VM_OP_EXIT: u64 = 2;
pub const DRV_VM_OP_ATTACH_AUX: u64 = 3;

/// Auxiliary passthrough claim & policy flags passed in word 3 of [`DRV_VM_OP_ATTACH_AUX`].
pub const AUX_FLAG_CLAIM_AUDIO: u64 = 1 << 0;
pub const AUX_FLAG_CLAIM_I2C_INPUT: u64 = 1 << 1;
pub const AUX_FLAG_DISABLE_NET: u64 = 1 << 2;
pub const AUX_FLAG_DISABLE_STORAGE: u64 = 1 << 3;
pub const AUX_FLAG_STRICT_ISOLATION: u64 = 1 << 4;
/// Claims an unclaimed secondary Intel LPSS I2C controller (`0x0C/0x80`, e.g. `00:15.1` for
/// Cirrus CS35L41 smart speaker amps) alongside `AUX_FLAG_CLAIM_AUDIO`, skipping any I2C
/// controller already owned by native `i2c-hid-drv` (e.g. `00:15.0` touchpad).
pub const AUX_FLAG_CLAIM_AUDIO_I2C: u64 = 1 << 5;
/// Explicitly claims an unclaimed USB xHCI controller (`0x0C/0x03`, `prog_if == 0x30`, preferring
/// Intel PCH xHCI such as `00:14.0 8086:51ed` for CNVi Bluetooth `btusb`/`btintel` + USB hotplug).
/// Only set by `supervisor` when native `xhci-drv` did NOT claim USB / not booting from USB.
pub const AUX_FLAG_CLAIM_USB_BT: u64 = 1 << 6;
/// Claims an unclaimed PCIe SD/MMC Host Controller (`0x08/0x05`, e.g. O2 Micro `56:00.0 1217:8621`)
/// on virtual slot `00:07.0`.
pub const AUX_FLAG_CLAIM_SDHCI: u64 = 1 << 7;

/// Returns `true` when `aux_flags` permits PCIe network passthrough (Wi-Fi / exotic Ethernet).
pub const fn aux_allows_net_passthrough(aux_flags: u64) -> bool {
    (aux_flags & AUX_FLAG_DISABLE_NET) == 0
}

/// Returns `true` when `aux_flags` permits PCIe Intel VMD / RAID / SAS storage passthrough.
pub const fn aux_allows_storage_passthrough(aux_flags: u64) -> bool {
    (aux_flags & AUX_FLAG_DISABLE_STORAGE) == 0
}

/// Returns `true` when `aux_flags` permits PCIe audio passthrough (`AUX_FLAG_CLAIM_AUDIO`).
pub const fn aux_allows_audio_passthrough(aux_flags: u64) -> bool {
    (aux_flags & AUX_FLAG_CLAIM_AUDIO) != 0
}

/// Returns `true` when `aux_flags` permits Intel LPSS I2C HID passthrough
/// (`AUX_FLAG_CLAIM_I2C_INPUT`), while still strictly forbidding USB xHCI (`0x0C/0x03`).
pub const fn aux_allows_input_passthrough(aux_flags: u64) -> bool {
    (aux_flags & AUX_FLAG_CLAIM_I2C_INPUT) != 0
}

/// Returns `true` when `aux_flags` requests Strict multi-domain isolation (`>= 8 GiB` host RAM).
pub const fn aux_strict_isolation_enabled(aux_flags: u64) -> bool {
    (aux_flags & AUX_FLAG_STRICT_ISOLATION) != 0
}

/// Returns `true` when `aux_flags` permits claiming an unclaimed secondary Intel LPSS I2C
/// controller for smart audio amplifiers (`AUX_FLAG_CLAIM_AUDIO_I2C`).
pub const fn aux_allows_audio_i2c_passthrough(aux_flags: u64) -> bool {
    (aux_flags & AUX_FLAG_CLAIM_AUDIO_I2C) != 0
}

/// Returns `true` when `aux_flags` explicitly permits claiming an unclaimed USB xHCI controller
/// for CNVi Bluetooth + USB hotplug (`AUX_FLAG_CLAIM_USB_BT`).
pub const fn aux_allows_usb_bt_passthrough(aux_flags: u64) -> bool {
    (aux_flags & AUX_FLAG_CLAIM_USB_BT) != 0
}

/// Returns `true` when `aux_flags` permits claiming an unclaimed PCIe SD/MMC Host Controller
/// (`AUX_FLAG_CLAIM_SDHCI`).
pub const fn aux_allows_sdhci_passthrough(aux_flags: u64) -> bool {
    (aux_flags & AUX_FLAG_CLAIM_SDHCI) != 0
}

/// Pure PCIe claim eligibility helper verifying `aux_flags` gating and the hard USB xHCI
/// (`0x0C/0x03`) safety invariant: USB controllers are STRICTLY forbidden whenever
/// [`AUX_FLAG_CLAIM_USB_BT`] is unset.
pub const fn aux_may_claim_pci(
    aux_flags: u64,
    vendor_id: u16,
    device_id: u16,
    class: u8,
    subclass: u8,
) -> bool {
    aux_may_claim_pci_with_progif(
        aux_flags,
        vendor_id,
        device_id,
        class,
        subclass,
        PCI_PROGIF_XHCI,
    )
}

/// Like [`aux_may_claim_pci`], also checking PCI `prog_if` (requiring xHCI `0x30` for USB).
pub const fn aux_may_claim_pci_with_progif(
    aux_flags: u64,
    vendor_id: u16,
    device_id: u16,
    class: u8,
    subclass: u8,
    prog_if: u8,
) -> bool {
    if class == PCI_CLASS_SERIAL_BUS && subclass == PCI_SUBCLASS_USB {
        return aux_allows_usb_bt_passthrough(aux_flags)
            && is_usb_bt_xhci_pci(vendor_id, device_id, class, subclass, prog_if);
    }
    match (class, subclass) {
        (PCI_CLASS_NETWORK, PCI_SUBCLASS_OTHER_NET) => aux_allows_net_passthrough(aux_flags),
        (PCI_CLASS_NETWORK, PCI_SUBCLASS_ETHERNET) => {
            aux_allows_net_passthrough(aux_flags) && !is_native_ethernet_pci(vendor_id, device_id)
        }
        (PCI_CLASS_STORAGE, PCI_SUBCLASS_RAID | PCI_SUBCLASS_SAS) => {
            aux_allows_storage_passthrough(aux_flags)
                && is_vmd_or_raid_storage_pci(vendor_id, device_id, class, subclass)
        }
        (
            PCI_CLASS_MULTIMEDIA,
            PCI_SUBCLASS_AUDIO_LEGACY | PCI_SUBCLASS_HDA | PCI_SUBCLASS_MULTIMEDIA_OTHER,
        ) => {
            aux_allows_audio_passthrough(aux_flags)
                && is_audio_domain_pci(vendor_id, device_id, class, subclass)
        }
        (PCI_CLASS_SERIAL_BUS, PCI_SUBCLASS_SERIAL_OTHER) => {
            (aux_allows_input_passthrough(aux_flags) || aux_allows_audio_i2c_passthrough(aux_flags))
                && is_lpss_i2c_input_pci(vendor_id, device_id, class, subclass)
        }
        (PCI_CLASS_BASE_PERIPHERAL, PCI_SUBCLASS_SD_HOST) => {
            aux_allows_sdhci_passthrough(aux_flags)
                && is_sdhci_pci(vendor_id, device_id, class, subclass)
        }
        _ => false,
    }
}

/// Packs up to three 16-bit bootstrap IPC endpoint tokens (`ctrl_ep`, `net_ep`, `rpc_ep`)
/// into the single `u64` third `START` argument passed to `driver-vm-srv`.
///
/// 100% backwards-compatible when `net_ep == 0 && rpc_ep == 0` (`packed == ctrl_ep`).
pub const fn pack_driver_vm_endpoints(ctrl_ep: u64, net_ep: u64, rpc_ep: u64) -> u64 {
    (ctrl_ep & 0xFFFF) | ((net_ep & 0xFFFF) << 16) | ((rpc_ep & 0xFFFF) << 32)
}

/// Unpacks `(ctrl_ep, net_ep, rpc_ep)` from the packed third `START` argument.
pub const fn unpack_driver_vm_endpoints(packed: u64) -> (u64, u64, u64) {
    (
        packed & 0xFFFF,
        (packed >> 16) & 0xFFFF,
        (packed >> 32) & 0xFFFF,
    )
}

/// Packs up to four 16-bit bootstrap IPC endpoint tokens (`ctrl_ep`, `net_ep`, `rpc_ep`, `blk_ep`)
/// into the single `u64` third `START` argument passed to `driver-vm-srv` (`M98`).
///
/// 100% backwards-compatible with [`pack_driver_vm_endpoints`] when `blk_ep == 0`.
pub const fn pack_driver_vm_endpoints4(ctrl_ep: u64, net_ep: u64, rpc_ep: u64, blk_ep: u64) -> u64 {
    (ctrl_ep & 0xFFFF)
        | ((net_ep & 0xFFFF) << 16)
        | ((rpc_ep & 0xFFFF) << 32)
        | ((blk_ep & 0xFFFF) << 48)
}

/// Unpacks `(ctrl_ep, net_ep, rpc_ep, blk_ep)` from the packed third `START` argument (`M98`).
pub const fn unpack_driver_vm_endpoints4(packed: u64) -> (u64, u64, u64, u64) {
    (
        packed & 0xFFFF,
        (packed >> 16) & 0xFFFF,
        (packed >> 32) & 0xFFFF,
        (packed >> 48) & 0xFFFF,
    )
}

/// PCI class/subclasses for Storage (`0x01`), Network (`0x02`), Multimedia Audio (`0x04`),
/// Base System Peripheral (`0x08`: SD Host `0x05`), and Serial Bus (`0x0C`: USB `0x03` ONLY when
/// explicitly gated by [`AUX_FLAG_CLAIM_USB_BT`]; LPSS I2C is `0x80`).
pub const PCI_CLASS_STORAGE: u8 = 0x01;
pub const PCI_SUBCLASS_RAID: u8 = 0x04;
pub const PCI_SUBCLASS_SAS: u8 = 0x07;
pub const PCI_CLASS_NETWORK: u8 = 0x02;
pub const PCI_SUBCLASS_ETHERNET: u8 = 0x00;
pub const PCI_SUBCLASS_OTHER_NET: u8 = 0x80;
pub const PCI_CLASS_MULTIMEDIA: u8 = 0x04;
pub const PCI_SUBCLASS_AUDIO_LEGACY: u8 = 0x01;
pub const PCI_SUBCLASS_HDA: u8 = 0x03;
pub const PCI_SUBCLASS_MULTIMEDIA_OTHER: u8 = 0x80;
pub const PCI_CLASS_BASE_PERIPHERAL: u8 = 0x08;
pub const PCI_SUBCLASS_SD_HOST: u8 = 0x05;
pub const PCI_CLASS_SERIAL_BUS: u8 = 0x0C;
pub const PCI_SUBCLASS_USB: u8 = 0x03;
pub const PCI_PROGIF_XHCI: u8 = 0x30;
pub const PCI_SUBCLASS_SERIAL_OTHER: u8 = 0x80;

/// Returns `true` for unclaimed PCIe audio controllers delegated to the Audio Driver-Domain
/// VM (`M99`), including Intel Alder/Raptor/Meteor/Tiger/Comet Lake SOF DSPs and generic
/// `0x04/0x01` or `0x04/0x03` audio controllers while strictly skipping VirtIO (`0x1AF4`).
pub const fn is_audio_domain_pci(vendor_id: u16, device_id: u16, class: u8, subclass: u8) -> bool {
    if vendor_id == 0x1AF4 || class != PCI_CLASS_MULTIMEDIA {
        return false;
    }
    if subclass == PCI_SUBCLASS_AUDIO_LEGACY || subclass == PCI_SUBCLASS_HDA {
        return true;
    }
    matches!(
        (vendor_id, device_id),
        (
            0x8086,
            0x51C8..=0x51CF | 0x54C8 | 0x7AD0 | 0x7E28 | 0xA0C8 | 0x02C8 | 0x43C8
        )
    )
}

/// Identifies Intel SOF DSP / HDA and other PCIe audio controllers supported by the Linux
/// Audio Driver-Domain kernel (`M99`).
pub const fn identify_audio_pci(vendor_id: u16, device_id: u16) -> (&'static str, &'static str) {
    match (vendor_id, device_id) {
        (0x8086, 0x51C8..=0x51CF | 0x54C8) => {
            ("Intel SOF Alder Lake Audio", "snd_sof_pci_intel_tgl")
        }
        (0x8086, 0x7AD0) => ("Intel SOF Raptor Lake Audio", "snd_sof_pci_intel_tgl"),
        (0x8086, 0x7E28) => ("Intel SOF Meteor Lake Audio", "snd_sof_pci_intel_mtl"),
        (0x8086, 0xA0C8 | 0x02C8 | 0x43C8) => {
            ("Intel SOF Tiger/Comet Lake Audio", "snd_sof_pci_intel_tgl")
        }
        (0x8086, _) => ("Intel HDA / SOF Audio", "snd_hda_intel"),
        (0x1022, _) => ("AMD HDA / ACP Audio", "snd_hda_intel"),
        (0x10DE, _) => ("NVIDIA HDMI Audio", "snd_hda_intel"),
        _ => ("PCIe Audio Controller", "snd_hda_intel"),
    }
}

/// Returns `true` ONLY for Intel LPSS I2C HID controllers (`0x8086`, class `0x0C`, subclass `0x80`)
/// gated by [`AUX_FLAG_CLAIM_I2C_INPUT`].
///
/// **HARD SAFETY INVARIANT:** Strictly returns `false` for ANY USB controller
/// (`class == 0x0C && subclass == 0x03`, xHCI/EHCI/OHCI/UHCI) so the Live USB rootfs and
/// native USB input are never disrupted.
pub const fn is_lpss_i2c_input_pci(
    vendor_id: u16,
    _device_id: u16,
    class: u8,
    subclass: u8,
) -> bool {
    if class == PCI_CLASS_SERIAL_BUS && subclass == PCI_SUBCLASS_USB {
        return false;
    }
    vendor_id == 0x8086 && class == PCI_CLASS_SERIAL_BUS && subclass == PCI_SUBCLASS_SERIAL_OTHER
}

/// Identifies Intel LPSS Serial IO I2C controllers delegated to the Input Driver-Domain (`M99`).
pub const fn identify_input_pci(vendor_id: u16, device_id: u16) -> (&'static str, &'static str) {
    match (vendor_id, device_id) {
        (0x8086, 0x51E8..=0x51EB | 0x51C5..=0x51C6 | 0x51D8..=0x51D9 | 0x54E8..=0x54EB) => {
            ("Intel LPSS I2C Alder Lake", "i2c_designware_pci")
        }
        (0x8086, 0x7AE8..=0x7AEB | 0x7A4C..=0x7A4F | 0x7A7C..=0x7A7D) => {
            ("Intel LPSS I2C Raptor Lake", "i2c_designware_pci")
        }
        (0x8086, 0x7E78..=0x7E7B | 0x7E50..=0x7E51) => {
            ("Intel LPSS I2C Meteor Lake", "i2c_designware_pci")
        }
        (0x8086, _) => ("Intel LPSS I2C HID", "i2c_designware_pci"),
        _ => ("Generic I2C HID Controller", "i2c_designware_pci"),
    }
}

/// Returns `true` for unclaimed PCIe USB xHCI controllers (`0x0C/0x03`, `prog_if == 0x30`)
/// eligible for explicit passthrough ONLY when [`AUX_FLAG_CLAIM_USB_BT`] is set.
/// Strictly skips VirtIO (`0x1AF4`) and legacy UHCI/OHCI/EHCI controllers (`prog_if != 0x30`).
pub const fn is_usb_bt_xhci_pci(
    vendor_id: u16,
    _device_id: u16,
    class: u8,
    subclass: u8,
    prog_if: u8,
) -> bool {
    if vendor_id == 0 || vendor_id == 0xFFFF || vendor_id == 0x1AF4 {
        return false;
    }
    class == PCI_CLASS_SERIAL_BUS && subclass == PCI_SUBCLASS_USB && prog_if == PCI_PROGIF_XHCI
}

/// Returns `true` for preferred Intel PCH USB xHCI controllers (e.g. Alder Lake `8086:51ed`,
/// where internal CNVi Bluetooth + USB-A ports live) rather than Thunderbolt/USB4 xHCI bridges
/// (`8086:461e`, `9a13`, `a71e`, `7ec0`).
pub const fn is_preferred_pch_xhci_pci(vendor_id: u16, device_id: u16) -> bool {
    vendor_id == 0x8086 && !matches!(device_id, 0x461E | 0x9A13 | 0xA71E | 0x7EC0 | 0x15EC)
}

/// Identifies PCIe USB xHCI controllers delegated to the Driver Domain for CNVi Bluetooth + USB.
pub const fn identify_usb_pci(vendor_id: u16, device_id: u16) -> (&'static str, &'static str) {
    match (vendor_id, device_id) {
        (0x8086, 0x51ED | 0x54ED | 0x7AE0 | 0x7A60) => {
            ("Intel Alder/Raptor Lake PCH xHCI", "xhci_pci")
        }
        (0x8086, 0x461E | 0x9A13 | 0xA71E | 0x7EC0) => ("Intel Thunderbolt/USB4 xHCI", "xhci_pci"),
        (0x8086, 0xA0ED | 0x43ED | 0x06ED | 0x02ED | 0x7E7D) => ("Intel PCH USB xHCI", "xhci_pci"),
        (0x8086, _) => ("Intel USB xHCI Controller", "xhci_pci"),
        (0x1022, _) => ("AMD USB xHCI Controller", "xhci_pci"),
        (0x1B21, _) => ("ASMedia USB xHCI Controller", "xhci_pci"),
        (0x1912, _) => ("Renesas USB xHCI Controller", "xhci_pci"),
        _ => ("Generic PCIe USB xHCI", "xhci_pci"),
    }
}

/// Returns `true` for PCIe SD/MMC Host Controllers (`0x08/0x05`, skipping VirtIO `0x1AF4`)
/// gated by [`AUX_FLAG_CLAIM_SDHCI`].
pub const fn is_sdhci_pci(vendor_id: u16, _device_id: u16, class: u8, subclass: u8) -> bool {
    if vendor_id == 0 || vendor_id == 0xFFFF || vendor_id == 0x1AF4 {
        return false;
    }
    class == PCI_CLASS_BASE_PERIPHERAL && subclass == PCI_SUBCLASS_SD_HOST
}

/// Identifies PCIe SD/MMC Host Controllers supported by Linux `sdhci-pci`.
pub const fn identify_sdhci_pci(vendor_id: u16, device_id: u16) -> (&'static str, &'static str) {
    match (vendor_id, device_id) {
        (0x1217, 0x8620 | 0x8621 | 0x8520) => ("O2 Micro/BayHub SD/MMC Host", "sdhci_pci"),
        (0x1217, _) => ("O2 Micro SD Host Controller", "sdhci_pci"),
        (0x10EC, 0x5227 | 0x5229 | 0x522A | 0x525A | 0x5260 | 0x5287) => {
            ("Realtek PCIe SD Card Reader", "sdhci_pci")
        }
        (0x17A0, _) => ("Genesys Logic SD Host Controller", "sdhci_pci"),
        (0x8086, _) => ("Intel SD Host Controller", "sdhci_pci"),
        _ => ("Generic PCIe SD/MMC Host", "sdhci_pci"),
    }
}

/// Returns `true` for Intel VMD (`0x8086:467F/9A0B/A77F/7D0B/09AB/28C0/4C0F/B06F`)
/// or exotic PCIe RAID (`0x01/0x04`) / SAS (`0x01/0x07`) controllers delegated to the
/// isolated Linux Storage Driver-Domain VM (`M98`).
pub const fn is_vmd_or_raid_storage_pci(
    vendor_id: u16,
    device_id: u16,
    class: u8,
    subclass: u8,
) -> bool {
    if class != PCI_CLASS_STORAGE {
        return false;
    }
    if subclass == PCI_SUBCLASS_RAID || subclass == PCI_SUBCLASS_SAS {
        return true;
    }
    matches!(
        (vendor_id, device_id),
        (
            0x8086,
            0x467F | 0x9A0B | 0xA77F | 0x7D0B | 0x09AB | 0x28C0 | 0x4C0F | 0xB06F
        )
    )
}

/// Identifies Intel VMD, Broadcom/LSI MegaRAID, Adaptec, Marvell, and other exotic PCIe
/// RAID/SAS controllers supported by the Linux Storage Driver-Domain kernel (`M98`).
pub const fn identify_storage_pci(vendor_id: u16, device_id: u16) -> (&'static str, &'static str) {
    match (vendor_id, device_id) {
        (0x8086, 0x467F) => ("Intel VMD Alder Lake", "vmd"),
        (0x8086, 0x9A0B) => ("Intel VMD Tiger Lake", "vmd"),
        (0x8086, 0xA77F) => ("Intel VMD Raptor Lake", "vmd"),
        (0x8086, 0x7D0B) => ("Intel VMD Meteor Lake", "vmd"),
        (0x8086, 0xB06F) => ("Intel VMD Arrow/Lunar Lake", "vmd"),
        (0x8086, 0x4C0F) => ("Intel VMD Rocket Lake", "vmd"),
        (0x8086, 0x09AB | 0x28C0) => ("Intel VMD Xeon", "vmd"),
        (0x8086, _) => ("Intel RAID / VMD Storage", "vmd"),
        (0x1000, _) => ("Broadcom/LSI MegaRAID", "megaraid_sas"),
        (0x9005, _) => ("Adaptec RAID/SAS", "aacraid"),
        (0x1B4B, _) => ("Marvell RAID Storage", "ahci"),
        (0x1022, _) => ("AMD RAID Storage", "ahci"),
        (0x103C, _) => ("HPE Smart Array RAID", "smartpqi"),
        _ => ("Generic PCIe RAID/SAS Storage", "scsi_mod"),
    }
}

/// Returns `true` for PCIe Ethernet NICs already handled natively by RusticOS Ring-3 drivers
/// (`virtio-net-drv`, `e1000e-drv`, and `rtl8169-drv`) so `driver-vm-srv` skips them during
/// exotic Ethernet fallback probing.
pub const fn is_native_ethernet_pci(vendor_id: u16, device_id: u16) -> bool {
    match (vendor_id, device_id) {
        // VirtIO transitional / modern 1.0 net (`virtio-net-drv`)
        (0x1AF4, 0x1000 | 0x1041) => true,
        // Intel `e1000e-drv` (82574L, 82540EM, I217/I218/I219 PCH GbE, I225/I226 2.5GbE)
        (
            0x8086,
            0x10D3
            | 0x100E
            | 0x10EA
            | 0x1502
            | 0x1503
            | 0x153A
            | 0x153B
            | 0x1559
            | 0x155A
            | 0x15A0..=0x15A3
            | 0x156F
            | 0x1570
            | 0x15B7..=0x15B9
            | 0x15BB..=0x15BE
            | 0x15D6..=0x15D8
            | 0x15E3
            | 0x0D4C..=0x0D55
            | 0x15F9..=0x15FD
            | 0x1A1C..=0x1A1F
            | 0x550A..=0x550F
            | 0x15F2
            | 0x15F3
            | 0x15F7
            | 0x15F8
            | 0x3100
            | 0x125B
            | 0x125C
            | 0x125D
            | 0x5502
            | 0x5503,
        ) => true,
        // Realtek `rtl8169-drv` (RTL8125/8126 2.5G/5G, RTL8168/8169/8161/8162/8136 GbE, RTL8139)
        (
            0x10EC,
            0x8125 | 0x3000 | 0x8126 | 0x8168 | 0x8169 | 0x8161 | 0x8162 | 0x8136 | 0x8139,
        ) => true,
        _ => false,
    }
}

/// Identifies non-native ("exotic") PCIe Ethernet controllers delegated to the Linux
/// Driver-Domain VM when no PCIe Wi-Fi adapter is claimed.
pub const fn identify_exotic_ethernet_pci(
    vendor_id: u16,
    device_id: u16,
) -> (&'static str, &'static str) {
    match (vendor_id, device_id) {
        (0x1D6A, _) => ("Aquantia/Marvell 10GbE", "atlantic"),
        (0x11AB, 0x4320..=0x4381) => ("Marvell Yukon PCIe GbE", "sky2"),
        (0x11AB, _) => ("Marvell PCIe Ethernet", "atlantic"),
        (0x14E4, 0x16D0..=0x16DF | 0x1750..=0x1752 | 0x1800..=0x180F) => {
            ("Broadcom NetXtreme-E", "bnxt_en")
        }
        (0x14E4, _) => ("Broadcom NetXtreme GbE", "tg3"),
        (0x15B3, _) => ("Mellanox ConnectX Ethernet", "mlx5_core"),
        (0x1969, _) => ("Qualcomm/Killer Ethernet", "alx"),
        (0x8086, 0x10FB | 0x1528 | 0x1563 | 0x15C8 | 0x15D1) => {
            ("Intel 10GbE X520/X540/X550", "ixgbe")
        }
        (0x8086, 0x1572 | 0x1583 | 0x158B | 0x37D2) => ("Intel 40GbE X710/XL710", "i40e"),
        (0x8086, 0x1592 | 0x1593 | 0x159B | 0x1890..=0x189A) => ("Intel E810 100GbE", "ice"),
        (0x8086, _) => ("Intel High-Speed PCIe Ethernet", "ixgbe"),
        (0x1924, _) => ("Solarflare/AMD PCIe Ethernet", "sfc"),
        (0x1425, _) => ("Chelsio Terminator Ethernet", "cxgb4"),
        (0x1077, _) => ("QLogic FastLinQ Ethernet", "qede"),
        _ => ("Generic Exotic PCIe Ethernet", "netdev"),
    }
}

/// Known modern Wi-Fi / Bluetooth PCIe chipsets supported by the Linux Driver-Domain kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WifiPciMatch {
    pub vendor_id: u16,
    pub device_id: u16,
    pub label: &'static str,
    pub linux_driver: &'static str,
}

/// Identifies common Intel (10th–14th Gen CNVi & PCIe), Realtek, MediaTek, Qualcomm,
/// and Broadcom PCIe Wi-Fi NICs.
pub const fn identify_wifi_pci(vendor_id: u16, device_id: u16) -> (&'static str, &'static str) {
    match (vendor_id, device_id) {
        (0x8086, 0x06F0 | 0x02F0 | 0x34F0 | 0x43F0 | 0xA0F0) => ("Intel CNVi AX201", "iwlwifi"),
        (0x8086, 0x51F0 | 0x51F1 | 0x54F0 | 0x7AF0 | 0x7A70) => ("Intel CNVi AX211", "iwlwifi"),
        (0x8086, 0x7E40 | 0x7F70) => ("Intel CNVi BE201/AX211", "iwlwifi"),
        (0x8086, 0x2720 | 0x2723) => ("Intel Wi-Fi 6 AX200", "iwlwifi"),
        (0x8086, 0x2725) => ("Intel Wi-Fi 6E AX210", "iwlwifi"),
        (0x8086, 0x272B) => ("Intel Wi-Fi 7 BE200", "iwlwifi"),
        (0x8086, _) => ("Intel Wireless PCIe", "iwlwifi"),
        (0x10EC, 0x8852 | 0xB852 | 0xC852) => ("Realtek Wi-Fi 6 RTL8852", "rtw89"),
        (0x10EC, 0xC821 | 0xC822 | 0xB822) => ("Realtek RTL8821/8822", "rtw88"),
        (0x10EC, _) => ("Realtek Wireless PCIe", "rtw89"),
        (0x14C3, 0x7961 | 0x7922 | 0x0608) => ("MediaTek MT7921/MT7922", "mt7921e"),
        (0x14C3, _) => ("MediaTek Wireless PCIe", "mt7921e"),
        (0x17CB, 0x1103 | 0x1107) => ("Qualcomm WCN6855/WCN7850", "ath11k_pci"),
        (0x17CB, _) => ("Qualcomm Wireless PCIe", "ath11k_pci"),
        (0x14E4, _) => ("Broadcom Wireless PCIe", "brcmfmac"),
        _ => ("Generic PCIe Wireless", "cfg80211"),
    }
}

/// Summary report emitted by [`crate::vmm`] after probing VT-x/VT-d/PCIe and running the
/// isolated Driver Domain micro-VM handshake.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriverDomainReport {
    pub vtx_supported: bool,
    pub ept_supported: bool,
    pub vtd_enabled: bool,
    pub vm_running: bool,
    pub driver_domain_pkg: bool,
    pub bt_enabled: bool,
    pub guest_exits: u64,
    pub backend: String,
    pub pci_device: String,
    pub guest_log: String,
    pub networks_encoded: String,
    pub guest_kind: String,
    pub virtio_mmio_exits: u64,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub vmresume_count: u64,
    pub virtio_mac: String,
    pub bt_backend: String,
    pub bt_controller_addr: String,
    pub bt_hci_cmds: u64,
    pub bt_hci_events: u64,
    pub bt_devices_encoded: String,
    pub l2_bridged_tx: u64,
    pub l2_bridged_rx: u64,
    pub dd_agent_ready: bool,
    pub dd_kernel_ver: String,
    pub restart_count: u64,
    pub net_kind: String,
    pub storage_pci: String,
    pub storage_sectors: u64,
    pub storage_model: String,
    pub audio_pci: String,
    pub audio_streams: u64,
    pub input_pci: String,
    pub input_devices: u64,
    pub usb_pci: String,
    pub sdhci_pci: String,
}

/// Encodes one AP row in the line-delimited wire format parsed by `rbus-broker`.
pub fn format_ap_line(
    ssid: &str,
    bssid: &str,
    channel: u64,
    rssi_dbm: i64,
    security: &str,
) -> String {
    format!("{ssid}|{bssid}|{channel}|{rssi_dbm}|{security}")
}

/// Normalizes either pipe-delimited (`|`) or `DD-CTRL v1` tab-delimited (`\t`) Wi-Fi AP
/// scan lines into the `|`-delimited format expected by `rbus-broker`.
pub fn normalize_ap_lines_for_rbus(raw: &str) -> String {
    let mut rows = Vec::new();
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line.contains('\t') {
            rows.push(line.replace('\t', "|"));
        } else {
            rows.push(String::from(line));
        }
    }
    rows.join("\n")
}

/// Normalizes either pipe-delimited (`addr|name|rssi|class`) or `DD-CTRL v1` tab-delimited
/// (`addr\tname\trssi`) Bluetooth scan lines into the 4-column `|` format expected by `rbus-broker`.
pub fn normalize_bt_lines_for_rbus(raw: &str) -> String {
    let mut rows = Vec::new();
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line.contains('\t') {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() == 3 {
                rows.push(format!("{}|{}|{}|Peripheral", cols[0], cols[1], cols[2]));
            } else {
                rows.push(cols.join("|"));
            }
        } else {
            rows.push(String::from(line));
        }
    }
    rows.join("\n")
}

/// Builds a compact 64-bit guest machine-code payload that runs inside hardware Intel VT-x + EPT:
/// 1. Writes `"DRVVM:OK"` to serial I/O port `0x3F8` (`EXIT_IO`),
/// 2. Executes `VMCALL` `HC_HELLO` (`0xD001`) returning guest ABI version (`0x0003_0001`),
/// 3. Executes `VMCALL` `HC_WIFI_SCAN` (`0xD002`) passing scan trigger flags (`0x5749` = `"WI"`),
/// 4. Executes `VMCALL` `HC_BT_STATUS` (`0xD003`) reporting Bluetooth HCI readiness (`1`),
/// 5. Halts cleanly (`HLT`, `EXIT_HLT`).
pub fn build_embedded_driver_guest_code() -> Vec<u8> {
    let mut code = Vec::with_capacity(96);
    // mov edx, 0x3f8
    code.extend_from_slice(&[0xBA, 0xF8, 0x03, 0x00, 0x00]);
    for &b in b"DRVVM:OK" {
        // mov al, b ; out dx, al
        code.extend_from_slice(&[0xB0, b, 0xEE]);
    }
    // HC_HELLO: mov eax, 0xD001 ; mov ebx, 0x00030001 ; vmcall
    code.extend_from_slice(&[0xB8, 0x01, 0xD0, 0x00, 0x00]);
    code.extend_from_slice(&[0xBB, 0x01, 0x00, 0x03, 0x00]);
    code.extend_from_slice(&[0x0F, 0x01, 0xC1]);
    // HC_WIFI_SCAN: mov eax, 0xD002 ; mov ebx, 0x5749 ; vmcall
    code.extend_from_slice(&[0xB8, 0x02, 0xD0, 0x00, 0x00]);
    code.extend_from_slice(&[0xBB, 0x49, 0x57, 0x00, 0x00]);
    code.extend_from_slice(&[0x0F, 0x01, 0xC1]);
    // HC_BT_STATUS: mov eax, 0xD003 ; mov ebx, 1 ; vmcall
    code.extend_from_slice(&[0xB8, 0x03, 0xD0, 0x00, 0x00]);
    code.extend_from_slice(&[0xBB, 0x01, 0x00, 0x00, 0x00]);
    code.extend_from_slice(&[0x0F, 0x01, 0xC1]);
    // hlt
    code.push(0xF4);
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_major_pcie_wifi_chipsets() {
        assert_eq!(
            identify_wifi_pci(0x8086, 0x2720),
            ("Intel Wi-Fi 6 AX200", "iwlwifi")
        );
        assert_eq!(
            identify_wifi_pci(0x8086, 0x2723),
            ("Intel Wi-Fi 6 AX200", "iwlwifi")
        );
        assert_eq!(
            identify_wifi_pci(0x8086, 0x2725),
            ("Intel Wi-Fi 6E AX210", "iwlwifi")
        );
        assert_eq!(
            identify_wifi_pci(0x8086, 0x272B),
            ("Intel Wi-Fi 7 BE200", "iwlwifi")
        );
        assert_eq!(
            identify_wifi_pci(0x10EC, 0xB852),
            ("Realtek Wi-Fi 6 RTL8852", "rtw89")
        );
        assert_eq!(
            identify_wifi_pci(0x14C3, 0x7961),
            ("MediaTek MT7921/MT7922", "mt7921e")
        );
        assert_eq!(
            identify_wifi_pci(0x17CB, 0x1103),
            ("Qualcomm WCN6855/WCN7850", "ath11k_pci")
        );
    }

    #[test]
    fn identifies_intel_cnvi_alder_raptor_and_meteor_lake_wifi_ids() {
        for dev in [0x06F0, 0x02F0, 0x34F0, 0x43F0, 0xA0F0] {
            assert_eq!(
                identify_wifi_pci(0x8086, dev),
                ("Intel CNVi AX201", "iwlwifi")
            );
        }
        for dev in [0x51F0, 0x51F1, 0x54F0, 0x7AF0, 0x7A70] {
            assert_eq!(
                identify_wifi_pci(0x8086, dev),
                ("Intel CNVi AX211", "iwlwifi")
            );
        }
        for dev in [0x7E40, 0x7F70] {
            assert_eq!(
                identify_wifi_pci(0x8086, dev),
                ("Intel CNVi BE201/AX211", "iwlwifi")
            );
        }
        assert_eq!(
            identify_wifi_pci(0x8086, 0x9999),
            ("Intel Wireless PCIe", "iwlwifi")
        );
    }

    #[test]
    fn embedded_guest_payload_contains_io_vmcalls_and_hlt() {
        let code = build_embedded_driver_guest_code();
        assert!(code.len() >= 50 && code.len() < 128);
        assert_eq!(*code.last().unwrap(), 0xF4);
        assert_eq!(
            format_ap_line("Home5G", "aa:bb:cc:dd:ee:ff", 36, -48, "WPA3-SAE"),
            "Home5G|aa:bb:cc:dd:ee:ff|36|-48|WPA3-SAE"
        );
        assert_eq!(
            normalize_ap_lines_for_rbus("Home5G\taa:bb:cc:dd:ee:ff\t36\t-48\tWPA3-SAE"),
            "Home5G|aa:bb:cc:dd:ee:ff|36|-48|WPA3-SAE"
        );
        assert_eq!(
            normalize_ap_lines_for_rbus("Home5G|aa:bb:cc:dd:ee:ff|36|-48|WPA3-SAE"),
            "Home5G|aa:bb:cc:dd:ee:ff|36|-48|WPA3-SAE"
        );
        assert_eq!(
            normalize_bt_lines_for_rbus("AA:BB:CC:DD:EE:FF\tHeadset\t-52"),
            "AA:BB:CC:DD:EE:FF|Headset|-52|Peripheral"
        );
    }

    #[test]
    fn packs_and_unpacks_driver_vm_endpoints_with_legacy_compatibility() {
        assert_eq!(pack_driver_vm_endpoints(7, 0, 0), 7);
        assert_eq!(unpack_driver_vm_endpoints(7), (7, 0, 0));

        let packed = pack_driver_vm_endpoints(0x1234, 0x5678, 0x9ABC);
        assert_eq!(unpack_driver_vm_endpoints(packed), (0x1234, 0x5678, 0x9ABC));

        // Upper bits beyond 16-bit slots are masked cleanly.
        let masked = pack_driver_vm_endpoints(0x1_0001, 0x2_0002, 0x3_0003);
        assert_eq!(unpack_driver_vm_endpoints(masked), (1, 2, 3));

        // 4-slot packing with blk_ep in bits 48..64 stays 100% compatible with 3-slot helper.
        assert_eq!(
            pack_driver_vm_endpoints4(7, 8, 9, 0),
            pack_driver_vm_endpoints(7, 8, 9)
        );
        let packed4 = pack_driver_vm_endpoints4(0x1111, 0x2222, 0x3333, 0x4444);
        assert_eq!(
            unpack_driver_vm_endpoints4(packed4),
            (0x1111, 0x2222, 0x3333, 0x4444)
        );
        assert_eq!(
            unpack_driver_vm_endpoints(packed4),
            (0x1111, 0x2222, 0x3333)
        );
    }

    #[test]
    fn classifies_intel_vmd_and_exotic_raid_sas_storage_controllers() {
        for dev in [
            0x467F, 0x9A0B, 0xA77F, 0x7D0B, 0x09AB, 0x28C0, 0x4C0F, 0xB06F,
        ] {
            assert!(is_vmd_or_raid_storage_pci(
                0x8086,
                dev,
                PCI_CLASS_STORAGE,
                PCI_SUBCLASS_RAID
            ));
            assert_eq!(identify_storage_pci(0x8086, dev).1, "vmd");
        }
        assert!(is_vmd_or_raid_storage_pci(
            0x1000,
            0x005B,
            PCI_CLASS_STORAGE,
            PCI_SUBCLASS_RAID
        ));
        assert_eq!(identify_storage_pci(0x1000, 0x005B).1, "megaraid_sas");
        assert!(is_vmd_or_raid_storage_pci(
            0x9005,
            0x028F,
            PCI_CLASS_STORAGE,
            PCI_SUBCLASS_SAS
        ));
        assert_eq!(identify_storage_pci(0x9005, 0x028F).1, "aacraid");
        assert_eq!(identify_storage_pci(0x1B4B, 0x9230).1, "ahci");

        // Native AHCI (0x01/0x06) and NVMe (0x01/0x08) controllers are NOT claimed as VMD/RAID.
        assert!(!is_vmd_or_raid_storage_pci(
            0x8086,
            0x51D3,
            PCI_CLASS_STORAGE,
            0x06
        ));
        assert!(!is_vmd_or_raid_storage_pci(
            0x144D,
            0xA80A,
            PCI_CLASS_STORAGE,
            0x08
        ));
        assert!(!is_vmd_or_raid_storage_pci(
            0x8086,
            0x467F,
            PCI_CLASS_NETWORK,
            PCI_SUBCLASS_RAID
        ));
    }

    #[test]
    fn classifies_native_vs_exotic_pcie_ethernet_nics() {
        assert_eq!(PCI_SUBCLASS_ETHERNET, 0x00);

        // Native RusticOS Ring-3 drivers must be skipped during exotic fallback.
        for (vid, did) in [
            (0x1AF4, 0x1000),
            (0x1AF4, 0x1041),
            (0x8086, 0x10D3),
            (0x8086, 0x100E),
            (0x8086, 0x15B8),
            (0x8086, 0x15F3),
            (0x8086, 0x125C),
            (0x10EC, 0x8125),
            (0x10EC, 0x3000),
            (0x10EC, 0x8126),
            (0x10EC, 0x8168),
            (0x10EC, 0x8169),
            (0x10EC, 0x8161),
            (0x10EC, 0x8162),
            (0x10EC, 0x8136),
            (0x10EC, 0x8139),
        ] {
            assert!(
                is_native_ethernet_pci(vid, did),
                "expected native ethernet for {vid:04x}:{did:04x}"
            );
        }

        // Exotic 10G/25G/Broadcom/Mellanox/Aquantia/Killer NICs are delegated to Driver Domain.
        for (vid, did, expected_drv) in [
            (0x1D6A, 0x07B1, "atlantic"),
            (0x11AB, 0x4364, "sky2"),
            (0x14E4, 0x165F, "tg3"),
            (0x14E4, 0x16D7, "bnxt_en"),
            (0x15B3, 0x1017, "mlx5_core"),
            (0x1969, 0xE091, "alx"),
            (0x8086, 0x10FB, "ixgbe"),
            (0x8086, 0x1572, "i40e"),
            (0x8086, 0x1592, "ice"),
        ] {
            assert!(
                !is_native_ethernet_pci(vid, did),
                "expected exotic ethernet for {vid:04x}:{did:04x}"
            );
            assert_eq!(identify_exotic_ethernet_pci(vid, did).1, expected_drv);
        }
    }

    #[test]
    fn classifies_audio_domain_and_lpss_i2c_while_strictly_forbidding_usb_xhci() {
        // Intel Alder/Raptor/Meteor/Tiger/Comet Lake SOF DSPs & HDA controllers match.
        for dev in [
            0x51C8, 0x51C9, 0x51CF, 0x54C8, 0x7AD0, 0x7E28, 0xA0C8, 0x02C8, 0x43C8,
        ] {
            assert!(is_audio_domain_pci(
                0x8086,
                dev,
                PCI_CLASS_MULTIMEDIA,
                PCI_SUBCLASS_AUDIO_LEGACY
            ));
            assert!(is_audio_domain_pci(
                0x8086,
                dev,
                PCI_CLASS_MULTIMEDIA,
                PCI_SUBCLASS_HDA
            ));
        }
        assert_eq!(
            identify_audio_pci(0x8086, 0x51C8).1,
            "snd_sof_pci_intel_tgl"
        );
        assert_eq!(
            identify_audio_pci(0x8086, 0x7E28).1,
            "snd_sof_pci_intel_mtl"
        );
        // VirtIO Sound (0x1AF4:0x1059) MUST be skipped for native virtio-snd-drv.
        assert!(!is_audio_domain_pci(
            0x1AF4,
            0x1059,
            PCI_CLASS_MULTIMEDIA,
            PCI_SUBCLASS_AUDIO_LEGACY
        ));
        assert!(!is_audio_domain_pci(
            0x1AF4,
            0x1059,
            PCI_CLASS_MULTIMEDIA,
            PCI_SUBCLASS_HDA
        ));
        assert!(!is_audio_domain_pci(
            0x8086,
            0x51C8,
            PCI_CLASS_NETWORK,
            0x80
        ));

        // Intel LPSS I2C HID (0x0C/0x80) matches.
        for dev in [0x51E8, 0x51E9, 0x51C5, 0xA0E8, 0x7AE8, 0x7E78] {
            assert!(is_lpss_i2c_input_pci(
                0x8086,
                dev,
                PCI_CLASS_SERIAL_BUS,
                PCI_SUBCLASS_SERIAL_OTHER
            ));
            assert_eq!(identify_input_pci(0x8086, dev).1, "i2c_designware_pci");
        }

        // HARD SAFETY INVARIANT: USB xHCI (0x0C/0x03) MUST NEVER be claimed under any vendor/device!
        for (vid, did) in [
            (0x8086, 0x51ED), // Intel Alder Lake xHCI
            (0x8086, 0x461E), // Intel Thunderbolt/USB4 xHCI
            (0x8086, 0xA0ED), // Intel Tiger Lake xHCI
            (0x1022, 0x1639), // AMD xHCI
            (0x1B36, 0x000D), // QEMU xHCI
            (0x1B21, 0x2142), // ASMedia xHCI
            (0x1912, 0x0014), // Renesas xHCI
            (0x1AF4, 0x1052), // VirtIO Input
        ] {
            assert!(
                !is_lpss_i2c_input_pci(vid, did, PCI_CLASS_SERIAL_BUS, PCI_SUBCLASS_USB),
                "USB xHCI {vid:04x}:{did:04x} MUST NEVER be claimed!"
            );
        }
        // Non-Intel 0x0C/0x80 and SMBus (0x0C/0x05) are also rejected.
        assert!(!is_lpss_i2c_input_pci(
            0x8086,
            0x51A3,
            PCI_CLASS_SERIAL_BUS,
            0x05
        ));
        assert!(!is_lpss_i2c_input_pci(
            0x1AF4,
            0x1052,
            PCI_CLASS_SERIAL_BUS,
            0x80
        ));
        assert_eq!(DRV_VM_OP_ATTACH_AUX, 3);
        assert_eq!(AUX_FLAG_CLAIM_AUDIO, 1 << 0);
        assert_eq!(AUX_FLAG_CLAIM_I2C_INPUT, 1 << 1);
        assert_eq!(AUX_FLAG_DISABLE_NET, 1 << 2);
        assert_eq!(AUX_FLAG_DISABLE_STORAGE, 1 << 3);
        assert_eq!(AUX_FLAG_STRICT_ISOLATION, 1 << 4);
        assert_eq!(AUX_FLAG_CLAIM_AUDIO_I2C, 1 << 5);
        assert_eq!(AUX_FLAG_CLAIM_USB_BT, 1 << 6);
        assert_eq!(AUX_FLAG_CLAIM_SDHCI, 1 << 7);
    }

    #[test]
    fn aux_policy_flags_gate_net_storage_audio_input_usb_bt_and_sdhci() {
        // Default flags (0): net + storage allowed; audio, input, audio_i2c, usb_bt, sdhci, strict off.
        assert!(aux_allows_net_passthrough(0));
        assert!(aux_allows_storage_passthrough(0));
        assert!(!aux_allows_audio_passthrough(0));
        assert!(!aux_allows_input_passthrough(0));
        assert!(!aux_strict_isolation_enabled(0));
        assert!(!aux_allows_audio_i2c_passthrough(0));
        assert!(!aux_allows_usb_bt_passthrough(0));
        assert!(!aux_allows_sdhci_passthrough(0));

        assert!(aux_may_claim_pci(
            0,
            0x8086,
            0x51F0,
            PCI_CLASS_NETWORK,
            PCI_SUBCLASS_OTHER_NET
        ));
        assert!(aux_may_claim_pci(
            0,
            0x8086,
            0x467F,
            PCI_CLASS_STORAGE,
            PCI_SUBCLASS_RAID
        ));
        assert!(!aux_may_claim_pci(
            0,
            0x8086,
            0x51C8,
            PCI_CLASS_MULTIMEDIA,
            PCI_SUBCLASS_AUDIO_LEGACY
        ));
        assert!(!aux_may_claim_pci(
            0,
            0x8086,
            0x51E8,
            PCI_CLASS_SERIAL_BUS,
            PCI_SUBCLASS_SERIAL_OTHER
        ));

        // AUX_FLAG_DISABLE_NET blocks Wi-Fi and exotic Ethernet without disabling storage.
        let no_net = AUX_FLAG_DISABLE_NET;
        assert!(!aux_may_claim_pci(
            no_net,
            0x8086,
            0x51F0,
            PCI_CLASS_NETWORK,
            PCI_SUBCLASS_OTHER_NET
        ));
        assert!(!aux_may_claim_pci(
            no_net,
            0x1D6A,
            0x07B1,
            PCI_CLASS_NETWORK,
            PCI_SUBCLASS_ETHERNET
        ));
        assert!(aux_may_claim_pci(
            no_net,
            0x8086,
            0x467F,
            PCI_CLASS_STORAGE,
            PCI_SUBCLASS_RAID
        ));

        // AUX_FLAG_DISABLE_STORAGE blocks VMD/RAID/SAS without disabling net.
        let no_storage = AUX_FLAG_DISABLE_STORAGE;
        assert!(!aux_may_claim_pci(
            no_storage,
            0x8086,
            0x467F,
            PCI_CLASS_STORAGE,
            PCI_SUBCLASS_RAID
        ));
        assert!(!aux_may_claim_pci(
            no_storage,
            0x9005,
            0x028F,
            PCI_CLASS_STORAGE,
            PCI_SUBCLASS_SAS
        ));
        assert!(aux_may_claim_pci(
            no_storage,
            0x8086,
            0x51F0,
            PCI_CLASS_NETWORK,
            PCI_SUBCLASS_OTHER_NET
        ));

        // Enabling audio, input, and strict flags works cleanly, while USB xHCI stays strictly
        // forbidden whenever AUX_FLAG_CLAIM_USB_BT is NOT set (even with every other bit set!).
        let all_allowed =
            AUX_FLAG_CLAIM_AUDIO | AUX_FLAG_CLAIM_I2C_INPUT | AUX_FLAG_STRICT_ISOLATION;
        assert!(aux_strict_isolation_enabled(all_allowed));
        assert!(aux_may_claim_pci(
            all_allowed,
            0x8086,
            0x51C8,
            PCI_CLASS_MULTIMEDIA,
            PCI_SUBCLASS_AUDIO_LEGACY
        ));
        assert!(aux_may_claim_pci(
            all_allowed,
            0x8086,
            0x51C8,
            PCI_CLASS_MULTIMEDIA,
            PCI_SUBCLASS_MULTIMEDIA_OTHER
        ));
        assert!(!aux_may_claim_pci(
            all_allowed,
            0x1234,
            0x5678,
            PCI_CLASS_MULTIMEDIA,
            PCI_SUBCLASS_MULTIMEDIA_OTHER
        ));
        assert!(aux_may_claim_pci(
            all_allowed,
            0x8086,
            0x51E8,
            PCI_CLASS_SERIAL_BUS,
            PCI_SUBCLASS_SERIAL_OTHER
        ));
        assert!(!aux_may_claim_pci(
            !AUX_FLAG_CLAIM_USB_BT,
            0x8086,
            0x51ED,
            PCI_CLASS_SERIAL_BUS,
            PCI_SUBCLASS_USB
        ));
        assert!(!aux_may_claim_pci(
            all_allowed,
            0x1B36,
            0x000D,
            PCI_CLASS_SERIAL_BUS,
            PCI_SUBCLASS_USB
        ));

        // AUX_FLAG_CLAIM_AUDIO_I2C allows unclaimed Intel LPSS I2C (00:15.1 CS35L41) even without CLAIM_I2C_INPUT.
        assert!(aux_allows_audio_i2c_passthrough(AUX_FLAG_CLAIM_AUDIO_I2C));
        assert!(aux_may_claim_pci(
            AUX_FLAG_CLAIM_AUDIO_I2C,
            0x8086,
            0x51E9,
            PCI_CLASS_SERIAL_BUS,
            PCI_SUBCLASS_SERIAL_OTHER
        ));
        assert!(!aux_may_claim_pci(
            AUX_FLAG_CLAIM_AUDIO_I2C,
            0x8086,
            0x51ED,
            PCI_CLASS_SERIAL_BUS,
            PCI_SUBCLASS_USB
        ));

        // USB xHCI is allowed ONLY when AUX_FLAG_CLAIM_USB_BT is explicitly set AND prog_if == 0x30!
        assert!(aux_allows_usb_bt_passthrough(AUX_FLAG_CLAIM_USB_BT));
        assert!(aux_may_claim_pci(
            AUX_FLAG_CLAIM_USB_BT,
            0x8086,
            0x51ED,
            PCI_CLASS_SERIAL_BUS,
            PCI_SUBCLASS_USB
        ));
        assert!(aux_may_claim_pci_with_progif(
            AUX_FLAG_CLAIM_USB_BT,
            0x8086,
            0x51ED,
            PCI_CLASS_SERIAL_BUS,
            PCI_SUBCLASS_USB,
            PCI_PROGIF_XHCI
        ));
        // Non-xHCI USB (EHCI 0x20, OHCI 0x10, UHCI 0x00) and VirtIO are rejected even with AUX_FLAG_CLAIM_USB_BT!
        assert!(!aux_may_claim_pci_with_progif(
            AUX_FLAG_CLAIM_USB_BT,
            0x8086,
            0x51ED,
            PCI_CLASS_SERIAL_BUS,
            PCI_SUBCLASS_USB,
            0x20
        ));
        assert!(!aux_may_claim_pci(
            AUX_FLAG_CLAIM_USB_BT,
            0x1AF4,
            0x1040,
            PCI_CLASS_SERIAL_BUS,
            PCI_SUBCLASS_USB
        ));
        assert!(is_preferred_pch_xhci_pci(0x8086, 0x51ED));
        assert!(!is_preferred_pch_xhci_pci(0x8086, 0x461E));
        assert_eq!(identify_usb_pci(0x8086, 0x51ED).1, "xhci_pci");
        assert_eq!(identify_usb_pci(0x8086, 0x461E).1, "xhci_pci");

        // SDHCI (0x08/0x05) is gated by AUX_FLAG_CLAIM_SDHCI and rejects VirtIO.
        assert!(!aux_may_claim_pci(
            all_allowed,
            0x1217,
            0x8621,
            PCI_CLASS_BASE_PERIPHERAL,
            PCI_SUBCLASS_SD_HOST
        ));
        assert!(aux_allows_sdhci_passthrough(AUX_FLAG_CLAIM_SDHCI));
        assert!(aux_may_claim_pci(
            AUX_FLAG_CLAIM_SDHCI,
            0x1217,
            0x8621,
            PCI_CLASS_BASE_PERIPHERAL,
            PCI_SUBCLASS_SD_HOST
        ));
        assert!(!aux_may_claim_pci(
            AUX_FLAG_CLAIM_SDHCI,
            0x1AF4,
            0x1040,
            PCI_CLASS_BASE_PERIPHERAL,
            PCI_SUBCLASS_SD_HOST
        ));
        assert_eq!(identify_sdhci_pci(0x1217, 0x8621).1, "sdhci_pci");
    }
}
