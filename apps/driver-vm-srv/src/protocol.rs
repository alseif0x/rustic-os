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

/// PCI class/subclass for Wireless Network Controller (`0x02 / 0x80`).
pub const PCI_CLASS_NETWORK: u8 = 0x02;
pub const PCI_SUBCLASS_OTHER_NET: u8 = 0x80;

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
}
