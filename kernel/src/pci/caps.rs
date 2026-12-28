// SPDX-License-Identifier: Apache-2.0
//! Pure PCI capability list walker for VirtIO modern caps, MSI-X, and MSI.

use alloc::vec::Vec;

pub const MAX_CAPABILITIES: usize = 48;

/// PCI Power Management capability identifier.
pub const CAP_ID_POWER_MANAGEMENT: u8 = 0x01;
pub const CAP_ID_MSI: u8 = 0x05;
pub const CAP_ID_VENDOR: u8 = 0x09;
pub const CAP_ID_MSIX: u8 = 0x11;

pub const VIRTIO_VENDOR_ID: u16 = 0x1af4;
pub const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
pub const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
pub const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;
pub const VIRTIO_PCI_CAP_PCI_CFG: u8 = 5;

const PCI_STATUS_CAP_LIST: u16 = 1 << 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioPciCap {
    pub cfg_type: u8,
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
    pub notify_off_multiplier: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixCap {
    pub cap_offset: u8,
    pub table_size: u16,
    pub table_bar: u8,
    pub table_offset: u32,
    pub pba_bar: u8,
    pub pba_offset: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiCap {
    pub cap_offset: u8,
    pub is_64bit: bool,
}

/// Returns the config offset of the first capability `id`, tolerating malformed lists.
pub fn find_capability(
    read_u32: impl Fn(u16) -> u32,
    status: u16,
    cap_ptr: u8,
    id: u8,
) -> Option<u8> {
    if status & PCI_STATUS_CAP_LIST == 0 {
        return None;
    }
    let mut offset = cap_ptr & !0x03;
    for _ in 0..MAX_CAPABILITIES {
        if offset < 0x40 {
            return None;
        }
        let header = read_u32(u16::from(offset));
        if header == u32::MAX {
            return None;
        }
        if (header & 0xff) as u8 == id {
            return Some(offset);
        }
        offset = ((header >> 8) & 0xfc) as u8;
    }
    None
}

/// Walks a PCI function's standard capability linked list (`0x40..0x100`) using
/// `read_u32`, decoding VirtIO vendor-specific (`0x09`), MSI-X (`0x11`), and MSI (`0x05`)
/// capabilities with cycle, alignment, and step-count protection.
pub fn walk_capabilities(
    read_u32: impl Fn(u16) -> u32,
    status: u16,
    cap_ptr: u8,
) -> (Vec<VirtioPciCap>, Option<MsixCap>, Option<MsiCap>) {
    let mut virtio_caps = Vec::new();
    let mut msix = None;
    let mut msi = None;
    if status & PCI_STATUS_CAP_LIST == 0 {
        return (virtio_caps, msix, msi);
    }

    let mut visited = 0u64;
    let mut offset = cap_ptr & !0x03;
    for _ in 0..MAX_CAPABILITIES {
        if offset < 0x40 {
            break;
        }
        let bit = 1u64 << ((offset - 0x40) / 4);
        if visited & bit != 0 {
            break;
        }
        visited |= bit;

        let base = u16::from(offset);
        let header = read_u32(base);
        if header == u32::MAX {
            break;
        }
        let cap_id = (header & 0xff) as u8;
        let next = ((header >> 8) & 0xfc) as u8;
        match cap_id {
            CAP_ID_MSI => {
                if msi.is_none() {
                    let control = (header >> 16) as u16;
                    msi = Some(MsiCap {
                        cap_offset: offset,
                        is_64bit: control & (1 << 7) != 0,
                    });
                }
            }
            CAP_ID_MSIX => {
                if msix.is_none() && base + 12 <= 256 {
                    let control = (header >> 16) as u16;
                    let table = read_u32(base + 4);
                    let pba = read_u32(base + 8);
                    msix = Some(MsixCap {
                        cap_offset: offset,
                        table_size: (control & 0x07ff) + 1,
                        table_bar: (table & 0x07) as u8,
                        table_offset: table & !0x07,
                        pba_bar: (pba & 0x07) as u8,
                        pba_offset: pba & !0x07,
                    });
                }
            }
            CAP_ID_VENDOR => {
                let cap_len = ((header >> 16) & 0xff) as u8;
                let cfg_type = ((header >> 24) & 0xff) as u8;
                if cap_len >= 16 && base + 16 <= 256 {
                    let bar = (read_u32(base + 4) & 0xff) as u8;
                    let cap_offset = read_u32(base + 8);
                    let length = read_u32(base + 12);
                    let notify_off_multiplier = if cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG
                        && cap_len >= 20
                        && base + 20 <= 256
                    {
                        read_u32(base + 16)
                    } else {
                        0
                    };
                    virtio_caps.push(VirtioPciCap {
                        cfg_type,
                        bar,
                        offset: cap_offset,
                        length,
                        notify_off_multiplier,
                    });
                }
            }
            _ => {}
        }
        offset = next;
    }

    (virtio_caps, msix, msi)
}
