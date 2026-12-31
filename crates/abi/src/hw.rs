// SPDX-License-Identifier: Apache-2.0
//! Ring-3 hardware-capability extension 1: PCIe discovery, BAR MMIO mapping, user DMA,
//! and UEFI GOP framebuffer discovery/mapping.
//!
//! Call numbers live in `36..=43`, `48..=51`, `61..=62`, and `64`, disjoint from
//! process (`0..=3`, `60`), IPC (`4..=8`), block (`9..=14`), runtime (`15..=20`),
//! heap (`21..=23`, `58`), VMO (`24..=29`), thread (`30..=35`, `46..=47`),
//! time (`44..=45`), and VM (`52..=57`, `59`, `63`).
//! Errors reuse the [`crate::runtime::Error`] encoding.
//!
//! | RAX | Name | RDI | RSI | RDX | Result |
//! | --- | --- | --- | --- | --- | --- |
//! | 36 | [`PCI_FIND`] | `(vendor << 16) \| device` | Match index | 0 | `dev_handle` |
//! | 37 | [`PCI_INFO`] | `dev_handle` | `out_buf_va` | `out_len` | Encoded byte length |
//! | 38 | [`PCI_ENABLE`] | `dev_handle` | Enable flags | 0 | 0 |
//! | 39 | [`MMIO_MAP`] | `dev_handle` | `bar_index` (`0..6`) | 0 | Mapped user VA |
//! | 40 | [`DMA_ALLOC`] | Pages (`1..=64`) | `out_phys_va` | 0 | Mapped user VA |
//! | 41 | [`DEVICE_RELEASE`] | `dev_handle` | 0 | 0 | 0 |
//! | 42 | [`FB_INFO`] | `out_buf_va` | `out_len` | 0 | Encoded byte length |
//! | 43 | [`FB_MAP`] | 0 | 0 | 0 | Mapped user VA |
//! | 48 | [`IRQ_BIND`] | `dev_handle` | `msix_entry_index` | `flags` (`0` \| `IRQ_BIND_PREFER_MSI`) | `irq_handle` |
//! | 49 | [`IRQ_ACK`] | `irq_handle` | 0 | 0 | Pending interrupt count |
//! | 50 | [`PORT_IN8`] | `port` (`0x60`/`0x64`) | 0 | 0 | Byte read |
//! | 51 | [`PORT_OUT8`] | `port` (`0x60`/`0x64`) | `value` | 0 | 0 |
//! | 61 | [`KLOG_READ`] | `out_buf_va` | `out_len` | `flags` (0) | Bytes copied of klog tail |
//! | 62 | [`PCI_LIST`] | `out_buf_va` | `out_len` | `start_index` | Bytes copied of [`PciListEntry`] records |
//! | 64 | [`PCI_RESET`] | `dev_handle` | 0 | 0 | `1` if FLR ran, `0` if unsupported |

pub use crate::runtime::Error;

/// Extension version of the hardware-capability contract.
pub const VERSION: u32 = 1;

pub const PCI_FIND: u64 = 36;
pub const PCI_INFO: u64 = 37;
pub const PCI_ENABLE: u64 = 38;
pub const MMIO_MAP: u64 = 39;
pub const DMA_ALLOC: u64 = 40;
pub const DEVICE_RELEASE: u64 = 41;
pub const FB_INFO: u64 = 42;
pub const FB_MAP: u64 = 43;
pub const IRQ_BIND: u64 = 48;
pub const IRQ_ACK: u64 = 49;
/// Capability-gated 8-bit x86 I/O port read restricted strictly to allowlisted legacy PS/2 ports (`0x60`/`0x64`).
pub const PORT_IN8: u64 = 50;
/// Capability-gated 8-bit x86 I/O port write restricted strictly to allowlisted legacy PS/2 ports (`0x60`/`0x64`).
pub const PORT_OUT8: u64 = 51;
/// Capability-gated read of the Ring-0 kernel log (`dmesg`) ring buffer tail.
/// `RDI = out_buf_va`, `RSI = out_len`, `RDX = flags (0)` -> bytes copied.
pub const KLOG_READ: u64 = 61;
/// Capability-gated enumeration of all discovered PCIe devices (`lspci`).
/// `RDI = out_buf_va`, `RSI = out_len`, `RDX = start_index` -> bytes copied of packed [`PciListEntry`] records.
pub const PCI_LIST: u64 = 62;
/// Capability-gated PCIe Function Level Reset (FLR) on an exclusively claimed PCIe device.
/// `RDI = dev_handle`, `RSI = 0`, `RDX = 0` -> `1` if FLR executed, `0` if device lacks FLR capability.
pub const PCI_RESET: u64 = 64;

/// IBM PC / i8042 PS/2 data port (`0x60`).
pub const PS2_DATA_PORT: u16 = 0x60;
/// IBM PC / i8042 PS/2 status/command port (`0x64`).
pub const PS2_STATUS_PORT: u16 = 0x64;

/// Returns `true` only for allowlisted legacy Ring-3 driver I/O ports (`0x60` and `0x64`).
pub const fn is_allowed_io_port(port: u16) -> bool {
    matches!(port, PS2_DATA_PORT | PS2_STATUS_PORT)
}

/// Maximum concurrent MSI-X interrupt vectors allocated to Ring-3 drivers (IDT `64..=95`).
pub const MAX_MSIX_VECTORS: usize = 32;
/// Handle domain tag assigned to Ring-3 MSI-X IRQ capability handles.
pub const IRQ_HANDLE_DOMAIN: u8 = 4;

/// Flag for [`IRQ_BIND`] (`RDX`): prefer single-vector PCI MSI (disabling MSI-X if present)
/// so passthrough VMs advertising virtual MSI keep hardware interrupt routing in sync.
pub const IRQ_BIND_PREFER_MSI: u64 = 1;

/// Only `0` or [`IRQ_BIND_PREFER_MSI`] are valid [`IRQ_BIND`] `RDX` flag bits.
pub const fn irq_bind_flags_valid(flags: u64) -> bool {
    flags & !IRQ_BIND_PREFER_MSI == 0
}

/// Enable PCI Memory Space decode (PCI Command register bit 1).
pub const ENABLE_MEM: u64 = 1;
/// Enable PCI Bus Master DMA (PCI Command register bit 2).
pub const ENABLE_BUS_MASTER: u64 = 2;
/// Disable legacy PCI INTx# assertion (PCI Command register bit 10).
pub const DISABLE_INTX: u64 = 4;
/// All valid [`PCI_ENABLE`] flag bits.
pub const ENABLE_ALL: u64 = ENABLE_MEM | ENABLE_BUS_MASTER | DISABLE_INTX;

/// Size of one DMA or MMIO page in bytes.
pub const PAGE_SIZE: u64 = 4096;
/// Maximum number of contiguous 4 KiB pages per [`DMA_ALLOC`] call (256 KiB).
pub const MAX_DMA_PAGES: u64 = 64;
/// Number of PCI Type-0 Base Address Register slots.
pub const MAX_BARS: usize = 6;
/// Maximum VirtIO PCI vendor capabilities serialized in [`PciDeviceInfo`].
pub const MAX_VIRTIO_CAPS: usize = 6;

/// Unimplemented or unused PCI BAR slot.
pub const BAR_NONE: u8 = 0;
/// 32-bit memory-mapped PCI BAR.
pub const BAR_MEM32: u8 = 1;
/// 64-bit memory-mapped PCI BAR.
pub const BAR_MEM64: u8 = 2;
/// Port I/O PCI BAR (not mappable via [`MMIO_MAP`]).
pub const BAR_IO: u8 = 3;

/// VirtIO 1.0 PCI capability types (`cfg_type` in [`VirtioCapInfo`]).
pub const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
pub const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
pub const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;
pub const VIRTIO_PCI_CAP_PCI_CFG: u8 = 5;

/// Only [`ENABLE_MEM`], [`ENABLE_BUS_MASTER`], and [`DISABLE_INTX`] are valid flags.
pub const fn enable_flags_valid(flags: u64) -> bool {
    flags & !ENABLE_ALL == 0
}

/// Valid [`DMA_ALLOC`] page counts are non-zero and bounded by [`MAX_DMA_PAGES`].
pub const fn dma_pages_valid(pages: u64) -> bool {
    pages >= 1 && pages <= MAX_DMA_PAGES
}

/// Sentinel `vendor_id` for [`PCI_FIND`] selecting PCI class/subclass matching
/// instead of vendor/device matching (`device_id = (class << 8) | subclass`).
pub const PCI_MATCH_CLASS: u16 = 0xFFFE;

/// Packs `(vendor_id, device_id)` into the `RDI` argument word for [`PCI_FIND`].
pub const fn pack_vendor_device(vendor_id: u16, device_id: u16) -> u64 {
    ((vendor_id as u64) << 16) | (device_id as u64)
}

/// Packs a PCI `(class, subclass)` pair into the `RDI` argument word for [`PCI_FIND`]
/// using [`PCI_MATCH_CLASS`].
pub const fn pack_class_match(class: u8, subclass: u8) -> u64 {
    pack_vendor_device(PCI_MATCH_CLASS, ((class as u16) << 8) | (subclass as u16))
}

/// Unpacks `(vendor_id, device_id)` from [`PCI_FIND`]'s `RDI`, rejecting non-zero upper bits.
pub const fn unpack_vendor_device(word: u64) -> Option<(u16, u16)> {
    if word >> 32 != 0 {
        return None;
    }
    Some((((word >> 16) & 0xffff) as u16, (word & 0xffff) as u16))
}

/// Decoded description of one PCI Base Address Register.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciBarInfo {
    pub kind: u8,
    pub prefetchable: bool,
    pub address: u64,
    pub size: u64,
}

impl PciBarInfo {
    /// Wire byte length of one encoded [`PciBarInfo`].
    pub const ENCODED_LEN: usize = 24;

    /// Returns `true` if this BAR is a non-empty memory BAR (`BAR_MEM32` or `BAR_MEM64`).
    pub const fn is_mmio(self) -> bool {
        (self.kind == BAR_MEM32 || self.kind == BAR_MEM64) && self.size != 0
    }

    /// Returns `true` if this BAR slot is implemented.
    pub const fn is_present(self) -> bool {
        self.kind != BAR_NONE && self.size != 0
    }

    pub fn encode(self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0] = self.kind;
        out[1] = u8::from(self.prefetchable);
        out[8..16].copy_from_slice(&self.address.to_le_bytes());
        out[16..24].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(Error::Size);
        }
        let kind = bytes[0];
        if kind > BAR_IO {
            return Err(Error::Protocol);
        }
        let prefetchable = match bytes[1] {
            0 => false,
            1 => true,
            _ => return Err(Error::Protocol),
        };
        if bytes[2..8] != [0; 6] {
            return Err(Error::Protocol);
        }
        let address = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let size = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        if kind == BAR_NONE && (prefetchable || address != 0 || size != 0) {
            return Err(Error::Protocol);
        }
        Ok(Self {
            kind,
            prefetchable,
            address,
            size,
        })
    }
}

/// Decoded description of one VirtIO 1.0 PCI vendor capability (`cap_id == 0x09`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioCapInfo {
    pub cfg_type: u8,
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
    pub notify_off_multiplier: u32,
}

impl VirtioCapInfo {
    /// Wire byte length of one encoded [`VirtioCapInfo`].
    pub const ENCODED_LEN: usize = 16;

    pub fn encode(self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0] = self.cfg_type;
        out[1] = self.bar;
        out[4..8].copy_from_slice(&self.offset.to_le_bytes());
        out[8..12].copy_from_slice(&self.length.to_le_bytes());
        out[12..16].copy_from_slice(&self.notify_off_multiplier.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(Error::Size);
        }
        if bytes[2..4] != [0; 2] {
            return Err(Error::Protocol);
        }
        Ok(Self {
            cfg_type: bytes[0],
            bar: bytes[1],
            offset: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            length: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            notify_off_multiplier: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        })
    }
}

/// Fixed-size wire descriptor returned by [`PCI_INFO`] for a claimed PCIe device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciDeviceInfo {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub subsys_vendor_id: u16,
    pub subsys_device_id: u16,
    pub prog_if: u8,
    pub revision: u8,
    pub bars: [PciBarInfo; MAX_BARS],
    pub virtio_caps: [VirtioCapInfo; MAX_VIRTIO_CAPS],
    pub virtio_cap_count: u8,
}

impl PciDeviceInfo {
    /// Exact little-endian wire length of [`PciDeviceInfo`] (`256` bytes).
    pub const ENCODED_LEN: usize =
        8 + MAX_BARS * PciBarInfo::ENCODED_LEN + MAX_VIRTIO_CAPS * VirtioCapInfo::ENCODED_LEN + 8;

    /// Returns the valid prefix of [`Self::virtio_caps`] bounded by [`Self::virtio_cap_count`].
    pub fn virtio_caps(&self) -> &[VirtioCapInfo] {
        let count = usize::from(self.virtio_cap_count).min(MAX_VIRTIO_CAPS);
        &self.virtio_caps[..count]
    }

    /// Finds the first decoded VirtIO PCI capability matching `cfg_type`.
    pub fn find_virtio_cap(&self, cfg_type: u8) -> Option<VirtioCapInfo> {
        self.virtio_caps()
            .iter()
            .copied()
            .find(|cap| cap.cfg_type == cfg_type)
    }

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        let cap_count = self.virtio_cap_count.min(MAX_VIRTIO_CAPS as u8);
        out[0] = self.bus;
        out[1] = self.device;
        out[2] = self.function;
        out[3] = cap_count;
        out[4..6].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[6..8].copy_from_slice(&self.device_id.to_le_bytes());

        let bars_base = 8;
        for (i, bar) in self.bars.iter().enumerate() {
            let start = bars_base + i * PciBarInfo::ENCODED_LEN;
            out[start..start + PciBarInfo::ENCODED_LEN].copy_from_slice(&bar.encode());
        }

        let caps_base = bars_base + MAX_BARS * PciBarInfo::ENCODED_LEN;
        for (i, cap) in self.virtio_caps.iter().enumerate() {
            let start = caps_base + i * VirtioCapInfo::ENCODED_LEN;
            let wire = if i < usize::from(cap_count) {
                *cap
            } else {
                VirtioCapInfo::default()
            };
            out[start..start + VirtioCapInfo::ENCODED_LEN].copy_from_slice(&wire.encode());
        }

        let ext_base = caps_base + MAX_VIRTIO_CAPS * VirtioCapInfo::ENCODED_LEN;
        out[ext_base..ext_base + 2].copy_from_slice(&self.subsys_vendor_id.to_le_bytes());
        out[ext_base + 2..ext_base + 4].copy_from_slice(&self.subsys_device_id.to_le_bytes());
        out[ext_base + 4] = self.prog_if;
        out[ext_base + 5] = self.revision;
        // Bytes ext_base+6..ext_base+8 remain zeroed reserved bytes.

        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(Error::Size);
        }
        let bus = bytes[0];
        let device = bytes[1];
        let function = bytes[2];
        let virtio_cap_count = bytes[3];
        if device >= 32 || function >= 8 || usize::from(virtio_cap_count) > MAX_VIRTIO_CAPS {
            return Err(Error::Protocol);
        }
        let vendor_id = u16::from_le_bytes([bytes[4], bytes[5]]);
        let device_id = u16::from_le_bytes([bytes[6], bytes[7]]);

        let bars_base = 8;
        let mut bars = [PciBarInfo::default(); MAX_BARS];
        for (i, slot) in bars.iter_mut().enumerate() {
            let start = bars_base + i * PciBarInfo::ENCODED_LEN;
            *slot = PciBarInfo::decode(&bytes[start..start + PciBarInfo::ENCODED_LEN])?;
        }

        let caps_base = bars_base + MAX_BARS * PciBarInfo::ENCODED_LEN;
        let mut virtio_caps = [VirtioCapInfo::default(); MAX_VIRTIO_CAPS];
        for (i, slot) in virtio_caps.iter_mut().enumerate() {
            let start = caps_base + i * VirtioCapInfo::ENCODED_LEN;
            let cap = VirtioCapInfo::decode(&bytes[start..start + VirtioCapInfo::ENCODED_LEN])?;
            if i >= usize::from(virtio_cap_count) && cap != VirtioCapInfo::default() {
                return Err(Error::Protocol);
            }
            *slot = cap;
        }

        let ext_base = caps_base + MAX_VIRTIO_CAPS * VirtioCapInfo::ENCODED_LEN;
        if bytes[ext_base + 6..ext_base + 8] != [0; 2] {
            return Err(Error::Protocol);
        }
        let subsys_vendor_id = u16::from_le_bytes([bytes[ext_base], bytes[ext_base + 1]]);
        let subsys_device_id = u16::from_le_bytes([bytes[ext_base + 2], bytes[ext_base + 3]]);
        let prog_if = bytes[ext_base + 4];
        let revision = bytes[ext_base + 5];

        Ok(Self {
            bus,
            device,
            function,
            vendor_id,
            device_id,
            subsys_vendor_id,
            subsys_device_id,
            prog_if,
            revision,
            bars,
            virtio_caps,
            virtio_cap_count,
        })
    }
}

/// Fixed-size wire descriptor returned by [`FB_INFO`] for the UEFI GOP framebuffer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FramebufferInfo {
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u8,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
    pub flags: u8,
    pub size_bytes: u64,
}

impl FramebufferInfo {
    /// Exact little-endian wire length of [`FramebufferInfo`] (`32` bytes).
    pub const ENCODED_LEN: usize = 32;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..4].copy_from_slice(&self.width.to_le_bytes());
        out[4..8].copy_from_slice(&self.height.to_le_bytes());
        out[8..12].copy_from_slice(&self.pitch.to_le_bytes());
        out[12] = self.bpp;
        out[13] = self.red_shift;
        out[14] = self.green_shift;
        out[15] = self.blue_shift;
        out[16] = self.flags;
        // Bytes 17..24 remain zeroed reserved bytes.
        out[24..32].copy_from_slice(&self.size_bytes.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(Error::Size);
        }
        if bytes[17..24] != [0; 7] {
            return Err(Error::Protocol);
        }
        let width = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let height = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let pitch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let bpp = bytes[12];
        let red_shift = bytes[13];
        let green_shift = bytes[14];
        let blue_shift = bytes[15];
        let flags = bytes[16];
        let size_bytes = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        if width == 0
            || height == 0
            || (bpp != 24 && bpp != 32)
            || red_shift >= 32
            || green_shift >= 32
            || blue_shift >= 32
        {
            return Err(Error::Protocol);
        }
        let min_pitch = width
            .checked_mul(u32::from(bpp / 8))
            .ok_or(Error::Protocol)?;
        if pitch < min_pitch {
            return Err(Error::Protocol);
        }
        let min_size = u64::from(pitch)
            .checked_mul(u64::from(height))
            .ok_or(Error::Protocol)?;
        if size_bytes < min_size || size_bytes == 0 {
            return Err(Error::Protocol);
        }
        Ok(Self {
            width,
            height,
            pitch,
            bpp,
            red_shift,
            green_shift,
            blue_shift,
            flags,
            size_bytes,
        })
    }
}

/// Fixed-size wire descriptor returned by [`PCI_LIST`] for one discovered PCIe device.
///
/// Wire layout (`32` bytes, little-endian):
/// - `0`: `bus` (`u8`)
/// - `1`: `device` (`u8`, `0..32`)
/// - `2`: `function` (`u8`, `0..8`)
/// - `3`: `class` (`u8`)
/// - `4`: `subclass` (`u8`)
/// - `5`: `prog_if` (`u8`)
/// - `6`: `revision` (`u8`)
/// - `7`: `bar0_kind` (`u8`, `0..=3`)
/// - `8..10`: `vendor_id` (`u16`)
/// - `10..12`: `device_id` (`u16`)
/// - `12`: `claimed` (`u8`, `0` or `1`)
/// - `13..16`: reserved (`[0u8; 3]`)
/// - `16..24`: `bar0_addr` (`u64`)
/// - `24..32`: `bar0_size` (`u64`)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciListEntry {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision: u8,
    pub bar0_kind: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub claimed: u8,
    pub bar0_addr: u64,
    pub bar0_size: u64,
}

impl PciListEntry {
    /// Exact little-endian wire length of one [`PciListEntry`] (`32` bytes).
    pub const ENCODED_LEN: usize = 32;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0] = self.bus;
        out[1] = self.device;
        out[2] = self.function;
        out[3] = self.class;
        out[4] = self.subclass;
        out[5] = self.prog_if;
        out[6] = self.revision;
        out[7] = self.bar0_kind;
        out[8..10].copy_from_slice(&self.vendor_id.to_le_bytes());
        out[10..12].copy_from_slice(&self.device_id.to_le_bytes());
        out[12] = self.claimed;
        // Bytes 13..16 remain zeroed reserved bytes.
        out[16..24].copy_from_slice(&self.bar0_addr.to_le_bytes());
        out[24..32].copy_from_slice(&self.bar0_size.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(Error::Size);
        }
        let bus = bytes[0];
        let device = bytes[1];
        let function = bytes[2];
        let class = bytes[3];
        let subclass = bytes[4];
        let prog_if = bytes[5];
        let revision = bytes[6];
        let bar0_kind = bytes[7];
        if device >= 32 || function >= 8 || bar0_kind > BAR_IO {
            return Err(Error::Protocol);
        }
        let vendor_id = u16::from_le_bytes([bytes[8], bytes[9]]);
        let device_id = u16::from_le_bytes([bytes[10], bytes[11]]);
        let claimed = bytes[12];
        if claimed > 1 || bytes[13..16] != [0; 3] {
            return Err(Error::Protocol);
        }
        let bar0_addr = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let bar0_size = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        if bar0_kind == BAR_NONE && (bar0_addr != 0 || bar0_size != 0) {
            return Err(Error::Protocol);
        }
        Ok(Self {
            bus,
            device,
            function,
            class,
            subclass,
            prog_if,
            revision,
            bar0_kind,
            vendor_id,
            device_id,
            claimed,
            bar0_addr,
            bar0_size,
        })
    }
}

/// Returns a concise human-readable PCI-SIG device class/subclass description.
pub const fn pci_class_name(class: u8, subclass: u8) -> &'static str {
    match (class, subclass) {
        (0x00, 0x01) => "VGA-Compatible",
        (0x00, _) => "Unclassified",
        (0x01, 0x00) => "SCSI Storage",
        (0x01, 0x01) => "IDE Controller",
        (0x01, 0x04) => "RAID Controller",
        (0x01, 0x06) => "SATA/AHCI Controller",
        (0x01, 0x07) => "SAS Controller",
        (0x01, 0x08) => "NVMe Controller",
        (0x01, _) => "Mass Storage",
        (0x02, 0x00) => "Ethernet Controller",
        (0x02, _) => "Network Controller",
        (0x03, 0x00) => "VGA Graphics",
        (0x03, 0x01) => "XGA Graphics",
        (0x03, 0x02) => "3D Graphics",
        (0x03, _) => "Display Controller",
        (0x04, 0x00) => "Multimedia Video",
        (0x04, 0x01) => "Multimedia Audio",
        (0x04, 0x03) => "HD Audio Controller",
        (0x04, _) => "Multimedia Controller",
        (0x05, 0x00) => "RAM Controller",
        (0x05, 0x01) => "Flash Controller",
        (0x05, _) => "Memory Controller",
        (0x06, 0x00) => "Host Bridge",
        (0x06, 0x01) => "ISA Bridge",
        (0x06, 0x04) => "PCI-to-PCI Bridge",
        (0x06, 0x80) => "Other Bridge",
        (0x06, _) => "Bridge Device",
        (0x07, 0x00) => "Serial Controller",
        (0x07, 0x80) => "Communication Controller",
        (0x07, _) => "Simple Comm Controller",
        (0x08, 0x00) => "PIC Controller",
        (0x08, 0x05) => "SD Host Controller",
        (0x08, 0x06) => "IOMMU",
        (0x08, _) => "System Peripheral",
        (0x09, 0x00) => "Keyboard Controller",
        (0x09, 0x02) => "Mouse Controller",
        (0x09, _) => "Input Device",
        (0x0C, 0x00) => "FireWire Controller",
        (0x0C, 0x03) => "USB Controller",
        (0x0C, 0x05) => "SMBus Controller",
        (0x0C, _) => "Serial Bus Controller",
        (0x0D, 0x11) => "Bluetooth Controller",
        (0x0D, 0x20) | (0x0D, 0x21) => "Wi-Fi Controller",
        (0x0D, _) => "Wireless Controller",
        (0x0F, _) => "Satellite Controller",
        (0x10, _) => "Encryption Controller",
        (0x11, _) => "Signal Processing",
        (0x12, _) => "Processing Accelerator",
        (0x13, _) => "Non-Essential Instrumentation",
        _ => "Unknown PCI Device",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn klog_pci_list_and_pci_reset_syscall_numbers_are_61_62_and_64() {
        assert_eq!(KLOG_READ, 61);
        assert_eq!(PCI_LIST, 62);
        assert_eq!(PCI_RESET, 64);
        for existing in [
            PCI_FIND,
            PCI_INFO,
            PCI_ENABLE,
            MMIO_MAP,
            DMA_ALLOC,
            DEVICE_RELEASE,
            FB_INFO,
            FB_MAP,
            IRQ_BIND,
            IRQ_ACK,
            PORT_IN8,
            PORT_OUT8,
            KLOG_READ,
            PCI_LIST,
        ] {
            assert_ne!(PCI_RESET, existing);
        }
    }

    #[test]
    fn pci_list_entry_round_trips_and_validates_wire_format() {
        assert_eq!(PciListEntry::ENCODED_LEN, 32);

        let entry = PciListEntry {
            bus: 1,
            device: 14,
            function: 3,
            class: 0x01,
            subclass: 0x08,
            prog_if: 0x02,
            revision: 0x01,
            bar0_kind: BAR_MEM64,
            vendor_id: 0x144d,
            device_id: 0xa808,
            claimed: 1,
            bar0_addr: 0x0000_0001_fe02_0000,
            bar0_size: 0x4000,
        };
        let wire = entry.encode();
        assert_eq!(wire.len(), 32);
        assert_eq!(&wire[13..16], &[0, 0, 0]);
        assert_eq!(PciListEntry::decode(&wire), Ok(entry));

        let empty_bar = PciListEntry {
            bus: 0,
            device: 0,
            function: 0,
            class: 0x06,
            subclass: 0x00,
            prog_if: 0,
            revision: 0,
            bar0_kind: BAR_NONE,
            vendor_id: 0x8086,
            device_id: 0x29c0,
            claimed: 0,
            bar0_addr: 0,
            bar0_size: 0,
        };
        assert_eq!(PciListEntry::decode(&empty_bar.encode()), Ok(empty_bar));

        // Length errors -> Error::Size.
        assert_eq!(PciListEntry::decode(&wire[..31]), Err(Error::Size));
        assert_eq!(PciListEntry::decode(&[0u8; 33]), Err(Error::Size));

        // Invalid device / function -> Error::Protocol.
        let mut bad = wire;
        bad[1] = 32;
        assert_eq!(PciListEntry::decode(&bad), Err(Error::Protocol));

        let mut bad = wire;
        bad[2] = 8;
        assert_eq!(PciListEntry::decode(&bad), Err(Error::Protocol));

        // Invalid bar0_kind -> Error::Protocol.
        let mut bad = wire;
        bad[7] = BAR_IO + 1;
        assert_eq!(PciListEntry::decode(&bad), Err(Error::Protocol));

        // Invalid claimed value -> Error::Protocol.
        let mut bad = wire;
        bad[12] = 2;
        assert_eq!(PciListEntry::decode(&bad), Err(Error::Protocol));

        // Non-zero reserved byte -> Error::Protocol.
        let mut bad = wire;
        bad[14] = 1;
        assert_eq!(PciListEntry::decode(&bad), Err(Error::Protocol));

        // BAR_NONE with non-zero address or size -> Error::Protocol.
        let mut bad = empty_bar.encode();
        bad[16] = 1;
        assert_eq!(PciListEntry::decode(&bad), Err(Error::Protocol));

        let mut bad = empty_bar.encode();
        bad[24] = 1;
        assert_eq!(PciListEntry::decode(&bad), Err(Error::Protocol));
    }

    #[test]
    fn pci_class_name_maps_known_and_fallback_classes() {
        assert_eq!(pci_class_name(0x01, 0x08), "NVMe Controller");
        assert_eq!(pci_class_name(0x01, 0x06), "SATA/AHCI Controller");
        assert_eq!(pci_class_name(0x02, 0x00), "Ethernet Controller");
        assert_eq!(pci_class_name(0x03, 0x00), "VGA Graphics");
        assert_eq!(pci_class_name(0x03, 0x80), "Display Controller");
        assert_eq!(pci_class_name(0x04, 0x03), "HD Audio Controller");
        assert_eq!(pci_class_name(0x06, 0x00), "Host Bridge");
        assert_eq!(pci_class_name(0x0C, 0x03), "USB Controller");
        assert_eq!(pci_class_name(0x0D, 0x20), "Wi-Fi Controller");
        assert_eq!(pci_class_name(0xFF, 0x00), "Unknown PCI Device");
    }
}
