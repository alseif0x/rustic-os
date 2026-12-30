// SPDX-License-Identifier: Apache-2.0
//! Real x86 Linux Boot Protocol (`bzImage`) loader and 32-bit protected-mode
//! VirtIO-MMIO microguest builder (`M79`).
//!
//! Follows `Documentation/arch/x86/boot.rst` and `asm/bootparam.h`, populating the
//! 4 KiB `boot_params` zero page, E820 memory map, kernel command line, flat 32-bit
//! Linux `BOOT_CS`/`BOOT_DS` GDT, and optional `initramfs` image.

use alloc::{vec, vec::Vec};
use rustic_sdk::vm::{VCPU_FLAG_SYNC_SREGS, VCPU_FLAG_UNRESTRICTED_GUEST, VmVcpuState};

use crate::{
    acpi_tables::{ACPI_BASE_GPA, ACPI_REGION_LEN, write_acpi_tables},
    guest_mem::{ChunkedGuestMem, GuestMem},
    pci_bus::{PCI_ECAM_BASE, PCI_ECAM_SIZE},
};

/// Guest physical address of the flat 32-bit/64-bit GDT (`4 * 8` bytes).
pub const GDT_GPA: u64 = 0x5000;
/// Guest physical address of the 4 KiB Linux `boot_params` ("zero page").
pub const ZERO_PAGE_GPA: u64 = 0x7000;
/// Guest physical address of the NUL-terminated kernel command line.
pub const CMDLINE_GPA: u64 = 0x2_0000;
/// Guest physical address of the Linux Boot Protocol `SETUP_RNG_SEED` `setup_data` node
/// (`16`-byte header + `64`-byte hardware entropy seed, right after `CMDLINE_GPA`).
pub const RNG_SEED_SETUP_DATA_GPA: u64 = 0x2_1000;
/// Linux `bootparam.h` `setup_data` type for bootloader RNG seed (`SETUP_RNG_SEED`).
pub const SETUP_RNG_SEED: u32 = 9;
/// Byte length of the bootloader RNG seed passed to Linux `add_bootloader_randomness()`.
pub const RNG_SEED_BYTES: usize = 64;
/// Guest physical load address of the protected-mode kernel payload (`1 MiB`).
pub const KERNEL_LOAD_GPA: u64 = 0x10_0000;
/// Initial 32-bit guest stack pointer (`ESP`) just below `1 MiB`.
pub const GUEST_STACK_GPA: u64 = 0x0F_F000;
/// Minimum guest RAM size required to load a Linux `bzImage` (`2 MiB`).
pub const MIN_GUEST_RAM_BYTES: usize = 2 * 1024 * 1024;
/// Guest RAM threshold (`16 MiB`) at or above which `initramfs` is placed at top-of-RAM
/// to prevent collisions while a compressed Linux `bzImage` decompresses above `1 MiB`.
pub const HIGH_RAM_INITRD_THRESHOLD: usize = 16 * 1024 * 1024;

/// Linux setup header signature (`"HdrS"` little-endian).
pub const BOOT_HDR_MAGIC: u32 = 0x5372_6448;
/// `loadflags` bit 0: protected-mode kernel loaded at `0x10_0000`.
pub const LOADFLAG_LOADED_HIGH: u8 = 0x01;
/// E820 usable RAM entry type.
pub const E820_RAM: u32 = 1;
/// E820 reserved memory entry type (EBDA / BIOS ROM).
pub const E820_RESERVED: u32 = 2;

/// Default kernel command line advertising COM1 UART, all five VirtIO-MMIO slots,
/// trusted bootloader/CPU CRNG seeding (preventing `getrandom()` stalls in `wpa_supplicant`),
/// and passthrough-safe Intel Wi-Fi power management defaults (disabling CNVi/MVM/MLD sleep stalls).
pub const DEFAULT_CMDLINE: &str = "console=ttyS0 earlycon=uart,io,0x3f8 no_timer_check tsc=reliable random.trust_bootloader=on random.trust_cpu=on iwlwifi.power_save=0 iwlmvm.power_scheme=1 iwlmld.power_scheme=1 virtio_mmio.device=4K@0xd0000000:5 virtio_mmio.device=4K@0xd0001000:6 virtio_mmio.device=4K@0xd0002000:7 virtio_mmio.device=4K@0xd0003000:14 virtio_mmio.device=4K@0xd0004000:15 panic=0";

/// App-Domain kernel command line extending [`DEFAULT_CMDLINE`] with `virtio-fs`
/// (`0xD000_5000`, GSI 10) and `virtio-vsock` (`0xD000_6000`, GSI 11).
pub const APP_DOMAIN_CMDLINE: &str = "console=ttyS0 earlycon=uart,io,0x3f8 no_timer_check tsc=reliable random.trust_bootloader=on random.trust_cpu=on virtio_mmio.device=4K@0xd0000000:5 virtio_mmio.device=4K@0xd0001000:6 virtio_mmio.device=4K@0xd0002000:7 virtio_mmio.device=4K@0xd0003000:14 virtio_mmio.device=4K@0xd0004000:15 virtio_mmio.device=4K@0xd0005000:10 virtio_mmio.device=4K@0xd0006000:11 panic=0";

const BOOT_SECTOR_SIG: u16 = 0xAA55;
const MIN_PROTOCOL_VERSION: u16 = 0x0206;
const LOADFLAG_CAN_USE_HEAP: u8 = 0x80;
const ZERO_PAGE_LEN: usize = 4096;
const MAX_CMDLINE_BUF: usize = 4096;
const LOW_RAM_END: u64 = 0x9_FC00;

/// Byte offset of `boot_params.acpi_rsdp_addr` (8-byte LE physical RSDP pointer).
pub const OFF_ACPI_RSDP_ADDR: usize = 0x070;

const OFF_E820_ENTRIES: usize = 0x1E8;
const OFF_SETUP_SECTS: usize = 0x1F1;
const OFF_BOOT_SIG: usize = 0x1FE;
const OFF_HDR_MAGIC: usize = 0x202;
const OFF_PROTOCOL_VER: usize = 0x206;
const OFF_TYPE_OF_LOADER: usize = 0x210;
const OFF_LOADFLAGS: usize = 0x211;
const OFF_CODE32_START: usize = 0x214;
const OFF_RAMDISK_IMAGE: usize = 0x218;
const OFF_RAMDISK_SIZE: usize = 0x21C;
const OFF_HEAP_END_PTR: usize = 0x224;
const OFF_CMD_LINE_PTR: usize = 0x228;
const OFF_CMDLINE_SIZE: usize = 0x238;
/// Byte offset of `boot_params.hdr.setup_data` (8-byte LE physical pointer).
pub const OFF_SETUP_DATA: usize = 0x250;
const OFF_SETUP_HDR_END: usize = 0x290;
const OFF_E820_TABLE: usize = 0x2D0;

/// Parsed x86 Linux Boot Protocol setup header fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BzImageHeader {
    pub setup_sects: u8,
    pub protocol_version: u16,
    pub loadflags: u8,
    pub code32_start: u32,
    pub payload_offset: usize,
    pub payload_len: usize,
}

/// Failure modes while validating or loading a Linux `bzImage`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootError {
    TooShort,
    BadSignature,
    UnsupportedVersion,
    PayloadOutOfBounds,
    RamTooSmall,
    CmdlineTooLong,
}

/// Validates and parses the Linux Boot Protocol setup header from `header` (at least
/// 1024 bytes) for an image whose full byte length is `total_image_len`.
pub fn parse_bzimage_header_sized(
    header: &[u8],
    total_image_len: usize,
) -> Result<BzImageHeader, BootError> {
    if header.len() < 1024 || total_image_len < 1024 {
        return Err(BootError::TooShort);
    }
    if read_u16(header, OFF_BOOT_SIG) != BOOT_SECTOR_SIG
        || read_u32(header, OFF_HDR_MAGIC) != BOOT_HDR_MAGIC
    {
        return Err(BootError::BadSignature);
    }
    let protocol_version = read_u16(header, OFF_PROTOCOL_VER);
    if protocol_version < MIN_PROTOCOL_VERSION {
        return Err(BootError::UnsupportedVersion);
    }
    let setup_sects = match header[OFF_SETUP_SECTS] {
        0 => 4,
        n => n,
    };
    let payload_offset = (usize::from(setup_sects) + 1) * 512;
    if payload_offset >= total_image_len {
        return Err(BootError::PayloadOutOfBounds);
    }
    let raw_code32 = read_u32(header, OFF_CODE32_START);
    Ok(BzImageHeader {
        setup_sects,
        protocol_version,
        loadflags: header[OFF_LOADFLAGS],
        code32_start: if raw_code32 == 0 {
            KERNEL_LOAD_GPA as u32
        } else {
            raw_code32
        },
        payload_offset,
        payload_len: total_image_len - payload_offset,
    })
}

/// Validates and parses the Linux Boot Protocol setup header of `image`.
pub fn parse_bzimage_header(image: &[u8]) -> Result<BzImageHeader, BootError> {
    parse_bzimage_header_sized(image, image.len())
}

fn write_e820(mem: &mut dyn GuestMem, off: u64, addr: u64, size: u64, entry_type: u32) {
    let mut entry = [0u8; 20];
    entry[0..8].copy_from_slice(&addr.to_le_bytes());
    entry[8..16].copy_from_slice(&size.to_le_bytes());
    entry[16..20].copy_from_slice(&entry_type.to_le_bytes());
    let _ = mem.write_bytes(off, &entry);
}

/// Loads a Linux `bzImage`, optional `initramfs`, `boot_params` zero page, ACPI 2.0 tables,
/// E820 map, command line, and flat 32-bit GDT into `ram`, returning the ready-to-run
/// protected-mode [`VmVcpuState`] and parsed [`BzImageHeader`].
pub fn load_linux_bzimage(
    ram: &mut [u8],
    bzimage: &[u8],
    initramfs: Option<&[u8]>,
    cmdline: &str,
) -> Result<(VmVcpuState, BzImageHeader), BootError> {
    load_linux_bzimage_chunks(&mut [ram], bzimage, initramfs, cmdline)
}

/// Like [`load_linux_bzimage`], but loads across one or more contiguous guest-RAM backing
/// chunks (allowing up to 128 MiB guest RAM across 4 MiB VMOs with zero `unsafe`).
///
/// Writes checksummed ACPI 2.0 tables (`RSDP v2`, `XSDT`, `FADT`, `MADT`, `MCFG`) at
/// [`ACPI_BASE_GPA`] (`0x000E_0000`), sets `boot_params.acpi_rsdp_addr` (`0x070`), and
/// marks `0x000E_0000..0x0010_0000` as [`E820_RESERVED`].
///
/// When total guest RAM is at least [`HIGH_RAM_INITRD_THRESHOLD`] (`16 MiB`), any non-empty
/// `initramfs` is placed page-aligned at the top of guest RAM (`(ram_len - initrd.len()) & !0xFFF`)
/// so a real compressed Linux kernel decompressing above `1 MiB` cannot overwrite it.
/// Section requested by [`load_linux_bzimage_stream`] when streaming bytes into [`GuestMem`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamSection {
    KernelPayload,
    Initrd,
}

/// Streaming Linux `bzImage` + optional `initramfs` loader that writes directly into
/// scatter-gather [`GuestMem`] without buffering multi-megabyte images on the Ring-3 heap.
#[allow(clippy::too_many_arguments)]
pub fn load_linux_bzimage_stream<F>(
    ram: &mut dyn GuestMem,
    header: &[u8],
    bz_total_len: usize,
    initrd_len: usize,
    cmdline: &str,
    mut write_section: F,
) -> Result<(VmVcpuState, BzImageHeader), BootError>
where
    F: FnMut(StreamSection, &mut dyn GuestMem, u64, usize) -> bool,
{
    let total_ram = ram.total_len();
    if total_ram < MIN_GUEST_RAM_BYTES {
        return Err(BootError::RamTooSmall);
    }
    if cmdline.len() >= MAX_CMDLINE_BUF {
        return Err(BootError::CmdlineTooLong);
    }
    let hdr = parse_bzimage_header_sized(header, bz_total_len)?;

    let kernel_start = KERNEL_LOAD_GPA as usize;
    let kernel_end = kernel_start
        .checked_add(hdr.payload_len)
        .ok_or(BootError::RamTooSmall)?;
    if kernel_end > total_ram || (hdr.code32_start as usize) >= total_ram {
        return Err(BootError::RamTooSmall);
    }

    let initrd_placement = if initrd_len > 0 {
        let min_start = kernel_end
            .checked_add(0xFFF)
            .ok_or(BootError::RamTooSmall)?
            & !0xFFF;
        let aligned = if total_ram >= HIGH_RAM_INITRD_THRESHOLD {
            let top_start = total_ram
                .checked_sub(initrd_len)
                .ok_or(BootError::RamTooSmall)?
                & !0xFFF;
            if top_start < min_start {
                return Err(BootError::RamTooSmall);
            }
            top_start
        } else {
            min_start
        };
        let end = aligned
            .checked_add(initrd_len)
            .ok_or(BootError::RamTooSmall)?;
        if end > total_ram {
            return Err(BootError::RamTooSmall);
        }
        let addr_u32 = u32::try_from(aligned).map_err(|_| BootError::RamTooSmall)?;
        let size_u32 = u32::try_from(initrd_len).map_err(|_| BootError::RamTooSmall)?;
        Some((aligned, addr_u32, size_u32))
    } else {
        None
    };

    // 1. Initialize 4 KiB Linux boot_params zero page at ZERO_PAGE_GPA.
    let zp = ZERO_PAGE_GPA;
    ram.fill_zero(zp, ZERO_PAGE_LEN);
    let _ = ram.write_bytes(
        zp + OFF_SETUP_SECTS as u64,
        &header[OFF_SETUP_SECTS..OFF_SETUP_HDR_END],
    );

    let _ = ram.write_u8(zp + OFF_TYPE_OF_LOADER as u64, 0xFF);
    let prev_lf = ram.read_u8(zp + OFF_LOADFLAGS as u64).unwrap_or(0);
    let _ = ram.write_u8(
        zp + OFF_LOADFLAGS as u64,
        prev_lf | LOADFLAG_LOADED_HIGH | LOADFLAG_CAN_USE_HEAP,
    );
    let _ = ram.write_u16(zp + OFF_HEAP_END_PTR as u64, 0xFE00);
    let _ = ram.write_u32(zp + OFF_CMD_LINE_PTR as u64, CMDLINE_GPA as u32);
    let _ = ram.write_u32(zp + OFF_CMDLINE_SIZE as u64, cmdline.len() as u32);

    // 1b. Write checksummed ACPI 2.0 tables at ACPI_BASE_GPA (0x000E_0000) and link RSDP.
    let acpi = write_acpi_tables(ram).ok_or(BootError::RamTooSmall)?;
    let _ = ram.write_u64(zp + OFF_ACPI_RSDP_ADDR as u64, acpi.rsdp_gpa);

    // 2. Write NUL-terminated kernel command line at CMDLINE_GPA.
    let _ = ram.write_bytes(CMDLINE_GPA, cmdline.as_bytes());
    let _ = ram.write_u8(CMDLINE_GPA + cmdline.len() as u64, 0);

    // 2b. Seed Linux kernel CRNG at boot via standard `SETUP_RNG_SEED` (`setup_data` type 9)
    //     so `getrandom()` (used by `wpa_supplicant` for WPA3-SAE/OpenSSL) never blocks!
    let mut rng_seed = [0u8; RNG_SEED_BYTES];
    rustic_sdk::entropy::getrandom(&mut rng_seed);
    let _ = ram.write_u64(RNG_SEED_SETUP_DATA_GPA, 0);
    let _ = ram.write_u32(RNG_SEED_SETUP_DATA_GPA + 8, SETUP_RNG_SEED);
    let _ = ram.write_u32(RNG_SEED_SETUP_DATA_GPA + 12, RNG_SEED_BYTES as u32);
    let _ = ram.write_bytes(RNG_SEED_SETUP_DATA_GPA + 16, &rng_seed);
    let _ = ram.write_u64(zp + OFF_SETUP_DATA as u64, RNG_SEED_SETUP_DATA_GPA);

    // 3. Populate 5-entry E820 memory map with explicit reserved ACPI window (0xE0000..0x100000)
    //    and PCIe ECAM window (0xB000_0000..0xB010_0000) so Linux accepts MCFG ECAM.
    let _ = ram.write_u8(zp + OFF_E820_ENTRIES as u64, 5);
    write_e820(ram, zp + OFF_E820_TABLE as u64, 0, LOW_RAM_END, E820_RAM);
    write_e820(
        ram,
        zp + OFF_E820_TABLE as u64 + 20,
        LOW_RAM_END,
        ACPI_BASE_GPA - LOW_RAM_END,
        E820_RESERVED,
    );
    write_e820(
        ram,
        zp + OFF_E820_TABLE as u64 + 40,
        ACPI_BASE_GPA,
        ACPI_REGION_LEN,
        E820_RESERVED,
    );
    write_e820(
        ram,
        zp + OFF_E820_TABLE as u64 + 60,
        KERNEL_LOAD_GPA,
        (total_ram as u64) - KERNEL_LOAD_GPA,
        E820_RAM,
    );
    write_e820(
        ram,
        zp + OFF_E820_TABLE as u64 + 80,
        PCI_ECAM_BASE,
        PCI_ECAM_SIZE,
        E820_RESERVED,
    );

    // 4. Stream protected-mode kernel payload and optional page-aligned initramfs.
    if !write_section(
        StreamSection::KernelPayload,
        ram,
        KERNEL_LOAD_GPA,
        hdr.payload_len,
    ) {
        return Err(BootError::PayloadOutOfBounds);
    }
    if let Some((start, addr_u32, size_u32)) = initrd_placement {
        if !write_section(StreamSection::Initrd, ram, start as u64, initrd_len) {
            return Err(BootError::PayloadOutOfBounds);
        }
        let _ = ram.write_u32(zp + OFF_RAMDISK_IMAGE as u64, addr_u32);
        let _ = ram.write_u32(zp + OFF_RAMDISK_SIZE as u64, size_u32);
    }

    // 5. Write flat 32-bit/64-bit GDT at GDT_GPA (0x10 = Linux BOOT_CS, 0x18 = Linux BOOT_DS).
    for (idx, desc) in [
        0x0000_0000_0000_0000u64,
        0x00AF_9A00_0000_FFFFu64,
        0x00CF_9A00_0000_FFFFu64,
        0x00CF_9200_0000_FFFFu64,
    ]
    .iter()
    .enumerate()
    {
        let _ = ram.write_u64(GDT_GPA + (idx as u64) * 8, *desc);
    }

    // 6. Build 32-bit Protected Mode Unrestricted Guest vCPU state.
    let mut vcpu = VmVcpuState::new_protected_mode(hdr.code32_start, GUEST_STACK_GPA as u32);
    vcpu.rsi = ZERO_PAGE_GPA;
    vcpu.gdtr_base = GDT_GPA;
    vcpu.gdtr_limit = 0x1F;
    vcpu.cs_selector = 0x10;
    vcpu.ds_selector = 0x18;
    vcpu.ss_selector = 0x18;
    vcpu.flags = VCPU_FLAG_UNRESTRICTED_GUEST | VCPU_FLAG_SYNC_SREGS;

    Ok((vcpu, hdr))
}

pub fn load_linux_bzimage_chunks(
    ram_chunks: &mut [&mut [u8]],
    bzimage: &[u8],
    initramfs: Option<&[u8]>,
    cmdline: &str,
) -> Result<(VmVcpuState, BzImageHeader), BootError> {
    let mut ram = ChunkedGuestMem::new(ram_chunks);
    let hdr = parse_bzimage_header(bzimage)?;
    let initrd_slice = initramfs.unwrap_or(&[]);
    load_linux_bzimage_stream(
        &mut ram,
        bzimage,
        bzimage.len(),
        initrd_slice.len(),
        cmdline,
        |section, dst, gpa, _len| match section {
            StreamSection::KernelPayload => dst.write_bytes(gpa, &bzimage[hdr.payload_offset..]),
            StreamSection::Initrd => dst.write_bytes(gpa, initrd_slice),
        },
    )
}

/// Builds a valid Linux Boot Protocol v2.13 `bzImage` whose 32-bit protected-mode payload
/// validates `boot_params`, brings up VirtIO-MMIO Net at `0xD000_0000`, sends a real 60-byte
/// Ethernet II TX frame, verifies the host reply frame in RX queue 0, acknowledges the
/// VirtIO interrupt, prints `"BZIMAGE+VIRTIO-MMIO:OK"` to `0x3F8`, and halts.
pub fn build_bzimage_virtio_microguest() -> Vec<u8> {
    let mut image = vec![0u8; 1024];
    image[OFF_SETUP_SECTS] = 1;
    write_u16(&mut image, OFF_BOOT_SIG, BOOT_SECTOR_SIG);
    write_u32(&mut image, OFF_HDR_MAGIC, BOOT_HDR_MAGIC);
    write_u16(&mut image, OFF_PROTOCOL_VER, 0x020D);
    image[OFF_LOADFLAGS] = LOADFLAG_LOADED_HIGH;
    write_u32(&mut image, OFF_CODE32_START, KERNEL_LOAD_GPA as u32);
    write_u32(&mut image, OFF_CMDLINE_SIZE, 2048);
    image.extend_from_slice(&build_microguest_code32());
    image
}

fn build_microguest_code32() -> Vec<u8> {
    const RX_DESC: u32 = 0x18_0000;
    const RX_AVAIL: u32 = 0x18_1000;
    const RX_USED: u32 = 0x18_2000;
    const TX_DESC: u32 = 0x18_4000;
    const TX_AVAIL: u32 = 0x18_5000;
    const TX_USED: u32 = 0x18_6000;
    const RX_BUF: u32 = 0x19_0000;
    const TX_BUF: u32 = 0x19_1000;

    let mut a = Asm32::new();

    // 1. Validate boot_params via ESI (0x7000).
    a.mov_eax_esi(OFF_HDR_MAGIC as u32);
    a.cmp_eax(BOOT_HDR_MAGIC);
    a.jne_fail();
    a.movzx_eax_byte_esi(OFF_E820_ENTRIES as u32);
    a.cmp_eax(2);
    a.jb_fail();
    a.mov_eax_esi(OFF_CMD_LINE_PTR as u32);
    a.cmp_eax(CMDLINE_GPA as u32);
    a.jne_fail();

    // 2. Probe VirtIO-MMIO Net at EDI = 0xD000_0000 and run status handshake.
    a.mov_edi(0xD000_0000);
    for (off, expected) in [(0x00, 0x7472_6976u32), (0x04, 2), (0x08, 1)] {
        a.mov_eax_edi(off);
        a.cmp_eax(expected);
        a.jne_fail();
    }
    for st in [0u32, 1, 3, 11] {
        a.mov_edi_imm(0x70, st);
    }

    // 3. Configure RX Queue 0 (QueueSel=0, QueueNum=8) and post one 128-byte RX buffer.
    a.setup_virtq(0, 8, RX_DESC, RX_AVAIL, RX_USED);
    a.mov_abs32(RX_DESC, RX_BUF);
    a.mov_abs32(RX_DESC + 4, 0);
    a.mov_abs32(RX_DESC + 8, 128);
    a.mov_abs32(RX_DESC + 12, 2); // VIRTQ_DESC_F_WRITE
    a.mov_abs32(RX_AVAIL, 0x0001_0000); // flags=0, idx=1
    a.mov_abs16(RX_AVAIL + 4, 0); // ring[0]=0
    a.mov_abs32(RX_USED, 0);
    a.mov_edi_imm(0x50, 0); // QueueNotify RX

    // 4. Configure TX Queue 1 (QueueSel=1, QueueNum=8) and emit 72-byte VirtIO-Net packet.
    a.setup_virtq(1, 8, TX_DESC, TX_AVAIL, TX_USED);
    let mut pkt = [0u8; 72];
    pkt[12..18].copy_from_slice(&[0xFF; 6]);
    pkt[18..24].copy_from_slice(&[0x02, 0x52, 0x55, 0x53, 0x44, 0x01]);
    pkt[24..26].copy_from_slice(&[0x88, 0xB5]);
    pkt[26..42].copy_from_slice(b"RUSTIC-VMM-TX-OK");
    for (idx, chunk) in pkt.as_chunks::<4>().0.iter().enumerate() {
        a.mov_abs32(TX_BUF + (idx as u32) * 4, u32::from_le_bytes(*chunk));
    }
    a.mov_abs32(TX_DESC, TX_BUF);
    a.mov_abs32(TX_DESC + 4, 0);
    a.mov_abs32(TX_DESC + 8, 72);
    a.mov_abs32(TX_DESC + 12, 0);
    a.mov_abs32(TX_AVAIL, 0x0001_0000);
    a.mov_abs16(TX_AVAIL + 4, 0);
    a.mov_abs32(TX_USED, 0);

    a.mov_edi_imm(0x70, 0x0F); // DRIVER_OK
    a.mov_edi_imm(0x50, 1); // QueueNotify TX

    // 5. Verify RX used.idx >= 1 and reply Ethernet payload starts with "RUST".
    a.movzx_eax_word_abs(RX_USED + 2);
    a.cmp_eax(1);
    a.jb_fail();
    a.mov_eax_abs(RX_BUF + 12 + 14);
    a.cmp_eax(u32::from_le_bytes(*b"RUST"));
    a.jne_fail();

    a.mov_edi_imm(0x64, 1); // InterruptACK
    a.emit_uart_str(b"BZIMAGE+VIRTIO-MMIO:OK");
    a.hlt_spin();

    a.bind_fail();
    a.emit_uart_str(b"!");
    a.hlt_spin();
    a.code
}

/// Minimal 32-bit protected-mode x86 encoder with automatic signed-disp8/disp32 selection.
struct Asm32 {
    code: Vec<u8>,
    fail_fixups: Vec<usize>,
}

impl Asm32 {
    fn new() -> Self {
        Self {
            code: Vec::with_capacity(512),
            fail_fixups: Vec::new(),
        }
    }

    fn emit(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn emit_u32(&mut self, v: u32) {
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    fn mov_edi(&mut self, imm: u32) {
        self.code.push(0xBF);
        self.emit_u32(imm);
    }

    fn mov_eax_esi(&mut self, disp: u32) {
        self.emit(&[0x8B, 0x86]);
        self.emit_u32(disp);
    }

    fn movzx_eax_byte_esi(&mut self, disp: u32) {
        self.emit(&[0x0F, 0xB6, 0x86]);
        self.emit_u32(disp);
    }

    fn mov_eax_edi(&mut self, disp: u32) {
        if disp <= 0x7F {
            self.emit(&[0x8B, 0x47, disp as u8]);
        } else {
            self.emit(&[0x8B, 0x87]);
            self.emit_u32(disp);
        }
    }

    fn mov_edi_imm(&mut self, disp: u32, imm: u32) {
        if disp <= 0x7F {
            self.emit(&[0xC7, 0x47, disp as u8]);
        } else {
            self.emit(&[0xC7, 0x87]);
            self.emit_u32(disp);
        }
        self.emit_u32(imm);
    }

    fn setup_virtq(&mut self, sel: u32, num: u32, desc: u32, avail: u32, used: u32) {
        for (off, val) in [
            (0x30, sel),
            (0x38, num),
            (0x80, desc),
            (0x84, 0),
            (0x90, avail),
            (0x94, 0),
            (0xA0, used),
            (0xA4, 0),
            (0x44, 1),
        ] {
            self.mov_edi_imm(off, val);
        }
    }

    fn mov_abs32(&mut self, addr: u32, imm: u32) {
        self.emit(&[0xC7, 0x05]);
        self.emit_u32(addr);
        self.emit_u32(imm);
    }

    fn mov_abs16(&mut self, addr: u32, imm: u16) {
        self.emit(&[0x66, 0xC7, 0x05]);
        self.emit_u32(addr);
        self.emit(&imm.to_le_bytes());
    }

    fn mov_eax_abs(&mut self, addr: u32) {
        self.emit(&[0x8B, 0x05]);
        self.emit_u32(addr);
    }

    fn movzx_eax_word_abs(&mut self, addr: u32) {
        self.emit(&[0x0F, 0xB7, 0x05]);
        self.emit_u32(addr);
    }

    fn cmp_eax(&mut self, imm: u32) {
        self.code.push(0x3D);
        self.emit_u32(imm);
    }

    fn jne_fail(&mut self) {
        self.emit(&[0x0F, 0x85]);
        self.fail_fixups.push(self.code.len());
        self.emit_u32(0);
    }

    fn jb_fail(&mut self) {
        self.emit(&[0x0F, 0x82]);
        self.fail_fixups.push(self.code.len());
        self.emit_u32(0);
    }

    fn bind_fail(&mut self) {
        let target = self.code.len();
        for &pos in &self.fail_fixups {
            let rel = (target as isize - (pos as isize + 4)) as i32;
            self.code[pos..pos + 4].copy_from_slice(&rel.to_le_bytes());
        }
        self.fail_fixups.clear();
    }

    fn emit_uart_str(&mut self, msg: &[u8]) {
        self.code.push(0xBA);
        self.emit_u32(0x3F8);
        for &b in msg {
            self.emit(&[0xB0, b, 0xEE]);
        }
    }

    fn hlt_spin(&mut self) {
        self.emit(&[0xF4, 0xEB, 0xFD]);
    }
}

fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn write_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn write_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bzimage_header_validates_signatures_and_protocol_version() {
        assert_eq!(parse_bzimage_header(&[0u8; 512]), Err(BootError::TooShort));

        let mut img = build_bzimage_virtio_microguest();
        let hdr = parse_bzimage_header(&img).expect("valid microguest bzImage");
        assert_eq!(hdr.setup_sects, 1);
        assert_eq!(hdr.protocol_version, 0x020D);
        assert_eq!(hdr.code32_start, KERNEL_LOAD_GPA as u32);
        assert_eq!(hdr.payload_offset, 1024);
        assert!(hdr.payload_len > 100);

        img[OFF_BOOT_SIG] = 0;
        assert_eq!(parse_bzimage_header(&img), Err(BootError::BadSignature));

        let mut bad_magic = build_bzimage_virtio_microguest();
        bad_magic[OFF_HDR_MAGIC] = 0;
        assert_eq!(
            parse_bzimage_header(&bad_magic),
            Err(BootError::BadSignature)
        );

        let mut old_ver = build_bzimage_virtio_microguest();
        write_u16(&mut old_ver, OFF_PROTOCOL_VER, 0x0205);
        assert_eq!(
            parse_bzimage_header(&old_ver),
            Err(BootError::UnsupportedVersion)
        );

        let mut no_payload = vec![0u8; 1024];
        write_u16(&mut no_payload, OFF_BOOT_SIG, BOOT_SECTOR_SIG);
        write_u32(&mut no_payload, OFF_HDR_MAGIC, BOOT_HDR_MAGIC);
        write_u16(&mut no_payload, OFF_PROTOCOL_VER, 0x020D);
        assert_eq!(
            parse_bzimage_header(&no_payload),
            Err(BootError::PayloadOutOfBounds)
        );
    }

    #[test]
    fn load_linux_bzimage_populates_zero_page_e820_gdt_cmdline_and_initramfs() {
        let bz = build_bzimage_virtio_microguest();
        let initrd = [0x55u8; 128];
        let mut ram = vec![0u8; MIN_GUEST_RAM_BYTES];

        let (vcpu, hdr) =
            load_linux_bzimage(&mut ram, &bz, Some(&initrd), DEFAULT_CMDLINE).expect("load");
        assert_eq!(vcpu.rip, KERNEL_LOAD_GPA);
        assert_eq!(vcpu.rsp, GUEST_STACK_GPA);
        assert_eq!(vcpu.rsi, ZERO_PAGE_GPA);
        assert_eq!((vcpu.gdtr_base, vcpu.gdtr_limit), (GDT_GPA, 0x1F));
        assert_eq!(
            (vcpu.cs_selector, vcpu.ds_selector, vcpu.ss_selector),
            (0x10, 0x18, 0x18)
        );
        assert_eq!(
            vcpu.flags,
            VCPU_FLAG_UNRESTRICTED_GUEST | VCPU_FLAG_SYNC_SREGS
        );

        let zp = ZERO_PAGE_GPA as usize;
        assert_eq!(read_u32(&ram, zp + OFF_HDR_MAGIC), BOOT_HDR_MAGIC);
        assert_eq!(ram[zp + OFF_TYPE_OF_LOADER], 0xFF);
        assert_eq!(
            ram[zp + OFF_LOADFLAGS] & (LOADFLAG_LOADED_HIGH | LOADFLAG_CAN_USE_HEAP),
            LOADFLAG_LOADED_HIGH | LOADFLAG_CAN_USE_HEAP
        );
        assert_eq!(read_u16(&ram, zp + OFF_HEAP_END_PTR), 0xFE00);
        assert_eq!(read_u32(&ram, zp + OFF_CMD_LINE_PTR), CMDLINE_GPA as u32);
        assert_eq!(
            read_u32(&ram, zp + OFF_CMDLINE_SIZE),
            DEFAULT_CMDLINE.len() as u32
        );

        let cmd_off = CMDLINE_GPA as usize;
        assert_eq!(
            &ram[cmd_off..cmd_off + DEFAULT_CMDLINE.len()],
            DEFAULT_CMDLINE.as_bytes()
        );
        assert_eq!(ram[cmd_off + DEFAULT_CMDLINE.len()], 0);

        assert_eq!(
            u64::from_le_bytes(
                ram[zp + OFF_ACPI_RSDP_ADDR..zp + OFF_ACPI_RSDP_ADDR + 8]
                    .try_into()
                    .unwrap()
            ),
            ACPI_BASE_GPA
        );
        assert_eq!(
            &ram[ACPI_BASE_GPA as usize..ACPI_BASE_GPA as usize + 8],
            b"RSD PTR "
        );

        assert_eq!(ram[zp + OFF_E820_ENTRIES], 5);
        let e_acpi = zp + OFF_E820_TABLE + 40;
        assert_eq!(
            u64::from_le_bytes(ram[e_acpi..e_acpi + 8].try_into().unwrap()),
            ACPI_BASE_GPA
        );
        assert_eq!(
            u64::from_le_bytes(ram[e_acpi + 8..e_acpi + 16].try_into().unwrap()),
            ACPI_REGION_LEN
        );
        assert_eq!(read_u32(&ram, e_acpi + 16), E820_RESERVED);

        let e3 = zp + OFF_E820_TABLE + 60;
        assert_eq!(
            u64::from_le_bytes(ram[e3..e3 + 8].try_into().unwrap()),
            KERNEL_LOAD_GPA
        );
        assert_eq!(
            u64::from_le_bytes(ram[e3 + 8..e3 + 16].try_into().unwrap()),
            (MIN_GUEST_RAM_BYTES as u64) - KERNEL_LOAD_GPA
        );
        assert_eq!(read_u32(&ram, e3 + 16), E820_RAM);

        let rd_addr = read_u32(&ram, zp + OFF_RAMDISK_IMAGE) as usize;
        let rd_size = read_u32(&ram, zp + OFF_RAMDISK_SIZE) as usize;
        assert_eq!(rd_addr & 0xFFF, 0);
        assert!(rd_addr >= KERNEL_LOAD_GPA as usize + hdr.payload_len);
        assert_eq!(&ram[rd_addr..rd_addr + rd_size], &initrd);

        let gdt = GDT_GPA as usize;
        assert_eq!(
            u64::from_le_bytes(ram[gdt + 16..gdt + 24].try_into().unwrap()),
            0x00CF_9A00_0000_FFFF
        );
        assert_eq!(
            u64::from_le_bytes(ram[gdt + 24..gdt + 32].try_into().unwrap()),
            0x00CF_9200_0000_FFFF
        );

        let mut small = vec![0u8; 64 * 1024];
        assert_eq!(
            load_linux_bzimage(&mut small, &bz, None, DEFAULT_CMDLINE),
            Err(BootError::RamTooSmall)
        );
        assert_eq!(
            load_linux_bzimage(&mut ram, &bz, None, &"a".repeat(MAX_CMDLINE_BUF)),
            Err(BootError::CmdlineTooLong)
        );
    }

    #[test]
    fn high_ram_places_initrd_at_top_of_ram_across_vmo_chunks_without_kernel_collision() {
        let bz = build_bzimage_virtio_microguest();
        // 4 x 4 MiB = 16 MiB guest RAM matching multi-VMO layout, with an initrd spanning > 1 page.
        let mut c0 = vec![0u8; 4 * 1024 * 1024];
        let mut c1 = vec![0u8; 4 * 1024 * 1024];
        let mut c2 = vec![0u8; 4 * 1024 * 1024];
        let mut c3 = vec![0u8; 4 * 1024 * 1024];
        let mut initrd = vec![0u8; 6000];
        for (i, b) in initrd.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }

        let mut chunks: [&mut [u8]; 4] = [&mut c0, &mut c1, &mut c2, &mut c3];
        let (_vcpu, _hdr) =
            load_linux_bzimage_chunks(&mut chunks, &bz, Some(&initrd), DEFAULT_CMDLINE)
                .expect("16 MiB chunked load succeeds");

        let zp = ZERO_PAGE_GPA as usize;
        let rd_addr = read_u32(&c0, zp + OFF_RAMDISK_IMAGE) as usize;
        let rd_size = read_u32(&c0, zp + OFF_RAMDISK_SIZE) as usize;
        let total_ram = 16 * 1024 * 1024;
        assert_eq!(rd_addr, (total_ram - initrd.len()) & !0xFFF);
        assert_eq!(rd_addr & 0xFFF, 0);
        assert_eq!(rd_size, initrd.len());

        // E820 high RAM entry reflects the full 16 MiB across all 4 chunks.
        let e3 = zp + OFF_E820_TABLE + 60;
        assert_eq!(
            u64::from_le_bytes(c0[e3 + 8..e3 + 16].try_into().unwrap()),
            (total_ram as u64) - KERNEL_LOAD_GPA
        );

        // Verify initrd bytes landed cleanly at top of chunk 3 (12 MiB..16 MiB).
        let in_c3 = rd_addr - 12 * 1024 * 1024;
        assert_eq!(&c3[in_c3..in_c3 + rd_size], initrd.as_slice());

        // An initrd too large to fit above the kernel in 16 MiB is rejected cleanly.
        let oversized = vec![0xAAu8; 15 * 1024 * 1024];
        let mut chunks: [&mut [u8]; 4] = [&mut c0, &mut c1, &mut c2, &mut c3];
        assert_eq!(
            load_linux_bzimage_chunks(&mut chunks, &bz, Some(&oversized), DEFAULT_CMDLINE),
            Err(BootError::RamTooSmall)
        );
    }

    #[test]
    fn app_domain_cmdline_advertises_virtio_fs_and_vsock_without_altering_default() {
        assert!(!DEFAULT_CMDLINE.contains("0xd0005000"));
        assert!(!DEFAULT_CMDLINE.contains("0xd0006000"));
        assert!(APP_DOMAIN_CMDLINE.contains("virtio_mmio.device=4K@0xd0005000:10"));
        assert!(APP_DOMAIN_CMDLINE.contains("virtio_mmio.device=4K@0xd0006000:11"));

        let bz = build_bzimage_virtio_microguest();
        let mut ram = vec![0u8; MIN_GUEST_RAM_BYTES];
        let (_vcpu, _hdr) =
            load_linux_bzimage(&mut ram, &bz, None, APP_DOMAIN_CMDLINE).expect("app domain load");
        let cmd_off = CMDLINE_GPA as usize;
        assert_eq!(
            &ram[cmd_off..cmd_off + APP_DOMAIN_CMDLINE.len()],
            APP_DOMAIN_CMDLINE.as_bytes()
        );
        assert_eq!(ram[cmd_off + APP_DOMAIN_CMDLINE.len()], 0);
    }

    #[test]
    fn linux_boot_populates_setup_rng_seed_and_trusted_random_cmdline() {
        assert!(DEFAULT_CMDLINE.contains("random.trust_bootloader=on"));
        assert!(DEFAULT_CMDLINE.contains("random.trust_cpu=on"));
        assert!(APP_DOMAIN_CMDLINE.contains("random.trust_bootloader=on"));
        assert!(APP_DOMAIN_CMDLINE.contains("random.trust_cpu=on"));

        let bz = build_bzimage_virtio_microguest();
        let mut ram = vec![0u8; MIN_GUEST_RAM_BYTES];
        let (_vcpu, _hdr) = load_linux_bzimage(&mut ram, &bz, None, DEFAULT_CMDLINE).expect("load");

        let zp = ZERO_PAGE_GPA as usize;
        let setup_data_ptr = u64::from_le_bytes(
            ram[zp + OFF_SETUP_DATA..zp + OFF_SETUP_DATA + 8]
                .try_into()
                .unwrap(),
        );
        assert_eq!(setup_data_ptr, RNG_SEED_SETUP_DATA_GPA);

        let sd = RNG_SEED_SETUP_DATA_GPA as usize;
        let next = u64::from_le_bytes(ram[sd..sd + 8].try_into().unwrap());
        let kind = read_u32(&ram, sd + 8);
        let len = read_u32(&ram, sd + 12);
        assert_eq!(next, 0);
        assert_eq!(kind, SETUP_RNG_SEED);
        assert_eq!(len as usize, RNG_SEED_BYTES);
        assert!(
            ram[sd + 16..sd + 16 + RNG_SEED_BYTES]
                .iter()
                .any(|&b| b != 0),
            "SETUP_RNG_SEED payload must contain non-zero entropy bytes"
        );
    }
}
