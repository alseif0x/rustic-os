// SPDX-License-Identifier: Apache-2.0
//! Real x86 Linux Boot Protocol (`bzImage`) loader and 32-bit protected-mode
//! VirtIO-MMIO microguest builder (`M79`).
//!
//! Follows `Documentation/arch/x86/boot.rst` and `asm/bootparam.h`, populating the
//! 4 KiB `boot_params` zero page, E820 memory map, kernel command line, flat 32-bit
//! Linux `BOOT_CS`/`BOOT_DS` GDT, and optional `initramfs` image.

use alloc::{vec, vec::Vec};
use rustic_sdk::vm::{VCPU_FLAG_SYNC_SREGS, VCPU_FLAG_UNRESTRICTED_GUEST, VmVcpuState};

/// Guest physical address of the flat 32-bit/64-bit GDT (`4 * 8` bytes).
pub const GDT_GPA: u64 = 0x5000;
/// Guest physical address of the 4 KiB Linux `boot_params` ("zero page").
pub const ZERO_PAGE_GPA: u64 = 0x7000;
/// Guest physical address of the NUL-terminated kernel command line.
pub const CMDLINE_GPA: u64 = 0x2_0000;
/// Guest physical load address of the protected-mode kernel payload (`1 MiB`).
pub const KERNEL_LOAD_GPA: u64 = 0x10_0000;
/// Initial 32-bit guest stack pointer (`ESP`) just below `1 MiB`.
pub const GUEST_STACK_GPA: u64 = 0x0F_F000;
/// Minimum guest RAM size required to load a Linux `bzImage` (`2 MiB`).
pub const MIN_GUEST_RAM_BYTES: usize = 2 * 1024 * 1024;

/// Linux setup header signature (`"HdrS"` little-endian).
pub const BOOT_HDR_MAGIC: u32 = 0x5372_6448;
/// `loadflags` bit 0: protected-mode kernel loaded at `0x10_0000`.
pub const LOADFLAG_LOADED_HIGH: u8 = 0x01;
/// E820 usable RAM entry type.
pub const E820_RAM: u32 = 1;
/// E820 reserved memory entry type (EBDA / BIOS ROM).
pub const E820_RESERVED: u32 = 2;

/// Default kernel command line advertising COM1 UART and both VirtIO-MMIO slots.
pub const DEFAULT_CMDLINE: &str = "console=ttyS0 earlycon=uart,io,0x3f8 virtio_mmio.device=4K@0xd0000000:5 virtio_mmio.device=4K@0xd0001000:6 panic=-1";

const BOOT_SECTOR_SIG: u16 = 0xAA55;
const MIN_PROTOCOL_VERSION: u16 = 0x0206;
const LOADFLAG_CAN_USE_HEAP: u8 = 0x80;
const ZERO_PAGE_LEN: usize = 4096;
const MAX_CMDLINE_BUF: usize = 4096;
const LOW_RAM_END: u64 = 0x9_FC00;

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

/// Validates and parses the Linux Boot Protocol setup header of `image`.
pub fn parse_bzimage_header(image: &[u8]) -> Result<BzImageHeader, BootError> {
    if image.len() < 1024 {
        return Err(BootError::TooShort);
    }
    if read_u16(image, OFF_BOOT_SIG) != BOOT_SECTOR_SIG
        || read_u32(image, OFF_HDR_MAGIC) != BOOT_HDR_MAGIC
    {
        return Err(BootError::BadSignature);
    }
    let protocol_version = read_u16(image, OFF_PROTOCOL_VER);
    if protocol_version < MIN_PROTOCOL_VERSION {
        return Err(BootError::UnsupportedVersion);
    }
    let setup_sects = match image[OFF_SETUP_SECTS] {
        0 => 4,
        n => n,
    };
    let payload_offset = (usize::from(setup_sects) + 1) * 512;
    if payload_offset >= image.len() {
        return Err(BootError::PayloadOutOfBounds);
    }
    let raw_code32 = read_u32(image, OFF_CODE32_START);
    Ok(BzImageHeader {
        setup_sects,
        protocol_version,
        loadflags: image[OFF_LOADFLAGS],
        code32_start: if raw_code32 == 0 {
            KERNEL_LOAD_GPA as u32
        } else {
            raw_code32
        },
        payload_offset,
        payload_len: image.len() - payload_offset,
    })
}

/// Loads a Linux `bzImage`, optional `initramfs`, `boot_params` zero page, E820 map,
/// command line, and flat 32-bit GDT into `ram`, returning the ready-to-run protected-mode
/// [`VmVcpuState`] and parsed [`BzImageHeader`].
pub fn load_linux_bzimage(
    ram: &mut [u8],
    bzimage: &[u8],
    initramfs: Option<&[u8]>,
    cmdline: &str,
) -> Result<(VmVcpuState, BzImageHeader), BootError> {
    if ram.len() < MIN_GUEST_RAM_BYTES {
        return Err(BootError::RamTooSmall);
    }
    if cmdline.len() >= MAX_CMDLINE_BUF {
        return Err(BootError::CmdlineTooLong);
    }
    let hdr = parse_bzimage_header(bzimage)?;

    let kernel_start = KERNEL_LOAD_GPA as usize;
    let kernel_end = kernel_start
        .checked_add(hdr.payload_len)
        .ok_or(BootError::RamTooSmall)?;
    if kernel_end > ram.len() || (hdr.code32_start as usize) >= ram.len() {
        return Err(BootError::RamTooSmall);
    }

    let initrd_placement = match initramfs {
        Some(initrd) if !initrd.is_empty() => {
            let aligned = (kernel_end + 0xFFF) & !0xFFF;
            let end = aligned
                .checked_add(initrd.len())
                .ok_or(BootError::RamTooSmall)?;
            if end > ram.len() {
                return Err(BootError::RamTooSmall);
            }
            let addr_u32 = u32::try_from(aligned).map_err(|_| BootError::RamTooSmall)?;
            let size_u32 = u32::try_from(initrd.len()).map_err(|_| BootError::RamTooSmall)?;
            Some((aligned, end, addr_u32, size_u32, initrd))
        }
        _ => None,
    };

    // 1. Initialize 4 KiB Linux boot_params zero page at ZERO_PAGE_GPA.
    let zp = ZERO_PAGE_GPA as usize;
    ram[zp..zp + ZERO_PAGE_LEN].fill(0);
    ram[zp + OFF_SETUP_SECTS..zp + OFF_SETUP_HDR_END]
        .copy_from_slice(&bzimage[OFF_SETUP_SECTS..OFF_SETUP_HDR_END]);

    ram[zp + OFF_TYPE_OF_LOADER] = 0xFF;
    ram[zp + OFF_LOADFLAGS] |= LOADFLAG_LOADED_HIGH | LOADFLAG_CAN_USE_HEAP;
    write_u16(ram, zp + OFF_HEAP_END_PTR, 0xFE00);
    write_u32(ram, zp + OFF_CMD_LINE_PTR, CMDLINE_GPA as u32);
    write_u32(ram, zp + OFF_CMDLINE_SIZE, cmdline.len() as u32);

    // 2. Write NUL-terminated kernel command line at CMDLINE_GPA.
    let cmd_off = CMDLINE_GPA as usize;
    ram[cmd_off..cmd_off + cmdline.len()].copy_from_slice(cmdline.as_bytes());
    ram[cmd_off + cmdline.len()] = 0;

    // 3. Populate 3-entry E820 memory map.
    ram[zp + OFF_E820_ENTRIES] = 3;
    write_e820(ram, zp + OFF_E820_TABLE, 0, LOW_RAM_END, E820_RAM);
    write_e820(
        ram,
        zp + OFF_E820_TABLE + 20,
        LOW_RAM_END,
        KERNEL_LOAD_GPA - LOW_RAM_END,
        E820_RESERVED,
    );
    write_e820(
        ram,
        zp + OFF_E820_TABLE + 40,
        KERNEL_LOAD_GPA,
        (ram.len() as u64) - KERNEL_LOAD_GPA,
        E820_RAM,
    );

    // 4. Copy protected-mode kernel payload and optional page-aligned initramfs.
    ram[kernel_start..kernel_end].copy_from_slice(&bzimage[hdr.payload_offset..]);
    if let Some((start, end, addr_u32, size_u32, initrd)) = initrd_placement {
        ram[start..end].copy_from_slice(initrd);
        write_u32(ram, zp + OFF_RAMDISK_IMAGE, addr_u32);
        write_u32(ram, zp + OFF_RAMDISK_SIZE, size_u32);
    }

    // 5. Write flat 32-bit/64-bit GDT at GDT_GPA (0x10 = Linux BOOT_CS, 0x18 = Linux BOOT_DS).
    let gdt = GDT_GPA as usize;
    for (idx, desc) in [
        0x0000_0000_0000_0000u64,
        0x00AF_9A00_0000_FFFFu64,
        0x00CF_9A00_0000_FFFFu64,
        0x00CF_9200_0000_FFFFu64,
    ]
    .iter()
    .enumerate()
    {
        ram[gdt + idx * 8..gdt + idx * 8 + 8].copy_from_slice(&desc.to_le_bytes());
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

fn write_e820(ram: &mut [u8], off: usize, addr: u64, size: u64, entry_type: u32) {
    ram[off..off + 8].copy_from_slice(&addr.to_le_bytes());
    ram[off + 8..off + 16].copy_from_slice(&size.to_le_bytes());
    ram[off + 16..off + 20].copy_from_slice(&entry_type.to_le_bytes());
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

        assert_eq!(ram[zp + OFF_E820_ENTRIES], 3);
        let e2 = zp + OFF_E820_TABLE + 40;
        assert_eq!(
            u64::from_le_bytes(ram[e2..e2 + 8].try_into().unwrap()),
            KERNEL_LOAD_GPA
        );
        assert_eq!(
            u64::from_le_bytes(ram[e2 + 8..e2 + 16].try_into().unwrap()),
            (MIN_GUEST_RAM_BYTES as u64) - KERNEL_LOAD_GPA
        );
        assert_eq!(read_u32(&ram, e2 + 16), E820_RAM);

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
}
