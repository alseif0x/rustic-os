// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust ACPI 2.0+ firmware table builder (`RSDP v2`, `XSDT`, `FADT`, `MADT`, `MCFG`)
//! placed at guest low reserved RAM (`0x000E_0000`) for Linux Driver-Domain guests (`M95`).

use alloc::vec::Vec;

use crate::{
    apic::{IOAPIC_BASE, LAPIC_BASE},
    guest_mem::GuestMem,
};

/// Guest physical base address where ACPI 2.0 tables are written (`0x000E_0000`).
pub const ACPI_BASE_GPA: u64 = 0x000E_0000;
/// Reserved E820 region size covering BIOS/ACPI ROM area (`0x000E_0000..0x0010_0000`).
pub const ACPI_REGION_LEN: u64 = 0x0002_0000;
/// PCIe ECAM MMIO base address advertised in the ACPI `MCFG` table (`0xB000_0000`).
pub const PCI_ECAM_BASE: u64 = 0xB000_0000;

const RSDP_OFFSET: u64 = 0x0000;
const XSDT_OFFSET: u64 = 0x0040;
const FADT_OFFSET: u64 = 0x0080;
const MADT_OFFSET: u64 = 0x01A0;
const MCFG_OFFSET: u64 = 0x0200;
const DSDT_OFFSET: u64 = 0x0240;
const FACS_OFFSET: u64 = 0x0400;

const RSDP_LEN: usize = 36;
const XSDT_LEN: usize = 36 + 3 * 8;
const FADT_LEN: usize = 276;
const MADT_LEN: usize = 44 + 8 + 12 + 10;
const MCFG_LEN: usize = 44 + 16;
const FACS_LEN: usize = 64;

const PM1A_EVT_PORT: u32 = 0x0600;
const PM1A_CNT_PORT: u32 = 0x0604;
const PM_TMR_PORT: u32 = 0x0608;
const ACPI_SCI_INT: u16 = 9;

const OEM_ID: &[u8; 6] = b"RUSTIC";
const CREATOR_ID: &[u8; 4] = b"RVMM";

// FADT flags: TMR_VAL_EXT (bit 8). Deliberately keep HW_REDUCED_ACPI (bit 20) clear so
// Linux retains `nr_legacy_irqs() == 16` and maps VirtIO-MMIO IOAPIC GSIs 5..=11 cleanly.
const FADT_FLAGS_DEFAULT: u32 = 1 << 8;
// MADT flags: PCAT_COMPAT (bit 0) indicates standard PC/AT ISA IRQ 0..15 IOAPIC routing.
const MADT_FLAG_PCAT_COMPAT: u32 = 1 << 0;

/// Guest physical addresses of the materialized ACPI 2.0 tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpiTableLayout {
    pub rsdp_gpa: u64,
    pub xsdt_gpa: u64,
    pub fadt_gpa: u64,
    pub madt_gpa: u64,
    pub mcfg_gpa: u64,
    pub dsdt_gpa: u64,
    pub total_bytes: usize,
}

/// Computes the standard ACPI 8-bit wrapping sum of `bytes` (`0` means valid checksum).
pub fn acpi_checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
}

fn finalize_checksum(bytes: &mut [u8], checksum_offset: usize) {
    bytes[checksum_offset] = 0;
    let sum = acpi_checksum(bytes);
    bytes[checksum_offset] = 0u8.wrapping_sub(sum);
}

fn write_sdt_header(buf: &mut [u8], sig: &[u8; 4], revision: u8, oem_table_id: &[u8; 8]) {
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(sig);
    buf[4..8].copy_from_slice(&len.to_le_bytes());
    buf[8] = revision;
    buf[9] = 0;
    buf[10..16].copy_from_slice(OEM_ID);
    buf[16..24].copy_from_slice(oem_table_id);
    buf[24..28].copy_from_slice(&1u32.to_le_bytes());
    buf[28..32].copy_from_slice(CREATOR_ID);
    buf[32..36].copy_from_slice(&1u32.to_le_bytes());
}

fn build_rsdp_v2(xsdt_gpa: u64) -> [u8; RSDP_LEN] {
    let mut buf = [0u8; RSDP_LEN];
    buf[0..8].copy_from_slice(b"RSD PTR ");
    buf[9..15].copy_from_slice(OEM_ID);
    buf[15] = 2; // ACPI 2.0+ revision
    // RsdtAddress [16..20] = 0 (XSDT used)
    buf[20..24].copy_from_slice(&(RSDP_LEN as u32).to_le_bytes());
    buf[24..32].copy_from_slice(&xsdt_gpa.to_le_bytes());

    // Compute ACPI 1.0 checksum over bytes 0..20 first, then extended checksum over 0..36.
    let v1_sum = acpi_checksum(&buf[..20]);
    buf[8] = 0u8.wrapping_sub(v1_sum);
    let ext_sum = acpi_checksum(&buf);
    buf[32] = 0u8.wrapping_sub(ext_sum);
    buf
}

fn build_xsdt(entries: [u64; 3]) -> [u8; XSDT_LEN] {
    let mut buf = [0u8; XSDT_LEN];
    write_sdt_header(&mut buf, b"XSDT", 1, b"RVMMXSDT");
    for (idx, addr) in entries.iter().enumerate() {
        let off = 36 + idx * 8;
        buf[off..off + 8].copy_from_slice(&addr.to_le_bytes());
    }
    finalize_checksum(&mut buf, 9);
    buf
}

fn push_aml_pkg_length(out: &mut Vec<u8>, body_len: usize) {
    let total_1 = body_len + 1;
    if total_1 < 64 {
        out.push(total_1 as u8);
    } else {
        let total_2 = body_len + 2;
        debug_assert!(total_2 < 4096);
        out.push(0x40 | ((total_2 & 0x0F) as u8));
        out.push(((total_2 >> 4) & 0xFF) as u8);
    }
}

fn build_pci0_crs_resource_template() -> Vec<u8> {
    let mut r = Vec::with_capacity(112);

    // 1. WordBusNumber: Bus 0x0000..=0x0000 (len 1), ResourceProducer, MinFixed, MaxFixed, PosDecode.
    r.extend_from_slice(&[0x88, 0x0D, 0x00, 0x02, 0x0C, 0x00]);
    for v in [0x0000u16, 0x0000, 0x0000, 0x0000, 0x0001] {
        r.extend_from_slice(&v.to_le_bytes());
    }

    // 2. IO Port Descriptor (Decode16): PCI Type-1 config ports 0x0CF8..0x0CFF (align 1, len 8).
    r.extend_from_slice(&[0x47, 0x01, 0xF8, 0x0C, 0xF8, 0x0C, 0x01, 0x08]);

    // 3. DWordMemory: 32-bit PCI MMIO window 0xE000_0000..=0xFEBF_FFFF (ReadWrite, NonCacheable).
    //    Covers BAR32 fallback (0xE000_0000) and primary BAR0 window (0xFE00_0000) below IOAPIC.
    r.extend_from_slice(&[0x87, 0x17, 0x00, 0x00, 0x0C, 0x01]);
    for v in [
        0x0000_0000u32,
        0xE000_0000,
        0xFEBF_FFFF,
        0x0000_0000,
        0x1EC0_0000,
    ] {
        r.extend_from_slice(&v.to_le_bytes());
    }

    // 4. QWordMemory: 64-bit PCI MMIO window 0x0000_0001_0000_0000..=0x0000_003F_FFFF_FFFF.
    r.extend_from_slice(&[0x8A, 0x2B, 0x00, 0x00, 0x0C, 0x01]);
    for v in [
        0x0000_0000_0000_0000u64,
        0x0000_0001_0000_0000,
        0x0000_003F_FFFF_FFFF,
        0x0000_0000_0000_0000,
        0x0000_003F_0000_0000,
    ] {
        r.extend_from_slice(&v.to_le_bytes());
    }

    // 5. EndTag (checksum 0x00 = ignore/valid per ACPI 6.4 §6.4.2.9).
    r.extend_from_slice(&[0x79, 0x00]);
    r
}

/// Builds an ACPI 2.0+ `DSDT` defining `Scope (\_SB) { Device (PCI0) }` (`PNP0A08` PCIe Root
/// Bridge / `PNP0A03` compatible, Segment 0, Bus 0, 32-bit + 64-bit MMIO `_CRS`) so Linux
/// `acpi_pci_root_init()` enumerates passthrough PCIe devices on Bus 0 via ECAM & Type-1 config.
fn build_dsdt() -> Vec<u8> {
    let crs = build_pci0_crs_resource_template();
    debug_assert!(crs.len() <= 255);

    // BufferOp (0x11) + PkgLength + BytePrefix (0x0A) + len + crs bytes
    let mut crs_buf_body = Vec::with_capacity(2 + crs.len());
    crs_buf_body.push(0x0A); // BytePrefix
    crs_buf_body.push(crs.len() as u8);
    crs_buf_body.extend_from_slice(&crs);

    let mut pci0_body = Vec::with_capacity(160);
    pci0_body.extend_from_slice(b"PCI0");
    // Name (_HID, EisaId ("PNP0A08")) -> 0x080AD041 LE
    pci0_body.extend_from_slice(&[0x08, b'_', b'H', b'I', b'D', 0x0C, 0x41, 0xD0, 0x0A, 0x08]);
    // Name (_CID, EisaId ("PNP0A03")) -> 0x030AD041 LE
    pci0_body.extend_from_slice(&[0x08, b'_', b'C', b'I', b'D', 0x0C, 0x41, 0xD0, 0x0A, 0x03]);
    // Name (_SEG, Zero) / Name (_BBN, Zero) / Name (_ADR, Zero)
    pci0_body.extend_from_slice(&[0x08, b'_', b'S', b'E', b'G', 0x00]);
    pci0_body.extend_from_slice(&[0x08, b'_', b'B', b'B', b'N', 0x00]);
    pci0_body.extend_from_slice(&[0x08, b'_', b'A', b'D', b'R', 0x00]);
    // Name (_CRS, ResourceTemplate() { ... })
    pci0_body.extend_from_slice(&[0x08, b'_', b'C', b'R', b'S', 0x11]);
    push_aml_pkg_length(&mut pci0_body, crs_buf_body.len());
    pci0_body.extend_from_slice(&crs_buf_body);

    // Scope (\_SB) { Device (PCI0) { ... } }
    let mut sb_body = Vec::with_capacity(16 + pci0_body.len());
    sb_body.extend_from_slice(&[0x5C, b'_', b'S', b'B', b'_']); // \_SB_
    sb_body.extend_from_slice(&[0x5B, 0x82]); // ExtOpPrefix + DeviceOp
    push_aml_pkg_length(&mut sb_body, pci0_body.len());
    sb_body.extend_from_slice(&pci0_body);

    let mut aml = Vec::with_capacity(8 + sb_body.len());
    aml.push(0x10); // ScopeOp
    push_aml_pkg_length(&mut aml, sb_body.len());
    aml.extend_from_slice(&sb_body);

    let mut buf = alloc::vec![0u8; 36 + aml.len()];
    buf[36..].copy_from_slice(&aml);
    write_sdt_header(&mut buf, b"DSDT", 2, b"RVMMDSDT");
    finalize_checksum(&mut buf, 9);
    debug_assert!(DSDT_OFFSET + (buf.len() as u64) <= FACS_OFFSET);
    buf
}

fn build_facs() -> [u8; FACS_LEN] {
    let mut buf = [0u8; FACS_LEN];
    buf[0..4].copy_from_slice(b"FACS");
    buf[4..8].copy_from_slice(&(FACS_LEN as u32).to_le_bytes());
    buf[32] = 2; // FACS Version 2
    buf
}

fn write_gas_io(dst: &mut [u8], bit_width: u8, port: u32) {
    dst[0] = 1; // SystemIO
    dst[1] = bit_width;
    dst[2] = 0; // bit offset
    dst[3] = match bit_width {
        16 => 2, // Word access
        32 => 3, // Dword access
        _ => 1,
    };
    dst[4..12].copy_from_slice(&u64::from(port).to_le_bytes());
}

fn build_fadt(facs_gpa: u64, dsdt_gpa: u64) -> [u8; FADT_LEN] {
    let mut buf = [0u8; FADT_LEN];
    write_sdt_header(&mut buf, b"FACP", 5, b"RVMMFADT");
    // FIRMWARE_CTRL (offset 36..40) & DSDT (offset 40..44) 32-bit pointers.
    buf[36..40].copy_from_slice(&(facs_gpa as u32).to_le_bytes());
    buf[40..44].copy_from_slice(&(dsdt_gpa as u32).to_le_bytes());
    // SCI_INT (offset 46..48) = IRQ 9.
    buf[46..48].copy_from_slice(&ACPI_SCI_INT.to_le_bytes());
    // Legacy PM1a / PM_TMR PIO register blocks + lengths so non-reduced ACPI boots cleanly.
    buf[56..60].copy_from_slice(&PM1A_EVT_PORT.to_le_bytes());
    buf[64..68].copy_from_slice(&PM1A_CNT_PORT.to_le_bytes());
    buf[76..80].copy_from_slice(&PM_TMR_PORT.to_le_bytes());
    buf[88] = 4; // PM1_EVT_LEN
    buf[89] = 2; // PM1_CNT_LEN
    buf[91] = 4; // PM_TMR_LEN
    // Disable ACPI C2/C3 latency probing (>100 / >1000).
    buf[96..98].copy_from_slice(&101u16.to_le_bytes());
    buf[98..100].copy_from_slice(&1001u16.to_le_bytes());
    // Flags (offset 112..116): TMR_VAL_EXT, HW_REDUCED_ACPI clear for IOAPIC GSI 0..15.
    buf[112..116].copy_from_slice(&FADT_FLAGS_DEFAULT.to_le_bytes());
    // FADT Minor Version (offset 131) = 1 (ACPI 5.1).
    buf[131] = 1;
    // 64-bit X_FIRMWARE_CTRL (132..140), X_DSDT (140..148), and GAS PM blocks.
    buf[132..140].copy_from_slice(&facs_gpa.to_le_bytes());
    buf[140..148].copy_from_slice(&dsdt_gpa.to_le_bytes());
    write_gas_io(&mut buf[148..160], 32, PM1A_EVT_PORT);
    write_gas_io(&mut buf[172..184], 16, PM1A_CNT_PORT);
    write_gas_io(&mut buf[208..220], 32, PM_TMR_PORT);
    finalize_checksum(&mut buf, 9);
    buf
}

fn build_madt() -> [u8; MADT_LEN] {
    let mut buf = [0u8; MADT_LEN];
    write_sdt_header(&mut buf, b"APIC", 3, b"RVMMMADT");
    buf[36..40].copy_from_slice(&(LAPIC_BASE as u32).to_le_bytes());
    buf[40..44].copy_from_slice(&MADT_FLAG_PCAT_COMPAT.to_le_bytes());

    // Entry 0 (offset 44, len 8): Processor Local APIC (BSP UID=0, APIC ID=0, Enabled=1)
    buf[44..52].copy_from_slice(&[0x00, 0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);

    // Entry 1 (offset 52, len 12): I/O APIC (ID=1, addr=0xFEC0_0000, GSI base=0)
    buf[52..56].copy_from_slice(&[0x01, 0x0C, 0x01, 0x00]);
    buf[56..60].copy_from_slice(&(IOAPIC_BASE as u32).to_le_bytes());
    buf[60..64].copy_from_slice(&0u32.to_le_bytes());

    // Entry 2 (offset 64, len 10): Interrupt Source Override (ISA IRQ0 -> GSI 2)
    buf[64..68].copy_from_slice(&[0x02, 0x0A, 0x00, 0x00]);
    buf[68..72].copy_from_slice(&2u32.to_le_bytes());
    buf[72..74].copy_from_slice(&0u16.to_le_bytes());

    finalize_checksum(&mut buf, 9);
    buf
}

fn build_mcfg() -> [u8; MCFG_LEN] {
    let mut buf = [0u8; MCFG_LEN];
    write_sdt_header(&mut buf, b"MCFG", 1, b"RVMMMCFG");
    // Bytes 36..44 are reserved zeros.
    // Single ECAM allocation structure at 44..60: base=0xB000_0000, seg=0, bus 0..=0.
    buf[44..52].copy_from_slice(&PCI_ECAM_BASE.to_le_bytes());
    buf[52..54].copy_from_slice(&0u16.to_le_bytes());
    buf[54] = 0; // Start bus
    buf[55] = 0; // End bus
    finalize_checksum(&mut buf, 9);
    buf
}

/// Writes checksummed ACPI 2.0 tables (`RSDP v2`, `XSDT`, `FADT`, `MADT`, `MCFG`) into
/// guest RAM at [`ACPI_BASE_GPA`] (`0x000E_0000`).
pub fn write_acpi_tables(mem: &mut dyn GuestMem) -> Option<AcpiTableLayout> {
    let rsdp_gpa = ACPI_BASE_GPA + RSDP_OFFSET;
    let xsdt_gpa = ACPI_BASE_GPA + XSDT_OFFSET;
    let fadt_gpa = ACPI_BASE_GPA + FADT_OFFSET;
    let madt_gpa = ACPI_BASE_GPA + MADT_OFFSET;
    let mcfg_gpa = ACPI_BASE_GPA + MCFG_OFFSET;
    let dsdt_gpa = ACPI_BASE_GPA + DSDT_OFFSET;
    let facs_gpa = ACPI_BASE_GPA + FACS_OFFSET;

    let total_bytes = (FACS_OFFSET as usize) + FACS_LEN;
    if !mem.fill_zero(ACPI_BASE_GPA, total_bytes) {
        return None;
    }

    let rsdp = build_rsdp_v2(xsdt_gpa);
    let xsdt = build_xsdt([fadt_gpa, madt_gpa, mcfg_gpa]);
    let dsdt = build_dsdt();
    let facs = build_facs();
    let fadt = build_fadt(facs_gpa, dsdt_gpa);
    let madt = build_madt();
    let mcfg = build_mcfg();

    if !mem.write_bytes(rsdp_gpa, &rsdp)
        || !mem.write_bytes(xsdt_gpa, &xsdt)
        || !mem.write_bytes(fadt_gpa, &fadt)
        || !mem.write_bytes(madt_gpa, &madt)
        || !mem.write_bytes(mcfg_gpa, &mcfg)
        || !mem.write_bytes(dsdt_gpa, &dsdt)
        || !mem.write_bytes(facs_gpa, &facs)
    {
        return None;
    }

    Some(AcpiTableLayout {
        rsdp_gpa,
        xsdt_gpa,
        fadt_gpa,
        madt_gpa,
        mcfg_gpa,
        dsdt_gpa,
        total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::SliceGuestMem;
    use alloc::vec;

    #[test]
    fn acpi_tables_have_valid_signatures_entries_and_zero_checksums() {
        let mut ram = vec![0u8; 0x10_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let layout = write_acpi_tables(&mut mem).expect("ACPI tables fit in 1 MiB");
        assert_eq!(layout.rsdp_gpa, ACPI_BASE_GPA);

        // Verify RSDP v2 signature, revision, XSDT pointer, v1 checksum, and extended checksum.
        let mut rsdp = [0u8; RSDP_LEN];
        assert!(mem.read_bytes(layout.rsdp_gpa, &mut rsdp));
        assert_eq!(&rsdp[0..8], b"RSD PTR ");
        assert_eq!(rsdp[15], 2);
        assert_eq!(acpi_checksum(&rsdp[..20]), 0);
        assert_eq!(acpi_checksum(&rsdp), 0);
        assert_eq!(
            u64::from_le_bytes(rsdp[24..32].try_into().unwrap()),
            layout.xsdt_gpa
        );

        // Verify XSDT header, checksum, and 3 table pointers.
        let mut xsdt = [0u8; XSDT_LEN];
        assert!(mem.read_bytes(layout.xsdt_gpa, &mut xsdt));
        assert_eq!(&xsdt[0..4], b"XSDT");
        assert_eq!(acpi_checksum(&xsdt), 0);
        assert_eq!(
            u64::from_le_bytes(xsdt[36..44].try_into().unwrap()),
            layout.fadt_gpa
        );
        assert_eq!(
            u64::from_le_bytes(xsdt[44..52].try_into().unwrap()),
            layout.madt_gpa
        );
        assert_eq!(
            u64::from_le_bytes(xsdt[52..60].try_into().unwrap()),
            layout.mcfg_gpa
        );

        // Verify FADT (FACP) signature, DSDT/X_DSDT pointers, HW-reduced flag, and checksum.
        let mut fadt = [0u8; FADT_LEN];
        assert!(mem.read_bytes(layout.fadt_gpa, &mut fadt));
        assert_eq!(&fadt[0..4], b"FACP");
        assert_eq!(acpi_checksum(&fadt), 0);
        assert_eq!(
            u32::from_le_bytes(fadt[40..44].try_into().unwrap()),
            layout.dsdt_gpa as u32
        );
        assert_eq!(
            u64::from_le_bytes(fadt[140..148].try_into().unwrap()),
            layout.dsdt_gpa
        );
        let flags = u32::from_le_bytes(fadt[112..116].try_into().unwrap());
        assert_eq!(flags & (1 << 20), 0); // HW_REDUCED_ACPI clear for IOAPIC GSI 5..=11
        assert_ne!(flags & (1 << 8), 0); // TMR_VAL_EXT

        // Verify DSDT header, AML Scope(\_SB) Device(PCI0) PNP0A08/PNP0A03, and checksum.
        let mut dsdt_hdr = [0u8; 36];
        assert!(mem.read_bytes(layout.dsdt_gpa, &mut dsdt_hdr));
        assert_eq!(&dsdt_hdr[0..4], b"DSDT");
        let dsdt_len = u32::from_le_bytes(dsdt_hdr[4..8].try_into().unwrap()) as usize;
        assert!(dsdt_len > 36 && dsdt_len <= (FACS_OFFSET - DSDT_OFFSET) as usize);
        let mut dsdt = vec![0u8; dsdt_len];
        assert!(mem.read_bytes(layout.dsdt_gpa, &mut dsdt));
        assert_eq!(acpi_checksum(&dsdt), 0);
        // Must expose \_SB_ Scope, PCI0 Device, PNP0A08 (_HID), PNP0A03 (_CID), and _CRS.
        assert!(dsdt.windows(5).any(|w| w == b"\\_SB_"));
        assert!(dsdt.windows(4).any(|w| w == b"PCI0"));
        assert!(dsdt.windows(4).any(|w| w == [0x41, 0xD0, 0x0A, 0x08]));
        assert!(dsdt.windows(4).any(|w| w == [0x41, 0xD0, 0x0A, 0x03]));
        assert!(dsdt.windows(4).any(|w| w == b"_CRS"));

        // Verify MADT (APIC) signature, LAPIC, IOAPIC, IRQ0->GSI2 ISO, and checksum.
        let mut madt = [0u8; MADT_LEN];
        assert!(mem.read_bytes(layout.madt_gpa, &mut madt));
        assert_eq!(&madt[0..4], b"APIC");
        assert_eq!(acpi_checksum(&madt), 0);
        assert_eq!(
            u32::from_le_bytes(madt[36..40].try_into().unwrap()),
            LAPIC_BASE as u32
        );
        assert_eq!(&madt[44..52], &[0, 8, 0, 0, 1, 0, 0, 0]);
        assert_eq!(madt[52], 1);
        assert_eq!(madt[54], 1); // IOAPIC ID=1
        assert_eq!(
            u32::from_le_bytes(madt[56..60].try_into().unwrap()),
            IOAPIC_BASE as u32
        );
        assert_eq!(madt[64], 2); // Interrupt Source Override
        assert_eq!(madt[67], 0); // Source IRQ0
        assert_eq!(u32::from_le_bytes(madt[68..72].try_into().unwrap()), 2); // GSI2

        // Verify MCFG signature, ECAM base, bus 0..=0, and checksum.
        let mut mcfg = [0u8; MCFG_LEN];
        assert!(mem.read_bytes(layout.mcfg_gpa, &mut mcfg));
        assert_eq!(&mcfg[0..4], b"MCFG");
        assert_eq!(acpi_checksum(&mcfg), 0);
        assert_eq!(
            u64::from_le_bytes(mcfg[44..52].try_into().unwrap()),
            PCI_ECAM_BASE
        );
        assert_eq!((mcfg[54], mcfg[55]), (0, 0));
    }
}
