// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust ACPI 2.0+ firmware table builder (`RSDP v2`, `XSDT`, `FADT`, `MADT`, `MCFG`)
//! placed at guest low reserved RAM (`0x000E_0000`) for Linux Driver-Domain guests (`M95`).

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

const RSDP_LEN: usize = 36;
const XSDT_LEN: usize = 36 + 3 * 8;
const FADT_LEN: usize = 276;
const MADT_LEN: usize = 44 + 8 + 12 + 10;
const MCFG_LEN: usize = 44 + 16;

const OEM_ID: &[u8; 6] = b"RUSTIC";
const CREATOR_ID: &[u8; 4] = b"RVMM";

// FADT flags: TMR_VAL_EXT (bit 8) | HW_REDUCED_ACPI (bit 20).
const FADT_FLAG_HW_REDUCED_ACPI: u32 = (1 << 20) | (1 << 8);

/// Guest physical addresses of the materialized ACPI 2.0 tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpiTableLayout {
    pub rsdp_gpa: u64,
    pub xsdt_gpa: u64,
    pub fadt_gpa: u64,
    pub madt_gpa: u64,
    pub mcfg_gpa: u64,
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

fn build_fadt() -> [u8; FADT_LEN] {
    let mut buf = [0u8; FADT_LEN];
    write_sdt_header(&mut buf, b"FACP", 5, b"RVMMFADT");
    // Preferred PM Profile (offset 45) = 0 (Unspecified)
    // IAPC_BOOT_ARCH (offset 109) = 0
    buf[112..116].copy_from_slice(&FADT_FLAG_HW_REDUCED_ACPI.to_le_bytes());
    // FADT Minor Version (offset 131) = 1 (ACPI 5.1)
    buf[131] = 1;
    finalize_checksum(&mut buf, 9);
    buf
}

fn build_madt() -> [u8; MADT_LEN] {
    let mut buf = [0u8; MADT_LEN];
    write_sdt_header(&mut buf, b"APIC", 3, b"RVMMMADT");
    buf[36..40].copy_from_slice(&(LAPIC_BASE as u32).to_le_bytes());
    buf[40..44].copy_from_slice(&0u32.to_le_bytes()); // Flags = 0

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

    let total_bytes = (MCFG_OFFSET as usize) + MCFG_LEN;
    if !mem.fill_zero(ACPI_BASE_GPA, total_bytes) {
        return None;
    }

    let rsdp = build_rsdp_v2(xsdt_gpa);
    let xsdt = build_xsdt([fadt_gpa, madt_gpa, mcfg_gpa]);
    let fadt = build_fadt();
    let madt = build_madt();
    let mcfg = build_mcfg();

    if !mem.write_bytes(rsdp_gpa, &rsdp)
        || !mem.write_bytes(xsdt_gpa, &xsdt)
        || !mem.write_bytes(fadt_gpa, &fadt)
        || !mem.write_bytes(madt_gpa, &madt)
        || !mem.write_bytes(mcfg_gpa, &mcfg)
    {
        return None;
    }

    Some(AcpiTableLayout {
        rsdp_gpa,
        xsdt_gpa,
        fadt_gpa,
        madt_gpa,
        mcfg_gpa,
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

        // Verify FADT (FACP) signature, HW-reduced flag, and checksum.
        let mut fadt = [0u8; FADT_LEN];
        assert!(mem.read_bytes(layout.fadt_gpa, &mut fadt));
        assert_eq!(&fadt[0..4], b"FACP");
        assert_eq!(acpi_checksum(&fadt), 0);
        let flags = u32::from_le_bytes(fadt[112..116].try_into().unwrap());
        assert_ne!(flags & (1 << 20), 0);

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
