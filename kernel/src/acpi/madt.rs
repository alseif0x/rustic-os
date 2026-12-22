// SPDX-License-Identifier: Apache-2.0
//! Multiple APIC Description Table (`MADT` / `"APIC"`) parser.

use super::{AcpiError, SDT_HEADER_LEN, validate_sdt};
use alloc::vec::Vec;

const MADT_HEADER_LEN: usize = SDT_HEADER_LEN + 8;

const RECORD_LOCAL_APIC: u8 = 0;
const RECORD_IO_APIC: u8 = 1;
const RECORD_ISO: u8 = 2;
const RECORD_LAPIC_ADDR_OVERRIDE: u8 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalApicEntry {
    pub processor_id: u8,
    pub apic_id: u8,
    pub flags: u32,
}

impl LocalApicEntry {
    /// Bit 0: Processor Enabled.
    pub const fn enabled(self) -> bool {
        self.flags & 1 != 0
    }

    /// Bit 1: Online Capable (ACPI 6.3+).
    pub const fn online_capable(self) -> bool {
        self.flags & 2 != 0
    }

    /// Returns true if the processor can be brought online by the OS.
    pub const fn usable(self) -> bool {
        self.enabled() || self.online_capable()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoApicEntry {
    pub id: u8,
    pub address: u64,
    pub gsi_base: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsoEntry {
    pub bus: u8,
    pub source: u8,
    pub gsi: u32,
    pub flags: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Madt {
    pub lapic_address: u64,
    pub flags: u32,
    pub local_apics: Vec<LocalApicEntry>,
    pub io_apics: Vec<IoApicEntry>,
    pub overrides: Vec<IsoEntry>,
}

/// Validates and parses an ACPI `MADT` (`"APIC"`) table.
///
/// Decodes Local APIC (type 0), I/O APIC (type 1), Interrupt Source Override (type 2),
/// and 64-bit Local APIC Address Override (type 5) records. Unknown record types with
/// valid lengths are skipped safely; zero-length or truncated records are rejected.
pub fn parse_madt(bytes: &[u8]) -> Result<Madt, AcpiError> {
    let header = validate_sdt(bytes)?;
    if &header.signature != b"APIC" {
        return Err(AcpiError::InvalidSignature);
    }
    let total = header.length as usize;
    if total < MADT_HEADER_LEN {
        return Err(AcpiError::InvalidLength);
    }
    let mut lapic_address = u64::from(u32::from_le_bytes([
        bytes[36], bytes[37], bytes[38], bytes[39],
    ]));
    let flags = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);
    let mut local_apics = Vec::new();
    let mut io_apics = Vec::new();
    let mut overrides = Vec::new();

    let mut offset = MADT_HEADER_LEN;
    while offset < total {
        if offset + 2 > total {
            return Err(AcpiError::MalformedRecord);
        }
        let record_type = bytes[offset];
        let record_len = usize::from(bytes[offset + 1]);
        if record_len < 2 || offset + record_len > total {
            return Err(AcpiError::MalformedRecord);
        }
        let record = &bytes[offset..offset + record_len];
        match record_type {
            RECORD_LOCAL_APIC => {
                if record_len != 8 {
                    return Err(AcpiError::MalformedRecord);
                }
                local_apics.push(LocalApicEntry {
                    processor_id: record[2],
                    apic_id: record[3],
                    flags: u32::from_le_bytes([record[4], record[5], record[6], record[7]]),
                });
            }
            RECORD_IO_APIC => {
                if record_len != 12 {
                    return Err(AcpiError::MalformedRecord);
                }
                io_apics.push(IoApicEntry {
                    id: record[2],
                    address: u64::from(u32::from_le_bytes([
                        record[4], record[5], record[6], record[7],
                    ])),
                    gsi_base: u32::from_le_bytes([record[8], record[9], record[10], record[11]]),
                });
            }
            RECORD_ISO => {
                if record_len != 10 {
                    return Err(AcpiError::MalformedRecord);
                }
                overrides.push(IsoEntry {
                    bus: record[2],
                    source: record[3],
                    gsi: u32::from_le_bytes([record[4], record[5], record[6], record[7]]),
                    flags: u16::from_le_bytes([record[8], record[9]]),
                });
            }
            RECORD_LAPIC_ADDR_OVERRIDE => {
                if record_len != 12 {
                    return Err(AcpiError::MalformedRecord);
                }
                lapic_address = u64::from_le_bytes([
                    record[4], record[5], record[6], record[7], record[8], record[9], record[10],
                    record[11],
                ]);
            }
            _ => {}
        }
        offset += record_len;
    }

    Ok(Madt {
        lapic_address,
        flags,
        local_apics,
        io_apics,
        overrides,
    })
}
