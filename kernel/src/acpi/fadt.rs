// SPDX-License-Identifier: Apache-2.0
//! Fixed ACPI Description Table (`FADT` / `"FACP"`) and `DSDT` `\_S5` AML parser.
//!
//! Pure `#![no_std]` parser with zero `unsafe` code. Extracts `PM1a_CNT_BLK`,
//! optional `PM1b_CNT_BLK`, `DSDT`/`X_DSDT` physical address, ACPI `RESET_REG`
//! Generic Address Structure, and the `\_S5` sleep-type package from DSDT AML.

use super::{AcpiError, AmlNamespace, SDT_HEADER_LEN, validate_sdt};

const FADT_MIN_LEN: usize = 116;
const FADT_RESET_LEN: usize = 129;
const FADT_X_DSDT_LEN: usize = 148;
const FADT_X_PM1A_CNT_LEN: usize = 184;
const FADT_X_PM1B_CNT_LEN: usize = 196;

/// `FADT.Flags` bit 10 (`RESET_REG_SUP`).
pub const FADT_FLAG_RESET_REG_SUP: u32 = 1 << 10;

/// ACPI Generic Address Structure (`GAS`) address space identifiers.
pub const GAS_SPACE_SYSTEM_MEMORY: u8 = 0;
pub const GAS_SPACE_SYSTEM_IO: u8 = 1;

/// `PM1x_CNT` Sleep Enable bit (bit 13).
pub const PM1_CNT_SLP_EN: u16 = 1 << 13;

/// Decoded 12-byte ACPI Generic Address Structure (`GAS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenericAddress {
    pub address_space: u8,
    pub bit_width: u8,
    pub bit_offset: u8,
    pub access_size: u8,
    pub address: u64,
}

impl GenericAddress {
    pub fn decode(bytes: &[u8]) -> Result<Self, AcpiError> {
        if bytes.len() < 12 {
            return Err(AcpiError::TooShort);
        }
        Ok(Self {
            address_space: bytes[0],
            bit_width: bytes[1],
            bit_offset: bytes[2],
            access_size: bytes[3],
            address: u64::from_le_bytes([
                bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
            ]),
        })
    }

    /// Returns the 16-bit I/O port address when this GAS targets System I/O space.
    pub fn io_port(self) -> Option<u16> {
        if self.address_space == GAS_SPACE_SYSTEM_IO && self.address != 0 {
            u16::try_from(self.address).ok()
        } else {
            None
        }
    }
}

/// Decoded power-management fields from the ACPI `FADT` (`"FACP"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fadt {
    pub preferred_pm_profile: u8,
    pub dsdt_addr: u64,
    pub pm1a_cnt_blk: u16,
    pub pm1b_cnt_blk: Option<u16>,
    pub century: u8,
    pub flags: u32,
    pub reset_reg: Option<GenericAddress>,
    pub reset_value: u8,
}

/// Decoded `\_S5` sleep-type values (`SLP_TYPa`, `SLP_TYPb`) from DSDT AML.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S5SleepType {
    pub slp_typa: u8,
    pub slp_typb: u8,
}

/// Combined ACPI power-off, S3 suspend, and reset configuration ready for the architecture layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpiPowerInfo {
    pub pm1a_cnt_blk: u16,
    pub pm1b_cnt_blk: Option<u16>,
    pub s5: Option<S5SleepType>,
    pub s3: Option<S5SleepType>,
    pub reset_io_port: Option<u16>,
    pub reset_value: u8,
}

impl AcpiPowerInfo {
    /// Combines validated [`Fadt`] fields and optional parsed [`S5SleepType`] (with `s3: None`).
    pub fn from_fadt(fadt: Fadt, s5: Option<S5SleepType>) -> Self {
        Self::with_sleep_states(fadt, s5, None)
    }

    /// Combines validated [`Fadt`] fields with optional parsed `_S5_` and `_S3_` sleep states.
    pub fn with_sleep_states(fadt: Fadt, s5: Option<S5SleepType>, s3: Option<S5SleepType>) -> Self {
        let reset_io_port = fadt.reset_reg.and_then(GenericAddress::io_port);
        Self {
            pm1a_cnt_blk: fadt.pm1a_cnt_blk,
            pm1b_cnt_blk: fadt.pm1b_cnt_blk,
            s5,
            s3,
            reset_io_port,
            reset_value: fadt.reset_value,
        }
    }

    /// Computes the 16-bit `PM1a_CNT` write value (`(SLP_TYPa << 10) | SLP_EN`) for S5 soft-off.
    pub const fn pm1a_s5_command(self) -> Option<u16> {
        let Some(s5) = self.s5 else {
            return None;
        };
        if self.pm1a_cnt_blk == 0 {
            return None;
        }
        Some((((s5.slp_typa & 0x07) as u16) << 10) | PM1_CNT_SLP_EN)
    }

    /// Computes the optional 16-bit `PM1b_CNT` write value (`(SLP_TYPb << 10) | SLP_EN`) for S5.
    pub const fn pm1b_s5_command(self) -> Option<u16> {
        let (Some(s5), Some(port)) = (self.s5, self.pm1b_cnt_blk) else {
            return None;
        };
        if port == 0 {
            return None;
        }
        Some((((s5.slp_typb & 0x07) as u16) << 10) | PM1_CNT_SLP_EN)
    }

    /// Computes the 16-bit `PM1a_CNT` write value (`(SLP_TYPa << 10) | SLP_EN`) for S3 suspend.
    pub const fn pm1a_s3_command(self) -> Option<u16> {
        let Some(s3) = self.s3 else {
            return None;
        };
        if self.pm1a_cnt_blk == 0 {
            return None;
        }
        Some((((s3.slp_typa & 0x07) as u16) << 10) | PM1_CNT_SLP_EN)
    }

    /// Computes the optional 16-bit `PM1b_CNT` write value (`(SLP_TYPb << 10) | SLP_EN`) for S3.
    pub const fn pm1b_s3_command(self) -> Option<u16> {
        let (Some(s3), Some(port)) = (self.s3, self.pm1b_cnt_blk) else {
            return None;
        };
        if port == 0 {
            return None;
        }
        Some((((s3.slp_typb & 0x07) as u16) << 10) | PM1_CNT_SLP_EN)
    }
}

/// Validates and parses an ACPI `FADT` (`"FACP"`) table.
pub fn parse_fadt(bytes: &[u8]) -> Result<Fadt, AcpiError> {
    let header = validate_sdt(bytes)?;
    if &header.signature != b"FACP" {
        return Err(AcpiError::InvalidSignature);
    }
    let total = header.length as usize;
    if total < FADT_MIN_LEN {
        return Err(AcpiError::InvalidLength);
    }

    let dsdt32 = u64::from(u32::from_le_bytes([
        bytes[40], bytes[41], bytes[42], bytes[43],
    ]));
    let preferred_pm_profile = bytes[45];
    let x_dsdt = if total >= FADT_X_DSDT_LEN {
        u64::from_le_bytes([
            bytes[140], bytes[141], bytes[142], bytes[143], bytes[144], bytes[145], bytes[146],
            bytes[147],
        ])
    } else {
        0
    };
    let dsdt_addr = if x_dsdt != 0 { x_dsdt } else { dsdt32 };

    let pm1a_legacy = u32::from_le_bytes([bytes[64], bytes[65], bytes[66], bytes[67]]);
    let pm1b_legacy = u32::from_le_bytes([bytes[68], bytes[69], bytes[70], bytes[71]]);

    let pm1a_ext = if total >= FADT_X_PM1A_CNT_LEN {
        GenericAddress::decode(&bytes[172..184])
            .ok()
            .and_then(GenericAddress::io_port)
    } else {
        None
    };
    let pm1b_ext = if total >= FADT_X_PM1B_CNT_LEN {
        GenericAddress::decode(&bytes[184..196])
            .ok()
            .and_then(GenericAddress::io_port)
    } else {
        None
    };

    let pm1a_cnt_blk = pm1a_ext
        .or_else(|| {
            (pm1a_legacy != 0)
                .then(|| u16::try_from(pm1a_legacy).ok())
                .flatten()
        })
        .ok_or(AcpiError::MalformedRecord)?;

    let pm1b_cnt_blk = pm1b_ext.or_else(|| {
        (pm1b_legacy != 0)
            .then(|| u16::try_from(pm1b_legacy).ok())
            .flatten()
    });

    let century = bytes[108];
    let flags = u32::from_le_bytes([bytes[112], bytes[113], bytes[114], bytes[115]]);

    let (reset_reg, reset_value) = if total >= FADT_RESET_LEN {
        let gas = GenericAddress::decode(&bytes[116..128])?;
        let val = bytes[128];
        let enabled = (flags & FADT_FLAG_RESET_REG_SUP) != 0 && gas.address != 0;
        (enabled.then_some(gas), val)
    } else {
        (None, 0)
    };

    Ok(Fadt {
        preferred_pm_profile,
        dsdt_addr,
        pm1a_cnt_blk,
        pm1b_cnt_blk,
        century,
        flags,
        reset_reg,
        reset_value,
    })
}

/// Validates a `DSDT` table and extracts the `\_S5` sleep-type package from its AML bytecode.
pub fn parse_dsdt_s5(bytes: &[u8]) -> Result<S5SleepType, AcpiError> {
    let header = validate_sdt(bytes)?;
    if &header.signature != b"DSDT" {
        return Err(AcpiError::InvalidSignature);
    }
    let aml = &bytes[SDT_HEADER_LEN..header.length as usize];
    parse_aml_s5(aml)
}

/// Validates a `DSDT` table and extracts the `\_S3` sleep-type package from its AML bytecode.
pub fn parse_dsdt_s3(bytes: &[u8]) -> Result<S5SleepType, AcpiError> {
    let header = validate_sdt(bytes)?;
    if &header.signature != b"DSDT" {
        return Err(AcpiError::InvalidSignature);
    }
    let aml = &bytes[SDT_HEADER_LEN..header.length as usize];
    parse_aml_s3(aml)
}

/// Evaluates or scans an AML bytecode stream for `\_S5_` (`Name` or `Method`), falling back
/// to the legacy package scanner if structured parsing did not locate it.
pub fn parse_aml_s5(aml: &[u8]) -> Result<S5SleepType, AcpiError> {
    if let Some(s5) = AmlNamespace::parse_aml(aml).evaluate_sleep_state(b"_S5_") {
        return Ok(s5);
    }
    scan_aml_sleep_legacy(aml, b"_S5_")
}

/// Evaluates or scans an AML bytecode stream for `\_S3_` (`Name` or `Method`), falling back
/// to the legacy package scanner if structured parsing did not locate it.
pub fn parse_aml_s3(aml: &[u8]) -> Result<S5SleepType, AcpiError> {
    if let Some(s3) = AmlNamespace::parse_aml(aml).evaluate_sleep_state(b"_S3_") {
        return Ok(s3);
    }
    scan_aml_sleep_legacy(aml, b"_S3_")
}

fn scan_aml_sleep_legacy(aml: &[u8], tag: &[u8; 4]) -> Result<S5SleepType, AcpiError> {
    let mut i = 0usize;
    while i + 4 <= aml.len() {
        if &aml[i..i + 4] == tag {
            // Confirm this sleep object belongs to a NameOp (`0x08 _Sx_` or `0x08 0x5C _Sx_`).
            let has_name_op = (i >= 1 && aml[i - 1] == 0x08)
                || (i >= 2 && aml[i - 2] == 0x08 && aml[i - 1] == 0x5c);
            if has_name_op && let Some(s) = decode_s5_package(&aml[i + 4..]) {
                return Ok(s);
            }
        }
        i += 1;
    }
    Err(AcpiError::MalformedRecord)
}

fn decode_s5_package(rest: &[u8]) -> Option<S5SleepType> {
    // Must begin with AML PackageOp (`0x12`).
    if *rest.first()? != 0x12 {
        return None;
    }
    let (pkg_len_bytes, pkg_total) = decode_pkg_length(&rest[1..])?;
    let pkg_end = 1usize.checked_add(pkg_total)?;
    if pkg_end > rest.len() {
        return None;
    }
    let mut cursor = 1 + pkg_len_bytes;
    if cursor >= pkg_end {
        return None;
    }
    let num_elements = rest[cursor];
    cursor += 1;
    if num_elements < 1 {
        return None;
    }
    let (slp_typa, next) = decode_aml_integer(rest, cursor, pkg_end)?;
    if slp_typa > 7 {
        return None;
    }
    let slp_typb = if num_elements >= 2 && next < pkg_end {
        let (val, _) = decode_aml_integer(rest, next, pkg_end)?;
        if val > 7 {
            return None;
        }
        val
    } else {
        slp_typa
    };
    Some(S5SleepType { slp_typa, slp_typb })
}

/// Decodes an ACPI AML `PkgLength` field, returning `(header_bytes, total_pkg_bytes)`.
fn decode_pkg_length(bytes: &[u8]) -> Option<(usize, usize)> {
    let lead = *bytes.first()?;
    let extra = usize::from((lead >> 6) & 0x03);
    if bytes.len() < 1 + extra {
        return None;
    }
    let total = if extra == 0 {
        usize::from(lead & 0x3f)
    } else {
        let mut len = usize::from(lead & 0x0f);
        for idx in 0..extra {
            len |= usize::from(bytes[1 + idx]) << (4 + idx * 8);
        }
        len
    };
    if total < 1 + extra {
        return None;
    }
    Some((1 + extra, total))
}

fn decode_aml_integer(buf: &[u8], offset: usize, limit: usize) -> Option<(u8, usize)> {
    if offset >= limit {
        return None;
    }
    match buf[offset] {
        // ZeroOp / OneOp
        0x00 => Some((0, offset + 1)),
        0x01 => Some((1, offset + 1)),
        // BytePrefix
        0x0a => {
            if offset + 2 > limit {
                return None;
            }
            Some((buf[offset + 1], offset + 2))
        }
        // WordPrefix
        0x0b => {
            if offset + 3 > limit {
                return None;
            }
            Some((buf[offset + 1], offset + 3))
        }
        // DWordPrefix
        0x0c => {
            if offset + 5 > limit {
                return None;
            }
            Some((buf[offset + 1], offset + 5))
        }
        // QWordPrefix
        0x0e => {
            if offset + 9 > limit {
                return None;
            }
            Some((buf[offset + 1], offset + 9))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};

    fn finalize_sdt(mut table: Vec<u8>) -> Vec<u8> {
        let len = table.len() as u32;
        table[4..8].copy_from_slice(&len.to_le_bytes());
        table[9] = 0;
        let sum = table.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        table[9] = 0u8.wrapping_sub(sum);
        table
    }

    #[test]
    fn parses_q35_fadt_with_x_dsdt_and_reset_reg() {
        let mut fadt = vec![0u8; 244];
        fadt[0..4].copy_from_slice(b"FACP");
        fadt[8] = 3; // ACPI 2.0+ revision
        // 32-bit DSDT at 40..44, PM profile at 45 (1=Desktop), overridden by 64-bit X_DSDT at 140..148
        fadt[40..44].copy_from_slice(&0x3fe0_0000u32.to_le_bytes());
        fadt[45] = 1;
        fadt[140..148].copy_from_slice(&0x0000_0000_7ff0_1000u64.to_le_bytes());
        // PM1a_CNT_BLK = 0x0604 (Q35 ICH9)
        fadt[64..68].copy_from_slice(&0x0604u32.to_le_bytes());
        // Century = 0x32
        fadt[108] = 0x32;
        // Flags: RESET_REG_SUP
        fadt[112..116].copy_from_slice(&FADT_FLAG_RESET_REG_SUP.to_le_bytes());
        // ResetReg GAS: System I/O port 0xCF9, reset value 0x06
        fadt[116] = GAS_SPACE_SYSTEM_IO;
        fadt[117] = 8;
        fadt[120..128].copy_from_slice(&0x0cf9u64.to_le_bytes());
        fadt[128] = 0x06;
        let fadt = finalize_sdt(fadt);

        let parsed = parse_fadt(&fadt).unwrap();
        assert_eq!(parsed.preferred_pm_profile, 1);
        assert_eq!(parsed.dsdt_addr, 0x7ff0_1000);
        assert_eq!(parsed.pm1a_cnt_blk, 0x0604);
        assert_eq!(parsed.pm1b_cnt_blk, None);
        assert_eq!(parsed.century, 0x32);
        assert_eq!(parsed.reset_reg.unwrap().io_port(), Some(0x0cf9));
        assert_eq!(parsed.reset_value, 0x06);

        let info = AcpiPowerInfo::from_fadt(
            parsed,
            Some(S5SleepType {
                slp_typa: 5,
                slp_typb: 0,
            }),
        );
        assert_eq!(info.pm1a_s5_command(), Some((5 << 10) | PM1_CNT_SLP_EN));
        assert_eq!(info.pm1b_s5_command(), None);
        assert_eq!(info.reset_io_port, Some(0x0cf9));
    }

    #[test]
    fn parses_dsdt_s5_with_root_prefix_and_byte_prefix() {
        // QEMU Q35 style: Name(\_S5_, Package(0x04) { 0x00, 0x00, 0x00, 0x00 })
        let mut dsdt_q35 = vec![0u8; SDT_HEADER_LEN];
        dsdt_q35[0..4].copy_from_slice(b"DSDT");
        dsdt_q35.extend_from_slice(&[
            0x10, 0x04, // unrelated ScopeOp prefix bytes
            0x08, 0x5c, b'_', b'S', b'5', b'_', // NameOp, '\', "_S5_"
            0x12, 0x06, 0x04, 0x00, 0x00, 0x00, 0x00, // Package(4){0, 0, 0, 0}
        ]);
        let dsdt_q35 = finalize_sdt(dsdt_q35);
        assert_eq!(
            parse_dsdt_s5(&dsdt_q35),
            Ok(S5SleepType {
                slp_typa: 0,
                slp_typb: 0
            })
        );

        // PIIX4 / BytePrefix style: Name(_S5_, Package(0x04) { 0x05, 0x07, 0x00, 0x00 })
        let mut dsdt_piix = vec![0u8; SDT_HEADER_LEN];
        dsdt_piix[0..4].copy_from_slice(b"DSDT");
        dsdt_piix.extend_from_slice(&[
            0x08, b'_', b'S', b'5', b'_', 0x12, 0x08, 0x04, 0x0a, 0x05, 0x0a, 0x07, 0x00, 0x00,
        ]);
        let dsdt_piix = finalize_sdt(dsdt_piix);
        assert_eq!(
            parse_dsdt_s5(&dsdt_piix),
            Ok(S5SleepType {
                slp_typa: 5,
                slp_typb: 7
            })
        );

        // Missing `_S5_` or bad checksum rejected cleanly.
        let mut no_s5 = vec![0u8; SDT_HEADER_LEN];
        no_s5[0..4].copy_from_slice(b"DSDT");
        no_s5.extend_from_slice(b"NO_SLEEP_OBJECT");
        let mut bad_csum = finalize_sdt(no_s5.clone());
        assert_eq!(parse_dsdt_s5(&bad_csum), Err(AcpiError::MalformedRecord));
        bad_csum[9] ^= 1;
        assert_eq!(parse_dsdt_s5(&bad_csum), Err(AcpiError::InvalidChecksum));
    }

    #[test]
    fn parses_dsdt_s3_and_builds_s3_pm1_commands() {
        let mut dsdt = vec![0u8; SDT_HEADER_LEN];
        dsdt[0..4].copy_from_slice(b"DSDT");
        // Name(\_S3_, Package(4){ 1, 2, 0, 0 })
        dsdt.extend_from_slice(&[
            0x08, 0x5c, b'_', b'S', b'3', b'_', 0x12, 0x07, 0x04, 0x01, 0x0a, 0x02, 0x00, 0x00,
        ]);
        let dsdt = finalize_sdt(dsdt);
        let s3 = parse_dsdt_s3(&dsdt).unwrap();
        assert_eq!(
            s3,
            S5SleepType {
                slp_typa: 1,
                slp_typb: 2,
            }
        );

        let fadt = Fadt {
            preferred_pm_profile: 2,
            dsdt_addr: 0x1000,
            pm1a_cnt_blk: 0x0604,
            pm1b_cnt_blk: Some(0x0608),
            century: 0,
            flags: 0,
            reset_reg: None,
            reset_value: 0,
        };
        let info = AcpiPowerInfo::with_sleep_states(
            fadt,
            Some(S5SleepType {
                slp_typa: 5,
                slp_typb: 0,
            }),
            Some(s3),
        );
        assert_eq!(info.pm1a_s3_command(), Some((1 << 10) | PM1_CNT_SLP_EN));
        assert_eq!(info.pm1b_s3_command(), Some((2 << 10) | PM1_CNT_SLP_EN));

        // Method-defined `_S3_` is also evaluated cleanly via AML interpreter.
        let method_aml = [
            0x14, 0x0E, b'_', b'S', b'3', b'_', 0x00, 0xA4, 0x12, 0x06, 0x02, 0x0A, 0x03, 0x0A,
            0x04,
        ];
        assert_eq!(
            parse_aml_s3(&method_aml),
            Ok(S5SleepType {
                slp_typa: 3,
                slp_typb: 4,
            })
        );
    }
}
