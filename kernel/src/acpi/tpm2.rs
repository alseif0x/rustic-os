// SPDX-License-Identifier: Apache-2.0
//! Pure TCG ACPI `TPM2` table parser (`"TPM2"`, minimum 52 bytes).
//!
//! Operates strictly on validated byte slices with zero `unsafe` code (enforced
//! crate-wide by `#![forbid(unsafe_code)]` in `rustic_kernel`).

use super::{AcpiError, validate_sdt};

/// Minimum fixed length of an ACPI `TPM2` table (36-byte SDT header + 16-byte body).
pub const TPM2_MIN_LEN: usize = 52;

/// TCG ACPI `TPM2` start method: ACPI Start Method.
pub const TPM2_START_METHOD_ACPI: u32 = 2;
/// TCG ACPI `TPM2` start method: Memory Mapped I/O (TIS / FIFO).
pub const TPM2_START_METHOD_TIS: u32 = 6;
/// TCG ACPI `TPM2` start method: Command Response Buffer (CRB).
pub const TPM2_START_METHOD_CRB: u32 = 7;
/// TCG ACPI `TPM2` start method: Command Response Buffer with ACPI Start.
pub const TPM2_START_METHOD_CRB_ACPI: u32 = 8;

/// Parsed TCG ACPI `TPM2` table fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tpm2Table {
    /// Platform class (`0` = Client, `1` = Server).
    pub platform_class: u16,
    /// Physical base address of the CRB control area (or `0` for TIS).
    pub control_area_addr: u64,
    /// TCG start method identifier (`2` = ACPI, `6` = TIS, `7` = CRB, `8` = CRB+ACPI).
    pub start_method: u32,
}

/// Validates and parses an ACPI `TPM2` table from a raw byte slice.
pub fn parse_tpm2(bytes: &[u8]) -> Result<Tpm2Table, AcpiError> {
    let header = validate_sdt(bytes)?;
    if &header.signature != b"TPM2" {
        return Err(AcpiError::InvalidSignature);
    }
    let total = header.length as usize;
    if total < TPM2_MIN_LEN || bytes.len() < total {
        return Err(AcpiError::InvalidLength);
    }
    let platform_class = u16::from_le_bytes([bytes[36], bytes[37]]);
    let control_area_addr = u64::from_le_bytes([
        bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
    ]);
    let start_method = u32::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]);
    Ok(Tpm2Table {
        platform_class,
        control_area_addr,
        start_method,
    })
}

/// Returns the human-readable interface name for an ACPI `TPM2` start method code.
pub const fn start_method_name(method: u32) -> &'static str {
    match method {
        TPM2_START_METHOD_ACPI => "acpi",
        TPM2_START_METHOD_TIS => "tis",
        TPM2_START_METHOD_CRB => "crb",
        TPM2_START_METHOD_CRB_ACPI => "crb-acpi",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn build_tpm2_table(
        sig: &[u8; 4],
        len: usize,
        platform_class: u16,
        control_area_addr: u64,
        start_method: u32,
    ) -> Vec<u8> {
        let mut table = vec![0u8; len];
        table[0..4].copy_from_slice(sig);
        table[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        table[8] = 4; // TCG ACPI TPM2 revision 4
        if len >= TPM2_MIN_LEN {
            table[36..38].copy_from_slice(&platform_class.to_le_bytes());
            table[40..48].copy_from_slice(&control_area_addr.to_le_bytes());
            table[48..52].copy_from_slice(&start_method.to_le_bytes());
        }
        let sum = table.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        table[9] = 0u8.wrapping_sub(sum);
        table
    }

    #[test]
    fn parses_valid_crb_and_tis_tables() {
        let crb = build_tpm2_table(b"TPM2", 76, 0, 0xFED4_0040, TPM2_START_METHOD_CRB);
        let parsed_crb = parse_tpm2(&crb).unwrap();
        assert_eq!(
            parsed_crb,
            Tpm2Table {
                platform_class: 0,
                control_area_addr: 0xFED4_0040,
                start_method: TPM2_START_METHOD_CRB,
            }
        );
        assert_eq!(start_method_name(parsed_crb.start_method), "crb");

        let tis = build_tpm2_table(b"TPM2", TPM2_MIN_LEN, 1, 0, TPM2_START_METHOD_TIS);
        let parsed_tis = parse_tpm2(&tis).unwrap();
        assert_eq!(
            parsed_tis,
            Tpm2Table {
                platform_class: 1,
                control_area_addr: 0,
                start_method: TPM2_START_METHOD_TIS,
            }
        );
        assert_eq!(start_method_name(parsed_tis.start_method), "tis");
        assert_eq!(start_method_name(TPM2_START_METHOD_ACPI), "acpi");
        assert_eq!(start_method_name(TPM2_START_METHOD_CRB_ACPI), "crb-acpi");
        assert_eq!(start_method_name(99), "unknown");
    }

    #[test]
    fn rejects_invalid_signature_bad_checksum_and_short_table() {
        let wrong_sig = build_tpm2_table(b"FADT", TPM2_MIN_LEN, 0, 0, TPM2_START_METHOD_CRB);
        assert_eq!(parse_tpm2(&wrong_sig), Err(AcpiError::InvalidSignature));

        let mut bad_cksum = build_tpm2_table(b"TPM2", TPM2_MIN_LEN, 0, 0, TPM2_START_METHOD_CRB);
        bad_cksum[51] ^= 0x01;
        assert_eq!(parse_tpm2(&bad_cksum), Err(AcpiError::InvalidChecksum));

        let short_body = build_tpm2_table(b"TPM2", 48, 0, 0, TPM2_START_METHOD_CRB);
        assert_eq!(parse_tpm2(&short_body), Err(AcpiError::InvalidLength));

        assert_eq!(parse_tpm2(&[0u8; 20]), Err(AcpiError::TooShort));
    }
}
