// SPDX-License-Identifier: Apache-2.0
use rustic_kernel::acpi::{
    AcpiError, IoApicEntry, IsoEntry, LocalApicEntry, McfgEntry, RSDP_V1_LEN, RSDP_V2_LEN, Rsdp,
    SDT_HEADER_LEN, SdtHeader, parse_madt, parse_mcfg, parse_rsdp, parse_rsdt_entries,
    parse_xsdt_entries, sdt_header_unchecked, validate_sdt,
};

fn finalize_checksum(bytes: &mut [u8], checksum_offset: usize) {
    bytes[checksum_offset] = 0;
    let sum = bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    bytes[checksum_offset] = 0u8.wrapping_sub(sum);
}

fn build_rsdp_v1(rsdt_addr: u32) -> Vec<u8> {
    let mut buf = vec![0u8; RSDP_V1_LEN];
    buf[0..8].copy_from_slice(b"RSD PTR ");
    buf[9..15].copy_from_slice(b"RUSTIC");
    buf[15] = 0;
    buf[16..20].copy_from_slice(&rsdt_addr.to_le_bytes());
    finalize_checksum(&mut buf, 8);
    buf
}

fn build_rsdp_v2(rsdt_addr: u32, xsdt_addr: u64) -> Vec<u8> {
    let mut buf = vec![0u8; RSDP_V2_LEN];
    buf[0..8].copy_from_slice(b"RSD PTR ");
    buf[9..15].copy_from_slice(b"RUSTIC");
    buf[15] = 2;
    buf[16..20].copy_from_slice(&rsdt_addr.to_le_bytes());
    finalize_checksum(&mut buf[..RSDP_V1_LEN], 8);
    buf[20..24].copy_from_slice(&(RSDP_V2_LEN as u32).to_le_bytes());
    buf[24..32].copy_from_slice(&xsdt_addr.to_le_bytes());
    finalize_checksum(&mut buf, 32);
    buf
}

fn build_sdt(signature: &[u8; 4], revision: u8, payload: &[u8]) -> Vec<u8> {
    let length = SDT_HEADER_LEN + payload.len();
    let mut buf = vec![0u8; length];
    buf[0..4].copy_from_slice(signature);
    buf[4..8].copy_from_slice(&(length as u32).to_le_bytes());
    buf[8] = revision;
    buf[10..16].copy_from_slice(b"RUSTIC");
    buf[16..24].copy_from_slice(b"TESTTBL ");
    buf[SDT_HEADER_LEN..].copy_from_slice(payload);
    finalize_checksum(&mut buf, 9);
    buf
}

#[test]
fn rsdp_v1_and_v2_valid_and_error_cases() {
    let v1 = build_rsdp_v1(0x07fe_0000);
    assert_eq!(
        parse_rsdp(&v1),
        Ok(Rsdp {
            revision: 0,
            rsdt_addr: 0x07fe_0000,
            xsdt_addr: None,
        })
    );

    let v2 = build_rsdp_v2(0x07fe_0000, 0x0000_0001_2345_6000);
    assert_eq!(
        parse_rsdp(&v2),
        Ok(Rsdp {
            revision: 2,
            rsdt_addr: 0x07fe_0000,
            xsdt_addr: Some(0x0000_0001_2345_6000),
        })
    );

    let v2_zero_xsdt = build_rsdp_v2(0x07fe_0000, 0);
    assert_eq!(
        parse_rsdp(&v2_zero_xsdt),
        Ok(Rsdp {
            revision: 2,
            rsdt_addr: 0x07fe_0000,
            xsdt_addr: None,
        })
    );

    // Too short for v1 or v2
    assert_eq!(parse_rsdp(&v1[..19]), Err(AcpiError::TooShort));
    assert_eq!(parse_rsdp(&v2[..20]), Err(AcpiError::TooShort));
    assert_eq!(parse_rsdp(&v2[..35]), Err(AcpiError::TooShort));

    // Invalid signature
    let mut bad_sig = v1.clone();
    bad_sig[0] = b'X';
    finalize_checksum(&mut bad_sig, 8);
    assert_eq!(parse_rsdp(&bad_sig), Err(AcpiError::InvalidSignature));

    // Bad v1 checksum
    let mut bad_v1_sum = v1.clone();
    bad_v1_sum[10] ^= 0x01;
    assert_eq!(parse_rsdp(&bad_v1_sum), Err(AcpiError::InvalidChecksum));

    // Bad v2 extended checksum (v1 checksum remains valid)
    let mut bad_v2_sum = v2.clone();
    bad_v2_sum[25] ^= 0x01;
    assert_eq!(parse_rsdp(&bad_v2_sum), Err(AcpiError::InvalidChecksum));

    // v2 declared length < 36
    let mut bad_v2_len = v2.clone();
    bad_v2_len[20..24].copy_from_slice(&28u32.to_le_bytes());
    finalize_checksum(&mut bad_v2_len, 32);
    assert_eq!(parse_rsdp(&bad_v2_len), Err(AcpiError::InvalidLength));

    // v2 declared length larger than slice
    let mut short_v2_buf = v2.clone();
    short_v2_buf[20..24].copy_from_slice(&40u32.to_le_bytes());
    assert_eq!(parse_rsdp(&short_v2_buf), Err(AcpiError::TooShort));
}

#[test]
fn sdt_validation_rsdt_and_xsdt_entries() {
    let mut rsdt_payload = Vec::new();
    rsdt_payload.extend_from_slice(&0x07fe_1000u32.to_le_bytes());
    rsdt_payload.extend_from_slice(&0x07fe_2000u32.to_le_bytes());
    let rsdt = build_sdt(b"RSDT", 1, &rsdt_payload);
    assert_eq!(
        sdt_header_unchecked(&rsdt[..SDT_HEADER_LEN]),
        Ok(SdtHeader {
            signature: *b"RSDT",
            length: (SDT_HEADER_LEN + 8) as u32,
            revision: 1,
        })
    );
    assert_eq!(
        validate_sdt(&rsdt),
        Ok(SdtHeader {
            signature: *b"RSDT",
            length: (SDT_HEADER_LEN + 8) as u32,
            revision: 1,
        })
    );
    assert_eq!(
        parse_rsdt_entries(&rsdt),
        Ok(vec![0x07fe_1000, 0x07fe_2000])
    );
    assert_eq!(parse_xsdt_entries(&rsdt), Err(AcpiError::InvalidSignature));

    let mut xsdt_payload = Vec::new();
    xsdt_payload.extend_from_slice(&0x0000_0001_0000_1000u64.to_le_bytes());
    xsdt_payload.extend_from_slice(&0x0000_0002_0000_2000u64.to_le_bytes());
    let xsdt = build_sdt(b"XSDT", 1, &xsdt_payload);
    assert_eq!(
        parse_xsdt_entries(&xsdt),
        Ok(vec![0x0000_0001_0000_1000, 0x0000_0002_0000_2000])
    );
    assert_eq!(parse_rsdt_entries(&xsdt), Err(AcpiError::InvalidSignature));

    // Trailing bytes beyond declared length are ignored safely
    let mut padded = xsdt.clone();
    padded.extend_from_slice(&[0xaa; 16]);
    assert_eq!(
        parse_xsdt_entries(&padded),
        Ok(vec![0x0000_0001_0000_1000, 0x0000_0002_0000_2000])
    );

    // Corrupted checksum
    let mut bad_sum = xsdt.clone();
    bad_sum[SDT_HEADER_LEN] ^= 0x80;
    assert_eq!(validate_sdt(&bad_sum), Err(AcpiError::InvalidChecksum));

    // Truncated slice
    assert_eq!(
        validate_sdt(&xsdt[..xsdt.len() - 1]),
        Err(AcpiError::TooShort)
    );
    assert_eq!(validate_sdt(&xsdt[..20]), Err(AcpiError::TooShort));

    // Length < 36
    let mut bad_len = vec![0u8; SDT_HEADER_LEN];
    bad_len[0..4].copy_from_slice(b"XSDT");
    bad_len[4..8].copy_from_slice(&32u32.to_le_bytes());
    finalize_checksum(&mut bad_len, 9);
    assert_eq!(validate_sdt(&bad_len), Err(AcpiError::InvalidLength));

    // Non-multiple entry lengths
    let misaligned_rsdt = build_sdt(b"RSDT", 1, &[1, 2, 3]);
    assert_eq!(
        parse_rsdt_entries(&misaligned_rsdt),
        Err(AcpiError::InvalidLength)
    );
    let misaligned_xsdt = build_sdt(b"XSDT", 1, &[1, 2, 3, 4]);
    assert_eq!(
        parse_xsdt_entries(&misaligned_xsdt),
        Err(AcpiError::InvalidLength)
    );
}

#[test]
fn madt_parses_lapic_ioapic_iso_64bit_override_and_skips_unknown() {
    let mut payload = Vec::new();
    // 32-bit LAPIC address and PCAT_COMPAT flags
    payload.extend_from_slice(&0xfee0_0000u32.to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes());

    // Type 0: Local APIC #0 (enabled)
    payload.extend_from_slice(&[0, 8, 0, 0, 1, 0, 0, 0]);
    // Type 0: Local APIC #1 (online capable only)
    payload.extend_from_slice(&[0, 8, 1, 2, 2, 0, 0, 0]);
    // Type 1: I/O APIC
    payload.extend_from_slice(&[1, 12, 4, 0]);
    payload.extend_from_slice(&0xfec0_0000u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    // Type 2: Interrupt Source Override (IRQ0 -> GSI 2)
    payload.extend_from_slice(&[2, 10, 0, 0]);
    payload.extend_from_slice(&2u32.to_le_bytes());
    payload.extend_from_slice(&0x0005u16.to_le_bytes());
    // Unknown record type 4 (Local APIC NMI, length 6) -> safely skipped
    payload.extend_from_slice(&[4, 6, 0xff, 0x05, 0x00, 0x01]);
    // Type 5: 64-bit Local APIC Address Override
    payload.extend_from_slice(&[5, 12, 0, 0]);
    payload.extend_from_slice(&0x0000_000f_fee0_0000u64.to_le_bytes());

    let madt_bytes = build_sdt(b"APIC", 4, &payload);
    let madt = parse_madt(&madt_bytes).unwrap();
    assert_eq!(madt.lapic_address, 0x0000_000f_fee0_0000);
    assert_eq!(madt.flags, 1);
    assert_eq!(
        madt.local_apics,
        vec![
            LocalApicEntry {
                processor_id: 0,
                apic_id: 0,
                flags: 1,
            },
            LocalApicEntry {
                processor_id: 1,
                apic_id: 2,
                flags: 2,
            },
        ]
    );
    assert!(madt.local_apics[0].enabled());
    assert!(!madt.local_apics[1].enabled());
    assert!(madt.local_apics[1].online_capable());
    assert!(madt.local_apics[1].usable());
    assert_eq!(
        madt.io_apics,
        vec![IoApicEntry {
            id: 4,
            address: 0xfec0_0000,
            gsi_base: 0,
        }]
    );
    assert_eq!(
        madt.overrides,
        vec![IsoEntry {
            bus: 0,
            source: 0,
            gsi: 2,
            flags: 0x0005,
        }]
    );
}

#[test]
fn madt_rejects_zero_length_truncated_and_wrong_sized_records() {
    let base_header = [0x00, 0x00, 0xe0, 0xfe, 1, 0, 0, 0];

    // Wrong signature
    let wrong_sig = build_sdt(b"MCFG", 1, &base_header);
    assert_eq!(parse_madt(&wrong_sig), Err(AcpiError::InvalidSignature));

    // Payload shorter than 8-byte MADT header extension
    let short_madt = build_sdt(b"APIC", 1, &[0; 4]);
    assert_eq!(parse_madt(&short_madt), Err(AcpiError::InvalidLength));

    // Zero-length record (must not infinite loop)
    let mut zero_len = base_header.to_vec();
    zero_len.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(
        parse_madt(&build_sdt(b"APIC", 1, &zero_len)),
        Err(AcpiError::MalformedRecord)
    );

    // Record length 1 (< 2 header bytes)
    let mut len_one = base_header.to_vec();
    len_one.extend_from_slice(&[9, 1]);
    assert_eq!(
        parse_madt(&build_sdt(b"APIC", 1, &len_one)),
        Err(AcpiError::MalformedRecord)
    );

    // Record length exceeds table end
    let mut truncated = base_header.to_vec();
    truncated.extend_from_slice(&[0, 8, 0, 0, 1]);
    assert_eq!(
        parse_madt(&build_sdt(b"APIC", 1, &truncated)),
        Err(AcpiError::MalformedRecord)
    );

    // Single trailing byte without length field
    let mut trailing_byte = base_header.to_vec();
    trailing_byte.push(4);
    assert_eq!(
        parse_madt(&build_sdt(b"APIC", 1, &trailing_byte)),
        Err(AcpiError::MalformedRecord)
    );

    // Known record type with wrong length (Local APIC length 6 instead of 8)
    let mut bad_lapic_len = base_header.to_vec();
    bad_lapic_len.extend_from_slice(&[0, 6, 0, 0, 1, 0]);
    assert_eq!(
        parse_madt(&build_sdt(b"APIC", 1, &bad_lapic_len)),
        Err(AcpiError::MalformedRecord)
    );

    // Known record type 5 with wrong length (8 instead of 12)
    let mut bad_override_len = base_header.to_vec();
    bad_override_len.extend_from_slice(&[5, 8, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        parse_madt(&build_sdt(b"APIC", 1, &bad_override_len)),
        Err(AcpiError::MalformedRecord)
    );
}

#[test]
fn mcfg_parses_multiple_segments_and_rejects_malformed() {
    let mut payload = vec![0u8; 8]; // 8 reserved bytes (offsets 36..44)

    // Segment 0: buses 0..=255 at 0xb000_0000 (QEMU Q35)
    payload.extend_from_slice(&0x0000_0000_b000_0000u64.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.push(0);
    payload.push(255);
    payload.extend_from_slice(&0u32.to_le_bytes());

    // Segment 1: buses 4..=15 at 0x0000_0010_0000_0000
    payload.extend_from_slice(&0x0000_0010_0000_0000u64.to_le_bytes());
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.push(4);
    payload.push(15);
    payload.extend_from_slice(&0u32.to_le_bytes());

    let mcfg = build_sdt(b"MCFG", 1, &payload);
    assert_eq!(
        parse_mcfg(&mcfg),
        Ok(vec![
            McfgEntry {
                base_address: 0xb000_0000,
                segment_group: 0,
                start_bus: 0,
                end_bus: 255,
            },
            McfgEntry {
                base_address: 0x0000_0010_0000_0000,
                segment_group: 1,
                start_bus: 4,
                end_bus: 15,
            },
        ])
    );

    // Wrong signature
    assert_eq!(
        parse_mcfg(&build_sdt(b"APIC", 1, &payload)),
        Err(AcpiError::InvalidSignature)
    );

    // Shorter than 44 bytes
    assert_eq!(
        parse_mcfg(&build_sdt(b"MCFG", 1, &[0; 4])),
        Err(AcpiError::InvalidLength)
    );

    // Trailing partial entry
    let mut partial = payload.clone();
    partial.extend_from_slice(&[0; 8]);
    assert_eq!(
        parse_mcfg(&build_sdt(b"MCFG", 1, &partial)),
        Err(AcpiError::InvalidLength)
    );

    // Invalid bus range (start_bus > end_bus)
    let mut bad_bus = vec![0u8; 8];
    bad_bus.extend_from_slice(&0xb000_0000u64.to_le_bytes());
    bad_bus.extend_from_slice(&0u16.to_le_bytes());
    bad_bus.push(10);
    bad_bus.push(5);
    bad_bus.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        parse_mcfg(&build_sdt(b"MCFG", 1, &bad_bus)),
        Err(AcpiError::MalformedRecord)
    );
}
