// SPDX-License-Identifier: Apache-2.0
//! Integration and cryptographic tamper tests for `EncryptedBlockDevice` + `RusticFS`.

use rustic_rusticfs::{
    BLOCK_SIZE, BlockDevice, EncryptedBlockDevice, Error, MemoryBlockDevice, RusticFs,
};

const MASTER_KEY: [u8; 32] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
    0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90,
];
const WRONG_KEY: [u8; 32] = [0x55; 32];
const VOLUME_SALT: [u8; 32] = [0x9a; 32];
const SECRET_PAYLOAD: &[u8] = b"RUSTIC_SECRET_PLAINTEXT_MUST_NEVER_APPEAR_ON_DISK_0123456789";

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn encrypted_rusticfs_persistence_snapshots_and_zero_plaintext_leakage() {
    let raw = MemoryBlockDevice::new(512);
    let enc = EncryptedBlockDevice::format(raw, &MASTER_KEY, VOLUME_SALT).unwrap();
    let logical_blocks = enc.block_count();
    assert!((400..512).contains(&logical_blocks));

    let mut fs = RusticFs::format(enc, logical_blocks).unwrap();
    fs.mkdir("/vault", 1).unwrap();
    fs.create_file("/vault/secret.txt", 2).unwrap();
    fs.write_at("/vault/secret.txt", 0, SECRET_PAYLOAD, 3)
        .unwrap();
    fs.snapshot_create("snap-v1", 4).unwrap();
    fs.truncate("/vault/secret.txt", 0, 5).unwrap();
    fs.write_at("/vault/secret.txt", 0, b"MODIFIED_AFTER_SNAP", 5)
        .unwrap();
    fs.sync().unwrap();

    // Unwrap physical device and prove plaintext NEVER appears anywhere in raw blocks.
    let raw_after = fs.into_device().into_inner();
    assert!(
        EncryptedBlockDevice::<MemoryBlockDevice>::is_encrypted_header(
            raw_after.block_bytes(0).unwrap()
        )
    );
    for phys in 0..raw_after.block_count() {
        let blk = raw_after.block_bytes(phys).unwrap();
        assert!(
            !contains_subslice(blk, SECRET_PAYLOAD),
            "plaintext leaked in physical block {phys}"
        );
        assert!(
            !contains_subslice(blk, b"MODIFIED_AFTER_SNAP"),
            "updated plaintext leaked in physical block {phys}"
        );
    }

    // Wrong master key must fail immediately on open.
    assert_eq!(
        EncryptedBlockDevice::open(raw_after.clone(), &WRONG_KEY).unwrap_err(),
        Error::Corrupt
    );

    // Correct key remounts cleanly, passes full fsck, and restores CoW snapshot!
    let reopened = EncryptedBlockDevice::open(raw_after, &MASTER_KEY).unwrap();
    let mut fs2 = RusticFs::mount(reopened).unwrap();
    let report = fs2.fsck().unwrap();
    assert_eq!(report.snapshots_checked, 1);

    let mut buf = [0u8; 64];
    let n = fs2.read_at("/vault/secret.txt", 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"MODIFIED_AFTER_SNAP");

    fs2.snapshot_rollback("snap-v1", 6).unwrap();
    fs2.sync().unwrap();
    let mut restored = [0u8; 128];
    let n2 = fs2.read_at("/vault/secret.txt", 0, &mut restored).unwrap();
    assert_eq!(&restored[..n2], SECRET_PAYLOAD);
}

#[test]
fn encrypted_volume_rejects_ciphertext_tag_header_tamper_and_block_swap() {
    let raw = MemoryBlockDevice::new(300);
    let mut enc = EncryptedBlockDevice::format(raw, &MASTER_KEY, VOLUME_SALT).unwrap();

    let mut blk_a = [0u8; BLOCK_SIZE];
    blk_a[..16].copy_from_slice(b"BLOCK_ALPHA_DATA");
    let mut blk_b = [0u8; BLOCK_SIZE];
    blk_b[..16].copy_from_slice(b"BLOCK_BETA_DATA!");

    enc.write_block(10, &blk_a).unwrap();
    enc.write_block(11, &blk_b).unwrap();
    enc.flush().unwrap();

    // Verify clean reads first.
    let mut out = [0u8; BLOCK_SIZE];
    enc.read_block(10, &mut out).unwrap();
    assert_eq!(out, blk_a);

    // 1. Overwriting block 10 with identical plaintext MUST yield a distinct ciphertext (no nonce reuse).
    let (tag_phys_10, _slot_10, data_phys_10) = enc.map_block(10).unwrap();
    let ct_before = *enc.inner().block_bytes(data_phys_10).unwrap();
    enc.write_block(10, &blk_a).unwrap();
    let ct_after = *enc.inner().block_bytes(data_phys_10).unwrap();
    assert_ne!(ct_before, ct_after, "nonce must advance on overwrite");

    // 2. Single-bit flip in ciphertext data block -> Error::Corrupt.
    let mut enc_ct_tamper = enc.clone();
    enc_ct_tamper
        .inner_mut()
        .block_bytes_mut(data_phys_10)
        .unwrap()[123] ^= 0x01;
    assert_eq!(enc_ct_tamper.read_block(10, &mut out), Err(Error::Corrupt));

    // 3. Single-bit flip in Poly1305 tag block -> Error::Corrupt.
    let mut enc_tag_tamper = enc.clone();
    enc_tag_tamper
        .inner_mut()
        .block_bytes_mut(tag_phys_10)
        .unwrap()[10 * 32 + 20] ^= 0x80;
    assert_eq!(enc_tag_tamper.read_block(10, &mut out), Err(Error::Corrupt));

    // 4. Single-bit flip in volume header -> open() rejects with Error::Corrupt.
    let mut raw_hdr_tamper = enc.inner().clone();
    raw_hdr_tamper.block_bytes_mut(0).unwrap()[16] ^= 0x01;
    assert_eq!(
        EncryptedBlockDevice::open(raw_hdr_tamper, &MASTER_KEY).unwrap_err(),
        Error::Corrupt
    );

    // 5. Block-swap attack (moving valid ciphertext + tag from block 11 into block 10) -> Error::Corrupt.
    let (_, slot_10, data_phys_10) = enc.map_block(10).unwrap();
    let (tag_phys_11, slot_11, data_phys_11) = enc.map_block(11).unwrap();
    let mut enc_swap = enc.clone();
    let ct11 = *enc_swap.inner().block_bytes(data_phys_11).unwrap();
    let tag11_entry = enc_swap.inner().block_bytes(tag_phys_11).unwrap()
        [slot_11 * 32..slot_11 * 32 + 32]
        .to_vec();
    enc_swap
        .inner_mut()
        .block_bytes_mut(data_phys_10)
        .unwrap()
        .copy_from_slice(&ct11);
    enc_swap.inner_mut().block_bytes_mut(tag_phys_10).unwrap()[slot_10 * 32..slot_10 * 32 + 32]
        .copy_from_slice(&tag11_entry);
    assert_eq!(enc_swap.read_block(10, &mut out), Err(Error::Corrupt));
}
