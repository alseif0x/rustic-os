// SPDX-License-Identifier: Apache-2.0
//! Authenticated ChaCha20-Poly1305 + HKDF-SHA256 encrypted block-device wrapper for `RusticFS`.
//!
//! # On-Disk Layout (4 KiB physical blocks)
//! - Physical block `0`: Authenticated [`ENC_MAGIC`] (`"RFSENC01"`) volume header storing
//!   version, logical block count, 32-byte HKDF salt, and a 16-byte Poly1305 header tag.
//! - Physical blocks `1..`: Repeating groups of `129` blocks (`1` Tag/Nonce table block
//!   covering `128` ciphertext data blocks). Each 32-byte tag slot records:
//!   `(write_gen: u64, lba_check: u64, poly1305_tag: [u8; 16])`.
//!
//! # Cryptographic Properties
//! - Subkeys (`hdr_key`, `data_key`) are derived via RFC 5869 `HKDF-SHA256(salt, master_key)`.
//! - Every write to logical block `lba` increments that slot's 64-bit `write_gen` and binds
//!   `nonce = (lba as u32) || write_gen` and `aad = lba || write_gen || salt[0..16]`,
//!   guaranteeing zero `(key, nonce)` reuse across overwrites and preventing block-swap,
//!   cross-volume splice, and single-bit ciphertext/tag/header tampering attacks.

use rustic_crypto::{ChaCha20Poly1305, hkdf_expand, hkdf_extract};

use crate::block::{BLOCK_SIZE, BlockDevice};
use crate::error::Error;
use crate::format::MIN_BLOCKS;

/// 8-byte volume header magic identifying a RusticFS encrypted volume.
pub const ENC_MAGIC: [u8; 8] = *b"RFSENC01";
/// Encrypted volume layout version.
pub const ENC_VERSION: u32 = 1;
/// Number of 4 KiB ciphertext data blocks covered by one 4 KiB tag table block (`128 * 32 = 4096`).
pub const BLOCKS_PER_GROUP: u64 = 128;
/// Physical blocks per group (`1` tag block + `128` data blocks).
pub const PHYSICAL_GROUP_STRIDE: u64 = BLOCKS_PER_GROUP + 1;

const TAG_ENTRY_LEN: usize = 32;
const HEADER_NONCE: [u8; 12] = *b"RFSENC01HDR\0";
const HEADER_AAD_LEN: usize = 56;
const HEADER_TAG_OFF: usize = 56;
const HKDF_INFO_HDR: &[u8] = b"rusticfs-enc-v1-header";
const HKDF_INFO_DATA: &[u8] = b"rusticfs-enc-v1-data";
const HKDF_INFO_PASSPHRASE: &[u8] = b"rusticfs-vault-passphrase-v1";
const HKDF_INFO_SALT: &[u8] = b"rusticfs-vault-salt-v1";

/// Default iterated HKDF-SHA256 stretching rounds for passphrase-derived vault master keys.
pub const DEFAULT_PASSPHRASE_ROUNDS: u32 = 1024;

/// Derives a 32-byte master volume key from a UTF-8 passphrase and 32-byte salt using
/// iterated RFC 5869 `HKDF-SHA256` key stretching (`rounds >= 1`).
pub fn derive_passphrase_key(passphrase: &str, salt: &[u8; 32], rounds: u32) -> [u8; 32] {
    let iters = rounds.max(1);
    let mut prk = hkdf_extract(salt, passphrase.as_bytes());
    let mut acc = [0u8; 32];
    for r in 0..iters {
        let mut info = [0u8; 32];
        let tag_len = HKDF_INFO_PASSPHRASE.len().min(28);
        info[..tag_len].copy_from_slice(&HKDF_INFO_PASSPHRASE[..tag_len]);
        info[28..32].copy_from_slice(&r.to_le_bytes());
        let okm = hkdf_expand(&prk, &info, 32).expect("32-byte HKDF-SHA256 output");
        for (dst, src) in acc.iter_mut().zip(okm.iter()) {
            *dst ^= *src;
        }
        prk = hkdf_extract(&prk, &okm);
    }
    acc
}

/// Derives a deterministic 32-byte volume salt from caller-supplied seed bytes.
pub fn derive_vault_salt(seed: &[u8]) -> [u8; 32] {
    let prk = hkdf_extract(HKDF_INFO_SALT, seed);
    let okm = hkdf_expand(&prk, HKDF_INFO_SALT, 32).expect("32-byte HKDF-SHA256 output");
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&okm);
    salt
}

/// Authenticated ChaCha20-Poly1305 encrypted 4 KiB [`BlockDevice`] wrapper.
#[derive(Clone, Debug)]
pub struct EncryptedBlockDevice<D: BlockDevice> {
    inner: D,
    logical_blocks: u64,
    salt: [u8; 32],
    data_key: [u8; 32],
}

impl<D: BlockDevice> EncryptedBlockDevice<D> {
    /// Returns `true` if physical block 0 carries the [`ENC_MAGIC`] encrypted volume header.
    pub fn is_encrypted_header(block0: &[u8; BLOCK_SIZE]) -> bool {
        block0[..8] == ENC_MAGIC
    }

    /// Reads the 32-byte HKDF volume salt from physical block 0 after checking magic/version.
    pub fn read_header_salt(block0: &[u8; BLOCK_SIZE]) -> Result<[u8; 32], Error> {
        if block0[..8] != ENC_MAGIC {
            return Err(Error::Corrupt);
        }
        let version = u32::from_le_bytes([block0[8], block0[9], block0[10], block0[11]]);
        let flags = u32::from_le_bytes([block0[12], block0[13], block0[14], block0[15]]);
        if version != ENC_VERSION || flags != 0 {
            return Err(Error::Corrupt);
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&block0[24..56]);
        Ok(salt)
    }

    /// Computes how many logical 4 KiB `RusticFS` blocks fit on a physical device of
    /// `physical_blocks` 4 KiB blocks after reserving block 0 and per-group tag blocks.
    pub fn logical_capacity(physical_blocks: u64) -> u64 {
        let usable = physical_blocks.saturating_sub(1);
        let full_groups = usable / PHYSICAL_GROUP_STRIDE;
        let remainder = usable % PHYSICAL_GROUP_STRIDE;
        let partial_data = remainder.saturating_sub(1);
        let total = full_groups
            .saturating_mul(BLOCKS_PER_GROUP)
            .saturating_add(partial_data);
        total.min(u64::from(u32::MAX))
    }

    /// Formats `inner` as a fresh encrypted volume using `master_key` and `salt`,
    /// initializing all tag blocks and writing the authenticated header at physical block 0.
    pub fn format(mut inner: D, master_key: &[u8; 32], salt: [u8; 32]) -> Result<Self, Error> {
        let logical_blocks = Self::logical_capacity(inner.block_count());
        if logical_blocks < MIN_BLOCKS {
            return Err(Error::InvalidArg);
        }
        let (hdr_key, data_key) = derive_volume_keys(master_key, &salt)?;

        // Zero every group tag block so unwritten blocks start cleanly at write_gen = 0.
        let groups = logical_blocks.div_ceil(BLOCKS_PER_GROUP);
        let zero_block = [0u8; BLOCK_SIZE];
        for g in 0..groups {
            let tag_phys = 1 + g * PHYSICAL_GROUP_STRIDE;
            inner.write_block(tag_phys, &zero_block)?;
        }

        let mut header = [0u8; BLOCK_SIZE];
        header[0..8].copy_from_slice(&ENC_MAGIC);
        header[8..12].copy_from_slice(&ENC_VERSION.to_le_bytes());
        header[12..16].copy_from_slice(&0u32.to_le_bytes()); // flags = 0
        header[16..24].copy_from_slice(&logical_blocks.to_le_bytes());
        header[24..56].copy_from_slice(&salt);
        let (_, hdr_tag) =
            ChaCha20Poly1305::encrypt(&hdr_key, &HEADER_NONCE, &header[..HEADER_AAD_LEN], &[]);
        header[HEADER_TAG_OFF..HEADER_TAG_OFF + 16].copy_from_slice(&hdr_tag);

        inner.write_block(0, &header)?;
        inner.flush()?;

        Ok(Self {
            inner,
            logical_blocks,
            salt,
            data_key,
        })
    }

    /// Opens an existing encrypted volume, authenticating the header against `master_key`.
    ///
    /// Returns `Err(Error::Corrupt)` immediately on wrong key, bad magic/version, or tampered header.
    pub fn open(inner: D, master_key: &[u8; 32]) -> Result<Self, Error> {
        if inner.block_count() == 0 {
            return Err(Error::Corrupt);
        }
        let mut header = [0u8; BLOCK_SIZE];
        inner.read_block(0, &mut header)?;
        if header[0..8] != ENC_MAGIC {
            return Err(Error::Corrupt);
        }
        let version = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        let flags = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
        if version != ENC_VERSION || flags != 0 {
            return Err(Error::Corrupt);
        }
        let logical_blocks = u64::from_le_bytes([
            header[16], header[17], header[18], header[19], header[20], header[21], header[22],
            header[23],
        ]);
        let max_logical = Self::logical_capacity(inner.block_count());
        if logical_blocks < MIN_BLOCKS || logical_blocks > max_logical {
            return Err(Error::Corrupt);
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&header[24..56]);
        let mut hdr_tag = [0u8; 16];
        hdr_tag.copy_from_slice(&header[HEADER_TAG_OFF..HEADER_TAG_OFF + 16]);

        let (hdr_key, data_key) = derive_volume_keys(master_key, &salt)?;
        ChaCha20Poly1305::decrypt(
            &hdr_key,
            &HEADER_NONCE,
            &header[..HEADER_AAD_LEN],
            &[],
            &hdr_tag,
        )
        .map_err(|_| Error::Corrupt)?;

        Ok(Self {
            inner,
            logical_blocks,
            salt,
            data_key,
        })
    }

    /// Returns the volume's 32-byte HKDF salt.
    pub const fn salt(&self) -> [u8; 32] {
        self.salt
    }

    /// Borrows the underlying raw physical device.
    pub const fn inner(&self) -> &D {
        &self.inner
    }

    /// Mutably borrows the underlying raw physical device (e.g., for tamper injection tests).
    pub fn inner_mut(&mut self) -> &mut D {
        &mut self.inner
    }

    /// Consumes this wrapper and returns the underlying physical device.
    pub fn into_inner(self) -> D {
        self.inner
    }

    /// Translates logical block `lba` to `(tag_phys_block, slot_index, data_phys_block)`.
    pub fn map_block(&self, lba: u64) -> Result<(u64, usize, u64), Error> {
        if lba >= self.logical_blocks {
            return Err(Error::Io);
        }
        let group = lba / BLOCKS_PER_GROUP;
        let slot = (lba % BLOCKS_PER_GROUP) as usize;
        let tag_phys = 1 + group * PHYSICAL_GROUP_STRIDE;
        let data_phys = tag_phys + 1 + slot as u64;
        Ok((tag_phys, slot, data_phys))
    }

    fn build_nonce_and_aad(&self, lba: u64, write_gen: u64) -> ([u8; 12], [u8; 32]) {
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&(lba as u32).to_le_bytes());
        nonce[4..12].copy_from_slice(&write_gen.to_le_bytes());

        let mut aad = [0u8; 32];
        aad[0..8].copy_from_slice(&lba.to_le_bytes());
        aad[8..16].copy_from_slice(&write_gen.to_le_bytes());
        aad[16..32].copy_from_slice(&self.salt[..16]);
        (nonce, aad)
    }
}

impl<D: BlockDevice> BlockDevice for EncryptedBlockDevice<D> {
    fn block_count(&self) -> u64 {
        self.logical_blocks
    }

    fn read_block(&self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
        let (tag_phys, slot, data_phys) = self.map_block(block)?;
        let mut tag_block = [0u8; BLOCK_SIZE];
        self.inner.read_block(tag_phys, &mut tag_block)?;

        let off = slot * TAG_ENTRY_LEN;
        let write_gen = u64::from_le_bytes([
            tag_block[off],
            tag_block[off + 1],
            tag_block[off + 2],
            tag_block[off + 3],
            tag_block[off + 4],
            tag_block[off + 5],
            tag_block[off + 6],
            tag_block[off + 7],
        ]);
        let lba_check = u64::from_le_bytes([
            tag_block[off + 8],
            tag_block[off + 9],
            tag_block[off + 10],
            tag_block[off + 11],
            tag_block[off + 12],
            tag_block[off + 13],
            tag_block[off + 14],
            tag_block[off + 15],
        ]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&tag_block[off + 16..off + 32]);

        if write_gen == 0 {
            if lba_check != 0 || tag != [0u8; 16] {
                return Err(Error::Corrupt);
            }
            out.fill(0);
            return Ok(());
        }
        if lba_check != block {
            return Err(Error::Corrupt);
        }

        let mut ciphertext = [0u8; BLOCK_SIZE];
        self.inner.read_block(data_phys, &mut ciphertext)?;
        let (nonce, aad) = self.build_nonce_and_aad(block, write_gen);
        let plaintext = ChaCha20Poly1305::decrypt(&self.data_key, &nonce, &aad, &ciphertext, &tag)
            .map_err(|_| Error::Corrupt)?;
        if plaintext.len() != BLOCK_SIZE {
            return Err(Error::Corrupt);
        }
        out.copy_from_slice(&plaintext);
        Ok(())
    }

    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
        let (tag_phys, slot, data_phys) = self.map_block(block)?;
        let mut tag_block = [0u8; BLOCK_SIZE];
        self.inner.read_block(tag_phys, &mut tag_block)?;

        let off = slot * TAG_ENTRY_LEN;
        let old_gen = u64::from_le_bytes([
            tag_block[off],
            tag_block[off + 1],
            tag_block[off + 2],
            tag_block[off + 3],
            tag_block[off + 4],
            tag_block[off + 5],
            tag_block[off + 6],
            tag_block[off + 7],
        ]);
        let next_gen = old_gen.checked_add(1).ok_or(Error::Io)?;
        let (nonce, aad) = self.build_nonce_and_aad(block, next_gen);
        let (ciphertext, tag) = ChaCha20Poly1305::encrypt(&self.data_key, &nonce, &aad, data);
        let mut ct_arr = [0u8; BLOCK_SIZE];
        ct_arr.copy_from_slice(&ciphertext);

        self.inner.write_block(data_phys, &ct_arr)?;
        tag_block[off..off + 8].copy_from_slice(&next_gen.to_le_bytes());
        tag_block[off + 8..off + 16].copy_from_slice(&block.to_le_bytes());
        tag_block[off + 16..off + 32].copy_from_slice(&tag);
        self.inner.write_block(tag_phys, &tag_block)?;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.inner.flush()
    }
}

fn derive_volume_keys(
    master_key: &[u8; 32],
    salt: &[u8; 32],
) -> Result<([u8; 32], [u8; 32]), Error> {
    let prk = hkdf_extract(salt, master_key);
    let hdr_vec = hkdf_expand(&prk, HKDF_INFO_HDR, 32).map_err(|_| Error::Io)?;
    let data_vec = hkdf_expand(&prk, HKDF_INFO_DATA, 32).map_err(|_| Error::Io)?;
    let mut hdr_key = [0u8; 32];
    let mut data_key = [0u8; 32];
    hdr_key.copy_from_slice(&hdr_vec);
    data_key.copy_from_slice(&data_vec);
    Ok((hdr_key, data_key))
}
