// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust Castagnoli CRC32C checksumming (`0x82F6_3B78` reflected polynomial).

const CRC32C_POLY: u32 = 0x82F6_3B78;

const TABLE: [u32; 256] = make_table();

const fn make_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

/// Returns the initial streaming CRC32C state.
#[inline]
pub const fn crc32c_init() -> u32 {
    0xFFFF_FFFF
}

/// Feeds `bytes` into an in-progress streaming CRC32C state.
#[inline]
pub fn crc32c_update(mut state: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        let idx = ((state ^ u32::from(byte)) & 0xFF) as usize;
        state = (state >> 8) ^ TABLE[idx];
    }
    state
}

/// Finalizes a streaming CRC32C state into the standard 32-bit digest.
#[inline]
pub const fn crc32c_finish(state: u32) -> u32 {
    !state
}

/// Computes the Castagnoli CRC32C checksum over `bytes`.
#[inline]
pub fn crc32c(bytes: &[u8]) -> u32 {
    crc32c_finish(crc32c_update(crc32c_init(), bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_check_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0x0000_0000);
    }

    #[test]
    fn streaming_matches_single_shot() {
        let data = b"RusticFS Copy-on-Write Castagnoli CRC32C test payload 0123456789";
        let single = crc32c(data);
        let mut st = crc32c_init();
        st = crc32c_update(st, &data[..11]);
        st = crc32c_update(st, &data[11..37]);
        st = crc32c_update(st, &data[37..]);
        assert_eq!(crc32c_finish(st), single);
    }
}
