// SPDX-License-Identifier: Apache-2.0
//! Ring-3 hardware entropy (`RDSEED` / `RDRAND` + `RDTSC` + monotonic/wall clock)
//! whitened with SHA-256 so `#![forbid(unsafe_code)]` RusticOS services can generate
//! unpredictable cryptographic salts and nonces without relaxing crate safety boundaries.
//!
//! All CPU instruction `unsafe` blocks are strictly encapsulated in this module.

use core::sync::atomic::{AtomicU64, Ordering};

/// Monotonic mixer state combined with live hardware entropy on every draw.
static MIX_COUNTER: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
static MIX_CHAIN_0: AtomicU64 = AtomicU64::new(0x6A09_E667_F3BC_C908);
static MIX_CHAIN_1: AtomicU64 = AtomicU64::new(0xBB67_AE85_84CA_A73B);

#[cfg(target_arch = "x86_64")]
fn has_rdrand() -> bool {
    let leaf0 = core::arch::x86_64::__cpuid(0);
    if leaf0.eax < 1 {
        return false;
    }
    (core::arch::x86_64::__cpuid(1).ecx & (1 << 30)) != 0
}

#[cfg(target_arch = "x86_64")]
fn has_rdseed() -> bool {
    let leaf0 = core::arch::x86_64::__cpuid(0);
    if leaf0.eax < 7 {
        return false;
    }
    (core::arch::x86_64::__cpuid_count(7, 0).ebx & (1 << 18)) != 0
}

#[cfg(target_arch = "x86_64")]
fn try_rdseed() -> Option<u64> {
    if !has_rdseed() {
        return None;
    }
    for _ in 0..16 {
        let val: u64;
        let ok: u8;
        // SAFETY: `has_rdseed()` verified `CPUID.(EAX=7,ECX=0):EBX[18] == 1` before
        // executing the unprivileged Ring-3 `rdseed` instruction; register-only with no
        // memory accesses.
        unsafe {
            core::arch::asm!(
                "rdseed {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

#[cfg(target_arch = "x86_64")]
fn try_rdrand() -> Option<u64> {
    if !has_rdrand() {
        return None;
    }
    for _ in 0..16 {
        let val: u64;
        let ok: u8;
        // SAFETY: `has_rdrand()` verified `CPUID.(EAX=1):ECX[30] == 1` before executing
        // the unprivileged Ring-3 `rdrand` instruction; register-only with no memory accesses.
        unsafe {
            core::arch::asm!(
                "rdrand {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

#[cfg(target_arch = "x86_64")]
fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: `rdtsc` is baseline x86_64 and permitted in Ring 3 (`CR4.TSD = 0`);
    // register-only with no memory side effects.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    (u64::from(hi) << 32) | u64::from(lo)
}

#[cfg(not(target_arch = "x86_64"))]
fn try_rdseed() -> Option<u64> {
    None
}

#[cfg(not(target_arch = "x86_64"))]
fn try_rdrand() -> Option<u64> {
    None
}

#[cfg(not(target_arch = "x86_64"))]
fn read_tsc() -> u64 {
    0
}

fn sample_hw_word() -> u64 {
    if let Some(v) = try_rdseed() {
        return v;
    }
    if let Some(v) = try_rdrand() {
        return v;
    }
    read_tsc()
}

fn sample_runtime_clocks() -> (u64, u64, u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        (
            crate::runtime::clock(),
            crate::runtime::time_monotonic_ns(),
            crate::runtime::time_wall_ns(),
        )
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        (0, read_tsc(), 0)
    }
}

/// Self-contained FIPS 180-4 SHA-256 used to whiten raw hardware entropy samples
/// without adding crate dependencies to `rustic-sdk`.
fn sha256(msg: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let compress = |state: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(hh);
    };

    let mut pos = 0usize;
    while pos + 64 <= msg.len() {
        let mut block = [0u8; 64];
        block.copy_from_slice(&msg[pos..pos + 64]);
        compress(&mut h, &block);
        pos += 64;
    }

    let rem = &msg[pos..];
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    if rem.len() >= 56 {
        compress(&mut h, &tail);
        tail = [0u8; 64];
    }
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut h, &tail);

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn next_block(block_index: u64) -> [u8; 32] {
    let hw0 = sample_hw_word();
    let hw1 = sample_hw_word();
    let hw2 = try_rdrand().unwrap_or_else(read_tsc);
    let tsc = read_tsc();
    let (ticks, mono_ns, wall_ns) = sample_runtime_clocks();
    let ctr = MIX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let chain0 = MIX_CHAIN_0.load(Ordering::Relaxed);
    let chain1 = MIX_CHAIN_1.load(Ordering::Relaxed);
    let stack_addr = (&hw0 as *const u64) as usize as u64;

    let mut seed_buf = [0u8; 96];
    seed_buf[0..8].copy_from_slice(b"RSTCRNG1");
    seed_buf[8..16].copy_from_slice(&hw0.to_le_bytes());
    seed_buf[16..24].copy_from_slice(&hw1.to_le_bytes());
    seed_buf[24..32].copy_from_slice(&hw2.to_le_bytes());
    seed_buf[32..40].copy_from_slice(&tsc.to_le_bytes());
    seed_buf[40..48].copy_from_slice(&ticks.to_le_bytes());
    seed_buf[48..56].copy_from_slice(&mono_ns.to_le_bytes());
    seed_buf[56..64].copy_from_slice(&wall_ns.to_le_bytes());
    seed_buf[64..72].copy_from_slice(&ctr.to_le_bytes());
    seed_buf[72..80].copy_from_slice(&block_index.to_le_bytes());
    seed_buf[80..88].copy_from_slice(&(chain0 ^ stack_addr).to_le_bytes());
    seed_buf[88..96].copy_from_slice(&chain1.to_le_bytes());

    let digest = sha256(&seed_buf);
    let next0 = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let next1 = u64::from_le_bytes([
        digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14],
        digest[15],
    ]);
    MIX_CHAIN_0.fetch_xor(next0.rotate_left(13), Ordering::Relaxed);
    MIX_CHAIN_1.fetch_xor(next1.rotate_right(7), Ordering::Relaxed);

    // Second domain-separated compression separates exported bytes from the internal chaining state.
    let mut export_in = [0u8; 40];
    export_in[0..8].copy_from_slice(b"RSTCOUT1");
    export_in[8..40].copy_from_slice(&digest);
    sha256(&export_in)
}

/// Fills `out` with SHA-256-whitened hardware CSPRNG bytes (`RDSEED`/`RDRAND` + `RDTSC` +
/// monotonic/wall clock + chaining state).
pub fn getrandom(out: &mut [u8]) {
    for (idx, chunk) in out.chunks_mut(32).enumerate() {
        let block = next_block(idx as u64);
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_abc_vector() {
        let digest = sha256(b"abc");
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(digest, expected);
    }

    #[test]
    fn getrandom_fills_distinct_nonzero_buffers() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        let mut c = [0u8; 48];
        getrandom(&mut a);
        getrandom(&mut b);
        getrandom(&mut c);
        assert_ne!(a, [0u8; 32]);
        assert_ne!(b, [0u8; 32]);
        assert_ne!(a, b);
        assert_ne!(&c[..32], &a[..]);
        assert_ne!(&c[32..48], &[0u8; 16]);
    }
}
