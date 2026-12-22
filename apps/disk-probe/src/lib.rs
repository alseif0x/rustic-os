// SPDX-License-Identifier: Apache-2.0
//! Standalone disk-resident ELF64 utility loaded from `RusticFS` (`/bin/disk-probe.elf`)
//! via `SPAWN_ELF_VMO` to verify Ring-3 heap allocation and authenticated IPC.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use rustic_sdk::abi::runtime;

/// Challenge IPC opcode accepted by `disk-probe`.
pub const OP_CHALLENGE: u64 = 1;
/// Successful challenge response status.
pub const STATUS_OK: u64 = 0;
/// Malformed challenge request status.
pub const STATUS_INVALID: u64 = 1;
/// Maximum heap buffer size permitted in one challenge request (64 KiB).
pub const MAX_HEAP_LEN: usize = 65_536;

/// 64-bit FNV-1a offset basis.
pub const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// 64-bit FNV-1a prime.
pub const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Decoded challenge parameters from one 64-byte IPC request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub challenge_seed: u64,
    pub heap_len: usize,
}

/// Decodes and strictly validates a 64-byte challenge request payload.
pub fn decode_challenge(payload: &[u8]) -> Option<Challenge> {
    let words = runtime::decode(payload).ok()?;
    if words[0] != OP_CHALLENGE || words[3..].iter().any(|&w| w != 0) {
        return None;
    }
    let heap_len = usize::try_from(words[2]).ok()?;
    if heap_len == 0 || heap_len > MAX_HEAP_LEN {
        return None;
    }
    Some(Challenge {
        challenge_seed: words[1],
        heap_len,
    })
}

/// Allocates a `heap_len`-byte buffer on the Ring-3 heap and fills it with a deterministic pattern.
pub fn fill_heap_buffer(magic_seed: u64, challenge_seed: u64, heap_len: usize) -> Vec<u8> {
    let mixed = challenge_seed ^ magic_seed;
    let mut buf = Vec::with_capacity(heap_len);
    for i in 0..heap_len {
        let byte = ((i as u64).wrapping_mul(37).wrapping_add(mixed) & 0xFF) as u8;
        buf.push(byte);
    }
    buf
}

/// Updates a running 64-bit FNV-1a digest over `bytes`.
pub const fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut idx = 0;
    while idx < bytes.len() {
        hash ^= bytes[idx] as u64;
        hash = hash.wrapping_mul(FNV1A_PRIME);
        idx += 1;
    }
    hash
}

/// Computes the deterministic 64-bit FNV-1a response digest over seeds, PID, and heap payload.
pub const fn compute_checksum(
    magic_seed: u64,
    challenge_seed: u64,
    my_pid: u64,
    heap_bytes: &[u8],
) -> u64 {
    let h = fnv1a_update(FNV1A_OFFSET_BASIS, &magic_seed.to_le_bytes());
    let h = fnv1a_update(h, &challenge_seed.to_le_bytes());
    let h = fnv1a_update(h, &my_pid.to_le_bytes());
    fnv1a_update(h, heap_bytes)
}

/// Executes one challenge request, returning the 64-byte reply payload.
pub fn handle_challenge(payload: &[u8], my_pid: u64, magic_seed: u64) -> [u8; 64] {
    let Some(challenge) = decode_challenge(payload) else {
        return runtime::encode([STATUS_INVALID, 0, 0, 0, 0, 0, 0, 0]);
    };
    let heap_bytes = fill_heap_buffer(magic_seed, challenge.challenge_seed, challenge.heap_len);
    let checksum = compute_checksum(magic_seed, challenge.challenge_seed, my_pid, &heap_bytes);
    let len = heap_bytes.len() as u64;
    drop(heap_bytes);
    runtime::encode([STATUS_OK, my_pid, checksum, len, 0, 0, 0, 0])
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use rustic_sdk::{
        abi::ipc as ipc_abi,
        ipc::{Endpoint, Message},
        process, runtime as sdk_runtime,
    };

    /// Entry point for the standalone disk-loaded `disk-probe` utility.
    ///
    /// Bootstrap arguments: `(channel_token, peer_pid, magic_seed)`.
    pub fn run(channel_token: u64, peer_pid: u64, magic_seed: u64) -> u64 {
        if channel_token == 0 {
            return 1;
        }
        let endpoint = Endpoint::from_bootstrap(channel_token);
        let Ok(my_pid) = process::id() else {
            let _ = endpoint.close();
            return 2;
        };

        let request = loop {
            match endpoint.receive() {
                Ok(msg) => break msg,
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if sdk_runtime::wait_set(&[endpoint.token()], 100).is_err() {
                        let _ = endpoint.close();
                        return 3;
                    }
                }
                Err(_) => {
                    let _ = endpoint.close();
                    return 3;
                }
            }
        };

        if peer_pid != 0 && request.sender() != peer_pid {
            let _ = endpoint.close();
            return 4;
        }

        let reply_payload = handle_challenge(request.payload(), my_pid, magic_seed);
        let Ok(reply) = Message::new(request.correlation(), &reply_payload) else {
            let _ = endpoint.close();
            return 5;
        };

        loop {
            match endpoint.send(&reply) {
                Ok(()) => break,
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if sdk_runtime::wait_set(&[endpoint.token()], 1).is_err() {
                        let _ = endpoint.close();
                        return 5;
                    }
                }
                Err(_) => {
                    let _ = endpoint.close();
                    return 5;
                }
            }
        }

        if endpoint.close().is_err() {
            return 6;
        }
        0
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_round_trip_and_checksum_are_deterministic() {
        let magic = 0x5255_5354_4943_0022u64;
        let seed = 0xDEAD_BEEF_CAFE_BABEu64;
        let pid = 7u64;
        let heap_len = 256u64;

        let req = runtime::encode([OP_CHALLENGE, seed, heap_len, 0, 0, 0, 0, 0]);
        assert_eq!(
            decode_challenge(&req),
            Some(Challenge {
                challenge_seed: seed,
                heap_len: 256,
            })
        );

        let reply_bytes = handle_challenge(&req, pid, magic);
        let reply = runtime::decode(&reply_bytes).unwrap();
        let expected_buf = fill_heap_buffer(magic, seed, 256);
        let expected_hash = compute_checksum(magic, seed, pid, &expected_buf);
        assert_eq!(reply, [STATUS_OK, pid, expected_hash, 256, 0, 0, 0, 0]);

        // Different PID or seed must produce a distinct digest.
        let reply_other = runtime::decode(&handle_challenge(&req, pid + 1, magic)).unwrap();
        assert_ne!(reply[2], reply_other[2]);
    }

    #[test]
    fn rejects_invalid_opcode_zero_or_oversized_heap_and_trailing_words() {
        let bad_cases = [
            runtime::encode([0, 1, 16, 0, 0, 0, 0, 0]),
            runtime::encode([2, 1, 16, 0, 0, 0, 0, 0]),
            runtime::encode([OP_CHALLENGE, 1, 0, 0, 0, 0, 0, 0]),
            runtime::encode([OP_CHALLENGE, 1, (MAX_HEAP_LEN as u64) + 1, 0, 0, 0, 0, 0]),
            runtime::encode([OP_CHALLENGE, 1, 16, 1, 0, 0, 0, 0]),
        ];
        for req in bad_cases {
            assert_eq!(decode_challenge(&req), None);
            let reply = runtime::decode(&handle_challenge(&req, 3, 99)).unwrap();
            assert_eq!(reply, [STATUS_INVALID, 0, 0, 0, 0, 0, 0, 0]);
        }
        assert_eq!(decode_challenge(&[0u8; 63]), None);
    }
}
