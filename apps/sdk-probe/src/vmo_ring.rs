// SPDX-License-Identifier: Apache-2.0
//! Zero-copy VMO + SharedRing Ring-3 verification between Process A and Process B.
use rustic_sdk::{
    abi::{runtime, vmo as vmo_abi},
    ipc::{Endpoint, Message},
    ring::SharedRing,
    vmo::Vmo,
};

const VMO_PAGES: u64 = 4;
const RING_BYTES: usize = 65_536;
const CHUNK: usize = 1024;
const CORR_HANDLE: u64 = 0x564d_4f31;
const CORR_CHECKSUM: u64 = 0x564d_4f32;
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x100_0000_01b3;

fn pattern_byte(index: usize) -> u8 {
    ((index.wrapping_mul(131) ^ (index >> 4) ^ 0x5a) & 0xff) as u8
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

pub(super) fn run(endpoint: &Endpoint, role: u64, peer: u64) -> Result<(), u64> {
    if role == 0 {
        run_producer(endpoint, peer)
    } else {
        run_consumer(endpoint, peer)
    }
}

fn run_producer(endpoint: &Endpoint, peer: u64) -> Result<(), u64> {
    let vmo = Vmo::create(VMO_PAGES).map_err(|_| 10u64)?;
    if vmo.pages().map_err(|_| 11u64)? != VMO_PAGES {
        return Err(11);
    }
    let mapping = vmo.map(true).map_err(|_| 12u64)?;
    if mapping.len() != (VMO_PAGES as usize) * 4096 || !mapping.writable() {
        return Err(12);
    }
    // Initialize the ring header before handing the attenuated VMO handle to the
    // consumer so magic and capacity are visible immediately on attach.
    let mut ring = SharedRing::init_producer(&mapping).map_err(|_| 13u64)?;
    if ring.capacity() != ((VMO_PAGES as usize) - 1) * 4096 {
        return Err(13);
    }
    let rights = vmo_abi::RIGHT_READ | vmo_abi::RIGHT_WRITE | vmo_abi::RIGHT_MAP;
    let peer_handle = vmo.share(endpoint, rights).map_err(|_| 14u64)?;
    let msg = Message::new(CORR_HANDLE, &peer_handle.to_le_bytes()).map_err(|_| 15u64)?;
    endpoint.send(&msg).map_err(|_| 15u64)?;

    let mut expected_hash = FNV_OFFSET;
    let mut buf = [0u8; CHUNK];
    let mut offset = 0usize;
    while offset < RING_BYTES {
        for (index, slot) in buf.iter_mut().enumerate() {
            *slot = pattern_byte(offset + index);
        }
        expected_hash = fnv1a_update(expected_hash, &buf);
        ring.write_all(&buf).map_err(|_| 16u64)?;
        offset += CHUNK;
    }

    endpoint.wait().map_err(|_| 17u64)?;
    let ack = endpoint.receive().map_err(|_| 17u64)?;
    if ack.sender() != peer || ack.correlation() != CORR_CHECKSUM || ack.payload().len() != 8 {
        return Err(18);
    }
    let peer_hash = u64::from_le_bytes(ack.payload().try_into().map_err(|_| 18u64)?);
    if peer_hash != expected_hash {
        return Err(18);
    }
    drop(mapping);
    vmo.close().map_err(|_| 19u64)?;
    Ok(())
}

fn run_consumer(endpoint: &Endpoint, peer: u64) -> Result<(), u64> {
    endpoint.wait().map_err(|_| 20u64)?;
    let msg = endpoint.receive().map_err(|_| 20u64)?;
    if msg.sender() != peer || msg.correlation() != CORR_HANDLE || msg.payload().len() != 8 {
        return Err(21);
    }
    let handle = u64::from_le_bytes(msg.payload().try_into().map_err(|_| 21u64)?);
    let vmo = Vmo::from_handle(handle);
    if vmo.pages().map_err(|_| 22u64)? != VMO_PAGES {
        return Err(22);
    }
    // Producer stripped RIGHT_TRANSFER, so re-sharing must be denied by the kernel.
    if vmo.share(endpoint, vmo_abi::RIGHT_READ) != Err(runtime::Error::Denied) {
        return Err(23);
    }
    let mapping = vmo.map(true).map_err(|_| 24u64)?;
    if mapping.len() != (VMO_PAGES as usize) * 4096 || !mapping.writable() {
        return Err(24);
    }
    let mut ring = SharedRing::attach_consumer(&mapping).map_err(|_| 25u64)?;
    if ring.capacity() != ((VMO_PAGES as usize) - 1) * 4096 {
        return Err(25);
    }

    let mut actual_hash = FNV_OFFSET;
    let mut buf = [0u8; CHUNK];
    let mut offset = 0usize;
    while offset < RING_BYTES {
        ring.read_exact(&mut buf).map_err(|_| 26u64)?;
        for (index, &byte) in buf.iter().enumerate() {
            if byte != pattern_byte(offset + index) {
                return Err(27);
            }
        }
        actual_hash = fnv1a_update(actual_hash, &buf);
        offset += CHUNK;
    }

    let ack = Message::new(CORR_CHECKSUM, &actual_hash.to_le_bytes()).map_err(|_| 28u64)?;
    endpoint.send(&ack).map_err(|_| 28u64)?;
    drop(mapping);
    vmo.close().map_err(|_| 29u64)?;
    Ok(())
}
