// SPDX-License-Identifier: Apache-2.0
//! Read-only UEFI GPT partition & free-space prober for live target disks (`M70`).

use alloc::vec;
use rustic_rusticfs::gpt::{
    GPT_ALIGN_1MIB_SECTORS, GPT_ARRAY_SECTORS, GPT_ENTRY_BYTES, GPT_ENTRY_COUNT, SECTOR_BYTES,
    largest_free_gpt_gap, parse_gpt_table,
};
use rustic_sdk::{
    Error,
    abi::{ipc, runtime as abi},
    ipc::{Endpoint, Message},
    runtime,
    vmo::{RIGHT_MAP, RIGHT_READ, RIGHT_WRITE, Vmo},
};

use super::{DRIVER_STATUS_OK, PROBE_TIMEOUT_TICKS};

const BLK_OP_READ: u64 = 2;
const BLK_OP_ATTACH_VMO: u64 = 7;
const SECTORS_PER_PAGE: u64 = 8;

/// Summary of an existing disk's GPT partition table for the graphical installer.
#[derive(Clone, Copy, Debug)]
pub(super) struct DiskGptProbe {
    pub has_gpt: bool,
    pub has_esp: bool,
    pub part_count: usize,
    pub free_mib: u64,
    pub os_label: &'static str,
}

impl DiskGptProbe {
    const fn blank(total_sectors: u64) -> Self {
        Self {
            has_gpt: false,
            has_esp: false,
            part_count: 0,
            free_mib: (total_sectors.saturating_mul(SECTOR_BYTES as u64)) / (1024 * 1024),
            os_label: "Blank",
        }
    }
}

fn blk_rpc(endpoint: &Endpoint, driver_pid: u64, corr: u64, words: [u64; 8]) -> Option<[u64; 8]> {
    let req = abi::encode(words);
    let msg = Message::new(corr, &req).ok()?;
    let deadline = runtime::clock().saturating_add(PROBE_TIMEOUT_TICKS);

    loop {
        match endpoint.send(&msg) {
            Ok(()) => break,
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if runtime::clock() >= deadline
                    || runtime::wait_set(&[endpoint.token()], 10).is_err()
                {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }

    loop {
        match endpoint.receive() {
            Ok(reply) => {
                if reply.correlation() != corr || reply.sender() != driver_pid {
                    return None;
                }
                return abi::decode(reply.payload()).ok();
            }
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if runtime::clock() >= deadline
                    || runtime::wait_set(&[endpoint.token()], 10).is_err()
                {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

/// Probes LBAs `0..34` of a live block driver using a temporary 1-page shared VMO and
/// parses any valid UEFI GPT partition table and largest 1 MiB-aligned unallocated gap.
pub(super) fn probe_disk_gpt(
    endpoint: &Endpoint,
    driver_pid: u64,
    total_sectors: u64,
) -> DiskGptProbe {
    let fallback = DiskGptProbe::blank(total_sectors);
    let probe_sectors = 2 + GPT_ARRAY_SECTORS;
    if total_sectors < probe_sectors + 2 {
        return fallback;
    }

    let Ok(vmo) = Vmo::create(1) else {
        return fallback;
    };
    let Ok(mapping) = vmo.map(true) else {
        let _ = vmo.close();
        return fallback;
    };
    let Ok(peer_handle) = vmo.share(endpoint, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP) else {
        let _ = mapping.unmap();
        let _ = vmo.close();
        return fallback;
    };

    let mut corr = 10u64;
    let attach = blk_rpc(
        endpoint,
        driver_pid,
        corr,
        [BLK_OP_ATTACH_VMO, peer_handle, 0, 0, 0, 0, 0, 0],
    );
    if !matches!(attach, Some(w) if w[0] == DRIVER_STATUS_OK) {
        let _ = mapping.unmap();
        let _ = vmo.close();
        return fallback;
    }

    let mut raw = vec![0u8; (probe_sectors as usize) * SECTOR_BYTES];
    let mut lba = 0u64;
    let mut read_ok = true;
    while lba < probe_sectors {
        corr += 1;
        let count = (probe_sectors - lba).min(SECTORS_PER_PAGE);
        let reply = blk_rpc(
            endpoint,
            driver_pid,
            corr,
            [BLK_OP_READ, lba, count, 0, 0, 0, 0, 0],
        );
        if !matches!(reply, Some(w) if w[0] == DRIVER_STATUS_OK) {
            read_ok = false;
            break;
        }
        let byte_off = (lba as usize) * SECTOR_BYTES;
        let byte_len = (count as usize) * SECTOR_BYTES;
        raw[byte_off..byte_off + byte_len].copy_from_slice(&mapping.as_slice()[..byte_len]);
        lba += count;
    }

    let _ = mapping.unmap();
    let _ = vmo.close();

    if !read_ok {
        return fallback;
    }

    let mut mbr = [0u8; SECTOR_BYTES];
    let mut primary_hdr = [0u8; SECTOR_BYTES];
    mbr.copy_from_slice(&raw[0..SECTOR_BYTES]);
    primary_hdr.copy_from_slice(&raw[SECTOR_BYTES..2 * SECTOR_BYTES]);
    let entries = &raw[2 * SECTOR_BYTES..2 * SECTOR_BYTES + GPT_ENTRY_COUNT * GPT_ENTRY_BYTES];

    let Ok(table) = parse_gpt_table(&mbr, &primary_hdr, entries) else {
        return fallback;
    };
    let free_sectors = largest_free_gpt_gap(&table, GPT_ALIGN_1MIB_SECTORS, GPT_ALIGN_1MIB_SECTORS)
        .map_or(0, |g| g.sector_count());
    let free_mib = (free_sectors.saturating_mul(SECTOR_BYTES as u64)) / (1024 * 1024);

    DiskGptProbe {
        has_gpt: true,
        has_esp: table.esp().is_some(),
        part_count: table.partitions.len(),
        free_mib,
        os_label: table.detected_os_label(),
    }
}
