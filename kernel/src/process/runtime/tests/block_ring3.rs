// SPDX-License-Identifier: Apache-2.0
//! End-to-end Ring-3 modern VirtIO 1.0 `virtio-blk` driver verification:
//! capability admission, multi-sector I/O (8 sectors = 4 KiB) over IPC + shared VMO,
//! deliberate Ring-3 `#UD` crash containment + automatic PCI/MMIO/DMA reclamation,
//! clean driver restart reclaiming the exact same hardware, and persistence across reboot.

use super::super::application;
use super::{Exit, Manager, Memory, Pid, State};
use crate::arch::{Serial, pcie};
use alloc::vec::Vec;
use core::fmt::Write;
use rustic_abi::{application as app_abi, ipc as ipc_abi, runtime as rt_abi, vmo as vmo_abi};
use rustic_kernel::acpi::McfgEntry;

static ELF: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/virtio-blk-drv.elf"
));
static MANIFEST: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/virtio-blk-drv.manifest"
));

const CLIENT_OWNER: u64 = u64::MAX - 1;
const VMO_PAGES: u64 = 4;
const PAGE_BYTES: usize = 4096;
const SECTOR_BYTES: usize = 512;
const EXPECTED_SECTORS: u64 = 131_072; // 64 MiB
const MULTI_SECTORS: u64 = 8; // 4 KiB per transfer
const STEP_BUDGET: usize = 20_000;

const OP_GEOMETRY: u64 = 1;
const OP_READ: u64 = 2;
const OP_WRITE: u64 = 3;
const OP_FLUSH: u64 = 4;
const OP_CRASH_TEST: u64 = 5;
const OP_EXIT: u64 = 6;

const STATUS_OK: u64 = 0;
const STATUS_RANGE: u64 = 2;

const SENTINEL_MAGIC: &[u8; 16] = b"RUSTIC_RING3_OK\0";

fn sector_pattern(sector: u64) -> [u8; SECTOR_BYTES] {
    core::array::from_fn(|i| ((sector.wrapping_mul(17) + (i as u64) * 29) % 251 + 1) as u8)
}

fn sentinel_sector() -> [u8; SECTOR_BYTES] {
    let mut buf = [0u8; SECTOR_BYTES];
    buf[..16].copy_from_slice(SENTINEL_MAGIC);
    for (i, byte) in buf[16..].iter_mut().enumerate() {
        *byte = ((i * 31 + 7) % 251 + 1) as u8;
    }
    buf
}

fn fill_sectors(start_sector: u64, count: usize) -> Vec<u8> {
    let mut data = Vec::with_capacity(count * SECTOR_BYTES);
    for s in 0..count {
        data.extend_from_slice(&sector_pattern(start_sector + s as u64));
    }
    data
}

fn write_vmo(memory: &Memory, frames: &[u64], offset: usize, data: &[u8]) {
    assert!(offset + data.len() <= frames.len() * PAGE_BYTES);
    let hhdm = memory.hhdm();
    let mut done = 0;
    while done < data.len() {
        let pos = offset + done;
        let page = pos / PAGE_BYTES;
        let page_off = pos % PAGE_BYTES;
        let chunk = (PAGE_BYTES - page_off).min(data.len() - done);
        let dst = (hhdm + frames[page] + page_off as u64) as *mut u8;
        // SAFETY: `frames[page]` is an allocated zeroed RAM frame owned by the live
        // kernel-client VMO and mapped RW/NX in HHDM. No Ring-3 process executes during
        // this synchronous test helper, `data` is disjoint kernel storage, and the
        // `[page_off, page_off + chunk)` slice stays within this 4 KiB frame.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr().add(done), dst, chunk);
        }
        done += chunk;
    }
}

fn read_vmo(memory: &Memory, frames: &[u64], offset: usize, out: &mut [u8]) {
    assert!(offset + out.len() <= frames.len() * PAGE_BYTES);
    let hhdm = memory.hhdm();
    let mut done = 0;
    while done < out.len() {
        let pos = offset + done;
        let page = pos / PAGE_BYTES;
        let page_off = pos % PAGE_BYTES;
        let chunk = (PAGE_BYTES - page_off).min(out.len() - done);
        let src = (hhdm + frames[page] + page_off as u64) as *const u8;
        // SAFETY: `frames[page]` is an allocated RAM frame owned by the live
        // kernel-client VMO and mapped RW/NX in HHDM. No Ring-3 process executes during
        // this synchronous test helper, `out` is disjoint kernel storage, and the
        // `[page_off, page_off + chunk)` slice stays within this 4 KiB frame.
        unsafe {
            core::ptr::copy_nonoverlapping(src, out.as_mut_ptr().add(done), chunk);
        }
        done += chunk;
    }
}

fn encode_ipc_request(correlation: u64, words: [u64; 8]) -> [u8; ipc_abi::MAX_MESSAGE] {
    let mut wire = [0u8; ipc_abi::MAX_MESSAGE];
    wire[..2].copy_from_slice(&ipc_abi::VERSION.to_le_bytes());
    wire[2..4].copy_from_slice(&ipc_abi::DATA.to_le_bytes());
    wire[4..8].copy_from_slice(&(ipc_abi::PAYLOAD as u32).to_le_bytes());
    wire[8..16].copy_from_slice(&correlation.to_le_bytes());
    // Bytes 16..24 (sender) must remain zero on input; `Broker::send` stamps `CLIENT_OWNER`.
    wire[ipc_abi::HEADER..].copy_from_slice(&rt_abi::encode(words));
    wire
}

fn spawn_driver(
    manager: &mut Manager,
    memory: &mut Memory,
    client_vmo: u64,
    grant_device: bool,
) -> (Pid, u64) {
    let pid = application::launch(
        manager,
        memory,
        MANIFEST,
        "virtio-blk-drv.elf",
        ELF,
        app_abi::KNOWN,
    )
    .expect("admit and launch virtio-blk-drv");
    if grant_device {
        manager
            .grant_device_cap(pid)
            .expect("grant CAP_DEVICE to virtio-blk-drv");
    }
    let (client_ep, driver_ep) = manager
        .broker
        .connect(CLIENT_OWNER, pid.0)
        .expect("connect kernel client and driver");
    let driver_vmo = manager
        .vmos
        .share(CLIENT_OWNER, client_vmo, pid.0, vmo_abi::RIGHT_ALL)
        .expect("share VMO with driver");
    manager.bootstrap(pid, [driver_ep, driver_vmo, 0]);
    (pid, client_ep)
}

fn rpc_call(
    manager: &mut Manager,
    memory: &mut Memory,
    pid: Pid,
    client_ep: u64,
    correlation: &mut u64,
    words: [u64; 8],
) -> [u64; 8] {
    let id = *correlation;
    *correlation += 1;
    let wire = encode_ipc_request(id, words);
    manager
        .broker
        .send(CLIENT_OWNER, client_ep, &wire)
        .expect("send IPC request to virtio-blk-drv");
    for _ in 0..STEP_BUDGET {
        if let Ok(message) = manager.broker.peek(CLIENT_OWNER, client_ep) {
            assert_eq!(message.length(), ipc_abi::MAX_MESSAGE);
            let raw = message.encode();
            manager
                .broker
                .consume(CLIENT_OWNER, client_ep)
                .expect("consume virtio-blk-drv reply");
            let reply_id = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            assert_eq!(reply_id, id, "mismatched IPC reply correlation");
            return rt_abi::decode(&raw[ipc_abi::HEADER..]).expect("decode reply words");
        }
        if matches!(manager.state(pid).unwrap(), State::Exited(_)) {
            panic!(
                "virtio-blk-drv exited unexpectedly during RPC: {:?}",
                manager.state(pid)
            );
        }
        if manager.step(memory).unwrap().is_none() {
            let guard = crate::arch::interrupts::Mask::acquire();
            guard.sleep();
        }
    }
    panic!("virtio-blk-drv RPC timed out");
}

fn drive_to_exit(manager: &mut Manager, memory: &mut Memory, pid: Pid) -> Exit {
    for _ in 0..STEP_BUDGET {
        if let State::Exited(exit) = manager.state(pid).unwrap() {
            return exit;
        }
        if manager.step(memory).unwrap().is_none() {
            let guard = crate::arch::interrupts::Mask::acquire();
            guard.sleep();
        }
    }
    panic!("virtio-blk-drv failed to exit within step budget");
}

fn check_geometry(
    manager: &mut Manager,
    memory: &mut Memory,
    pid: Pid,
    client_ep: u64,
    corr: &mut u64,
) {
    let reply = rpc_call(
        manager,
        memory,
        pid,
        client_ep,
        corr,
        [OP_GEOMETRY, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(reply[0], STATUS_OK, "GEOMETRY failed");
    assert_eq!(reply[1], EXPECTED_SECTORS, "expected 64 MiB data disk");
    assert_eq!(reply[2], 0, "expected writable modern virtio-blk disk");
    assert_eq!(
        reply[3], MULTI_SECTORS,
        "expected 8-sector multi-sector cap"
    );
    assert_eq!(reply[4], SECTOR_BYTES as u64, "expected 512-byte sectors");
}

pub(crate) fn verify(memory: &mut Memory, mcfg: Vec<McfgEntry>) {
    // Enumerate PCIe devices before recording `before` so permanent ECAM bus
    // mappings in PML4 slot 480 do not pollute per-driver frame accounting.
    let pci_devices = pcie::enumerate(memory, &mcfg);
    let before = memory.free_frames();

    let mut manager = Manager::new();
    manager.attach_pci(pci_devices, mcfg);

    // 1. Verify admission rejects `virtio-blk-drv` without `CAP_DEVICE`.
    assert!(matches!(
        application::launch(
            &mut manager,
            memory,
            MANIFEST,
            "virtio-blk-drv.elf",
            ELF,
            app_abi::KNOWN & !app_abi::DEVICE,
        ),
        Err(application::Error::Denied)
    ));
    assert_eq!(memory.free_frames(), before);

    // 2. Allocate shared 4-page (16 KiB) VMO owned by the synthetic kernel client.
    let vmo_frames = memory
        .alloc_vmo_frames(VMO_PAGES)
        .expect("allocate shared VMO frames");
    let client_vmo = manager
        .vmos
        .create(CLIENT_OWNER, vmo_frames.clone())
        .expect("register kernel client VMO");

    // 3. Verify ungranted process cannot access hardware syscalls (`PCI_FIND` denied).
    let (denied_pid, denied_ep) = spawn_driver(&mut manager, memory, client_vmo, false);
    assert_eq!(
        drive_to_exit(&mut manager, memory, denied_pid),
        Exit::Code(3),
        "driver without CAP_DEVICE must fail hardware discovery cleanly"
    );
    manager.broker.close(CLIENT_OWNER, denied_ep).unwrap();
    assert_eq!(
        manager.wait(memory, denied_pid).unwrap(),
        Some(Exit::Code(3))
    );
    assert_eq!(manager.hw.live_counts(), (0, 0, 0));

    // 4. Launch Ring-3 `virtio-blk-drv` #1 with `CAP_DEVICE`.
    let mut corr = 1u64;
    let (pid1, ep1) = spawn_driver(&mut manager, memory, client_vmo, true);
    check_geometry(&mut manager, memory, pid1, ep1, &mut corr);

    // Verify out-of-range request is refused by the Ring-3 driver.
    let range_reply = rpc_call(
        &mut manager,
        memory,
        pid1,
        ep1,
        &mut corr,
        [OP_READ, EXPECTED_SECTORS, 1, 0, 0, 0, 0, 0],
    );
    assert_eq!(range_reply[0], STATUS_RANGE);

    // Read sector 0 to distinguish Phase 1 (fresh zero disk) vs Phase 2 (persisted sentinel).
    let zero_block = [0u8; 4096];
    write_vmo(memory, &vmo_frames, 0, &zero_block);
    let read0 = rpc_call(
        &mut manager,
        memory,
        pid1,
        ep1,
        &mut corr,
        [OP_READ, 0, 1, 0, 0, 0, 0, 0],
    );
    assert_eq!(read0[0], STATUS_OK, "read sector 0 failed");
    let mut sector0 = [0u8; SECTOR_BYTES];
    read_vmo(memory, &vmo_frames, 0, &mut sector0);

    let (phase, crash_recovered) = if sector0 == [0u8; SECTOR_BYTES] {
        // --- Phase 1: multi-sector write, Ring-3 #UD crash, automatic cleanup, restart ---
        let block_a = fill_sectors(8, MULTI_SECTORS as usize);
        write_vmo(memory, &vmo_frames, 0, &block_a);
        let write_a = rpc_call(
            &mut manager,
            memory,
            pid1,
            ep1,
            &mut corr,
            [OP_WRITE, 8, MULTI_SECTORS, 0, 0, 0, 0, 0],
        );
        assert_eq!(write_a[0], STATUS_OK, "multi-sector WRITE 8..16 failed");
        let flush1 = rpc_call(
            &mut manager,
            memory,
            pid1,
            ep1,
            &mut corr,
            [OP_FLUSH, 0, 0, 0, 0, 0, 0, 0],
        );
        assert_eq!(flush1[0], STATUS_OK, "FLUSH after WRITE 8..16 failed");

        write_vmo(memory, &vmo_frames, 4096, &zero_block);
        let read_a = rpc_call(
            &mut manager,
            memory,
            pid1,
            ep1,
            &mut corr,
            [OP_READ, 8, MULTI_SECTORS, 4096, 0, 0, 0, 0],
        );
        assert_eq!(read_a[0], STATUS_OK, "multi-sector READ 8..16 failed");
        let mut observed_a = [0u8; 4096];
        read_vmo(memory, &vmo_frames, 4096, &mut observed_a);
        assert_eq!(
            observed_a.as_slice(),
            block_a.as_slice(),
            "sectors 8..16 readback mismatch before crash"
        );

        // Confirm live hardware resources (PCI claim, MMIO BAR, DMA buffer) before crash.
        let (claimed, mmio, dma) = manager.hw.live_counts();
        assert_eq!(claimed, 1, "expected 1 active PCI claim before crash");
        assert!(mmio >= 1, "expected active MMIO BAR mapping before crash");
        assert_eq!(dma, 1, "expected 1 active DMA buffer before crash");

        // Trigger deliberate Ring-3 #UD (`ud2`) while driver holds active hardware resources.
        let crash_wire = encode_ipc_request(corr, [OP_CRASH_TEST, 0, 0, 0, 0, 0, 0, 0]);
        corr += 1;
        manager
            .broker
            .send(CLIENT_OWNER, ep1, &crash_wire)
            .expect("send CRASH_TEST");
        let crash_exit = drive_to_exit(&mut manager, memory, pid1);
        assert_eq!(
            crash_exit,
            Exit::Fault {
                vector: 6,
                error: 0,
                address: 0,
            },
            "expected Ring-3 #UD (vector 6) fault containment"
        );
        manager.broker.close(CLIENT_OWNER, ep1).unwrap();
        assert_eq!(manager.wait(memory, pid1).unwrap(), Some(crash_exit));

        // Kernel must have disabled Bus Master, unmapped MMIO, freed DMA, and released PCIe.
        assert_eq!(
            manager.hw.live_counts(),
            (0, 0, 0),
            "kernel failed to reclaim hardware capabilities after driver #UD crash"
        );
        assert_eq!(manager.broker.counts(), (0, 0));
        assert_eq!(manager.vmos.live_counts(), (1, 1, 0));

        // Restart Ring-3 `virtio-blk-drv` #2 reclaiming the exact same modern VirtIO device!
        let (pid2, ep2) = spawn_driver(&mut manager, memory, client_vmo, true);
        check_geometry(&mut manager, memory, pid2, ep2, &mut corr);

        // Verify sectors 8..16 survived driver crash & restart intact.
        write_vmo(memory, &vmo_frames, 0, &zero_block);
        let read_after_crash = rpc_call(
            &mut manager,
            memory,
            pid2,
            ep2,
            &mut corr,
            [OP_READ, 8, MULTI_SECTORS, 0, 0, 0, 0, 0],
        );
        assert_eq!(read_after_crash[0], STATUS_OK);
        read_vmo(memory, &vmo_frames, 0, &mut observed_a);
        assert_eq!(
            observed_a.as_slice(),
            block_a.as_slice(),
            "sectors 8..16 mismatch after driver restart"
        );

        // Write second 8-sector (4 KiB) block at sectors 16..24 + magic sentinel at sector 0.
        let block_b = fill_sectors(16, MULTI_SECTORS as usize);
        write_vmo(memory, &vmo_frames, 0, &block_b);
        let write_b = rpc_call(
            &mut manager,
            memory,
            pid2,
            ep2,
            &mut corr,
            [OP_WRITE, 16, MULTI_SECTORS, 0, 0, 0, 0, 0],
        );
        assert_eq!(write_b[0], STATUS_OK, "multi-sector WRITE 16..24 failed");

        let sentinel = sentinel_sector();
        write_vmo(memory, &vmo_frames, 4096, &sentinel);
        let write_sentinel = rpc_call(
            &mut manager,
            memory,
            pid2,
            ep2,
            &mut corr,
            [OP_WRITE, 0, 1, 4096, 0, 0, 0, 0],
        );
        assert_eq!(
            write_sentinel[0], STATUS_OK,
            "WRITE sector 0 sentinel failed"
        );

        let flush2 = rpc_call(
            &mut manager,
            memory,
            pid2,
            ep2,
            &mut corr,
            [OP_FLUSH, 0, 0, 0, 0, 0, 0, 0],
        );
        assert_eq!(flush2[0], STATUS_OK, "final FLUSH failed");

        // Verify sectors 16..24 readback before clean shutdown.
        write_vmo(memory, &vmo_frames, 8192, &zero_block);
        let read_b = rpc_call(
            &mut manager,
            memory,
            pid2,
            ep2,
            &mut corr,
            [OP_READ, 16, MULTI_SECTORS, 8192, 0, 0, 0, 0],
        );
        assert_eq!(read_b[0], STATUS_OK);
        let mut observed_b = [0u8; 4096];
        read_vmo(memory, &vmo_frames, 8192, &mut observed_b);
        assert_eq!(
            observed_b.as_slice(),
            block_b.as_slice(),
            "sectors 16..24 readback mismatch"
        );

        let exit_reply = rpc_call(
            &mut manager,
            memory,
            pid2,
            ep2,
            &mut corr,
            [OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
        );
        assert_eq!(exit_reply[0], STATUS_OK);
        assert_eq!(drive_to_exit(&mut manager, memory, pid2), Exit::Code(0));
        manager.broker.close(CLIENT_OWNER, ep2).unwrap();
        assert_eq!(manager.wait(memory, pid2).unwrap(), Some(Exit::Code(0)));
        assert_eq!(manager.hw.live_counts(), (0, 0, 0));

        (1u8, 1u8)
    } else {
        // --- Phase 2: separate VM boot verifying full 8 KiB + sentinel persistence ---
        assert_eq!(
            sector0,
            sentinel_sector(),
            "sector 0 sentinel mismatch on reboot"
        );

        write_vmo(memory, &vmo_frames, 0, &zero_block);
        write_vmo(memory, &vmo_frames, 4096, &zero_block);
        let read_a = rpc_call(
            &mut manager,
            memory,
            pid1,
            ep1,
            &mut corr,
            [OP_READ, 8, MULTI_SECTORS, 0, 0, 0, 0, 0],
        );
        assert_eq!(read_a[0], STATUS_OK, "Phase 2 READ 8..16 failed");
        let read_b = rpc_call(
            &mut manager,
            memory,
            pid1,
            ep1,
            &mut corr,
            [OP_READ, 16, MULTI_SECTORS, 4096, 0, 0, 0, 0],
        );
        assert_eq!(read_b[0], STATUS_OK, "Phase 2 READ 16..24 failed");

        let expected_a = fill_sectors(8, MULTI_SECTORS as usize);
        let expected_b = fill_sectors(16, MULTI_SECTORS as usize);
        let mut observed_a = [0u8; 4096];
        let mut observed_b = [0u8; 4096];
        read_vmo(memory, &vmo_frames, 0, &mut observed_a);
        read_vmo(memory, &vmo_frames, 4096, &mut observed_b);
        assert_eq!(
            observed_a.as_slice(),
            expected_a.as_slice(),
            "sectors 8..16 failed persistence across reboot"
        );
        assert_eq!(
            observed_b.as_slice(),
            expected_b.as_slice(),
            "sectors 16..24 failed persistence across reboot"
        );

        let exit_reply = rpc_call(
            &mut manager,
            memory,
            pid1,
            ep1,
            &mut corr,
            [OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
        );
        assert_eq!(exit_reply[0], STATUS_OK);
        assert_eq!(drive_to_exit(&mut manager, memory, pid1), Exit::Code(0));
        manager.broker.close(CLIENT_OWNER, ep1).unwrap();
        assert_eq!(manager.wait(memory, pid1).unwrap(), Some(Exit::Code(0)));
        assert_eq!(manager.hw.live_counts(), (0, 0, 0));

        (2u8, 0u8)
    };

    if let Some(freed) = manager.vmos.close(CLIENT_OWNER, client_vmo).unwrap() {
        memory.release_vmo_frames(&freed);
    }
    manager.broker.close_owner(CLIENT_OWNER);

    assert_eq!(manager.broker.counts(), (0, 0));
    assert_eq!(manager.vmos.live_counts(), (0, 0, 0));
    assert_eq!(manager.hw.live_counts(), (0, 0, 0));
    assert_eq!(
        memory.free_frames(),
        before,
        "physical frame leak detected in block-ring3"
    );

    let mut serial = Serial::take().expect("block-ring3 diagnostic owner");
    writeln!(
        serial,
        "RUSTIC BLOCK_RING3 verified=1 phase={phase} modern_virtio=1 multi_sector={MULTI_SECTORS} crash_recovered={crash_recovered} persisted=1 reclaimed=1 free_before={before} free_after={}",
        memory.free_frames()
    )
    .unwrap();
    serial.flush();
}
