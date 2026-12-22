// SPDX-License-Identifier: Apache-2.0
//! End-to-end Ring-3 bare-metal PCIe NVMe 1.4 driver verification (`mode=nvme`):
//! capability admission, PCIe class-match (`01:08`) discovery, multi-sector I/O
//! (8 sectors = 4 KiB) + `OP_FLUSH` over IPC + shared VMO, persistence across a
//! separate QEMU boot, and zero leaked hardware claims, VMOs, or physical frames.

use super::super::application;
use super::{Exit, Manager, Memory, Pid, State};
use crate::arch::{Serial, interrupts, interrupts::dispatch as irq_dispatch, pcie};
use alloc::vec::Vec;
use core::fmt::Write;
use rustic_abi::{application as app_abi, ipc as ipc_abi, runtime as rt_abi, vmo as vmo_abi};
use rustic_kernel::acpi::McfgEntry;

static ELF: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/nvme-drv.elf"
));
static MANIFEST: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/nvme-drv.manifest"
));

const CLIENT_OWNER: u64 = u64::MAX - 2;
const VMO_PAGES: u64 = 4;
const PAGE_BYTES: usize = 4096;
const SECTOR_BYTES: usize = 512;
const MULTI_SECTORS: u64 = 8; // 4 KiB per transfer
const STEP_BUDGET: usize = 20_000;

const OP_GEOMETRY: u64 = 1;
const OP_READ: u64 = 2;
const OP_WRITE: u64 = 3;
const OP_FLUSH: u64 = 4;
const OP_EXIT: u64 = 6;

const STATUS_OK: u64 = 0;
const STATUS_RANGE: u64 = 2;

const SENTINEL_MAGIC: &[u8; 16] = b"RUSTIC_NVME_OK\0\0";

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
        // SAFETY: `frames[page]` is an allocated RAM frame owned by the live kernel-client
        // VMO and mapped RW/NX in HHDM. No Ring-3 process executes during this synchronous
        // test helper, `data` is disjoint kernel storage, and `[page_off, page_off + chunk)`
        // stays strictly within this single 4 KiB frame.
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
        // SAFETY: `frames[page]` is an allocated RAM frame owned by the live kernel-client
        // VMO and mapped RW/NX in HHDM. No Ring-3 process executes during this synchronous
        // test helper, `out` is disjoint kernel storage, and `[page_off, page_off + chunk)`
        // stays strictly within this single 4 KiB frame.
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
        "nvme-drv.elf",
        ELF,
        app_abi::KNOWN,
    )
    .expect("admit and launch nvme-drv");
    if grant_device {
        manager
            .grant_device_cap(pid)
            .expect("grant CAP_DEVICE to nvme-drv");
    }
    let (client_ep, driver_ep) = manager
        .broker
        .connect(CLIENT_OWNER, pid.0)
        .expect("connect kernel client and nvme-drv");
    let driver_vmo = manager
        .vmos
        .share(CLIENT_OWNER, client_vmo, pid.0, vmo_abi::RIGHT_ALL)
        .expect("share VMO with nvme-drv");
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
        .expect("send IPC request to nvme-drv");
    for _ in 0..STEP_BUDGET {
        if let Ok(message) = manager.broker.peek(CLIENT_OWNER, client_ep) {
            assert_eq!(message.length(), ipc_abi::MAX_MESSAGE);
            let raw = message.encode();
            manager
                .broker
                .consume(CLIENT_OWNER, client_ep)
                .expect("consume nvme-drv reply");
            let reply_id = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            assert_eq!(reply_id, id, "mismatched IPC reply correlation");
            return rt_abi::decode(&raw[ipc_abi::HEADER..]).expect("decode reply words");
        }
        if matches!(manager.state(pid).unwrap(), State::Exited(_)) {
            panic!(
                "nvme-drv exited unexpectedly during RPC: {:?}",
                manager.state(pid)
            );
        }
        if manager.step(memory).unwrap().is_none() {
            let _ = interrupts::wait_next_tick();
        }
    }
    panic!("nvme-drv RPC timed out");
}

fn drive_to_exit(manager: &mut Manager, memory: &mut Memory, pid: Pid) -> Exit {
    for _ in 0..STEP_BUDGET {
        if let State::Exited(exit) = manager.state(pid).unwrap() {
            return exit;
        }
        if manager.step(memory).unwrap().is_none() {
            let _ = interrupts::wait_next_tick();
        }
    }
    panic!("nvme-drv failed to exit within step budget");
}

pub(crate) fn verify(memory: &mut Memory, mcfg: Vec<McfgEntry>) {
    // Enumerate PCIe devices before recording `before` so permanent ECAM mappings
    // do not distort per-driver physical frame reclamation accounting.
    let pci_devices = pcie::enumerate(memory, &mcfg);
    let before = memory.free_frames();

    let mut manager = Manager::new();
    manager.attach_pci(pci_devices, mcfg);

    // 1. Admission rejects `nvme-drv` without `CAP_DEVICE`.
    assert!(matches!(
        application::launch(
            &mut manager,
            memory,
            MANIFEST,
            "nvme-drv.elf",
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

    // 3. Ungranted process cannot invoke hardware syscalls (`PCI_FIND` denied -> exit 3).
    let (denied_pid, denied_ep) = spawn_driver(&mut manager, memory, client_vmo, false);
    assert_eq!(
        drive_to_exit(&mut manager, memory, denied_pid),
        Exit::Code(3),
        "nvme-drv without CAP_DEVICE must exit cleanly with code 3"
    );
    manager.broker.close(CLIENT_OWNER, denied_ep).unwrap();
    assert_eq!(
        manager.wait(memory, denied_pid).unwrap(),
        Some(Exit::Code(3))
    );
    assert_eq!(manager.hw.live_counts(), (0, 0, 0));

    // 4. Launch Ring-3 `nvme-drv` with `CAP_DEVICE` and verify namespace geometry.
    let mut corr = 1u64;
    let (pid, ep) = spawn_driver(&mut manager, memory, client_vmo, true);
    let geom = rpc_call(
        &mut manager,
        memory,
        pid,
        ep,
        &mut corr,
        [OP_GEOMETRY, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(geom[0], STATUS_OK, "NVMe OP_GEOMETRY failed");
    let sectors = geom[1];
    assert!(sectors >= 1024, "expected NVMe namespace >= 1024 sectors");
    assert_eq!(geom[2], 0, "expected writable NVMe namespace");
    assert_eq!(geom[3], MULTI_SECTORS, "expected 8-sector multi-sector cap");
    assert_eq!(geom[4], SECTOR_BYTES as u64, "expected 512-byte LBAs");

    // Verify out-of-range read is rejected cleanly by the Ring-3 NVMe driver.
    let oob = rpc_call(
        &mut manager,
        memory,
        pid,
        ep,
        &mut corr,
        [OP_READ, sectors, 1, 0, 0, 0, 0, 0],
    );
    assert_eq!(oob[0], STATUS_RANGE);

    // Confirm active PCIe claim + MSI-X IRQ binding, BAR0 MMIO mapping, and 6-page DMA buffer while live.
    let (claimed, mmio, dma) = manager.hw.live_counts();
    assert_eq!(
        claimed, 2,
        "expected 1 active PCIe NVMe claim + 1 MSI-X IRQ handle"
    );
    assert!(mmio >= 1, "expected active BAR0 MMIO mapping");
    assert_eq!(dma, 1, "expected 1 active 6-page DMA buffer");

    // Read sector 0 to detect Phase 1 (fresh zero image) vs Phase 2 (persisted reboot).
    let zero_block = [0u8; 4096];
    write_vmo(memory, &vmo_frames, 0, &zero_block);
    let read0 = rpc_call(
        &mut manager,
        memory,
        pid,
        ep,
        &mut corr,
        [OP_READ, 0, 1, 0, 0, 0, 0, 0],
    );
    assert_eq!(read0[0], STATUS_OK, "NVMe read sector 0 failed");
    let mut sector0 = [0u8; SECTOR_BYTES];
    read_vmo(memory, &vmo_frames, 0, &mut sector0);

    let phase = if sector0 == [0u8; SECTOR_BYTES] {
        // --- Phase 1: write 8 sectors (4 KiB) + sector 0 sentinel + OP_FLUSH + readback ---
        let block = fill_sectors(8, MULTI_SECTORS as usize);
        write_vmo(memory, &vmo_frames, 0, &block);
        let wr_data = rpc_call(
            &mut manager,
            memory,
            pid,
            ep,
            &mut corr,
            [OP_WRITE, 8, MULTI_SECTORS, 0, 0, 0, 0, 0],
        );
        assert_eq!(
            wr_data[0], STATUS_OK,
            "NVMe multi-sector WRITE 8..16 failed"
        );

        let sentinel = sentinel_sector();
        write_vmo(memory, &vmo_frames, 4096, &sentinel);
        let wr_sentinel = rpc_call(
            &mut manager,
            memory,
            pid,
            ep,
            &mut corr,
            [OP_WRITE, 0, 1, 4096, 0, 0, 0, 0],
        );
        assert_eq!(
            wr_sentinel[0], STATUS_OK,
            "NVMe sector 0 sentinel WRITE failed"
        );

        let flush = rpc_call(
            &mut manager,
            memory,
            pid,
            ep,
            &mut corr,
            [OP_FLUSH, 0, 0, 0, 0, 0, 0, 0],
        );
        assert_eq!(flush[0], STATUS_OK, "NVMe OP_FLUSH failed");

        write_vmo(memory, &vmo_frames, 8192, &zero_block);
        let rd_back = rpc_call(
            &mut manager,
            memory,
            pid,
            ep,
            &mut corr,
            [OP_READ, 8, MULTI_SECTORS, 8192, 0, 0, 0, 0],
        );
        assert_eq!(rd_back[0], STATUS_OK, "NVMe multi-sector READ 8..16 failed");
        let mut observed = [0u8; 4096];
        read_vmo(memory, &vmo_frames, 8192, &mut observed);
        assert_eq!(
            observed.as_slice(),
            block.as_slice(),
            "NVMe Phase 1 readback mismatch for sectors 8..16"
        );
        1u8
    } else {
        // --- Phase 2: separate QEMU boot verifying persistence across reboot ---
        assert_eq!(
            sector0,
            sentinel_sector(),
            "NVMe sector 0 sentinel mismatch across reboot"
        );
        write_vmo(memory, &vmo_frames, 0, &zero_block);
        let rd_persisted = rpc_call(
            &mut manager,
            memory,
            pid,
            ep,
            &mut corr,
            [OP_READ, 8, MULTI_SECTORS, 0, 0, 0, 0, 0],
        );
        assert_eq!(
            rd_persisted[0], STATUS_OK,
            "NVMe Phase 2 multi-sector READ 8..16 failed"
        );
        let expected = fill_sectors(8, MULTI_SECTORS as usize);
        let mut observed = [0u8; 4096];
        read_vmo(memory, &vmo_frames, 0, &mut observed);
        assert_eq!(
            observed.as_slice(),
            expected.as_slice(),
            "NVMe sectors 8..16 failed persistence across reboot"
        );
        2u8
    };

    // Clean NVMe normal shutdown (`OP_EXIT`), reap, and strict leak assertions.
    let exit_reply = rpc_call(
        &mut manager,
        memory,
        pid,
        ep,
        &mut corr,
        [OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(exit_reply[0], STATUS_OK, "NVMe OP_EXIT failed");
    assert_eq!(drive_to_exit(&mut manager, memory, pid), Exit::Code(0));
    manager.broker.close(CLIENT_OWNER, ep).unwrap();
    assert_eq!(manager.wait(memory, pid).unwrap(), Some(Exit::Code(0)));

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
        "physical frame leak detected in mode=nvme"
    );

    let msix_irqs = irq_dispatch::msix_total();
    assert!(
        msix_irqs > 0,
        "expected hardware MSI-X interrupts from QEMU NVMe controller"
    );

    let mut serial = Serial::take().expect("nvme diagnostic owner");
    writeln!(
        serial,
        "RUSTIC NVME verified=1 phase={phase} sectors={sectors} multi_sector={MULTI_SECTORS} msix_irqs={msix_irqs} persisted=1 reclaimed=1 free_before={before} free_after={}",
        memory.free_frames()
    )
    .unwrap();
    serial.flush();
}
