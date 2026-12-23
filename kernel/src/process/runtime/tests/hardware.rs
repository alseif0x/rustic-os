// SPDX-License-Identifier: Apache-2.0
//! End-to-end Ring-3 bare-metal hardware driver verification (`mode=hardware`):
//! exercises ACPI `FADT`/`DSDT` `\_S5`, PCIe AHCI 1.3.1 SATA (`ahci-drv`),
//! Intel `e1000e` NIC (`e1000e-drv` + live DHCPv4 DISCOVER/OFFER),
//! USB xHCI 1.2 + HID (`xhci-drv`), and modern VirtIO 1.0 `virtio-gpu` 2D
//! (`virtio-gpu-drv`) with zero leaked handles, claims, VMOs, or physical frames.

use super::super::application;
use super::{Exit, Manager, Memory, Pid, State};
use crate::arch::{Serial, interrupts, pcie, power};
use alloc::vec::Vec;
use core::fmt::Write;
use rustic_abi::{application as app_abi, ipc as ipc_abi, runtime as rt_abi, vmo as vmo_abi};
use rustic_kernel::acpi::McfgEntry;

static AHCI_ELF: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/ahci-drv.elf"
));
static AHCI_MANIFEST: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/ahci-drv.manifest"
));

static E1000E_ELF: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/e1000e-drv.elf"
));
static E1000E_MANIFEST: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/e1000e-drv.manifest"
));

static XHCI_ELF: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/xhci-drv.elf"
));
static XHCI_MANIFEST: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/xhci-drv.manifest"
));

static GPU_ELF: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/virtio-gpu-drv.elf"
));
static GPU_MANIFEST: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/virtio-gpu-drv.manifest"
));

static SND_ELF: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/virtio-snd-drv.elf"
));
static SND_MANIFEST: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/virtio-snd-drv.manifest"
));

static RTL8169_ELF: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/rtl8169-drv.elf"
));
static RTL8169_MANIFEST: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/rtl8169-drv.manifest"
));

static HDA_ELF: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/hda-drv.elf"
));
static HDA_MANIFEST: &[u8] = include_bytes!(concat!(
    env!("RUSTIC_APPLICATION_DIRECTORY"),
    "/hda-drv.manifest"
));

const CLIENT_OWNER: u64 = u64::MAX - 3;
const PAGE_BYTES: usize = 4096;
const SECTOR_BYTES: usize = 512;
const MULTI_SECTORS: u64 = 8;
const STEP_BUDGET: usize = 25_000;

const BLK_OP_GEOMETRY: u64 = 1;
const BLK_OP_READ: u64 = 2;
const BLK_OP_WRITE: u64 = 3;
const BLK_OP_FLUSH: u64 = 4;
const BLK_OP_EXIT: u64 = 6;
const BLK_STATUS_OK: u64 = 0;
const BLK_STATUS_RANGE: u64 = 2;

const NET_OP_ATTACH_VMO: u64 = 1;
const NET_OP_INFO: u64 = 2;
const NET_OP_SEND_FRAME: u64 = 3;
const NET_OP_RECV_FRAME: u64 = 4;
const NET_OP_EXIT: u64 = 5;

const INPUT_OP_INFO: u64 = 2;
const INPUT_OP_POLL: u64 = 3;
const INPUT_OP_EXIT: u64 = 4;

const GPU_OP_ATTACH_VMO: u64 = 1;
const GPU_OP_INFO: u64 = 2;
const GPU_OP_PRESENT: u64 = 3;
const GPU_OP_EXIT: u64 = 4;

const SND_OP_SET_VOLUME: u64 = 1;
const SND_OP_INFO: u64 = 2;
const SND_OP_PLAY_TONE: u64 = 3;
const SND_OP_EXIT: u64 = 4;

const AHCI_SENTINEL_MAGIC: &[u8; 16] = b"RUSTIC_AHCI_OK\0\0";
const USB_SENTINEL_MAGIC: &[u8; 16] = b"RUSTIC_USB_BOT1\0";
const EXPECTED_E1000E_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x11, 0x22, 0x33];
const EXPECTED_RTL_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x44, 0x55, 0x66];

fn sector_pattern(sector: u64) -> [u8; SECTOR_BYTES] {
    core::array::from_fn(|i| ((sector.wrapping_mul(19) + (i as u64) * 31) % 251 + 1) as u8)
}

fn sentinel_sector() -> [u8; SECTOR_BYTES] {
    let mut buf = [0u8; SECTOR_BYTES];
    buf[..16].copy_from_slice(AHCI_SENTINEL_MAGIC);
    for (i, byte) in buf[16..].iter_mut().enumerate() {
        *byte = ((i * 23 + 11) % 251 + 1) as u8;
    }
    buf
}

fn expected_usb_sentinel_fnv1a() -> u64 {
    let mut buf = [0u8; SECTOR_BYTES];
    buf[..16].copy_from_slice(USB_SENTINEL_MAGIC);
    for (i, byte) in buf[16..].iter_mut().enumerate() {
        *byte = ((i * 37 + 17) % 251 + 1) as u8;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in buf {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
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
        .expect("send IPC request to Ring-3 driver");
    for _ in 0..STEP_BUDGET {
        if let Ok(message) = manager.broker.peek(CLIENT_OWNER, client_ep) {
            assert_eq!(message.length(), ipc_abi::MAX_MESSAGE);
            let raw = message.encode();
            manager
                .broker
                .consume(CLIENT_OWNER, client_ep)
                .expect("consume driver reply");
            let reply_id = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            assert_eq!(reply_id, id, "mismatched IPC reply correlation");
            return rt_abi::decode(&raw[ipc_abi::HEADER..]).expect("decode reply words");
        }
        if matches!(manager.state(pid).unwrap(), State::Exited(_)) {
            panic!(
                "driver pid={} exited unexpectedly during RPC (op={}): {:?}",
                pid.0,
                words[0],
                manager.state(pid)
            );
        }
        if manager.step(memory).unwrap().is_none() {
            let _ = interrupts::wait_next_tick();
        }
    }
    panic!(
        "Ring-3 hardware driver RPC timed out (pid={} op={} iommu={:?})",
        pid.0,
        words[0],
        crate::arch::iommu::status()
    );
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
    panic!("Ring-3 hardware driver failed to exit within step budget");
}

fn spawn_with_cap(
    manager: &mut Manager,
    memory: &mut Memory,
    manifest: &[u8],
    name: &str,
    elf: &[u8],
    arg1: u64,
) -> (Pid, u64) {
    let pid = application::launch(manager, memory, manifest, name, elf, app_abi::KNOWN)
        .expect("admit Ring-3 hardware driver");
    manager
        .grant_device_cap(pid)
        .expect("grant CAP_DEVICE to Ring-3 hardware driver");
    let (client_ep, driver_ep) = manager
        .broker
        .connect(CLIENT_OWNER, pid.0)
        .expect("connect kernel test client to driver");
    manager.bootstrap(pid, [driver_ep, arg1, 0]);
    (pid, client_ep)
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < header.len() {
        sum += u32::from(u16::from_be_bytes([header[i], header[i + 1]]));
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a minimal valid Ethernet II + IPv4 + UDP + RFC 2131 DHCPv4 DISCOVER broadcast frame.
fn build_dhcp_discover_frame(mac: [u8; 6], xid: u32) -> Vec<u8> {
    let mut bootp = [0u8; 244];
    bootp[0] = 1; // BOOTREQUEST
    bootp[1] = 1; // Ethernet
    bootp[2] = 6; // HLEN
    bootp[4..8].copy_from_slice(&xid.to_be_bytes());
    bootp[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // BROADCAST flag
    bootp[28..34].copy_from_slice(&mac);
    // DHCP magic cookie 99.130.83.99
    bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
    // Option 53 = DHCPDISCOVER (1), Option 255 = END
    bootp[240] = 53;
    bootp[241] = 1;
    bootp[242] = 1;
    bootp[243] = 255;

    let udp_len = (8 + bootp.len()) as u16;
    let ip_len = (20 + usize::from(udp_len)) as u16;
    let mut frame = Vec::with_capacity(14 + usize::from(ip_len));
    // Ethernet header: broadcast dst, our MAC src, IPv4 (0x0800)
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 header (0.0.0.0 -> 255.255.255.255, UDP=17)
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[16..20].copy_from_slice(&[255, 255, 255, 255]);
    let csum = ipv4_checksum(&ip);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&ip);
    // UDP header: port 68 -> port 67 (checksum 0 allowed in IPv4 UDP)
    frame.extend_from_slice(&68u16.to_be_bytes());
    frame.extend_from_slice(&67u16.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&bootp);
    frame
}

fn is_dhcp_offer(frame: &[u8], expected_xid: u32) -> Option<[u8; 4]> {
    if frame.len() < 14 + 20 + 8 + 240 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
        return None;
    }
    let ip = &frame[14..];
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ihl < 20 || ip[9] != 17 || ip.len() < ihl + 8 + 240 {
        return None;
    }
    let udp = &ip[ihl..];
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    if dst_port != 68 {
        return None;
    }
    let bootp = &udp[8..];
    if bootp[0] != 2 {
        return None; // BOOTREPLY
    }
    let xid = u32::from_be_bytes([bootp[4], bootp[5], bootp[6], bootp[7]]);
    if xid != expected_xid || bootp[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let yiaddr = [bootp[16], bootp[17], bootp[18], bootp[19]];
    (yiaddr != [0, 0, 0, 0]).then_some(yiaddr)
}

fn verify_ahci(manager: &mut Manager, memory: &mut Memory) -> u64 {
    // Admission rejects `ahci-drv` without CAP_DEVICE.
    assert!(matches!(
        application::launch(
            manager,
            memory,
            AHCI_MANIFEST,
            "ahci-drv.elf",
            AHCI_ELF,
            app_abi::KNOWN & !app_abi::DEVICE,
        ),
        Err(application::Error::Denied)
    ));

    let vmo_frames = memory
        .alloc_vmo_frames(4)
        .expect("allocate AHCI shared VMO");
    let client_vmo = manager
        .vmos
        .create(CLIENT_OWNER, vmo_frames.clone())
        .expect("register AHCI shared VMO");

    let pid = application::launch(
        manager,
        memory,
        AHCI_MANIFEST,
        "ahci-drv.elf",
        AHCI_ELF,
        app_abi::KNOWN,
    )
    .expect("launch ahci-drv");
    manager
        .grant_device_cap(pid)
        .expect("grant CAP_DEVICE to ahci-drv");
    let (ep, drv_ep) = manager
        .broker
        .connect(CLIENT_OWNER, pid.0)
        .expect("connect ahci-drv");
    let drv_vmo = manager
        .vmos
        .share(CLIENT_OWNER, client_vmo, pid.0, vmo_abi::RIGHT_ALL)
        .expect("share VMO with ahci-drv");
    manager.bootstrap(pid, [drv_ep, drv_vmo, 0]);

    let mut corr = 1u64;
    let geom = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [BLK_OP_GEOMETRY, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(geom[0], BLK_STATUS_OK, "AHCI OP_GEOMETRY failed");
    let sectors = geom[1];
    assert!(sectors >= 1024, "expected AHCI SATA disk >= 1024 sectors");
    assert_eq!(geom[3], MULTI_SECTORS);
    assert_eq!(geom[4], SECTOR_BYTES as u64);

    let oob = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [BLK_OP_READ, sectors, 1, 0, 0, 0, 0, 0],
    );
    assert_eq!(oob[0], BLK_STATUS_RANGE);

    // Multi-sector write (8 sectors = 4 KiB) + sector 0 sentinel + OP_FLUSH + readback.
    let block = fill_sectors(8, MULTI_SECTORS as usize);
    write_vmo(memory, &vmo_frames, 0, &block);
    let wr = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [BLK_OP_WRITE, 8, MULTI_SECTORS, 0, 0, 0, 0, 0],
    );
    assert_eq!(wr[0], BLK_STATUS_OK, "AHCI multi-sector write failed");

    let sentinel = sentinel_sector();
    write_vmo(memory, &vmo_frames, 4096, &sentinel);
    let wr0 = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [BLK_OP_WRITE, 0, 1, 4096, 0, 0, 0, 0],
    );
    assert_eq!(wr0[0], BLK_STATUS_OK, "AHCI sector 0 write failed");

    let fl = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [BLK_OP_FLUSH, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(fl[0], BLK_STATUS_OK, "AHCI OP_FLUSH failed");

    write_vmo(memory, &vmo_frames, 8192, &[0u8; 4096]);
    let rd = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [BLK_OP_READ, 8, MULTI_SECTORS, 8192, 0, 0, 0, 0],
    );
    assert_eq!(rd[0], BLK_STATUS_OK, "AHCI multi-sector read failed");
    let mut observed = [0u8; 4096];
    read_vmo(memory, &vmo_frames, 8192, &mut observed);
    assert_eq!(
        observed.as_slice(),
        block.as_slice(),
        "AHCI readback mismatch"
    );

    let ex = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [BLK_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(ex[0], BLK_STATUS_OK);
    assert_eq!(drive_to_exit(manager, memory, pid), Exit::Code(0));
    manager.broker.close(CLIENT_OWNER, ep).unwrap();
    assert_eq!(manager.wait(memory, pid).unwrap(), Some(Exit::Code(0)));
    if let Some(freed) = manager.vmos.close(CLIENT_OWNER, client_vmo).unwrap() {
        memory.release_vmo_frames(&freed);
    }
    sectors
}

fn verify_nic(
    manager: &mut Manager,
    memory: &mut Memory,
    manifest: &[u8],
    name: &str,
    elf: &[u8],
    expected_mac: [u8; 6],
    xid: u32,
) -> bool {
    let vmo_frames = memory.alloc_vmo_frames(2).expect("allocate NIC shared VMO");
    let client_vmo = manager
        .vmos
        .create(CLIENT_OWNER, vmo_frames.clone())
        .expect("register NIC shared VMO");

    let (pid, ep) = spawn_with_cap(manager, memory, manifest, name, elf, 0);
    let drv_vmo = manager
        .vmos
        .share(CLIENT_OWNER, client_vmo, pid.0, vmo_abi::RIGHT_ALL)
        .expect("share VMO with NIC driver");

    let mut corr = 1u64;
    let info = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [NET_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(info[0], 0, "NIC OP_INFO failed");
    let mac_bytes = info[1].to_le_bytes();
    let mac = [
        mac_bytes[0],
        mac_bytes[1],
        mac_bytes[2],
        mac_bytes[3],
        mac_bytes[4],
        mac_bytes[5],
    ];
    assert_eq!(mac, expected_mac, "unexpected NIC MAC address");
    assert_eq!(info[2], 1500, "unexpected NIC MTU");

    let att = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [NET_OP_ATTACH_VMO, drv_vmo, 8192, 0, 0, 0, 0, 0],
    );
    assert_eq!(att[0], 0, "NIC OP_ATTACH_VMO failed");

    let discover = build_dhcp_discover_frame(mac, xid);
    write_vmo(memory, &vmo_frames, 0, &discover);
    let sent = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [NET_OP_SEND_FRAME, 0, discover.len() as u64, 0, 0, 0, 0, 0],
    );
    assert_eq!(sent[0], 0, "NIC OP_SEND_FRAME failed");
    assert_eq!(sent[1], discover.len() as u64);

    let mut got_offer = false;
    let mut rx_buf = [0u8; 1514];
    for _ in 0..8 {
        let rx = rpc_call(
            manager,
            memory,
            pid,
            ep,
            &mut corr,
            [NET_OP_RECV_FRAME, 4096, 1514, 25, 0, 0, 0, 0],
        );
        assert_eq!(rx[0], 0, "NIC OP_RECV_FRAME failed");
        let len = rx[1] as usize;
        if len >= 14 && len <= rx_buf.len() {
            read_vmo(memory, &vmo_frames, 4096, &mut rx_buf[..len]);
            if let Some(ip) = is_dhcp_offer(&rx_buf[..len], xid) {
                assert_eq!(ip[0], 10, "expected SLIRP 10.0.2.x DHCP offer");
                got_offer = true;
                break;
            }
        }
    }
    assert!(got_offer, "expected live DHCPv4 OFFER over {name}");

    let ex = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [NET_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(ex[0], 0);
    assert_eq!(drive_to_exit(manager, memory, pid), Exit::Code(0));
    manager.broker.close(CLIENT_OWNER, ep).unwrap();
    assert_eq!(manager.wait(memory, pid).unwrap(), Some(Exit::Code(0)));
    if let Some(freed) = manager.vmos.close(CLIENT_OWNER, client_vmo).unwrap() {
        memory.release_vmo_frames(&freed);
    }
    got_offer
}

fn verify_e1000e(manager: &mut Manager, memory: &mut Memory) -> bool {
    verify_nic(
        manager,
        memory,
        E1000E_MANIFEST,
        "e1000e-drv.elf",
        E1000E_ELF,
        EXPECTED_E1000E_MAC,
        0x5255_5354,
    )
}

fn verify_rtl8169(manager: &mut Manager, memory: &mut Memory) -> bool {
    verify_nic(
        manager,
        memory,
        RTL8169_MANIFEST,
        "rtl8169-drv.elf",
        RTL8169_ELF,
        EXPECTED_RTL_MAC,
        0x5254_4c39,
    )
}

fn verify_xhci(manager: &mut Manager, memory: &mut Memory) -> (u64, u64, u64, u64) {
    let (pid, ep) = spawn_with_cap(manager, memory, XHCI_MANIFEST, "xhci-drv.elf", XHCI_ELF, 0);
    let mut corr = 1u64;
    let info = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [INPUT_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(info[0], 0, "xHCI INPUT_OP_INFO failed");
    let devs = info[1];
    let kbds = info[2];
    let ptrs = info[3];
    let msc_count = info[4];
    let msc_sectors = info[5];
    let msc_lba0_hash = info[6];
    assert!(
        devs >= 2 && kbds >= 1 && ptrs >= 1,
        "expected USB HID keyboard & mouse via xHCI: devs={devs} kbds={kbds} ptrs={ptrs}"
    );
    assert!(
        msc_count >= 1 && msc_sectors >= 2048,
        "expected USB Mass Storage BOT device via xHCI: msc_count={msc_count} msc_sectors={msc_sectors}"
    );
    assert_eq!(
        msc_lba0_hash,
        expected_usb_sentinel_fnv1a(),
        "xHCI USB Mass Storage SCSI READ(10) LBA 0 digest mismatch"
    );
    let usb_net_word = info[7];
    let usb_nets = usb_net_word >> 48;
    assert!(usb_nets >= 1, "expected >= 1 xHCI USB-Ethernet adapter");
    // QEMU 8.2 `hw/usb/dev-network.c` rewrites the guest CDC-ECM MAC first octet
    // to `0x40` (`40:54:00:77:88:99`) to avoid colliding with the host-side `52:54:...`
    // address, while QEMU 10.x emits the configured `52:54:00:77:88:99` verbatim.
    let usb_mac = usb_net_word & 0x0000_FFFF_FFFF_FFFF;
    assert!(
        usb_mac == 0x5254_0077_8899 || usb_mac == 0x4054_0077_8899,
        "xHCI USB-Ethernet CDC-ECM MAC mismatch: {usb_mac:#014x}"
    );

    let polled = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [INPUT_OP_POLL, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(polled[0], 0, "xHCI INPUT_OP_POLL failed");

    let ex = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [INPUT_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(ex[0], 0);
    assert_eq!(drive_to_exit(manager, memory, pid), Exit::Code(0));
    manager.broker.close(CLIENT_OWNER, ep).unwrap();
    assert_eq!(manager.wait(memory, pid).unwrap(), Some(Exit::Code(0)));
    (kbds, ptrs, msc_sectors, usb_nets)
}

fn verify_virtio_gpu(manager: &mut Manager, memory: &mut Memory) -> (u64, u64, u64) {
    let vmo_frames = memory
        .alloc_vmo_frames(4)
        .expect("allocate virtio-gpu shared VMO");
    let client_vmo = manager
        .vmos
        .create(CLIENT_OWNER, vmo_frames.clone())
        .expect("register virtio-gpu shared VMO");

    // Fill 64x64 BGRA test tile (16 KiB) with a deterministic gradient.
    let mut tile = [0u8; 64 * 64 * 4];
    for (i, px) in tile.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        px[0] = (i & 0xff) as u8;
        px[1] = ((i >> 6) & 0xff) as u8;
        px[2] = 0xc0;
        px[3] = 0xff;
    }
    write_vmo(memory, &vmo_frames, 0, &tile);

    let (pid, ep) = spawn_with_cap(
        manager,
        memory,
        GPU_MANIFEST,
        "virtio-gpu-drv.elf",
        GPU_ELF,
        0,
    );
    let drv_vmo = manager
        .vmos
        .share(
            CLIENT_OWNER,
            client_vmo,
            pid.0,
            vmo_abi::RIGHT_READ | vmo_abi::RIGHT_MAP,
        )
        .expect("share VMO with virtio-gpu-drv");

    let mut corr = 1u64;
    let info = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [GPU_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(info[0], 0, "virtio-gpu GPU_OP_INFO failed");
    let width = info[1];
    let height = info[2];
    assert!(
        width >= 64 && height >= 64,
        "unexpected virtio-gpu geometry {width}x{height}"
    );

    let att = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [GPU_OP_ATTACH_VMO, drv_vmo, tile.len() as u64, 0, 0, 0, 0, 0],
    );
    assert_eq!(att[0], 0, "virtio-gpu GPU_OP_ATTACH_VMO failed");

    let pres = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [GPU_OP_PRESENT, 0, 0, 64, 64, 0, 0, 0],
    );
    assert_eq!(pres[0], 0, "virtio-gpu GPU_OP_PRESENT failed");
    let flushes = pres[1];
    assert_eq!(flushes, 1);

    let ex = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [GPU_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(ex[0], 0);
    assert_eq!(drive_to_exit(manager, memory, pid), Exit::Code(0));
    manager.broker.close(CLIENT_OWNER, ep).unwrap();
    assert_eq!(manager.wait(memory, pid).unwrap(), Some(Exit::Code(0)));
    if let Some(freed) = manager.vmos.close(CLIENT_OWNER, client_vmo).unwrap() {
        memory.release_vmo_frames(&freed);
    }
    (width, height, flushes)
}

fn verify_virtio_snd(manager: &mut Manager, memory: &mut Memory) -> (u64, u64) {
    let (pid, ep) = spawn_with_cap(
        manager,
        memory,
        SND_MANIFEST,
        "virtio-snd-drv.elf",
        SND_ELF,
        0,
    );

    let mut corr = 1u64;
    let info = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [SND_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(info[0], 0, "virtio-snd SND_OP_INFO failed");
    let streams = info[1];
    assert!(streams >= 1, "expected >= 1 virtio-snd PCM stream");

    let vol = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [SND_OP_SET_VOLUME, 75, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(vol[0], 0, "virtio-snd SND_OP_SET_VOLUME failed");
    assert_eq!(vol[1], 75);

    let tone = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [SND_OP_PLAY_TONE, 440, 25, 0, 0, 0, 0, 0],
    );
    assert_eq!(tone[0], 0, "virtio-snd SND_OP_PLAY_TONE failed");
    let tones = tone[2];
    assert_eq!(tones, 1);

    let ex = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [SND_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(ex[0], 0);
    assert_eq!(drive_to_exit(manager, memory, pid), Exit::Code(0));
    manager.broker.close(CLIENT_OWNER, ep).unwrap();
    assert_eq!(manager.wait(memory, pid).unwrap(), Some(Exit::Code(0)));
    (streams, tones)
}

fn verify_hda(manager: &mut Manager, memory: &mut Memory) -> (u64, u64, u64) {
    let (pid, ep) = spawn_with_cap(manager, memory, HDA_MANIFEST, "hda-drv.elf", HDA_ELF, 0);

    let mut corr = 1u64;
    let info = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [SND_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(info[0], 0, "hda-drv SND_OP_INFO failed");
    let streams = info[1];
    let codecs = info[2];
    let vendor_id = info[7];
    assert!(streams >= 1, "expected >= 1 Intel HDA output stream");
    assert!(codecs >= 1, "expected >= 1 Intel HDA codec");
    assert!(
        vendor_id != 0,
        "expected non-zero HDA codec vendor ID via CORB/RIRB"
    );

    let vol = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [SND_OP_SET_VOLUME, 70, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(vol[0], 0);
    assert_eq!(vol[1], 70);

    let tone = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [SND_OP_PLAY_TONE, 440, 25, 0, 0, 0, 0, 0],
    );
    assert_eq!(tone[0], 0, "hda-drv SND_OP_PLAY_TONE failed");
    let tones = tone[2];
    assert_eq!(tones, 1);

    let ex = rpc_call(
        manager,
        memory,
        pid,
        ep,
        &mut corr,
        [SND_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(ex[0], 0);
    assert_eq!(drive_to_exit(manager, memory, pid), Exit::Code(0));
    manager.broker.close(CLIENT_OWNER, ep).unwrap();
    assert_eq!(manager.wait(memory, pid).unwrap(), Some(Exit::Code(0)));
    (codecs, streams, tones)
}

pub(crate) fn verify(memory: &mut Memory, mcfg: Vec<McfgEntry>) {
    let (acpi_pm1a, acpi_s5, acpi_reset) = power::status();
    assert!(
        acpi_pm1a != 0 && acpi_s5,
        "ACPI FADT/DSDT S5 not detected: pm1a={acpi_pm1a:#x} s5={acpi_s5}"
    );
    let iommu_before = crate::arch::iommu::status();
    assert!(
        iommu_before.units >= 1 && iommu_before.enabled,
        "Intel VT-d IOMMU not active in mode=hardware: {iommu_before:?}"
    );

    let pci_devices = pcie::enumerate(memory, &mcfg);
    let before = memory.free_frames();

    let mut manager = Manager::new();
    manager.attach_pci(pci_devices, mcfg);

    let ahci_sectors = verify_ahci(&mut manager, memory);
    let e1000e_dhcp = verify_e1000e(&mut manager, memory);
    let rtl_dhcp = verify_rtl8169(&mut manager, memory);
    let (xhci_kbds, xhci_ptrs, xhci_usb_sectors, xhci_usb_nets) = verify_xhci(&mut manager, memory);
    let (gpu_w, gpu_h, gpu_flushes) = verify_virtio_gpu(&mut manager, memory);
    let (snd_streams, snd_tones) = verify_virtio_snd(&mut manager, memory);
    let (hda_codecs, hda_streams, hda_tones) = verify_hda(&mut manager, memory);

    manager.broker.close_owner(CLIENT_OWNER);
    assert_eq!(manager.broker.counts(), (0, 0));
    assert_eq!(manager.vmos.live_counts(), (0, 0, 0));
    assert_eq!(manager.hw.live_counts(), (0, 0, 0));
    assert_eq!(manager.text_cache.live_counts(), (0, 0));
    let iommu_after = crate::arch::iommu::status();
    assert_eq!(
        iommu_after.mapped_pages, 0,
        "Intel VT-d IOMMU SLPT leaked mapped DMA pages"
    );
    assert!(
        iommu_after.iotlb_flushes > iommu_before.iotlb_flushes,
        "expected hardware VT-d IOTLB flushes during Ring-3 DMA"
    );
    assert_eq!(
        memory.free_frames(),
        before,
        "physical frame leak detected in mode=hardware"
    );

    let mut serial = Serial::take().expect("hardware diagnostic owner");
    writeln!(
        serial,
        "RUSTIC HARDWARE verified=1 acpi_pm1a={acpi_pm1a} acpi_s5={} acpi_reset={} iommu_units={} iommu_te={} iommu_flushes={} ahci_sectors={ahci_sectors} e1000e_dhcp={} rtl_dhcp={} xhci_kbds={xhci_kbds} xhci_ptrs={xhci_ptrs} xhci_usb_sectors={xhci_usb_sectors} xhci_usb_nets={xhci_usb_nets} gpu_w={gpu_w} gpu_h={gpu_h} gpu_flushes={gpu_flushes} snd_streams={snd_streams} snd_tones={snd_tones} hda_codecs={hda_codecs} hda_streams={hda_streams} hda_tones={hda_tones} reclaimed=1 free_before={before} free_after={}",
        u8::from(acpi_s5),
        u8::from(acpi_reset),
        iommu_after.units,
        u8::from(iommu_after.enabled),
        iommu_after.iotlb_flushes,
        u8::from(e1000e_dhcp),
        u8::from(rtl_dhcp),
        memory.free_frames()
    )
    .unwrap();
    serial.flush();
}
