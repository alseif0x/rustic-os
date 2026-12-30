// SPDX-License-Identifier: Apache-2.0
//! Bidirectional L2 Ethernet and `0x88B5` (`"RDRV"`) Wi-Fi/Bluetooth control-plane
//! multiplexer bridging [`VirtioMmioBus`] guest queues with host networking (`M80`).

use alloc::{collections::VecDeque, string::String, vec::Vec};

use crate::{guest_mem::GuestMem, virtio_mmio::VirtioMmioBus};

/// IEEE 802 Local Experimental EtherType 1 carrying RusticOS Driver-Domain control frames.
pub const ETHERTYPE_RDRV_CTRL: u16 = 0x88B5;
/// Four-byte wire magic identifying a RusticOS Driver-Domain control payload.
pub const RDRV_MAGIC: [u8; 4] = *b"RDRV";
/// Wire protocol version for `"RDRV"` control frames.
pub const RDRV_VERSION: u8 = 1;

const ETH_HDR_LEN: usize = 14;
const RDRV_HDR_LEN: usize = ETH_HDR_LEN + 8;
const MAX_ETH_FRAME_BYTES: usize = 2048;
/// Maximum standard Ethernet II L2 frame size (14B header + 1500B MTU, excluding FCS).
pub const MAX_L2_ETH_FRAME_BYTES: usize = 1514;
const MAX_QUEUE_DEPTH: usize = 512;

const KIND_WIFI_SCAN_REQ: u8 = 1;
const KIND_WIFI_SCAN_RESP: u8 = 2;
const KIND_WIFI_CONNECT_REQ: u8 = 3;
const KIND_WIFI_CONNECT_RESP: u8 = 4;
const KIND_WIFI_DISCONNECT_REQ: u8 = 5;
const KIND_BT_SCAN_REQ: u8 = 6;
const KIND_BT_SCAN_RESP: u8 = 7;
const KIND_BT_PAIR_REQ: u8 = 8;
const KIND_BT_PAIR_RESP: u8 = 9;
const KIND_BT_DISCONNECT_REQ: u8 = 10;

/// Typed control-plane messages multiplexed alongside raw Ethernet II frames over `0x88B5`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriverControlMsg {
    WifiScanReq,
    WifiScanResp(String),
    WifiConnectReq { ssid: String, passphrase_len: u8 },
    WifiConnectResp { ok: bool, detail: String },
    WifiDisconnectReq,
    BtScanReq,
    BtScanResp(String),
    BtPairReq { addr: String },
    BtPairResp { ok: bool, detail: String },
    BtDisconnectReq { addr: String },
}

/// Snapshot counters for [`WifiDataPlaneBridge`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DataPlaneStats {
    pub l2_tx_frames: u64,
    pub l2_rx_frames: u64,
    pub ctrl_rx_msgs: u64,
    pub ctrl_tx_msgs: u64,
}

fn encode_payload(msg: &DriverControlMsg) -> (u8, Vec<u8>) {
    let mut p = Vec::new();
    let kind = match msg {
        DriverControlMsg::WifiScanReq => KIND_WIFI_SCAN_REQ,
        DriverControlMsg::WifiDisconnectReq => KIND_WIFI_DISCONNECT_REQ,
        DriverControlMsg::BtScanReq => KIND_BT_SCAN_REQ,
        DriverControlMsg::WifiScanResp(s) => {
            p.extend_from_slice(s.as_bytes());
            KIND_WIFI_SCAN_RESP
        }
        DriverControlMsg::BtScanResp(s) => {
            p.extend_from_slice(s.as_bytes());
            KIND_BT_SCAN_RESP
        }
        DriverControlMsg::BtPairReq { addr } => {
            p.extend_from_slice(addr.as_bytes());
            KIND_BT_PAIR_REQ
        }
        DriverControlMsg::BtDisconnectReq { addr } => {
            p.extend_from_slice(addr.as_bytes());
            KIND_BT_DISCONNECT_REQ
        }
        DriverControlMsg::WifiConnectReq {
            ssid,
            passphrase_len,
        } => {
            p.push(*passphrase_len);
            p.extend_from_slice(ssid.as_bytes());
            KIND_WIFI_CONNECT_REQ
        }
        DriverControlMsg::WifiConnectResp { ok, detail } => {
            p.push(u8::from(*ok));
            p.extend_from_slice(detail.as_bytes());
            KIND_WIFI_CONNECT_RESP
        }
        DriverControlMsg::BtPairResp { ok, detail } => {
            p.push(u8::from(*ok));
            p.extend_from_slice(detail.as_bytes());
            KIND_BT_PAIR_RESP
        }
    };
    p.truncate(MAX_ETH_FRAME_BYTES - RDRV_HDR_LEN);
    (kind, p)
}

/// Encodes one [`DriverControlMsg`] into an Ethernet II frame with EtherType `0x88B5`
/// and `"RDRV"` v1 header.
pub fn encode_ctrl_frame(src_mac: [u8; 6], dst_mac: [u8; 6], msg: &DriverControlMsg) -> Vec<u8> {
    let (kind, payload) = encode_payload(msg);
    let mut frame = Vec::with_capacity(RDRV_HDR_LEN + payload.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETHERTYPE_RDRV_CTRL.to_be_bytes());
    frame.extend_from_slice(&RDRV_MAGIC);
    frame.push(RDRV_VERSION);
    frame.push(kind);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

/// Decodes and validates an `"RDRV"` v1 control-plane Ethernet II frame.
pub fn decode_ctrl_frame(frame: &[u8]) -> Option<DriverControlMsg> {
    if frame.len() < RDRV_HDR_LEN
        || u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_RDRV_CTRL
        || frame[14..18] != RDRV_MAGIC
        || frame[18] != RDRV_VERSION
    {
        return None;
    }
    let plen = usize::from(u16::from_be_bytes([frame[20], frame[21]]));
    let p = frame.get(RDRV_HDR_LEN..RDRV_HDR_LEN.checked_add(plen)?)?;
    let utf8 = |b: &[u8]| core::str::from_utf8(b).ok().map(String::from);
    let flag_str = |b: &[u8]| -> Option<(bool, String)> {
        let (&f, rest) = b.split_first()?;
        Some((matches!(f, 0 | 1).then_some(f == 1)?, utf8(rest)?))
    };

    match frame[19] {
        KIND_WIFI_SCAN_REQ => p.is_empty().then_some(DriverControlMsg::WifiScanReq),
        KIND_WIFI_SCAN_RESP => Some(DriverControlMsg::WifiScanResp(utf8(p)?)),
        KIND_WIFI_CONNECT_REQ => {
            let (&passphrase_len, rest) = p.split_first()?;
            Some(DriverControlMsg::WifiConnectReq {
                ssid: utf8(rest)?,
                passphrase_len,
            })
        }
        KIND_WIFI_CONNECT_RESP => {
            let (ok, detail) = flag_str(p)?;
            Some(DriverControlMsg::WifiConnectResp { ok, detail })
        }
        KIND_WIFI_DISCONNECT_REQ => p.is_empty().then_some(DriverControlMsg::WifiDisconnectReq),
        KIND_BT_SCAN_REQ => p.is_empty().then_some(DriverControlMsg::BtScanReq),
        KIND_BT_SCAN_RESP => Some(DriverControlMsg::BtScanResp(utf8(p)?)),
        KIND_BT_PAIR_REQ => Some(DriverControlMsg::BtPairReq { addr: utf8(p)? }),
        KIND_BT_PAIR_RESP => {
            let (ok, detail) = flag_str(p)?;
            Some(DriverControlMsg::BtPairResp { ok, detail })
        }
        KIND_BT_DISCONNECT_REQ => Some(DriverControlMsg::BtDisconnectReq { addr: utf8(p)? }),
        _ => None,
    }
}

fn is_rdrv_tagged(frame: &[u8]) -> bool {
    frame.len() >= ETH_HDR_LEN + 4
        && u16::from_be_bytes([frame[12], frame[13]]) == ETHERTYPE_RDRV_CTRL
        && frame[14..18] == RDRV_MAGIC
}

fn push_bounded<T>(q: &mut VecDeque<T>, item: T) -> bool {
    let dropped = if q.len() >= MAX_QUEUE_DEPTH {
        q.pop_front();
        true
    } else {
        false
    };
    q.push_back(item);
    dropped
}

/// Bidirectional multiplexer separating guest VirtIO-MMIO Ethernet II data frames
/// from `"RDRV"` Wi-Fi/BT control messages.
#[derive(Clone, Debug, Default)]
pub struct WifiDataPlaneBridge {
    host_to_guest: VecDeque<Vec<u8>>,
    guest_to_host_l2: VecDeque<Vec<u8>>,
    ctrl_inbox: VecDeque<DriverControlMsg>,
    l2_tx_frames: u64,
    l2_rx_frames: u64,
    l2_tx_oversize_drops: u64,
    l2_queue_drops: u64,
    ctrl_rx_msgs: u64,
    ctrl_tx_msgs: u64,
}

impl WifiDataPlaneBridge {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drains guest TX frames from `bus`, routing `"RDRV"` control frames to `ctrl_inbox`
    /// and ordinary Ethernet II frames (`14..=1514` B) to `guest_to_host_l2`.
    pub fn pump_from_bus(&mut self, bus: &mut VirtioMmioBus) {
        for frame in bus.take_tx_frames() {
            if frame.len() < ETH_HDR_LEN {
                continue;
            }
            if is_rdrv_tagged(&frame) {
                if let Some(msg) = decode_ctrl_frame(&frame) {
                    let _ = push_bounded(&mut self.ctrl_inbox, msg);
                    self.ctrl_rx_msgs = self.ctrl_rx_msgs.saturating_add(1);
                }
                continue;
            }
            // Drop oversized non-RDRV L2 frames (> 1514 B, e.g. 802.1Q VLAN/GRO) at ingress
            // so they never wedge `net-srv`'s 1514-byte `NET_OP_RECV_FRAME` buffer.
            if frame.len() > MAX_L2_ETH_FRAME_BYTES {
                self.l2_tx_oversize_drops = self.l2_tx_oversize_drops.saturating_add(1);
                continue;
            }
            if push_bounded(&mut self.guest_to_host_l2, frame) {
                self.l2_queue_drops = self.l2_queue_drops.saturating_add(1);
            }
            self.l2_tx_frames = self.l2_tx_frames.saturating_add(1);
        }
    }

    /// Enqueues a host-originated L2 Ethernet II frame for delivery into the guest RX virtqueue.
    pub fn enqueue_host_l2(&mut self, frame: Vec<u8>) {
        if (ETH_HDR_LEN..=MAX_L2_ETH_FRAME_BYTES).contains(&frame.len()) {
            if push_bounded(&mut self.host_to_guest, frame) {
                self.l2_queue_drops = self.l2_queue_drops.saturating_add(1);
            }
            self.l2_rx_frames = self.l2_rx_frames.saturating_add(1);
        }
    }

    /// Encodes and enqueues a host-originated `"RDRV"` control message for the guest.
    pub fn enqueue_ctrl(&mut self, dst_mac: [u8; 6], src_mac: [u8; 6], msg: &DriverControlMsg) {
        let _ = push_bounded(
            &mut self.host_to_guest,
            encode_ctrl_frame(src_mac, dst_mac, msg),
        );
        self.ctrl_tx_msgs = self.ctrl_tx_msgs.saturating_add(1);
    }

    /// Discards all queued guest-to-host L2 frames (e.g. on Wi-Fi link associate/disconnect)
    /// so stale frames from a prior network never precede fresh `DHCPOFFER`/`ARP` replies.
    pub fn clear_guest_to_host_l2(&mut self) {
        self.guest_to_host_l2.clear();
    }

    /// Returns total non-RDRV L2 frames dropped at ingress for exceeding 1514 bytes.
    pub const fn l2_tx_oversize_drops(&self) -> u64 {
        self.l2_tx_oversize_drops
    }

    /// Returns total L2 frames evicted due to full 512-slot bridge queues.
    pub const fn l2_queue_drops(&self) -> u64 {
        self.l2_queue_drops
    }

    #[cfg(test)]
    pub(crate) fn push_raw_guest_to_host_l2_for_test(&mut self, frame: Vec<u8>) {
        self.guest_to_host_l2.push_back(frame);
    }

    /// Pushes all queued host-to-guest frames onto `bus` and flushes them into guest RAM.
    pub fn flush_to_bus(&mut self, bus: &mut VirtioMmioBus, mem: &mut dyn GuestMem) -> u64 {
        while let Some(frame) = self.host_to_guest.pop_front() {
            bus.push_rx_frame(frame);
        }
        bus.flush_rx_to_guest(mem)
    }

    /// Returns the byte length of the oldest queued guest-to-host L2 frame without popping it.
    pub fn peek_host_l2_len(&self) -> Option<usize> {
        self.guest_to_host_l2.front().map(Vec::len)
    }

    /// Pops the oldest guest-originated L2 Ethernet II frame awaiting host processing.
    pub fn pop_host_l2(&mut self) -> Option<Vec<u8>> {
        self.guest_to_host_l2.pop_front()
    }

    /// Pops the oldest guest-originated control message awaiting host processing.
    pub fn pop_ctrl(&mut self) -> Option<DriverControlMsg> {
        self.ctrl_inbox.pop_front()
    }

    /// Returns cumulative bridge frame and control message counters.
    pub const fn stats(&self) -> DataPlaneStats {
        DataPlaneStats {
            l2_tx_frames: self.l2_tx_frames,
            l2_rx_frames: self.l2_rx_frames,
            ctrl_rx_msgs: self.ctrl_rx_msgs,
            ctrl_tx_msgs: self.ctrl_tx_msgs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        guest_mem::SliceGuestMem,
        virtio_mmio::{DEFAULT_VIRTIO_MAC, VIRTIO_MMIO_NET_BASE, VIRTIO_NET_HDR_LEN},
    };
    use alloc::vec;

    const HOST_MAC: [u8; 6] = [0x02, 0x52, 0x55, 0x53, 0x00, 0x01];

    fn setup_q(bus: &mut VirtioMmioBus, mem: &mut dyn GuestMem, q: u32, d: u32) {
        for (o, v) in [(0x30, q), (0x38, 8), (0x80, d), (0x90, d + 0x1000)] {
            assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + o, 4, v, mem));
        }
        assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + 0xA0, 4, d + 0x2000, mem));
        assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + 0x44, 4, 1, mem));
    }

    fn write_desc(mem: &mut dyn GuestMem, gpa: u64, addr: u32, len: u32, flags: u16) {
        assert!(mem.write_u64(gpa, u64::from(addr)));
        assert!(mem.write_u32(gpa + 8, len));
        assert!(mem.write_u32(gpa + 12, u32::from(flags)));
    }

    fn guest_tx(bus: &mut VirtioMmioBus, mem: &mut dyn GuestMem, idx: u16, eth: &[u8]) {
        let buf = 0x1_0000u64 + u64::from(idx) * 256;
        assert!(mem.fill_zero(buf, VIRTIO_NET_HDR_LEN));
        assert!(mem.write_bytes(buf + VIRTIO_NET_HDR_LEN as u64, eth));
        let len = (VIRTIO_NET_HDR_LEN + eth.len()) as u32;
        write_desc(mem, 0x4000 + u64::from(idx) * 16, buf as u32, len, 0);
        let ring = 0x5004 + u64::from(idx) * 2;
        assert!(mem.write_u16(ring, idx));
        assert!(mem.write_u16(0x5002, idx + 1));
        assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + 0x50, 4, 1, mem));
    }

    #[test]
    fn control_frame_roundtrip_all_variants() {
        let s = String::from;
        let cases = [
            DriverControlMsg::WifiScanReq,
            DriverControlMsg::WifiScanResp(s("Home5G|aa:bb:cc:dd:ee:ff|36|-48|WPA3")),
            DriverControlMsg::WifiConnectReq {
                ssid: s("RusticLab-5G"),
                passphrase_len: 16,
            },
            DriverControlMsg::WifiConnectResp {
                ok: true,
                detail: s("associated"),
            },
            DriverControlMsg::WifiConnectResp {
                ok: false,
                detail: s("auth_failed"),
            },
            DriverControlMsg::WifiDisconnectReq,
            DriverControlMsg::BtScanReq,
            DriverControlMsg::BtScanResp(s("AA:BB:CC:DD:EE:FF|Headset|-50|Audio")),
            DriverControlMsg::BtPairReq {
                addr: s("AA:BB:CC:DD:EE:FF"),
            },
            DriverControlMsg::BtPairResp {
                ok: true,
                detail: s("paired"),
            },
            DriverControlMsg::BtDisconnectReq {
                addr: s("AA:BB:CC:DD:EE:FF"),
            },
        ];
        for msg in &cases {
            let mut f = encode_ctrl_frame(HOST_MAC, DEFAULT_VIRTIO_MAC, msg);
            assert_eq!(
                (&f[0..6], &f[6..12]),
                (&DEFAULT_VIRTIO_MAC[..], &HOST_MAC[..])
            );
            assert_eq!(decode_ctrl_frame(&f).as_ref(), Some(msg));
            f.resize(f.len().max(60), 0);
            assert_eq!(decode_ctrl_frame(&f).as_ref(), Some(msg));
        }
    }

    #[test]
    fn malformed_and_truncated_control_frames_rejected() {
        assert_eq!(decode_ctrl_frame(&[]), None);
        assert_eq!(decode_ctrl_frame(&[0u8; 21]), None);
        let pair = DriverControlMsg::BtPairReq {
            addr: String::from("11:22:33:44:55:66"),
        };
        let valid = encode_ctrl_frame(HOST_MAC, DEFAULT_VIRTIO_MAC, &pair);
        assert_eq!(decode_ctrl_frame(&valid[..valid.len() - 1]), None);
        for (off, bytes) in [
            (12usize, &[0x08u8, 0x00][..]),
            (14, b"NOPE"),
            (18, &[2]),
            (19, &[99]),
            (22, &[0xFF]),
        ] {
            let mut bad = valid.clone();
            bad[off..off + bytes.len()].copy_from_slice(bytes);
            assert_eq!(decode_ctrl_frame(&bad), None);
        }
        let resp = DriverControlMsg::BtPairResp {
            ok: true,
            detail: String::from("ok"),
        };
        let mut bad_bool = encode_ctrl_frame(HOST_MAC, DEFAULT_VIRTIO_MAC, &resp);
        bad_bool[22] = 2;
        assert_eq!(decode_ctrl_frame(&bad_bool), None);
        let mut extra =
            encode_ctrl_frame(HOST_MAC, DEFAULT_VIRTIO_MAC, &DriverControlMsg::WifiScanReq);
        extra[20..22].copy_from_slice(&1u16.to_be_bytes());
        extra.push(0x41);
        assert_eq!(decode_ctrl_frame(&extra), None);
    }

    #[test]
    fn bidirectional_l2_and_ctrl_demux_over_virtio_mmio_bus() {
        let mut ram = vec![0u8; 0x3_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut bus = VirtioMmioBus::new();
        bus.set_auto_loopback_reply(false);
        setup_q(&mut bus, &mut mem, 0, 0x8000);
        setup_q(&mut bus, &mut mem, 1, 0x4000);

        let mut arp = vec![0u8; 42];
        arp[0..6].fill(0xFF);
        arp[6..12].copy_from_slice(&DEFAULT_VIRTIO_MAC);
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());

        let mut ipv4 = vec![0u8; 54];
        ipv4[0..6].copy_from_slice(&HOST_MAC);
        ipv4[6..12].copy_from_slice(&DEFAULT_VIRTIO_MAC);
        ipv4[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

        let bt_msg = DriverControlMsg::BtScanResp(String::from("AA:BB:CC:DD:EE:FF|Buds|-45|Audio"));
        let ctrl_tx = encode_ctrl_frame(DEFAULT_VIRTIO_MAC, HOST_MAC, &bt_msg);
        let mut bad_rdrv = ctrl_tx.clone();
        bad_rdrv[18] = 9;

        for (i, f) in [&arp[..], &ctrl_tx[..], &ipv4[..], &bad_rdrv[..]]
            .into_iter()
            .enumerate()
        {
            guest_tx(&mut bus, &mut mem, i as u16, f);
        }

        let mut bridge = WifiDataPlaneBridge::new();
        bridge.pump_from_bus(&mut bus);
        assert_eq!(
            (
                bridge.pop_host_l2(),
                bridge.pop_host_l2(),
                bridge.pop_host_l2()
            ),
            (Some(arp), Some(ipv4.clone()), None)
        );
        assert_eq!((bridge.pop_ctrl(), bridge.pop_ctrl()), (Some(bt_msg), None));

        write_desc(&mut mem, 0x8000, 0x1_8000, 256, 2);
        write_desc(&mut mem, 0x8010, 0x1_8100, 256, 2);
        assert!(mem.write_bytes(0x9004, &[0, 0, 1, 0]));
        assert!(mem.write_u16(0x9002, 2));

        bridge.enqueue_host_l2(ipv4.clone());
        bridge.enqueue_ctrl(DEFAULT_VIRTIO_MAC, HOST_MAC, &DriverControlMsg::WifiScanReq);
        assert_eq!(bridge.flush_to_bus(&mut bus, &mut mem), 2);
        assert_eq!(
            bridge.stats(),
            DataPlaneStats {
                l2_tx_frames: 2,
                l2_rx_frames: 1,
                ctrl_rx_msgs: 1,
                ctrl_tx_msgs: 1,
            }
        );

        let rx0 = &ram[0x1_8000 + VIRTIO_NET_HDR_LEN..0x1_8000 + VIRTIO_NET_HDR_LEN + ipv4.len()];
        assert_eq!(rx0, ipv4.as_slice());
        let rx1_len = u32::from_le_bytes(ram[0xA010..0xA014].try_into().unwrap()) as usize;
        let rx1 = &ram[0x1_8100 + VIRTIO_NET_HDR_LEN..0x1_8100 + rx1_len];
        assert_eq!(decode_ctrl_frame(rx1), Some(DriverControlMsg::WifiScanReq));
    }

    #[test]
    fn oversized_l2_frames_dropped_at_ingress_and_queue_depth_512() {
        let mut ram = vec![0u8; 0x3_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut bus = VirtioMmioBus::new();
        bus.set_auto_loopback_reply(false);
        setup_q(&mut bus, &mut mem, 1, 0x4000);

        // Oversized 1518-byte VLAN L2 frame from guest TX is dropped at ingress.
        let mut vlan = vec![0x55u8; 1518];
        vlan[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        let buf = 0x1_0000u64;
        assert!(mem.fill_zero(buf, VIRTIO_NET_HDR_LEN));
        assert!(mem.write_bytes(buf + VIRTIO_NET_HDR_LEN as u64, &vlan));
        write_desc(
            &mut mem,
            0x4000,
            buf as u32,
            (VIRTIO_NET_HDR_LEN + vlan.len()) as u32,
            0,
        );
        assert!(mem.write_u16(0x5004, 0));
        assert!(mem.write_u16(0x5002, 1));
        assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + 0x50, 4, 1, &mut mem));

        let mut bridge = WifiDataPlaneBridge::new();
        bridge.pump_from_bus(&mut bus);
        assert_eq!(bridge.pop_host_l2(), None);
        assert_eq!(bridge.l2_tx_oversize_drops(), 1);

        // Queue holds 512 frames and counts eviction drops on frame 513.
        for i in 0..513usize {
            let mut f = vec![0u8; 60];
            f[0] = (i & 0xFF) as u8;
            bridge.enqueue_host_l2(f);
        }
        assert_eq!(bridge.l2_queue_drops(), 1);
    }
}
