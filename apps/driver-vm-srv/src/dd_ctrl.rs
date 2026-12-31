// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` `DD-CTRL v1` binary framing codec,
//! IEEE 802.3 CRC-32, and bounded `virtio-console` stream reassembler (`M96`).

use alloc::{format, string::String, vec::Vec};

pub const DD_MAGIC: [u8; 4] = *b"RDDC";
pub const DD_VERSION: u8 = 1;
pub const DD_HDR_LEN: usize = 16;
pub const DD_CRC_LEN: usize = 4;
pub const DD_MIN_FRAME_LEN: usize = DD_HDR_LEN + DD_CRC_LEN;
pub const MAX_DD_PAYLOAD: usize = 8192;
pub const MAX_STREAM_BUF: usize = 32 * 1024;

pub const OP_PING: u16 = 0x0001;
pub const OP_PONG: u16 = 0x0002;
pub const OP_EVENT_READY: u16 = 0x0003;
pub const OP_HEALTH_REQ: u16 = 0x0010;
pub const OP_HEALTH_RESP: u16 = 0x0011;
pub const OP_PCI_LIST_REQ: u16 = 0x0012;
pub const OP_PCI_LIST_RESP: u16 = 0x0013;
pub const OP_DMESG_TAIL_REQ: u16 = 0x0014;
pub const OP_DMESG_TAIL_RESP: u16 = 0x0015;
pub const OP_NET_SCAN_REQ: u16 = 0x0020;
pub const OP_NET_SCAN_RESP: u16 = 0x0021;
pub const OP_NET_CONNECT_REQ: u16 = 0x0022;
pub const OP_NET_CONNECT_RESP: u16 = 0x0023;
pub const OP_NET_DISCONNECT_REQ: u16 = 0x0024;
pub const OP_NET_STATUS_REQ: u16 = 0x0025;
pub const OP_NET_STATUS_RESP: u16 = 0x0026;
pub const OP_BT_SCAN_REQ: u16 = 0x0030;
pub const OP_BT_SCAN_RESP: u16 = 0x0031;
pub const OP_BT_HCI_TX: u16 = 0x0032;
pub const OP_BT_HCI_RX: u16 = 0x0033;
pub const OP_BLOCK_LIST_REQ: u16 = 0x0040;
pub const OP_BLOCK_LIST_RESP: u16 = 0x0041;
pub const OP_BLOCK_READ_REQ: u16 = 0x0042;
pub const OP_BLOCK_READ_RESP: u16 = 0x0043;
pub const OP_BLOCK_WRITE_REQ: u16 = 0x0044;
pub const OP_BLOCK_WRITE_RESP: u16 = 0x0045;
pub const OP_BLOCK_FLUSH_REQ: u16 = 0x0046;
pub const OP_BLOCK_FLUSH_RESP: u16 = 0x0047;
pub const OP_BLOCK_DISCARD_REQ: u16 = 0x0048;
pub const OP_BLOCK_DISCARD_RESP: u16 = 0x0049;
pub const OP_AUDIO_LIST_REQ: u16 = 0x0050;
pub const OP_AUDIO_LIST_RESP: u16 = 0x0051;
pub const OP_AUDIO_PCM_TX_REQ: u16 = 0x0052;
pub const OP_AUDIO_PCM_TX_RESP: u16 = 0x0053;
pub const OP_AUDIO_SET_VOL_REQ: u16 = 0x0054;
pub const OP_AUDIO_SET_VOL_RESP: u16 = 0x0055;
pub const OP_AUDIO_CAPTURE_REQ: u16 = 0x0056;
pub const OP_AUDIO_CAPTURE_RESP: u16 = 0x0057;
pub const OP_INPUT_LIST_REQ: u16 = 0x0060;
pub const OP_INPUT_LIST_RESP: u16 = 0x0061;
pub const OP_INPUT_EVENTS_PUSH: u16 = 0x0062;
pub const OP_INPUT_POLL_REQ: u16 = 0x0063;
pub const OP_SHUTDOWN_REQ: u16 = 0x00FF;

/// `DD-CTRL v1` binary audio status, command, and capture flag constants (`M99`).
pub const DD_AUDIO_STATUS_OK: u8 = 0;
pub const DD_AUDIO_STATUS_INVALID: u8 = 1;
pub const DD_AUDIO_STATUS_IO: u8 = 2;
pub const DD_AUDIO_STATUS_UNSUPPORTED: u8 = 3;
pub const DD_AUDIO_CAP_CMD_STOP: u8 = 0;
pub const DD_AUDIO_CAP_CMD_START: u8 = 1;
pub const DD_AUDIO_CAP_CMD_READ: u8 = 2;
pub const DD_AUDIO_CAP_CMD_INFO: u8 = 3;
pub const DD_AUDIO_CAP_FLAG_HW_PRESENT: u8 = 1 << 0;
pub const DD_AUDIO_CAP_FLAG_CAPTURING: u8 = 1 << 1;
pub const DD_AUDIO_CAP_FLAG_LOOPBACK: u8 = 1 << 2;
pub const DD_AUDIO_MAX_PCM_BYTES: usize = 7680;
pub const DD_AUDIO_PCM_TX_HDR_LEN: usize = 8;
pub const DD_AUDIO_CAP_RESP_HDR_LEN: usize = 4;
pub const DD_INPUT_MAX_PUSH_EVENTS: usize = 64;

/// `DD-CTRL v1` binary block status codes (matching `tools/driver_domain/agent/protocol.h`).
pub const DD_BLK_STATUS_OK: u8 = 0;
pub const DD_BLK_STATUS_INVALID: u8 = 1;
pub const DD_BLK_STATUS_RANGE: u8 = 2;
pub const DD_BLK_STATUS_IO: u8 = 3;
pub const DD_BLK_STATUS_UNSUPPORTED: u8 = 4;

/// Binary block framing constants (12-byte header + up to 8 x 512B sectors = 4108 <= 8192).
pub const DD_BLK_SECTOR_BYTES: usize = 512;
pub const DD_BLK_MAX_SECTORS: u16 = 8;
pub const DD_BLK_REQ_HDR_LEN: usize = 12;

/// Standard IEEE 802.3 CRC-32 (`0xEDB88320` reflected poly; `crc32(b"123456789") == 0xCBF43926`).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 * (crc & 1));
        }
    }
    !crc
}

/// Guest Driver-Domain agent capability and health metadata (`EVENT_READY` + `HEALTH_RESP`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DdAgentInfo {
    pub kernel_ver: String,
    pub pci_count: u32,
    pub has_net: bool,
    pub has_bt: bool,
    pub has_blk: bool,
    pub has_audio: bool,
    pub has_input: bool,
    pub uptime_ms: u64,
    pub modules_loaded: u32,
    pub links: String,
    pub mem_free_kb: u64,
}

impl DdAgentInfo {
    pub fn parse_event_ready(payload: &str) -> Self {
        parse_event_ready(payload)
    }
    pub fn parse_health_resp(payload: &str) -> Self {
        parse_health_resp(payload)
    }
    /// Merges live `HEALTH_RESP` counters while preserving `EVENT_READY` capability flags.
    pub fn merge_health(&mut self, h: &Self) {
        self.uptime_ms = h.uptime_ms;
        self.modules_loaded = h.modules_loaded;
        self.links = h.links.clone();
        self.mem_free_kb = h.mem_free_kb;
        if !h.kernel_ver.is_empty() {
            self.kernel_ver = h.kernel_ver.clone();
        }
    }
}

fn parse_kv(payload: &str, mut f: impl FnMut(&str, &str)) {
    for l in payload.lines() {
        if let Some((k, v)) = l.trim_end_matches('\r').split_once('=') {
            f(k, v);
        }
    }
}

fn parse_agent_kv(payload: &str) -> DdAgentInfo {
    let (mut i, on) = (DdAgentInfo::default(), |v: &str| v == "1" || v == "true");
    parse_kv(payload, |k, v| match k {
        "kernel" => i.kernel_ver = String::from(v),
        "pci" => i.pci_count = v.parse().unwrap_or(0),
        "net" => i.has_net = on(v),
        "bt" => i.has_bt = on(v),
        "blk" => i.has_blk = on(v),
        "audio" => i.has_audio = on(v),
        "input" => i.has_input = on(v),
        "uptime_ms" => i.uptime_ms = v.parse().unwrap_or(0),
        "modules" => i.modules_loaded = v.parse().unwrap_or(0),
        "links" => i.links = String::from(v),
        "mem_free_kb" => i.mem_free_kb = v.parse().unwrap_or(0),
        _ => {}
    });
    i
}

/// Parses an `EVENT_READY` key-value payload into [`DdAgentInfo`].
pub fn parse_event_ready(payload: &str) -> DdAgentInfo {
    parse_agent_kv(payload)
}

/// Parses a `HEALTH_RESP` key-value payload into [`DdAgentInfo`].
pub fn parse_health_resp(payload: &str) -> DdAgentInfo {
    parse_agent_kv(payload)
}

/// Active network link status parsed from `NET_STATUS_RESP`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DdNetStatus {
    pub connected: bool,
    pub ssid: String,
    pub ifname: String,
    pub mac: String,
}

/// Parses a `NET_STATUS_RESP` key-value payload into [`DdNetStatus`].
pub fn parse_net_status(payload: &str) -> DdNetStatus {
    let mut st = DdNetStatus::default();
    parse_kv(payload, |k, v| match k {
        "connected" => st.connected = v == "1" || v == "true",
        "ssid" => st.ssid = String::from(v),
        "ifname" => st.ifname = String::from(v),
        "mac" => st.mac = String::from(v),
        _ => {}
    });
    st
}

/// Guest block device entry parsed from `OP_BLOCK_LIST_RESP`
/// (`name\tsectors\tsector_size\tmodel[\tro]\n`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DdBlockDevice {
    pub name: String,
    pub sectors: u64,
    pub sector_size: u32,
    pub model: String,
    pub read_only: bool,
}

/// Parses tab-delimited `OP_BLOCK_LIST_RESP` lines (`name\tsectors\tsector_size\tmodel[\tro]`).
pub fn parse_block_list(payload: &str) -> Vec<DdBlockDevice> {
    let mut out = Vec::new();
    for raw in payload.lines() {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let (Some(name), Some(sec_s), Some(lbs_s), Some(model)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        let Ok(sectors) = sec_s.trim().parse::<u64>() else {
            continue;
        };
        let Ok(sector_size) = lbs_s.trim().parse::<u32>() else {
            continue;
        };
        if name.is_empty() || sector_size == 0 {
            continue;
        }
        let read_only = cols
            .next()
            .is_some_and(|ro| matches!(ro.trim(), "1" | "true"));
        out.push(DdBlockDevice {
            name: String::from(name.trim()),
            sectors,
            sector_size,
            model: String::from(model.trim()),
            read_only,
        });
    }
    out
}

/// Guest audio card entry parsed from `OP_AUDIO_LIST_RESP` (`card\tname\tdriver\n`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DdAudioDevice {
    pub card: String,
    pub name: String,
    pub driver: String,
}

/// Parses tab-delimited `OP_AUDIO_LIST_RESP` lines (`card\tname\tdriver`).
pub fn parse_audio_list(payload: &str) -> Vec<DdAudioDevice> {
    let mut out = Vec::new();
    for raw in payload.lines() {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let (Some(card), Some(name), Some(driver)) = (cols.next(), cols.next(), cols.next()) else {
            continue;
        };
        if card.trim().is_empty() {
            continue;
        }
        out.push(DdAudioDevice {
            card: String::from(card.trim()),
            name: String::from(name.trim()),
            driver: String::from(driver.trim()),
        });
    }
    out
}

/// Guest evdev input device entry parsed from `OP_INPUT_LIST_RESP` (`eventN\tname\tphys\n`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DdInputDevice {
    pub event_node: String,
    pub name: String,
    pub phys: String,
}

/// Parses tab-delimited `OP_INPUT_LIST_RESP` lines (`eventN\tname\tphys`).
pub fn parse_input_list(payload: &str) -> Vec<DdInputDevice> {
    let mut out = Vec::new();
    for raw in payload.lines() {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let (Some(node), Some(name), Some(phys)) = (cols.next(), cols.next(), cols.next()) else {
            continue;
        };
        if node.trim().is_empty() {
            continue;
        }
        out.push(DdInputDevice {
            event_node: String::from(node.trim()),
            name: String::from(name.trim()),
            phys: String::from(phys.trim()),
        });
    }
    out
}

/// 8-byte little-endian input event matching `struct virtio_input_event` and `OP_INPUT_EVENTS_PUSH`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DdInputEvent {
    pub ev_type: u16,
    pub code: u16,
    pub value: u32,
}

impl DdInputEvent {
    pub const fn new(ev_type: u16, code: u16, value: u32) -> Self {
        Self {
            ev_type,
            code,
            value,
        }
    }

    pub const fn pack_u64(self) -> u64 {
        (self.ev_type as u64) | ((self.code as u64) << 16) | ((self.value as u64) << 32)
    }

    pub const fn unpack_u64(raw: u64) -> Self {
        Self {
            ev_type: (raw & 0xFFFF) as u16,
            code: ((raw >> 16) & 0xFFFF) as u16,
            value: (raw >> 32) as u32,
        }
    }
}

/// Validation failure returned by [`decode_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DdCtrlError {
    TooShort,
    BadMagic,
    UnsupportedVersion(u8),
    NonZeroFlags(u8),
    PayloadTooLarge(u32),
    TruncatedPayload,
    CrcMismatch { expected: u32, actual: u32 },
    UnknownOpcode(u16),
    InvalidPayload,
}

/// Typed `DD-CTRL v1` control-plane messages exchanged over `virtio-console`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DdCtrlMsg {
    Ping,
    Pong,
    EventReady(DdAgentInfo),
    HealthReq,
    HealthResp(DdAgentInfo),
    PciListReq,
    PciListResp(String),
    DmesgTailReq,
    DmesgTailResp(String),
    NetScanReq,
    NetScanResp(String),
    NetConnectReq {
        ssid: String,
        psk: String,
    },
    NetConnectResp {
        ok: bool,
        detail: String,
    },
    NetDisconnectReq,
    NetStatusReq,
    NetStatusResp(DdNetStatus),
    BtScanReq,
    BtScanResp(String),
    BtHciTx(Vec<u8>),
    BtHciRx(Vec<u8>),
    BlockListReq,
    BlockListResp(String),
    BlockReadReq {
        dev_idx: u8,
        count: u16,
        sector: u64,
    },
    BlockReadResp {
        status: u8,
        count: u16,
        sector: u64,
        data: Vec<u8>,
    },
    BlockWriteReq {
        dev_idx: u8,
        count: u16,
        sector: u64,
        data: Vec<u8>,
    },
    BlockWriteResp {
        status: u8,
        count: u16,
        sector: u64,
    },
    BlockFlushReq {
        dev_idx: u8,
    },
    BlockFlushResp {
        status: u8,
    },
    BlockDiscardReq {
        dev_idx: u8,
        count: u16,
        sector: u64,
    },
    BlockDiscardResp {
        status: u8,
    },
    AudioListReq,
    AudioListResp(String),
    AudioPcmTxReq {
        stream_id: u8,
        volume_pct: u8,
        channels: u8,
        sample_rate: u32,
        pcm_s16le: Vec<u8>,
    },
    AudioPcmTxResp {
        status: u8,
        frames_written: u32,
    },
    AudioSetVolReq {
        volume_pct: u8,
    },
    AudioSetVolResp {
        status: u8,
        volume_pct: u8,
    },
    AudioCaptureReq {
        cmd: u8,
        loopback: bool,
        max_bytes: u16,
    },
    AudioCaptureResp {
        status: u8,
        flags: u8,
        pcm_s16le: Vec<u8>,
    },
    InputListReq,
    InputListResp(String),
    InputEventsPush(Vec<DdInputEvent>),
    InputPollReq,
    ShutdownReq,
}

/// Decoded `DD-CTRL v1` frame pairing sequence number with typed message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DdCtrlFrame {
    pub seq: u32,
    pub msg: DdCtrlMsg,
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &[u8] {
    let mut end = s.len().min(max_bytes);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s.as_bytes()[..end]
}

fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn encode_blk_hdr(first: u8, count: u16, sector: u64) -> [u8; DD_BLK_REQ_HDR_LEN] {
    let mut hdr = [0u8; DD_BLK_REQ_HDR_LEN];
    hdr[0] = first;
    hdr[2..4].copy_from_slice(&count.to_le_bytes());
    hdr[4..12].copy_from_slice(&sector.to_le_bytes());
    hdr
}

fn encode_payload(msg: &DdCtrlMsg) -> (u16, Vec<u8>) {
    use DdCtrlMsg as M;
    let utf8 = |s: &str| truncate_utf8(s, MAX_DD_PAYLOAD).to_vec();
    let b = u8::from;
    match msg {
        M::Ping => (OP_PING, Vec::new()),
        M::Pong => (OP_PONG, Vec::new()),
        M::EventReady(i) => {
            let [n, t, bk, a, p] =
                [i.has_net, i.has_bt, i.has_blk, i.has_audio, i.has_input].map(b);
            let s = format!(
                "kernel={}\npci={}\nnet={n}\nbt={t}\nblk={bk}\naudio={a}\ninput={p}",
                i.kernel_ver, i.pci_count
            );
            (OP_EVENT_READY, utf8(&s))
        }
        M::HealthReq => (OP_HEALTH_REQ, Vec::new()),
        M::HealthResp(i) => {
            let s = format!(
                "uptime_ms={}\nkernel={}\nmodules={}\nlinks={}\nmem_free_kb={}",
                i.uptime_ms, i.kernel_ver, i.modules_loaded, i.links, i.mem_free_kb
            );
            (OP_HEALTH_RESP, utf8(&s))
        }
        M::PciListReq => (OP_PCI_LIST_REQ, Vec::new()),
        M::PciListResp(s) => (OP_PCI_LIST_RESP, utf8(s)),
        M::DmesgTailReq => (OP_DMESG_TAIL_REQ, Vec::new()),
        M::DmesgTailResp(s) => (OP_DMESG_TAIL_RESP, utf8(s)),
        M::NetScanReq => (OP_NET_SCAN_REQ, Vec::new()),
        M::NetScanResp(s) => (OP_NET_SCAN_RESP, utf8(s)),
        M::NetConnectReq { ssid, psk } => (OP_NET_CONNECT_REQ, utf8(&format!("{ssid}\n{psk}"))),
        M::NetConnectResp { ok, detail } => {
            let mut p = Vec::with_capacity(1 + detail.len().min(MAX_DD_PAYLOAD - 1));
            p.push(b(*ok));
            p.extend_from_slice(truncate_utf8(detail, MAX_DD_PAYLOAD - 1));
            (OP_NET_CONNECT_RESP, p)
        }
        M::NetDisconnectReq => (OP_NET_DISCONNECT_REQ, Vec::new()),
        M::NetStatusReq => (OP_NET_STATUS_REQ, Vec::new()),
        M::NetStatusResp(st) => {
            let (c, ss, ifn, mc) = (b(st.connected), &st.ssid, &st.ifname, &st.mac);
            let s = format!("connected={c}\nssid={ss}\nifname={ifn}\nmac={mc}");
            (OP_NET_STATUS_RESP, utf8(&s))
        }
        M::BtScanReq => (OP_BT_SCAN_REQ, Vec::new()),
        M::BtScanResp(s) => (OP_BT_SCAN_RESP, utf8(s)),
        M::BtHciTx(d) => (OP_BT_HCI_TX, d[..d.len().min(MAX_DD_PAYLOAD)].to_vec()),
        M::BtHciRx(d) => (OP_BT_HCI_RX, d[..d.len().min(MAX_DD_PAYLOAD)].to_vec()),
        M::BlockListReq => (OP_BLOCK_LIST_REQ, Vec::new()),
        M::BlockListResp(s) => (OP_BLOCK_LIST_RESP, utf8(s)),
        M::BlockReadReq {
            dev_idx,
            count,
            sector,
        } => (
            OP_BLOCK_READ_REQ,
            encode_blk_hdr(*dev_idx, *count, *sector).to_vec(),
        ),
        M::BlockReadResp {
            status,
            count,
            sector,
            data,
        } => {
            let max_data = MAX_DD_PAYLOAD - DD_BLK_REQ_HDR_LEN;
            let take = data.len().min(max_data);
            let mut p = Vec::with_capacity(DD_BLK_REQ_HDR_LEN + take);
            p.extend_from_slice(&encode_blk_hdr(*status, *count, *sector));
            p.extend_from_slice(&data[..take]);
            (OP_BLOCK_READ_RESP, p)
        }
        M::BlockWriteReq {
            dev_idx,
            count,
            sector,
            data,
        } => {
            let max_data = MAX_DD_PAYLOAD - DD_BLK_REQ_HDR_LEN;
            let take = data.len().min(max_data);
            let mut p = Vec::with_capacity(DD_BLK_REQ_HDR_LEN + take);
            p.extend_from_slice(&encode_blk_hdr(*dev_idx, *count, *sector));
            p.extend_from_slice(&data[..take]);
            (OP_BLOCK_WRITE_REQ, p)
        }
        M::BlockWriteResp {
            status,
            count,
            sector,
        } => (
            OP_BLOCK_WRITE_RESP,
            encode_blk_hdr(*status, *count, *sector).to_vec(),
        ),
        M::BlockFlushReq { dev_idx } => (OP_BLOCK_FLUSH_REQ, alloc::vec![*dev_idx]),
        M::BlockFlushResp { status } => (OP_BLOCK_FLUSH_RESP, alloc::vec![*status]),
        M::BlockDiscardReq {
            dev_idx,
            count,
            sector,
        } => (
            OP_BLOCK_DISCARD_REQ,
            encode_blk_hdr(*dev_idx, *count, *sector).to_vec(),
        ),
        M::BlockDiscardResp { status } => (OP_BLOCK_DISCARD_RESP, alloc::vec![*status]),
        M::AudioListReq => (OP_AUDIO_LIST_REQ, Vec::new()),
        M::AudioListResp(s) => (OP_AUDIO_LIST_RESP, utf8(s)),
        M::AudioPcmTxReq {
            stream_id,
            volume_pct,
            channels,
            sample_rate,
            pcm_s16le,
        } => {
            let take = pcm_s16le.len().min(DD_AUDIO_MAX_PCM_BYTES);
            let mut p = Vec::with_capacity(DD_AUDIO_PCM_TX_HDR_LEN + take);
            p.extend_from_slice(&[*stream_id, *volume_pct, *channels, 0]);
            p.extend_from_slice(&sample_rate.to_le_bytes());
            p.extend_from_slice(&pcm_s16le[..take]);
            (OP_AUDIO_PCM_TX_REQ, p)
        }
        M::AudioPcmTxResp {
            status,
            frames_written,
        } => {
            let mut p = Vec::with_capacity(8);
            p.extend_from_slice(&[*status, 0, 0, 0]);
            p.extend_from_slice(&frames_written.to_le_bytes());
            (OP_AUDIO_PCM_TX_RESP, p)
        }
        M::AudioSetVolReq { volume_pct } => (OP_AUDIO_SET_VOL_REQ, alloc::vec![*volume_pct]),
        M::AudioSetVolResp { status, volume_pct } => {
            (OP_AUDIO_SET_VOL_RESP, alloc::vec![*status, *volume_pct])
        }
        M::AudioCaptureReq {
            cmd,
            loopback,
            max_bytes,
        } => {
            let mut p = Vec::with_capacity(4);
            p.extend_from_slice(&[*cmd, b(*loopback)]);
            p.extend_from_slice(&max_bytes.to_le_bytes());
            (OP_AUDIO_CAPTURE_REQ, p)
        }
        M::AudioCaptureResp {
            status,
            flags,
            pcm_s16le,
        } => {
            let take = pcm_s16le.len().min(DD_AUDIO_MAX_PCM_BYTES);
            let mut p = Vec::with_capacity(DD_AUDIO_CAP_RESP_HDR_LEN + take);
            p.extend_from_slice(&[*status, *flags]);
            p.extend_from_slice(&(take as u16).to_le_bytes());
            p.extend_from_slice(&pcm_s16le[..take]);
            (OP_AUDIO_CAPTURE_RESP, p)
        }
        M::InputListReq => (OP_INPUT_LIST_REQ, Vec::new()),
        M::InputListResp(s) => (OP_INPUT_LIST_RESP, utf8(s)),
        M::InputEventsPush(events) => {
            let take = events.len().min(DD_INPUT_MAX_PUSH_EVENTS);
            let mut p = Vec::with_capacity(4 + take * 8);
            p.extend_from_slice(&(take as u16).to_le_bytes());
            p.extend_from_slice(&0u16.to_le_bytes());
            for ev in &events[..take] {
                p.extend_from_slice(&ev.ev_type.to_le_bytes());
                p.extend_from_slice(&ev.code.to_le_bytes());
                p.extend_from_slice(&ev.value.to_le_bytes());
            }
            (OP_INPUT_EVENTS_PUSH, p)
        }
        M::InputPollReq => (OP_INPUT_POLL_REQ, Vec::new()),
        M::ShutdownReq => (OP_SHUTDOWN_REQ, Vec::new()),
    }
}

/// Encodes `(seq, msg)` into a CRC-32-protected `DD-CTRL v1` binary frame.
pub fn encode_frame(seq: u32, msg: &DdCtrlMsg) -> Vec<u8> {
    let (opcode, payload) = encode_payload(msg);
    let mut out = Vec::with_capacity(DD_MIN_FRAME_LEN + payload.len());
    out.extend_from_slice(&DD_MAGIC);
    out.extend_from_slice(&[DD_VERSION, 0]);
    out.extend_from_slice(&opcode.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out.extend_from_slice(&crc32(&out).to_le_bytes());
    out
}

fn decode_msg(opcode: u16, p: &[u8]) -> Result<DdCtrlMsg, DdCtrlError> {
    use DdCtrlMsg as M;
    fn text(b: &[u8]) -> Result<&str, DdCtrlError> {
        core::str::from_utf8(b).map_err(|_| DdCtrlError::InvalidPayload)
    }
    let empty = |m| p.is_empty().then_some(m).ok_or(DdCtrlError::InvalidPayload);
    let owned = || text(p).map(String::from);
    match opcode {
        OP_PING => empty(M::Ping),
        OP_PONG => empty(M::Pong),
        OP_EVENT_READY => Ok(M::EventReady(parse_event_ready(text(p)?))),
        OP_HEALTH_REQ => empty(M::HealthReq),
        OP_HEALTH_RESP => Ok(M::HealthResp(parse_health_resp(text(p)?))),
        OP_PCI_LIST_REQ => empty(M::PciListReq),
        OP_PCI_LIST_RESP => Ok(M::PciListResp(owned()?)),
        OP_DMESG_TAIL_REQ => empty(M::DmesgTailReq),
        OP_DMESG_TAIL_RESP => Ok(M::DmesgTailResp(owned()?)),
        OP_NET_SCAN_REQ => empty(M::NetScanReq),
        OP_NET_SCAN_RESP => Ok(M::NetScanResp(owned()?)),
        OP_NET_CONNECT_REQ => {
            let s = text(p)?;
            let (ssid, psk) = s.split_once('\n').unwrap_or((s, ""));
            Ok(M::NetConnectReq {
                ssid: String::from(ssid),
                psk: String::from(psk),
            })
        }
        OP_NET_CONNECT_RESP => {
            let (&st, rest) = p.split_first().ok_or(DdCtrlError::InvalidPayload)?;
            if st > 1 {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::NetConnectResp {
                ok: st == 1,
                detail: String::from(text(rest)?),
            })
        }
        OP_NET_DISCONNECT_REQ => empty(M::NetDisconnectReq),
        OP_NET_STATUS_REQ => empty(M::NetStatusReq),
        OP_NET_STATUS_RESP => Ok(M::NetStatusResp(parse_net_status(text(p)?))),
        OP_BT_SCAN_REQ => empty(M::BtScanReq),
        OP_BT_SCAN_RESP => Ok(M::BtScanResp(owned()?)),
        OP_BT_HCI_TX => Ok(M::BtHciTx(p.to_vec())),
        OP_BT_HCI_RX => Ok(M::BtHciRx(p.to_vec())),
        OP_BLOCK_LIST_REQ => empty(M::BlockListReq),
        OP_BLOCK_LIST_RESP => Ok(M::BlockListResp(owned()?)),
        OP_BLOCK_READ_REQ => {
            if p.len() != DD_BLK_REQ_HDR_LEN {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::BlockReadReq {
                dev_idx: p[0],
                count: u16::from_le_bytes([p[2], p[3]]),
                sector: le_u64(&p[4..12]),
            })
        }
        OP_BLOCK_READ_RESP => {
            if p.len() < DD_BLK_REQ_HDR_LEN {
                return Err(DdCtrlError::InvalidPayload);
            }
            let status = p[0];
            let count = u16::from_le_bytes([p[2], p[3]]);
            let sector = le_u64(&p[4..12]);
            let data = &p[DD_BLK_REQ_HDR_LEN..];
            if status == DD_BLK_STATUS_OK {
                if count == 0
                    || count > DD_BLK_MAX_SECTORS
                    || data.len() != usize::from(count) * DD_BLK_SECTOR_BYTES
                {
                    return Err(DdCtrlError::InvalidPayload);
                }
            } else if !data.is_empty() {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::BlockReadResp {
                status,
                count,
                sector,
                data: data.to_vec(),
            })
        }
        OP_BLOCK_WRITE_REQ => {
            if p.len() < DD_BLK_REQ_HDR_LEN {
                return Err(DdCtrlError::InvalidPayload);
            }
            let dev_idx = p[0];
            let count = u16::from_le_bytes([p[2], p[3]]);
            let sector = le_u64(&p[4..12]);
            let data = &p[DD_BLK_REQ_HDR_LEN..];
            if count == 0
                || count > DD_BLK_MAX_SECTORS
                || data.len() != usize::from(count) * DD_BLK_SECTOR_BYTES
            {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::BlockWriteReq {
                dev_idx,
                count,
                sector,
                data: data.to_vec(),
            })
        }
        OP_BLOCK_WRITE_RESP => {
            if p.len() != DD_BLK_REQ_HDR_LEN {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::BlockWriteResp {
                status: p[0],
                count: u16::from_le_bytes([p[2], p[3]]),
                sector: le_u64(&p[4..12]),
            })
        }
        OP_BLOCK_FLUSH_REQ => {
            if p.len() != 1 {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::BlockFlushReq { dev_idx: p[0] })
        }
        OP_BLOCK_FLUSH_RESP => {
            if p.len() != 1 {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::BlockFlushResp { status: p[0] })
        }
        OP_BLOCK_DISCARD_REQ => {
            if p.len() != DD_BLK_REQ_HDR_LEN {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::BlockDiscardReq {
                dev_idx: p[0],
                count: u16::from_le_bytes([p[2], p[3]]),
                sector: le_u64(&p[4..12]),
            })
        }
        OP_BLOCK_DISCARD_RESP => {
            if p.len() != 1 {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::BlockDiscardResp { status: p[0] })
        }
        OP_AUDIO_LIST_REQ => empty(M::AudioListReq),
        OP_AUDIO_LIST_RESP => Ok(M::AudioListResp(owned()?)),
        OP_AUDIO_PCM_TX_REQ => {
            if p.len() < DD_AUDIO_PCM_TX_HDR_LEN
                || p.len() - DD_AUDIO_PCM_TX_HDR_LEN > DD_AUDIO_MAX_PCM_BYTES
            {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::AudioPcmTxReq {
                stream_id: p[0],
                volume_pct: p[1],
                channels: p[2],
                sample_rate: le_u32(&p[4..8]),
                pcm_s16le: p[DD_AUDIO_PCM_TX_HDR_LEN..].to_vec(),
            })
        }
        OP_AUDIO_PCM_TX_RESP => {
            if p.len() != 8 {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::AudioPcmTxResp {
                status: p[0],
                frames_written: le_u32(&p[4..8]),
            })
        }
        OP_AUDIO_SET_VOL_REQ => {
            if p.len() != 1 {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::AudioSetVolReq { volume_pct: p[0] })
        }
        OP_AUDIO_SET_VOL_RESP => {
            if p.len() != 2 {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::AudioSetVolResp {
                status: p[0],
                volume_pct: p[1],
            })
        }
        OP_AUDIO_CAPTURE_REQ => {
            if p.len() != 4 || p[0] > DD_AUDIO_CAP_CMD_INFO || p[1] > 1 {
                return Err(DdCtrlError::InvalidPayload);
            }
            let max_bytes = u16::from_le_bytes([p[2], p[3]]);
            if usize::from(max_bytes) > DD_AUDIO_MAX_PCM_BYTES {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::AudioCaptureReq {
                cmd: p[0],
                loopback: p[1] != 0,
                max_bytes,
            })
        }
        OP_AUDIO_CAPTURE_RESP => {
            if p.len() < DD_AUDIO_CAP_RESP_HDR_LEN {
                return Err(DdCtrlError::InvalidPayload);
            }
            let byte_len = usize::from(u16::from_le_bytes([p[2], p[3]]));
            if byte_len > DD_AUDIO_MAX_PCM_BYTES || p.len() != DD_AUDIO_CAP_RESP_HDR_LEN + byte_len
            {
                return Err(DdCtrlError::InvalidPayload);
            }
            Ok(M::AudioCaptureResp {
                status: p[0],
                flags: p[1],
                pcm_s16le: p[DD_AUDIO_CAP_RESP_HDR_LEN..].to_vec(),
            })
        }
        OP_INPUT_LIST_REQ => empty(M::InputListReq),
        OP_INPUT_LIST_RESP => Ok(M::InputListResp(owned()?)),
        OP_INPUT_EVENTS_PUSH => {
            if p.len() < 4 {
                return Err(DdCtrlError::InvalidPayload);
            }
            let count = usize::from(u16::from_le_bytes([p[0], p[1]]));
            if count > DD_INPUT_MAX_PUSH_EVENTS || p.len() != 4 + count * 8 {
                return Err(DdCtrlError::InvalidPayload);
            }
            let mut events = Vec::with_capacity(count);
            for i in 0..count {
                let off = 4 + i * 8;
                events.push(DdInputEvent {
                    ev_type: u16::from_le_bytes([p[off], p[off + 1]]),
                    code: u16::from_le_bytes([p[off + 2], p[off + 3]]),
                    value: le_u32(&p[off + 4..off + 8]),
                });
            }
            Ok(M::InputEventsPush(events))
        }
        OP_INPUT_POLL_REQ => empty(M::InputPollReq),
        OP_SHUTDOWN_REQ => empty(M::ShutdownReq),
        other => Err(DdCtrlError::UnknownOpcode(other)),
    }
}

/// Validates and decodes one `DD-CTRL v1` binary frame starting at `bytes[0]`.
pub fn decode_frame(bytes: &[u8]) -> Result<DdCtrlFrame, DdCtrlError> {
    if bytes.len() < DD_MIN_FRAME_LEN {
        return Err(DdCtrlError::TooShort);
    }
    match (bytes[0..4] == DD_MAGIC, bytes[4], bytes[5]) {
        (false, _, _) => return Err(DdCtrlError::BadMagic),
        (_, v, _) if v != DD_VERSION => return Err(DdCtrlError::UnsupportedVersion(v)),
        (_, _, f) if f != 0 => return Err(DdCtrlError::NonZeroFlags(f)),
        _ => {}
    }
    let (opcode, seq, plen_u32) = (
        u16::from_le_bytes([bytes[6], bytes[7]]),
        le_u32(&bytes[8..12]),
        le_u32(&bytes[12..16]),
    );
    let plen = plen_u32 as usize;
    if plen > MAX_DD_PAYLOAD {
        return Err(DdCtrlError::PayloadTooLarge(plen_u32));
    }
    let crc_off = DD_HDR_LEN + plen;
    if bytes.len() < crc_off + DD_CRC_LEN {
        return Err(DdCtrlError::TruncatedPayload);
    }
    let (actual, expected) = (crc32(&bytes[..crc_off]), le_u32(&bytes[crc_off..]));
    if actual != expected {
        return Err(DdCtrlError::CrcMismatch { expected, actual });
    }
    Ok(DdCtrlFrame {
        seq,
        msg: decode_msg(opcode, &bytes[DD_HDR_LEN..crc_off])?,
    })
}

/// Bounded streaming parser for `DD-CTRL v1` frames over `virtio-console` byte streams.
#[derive(Clone, Debug, Default)]
pub struct DdCtrlStream {
    buf: Vec<u8>,
}

impl DdCtrlStream {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Appends raw console bytes, dropping oldest bytes if [`MAX_STREAM_BUF`] (`32 KiB`) is exceeded.
    pub fn push_bytes(&mut self, bytes: &[u8]) {
        if bytes.len() >= MAX_STREAM_BUF {
            self.buf = bytes[bytes.len() - MAX_STREAM_BUF..].to_vec();
            return;
        }
        let excess = self
            .buf
            .len()
            .saturating_add(bytes.len())
            .saturating_sub(MAX_STREAM_BUF);
        self.buf.drain(..excess);
        self.buf.extend_from_slice(bytes);
    }

    /// Extracts the next valid [`DdCtrlFrame`], resyncing past non-protocol text or corrupt headers.
    pub fn pop_frame(&mut self) -> Option<DdCtrlFrame> {
        loop {
            let Some(pos) = self.buf.windows(4).position(|w| w == DD_MAGIC) else {
                let keep = (1..4)
                    .rev()
                    .find(|&n| self.buf.ends_with(&DD_MAGIC[..n]))
                    .unwrap_or(0);
                self.buf.drain(..self.buf.len().saturating_sub(keep));
                return None;
            };
            self.buf.drain(..pos);
            if self.buf.len() < DD_HDR_LEN {
                return None;
            }
            let plen = le_u32(&self.buf[12..16]) as usize;
            if self.buf[4] != DD_VERSION || self.buf[5] != 0 || plen > MAX_DD_PAYLOAD {
                self.buf.drain(..1);
                continue;
            }
            let total = DD_HDR_LEN + plen + DD_CRC_LEN;
            if self.buf.len() < total {
                return None;
            }
            if let Ok(frame) = decode_frame(&self.buf[..total]) {
                self.buf.drain(..total);
                return Some(frame);
            }
            self.buf.drain(..1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DdCtrlError as E, DdCtrlMsg as M, *};
    use alloc::vec;

    fn fr(seq: u32, msg: M) -> DdCtrlFrame {
        DdCtrlFrame { seq, msg }
    }
    fn resign(b: &mut [u8]) {
        let off = b.len() - DD_CRC_LEN;
        let c = crc32(&b[..off]).to_le_bytes();
        b[off..].copy_from_slice(&c);
    }

    #[test]
    fn crc32_and_raw_wire_vector_match_ieee_802_3_and_python_zlib() {
        assert_eq!(
            (crc32(b""), crc32(b"123456789"), crc32(b"RDDC")),
            (0, 0xCBF4_3926, 0x4C13_A702)
        );
        // Matches Python: struct.pack("<4sBBHII", b"RDDC", 1, 0, 1, 1, 0) + zlib.crc32(...)
        assert_eq!(
            encode_frame(1, &M::Ping),
            b"RDDC\x01\x00\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00\x0c\x1a\x5a\x03"
        );
    }

    #[test]
    fn encode_decode_roundtrips_all_dd_ctrl_msg_variants() {
        let (s, mut q) = (String::from, 100u32);
        let mut rt = |msg: M| {
            let seq = q;
            q += 1;
            assert_eq!(decode_frame(&encode_frame(seq, &msg)), Ok(fr(seq, msg)));
        };
        let ready = "kernel=6.12\npci=3\nnet=1\nbt=1\nblk=1\naudio=0\ninput=1";
        let health = "uptime_ms=42123\nkernel=6.12\nmodules=9\nlinks=eth0\nmem_free_kb=4096";
        let net_st = "connected=1\nssid=Home5G\nifname=wlan0\nmac=02:52:55:53:44:01";
        rt(M::Ping);
        rt(M::Pong);
        rt(M::EventReady(parse_event_ready(ready)));
        rt(M::HealthReq);
        rt(M::HealthResp(parse_health_resp(health)));
        rt(M::PciListReq);
        rt(M::PciListResp(s("0000:00:02.0 8086:51f0 028000 iwlwifi")));
        rt(M::DmesgTailReq);
        rt(M::DmesgTailResp(s("[0.12] iwlwifi: loaded")));
        rt(M::NetScanReq);
        rt(M::NetScanResp(s(
            "Home5G\t02:52:55:53:05:01\t36\t-48\tWPA3",
        )));
        let conn = |a, b| M::NetConnectReq {
            ssid: s(a),
            psk: s(b),
        };
        let resp = |ok, d| M::NetConnectResp { ok, detail: s(d) };
        rt(conn("Home5G", "secret"));
        rt(resp(true, "associated"));
        rt(resp(false, "auth_failed"));
        rt(M::NetDisconnectReq);
        rt(M::NetStatusReq);
        rt(M::NetStatusResp(parse_net_status(net_st)));
        rt(M::BtScanReq);
        rt(M::BtScanResp(s("AA:BB:CC:DD:EE:FF\tHeadset\t-52")));
        rt(M::BtHciTx(vec![1, 3, 12, 0]));
        rt(M::BtHciRx(vec![4, 14, 4, 1, 3, 12, 0]));
        rt(M::BlockListReq);
        rt(M::BlockListResp(s("nvme0n1\t1000215216\t512\tNVMe")));
        rt(M::BlockReadReq {
            dev_idx: 0,
            count: 8,
            sector: 2048,
        });
        rt(M::BlockReadResp {
            status: DD_BLK_STATUS_OK,
            count: 2,
            sector: 64,
            data: vec![0x5Au8; 1024],
        });
        rt(M::BlockReadResp {
            status: DD_BLK_STATUS_RANGE,
            count: 0,
            sector: 999_999,
            data: Vec::new(),
        });
        rt(M::BlockWriteReq {
            dev_idx: 1,
            count: 1,
            sector: 32,
            data: vec![0xC3u8; 512],
        });
        rt(M::BlockWriteResp {
            status: DD_BLK_STATUS_OK,
            count: 1,
            sector: 32,
        });
        rt(M::BlockFlushReq { dev_idx: 0 });
        rt(M::BlockFlushResp {
            status: DD_BLK_STATUS_OK,
        });
        rt(M::BlockDiscardReq {
            dev_idx: 0,
            count: 16,
            sector: 128,
        });
        rt(M::BlockDiscardResp {
            status: DD_BLK_STATUS_UNSUPPORTED,
        });
        rt(M::AudioListReq);
        rt(M::AudioListResp(s("0\tsof-hda-dsp\tsnd_sof_pci")));
        rt(M::AudioPcmTxReq {
            stream_id: 0,
            volume_pct: 75,
            channels: 2,
            sample_rate: 48_000,
            pcm_s16le: vec![0x10, 0x20, 0xF0, 0xDF],
        });
        rt(M::AudioPcmTxResp {
            status: DD_AUDIO_STATUS_OK,
            frames_written: 1,
        });
        rt(M::AudioSetVolReq { volume_pct: 60 });
        rt(M::AudioSetVolResp {
            status: DD_AUDIO_STATUS_OK,
            volume_pct: 60,
        });
        rt(M::AudioCaptureReq {
            cmd: DD_AUDIO_CAP_CMD_START,
            loopback: true,
            max_bytes: 0,
        });
        rt(M::AudioCaptureResp {
            status: DD_AUDIO_STATUS_OK,
            flags: DD_AUDIO_CAP_FLAG_CAPTURING | DD_AUDIO_CAP_FLAG_LOOPBACK,
            pcm_s16le: vec![1, 2, 3, 4],
        });
        rt(M::InputListReq);
        rt(M::InputListResp(s("event0\tKeyboard\tisa0060/input0")));
        rt(M::InputEventsPush(vec![
            DdInputEvent::new(1, 30, 1),
            DdInputEvent::new(2, 0, (-12i32) as u32),
            DdInputEvent::new(0, 0, 0),
        ]));
        rt(M::InputPollReq);
        rt(M::ShutdownReq);
    }

    #[test]
    fn decode_rejects_bad_headers_crc_bitflips_flags_and_oversized_payload() {
        assert_eq!(decode_frame(&[0u8; 19]), Err(E::TooShort));
        let v = encode_frame(7, &M::PciListResp(String::from("00:02.0")));
        assert_eq!(decode_frame(&v[..v.len() - 1]), Err(E::TruncatedPayload));
        let checks = [
            (0, b'X', E::BadMagic),
            (4, 2, E::UnsupportedVersion(2)),
            (5, 1, E::NonZeroFlags(1)),
        ];
        for (o, val, err) in checks {
            let mut b = v.clone();
            b[o] = val;
            assert_eq!(decode_frame(&b), Err(err));
        }
        let (mut big, over) = (v.clone(), (MAX_DD_PAYLOAD as u32) + 1);
        big[12..16].copy_from_slice(&over.to_le_bytes());
        assert_eq!(decode_frame(&big), Err(E::PayloadTooLarge(over)));
        let mut flip = v;
        flip[17] ^= 0x04;
        assert!(matches!(decode_frame(&flip), Err(E::CrcMismatch { .. })));

        let mut bad_op = encode_frame(9, &M::Ping);
        bad_op[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
        resign(&mut bad_op);
        assert_eq!(decode_frame(&bad_op), Err(E::UnknownOpcode(0x9999)));

        let mut bad_st = encode_frame(
            10,
            &M::NetConnectResp {
                ok: true,
                detail: String::new(),
            },
        );
        bad_st[DD_HDR_LEN] = 2;
        resign(&mut bad_st);
        assert_eq!(decode_frame(&bad_st), Err(E::InvalidPayload));
    }

    #[test]
    fn stream_reassembles_1byte_7byte_resyncs_caps_32kib_and_merges_health() {
        let ap = String::from("Lab5G\t02:52:55:53:05:01\t36\t-44\tWPA3");
        let f1 = encode_frame(1, &M::Ping);
        let f2 = encode_frame(2, &M::NetScanResp(ap.clone()));
        let f3 = encode_frame(4, &M::ShutdownReq);
        let mut bad = encode_frame(3, &M::AudioListResp(String::from("card0")));
        bad[16] ^= 0xFF;
        let mut wire = b"[0.42] boot RDD".to_vec();
        for seg in [&f1[..], b"RDDC\x09\x00noise", &bad, &f2, b"tail\n", &f3] {
            wire.extend_from_slice(seg);
        }
        let want = [
            fr(1, M::Ping),
            fr(2, M::NetScanResp(ap)),
            fr(4, M::ShutdownReq),
        ];
        for sz in [1usize, 7usize] {
            let (mut st, mut got) = (DdCtrlStream::new(), Vec::new());
            for chunk in wire.chunks(sz) {
                st.push_bytes(chunk);
                while let Some(f) = st.pop_frame() {
                    got.push(f);
                }
            }
            assert_eq!(got, want);
        }
        let mut cap = DdCtrlStream::new();
        cap.push_bytes(&vec![b'A'; 40 * 1024]);
        cap.push_bytes(&encode_frame(55, &M::Ping));
        assert_eq!(cap.buffered_len(), MAX_STREAM_BUF);
        assert_eq!(cap.pop_frame(), Some(fr(55, M::Ping)));

        let mut i = parse_event_ready("kernel=6.12\npci=4\nnet=1\nbt=1\nblk=1\naudio=1\ninput=0");
        let h = parse_health_resp(
            "uptime_ms=9876\nkernel=6.12\nmodules=12\nlinks=eth0\nmem_free_kb=32768",
        );
        i.merge_health(&h);
        assert_eq!(
            (&i.kernel_ver[..], i.pci_count, &i.links[..]),
            ("6.12", 4, "eth0")
        );
        assert_eq!(
            (i.uptime_ms, i.modules_loaded, i.mem_free_kb),
            (9876, 12, 32768)
        );
        assert!(i.has_net && i.has_bt && i.has_blk && i.has_audio && !i.has_input);
    }

    #[test]
    fn block_list_parser_and_binary_block_wire_validation() {
        let parsed = parse_block_list(
            "nvme0n1\t1000215216\t512\tWD PC SN740\n\
             sda\t204800\t512\tMegaRAID LD0\t1\r\n\
             sdb\t4096\t512\tWritableDisk\t0\n\
             badline\tnotanumber\t512\tBroken\n\
             empty\t100\t0\tZeroLbs\n",
        );
        assert_eq!(
            parsed,
            vec![
                DdBlockDevice {
                    name: String::from("nvme0n1"),
                    sectors: 1_000_215_216,
                    sector_size: 512,
                    model: String::from("WD PC SN740"),
                    read_only: false,
                },
                DdBlockDevice {
                    name: String::from("sda"),
                    sectors: 204_800,
                    sector_size: 512,
                    model: String::from("MegaRAID LD0"),
                    read_only: true,
                },
                DdBlockDevice {
                    name: String::from("sdb"),
                    sectors: 4096,
                    sector_size: 512,
                    model: String::from("WritableDisk"),
                    read_only: false,
                },
            ]
        );

        // Verify byte-exact wire layout of BlockReadReq (dev_idx=2, count=8, sector=0x0102030405060708).
        let wire = encode_frame(
            5,
            &M::BlockReadReq {
                dev_idx: 2,
                count: 8,
                sector: 0x0102_0304_0506_0708,
            },
        );
        assert_eq!(wire.len(), DD_MIN_FRAME_LEN + 12);
        assert_eq!(&wire[6..8], &OP_BLOCK_READ_REQ.to_le_bytes());
        assert_eq!(
            &wire[DD_HDR_LEN..DD_HDR_LEN + 12],
            &[2, 0, 8, 0, 8, 7, 6, 5, 4, 3, 2, 1]
        );

        // Max 8-sector read response (4108-byte payload) fits comfortably within MAX_DD_PAYLOAD.
        let max_read = M::BlockReadResp {
            status: DD_BLK_STATUS_OK,
            count: 8,
            sector: 0,
            data: vec![0xEE; 4096],
        };
        let encoded_max = encode_frame(6, &max_read);
        assert_eq!(encoded_max.len(), DD_MIN_FRAME_LEN + 4108);
        assert_eq!(decode_frame(&encoded_max), Ok(fr(6, max_read)));

        // Malformed BlockReadResp (OK with mismatched byte count) is rejected.
        let mut bad_read = encode_frame(
            7,
            &M::BlockReadResp {
                status: DD_BLK_STATUS_OK,
                count: 1,
                sector: 0,
                data: vec![0; 512],
            },
        );
        bad_read[DD_HDR_LEN + 2] = 2; // claim 2 sectors while payload has 512 bytes
        resign(&mut bad_read);
        assert_eq!(decode_frame(&bad_read), Err(E::InvalidPayload));

        // Malformed BlockFlushReq (wrong length) is rejected.
        let mut bad_flush = encode_frame(8, &M::BlockFlushReq { dev_idx: 0 });
        bad_flush[12..16].copy_from_slice(&0u32.to_le_bytes());
        bad_flush.remove(DD_HDR_LEN);
        resign(&mut bad_flush);
        assert_eq!(decode_frame(&bad_flush), Err(E::InvalidPayload));

        // Audio & input list parsers + binary wire validation.
        let auds = parse_audio_list("card0\tsofhdadsp\tsof-audio-pci-intel-tgl\n");
        assert_eq!(auds.len(), 1);
        assert_eq!(auds[0].card, "card0");
        assert_eq!(auds[0].driver, "sof-audio-pci-intel-tgl");

        let inps = parse_input_list("event0\tELAN1200 Touchpad\ti2c-ELAN1200:00\n");
        assert_eq!(inps.len(), 1);
        assert_eq!(inps[0].event_node, "event0");
        assert_eq!(inps[0].name, "ELAN1200 Touchpad");

        let ev = DdInputEvent::new(2, 1, (-15i32) as u32);
        assert_eq!(DdInputEvent::unpack_u64(ev.pack_u64()), ev);

        // InputEventsPush count mismatch is rejected cleanly.
        let mut bad_inp = encode_frame(9, &M::InputEventsPush(vec![ev]));
        bad_inp[DD_HDR_LEN] = 2; // claims 2 events when payload holds 1
        resign(&mut bad_inp);
        assert_eq!(decode_frame(&bad_inp), Err(E::InvalidPayload));

        // AudioCaptureResp byte_len mismatch is rejected cleanly.
        let mut bad_cap = encode_frame(
            10,
            &M::AudioCaptureResp {
                status: DD_AUDIO_STATUS_OK,
                flags: 0,
                pcm_s16le: vec![0; 4],
            },
        );
        bad_cap[DD_HDR_LEN + 2] = 8; // claims 8 bytes when payload holds 4
        resign(&mut bad_cap);
        assert_eq!(decode_frame(&bad_cap), Err(E::InvalidPayload));
    }
}
