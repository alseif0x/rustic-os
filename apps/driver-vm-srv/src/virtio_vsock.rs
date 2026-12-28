// SPDX-License-Identifier: Apache-2.0
//! OASIS VirtIO 1.2 MMIO Socket Device (`virtio-vsock`, `DeviceID = 19`,
//! 3 split virtqueues: `rxq = 0`, `txq = 1`, `eventq = 2`) at `0xD000_6000`
//! (IOAPIC GSI 11) with full stream connection & credit accounting (`M101`).

use alloc::{collections::VecDeque, vec::Vec};

use crate::{
    guest_mem::GuestMem,
    virtio_mmio::{
        VIRTIO_MMIO_MAGIC, VIRTIO_MMIO_VERSION, VIRTIO_VENDOR_RUSTIC, VIRTQ_DESC_F_NEXT,
        VIRTQ_DESC_F_WRITE, VIRTQ_MAX_SIZE, VirtQueueState,
    },
};

/// VirtIO-MMIO v2 base GPA for `virtio-vsock` (slot 6, after `virtio-fs`).
pub const VIRTIO_MMIO_VSOCK_BASE: u64 = 0xD000_6000;
/// I/O APIC GSI wired to `virtio-vsock` (`0xD000_6000`), matching `APP_DOMAIN_CMDLINE`.
pub const VIRTIO_VSOCK_GSI: u8 = 11;
/// VirtIO device ID for socket devices (`OASIS VirtIO 1.2 §5.10`).
pub const VIRTIO_DEV_VSOCK: u32 = 19;

/// Standard VirtIO-vsock Context IDs (`OASIS VirtIO 1.2 §5.10.4`).
pub const VSOCK_HOST_CID: u64 = 2;
pub const VSOCK_GUEST_CID: u64 = 3;

/// Locked RusticOS App-Domain vsock service ports (`M101`).
pub const VSOCK_PORT_APP_CTRL: u32 = 5100;
pub const VSOCK_PORT_CLIPBOARD: u32 = 5101;
pub const VSOCK_PORT_WAYLAND: u32 = 5102;

/// VirtIO-vsock virtqueue indices (`OASIS VirtIO 1.2 §5.10.2`).
pub const VIRTIO_VSOCK_VQ_RX: u32 = 0;
pub const VIRTIO_VSOCK_VQ_TX: u32 = 1;
pub const VIRTIO_VSOCK_VQ_EVENT: u32 = 2;

/// OASIS VirtIO 1.2 §5.10.6 `virtio_vsock_hdr` wire size (44 bytes).
pub const VIRTIO_VSOCK_HDR_LEN: usize = 44;
/// OASIS VirtIO 1.2 `VIRTIO_VSOCK_TYPE_STREAM`.
pub const VIRTIO_VSOCK_TYPE_STREAM: u16 = 1;

/// OASIS VirtIO 1.2 §5.10.6 `virtio_vsock_op` wire opcodes.
pub const VIRTIO_VSOCK_OP_INVALID: u16 = 0;
pub const VIRTIO_VSOCK_OP_REQUEST: u16 = 1;
pub const VIRTIO_VSOCK_OP_RESPONSE: u16 = 2;
pub const VIRTIO_VSOCK_OP_RST: u16 = 3;
pub const VIRTIO_VSOCK_OP_SHUTDOWN: u16 = 4;
pub const VIRTIO_VSOCK_OP_RW: u16 = 5;
pub const VIRTIO_VSOCK_OP_CREDIT_UPDATE: u16 = 6;
pub const VIRTIO_VSOCK_OP_CREDIT_REQUEST: u16 = 7;

/// OASIS VirtIO 1.2 §5.10.6.5 shutdown direction flag bits.
pub const VIRTIO_VSOCK_SHUTDOWN_RCV: u32 = 1 << 0;
pub const VIRTIO_VSOCK_SHUTDOWN_SEND: u32 = 1 << 1;

/// Bounded concurrent stream table and per-stream buffer limits.
pub const MAX_VSOCK_STREAMS: usize = 16;
pub const VSOCK_BUF_ALLOC: u32 = 64 * 1024;

const NUM_QUEUES: usize = 3;
const MAX_LISTEN_PORTS: usize = 16;
const MAX_CTRL_QUEUE: usize = 128;
const MAX_TX_BUF: usize = 128 * 1024;
const MAX_RW_CHUNK: usize = 8192;
const MAX_TXQ_PKT_BYTES: usize = VIRTIO_VSOCK_HDR_LEN + 65_536;
const VIRTIO_STATUS_DRIVER_OK: u32 = 0x04;
const EPHEMERAL_PORT_BASE: u32 = 40_000;

/// Exact 44-byte little-endian OASIS `struct virtio_vsock_hdr`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VsockHeader {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub sock_type: u16,
    pub op: u16,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

impl VsockHeader {
    pub fn encode(&self) -> [u8; VIRTIO_VSOCK_HDR_LEN] {
        let mut b = [0u8; VIRTIO_VSOCK_HDR_LEN];
        b[0..8].copy_from_slice(&self.src_cid.to_le_bytes());
        b[8..16].copy_from_slice(&self.dst_cid.to_le_bytes());
        b[16..20].copy_from_slice(&self.src_port.to_le_bytes());
        b[20..24].copy_from_slice(&self.dst_port.to_le_bytes());
        b[24..28].copy_from_slice(&self.len.to_le_bytes());
        b[28..30].copy_from_slice(&self.sock_type.to_le_bytes());
        b[30..32].copy_from_slice(&self.op.to_le_bytes());
        b[32..36].copy_from_slice(&self.flags.to_le_bytes());
        b[36..40].copy_from_slice(&self.buf_alloc.to_le_bytes());
        b[40..44].copy_from_slice(&self.fwd_cnt.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < VIRTIO_VSOCK_HDR_LEN {
            return None;
        }
        Some(Self {
            src_cid: u64::from_le_bytes(b[0..8].try_into().ok()?),
            dst_cid: u64::from_le_bytes(b[8..16].try_into().ok()?),
            src_port: u32::from_le_bytes(b[16..20].try_into().ok()?),
            dst_port: u32::from_le_bytes(b[20..24].try_into().ok()?),
            len: u32::from_le_bytes(b[24..28].try_into().ok()?),
            sock_type: u16::from_le_bytes(b[28..30].try_into().ok()?),
            op: u16::from_le_bytes(b[30..32].try_into().ok()?),
            flags: u32::from_le_bytes(b[32..36].try_into().ok()?),
            buf_alloc: u32::from_le_bytes(b[36..40].try_into().ok()?),
            fwd_cnt: u32::from_le_bytes(b[40..44].try_into().ok()?),
        })
    }
}

/// Lifecycle state of one VirtIO-vsock `STREAM` connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsockStreamState {
    Connecting,
    Connected,
    ShuttingDown,
    Closed,
}

/// Host-side stream operation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsockError {
    NotFound,
    NotConnected,
    Closed,
    WouldBlock,
}

#[derive(Clone, Debug)]
struct VsockStream {
    id: u32,
    host_port: u32,
    guest_port: u32,
    state: VsockStreamState,
    rx_buf: VecDeque<u8>,
    tx_buf: VecDeque<u8>,
    buf_alloc: u32,
    fwd_cnt: u32,
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    tx_cnt: u32,
    credit_req_sent: bool,
    peer_shutdown_flags: u32,
    host_closing: bool,
    shutdown_sent: bool,
}

impl VsockStream {
    fn new(
        id: u32,
        host_port: u32,
        guest_port: u32,
        state: VsockStreamState,
        peer_buf_alloc: u32,
        peer_fwd_cnt: u32,
    ) -> Self {
        Self {
            id,
            host_port,
            guest_port,
            state,
            rx_buf: VecDeque::new(),
            tx_buf: VecDeque::new(),
            buf_alloc: VSOCK_BUF_ALLOC,
            fwd_cnt: 0,
            peer_buf_alloc,
            peer_fwd_cnt,
            tx_cnt: 0,
            credit_req_sent: false,
            peer_shutdown_flags: 0,
            host_closing: false,
            shutdown_sent: false,
        }
    }

    fn peer_free_credit(&self) -> u32 {
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc.saturating_sub(in_flight)
    }

    fn make_hdr(&self, guest_cid: u64, op: u16, flags: u32, len: u32) -> VsockHeader {
        VsockHeader {
            src_cid: VSOCK_HOST_CID,
            dst_cid: guest_cid,
            src_port: self.host_port,
            dst_port: self.guest_port,
            len,
            sock_type: VIRTIO_VSOCK_TYPE_STREAM,
            op,
            flags,
            buf_alloc: self.buf_alloc,
            fwd_cnt: self.fwd_cnt,
        }
    }
}

/// Summary counters exposed by [`VirtioMmioVsock::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioVsockStats {
    pub driver_ok: bool,
    pub guest_cid: u64,
    pub active_streams: usize,
    pub listening_ports: usize,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// OASIS VirtIO 1.2 MMIO Socket Device (`DeviceID = 19`, `rxq = 0`, `txq = 1`, `eventq = 2`).
#[derive(Clone, Debug)]
pub struct VirtioMmioVsock {
    queues: [VirtQueueState; NUM_QUEUES],
    status: u32,
    interrupt_status: u32,
    feat_sel: [u32; 2],
    drv_feat: [u32; 2],
    queue_sel: u32,
    guest_cid: u64,
    listening_ports: Vec<u32>,
    streams: Vec<VsockStream>,
    accepted: VecDeque<u32>,
    rx_ctrl_queue: VecDeque<VsockHeader>,
    next_stream_id: u32,
    next_ephemeral_port: u32,
    tx_rr_cursor: usize,
    tx_packets: u64,
    rx_packets: u64,
    tx_bytes: u64,
    rx_bytes: u64,
}

impl Default for VirtioMmioVsock {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioMmioVsock {
    pub fn new() -> Self {
        Self::with_guest_cid(VSOCK_GUEST_CID)
    }

    pub fn with_guest_cid(guest_cid: u64) -> Self {
        Self {
            queues: [VirtQueueState::default(); NUM_QUEUES],
            status: 0,
            interrupt_status: 0,
            feat_sel: [0; 2],
            drv_feat: [0; 2],
            queue_sel: 0,
            guest_cid: guest_cid.max(VSOCK_GUEST_CID),
            listening_ports: Vec::new(),
            streams: Vec::new(),
            accepted: VecDeque::new(),
            rx_ctrl_queue: VecDeque::new(),
            next_stream_id: 1,
            next_ephemeral_port: EPHEMERAL_PORT_BASE,
            tx_rr_cursor: 0,
            tx_packets: 0,
            rx_packets: 0,
            tx_bytes: 0,
            rx_bytes: 0,
        }
    }

    pub const fn guest_cid(&self) -> u64 {
        self.guest_cid
    }

    pub const fn interrupt_pending(&self) -> bool {
        self.interrupt_status != 0
    }

    pub fn stats(&self) -> VirtioVsockStats {
        VirtioVsockStats {
            driver_ok: (self.status & VIRTIO_STATUS_DRIVER_OK) != 0,
            guest_cid: self.guest_cid,
            active_streams: self
                .streams
                .iter()
                .filter(|s| s.state != VsockStreamState::Closed)
                .count(),
            listening_ports: self.listening_ports.len(),
            tx_packets: self.tx_packets,
            rx_packets: self.rx_packets,
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
        }
    }

    /// Registers a host listening port for guest-initiated `OP_REQUEST` stream connections.
    pub fn listen(&mut self, port: u32) -> bool {
        if port == 0 {
            return false;
        }
        if self.listening_ports.contains(&port) {
            return true;
        }
        if self.listening_ports.len() >= MAX_LISTEN_PORTS {
            return false;
        }
        self.listening_ports.push(port);
        true
    }

    pub fn unlisten(&mut self, port: u32) -> bool {
        if let Some(pos) = self.listening_ports.iter().position(|&p| p == port) {
            self.listening_ports.swap_remove(pos);
            true
        } else {
            false
        }
    }

    /// Pops the next accepted guest-initiated stream ID.
    pub fn accept_stream(&mut self) -> Option<u32> {
        self.accepted.pop_front()
    }

    /// Initiates a host-to-guest `STREAM` connection to `dst_port` on `guest_cid`.
    pub fn connect(&mut self, dst_port: u32) -> Option<u32> {
        if dst_port == 0 {
            return None;
        }
        self.reap_drained_closed_streams();
        if self.streams.len() >= MAX_VSOCK_STREAMS {
            return None;
        }
        let host_port = self.alloc_ephemeral_port(dst_port)?;
        let id = self.alloc_stream_id();
        let stream = VsockStream::new(id, host_port, dst_port, VsockStreamState::Connecting, 0, 0);
        let req = stream.make_hdr(self.guest_cid, VIRTIO_VSOCK_OP_REQUEST, 0, 0);
        self.streams.push(stream);
        self.push_ctrl(req);
        Some(id)
    }

    pub fn stream_state(&self, stream_id: u32) -> Option<VsockStreamState> {
        self.streams
            .iter()
            .find(|s| s.id == stream_id)
            .map(|s| s.state)
    }

    pub fn stream_ports(&self, stream_id: u32) -> Option<(u32, u32)> {
        self.streams
            .iter()
            .find(|s| s.id == stream_id)
            .map(|s| (s.host_port, s.guest_port))
    }

    /// Enqueues host-to-guest bytes on `stream_id` (flushed via [`Self::flush_rx_to_guest`]).
    pub fn send_stream(&mut self, stream_id: u32, data: &[u8]) -> Result<usize, VsockError> {
        let s = self
            .streams
            .iter_mut()
            .find(|s| s.id == stream_id)
            .ok_or(VsockError::NotFound)?;
        match s.state {
            VsockStreamState::Connecting => return Err(VsockError::NotConnected),
            VsockStreamState::ShuttingDown | VsockStreamState::Closed => {
                return Err(VsockError::Closed);
            }
            VsockStreamState::Connected => {}
        }
        if data.is_empty() {
            return Ok(0);
        }
        let avail = MAX_TX_BUF.saturating_sub(s.tx_buf.len());
        if avail == 0 {
            return Err(VsockError::WouldBlock);
        }
        let take = data.len().min(avail);
        s.tx_buf.extend(&data[..take]);
        Ok(take)
    }

    /// Drains guest-to-host bytes from `stream_id`, updating `fwd_cnt` and queueing `CREDIT_UPDATE`.
    pub fn recv_stream(&mut self, stream_id: u32, out: &mut [u8]) -> Result<usize, VsockError> {
        let idx = self
            .streams
            .iter()
            .position(|s| s.id == stream_id)
            .ok_or(VsockError::NotFound)?;
        let n = out.len().min(self.streams[idx].rx_buf.len());
        for dst in &mut out[..n] {
            *dst = self.streams[idx].rx_buf.pop_front().unwrap();
        }
        if n > 0 {
            self.streams[idx].fwd_cnt = self.streams[idx].fwd_cnt.wrapping_add(n as u32);
            if self.streams[idx].state == VsockStreamState::Connected {
                let hdr =
                    self.streams[idx].make_hdr(self.guest_cid, VIRTIO_VSOCK_OP_CREDIT_UPDATE, 0, 0);
                self.push_ctrl(hdr);
            }
            return Ok(n);
        }
        match self.streams[idx].state {
            VsockStreamState::Closed | VsockStreamState::ShuttingDown => Err(VsockError::Closed),
            VsockStreamState::Connecting => Err(VsockError::NotConnected),
            VsockStreamState::Connected => Ok(0),
        }
    }

    /// Gracefully closes `stream_id`, emitting `OP_SHUTDOWN` (or `OP_RST` if never connected).
    pub fn close_stream(&mut self, stream_id: u32) -> Result<(), VsockError> {
        let idx = self
            .streams
            .iter()
            .position(|s| s.id == stream_id)
            .ok_or(VsockError::NotFound)?;
        let state = self.streams[idx].state;
        match state {
            VsockStreamState::Closed => {
                self.streams.swap_remove(idx);
                Ok(())
            }
            VsockStreamState::Connecting => {
                let rst = self.streams[idx].make_hdr(self.guest_cid, VIRTIO_VSOCK_OP_RST, 0, 0);
                self.streams.swap_remove(idx);
                self.push_ctrl(rst);
                Ok(())
            }
            VsockStreamState::Connected | VsockStreamState::ShuttingDown => {
                self.streams[idx].host_closing = true;
                self.streams[idx].state = VsockStreamState::ShuttingDown;
                if self.streams[idx].tx_buf.is_empty() && !self.streams[idx].shutdown_sent {
                    let hdr = self.streams[idx].make_hdr(
                        self.guest_cid,
                        VIRTIO_VSOCK_OP_SHUTDOWN,
                        VIRTIO_VSOCK_SHUTDOWN_RCV | VIRTIO_VSOCK_SHUTDOWN_SEND,
                        0,
                    );
                    self.streams[idx].shutdown_sent = true;
                    self.push_ctrl(hdr);
                }
                Ok(())
            }
        }
    }

    /// Flushes queued host-to-guest control and `OP_RW` stream packets into `rxq` (Queue 0).
    ///
    /// Returns `true` when at least one packet was delivered to the guest (setting
    /// `interrupt_pending()` so the platform router raises IOAPIC GSI 11).
    pub fn flush_rx_to_guest(&mut self, mem: &mut dyn GuestMem) -> bool {
        let mut delivered = false;

        // 1. Drain control packets first (REQUEST / RESPONSE / RST / SHUTDOWN / CREDIT_*).
        while let Some(&hdr) = self.rx_ctrl_queue.front() {
            if !self.deliver_rx_packet(mem, &hdr, &[]) {
                break;
            }
            self.rx_ctrl_queue.pop_front();
            delivered = true;
        }

        // 2. Round-robin data packets (`OP_RW`) across streams respecting peer credits.
        let count = self.streams.len();
        if count == 0 {
            return delivered;
        }
        loop {
            let mut progressed = false;
            for step in 0..count {
                let idx = (self.tx_rr_cursor + step) % count;
                if self.streams[idx].tx_buf.is_empty() {
                    if self.streams[idx].host_closing && !self.streams[idx].shutdown_sent {
                        let hdr = self.streams[idx].make_hdr(
                            self.guest_cid,
                            VIRTIO_VSOCK_OP_SHUTDOWN,
                            VIRTIO_VSOCK_SHUTDOWN_RCV | VIRTIO_VSOCK_SHUTDOWN_SEND,
                            0,
                        );
                        if self.deliver_rx_packet(mem, &hdr, &[]) {
                            self.streams[idx].shutdown_sent = true;
                            delivered = true;
                            progressed = true;
                        }
                    }
                    continue;
                }
                if !matches!(
                    self.streams[idx].state,
                    VsockStreamState::Connected | VsockStreamState::ShuttingDown
                ) {
                    continue;
                }
                let peer_free = self.streams[idx].peer_free_credit();
                if peer_free == 0 {
                    if !self.streams[idx].credit_req_sent {
                        let req = self.streams[idx].make_hdr(
                            self.guest_cid,
                            VIRTIO_VSOCK_OP_CREDIT_REQUEST,
                            0,
                            0,
                        );
                        if self.deliver_rx_packet(mem, &req, &[]) {
                            self.streams[idx].credit_req_sent = true;
                            delivered = true;
                            progressed = true;
                        }
                    }
                    continue;
                }
                let Some(head) = self.queues[VIRTIO_VSOCK_VQ_RX as usize].pop_avail(mem) else {
                    return delivered;
                };
                let wo = collect_chain_wo(&self.queues[VIRTIO_VSOCK_VQ_RX as usize], mem, head);
                let wo_cap: usize = wo.iter().map(|&(_, l)| l).sum();
                if wo_cap <= VIRTIO_VSOCK_HDR_LEN {
                    let _ = self.queues[VIRTIO_VSOCK_VQ_RX as usize].push_used(mem, head, 0);
                    return delivered;
                }
                let chunk_len = (wo_cap - VIRTIO_VSOCK_HDR_LEN)
                    .min(peer_free as usize)
                    .min(self.streams[idx].tx_buf.len())
                    .min(MAX_RW_CHUNK);
                let mut payload = Vec::with_capacity(chunk_len);
                for _ in 0..chunk_len {
                    payload.push(self.streams[idx].tx_buf.pop_front().unwrap());
                }
                let hdr = self.streams[idx].make_hdr(
                    self.guest_cid,
                    VIRTIO_VSOCK_OP_RW,
                    0,
                    chunk_len as u32,
                );
                let written = write_packet_to_chain(mem, &wo, &hdr, &payload);
                let _ = self.queues[VIRTIO_VSOCK_VQ_RX as usize].push_used(mem, head, written);
                self.streams[idx].tx_cnt = self.streams[idx].tx_cnt.wrapping_add(chunk_len as u32);
                self.rx_packets = self.rx_packets.saturating_add(1);
                self.rx_bytes = self.rx_bytes.saturating_add(chunk_len as u64);
                self.interrupt_status |= 1;
                self.tx_rr_cursor = (idx + 1) % count;
                delivered = true;
                progressed = true;
            }
            if !progressed {
                break;
            }
        }
        delivered
    }

    fn deliver_rx_packet(
        &mut self,
        mem: &mut dyn GuestMem,
        hdr: &VsockHeader,
        data: &[u8],
    ) -> bool {
        let Some(head) = self.queues[VIRTIO_VSOCK_VQ_RX as usize].pop_avail(mem) else {
            return false;
        };
        let wo = collect_chain_wo(&self.queues[VIRTIO_VSOCK_VQ_RX as usize], mem, head);
        let wo_cap: usize = wo.iter().map(|&(_, l)| l).sum();
        if wo_cap < VIRTIO_VSOCK_HDR_LEN + data.len() {
            let _ = self.queues[VIRTIO_VSOCK_VQ_RX as usize].push_used(mem, head, 0);
            return false;
        }
        let written = write_packet_to_chain(mem, &wo, hdr, data);
        let _ = self.queues[VIRTIO_VSOCK_VQ_RX as usize].push_used(mem, head, written);
        self.rx_packets = self.rx_packets.saturating_add(1);
        self.rx_bytes = self.rx_bytes.saturating_add(data.len() as u64);
        self.interrupt_status |= 1;
        true
    }

    fn process_txq(&mut self, mem: &mut dyn GuestMem) {
        while let Some(head) = self.queues[VIRTIO_VSOCK_VQ_TX as usize].pop_avail(mem) {
            let ro = collect_chain_ro(&self.queues[VIRTIO_VSOCK_VQ_TX as usize], mem, head);
            let raw = read_chain_bytes(mem, &ro, MAX_TXQ_PKT_BYTES);
            let _ = self.queues[VIRTIO_VSOCK_VQ_TX as usize].push_used(mem, head, 0);
            self.interrupt_status |= 1;
            if let Some(hdr) = VsockHeader::decode(&raw) {
                let payload_len = (hdr.len as usize).min(raw.len() - VIRTIO_VSOCK_HDR_LEN);
                let payload = &raw[VIRTIO_VSOCK_HDR_LEN..VIRTIO_VSOCK_HDR_LEN + payload_len];
                self.handle_guest_packet(hdr, payload);
            }
        }
    }

    fn handle_guest_packet(&mut self, hdr: VsockHeader, payload: &[u8]) {
        self.tx_packets = self.tx_packets.saturating_add(1);
        if hdr.dst_cid != VSOCK_HOST_CID
            || hdr.src_cid != self.guest_cid
            || hdr.sock_type != VIRTIO_VSOCK_TYPE_STREAM
        {
            if hdr.op != VIRTIO_VSOCK_OP_RST {
                self.push_rst_for(&hdr);
            }
            return;
        }

        match hdr.op {
            VIRTIO_VSOCK_OP_REQUEST => self.handle_guest_request(hdr),
            VIRTIO_VSOCK_OP_RESPONSE => {
                if let Some(s) = self.find_stream_mut(hdr.dst_port, hdr.src_port) {
                    if s.state == VsockStreamState::Connecting {
                        s.state = VsockStreamState::Connected;
                        s.peer_buf_alloc = hdr.buf_alloc;
                        s.peer_fwd_cnt = hdr.fwd_cnt;
                        s.credit_req_sent = false;
                    }
                } else {
                    self.push_rst_for(&hdr);
                }
            }
            VIRTIO_VSOCK_OP_RST => {
                if let Some(s) = self.find_stream_mut(hdr.dst_port, hdr.src_port) {
                    s.state = VsockStreamState::Closed;
                    s.tx_buf.clear();
                }
            }
            VIRTIO_VSOCK_OP_SHUTDOWN => {
                if let Some(idx) = self.find_stream_idx(hdr.dst_port, hdr.src_port) {
                    self.streams[idx].peer_shutdown_flags |= hdr.flags;
                    self.streams[idx].peer_buf_alloc = hdr.buf_alloc;
                    self.streams[idx].peer_fwd_cnt = hdr.fwd_cnt;
                    let both_closed = self.streams[idx].host_closing
                        || (self.streams[idx].peer_shutdown_flags
                            & (VIRTIO_VSOCK_SHUTDOWN_RCV | VIRTIO_VSOCK_SHUTDOWN_SEND))
                            == (VIRTIO_VSOCK_SHUTDOWN_RCV | VIRTIO_VSOCK_SHUTDOWN_SEND);
                    if both_closed {
                        self.streams[idx].state = VsockStreamState::ShuttingDown;
                        if self.streams[idx].host_closing {
                            let rst = self.streams[idx].make_hdr(
                                self.guest_cid,
                                VIRTIO_VSOCK_OP_RST,
                                0,
                                0,
                            );
                            self.streams[idx].state = VsockStreamState::Closed;
                            self.push_ctrl(rst);
                        }
                    }
                }
            }
            VIRTIO_VSOCK_OP_RW => {
                if let Some(s) = self.find_stream_mut(hdr.dst_port, hdr.src_port) {
                    if matches!(
                        s.state,
                        VsockStreamState::Connected | VsockStreamState::ShuttingDown
                    ) {
                        s.peer_buf_alloc = hdr.buf_alloc;
                        s.peer_fwd_cnt = hdr.fwd_cnt;
                        s.credit_req_sent = false;
                        let cap = (s.buf_alloc as usize).saturating_sub(s.rx_buf.len());
                        let take = payload.len().min(cap);
                        s.rx_buf.extend(&payload[..take]);
                        self.tx_bytes = self.tx_bytes.saturating_add(take as u64);
                    } else {
                        self.push_rst_for(&hdr);
                    }
                } else {
                    self.push_rst_for(&hdr);
                }
            }
            VIRTIO_VSOCK_OP_CREDIT_UPDATE => {
                if let Some(s) = self.find_stream_mut(hdr.dst_port, hdr.src_port) {
                    s.peer_buf_alloc = hdr.buf_alloc;
                    s.peer_fwd_cnt = hdr.fwd_cnt;
                    s.credit_req_sent = false;
                }
            }
            VIRTIO_VSOCK_OP_CREDIT_REQUEST => {
                if let Some(idx) = self.find_stream_idx(hdr.dst_port, hdr.src_port) {
                    self.streams[idx].peer_buf_alloc = hdr.buf_alloc;
                    self.streams[idx].peer_fwd_cnt = hdr.fwd_cnt;
                    let upd = self.streams[idx].make_hdr(
                        self.guest_cid,
                        VIRTIO_VSOCK_OP_CREDIT_UPDATE,
                        0,
                        0,
                    );
                    self.push_ctrl(upd);
                } else {
                    self.push_rst_for(&hdr);
                }
            }
            _ => self.push_rst_for(&hdr),
        }
    }

    fn handle_guest_request(&mut self, hdr: VsockHeader) {
        self.reap_drained_closed_streams();
        let listening = self.listening_ports.contains(&hdr.dst_port);
        let duplicate = self.find_stream_idx(hdr.dst_port, hdr.src_port).is_some();
        if !listening || duplicate || self.streams.len() >= MAX_VSOCK_STREAMS {
            self.push_rst_for(&hdr);
            return;
        }
        let id = self.alloc_stream_id();
        let stream = VsockStream::new(
            id,
            hdr.dst_port,
            hdr.src_port,
            VsockStreamState::Connected,
            hdr.buf_alloc,
            hdr.fwd_cnt,
        );
        let resp = stream.make_hdr(self.guest_cid, VIRTIO_VSOCK_OP_RESPONSE, 0, 0);
        self.streams.push(stream);
        self.accepted.push_back(id);
        self.push_ctrl(resp);
    }

    fn push_ctrl(&mut self, hdr: VsockHeader) {
        if self.rx_ctrl_queue.len() >= MAX_CTRL_QUEUE {
            self.rx_ctrl_queue.pop_front();
        }
        self.rx_ctrl_queue.push_back(hdr);
    }

    fn push_rst_for(&mut self, req: &VsockHeader) {
        self.push_ctrl(VsockHeader {
            src_cid: VSOCK_HOST_CID,
            dst_cid: req.src_cid,
            src_port: req.dst_port,
            dst_port: req.src_port,
            len: 0,
            sock_type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VIRTIO_VSOCK_OP_RST,
            flags: 0,
            buf_alloc: 0,
            fwd_cnt: 0,
        });
    }

    fn find_stream_idx(&self, host_port: u32, guest_port: u32) -> Option<usize> {
        self.streams.iter().position(|s| {
            s.host_port == host_port
                && s.guest_port == guest_port
                && s.state != VsockStreamState::Closed
        })
    }

    fn find_stream_mut(&mut self, host_port: u32, guest_port: u32) -> Option<&mut VsockStream> {
        let idx = self.find_stream_idx(host_port, guest_port)?;
        Some(&mut self.streams[idx])
    }

    fn reap_drained_closed_streams(&mut self) {
        self.streams
            .retain(|s| s.state != VsockStreamState::Closed || !s.rx_buf.is_empty());
    }

    fn alloc_stream_id(&mut self) -> u32 {
        let id = self.next_stream_id.max(1);
        self.next_stream_id = id.wrapping_add(1).max(1);
        id
    }

    fn alloc_ephemeral_port(&mut self, dst_port: u32) -> Option<u32> {
        for _ in 0..1024 {
            let p = self.next_ephemeral_port;
            self.next_ephemeral_port = if p >= 60_000 {
                EPHEMERAL_PORT_BASE
            } else {
                p + 1
            };
            if self.find_stream_idx(p, dst_port).is_none() {
                return Some(p);
            }
        }
        None
    }

    fn reset_transport(&mut self) {
        self.queues = [VirtQueueState::default(); NUM_QUEUES];
        self.status = 0;
        self.interrupt_status = 0;
        self.feat_sel = [0; 2];
        self.drv_feat = [0; 2];
        self.queue_sel = 0;
        self.streams.clear();
        self.accepted.clear();
        self.rx_ctrl_queue.clear();
    }

    pub fn mmio_read(&self, offset: u64, size: u8) -> u32 {
        match offset {
            0x000 => VIRTIO_MMIO_MAGIC,
            0x004 => VIRTIO_MMIO_VERSION,
            0x008 => VIRTIO_DEV_VSOCK,
            0x00C => VIRTIO_VENDOR_RUSTIC,
            0x010 => u32::from(self.feat_sel[0] == 1),
            0x034 => u32::from((self.queue_sel as usize) < NUM_QUEUES) * u32::from(VIRTQ_MAX_SIZE),
            0x044 => self
                .queues
                .get(self.queue_sel as usize)
                .map_or(0, |q| u32::from(q.ready)),
            0x060 => self.interrupt_status,
            0x070 => self.status,
            0x0FC => 0,
            0x100..=0x107 => {
                let cfg = self.guest_cid.to_le_bytes();
                let s = (offset - 0x100) as usize;
                let n = usize::from(size.clamp(1, 4));
                let g = |i| {
                    if i < n {
                        cfg.get(s + i).copied().unwrap_or(0)
                    } else {
                        0
                    }
                };
                u32::from_le_bytes([g(0), g(1), g(2), g(3)])
            }
            _ => 0,
        }
    }

    pub fn mmio_write(&mut self, offset: u64, _size: u8, val: u32, mem: &mut dyn GuestMem) {
        match offset {
            0x014 => self.feat_sel[0] = val,
            0x020 if (self.feat_sel[1] as usize) < 2 => {
                self.drv_feat[self.feat_sel[1] as usize] = val;
            }
            0x024 => self.feat_sel[1] = val,
            0x030 => self.queue_sel = val,
            0x050 => match val {
                VIRTIO_VSOCK_VQ_RX => {
                    let _ = self.flush_rx_to_guest(mem);
                }
                VIRTIO_VSOCK_VQ_TX => {
                    self.process_txq(mem);
                    let _ = self.flush_rx_to_guest(mem);
                }
                VIRTIO_VSOCK_VQ_EVENT => {}
                _ => {}
            },
            0x064 => self.interrupt_status &= !val,
            0x070 if val == 0 => self.reset_transport(),
            0x070 => self.status = val,
            0x038 | 0x044 | 0x080 | 0x084 | 0x090 | 0x094 | 0x0A0 | 0x0A4 => {
                let Some(q) = self.queues.get_mut(self.queue_sel as usize) else {
                    return;
                };
                match offset {
                    0x038 => q.num = (val as u16).min(VIRTQ_MAX_SIZE),
                    0x044 => q.ready = (val & 1) != 0,
                    _ => {
                        let f: &mut u64 = match (offset - 0x080) >> 4 {
                            0 => &mut q.desc_gpa,
                            1 => &mut q.driver_gpa,
                            _ => &mut q.device_gpa,
                        };
                        let sh = ((offset & 4) * 8) as u32;
                        *f = (*f & !(0xFFFF_FFFFu64 << sh)) | (u64::from(val) << sh);
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_chain_ro(q: &VirtQueueState, mem: &dyn GuestMem, head: u16) -> Vec<(u64, usize)> {
    collect_chain_filtered(q, mem, head, false)
}

fn collect_chain_wo(q: &VirtQueueState, mem: &dyn GuestMem, head: u16) -> Vec<(u64, usize)> {
    collect_chain_filtered(q, mem, head, true)
}

fn collect_chain_filtered(
    q: &VirtQueueState,
    mem: &dyn GuestMem,
    head: u16,
    want_write: bool,
) -> Vec<(u64, usize)> {
    let (mut out, mut idx) = (Vec::new(), head);
    for _ in 0..q.num {
        let Some((addr, len, flags, next)) = q.read_desc(mem, idx) else {
            break;
        };
        if len > 0 && ((flags & VIRTQ_DESC_F_WRITE) != 0) == want_write {
            out.push((addr, len as usize));
        }
        if (flags & VIRTQ_DESC_F_NEXT) == 0 {
            break;
        }
        idx = next;
    }
    out
}

fn read_chain_bytes(mem: &dyn GuestMem, segs: &[(u64, usize)], max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for &(addr, len) in segs {
        let take = len.min(max_bytes.saturating_sub(out.len()));
        if take == 0 {
            break;
        }
        let prev = out.len();
        out.resize(prev + take, 0);
        if !mem.read_bytes(addr, &mut out[prev..prev + take]) {
            out.truncate(prev);
            break;
        }
    }
    out
}

fn write_packet_to_chain(
    mem: &mut dyn GuestMem,
    segs: &[(u64, usize)],
    hdr: &VsockHeader,
    payload: &[u8],
) -> u32 {
    let hdr_bytes = hdr.encode();
    let mut off = 0usize;
    let total = VIRTIO_VSOCK_HDR_LEN + payload.len();
    for &(addr, len) in segs {
        if off >= total {
            break;
        }
        let mut written_in_seg = 0usize;
        while written_in_seg < len && off < total {
            let src = if off < VIRTIO_VSOCK_HDR_LEN {
                &hdr_bytes[off..]
            } else {
                &payload[off - VIRTIO_VSOCK_HDR_LEN..]
            };
            let take = (len - written_in_seg).min(src.len());
            if !mem.write_bytes(addr + written_in_seg as u64, &src[..take]) {
                return u32::try_from(off).unwrap_or(0);
            }
            written_in_seg += take;
            off += take;
        }
    }
    u32::try_from(off).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::SliceGuestMem;
    use alloc::vec;

    const RX_BASE: u64 = 0x1000;
    const TX_BASE: u64 = 0x5000;
    const EV_BASE: u64 = 0x9000;
    const RX_BUF_BASE: u64 = 0x1_0000;
    const TX_BUF_BASE: u64 = 0x2_0000;

    fn setup_q(v: &mut VirtioMmioVsock, mem: &mut dyn GuestMem, q: u32, base: u64) {
        for (off, val) in [
            (0x30, q),
            (0x38, 16),
            (0x80, base as u32),
            (0x84, (base >> 32) as u32),
            (0x90, (base + 0x1000) as u32),
            (0x94, ((base + 0x1000) >> 32) as u32),
            (0xA0, (base + 0x2000) as u32),
            (0xA4, ((base + 0x2000) >> 32) as u32),
            (0x44, 1),
        ] {
            v.mmio_write(off, 4, val, mem);
        }
    }

    fn post_rx_desc(
        mem: &mut dyn GuestMem,
        avail_idx: &mut u16,
        buf_gpa: u64,
        buf_len: u32,
    ) -> u16 {
        let idx = *avail_idx % 16;
        let desc = RX_BASE + u64::from(idx) * 16;
        assert!(mem.write_u64(desc, buf_gpa));
        assert!(mem.write_u32(desc + 8, buf_len));
        assert!(mem.write_u16(desc + 12, VIRTQ_DESC_F_WRITE));
        assert!(mem.write_u16(desc + 14, 0));
        assert!(mem.write_u16(RX_BASE + 0x1004 + u64::from(idx) * 2, idx));
        *avail_idx = avail_idx.wrapping_add(1);
        assert!(mem.write_u16(RX_BASE + 0x1002, *avail_idx));
        idx
    }

    fn read_rx_used(
        mem: &dyn GuestMem,
        used_idx: &mut u16,
        buf_gpa: u64,
    ) -> (VsockHeader, Vec<u8>) {
        let cur = mem.read_u16(RX_BASE + 0x2002).unwrap();
        assert!(cur != *used_idx, "expected rx used entry");
        let slot = u64::from(*used_idx % 16);
        let used_len = mem.read_u32(RX_BASE + 0x2004 + slot * 8 + 4).unwrap() as usize;
        *used_idx = used_idx.wrapping_add(1);
        let mut raw = vec![0u8; used_len];
        assert!(mem.read_bytes(buf_gpa, &mut raw));
        let hdr = VsockHeader::decode(&raw).unwrap();
        (hdr, raw[VIRTIO_VSOCK_HDR_LEN..].to_vec())
    }

    fn guest_send_tx(
        v: &mut VirtioMmioVsock,
        mem: &mut dyn GuestMem,
        tx_avail: &mut u16,
        hdr: &VsockHeader,
        payload: &[u8],
    ) {
        let idx = *tx_avail % 16;
        let buf = TX_BUF_BASE + u64::from(idx) * 2048;
        let mut pkt = hdr.encode().to_vec();
        pkt.extend_from_slice(payload);
        assert!(mem.write_bytes(buf, &pkt));
        let desc = TX_BASE + u64::from(idx) * 16;
        assert!(mem.write_u64(desc, buf));
        assert!(mem.write_u32(desc + 8, pkt.len() as u32));
        assert!(mem.write_u16(desc + 12, 0));
        assert!(mem.write_u16(desc + 14, 0));
        assert!(mem.write_u16(TX_BASE + 0x1004 + u64::from(idx) * 2, idx));
        *tx_avail = tx_avail.wrapping_add(1);
        assert!(mem.write_u16(TX_BASE + 0x1002, *tx_avail));
        v.mmio_write(0x50, 4, VIRTIO_VSOCK_VQ_TX, mem);
    }

    fn guest_hdr(
        src_port: u32,
        dst_port: u32,
        op: u16,
        len: u32,
        buf_alloc: u32,
        fwd_cnt: u32,
    ) -> VsockHeader {
        VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port,
            dst_port,
            len,
            sock_type: VIRTIO_VSOCK_TYPE_STREAM,
            op,
            flags: 0,
            buf_alloc,
            fwd_cnt,
        }
    }

    #[test]
    fn vsock_config_bidirectional_handshake_multichunk_credit_and_shutdown() {
        let mut ram = vec![0u8; 0x4_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut vsock = VirtioMmioVsock::with_guest_cid(VSOCK_GUEST_CID);

        // Verify VirtIO-MMIO v2 identity & 64-bit guest_cid config space.
        assert_eq!(vsock.mmio_read(0x000, 4), VIRTIO_MMIO_MAGIC);
        assert_eq!(vsock.mmio_read(0x004, 4), VIRTIO_MMIO_VERSION);
        assert_eq!(vsock.mmio_read(0x008, 4), VIRTIO_DEV_VSOCK);
        assert_eq!(vsock.mmio_read(0x100, 4), VSOCK_GUEST_CID as u32);
        assert_eq!(vsock.mmio_read(0x104, 4), 0);

        vsock.mmio_write(0x70, 4, 0x0F, &mut mem);
        setup_q(&mut vsock, &mut mem, VIRTIO_VSOCK_VQ_RX, RX_BASE);
        setup_q(&mut vsock, &mut mem, VIRTIO_VSOCK_VQ_TX, TX_BASE);
        setup_q(&mut vsock, &mut mem, VIRTIO_VSOCK_VQ_EVENT, EV_BASE);

        let (mut rx_avail, mut rx_used, mut tx_avail) = (0u16, 0u16, 0u16);

        // 1. Host-initiated connect to guest APP-CTRL port 5100.
        let sid = vsock.connect(VSOCK_PORT_APP_CTRL).expect("connect");
        assert_eq!(vsock.stream_state(sid), Some(VsockStreamState::Connecting));
        let (host_port, guest_port) = vsock.stream_ports(sid).unwrap();
        assert_eq!(guest_port, VSOCK_PORT_APP_CTRL);

        post_rx_desc(&mut mem, &mut rx_avail, RX_BUF_BASE, 256);
        assert!(vsock.flush_rx_to_guest(&mut mem));
        assert!(vsock.interrupt_pending());
        let (req_hdr, req_body) = read_rx_used(&mem, &mut rx_used, RX_BUF_BASE);
        assert_eq!(
            (
                req_hdr.op,
                req_hdr.src_cid,
                req_hdr.dst_cid,
                req_hdr.dst_port,
                req_body.len()
            ),
            (
                VIRTIO_VSOCK_OP_REQUEST,
                VSOCK_HOST_CID,
                VSOCK_GUEST_CID,
                VSOCK_PORT_APP_CTRL,
                0
            )
        );

        // Guest accepts with small 16-byte peer credit window to test credit stall & update!
        let resp = guest_hdr(
            VSOCK_PORT_APP_CTRL,
            host_port,
            VIRTIO_VSOCK_OP_RESPONSE,
            0,
            16,
            0,
        );
        guest_send_tx(&mut vsock, &mut mem, &mut tx_avail, &resp, &[]);
        assert_eq!(vsock.stream_state(sid), Some(VsockStreamState::Connected));

        // 2. Host sends 30 bytes -> first 16 bytes sent, then stalls with OP_CREDIT_REQUEST!
        let payload = b"0123456789ABCDEFGHIJKLMNOPQRST";
        assert_eq!(vsock.send_stream(sid, payload), Ok(30));
        post_rx_desc(&mut mem, &mut rx_avail, RX_BUF_BASE + 0x400, 256);
        post_rx_desc(&mut mem, &mut rx_avail, RX_BUF_BASE + 0x800, 256);
        assert!(vsock.flush_rx_to_guest(&mut mem));
        let (rw1, d1) = read_rx_used(&mem, &mut rx_used, RX_BUF_BASE + 0x400);
        assert_eq!(
            (rw1.op, d1.as_slice()),
            (VIRTIO_VSOCK_OP_RW, &payload[..16])
        );
        let (creq, _) = read_rx_used(&mem, &mut rx_used, RX_BUF_BASE + 0x800);
        assert_eq!(creq.op, VIRTIO_VSOCK_OP_CREDIT_REQUEST);

        // Guest grants credit (fwd_cnt=16, buf_alloc=32) -> remaining 14 bytes flow!
        post_rx_desc(&mut mem, &mut rx_avail, RX_BUF_BASE + 0xC00, 256);
        let cupd = guest_hdr(
            VSOCK_PORT_APP_CTRL,
            host_port,
            VIRTIO_VSOCK_OP_CREDIT_UPDATE,
            0,
            32,
            16,
        );
        guest_send_tx(&mut vsock, &mut mem, &mut tx_avail, &cupd, &[]);
        let (rw2, d2) = read_rx_used(&mem, &mut rx_used, RX_BUF_BASE + 0xC00);
        assert_eq!(
            (rw2.op, d2.as_slice()),
            (VIRTIO_VSOCK_OP_RW, &payload[16..])
        );

        // 3. Guest sends RW back -> host recv_stream drains & queues OP_CREDIT_UPDATE.
        let reply = b"RAPP-READY";
        let grw = guest_hdr(
            VSOCK_PORT_APP_CTRL,
            host_port,
            VIRTIO_VSOCK_OP_RW,
            reply.len() as u32,
            32,
            30,
        );
        guest_send_tx(&mut vsock, &mut mem, &mut tx_avail, &grw, reply);
        let mut got = [0u8; 32];
        assert_eq!(vsock.recv_stream(sid, &mut got), Ok(reply.len()));
        assert_eq!(&got[..reply.len()], reply);
        post_rx_desc(&mut mem, &mut rx_avail, RX_BUF_BASE + 0x1000, 256);
        assert!(vsock.flush_rx_to_guest(&mut mem));
        let (hupd, _) = read_rx_used(&mem, &mut rx_used, RX_BUF_BASE + 0x1000);
        assert_eq!(
            (hupd.op, hupd.fwd_cnt),
            (VIRTIO_VSOCK_OP_CREDIT_UPDATE, reply.len() as u32)
        );

        // 4. Graceful SHUTDOWN + peer RST closes stream cleanly.
        assert_eq!(vsock.close_stream(sid), Ok(()));
        post_rx_desc(&mut mem, &mut rx_avail, RX_BUF_BASE + 0x1400, 256);
        assert!(vsock.flush_rx_to_guest(&mut mem));
        let (sd, _) = read_rx_used(&mem, &mut rx_used, RX_BUF_BASE + 0x1400);
        assert_eq!(
            (sd.op, sd.flags),
            (
                VIRTIO_VSOCK_OP_SHUTDOWN,
                VIRTIO_VSOCK_SHUTDOWN_RCV | VIRTIO_VSOCK_SHUTDOWN_SEND
            )
        );
        let rst = guest_hdr(
            VSOCK_PORT_APP_CTRL,
            host_port,
            VIRTIO_VSOCK_OP_RST,
            0,
            32,
            30,
        );
        guest_send_tx(&mut vsock, &mut mem, &mut tx_avail, &rst, &[]);
        assert_eq!(vsock.stream_state(sid), Some(VsockStreamState::Closed));
    }

    #[test]
    fn vsock_concurrent_listening_ports_5100_5101_5102_and_unlisted_rst() {
        let mut ram = vec![0u8; 0x4_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut vsock = VirtioMmioVsock::new();
        setup_q(&mut vsock, &mut mem, VIRTIO_VSOCK_VQ_RX, RX_BASE);
        setup_q(&mut vsock, &mut mem, VIRTIO_VSOCK_VQ_TX, TX_BASE);

        for p in [
            VSOCK_PORT_APP_CTRL,
            VSOCK_PORT_CLIPBOARD,
            VSOCK_PORT_WAYLAND,
        ] {
            assert!(vsock.listen(p));
        }

        let (mut rx_avail, mut rx_used, mut tx_avail) = (0u16, 0u16, 0u16);
        let ports = [
            (10_001u32, VSOCK_PORT_APP_CTRL, b"ctrl-msg".as_slice()),
            (10_002u32, VSOCK_PORT_CLIPBOARD, b"clip-msg".as_slice()),
            (10_003u32, VSOCK_PORT_WAYLAND, b"wl-frame".as_slice()),
        ];

        let mut accepted_ids = Vec::new();
        for (idx, &(gp, hp, msg)) in ports.iter().enumerate() {
            let buf = RX_BUF_BASE + (idx as u64) * 256;
            post_rx_desc(&mut mem, &mut rx_avail, buf, 256);
            let req = guest_hdr(gp, hp, VIRTIO_VSOCK_OP_REQUEST, 0, 4096, 0);
            guest_send_tx(&mut vsock, &mut mem, &mut tx_avail, &req, &[]);
            let (resp, _) = read_rx_used(&mem, &mut rx_used, buf);
            assert_eq!(
                (resp.op, resp.src_port, resp.dst_port),
                (VIRTIO_VSOCK_OP_RESPONSE, hp, gp)
            );

            let sid = vsock.accept_stream().expect("accepted stream");
            accepted_ids.push((sid, msg));

            let rw = guest_hdr(gp, hp, VIRTIO_VSOCK_OP_RW, msg.len() as u32, 4096, 0);
            guest_send_tx(&mut vsock, &mut mem, &mut tx_avail, &rw, msg);
        }

        assert_eq!(vsock.stats().active_streams, 3);
        for (idx, (sid, expected)) in accepted_ids.into_iter().enumerate() {
            let mut buf = [0u8; 32];
            let n = vsock.recv_stream(sid, &mut buf).unwrap();
            assert_eq!(&buf[..n], expected);
            let upd_buf = RX_BUF_BASE + 0x400 + (idx as u64) * 256;
            post_rx_desc(&mut mem, &mut rx_avail, upd_buf, 256);
            assert!(vsock.flush_rx_to_guest(&mut mem));
            let (upd_hdr, _) = read_rx_used(&mem, &mut rx_used, upd_buf);
            assert_eq!(
                (upd_hdr.op, upd_hdr.fwd_cnt),
                (VIRTIO_VSOCK_OP_CREDIT_UPDATE, n as u32)
            );
        }

        // Connection to non-listening port 9999 MUST return OP_RST!
        let rst_buf = RX_BUF_BASE + 0x1000;
        post_rx_desc(&mut mem, &mut rx_avail, rst_buf, 256);
        let bad_req = guest_hdr(10_099, 9999, VIRTIO_VSOCK_OP_REQUEST, 0, 4096, 0);
        guest_send_tx(&mut vsock, &mut mem, &mut tx_avail, &bad_req, &[]);
        let (rst_hdr, _) = read_rx_used(&mem, &mut rx_used, rst_buf);
        assert_eq!(
            (rst_hdr.op, rst_hdr.src_port, rst_hdr.dst_port),
            (VIRTIO_VSOCK_OP_RST, 9999, 10_099)
        );
    }
}
