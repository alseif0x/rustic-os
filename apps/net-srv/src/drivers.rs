// SPDX-License-Identifier: Apache-2.0
//! Driver transport traits (`NicTransport`, `RngTransport`, `ClockSource`) and
//! Ring-3 IPC + shared-VMO clients for `virtio-net-drv` and `virtio-rng-drv`.

use alloc::vec::Vec;

/// Canonical `NET_OP_INFO` `reply[3]` chip code reported by `driver-vm-srv` when backed by
/// a real bare-metal PCIe Wi-Fi adapter (matches `apps/driver-vm-srv/src/net_ipc.rs`).
pub const CHIP_CODE_WIFI_DOMAIN: u64 = 10;

/// Maximum Ethernet II frame size (excluding 4-byte FCS).
pub const MAX_ETH_FRAME_BYTES: usize = 1514;

/// Decodes length-prefixed (`u16` LE length + raw frame) Ethernet frames from a
/// `NET_OP_RECV_BATCH` VMO buffer into `out`.
pub fn decode_rx_batch(
    buf: &[u8],
    expected_frames: usize,
    out: &mut Vec<Vec<u8>>,
) -> Result<usize, u64> {
    let mut off = 0usize;
    let mut decoded = 0usize;
    while decoded < expected_frames {
        if off + 2 > buf.len() {
            return Err(crate::wire::STATUS_BOUNDS);
        }
        let flen = usize::from(u16::from_le_bytes([buf[off], buf[off + 1]]));
        off += 2;
        if flen == 0 || flen > MAX_ETH_FRAME_BYTES || off + flen > buf.len() {
            return Err(crate::wire::STATUS_BOUNDS);
        }
        out.push(buf[off..off + flen].to_vec());
        off += flen;
        decoded += 1;
    }
    Ok(decoded)
}

/// Ethernet II frame transport abstraction (backed by `virtio-net-drv` in Ring-3
/// and deterministic mocks in host unit tests).
pub trait NicTransport {
    fn mac(&self) -> [u8; 6];
    /// Optional driver backend discriminant from `NET_OP_INFO` `reply[3]` (`0` for VirtIO-net).
    fn chip_code(&self) -> u64 {
        0
    }
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), u64>;
    fn recv_frame(&mut self, out: &mut [u8], timeout_ticks: u64) -> Result<usize, u64>;
    /// Receives up to `max_frames` incoming Ethernet frames, blocking up to `timeout_ticks`
    /// only for the first frame and draining any additional queued frames non-blockingly.
    fn recv_frames_batch(
        &mut self,
        out: &mut Vec<Vec<u8>>,
        max_frames: usize,
        timeout_ticks: u64,
    ) -> Result<usize, u64> {
        if max_frames == 0 {
            return Ok(0);
        }
        let mut scratch = [0u8; MAX_ETH_FRAME_BYTES];
        let first = self.recv_frame(&mut scratch, timeout_ticks)?;
        if first == 0 {
            return Ok(0);
        }
        out.push(scratch[..first].to_vec());
        let mut count = 1usize;
        while count < max_frames {
            let n = self.recv_frame(&mut scratch, 0)?;
            if n == 0 {
                break;
            }
            out.push(scratch[..n].to_vec());
            count += 1;
        }
        Ok(count)
    }
    fn shutdown(&mut self);
}

/// Hardware entropy transport abstraction (backed by `virtio-rng-drv` in Ring-3
/// and deterministic mocks in host unit tests).
pub trait RngTransport {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), u64>;
    fn shutdown(&mut self);
}

/// Monotonic tick and UTC wall-clock source used for ARP, DNS, DHCP, TCP, and TLS.
pub trait ClockSource {
    fn now_ticks(&mut self) -> u64;
    /// Current hardware UTC wall-clock timestamp in Unix seconds (0 if unavailable).
    fn wall_unix_secs(&self) -> i64 {
        0
    }
}

/// Classification of an incoming IPC reply's correlation ID against the expected ID.
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplyCorrMatch {
    /// Late reply belonging to an earlier timed-out request; discard and keep waiting.
    StaleDiscard,
    /// Exact correlation match for the in-flight request.
    Match,
    /// Unexpected future correlation ID indicating protocol corruption.
    Unexpected,
}

#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
pub(crate) const fn classify_reply_corr(reply_corr: u64, expected_corr: u64) -> ReplyCorrMatch {
    if reply_corr < expected_corr {
        ReplyCorrMatch::StaleDiscard
    } else if reply_corr == expected_corr {
        ReplyCorrMatch::Match
    } else {
        ReplyCorrMatch::Unexpected
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::wire::{STATUS_BOUNDS, STATUS_IO, STATUS_TIMEOUT, unpack_mac};
    use rustic_sdk::{
        Error as SdkError,
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::{Endpoint, Message},
        runtime,
        vmo::{PAGE_SIZE, RIGHT_MAP, RIGHT_READ, RIGHT_WRITE, Vmo, VmoMapping},
    };

    const RPC_TIMEOUT_TICKS: u64 = 300;
    const EXIT_TIMEOUT_TICKS: u64 = 50;

    // `virtio-net-drv` / `driver-vm-srv` wire opcodes & status codes.
    const NET_OP_ATTACH_VMO: u64 = 1;
    const NET_OP_INFO: u64 = 2;
    const NET_OP_SEND_FRAME: u64 = 3;
    const NET_OP_RECV_FRAME: u64 = 4;
    const NET_OP_EXIT: u64 = 5;
    const NET_OP_RECV_BATCH: u64 = 6;
    const DRV_STATUS_OK: u64 = 0;
    const DRV_STATUS_INVALID: u64 = 1;

    // 16 pages (64 KiB): 4 KiB TX page + 60 KiB batched RX buffer (~39 full 1514 B frames/IPC).
    const NET_VMO_PAGES: u64 = 16;
    const NET_VMO_BYTES: usize = (NET_VMO_PAGES as usize) * (PAGE_SIZE as usize);
    const NET_TX_OFF: usize = 0;
    const NET_RX_OFF: usize = PAGE_SIZE as usize;
    const NET_RX_BATCH_CAP: usize = NET_VMO_BYTES - NET_RX_OFF;

    // `virtio-rng-drv` wire opcodes & bounds.
    const RNG_OP_ATTACH_VMO: u64 = 1;
    const RNG_OP_FILL: u64 = 3;
    const RNG_OP_EXIT: u64 = 4;
    const RNG_VMO_PAGES: u64 = 1;
    const RNG_VMO_BYTES: usize = (RNG_VMO_PAGES as usize) * (PAGE_SIZE as usize);

    fn ipc_call(
        endpoint: &Endpoint,
        corr: u64,
        words: [u64; 8],
        timeout_ticks: u64,
    ) -> Result<[u64; 8], u64> {
        let encoded = rt_abi::encode(words);
        let msg = Message::new(corr, &encoded).map_err(|_| STATUS_IO)?;
        let deadline = runtime::clock().saturating_add(timeout_ticks);

        loop {
            match endpoint.send(&msg) {
                Ok(()) => break,
                Err(SdkError::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if runtime::clock() >= deadline {
                        return Err(STATUS_TIMEOUT);
                    }
                    runtime::wait_set(&[endpoint.token()], 5).map_err(|_| STATUS_IO)?;
                }
                Err(_) => return Err(STATUS_IO),
            }
        }

        loop {
            match endpoint.receive() {
                Ok(reply) => match classify_reply_corr(reply.correlation(), corr) {
                    ReplyCorrMatch::StaleDiscard => continue,
                    ReplyCorrMatch::Unexpected => return Err(STATUS_IO),
                    ReplyCorrMatch::Match => {
                        return rt_abi::decode(reply.payload()).map_err(|_| STATUS_IO);
                    }
                },
                Err(SdkError::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if runtime::clock() >= deadline {
                        return Err(STATUS_TIMEOUT);
                    }
                    runtime::wait_set(&[endpoint.token()], 5).map_err(|_| STATUS_IO)?;
                }
                Err(_) => return Err(STATUS_IO),
            }
        }
    }

    /// Ring-3 IPC + shared-VMO client to `virtio-net-drv`.
    pub struct VirtioNetClient {
        endpoint: Option<Endpoint>,
        vmo: Option<Vmo>,
        mapping: Option<VmoMapping>,
        mac: [u8; 6],
        chip_code: u64,
        next_corr: u64,
        batch_supported: bool,
        shut_down: bool,
    }

    impl VirtioNetClient {
        pub fn connect(channel_token: u64) -> Result<Self, u64> {
            if channel_token == 0 {
                return Err(STATUS_IO);
            }
            let endpoint = Endpoint::from_bootstrap(channel_token);
            let Ok(vmo) = Vmo::create(NET_VMO_PAGES) else {
                let _ = endpoint.close();
                return Err(STATUS_IO);
            };
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(STATUS_IO);
            };
            if mapping.len() < NET_VMO_BYTES {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(STATUS_IO);
            }
            let Ok(peer_handle) = vmo.share(&endpoint, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(STATUS_IO);
            };

            let mut client = Self {
                endpoint: Some(endpoint),
                vmo: Some(vmo),
                mapping: Some(mapping),
                mac: [0; 6],
                chip_code: 0,
                next_corr: 1,
                batch_supported: true,
                shut_down: false,
            };

            let attach = client.rpc(
                [
                    NET_OP_ATTACH_VMO,
                    peer_handle,
                    NET_VMO_BYTES as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if attach[0] != DRV_STATUS_OK {
                return Err(STATUS_IO);
            }

            let info = client.rpc([NET_OP_INFO, 0, 0, 0, 0, 0, 0, 0], RPC_TIMEOUT_TICKS)?;
            if info[0] != DRV_STATUS_OK {
                return Err(STATUS_IO);
            }
            client.mac = unpack_mac(info[1]);
            client.chip_code = info[3];
            Ok(client)
        }

        fn rpc(&mut self, words: [u64; 8], timeout_ticks: u64) -> Result<[u64; 8], u64> {
            let corr = self.next_corr;
            self.next_corr = corr.wrapping_add(1).max(1);
            let ep = self.endpoint.as_ref().ok_or(STATUS_IO)?;
            ipc_call(ep, corr, words, timeout_ticks)
        }

        fn cleanup(&mut self) {
            if let Some(mapping) = self.mapping.take() {
                let _ = mapping.unmap();
            }
            if let Some(vmo) = self.vmo.take() {
                let _ = vmo.close();
            }
            if let Some(endpoint) = self.endpoint.take() {
                let _ = endpoint.close();
            }
        }
    }

    impl NicTransport for VirtioNetClient {
        fn mac(&self) -> [u8; 6] {
            self.mac
        }

        fn chip_code(&self) -> u64 {
            self.chip_code
        }

        fn send_frame(&mut self, frame: &[u8]) -> Result<(), u64> {
            if frame.len() < 14 || frame.len() > MAX_ETH_FRAME_BYTES {
                return Err(STATUS_BOUNDS);
            }
            let buf = self
                .mapping
                .as_mut()
                .and_then(VmoMapping::as_mut_slice)
                .ok_or(STATUS_IO)?;
            let dst = buf
                .get_mut(NET_TX_OFF..NET_TX_OFF + frame.len())
                .ok_or(STATUS_BOUNDS)?;
            dst.copy_from_slice(frame);
            let reply = self.rpc(
                [
                    NET_OP_SEND_FRAME,
                    NET_TX_OFF as u64,
                    frame.len() as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != DRV_STATUS_OK {
                return Err(STATUS_IO);
            }
            Ok(())
        }

        fn recv_frame(&mut self, out: &mut [u8], timeout_ticks: u64) -> Result<usize, u64> {
            let max_len = out.len().min(MAX_ETH_FRAME_BYTES);
            if max_len == 0 {
                return Err(STATUS_BOUNDS);
            }
            let rpc_wait = timeout_ticks.saturating_add(RPC_TIMEOUT_TICKS);
            let reply = self.rpc(
                [
                    NET_OP_RECV_FRAME,
                    NET_RX_OFF as u64,
                    max_len as u64,
                    timeout_ticks,
                    0,
                    0,
                    0,
                    0,
                ],
                rpc_wait,
            )?;
            if reply[0] != DRV_STATUS_OK {
                return Err(STATUS_IO);
            }
            let len = usize::try_from(reply[1]).map_err(|_| STATUS_IO)?;
            if len == 0 {
                return Ok(0);
            }
            if len > max_len {
                return Err(STATUS_BOUNDS);
            }
            let buf = self
                .mapping
                .as_ref()
                .map(VmoMapping::as_slice)
                .ok_or(STATUS_IO)?;
            let src = buf.get(NET_RX_OFF..NET_RX_OFF + len).ok_or(STATUS_BOUNDS)?;
            out[..len].copy_from_slice(src);
            Ok(len)
        }

        fn recv_frames_batch(
            &mut self,
            out: &mut Vec<Vec<u8>>,
            max_frames: usize,
            timeout_ticks: u64,
        ) -> Result<usize, u64> {
            if max_frames == 0 {
                return Ok(0);
            }
            if !self.batch_supported {
                let mut scratch = [0u8; MAX_ETH_FRAME_BYTES];
                let first = self.recv_frame(&mut scratch, timeout_ticks)?;
                if first == 0 {
                    return Ok(0);
                }
                out.push(scratch[..first].to_vec());
                let mut count = 1usize;
                while count < max_frames {
                    let n = self.recv_frame(&mut scratch, 0)?;
                    if n == 0 {
                        break;
                    }
                    out.push(scratch[..n].to_vec());
                    count += 1;
                }
                return Ok(count);
            }

            let rpc_wait = timeout_ticks.saturating_add(RPC_TIMEOUT_TICKS);
            let reply = self.rpc(
                [
                    NET_OP_RECV_BATCH,
                    NET_RX_OFF as u64,
                    NET_RX_BATCH_CAP as u64,
                    timeout_ticks,
                    max_frames as u64,
                    0,
                    0,
                    0,
                ],
                rpc_wait,
            )?;
            if reply[0] == DRV_STATUS_INVALID {
                // Peer (e.g., QEMU virtio-net-drv) only supports single-frame NET_OP_RECV_FRAME.
                self.batch_supported = false;
                return self.recv_frames_batch(out, max_frames, timeout_ticks);
            }
            if reply[0] != DRV_STATUS_OK {
                return Err(STATUS_IO);
            }
            let total_bytes = usize::try_from(reply[1]).map_err(|_| STATUS_IO)?;
            let frame_count = usize::try_from(reply[2]).map_err(|_| STATUS_IO)?;
            if frame_count == 0 || total_bytes == 0 {
                return Ok(0);
            }
            if total_bytes > NET_RX_BATCH_CAP {
                return Err(STATUS_BOUNDS);
            }
            let buf = self
                .mapping
                .as_ref()
                .map(VmoMapping::as_slice)
                .ok_or(STATUS_IO)?;
            let src = buf
                .get(NET_RX_OFF..NET_RX_OFF + total_bytes)
                .ok_or(STATUS_BOUNDS)?;
            decode_rx_batch(src, frame_count, out)
        }

        fn shutdown(&mut self) {
            if !self.shut_down {
                self.shut_down = true;
                let _ = self.rpc([NET_OP_EXIT, 0, 0, 0, 0, 0, 0, 0], EXIT_TIMEOUT_TICKS);
            }
            self.cleanup();
        }
    }

    impl Drop for VirtioNetClient {
        fn drop(&mut self) {
            self.cleanup();
        }
    }

    /// Ring-3 IPC + shared-VMO client to `virtio-rng-drv`.
    pub struct VirtioRngClient {
        endpoint: Option<Endpoint>,
        vmo: Option<Vmo>,
        mapping: Option<VmoMapping>,
        next_corr: u64,
        shut_down: bool,
    }

    impl VirtioRngClient {
        pub fn connect(channel_token: u64) -> Result<Self, u64> {
            if channel_token == 0 {
                return Err(STATUS_IO);
            }
            let endpoint = Endpoint::from_bootstrap(channel_token);
            let Ok(vmo) = Vmo::create(RNG_VMO_PAGES) else {
                let _ = endpoint.close();
                return Err(STATUS_IO);
            };
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(STATUS_IO);
            };
            if mapping.len() < RNG_VMO_BYTES {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(STATUS_IO);
            }
            let Ok(peer_handle) = vmo.share(&endpoint, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(STATUS_IO);
            };

            let mut client = Self {
                endpoint: Some(endpoint),
                vmo: Some(vmo),
                mapping: Some(mapping),
                next_corr: 1,
                shut_down: false,
            };

            let attach = client.rpc(
                [
                    RNG_OP_ATTACH_VMO,
                    peer_handle,
                    RNG_VMO_BYTES as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if attach[0] != DRV_STATUS_OK {
                return Err(STATUS_IO);
            }
            Ok(client)
        }

        fn rpc(&mut self, words: [u64; 8], timeout_ticks: u64) -> Result<[u64; 8], u64> {
            let corr = self.next_corr;
            self.next_corr = corr.wrapping_add(1).max(1);
            let ep = self.endpoint.as_ref().ok_or(STATUS_IO)?;
            ipc_call(ep, corr, words, timeout_ticks)
        }

        fn cleanup(&mut self) {
            if let Some(mapping) = self.mapping.take() {
                let _ = mapping.unmap();
            }
            if let Some(vmo) = self.vmo.take() {
                let _ = vmo.close();
            }
            if let Some(endpoint) = self.endpoint.take() {
                let _ = endpoint.close();
            }
        }
    }

    impl RngTransport for VirtioRngClient {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), u64> {
            for chunk in out.chunks_mut(RNG_VMO_BYTES) {
                let reply = self.rpc(
                    [RNG_OP_FILL, 0, chunk.len() as u64, 0, 0, 0, 0, 0],
                    RPC_TIMEOUT_TICKS,
                )?;
                if reply[0] != DRV_STATUS_OK || reply[1] != chunk.len() as u64 {
                    return Err(STATUS_IO);
                }
                let buf = self
                    .mapping
                    .as_ref()
                    .map(VmoMapping::as_slice)
                    .ok_or(STATUS_IO)?;
                let src = buf.get(..chunk.len()).ok_or(STATUS_BOUNDS)?;
                chunk.copy_from_slice(src);
            }
            Ok(())
        }

        fn shutdown(&mut self) {
            if !self.shut_down {
                self.shut_down = true;
                let _ = self.rpc([RNG_OP_EXIT, 0, 0, 0, 0, 0, 0, 0], EXIT_TIMEOUT_TICKS);
            }
            self.cleanup();
        }
    }

    impl Drop for VirtioRngClient {
        fn drop(&mut self) {
            self.cleanup();
        }
    }

    /// Bare-metal CPU hardware entropy fallback (`RDSEED`/`RDRAND` + SHA-256 whitening via
    /// `rustic_sdk::runtime::getrandom`) used when no `virtio-rng` PCIe device is attached.
    pub struct CpuHwRng;

    impl RngTransport for CpuHwRng {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), u64> {
            runtime::getrandom(out);
            Ok(())
        }

        fn shutdown(&mut self) {}
    }

    /// Guest entropy transport dispatching either to `virtio-rng-drv` or CPU `RDSEED`/`RDRAND`.
    pub enum GuestRngClient {
        Virtio(VirtioRngClient),
        CpuHw(CpuHwRng),
    }

    impl RngTransport for GuestRngClient {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), u64> {
            match self {
                Self::Virtio(client) => client.fill(out),
                Self::CpuHw(cpu) => cpu.fill(out),
            }
        }

        fn shutdown(&mut self) {
            match self {
                Self::Virtio(client) => client.shutdown(),
                Self::CpuHw(cpu) => cpu.shutdown(),
            }
        }
    }

    /// Guest clock backed by monotonic `runtime::clock()` and hardware CMOS/RTC `WALL_NS`.
    pub struct GuestClock;

    impl ClockSource for GuestClock {
        fn now_ticks(&mut self) -> u64 {
            runtime::clock()
        }

        fn wall_unix_secs(&self) -> i64 {
            i64::try_from(rustic_sdk::time::wall_secs()).unwrap_or(i64::MAX)
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::{CpuHwRng, GuestClock, GuestRngClient, VirtioNetClient, VirtioRngClient};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_correlation_classifier_discards_stale_replies_without_desync() {
        assert_eq!(classify_reply_corr(4, 5), ReplyCorrMatch::StaleDiscard);
        assert_eq!(classify_reply_corr(1, 5), ReplyCorrMatch::StaleDiscard);
        assert_eq!(classify_reply_corr(5, 5), ReplyCorrMatch::Match);
        assert_eq!(classify_reply_corr(6, 5), ReplyCorrMatch::Unexpected);
    }

    #[test]
    fn decode_rx_batch_unpacks_frames_and_rejects_truncation_or_oversize() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&4u16.to_le_bytes());
        raw.extend_from_slice(&[1, 2, 3, 4]);
        raw.extend_from_slice(&3u16.to_le_bytes());
        raw.extend_from_slice(&[9, 8, 7]);
        let mut out = Vec::new();
        assert_eq!(decode_rx_batch(&raw, 2, &mut out), Ok(2));
        assert_eq!(
            out,
            alloc::vec![alloc::vec![1, 2, 3, 4], alloc::vec![9, 8, 7]]
        );

        // Truncated frame length must fail cleanly with STATUS_BOUNDS.
        let mut bad = Vec::new();
        assert_eq!(
            decode_rx_batch(&raw[..raw.len() - 1], 2, &mut bad),
            Err(crate::wire::STATUS_BOUNDS)
        );
        // Oversized (> 1514 B) frame header must fail cleanly.
        let oversize = [0xFFu8, 0x05, 0, 0]; // 1535 > 1514
        assert_eq!(
            decode_rx_batch(&oversize, 1, &mut bad),
            Err(crate::wire::STATUS_BOUNDS)
        );
    }
}
