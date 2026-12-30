// SPDX-License-Identifier: Apache-2.0
//! Live Ring-3 control-plane RPC client to `driver-vm-srv` (`M97`).
//!
//! Bridges `rbus-broker` `net.wifi_*` and `net.bt_*` control actions (Wi-Fi scan/connect/disconnect,
//! Bluetooth scan/pair/disconnect, and PCIe FLR Driver-Domain restart) over a dedicated IPC endpoint
//! and 16 KiB shared VMO without persisting or logging plaintext Wi-Fi passphrases.

use alloc::string::String;

use rustic_rbus::RBusError;

/// Locked `driver-vm-srv` live control-plane RPC opcodes (`apps/driver-vm-srv/src/rpc_ipc.rs`).
pub const DRV_RPC_OP_ATTACH_VMO: u64 = 1;
pub const DRV_RPC_OP_WIFI_SCAN: u64 = 2;
pub const DRV_RPC_OP_WIFI_CONNECT: u64 = 3;
pub const DRV_RPC_OP_WIFI_DISCONNECT: u64 = 4;
pub const DRV_RPC_OP_BT_SCAN: u64 = 5;
pub const DRV_RPC_OP_BT_PAIR: u64 = 6;
pub const DRV_RPC_OP_BT_DISCONNECT: u64 = 7;
pub const DRV_RPC_OP_RESTART_DOMAIN: u64 = 8;
pub const DRV_RPC_OP_STATUS: u64 = 9;
pub const DRV_RPC_OP_EXIT: u64 = 10;

/// Locked `driver-vm-srv` control-plane RPC status codes.
pub const DRV_RPC_STATUS_OK: u64 = 0;
pub const DRV_RPC_STATUS_INVALID: u64 = 1;
pub const DRV_RPC_STATUS_NO_VMO: u64 = 2;
pub const DRV_RPC_STATUS_BOUNDS: u64 = 3;
pub const DRV_RPC_STATUS_BUSY: u64 = 4;
pub const DRV_RPC_STATUS_IO: u64 = 5;
pub const DRV_RPC_STATUS_UNSUPPORTED: u64 = 6;

/// Shared transfer VMO size (4 pages = 16 KiB).
pub const DRV_RPC_VMO_PAGES: u64 = 4;
pub const DRV_RPC_VMO_BYTES: usize = 16_384;

/// Structured error returned by [`DriverVmBackend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriverVmCallError {
    pub rbus_error: RBusError,
    pub detail: &'static str,
}

impl DriverVmCallError {
    pub const fn new(rbus_error: RBusError, detail: &'static str) -> Self {
        Self { rbus_error, detail }
    }
}

/// Maps a wire status word returned by `driver-vm-srv` into a structured [`DriverVmCallError`].
pub const fn map_rpc_status(code: u64) -> Result<(), DriverVmCallError> {
    match code {
        DRV_RPC_STATUS_OK => Ok(()),
        DRV_RPC_STATUS_INVALID => Err(DriverVmCallError::new(
            RBusError::Invalid,
            "driver_vm_invalid",
        )),
        DRV_RPC_STATUS_NO_VMO => Err(DriverVmCallError::new(RBusError::Io, "driver_vm_no_vmo")),
        DRV_RPC_STATUS_BOUNDS => Err(DriverVmCallError::new(
            RBusError::TooLarge,
            "driver_vm_bounds",
        )),
        DRV_RPC_STATUS_BUSY => Err(DriverVmCallError::new(RBusError::Full, "driver_vm_busy")),
        DRV_RPC_STATUS_UNSUPPORTED => Err(DriverVmCallError::new(
            RBusError::Unsupported,
            "driver_vm_unsupported",
        )),
        _ => Err(DriverVmCallError::new(RBusError::Io, "driver_vm_io")),
    }
}

/// Live counters and flags pulled from `driver-vm-srv` via [`DRV_RPC_OP_STATUS`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriverVmLiveStatus {
    pub vm_running: bool,
    pub dd_agent_ready: bool,
    pub passthrough_bound: bool,
    pub flr_supported: bool,
    pub restart_count: u64,
    pub l2_bridged_tx: u64,
    pub l2_bridged_rx: u64,
    pub vmresume_count: u64,
    pub guest_exits: u64,
    pub virtio_mmio_exits: u64,
    pub guest_log: Option<String>,
    pub dd_kernel_ver: Option<String>,
}

/// Abstract live `driver-vm-srv` control-plane backend implemented by [`DriverVmClient`]
/// in Ring 3 and deterministic mocks in host unit tests.
pub trait DriverVmBackend {
    fn wifi_scan(&mut self) -> Result<String, DriverVmCallError>;
    /// Non-blocking read of the most recently cached Wi-Fi scan results (populated at boot
    /// by `EventReady` or the last explicit `wifi_scan`) without stalling `rbus-broker`.
    fn wifi_scan_cached(&mut self) -> Result<String, DriverVmCallError> {
        self.wifi_scan()
    }
    fn wifi_connect(&mut self, ssid: &str, passphrase: &str) -> Result<(), DriverVmCallError>;
    fn wifi_disconnect(&mut self) -> Result<(), DriverVmCallError>;
    fn bt_scan(&mut self) -> Result<String, DriverVmCallError>;
    fn bt_pair(&mut self, addr: &str) -> Result<(), DriverVmCallError>;
    fn bt_disconnect(&mut self, addr: Option<&str>) -> Result<(), DriverVmCallError>;
    fn restart_domain(&mut self) -> Result<(u64, bool), DriverVmCallError>;
    fn live_status(&mut self) -> Result<DriverVmLiveStatus, DriverVmCallError> {
        Err(DriverVmCallError::new(
            RBusError::Unsupported,
            "status_unsupported",
        ))
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use rustic_sdk::{
        Error as SdkError,
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::{Endpoint, Message},
        runtime,
        vmo::{PAGE_SIZE, RIGHT_MAP, RIGHT_READ, RIGHT_WRITE, Vmo, VmoMapping},
    };

    const RPC_TIMEOUT_TICKS: u64 = 300;
    const SCAN_TIMEOUT_TICKS: u64 = 1_000;
    const CONNECT_TIMEOUT_TICKS: u64 = 1_600;
    const RESTART_TIMEOUT_TICKS: u64 = 2_000;
    const EXIT_TIMEOUT_TICKS: u64 = 50;

    /// Ring-3 IPC + 16 KiB shared-VMO client talking to `driver-vm-srv`'s `rpc_ep`.
    pub struct DriverVmClient {
        endpoint: Option<Endpoint>,
        driver_pid: u64,
        vmo: Option<Vmo>,
        mapping: Option<VmoMapping>,
        next_corr: u64,
        attached: bool,
    }

    impl DriverVmClient {
        pub fn connect(endpoint_token: u64, driver_pid: u64) -> Result<Self, DriverVmCallError> {
            if endpoint_token == 0 {
                return Err(DriverVmCallError::new(
                    RBusError::Invalid,
                    "missing_endpoint",
                ));
            }
            let expected_bytes = (DRV_RPC_VMO_PAGES as usize) * (PAGE_SIZE as usize);
            let endpoint = Endpoint::from_bootstrap(endpoint_token);
            let Ok(vmo) = Vmo::create(DRV_RPC_VMO_PAGES) else {
                let _ = endpoint.close();
                return Err(DriverVmCallError::new(RBusError::Io, "vmo_create_failed"));
            };
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(DriverVmCallError::new(RBusError::Io, "vmo_map_failed"));
            };
            if mapping.len() < expected_bytes || expected_bytes < DRV_RPC_VMO_BYTES {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(DriverVmCallError::new(RBusError::Io, "vmo_size_mismatch"));
            }
            let Ok(peer_handle) = vmo.share(&endpoint, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(DriverVmCallError::new(RBusError::Io, "vmo_share_failed"));
            };

            let mut client = Self {
                endpoint: Some(endpoint),
                driver_pid,
                vmo: Some(vmo),
                mapping: Some(mapping),
                next_corr: 1,
                attached: false,
            };

            let attach = client.rpc(
                [
                    DRV_RPC_OP_ATTACH_VMO,
                    peer_handle,
                    DRV_RPC_VMO_BYTES as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            map_rpc_status(attach[0])?;
            client.attached = true;
            Ok(client)
        }

        fn rpc(
            &mut self,
            words: [u64; 8],
            timeout_ticks: u64,
        ) -> Result<[u64; 8], DriverVmCallError> {
            let corr = self.next_corr;
            self.next_corr = corr.wrapping_add(1).max(1);
            let encoded = rt_abi::encode(words);
            let msg = Message::new(corr, &encoded)
                .map_err(|_| DriverVmCallError::new(RBusError::Io, "ipc_encode_failed"))?;
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or_else(|| DriverVmCallError::new(RBusError::Io, "driver_vm_closed"))?;
            let deadline = runtime::clock().saturating_add(timeout_ticks);

            loop {
                match endpoint.send(&msg) {
                    Ok(()) => break,
                    Err(SdkError::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if runtime::clock() >= deadline {
                            return Err(DriverVmCallError::new(
                                RBusError::Io,
                                "driver_vm_send_timeout",
                            ));
                        }
                        let _ = runtime::wait_set(&[endpoint.token()], 5);
                    }
                    Err(_) => {
                        return Err(DriverVmCallError::new(
                            RBusError::Io,
                            "driver_vm_send_failed",
                        ));
                    }
                }
            }

            loop {
                match endpoint.receive() {
                    Ok(reply) => {
                        if reply.correlation() != corr {
                            return Err(DriverVmCallError::new(
                                RBusError::Io,
                                "driver_vm_corr_mismatch",
                            ));
                        }
                        if self.driver_pid != 0 && reply.sender() != self.driver_pid {
                            return Err(DriverVmCallError::new(
                                RBusError::Denied,
                                "driver_vm_sender_mismatch",
                            ));
                        }
                        return rt_abi::decode(reply.payload()).map_err(|_| {
                            DriverVmCallError::new(RBusError::Io, "driver_vm_decode_failed")
                        });
                    }
                    Err(SdkError::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if runtime::clock() >= deadline {
                            return Err(DriverVmCallError::new(
                                RBusError::Io,
                                "driver_vm_rpc_timeout",
                            ));
                        }
                        let _ = runtime::wait_set(&[endpoint.token()], 5);
                    }
                    Err(_) => {
                        return Err(DriverVmCallError::new(
                            RBusError::Io,
                            "driver_vm_recv_failed",
                        ));
                    }
                }
            }
        }

        fn read_vmo_utf8(&self, len: u64) -> Result<String, DriverVmCallError> {
            self.read_vmo_utf8_at(0, len)
        }

        fn read_vmo_utf8_at(&self, offset: usize, len: u64) -> Result<String, DriverVmCallError> {
            let count = usize::try_from(len)
                .map_err(|_| DriverVmCallError::new(RBusError::TooLarge, "driver_vm_bounds"))?;
            if count == 0 {
                return Ok(String::new());
            }
            let end = offset
                .checked_add(count)
                .filter(|&e| e <= DRV_RPC_VMO_BYTES)
                .ok_or_else(|| DriverVmCallError::new(RBusError::TooLarge, "driver_vm_bounds"))?;
            let slice = self
                .mapping
                .as_ref()
                .map(VmoMapping::as_slice)
                .ok_or_else(|| DriverVmCallError::new(RBusError::Io, "driver_vm_vmo_unmapped"))?;
            let bytes = slice
                .get(offset..end)
                .ok_or_else(|| DriverVmCallError::new(RBusError::TooLarge, "driver_vm_bounds"))?;
            let text = core::str::from_utf8(bytes).map_err(|_| {
                DriverVmCallError::new(RBusError::ParseError, "driver_vm_invalid_utf8")
            })?;
            Ok(String::from(text))
        }

        fn write_vmo_at(&mut self, offset: usize, data: &[u8]) -> Result<(), DriverVmCallError> {
            let end = offset
                .checked_add(data.len())
                .filter(|&e| e <= DRV_RPC_VMO_BYTES)
                .ok_or_else(|| DriverVmCallError::new(RBusError::TooLarge, "driver_vm_bounds"))?;
            let buf = self
                .mapping
                .as_mut()
                .and_then(VmoMapping::as_mut_slice)
                .ok_or_else(|| DriverVmCallError::new(RBusError::Io, "driver_vm_vmo_unmapped"))?;
            let dst = buf
                .get_mut(offset..end)
                .ok_or_else(|| DriverVmCallError::new(RBusError::TooLarge, "driver_vm_bounds"))?;
            dst.copy_from_slice(data);
            Ok(())
        }

        fn zero_vmo_prefix(&mut self, len: usize) {
            let clamped = len.min(DRV_RPC_VMO_BYTES);
            if let Some(buf) = self.mapping.as_mut().and_then(VmoMapping::as_mut_slice)
                && let Some(dst) = buf.get_mut(..clamped)
            {
                dst.fill(0);
            }
        }
    }

    impl DriverVmBackend for DriverVmClient {
        fn wifi_scan(&mut self) -> Result<String, DriverVmCallError> {
            let reply = self.rpc(
                [
                    DRV_RPC_OP_WIFI_SCAN,
                    0,
                    DRV_RPC_VMO_BYTES as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                SCAN_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            self.read_vmo_utf8(reply[1])
        }

        fn wifi_scan_cached(&mut self) -> Result<String, DriverVmCallError> {
            let reply = self.rpc(
                [
                    DRV_RPC_OP_WIFI_SCAN,
                    0,
                    DRV_RPC_VMO_BYTES as u64,
                    1,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            self.read_vmo_utf8(reply[1])
        }

        fn wifi_connect(&mut self, ssid: &str, passphrase: &str) -> Result<(), DriverVmCallError> {
            let ssid_bytes = ssid.as_bytes();
            let pass_bytes = passphrase.as_bytes();
            let total = ssid_bytes.len().saturating_add(pass_bytes.len());
            if total > DRV_RPC_VMO_BYTES {
                return Err(DriverVmCallError::new(
                    RBusError::TooLarge,
                    "driver_vm_bounds",
                ));
            }
            self.write_vmo_at(0, ssid_bytes)?;
            let pass_off = ssid_bytes.len();
            if !pass_bytes.is_empty() {
                self.write_vmo_at(pass_off, pass_bytes)?;
            }
            let res = self.rpc(
                [
                    DRV_RPC_OP_WIFI_CONNECT,
                    0,
                    ssid_bytes.len() as u64,
                    pass_off as u64,
                    pass_bytes.len() as u64,
                    0,
                    0,
                    0,
                ],
                CONNECT_TIMEOUT_TICKS,
            );
            // Scrub passphrase bytes from shared VMO RAM immediately after the RPC returns.
            self.zero_vmo_prefix(total);
            let reply = res?;
            map_rpc_status(reply[0])
        }

        fn wifi_disconnect(&mut self) -> Result<(), DriverVmCallError> {
            let reply = self.rpc(
                [DRV_RPC_OP_WIFI_DISCONNECT, 0, 0, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])
        }

        fn bt_scan(&mut self) -> Result<String, DriverVmCallError> {
            let reply = self.rpc(
                [
                    DRV_RPC_OP_BT_SCAN,
                    0,
                    DRV_RPC_VMO_BYTES as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                SCAN_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            self.read_vmo_utf8(reply[1])
        }

        fn bt_pair(&mut self, addr: &str) -> Result<(), DriverVmCallError> {
            let bytes = addr.as_bytes();
            self.write_vmo_at(0, bytes)?;
            let reply = self.rpc(
                [DRV_RPC_OP_BT_PAIR, 0, bytes.len() as u64, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])
        }

        fn bt_disconnect(&mut self, addr: Option<&str>) -> Result<(), DriverVmCallError> {
            let addr_len = match addr {
                Some(a) if !a.is_empty() => {
                    self.write_vmo_at(0, a.as_bytes())?;
                    a.len() as u64
                }
                _ => 0,
            };
            let reply = self.rpc(
                [DRV_RPC_OP_BT_DISCONNECT, 0, addr_len, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])
        }

        fn restart_domain(&mut self) -> Result<(u64, bool), DriverVmCallError> {
            let reply = self.rpc(
                [DRV_RPC_OP_RESTART_DOMAIN, 0, 0, 0, 0, 0, 0, 0],
                RESTART_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            Ok((reply[1], reply[2] != 0))
        }

        fn live_status(&mut self) -> Result<DriverVmLiveStatus, DriverVmCallError> {
            let reply = self.rpc(
                [DRV_RPC_OP_STATUS, 0, 2048, 2048, 64, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            let flags = reply[1] & 0xFFFF_FFFF;
            let log_len = (reply[1] >> 32) & 0xFFFF;
            let kver_len = (reply[1] >> 48) & 0xFF;
            let guest_log = if log_len > 0 {
                self.read_vmo_utf8_at(0, log_len).ok()
            } else {
                None
            };
            let dd_kernel_ver = if kver_len > 0 {
                self.read_vmo_utf8_at(2048, kver_len).ok()
            } else {
                None
            };
            Ok(DriverVmLiveStatus {
                vm_running: (flags & (1 << 0)) != 0,
                dd_agent_ready: (flags & (1 << 1)) != 0,
                passthrough_bound: (flags & (1 << 2)) != 0,
                flr_supported: (flags & (1 << 3)) != 0,
                restart_count: reply[2],
                l2_bridged_tx: reply[3],
                l2_bridged_rx: reply[4],
                vmresume_count: reply[5],
                guest_exits: reply[6],
                virtio_mmio_exits: reply[7],
                guest_log,
                dd_kernel_ver,
            })
        }
    }

    impl Drop for DriverVmClient {
        fn drop(&mut self) {
            if self.attached {
                self.attached = false;
                let _ = self.rpc([DRV_RPC_OP_EXIT, 0, 0, 0, 0, 0, 0, 0], EXIT_TIMEOUT_TICKS);
            }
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
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::DriverVmClient;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_opcodes_and_status_mapping_match_locked_wire_contract() {
        assert_eq!(DRV_RPC_OP_ATTACH_VMO, 1);
        assert_eq!(DRV_RPC_OP_WIFI_SCAN, 2);
        assert_eq!(DRV_RPC_OP_WIFI_CONNECT, 3);
        assert_eq!(DRV_RPC_OP_WIFI_DISCONNECT, 4);
        assert_eq!(DRV_RPC_OP_BT_SCAN, 5);
        assert_eq!(DRV_RPC_OP_BT_PAIR, 6);
        assert_eq!(DRV_RPC_OP_BT_DISCONNECT, 7);
        assert_eq!(DRV_RPC_OP_RESTART_DOMAIN, 8);
        assert_eq!(DRV_RPC_OP_STATUS, 9);
        assert_eq!(DRV_RPC_OP_EXIT, 10);
        assert_eq!(DRV_RPC_VMO_PAGES, 4);
        assert_eq!(DRV_RPC_VMO_BYTES, 16_384);

        assert_eq!(map_rpc_status(DRV_RPC_STATUS_OK), Ok(()));
        assert_eq!(
            map_rpc_status(DRV_RPC_STATUS_INVALID)
                .unwrap_err()
                .rbus_error,
            RBusError::Invalid
        );
        assert_eq!(
            map_rpc_status(DRV_RPC_STATUS_NO_VMO)
                .unwrap_err()
                .rbus_error,
            RBusError::Io
        );
        assert_eq!(
            map_rpc_status(DRV_RPC_STATUS_BOUNDS)
                .unwrap_err()
                .rbus_error,
            RBusError::TooLarge
        );
        assert_eq!(
            map_rpc_status(DRV_RPC_STATUS_BUSY).unwrap_err().rbus_error,
            RBusError::Full
        );
        assert_eq!(
            map_rpc_status(DRV_RPC_STATUS_IO).unwrap_err().rbus_error,
            RBusError::Io
        );
        assert_eq!(
            map_rpc_status(DRV_RPC_STATUS_UNSUPPORTED)
                .unwrap_err()
                .rbus_error,
            RBusError::Unsupported
        );
    }
}
