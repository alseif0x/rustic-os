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
pub const DRV_RPC_OP_WIFI_SCAN_START: u64 = 11;
pub const DRV_RPC_OP_WIFI_SCAN_POLL: u64 = 12;
pub const DRV_RPC_OP_WIFI_CONNECT_START: u64 = 13;
pub const DRV_RPC_OP_WIFI_CONNECT_POLL: u64 = 14;
pub const DRV_RPC_OP_BT_SCAN_START: u64 = 15;
pub const DRV_RPC_OP_BT_SCAN_POLL: u64 = 16;
pub const DRV_RPC_OP_WIFI_LINK_STATUS: u64 = 17;

/// Bit in `DRV_RPC_OP_STATUS` `reply[1]` indicating live Wi-Fi link association (`CONTRACT A`).
pub const DRV_RPC_FLAG_WIFI_LINK_UP: u64 = 1 << 4;
/// Bit in `DRV_RPC_OP_STATUS` `reply[1]` indicating live Bluetooth HCI controller readiness.
pub const DRV_RPC_FLAG_BT_READY: u64 = 1 << 5;

/// Bit flags in `DRV_RPC_OP_WIFI_LINK_STATUS` `reply[1]`.
pub const DRV_LINK_FLAG_CONNECTED: u64 = 1 << 0;
pub const DRV_LINK_FLAG_CONNECTING: u64 = 1 << 1;
pub const DRV_LINK_FLAG_KNOWN: u64 = 1 << 2;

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
    pub wifi_link_up: bool,
    pub bt_ready: bool,
    pub restart_count: u64,
    pub l2_bridged_tx: u64,
    pub l2_bridged_rx: u64,
    pub vmresume_count: u64,
    pub guest_exits: u64,
    pub virtio_mmio_exits: u64,
    pub guest_log: Option<String>,
    pub dd_kernel_ver: Option<String>,
    pub bt_controller_addr: Option<String>,
}

/// Async scan job state returned by `DRV_RPC_OP_WIFI_SCAN_*` and `DRV_RPC_OP_BT_SCAN_*`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DriverVmScanState {
    #[default]
    Idle = 0,
    Running = 1,
    Done = 2,
    Error = 3,
}

impl DriverVmScanState {
    pub const fn from_u64(raw: u64) -> Self {
        match raw {
            1 => Self::Running,
            2 => Self::Done,
            3 => Self::Error,
            _ => Self::Idle,
        }
    }
}

/// Immediate start result for non-blocking Wi-Fi / BT scans.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DriverVmScanStart {
    pub job_id: u64,
    pub state: DriverVmScanState,
}

/// Poll result for non-blocking Wi-Fi / BT scans.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriverVmScanPoll {
    pub job_id: u64,
    pub state: DriverVmScanState,
    pub elapsed_ms: u64,
    pub payload: String,
}

/// Async Wi-Fi association state returned by `DRV_RPC_OP_WIFI_CONNECT_*`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DriverVmConnectState {
    #[default]
    Idle = 0,
    Authenticating = 1,
    Associated = 2,
    Error = 3,
}

impl DriverVmConnectState {
    pub const fn from_u64(raw: u64) -> Self {
        match raw {
            1 => Self::Authenticating,
            2 => Self::Associated,
            3 => Self::Error,
            _ => Self::Idle,
        }
    }
}

/// Immediate start result for non-blocking Wi-Fi connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DriverVmConnectStart {
    pub job_id: u64,
    pub state: DriverVmConnectState,
}

/// Poll result for non-blocking Wi-Fi connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriverVmConnectPoll {
    pub job_id: u64,
    pub state: DriverVmConnectState,
    pub elapsed_ms: u64,
    pub detail: String,
}

/// Live link association snapshot returned by `DRV_RPC_OP_WIFI_LINK_STATUS`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriverVmWifiLinkStatus {
    pub connected: bool,
    pub connecting: bool,
    pub link_known: bool,
    pub rssi_dbm: i32,
    pub channel: u64,
    pub ssid: String,
    pub security: String,
    pub detail: String,
}

/// Parses the key-value VMO payload of `DRV_RPC_OP_WIFI_LINK_STATUS`.
pub fn parse_wifi_link_status_vmo(raw: &str) -> (String, String, String) {
    let mut ssid = String::new();
    let mut security = String::new();
    let mut detail = String::new();
    for line in raw.lines().map(str::trim) {
        if let Some(v) = line.strip_prefix("ssid=") {
            ssid = String::from(v.trim());
        } else if let Some(v) = line.strip_prefix("security=") {
            security = String::from(v.trim());
        } else if let Some(v) = line.strip_prefix("detail=") {
            detail = String::from(v.trim());
        }
    }
    (ssid, security, detail)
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
    fn wifi_scan_start(&mut self) -> Result<DriverVmScanStart, DriverVmCallError> {
        Ok(DriverVmScanStart {
            job_id: 1,
            state: DriverVmScanState::Running,
        })
    }
    fn wifi_scan_poll(&mut self) -> Result<DriverVmScanPoll, DriverVmCallError> {
        match self.wifi_scan() {
            Ok(payload) => Ok(DriverVmScanPoll {
                job_id: 1,
                state: DriverVmScanState::Done,
                elapsed_ms: 0,
                payload,
            }),
            Err(err) => Ok(DriverVmScanPoll {
                job_id: 1,
                state: DriverVmScanState::Error,
                elapsed_ms: 0,
                payload: String::from(err.detail),
            }),
        }
    }
    fn wifi_connect(&mut self, ssid: &str, passphrase: &str) -> Result<(), DriverVmCallError>;
    fn wifi_connect_start(
        &mut self,
        ssid: &str,
        passphrase: &str,
    ) -> Result<DriverVmConnectStart, DriverVmCallError> {
        self.wifi_connect(ssid, passphrase)?;
        Ok(DriverVmConnectStart {
            job_id: 1,
            state: DriverVmConnectState::Associated,
        })
    }
    fn wifi_connect_poll(&mut self) -> Result<DriverVmConnectPoll, DriverVmCallError> {
        Ok(DriverVmConnectPoll {
            job_id: 1,
            state: DriverVmConnectState::Associated,
            elapsed_ms: 0,
            detail: String::from("associated"),
        })
    }
    fn wifi_disconnect(&mut self) -> Result<(), DriverVmCallError>;
    fn wifi_link_status(&mut self) -> Result<DriverVmWifiLinkStatus, DriverVmCallError> {
        Err(DriverVmCallError::new(
            RBusError::Unsupported,
            "link_status_unsupported",
        ))
    }
    fn bt_scan(&mut self) -> Result<String, DriverVmCallError>;
    fn bt_scan_cached(&mut self) -> Result<String, DriverVmCallError> {
        self.bt_scan()
    }
    fn bt_scan_start(&mut self) -> Result<DriverVmScanStart, DriverVmCallError> {
        Ok(DriverVmScanStart {
            job_id: 1,
            state: DriverVmScanState::Running,
        })
    }
    fn bt_scan_poll(&mut self) -> Result<DriverVmScanPoll, DriverVmCallError> {
        match self.bt_scan() {
            Ok(payload) => Ok(DriverVmScanPoll {
                job_id: 1,
                state: DriverVmScanState::Done,
                elapsed_ms: 0,
                payload,
            }),
            Err(err) => Ok(DriverVmScanPoll {
                job_id: 1,
                state: DriverVmScanState::Error,
                elapsed_ms: 0,
                payload: String::from(err.detail),
            }),
        }
    }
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

    const STATUS_TIMEOUT_TICKS: u64 = 100;
    const RPC_TIMEOUT_TICKS: u64 = 300;
    const SCAN_TIMEOUT_TICKS: u64 = 1_000;
    const CONNECT_TIMEOUT_TICKS: u64 = 2_200;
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
                        if let Ok(stale) = endpoint.receive() {
                            if self.driver_pid != 0 && stale.sender() != self.driver_pid {
                                return Err(DriverVmCallError::new(
                                    RBusError::Denied,
                                    "driver_vm_sender_mismatch",
                                ));
                            }
                            if stale.correlation() < corr {
                                continue;
                            }
                            return Err(DriverVmCallError::new(
                                RBusError::Io,
                                "driver_vm_corr_mismatch",
                            ));
                        }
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
                        if self.driver_pid != 0 && reply.sender() != self.driver_pid {
                            return Err(DriverVmCallError::new(
                                RBusError::Denied,
                                "driver_vm_sender_mismatch",
                            ));
                        }
                        if reply.correlation() < corr {
                            // Discard stale reply from an earlier timed-out RPC and keep waiting.
                            continue;
                        }
                        if reply.correlation() != corr {
                            return Err(DriverVmCallError::new(
                                RBusError::Io,
                                "driver_vm_corr_mismatch",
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
                STATUS_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            self.read_vmo_utf8(reply[1])
        }

        fn wifi_scan_start(&mut self) -> Result<DriverVmScanStart, DriverVmCallError> {
            let reply = self.rpc(
                [DRV_RPC_OP_WIFI_SCAN_START, 0, 0, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            Ok(DriverVmScanStart {
                job_id: reply[1],
                state: DriverVmScanState::from_u64(reply[2]),
            })
        }

        fn wifi_scan_poll(&mut self) -> Result<DriverVmScanPoll, DriverVmCallError> {
            let reply = self.rpc(
                [
                    DRV_RPC_OP_WIFI_SCAN_POLL,
                    0,
                    DRV_RPC_VMO_BYTES as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            let payload = self.read_vmo_utf8(reply[3])?;
            Ok(DriverVmScanPoll {
                job_id: reply[1],
                state: DriverVmScanState::from_u64(reply[2]),
                elapsed_ms: reply[4],
                payload,
            })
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

        fn wifi_connect_start(
            &mut self,
            ssid: &str,
            passphrase: &str,
        ) -> Result<DriverVmConnectStart, DriverVmCallError> {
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
                    DRV_RPC_OP_WIFI_CONNECT_START,
                    0,
                    ssid_bytes.len() as u64,
                    pass_off as u64,
                    pass_bytes.len() as u64,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            );
            self.zero_vmo_prefix(total);
            let reply = res?;
            map_rpc_status(reply[0])?;
            Ok(DriverVmConnectStart {
                job_id: reply[1],
                state: DriverVmConnectState::from_u64(reply[2]),
            })
        }

        fn wifi_connect_poll(&mut self) -> Result<DriverVmConnectPoll, DriverVmCallError> {
            let reply = self.rpc(
                [
                    DRV_RPC_OP_WIFI_CONNECT_POLL,
                    0,
                    DRV_RPC_VMO_BYTES as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            let detail = self.read_vmo_utf8(reply[3])?;
            Ok(DriverVmConnectPoll {
                job_id: reply[1],
                state: DriverVmConnectState::from_u64(reply[2]),
                elapsed_ms: reply[4],
                detail,
            })
        }

        fn wifi_disconnect(&mut self) -> Result<(), DriverVmCallError> {
            let reply = self.rpc(
                [DRV_RPC_OP_WIFI_DISCONNECT, 0, 0, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])
        }

        fn wifi_link_status(&mut self) -> Result<DriverVmWifiLinkStatus, DriverVmCallError> {
            let reply = self.rpc(
                [
                    DRV_RPC_OP_WIFI_LINK_STATUS,
                    0,
                    DRV_RPC_VMO_BYTES as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                STATUS_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            let flags = reply[1];
            let rssi_dbm = (reply[2] as u32) as i32;
            let channel = reply[3];
            let raw = self.read_vmo_utf8(reply[4])?;
            let (ssid, security, detail) = parse_wifi_link_status_vmo(&raw);
            Ok(DriverVmWifiLinkStatus {
                connected: (flags & DRV_LINK_FLAG_CONNECTED) != 0,
                connecting: (flags & DRV_LINK_FLAG_CONNECTING) != 0,
                link_known: (flags & DRV_LINK_FLAG_KNOWN) != 0,
                rssi_dbm,
                channel,
                ssid,
                security,
                detail,
            })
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

        fn bt_scan_cached(&mut self) -> Result<String, DriverVmCallError> {
            let reply = self.rpc(
                [
                    DRV_RPC_OP_BT_SCAN,
                    0,
                    DRV_RPC_VMO_BYTES as u64,
                    1,
                    0,
                    0,
                    0,
                    0,
                ],
                STATUS_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            self.read_vmo_utf8(reply[1])
        }

        fn bt_scan_start(&mut self) -> Result<DriverVmScanStart, DriverVmCallError> {
            let reply = self.rpc(
                [DRV_RPC_OP_BT_SCAN_START, 0, 0, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            Ok(DriverVmScanStart {
                job_id: reply[1],
                state: DriverVmScanState::from_u64(reply[2]),
            })
        }

        fn bt_scan_poll(&mut self) -> Result<DriverVmScanPoll, DriverVmCallError> {
            let reply = self.rpc(
                [
                    DRV_RPC_OP_BT_SCAN_POLL,
                    0,
                    DRV_RPC_VMO_BYTES as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            let payload = self.read_vmo_utf8(reply[3])?;
            Ok(DriverVmScanPoll {
                job_id: reply[1],
                state: DriverVmScanState::from_u64(reply[2]),
                elapsed_ms: reply[4],
                payload,
            })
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
                [DRV_RPC_OP_STATUS, 0, 2048, 2048, 64, 2112, 32, 0],
                STATUS_TIMEOUT_TICKS,
            )?;
            map_rpc_status(reply[0])?;
            let flags = reply[1] & 0xFFFF_FFFF;
            let log_len = (reply[1] >> 32) & 0xFFFF;
            let kver_len = (reply[1] >> 48) & 0xFF;
            let bt_addr_len = (reply[1] >> 56) & 0xFF;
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
            let bt_controller_addr = if bt_addr_len > 0 {
                self.read_vmo_utf8_at(2112, bt_addr_len).ok()
            } else {
                None
            };
            Ok(DriverVmLiveStatus {
                vm_running: (flags & (1 << 0)) != 0,
                dd_agent_ready: (flags & (1 << 1)) != 0,
                passthrough_bound: (flags & (1 << 2)) != 0,
                flr_supported: (flags & (1 << 3)) != 0,
                wifi_link_up: (flags & DRV_RPC_FLAG_WIFI_LINK_UP) != 0,
                bt_ready: (flags & DRV_RPC_FLAG_BT_READY) != 0,
                restart_count: reply[2],
                l2_bridged_tx: reply[3],
                l2_bridged_rx: reply[4],
                vmresume_count: reply[5],
                guest_exits: reply[6],
                virtio_mmio_exits: reply[7],
                guest_log,
                dd_kernel_ver,
                bt_controller_addr,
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
        assert_eq!(DRV_RPC_OP_WIFI_SCAN_START, 11);
        assert_eq!(DRV_RPC_OP_WIFI_SCAN_POLL, 12);
        assert_eq!(DRV_RPC_OP_WIFI_CONNECT_START, 13);
        assert_eq!(DRV_RPC_OP_WIFI_CONNECT_POLL, 14);
        assert_eq!(DRV_RPC_OP_BT_SCAN_START, 15);
        assert_eq!(DRV_RPC_OP_BT_SCAN_POLL, 16);
        assert_eq!(DRV_RPC_OP_WIFI_LINK_STATUS, 17);
        assert_eq!(DRV_RPC_FLAG_WIFI_LINK_UP, 1 << 4);
        assert_eq!(DRV_RPC_VMO_PAGES, 4);
        assert_eq!(DRV_RPC_VMO_BYTES, 16_384);

        let (ssid, sec, detail) =
            parse_wifi_link_status_vmo("ssid=HEMMET_AJ\nsecurity=WPA3-SAE\ndetail=associated\n");
        assert_eq!(ssid, "HEMMET_AJ");
        assert_eq!(sec, "WPA3-SAE");
        assert_eq!(detail, "associated");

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
