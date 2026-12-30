// SPDX-License-Identifier: Apache-2.0
//! Non-blocking async Wi-Fi / Bluetooth RPC state machine and deferred legacy
//! reply queue for `driver-vm-srv` (Contract A, opcodes `11..=17`).
//!
//! Eliminates all nested vCPU pump loops from `rpc_ipc.rs` so `input_ep`,
//! `net_ep`, `blk_ep`, `snd_ep`, and `ctrl_ep` NEVER stall during Wi-Fi scan,
//! Wi-Fi association, or Bluetooth discovery.

use alloc::{collections::VecDeque, format, string::String, vec::Vec};

use crate::{
    dataplane::DriverControlMsg,
    dd_ctrl::DdCtrlMsg,
    guest_mem::GuestMem,
    protocol::{normalize_ap_lines_for_rbus, normalize_bt_lines_for_rbus},
    rpc_ipc::{
        DRV_RPC_OP_BT_SCAN, DRV_RPC_OP_WIFI_CONNECT, DRV_RPC_OP_WIFI_DISCONNECT,
        DRV_RPC_OP_WIFI_SCAN, DRV_RPC_STATUS_BOUNDS, DRV_RPC_STATUS_INVALID, DRV_RPC_STATUS_IO,
        DRV_RPC_STATUS_NO_VMO, DRV_RPC_STATUS_OK, RpcDispatchOutcome, RpcRuntimeFlags,
        dispatch_rpc_request, encode_bt_scan_reply, encode_wifi_scan_reply, read_utf8_field,
        trigger_bt_scan, trigger_wifi_scan, validate_out_range, write_rows_to_vmo,
    },
    runtime::DriverDomainRuntime,
};

/// Contract A non-blocking control opcodes (`11..=17`, all returning `< 1 ms`).
pub const DRV_RPC_OP_WIFI_SCAN_START: u64 = 11;
pub const DRV_RPC_OP_WIFI_SCAN_POLL: u64 = 12;
pub const DRV_RPC_OP_WIFI_CONNECT_START: u64 = 13;
pub const DRV_RPC_OP_WIFI_CONNECT_POLL: u64 = 14;
pub const DRV_RPC_OP_BT_SCAN_START: u64 = 15;
pub const DRV_RPC_OP_BT_SCAN_POLL: u64 = 16;
pub const DRV_RPC_OP_WIFI_LINK_STATUS: u64 = 17;

/// Additional `DRV_RPC_OP_STATUS` flag bit in `reply[1]` indicating live Wi-Fi link up.
pub const DRV_RPC_FLAG_WIFI_LINK_UP: u64 = 1 << 4;

/// Async scan job states (`WIFI_SCAN_START`/`POLL`, `BT_SCAN_START`/`POLL`).
pub const DRV_JOB_STATE_IDLE: u64 = 0;
pub const DRV_JOB_STATE_RUNNING: u64 = 1;
pub const DRV_JOB_STATE_DONE: u64 = 2;
pub const DRV_JOB_STATE_ERROR: u64 = 3;

/// Async connect job states (`WIFI_CONNECT_START`/`POLL`).
pub const DRV_CONN_STATE_IDLE: u64 = 0;
pub const DRV_CONN_STATE_AUTHENTICATING: u64 = 1;
pub const DRV_CONN_STATE_ASSOCIATED: u64 = 2;
pub const DRV_CONN_STATE_ERROR: u64 = 3;

/// Bit flags packed into `reply[1]` for [`DRV_RPC_OP_WIFI_LINK_STATUS`].
pub const DRV_LINK_FLAG_CONNECTED: u64 = 1 << 0;
pub const DRV_LINK_FLAG_CONNECTING: u64 = 1 << 1;
pub const DRV_LINK_FLAG_LINK_KNOWN: u64 = 1 << 2;

/// Real-time ceiling (~8.0 s at 100 Hz) for a live Linux `iw dev <if> scan` across 2.4/5/6 GHz.
pub const SCAN_WAIT_DEADLINE_TICKS: u64 = 800;
/// Short ceiling (~0.5 s at 100 Hz) when `dd-agent` is not ready yet.
pub const SCAN_NO_AGENT_DEADLINE_TICKS: u64 = 50;
/// Real-time ceiling (~14.5 s at 100 Hz) for `wpa_supplicant` WPA2/WPA3 association response.
pub const CONNECT_WAIT_DEADLINE_TICKS: u64 = 1450;

const TICK_MS: u64 = 10;
const HOST_BRIDGE_MAC: [u8; 6] = [0x02, 0x52, 0x55, 0x53, 0x00, 0x01];
const MAX_SSID_LEN: usize = 32;
const MAX_PASSPHRASE_LEN: usize = 63;
const MAX_PENDING_LEGACY_RPCS: usize = 8;

const fn status_reply(status: u64) -> [u64; 8] {
    [status, 0, 0, 0, 0, 0, 0, 0]
}

fn write_utf8_to_vmo(
    text: &str,
    vmo: Option<&mut [u8]>,
    out_off: u64,
    out_cap: u64,
) -> Result<usize, u64> {
    if out_cap == 0 {
        if let Some(buf) = vmo {
            let _ = validate_out_range(out_off, 0, buf.len())?;
        }
        return Ok(0);
    }
    let Some(buf) = vmo else {
        return Err(DRV_RPC_STATUS_NO_VMO);
    };
    let (start, cap) = validate_out_range(out_off, out_cap, buf.len())?;
    let bytes = text.as_bytes();
    let mut cut = bytes.len().min(cap);
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    buf[start..start + cut].copy_from_slice(&bytes[..cut]);
    Ok(cut)
}

#[derive(Clone, Debug, Default)]
struct AsyncOpJob {
    job_id: u64,
    state: u64,
    before_seq: u64,
    started_tick: u64,
    finished_tick: Option<u64>,
    deadline_tick: u64,
    detail: String,
}

impl AsyncOpJob {
    fn elapsed_ms(&self, now_tick: u64) -> u64 {
        if self.job_id == 0 {
            return 0;
        }
        let end = self.finished_tick.unwrap_or(now_tick);
        end.saturating_sub(self.started_tick)
            .saturating_mul(TICK_MS)
    }

    fn remaining_ticks(&self, now_tick: u64) -> Option<u64> {
        if self.state == DRV_JOB_STATE_RUNNING {
            Some(self.deadline_tick.saturating_sub(now_tick))
        } else {
            None
        }
    }
}

/// Deferred completion record for legacy synchronous opcodes (`words[3] == 0` on
/// `WIFI_SCAN`, `BT_SCAN`, or `WIFI_CONNECT` when `dd_agent_ready` is true).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingLegacyKind {
    WifiScan {
        before_seq: u64,
        out_off: u64,
        out_cap: u64,
    },
    BtScan {
        before_seq: u64,
        out_off: u64,
        out_cap: u64,
    },
    WifiConnect {
        before_seq: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingLegacyRpc {
    pub corr: u64,
    pub kind: PendingLegacyKind,
    pub deadline_tick: u64,
}

/// Result of dispatching one RPC request through [`RpcIpcCore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcCoreOutcome {
    /// Reply immediately (`< 1 ms`) with an 8-word payload.
    Reply {
        words: [u64; 8],
        injected_guest_work: bool,
    },
    /// Legacy request queued for non-blocking deferred completion in `poll_pending`.
    Pending { injected_guest_work: bool },
    /// Detach the active VMO and reply immediately.
    DetachAndReply([u64; 8]),
    /// Trigger graceful VM restart + PCIe FLR.
    RestartDomain,
}

/// Non-blocking host-testable core for `DRV_RPC_OP_*` (`1..=17`).
#[derive(Clone, Debug, Default)]
pub struct RpcIpcCore {
    next_job_id: u64,
    wifi_scan: AsyncOpJob,
    wifi_connect: AsyncOpJob,
    bt_scan: AsyncOpJob,
    pending_legacy: VecDeque<PendingLegacyRpc>,
}

impl RpcIpcCore {
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_job_id(&mut self) -> u64 {
        self.next_job_id = self.next_job_id.wrapping_add(1).max(1);
        self.next_job_id
    }

    /// Cancels all deferred legacy RPCs (e.g. on VMO detach/re-attach or disconnect).
    pub fn cancel_pending_legacy(&mut self) {
        self.pending_legacy.clear();
    }

    /// Returns the shortest remaining deadline (in ticks) across any in-flight async job
    /// or deferred legacy RPC so the VMM idle sleep wakes promptly on expiry.
    pub fn pending_remaining_ticks(&self, now_tick: u64) -> Option<u64> {
        let mut best: Option<u64> = None;
        let mut consider = |rem: u64| {
            best = Some(match best {
                Some(cur) => cur.min(rem),
                None => rem,
            });
        };
        if let Some(r) = self.wifi_scan.remaining_ticks(now_tick) {
            consider(r);
        }
        if let Some(r) = self.wifi_connect.remaining_ticks(now_tick) {
            consider(r);
        }
        if let Some(r) = self.bt_scan.remaining_ticks(now_tick) {
            consider(r);
        }
        for p in &self.pending_legacy {
            consider(p.deadline_tick.saturating_sub(now_tick));
        }
        best
    }

    /// Advances in-flight async scan/connect jobs against live `DriverDomainRuntime` counters.
    pub fn tick_jobs(&mut self, rt: &DriverDomainRuntime, now_tick: u64) {
        if self.wifi_scan.state == DRV_JOB_STATE_RUNNING {
            if rt.wifi_scan_seq != self.wifi_scan.before_seq {
                self.wifi_scan.state = DRV_JOB_STATE_DONE;
                self.wifi_scan.finished_tick = Some(now_tick);
                self.wifi_scan.detail.clear();
            } else if now_tick >= self.wifi_scan.deadline_tick {
                self.wifi_scan.state = DRV_JOB_STATE_ERROR;
                self.wifi_scan.finished_tick = Some(now_tick);
                self.wifi_scan.detail = String::from("timeout");
            }
        }

        if self.wifi_connect.state == DRV_CONN_STATE_AUTHENTICATING {
            if rt.wifi_connect_seq != self.wifi_connect.before_seq {
                self.wifi_connect.finished_tick = Some(now_tick);
                if rt.wifi_connect_ok {
                    self.wifi_connect.state = DRV_CONN_STATE_ASSOCIATED;
                    self.wifi_connect.detail = if rt.wifi_connect_detail.is_empty() {
                        String::from("associated")
                    } else {
                        rt.wifi_connect_detail.clone()
                    };
                } else {
                    self.wifi_connect.state = DRV_CONN_STATE_ERROR;
                    self.wifi_connect.detail = if rt.wifi_connect_detail.is_empty() {
                        String::from("auth_failed")
                    } else {
                        rt.wifi_connect_detail.clone()
                    };
                }
            } else if now_tick >= self.wifi_connect.deadline_tick {
                self.wifi_connect.state = DRV_CONN_STATE_ERROR;
                self.wifi_connect.finished_tick = Some(now_tick);
                self.wifi_connect.detail = String::from("timeout");
            }
        }

        if self.bt_scan.state == DRV_JOB_STATE_RUNNING {
            if rt.bt_scan_seq != self.bt_scan.before_seq {
                self.bt_scan.state = DRV_JOB_STATE_DONE;
                self.bt_scan.finished_tick = Some(now_tick);
                self.bt_scan.detail.clear();
            } else if now_tick >= self.bt_scan.deadline_tick {
                self.bt_scan.state = DRV_JOB_STATE_ERROR;
                self.bt_scan.finished_tick = Some(now_tick);
                self.bt_scan.detail = String::from("timeout");
            }
        }
    }

    /// Completes any deferred legacy RPCs whose guest response arrived or deadline elapsed.
    pub fn poll_pending(
        &mut self,
        rt: &DriverDomainRuntime,
        mut vmo: Option<&mut [u8]>,
        now_tick: u64,
    ) -> Vec<(u64, [u64; 8])> {
        self.tick_jobs(rt, now_tick);
        let mut completed = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.pending_legacy.len());

        while let Some(item) = self.pending_legacy.pop_front() {
            let timed_out = now_tick >= item.deadline_tick;
            match item.kind {
                PendingLegacyKind::WifiScan {
                    before_seq,
                    out_off,
                    out_cap,
                } => {
                    if rt.wifi_scan_seq != before_seq || timed_out {
                        let reply = match vmo.as_deref_mut() {
                            Some(buf) => encode_wifi_scan_reply(rt, buf, out_off, out_cap),
                            None => status_reply(DRV_RPC_STATUS_NO_VMO),
                        };
                        completed.push((item.corr, reply));
                    } else {
                        remaining.push_back(item);
                    }
                }
                PendingLegacyKind::BtScan {
                    before_seq,
                    out_off,
                    out_cap,
                } => {
                    if rt.bt_scan_seq != before_seq || timed_out {
                        let reply = match vmo.as_deref_mut() {
                            Some(buf) => encode_bt_scan_reply(rt, buf, out_off, out_cap),
                            None => status_reply(DRV_RPC_STATUS_NO_VMO),
                        };
                        completed.push((item.corr, reply));
                    } else {
                        remaining.push_back(item);
                    }
                }
                PendingLegacyKind::WifiConnect { before_seq } => {
                    if rt.wifi_connect_seq != before_seq {
                        let st = if rt.wifi_connect_ok {
                            DRV_RPC_STATUS_OK
                        } else {
                            DRV_RPC_STATUS_IO
                        };
                        completed.push((item.corr, status_reply(st)));
                    } else if timed_out {
                        completed.push((item.corr, status_reply(DRV_RPC_STATUS_IO)));
                    } else {
                        remaining.push_back(item);
                    }
                }
            }
        }
        self.pending_legacy = remaining;
        completed
    }

    fn start_wifi_connect(
        &mut self,
        words: [u64; 8],
        rt: &mut DriverDomainRuntime,
        mem: &mut dyn GuestMem,
        vmo: Option<&mut [u8]>,
        now_tick: u64,
    ) -> Result<u64, u64> {
        let Some(buf) = vmo else {
            return Err(DRV_RPC_STATUS_NO_VMO);
        };
        let ssid = String::from(read_utf8_field(buf, words[1], words[2], 1, MAX_SSID_LEN)?);
        let psk = if words[4] == 0 {
            if usize::try_from(words[3])
                .ok()
                .is_none_or(|off| off > buf.len())
            {
                return Err(DRV_RPC_STATUS_BOUNDS);
            }
            String::new()
        } else {
            String::from(read_utf8_field(
                buf,
                words[3],
                words[4],
                1,
                MAX_PASSPHRASE_LEN,
            )?)
        };
        let passphrase_len = psk.len() as u8;
        rt.wifi_connecting_ssid = ssid.clone();
        rt.send_dd_ctrl(&DdCtrlMsg::NetConnectReq {
            ssid: ssid.clone(),
            psk,
        });
        if !rt.dd_agent_ready {
            rt.bridge.enqueue_ctrl(
                rt.bus.net.mac,
                HOST_BRIDGE_MAC,
                &DriverControlMsg::WifiConnectReq {
                    ssid,
                    passphrase_len,
                },
            );
        }
        rt.pump_dataplane(mem);

        let job_id = self.alloc_job_id();
        let deadline = now_tick.saturating_add(if rt.dd_agent_ready {
            CONNECT_WAIT_DEADLINE_TICKS
        } else {
            SCAN_NO_AGENT_DEADLINE_TICKS
        });
        self.wifi_connect = AsyncOpJob {
            job_id,
            state: DRV_CONN_STATE_AUTHENTICATING,
            before_seq: rt.wifi_connect_seq,
            started_tick: now_tick,
            finished_tick: None,
            deadline_tick: deadline,
            detail: String::from("authenticating"),
        };
        Ok(job_id)
    }

    fn enqueue_pending_legacy(&mut self, item: PendingLegacyRpc) {
        if self.pending_legacy.len() >= MAX_PENDING_LEGACY_RPCS {
            self.pending_legacy.pop_front();
        }
        self.pending_legacy.push_back(item);
    }

    /// Dispatches one decoded `[u64; 8]` `DRV_RPC_OP_*` request (`1..=17`) in `< 1 ms`
    /// without ever executing a blocking vCPU loop.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch(
        &mut self,
        corr: u64,
        words: [u64; 8],
        rt: &mut DriverDomainRuntime,
        mem: &mut dyn GuestMem,
        vmo: Option<&mut [u8]>,
        flags: RpcRuntimeFlags,
        now_tick: u64,
    ) -> RpcCoreOutcome {
        self.tick_jobs(rt, now_tick);

        match words[0] {
            DRV_RPC_OP_WIFI_SCAN_START => {
                if self.wifi_scan.state == DRV_JOB_STATE_RUNNING {
                    return RpcCoreOutcome::Reply {
                        words: [
                            DRV_RPC_STATUS_OK,
                            self.wifi_scan.job_id,
                            DRV_JOB_STATE_RUNNING,
                            0,
                            0,
                            0,
                            0,
                            0,
                        ],
                        injected_guest_work: false,
                    };
                }
                let before_seq = rt.wifi_scan_seq;
                trigger_wifi_scan(rt, mem);
                let job_id = self.alloc_job_id();
                let deadline = now_tick.saturating_add(if rt.dd_agent_ready {
                    SCAN_WAIT_DEADLINE_TICKS
                } else {
                    SCAN_NO_AGENT_DEADLINE_TICKS
                });
                self.wifi_scan = AsyncOpJob {
                    job_id,
                    state: DRV_JOB_STATE_RUNNING,
                    before_seq,
                    started_tick: now_tick,
                    finished_tick: None,
                    deadline_tick: deadline,
                    detail: String::new(),
                };
                RpcCoreOutcome::Reply {
                    words: [
                        DRV_RPC_STATUS_OK,
                        job_id,
                        DRV_JOB_STATE_RUNNING,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ],
                    injected_guest_work: true,
                }
            }
            DRV_RPC_OP_WIFI_SCAN_POLL => {
                let state = self.wifi_scan.state;
                let written = match state {
                    DRV_JOB_STATE_RUNNING => {
                        if let Some(buf) = vmo.as_deref()
                            && let Err(st) = validate_out_range(words[1], words[2], buf.len())
                        {
                            return RpcCoreOutcome::Reply {
                                words: status_reply(st),
                                injected_guest_work: false,
                            };
                        }
                        0
                    }
                    DRV_JOB_STATE_ERROR => {
                        match write_utf8_to_vmo(&self.wifi_scan.detail, vmo, words[1], words[2]) {
                            Ok(n) => n,
                            Err(st) => {
                                return RpcCoreOutcome::Reply {
                                    words: status_reply(st),
                                    injected_guest_work: false,
                                };
                            }
                        }
                    }
                    _ => {
                        if words[2] == 0 {
                            0
                        } else {
                            let Some(buf) = vmo else {
                                return RpcCoreOutcome::Reply {
                                    words: status_reply(DRV_RPC_STATUS_NO_VMO),
                                    injected_guest_work: false,
                                };
                            };
                            let norm = normalize_ap_lines_for_rbus(&rt.report.networks_encoded);
                            match write_rows_to_vmo(&norm, buf, words[1], words[2]) {
                                Ok(n) => n,
                                Err(st) => {
                                    return RpcCoreOutcome::Reply {
                                        words: status_reply(st),
                                        injected_guest_work: false,
                                    };
                                }
                            }
                        }
                    }
                };
                RpcCoreOutcome::Reply {
                    words: [
                        DRV_RPC_STATUS_OK,
                        self.wifi_scan.job_id,
                        state,
                        written as u64,
                        self.wifi_scan.elapsed_ms(now_tick),
                        0,
                        0,
                        0,
                    ],
                    injected_guest_work: false,
                }
            }
            DRV_RPC_OP_WIFI_CONNECT_START => {
                match self.start_wifi_connect(words, rt, mem, vmo, now_tick) {
                    Ok(job_id) => RpcCoreOutcome::Reply {
                        words: [
                            DRV_RPC_STATUS_OK,
                            job_id,
                            DRV_CONN_STATE_AUTHENTICATING,
                            0,
                            0,
                            0,
                            0,
                            0,
                        ],
                        injected_guest_work: true,
                    },
                    Err(st) => RpcCoreOutcome::Reply {
                        words: status_reply(st),
                        injected_guest_work: false,
                    },
                }
            }
            DRV_RPC_OP_WIFI_CONNECT_POLL => {
                let state = self.wifi_connect.state;
                let detail = match state {
                    DRV_CONN_STATE_AUTHENTICATING => "authenticating",
                    DRV_CONN_STATE_ASSOCIATED | DRV_CONN_STATE_ERROR => {
                        self.wifi_connect.detail.as_str()
                    }
                    _ => "",
                };
                let written = match write_utf8_to_vmo(detail, vmo, words[1], words[2]) {
                    Ok(n) => n,
                    Err(st) => {
                        return RpcCoreOutcome::Reply {
                            words: status_reply(st),
                            injected_guest_work: false,
                        };
                    }
                };
                RpcCoreOutcome::Reply {
                    words: [
                        DRV_RPC_STATUS_OK,
                        self.wifi_connect.job_id,
                        state,
                        written as u64,
                        self.wifi_connect.elapsed_ms(now_tick),
                        0,
                        0,
                        0,
                    ],
                    injected_guest_work: false,
                }
            }
            DRV_RPC_OP_BT_SCAN_START => {
                if self.bt_scan.state == DRV_JOB_STATE_RUNNING {
                    return RpcCoreOutcome::Reply {
                        words: [
                            DRV_RPC_STATUS_OK,
                            self.bt_scan.job_id,
                            DRV_JOB_STATE_RUNNING,
                            0,
                            0,
                            0,
                            0,
                            0,
                        ],
                        injected_guest_work: false,
                    };
                }
                let before_seq = rt.bt_scan_seq;
                trigger_bt_scan(rt, mem);
                let job_id = self.alloc_job_id();
                let deadline = now_tick.saturating_add(if rt.dd_agent_ready {
                    SCAN_WAIT_DEADLINE_TICKS
                } else {
                    SCAN_NO_AGENT_DEADLINE_TICKS
                });
                self.bt_scan = AsyncOpJob {
                    job_id,
                    state: DRV_JOB_STATE_RUNNING,
                    before_seq,
                    started_tick: now_tick,
                    finished_tick: None,
                    deadline_tick: deadline,
                    detail: String::new(),
                };
                RpcCoreOutcome::Reply {
                    words: [
                        DRV_RPC_STATUS_OK,
                        job_id,
                        DRV_JOB_STATE_RUNNING,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ],
                    injected_guest_work: true,
                }
            }
            DRV_RPC_OP_BT_SCAN_POLL => {
                let state = self.bt_scan.state;
                let written = match state {
                    DRV_JOB_STATE_RUNNING => {
                        if let Some(buf) = vmo.as_deref()
                            && let Err(st) = validate_out_range(words[1], words[2], buf.len())
                        {
                            return RpcCoreOutcome::Reply {
                                words: status_reply(st),
                                injected_guest_work: false,
                            };
                        }
                        0
                    }
                    DRV_JOB_STATE_ERROR => {
                        match write_utf8_to_vmo(&self.bt_scan.detail, vmo, words[1], words[2]) {
                            Ok(n) => n,
                            Err(st) => {
                                return RpcCoreOutcome::Reply {
                                    words: status_reply(st),
                                    injected_guest_work: false,
                                };
                            }
                        }
                    }
                    _ => {
                        if words[2] == 0 {
                            0
                        } else {
                            let Some(buf) = vmo else {
                                return RpcCoreOutcome::Reply {
                                    words: status_reply(DRV_RPC_STATUS_NO_VMO),
                                    injected_guest_work: false,
                                };
                            };
                            let norm = normalize_bt_lines_for_rbus(&rt.report.bt_devices_encoded);
                            match write_rows_to_vmo(&norm, buf, words[1], words[2]) {
                                Ok(n) => n,
                                Err(st) => {
                                    return RpcCoreOutcome::Reply {
                                        words: status_reply(st),
                                        injected_guest_work: false,
                                    };
                                }
                            }
                        }
                    }
                };
                RpcCoreOutcome::Reply {
                    words: [
                        DRV_RPC_STATUS_OK,
                        self.bt_scan.job_id,
                        state,
                        written as u64,
                        self.bt_scan.elapsed_ms(now_tick),
                        0,
                        0,
                        0,
                    ],
                    injected_guest_work: false,
                }
            }
            DRV_RPC_OP_WIFI_LINK_STATUS => {
                let mut link_flags = 0u64;
                if rt.wifi_link_up {
                    link_flags |= DRV_LINK_FLAG_CONNECTED;
                }
                if self.wifi_connect.state == DRV_CONN_STATE_AUTHENTICATING {
                    link_flags |= DRV_LINK_FLAG_CONNECTING;
                }
                if rt.wifi_link_known {
                    link_flags |= DRV_LINK_FLAG_LINK_KNOWN;
                }
                let detail = if self.wifi_connect.state == DRV_CONN_STATE_AUTHENTICATING {
                    "authenticating"
                } else {
                    rt.wifi_connect_detail.as_str()
                };
                let ssid = if self.wifi_connect.state == DRV_CONN_STATE_AUTHENTICATING
                    && !rt.wifi_connecting_ssid.is_empty()
                {
                    rt.wifi_connecting_ssid.as_str()
                } else {
                    rt.wifi_link_ssid.as_str()
                };
                let body = format!(
                    "ssid={}\nsecurity={}\ndetail={}\n",
                    ssid, rt.wifi_link_security, detail
                );
                let written = match write_utf8_to_vmo(&body, vmo, words[1], words[2]) {
                    Ok(n) => n,
                    Err(st) => {
                        return RpcCoreOutcome::Reply {
                            words: status_reply(st),
                            injected_guest_work: false,
                        };
                    }
                };
                RpcCoreOutcome::Reply {
                    words: [
                        DRV_RPC_STATUS_OK,
                        link_flags,
                        u64::from(rt.wifi_link_rssi as u32),
                        u64::from(rt.wifi_link_channel),
                        written as u64,
                        0,
                        0,
                        0,
                    ],
                    injected_guest_work: false,
                }
            }
            DRV_RPC_OP_WIFI_SCAN | DRV_RPC_OP_BT_SCAN => {
                let is_wifi = words[0] == DRV_RPC_OP_WIFI_SCAN;
                let cached_only = words[3] != 0;
                let Some(buf) = vmo else {
                    return RpcCoreOutcome::Reply {
                        words: status_reply(DRV_RPC_STATUS_NO_VMO),
                        injected_guest_work: false,
                    };
                };
                if let Err(st) = validate_out_range(words[1], words[2], buf.len()) {
                    return RpcCoreOutcome::Reply {
                        words: status_reply(st),
                        injected_guest_work: false,
                    };
                }
                if cached_only {
                    let reply = if is_wifi {
                        encode_wifi_scan_reply(rt, buf, words[1], words[2])
                    } else {
                        encode_bt_scan_reply(rt, buf, words[1], words[2])
                    };
                    return RpcCoreOutcome::Reply {
                        words: reply,
                        injected_guest_work: false,
                    };
                }
                let before_seq = if is_wifi {
                    trigger_wifi_scan(rt, mem);
                    rt.wifi_scan_seq
                } else {
                    trigger_bt_scan(rt, mem);
                    rt.bt_scan_seq
                };
                let deadline = now_tick.saturating_add(if rt.dd_agent_ready {
                    SCAN_WAIT_DEADLINE_TICKS
                } else {
                    5
                });
                let kind = if is_wifi {
                    PendingLegacyKind::WifiScan {
                        before_seq,
                        out_off: words[1],
                        out_cap: words[2],
                    }
                } else {
                    PendingLegacyKind::BtScan {
                        before_seq,
                        out_off: words[1],
                        out_cap: words[2],
                    }
                };
                self.enqueue_pending_legacy(PendingLegacyRpc {
                    corr,
                    kind,
                    deadline_tick: deadline,
                });
                RpcCoreOutcome::Pending {
                    injected_guest_work: true,
                }
            }
            DRV_RPC_OP_WIFI_CONNECT => {
                let before_seq = rt.wifi_connect_seq;
                match self.start_wifi_connect(words, rt, mem, vmo, now_tick) {
                    Ok(_) => {
                        if rt.dd_agent_ready {
                            self.enqueue_pending_legacy(PendingLegacyRpc {
                                corr,
                                kind: PendingLegacyKind::WifiConnect { before_seq },
                                deadline_tick: now_tick.saturating_add(CONNECT_WAIT_DEADLINE_TICKS),
                            });
                            RpcCoreOutcome::Pending {
                                injected_guest_work: true,
                            }
                        } else {
                            RpcCoreOutcome::Reply {
                                words: status_reply(DRV_RPC_STATUS_OK),
                                injected_guest_work: true,
                            }
                        }
                    }
                    Err(st) => RpcCoreOutcome::Reply {
                        words: status_reply(st),
                        injected_guest_work: false,
                    },
                }
            }
            DRV_RPC_OP_WIFI_DISCONNECT => {
                if matches!(
                    self.wifi_connect.state,
                    DRV_CONN_STATE_AUTHENTICATING | DRV_CONN_STATE_ASSOCIATED
                ) {
                    self.wifi_connect.state = DRV_CONN_STATE_IDLE;
                    self.wifi_connect.finished_tick = Some(now_tick);
                    self.wifi_connect.detail = String::from("disconnected");
                }
                rt.note_wifi_disconnect();
                let outcome = dispatch_rpc_request(words, rt, mem, vmo, flags);
                match outcome {
                    RpcDispatchOutcome::Reply(reply) => RpcCoreOutcome::Reply {
                        words: reply,
                        injected_guest_work: reply[0] == DRV_RPC_STATUS_OK,
                    },
                    _ => RpcCoreOutcome::Reply {
                        words: status_reply(DRV_RPC_STATUS_INVALID),
                        injected_guest_work: false,
                    },
                }
            }
            _ => match dispatch_rpc_request(words, rt, mem, vmo, flags) {
                RpcDispatchOutcome::Reply(reply) => {
                    let injected = matches!(
                        words[0],
                        crate::rpc_ipc::DRV_RPC_OP_BT_PAIR
                            | crate::rpc_ipc::DRV_RPC_OP_BT_DISCONNECT
                    ) && reply[0] == DRV_RPC_STATUS_OK;
                    RpcCoreOutcome::Reply {
                        words: reply,
                        injected_guest_work: injected,
                    }
                }
                RpcDispatchOutcome::DetachAndReply(reply) => {
                    self.cancel_pending_legacy();
                    RpcCoreOutcome::DetachAndReply(reply)
                }
                RpcDispatchOutcome::RestartDomain => RpcCoreOutcome::RestartDomain,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dd_ctrl::{DdNetStatus, encode_frame},
        devices::PlatformDevices,
        guest_mem::SliceGuestMem,
        protocol::DriverDomainReport,
        rpc_ipc::{DRV_RPC_OP_STATUS, DRV_RPC_OP_WIFI_DISCONNECT},
        virtio_mmio::{
            VIRTIO_MMIO_CONSOLE_BASE, VIRTIO_MMIO_NET_BASE, VIRTIO_NET_GSI, VirtioMmioBus,
        },
    };
    use alloc::vec;
    use rustic_sdk::vm::VmVcpuState;

    fn setup_rt(ram: &mut [u8]) -> DriverDomainRuntime {
        let mut bus = VirtioMmioBus::new();
        bus.set_auto_loopback_reply(false);
        let mut devices = PlatformDevices::new();
        devices
            .ioapic
            .mmio_write(0x00, 0x10 + u32::from(VIRTIO_NET_GSI) * 2);
        devices.ioapic.mmio_write(0x10, 0x35);
        let mut mem = SliceGuestMem::new(ram);
        for (mmio_base, desc_base) in [
            (VIRTIO_MMIO_NET_BASE, 0x4000u32),
            (VIRTIO_MMIO_CONSOLE_BASE, 0x8000u32),
        ] {
            for (off, val) in [
                (0x30, 0u32),
                (0x38, 4),
                (0x80, desc_base),
                (0x90, desc_base + 0x1000),
                (0xA0, desc_base + 0x2000),
                (0x44, 1),
            ] {
                assert!(bus.mmio_write(mmio_base + off, 4, val, &mut mem));
            }
            assert!(bus.mmio_write(mmio_base + 0x70, 4, 0x04, &mut mem));
        }
        DriverDomainRuntime::new(
            VmVcpuState::new_protected_mode(0x1000, 0x3000),
            bus,
            devices,
            DriverDomainReport::default(),
        )
    }

    fn inject_dd_ctrl_from_guest(
        rt: &mut DriverDomainRuntime,
        mem: &mut dyn GuestMem,
        msg: &DdCtrlMsg,
    ) {
        let frame = encode_frame(0, msg);
        rt.dd_ctrl.push_bytes(&frame);
        rt.pump_dataplane(mem);
    }

    #[test]
    fn contract_a_async_wifi_scan_connect_link_status_and_bt_cached() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut rt = setup_rt(&mut ram);
        rt.dd_agent_ready = true;
        rt.report.vm_running = true;
        rt.report.bt_devices_encoded = String::from("AA:BB:CC:DD:EE:FF\tHeadset\t-45");
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut vmo = vec![0u8; 4096];
        let flags = RpcRuntimeFlags::default();
        let mut core = RpcIpcCore::new();

        // 1. Cached BT_SCAN (words[3] == 1) returns immediately without triggering BtScanReq.
        let bt_before = rt.bridge.stats().ctrl_tx_msgs;
        let bt_cached = core.dispatch(
            1,
            [DRV_RPC_OP_BT_SCAN, 0, 256, 1, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
            10,
        );
        let RpcCoreOutcome::Reply {
            words: bt_w,
            injected_guest_work,
        } = bt_cached
        else {
            panic!("expected immediate cached BT reply");
        };
        assert!(!injected_guest_work);
        assert_eq!(bt_w[0], DRV_RPC_STATUS_OK);
        assert_eq!(rt.bridge.stats().ctrl_tx_msgs, bt_before);
        assert_eq!(
            core::str::from_utf8(&vmo[..bt_w[1] as usize]).unwrap(),
            "AA:BB:CC:DD:EE:FF|Headset|-45|Peripheral"
        );

        // 2. WIFI_SCAN_START (11) -> coalesce -> POLL (12) running -> NetScanResp -> done.
        let RpcCoreOutcome::Reply {
            words: s1,
            injected_guest_work: inj1,
        } = core.dispatch(
            2,
            [DRV_RPC_OP_WIFI_SCAN_START, 0, 0, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
            100,
        )
        else {
            panic!("expected immediate scan start reply");
        };
        assert!(inj1);
        assert_eq!(
            (s1[0], s1[1], s1[2]),
            (DRV_RPC_STATUS_OK, 1, DRV_JOB_STATE_RUNNING)
        );

        let RpcCoreOutcome::Reply {
            words: s2,
            injected_guest_work: inj2,
        } = core.dispatch(
            3,
            [DRV_RPC_OP_WIFI_SCAN_START, 0, 0, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
            105,
        )
        else {
            panic!("expected coalesced scan start reply");
        };
        assert!(!inj2);
        assert_eq!(s2[1], s1[1]);

        inject_dd_ctrl_from_guest(
            &mut rt,
            &mut mem,
            &DdCtrlMsg::NetScanResp(String::from(
                "HEMMET_AJ\tdc:08:da:c9:83:30\t36\t-52\tWPA3\n",
            )),
        );
        let RpcCoreOutcome::Reply { words: sp, .. } = core.dispatch(
            4,
            [DRV_RPC_OP_WIFI_SCAN_POLL, 0, 512, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
            125,
        ) else {
            panic!("expected scan poll reply");
        };
        assert_eq!(
            (sp[0], sp[1], sp[2], sp[4]),
            (DRV_RPC_STATUS_OK, 1, DRV_JOB_STATE_DONE, 250)
        );
        assert_eq!(
            core::str::from_utf8(&vmo[..sp[3] as usize]).unwrap(),
            "HEMMET_AJ|dc:08:da:c9:83:30|36|-52|WPA3"
        );

        // 3. WIFI_CONNECT_START (13) -> POLL (14) authenticating -> NetConnectResp ok -> associated!
        //    Also verifies stale guest_to_host_l2 frames are cleared on NetConnectResp { ok: true }.
        rt.bridge.push_raw_guest_to_host_l2_for_test(vec![0xAA; 60]);
        assert!(rt.bridge.peek_host_l2_len().is_some());

        let ssid = b"HEMMET_AJ";
        let psk = b"my-wpa3-secret";
        vmo[0..ssid.len()].copy_from_slice(ssid);
        vmo[64..64 + psk.len()].copy_from_slice(psk);
        let RpcCoreOutcome::Reply { words: c1, .. } = core.dispatch(
            5,
            [
                DRV_RPC_OP_WIFI_CONNECT_START,
                0,
                ssid.len() as u64,
                64,
                psk.len() as u64,
                0,
                0,
                0,
            ],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
            200,
        ) else {
            panic!("expected connect start reply");
        };
        assert_eq!(
            (c1[0], c1[2]),
            (DRV_RPC_STATUS_OK, DRV_CONN_STATE_AUTHENTICATING)
        );

        // Link status during connect reports `connecting` bit.
        let RpcCoreOutcome::Reply { words: ls0, .. } = core.dispatch(
            6,
            [DRV_RPC_OP_WIFI_LINK_STATUS, 256, 256, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
            205,
        ) else {
            panic!("expected link status reply");
        };
        assert_ne!(ls0[1] & DRV_LINK_FLAG_CONNECTING, 0);

        inject_dd_ctrl_from_guest(
            &mut rt,
            &mut mem,
            &DdCtrlMsg::NetConnectResp {
                ok: true,
                detail: String::from("associated"),
            },
        );
        // Stale L2 queue was flushed on association!
        assert_eq!(rt.bridge.peek_host_l2_len(), None);

        let RpcCoreOutcome::Reply { words: cp, .. } = core.dispatch(
            7,
            [DRV_RPC_OP_WIFI_CONNECT_POLL, 128, 128, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
            240,
        ) else {
            panic!("expected connect poll reply");
        };
        assert_eq!(
            (cp[0], cp[1], cp[2], cp[4]),
            (DRV_RPC_STATUS_OK, c1[1], DRV_CONN_STATE_ASSOCIATED, 400)
        );
        assert_eq!(
            core::str::from_utf8(&vmo[128..128 + cp[3] as usize]).unwrap(),
            "associated"
        );

        // STATUS (9) sets DRV_RPC_FLAG_WIFI_LINK_UP, and WIFI_LINK_STATUS (17) reports full link info.
        let RpcCoreOutcome::Reply { words: st, .. } = core.dispatch(
            8,
            [DRV_RPC_OP_STATUS, 0, 0, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            None,
            flags,
            241,
        ) else {
            panic!("expected status reply");
        };
        assert_ne!(st[1] & DRV_RPC_FLAG_WIFI_LINK_UP, 0);

        let RpcCoreOutcome::Reply { words: ls1, .. } = core.dispatch(
            9,
            [DRV_RPC_OP_WIFI_LINK_STATUS, 256, 256, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
            242,
        ) else {
            panic!("expected link status reply");
        };
        assert_eq!(ls1[0], DRV_RPC_STATUS_OK);
        assert_eq!(ls1[1], DRV_LINK_FLAG_CONNECTED | DRV_LINK_FLAG_LINK_KNOWN);
        assert_eq!(ls1[2] as u32 as i32, -52);
        assert_eq!(ls1[3], 36);
        assert_eq!(
            core::str::from_utf8(&vmo[256..256 + ls1[4] as usize]).unwrap(),
            "ssid=HEMMET_AJ\nsecurity=WPA3\ndetail=associated\n"
        );

        // 4. Unsolicited NetStatusResp { connected: false } updates link state immediately!
        inject_dd_ctrl_from_guest(
            &mut rt,
            &mut mem,
            &DdCtrlMsg::NetStatusResp(DdNetStatus {
                connected: false,
                ssid: String::new(),
                ifname: String::from("wlan0"),
                mac: String::from("aa:bb:cc:dd:ee:ff"),
            }),
        );
        assert!(!rt.wifi_link_up);
        let RpcCoreOutcome::Reply { words: ls2, .. } = core.dispatch(
            10,
            [DRV_RPC_OP_WIFI_LINK_STATUS, 256, 256, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
            250,
        ) else {
            panic!("expected link status reply");
        };
        assert_eq!(ls2[1], DRV_LINK_FLAG_LINK_KNOWN);
        assert_eq!(
            core::str::from_utf8(&vmo[256..256 + ls2[4] as usize]).unwrap(),
            "ssid=\nsecurity=\ndetail=link_down\n"
        );

        // 5. Legacy WIFI_SCAN (words[3]==0) is deferred (non-blocking) and completes via poll_pending.
        let legacy = core.dispatch(
            99,
            [DRV_RPC_OP_WIFI_SCAN, 0, 512, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
            300,
        );
        assert_eq!(
            legacy,
            RpcCoreOutcome::Pending {
                injected_guest_work: true
            }
        );
        assert!(core.poll_pending(&rt, Some(&mut vmo), 310).is_empty());
        inject_dd_ctrl_from_guest(
            &mut rt,
            &mut mem,
            &DdCtrlMsg::NetScanResp(String::from("Cafe\t11:22:33:44:55:66\t6\t-60\tOPEN\n")),
        );
        let done = core.poll_pending(&rt, Some(&mut vmo), 315);
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].0, 99);
        assert_eq!(done[0].1[0], DRV_RPC_STATUS_OK);
        assert_eq!(
            core::str::from_utf8(&vmo[..done[0].1[1] as usize]).unwrap(),
            "Cafe|11:22:33:44:55:66|6|-60|OPEN"
        );

        // 6. BT_SCAN_START (15) -> POLL (16) -> timeout error cleanly.
        let RpcCoreOutcome::Reply { words: b1, .. } = core.dispatch(
            11,
            [DRV_RPC_OP_BT_SCAN_START, 0, 0, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
            400,
        ) else {
            panic!("expected bt scan start reply");
        };
        assert_eq!(b1[2], DRV_JOB_STATE_RUNNING);
        let RpcCoreOutcome::Reply { words: bp, .. } = core.dispatch(
            12,
            [DRV_RPC_OP_BT_SCAN_POLL, 0, 128, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            Some(&mut vmo),
            flags,
            400 + SCAN_WAIT_DEADLINE_TICKS,
        ) else {
            panic!("expected bt scan poll reply");
        };
        assert_eq!(bp[2], DRV_JOB_STATE_ERROR);
        assert_eq!(
            core::str::from_utf8(&vmo[..bp[3] as usize]).unwrap(),
            "timeout"
        );

        // 7. WIFI_DISCONNECT clears link state.
        let _ = core.dispatch(
            13,
            [DRV_RPC_OP_WIFI_DISCONNECT, 0, 0, 0, 0, 0, 0, 0],
            &mut rt,
            &mut mem,
            None,
            flags,
            1300,
        );
        assert!(!rt.wifi_link_up);
    }
}
