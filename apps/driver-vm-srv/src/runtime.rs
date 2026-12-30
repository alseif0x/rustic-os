// SPDX-License-Identifier: Apache-2.0
//! Persistent event-driven Driver-Domain VMM runtime (`M95`).
//!
//! Coordinates vCPU execution slices over scatter-gather [`GuestMem`], routes platform
//! MMIO (`VirtIO-MMIO`, `LocalApic`, `IoApic`, `PCIe ECAM`), synchronizes live guest MSI
//! bindings via [`PciIrqForwarder`], injects LAPIC interrupts respecting `RFLAGS.IF` and
//! `VCPU_FLAG_IRQ_WINDOW`, and supports clean non-busy `HLT` idle/resume cycles.

use alloc::{collections::VecDeque, string::String, vec::Vec};
use rustic_sdk::vm::{
    EXIT_CPUID, EXIT_CR_ACCESS, EXIT_EPT_VIOLATION, EXIT_EXTERNAL_INTERRUPT, EXIT_HLT,
    EXIT_INTERRUPT_WINDOW, EXIT_IO, EXIT_MSR_READ, EXIT_MSR_WRITE, EXIT_PREEMPTION_TIMER,
    EXIT_XSETBV, VCPU_FLAG_IRQ_WINDOW, VmVcpuState,
};

use crate::{
    dataplane::{DriverControlMsg, WifiDataPlaneBridge},
    dd_ctrl::{
        DdAgentInfo, DdAudioDevice, DdBlockDevice, DdCtrlFrame, DdCtrlMsg, DdCtrlStream,
        DdInputDevice, DdInputEvent, encode_frame, parse_audio_list, parse_block_list,
        parse_input_list,
    },
    devices::PlatformDevices,
    guest_mem::GuestMem,
    mmio_decode::handle_platform_mmio_exit,
    protocol::DriverDomainReport,
    virtio_mmio::{VIRTIO_CONSOLE_GSI, VIRTIO_INPUT_GSI, VIRTIO_NET_GSI, VirtioMmioBus},
    vmm::VcpuRunner,
};

const RFLAGS_IF: u64 = 1 << 9;
const MAX_PENDING_BLOCK_RESPS: usize = 64;
const MAX_PENDING_AUDIO_RESPS: usize = 64;
const MAX_INPUT_EVENT_QUEUE: usize = 128;

/// Callback boundary invoked when a guest enables, retargets, or disables MSI on a
/// passthrough PCIe slot so the host VMM can bind hardware PCIe IRQs to guest vectors.
pub trait PciIrqForwarder {
    fn bind_guest_vector(&mut self, slot: u8, vector: u8);
    fn unbind_slot(&mut self, slot: u8);
}

/// No-op [`PciIrqForwarder`] used when hardware PCIe IRQ forwarding is unbound or mocked.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopIrqForwarder;

impl PciIrqForwarder for NoopIrqForwarder {
    fn bind_guest_vector(&mut self, _slot: u8, _vector: u8) {}
    fn unbind_slot(&mut self, _slot: u8) {}
}

/// Outcome of one vCPU execution step in [`DriverDomainRuntime::step_once`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    /// Exit serviced cleanly; vCPU is runnable for the next step.
    Continue,
    /// Host external interrupt preempted vCPU; re-enter without charging step budget.
    ExternalInterrupt,
    /// Guest executed `HLT` and is idle until an interrupt or timer deadline wakes it.
    Halted { next_deadline_ns: Option<u64> },
    /// Fatal/unhandled VM-Exit or runner termination.
    Stopped,
}

/// Outcome of one bounded execution slice in [`DriverDomainRuntime::run_slice_budget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunSliceResult {
    /// Guest halted cleanly; caller may sleep until `next_deadline_ns` or external wakeup.
    Halted { next_deadline_ns: Option<u64> },
    /// Step or external-interrupt budget exhausted; vCPU remains runnable.
    BudgetExhausted,
    /// Fatal/unhandled VM-Exit or runner stopped.
    Stopped,
}

/// Encapsulated Ring-3 Driver-Domain VM runtime state for both one-shot microguest
/// validation and persistent Linux Driver-Domain execution.
#[derive(Clone, Debug)]
pub struct DriverDomainRuntime {
    pub vcpu: VmVcpuState,
    pub bus: VirtioMmioBus,
    pub devices: PlatformDevices,
    pub bridge: WifiDataPlaneBridge,
    pub dd_ctrl: DdCtrlStream,
    pub dd_agent_ready: bool,
    pub dd_agent_info: DdAgentInfo,
    pub dd_pci_list: String,
    pub dd_block_list: String,
    pub dd_block_devices: Vec<DdBlockDevice>,
    pub dd_block_list_gen: u64,
    pub dd_block_resps: VecDeque<DdCtrlFrame>,
    pub dd_audio_list: String,
    pub dd_audio_devices: Vec<DdAudioDevice>,
    pub dd_audio_list_gen: u64,
    pub dd_audio_resps: VecDeque<DdCtrlFrame>,
    pub dd_input_list: String,
    pub dd_input_devices: Vec<DdInputDevice>,
    pub dd_input_list_gen: u64,
    pub input_events: VecDeque<DdInputEvent>,
    pub next_ctrl_seq: u32,
    pub wifi_scan_seq: u64,
    pub wifi_connect_seq: u64,
    pub wifi_connect_ok: bool,
    pub wifi_connect_detail: String,
    pub wifi_link_up: bool,
    pub wifi_link_known: bool,
    pub wifi_link_ssid: String,
    pub wifi_link_rssi: i32,
    pub wifi_link_channel: u32,
    pub wifi_link_security: String,
    pub wifi_connecting_ssid: String,
    pub bt_scan_seq: u64,
    pub report: DriverDomainReport,
    pub last_exit: u32,
    pub halted: bool,
}

impl DriverDomainRuntime {
    pub fn new(
        vcpu: VmVcpuState,
        bus: VirtioMmioBus,
        devices: PlatformDevices,
        report: DriverDomainReport,
    ) -> Self {
        Self {
            vcpu,
            bus,
            devices,
            bridge: WifiDataPlaneBridge::new(),
            dd_ctrl: DdCtrlStream::new(),
            dd_agent_ready: false,
            dd_agent_info: DdAgentInfo::default(),
            dd_pci_list: String::new(),
            dd_block_list: String::new(),
            dd_block_devices: Vec::new(),
            dd_block_list_gen: 0,
            dd_block_resps: VecDeque::new(),
            dd_audio_list: String::new(),
            dd_audio_devices: Vec::new(),
            dd_audio_list_gen: 0,
            dd_audio_resps: VecDeque::new(),
            dd_input_list: String::new(),
            dd_input_devices: Vec::new(),
            dd_input_list_gen: 0,
            input_events: VecDeque::new(),
            next_ctrl_seq: 1,
            wifi_scan_seq: 0,
            wifi_connect_seq: 0,
            wifi_connect_ok: false,
            wifi_connect_detail: String::new(),
            wifi_link_up: false,
            wifi_link_known: false,
            wifi_link_ssid: String::new(),
            wifi_link_rssi: 0,
            wifi_link_channel: 0,
            wifi_link_security: String::new(),
            wifi_connecting_ssid: String::new(),
            bt_scan_seq: 0,
            report,
            last_exit: 0,
            halted: false,
        }
    }

    /// Encodes `msg` with the next monotonic sequence number and queues it onto the
    /// `virtio-console` host-to-guest RX buffer, returning the assigned sequence number.
    pub fn send_dd_ctrl(&mut self, msg: &DdCtrlMsg) -> u32 {
        let seq = self.next_ctrl_seq;
        self.next_ctrl_seq = self.next_ctrl_seq.wrapping_add(1);
        let frame = encode_frame(seq, msg);
        self.bus.push_console_rx(&frame);
        seq
    }

    /// Removes and returns the queued binary block response matching `expected_seq`, if arrived.
    pub fn pop_block_resp(&mut self, expected_seq: u32) -> Option<DdCtrlMsg> {
        let pos = self
            .dd_block_resps
            .iter()
            .position(|f| f.seq == expected_seq)?;
        self.dd_block_resps.remove(pos).map(|f| f.msg)
    }

    /// Removes and returns the queued binary audio response matching `expected_seq`, if arrived.
    pub fn pop_audio_resp(&mut self, expected_seq: u32) -> Option<DdCtrlMsg> {
        let pos = self
            .dd_audio_resps
            .iter()
            .position(|f| f.seq == expected_seq)?;
        self.dd_audio_resps.remove(pos).map(|f| f.msg)
    }

    /// Appends one input event into the bounded 128-event FIFO (dropping oldest on overflow).
    pub fn push_input_event(&mut self, ev: DdInputEvent) {
        if self.input_events.len() >= MAX_INPUT_EVENT_QUEUE {
            self.input_events.pop_front();
        }
        self.input_events.push_back(ev);
    }

    /// Drains up to `max` queued input events in FIFO order.
    pub fn pop_input_events(&mut self, max: usize) -> Vec<DdInputEvent> {
        let take = self.input_events.len().min(max);
        let mut out = Vec::with_capacity(take);
        for _ in 0..take {
            if let Some(ev) = self.input_events.pop_front() {
                out.push(ev);
            }
        }
        out
    }

    /// Looks up `(rssi, channel, security)` for `ssid` from the latest encoded AP scan rows.
    pub fn lookup_ap_metadata(&self, ssid: &str) -> Option<(i32, u32, String)> {
        if ssid.is_empty() {
            return None;
        }
        let mut best: Option<(i32, u32, String)> = None;
        for line in self.report.networks_encoded.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let sep = if trimmed.contains('\t') { '\t' } else { '|' };
            let mut parts = trimmed.split(sep);
            let row_ssid = parts.next().unwrap_or("");
            let _bssid = parts.next().unwrap_or("");
            let ch = parts
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let rssi = parts
                .next()
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or(0);
            let sec = parts.next().unwrap_or("");
            if row_ssid == ssid
                && best
                    .as_ref()
                    .is_none_or(|(best_rssi, _, _)| rssi > *best_rssi)
            {
                best = Some((rssi, ch, String::from(sec)));
            }
        }
        best
    }

    fn refresh_connected_ap_metadata(&mut self) {
        if let Some((rssi, ch, sec)) = self.lookup_ap_metadata(&self.wifi_link_ssid) {
            self.wifi_link_rssi = rssi;
            self.wifi_link_channel = ch;
            self.wifi_link_security = sec;
        }
    }

    fn apply_wifi_connect_result(&mut self, ok: bool, detail: String) {
        self.wifi_connect_ok = ok;
        self.wifi_connect_detail = detail;
        self.wifi_connect_seq = self.wifi_connect_seq.wrapping_add(1);
        self.wifi_link_known = true;
        if ok {
            self.bridge.clear_guest_to_host_l2();
            self.wifi_link_up = true;
            if !self.wifi_connecting_ssid.is_empty() {
                self.wifi_link_ssid = self.wifi_connecting_ssid.clone();
            }
            self.refresh_connected_ap_metadata();
        } else {
            self.wifi_link_up = false;
            self.wifi_link_ssid.clear();
            self.wifi_link_rssi = 0;
            self.wifi_link_channel = 0;
            self.wifi_link_security.clear();
        }
    }

    /// Clears live Wi-Fi link state and stale L2 frames upon explicit disconnect.
    pub fn note_wifi_disconnect(&mut self) {
        self.wifi_link_known = true;
        self.wifi_link_up = false;
        self.wifi_link_ssid.clear();
        self.wifi_connecting_ssid.clear();
        self.wifi_link_rssi = 0;
        self.wifi_link_channel = 0;
        self.wifi_link_security.clear();
        self.wifi_connect_detail = String::from("disconnected");
        self.bridge.clear_guest_to_host_l2();
    }

    /// Clears all buffered guest input events.
    pub fn clear_input_events(&mut self) {
        self.input_events.clear();
    }

    fn note_bt_hci_live(&mut self, backend: &str) {
        self.report.bt_enabled = true;
        if self.report.bt_backend.is_empty() || self.report.bt_backend == "hci-standby" {
            self.report.bt_backend = String::from(backend);
        }
    }

    fn apply_bt_hci_rx(&mut self, pkt: &[u8]) {
        use crate::bt_hci::{HCI_READ_BD_ADDR, HciEvent, parse_hci_event};
        self.report.bt_hci_events = self.report.bt_hci_events.saturating_add(1);
        let Some(ev) = parse_hci_event(pkt) else {
            return;
        };
        match ev {
            HciEvent::CommandComplete {
                opcode: HCI_READ_BD_ADDR,
                status: 0,
                return_params,
            } if return_params.len() >= 6 => {
                let addr = alloc::format!(
                    "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                    return_params[5],
                    return_params[4],
                    return_params[3],
                    return_params[2],
                    return_params[1],
                    return_params[0],
                );
                if addr != "00:00:00:00:00:00" {
                    self.report.bt_controller_addr = addr;
                }
                self.dd_agent_info.has_bt = true;
                self.note_bt_hci_live("dd-ctrl-hci");
            }
            HciEvent::CommandComplete { status: 0, .. } | HciEvent::LeAdvReport { .. } => {
                self.dd_agent_info.has_bt = true;
                self.note_bt_hci_live("dd-ctrl-hci");
            }
            _ => {}
        }
    }

    /// Advances Local APIC timers by `delta_ns` nanoseconds at guest TSC `tsc_now`.
    pub fn tick_timers(&mut self, delta_ns: u64, tsc_now: u64) {
        self.devices.lapic.advance_ns(delta_ns, tsc_now);
    }

    /// Checks whether the Local APIC has a deliverable interrupt vector and queues it into
    /// `vcpu.inject_irq_vector` / `vcpu.inject_irq_pending` when `RFLAGS.IF == 1`.
    ///
    /// When a vector is pending while `RFLAGS.IF == 0`, sets [`VCPU_FLAG_IRQ_WINDOW`] so the
    /// hypervisor exits on `EXIT_INTERRUPT_WINDOW` as soon as interrupts become unmasked.
    pub fn inject_pending_lapic_irq(&mut self) -> bool {
        if self.vcpu.inject_irq_pending != 0 {
            self.halted = false;
            return true;
        }
        if !self.devices.lapic.has_deliverable_vector() {
            self.vcpu.flags &= !VCPU_FLAG_IRQ_WINDOW;
            return false;
        }
        if (self.vcpu.rflags & RFLAGS_IF) == 0 {
            self.vcpu.flags |= VCPU_FLAG_IRQ_WINDOW;
            return false;
        }
        if let Some(vec) = self.devices.lapic.pop_deliverable_vector() {
            self.vcpu.queue_irq(vec);
            self.vcpu.flags &= !VCPU_FLAG_IRQ_WINDOW;
            self.halted = false;
            return true;
        }
        false
    }

    /// Flushes pending guest PCIe MSI enable/retarget/disable writes into `forwarder`.
    pub fn sync_pci_msi_bindings(&mut self, forwarder: &mut impl PciIrqForwarder) {
        for upd in self.devices.pci_bus.take_msi_updates() {
            if upd.enabled && upd.vector >= 0x20 {
                forwarder.bind_guest_vector(upd.slot, upd.vector);
            } else {
                forwarder.unbind_slot(upd.slot);
            }
        }
    }

    /// Drains VirtIO-Net TX frames into [`WifiDataPlaneBridge`] and `virtio-console` TX bytes
    /// into [`DdCtrlStream`], applies Wi-Fi/BT/agent control-plane updates to [`Self::report`],
    /// and flushes host RX traffic back into guest RAM, asserting IOAPIC GSI 5 (net) and GSI 6
    /// (console) whenever new RX interrupts are pending.
    pub fn pump_dataplane(&mut self, mem: &mut dyn GuestMem) {
        self.bridge.pump_from_bus(&mut self.bus);
        while let Some(msg) = self.bridge.pop_ctrl() {
            match msg {
                DriverControlMsg::WifiScanResp(aps) => {
                    self.report.networks_encoded = aps;
                    self.wifi_scan_seq = self.wifi_scan_seq.wrapping_add(1);
                    if self.wifi_link_up {
                        self.refresh_connected_ap_metadata();
                    }
                }
                DriverControlMsg::WifiConnectResp { ok, detail } => {
                    self.apply_wifi_connect_result(ok, detail);
                }
                DriverControlMsg::BtScanResp(devs) => {
                    self.report.bt_devices_encoded = devs;
                    self.bt_scan_seq = self.bt_scan_seq.wrapping_add(1);
                    self.report.bt_enabled = true;
                    if self.report.bt_backend.is_empty() || self.report.bt_backend == "hci-standby"
                    {
                        self.report.bt_backend = String::from("rdrv-hci");
                    }
                }
                _ => {}
            }
        }
        let net_irq_edge = self.bus.take_net_irq_edge();
        let delivered = self.bridge.flush_to_bus(&mut self.bus, mem);
        if (delivered > 0 || net_irq_edge) && self.bus.net_irq_pending() {
            let _ = self.devices.raise_gsi(VIRTIO_NET_GSI);
        }

        let console_tx = self.bus.take_console_tx();
        if !console_tx.is_empty() {
            self.dd_ctrl.push_bytes(&console_tx);
        }
        while let Some(frame) = self.dd_ctrl.pop_frame() {
            match frame.msg {
                DdCtrlMsg::EventReady(info) => {
                    let was_ready = self.dd_agent_ready;
                    self.dd_agent_ready = true;
                    self.report.dd_agent_ready = true;
                    if !info.kernel_ver.is_empty() {
                        self.report.dd_kernel_ver = info.kernel_ver.clone();
                    }
                    if info.has_bt {
                        self.note_bt_hci_live("dd-ctrl-hci");
                    }
                    self.dd_agent_info = info;
                    if !was_ready {
                        self.send_dd_ctrl(&DdCtrlMsg::HealthReq);
                        self.send_dd_ctrl(&DdCtrlMsg::PciListReq);
                        // Queue storage, audio, and input enumeration BEFORE Wi-Fi/BT scans so
                        // NVMe/SOF/touchpad devices register without waiting on RF scans.
                        self.send_dd_ctrl(&DdCtrlMsg::BlockListReq);
                        self.send_dd_ctrl(&DdCtrlMsg::AudioListReq);
                        self.send_dd_ctrl(&DdCtrlMsg::InputListReq);
                        self.send_dd_ctrl(&DdCtrlMsg::NetScanReq);
                        self.send_dd_ctrl(&DdCtrlMsg::BtScanReq);
                    } else if self.dd_agent_info.has_bt {
                        self.send_dd_ctrl(&DdCtrlMsg::BtScanReq);
                    }
                }
                DdCtrlMsg::HealthResp(info) => {
                    if info.has_bt {
                        self.dd_agent_info.has_bt = true;
                        self.note_bt_hci_live("dd-ctrl-hci");
                    }
                    self.dd_agent_info.merge_health(&info);
                    if self.report.dd_kernel_ver.is_empty() && !info.kernel_ver.is_empty() {
                        self.report.dd_kernel_ver = info.kernel_ver;
                    }
                }
                DdCtrlMsg::PciListResp(s) => self.dd_pci_list = s,
                DdCtrlMsg::BlockListResp(s) => {
                    self.dd_block_devices = parse_block_list(&s);
                    self.dd_block_list = s;
                    self.dd_block_list_gen = self.dd_block_list_gen.saturating_add(1);
                    if let Some(primary) = self.dd_block_devices.first() {
                        self.report.storage_sectors = primary.sectors;
                        self.report.storage_model = primary.model.clone();
                    }
                }
                msg @ (DdCtrlMsg::BlockReadResp { .. }
                | DdCtrlMsg::BlockWriteResp { .. }
                | DdCtrlMsg::BlockFlushResp { .. }
                | DdCtrlMsg::BlockDiscardResp { .. }) => {
                    if self.dd_block_resps.len() >= MAX_PENDING_BLOCK_RESPS {
                        self.dd_block_resps.pop_front();
                    }
                    self.dd_block_resps.push_back(DdCtrlFrame {
                        seq: frame.seq,
                        msg,
                    });
                }
                DdCtrlMsg::AudioListResp(s) => {
                    self.dd_audio_devices = parse_audio_list(&s);
                    self.dd_audio_list = s;
                    self.dd_audio_list_gen = self.dd_audio_list_gen.saturating_add(1);
                    self.report.audio_streams = self.dd_audio_devices.len() as u64;
                }
                msg @ (DdCtrlMsg::AudioPcmTxResp { .. }
                | DdCtrlMsg::AudioSetVolResp { .. }
                | DdCtrlMsg::AudioCaptureResp { .. }) => {
                    if self.dd_audio_resps.len() >= MAX_PENDING_AUDIO_RESPS {
                        self.dd_audio_resps.pop_front();
                    }
                    self.dd_audio_resps.push_back(DdCtrlFrame {
                        seq: frame.seq,
                        msg,
                    });
                }
                DdCtrlMsg::InputListResp(s) => {
                    self.dd_input_devices = parse_input_list(&s);
                    self.dd_input_list = s;
                    self.dd_input_list_gen = self.dd_input_list_gen.saturating_add(1);
                    self.report.input_devices = self.dd_input_devices.len() as u64;
                }
                DdCtrlMsg::InputEventsPush(events) => {
                    for ev in events {
                        self.push_input_event(ev);
                    }
                }
                DdCtrlMsg::NetScanResp(aps) => {
                    self.report.networks_encoded = aps;
                    self.wifi_scan_seq = self.wifi_scan_seq.wrapping_add(1);
                    if self.wifi_link_up {
                        self.refresh_connected_ap_metadata();
                    }
                }
                DdCtrlMsg::NetConnectResp { ok, detail } => {
                    self.apply_wifi_connect_result(ok, detail);
                }
                DdCtrlMsg::NetStatusResp(st) => {
                    self.wifi_link_known = true;
                    self.wifi_link_up = st.connected;
                    if st.connected {
                        if !st.ssid.is_empty() {
                            self.wifi_link_ssid = st.ssid;
                        }
                        self.refresh_connected_ap_metadata();
                        if self.wifi_connect_detail.is_empty()
                            || self.wifi_connect_detail == "link_down"
                        {
                            self.wifi_connect_detail = String::from("associated");
                        }
                    } else {
                        self.wifi_link_ssid.clear();
                        self.wifi_link_rssi = 0;
                        self.wifi_link_channel = 0;
                        self.wifi_link_security.clear();
                        self.wifi_connect_detail = String::from("link_down");
                    }
                }
                DdCtrlMsg::BtScanResp(devs) => {
                    let has_devices = !devs.trim().is_empty();
                    self.report.bt_devices_encoded = devs;
                    self.bt_scan_seq = self.bt_scan_seq.wrapping_add(1);
                    if has_devices || self.dd_agent_info.has_bt || self.report.bt_enabled {
                        self.note_bt_hci_live("dd-ctrl-hci");
                    }
                }
                DdCtrlMsg::BtHciRx(pkt) => {
                    self.apply_bt_hci_rx(&pkt);
                }
                DdCtrlMsg::Ping => {
                    self.bus
                        .push_console_rx(&encode_frame(frame.seq, &DdCtrlMsg::Pong));
                }
                _ => {}
            }
        }
        let console_irq_edge = self.bus.take_console_irq_edge();
        let console_delivered = self.bus.flush_console_rx_to_guest(mem);
        if (console_delivered > 0 || console_irq_edge) && self.bus.console_irq_pending() {
            let _ = self.devices.raise_gsi(VIRTIO_CONSOLE_GSI);
        }
        for ev in self.bus.input.take_status_events() {
            self.push_input_event(ev);
        }
        if self.bus.input.flush_events_to_guest(mem) > 0 && self.bus.input_irq_pending() {
            let _ = self.devices.raise_gsi(VIRTIO_INPUT_GSI);
        }
    }

    /// Sends `DD-CTRL v1` [`DdCtrlMsg::ShutdownReq`], flushes `virtio-console` RX into guest
    /// RAM (asserting GSI 6), and executes one bounded grace slice (`max_steps`) so the Linux
    /// agent can flush cleanly before VM teardown.
    pub fn request_graceful_shutdown(
        &mut self,
        runner: &mut impl VcpuRunner,
        mem: &mut dyn GuestMem,
        forwarder: &mut impl PciIrqForwarder,
        max_steps: u32,
    ) -> RunSliceResult {
        self.send_dd_ctrl(&DdCtrlMsg::ShutdownReq);
        self.pump_dataplane(mem);
        self.run_slice_budget(runner, mem, forwarder, max_steps, max_steps)
    }

    /// Synchronizes VirtIO, dataplane, serial, and `vmresume_count` counters into [`Self::report`].
    /// Preserves any fatal exit diagnostic already recorded in `self.report.guest_log`.
    pub fn sync_report_snapshot(&mut self) {
        let stats = self.bus.stats();
        let bstats = self.bridge.stats();
        let has_diag = self.report.guest_log.contains("|exit=")
            || self.report.guest_log.contains("|ept_violation");
        if !has_diag {
            self.report.guest_log = self.devices.serial_text();
        }
        self.report.virtio_mmio_exits = stats.mmio_reads.saturating_add(stats.mmio_writes);
        self.report.tx_frames = stats.tx_frames;
        self.report.rx_frames = stats.rx_frames;
        self.report.l2_bridged_tx = bstats.l2_tx_frames;
        self.report.l2_bridged_rx = bstats.l2_rx_frames;
        self.report.vmresume_count = u64::from(self.vcpu.vmresume_count);
        self.report.virtio_mac = VirtioMmioBus::format_mac(stats.mac);
        self.report.dd_agent_ready = self.dd_agent_ready;
        if let Some(primary) = self.dd_block_devices.first() {
            self.report.storage_sectors = primary.sectors;
            self.report.storage_model = primary.model.clone();
        }
        if !self.dd_audio_devices.is_empty() {
            self.report.audio_streams = self.dd_audio_devices.len() as u64;
        }
        if !self.dd_input_devices.is_empty() {
            self.report.input_devices = self.dd_input_devices.len() as u64;
        }
        ensure_honest_bt_defaults(&mut self.report);
    }

    /// Executes a single VM-Run step, handling MMIO, PIO, CPUID, MSRs, interrupts, and `HLT`.
    pub fn step_once(
        &mut self,
        runner: &mut impl VcpuRunner,
        mem: &mut dyn GuestMem,
        forwarder: &mut impl PciIrqForwarder,
    ) -> StepOutcome {
        let has_irq = self.inject_pending_lapic_irq();
        if self.halted && !has_irq {
            return StepOutcome::Halted {
                next_deadline_ns: self.devices.lapic.next_deadline_ns(),
            };
        }

        let Some(exit) = runner.run_slice(&mut self.vcpu) else {
            return StepOutcome::Stopped;
        };
        self.last_exit = exit;
        if exit == EXIT_EXTERNAL_INTERRUPT {
            return StepOutcome::ExternalInterrupt;
        }
        self.report.guest_exits = self.report.guest_exits.saturating_add(1);

        match exit {
            EXIT_EPT_VIOLATION => {
                match handle_platform_mmio_exit(
                    mem,
                    &mut self.vcpu,
                    &mut self.bus,
                    &mut self.devices,
                ) {
                    Ok(true) => {
                        self.sync_pci_msi_bindings(forwarder);
                        self.pump_dataplane(mem);
                        StepOutcome::Continue
                    }
                    Ok(false) | Err(_) => {
                        self.report.guest_log = alloc::format!(
                            "{}|ept_violation gpa=0x{:x} rip=0x{:x}",
                            self.devices.serial_text(),
                            self.vcpu.guest_phys_addr,
                            self.vcpu.rip,
                        );
                        StepOutcome::Stopped
                    }
                }
            }
            EXIT_IO => {
                self.devices.handle_io(&mut self.vcpu);
                self.sync_pci_msi_bindings(forwarder);
                StepOutcome::Continue
            }
            EXIT_CPUID => {
                self.devices.handle_cpuid(&mut self.vcpu);
                StepOutcome::Continue
            }
            EXIT_MSR_READ => {
                self.devices.handle_msr(&mut self.vcpu, false);
                StepOutcome::Continue
            }
            EXIT_MSR_WRITE => {
                self.devices.handle_msr(&mut self.vcpu, true);
                StepOutcome::Continue
            }
            EXIT_INTERRUPT_WINDOW => {
                self.vcpu.flags &= !VCPU_FLAG_IRQ_WINDOW;
                StepOutcome::Continue
            }
            EXIT_PREEMPTION_TIMER => StepOutcome::Continue,
            EXIT_CR_ACCESS => {
                handle_cr_access(&mut self.vcpu);
                StepOutcome::Continue
            }
            EXIT_XSETBV => {
                let ilen = if self.vcpu.exit_instr_len != 0 {
                    u64::from(self.vcpu.exit_instr_len)
                } else {
                    3
                };
                self.vcpu.rip = self.vcpu.rip.wrapping_add(ilen);
                StepOutcome::Continue
            }
            EXIT_HLT => {
                let ilen = if self.vcpu.exit_instr_len != 0 {
                    u64::from(self.vcpu.exit_instr_len)
                } else {
                    1
                };
                self.vcpu.rip = self.vcpu.rip.wrapping_add(ilen);
                self.halted = true;
                self.pump_dataplane(mem);
                self.sync_report_snapshot();
                StepOutcome::Halted {
                    next_deadline_ns: self.devices.lapic.next_deadline_ns(),
                }
            }
            _ => {
                self.report.guest_log = alloc::format!(
                    "{}|exit={},rip=0x{:x},rax=0x{:x},qual=0x{:x},gpa=0x{:x},vmerr={}",
                    self.devices.serial_text(),
                    exit,
                    self.vcpu.rip,
                    self.vcpu.rax,
                    self.vcpu.exit_qualification,
                    self.vcpu.guest_phys_addr,
                    self.vcpu.vm_instr_error,
                );
                StepOutcome::Stopped
            }
        }
    }

    /// Runs up to `max_steps` non-external-interrupt exits (and at most `max_ext_intr`
    /// external-interrupt preemptions), returning early on `HLT` or fatal exit.
    pub fn run_slice_budget(
        &mut self,
        runner: &mut impl VcpuRunner,
        mem: &mut dyn GuestMem,
        forwarder: &mut impl PciIrqForwarder,
        max_steps: u32,
        max_ext_intr: u32,
    ) -> RunSliceResult {
        let mut steps = 0u32;
        let mut ext_intr = 0u32;

        while steps < max_steps && ext_intr < max_ext_intr {
            match self.step_once(runner, mem, forwarder) {
                StepOutcome::Continue => {
                    steps = steps.saturating_add(1);
                }
                StepOutcome::ExternalInterrupt => {
                    ext_intr = ext_intr.saturating_add(1);
                }
                StepOutcome::Halted { next_deadline_ns } => {
                    return RunSliceResult::Halted { next_deadline_ns };
                }
                StepOutcome::Stopped => {
                    return RunSliceResult::Stopped;
                }
            }
        }
        self.pump_dataplane(mem);
        self.sync_report_snapshot();
        RunSliceResult::BudgetExhausted
    }
}

fn read_vcpu_gpr(vcpu: &VmVcpuState, reg: u8) -> u64 {
    match reg & 0xF {
        0 => vcpu.rax,
        1 => vcpu.rcx,
        2 => vcpu.rdx,
        3 => vcpu.rbx,
        4 => vcpu.rsp,
        5 => vcpu.rbp,
        6 => vcpu.rsi,
        7 => vcpu.rdi,
        8 => vcpu.r8,
        9 => vcpu.r9,
        10 => vcpu.r10,
        11 => vcpu.r11,
        12 => vcpu.r12,
        13 => vcpu.r13,
        14 => vcpu.r14,
        _ => vcpu.r15,
    }
}

fn write_vcpu_gpr(vcpu: &mut VmVcpuState, reg: u8, val: u64) {
    match reg & 0xF {
        0 => vcpu.rax = val,
        1 => vcpu.rcx = val,
        2 => vcpu.rdx = val,
        3 => vcpu.rbx = val,
        4 => vcpu.rsp = val,
        5 => vcpu.rbp = val,
        6 => vcpu.rsi = val,
        7 => vcpu.rdi = val,
        8 => vcpu.r8 = val,
        9 => vcpu.r9 = val,
        10 => vcpu.r10 = val,
        11 => vcpu.r11 = val,
        12 => vcpu.r12 = val,
        13 => vcpu.r13 = val,
        14 => vcpu.r14 = val,
        _ => vcpu.r15 = val,
    }
}

/// Emulates Intel VMX `EXIT_CR_ACCESS` (`28`) for host-owned CR0/CR4 bits (`CR4.VMXE`,
/// `CR0.NE/NW/CD`) so Linux 64-bit `startup_64` and kernel CR updates never `#GP`.
fn handle_cr_access(vcpu: &mut VmVcpuState) {
    const CR0_PG: u64 = 1 << 31;
    const CR0_TS: u64 = 1 << 3;
    const CR4_VMXE: u64 = 1 << 13;
    const EFER_LME: u64 = 1 << 8;
    const EFER_LMA: u64 = 1 << 10;

    let qual = vcpu.exit_qualification;
    let cr_num = (qual & 0xF) as u8;
    let access_type = ((qual >> 4) & 0x3) as u8;
    let gpr = ((qual >> 8) & 0xF) as u8;

    match access_type {
        0 => {
            let val = read_vcpu_gpr(vcpu, gpr);
            match cr_num {
                0 => {
                    vcpu.cr0 = val;
                    if (val & CR0_PG) != 0 && (vcpu.efer & EFER_LME) != 0 {
                        vcpu.efer |= EFER_LMA;
                    } else if (val & CR0_PG) == 0 {
                        vcpu.efer &= !EFER_LMA;
                    }
                }
                3 => vcpu.cr3 = val,
                4 => vcpu.cr4 = val & !CR4_VMXE,
                _ => {}
            }
        }
        1 => {
            let val = match cr_num {
                0 => vcpu.cr0,
                3 => vcpu.cr3,
                4 => vcpu.cr4 & !CR4_VMXE,
                _ => 0,
            };
            write_vcpu_gpr(vcpu, gpr, val);
        }
        2 => vcpu.cr0 &= !CR0_TS,
        _ => {
            let src = (qual >> 16) & 0xFFFF;
            vcpu.cr0 = (vcpu.cr0 & !0xFFFF) | src;
        }
    }

    let ilen = if vcpu.exit_instr_len != 0 {
        u64::from(vcpu.exit_instr_len)
    } else {
        3
    };
    vcpu.rip = vcpu.rip.wrapping_add(ilen);
}

pub(crate) fn ensure_honest_bt_defaults(report: &mut DriverDomainReport) {
    if report.bt_backend.is_empty() {
        report.bt_backend = String::from("hci-standby");
    }
    if report.bt_controller_addr.is_empty() {
        report.bt_controller_addr = String::from("00:00:00:00:00:00");
    }
    if report.storage_pci.is_empty() {
        report.storage_pci = String::from("none");
    }
    if report.storage_model.is_empty() {
        report.storage_model = String::from("none");
    }
    if report.audio_pci.is_empty() {
        report.audio_pci = String::from("none");
    }
    if report.input_pci.is_empty() {
        report.input_pci = String::from("none");
    }
    if report.usb_pci.is_empty() {
        report.usb_pci = String::from("none");
    }
    if report.sdhci_pci.is_empty() {
        report.sdhci_pci = String::from("none");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        guest_mem::{ChunkedGuestMem, SliceGuestMem},
        pci_bus::{PCI_ECAM_BASE, VirtualPciBus, VirtualPciDevice},
        virtio_mmio::{VIRTIO_MMIO_NET_BASE, VIRTIO_NET_HDR_LEN},
    };
    use alloc::{collections::VecDeque, vec, vec::Vec};

    struct ScriptedRunner {
        exits: VecDeque<(u32, u64, Option<u64>)>,
        observed_irqs: Vec<(u8, u8)>,
        observed_flags: Vec<u16>,
        run_calls: u32,
    }

    impl ScriptedRunner {
        fn new() -> Self {
            Self {
                exits: VecDeque::new(),
                observed_irqs: Vec::new(),
                observed_flags: Vec::new(),
                run_calls: 0,
            }
        }
    }

    impl VcpuRunner for ScriptedRunner {
        fn run_slice(&mut self, state: &mut VmVcpuState) -> Option<u32> {
            self.run_calls += 1;
            self.observed_irqs
                .push((state.inject_irq_pending, state.inject_irq_vector));
            self.observed_flags.push(state.flags);
            // Simulate hardware consuming a queued IRQ on VM-Entry.
            if state.inject_irq_pending != 0 {
                state.inject_irq_pending = 0;
                state.inject_irq_vector = 0;
            }
            let (reason, gpa, next_rflags) = self.exits.pop_front()?;
            state.exit_reason = reason;
            state.guest_phys_addr = gpa;
            if let Some(rf) = next_rflags {
                state.rflags = rf;
            }
            Some(reason)
        }
    }

    #[derive(Default)]
    struct RecordingForwarder {
        events: Vec<(bool, u8, u8)>,
    }

    impl PciIrqForwarder for RecordingForwarder {
        fn bind_guest_vector(&mut self, slot: u8, vector: u8) {
            self.events.push((true, slot, vector));
        }

        fn unbind_slot(&mut self, slot: u8) {
            self.events.push((false, slot, 0));
        }
    }

    #[test]
    fn runtime_executes_across_8mib_chunked_ram_and_injects_virtio_gsi_via_ioapic_lapic() {
        let mut c0 = vec![0u8; 4 * 1024 * 1024];
        let mut c1 = vec![0u8; 4 * 1024 * 1024];
        let mut chunks: [&mut [u8]; 2] = [&mut c0, &mut c1];
        let mut mem = ChunkedGuestMem::new(&mut chunks);

        let mut bus = VirtioMmioBus::new();
        let mut devices = PlatformDevices::new();

        // Program IOAPIC GSI 5 -> vector 0x35 (unmasked).
        devices
            .ioapic
            .mmio_write(0x00, 0x10 + u32::from(VIRTIO_NET_GSI) * 2);
        devices.ioapic.mmio_write(0x10, 0x35);

        // Configure VirtIO-Net RX/TX rings in chunk 1 (above 4 MiB @ 0x0041_0000 / 0x0042_0000).
        for (q, base) in [(0u32, 0x0041_0000u32), (1u32, 0x0042_0000u32)] {
            for (off, val) in [
                (0x30, q),
                (0x38, 4),
                (0x80, base),
                (0x90, base + 0x1000),
                (0xA0, base + 0x2000),
                (0x44, 1),
            ] {
                assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + off, 4, val, &mut mem));
            }
        }
        assert!(bus.mmio_write(VIRTIO_MMIO_NET_BASE + 0x70, 4, 0x04, &mut mem));

        // RX buffer at 0x0045_0000; TX buffer at 0x0044_0000 (both strictly > 4 MiB!).
        assert!(mem.write_u64(0x0041_0000, 0x0045_0000));
        assert!(mem.write_u32(0x0041_0008, 128));
        assert!(mem.write_u16(0x0041_000C, 2));
        assert!(mem.write_u16(0x0041_1002, 1));

        let tx_buf = 0x0044_0000u64;
        assert!(mem.write_bytes(tx_buf + VIRTIO_NET_HDR_LEN as u64, &[0xFF; 6]));
        assert!(mem.write_bytes(
            tx_buf + VIRTIO_NET_HDR_LEN as u64 + 12,
            &0x0806u16.to_be_bytes()
        ));
        assert!(mem.write_u64(0x0042_0000, tx_buf));
        assert!(mem.write_u32(0x0042_0008, (VIRTIO_NET_HDR_LEN + 60) as u32));
        assert!(mem.write_u16(0x0042_1002, 1));

        // Guest code in chunk 1 at GPA 0x0046_0000: `mov [0xD0000050], eax` (A3 50 00 00 D0).
        assert!(mem.write_bytes(0x0046_0000, &[0xA3, 0x50, 0x00, 0x00, 0xD0]));

        let mut vcpu = VmVcpuState::new_protected_mode(0x0046_0000, 0x0047_0000);
        vcpu.rax = 1;
        vcpu.rflags = 0x2; // IF=0 initially to exercise IRQ_WINDOW!

        let mut rt = DriverDomainRuntime::new(vcpu, bus, devices, DriverDomainReport::default());
        let mut runner = ScriptedRunner::new();
        // Step 1: EPT violation for VirtIO QueueNotify (IF=0 -> raises GSI 5 -> IRR[0x35]).
        runner
            .exits
            .push_back((EXIT_EPT_VIOLATION, VIRTIO_MMIO_NET_BASE + 0x50, None));
        // Step 2: Guest executes STI -> EXIT_INTERRUPT_WINDOW with IF=1!
        runner
            .exits
            .push_back((EXIT_INTERRUPT_WINDOW, 0, Some(0x2 | RFLAGS_IF)));
        // Step 3: Guest receives injected 0x35 and halts.
        runner.exits.push_back((EXIT_HLT, 0, None));

        let mut fwd = NoopIrqForwarder;
        let res = rt.run_slice_budget(&mut runner, &mut mem, &mut fwd, 16, 16);
        assert_eq!(
            res,
            RunSliceResult::Halted {
                next_deadline_ns: None
            }
        );
        assert_eq!(rt.report.tx_frames, 1);
        assert_eq!(rt.report.rx_frames, 1);

        // Verify step 2 requested IRQ_WINDOW while IF=0, and step 3 injected vector 0x35!
        assert_ne!(runner.observed_flags[1] & VCPU_FLAG_IRQ_WINDOW, 0);
        assert_eq!(runner.observed_irqs[1], (0, 0));
        assert_eq!(runner.observed_irqs[2], (1, 0x35));
    }

    #[test]
    fn runtime_captures_ecam_msi_binding_and_supports_clean_hlt_timer_idle_resume() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut mem = SliceGuestMem::new(&mut ram);

        let mut pci = VirtualPciBus::new();
        assert!(pci.add_device(VirtualPciDevice::new(2, 0x8086, 0x51F0)));
        let mut devices = PlatformDevices::with_pci_bus(pci);

        // Arm LAPIC One-Shot timer: div=1, vector 0xEC, initial count = 500 (500 ns).
        devices.lapic.mmio_write(0x3E0, 0x0B);
        devices.lapic.mmio_write(0x320, 0x0000_00EC);
        devices.lapic.mmio_write(0x380, 500);

        // Guest code at 0x1000:
        // 1) `66 C7 07 41 40`    : mov word ptr [edi], 0x4041  (ECAM MSI data = 0x41)
        // 2) `66 C7 07 81 00`    : mov word ptr [edi], 0x0081  (ECAM MSI enable = 1)
        // 3) `F4`                : hlt                         (at 0x100A -> rip advances to 0x100B)
        // 4) `66 C7 07 80 00`    : mov word ptr [edi], 0x0080  (ECAM MSI disable after wake!)
        assert!(mem.write_bytes(
            0x1000,
            &[
                0x66, 0xC7, 0x07, 0x41, 0x40, // 0x1000..0x1005
                0x66, 0xC7, 0x07, 0x81, 0x00, // 0x1005..0x100A
                0xF4, // 0x100A (HLT)
                0x66, 0xC7, 0x07, 0x80, 0x00, // 0x100B..0x1010
            ]
        ));

        let mut vcpu = VmVcpuState::new_protected_mode(0x1000, 0x8000);
        vcpu.rflags = 0x2 | RFLAGS_IF;
        let mut rt = DriverDomainRuntime::new(
            vcpu,
            VirtioMmioBus::new(),
            devices,
            DriverDomainReport::default(),
        );
        let mut fwd = RecordingForwarder::default();
        let mut runner = ScriptedRunner::new();

        let ecam_slot2 = PCI_ECAM_BASE + (2u64 << 15);
        runner
            .exits
            .push_back((EXIT_EPT_VIOLATION, ecam_slot2 + 0x5C, None));
        runner
            .exits
            .push_back((EXIT_EPT_VIOLATION, ecam_slot2 + 0x52, None));
        runner.exits.push_back((EXIT_HLT, 0, None));

        let r1 = rt.run_slice_budget(&mut runner, &mut mem, &mut fwd, 16, 16);
        assert_eq!(
            r1,
            RunSliceResult::Halted {
                next_deadline_ns: Some(500)
            }
        );
        assert!(rt.halted);
        assert_eq!(rt.vcpu.rip, 0x100B);
        assert_eq!(fwd.events, [(true, 2, 0x41)]);

        // Stepping while still halted before timer expires must NOT invoke VM-Run.
        let calls_before = runner.run_calls;
        rt.tick_timers(200, 200);
        assert_eq!(
            rt.step_once(&mut runner, &mut mem, &mut fwd),
            StepOutcome::Halted {
                next_deadline_ns: Some(300)
            }
        );
        assert_eq!(runner.run_calls, calls_before);

        // Advance remaining 300 ns -> LAPIC timer expires -> wakes cleanly and injects 0xEC!
        rt.tick_timers(300, 500);
        runner
            .exits
            .push_back((EXIT_EPT_VIOLATION, ecam_slot2 + 0x52, None));
        runner.exits.push_back((EXIT_HLT, 0, None));

        let r2 = rt.run_slice_budget(&mut runner, &mut mem, &mut fwd, 16, 16);
        assert_eq!(
            r2,
            RunSliceResult::Halted {
                next_deadline_ns: None
            }
        );
        assert_eq!(runner.observed_irqs[calls_before as usize], (1, 0xEC));
        assert_eq!(rt.vcpu.rip, 0x1011);
        assert_eq!(fwd.events, [(true, 2, 0x41), (false, 2, 0)]);
    }

    #[test]
    fn cr_access_emulation_strips_vmxe_updates_lma_and_handles_clts() {
        let mut vcpu = VmVcpuState::new_protected_mode(0x10027E, 0x9000);
        vcpu.efer = 1 << 8; // LME
        vcpu.cr0 = (1 << 0) | (1 << 3); // PE | TS
        vcpu.rax = (1 << 5) | (1 << 13); // PAE | VMXE
        vcpu.exit_qualification = 4; // MOV to CR4 from RAX
        vcpu.exit_instr_len = 3;
        handle_cr_access(&mut vcpu);
        assert_eq!(vcpu.cr4, 1 << 5); // VMXE stripped
        assert_eq!(vcpu.rip, 0x100281);

        // MOV to CR0 with PG=1 while EFER.LME=1 latches EFER.LMA.
        vcpu.rax = (1 << 0) | (1 << 31);
        vcpu.exit_qualification = 0; // MOV to CR0 from RAX
        handle_cr_access(&mut vcpu);
        assert_ne!(vcpu.efer & (1 << 10), 0);

        // CLTS clears CR0.TS (bit 3).
        vcpu.cr0 |= 1 << 3;
        vcpu.exit_qualification = 2 << 4;
        handle_cr_access(&mut vcpu);
        assert_eq!(vcpu.cr0 & (1 << 3), 0);
    }

    #[test]
    fn runtime_dd_ctrl_end_to_end_ready_scans_ping_pong_and_graceful_shutdown() {
        use crate::{
            dd_ctrl::{DdCtrlFrame, DdCtrlStream},
            virtio_mmio::{VIRTIO_CONSOLE_GSI, VIRTIO_MMIO_CONSOLE_BASE},
        };

        let mut ram = vec![0u8; 0x8_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut bus = VirtioMmioBus::new();
        let mut devices = PlatformDevices::new();

        // Program IOAPIC GSI 6 (virtio-console) -> vector 0x36 (unmasked).
        devices
            .ioapic
            .mmio_write(0x00, 0x10 + u32::from(VIRTIO_CONSOLE_GSI) * 2);
        devices.ioapic.mmio_write(0x10, 0x36);

        // Configure virtio-console Queue 0 (RX @ 0x1_0000) and Queue 1 (TX @ 0x2_0000), size=8.
        let cb = VIRTIO_MMIO_CONSOLE_BASE;
        for (q, base) in [(0u32, 0x1_0000u32), (1u32, 0x2_0000u32)] {
            for (off, val) in [
                (0x30, q),
                (0x38, 8),
                (0x80, base),
                (0x90, base + 0x1000),
                (0xA0, base + 0x2000),
                (0x44, 1),
            ] {
                assert!(bus.mmio_write(cb + off, 4, val, &mut mem));
            }
        }
        assert!(bus.mmio_write(cb + 0x70, 4, 0x04, &mut mem));

        // Pre-populate 4 writable 512-byte RX descriptors on Queue 0.
        for i in 0..4u64 {
            let d = 0x1_0000 + i * 16;
            let buf = 0x3_0000 + i * 512;
            assert!(mem.write_u64(d, buf));
            assert!(mem.write_u32(d + 8, 512));
            assert!(mem.write_u16(d + 12, 2)); // VIRTQ_DESC_F_WRITE
            assert!(mem.write_u16(0x1_1004 + i * 2, i as u16));
        }
        assert!(mem.write_u16(0x1_1002, 4));

        // Helper to push guest TX bytes on Queue 1 (slot `idx`).
        let push_guest_tx = |mem: &mut SliceGuestMem<'_>, idx: u16, bytes: &[u8]| {
            let slot = u64::from(idx % 8);
            let buf = 0x4_0000 + slot * 1024;
            assert!(mem.write_bytes(buf, bytes));
            let d = 0x2_0000 + slot * 16;
            assert!(mem.write_u64(d, buf));
            assert!(mem.write_u32(d + 8, bytes.len() as u32));
            assert!(mem.write_u16(d + 12, 0));
            assert!(mem.write_u16(0x2_1004 + slot * 2, slot as u16));
            assert!(mem.write_u16(0x2_1002, idx + 1));
        };

        // Guest code at 0x0_1000: two `mov [0xD0001050], eax` (A3 50 10 00 D0) notifies + HLT.
        assert!(mem.write_bytes(
            0x1000,
            &[
                0xA3, 0x50, 0x10, 0x00, 0xD0, // notify #1 (EventReady)
                0xA3, 0x50, 0x10, 0x00, 0xD0, // notify #2 (responses + Ping)
                0xF4, // HLT
            ]
        ));

        let ready_frame = encode_frame(
            1,
            &DdCtrlMsg::EventReady(DdAgentInfo {
                kernel_ver: String::from("6.12.15-rustic"),
                pci_count: 2,
                has_net: true,
                has_bt: true,
                has_blk: true,
                has_audio: true,
                has_input: true,
                ..DdAgentInfo::default()
            }),
        );
        push_guest_tx(&mut mem, 0, &ready_frame);

        let mut vcpu = VmVcpuState::new_protected_mode(0x1000, 0x8000);
        vcpu.rax = 1; // Queue 1 notify
        vcpu.rflags = 0x2 | RFLAGS_IF;

        let mut rt = DriverDomainRuntime::new(vcpu, bus, devices, DriverDomainReport::default());
        let mut runner = ScriptedRunner::new();
        let mut fwd = NoopIrqForwarder;

        // Step 1: Guest notifies TX Q1 with EventReady -> host queues 6 reqs into RX Q0 + raises GSI 6!
        runner
            .exits
            .push_back((EXIT_EPT_VIOLATION, cb + 0x50, None));
        assert_eq!(
            rt.step_once(&mut runner, &mut mem, &mut fwd),
            StepOutcome::Continue
        );
        assert!(rt.dd_agent_ready);
        assert!(rt.report.dd_agent_ready);
        assert_eq!(rt.report.dd_kernel_ver, "6.12.15-rustic");
        assert_eq!(rt.dd_agent_info.pci_count, 2);
        assert!(rt.bus.console_irq_pending());

        // Inspect RX Queue 0 buffer 0 -> must contain all 6 auto-queued initial requests!
        assert_eq!(mem.read_u16(0x1_2002), Some(1));
        let rx0_len = mem.read_u32(0x1_2008).unwrap() as usize;
        let mut rx0 = vec![0u8; rx0_len];
        assert!(mem.read_bytes(0x3_0000, &mut rx0));
        let mut guest_rx = DdCtrlStream::new();
        guest_rx.push_bytes(&rx0);
        let mut initial_msgs = Vec::new();
        while let Some(f) = guest_rx.pop_frame() {
            initial_msgs.push(f);
        }
        assert_eq!(
            initial_msgs,
            vec![
                DdCtrlFrame {
                    seq: 1,
                    msg: DdCtrlMsg::HealthReq
                },
                DdCtrlFrame {
                    seq: 2,
                    msg: DdCtrlMsg::PciListReq
                },
                DdCtrlFrame {
                    seq: 3,
                    msg: DdCtrlMsg::BlockListReq
                },
                DdCtrlFrame {
                    seq: 4,
                    msg: DdCtrlMsg::AudioListReq
                },
                DdCtrlFrame {
                    seq: 5,
                    msg: DdCtrlMsg::InputListReq
                },
                DdCtrlFrame {
                    seq: 6,
                    msg: DdCtrlMsg::NetScanReq
                },
                DdCtrlFrame {
                    seq: 7,
                    msg: DdCtrlMsg::BtScanReq
                },
            ]
        );

        // Acknowledge console IRQ & LAPIC EOI before next exchange.
        assert!(rt.bus.mmio_write(cb + 0x64, 4, 1, &mut mem));

        // Step 2: Guest sends HealthResp, PciListResp, BlockListResp, AudioListResp, InputListResp,
        // NetScanResp, BtScanResp, and Ping(seq=0xBEEF_0042) in one batched TX buffer!
        let mut batch = Vec::new();
        for (seq, msg) in [
            (
                10u32,
                DdCtrlMsg::HealthResp(DdAgentInfo {
                    kernel_ver: String::from("6.12.15-rustic"),
                    uptime_ms: 1500,
                    modules_loaded: 7,
                    links: String::from("eth0,wlan0"),
                    mem_free_kb: 48_000,
                    ..DdAgentInfo::default()
                }),
            ),
            (
                11,
                DdCtrlMsg::PciListResp(String::from("0000:00:02.0 8086:51f0 028000 iwlwifi")),
            ),
            (
                12,
                DdCtrlMsg::BlockListResp(String::from("nvme0n1\t1000\t512\tNVMe")),
            ),
            (
                13,
                DdCtrlMsg::AudioListResp(String::from("0\tsof-hda\tsnd_sof_pci")),
            ),
            (
                14,
                DdCtrlMsg::InputListResp(String::from("event0\tKeyboard\tisa0060")),
            ),
            (
                15,
                DdCtrlMsg::NetScanResp(String::from(
                    "RusticWiFi\t02:52:55:53:05:01\t36\t-45\tWPA3-SAE",
                )),
            ),
            (
                16,
                DdCtrlMsg::BtScanResp(String::from("AA:BB:CC:DD:EE:FF\tAirPods\t-50")),
            ),
            (
                17,
                DdCtrlMsg::NetConnectResp {
                    ok: false,
                    detail: String::from("wpa_exited:auth_failed"),
                },
            ),
            (0xBEEF_0042, DdCtrlMsg::Ping),
        ] {
            batch.extend_from_slice(&encode_frame(seq, &msg));
        }
        push_guest_tx(&mut mem, 1, &batch);

        // Step 2 enters vCPU (injecting GSI 6 vector 0x36 from Step 1!) and notifies TX Q1.
        runner
            .exits
            .push_back((EXIT_EPT_VIOLATION, cb + 0x50, None));
        // Step 3 enters vCPU (injecting GSI 6 vector 0x36 for Pong!) and halts.
        runner.exits.push_back((EXIT_HLT, 0, None));

        // Issue LAPIC EOI after step 2's IRQ injection would be done by guest ISR; clear ISR
        // between steps so step 3 can also deliver the new vector 0x36.
        assert_eq!(
            rt.step_once(&mut runner, &mut mem, &mut fwd),
            StepOutcome::Continue
        );
        assert_eq!(runner.observed_irqs[1], (1, 0x36));
        rt.devices.lapic.eoi();

        assert_eq!(
            rt.step_once(&mut runner, &mut mem, &mut fwd),
            StepOutcome::Halted {
                next_deadline_ns: None
            }
        );
        assert_eq!(runner.observed_irqs[2], (1, 0x36));
        rt.devices.lapic.eoi();

        // Verify all runtime fields and DriverDomainReport updates!
        assert_eq!(rt.dd_agent_info.uptime_ms, 1500);
        assert_eq!(rt.dd_agent_info.modules_loaded, 7);
        assert_eq!(rt.dd_agent_info.links, "eth0,wlan0");
        assert_eq!(rt.dd_agent_info.mem_free_kb, 48_000);
        assert_eq!(rt.dd_agent_info.pci_count, 2); // preserved from EventReady
        assert_eq!(rt.dd_pci_list, "0000:00:02.0 8086:51f0 028000 iwlwifi");
        assert_eq!(rt.dd_block_list, "nvme0n1\t1000\t512\tNVMe");
        assert_eq!(rt.dd_audio_list, "0\tsof-hda\tsnd_sof_pci");
        assert_eq!(rt.dd_input_list, "event0\tKeyboard\tisa0060");
        assert_eq!(rt.report.audio_streams, 1);
        assert_eq!(rt.report.input_devices, 1);
        assert_eq!(
            rt.report.networks_encoded,
            "RusticWiFi\t02:52:55:53:05:01\t36\t-45\tWPA3-SAE"
        );
        assert_eq!(
            rt.report.bt_devices_encoded,
            "AA:BB:CC:DD:EE:FF\tAirPods\t-50"
        );
        assert!(rt.report.bt_enabled);
        assert_eq!(rt.report.bt_backend, "dd-ctrl-hci");
        assert_eq!(rt.wifi_connect_seq, 1);
        assert!(!rt.wifi_connect_ok);
        assert_eq!(rt.wifi_connect_detail, "wpa_exited:auth_failed");

        // Verify RX Queue 0 descriptor 1 holds Pong with exact matching seq 0xBEEF_0042!
        assert_eq!(mem.read_u16(0x1_2002), Some(2));
        let rx1_len = mem.read_u32(0x1_2010).unwrap() as usize;
        let mut rx1 = vec![0u8; rx1_len];
        assert!(mem.read_bytes(0x3_0200, &mut rx1));
        guest_rx.push_bytes(&rx1);
        assert_eq!(
            guest_rx.pop_frame(),
            Some(DdCtrlFrame {
                seq: 0xBEEF_0042,
                msg: DdCtrlMsg::Pong,
            })
        );

        // Step 4: Graceful shutdown wakes the halted guest via GSI 6 and delivers ShutdownReq!
        assert!(rt.halted);
        runner.exits.push_back((EXIT_HLT, 0, None));
        let shut_res = rt.request_graceful_shutdown(&mut runner, &mut mem, &mut fwd, 64);
        assert_eq!(
            shut_res,
            RunSliceResult::Halted {
                next_deadline_ns: None
            }
        );
        assert_eq!(runner.observed_irqs[3], (1, 0x36));
        assert_eq!(mem.read_u16(0x1_2002), Some(3));
        let rx2_len = mem.read_u32(0x1_2018).unwrap() as usize;
        let mut rx2 = vec![0u8; rx2_len];
        assert!(mem.read_bytes(0x3_0400, &mut rx2));
        guest_rx.push_bytes(&rx2);
        assert_eq!(
            guest_rx.pop_frame(),
            Some(DdCtrlFrame {
                seq: 8,
                msg: DdCtrlMsg::ShutdownReq,
            })
        );
    }

    #[test]
    fn runtime_updates_live_bt_status_and_bdaddr_when_hci0_arrives_async() {
        let mut ram = vec![0u8; 0x1_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut rt = DriverDomainRuntime::new(
            VmVcpuState::new_protected_mode(0x1000, 0x8000),
            VirtioMmioBus::new(),
            PlatformDevices::new(),
            DriverDomainReport::default(),
        );
        let mut info = DdAgentInfo {
            kernel_ver: String::from("6.12.21-rustic"),
            ..DdAgentInfo::default()
        };
        // Boot-time EventReady without BT + empty BtScanResp keeps honest hci-standby.
        rt.dd_ctrl
            .push_bytes(&encode_frame(1, &DdCtrlMsg::EventReady(info.clone())));
        rt.dd_ctrl
            .push_bytes(&encode_frame(2, &DdCtrlMsg::BtScanResp(String::new())));
        rt.pump_dataplane(&mut mem);
        rt.sync_report_snapshot();
        assert!(!rt.report.bt_enabled);
        assert_eq!(rt.report.bt_backend, "hci-standby");
        assert_eq!(rt.report.bt_controller_addr, "00:00:00:00:00:00");

        // Async hci0 bring-up: updated EventReady(bt=1) + HCI Read_BD_ADDR complete (LSB-first).
        info.has_bt = true;
        rt.dd_ctrl
            .push_bytes(&encode_frame(3, &DdCtrlMsg::EventReady(info)));
        let evt = vec![
            0x04, 0x0E, 0x0A, 0x01, 0x09, 0x10, 0x00, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
        ];
        rt.dd_ctrl
            .push_bytes(&encode_frame(4, &DdCtrlMsg::BtHciRx(evt)));
        rt.pump_dataplane(&mut mem);
        rt.sync_report_snapshot();
        assert!(rt.report.bt_enabled);
        assert_eq!(rt.report.bt_backend, "dd-ctrl-hci");
        assert_eq!(rt.report.bt_controller_addr, "11:22:33:44:55:66");
        assert_eq!(rt.report.bt_hci_events, 1);
    }
}
