// SPDX-License-Identifier: Apache-2.0
//! Ring-3 `INPUT_OP_*` IPC server bridging `compositor` onto the isolated Linux
//! Input Driver-Domain VM over `DD-CTRL v1` and `VirtioMmioInput` (`M99`).
//!
//! Wire parity matches `apps/virtio-input-drv/src/protocol.rs` byte-for-byte.

use crate::{
    dd_ctrl::{DdCtrlMsg, DdInputDevice},
    guest_mem::GuestMem,
    runtime::{DriverDomainRuntime, PciIrqForwarder, RunSliceResult},
    vmm::VcpuRunner,
};

/// Locked `INPUT_OP_*` wire opcodes matching `apps/virtio-input-drv/src/protocol.rs`.
pub const INPUT_OP_INFO: u64 = 2;
pub const INPUT_OP_POLL: u64 = 3;
pub const INPUT_OP_EXIT: u64 = 4;

/// Locked `INPUT_STATUS_*` wire status codes returned in `reply[0]`.
pub const INPUT_STATUS_OK: u64 = 0;
pub const INPUT_STATUS_INVALID: u64 = 1;

/// Maximum packed events returned in one `INPUT_OP_POLL` 64-byte IPC reply.
pub const MAX_POLL_EVENTS: usize = 6;

const DEFAULT_INFO_PUMP_ROUNDS: u32 = 4;
const DEFAULT_POLL_PUMP_ROUNDS: u32 = 1;
const DEFAULT_SLICE_STEPS: u32 = 256;
const DEFAULT_SLICE_EXT_INTR: u32 = 64;

const fn status_reply(status: u64) -> [u64; 8] {
    [status, 0, 0, 0, 0, 0, 0, 0]
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

/// Classifies discovered guest evdev devices into `(total, keyboards, pointers)`.
pub fn classify_input_devices(devs: &[DdInputDevice]) -> (u64, u64, u64) {
    let mut kbds = 0u64;
    let mut ptrs = 0u64;
    for d in devs {
        let is_kbd = contains_ascii_ci(&d.name, "keyboard")
            || contains_ascii_ci(&d.name, "kbd")
            || contains_ascii_ci(&d.name, "keypad");
        if is_kbd {
            kbds += 1;
        } else {
            ptrs += 1;
        }
    }
    (devs.len() as u64, kbds, ptrs)
}

/// Outcome of dispatching one `[u64; 8]` `INPUT_OP_*` request against [`InputIpcCore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputDispatchOutcome {
    pub words: [u64; 8],
    pub injected_guest_work: bool,
    pub vm_stopped: bool,
}

/// Pure host-testable core for the `INPUT_OP_*` IPC server bridged over `DD-CTRL v1` & VirtIO-Input.
#[derive(Clone, Copy, Debug)]
pub struct InputIpcCore {
    info_pump_rounds: u32,
    poll_pump_rounds: u32,
    slice_steps: u32,
    slice_ext_intr: u32,
}

impl Default for InputIpcCore {
    fn default() -> Self {
        Self::new()
    }
}

impl InputIpcCore {
    pub const fn new() -> Self {
        Self {
            info_pump_rounds: DEFAULT_INFO_PUMP_ROUNDS,
            poll_pump_rounds: DEFAULT_POLL_PUMP_ROUNDS,
            slice_steps: DEFAULT_SLICE_STEPS,
            slice_ext_intr: DEFAULT_SLICE_EXT_INTR,
        }
    }

    pub const fn with_budgets(
        info_pump_rounds: u32,
        poll_pump_rounds: u32,
        slice_steps: u32,
        slice_ext_intr: u32,
    ) -> Self {
        Self {
            info_pump_rounds,
            poll_pump_rounds,
            slice_steps,
            slice_ext_intr,
        }
    }

    fn device_counts(rt: &DriverDomainRuntime) -> (u64, u64, u64) {
        if !rt.dd_input_devices.is_empty() {
            classify_input_devices(&rt.dd_input_devices)
        } else if !rt.report.input_pci.is_empty() && rt.report.input_pci != "none" {
            (1, 0, 1)
        } else {
            (0, 0, 0)
        }
    }

    /// Dispatches one `[u64; 8]` `INPUT_OP_*` request (`INFO`, `POLL`, `EXIT`).
    pub fn dispatch_input_request<F: PciIrqForwarder>(
        &mut self,
        words: [u64; 8],
        rt: &mut DriverDomainRuntime,
        mem: &mut dyn GuestMem,
        runner: &mut impl VcpuRunner,
        forwarder: &mut F,
        on_halted_wait: &mut impl FnMut(&mut DriverDomainRuntime, &mut F, Option<u64>) -> bool,
    ) -> InputDispatchOutcome {
        if words[1..].iter().any(|&w| w != 0) {
            return InputDispatchOutcome {
                words: status_reply(INPUT_STATUS_INVALID),
                injected_guest_work: false,
                vm_stopped: false,
            };
        }

        match words[0] {
            INPUT_OP_INFO => {
                let mut injected = false;
                let mut vm_stopped = false;
                if rt.dd_input_devices.is_empty() && rt.dd_agent_ready {
                    let prev_gen = rt.dd_input_list_gen;
                    let _ = rt.send_dd_ctrl(&DdCtrlMsg::InputListReq);
                    rt.pump_dataplane(mem);
                    rt.halted = false;
                    injected = true;
                    for _ in 0..self.info_pump_rounds {
                        if rt.dd_input_list_gen != prev_gen {
                            break;
                        }
                        match rt.run_slice_budget(
                            runner,
                            mem,
                            forwarder,
                            self.slice_steps,
                            self.slice_ext_intr,
                        ) {
                            RunSliceResult::Stopped => {
                                vm_stopped = true;
                                break;
                            }
                            RunSliceResult::Halted { next_deadline_ns } => {
                                rt.pump_dataplane(mem);
                                if rt.dd_input_list_gen != prev_gen
                                    || !on_halted_wait(rt, forwarder, next_deadline_ns)
                                {
                                    break;
                                }
                            }
                            RunSliceResult::BudgetExhausted => rt.pump_dataplane(mem),
                        }
                    }
                }
                let (total, kbds, ptrs) = Self::device_counts(rt);
                InputDispatchOutcome {
                    words: [INPUT_STATUS_OK, total, kbds, ptrs, 0, 0, 0, 0],
                    injected_guest_work: injected,
                    vm_stopped,
                }
            }
            INPUT_OP_POLL => {
                rt.pump_dataplane(mem);
                let mut injected = false;
                let mut vm_stopped = false;
                if rt.input_events.is_empty()
                    && rt.dd_agent_ready
                    && (!rt.dd_input_devices.is_empty() || rt.dd_agent_info.has_input)
                {
                    let _ = rt.send_dd_ctrl(&DdCtrlMsg::InputPollReq);
                    rt.pump_dataplane(mem);
                    rt.halted = false;
                    injected = true;
                    for _ in 0..self.poll_pump_rounds {
                        if !rt.input_events.is_empty() {
                            break;
                        }
                        match rt.run_slice_budget(
                            runner,
                            mem,
                            forwarder,
                            self.slice_steps,
                            self.slice_ext_intr,
                        ) {
                            RunSliceResult::Stopped => {
                                vm_stopped = true;
                                break;
                            }
                            RunSliceResult::Halted { next_deadline_ns } => {
                                rt.pump_dataplane(mem);
                                if !rt.input_events.is_empty()
                                    || !on_halted_wait(rt, forwarder, next_deadline_ns)
                                {
                                    break;
                                }
                            }
                            RunSliceResult::BudgetExhausted => rt.pump_dataplane(mem),
                        }
                    }
                }
                let drained = rt.pop_input_events(MAX_POLL_EVENTS);
                let mut out = [0u64; 8];
                out[0] = INPUT_STATUS_OK;
                out[1] = drained.len() as u64;
                for (slot, ev) in out[2..2 + drained.len()].iter_mut().zip(drained.iter()) {
                    *slot = ev.pack_u64();
                }
                InputDispatchOutcome {
                    words: out,
                    injected_guest_work: injected,
                    vm_stopped,
                }
            }
            INPUT_OP_EXIT => {
                rt.clear_input_events();
                InputDispatchOutcome {
                    words: status_reply(INPUT_STATUS_OK),
                    injected_guest_work: false,
                    vm_stopped: false,
                }
            }
            _ => InputDispatchOutcome {
                words: status_reply(INPUT_STATUS_INVALID),
                injected_guest_work: false,
                vm_stopped: false,
            },
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::ipc_reply::{OutboundReplyQueue, ReplyDelivery, try_send_endpoint};
    use crate::vmm::guest_hw::HardwareIrqForwarder;
    use alloc::vec::Vec;
    use rustic_sdk::{
        Error,
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::Endpoint,
        runtime as sdk_runtime, time,
    };

    /// Result of polling `input_ep` during one iteration of the persistent VMM loop.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct InputPollResult {
        pub injected_guest_work: bool,
        pub vm_stopped: bool,
    }

    /// Ring-3 non-blocking `INPUT_OP_*` IPC server bound to `input_ep`.
    pub struct GuestInputIpcServer {
        endpoint: Option<Endpoint>,
        core: InputIpcCore,
        outbound: OutboundReplyQueue,
    }

    impl GuestInputIpcServer {
        pub fn new(endpoint: Option<Endpoint>) -> Self {
            Self {
                endpoint,
                core: InputIpcCore::new(),
                outbound: OutboundReplyQueue::new(),
            }
        }

        pub fn attach_endpoint(&mut self, endpoint: Endpoint) {
            self.close();
            self.endpoint = Some(endpoint);
        }

        pub fn token(&self) -> Option<u64> {
            self.endpoint.as_ref().map(Endpoint::token)
        }

        pub fn pending_remaining_ticks(&self) -> Option<u64> {
            self.outbound.pending_remaining_ticks()
        }

        fn flush_outbound(&mut self, now_tick: u64) {
            let closed = if let Some(ep) = self.endpoint.as_ref() {
                self.outbound
                    .flush(now_tick, |c, w| try_send_endpoint(ep, c, w))
                    == ReplyDelivery::PeerClosed
            } else {
                false
            };
            if closed {
                self.close();
            }
        }

        fn deliver_reply(&mut self, corr: u64, words: [u64; 8], now_tick: u64) {
            let closed = if let Some(ep) = self.endpoint.as_ref() {
                self.outbound
                    .send_or_queue(corr, words, now_tick, |c, w| try_send_endpoint(ep, c, w))
                    == ReplyDelivery::PeerClosed
            } else {
                false
            };
            if closed {
                self.close();
            }
        }

        pub(crate) fn poll_requests(
            &mut self,
            rt: &mut DriverDomainRuntime,
            mem: &mut dyn GuestMem,
            runner: &mut impl VcpuRunner,
            forwarder: &mut HardwareIrqForwarder<'_>,
        ) -> InputPollResult {
            self.flush_outbound(sdk_runtime::clock());
            let mut result = InputPollResult::default();
            let mut wait_tokens = Vec::with_capacity(4);
            let mut last_ns = time::monotonic_ns();

            loop {
                let msg = {
                    let Some(ep) = self.endpoint.as_ref() else {
                        break;
                    };
                    match ep.receive() {
                        Ok(m) => m,
                        Err(Error::Ipc(ipc_abi::Error::WouldBlock)) => break,
                        Err(_) => {
                            self.close();
                            break;
                        }
                    }
                };
                let corr = msg.correlation();
                let Ok(words) = rt_abi::decode(msg.payload()) else {
                    self.deliver_reply(
                        corr,
                        status_reply(INPUT_STATUS_INVALID),
                        sdk_runtime::clock(),
                    );
                    continue;
                };

                let is_poll = words[0] == INPUT_OP_POLL;
                let mut wait_hw = |rt_ref: &mut DriverDomainRuntime,
                                   fwd_ref: &mut HardwareIrqForwarder<'_>,
                                   _next_ns: Option<u64>| {
                    if is_poll {
                        // Never sleep compositor on an empty INPUT_OP_POLL.
                        return false;
                    }
                    wait_tokens.clear();
                    fwd_ref.append_wait_tokens(&mut wait_tokens);
                    let _ = sdk_runtime::wait_set(&wait_tokens, 1);
                    let now_ns = time::monotonic_ns();
                    let delta_ns = now_ns.saturating_sub(last_ns);
                    last_ns = now_ns;
                    rt_ref.tick_timers(delta_ns, now_ns);
                    if fwd_ref.poll_hardware_wakeup() || rt_ref.inject_pending_lapic_irq() {
                        rt_ref.halted = false;
                    }
                    true
                };

                let out = self.core.dispatch_input_request(
                    words,
                    rt,
                    mem,
                    runner,
                    forwarder,
                    &mut wait_hw,
                );
                if out.injected_guest_work {
                    result.injected_guest_work = true;
                }
                if out.vm_stopped {
                    result.vm_stopped = true;
                }
                self.deliver_reply(corr, out.words, sdk_runtime::clock());
                if result.vm_stopped {
                    break;
                }
            }
            result
        }

        pub fn close(&mut self) {
            self.outbound.clear();
            if let Some(ep) = self.endpoint.take() {
                let _ = ep.close();
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::{GuestInputIpcServer, InputPollResult};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dd_ctrl::{DdCtrlStream, DdInputEvent, encode_frame},
        devices::PlatformDevices,
        guest_mem::SliceGuestMem,
        protocol::DriverDomainReport,
        runtime::NoopIrqForwarder,
        virtio_mmio::VirtioMmioBus,
    };
    use alloc::{string::String, vec};
    use rustic_sdk::vm::{EXIT_HLT, VmVcpuState};

    struct HaltingVcpu;
    impl VcpuRunner for HaltingVcpu {
        fn run_slice(&mut self, state: &mut VmVcpuState) -> Option<u32> {
            state.exit_reason = EXIT_HLT;
            state.exit_instr_len = 0;
            Some(EXIT_HLT)
        }
    }

    #[test]
    fn input_ipc_info_poll_fifo_packing_and_exit_lifecycle() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut rt = DriverDomainRuntime::new(
            VmVcpuState::new_protected_mode(0x1000, 0x3000),
            VirtioMmioBus::new(),
            PlatformDevices::new(),
            DriverDomainReport::default(),
        );
        let mut core = InputIpcCore::with_budgets(4, 2, 8, 8);
        let mut fwd = NoopIrqForwarder;
        let mut vcpu = HaltingVcpu;
        let mut idle =
            |_: &mut DriverDomainRuntime, _: &mut NoopIrqForwarder, _: Option<u64>| false;

        // 1. With no devices and no passthrough, INPUT_OP_INFO reports device_count == 0.
        {
            let mut mem = SliceGuestMem::new(&mut ram);
            let out = core.dispatch_input_request(
                [INPUT_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                &mut vcpu,
                &mut fwd,
                &mut idle,
            );
            assert_eq!(out.words, [INPUT_STATUS_OK, 0, 0, 0, 0, 0, 0, 0]);
        }

        // 2. Discover keyboard + touchpad via DD-CTRL InputListResp.
        rt.dd_agent_ready = true;
        rt.dd_ctrl.push_bytes(&encode_frame(
            1,
            &DdCtrlMsg::InputListResp(String::from(
                "event0\tAT Translated Set 2 Keyboard\tisa0060/serio0/input0\n\
                 event1\tELAN1200 Touchpad\ti2c-ELAN1200:00\n",
            )),
        ));
        {
            let mut mem = SliceGuestMem::new(&mut ram);
            rt.pump_dataplane(&mut mem);
            let info = core.dispatch_input_request(
                [INPUT_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                &mut vcpu,
                &mut fwd,
                &mut idle,
            );
            assert_eq!(info.words, [INPUT_STATUS_OK, 2, 1, 1, 0, 0, 0, 0]);
        }

        // 3. Push 8 events via DD-CTRL InputEventsPush -> first POLL drains 6, second drains 2.
        let batch: alloc::vec::Vec<DdInputEvent> = (0..8u16)
            .map(|i| DdInputEvent::new(1, 30 + i, u32::from(i & 1)))
            .collect();
        rt.dd_ctrl
            .push_bytes(&encode_frame(2, &DdCtrlMsg::InputEventsPush(batch.clone())));
        {
            let mut mem = SliceGuestMem::new(&mut ram);
            let p1 = core.dispatch_input_request(
                [INPUT_OP_POLL, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                &mut vcpu,
                &mut fwd,
                &mut idle,
            );
            assert_eq!(p1.words[0], INPUT_STATUS_OK);
            assert_eq!(p1.words[1], 6);
            for (i, expected) in batch.iter().enumerate().take(6) {
                assert_eq!(DdInputEvent::unpack_u64(p1.words[2 + i]), *expected);
            }

            let p2 = core.dispatch_input_request(
                [INPUT_OP_POLL, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                &mut vcpu,
                &mut fwd,
                &mut idle,
            );
            assert_eq!(p2.words[0], INPUT_STATUS_OK);
            assert_eq!(p2.words[1], 2);
            assert_eq!(DdInputEvent::unpack_u64(p2.words[2]), batch[6]);
            assert_eq!(DdInputEvent::unpack_u64(p2.words[3]), batch[7]);
            assert_eq!(p2.words[4..], [0, 0, 0, 0]);
        }

        // 4. Empty queue triggers InputPollReq -> guest responds with InputEventsPush!
        {
            let mut mem = SliceGuestMem::new(&mut ram);
            let mut host_rx = DdCtrlStream::new();
            let mut on_wait =
                |r: &mut DriverDomainRuntime, _: &mut NoopIrqForwarder, _: Option<u64>| {
                    let tx = r.bus.console.take_rx_pending_for_test();
                    if tx.is_empty() {
                        return false;
                    }
                    host_rx.push_bytes(&tx);
                    while let Some(f) = host_rx.pop_frame() {
                        if f.msg == DdCtrlMsg::InputPollReq {
                            let push = DdCtrlMsg::InputEventsPush(vec![DdInputEvent::new(
                                2,
                                0,
                                (-7i32) as u32,
                            )]);
                            r.dd_ctrl.push_bytes(&encode_frame(f.seq, &push));
                            return true;
                        }
                    }
                    false
                };
            let p3 = core.dispatch_input_request(
                [INPUT_OP_POLL, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                &mut vcpu,
                &mut fwd,
                &mut on_wait,
            );
            assert_eq!(p3.words[0], INPUT_STATUS_OK);
            assert_eq!(p3.words[1], 1);
            assert_eq!(
                DdInputEvent::unpack_u64(p3.words[2]),
                DdInputEvent::new(2, 0, (-7i32) as u32)
            );
        }

        // 5. INPUT_OP_EXIT clears queue and returns OK; invalid args return INVALID.
        rt.push_input_event(DdInputEvent::new(1, 1, 1));
        {
            let mut mem = SliceGuestMem::new(&mut ram);
            let exit = core.dispatch_input_request(
                [INPUT_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                &mut vcpu,
                &mut fwd,
                &mut idle,
            );
            assert_eq!(exit.words, status_reply(INPUT_STATUS_OK));
            assert!(rt.input_events.is_empty());

            let bad = core.dispatch_input_request(
                [INPUT_OP_POLL, 99, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                &mut vcpu,
                &mut fwd,
                &mut idle,
            );
            assert_eq!(bad.words, status_reply(INPUT_STATUS_INVALID));
        }
    }
}
