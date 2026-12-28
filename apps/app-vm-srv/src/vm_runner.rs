// SPDX-License-Identifier: Apache-2.0
//! Least-privilege Ring-3 App-Domain Micro-VM runner (`VM_GRANT`, zero PCIe passthrough) (`M102`).
//!
//! Boots an isolated Linux/Windows App-Domain guest using `APP_DOMAIN_CMDLINE`, exposes a
//! strictly `/home/<user>`-confined `virtio-fs` device at `0xD000_5000` (IOAPIC GSI 10),
//! bridges `APP-CTRL v1` (vsock port `5100`) to `RBus` `apps.set_state`, and bridges
//! `WL-BRIDGE v1` (vsock port `5102`) to native Aurora Forge windows via [`WaylandHostState`].

use alloc::{collections::VecDeque, string::String, vec::Vec};

use rustic_driver_vm_srv::{
    app_ctrl::{
        AppCtrlMsg, AppCtrlStream, ClipboardSync, DesktopAppEntry, GuestProcEntry, KillRequest,
        LaunchRequest, ReadyInfo, encode_frame as encode_app_ctrl,
    },
    devices::PlatformDevices,
    guest_mem::GuestMem,
    mmio_decode::handle_platform_mmio_exit,
    virtio_fs::{DEFAULT_FS_TAG, VIRTIO_MMIO_FS_BASE, VirtioFsBackend, VirtioMmioFs},
    virtio_mmio::{VIRTIO_MMIO_SLOT_SIZE, VirtioMmioBus},
    virtio_vsock::{
        VIRTIO_VSOCK_GSI, VSOCK_PORT_APP_CTRL, VSOCK_PORT_WAYLAND, VirtioMmioVsock, VsockError,
    },
    vmm::VcpuRunner,
};
use rustic_sdk::{
    rbus::{CallRequest, Value},
    vm::{
        CAP_EPT, CAP_NPT, CAP_SVM, CAP_UNRESTRICTED_GUEST, CAP_VMX, EXIT_CPUID, EXIT_CR_ACCESS,
        EXIT_EPT_VIOLATION, EXIT_EXTERNAL_INTERRUPT, EXIT_HLT, EXIT_INTERRUPT_WINDOW, EXIT_IO,
        EXIT_MSR_READ, EXIT_MSR_WRITE, EXIT_PREEMPTION_TIMER, EXIT_XSETBV, VCPU_FLAG_IRQ_WINDOW,
        VmVcpuState,
    },
};

use crate::{
    mac_domain,
    vfs_fs_backend::{gpr_mut, handle_fs_mmio_exit, validate_home_root},
    wine_domain,
    wl_bridge::{HostUiBus, WaylandHostState, WlBridgeMsg, WlBridgeStream, encode_frame},
};

pub const DEFAULT_HOME_ROOT: &str = "/home/rustic";
pub const MIN_APP_VM_RAM_MIB: u64 = 256;
pub const MAX_APP_VM_RAM_MIB: u64 = 4096;
pub const DEFAULT_APP_VM_RAM_MIB: u64 = 1024;
pub const LINUX_BZIMAGE_PATH: &str = "/var/pkg/app-domain/bzImage";
pub const LINUX_INITRD_PATH: &str = "/var/pkg/app-domain/initramfs-app.cpio.gz";
pub const WINDOWS_BZIMAGE_PATH: &str = "/var/pkg/win-domain/bzImage";
pub const WINDOWS_INITRD_PATH: &str = "/var/pkg/win-domain/initramfs-win.cpio.gz";

const RFLAGS_IF: u64 = 1 << 9;
const MAX_PENDING_TX_BYTES: usize = 256 * 1024;
const VSOCK_RECV_CHUNK: usize = 16_384;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AppDomainKind {
    #[default]
    Linux,
    Windows,
    MacOs,
}

impl AppDomainKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::MacOs => "macos",
        }
    }

    pub const fn bundle_paths(self) -> (&'static str, &'static str) {
        match self {
            Self::Linux => (LINUX_BZIMAGE_PATH, LINUX_INITRD_PATH),
            Self::Windows => (WINDOWS_BZIMAGE_PATH, WINDOWS_INITRD_PATH),
            Self::MacOs => (mac_domain::MAC_BZIMAGE_PATH, mac_domain::MAC_INITRD_PATH),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppVmArgs {
    pub home: String,
    pub domain: AppDomainKind,
    pub ram_mib: u64,
    pub vfs_ep: u64,
}

impl Default for AppVmArgs {
    fn default() -> Self {
        Self {
            home: String::from(DEFAULT_HOME_ROOT),
            domain: AppDomainKind::Linux,
            ram_mib: DEFAULT_APP_VM_RAM_MIB,
            vfs_ep: 0,
        }
    }
}

impl AppVmArgs {
    pub fn parse_strict(raw: &str) -> Result<Self, &'static str> {
        let mut args = Self::default();
        for tok in raw.split_whitespace() {
            if let Some(val) = tok.strip_prefix("home=") {
                args.home = validate_home_root(val).map_err(|_| "invalid_home_root")?;
            } else if let Some(val) = tok.strip_prefix("domain=") {
                args.domain = match val {
                    "linux" => AppDomainKind::Linux,
                    "windows" => AppDomainKind::Windows,
                    "macos" => AppDomainKind::MacOs,
                    _ => return Err("invalid_domain"),
                };
            } else if let Some(val) = tok.strip_prefix("ram_mib=") {
                let mib = val.parse::<u64>().map_err(|_| "invalid_ram_mib")?;
                args.ram_mib = mib.clamp(MIN_APP_VM_RAM_MIB, MAX_APP_VM_RAM_MIB);
            } else if let Some(val) = tok.strip_prefix("vfs_ep=") {
                args.vfs_ep = val.parse::<u64>().map_err(|_| "invalid_vfs_ep")?;
            }
        }
        Ok(args)
    }
}

pub fn decode_arg_vmo(vmo_bytes: &[u8], arg_len: u64) -> Option<String> {
    let len = usize::try_from(arg_len).ok()?;
    if len == 0 || len > vmo_bytes.len() {
        return None;
    }
    let raw = core::str::from_utf8(&vmo_bytes[..len]).ok()?.trim();
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(String::from(raw))
}

pub const fn caps_support_app_vm(caps: u64) -> bool {
    (caps & (CAP_VMX | CAP_SVM)) != 0
        && (caps & (CAP_EPT | CAP_NPT)) != 0
        && (caps & CAP_UNRESTRICTED_GUEST) != 0
}

pub(crate) fn ks(k: &str, v: &str) -> (String, Value) {
    (String::from(k), Value::Str(String::from(v)))
}
pub(crate) fn kb(k: &str, v: bool) -> (String, Value) {
    (String::from(k), Value::Bool(v))
}
pub(crate) fn ku(k: &str, v: u64) -> (String, Value) {
    (String::from(k), Value::U64(v))
}

pub(crate) fn apps_state_call(args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("apps"),
        action: String::from("set_state"),
        resource: String::from("service:apps"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

pub fn build_standby_state_request(
    vm_pid: u64,
    bundle_present: bool,
    domain: AppDomainKind,
) -> CallRequest {
    mac_domain::build_standby_state_request(vm_pid, bundle_present, domain)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostAppCommand {
    Launch {
        app_id: String,
        url: String,
        args: String,
        domain: String,
        prefix: String,
    },
    Stop {
        pid: u32,
        force: bool,
    },
    Clipboard {
        direction: String,
        text: String,
    },
    ResetPrefix {
        request_id: u64,
        prefix: String,
    },
    ResetMacPrefix {
        request_id: u64,
        prefix: String,
    },
}

pub fn parse_pending_commands(payload: &Value) -> Vec<HostAppCommand> {
    let Some(Value::List(items)) = payload.get("pending_commands") else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if let Some(cmd) = mac_domain::parse_pending_reset_item(item) {
            out.push(cmd);
            continue;
        }
        let Some(Value::Str(kind)) = item.get("kind") else {
            continue;
        };
        let gs = |k| match item.get(k) {
            Some(Value::Str(s)) => s.clone(),
            _ => String::new(),
        };
        match kind.as_str() {
            "launch" => {
                let app_id = gs("app_id");
                if !app_id.is_empty() {
                    out.push(HostAppCommand::Launch {
                        app_id,
                        url: gs("url"),
                        args: gs("args"),
                        domain: gs("domain"),
                        prefix: gs("prefix"),
                    });
                }
            }
            "stop" => {
                if let Some(Value::U64(pid)) = item.get("pid")
                    && let Ok(pid_u32) = u32::try_from(*pid)
                    && pid_u32 > 1
                {
                    let force = matches!(item.get("force"), Some(Value::Bool(true)));
                    out.push(HostAppCommand::Stop {
                        pid: pid_u32,
                        force,
                    });
                }
            }
            "clipboard" => out.push(HostAppCommand::Clipboard {
                direction: gs("direction"),
                text: gs("text"),
            }),
            _ => {}
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppVmStep {
    Continue,
    ExternalInterrupt,
    Halted { next_deadline_ns: Option<u64> },
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppVmSlice {
    Halted { next_deadline_ns: Option<u64> },
    BudgetExhausted,
    Stopped,
}

/// Pure `#![no_std]` `#![forbid(unsafe_code)]` App-Domain VM state machine (ZERO PCIe passthrough).
pub struct AppDomainVm<B: VirtioFsBackend> {
    pub vcpu: VmVcpuState,
    pub bus: VirtioMmioBus,
    pub fs: VirtioMmioFs<B>,
    pub devices: PlatformDevices,
    pub domain: AppDomainKind,
    pub wl_state: WaylandHostState,
    pub app_ctrl_stream: Option<u32>,
    pub wayland_stream: Option<u32>,
    app_ctrl_rx: AppCtrlStream,
    wl_rx: WlBridgeStream,
    pub(crate) app_ctrl_tx: VecDeque<u8>,
    wl_tx: VecDeque<u8>,
    pub ready_info: ReadyInfo,
    pub agent_ready: bool,
    pub apps: Vec<DesktopAppEntry>,
    pub procs: Vec<GuestProcEntry>,
    pub wine: wine_domain::WineVmState,
    pub mac: mac_domain::MacVmState,
    pub(crate) pending_guest_clipboard: Option<String>,
    next_ctrl_seq: u32,
    pub halted: bool,
    pub state_dirty: bool,
    pub last_exit: u32,
    pub exits_total: u64,
}

impl<B: VirtioFsBackend> AppDomainVm<B> {
    pub fn new(vcpu: VmVcpuState, fs_backend: B, home_root: &str, domain: AppDomainKind) -> Self {
        let mut bus = VirtioMmioBus::new();
        bus.set_auto_loopback_reply(false);
        bus.fs = None;
        let mut vsock = VirtioMmioVsock::new();
        let _ = vsock.listen(VSOCK_PORT_APP_CTRL);
        let _ = vsock.listen(VSOCK_PORT_WAYLAND);
        bus.enable_vsock(vsock);

        Self {
            vcpu,
            bus,
            fs: VirtioMmioFs::with_backend(fs_backend, home_root, DEFAULT_FS_TAG),
            devices: PlatformDevices::new(),
            domain,
            wl_state: WaylandHostState::new(),
            app_ctrl_stream: None,
            wayland_stream: None,
            app_ctrl_rx: AppCtrlStream::new(),
            wl_rx: WlBridgeStream::new(),
            app_ctrl_tx: VecDeque::new(),
            wl_tx: VecDeque::new(),
            ready_info: ReadyInfo::default(),
            agent_ready: false,
            apps: Vec::new(),
            procs: Vec::new(),
            wine: wine_domain::WineVmState::default(),
            mac: mac_domain::MacVmState::default(),
            pending_guest_clipboard: None,
            next_ctrl_seq: 1,
            halted: false,
            state_dirty: true,
            last_exit: 0,
            exits_total: 0,
        }
    }

    pub fn queue_app_ctrl(&mut self, msg: &AppCtrlMsg) -> u32 {
        let seq = self.next_ctrl_seq;
        self.next_ctrl_seq = self.next_ctrl_seq.wrapping_add(1).max(1);
        push_bounded(&mut self.app_ctrl_tx, &encode_app_ctrl(seq, msg));
        seq
    }

    pub fn queue_wl_frame(&mut self, frame: &[u8]) {
        push_bounded(&mut self.wl_tx, frame);
    }

    pub fn apply_pending_commands(&mut self, commands: &[HostAppCommand]) {
        for cmd in commands {
            match cmd {
                HostAppCommand::Launch {
                    app_id,
                    url,
                    args,
                    domain,
                    prefix,
                } => {
                    self.queue_app_ctrl(&AppCtrlMsg::LaunchReq(LaunchRequest {
                        app_id: app_id.clone(),
                        exec: String::new(),
                        arg: args.clone(),
                        url: url.clone(),
                        domain: if domain.is_empty() {
                            String::from(self.domain.as_str())
                        } else {
                            domain.clone()
                        },
                        prefix: mac_domain::resolve_launch_prefix(
                            domain,
                            self.domain,
                            app_id,
                            url,
                            args,
                            prefix,
                        ),
                    }));
                }
                HostAppCommand::ResetPrefix { prefix, .. } => {
                    self.queue_app_ctrl(&AppCtrlMsg::WinePrefixResetReq(prefix.clone()));
                }
                HostAppCommand::ResetMacPrefix { prefix, .. } => {
                    self.queue_app_ctrl(&AppCtrlMsg::MacPrefixResetReq(prefix.clone()));
                }
                HostAppCommand::Stop { pid, force } => {
                    self.queue_app_ctrl(&AppCtrlMsg::KillReq(KillRequest {
                        pid: *pid,
                        signal: if *force { 9 } else { 15 },
                    }));
                }
                HostAppCommand::Clipboard { direction, text } if direction == "host_to_guest" => {
                    self.queue_app_ctrl(&AppCtrlMsg::ClipboardSync(ClipboardSync::host_to_guest(
                        text.clone(),
                    )));
                    let mut wl_out = Vec::new();
                    self.wl_state.sync_host_clipboard(text, &mut wl_out);
                    for fr in wl_out {
                        self.queue_wl_frame(&fr);
                    }
                }
                HostAppCommand::Clipboard { .. } => {}
            }
        }
    }

    pub fn build_set_state_request(
        &mut self,
        vm_pid: u64,
        running: bool,
        bundle_present: bool,
    ) -> CallRequest {
        mac_domain::build_set_state_request(self, vm_pid, running, bundle_present)
    }

    pub fn tick_timers(&mut self, delta_ns: u64, tsc_now: u64) {
        self.devices.lapic.advance_ns(delta_ns, tsc_now);
    }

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

    pub fn pump_bridges(&mut self, mem: &mut dyn GuestMem, ui_bus: &mut impl HostUiBus) {
        let mut accepted = Vec::new();
        if let Some(vsock) = self.bus.vsock.as_mut() {
            while let Some(sid) = vsock.accept_stream() {
                if let Some((host_port, _)) = vsock.stream_ports(sid) {
                    accepted.push((sid, host_port));
                }
            }
        }
        for (sid, host_port) in accepted {
            if host_port == VSOCK_PORT_APP_CTRL {
                self.app_ctrl_stream = Some(sid);
                self.queue_app_ctrl(&AppCtrlMsg::Hello(String::from("rustic-app-vm-srv/1")));
            } else if host_port == VSOCK_PORT_WAYLAND {
                self.wayland_stream = Some(sid);
                if let Ok(raw) = encode_frame(
                    0,
                    &WlBridgeMsg::Hello(String::from("host=rustic-app-vm-srv\nversion=1\n")),
                ) {
                    self.queue_wl_frame(&raw);
                }
            }
        }

        let mut scratch = [0u8; VSOCK_RECV_CHUNK];
        if let Some(vsock) = self.bus.vsock.as_mut() {
            if drain_vsock_into(vsock, self.app_ctrl_stream, &mut scratch, |b| {
                self.app_ctrl_rx.push_bytes(b)
            }) {
                self.app_ctrl_stream = None;
            }
            if drain_vsock_into(vsock, self.wayland_stream, &mut scratch, |b| {
                self.wl_rx.push_bytes(b)
            }) {
                self.wayland_stream = None;
            }
        }

        while let Some(frame) = self.app_ctrl_rx.pop_frame() {
            match frame.msg {
                AppCtrlMsg::Ready(info) => {
                    self.ready_info = info;
                    self.agent_ready = true;
                    self.state_dirty = true;
                    self.queue_app_ctrl(&AppCtrlMsg::ListAppsReq);
                    self.queue_app_ctrl(&AppCtrlMsg::ListProcsReq);
                    if self.ready_info.wine || self.domain == AppDomainKind::Windows {
                        self.queue_app_ctrl(&AppCtrlMsg::WinePrefixListReq);
                    }
                    if self.ready_info.mac || self.domain == AppDomainKind::MacOs {
                        self.queue_app_ctrl(&AppCtrlMsg::MacPrefixListReq);
                    }
                }
                AppCtrlMsg::ListAppsResp(apps) => {
                    self.apps = apps;
                    self.state_dirty = true;
                }
                AppCtrlMsg::ListProcsResp(procs) => {
                    self.procs = procs;
                    self.state_dirty = true;
                }
                AppCtrlMsg::LaunchResp(_) | AppCtrlMsg::KillResp(_) => {
                    self.queue_app_ctrl(&AppCtrlMsg::ListProcsReq);
                    self.state_dirty = true;
                }
                AppCtrlMsg::ClipboardSync(clip) if clip.direction == "guest_to_host" => {
                    let _ = ui_bus.clipboard_set(&clip.body);
                    self.pending_guest_clipboard = Some(clip.body);
                    self.state_dirty = true;
                }
                AppCtrlMsg::Ping => {
                    push_bounded(
                        &mut self.app_ctrl_tx,
                        &encode_app_ctrl(frame.seq, &AppCtrlMsg::Pong),
                    );
                }
                other => {
                    if let Some(m) = mac_domain::handle_ctrl_msg(
                        &mut self.wine,
                        &mut self.mac,
                        other,
                        &mut self.state_dirty,
                    ) {
                        self.queue_app_ctrl(&m);
                    }
                }
            }
        }

        let mut wl_replies = Vec::new();
        let prev_wl = self.wl_state.wayland_ready;
        while let Some(frame) = self.wl_rx.pop_frame() {
            self.wl_state
                .handle_guest_frame(frame, ui_bus, &mut wl_replies);
        }
        if self.wl_state.wayland_ready != prev_wl {
            self.state_dirty = true;
        }
        self.wl_state.poll_host_events(ui_bus, &mut wl_replies);
        for reply in wl_replies {
            self.queue_wl_frame(&reply);
        }

        if let Some(vsock) = self.bus.vsock.as_mut() {
            if let Some(sid) = self.app_ctrl_stream {
                flush_tx_deque(vsock, sid, &mut self.app_ctrl_tx);
            }
            if let Some(sid) = self.wayland_stream {
                flush_tx_deque(vsock, sid, &mut self.wl_tx);
            }
            if vsock.flush_rx_to_guest(mem) && vsock.interrupt_pending() {
                let _ = self.devices.raise_gsi(VIRTIO_VSOCK_GSI);
            }
        }
    }

    pub fn request_shutdown(&mut self, mem: &mut dyn GuestMem, ui_bus: &mut impl HostUiBus) {
        self.queue_app_ctrl(&AppCtrlMsg::ShutdownReq);
        self.pump_bridges(mem, ui_bus);
    }

    pub fn step_once(
        &mut self,
        runner: &mut impl VcpuRunner,
        mem: &mut dyn GuestMem,
        ui_bus: &mut impl HostUiBus,
    ) -> AppVmStep {
        let has_irq = self.inject_pending_lapic_irq();
        if self.halted && !has_irq {
            return AppVmStep::Halted {
                next_deadline_ns: self.devices.lapic.next_deadline_ns(),
            };
        }
        let Some(exit) = runner.run_slice(&mut self.vcpu) else {
            return AppVmStep::Stopped;
        };
        self.last_exit = exit;
        if exit == EXIT_EXTERNAL_INTERRUPT {
            return AppVmStep::ExternalInterrupt;
        }
        self.exits_total = self.exits_total.saturating_add(1);

        match exit {
            EXIT_EPT_VIOLATION => {
                let gpa = self.vcpu.guest_phys_addr;
                let handled = if (VIRTIO_MMIO_FS_BASE..VIRTIO_MMIO_FS_BASE + VIRTIO_MMIO_SLOT_SIZE)
                    .contains(&gpa)
                {
                    handle_fs_mmio_exit(mem, &mut self.vcpu, &mut self.fs, &mut self.devices)
                } else {
                    handle_platform_mmio_exit(mem, &mut self.vcpu, &mut self.bus, &mut self.devices)
                };
                match handled {
                    Ok(true) => {
                        self.pump_bridges(mem, ui_bus);
                        AppVmStep::Continue
                    }
                    Ok(false) | Err(_) => AppVmStep::Stopped,
                }
            }
            EXIT_IO
            | EXIT_CPUID
            | EXIT_MSR_READ
            | EXIT_MSR_WRITE
            | EXIT_INTERRUPT_WINDOW
            | EXIT_PREEMPTION_TIMER
            | EXIT_CR_ACCESS
            | EXIT_XSETBV => {
                match exit {
                    EXIT_IO => self.devices.handle_io(&mut self.vcpu),
                    EXIT_CPUID => self.devices.handle_cpuid(&mut self.vcpu),
                    EXIT_MSR_READ => self.devices.handle_msr(&mut self.vcpu, false),
                    EXIT_MSR_WRITE => self.devices.handle_msr(&mut self.vcpu, true),
                    EXIT_INTERRUPT_WINDOW => self.vcpu.flags &= !VCPU_FLAG_IRQ_WINDOW,
                    EXIT_CR_ACCESS => handle_cr_access(&mut self.vcpu),
                    EXIT_XSETBV => advance_rip(&mut self.vcpu, 3),
                    _ => {}
                }
                AppVmStep::Continue
            }
            EXIT_HLT => {
                advance_rip(&mut self.vcpu, 1);
                self.halted = true;
                self.pump_bridges(mem, ui_bus);
                AppVmStep::Halted {
                    next_deadline_ns: self.devices.lapic.next_deadline_ns(),
                }
            }
            _ => AppVmStep::Stopped,
        }
    }

    pub fn run_slice(
        &mut self,
        runner: &mut impl VcpuRunner,
        mem: &mut dyn GuestMem,
        ui_bus: &mut impl HostUiBus,
        max_steps: u32,
        max_ext_intr: u32,
    ) -> AppVmSlice {
        let (mut steps, mut ext_intr) = (0u32, 0u32);
        while steps < max_steps && ext_intr < max_ext_intr {
            match self.step_once(runner, mem, ui_bus) {
                AppVmStep::Continue => steps = steps.saturating_add(1),
                AppVmStep::ExternalInterrupt => ext_intr = ext_intr.saturating_add(1),
                AppVmStep::Halted { next_deadline_ns } => {
                    return AppVmSlice::Halted { next_deadline_ns };
                }
                AppVmStep::Stopped => return AppVmSlice::Stopped,
            }
        }
        self.pump_bridges(mem, ui_bus);
        AppVmSlice::BudgetExhausted
    }
}

fn drain_vsock_into(
    vsock: &mut VirtioMmioVsock,
    stream: Option<u32>,
    scratch: &mut [u8],
    mut push: impl FnMut(&[u8]),
) -> bool {
    let Some(sid) = stream else {
        return false;
    };
    loop {
        match vsock.recv_stream(sid, scratch) {
            Ok(0) => return false,
            Ok(n) => push(&scratch[..n]),
            Err(VsockError::Closed | VsockError::NotFound) => return true,
            Err(_) => return false,
        }
    }
}

fn push_bounded(queue: &mut VecDeque<u8>, data: &[u8]) {
    if data.len() >= MAX_PENDING_TX_BYTES {
        queue.clear();
        queue.extend(&data[data.len() - MAX_PENDING_TX_BYTES..]);
        return;
    }
    let excess = queue
        .len()
        .saturating_add(data.len())
        .saturating_sub(MAX_PENDING_TX_BYTES);
    for _ in 0..excess {
        let _ = queue.pop_front();
    }
    queue.extend(data);
}

fn flush_tx_deque(vsock: &mut VirtioMmioVsock, stream_id: u32, queue: &mut VecDeque<u8>) {
    while !queue.is_empty() {
        let (head, _) = queue.as_slices();
        let chunk = if head.is_empty() {
            queue.make_contiguous();
            queue.as_slices().0
        } else {
            head
        };
        match vsock.send_stream(stream_id, chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                queue.drain(..n);
            }
        }
    }
}

fn advance_rip(vcpu: &mut VmVcpuState, default_len: u32) {
    let ilen = if vcpu.exit_instr_len != 0 {
        vcpu.exit_instr_len
    } else {
        default_len
    };
    vcpu.rip = vcpu.rip.wrapping_add(u64::from(ilen));
}

fn handle_cr_access(vcpu: &mut VmVcpuState) {
    const CR0_PG: u64 = 1 << 31;
    const CR0_TS: u64 = 1 << 3;
    const CR4_VMXE: u64 = 1 << 13;
    const EFER_LME: u64 = 1 << 8;
    const EFER_LMA: u64 = 1 << 10;

    let q = vcpu.exit_qualification;
    let (cr_num, access, gpr) = (
        (q & 0xF) as u8,
        ((q >> 4) & 3) as u8,
        ((q >> 8) & 0xF) as u8,
    );
    match access {
        0 => {
            let val = *gpr_mut(vcpu, gpr);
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
            *gpr_mut(vcpu, gpr) = match cr_num {
                0 => vcpu.cr0,
                3 => vcpu.cr3,
                4 => vcpu.cr4 & !CR4_VMXE,
                _ => 0,
            };
        }
        2 => vcpu.cr0 &= !CR0_TS,
        _ => vcpu.cr0 = (vcpu.cr0 & !0xFFFF) | ((q >> 16) & 0xFFFF),
    }
    advance_rip(vcpu, 3);
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::{
        vfs_fs_backend::{GuestVfsClient, VfsFsBackend},
        wl_bridge::RBusHostUiBus,
    };
    use alloc::{format, vec};
    use rustic_driver_vm_srv::{
        guest_mem::ChunkedGuestMem,
        linux_boot::{
            APP_DOMAIN_CMDLINE, MIN_GUEST_RAM_BYTES, StreamSection, load_linux_bzimage_stream,
            parse_bzimage_header_sized,
        },
        persistent::compute_idle_wait_ticks,
    };
    use rustic_sdk::{
        process,
        rbus::RBusClient,
        runtime as sdk_runtime,
        vfs::{OpenFlags, SeekFrom, VfsClient},
        vm::{EPT_RWX, Vm},
        vmo::{MAX_PAGES, Vmo, VmoMapping},
    };

    const BOOT_SLICE_STEPS: u32 = 8_192;
    const BOOT_SLICE_EXT_INTR: u32 = 1_024;
    const LOOP_SLICE_STEPS: u32 = 1_024;
    const LOOP_SLICE_EXT_INTR: u32 = 256;
    const STATE_SYNC_INTERVAL_TICKS: u64 = 15;

    struct HardwareVcpu<'a>(&'a Vm);
    impl VcpuRunner for HardwareVcpu<'_> {
        fn run_slice(&mut self, state: &mut VmVcpuState) -> Option<u32> {
            self.0.run(state).ok()
        }
    }

    struct GuestRamGuard {
        chunks: Vec<(Vmo, VmoMapping)>,
    }

    impl GuestRamGuard {
        fn alloc(total_bytes: usize) -> Option<Self> {
            let mut rem = (total_bytes as u64).div_ceil(4096);
            if rem == 0 {
                return None;
            }
            let mut chunks = Vec::with_capacity(rem.div_ceil(MAX_PAGES) as usize);
            while rem > 0 {
                let pages = rem.min(MAX_PAGES);
                let Ok(vmo) = Vmo::create(pages) else {
                    drop(Self { chunks });
                    return None;
                };
                let Ok(mapping) = vmo.map(true) else {
                    let _ = vmo.close();
                    drop(Self { chunks });
                    return None;
                };
                chunks.push((vmo, mapping));
                rem -= pages;
            }
            Some(Self { chunks })
        }

        fn mut_slices(&mut self) -> Option<Vec<&mut [u8]>> {
            self.chunks
                .iter_mut()
                .map(|(_, m)| m.as_mut_slice())
                .collect()
        }

        fn map_ept(&self, vm: &Vm) -> bool {
            let mut gpa = 0u64;
            for (vmo, m) in &self.chunks {
                if vm.map_ept(gpa, vmo, EPT_RWX).is_err() {
                    return false;
                }
                gpa = gpa.saturating_add(m.len() as u64);
            }
            true
        }
    }

    impl Drop for GuestRamGuard {
        fn drop(&mut self) {
            for (vmo, m) in self.chunks.drain(..) {
                let _ = m.unmap();
                let _ = vmo.close();
            }
        }
    }

    fn ram_candidates(ram_mib: u64, bz_len: usize, rd_len: usize) -> Vec<usize> {
        let cap = usize::try_from(ram_mib.saturating_mul(1 << 20))
            .unwrap_or(128 << 20)
            .min(512 << 20);
        let min = MIN_GUEST_RAM_BYTES
            .max(0x14_0000usize.saturating_add(bz_len).saturating_add(rd_len))
            .next_multiple_of(4096);
        let mut out = Vec::new();
        for c in [cap, 256 << 20, 128 << 20, 64 << 20, 32 << 20, 16 << 20, min] {
            if c <= cap && c >= min && !out.contains(&c) {
                out.push(c);
            }
        }
        out
    }

    fn stream_vfs(
        vfs: &mut VfsClient,
        path: &str,
        off: u64,
        mem: &mut dyn GuestMem,
        mut gpa: u64,
        mut rem: usize,
        buf: &mut [u8],
    ) -> bool {
        let Ok(fd) = vfs.open(path, OpenFlags::READ) else {
            return false;
        };
        let mut ok = off == 0 || vfs.seek(fd, SeekFrom::Start(off)).is_ok();
        while ok && rem > 0 {
            let want = rem.min(buf.len());
            match vfs.read(fd, &mut buf[..want]) {
                Ok(n) if n > 0 && mem.write_bytes(gpa, &buf[..n]) => {
                    gpa = gpa.saturating_add(n as u64);
                    rem -= n;
                }
                _ => ok = false,
            }
        }
        let _ = vfs.close(fd);
        ok
    }

    fn read_hdr(vfs: &mut VfsClient, path: &str) -> Option<[u8; 1024]> {
        let (mut hdr, mut got, fd) = ([0u8; 1024], 0usize, vfs.open(path, OpenFlags::READ).ok()?);
        while got < hdr.len() {
            match vfs.read(fd, &mut hdr[got..]) {
                Ok(n) if n > 0 => got += n,
                _ => break,
            }
        }
        let _ = vfs.close(fd);
        (got == hdr.len()).then_some(hdr)
    }

    fn probe_bundle_rbus(rbus: &mut RBusClient, bz: &str, rd: &str) -> bool {
        [bz, rd].iter().all(|&p| {
            let req = CallRequest {
                service: String::from("vfs"),
                action: String::from("stat"),
                resource: format!("vfs:{p}"),
                args: vec![ks("path", p)],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            rbus.call(&req).is_ok_and(|r| r.status.is_ok())
        })
    }

    fn decode_args_vmo(handle: u64, len: u64) -> String {
        if handle == 0 {
            return String::new();
        }
        let vmo = Vmo::from_handle(handle);
        let s = if len > 0 {
            vmo.map(false).ok().map_or_else(String::new, |m| {
                let out = decode_arg_vmo(m.as_slice(), len).unwrap_or_default();
                let _ = m.unmap();
                out
            })
        } else {
            String::new()
        };
        let _ = vmo.close();
        s
    }

    fn boot_and_run(
        rbus: &mut RBusClient,
        mut vfs: VfsClient,
        args: &AppVmArgs,
        pid: u64,
        bz_len: usize,
        rd_len: usize,
    ) -> Option<()> {
        let (bz_path, rd_path) = args.domain.bundle_paths();
        let header = read_hdr(&mut vfs, bz_path)?;
        let hdr = parse_bzimage_header_sized(&header, bz_len).ok()?;
        let vm = Vm::create().ok()?;
        let mut ram_guard = ram_candidates(args.ram_mib, bz_len, rd_len)
            .into_iter()
            .find_map(GuestRamGuard::alloc)?;
        let vcpu = {
            let mut slices = ram_guard.mut_slices()?;
            let (mut mem, mut scratch) = (ChunkedGuestMem::new(&mut slices), vec![0u8; 65_536]);
            load_linux_bzimage_stream(
                &mut mem,
                &header,
                bz_len,
                rd_len,
                APP_DOMAIN_CMDLINE,
                |sec, dst, gpa, len| {
                    let (p, off) = match sec {
                        StreamSection::KernelPayload => (bz_path, hdr.payload_offset as u64),
                        StreamSection::Initrd => (rd_path, 0),
                    };
                    stream_vfs(&mut vfs, p, off, dst, gpa, len, &mut scratch)
                },
            )
            .ok()?
            .0
        };
        if !ram_guard.map_ept(&vm) {
            return None;
        }
        let fs_backend = VfsFsBackend::new(GuestVfsClient(vfs), &args.home).ok()?;
        let mut app_vm = AppDomainVm::new(vcpu, fs_backend, &args.home, args.domain);
        let _ = rbus.call(&app_vm.build_set_state_request(pid, true, true));

        let mut slices = ram_guard.mut_slices()?;
        let (mut mem, mut runner) = (ChunkedGuestMem::new(&mut slices), HardwareVcpu(&vm));
        let (mut last_ns, mut last_sync, mut first) =
            (sdk_runtime::time_monotonic_ns(), sdk_runtime::clock(), true);

        while !rbus.is_closed() {
            let (steps, ext) = if first {
                first = false;
                (BOOT_SLICE_STEPS, BOOT_SLICE_EXT_INTR)
            } else {
                (LOOP_SLICE_STEPS, LOOP_SLICE_EXT_INTR)
            };
            let res = app_vm.run_slice(
                &mut runner,
                &mut mem,
                &mut RBusHostUiBus::new(rbus),
                steps,
                ext,
            );

            let now_tick = sdk_runtime::clock();
            if app_vm.state_dirty || now_tick.saturating_sub(last_sync) >= STATE_SYNC_INTERVAL_TICKS
            {
                last_sync = now_tick;
                let req = app_vm.build_set_state_request(pid, true, true);
                if let Ok(resp) = rbus.call(&req)
                    && resp.status.is_ok()
                {
                    let cmds = parse_pending_commands(&resp.payload);
                    if !cmds.is_empty() {
                        app_vm.apply_pending_commands(&cmds);
                        app_vm.pump_bridges(&mut mem, &mut RBusHostUiBus::new(rbus));
                    }
                }
            }
            let now_ns = sdk_runtime::time_monotonic_ns();
            if now_ns > last_ns {
                app_vm.tick_timers(now_ns - last_ns, now_ns);
            }
            last_ns = now_ns;
            match res {
                AppVmSlice::Stopped => break,
                AppVmSlice::BudgetExhausted => {}
                AppVmSlice::Halted { next_deadline_ns } => {
                    let ep = rbus.endpoint_token();
                    if ep != 0 {
                        let ticks = compute_idle_wait_ticks(next_deadline_ns, None);
                        let _ = sdk_runtime::wait_set(&[ep], ticks);
                    }
                    let wake = sdk_runtime::time_monotonic_ns();
                    app_vm.tick_timers(wake.saturating_sub(last_ns).max(1_000_000), wake);
                    last_ns = wake;
                }
            }
        }
        app_vm.wl_state.close_all(&mut RBusHostUiBus::new(rbus));
        let _ = rbus.call(&app_vm.build_set_state_request(pid, false, true));
        drop(slices);
        drop(vm);
        drop(ram_guard);
        Some(())
    }

    pub fn run(rbus_ep: u64, arg_vmo_handle: u64, arg_len: u64) -> u64 {
        let raw_args = decode_args_vmo(arg_vmo_handle, arg_len);
        if rbus_ep == 0 {
            return 1;
        }
        let Ok(mut rbus) = RBusClient::connect(rbus_ep) else {
            return 2;
        };
        let pid = process::id().unwrap_or(0);
        let Ok(args) = AppVmArgs::parse_strict(&raw_args) else {
            let _ = rbus.call(&build_standby_state_request(
                pid,
                false,
                AppDomainKind::Linux,
            ));
            return 0;
        };
        let (bz, rd) = args.domain.bundle_paths();
        let mut vfs_opt = (args.vfs_ep != 0)
            .then(|| VfsClient::connect(args.vfs_ep).ok())
            .flatten();
        let (bz_len, rd_len, present) = if let Some(vfs) = vfs_opt.as_mut() {
            let bl = vfs
                .stat(bz)
                .ok()
                .and_then(|s| usize::try_from(s.size).ok())
                .unwrap_or(0);
            let rl = vfs
                .stat(rd)
                .ok()
                .and_then(|s| usize::try_from(s.size).ok())
                .unwrap_or(0);
            (bl, rl, bl >= 1024 && rl > 0)
        } else {
            (0, 0, probe_bundle_rbus(&mut rbus, bz, rd))
        };
        let caps = Vm::caps().unwrap_or(0);
        if !present
            || !caps_support_app_vm(caps)
            || vfs_opt
                .and_then(|vfs| boot_and_run(&mut rbus, vfs, &args, pid, bz_len, rd_len))
                .is_none()
        {
            let _ = rbus.call(&build_standby_state_request(pid, present, args.domain));
        }
        0
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wl_bridge::{
        HostUiEvent, WLB_CONFIGURE_ACTIVATED, WLB_TILE_COMMIT, WLB_TILE_RESET, WlBridgeFrame,
        WlConfigure, WlSurfaceCreate, WlSurfaceTile, decode_frame as decode_wl,
        encode_frame as encode_wl,
    };
    use alloc::vec;
    use rustic_driver_vm_srv::{
        app_ctrl::decode_frame as decode_app_ctrl,
        guest_mem::SliceGuestMem,
        virtio_fs::{FUSE_STATFS, MockVirtioFsBackend, VIRTIO_DEV_FS, VIRTIO_FS_GSI},
        virtio_vsock::{
            VIRTIO_MMIO_VSOCK_BASE, VIRTIO_VSOCK_OP_REQUEST, VIRTIO_VSOCK_OP_RW,
            VIRTIO_VSOCK_TYPE_STREAM, VSOCK_GUEST_CID, VSOCK_HOST_CID, VsockHeader,
        },
    };

    #[derive(Default)]
    struct TestUiBus {
        opened: Vec<String>,
        tiles: Vec<(u32, u32, u32, u32, u32, bool, bool)>,
    }
    type R<T> = Result<T, &'static str>;
    impl HostUiBus for TestUiBus {
        fn desktop_bounds(&mut self) -> (u32, u32) {
            (1280, 720)
        }
        fn open_window(&mut self, t: &str, _: i32, _: i32, _: u32, _: u32) -> R<u32> {
            self.opened.push(String::from(t));
            Ok(self.opened.len() as u32)
        }
        fn set_canvas_scene(&mut self, _: u32, _: &str, _: u32, _: u32) -> R<()> {
            Ok(())
        }
        fn present_surface_rect(
            &mut self,
            wid: u32,
            dx: u32,
            dy: u32,
            w: u32,
            h: u32,
            _: &[u8],
            rst: bool,
            cmt: bool,
        ) -> R<u64> {
            self.tiles.push((wid, dx, dy, w, h, rst, cmt));
            Ok(self.tiles.len() as u64)
        }
        fn close_window(&mut self, _: u32) -> R<()> {
            Ok(())
        }
        fn poll_event(&mut self, _: u32) -> R<Option<HostUiEvent>> {
            Ok(None)
        }
        fn clipboard_set(&mut self, _: &str) -> R<()> {
            Ok(())
        }
        fn now_ms(&mut self) -> u32 {
            42
        }
    }

    struct OneShotRunner(VecDeque<(u32, u64)>);
    impl VcpuRunner for OneShotRunner {
        fn run_slice(&mut self, s: &mut VmVcpuState) -> Option<u32> {
            let (reason, gpa) = self.0.pop_front()?;
            s.exit_reason = reason;
            s.guest_phys_addr = gpa;
            Some(reason)
        }
    }

    fn init_vq(w: &mut impl FnMut(u64, u32), q: u32, n: u32, base: u32) {
        for (o, v) in [
            (0x30, q),
            (0x38, n),
            (0x80, base),
            (0x90, base + 0x1000),
            (0xA0, base + 0x2000),
            (0x44, 1),
        ] {
            w(o, v);
        }
    }

    fn send_vsock(
        bus: &mut VirtioMmioBus,
        mem: &mut dyn GuestMem,
        tx: &mut u16,
        sp: u32,
        dp: u32,
        op: u16,
        p: &[u8],
    ) {
        let hdr = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: sp,
            dst_port: dp,
            len: p.len() as u32,
            sock_type: VIRTIO_VSOCK_TYPE_STREAM,
            op,
            flags: 0,
            buf_alloc: 65_536,
            fwd_cnt: 0,
        };
        let slot = *tx % 8;
        let pkt = 0x3_0000 + u64::from(slot) * 2048;
        assert!(
            mem.write_bytes(pkt, &hdr.encode()) && (p.is_empty() || mem.write_bytes(pkt + 44, p))
        );
        let d = 0x1_4000 + u64::from(slot) * 16;
        assert!(
            mem.write_u64(d, pkt)
                && mem.write_u32(d + 8, (44 + p.len()) as u32)
                && mem.write_u16(d + 12, 0)
        );
        assert!(mem.write_u16(0x1_5004 + u64::from(slot) * 2, slot));
        *tx += 1;
        assert!(
            mem.write_u16(0x1_5002, *tx)
                && bus.mmio_write(VIRTIO_MMIO_VSOCK_BASE + 0x50, 4, 1, mem)
        );
    }

    #[test]
    fn arg_parsing_standby_and_pending_command_decoding_are_strict() {
        let p = AppVmArgs::parse_strict("home=/home/alice domain=windows ram_mib=99999 vfs_ep=77")
            .unwrap();
        assert_eq!(p.home, "/home/alice");
        assert_eq!(p.domain, AppDomainKind::Windows);
        assert_eq!((p.ram_mib, p.vfs_ep), (MAX_APP_VM_RAM_MIB, 77));
        assert_eq!(
            p.domain.bundle_paths(),
            (WINDOWS_BZIMAGE_PATH, WINDOWS_INITRD_PATH)
        );
        assert_eq!(
            AppDomainKind::Linux.bundle_paths(),
            (LINUX_BZIMAGE_PATH, LINUX_INITRD_PATH)
        );
        for bad in ["home=/vault", "home=/home/../etc", "domain=bsd"] {
            assert!(AppVmArgs::parse_strict(bad).is_err());
        }
        assert!(!caps_support_app_vm(0));
        assert!(caps_support_app_vm(
            CAP_VMX | CAP_EPT | CAP_UNRESTRICTED_GUEST
        ));
        assert!(caps_support_app_vm(
            CAP_SVM | CAP_NPT | CAP_UNRESTRICTED_GUEST
        ));
        let st = build_standby_state_request(99, false, AppDomainKind::Linux);
        assert_eq!(
            (st.service.as_str(), st.action.as_str()),
            ("apps", "set_state")
        );
        assert_eq!(st.arg("bundle_present"), Some(&Value::Bool(false)));
        assert_eq!(st.arg("linux_running"), Some(&Value::Bool(false)));
    }

    #[test]
    fn slot5_fs_mmio_and_vsock_app_ctrl_plus_wl_bridge_work_with_zero_pcie() {
        let mut ram = vec![0u8; 0x6_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut vm = AppDomainVm::new(
            VmVcpuState::new_protected_mode(0x1000, 0x3000),
            MockVirtioFsBackend::new("/home/alice"),
            "/home/alice",
            AppDomainKind::Linux,
        );
        let mut ui = TestUiBus::default();
        assert!(vm.devices.pci_bus.device(2).is_none() && vm.devices.pci_bus.device(3).is_none());
        for (gsi, v) in [(VIRTIO_FS_GSI, 0x3Au32), (VIRTIO_VSOCK_GSI, 0x3Bu32)] {
            vm.devices
                .ioapic
                .mmio_write(0x00, 0x10 + u32::from(gsi) * 2);
            vm.devices.ioapic.mmio_write(0x10, v);
        }

        // 1. Slot-5 VirtIO-FS EPT MMIO read + Queue 1 FUSE_STATFS raises GSI 10.
        assert!(mem.write_bytes(0x1000, &[0x8B, 0x47, 0x08, 0xC7, 0x47, 0x50, 0x01, 0, 0, 0]));
        init_vq(
            &mut |o, v| vm.fs.mmio_write(o, 4, v, &mut mem),
            1,
            4,
            0x4000,
        );
        assert!(mem.write_u32(0x7000, 40) && mem.write_u32(0x7004, FUSE_STATFS));
        assert!(mem.write_u64(0x7008, 1) && mem.write_u64(0x7010, 1));
        assert!(mem.write_u64(0x4000, 0x7000) && mem.write_u32(0x4008, 40));
        assert!(mem.write_u16(0x400C, 1) && mem.write_u16(0x400E, 1));
        assert!(mem.write_u64(0x4010, 0x7100) && mem.write_u32(0x4018, 128));
        assert!(mem.write_u16(0x401C, 2) && mem.write_u16(0x5002, 1));
        let mut runner = OneShotRunner(VecDeque::from([
            (EXIT_EPT_VIOLATION, VIRTIO_MMIO_FS_BASE + 0x08),
            (EXIT_EPT_VIOLATION, VIRTIO_MMIO_FS_BASE + 0x50),
        ]));
        assert_eq!(
            vm.step_once(&mut runner, &mut mem, &mut ui),
            AppVmStep::Continue
        );
        assert_eq!(vm.vcpu.rax, u64::from(VIRTIO_DEV_FS));
        assert_eq!(
            vm.step_once(&mut runner, &mut mem, &mut ui),
            AppVmStep::Continue
        );
        assert_eq!(vm.devices.lapic.pop_deliverable_vector(), Some(0x3A));
        vm.devices.lapic.eoi();

        // 2. Vsock ports 5100 (APP-CTRL) & 5102 (WL-BRIDGE) end-to-end.
        let mut vw = |o, v, m: &mut SliceGuestMem| {
            assert!(vm.bus.mmio_write(VIRTIO_MMIO_VSOCK_BASE + o, 4, v, m));
        };
        init_vq(&mut |o, v| vw(o, v, &mut mem), 0, 8, 0x1_0000);
        init_vq(&mut |o, v| vw(o, v, &mut mem), 1, 8, 0x1_4000);
        vw(0x70, 4, &mut mem);
        for i in 0..8u16 {
            let d = 0x1_0000 + u64::from(i) * 16;
            assert!(mem.write_u64(d, 0x2_0000 + u64::from(i) * 2048));
            assert!(mem.write_u32(d + 8, 2048) && mem.write_u16(d + 12, 2));
            assert!(mem.write_u16(0x1_1004 + u64::from(i) * 2, i));
        }
        assert!(mem.write_u16(0x1_1002, 8));

        let mut tx = 0u16;
        let (req_op, rw_op) = (VIRTIO_VSOCK_OP_REQUEST, VIRTIO_VSOCK_OP_RW);
        send_vsock(
            &mut vm.bus,
            &mut mem,
            &mut tx,
            50_001,
            VSOCK_PORT_APP_CTRL,
            req_op,
            &[],
        );
        send_vsock(
            &mut vm.bus,
            &mut mem,
            &mut tx,
            50_002,
            VSOCK_PORT_WAYLAND,
            req_op,
            &[],
        );
        let ready = encode_app_ctrl(
            1,
            &AppCtrlMsg::Ready(ReadyInfo {
                kernel: String::from("6.12.10-app"),
                distro: String::from("alpine-3.21"),
                wayland: true,
                firefox: true,
                wine: false,
                home_mounted: true,
                app_count: 1,
                ..ReadyInfo::default()
            }),
        );
        send_vsock(
            &mut vm.bus,
            &mut mem,
            &mut tx,
            50_001,
            VSOCK_PORT_APP_CTRL,
            rw_op,
            &ready,
        );
        let mut wl = encode_wl(
            5,
            &WlBridgeMsg::SurfaceCreate(WlSurfaceCreate {
                width: 640,
                height: 480,
                title: String::from("Firefox"),
                app_id: String::from("firefox-esr"),
            }),
        )
        .unwrap();
        let tile = WlSurfaceTile {
            dst_x: 0,
            dst_y: 0,
            width: 2,
            height: 2,
            flags: WLB_TILE_RESET | WLB_TILE_COMMIT,
            argb: vec![0xFF; 16],
        };
        wl.extend_from_slice(&encode_wl(5, &WlBridgeMsg::SurfaceTile(tile)).unwrap());
        send_vsock(
            &mut vm.bus,
            &mut mem,
            &mut tx,
            50_002,
            VSOCK_PORT_WAYLAND,
            rw_op,
            &wl,
        );

        vm.pump_bridges(&mut mem, &mut ui);
        assert!(vm.agent_ready && ui.opened == ["Firefox"]);
        assert_eq!(ui.tiles, vec![(1, 0, 0, 2, 2, true, true)]);
        assert_eq!(vm.devices.lapic.pop_deliverable_vector(), Some(0x3B));
        vm.devices.lapic.eoi();

        let (mut saw_cfg, mut saw_list) = (false, false);
        for i in 0..mem.read_u16(0x1_2002).unwrap() {
            let e = 0x1_2004 + u64::from(i) * 8;
            let (id, len) = (
                mem.read_u32(e).unwrap(),
                mem.read_u32(e + 4).unwrap() as usize,
            );
            if len <= 44 {
                continue;
            }
            let mut raw = vec![0u8; len];
            assert!(mem.read_bytes(0x2_0000 + u64::from(id) * 2048, &mut raw));
            let hdr = VsockHeader::decode(&raw).unwrap();
            let p = &raw[44..44 + hdr.len as usize];
            if hdr.src_port == VSOCK_PORT_WAYLAND {
                let mut st = WlBridgeStream::new();
                st.push_bytes(p);
                while let Some(fr) = st.pop_frame() {
                    let want = WlConfigure {
                        width: 640,
                        height: 480,
                        flags: WLB_CONFIGURE_ACTIVATED,
                    };
                    saw_cfg |= fr.surface_id == 5 && fr.msg == WlBridgeMsg::Configure(want);
                }
            } else if hdr.src_port == VSOCK_PORT_APP_CTRL {
                let mut st = AppCtrlStream::new();
                st.push_bytes(p);
                while let Some(fr) = st.pop_frame() {
                    saw_list |= fr.msg == AppCtrlMsg::ListAppsReq;
                }
            }
        }
        assert!(saw_cfg && saw_list);

        // 3. apps.set_state snapshot + pending_commands draining.
        let req = vm.build_set_state_request(77, true, true);
        assert_eq!(req.arg("linux_running"), Some(&Value::Bool(true)));
        assert_eq!(req.arg("firefox_available"), Some(&Value::Bool(true)));
        let resp = Value::Map(vec![(
            String::from("pending_commands"),
            Value::List(vec![
                Value::Map(vec![
                    ks("kind", "launch"),
                    ks("app_id", "firefox-esr"),
                    ks("url", "https://rust-lang.org"),
                    ks("args", ""),
                    ks("domain", "linux"),
                ]),
                Value::Map(vec![ks("kind", "stop"), ku("pid", 4242), kb("force", true)]),
                Value::Map(vec![
                    ks("kind", "clipboard"),
                    ks("direction", "host_to_guest"),
                    ks("text", "copied"),
                ]),
            ]),
        )]);
        let cmds = parse_pending_commands(&resp);
        assert_eq!(cmds.len(), 3);
        vm.apply_pending_commands(&cmds);
        let mut st = AppCtrlStream::new();
        st.push_bytes(&vm.app_ctrl_tx.drain(..).collect::<Vec<u8>>());
        assert!(
            matches!(st.pop_frame().unwrap().msg, AppCtrlMsg::LaunchReq(r) if r.app_id == "firefox-esr")
        );
        assert_eq!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::KillReq(KillRequest {
                pid: 4242,
                signal: 9
            })
        );
        assert!(
            matches!(st.pop_frame().unwrap().msg, AppCtrlMsg::ClipboardSync(c) if c.body == "copied")
        );
        let wl_bytes: Vec<u8> = vm.wl_tx.drain(..).collect();
        let want_clip = WlBridgeFrame {
            surface_id: 0,
            msg: WlBridgeMsg::ClipboardSync(String::from("copied")),
        };
        assert_eq!(decode_wl(&wl_bytes), Ok(want_clip));
        assert_eq!(
            decode_app_ctrl(&encode_app_ctrl(1, &AppCtrlMsg::Ping))
                .unwrap()
                .msg,
            AppCtrlMsg::Ping
        );
    }
}
