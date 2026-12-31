// SPDX-License-Identifier: Apache-2.0
//! Ring-3 VT-x / VT-d Driver Domain VM lifecycle manager (`M72`/`M95`).

use alloc::{string::String, vec::Vec};

/// Auxiliary passthrough policy flags shared with `apps/driver-vm-srv/src/protocol.rs`.
const AUX_FLAG_CLAIM_AUDIO: u64 = 1 << 0;
const AUX_FLAG_CLAIM_I2C_INPUT: u64 = 1 << 1;
const AUX_FLAG_DISABLE_NET: u64 = 1 << 2;
const AUX_FLAG_DISABLE_STORAGE: u64 = 1 << 3;
const AUX_FLAG_STRICT_ISOLATION: u64 = 1 << 4;
const AUX_FLAG_CLAIM_AUDIO_I2C: u64 = 1 << 5;
const AUX_FLAG_CLAIM_USB_BT: u64 = 1 << 6;
const AUX_FLAG_CLAIM_SDHCI: u64 = 1 << 7;

const STRICT_MODE_MIN_RAM_MIB: u64 = 8192;
const MAX_DEVICE_OVERRIDES: usize = 16;

/// Driver-Domain VM isolation mode parsed from `/etc/sys/driver-domains.cfg`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum DriverDomainMode {
    #[default]
    Consolidated,
    Strict,
}

impl DriverDomainMode {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "consolidated" => Some(Self::Consolidated),
            "strict" => Some(Self::Strict),
            _ => None,
        }
    }
}

/// Per-subsystem Driver-Domain fallback policy parsed from `/etc/sys/driver-domains.cfg`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum SubsystemFallbackPolicy {
    #[default]
    Auto,
    Always,
    Off,
}

impl SubsystemFallbackPolicy {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "auto" => Some(Self::Auto),
            "always" => Some(Self::Always),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Explicit per-device PCIe ownership override parsed from `/etc/sys/driver-domains.cfg`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(super) enum DeviceOverrideOwner {
    Native,
    Domain,
}

impl DeviceOverrideOwner {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "native" => Some(Self::Native),
            "domain" => Some(Self::Domain),
            _ => None,
        }
    }
}

/// Single persisted `override=BB:DD.F=(native|domain)` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(super) struct PciDeviceOverride {
    pub(super) bdf: String,
    pub(super) owner: DeviceOverrideOwner,
}

/// Pure `#![no_std]` Driver-Domain boot policy parsed from `/etc/sys/driver-domains.cfg`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct DriverDomainPolicy {
    pub(super) mode: DriverDomainMode,
    pub(super) net_fallback: SubsystemFallbackPolicy,
    pub(super) storage_fallback: SubsystemFallbackPolicy,
    pub(super) audio_fallback: SubsystemFallbackPolicy,
    pub(super) input_fallback: SubsystemFallbackPolicy,
    #[allow(dead_code)]
    pub(super) overrides: Vec<PciDeviceOverride>,
}

fn normalize_pci_bdf(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let b = trimmed.as_bytes();
    if b.len() != 7 {
        return None;
    }
    if !b[0].is_ascii_hexdigit()
        || !b[1].is_ascii_hexdigit()
        || b[2] != b':'
        || !b[3].is_ascii_hexdigit()
        || !b[4].is_ascii_hexdigit()
        || b[5] != b'.'
        || !matches!(b[6], b'0'..=b'7')
    {
        return None;
    }
    let mut out = String::with_capacity(7);
    for &ch in b {
        out.push((ch as char).to_ascii_lowercase());
    }
    Some(out)
}

impl DriverDomainPolicy {
    /// Parses plain-text UTF-8 `key=value` lines matching `rbus-broker`'s codec byte-for-byte.
    pub(super) fn parse(text: &str) -> Self {
        let mut policy = Self::default();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            let val = raw_val.trim();
            match key {
                "version" => {}
                "mode" => {
                    if let Some(mode) = DriverDomainMode::parse(val) {
                        policy.mode = mode;
                    }
                }
                "net_fallback" => {
                    if let Some(fb) = SubsystemFallbackPolicy::parse(val) {
                        policy.net_fallback = fb;
                    }
                }
                "storage_fallback" => {
                    if let Some(fb) = SubsystemFallbackPolicy::parse(val) {
                        policy.storage_fallback = fb;
                    }
                }
                "audio_fallback" => {
                    if let Some(fb) = SubsystemFallbackPolicy::parse(val) {
                        policy.audio_fallback = fb;
                    }
                }
                "input_fallback" => {
                    if let Some(fb) = SubsystemFallbackPolicy::parse(val) {
                        policy.input_fallback = fb;
                    }
                }
                "override" => {
                    if let Some((raw_bdf, raw_owner)) = val.split_once('=')
                        && let Some(bdf) = normalize_pci_bdf(raw_bdf)
                        && let Some(owner) = DeviceOverrideOwner::parse(raw_owner)
                    {
                        if let Some(existing) = policy.overrides.iter_mut().find(|o| o.bdf == bdf) {
                            existing.owner = owner;
                        } else if policy.overrides.len() < MAX_DEVICE_OVERRIDES {
                            policy.overrides.push(PciDeviceOverride { bdf, owner });
                        }
                    }
                }
                _ => {}
            }
        }
        policy
    }

    pub(super) fn parse_bytes(bytes: &[u8]) -> Self {
        match core::str::from_utf8(bytes) {
            Ok(text) => Self::parse(text),
            Err(_) => Self::default(),
        }
    }

    pub(super) const fn allows_net_fallback(&self) -> bool {
        !matches!(self.net_fallback, SubsystemFallbackPolicy::Off)
    }

    pub(super) const fn allows_storage_fallback(&self) -> bool {
        !matches!(self.storage_fallback, SubsystemFallbackPolicy::Off)
    }

    pub(super) const fn allows_audio_fallback(&self) -> bool {
        !matches!(self.audio_fallback, SubsystemFallbackPolicy::Off)
    }

    pub(super) const fn should_take_input_fallback(&self, touchpad_exit: Option<u64>) -> bool {
        match self.input_fallback {
            SubsystemFallbackPolicy::Always => true,
            SubsystemFallbackPolicy::Auto => should_claim_i2c_input(touchpad_exit),
            SubsystemFallbackPolicy::Off => false,
        }
    }
}

/// Returns `true` strictly when native `i2c-hid-drv` exited with bring-up failure `E3..=E10`.
pub(super) const fn should_claim_i2c_input(touchpad_exit: Option<u64>) -> bool {
    matches!(touchpad_exit, Some(3..=10))
}

/// Returns `true` when an idle `xhci-drv` (zero attached USB HID/MSC/Net/Audio devices)
/// should be gracefully shut down before `driver-vm-srv` starts so internal CNVi Bluetooth on
/// Intel PCH xHCI (`00:14.0`) can be passed through safely.
///
/// Strictly refuses release during Live USB (`RAMDISK_DRV`) boots, whenever `xhci-drv` has any
/// attached native USB peripheral, or when no other native input driver (`i2c-hid`/`ps2`) exists.
pub(super) const fn should_release_idle_xhci(
    is_live_ramdisk: bool,
    xhci_has_devices: bool,
    has_other_native_input: bool,
) -> bool {
    !is_live_ramdisk && !xhci_has_devices && has_other_native_input
}

/// Resolves the `DRV_VM_OP_ATTACH_AUX` policy bitmask passed to `driver-vm-srv` at boot.
pub(super) fn compute_driver_vm_aux_flags(
    policy: &DriverDomainPolicy,
    native_audio_present: bool,
    touchpad_exit: Option<u64>,
    native_usb_claimed: bool,
    total_ram_mib: u64,
) -> u64 {
    let mut flags = 0u64;
    let claim_audio = match policy.audio_fallback {
        SubsystemFallbackPolicy::Always => true,
        SubsystemFallbackPolicy::Auto => !native_audio_present,
        SubsystemFallbackPolicy::Off => false,
    };
    if claim_audio {
        flags |= AUX_FLAG_CLAIM_AUDIO | AUX_FLAG_CLAIM_AUDIO_I2C;
    }
    if policy.should_take_input_fallback(touchpad_exit) {
        flags |= AUX_FLAG_CLAIM_I2C_INPUT;
    }
    if !policy.allows_net_fallback() {
        flags |= AUX_FLAG_DISABLE_NET;
    }
    if !policy.allows_storage_fallback() {
        flags |= AUX_FLAG_DISABLE_STORAGE;
    } else {
        flags |= AUX_FLAG_CLAIM_SDHCI;
    }
    if !native_usb_claimed && (policy.allows_net_fallback() || policy.allows_audio_fallback()) {
        flags |= AUX_FLAG_CLAIM_USB_BT;
    }
    if policy.mode == DriverDomainMode::Strict && total_ram_mib >= STRICT_MODE_MIN_RAM_MIB {
        flags |= AUX_FLAG_STRICT_ISOLATION;
    }
    flags
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use alloc::{format, string::String, vec};
    use rustic_sdk::{
        Error,
        abi::{ipc, runtime as abi},
        ipc::{Endpoint, Message},
        rbus::{
            ActionMask, AutonomyMode, CallRequest, ConfirmationPolicy, DEFAULT_BOOT_GEN,
            GrantIssuePayload, ResourceScope, SubjectId, Value,
        },
        runtime,
        vfs::VfsRights,
    };

    use super::super::drivers::{
        attach_audio_endpoint_to_rbus, probe_blk_geometry, probe_driver_info_words,
    };
    use super::super::{
        BLK_OP_EXIT, INPUT_OP_EXIT, InputDriverProbe, NET_OP_EXIT, PROBE_TIMEOUT_TICKS, RBusStack,
        SHUTDOWN_GRACE_TICKS, SND_OP_EXIT, VfsStack, connect_unprivileged_rbus, kill_and_reap,
        reap_with_grace, send_driver_exit, try_reap,
    };
    use super::DriverDomainPolicy;

    /// Control-channel opcodes shared with `apps/driver-vm-srv/src/protocol.rs`.
    const DRV_VM_OP_READY: u64 = 1;
    const DRV_VM_OP_EXIT: u64 = 2;
    const DRV_VM_OP_ATTACH_AUX: u64 = 3;

    /// Persisted Driver-Domain policy path on `RusticFS` (matching `rbus-broker` byte-for-byte).
    const DRIVER_DOMAINS_CONFIG_PATH: &str = "/etc/sys/driver-domains.cfg";
    /// Extended startup deadline (`30s` at 100 Hz) while `driver-vm-srv` streams `bzImage` +
    /// `initramfs` from VFS into guest EPT RAM and completes its initial VT-x entry probe.
    const DRIVER_VM_READY_TIMEOUT_TICKS: u64 = 3_000;

    /// Loads `/etc/sys/driver-domains.cfg` from VFS when available, cleanly falling back to defaults
    /// if VFS is offline, the file is missing, or its contents are corrupt.
    pub(in super::super) fn load_driver_domain_policy(
        vfs: Option<&mut VfsStack>,
    ) -> DriverDomainPolicy {
        let Some(vfs_stack) = vfs else {
            return DriverDomainPolicy::default();
        };
        match vfs_stack.client.read_to_vec(DRIVER_DOMAINS_CONFIG_PATH) {
            Ok(bytes) => DriverDomainPolicy::parse_bytes(&bytes),
            Err(_) => DriverDomainPolicy::default(),
        }
    }

    /// Estimates total host physical RAM in MiB from kernel `abi::INFO` for Strict-mode gating.
    pub(in super::super) fn estimate_total_ram_mib() -> u64 {
        runtime::control([abi::INFO, 0, 0, 0, 0, 0, 0, 0]).map_or(0, |info| {
            info[2]
                .saturating_add(info[7])
                .saturating_add(4096)
                .saturating_mul(4)
                / 1024
        })
    }

    /// Live handle to a persistent external-Linux Driver Domain VM managed by `supervisor`.
    pub(crate) struct DriverVmHandle {
        pub(in super::super) pid: u64,
        ctrl_ep: Endpoint,
        pub(in super::super) net_ep: Option<u64>,
        pub(in super::super) blk_ep: Option<u64>,
        pub(in super::super) snd_ep: Option<u64>,
        pub(in super::super) input_ep: Option<u64>,
        subject: SubjectId,
    }

    fn close_ep_token(token: u64) {
        if token != 0 {
            let _ = Endpoint::from_bootstrap(token).close();
        }
    }

    fn close_ep_tokens(tokens: &[u64]) {
        for &token in tokens {
            close_ep_token(token);
        }
    }

    fn attach_rpc_to_rbus(me: u64, rbus: &mut RBusStack, sup_rpc_ep: u64, child_pid: u64) {
        let Ok(moved) = runtime::control([
            abi::MOVE_ENDPOINT,
            me,
            sup_rpc_ep,
            rbus.rbus_pid,
            u64::from(ipc::READ | ipc::WRITE),
            0,
            0,
            0,
        ]) else {
            close_ep_token(sup_rpc_ep);
            return;
        };
        let rbus_rpc_ep = moved[0];
        let attach_req = CallRequest {
            service: String::from("broker"),
            action: String::from("attach_driver_vm"),
            resource: String::from("service:net"),
            args: vec![
                (String::from("endpoint"), Value::U64(rbus_rpc_ep)),
                (String::from("pid"), Value::U64(child_pid)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let attached = rbus
            .client
            .call(&attach_req)
            .is_ok_and(|resp| resp.status.is_ok());
        if !attached {
            let _ = runtime::control([
                abi::CLOSE_ENDPOINT,
                rbus.rbus_pid,
                rbus_rpc_ep,
                0,
                0,
                0,
                0,
                0,
            ]);
        }
    }

    /// Spawns builtin `driver-vm-srv` (`DRIVER_VM_SRV = 23`) with least-privilege capabilities:
    /// - `service:net` (`READ | WRITE | ADMIN`) RBus grant
    /// - optional read-only VFS endpoint strictly confined to `/var/pkg`
    /// - packed `(ctrl_ep, net_ep, rpc_ep, blk_ep)` passed as `START` arg 2
    /// - auxiliary `(snd_ep, input_ep, aux_flags)` registered over `ctrl_ep` via
    ///   [`DRV_VM_OP_ATTACH_AUX`]
    ///
    /// Behavior:
    /// - If an external Linux `bzImage` boots persistently, `driver-vm-srv` publishes telemetry
    ///   and sends [`DRV_VM_OP_READY`]; `sup_rpc_ep` is moved to `rbus-broker` via
    ///   `broker.attach_driver_vm`, and this function returns `Some(DriverVmHandle)` holding
    ///   `net_ep` for optional `net-srv` L2 attachment, `blk_ep` for VMD/RAID storage probing,
    ///   `snd_ep` for optional Audio-Domain fallback, and `input_ep` for gated I2C HID touchpad
    ///   fallback until [`stop_driver_vm`] runs at shutdown.
    /// - If the embedded microguest or standby path runs (e.g. CI VMs), `driver-vm-srv`
    ///   publishes telemetry, tears down all VM/VMO frames, closes its endpoints, and exits
    ///   immediately; this function closes all supervisor-side endpoints, reaps it, revokes the
    ///   RBus grant, and returns `None`.
    pub(in super::super) fn start_driver_vm(
        me: u64,
        vfs: Option<&mut VfsStack>,
        rbus: &mut RBusStack,
        aux_flags: u64,
    ) -> Option<DriverVmHandle> {
        let spawned = runtime::control([abi::SPAWN, abi::DRIVER_VM_SRV, 0, 0, 0, 0, 0, 0]).ok()?;
        let child_pid = spawned[0];

        let Ok(child_rbus_ep) = connect_unprivileged_rbus(rbus, child_pid) else {
            kill_and_reap(child_pid);
            return None;
        };

        let subject = SubjectId::new(DEFAULT_BOOT_GEN, child_pid);
        let grant = GrantIssuePayload {
            subject,
            scope: ResourceScope::Service(String::from("net")),
            actions: ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: None,
            snapshot_name: None,
        };
        if rbus.client.grant_issue(&grant).is_err() {
            let _ = rbus.client.revoke_subject(subject);
            kill_and_reap(child_pid);
            return None;
        }

        let child_vfs_ep = if let Some(vfs_stack) = vfs {
            match runtime::control([abi::CONNECT, vfs_stack.vfs_pid, child_pid, 0, 0, 0, 0, 0]) {
                Ok(pair) => {
                    let (vfs_ep, peer_ep) = (pair[0], pair[1]);
                    if vfs_stack
                        .client
                        .add_client(vfs_ep, child_pid, VfsRights::READ, "/var/pkg")
                        .is_ok()
                    {
                        peer_ep
                    } else {
                        let _ = runtime::control([
                            abi::CLOSE_ENDPOINT,
                            vfs_stack.vfs_pid,
                            vfs_ep,
                            0,
                            0,
                            0,
                            0,
                            0,
                        ]);
                        let _ = runtime::control([
                            abi::CLOSE_ENDPOINT,
                            child_pid,
                            peer_ep,
                            0,
                            0,
                            0,
                            0,
                            0,
                        ]);
                        0
                    }
                }
                Err(_) => 0,
            }
        } else {
            0
        };

        let Ok(ctrl_pair) = runtime::control([abi::CONNECT, me, child_pid, 0, 0, 0, 0, 0]) else {
            let _ = rbus.client.revoke_subject(subject);
            kill_and_reap(child_pid);
            return None;
        };
        let (sup_ctrl_token, child_ctrl_ep) = (ctrl_pair[0], ctrl_pair[1]);

        let Ok(net_pair) = runtime::control([abi::CONNECT, me, child_pid, 0, 0, 0, 0, 0]) else {
            close_ep_token(sup_ctrl_token);
            let _ = rbus.client.revoke_subject(subject);
            kill_and_reap(child_pid);
            return None;
        };
        let (sup_net_ep, drv_net_ep) = (net_pair[0], net_pair[1]);

        let Ok(rpc_pair) = runtime::control([abi::CONNECT, me, child_pid, 0, 0, 0, 0, 0]) else {
            close_ep_token(sup_net_ep);
            close_ep_token(sup_ctrl_token);
            let _ = rbus.client.revoke_subject(subject);
            kill_and_reap(child_pid);
            return None;
        };
        let (sup_rpc_ep, drv_rpc_ep) = (rpc_pair[0], rpc_pair[1]);

        let Ok(blk_pair) = runtime::control([abi::CONNECT, me, child_pid, 0, 0, 0, 0, 0]) else {
            close_ep_tokens(&[sup_rpc_ep, sup_net_ep, sup_ctrl_token]);
            let _ = rbus.client.revoke_subject(subject);
            kill_and_reap(child_pid);
            return None;
        };
        let (sup_blk_ep, drv_blk_ep) = (blk_pair[0], blk_pair[1]);

        let Ok(snd_pair) = runtime::control([abi::CONNECT, me, child_pid, 0, 0, 0, 0, 0]) else {
            close_ep_tokens(&[sup_blk_ep, sup_rpc_ep, sup_net_ep, sup_ctrl_token]);
            let _ = rbus.client.revoke_subject(subject);
            kill_and_reap(child_pid);
            return None;
        };
        let (sup_snd_ep, drv_snd_ep) = (snd_pair[0], snd_pair[1]);

        let Ok(input_pair) = runtime::control([abi::CONNECT, me, child_pid, 0, 0, 0, 0, 0]) else {
            close_ep_tokens(&[
                sup_snd_ep,
                sup_blk_ep,
                sup_rpc_ep,
                sup_net_ep,
                sup_ctrl_token,
            ]);
            let _ = rbus.client.revoke_subject(subject);
            kill_and_reap(child_pid);
            return None;
        };
        let (sup_input_ep, drv_input_ep) = (input_pair[0], input_pair[1]);

        let ctrl_ep = Endpoint::from_bootstrap(sup_ctrl_token);
        let max_u16 = u64::from(u16::MAX);
        if child_ctrl_ep > max_u16
            || drv_net_ep > max_u16
            || drv_rpc_ep > max_u16
            || drv_blk_ep > max_u16
        {
            close_ep_tokens(&[sup_input_ep, sup_snd_ep, sup_blk_ep, sup_rpc_ep, sup_net_ep]);
            let _ = ctrl_ep.close();
            let _ = rbus.client.revoke_subject(subject);
            kill_and_reap(child_pid);
            return None;
        }

        let packed_ctrl = (child_ctrl_ep & 0xFFFF)
            | ((drv_net_ep & 0xFFFF) << 16)
            | ((drv_rpc_ep & 0xFFFF) << 32)
            | ((drv_blk_ep & 0xFFFF) << 48);

        // Enqueue `DRV_VM_OP_ATTACH_AUX` on `ctrl_ep` right before `START` so `driver-vm-srv`
        // deterministically reads `aux_flags` and `(drv_snd_ep, drv_input_ep)` on its first
        // non-blocking poll before `probe_hardware()` without any SMP startup race.
        let aux_req = abi::encode([
            DRV_VM_OP_ATTACH_AUX,
            drv_snd_ep,
            drv_input_ep,
            aux_flags,
            0,
            0,
            0,
            0,
        ]);
        let aux_queued = Message::new(3, &aux_req)
            .ok()
            .is_some_and(|msg| ctrl_ep.send(&msg).is_ok());
        if !aux_queued
            || runtime::control([
                abi::START,
                child_pid,
                child_rbus_ep,
                child_vfs_ep,
                packed_ctrl,
                0,
                0,
                0,
            ])
            .is_err()
        {
            close_ep_tokens(&[sup_input_ep, sup_snd_ep, sup_blk_ep, sup_rpc_ep, sup_net_ep]);
            let _ = ctrl_ep.close();
            let _ = rbus.client.revoke_subject(subject);
            kill_and_reap(child_pid);
            return None;
        }

        let deadline =
            runtime::clock().saturating_add(DRIVER_VM_READY_TIMEOUT_TICKS.max(PROBE_TIMEOUT_TICKS));
        loop {
            match ctrl_ep.receive() {
                Ok(msg) => {
                    if msg.sender() == child_pid
                        && let Ok(words) = abi::decode(msg.payload())
                        && words[0] == DRV_VM_OP_READY
                    {
                        attach_rpc_to_rbus(me, rbus, sup_rpc_ep, child_pid);
                        return Some(DriverVmHandle {
                            pid: child_pid,
                            ctrl_ep,
                            net_ep: Some(sup_net_ep),
                            blk_ep: Some(sup_blk_ep),
                            snd_ep: Some(sup_snd_ep),
                            input_ep: Some(sup_input_ep),
                            subject,
                        });
                    }
                }
                Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                    if try_reap(child_pid) {
                        close_ep_tokens(&[
                            sup_input_ep,
                            sup_snd_ep,
                            sup_blk_ep,
                            sup_rpc_ep,
                            sup_net_ep,
                        ]);
                        let _ = ctrl_ep.close();
                        let _ = rbus.client.revoke_subject(subject);
                        return None;
                    }
                    if runtime::clock() >= deadline {
                        break;
                    }
                    if matches!(
                        runtime::wait_set(&[ctrl_ep.token()], 10),
                        Err(abi::Error::Closed)
                    ) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        close_ep_tokens(&[sup_input_ep, sup_snd_ep, sup_blk_ep, sup_rpc_ep, sup_net_ep]);
        let _ = ctrl_ep.close();
        reap_with_grace(child_pid, SHUTDOWN_GRACE_TICKS);
        let _ = rbus.client.revoke_subject(subject);
        None
    }

    /// Probes `NET_OP_INFO` on the live `driver-vm-srv` L2 Ethernet endpoint and takes ownership
    /// of it for `net-srv` when no native PCIe or USB-Ethernet NIC is available.
    pub(in super::super) fn take_driver_vm_net(
        driver_vm: &mut Option<DriverVmHandle>,
    ) -> Option<(u64, u64, u64, &'static str)> {
        let vm = driver_vm.as_mut()?;
        let sup_net_ep = vm.net_ep.take()?;
        let probe = Endpoint::from_bootstrap(sup_net_ep);
        if let Some(words) = probe_driver_info_words(&probe, vm.pid) {
            let label = match words[3] {
                10 => "driver-vm-wifi",
                11 => "driver-vm-eth",
                _ => "driver-vm-virt",
            };
            Some((vm.pid, sup_net_ep, abi::DRIVER_VM_SRV, label))
        } else {
            send_driver_exit(&probe, NET_OP_EXIT);
            let _ = probe.close();
            None
        }
    }

    /// Detaches and closes an unused `driver-vm-srv` L2 Ethernet endpoint when a native or USB NIC
    /// was selected instead.
    pub(in super::super) fn close_unused_driver_vm_net(driver_vm: &mut Option<DriverVmHandle>) {
        if let Some(vm) = driver_vm.as_mut()
            && let Some(nep) = vm.net_ep.take()
        {
            let ep = Endpoint::from_bootstrap(nep);
            send_driver_exit(&ep, NET_OP_EXIT);
            let _ = ep.close();
        }
    }

    /// Appends one probed target disk and its GPT summary to the hardware-inventory CSV strings.
    pub(in super::super) fn append_probed_disk_csv(
        disks_csv: &mut String,
        disk_gpt_csv: &mut String,
        drv: &str,
        sectors: u64,
        gpt: &super::super::disk_probe::DiskGptProbe,
    ) {
        let mib = (sectors.saturating_mul(512)) / (1024 * 1024);
        if !disks_csv.is_empty() {
            disks_csv.push(',');
        }
        disks_csv.push_str(&format!("{drv}:{sectors}:{mib}"));
        if !disk_gpt_csv.is_empty() {
            disk_gpt_csv.push(',');
        }
        disk_gpt_csv.push_str(&format!(
            "{drv}:{}:{}:{}:{}:{}",
            u8::from(gpt.has_gpt),
            u8::from(gpt.has_esp),
            gpt.part_count,
            gpt.free_mib,
            gpt.os_label
        ));
    }

    /// Probes geometry and UEFI GPT layout of a live `driver-vm-srv` VMD/RAID block disk without
    /// closing `blk_ep` or sending [`BLK_OP_EXIT`], leaving the endpoint reusable for installation.
    pub(in super::super) fn probe_driver_vm_disk(
        driver_vm: Option<&DriverVmHandle>,
    ) -> Option<(u64, super::super::disk_probe::DiskGptProbe)> {
        let vm = driver_vm?;
        let sup_blk_ep = vm.blk_ep?;
        let ep = Endpoint::from_bootstrap(sup_blk_ep);
        let sectors = probe_blk_geometry(&ep, vm.pid)?;
        let gpt = super::super::disk_probe::probe_disk_gpt(&ep, vm.pid, sectors);
        Some((sectors, gpt))
    }

    /// Takes ownership of the live `driver-vm-srv` `BLK_OP_*` endpoint for `/bin/installer.elf`.
    ///
    /// Restores `vm.blk_ep` when `BLK_OP_GEOMETRY` reports no ready disk (`sectors == 0`).
    pub(in super::super) fn take_driver_vm_blk(
        driver_vm: Option<&mut DriverVmHandle>,
    ) -> Option<(u64, u64, u64)> {
        let vm = driver_vm?;
        let sup_blk_ep = vm.blk_ep.take()?;
        let ep = Endpoint::from_bootstrap(sup_blk_ep);
        if let Some(sectors) = probe_blk_geometry(&ep, vm.pid) {
            Some((vm.pid, sup_blk_ep, sectors))
        } else {
            vm.blk_ep = Some(sup_blk_ep);
            None
        }
    }

    /// Detaches and closes an unused `driver-vm-srv` block endpoint when storage fallback is `off`.
    pub(in super::super) fn close_unused_driver_vm_blk(driver_vm: &mut Option<DriverVmHandle>) {
        if let Some(vm) = driver_vm.as_mut()
            && let Some(bep) = vm.blk_ep.take()
        {
            let ep = Endpoint::from_bootstrap(bep);
            send_driver_exit(&ep, BLK_OP_EXIT);
            let _ = ep.close();
        }
    }

    /// Probes `INPUT_OP_INFO` on the live `driver-vm-srv` input endpoint and returns an
    /// [`InputDriverProbe`] when at least one guest input device (`words[1] > 0`) is exposed.
    ///
    /// Detaches and closes the unused `input_ep` with [`INPUT_OP_EXIT`] (without stopping the VM)
    /// when no guest input devices are present.
    pub(in super::super) fn take_driver_vm_input(
        driver_vm: &mut Option<DriverVmHandle>,
    ) -> Option<InputDriverProbe> {
        let vm = driver_vm.as_mut()?;
        let sup_input_ep = vm.input_ep.take()?;
        let probe = Endpoint::from_bootstrap(sup_input_ep);
        if let Some(words) = probe_driver_info_words(&probe, vm.pid)
            && words[1] > 0
        {
            Some(InputDriverProbe {
                pid: vm.pid,
                driver_id: abi::DRIVER_VM_SRV,
                sup_ep: sup_input_ep,
                usb_block_ep: None,
                usb_net_ep: None,
                usb_audio_ep: None,
                usb_devices_active: false,
            })
        } else {
            send_driver_exit(&probe, INPUT_OP_EXIT);
            let _ = probe.close();
            None
        }
    }

    /// Detaches and closes an unused `driver-vm-srv` input endpoint when native input is active.
    pub(in super::super) fn close_unused_driver_vm_input(driver_vm: &mut Option<DriverVmHandle>) {
        if let Some(vm) = driver_vm.as_mut()
            && let Some(iep) = vm.input_ep.take()
        {
            let ep = Endpoint::from_bootstrap(iep);
            send_driver_exit(&ep, INPUT_OP_EXIT);
            let _ = ep.close();
        }
    }

    /// Probes `SND_OP_INFO` on the live `driver-vm-srv` audio endpoint and attaches it to
    /// `rbus-broker` via `broker.attach_audio` when at least one output stream (`words[1] > 0`)
    /// is exposed and no native/USB audio backend was attached.
    pub(in super::super) fn take_driver_vm_audio(
        me: u64,
        rbus: &mut RBusStack,
        driver_vm: &mut Option<DriverVmHandle>,
    ) -> Option<(u64, u64)> {
        let vm = driver_vm.as_mut()?;
        let sup_snd_ep = vm.snd_ep.take()?;
        let probe = Endpoint::from_bootstrap(sup_snd_ep);
        if let Some(words) = probe_driver_info_words(&probe, vm.pid)
            && words[1] > 0
        {
            if attach_audio_endpoint_to_rbus(me, rbus, sup_snd_ep, vm.pid, true) {
                return Some((vm.pid, abi::DRIVER_VM_SRV));
            }
            return None;
        }
        send_driver_exit(&probe, SND_OP_EXIT);
        let _ = probe.close();
        None
    }

    /// Detaches and closes an unused `driver-vm-srv` audio endpoint when native or USB audio
    /// was selected instead.
    pub(in super::super) fn close_unused_driver_vm_audio(driver_vm: &mut Option<DriverVmHandle>) {
        if let Some(vm) = driver_vm.as_mut()
            && let Some(sep) = vm.snd_ep.take()
        {
            let ep = Endpoint::from_bootstrap(sep);
            send_driver_exit(&ep, SND_OP_EXIT);
            let _ = ep.close();
        }
    }

    /// Gracefully signals [`DRV_VM_OP_EXIT`] to a live persistent Driver Domain VM,
    /// reaps the process cleanly so all VM/VMO frames are reclaimed, and revokes its RBus grant.
    pub(in super::super) fn stop_driver_vm(
        mut handle: Option<DriverVmHandle>,
        rbus: Option<&mut RBusStack>,
    ) {
        let Some(mut handle) = handle.take() else {
            return;
        };
        if let Some(nep) = handle.net_ep.take() {
            let ep = Endpoint::from_bootstrap(nep);
            send_driver_exit(&ep, NET_OP_EXIT);
            let _ = ep.close();
        }
        if let Some(bep) = handle.blk_ep.take() {
            let ep = Endpoint::from_bootstrap(bep);
            send_driver_exit(&ep, BLK_OP_EXIT);
            let _ = ep.close();
        }
        if let Some(sep) = handle.snd_ep.take() {
            let ep = Endpoint::from_bootstrap(sep);
            send_driver_exit(&ep, SND_OP_EXIT);
            let _ = ep.close();
        }
        if let Some(iep) = handle.input_ep.take() {
            let ep = Endpoint::from_bootstrap(iep);
            send_driver_exit(&ep, INPUT_OP_EXIT);
            let _ = ep.close();
        }
        send_driver_exit(&handle.ctrl_ep, DRV_VM_OP_EXIT);
        let _ = handle.ctrl_ep.close();
        reap_with_grace(handle.pid, SHUTDOWN_GRACE_TICKS);
        if let Some(rbus_stack) = rbus {
            let _ = rbus_stack.client.revoke_subject(handle.subject);
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(super) use guest::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aux_flag_bit_positions_match_locked_contract() {
        assert_eq!(AUX_FLAG_CLAIM_AUDIO, 1 << 0);
        assert_eq!(AUX_FLAG_CLAIM_I2C_INPUT, 1 << 1);
        assert_eq!(AUX_FLAG_DISABLE_NET, 1 << 2);
        assert_eq!(AUX_FLAG_DISABLE_STORAGE, 1 << 3);
        assert_eq!(AUX_FLAG_STRICT_ISOLATION, 1 << 4);
        assert_eq!(AUX_FLAG_CLAIM_AUDIO_I2C, 1 << 5);
        assert_eq!(AUX_FLAG_CLAIM_USB_BT, 1 << 6);
        assert_eq!(AUX_FLAG_CLAIM_SDHCI, 1 << 7);
    }

    #[test]
    fn default_nvme_policy_sets_audio_i2c_usb_bt_and_sdhci_when_native_usb_is_unclaimed() {
        let policy = DriverDomainPolicy::default();
        let flags = compute_driver_vm_aux_flags(&policy, false, None, false, 16_384);
        assert_ne!(flags & AUX_FLAG_CLAIM_AUDIO, 0);
        assert_ne!(flags & AUX_FLAG_CLAIM_AUDIO_I2C, 0);
        assert_ne!(flags & AUX_FLAG_CLAIM_USB_BT, 0);
        assert_ne!(flags & AUX_FLAG_CLAIM_SDHCI, 0);
        assert_eq!(flags & AUX_FLAG_CLAIM_I2C_INPUT, 0);
        assert_eq!(flags & AUX_FLAG_DISABLE_NET, 0);
        assert_eq!(flags & AUX_FLAG_DISABLE_STORAGE, 0);
    }

    #[test]
    fn usb_bt_flag_is_never_set_when_native_usb_is_claimed() {
        let always_all = DriverDomainPolicy::parse_bytes(
            b"mode=strict\nnet_fallback=always\nstorage_fallback=always\naudio_fallback=always\ninput_fallback=always\n",
        );
        let flags = compute_driver_vm_aux_flags(&always_all, false, Some(5), true, 16_384);
        assert_eq!(flags & AUX_FLAG_CLAIM_USB_BT, 0);
        assert_ne!(flags & AUX_FLAG_CLAIM_AUDIO, 0);
        assert_ne!(flags & AUX_FLAG_CLAIM_AUDIO_I2C, 0);
        assert_ne!(flags & AUX_FLAG_CLAIM_I2C_INPUT, 0);
        assert_ne!(flags & AUX_FLAG_CLAIM_SDHCI, 0);
        assert_ne!(flags & AUX_FLAG_STRICT_ISOLATION, 0);
    }

    #[test]
    fn audio_i2c_sdhci_and_usb_bt_honor_subsystem_disable_policies() {
        // Native audio present -> neither audio nor audio-I2C claimed under Auto.
        let auto = DriverDomainPolicy::default();
        let with_native_audio = compute_driver_vm_aux_flags(&auto, true, None, false, 8_192);
        assert_eq!(with_native_audio & AUX_FLAG_CLAIM_AUDIO, 0);
        assert_eq!(with_native_audio & AUX_FLAG_CLAIM_AUDIO_I2C, 0);
        assert_ne!(with_native_audio & AUX_FLAG_CLAIM_USB_BT, 0);
        assert_ne!(with_native_audio & AUX_FLAG_CLAIM_SDHCI, 0);

        // Storage fallback off disables SDHCI; net+audio fallback off disables USB/BT & audio I2C.
        let all_off = DriverDomainPolicy::parse(
            "net_fallback=off\nstorage_fallback=off\naudio_fallback=off\ninput_fallback=off\n",
        );
        let flags = compute_driver_vm_aux_flags(&all_off, false, Some(4), false, 16_384);
        assert_eq!(flags & AUX_FLAG_CLAIM_AUDIO, 0);
        assert_eq!(flags & AUX_FLAG_CLAIM_AUDIO_I2C, 0);
        assert_eq!(flags & AUX_FLAG_CLAIM_USB_BT, 0);
        assert_eq!(flags & AUX_FLAG_CLAIM_SDHCI, 0);
        assert_ne!(flags & AUX_FLAG_DISABLE_NET, 0);
        assert_ne!(flags & AUX_FLAG_DISABLE_STORAGE, 0);
    }

    #[test]
    fn idle_xhci_release_policy_preserves_live_usb_and_active_peripherals() {
        assert!(should_release_idle_xhci(false, false, true));
        assert!(!should_release_idle_xhci(true, false, true));
        assert!(!should_release_idle_xhci(false, true, true));
        assert!(!should_release_idle_xhci(false, false, false));
        assert!(!should_release_idle_xhci(true, true, true));
    }
}
