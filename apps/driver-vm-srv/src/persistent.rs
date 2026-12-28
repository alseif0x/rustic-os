// SPDX-License-Identifier: Apache-2.0
//! Persistent event-driven Driver-Domain VM supervisor loop with live `NET_OP_*`
//! L2 Ethernet IPC+VMO bridging, live `DRV_RPC_OP_*` Wi-Fi/BT/FLR control RPC,
//! VFS zero-heap-buffer streaming, and in-place PCIe FLR VM restart (`M95`/`M97`).

const DEFAULT_IDLE_SLEEP_NS: u64 = 50_000_000;
const MIN_IDLE_SLEEP_NS: u64 = 1_000_000;
const MAX_IDLE_SLEEP_NS: u64 = 50_000_000;
const TICK_NS: u64 = 10_000_000;

/// Computes bounded `wait_set` sleep ticks honoring both the emulated Local APIC
/// next timer deadline and any deferred `NET_OP_RECV_FRAME` timeout deadline.
pub const fn compute_idle_wait_ticks(
    lapic_deadline_ns: Option<u64>,
    pending_net_rem_ticks: Option<u64>,
) -> u64 {
    let raw_ns = match lapic_deadline_ns {
        Some(ns) => ns,
        None => DEFAULT_IDLE_SLEEP_NS,
    };
    let clamped_ns = if raw_ns < MIN_IDLE_SLEEP_NS {
        MIN_IDLE_SLEEP_NS
    } else if raw_ns > MAX_IDLE_SLEEP_NS {
        MAX_IDLE_SLEEP_NS
    } else {
        raw_ns
    };
    let mut ticks = clamped_ns.div_ceil(TICK_NS);
    if ticks < 1 {
        ticks = 1;
    } else if ticks > 5 {
        ticks = 5;
    }
    if let Some(rem) = pending_net_rem_ticks {
        let bounded = if rem == 0 { 1 } else { rem };
        if bounded < ticks {
            ticks = bounded;
        }
    }
    ticks
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::compute_idle_wait_ticks;
    use crate::{
        blk_ipc::GuestBlkIpcServer,
        devices::PlatformDevices,
        guest_mem::{ChunkedGuestMem, GuestMem},
        linux_boot::{
            DEFAULT_CMDLINE, StreamSection, load_linux_bzimage_stream, parse_bzimage_header_sized,
        },
        net_ipc::{GuestNetIpcServer, chip_code_for_net_kind},
        protocol::{DRV_VM_OP_EXIT, DRV_VM_OP_READY, DriverDomainReport},
        rpc_ipc::{GuestRpcIpcServer, RpcRuntimeFlags},
        runtime::{DriverDomainRuntime, RunSliceResult},
        virtio_mmio::VirtioMmioBus,
        vmm::{
            guest_hw::{
                HardwareIrqForwarder, HardwareVcpu, PreparedBzImageVm, ProbedHardware,
                alloc_guest_ram_chunks, attach_passthrough_devices, format_backend,
                prepare_bzimage_vm, probe_hardware, reclaim_pci_by_bdf, release_guest_ram_chunks,
            },
            guest_ram_candidates,
        },
    };
    use alloc::{string::String, vec, vec::Vec};
    use rustic_sdk::{
        Error,
        abi::{ipc, runtime as abi},
        ipc::{Endpoint, Message},
        runtime as sdk_runtime, time,
        vfs::{OpenFlags, SeekFrom, VfsClient},
        vm::{CAP_UNRESTRICTED_GUEST, EPT_RWX, Vm},
    };

    const INITIAL_BOOT_SLICE_STEPS: u32 = 8_192;
    const INITIAL_BOOT_SLICE_EXT_INTR: u32 = 1_024;
    const PERSISTENT_SLICE_MAX_STEPS: u32 = 1_024;
    const PERSISTENT_SLICE_MAX_EXT_INTR: u32 = 256;
    const GRACEFUL_SHUTDOWN_STEPS: u32 = 64;

    /// Live bootstrap IPC endpoints owned by persistent `driver-vm-srv`.
    pub struct DriverVmEndpoints {
        pub ctrl_ep: Endpoint,
        pub net_ep: Option<Endpoint>,
        pub rpc_ep: Option<Endpoint>,
        pub blk_ep: Option<Endpoint>,
    }

    impl DriverVmEndpoints {
        fn close_all(self) {
            let _ = self.ctrl_ep.close();
            if let Some(ep) = self.net_ep {
                let _ = ep.close();
            }
            if let Some(ep) = self.rpc_ep {
                let _ = ep.close();
            }
            if let Some(ep) = self.blk_ep {
                let _ = ep.close();
            }
        }
    }

    /// VFS image descriptors streamed directly into guest VMO RAM without heap buffering.
    pub struct VfsGuestImages<'a> {
        pub bz_path: &'a str,
        pub bz_len: usize,
        pub initrd_path: Option<&'a str>,
        pub initrd_len: usize,
    }

    fn send_ready_signal(ctrl_ep: &Endpoint) -> bool {
        let payload = abi::encode([DRV_VM_OP_READY, 0, 0, 0, 0, 0, 0, 0]);
        let Ok(msg) = Message::new(1, &payload) else {
            return false;
        };
        ctrl_ep.send(&msg).is_ok()
    }

    fn poll_ctrl_exit(ctrl_ep: &Endpoint) -> bool {
        loop {
            match ctrl_ep.receive() {
                Ok(msg) => {
                    if let Ok(words) = abi::decode(msg.payload())
                        && words[0] == DRV_VM_OP_EXIT
                    {
                        return true;
                    }
                }
                Err(Error::Ipc(ipc::Error::WouldBlock)) => return false,
                Err(_) => return true,
            }
        }
    }

    fn stream_vfs_file_to_guest(
        vfs: &mut VfsClient,
        path: &str,
        file_offset: u64,
        mem: &mut dyn GuestMem,
        mut dst_gpa: u64,
        mut remaining: usize,
        scratch: &mut [u8],
    ) -> bool {
        let Ok(fd) = vfs.open(path, OpenFlags::READ) else {
            return false;
        };
        if file_offset != 0 && vfs.seek(fd, SeekFrom::Start(file_offset)).is_err() {
            let _ = vfs.close(fd);
            return false;
        }
        let mut ok = true;
        while remaining > 0 {
            let want = remaining.min(scratch.len());
            match vfs.read(fd, &mut scratch[..want]) {
                Ok(0) => {
                    ok = false;
                    break;
                }
                Ok(n) => {
                    if !mem.write_bytes(dst_gpa, &scratch[..n]) {
                        ok = false;
                        break;
                    }
                    dst_gpa = dst_gpa.saturating_add(n as u64);
                    remaining -= n;
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        let _ = vfs.close(fd);
        ok
    }

    fn prepare_bzimage_vm_from_vfs(
        hw: &mut ProbedHardware,
        vfs: &mut VfsClient,
        bz_path: &str,
        bz_len: usize,
        initrd_path: Option<&str>,
        initrd_len: usize,
    ) -> Option<PreparedBzImageVm> {
        let mut header = [0u8; 1024];
        {
            let Ok(fd) = vfs.open(bz_path, OpenFlags::READ) else {
                hw.report.backend = String::from("bzimage-open-failed");
                return None;
            };
            let mut got = 0usize;
            while got < header.len() {
                match vfs.read(fd, &mut header[got..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got += n,
                }
            }
            let _ = vfs.close(fd);
            if got < header.len() {
                hw.report.backend = String::from("bzimage-invalid");
                return None;
            }
        }
        let Ok(hdr) = parse_bzimage_header_sized(&header, bz_len) else {
            hw.report.backend = String::from("bzimage-invalid");
            return None;
        };

        let Ok(vm) = Vm::create() else {
            hw.report.backend = String::from("vm-create-failed");
            return None;
        };
        let candidates = guest_ram_candidates(true, bz_len, initrd_len);
        let Some(mut ram_chunks) = candidates.into_iter().find_map(alloc_guest_ram_chunks) else {
            let _ = vm.destroy();
            hw.report.backend = String::from("vm-vmo-oom");
            return None;
        };

        let load_res = {
            let mut slices = Vec::with_capacity(ram_chunks.len());
            for (_, mapping) in &mut ram_chunks {
                let Some(slice) = mapping.as_mut_slice() else {
                    drop(slices);
                    release_guest_ram_chunks(ram_chunks);
                    let _ = vm.destroy();
                    return None;
                };
                slices.push(slice);
            }
            let mut mem = ChunkedGuestMem::new(&mut slices);
            let mut scratch = vec![0u8; 64 * 1024];
            load_linux_bzimage_stream(
                &mut mem,
                &header,
                bz_len,
                initrd_len,
                DEFAULT_CMDLINE,
                |section, dst, gpa, len| match section {
                    StreamSection::KernelPayload => stream_vfs_file_to_guest(
                        vfs,
                        bz_path,
                        hdr.payload_offset as u64,
                        dst,
                        gpa,
                        len,
                        &mut scratch,
                    ),
                    StreamSection::Initrd => match initrd_path {
                        Some(p) if len > 0 => {
                            stream_vfs_file_to_guest(vfs, p, 0, dst, gpa, len, &mut scratch)
                        }
                        _ => true,
                    },
                },
            )
        };
        let Ok((vcpu, _hdr)) = load_res else {
            release_guest_ram_chunks(ram_chunks);
            let _ = vm.destroy();
            hw.report.backend = String::from("bzimage-invalid");
            return None;
        };

        let mut gpa = 0u64;
        for (vmo, mapping) in &ram_chunks {
            if vm.map_ept(gpa, vmo, EPT_RWX).is_err() {
                release_guest_ram_chunks(ram_chunks);
                let _ = vm.destroy();
                return None;
            }
            gpa = gpa.saturating_add(mapping.len() as u64);
        }

        let (passthrough_bound, pci_bus, slot_irqs) = attach_passthrough_devices(&vm, hw);
        let mut bus = VirtioMmioBus::new();
        bus.set_auto_loopback_reply(false);
        let devices = PlatformDevices::with_pci_bus(pci_bus);

        Some(PreparedBzImageVm {
            vm,
            ram_chunks,
            vcpu,
            bus,
            devices,
            passthrough_bound,
            slot_irqs,
        })
    }

    /// Streams `/var/pkg/bzImage` (and optional `/var/pkg/initramfs.cpio.gz`) directly from
    /// VFS into guest VMO RAM (64 KiB heap scratch) and runs the persistent event-driven
    /// Driver Domain VM with live `net_ep`, `rpc_ep`, and FLR restart support.
    pub fn run_persistent_driver_domain_from_vfs(
        vfs: &mut VfsClient,
        images: VfsGuestImages<'_>,
        driver_domain_pkg: bool,
        endpoints: DriverVmEndpoints,
        mut on_report: impl FnMut(&DriverDomainReport),
    ) {
        let mut hw = probe_hardware(driver_domain_pkg);
        hw.report.guest_kind = String::from("linux-bzimage");
        if !hw.report.vtx_supported
            || !hw.report.ept_supported
            || (hw.caps & CAP_UNRESTRICTED_GUEST) == 0
        {
            hw.report.backend = String::from("standby-no-vtx");
            hw.report.guest_log = String::from("VT-x/SVM unrestricted guest unavailable");
            on_report(&hw.report);
            endpoints.close_all();
            return;
        }

        // Quiesce passthrough hardware via FLR prior to first VM attachment & record FLR capability.
        let net_flr = hw
            .net_pci
            .as_ref()
            .is_some_and(|pci| pci.reset_flr().unwrap_or(false));
        let storage_flr = hw
            .storage_pci
            .as_ref()
            .is_some_and(|pci| pci.reset_flr().unwrap_or(false));
        let flr_supported = net_flr || storage_flr;

        let Some(prep) = prepare_bzimage_vm_from_vfs(
            &mut hw,
            vfs,
            images.bz_path,
            images.bz_len,
            images.initrd_path,
            images.initrd_len,
        ) else {
            on_report(&hw.report);
            endpoints.close_all();
            drop(hw.net_pci);
            drop(hw.storage_pci);
            return;
        };

        drive_persistent_lifecycle(
            hw,
            prep,
            flr_supported,
            endpoints,
            |hw_ref| {
                prepare_bzimage_vm_from_vfs(
                    hw_ref,
                    vfs,
                    images.bz_path,
                    images.bz_len,
                    images.initrd_path,
                    images.initrd_len,
                )
            },
            on_report,
        );
    }

    /// Boots an external Linux `bzImage` Driver Domain in persistent event-driven mode from
    /// caller-provided slices with live `net_ep`, `rpc_ep`, and FLR restart support.
    pub fn run_persistent_driver_domain(
        external_bzimage: (&[u8], Option<&[u8]>),
        driver_domain_pkg: bool,
        endpoints: DriverVmEndpoints,
        mut on_report: impl FnMut(&DriverDomainReport),
    ) {
        let mut hw = probe_hardware(driver_domain_pkg);
        hw.report.guest_kind = String::from("linux-bzimage");
        if !hw.report.vtx_supported
            || !hw.report.ept_supported
            || (hw.caps & CAP_UNRESTRICTED_GUEST) == 0
        {
            hw.report.backend = String::from("standby-no-vtx");
            hw.report.guest_log = String::from("VT-x/SVM unrestricted guest unavailable");
            on_report(&hw.report);
            endpoints.close_all();
            return;
        }

        let net_flr = hw
            .net_pci
            .as_ref()
            .is_some_and(|pci| pci.reset_flr().unwrap_or(false));
        let storage_flr = hw
            .storage_pci
            .as_ref()
            .is_some_and(|pci| pci.reset_flr().unwrap_or(false));
        let flr_supported = net_flr || storage_flr;

        let (bz_bytes, initrd_opt) = external_bzimage;
        let Some(prep) = prepare_bzimage_vm(&mut hw, bz_bytes, initrd_opt, true, false) else {
            on_report(&hw.report);
            endpoints.close_all();
            drop(hw.net_pci);
            drop(hw.storage_pci);
            return;
        };

        drive_persistent_lifecycle(
            hw,
            prep,
            flr_supported,
            endpoints,
            |hw_ref| prepare_bzimage_vm(hw_ref, bz_bytes, initrd_opt, true, false),
            on_report,
        );
    }

    enum EpochExit {
        Done,
        Restart { rpc_corr: u64 },
    }

    fn reset_report_for_restart(report: &mut DriverDomainReport, restart_count: u64) {
        report.vm_running = false;
        report.guest_exits = 0;
        report.guest_log.clear();
        report.virtio_mmio_exits = 0;
        report.tx_frames = 0;
        report.rx_frames = 0;
        report.vmresume_count = 0;
        report.l2_bridged_tx = 0;
        report.l2_bridged_rx = 0;
        report.dd_agent_ready = false;
        report.dd_kernel_ver.clear();
        report.storage_sectors = 0;
        report.storage_model = String::from("none");
        report.restart_count = restart_count;
    }

    fn drive_persistent_lifecycle(
        mut hw: ProbedHardware,
        initial_prep: PreparedBzImageVm,
        mut flr_supported: bool,
        endpoints: DriverVmEndpoints,
        mut reload_vm: impl FnMut(&mut ProbedHardware) -> Option<PreparedBzImageVm>,
        mut on_report: impl FnMut(&DriverDomainReport),
    ) {
        let chip_code = chip_code_for_net_kind(&hw.report.net_kind);
        let ctrl_ep = endpoints.ctrl_ep;
        let mut net_server = GuestNetIpcServer::new(endpoints.net_ep, chip_code);
        let mut rpc_server = GuestRpcIpcServer::new(endpoints.rpc_ep);
        let mut blk_server = GuestBlkIpcServer::new(endpoints.blk_ep);
        let mut restart_count = 0u64;
        let mut ready_signaled = false;
        let mut current_prep = Some(initial_prep);
        let mut pending_restart_reply: Option<(u64, bool)> = None;

        while let Some(mut prep) = current_prep.take() {
            let mut rt =
                DriverDomainRuntime::new(prep.vcpu, prep.bus, prep.devices, hw.report.clone());
            rt.report.restart_count = restart_count;
            let mut forwarder = HardwareIrqForwarder::new(&prep.vm, prep.slot_irqs);
            let rpc_flags = RpcRuntimeFlags {
                passthrough_bound: prep.passthrough_bound,
                flr_supported,
            };

            let exit_kind = run_vm_epoch(
                &prep.vm,
                &mut prep.ram_chunks,
                &mut rt,
                &mut forwarder,
                hw.primary_linux_drv(),
                prep.passthrough_bound,
                rpc_flags,
                &ctrl_ep,
                &mut net_server,
                &mut rpc_server,
                &mut blk_server,
                &mut ready_signaled,
                pending_restart_reply.take(),
                &mut on_report,
            );

            drop(forwarder);
            let _ = prep.vm.destroy();
            release_guest_ram_chunks(prep.ram_chunks);

            match exit_kind {
                EpochExit::Done => break,
                EpochExit::Restart { rpc_corr } => {
                    let mut flr_done = false;
                    if let Some(pci) = hw.net_pci.take() {
                        if pci.reset_flr().unwrap_or(false) {
                            flr_done = true;
                            flr_supported = true;
                        }
                        let _ = pci.release();
                        hw.net_pci = hw.net_pci_info.and_then(reclaim_pci_by_bdf);
                    }
                    if let Some(pci) = hw.storage_pci.take() {
                        if pci.reset_flr().unwrap_or(false) {
                            flr_done = true;
                            flr_supported = true;
                        }
                        let _ = pci.release();
                        hw.storage_pci = hw.storage_pci_info.and_then(reclaim_pci_by_bdf);
                    }
                    restart_count = restart_count.saturating_add(1);
                    reset_report_for_restart(&mut hw.report, restart_count);

                    if let Some(next_prep) = reload_vm(&mut hw) {
                        pending_restart_reply = Some((rpc_corr, flr_done));
                        current_prep = Some(next_prep);
                    } else {
                        rpc_server.send_restart_reply(rpc_corr, false, restart_count, flr_done);
                        break;
                    }
                }
            }
        }

        net_server.close();
        rpc_server.close();
        blk_server.close();
        let _ = ctrl_ep.close();
        drop(hw.net_pci);
        drop(hw.storage_pci);
    }

    #[allow(clippy::too_many_arguments)]
    fn run_vm_epoch(
        vm: &Vm,
        ram_chunks: &mut [(rustic_sdk::vmo::Vmo, rustic_sdk::vmo::VmoMapping)],
        rt: &mut DriverDomainRuntime,
        forwarder: &mut HardwareIrqForwarder<'_>,
        primary_linux_drv: &str,
        passthrough_bound: bool,
        rpc_flags: RpcRuntimeFlags,
        ctrl_ep: &Endpoint,
        net_server: &mut GuestNetIpcServer,
        rpc_server: &mut GuestRpcIpcServer,
        blk_server: &mut GuestBlkIpcServer,
        ready_signaled: &mut bool,
        pending_restart_reply: Option<(u64, bool)>,
        on_report: &mut impl FnMut(&DriverDomainReport),
    ) -> EpochExit {
        let mut slices = Vec::with_capacity(ram_chunks.len());
        for (_, mapping) in ram_chunks.iter_mut() {
            let Some(slice) = mapping.as_mut_slice() else {
                if let Some((corr, flr_done)) = pending_restart_reply {
                    rpc_server.send_restart_reply(corr, false, rt.report.restart_count, flr_done);
                }
                return EpochExit::Done;
            };
            slices.push(slice);
        }

        let mut mem = ChunkedGuestMem::new(&mut slices);
        let mut runner = HardwareVcpu(vm);

        let boot_res = rt.run_slice_budget(
            &mut runner,
            &mut mem,
            forwarder,
            INITIAL_BOOT_SLICE_STEPS,
            INITIAL_BOOT_SLICE_EXT_INTR,
        );
        let boot_ok = !matches!(boot_res, RunSliceResult::Stopped);
        rt.sync_report_snapshot();
        rt.report.vm_running = boot_ok;
        rt.report.backend = format_backend(boot_ok, passthrough_bound, true, primary_linux_drv);
        // Only push RBus telemetry before `DRV_VM_OP_READY` (before `rbus-broker` or `net-srv`
        // attach to `rpc_ep`/`net_ep`). Once ready, `driver-vm-srv` acts strictly as a leaf
        // server (`rbus-broker -> net-srv -> driver-vm-srv`) and never blocks on an upward
        // RBus RPC; live updates are pulled via `DRV_RPC_OP_STATUS`/`DRV_RPC_OP_WIFI_SCAN`.
        if !*ready_signaled {
            on_report(&rt.report);
        }

        if let Some((corr, flr_done)) = pending_restart_reply {
            rpc_server.send_restart_reply(corr, boot_ok, rt.report.restart_count, flr_done);
        }

        if !boot_ok {
            return EpochExit::Done;
        }
        if !*ready_signaled {
            if !send_ready_signal(ctrl_ep) {
                return EpochExit::Done;
            }
            *ready_signaled = true;
        }

        let mut last_ns = time::monotonic_ns();
        let mut wait_tokens = Vec::with_capacity(8);

        loop {
            if poll_ctrl_exit(ctrl_ep) {
                let _ = rt.request_graceful_shutdown(
                    &mut runner,
                    &mut mem,
                    forwarder,
                    GRACEFUL_SHUTDOWN_STEPS,
                );
                return EpochExit::Done;
            }

            let now_ns = time::monotonic_ns();
            let now_tick = sdk_runtime::clock();
            let delta_ns = now_ns.saturating_sub(last_ns);
            last_ns = now_ns;
            rt.tick_timers(delta_ns, now_ns);
            rt.pump_dataplane(&mut mem);

            let net_injected = net_server.poll_requests(rt, &mut mem, now_tick);
            let rpc_poll =
                rpc_server.poll_requests(rt, &mut mem, &mut runner, forwarder, rpc_flags);
            if let Some(corr) = rpc_poll.restart_corr {
                let _ = rt.request_graceful_shutdown(
                    &mut runner,
                    &mut mem,
                    forwarder,
                    GRACEFUL_SHUTDOWN_STEPS,
                );
                return EpochExit::Restart { rpc_corr: corr };
            }
            if rpc_poll.vm_stopped {
                rt.sync_report_snapshot();
                rt.report.vm_running = false;
                rt.report.backend = String::from("vtx-exit-error");
                return EpochExit::Done;
            }

            let blk_poll = blk_server.poll_requests(rt, &mut mem, &mut runner, forwarder);
            if blk_poll.vm_stopped {
                rt.sync_report_snapshot();
                rt.report.vm_running = false;
                rt.report.backend = String::from("vtx-exit-error");
                return EpochExit::Done;
            }

            let has_lapic_irq = rt.inject_pending_lapic_irq();
            let has_hw_irq = forwarder.poll_hardware_wakeup();
            if has_hw_irq
                || net_injected
                || rpc_poll.injected_guest_work
                || blk_poll.injected_guest_work
            {
                rt.halted = false;
            }
            if rt.halted && !has_lapic_irq && !has_hw_irq {
                let wait_ticks = compute_idle_wait_ticks(
                    rt.devices.lapic.next_deadline_ns(),
                    net_server.pending_remaining_ticks(now_tick),
                );
                wait_tokens.clear();
                wait_tokens.push(ctrl_ep.token());
                if let Some(tok) = net_server.token() {
                    wait_tokens.push(tok);
                }
                if let Some(tok) = rpc_server.token() {
                    wait_tokens.push(tok);
                }
                if let Some(tok) = blk_server.token() {
                    wait_tokens.push(tok);
                }
                forwarder.append_wait_tokens(&mut wait_tokens);
                // On `Error::Closed`, re-poll endpoints on the next iteration so a closed
                // `net_ep`/`rpc_ep`/`blk_ep` detaches cleanly without killing the live VM;
                // only a closed `ctrl_ep` exits the loop.
                let _ = sdk_runtime::wait_set(&wait_tokens, wait_ticks);
                continue;
            }

            match rt.run_slice_budget(
                &mut runner,
                &mut mem,
                forwarder,
                PERSISTENT_SLICE_MAX_STEPS,
                PERSISTENT_SLICE_MAX_EXT_INTR,
            ) {
                RunSliceResult::Stopped => {
                    rt.sync_report_snapshot();
                    rt.report.vm_running = false;
                    rt.report.backend = String::from("vtx-exit-error");
                    return EpochExit::Done;
                }
                RunSliceResult::Halted { .. } | RunSliceResult::BudgetExhausted => {}
            }

            // Deliver any guest L2 frame produced during this vCPU slice without waiting.
            net_server.poll_pending(rt, sdk_runtime::clock());
            rt.sync_report_snapshot();
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::{
    DriverVmEndpoints, VfsGuestImages, run_persistent_driver_domain,
    run_persistent_driver_domain_from_vfs,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_wait_ticks_honors_lapic_and_pending_net_recv_deadlines() {
        assert_eq!(compute_idle_wait_ticks(None, None), 5);
        assert_eq!(compute_idle_wait_ticks(Some(1_000_000), None), 1);
        assert_eq!(compute_idle_wait_ticks(Some(25_000_000), None), 3);
        assert_eq!(compute_idle_wait_ticks(Some(500_000_000), None), 5);
        // Deferred NET_OP_RECV_FRAME remaining ticks clamps idle sleep cleanly.
        assert_eq!(compute_idle_wait_ticks(None, Some(2)), 2);
        assert_eq!(compute_idle_wait_ticks(None, Some(0)), 1);
        assert_eq!(compute_idle_wait_ticks(Some(10_000_000), Some(4)), 1);
    }
}
