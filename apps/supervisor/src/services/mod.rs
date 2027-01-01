// SPDX-License-Identifier: Apache-2.0
//! Guest lifecycle owner: brings up optional Ring-3 storage, `rbus-broker`,
//! networking, desktop compositor, and shell; serves control requests;
//! and tears down in clean reverse dependency order.

mod android_app_domain;
mod app_domain;
mod app_lifecycle;
#[cfg(feature = "assistant")]
mod assistant_launch;
#[cfg(feature = "assistant")]
mod assistant_policy;
mod child_binding;
mod desktop;
mod desktop_actions;
mod disk_probe;
mod driver_probe;
mod driver_vm;
mod drivers;
mod dyn_elf;
mod ios_app_domain;
mod launchers;
mod mac_app_domain;
mod runs;
mod ssh_ctl;
mod telemetry;
mod watchdog;
mod wifi_autoconnect;

use desktop::{
    poll_and_launch_gui_app, poll_and_spawn_js_workers, poll_sys_control,
    restore_persisted_system_settings, run_autostart, set_usb_mounted_status,
};
use drivers::{
    close_unused_usb_audio, poll_usb_hotplug, publish_live_hardware_inventory, send_driver_exit,
    start_compositor, start_fallback_audio_driver, start_gpu_driver, start_input_drivers,
    start_llm_bridge, start_mcp_stack, start_native_audio_driver, start_net_stack,
    start_rbus_broker, start_usb_storage_driver, start_vfs_stack,
};
use launchers::reap_launcher_jobs;
use runs::{RunSupervisorState, poll_agent_runs};
use ssh_ctl::{SshDaemonState, maybe_autostart_sshd, poll_ssh_control};
use telemetry::{
    parse_requested_disk_driver, poll_driver_watchdog, publish_kernel_diag, publish_live_telemetry,
    publish_power_telemetry, reap_dead_input_drivers, run_installer_process,
    shutdown_rbus_mcp_and_net, shutdown_vfs_stack, update_taskbar_status,
};

use alloc::{string::String, vec::Vec};

use crate::control::{
    self, ChildStatus, ControlError, ExecOutcome, ExecRequest, InstallOutcome, KernelControl,
    ProtectedPids, ServiceEndpoints, ShutdownAction, SpawnRBusRequest, is_protected_pid,
};
use rustic_sdk::{
    Error,
    abi::{ipc, runtime as abi, supervisor},
    ipc::{Endpoint, Message},
    process,
    rbus::{ActionMask, ConfirmationPolicy, RBusClient, ResourceScope},
    runtime,
    vfs::{VfsClient, VfsRights},
    vmo::{RIGHT_MAP, RIGHT_READ, Vmo},
};

pub(super) const SHUTDOWN_GRACE_TICKS: u64 = 200;
pub(super) const VFS_SHUTDOWN_GRACE_TICKS: u64 = 400;
/// Ceiling for a driver to answer its first request. A driver that finds no hardware exits
/// at once, so this only bounds real bring-up: USB enumeration of several laptop ports or
/// an NVMe `CAP.TO` wait legitimately takes seconds on bare metal.
pub(super) const PROBE_TIMEOUT_TICKS: u64 = 1_000;
pub(super) const USB_HOTPLUG_POLL_TICKS: u64 = 100;
pub(super) const MAX_JOBS: usize = 32;

/// 64-byte IPC wire opcodes used for startup probing of optional drivers.
pub(super) const BLK_OP_GEOMETRY: u64 = 1;
pub(super) const BLK_OP_EXIT: u64 = 6;
pub(super) const DRIVER_OP_INFO: u64 = 2;
pub(super) const DRIVER_STATUS_OK: u64 = 0;
pub(super) const VSOCK_OP_EXIT: u64 = 5;
pub(super) const RNG_OP_EXIT: u64 = 4;
pub(super) const NET_OP_EXIT: u64 = 5;
pub(super) const INPUT_OP_EXIT: u64 = 4;
pub(super) const GPU_OP_EXIT: u64 = 4;
pub(super) const SND_OP_EXIT: u64 = 4;
pub(super) const LLM_VSOCK_PORT: u64 = 11434;

pub(super) struct InputDriverProbe {
    pub(super) pid: u64,
    pub(super) driver_id: u64,
    pub(super) sup_ep: u64,
    pub(super) usb_block_ep: Option<u64>,
    pub(super) usb_net_ep: Option<u64>,
    pub(super) usb_audio_ep: Option<u64>,
    pub(super) usb_devices_active: bool,
}

pub(super) struct ActiveInputDriver {
    pub(super) pid: u64,
    pub(super) driver_id: u64,
}

pub(super) struct CompositorStack {
    pub(super) compositor_pid: u64,
    pub(super) input_drivers: Vec<ActiveInputDriver>,
    pub(super) gpu_drv_pid: Option<u64>,
}

struct XhciAuxEndpoints {
    pid: u64,
    block_ep: Option<u64>,
    net_ep: Option<u64>,
    audio_ep: Option<u64>,
}

pub(super) struct UsbStorageHandle {
    pub(super) pid: u64,
    pub(super) ctrl_ep: Option<Endpoint>,
    pub(super) block_ep: Option<u64>,
    pub(super) net_ep: Option<u64>,
    pub(super) audio_ep: Option<u64>,
    pub(super) last_poll_tick: u64,
}

pub(super) struct NetStack {
    pub(super) rng_pid: u64,
    pub(super) net_drv_pid: u64,
    pub(super) net_drv_id: u64,
    pub(super) net_drv_label: &'static str,
    pub(super) net_srv_pid: u64,
}

pub(super) struct VfsStack {
    pub(super) blk_pid: u64,
    pub(super) root_driver_id: u64,
    pub(super) fat_blk_pid: Option<u64>,
    pub(super) usb_blk_pid: Option<u64>,
    pub(super) vfs_pid: u64,
    pub(super) client: VfsClient,
}

pub(super) struct RBusStack {
    pub(super) rbus_pid: u64,
    pub(super) client: RBusClient,
}

pub(super) struct McpStack {
    pub(super) vsock_pid: u64,
    pub(super) mcp_pid: u64,
}

pub(super) struct PendingRBusChild {
    pub(super) pid: u64,
    pub(super) rbus_ep: u64,
    pub(super) arg_vmo: u64,
    pub(super) arg_len: u64,
    pub(super) created_tick: u64,
}

pub(super) struct TrackedJob {
    pub(super) pid: u64,
    pub(super) auto_reap: bool,
    pub(super) name: String,
    pub(super) launched_tick: u64,
}

pub(super) struct LauncherSpec<'a> {
    pub(super) elf_path: &'a str,
    pub(super) args: &'a str,
    pub(super) grants: &'a [(ResourceScope, ActionMask, ConfirmationPolicy)],
    pub(super) admin_rbus: bool,
    pub(super) expires_tick: Option<u64>,
}

#[derive(Default)]
pub(super) struct DesktopSessionState {
    pub(super) deferred_apps: Vec<String>,
    pub(super) deferred_notify: Option<String>,
    pub(super) login_gate_active: bool,
    pub(super) login_gui_pid: Option<u64>,
    pub(super) launcher_pid: Option<u64>,
    pub(super) last_status_tick: u64,
    pub(super) last_status_text: String,
    pub(super) last_telemetry_tick: u64,
    pub(super) baseline_total_frames: u64,
    pub(super) driver_recoveries: u64,
    pub(super) last_recovery: String,
    pub(super) prev_cpu_wall_tick: u64,
    pub(super) prev_cpu_busy: u64,
    pub(super) prev_core_busy: [u64; 6],
    pub(super) cpu_cores: u64,
    pub(super) cpu_usage_pct: u64,
    pub(super) cpu_core_pcts: [u64; 6],
    pub(super) aslr_source: &'static str,
    pub(super) smp_migrations: u64,
    pub(super) prev_proc_ticks: alloc::collections::BTreeMap<u64, u64>,
    pub(super) last_proc_cpu_pct: alloc::collections::BTreeMap<u64, u64>,
    pub(super) last_unmuted_volume: u64,
    pub(super) js_worker_available: Option<bool>,
    pub(super) last_js_probe_tick: u64,
    pub(super) nic_driver_label: &'static str,
    pub(super) last_power_tick: u64,
    pub(super) ac_online: bool,
    pub(super) battery_present: bool,
    pub(super) battery_pct: u8,
    pub(super) backlight_pct: u8,
    pub(super) temp_deci_c: u16,
    pub(super) power_profile: &'static str,
    pub(super) last_dark_pack: String,
    pub(super) cow_snap_seq: u64,
    pub(super) app_domain_autostarted: bool,
    pub(super) last_app_domain_poll_tick: u64,
    pub(super) recent_launches: Vec<(String, u64)>,
    pub(super) net_poll: watchdog::NetTelemetryCache,
}

pub(super) enum LaunchOutcome {
    None,
    Handled,
    Shutdown(ShutdownAction),
}

pub(super) struct RuntimeControl<'a> {
    pub(super) me: u64,
    pub(super) shell_pid: u64,
    pub(super) shell_channel_token: u64,
    pub(super) vfs: &'a mut Option<VfsStack>,
    pub(super) rbus: &'a mut Option<RBusStack>,
    pub(super) driver_vm: &'a mut Option<driver_vm::DriverVmHandle>,
    pub(super) net_pids: Option<(u64, u64, u64)>,
    pub(super) input_drv_pids: [Option<u64>; 3],
    pub(super) gpu_drv_pid: Option<u64>,
    pub(super) usb_drv_pid: Option<u64>,
    pub(super) audio_drv_pid: Option<u64>,
    pub(super) llm_drv_pid: Option<u64>,
    pub(super) services: ServiceEndpoints,
    pub(super) jobs: &'a mut Vec<TrackedJob>,
    pub(super) pending_rbus: &'a mut Vec<PendingRBusChild>,
    pub(super) ssh_state: &'a mut SshDaemonState,
    pub(super) run_state: &'a mut RunSupervisorState,
    pub(super) shell_dead: bool,
}

impl RuntimeControl<'_> {
    fn is_protected(&self, pid: u64) -> bool {
        if self.driver_vm.as_ref().is_some_and(|vm| vm.pid == pid) {
            return true;
        }
        let protected = ProtectedPids {
            supervisor_pid: self.me,
            shell_pid: self.shell_pid,
            blk_pid: self.vfs.as_ref().map(|v| v.blk_pid),
            fat_blk_pid: self.vfs.as_ref().and_then(|v| v.fat_blk_pid),
            usb_blk_pid: self
                .vfs
                .as_ref()
                .and_then(|v| v.usb_blk_pid)
                .or(self.usb_drv_pid),
            vfs_pid: self.vfs.as_ref().map(|v| v.vfs_pid),
            rbus_pid: (self.services.rbus_pid != 0).then_some(self.services.rbus_pid),
            vsock_pid: (self.services.vsock_pid != 0).then_some(self.services.vsock_pid),
            mcp_pid: (self.services.mcp_pid != 0).then_some(self.services.mcp_pid),
            rng_pid: self.net_pids.map(|p| p.0).filter(|&p| p != 0),
            net_drv_pid: self.net_pids.map(|p| p.1),
            net_srv_pid: self.net_pids.map(|p| p.2),
            compositor_pid: (self.services.compositor_pid != 0)
                .then_some(self.services.compositor_pid),
            input_drv_pids: self.input_drv_pids,
            gpu_drv_pid: self.gpu_drv_pid,
            audio_drv_pid: self.audio_drv_pid,
            llm_drv_pid: self.llm_drv_pid,
        };
        is_protected_pid(pid, &protected)
    }

    fn wait_for_child(&mut self, child_pid: u64) -> (u64, u64) {
        loop {
            match runtime::control([abi::REAP, child_pid, 0, 0, 0, 0, 0, 0]) {
                Ok(reaped) => return (reaped[0], reaped[1]),
                Err(abi::Error::NotFound) => return (supervisor::EXIT_KILLED, 0),
                Err(_) => {
                    reap_launcher_jobs(self.jobs, self.rbus);
                    if let Some(vfs_stack) = self.vfs.as_mut()
                        && let Some(rbus_stack) = self.rbus.as_mut()
                    {
                        poll_and_spawn_js_workers(
                            self.me,
                            vfs_stack,
                            rbus_stack,
                            self.jobs,
                            self.pending_rbus,
                            None,
                        );
                        poll_ssh_control(
                            self.me,
                            vfs_stack,
                            rbus_stack,
                            self.jobs,
                            self.pending_rbus,
                            self.ssh_state,
                        );
                        poll_agent_runs(
                            self.me,
                            vfs_stack,
                            rbus_stack,
                            self.pending_rbus,
                            self.run_state,
                        );
                    }
                    if matches!(
                        runtime::wait_set(&[self.shell_channel_token], 5),
                        Err(abi::Error::Closed)
                    ) {
                        kill_and_reap(child_pid);
                        self.shell_dead = true;
                        return (supervisor::EXIT_KILLED, 0);
                    }
                    // Yield so the child and services make progress even if
                    // the shell channel already had an unread message.
                    let _ = runtime::clock();
                }
            }
        }
    }

    fn spawn_elf_vmo_or_dyn(&mut self, elf_vmo: &Vmo, elf_len: u64) -> Result<u64, ControlError> {
        let interp_path = match elf_vmo.map(false) {
            Ok(mapping) => {
                let slice = mapping.as_slice();
                let probe_len = usize::try_from(elf_len)
                    .unwrap_or(slice.len())
                    .min(slice.len())
                    .min(4096);
                let path = dyn_elf::extract_pt_interp(&slice[..probe_len]);
                let _ = mapping.unmap();
                path
            }
            Err(_) => None,
        };

        let Some(interp_path) = interp_path else {
            let spawned =
                runtime::control([abi::SPAWN_ELF_VMO, elf_vmo.handle(), elf_len, 0, 0, 0, 0, 0])
                    .map_err(|_| ControlError::Failed)?;
            return Ok(spawned[0]);
        };

        let vfs = self.vfs.as_mut().ok_or(ControlError::Failed)?;
        let interp_bytes = vfs
            .client
            .read_to_vec(&interp_path)
            .map_err(|_| ControlError::Failed)?;
        if interp_bytes.is_empty() {
            return Err(ControlError::Failed);
        }
        let page_size = rustic_sdk::vmo::PAGE_SIZE as usize;
        let pages = interp_bytes.len().div_ceil(page_size) as u64;
        let interp_vmo = Vmo::create(pages).map_err(|_| ControlError::Failed)?;
        {
            let mut mapping = interp_vmo.map(true).map_err(|_| ControlError::Failed)?;
            let dst = mapping.as_mut_slice().ok_or(ControlError::Failed)?;
            if dst.len() < interp_bytes.len() {
                let _ = mapping.unmap();
                return Err(ControlError::Failed);
            }
            dst[..interp_bytes.len()].copy_from_slice(&interp_bytes);
            mapping.unmap().map_err(|_| ControlError::Failed)?;
        }
        let spawned = runtime::control([
            abi::SPAWN_DYN_ELF_VMO,
            elf_vmo.handle(),
            elf_len,
            interp_vmo.handle(),
            interp_bytes.len() as u64,
            0,
            0,
            0,
        ])
        .map_err(|_| ControlError::Failed)?;
        drop(interp_vmo);
        Ok(spawned[0])
    }
}

pub(super) fn share_arg_vmo(
    me: u64,
    child_pid: u64,
    arg_vmo: Option<Vmo>,
) -> Result<u64, ControlError> {
    let Some(arg) = arg_vmo else {
        return Ok(0);
    };
    let Ok(pair) = runtime::control([abi::CONNECT, me, child_pid, 0, 0, 0, 0, 0]) else {
        drop(arg);
        return Err(ControlError::Failed);
    };
    let (tmp_sup_ep, tmp_child_ep) = (pair[0], pair[1]);
    let tmp_endpoint = Endpoint::from_bootstrap(tmp_sup_ep);
    let shared = arg.share(&tmp_endpoint, RIGHT_READ | RIGHT_MAP);
    let _ = tmp_endpoint.close();
    let _ = runtime::control([abi::CLOSE_ENDPOINT, child_pid, tmp_child_ep, 0, 0, 0, 0, 0]);
    drop(arg);
    shared.map_err(|_| ControlError::Failed)
}

pub(super) fn connect_unprivileged_rbus(
    rbus: &mut RBusStack,
    child_pid: u64,
) -> Result<u64, ControlError> {
    let Ok(pair) = runtime::control([abi::CONNECT, rbus.rbus_pid, child_pid, 0, 0, 0, 0, 0]) else {
        return Err(ControlError::Failed);
    };
    let (rbus_ep, child_ep) = (pair[0], pair[1]);
    if rbus
        .client
        .register_client(rbus_ep, child_pid, false)
        .is_err()
    {
        let _ = runtime::control([abi::CLOSE_ENDPOINT, rbus.rbus_pid, rbus_ep, 0, 0, 0, 0, 0]);
        return Err(ControlError::Failed);
    }
    Ok(child_ep)
}

impl KernelControl for RuntimeControl<'_> {
    fn info(&mut self) -> Result<[u64; 8], ControlError> {
        runtime::control([abi::INFO, 0, 0, 0, 0, 0, 0, 0]).map_err(|_| ControlError::Failed)
    }

    fn process(&mut self, slot: u64) -> Result<[u64; 8], ControlError> {
        runtime::control([abi::PROCESS, slot, 0, 0, 0, 0, 0, 0]).map_err(|_| ControlError::Invalid)
    }

    fn exec_vmo(&mut self, req: ExecRequest) -> Result<ExecOutcome, ControlError> {
        // Wrap supervisor-owned VMO handles immediately so every early return closes them.
        let elf_vmo = Vmo::from_handle(req.elf_vmo);
        let arg_vmo = (req.arg_vmo != 0).then(|| Vmo::from_handle(req.arg_vmo));

        let want_console = req.flags & supervisor::EXEC_FLAG_CONSOLE != 0;
        let want_vfs = req.flags & supervisor::EXEC_FLAG_VFS != 0;
        let want_rbus = req.flags & supervisor::EXEC_FLAG_RBUS != 0;
        let foreground = req.flags & supervisor::EXEC_FLAG_FOREGROUND != 0;

        if (want_console && !foreground) || (want_vfs && want_rbus) {
            return Err(ControlError::Invalid);
        }
        if want_vfs && self.vfs.is_none() {
            return Err(ControlError::Failed);
        }
        if want_rbus && self.rbus.is_none() {
            return Err(ControlError::Failed);
        }
        if !foreground {
            reap_launcher_jobs(self.jobs, self.rbus);
            app_lifecycle::sweep_expired_pending_rbus(self.pending_rbus, self.rbus);
            if self.jobs.len() + self.pending_rbus.len() >= MAX_JOBS {
                return Err(ControlError::Busy);
            }
        }

        let child_pid = self.spawn_elf_vmo_or_dyn(&elf_vmo, req.elf_len)?;
        // ELF bytes are already loaded into the child's address space.
        drop(elf_vmo);

        let Ok(child_arg_vmo) = share_arg_vmo(self.me, child_pid, arg_vmo) else {
            kill_and_reap(child_pid);
            return Err(ControlError::Failed);
        };

        // Optionally provision a dedicated VFS or unprivileged RBus client channel.
        let child_service_ep = if want_vfs {
            let Some(vfs) = self.vfs.as_mut() else {
                kill_and_reap(child_pid);
                return Err(ControlError::Failed);
            };
            let Ok(pair) = runtime::control([abi::CONNECT, vfs.vfs_pid, child_pid, 0, 0, 0, 0, 0])
            else {
                kill_and_reap(child_pid);
                return Err(ControlError::Failed);
            };
            let (vfs_ep, child_ep) = (pair[0], pair[1]);
            if vfs
                .client
                .add_client(vfs_ep, child_pid, VfsRights::ALL, "/")
                .is_err()
            {
                let _ = runtime::control([abi::CLOSE_ENDPOINT, vfs.vfs_pid, vfs_ep, 0, 0, 0, 0, 0]);
                kill_and_reap(child_pid);
                return Err(ControlError::Failed);
            }
            child_ep
        } else if want_rbus {
            let Some(rbus) = self.rbus.as_mut() else {
                kill_and_reap(child_pid);
                return Err(ControlError::Failed);
            };
            match connect_unprivileged_rbus(rbus, child_pid) {
                Ok(ep) => ep,
                Err(err) => {
                    kill_and_reap(child_pid);
                    return Err(err);
                }
            }
        } else {
            0
        };

        if want_console
            && runtime::control([abi::CONSOLE_GRANT, child_pid, 0, 0, 0, 0, 0, 0]).is_err()
        {
            let _ = runtime::control([abi::CONSOLE_GRANT, self.shell_pid, 0, 0, 0, 0, 0, 0]);
            kill_and_reap(child_pid);
            return Err(ControlError::Failed);
        }

        if runtime::control([
            abi::START,
            child_pid,
            child_service_ep,
            child_arg_vmo,
            req.arg_len,
            0,
            0,
            0,
        ])
        .is_err()
        {
            if want_console {
                let _ = runtime::control([abi::CONSOLE_GRANT, self.shell_pid, 0, 0, 0, 0, 0, 0]);
            }
            kill_and_reap(child_pid);
            return Err(ControlError::Failed);
        }

        if foreground {
            let (exit_kind, exit_code) = self.wait_for_child(child_pid);
            if want_console && !self.shell_dead {
                let _ = runtime::control([abi::CONSOLE_GRANT, self.shell_pid, 0, 0, 0, 0, 0, 0]);
            }
            Ok(ExecOutcome {
                child_pid,
                exit_kind,
                exit_code,
            })
        } else {
            self.jobs.push(TrackedJob {
                pid: child_pid,
                auto_reap: false,
                name: String::from("user-job"),
                launched_tick: runtime::clock(),
            });
            Ok(ExecOutcome {
                child_pid,
                exit_kind: 0,
                exit_code: 0,
            })
        }
    }

    fn spawn_rbus(&mut self, req: SpawnRBusRequest) -> Result<u64, ControlError> {
        let elf_vmo = Vmo::from_handle(req.elf_vmo);
        let arg_vmo = (req.arg_vmo != 0).then(|| Vmo::from_handle(req.arg_vmo));

        if self.rbus.is_none() {
            return Err(ControlError::Failed);
        }
        reap_launcher_jobs(self.jobs, self.rbus);
        app_lifecycle::sweep_expired_pending_rbus(self.pending_rbus, self.rbus);
        if self.jobs.len() + self.pending_rbus.len() >= MAX_JOBS {
            return Err(ControlError::Busy);
        }

        let child_pid = self.spawn_elf_vmo_or_dyn(&elf_vmo, req.elf_len)?;
        drop(elf_vmo);

        let Ok(child_arg_vmo) = share_arg_vmo(self.me, child_pid, arg_vmo) else {
            kill_and_reap(child_pid);
            return Err(ControlError::Failed);
        };

        let Some(rbus) = self.rbus.as_mut() else {
            kill_and_reap(child_pid);
            return Err(ControlError::Failed);
        };
        let child_rbus_ep = match connect_unprivileged_rbus(rbus, child_pid) {
            Ok(ep) => ep,
            Err(err) => {
                kill_and_reap(child_pid);
                return Err(err);
            }
        };

        self.pending_rbus.push(PendingRBusChild {
            pid: child_pid,
            rbus_ep: child_rbus_ep,
            arg_vmo: child_arg_vmo,
            arg_len: req.arg_len,
            created_tick: runtime::clock(),
        });
        Ok(child_pid)
    }

    fn start_wait(&mut self, child_pid: u64, flags: u64) -> Result<ExecOutcome, ControlError> {
        if self.is_protected(child_pid) {
            return Err(ControlError::Denied);
        }
        let Some(pos) = self.pending_rbus.iter().position(|c| c.pid == child_pid) else {
            return Err(ControlError::Failed);
        };
        let pending = self.pending_rbus.swap_remove(pos);

        let want_console = flags & supervisor::EXEC_FLAG_CONSOLE != 0;
        let foreground = flags & supervisor::EXEC_FLAG_FOREGROUND != 0;

        if want_console
            && runtime::control([abi::CONSOLE_GRANT, child_pid, 0, 0, 0, 0, 0, 0]).is_err()
        {
            let _ = runtime::control([abi::CONSOLE_GRANT, self.shell_pid, 0, 0, 0, 0, 0, 0]);
            kill_and_reap(child_pid);
            return Err(ControlError::Failed);
        }

        if runtime::control([
            abi::START,
            child_pid,
            pending.rbus_ep,
            pending.arg_vmo,
            pending.arg_len,
            0,
            0,
            0,
        ])
        .is_err()
        {
            if want_console {
                let _ = runtime::control([abi::CONSOLE_GRANT, self.shell_pid, 0, 0, 0, 0, 0, 0]);
            }
            kill_and_reap(child_pid);
            return Err(ControlError::Failed);
        }

        if foreground {
            let (exit_kind, exit_code) = self.wait_for_child(child_pid);
            if want_console && !self.shell_dead {
                let _ = runtime::control([abi::CONSOLE_GRANT, self.shell_pid, 0, 0, 0, 0, 0, 0]);
            }
            Ok(ExecOutcome {
                child_pid,
                exit_kind,
                exit_code,
            })
        } else {
            self.jobs.push(TrackedJob {
                pid: child_pid,
                auto_reap: false,
                name: String::from("user-job"),
                launched_tick: runtime::clock(),
            });
            Ok(ExecOutcome {
                child_pid,
                exit_kind: 0,
                exit_code: 0,
            })
        }
    }

    fn kill_child(&mut self, pid: u64) -> Result<(), ControlError> {
        if self.is_protected(pid) {
            return Err(ControlError::Denied);
        }
        if let Some(pos) = self.pending_rbus.iter().position(|c| c.pid == pid) {
            kill_and_reap(pid);
            app_lifecycle::cleanup_terminated_pid(self.rbus, pid);
            self.pending_rbus.swap_remove(pos);
            return Ok(());
        }
        let Some(pos) = self.jobs.iter().position(|job| job.pid == pid) else {
            return Err(ControlError::Failed);
        };
        kill_and_reap(pid);
        app_lifecycle::cleanup_terminated_pid(self.rbus, pid);
        self.jobs.swap_remove(pos);
        Ok(())
    }

    fn poll_child(&mut self, pid: u64) -> Result<ChildStatus, ControlError> {
        if self.is_protected(pid) {
            return Err(ControlError::Denied);
        }
        let Some(pos) = self.jobs.iter().position(|job| job.pid == pid) else {
            return Err(ControlError::Failed);
        };
        match runtime::control([abi::REAP, pid, 0, 0, 0, 0, 0, 0]) {
            Ok(reaped) => {
                app_lifecycle::cleanup_terminated_pid(self.rbus, pid);
                self.jobs.swap_remove(pos);
                Ok(ChildStatus::Exited {
                    kind: reaped[0],
                    code: reaped[1],
                })
            }
            Err(abi::Error::Busy) => Ok(ChildStatus::Running),
            Err(_) => {
                app_lifecycle::cleanup_terminated_pid(self.rbus, pid);
                self.jobs.swap_remove(pos);
                Err(ControlError::Failed)
            }
        }
    }

    fn wait_child(&mut self, pid: u64) -> Result<(u64, u64), ControlError> {
        if self.is_protected(pid) {
            return Err(ControlError::Denied);
        }
        let Some(pos) = self.jobs.iter().position(|job| job.pid == pid) else {
            return Err(ControlError::Failed);
        };
        let result = self.wait_for_child(pid);
        app_lifecycle::cleanup_terminated_pid(self.rbus, pid);
        self.jobs.swap_remove(pos);
        Ok(result)
    }

    fn services(&mut self) -> Result<ServiceEndpoints, ControlError> {
        Ok(self.services)
    }

    fn install_os(&mut self) -> Result<InstallOutcome, ControlError> {
        let Some(vfs) = self.vfs.as_mut() else {
            return Err(ControlError::Failed);
        };
        let requested_driver = vfs
            .client
            .read_to_vec("/tmp/install-plan.cfg")
            .ok()
            .and_then(|raw| String::from_utf8(raw).ok())
            .and_then(|text| parse_requested_disk_driver(&text));
        let outcome = run_installer_process(
            self.me,
            self.shell_pid,
            self.shell_channel_token,
            vfs,
            None,
            requested_driver,
            self.driver_vm.as_mut(),
            true,
            &mut self.shell_dead,
        )?;
        let _ = vfs.client.unlink("/tmp/install-plan.cfg");
        Ok(outcome)
    }
}

pub fn run() -> u64 {
    let Ok(me) = process::id() else {
        return 1;
    };

    // Attempt to bring up Ring-3 `virtio-blk-drv` + `vfs-srv`. If no modern VirtIO 1.0
    // disk is attached, cleanly tear down both services and fall back to `shell_vfs_ep = 0`.
    let mut vfs = start_vfs_stack(me);

    // When VFS is online, bring up `rbus-broker` and probe optional `virtio-vsock-drv` +
    // unprivileged `mcp-adapter`, plus optional `virtio-rng-drv` + `virtio-net-drv` +
    // `net-srv` (each skipped cleanly with zero leak when its PCIe hardware is absent).
    let mut rbus = vfs.as_mut().and_then(|stack| start_rbus_broker(me, stack));
    let mcp = rbus.as_mut().and_then(|broker| start_mcp_stack(me, broker));
    let mut usb_storage: Option<UsbStorageHandle> = None;
    let mut touchpad_exit = None;
    let mut input_drvs = Vec::new();
    let mut xhci_aux: Option<XhciAuxEndpoints> = None;
    if rbus.is_some() {
        (input_drvs, touchpad_exit) = start_input_drivers(me);
        for probe in &mut input_drvs {
            if probe.driver_id == abi::XHCI_DRV {
                xhci_aux = Some(XhciAuxEndpoints {
                    pid: probe.pid,
                    block_ep: probe.usb_block_ep.take(),
                    net_ep: probe.usb_net_ep.take(),
                    audio_ep: probe.usb_audio_ep.take(),
                });
                break;
            }
        }
    }
    let mut audio_started = rbus
        .as_mut()
        .and_then(|broker| start_native_audio_driver(me, broker));
    let virtio_input_active = input_drvs
        .iter()
        .any(|d| d.driver_id == abi::VIRTIO_INPUT_DRV);
    if xhci_aux.is_none() && virtio_input_active && vfs.is_some() && rbus.is_some() {
        usb_storage = start_usb_storage_driver(me);
    }
    let is_live_ramdisk = vfs
        .as_ref()
        .is_some_and(|stack| stack.root_driver_id == abi::RAMDISK_DRV);
    driver_probe::release_idle_xhci_for_driver_vm(&mut input_drvs, &mut xhci_aux, is_live_ramdisk);
    let native_usb_claimed = xhci_aux.is_some() || usb_storage.is_some() || is_live_ramdisk;
    let dd_policy = driver_vm::load_driver_domain_policy(vfs.as_mut());
    let dd_aux_flags = driver_vm::compute_driver_vm_aux_flags(
        &dd_policy,
        audio_started.is_some(),
        touchpad_exit,
        native_usb_claimed,
        driver_vm::estimate_total_ram_mib(),
    );
    let mut driver_vm = rbus
        .as_mut()
        .and_then(|broker| driver_vm::start_driver_vm(me, vfs.as_mut(), broker, dd_aux_flags));
    if !dd_policy.allows_storage_fallback() {
        driver_vm::close_unused_driver_vm_blk(&mut driver_vm);
    }
    if !dd_policy.allows_net_fallback() {
        driver_vm::close_unused_driver_vm_net(&mut driver_vm);
    }
    if dd_policy.should_take_input_fallback(touchpad_exit)
        && let Some(vm_input) = driver_vm::take_driver_vm_input(&mut driver_vm)
    {
        input_drvs.push(vm_input);
    } else {
        driver_vm::close_unused_driver_vm_input(&mut driver_vm);
    }
    let comp_stack = rbus.as_mut().and_then(|broker| {
        let gpu_drv = start_gpu_driver(me);
        match start_compositor(me, broker, input_drvs, gpu_drv) {
            Some(stack) => {
                if let Some(aux) = xhci_aux {
                    let xhci_live = stack.input_drivers.iter().any(|d| d.pid == aux.pid);
                    if let (true, Some(bep)) = (xhci_live, aux.block_ep) {
                        usb_storage = Some(UsbStorageHandle {
                            pid: aux.pid,
                            ctrl_ep: None,
                            block_ep: Some(bep),
                            net_ep: aux.net_ep,
                            audio_ep: aux.audio_ep,
                            last_poll_tick: 0,
                        });
                    } else {
                        close_unused_usb_aux(aux);
                    }
                }
                Some(stack)
            }
            None => {
                if let Some(aux) = xhci_aux {
                    close_unused_usb_aux(aux);
                }
                None
            }
        }
    });
    let (compositor_pid, mut input_drv_pids, input_drv_ids, gpu_drv_pid) = match comp_stack {
        Some(stack) => {
            let pids = stack
                .input_drivers
                .iter()
                .map(|d| d.pid)
                .collect::<Vec<_>>();
            let ids = stack
                .input_drivers
                .iter()
                .map(|d| d.driver_id)
                .collect::<Vec<_>>();
            (Some(stack.compositor_pid), pids, ids, stack.gpu_drv_pid)
        }
        None => (None, Vec::new(), Vec::new(), None),
    };
    if usb_storage.is_none() && vfs.is_some() && rbus.is_some() {
        usb_storage = start_usb_storage_driver(me);
    }
    let mut net = rbus
        .as_mut()
        .and_then(|broker| start_net_stack(me, broker, &mut usb_storage, &mut driver_vm));
    if audio_started.is_some() {
        close_unused_usb_audio(&mut usb_storage);
        driver_vm::close_unused_driver_vm_audio(&mut driver_vm);
    } else if let Some(broker) = rbus.as_mut() {
        if !dd_policy.allows_audio_fallback() {
            driver_vm::close_unused_driver_vm_audio(&mut driver_vm);
        }
        audio_started = start_fallback_audio_driver(me, broker, &mut usb_storage, &mut driver_vm);
    }
    let mut audio_drv_pid = audio_started.map(|(pid, _)| pid);
    let mut audio_drv_id = audio_started.map(|(_, id)| id);
    let llm_drv_pid = rbus
        .as_mut()
        .and_then(|broker| start_llm_bridge(me, broker));

    if let Some(vfs_stack) = vfs.as_ref()
        && let Some(rbus_stack) = rbus.as_mut()
        && vfs_stack.root_driver_id == abi::RAMDISK_DRV
    {
        let net_drv_id = net.as_ref().map(|n| n.net_drv_id);
        publish_live_hardware_inventory(
            me,
            vfs_stack.root_driver_id,
            rbus_stack,
            net_drv_id,
            audio_drv_id,
            &input_drv_ids,
            touchpad_exit,
            driver_vm.as_ref(),
        );
    }

    if let Some(rbus_stack) = rbus.as_mut() {
        publish_kernel_diag(rbus_stack, true);
    }

    let Ok(spawned) = runtime::control([abi::SPAWN, abi::SHELL, 0, 0, 0, 0, 0, 0]) else {
        let shared_usb_pid = usb_storage.as_ref().map(|u| u.pid);
        let shared_driver_vm_pid = driver_vm.as_ref().map(|vm| vm.pid);
        shutdown_rbus_mcp_and_net(
            rbus,
            mcp,
            net,
            compositor_pid,
            &input_drv_pids,
            shared_usb_pid,
            shared_driver_vm_pid,
            gpu_drv_pid,
            audio_drv_pid,
            llm_drv_pid,
        );
        driver_vm::stop_driver_vm(driver_vm, None);
        shutdown_vfs_stack(vfs, usb_storage);
        return 2;
    };
    let shell_pid = spawned[0];
    let Ok(pair) = runtime::control([abi::CONNECT, me, shell_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(shell_pid);
        let shared_usb_pid = usb_storage.as_ref().map(|u| u.pid);
        let shared_driver_vm_pid = driver_vm.as_ref().map(|vm| vm.pid);
        shutdown_rbus_mcp_and_net(
            rbus,
            mcp,
            net,
            compositor_pid,
            &input_drv_pids,
            shared_usb_pid,
            shared_driver_vm_pid,
            gpu_drv_pid,
            audio_drv_pid,
            llm_drv_pid,
        );
        driver_vm::stop_driver_vm(driver_vm, None);
        shutdown_vfs_stack(vfs, usb_storage);
        return 3;
    };
    let (supervisor_token, shell_token) = (pair[0], pair[1]);
    let channel = Endpoint::from_bootstrap(supervisor_token);

    let shell_vfs_token = match vfs.as_mut() {
        Some(stack) => connect_shell_vfs(stack, shell_pid),
        None => 0,
    };

    let shell_rbus_token = match rbus.as_mut() {
        Some(broker) => connect_shell_rbus(broker, shell_pid),
        None => 0,
    };

    let mut services = ServiceEndpoints {
        rbus_ep: shell_rbus_token,
        mcp_pid: mcp.as_ref().map_or(0, |m| m.mcp_pid),
        rbus_pid: rbus.as_ref().map_or(0, |r| r.rbus_pid),
        vsock_pid: mcp.as_ref().map_or(0, |m| m.vsock_pid),
        net_srv_pid: net.as_ref().map_or(0, |n| n.net_srv_pid),
        compositor_pid: compositor_pid.unwrap_or(0),
    };

    if runtime::control([abi::CONSOLE_GRANT, shell_pid, 0, 0, 0, 0, 0, 0]).is_err()
        || runtime::control([
            abi::START,
            shell_pid,
            shell_token,
            me,
            shell_vfs_token,
            0,
            0,
            0,
        ])
        .is_err()
    {
        let _ = runtime::control([abi::CONSOLE_GRANT, 0, 0, 0, 0, 0, 0, 0]);
        let _ = channel.close();
        kill_and_reap(shell_pid);
        let shared_usb_pid = usb_storage.as_ref().map(|u| u.pid);
        let shared_driver_vm_pid = driver_vm.as_ref().map(|vm| vm.pid);
        shutdown_rbus_mcp_and_net(
            rbus,
            mcp,
            net,
            compositor_pid,
            &input_drv_pids,
            shared_usb_pid,
            shared_driver_vm_pid,
            gpu_drv_pid,
            audio_drv_pid,
            llm_drv_pid,
        );
        driver_vm::stop_driver_vm(driver_vm, None);
        shutdown_vfs_stack(vfs, usb_storage);
        return 4;
    }

    let mut jobs = Vec::new();
    let mut pending_rbus = Vec::new();
    let mut ssh_state = SshDaemonState::default();
    let mut run_state = RunSupervisorState::default();
    let mut desktop_session = DesktopSessionState {
        nic_driver_label: net.as_ref().map_or("none", |n| n.net_drv_label),
        ac_online: true,
        battery_pct: 100,
        temp_deci_c: 380,
        ..DesktopSessionState::default()
    };
    if let Some(rbus_stack) = rbus.as_mut() {
        publish_power_telemetry(rbus_stack, &mut desktop_session, true);
    }
    if compositor_pid.is_some()
        && let Some(vfs_stack) = vfs.as_mut()
        && let Some(rbus_stack) = rbus.as_mut()
    {
        run_autostart(
            me,
            vfs_stack,
            rbus_stack,
            &mut jobs,
            &pending_rbus,
            &mut desktop_session,
        );
    }
    if let Some(vfs_stack) = vfs.as_mut()
        && let Some(rbus_stack) = rbus.as_mut()
    {
        poll_and_spawn_js_workers(
            me,
            vfs_stack,
            rbus_stack,
            &mut jobs,
            &pending_rbus,
            Some(&mut desktop_session),
        );
        if net.is_some() {
            maybe_autostart_sshd(
                me,
                vfs_stack,
                rbus_stack,
                &mut jobs,
                &pending_rbus,
                &mut ssh_state,
            );
        }
    }
    if let Some(vfs_stack) = vfs.as_mut() {
        poll_usb_hotplug(
            me,
            &mut usb_storage,
            vfs_stack,
            rbus.as_mut(),
            compositor_pid.is_some(),
            true,
        );
    }
    let shutdown_action = serve(
        me,
        shell_pid,
        &channel,
        &mut vfs,
        &mut rbus,
        &mut net,
        &mut driver_vm,
        &mut input_drv_pids,
        gpu_drv_pid,
        &mut usb_storage,
        &mut audio_drv_pid,
        &mut audio_drv_id,
        llm_drv_pid,
        &mut services,
        &mut jobs,
        &mut pending_rbus,
        &mut desktop_session,
        &mut ssh_state,
        &mut run_state,
    );
    shutdown(
        me,
        shell_pid,
        channel,
        rbus,
        mcp,
        net,
        compositor_pid,
        &input_drv_pids,
        gpu_drv_pid,
        usb_storage,
        audio_drv_pid,
        llm_drv_pid,
        driver_vm,
        vfs,
        jobs,
        pending_rbus,
        ssh_state,
        run_state,
        shutdown_action,
    );
    0
}

fn close_unused_usb_aux(aux: XhciAuxEndpoints) {
    if let Some(ep) = aux.block_ep {
        let e = Endpoint::from_bootstrap(ep);
        send_driver_exit(&e, BLK_OP_EXIT);
        let _ = e.close();
    }
    if let Some(ep) = aux.net_ep {
        let e = Endpoint::from_bootstrap(ep);
        send_driver_exit(&e, NET_OP_EXIT);
        let _ = e.close();
    }
    if let Some(ep) = aux.audio_ep {
        let e = Endpoint::from_bootstrap(ep);
        send_driver_exit(&e, SND_OP_EXIT);
        let _ = e.close();
    }
}

fn input_pids_array(pids: &[u64]) -> [Option<u64>; 3] {
    [
        pids.first().copied(),
        pids.get(1).copied(),
        pids.get(2).copied(),
    ]
}

fn connect_shell_vfs(stack: &mut VfsStack, shell_pid: u64) -> u64 {
    let Ok(vfs_pair) = runtime::control([abi::CONNECT, stack.vfs_pid, shell_pid, 0, 0, 0, 0, 0])
    else {
        return 0;
    };
    let (vfs_ep, shell_ep) = (vfs_pair[0], vfs_pair[1]);
    if stack
        .client
        .add_client(vfs_ep, shell_pid, VfsRights::ALL, "/")
        .is_ok()
    {
        shell_ep
    } else {
        let _ = runtime::control([abi::CLOSE_ENDPOINT, stack.vfs_pid, vfs_ep, 0, 0, 0, 0, 0]);
        let _ = runtime::control([abi::CLOSE_ENDPOINT, shell_pid, shell_ep, 0, 0, 0, 0, 0]);
        0
    }
}

fn connect_shell_rbus(broker: &mut RBusStack, shell_pid: u64) -> u64 {
    let Ok(rbus_pair) = runtime::control([abi::CONNECT, broker.rbus_pid, shell_pid, 0, 0, 0, 0, 0])
    else {
        return 0;
    };
    let (rbus_ep, shell_ep) = (rbus_pair[0], rbus_pair[1]);
    if broker
        .client
        .register_client(rbus_ep, shell_pid, true)
        .is_ok()
    {
        shell_ep
    } else {
        let _ = runtime::control([abi::CLOSE_ENDPOINT, broker.rbus_pid, rbus_ep, 0, 0, 0, 0, 0]);
        let _ = runtime::control([abi::CLOSE_ENDPOINT, shell_pid, shell_ep, 0, 0, 0, 0, 0]);
        0
    }
}

#[allow(clippy::too_many_arguments)]
fn serve(
    me: u64,
    shell_pid: u64,
    channel: &Endpoint,
    vfs: &mut Option<VfsStack>,
    rbus: &mut Option<RBusStack>,
    net: &mut Option<NetStack>,
    driver_vm: &mut Option<driver_vm::DriverVmHandle>,
    input_drv_pids: &mut Vec<u64>,
    gpu_drv_pid: Option<u64>,
    usb_storage: &mut Option<UsbStorageHandle>,
    audio_drv_pid: &mut Option<u64>,
    audio_drv_id: &mut Option<u64>,
    llm_drv_pid: Option<u64>,
    services: &mut ServiceEndpoints,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &mut Vec<PendingRBusChild>,
    desktop_session: &mut DesktopSessionState,
    ssh_state: &mut SshDaemonState,
    run_state: &mut RunSupervisorState,
) -> ShutdownAction {
    let mut wifi_autoconnect = wifi_autoconnect::WifiAutoconnectState::new();
    loop {
        match channel.receive() {
            Ok(message) => {
                let mut shell_dead = false;
                let response = if message.sender() != shell_pid {
                    control::Response {
                        reply: control::status(supervisor::DENIED),
                        shutdown: None,
                    }
                } else if let Ok(words) = abi::decode(message.payload()) {
                    if !supervisor::validate_request(words) {
                        if matches!(words[0], supervisor::EXEC_VMO | supervisor::SPAWN_RBUS) {
                            // Close any VMO handles passed in a malformed launch frame.
                            if words[1] != 0 {
                                let _ = Vmo::from_handle(words[1]).close();
                            }
                            if words[4] != 0 {
                                let _ = Vmo::from_handle(words[4]).close();
                            }
                        }
                        control::Response {
                            reply: control::status(supervisor::INVALID),
                            shutdown: None,
                        }
                    } else {
                        let net_pids = net
                            .as_ref()
                            .map(|n| (n.rng_pid, n.net_drv_pid, n.net_srv_pid));
                        let mut ctrl = RuntimeControl {
                            me,
                            shell_pid,
                            shell_channel_token: channel.token(),
                            vfs,
                            rbus,
                            driver_vm,
                            net_pids,
                            input_drv_pids: input_pids_array(input_drv_pids),
                            gpu_drv_pid,
                            usb_drv_pid: usb_storage.as_ref().map(|u| u.pid),
                            audio_drv_pid: *audio_drv_pid,
                            llm_drv_pid,
                            services: *services,
                            jobs,
                            pending_rbus,
                            ssh_state,
                            run_state,
                            shell_dead: false,
                        };
                        let resp = control::handle(words, &mut ctrl);
                        shell_dead = ctrl.shell_dead;
                        resp
                    }
                } else {
                    control::Response {
                        reply: control::status(supervisor::INVALID),
                        shutdown: None,
                    }
                };
                if shell_dead {
                    return ShutdownAction::Exit;
                }
                let encoded = abi::encode(response.reply);
                if let Ok(reply) = Message::new(message.correlation(), &encoded) {
                    let _ = channel.send(&reply);
                }
                if let Some(action) = response.shutdown {
                    return action;
                }
            }
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if try_reap(shell_pid) {
                    return ShutdownAction::Exit;
                }
                let reaped = reap_launcher_jobs(jobs, rbus);
                if !reaped.is_empty() {
                    app_lifecycle::on_jobs_reaped(desktop_session, &reaped);
                }
                app_lifecycle::sweep_expired_pending_rbus(pending_rbus, rbus);
                reap_dead_input_drivers(input_drv_pids, usb_storage, driver_vm);
                poll_driver_watchdog(
                    me,
                    vfs.as_mut(),
                    rbus.as_mut(),
                    net,
                    usb_storage,
                    driver_vm,
                    audio_drv_pid,
                    audio_drv_id,
                    services,
                    jobs,
                    desktop_session,
                    services.compositor_pid != 0,
                );
                let gui_input_live = services.compositor_pid != 0 && !input_drv_pids.is_empty();
                if gui_input_live
                    && let Some(vfs_stack) = vfs.as_mut()
                    && let Some(rbus_stack) = rbus.as_mut()
                {
                    match poll_and_launch_gui_app(
                        me,
                        vfs_stack,
                        rbus_stack,
                        jobs,
                        pending_rbus,
                        desktop_session,
                    ) {
                        LaunchOutcome::Handled => continue,
                        LaunchOutcome::Shutdown(action) => return action,
                        LaunchOutcome::None => {}
                    }
                }
                if let Some(vfs_stack) = vfs.as_mut()
                    && let Some(rbus_stack) = rbus.as_mut()
                {
                    if let Some(power_action) = poll_sys_control(
                        me,
                        shell_pid,
                        channel.token(),
                        vfs_stack,
                        rbus_stack,
                        net,
                        usb_storage,
                        driver_vm,
                        audio_drv_pid,
                        audio_drv_id,
                        services,
                        jobs,
                        pending_rbus,
                        desktop_session,
                        ssh_state,
                    ) {
                        return power_action;
                    }
                    publish_power_telemetry(rbus_stack, desktop_session, false);
                    poll_agent_runs(me, vfs_stack, rbus_stack, pending_rbus, run_state);
                    if net.is_some() {
                        wifi_autoconnect::poll_wifi_autoconnect(rbus_stack, &mut wifi_autoconnect);
                    }
                    if services.compositor_pid != 0 {
                        update_taskbar_status(rbus_stack, desktop_session, false);
                        publish_live_telemetry(rbus_stack, jobs, desktop_session, false);
                    }
                }
                if let Some(vfs_stack) = vfs.as_mut() {
                    poll_usb_hotplug(
                        me,
                        usb_storage,
                        vfs_stack,
                        rbus.as_mut(),
                        services.compositor_pid != 0,
                        false,
                    );
                }
                let wait_ticks = if run_state.has_active() {
                    5
                } else if gui_input_live || wifi_autoconnect.is_connecting() {
                    10
                } else {
                    20
                };
                if matches!(
                    runtime::wait_set(&[channel.token()], wait_ticks),
                    Err(abi::Error::Closed)
                ) {
                    return ShutdownAction::Exit;
                }
            }
            Err(_) => return ShutdownAction::Exit,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn shutdown(
    me: u64,
    shell_pid: u64,
    channel: Endpoint,
    mut rbus: Option<RBusStack>,
    mcp: Option<McpStack>,
    net: Option<NetStack>,
    compositor_pid: Option<u64>,
    input_drv_pids: &[u64],
    gpu_drv_pid: Option<u64>,
    usb_storage: Option<UsbStorageHandle>,
    audio_drv_pid: Option<u64>,
    llm_drv_pid: Option<u64>,
    driver_vm: Option<driver_vm::DriverVmHandle>,
    vfs: Option<VfsStack>,
    mut jobs: Vec<TrackedJob>,
    mut pending_rbus: Vec<PendingRBusChild>,
    ssh_state: SshDaemonState,
    mut run_state: RunSupervisorState,
    action: ShutdownAction,
) {
    let deadline = runtime::clock().saturating_add(SHUTDOWN_GRACE_TICKS);
    while !try_reap(shell_pid) {
        if runtime::clock() >= deadline {
            kill_and_reap(shell_pid);
            break;
        }
        if matches!(
            runtime::wait_set(&[channel.token()], 10),
            Err(abi::Error::Closed)
        ) {
            // Yield so an exiting child finishes kernel exit accounting before reap.
            let _ = runtime::clock();
        }
    }
    let _ = runtime::control([abi::CONSOLE_GRANT, 0, 0, 0, 0, 0, 0, 0]);
    let _ = channel.close();

    // Reap all remaining pending or background jobs (including sshd and isolated runs) before shutting down services.
    run_state.shutdown_all();
    if let Some(sshd_pid) = ssh_state.pid {
        kill_and_reap(sshd_pid);
        jobs.retain(|job| job.pid != sshd_pid);
    }
    app_lifecycle::shutdown_user_jobs(&mut jobs, &mut pending_rbus, &mut rbus);

    let shared_usb_pid = usb_storage.as_ref().map(|u| u.pid);
    let shared_driver_vm_pid = driver_vm.as_ref().map(|vm| vm.pid);
    shutdown_rbus_mcp_and_net(
        rbus,
        mcp,
        net,
        compositor_pid,
        input_drv_pids,
        shared_usb_pid,
        shared_driver_vm_pid,
        gpu_drv_pid,
        audio_drv_pid,
        llm_drv_pid,
    );
    driver_vm::stop_driver_vm(driver_vm, None);
    shutdown_vfs_stack(vfs, usb_storage);
    reap_remaining(me);
    let control_op = match action {
        ShutdownAction::Exit => abi::SHUTDOWN,
        ShutdownAction::PowerOff => abi::POWER_OFF,
        ShutdownAction::Reboot => abi::REBOOT,
    };
    let _ = runtime::control([control_op, 0, 0, 0, 0, 0, 0, 0]);
}

pub(super) fn reap_with_grace(pid: u64, grace_ticks: u64) {
    let deadline = runtime::clock().saturating_add(grace_ticks);
    while !try_reap(pid) {
        if runtime::clock() >= deadline {
            kill_and_reap(pid);
            break;
        }
        let _ = runtime::clock();
    }
}

/// Reaps `pid` like [`reap_with_grace`], returning its exit code if it ended by itself.
pub(super) fn reap_exit_code(pid: u64, grace_ticks: u64) -> Option<u64> {
    let deadline = runtime::clock().saturating_add(grace_ticks);
    loop {
        match runtime::control([abi::REAP, pid, 0, 0, 0, 0, 0, 0]) {
            Ok(words) => return Some(words[1]),
            Err(abi::Error::NotFound) => return None,
            Err(_) if runtime::clock() >= deadline => {
                kill_and_reap(pid);
                return None;
            }
            Err(_) => {}
        }
    }
}

pub(super) fn try_reap(pid: u64) -> bool {
    match runtime::control([abi::REAP, pid, 0, 0, 0, 0, 0, 0]) {
        Ok(_) | Err(abi::Error::NotFound) => true,
        Err(_) => false,
    }
}

pub(super) fn kill_and_reap(pid: u64) {
    let _ = runtime::control([abi::KILL, pid, 0, 0, 0, 0, 0, 0]);
    let _ = runtime::control([abi::REAP, pid, 0, 0, 0, 0, 0, 0]);
}

pub(super) fn reap_remaining(me: u64) {
    let Ok(info) = runtime::control([abi::INFO, 0, 0, 0, 0, 0, 0, 0]) else {
        return;
    };
    let capacity = info[3].min(256);
    for slot in 0..capacity {
        let Ok(proc_info) = runtime::control([abi::PROCESS, slot, 0, 0, 0, 0, 0, 0]) else {
            continue;
        };
        let pid = proc_info[0];
        if pid != 0 && pid != me {
            kill_and_reap(pid);
        }
    }
}
