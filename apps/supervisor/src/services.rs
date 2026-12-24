// SPDX-License-Identifier: Apache-2.0
//! Guest lifecycle owner: brings up optional Ring-3 storage (`virtio-blk-drv` +
//! `vfs-srv`), `rbus-broker`, optional `virtio-vsock-drv` + `mcp-adapter`,
//! optional `virtio-rng-drv` + `virtio-net-drv` + `net-srv`, and the
//! interactive shell; serves control, `EXEC_VMO`, and zero-race `SPAWN_RBUS` /
//! `START_WAIT` requests; manages background jobs; and tears down in clean
//! reverse dependency order without leaking frames, VMOs, or hardware claims.

use alloc::{format, string::String, vec, vec::Vec};

use crate::control::{
    self, ChildStatus, ControlError, ExecOutcome, ExecRequest, InstallOutcome, KernelControl,
    ProtectedPids, ServiceEndpoints, ShutdownAction, SpawnRBusRequest, is_protected_pid,
};
use rustic_sdk::{
    Error,
    abi::{block as block_abi, ipc, runtime as abi, supervisor},
    ipc::{Endpoint, Message},
    process,
    rbus::{
        ActionMask, AutonomyMode, CallRequest, ConfirmationPolicy, DEFAULT_BOOT_GEN,
        GrantIssuePayload, RBusClient, ResourceScope, SubjectId, Value,
    },
    runtime,
    vfs::{VfsClient, VfsRights},
    vmo::{PAGE_SIZE, RIGHT_MAP, RIGHT_READ, Vmo},
};

const SHUTDOWN_GRACE_TICKS: u64 = 200;
const VFS_SHUTDOWN_GRACE_TICKS: u64 = 400;
const PROBE_TIMEOUT_TICKS: u64 = 200;
const USB_HOTPLUG_POLL_TICKS: u64 = 100;
const MAX_JOBS: usize = 12;

/// 64-byte IPC wire opcodes used for startup probing of optional drivers.
const BLK_OP_GEOMETRY: u64 = 1;
const BLK_OP_EXIT: u64 = 6;
const DRIVER_OP_INFO: u64 = 2;
const DRIVER_STATUS_OK: u64 = 0;
const VSOCK_OP_EXIT: u64 = 5;
const RNG_OP_EXIT: u64 = 4;
const NET_OP_EXIT: u64 = 5;
const INPUT_OP_EXIT: u64 = 4;
const GPU_OP_EXIT: u64 = 4;
const SND_OP_EXIT: u64 = 4;
const LLM_VSOCK_PORT: u64 = 11434;

struct InputDriverProbe {
    pid: u64,
    driver_id: u64,
    sup_ep: u64,
    usb_block_ep: Option<u64>,
    usb_net_ep: Option<u64>,
}

struct UsbStorageHandle {
    pid: u64,
    ctrl_ep: Option<Endpoint>,
    block_ep: Option<u64>,
    net_ep: Option<u64>,
    last_poll_tick: u64,
}

struct NetStack {
    rng_pid: u64,
    net_drv_pid: u64,
    net_drv_id: u64,
    net_srv_pid: u64,
}

struct VfsStack {
    blk_pid: u64,
    root_driver_id: u64,
    fat_blk_pid: Option<u64>,
    usb_blk_pid: Option<u64>,
    vfs_pid: u64,
    client: VfsClient,
}

struct RBusStack {
    rbus_pid: u64,
    client: RBusClient,
}

struct McpStack {
    vsock_pid: u64,
    mcp_pid: u64,
}

struct PendingRBusChild {
    pid: u64,
    rbus_ep: u64,
    arg_vmo: u64,
    arg_len: u64,
}

struct TrackedJob {
    pid: u64,
    auto_reap: bool,
    name: String,
}

struct LauncherSpec<'a> {
    elf_path: &'a str,
    args: &'a str,
    grants: &'a [(ResourceScope, ActionMask, ConfirmationPolicy)],
    admin_rbus: bool,
}

#[derive(Default)]
struct DesktopSessionState {
    deferred_apps: Vec<String>,
    deferred_notify: Option<String>,
    login_gate_active: bool,
    login_gui_pid: Option<u64>,
    launcher_pid: Option<u64>,
    last_status_tick: u64,
    last_status_text: String,
    last_telemetry_tick: u64,
    baseline_total_frames: u64,
    driver_recoveries: u64,
    last_recovery: String,
    prev_cpu_wall_tick: u64,
    prev_cpu_busy: u64,
    prev_core_busy: [u64; 6],
    cpu_cores: u64,
    cpu_usage_pct: u64,
    cpu_core_pcts: [u64; 6],
    aslr_source: &'static str,
    smp_migrations: u64,
    prev_proc_ticks: alloc::collections::BTreeMap<u64, u64>,
    last_proc_cpu_pct: alloc::collections::BTreeMap<u64, u64>,
    last_unmuted_volume: u64,
}

enum LaunchOutcome {
    None,
    Handled,
    Shutdown(ShutdownAction),
}

struct RuntimeControl<'a> {
    me: u64,
    shell_pid: u64,
    shell_channel_token: u64,
    vfs: &'a mut Option<VfsStack>,
    rbus: &'a mut Option<RBusStack>,
    net_pids: Option<(u64, u64, u64)>,
    input_drv_pid: Option<u64>,
    gpu_drv_pid: Option<u64>,
    usb_drv_pid: Option<u64>,
    audio_drv_pid: Option<u64>,
    llm_drv_pid: Option<u64>,
    services: ServiceEndpoints,
    jobs: &'a mut Vec<TrackedJob>,
    pending_rbus: &'a mut Vec<PendingRBusChild>,
    shell_dead: bool,
}

impl RuntimeControl<'_> {
    fn is_protected(&self, pid: u64) -> bool {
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
            rng_pid: self.net_pids.map(|p| p.0),
            net_drv_pid: self.net_pids.map(|p| p.1),
            net_srv_pid: self.net_pids.map(|p| p.2),
            compositor_pid: (self.services.compositor_pid != 0)
                .then_some(self.services.compositor_pid),
            input_drv_pid: self.input_drv_pid,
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
}

fn share_arg_vmo(me: u64, child_pid: u64, arg_vmo: Option<Vmo>) -> Result<u64, ControlError> {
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

fn connect_unprivileged_rbus(rbus: &mut RBusStack, child_pid: u64) -> Result<u64, ControlError> {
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
            if self.jobs.len() + self.pending_rbus.len() >= MAX_JOBS {
                return Err(ControlError::Busy);
            }
        }

        let spawned = runtime::control([
            abi::SPAWN_ELF_VMO,
            elf_vmo.handle(),
            req.elf_len,
            0,
            0,
            0,
            0,
            0,
        ])
        .map_err(|_| ControlError::Failed)?;
        let child_pid = spawned[0];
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
        if self.jobs.len() + self.pending_rbus.len() >= MAX_JOBS {
            return Err(ControlError::Busy);
        }

        let spawned = runtime::control([
            abi::SPAWN_ELF_VMO,
            elf_vmo.handle(),
            req.elf_len,
            0,
            0,
            0,
            0,
            0,
        ])
        .map_err(|_| ControlError::Failed)?;
        let child_pid = spawned[0];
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
            self.pending_rbus.swap_remove(pos);
            return Ok(());
        }
        let Some(pos) = self.jobs.iter().position(|job| job.pid == pid) else {
            return Err(ControlError::Failed);
        };
        kill_and_reap(pid);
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
                self.jobs.swap_remove(pos);
                Ok(ChildStatus::Exited {
                    kind: reaped[0],
                    code: reaped[1],
                })
            }
            Err(abi::Error::Busy) => Ok(ChildStatus::Running),
            Err(_) => {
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
            true,
            &mut self.shell_dead,
        )?;
        let _ = vfs.client.unlink("/tmp/install-plan.cfg");
        Ok(outcome)
    }
}

fn driver_short_name(driver_id: u64) -> &'static str {
    match driver_id {
        abi::VIRTIO_BLK_DRV => "virtio",
        abi::NVME_DRV => "nvme",
        abi::AHCI_DRV => "ahci",
        abi::RAMDISK_DRV => "ramdisk",
        abi::VIRTIO_NET_DRV => "virtio-net-drv",
        abi::E1000E_DRV => "e1000e-drv",
        abi::RTL8169_DRV => "rtl8169-drv",
        abi::VIRTIO_SND_DRV => "virtio-snd-drv",
        abi::HDA_DRV => "hda-drv",
        abi::VIRTIO_INPUT_DRV => "virtio-input-drv",
        abi::XHCI_DRV => "xhci-drv",
        abi::PS2_DRV => "ps2-drv",
        abi::VIRTIO_GPU_DRV => "virtio-gpu-drv",
        _ => "none",
    }
}

fn parse_requested_disk_driver(plan_text: &str) -> Option<u64> {
    for line in plan_text.lines().map(str::trim) {
        if let Some(val) = line.strip_prefix("disk_driver=") {
            return match val.trim() {
                "ahci" | "ahci-drv" => Some(abi::AHCI_DRV),
                "nvme" | "nvme-drv" => Some(abi::NVME_DRV),
                "virtio" | "virtio-blk" | "virtio-blk-drv" => Some(abi::VIRTIO_BLK_DRV),
                _ => None,
            };
        }
    }
    None
}

fn parse_progress_line(text: &str) -> Option<(u64, String)> {
    let last = text.lines().rev().find(|l| !l.trim().is_empty())?.trim();
    let (pct_str, msg) = last.split_once('|')?;
    let pct = pct_str.trim().parse::<u64>().ok()?.min(100);
    Some((pct, String::from(msg.trim())))
}

fn report_sys_progress(rbus: &mut RBusStack, state: &str, percent: u64, message: &str) {
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from("set_progress"),
        resource: String::from("service:sys"),
        args: vec![
            (String::from("state"), Value::Str(String::from(state))),
            (String::from("percent"), Value::U64(percent.min(100))),
            (String::from("message"), Value::Str(String::from(message))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.client.call(&req);
}

#[allow(clippy::too_many_arguments)]
fn run_installer_process(
    me: u64,
    shell_pid: u64,
    shell_channel_token: u64,
    vfs: &mut VfsStack,
    mut rbus_progress: Option<&mut RBusStack>,
    requested_driver: Option<u64>,
    grant_console: bool,
    shell_dead: &mut bool,
) -> Result<InstallOutcome, ControlError> {
    let Ok((elf_vmo, elf_len)) = vfs.client.read_into_vmo("/bin/installer.elf") else {
        return Err(ControlError::Failed);
    };

    let candidates: [u64; 3] = match requested_driver {
        Some(abi::AHCI_DRV) => [abi::AHCI_DRV, abi::NVME_DRV, abi::VIRTIO_BLK_DRV],
        Some(abi::NVME_DRV) => [abi::NVME_DRV, abi::AHCI_DRV, abi::VIRTIO_BLK_DRV],
        _ => [abi::VIRTIO_BLK_DRV, abi::NVME_DRV, abi::AHCI_DRV],
    };

    let mut target = None;
    for driver_id in candidates {
        if driver_id == vfs.root_driver_id {
            continue;
        }
        if let Some(req_id) = requested_driver
            && driver_id != req_id
        {
            continue;
        }
        if let Some(probed) = spawn_and_probe_block_driver(me, driver_id) {
            target = Some((driver_id, probed.0, probed.1, probed.2));
            break;
        }
    }
    let Some((target_driver, blk_pid, sup_blk_ep, target_sectors)) = target else {
        drop(elf_vmo);
        return Err(ControlError::Failed);
    };

    let Ok(spawned) = runtime::control([
        abi::SPAWN_ELF_VMO,
        elf_vmo.handle(),
        elf_len as u64,
        0,
        0,
        0,
        0,
        0,
    ]) else {
        drop(elf_vmo);
        let ep = Endpoint::from_bootstrap(sup_blk_ep);
        send_driver_exit(&ep, BLK_OP_EXIT);
        let _ = ep.close();
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return Err(ControlError::Failed);
    };
    let child_pid = spawned[0];
    drop(elf_vmo);

    let Ok(vfs_pair) = runtime::control([abi::CONNECT, vfs.vfs_pid, child_pid, 0, 0, 0, 0, 0])
    else {
        kill_and_reap(child_pid);
        let ep = Endpoint::from_bootstrap(sup_blk_ep);
        send_driver_exit(&ep, BLK_OP_EXIT);
        let _ = ep.close();
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return Err(ControlError::Failed);
    };
    let (vfs_ep, child_vfs_ep) = (vfs_pair[0], vfs_pair[1]);
    // Grant READ|WRITE|CREATE so installer can read Live OS and stream progress to `/tmp/install-progress.txt`.
    if vfs
        .client
        .add_client(
            vfs_ep,
            child_pid,
            VfsRights::READ | VfsRights::WRITE | VfsRights::CREATE,
            "/",
        )
        .is_err()
    {
        let _ = runtime::control([abi::CLOSE_ENDPOINT, vfs.vfs_pid, vfs_ep, 0, 0, 0, 0, 0]);
        kill_and_reap(child_pid);
        let ep = Endpoint::from_bootstrap(sup_blk_ep);
        send_driver_exit(&ep, BLK_OP_EXIT);
        let _ = ep.close();
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return Err(ControlError::Failed);
    }

    let Ok(moved_blk) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_blk_ep,
        child_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        kill_and_reap(child_pid);
        let ep = Endpoint::from_bootstrap(sup_blk_ep);
        send_driver_exit(&ep, BLK_OP_EXIT);
        let _ = ep.close();
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return Err(ControlError::Failed);
    };
    let child_blk_ep = moved_blk[0];

    if grant_console && runtime::control([abi::CONSOLE_GRANT, child_pid, 0, 0, 0, 0, 0, 0]).is_err()
    {
        kill_and_reap(child_pid);
        reap_with_grace(blk_pid, VFS_SHUTDOWN_GRACE_TICKS);
        return Err(ControlError::Failed);
    }
    if runtime::control([
        abi::START,
        child_pid,
        child_vfs_ep,
        child_blk_ep,
        blk_pid,
        0,
        0,
        0,
    ])
    .is_err()
    {
        if grant_console {
            let _ = runtime::control([abi::CONSOLE_GRANT, shell_pid, 0, 0, 0, 0, 0, 0]);
        }
        kill_and_reap(child_pid);
        reap_with_grace(blk_pid, VFS_SHUTDOWN_GRACE_TICKS);
        return Err(ControlError::Failed);
    }

    let mut last_pct = 0u64;
    let (exit_kind, exit_code) = loop {
        match runtime::control([abi::REAP, child_pid, 0, 0, 0, 0, 0, 0]) {
            Ok(reaped) => break (reaped[0], reaped[1]),
            Err(abi::Error::NotFound) => break (supervisor::EXIT_KILLED, 0),
            Err(_) => {
                if let Some(broker) = rbus_progress.as_deref_mut()
                    && let Ok(raw) = vfs.client.read_to_vec("/tmp/install-progress.txt")
                    && let Ok(text) = core::str::from_utf8(&raw)
                    && let Some((pct, msg)) = parse_progress_line(text)
                    && pct > last_pct
                {
                    last_pct = pct;
                    report_sys_progress(broker, "running", pct, &msg);
                }
                if matches!(
                    runtime::wait_set(&[shell_channel_token], 8),
                    Err(abi::Error::Closed)
                ) {
                    kill_and_reap(child_pid);
                    *shell_dead = true;
                    break (supervisor::EXIT_KILLED, 0);
                }
                let _ = runtime::clock();
            }
        }
    };

    if grant_console && !*shell_dead {
        let _ = runtime::control([abi::CONSOLE_GRANT, shell_pid, 0, 0, 0, 0, 0, 0]);
    }
    reap_with_grace(blk_pid, VFS_SHUTDOWN_GRACE_TICKS);
    Ok(InstallOutcome {
        exit_kind,
        exit_code,
        target_driver,
        target_sectors,
    })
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
    let comp_stack = rbus.as_mut().and_then(|broker| {
        let mut input_drv = start_input_driver(me);
        let input_drv_id = input_drv.as_ref().map(|p| p.driver_id);
        let input_usb_ep = input_drv.as_mut().and_then(|p| p.usb_block_ep.take());
        let input_usb_net_ep = input_drv.as_mut().and_then(|p| p.usb_net_ep.take());
        let gpu_drv = start_gpu_driver(me);
        match start_compositor(me, broker, input_drv, gpu_drv) {
            Some((c, inp, gpu)) => {
                if let (Some(inp_pid), Some(blk_ep)) = (inp, input_usb_ep) {
                    usb_storage = Some(UsbStorageHandle {
                        pid: inp_pid,
                        ctrl_ep: None,
                        block_ep: Some(blk_ep),
                        net_ep: input_usb_net_ep,
                        last_poll_tick: 0,
                    });
                } else {
                    if let Some(blk_ep) = input_usb_ep {
                        let ep = Endpoint::from_bootstrap(blk_ep);
                        send_driver_exit(&ep, BLK_OP_EXIT);
                        let _ = ep.close();
                    }
                    if let Some(nep) = input_usb_net_ep {
                        let ep = Endpoint::from_bootstrap(nep);
                        send_driver_exit(&ep, NET_OP_EXIT);
                        let _ = ep.close();
                    }
                }
                Some((c, inp, gpu, input_drv_id))
            }
            None => {
                if let Some(blk_ep) = input_usb_ep {
                    let ep = Endpoint::from_bootstrap(blk_ep);
                    send_driver_exit(&ep, BLK_OP_EXIT);
                    let _ = ep.close();
                }
                if let Some(nep) = input_usb_net_ep {
                    let ep = Endpoint::from_bootstrap(nep);
                    send_driver_exit(&ep, NET_OP_EXIT);
                    let _ = ep.close();
                }
                None
            }
        }
    });
    let compositor_pid = comp_stack.map(|(comp, _, _, _)| comp);
    let input_drv_pid = comp_stack.and_then(|(_, inp, _, _)| inp);
    let gpu_drv_pid = comp_stack.and_then(|(_, _, gpu, _)| gpu);
    let input_drv_id = comp_stack.and_then(|(_, _, _, id)| id);
    if usb_storage.is_none() && vfs.is_some() && rbus.is_some() {
        usb_storage = start_usb_storage_driver(me);
    }
    let mut net = rbus
        .as_mut()
        .and_then(|broker| start_net_stack(me, broker, &mut usb_storage));
    let audio_started = rbus
        .as_mut()
        .and_then(|broker| start_audio_driver(me, broker));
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
            input_drv_id,
        );
    }

    let Ok(spawned) = runtime::control([abi::SPAWN, abi::SHELL, 0, 0, 0, 0, 0, 0]) else {
        let shared_usb_pid = usb_storage.as_ref().map(|u| u.pid);
        shutdown_rbus_mcp_and_net(
            rbus,
            mcp,
            net,
            compositor_pid,
            input_drv_pid.filter(|&p| Some(p) != shared_usb_pid),
            shared_usb_pid,
            gpu_drv_pid,
            audio_drv_pid,
            llm_drv_pid,
        );
        shutdown_vfs_stack(vfs, usb_storage);
        return 2;
    };
    let shell_pid = spawned[0];
    let Ok(pair) = runtime::control([abi::CONNECT, me, shell_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(shell_pid);
        let shared_usb_pid = usb_storage.as_ref().map(|u| u.pid);
        shutdown_rbus_mcp_and_net(
            rbus,
            mcp,
            net,
            compositor_pid,
            input_drv_pid.filter(|&p| Some(p) != shared_usb_pid),
            shared_usb_pid,
            gpu_drv_pid,
            audio_drv_pid,
            llm_drv_pid,
        );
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
        shutdown_rbus_mcp_and_net(
            rbus,
            mcp,
            net,
            compositor_pid,
            input_drv_pid.filter(|&p| Some(p) != shared_usb_pid),
            shared_usb_pid,
            gpu_drv_pid,
            audio_drv_pid,
            llm_drv_pid,
        );
        shutdown_vfs_stack(vfs, usb_storage);
        return 4;
    }

    let mut jobs = Vec::new();
    let mut pending_rbus = Vec::new();
    let mut desktop_session = DesktopSessionState::default();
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
        input_drv_pid,
        gpu_drv_pid,
        &mut usb_storage,
        &mut audio_drv_pid,
        &mut audio_drv_id,
        llm_drv_pid,
        &mut services,
        &mut jobs,
        &mut pending_rbus,
        &mut desktop_session,
    );
    shutdown(
        me,
        shell_pid,
        channel,
        rbus,
        mcp,
        net,
        compositor_pid,
        input_drv_pid,
        gpu_drv_pid,
        usb_storage,
        audio_drv_pid,
        llm_drv_pid,
        vfs,
        jobs,
        pending_rbus,
        shutdown_action,
    );
    0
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

fn probe_blk_geometry(endpoint: &Endpoint, driver_pid: u64) -> Option<u64> {
    let req = abi::encode([BLK_OP_GEOMETRY, 0, 0, 0, 0, 0, 0, 0]);
    let msg = Message::new(1, &req).ok()?;
    let deadline = runtime::clock().saturating_add(PROBE_TIMEOUT_TICKS);

    loop {
        match endpoint.send(&msg) {
            Ok(()) => break,
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if runtime::clock() >= deadline {
                    return None;
                }
                if runtime::wait_set(&[endpoint.token()], 10).is_err() {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }

    loop {
        match endpoint.receive() {
            Ok(reply) => {
                if reply.correlation() != 1 || reply.sender() != driver_pid {
                    return None;
                }
                let words = abi::decode(reply.payload()).ok()?;
                return (words[0] == DRIVER_STATUS_OK && words[1] > 0).then_some(words[1]);
            }
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if runtime::clock() >= deadline {
                    return None;
                }
                if runtime::wait_set(&[endpoint.token()], 10).is_err() {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

fn spawn_and_probe_block_driver(me: u64, driver_id: u64) -> Option<(u64, u64, u64)> {
    let blk_pid = runtime::control([abi::SPAWN, driver_id, 0, 0, 0, 0, 0, 0]).ok()?[0];
    let Ok(pair) = runtime::control([abi::CONNECT, me, blk_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(blk_pid);
        return None;
    };
    let (sup_ep, drv_ep) = (pair[0], pair[1]);
    if runtime::control([abi::START, blk_pid, drv_ep, 0, 0, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_ep).close();
        kill_and_reap(blk_pid);
        return None;
    }
    let probe_ep = Endpoint::from_bootstrap(sup_ep);
    let Some(sectors) = probe_blk_geometry(&probe_ep, blk_pid) else {
        let _ = probe_ep.close();
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    Some((blk_pid, sup_ep, sectors))
}

fn spawn_and_probe_ramdisk_driver(me: u64) -> Option<(u64, u64)> {
    let dev_info = runtime::control([abi::DEVICE, 0, 0, 0, 0, 0, 0, 0]).ok()?;
    let sectors = dev_info[0];
    if sectors == 0 {
        return None;
    }
    let blk_pid = runtime::control([abi::SPAWN, abi::RAMDISK_DRV, 0, 0, 0, 0, 0, 0]).ok()?[0];
    let Ok(pair) = runtime::control([abi::CONNECT, me, blk_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(blk_pid);
        return None;
    };
    let (sup_ep, drv_ep) = (pair[0], pair[1]);
    let rights = u64::from(block_abi::READ | block_abi::WRITE | block_abi::FLUSH);
    let Ok(grant) = runtime::control([abi::BLOCK_GRANT, blk_pid, rights, 0, sectors, 0, 0, 0])
    else {
        let _ = Endpoint::from_bootstrap(sup_ep).close();
        kill_and_reap(blk_pid);
        return None;
    };
    let blk_token = grant[0];
    if runtime::control([abi::START, blk_pid, drv_ep, blk_token, 0, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_ep).close();
        kill_and_reap(blk_pid);
        return None;
    }
    let probe_ep = Endpoint::from_bootstrap(sup_ep);
    if probe_blk_geometry(&probe_ep, blk_pid).is_none() {
        let _ = probe_ep.close();
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }
    Some((blk_pid, sup_ep))
}

fn mount_primary_vfs_on_driver(
    me: u64,
    driver_id: u64,
    blk_pid: u64,
    sup_blk_ep: u64,
) -> Option<VfsStack> {
    let Ok(vfs_spawned) = runtime::control([abi::SPAWN, abi::VFS_SRV, 0, 0, 0, 0, 0, 0]) else {
        let ep = Endpoint::from_bootstrap(sup_blk_ep);
        send_driver_exit(&ep, BLK_OP_EXIT);
        let _ = ep.close();
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let vfs_pid = vfs_spawned[0];

    let Ok(moved) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_blk_ep,
        vfs_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        let ep = Endpoint::from_bootstrap(sup_blk_ep);
        send_driver_exit(&ep, BLK_OP_EXIT);
        let _ = ep.close();
        kill_and_reap(vfs_pid);
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let vfs_blk_ep = moved[0];

    let Ok(sup_pair) = runtime::control([abi::CONNECT, me, vfs_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(vfs_pid);
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let (sup_vfs_ep, vfs_sup_ep) = (sup_pair[0], sup_pair[1]);

    if runtime::control([
        abi::START,
        vfs_pid,
        vfs_blk_ep,
        blk_pid,
        vfs_sup_ep,
        0,
        0,
        0,
    ])
    .is_err()
    {
        let _ = Endpoint::from_bootstrap(sup_vfs_ep).close();
        kill_and_reap(vfs_pid);
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    let Ok(mut client) = VfsClient::connect(sup_vfs_ep) else {
        kill_and_reap(vfs_pid);
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    if client.statfs("/").is_err() {
        drop(client);
        reap_with_grace(vfs_pid, SHUTDOWN_GRACE_TICKS);
        reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    Some(VfsStack {
        blk_pid,
        root_driver_id: driver_id,
        fat_blk_pid: None,
        usb_blk_pid: None,
        vfs_pid,
        client,
    })
}

fn try_start_primary_vfs(me: u64, driver_id: u64) -> Option<VfsStack> {
    let (blk_pid, sup_blk_ep, _) = spawn_and_probe_block_driver(me, driver_id)?;
    mount_primary_vfs_on_driver(me, driver_id, blk_pid, sup_blk_ep)
}

fn try_start_ramdisk_vfs(me: u64) -> Option<VfsStack> {
    let (blk_pid, sup_blk_ep) = spawn_and_probe_ramdisk_driver(me)?;
    mount_primary_vfs_on_driver(me, abi::RAMDISK_DRV, blk_pid, sup_blk_ep)
}

fn try_mount_secondary_fat32(me: u64, stack: &mut VfsStack, driver_id: u64) {
    let Some((fat_blk_pid, sup_fat_ep, _)) = spawn_and_probe_block_driver(me, driver_id) else {
        return;
    };
    let Ok(moved) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_fat_ep,
        stack.vfs_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        let ep = Endpoint::from_bootstrap(sup_fat_ep);
        send_driver_exit(&ep, BLK_OP_EXIT);
        let _ = ep.close();
        reap_with_grace(fat_blk_pid, SHUTDOWN_GRACE_TICKS);
        return;
    };
    let vfs_fat_ep = moved[0];

    if stack
        .client
        .mount_fat32(vfs_fat_ep, fat_blk_pid, "/mnt/fat")
        .is_ok()
    {
        stack.fat_blk_pid = Some(fat_blk_pid);
    } else {
        reap_with_grace(fat_blk_pid, SHUTDOWN_GRACE_TICKS);
    }
}

fn start_vfs_stack(me: u64) -> Option<VfsStack> {
    let candidates = [abi::VIRTIO_BLK_DRV, abi::NVME_DRV, abi::AHCI_DRV];
    let mut primary_idx = None;
    let mut stack = None;
    for (idx, &driver_id) in candidates.iter().enumerate() {
        if let Some(s) = try_start_primary_vfs(me, driver_id) {
            primary_idx = Some(idx);
            stack = Some(s);
            break;
        }
    }
    if stack.is_none() {
        // Live ISO fallback: mount `/` from the Limine-loaded RAM disk module and leave
        // all physical/virtual disks unclaimed so `/bin/installer.elf` can partition them.
        return try_start_ramdisk_vfs(me);
    }
    let mut stack = stack?;
    let primary_idx = primary_idx?;
    for (idx, &driver_id) in candidates.iter().enumerate() {
        if idx == primary_idx {
            continue;
        }
        try_mount_secondary_fat32(me, &mut stack, driver_id);
        if stack.fat_blk_pid.is_some() {
            break;
        }
    }
    Some(stack)
}

fn start_rbus_broker(me: u64, vfs: &mut VfsStack) -> Option<RBusStack> {
    let rbus_pid = runtime::control([abi::SPAWN, abi::RBUS_BROKER, 0, 0, 0, 0, 0, 0]).ok()?[0];

    let Ok(vfs_pair) = runtime::control([abi::CONNECT, vfs.vfs_pid, rbus_pid, 0, 0, 0, 0, 0])
    else {
        kill_and_reap(rbus_pid);
        return None;
    };
    let (vfs_rbus_ep, rbus_vfs_ep) = (vfs_pair[0], vfs_pair[1]);

    if vfs
        .client
        .add_client(vfs_rbus_ep, rbus_pid, VfsRights::ALL, "/")
        .is_err()
    {
        let _ = runtime::control([abi::CLOSE_ENDPOINT, vfs.vfs_pid, vfs_rbus_ep, 0, 0, 0, 0, 0]);
        kill_and_reap(rbus_pid);
        return None;
    }

    let Ok(sup_pair) = runtime::control([abi::CONNECT, me, rbus_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(rbus_pid);
        return None;
    };
    let (sup_rbus_ep, rbus_primary_ep) = (sup_pair[0], sup_pair[1]);

    if runtime::control([
        abi::START,
        rbus_pid,
        rbus_vfs_ep,
        rbus_primary_ep,
        me,
        0,
        0,
        0,
    ])
    .is_err()
    {
        let _ = Endpoint::from_bootstrap(sup_rbus_ep).close();
        kill_and_reap(rbus_pid);
        return None;
    }

    let Ok(mut client) = RBusClient::connect(sup_rbus_ep) else {
        kill_and_reap(rbus_pid);
        return None;
    };
    if client.list().is_err() {
        drop(client);
        reap_with_grace(rbus_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    Some(RBusStack { rbus_pid, client })
}

fn probe_driver_info_words(endpoint: &Endpoint, driver_pid: u64) -> Option<[u64; 8]> {
    let req = abi::encode([DRIVER_OP_INFO, 0, 0, 0, 0, 0, 0, 0]);
    let msg = Message::new(1, &req).ok()?;
    let deadline = runtime::clock().saturating_add(PROBE_TIMEOUT_TICKS);

    loop {
        match endpoint.send(&msg) {
            Ok(()) => break,
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if runtime::clock() >= deadline {
                    return None;
                }
                if runtime::wait_set(&[endpoint.token()], 10).is_err() {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }

    loop {
        match endpoint.receive() {
            Ok(reply) => {
                if reply.correlation() != 1 || reply.sender() != driver_pid {
                    return None;
                }
                let words = abi::decode(reply.payload()).ok()?;
                return (words[0] == DRIVER_STATUS_OK).then_some(words);
            }
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if runtime::clock() >= deadline {
                    return None;
                }
                if runtime::wait_set(&[endpoint.token()], 10).is_err() {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

fn probe_driver_info(endpoint: &Endpoint, driver_pid: u64) -> bool {
    probe_driver_info_words(endpoint, driver_pid).is_some()
}

fn send_driver_exit(endpoint: &Endpoint, exit_op: u64) {
    let req = abi::encode([exit_op, 0, 0, 0, 0, 0, 0, 0]);
    if let Ok(msg) = Message::new(2, &req) {
        let _ = endpoint.send(&msg);
    }
}

fn start_mcp_stack(me: u64, rbus: &mut RBusStack) -> Option<McpStack> {
    let vsock_pid =
        runtime::control([abi::SPAWN, abi::VIRTIO_VSOCK_DRV, 0, 0, 0, 0, 0, 0]).ok()?[0];
    let Ok(vsock_pair) = runtime::control([abi::CONNECT, me, vsock_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(vsock_pid);
        return None;
    };
    let (sup_vsock_ep, vsock_ep) = (vsock_pair[0], vsock_pair[1]);

    // Start `virtio-vsock-drv` with `client_pid = 0` so supervisor can probe `OP_INFO`
    // and then move the sole private endpoint exclusively to `mcp-adapter`.
    if runtime::control([abi::START, vsock_pid, vsock_ep, 0, 0, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_vsock_ep).close();
        kill_and_reap(vsock_pid);
        return None;
    }

    let probe_ep = Endpoint::from_bootstrap(sup_vsock_ep);
    if !probe_driver_info(&probe_ep, vsock_pid) {
        let _ = probe_ep.close();
        reap_with_grace(vsock_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    let Ok(mcp_spawned) = runtime::control([abi::SPAWN, abi::MCP_ADAPTER, 0, 0, 0, 0, 0, 0]) else {
        send_driver_exit(&probe_ep, VSOCK_OP_EXIT);
        let _ = probe_ep.close();
        reap_with_grace(vsock_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let mcp_pid = mcp_spawned[0];

    // Move the private `virtio-vsock-drv` endpoint exclusively to `mcp-adapter` without
    // `ipc::TRANSFER` right; supervisor no longer owns `sup_vsock_ep` after transfer succeeds.
    let Ok(moved) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_vsock_ep,
        mcp_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        send_driver_exit(&probe_ep, VSOCK_OP_EXIT);
        let _ = probe_ep.close();
        kill_and_reap(mcp_pid);
        reap_with_grace(vsock_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let mcp_vsock_ep = moved[0];

    let Ok(rbus_pair) = runtime::control([abi::CONNECT, rbus.rbus_pid, mcp_pid, 0, 0, 0, 0, 0])
    else {
        kill_and_reap(mcp_pid);
        reap_with_grace(vsock_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let (rbus_mcp_ep, mcp_rbus_ep) = (rbus_pair[0], rbus_pair[1]);

    // Strictly unprivileged registration (`is_admin = false`): `mcp-adapter` gets zero
    // ambient authority and must hold explicit `ADR-0002` grants issued by the human shell.
    if rbus
        .client
        .register_client(rbus_mcp_ep, mcp_pid, false)
        .is_err()
    {
        let _ = runtime::control([
            abi::CLOSE_ENDPOINT,
            rbus.rbus_pid,
            rbus_mcp_ep,
            0,
            0,
            0,
            0,
            0,
        ]);
        kill_and_reap(mcp_pid);
        reap_with_grace(vsock_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    if runtime::control([
        abi::START,
        mcp_pid,
        mcp_vsock_ep,
        vsock_pid,
        mcp_rbus_ep,
        0,
        0,
        0,
    ])
    .is_err()
    {
        kill_and_reap(mcp_pid);
        reap_with_grace(vsock_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    bind_app_firewall_role(rbus, mcp_pid, "mcp");

    Some(McpStack { vsock_pid, mcp_pid })
}

fn spawn_and_probe_net_driver(me: u64) -> Option<(u64, u64, u64)> {
    for driver_id in [abi::VIRTIO_NET_DRV, abi::E1000E_DRV, abi::RTL8169_DRV] {
        let Ok(spawned) = runtime::control([abi::SPAWN, driver_id, 0, 0, 0, 0, 0, 0]) else {
            continue;
        };
        let pid = spawned[0];
        let Ok(pair) = runtime::control([abi::CONNECT, me, pid, 0, 0, 0, 0, 0]) else {
            kill_and_reap(pid);
            continue;
        };
        let (sup_ep, drv_ep) = (pair[0], pair[1]);
        if runtime::control([abi::START, pid, drv_ep, 0, 0, 0, 0, 0]).is_err() {
            let _ = Endpoint::from_bootstrap(sup_ep).close();
            kill_and_reap(pid);
            continue;
        }
        let probe = Endpoint::from_bootstrap(sup_ep);
        if probe_driver_info(&probe, pid) {
            return Some((pid, sup_ep, driver_id));
        }
        let _ = probe.close();
        reap_with_grace(pid, SHUTDOWN_GRACE_TICKS);
    }
    None
}

fn close_unused_usb_net(usb_storage: &mut Option<UsbStorageHandle>) {
    if let Some(usb) = usb_storage.as_mut()
        && let Some(nep) = usb.net_ep.take()
    {
        let ep = Endpoint::from_bootstrap(nep);
        send_driver_exit(&ep, NET_OP_EXIT);
        let _ = ep.close();
    }
}

fn start_net_stack(
    me: u64,
    rbus: &mut RBusStack,
    usb_storage: &mut Option<UsbStorageHandle>,
) -> Option<NetStack> {
    // 1. Probe modern VirtIO 1.0 entropy driver (`virtio-rng-drv`, 0x1af4:0x1044).
    let Some(rng_spawned) =
        runtime::control([abi::SPAWN, abi::VIRTIO_RNG_DRV, 0, 0, 0, 0, 0, 0]).ok()
    else {
        close_unused_usb_net(usb_storage);
        return None;
    };
    let rng_pid = rng_spawned[0];
    let Ok(rng_pair) = runtime::control([abi::CONNECT, me, rng_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(rng_pid);
        close_unused_usb_net(usb_storage);
        return None;
    };
    let (sup_rng_ep, rng_ep) = (rng_pair[0], rng_pair[1]);
    if runtime::control([abi::START, rng_pid, rng_ep, 0, 0, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_rng_ep).close();
        kill_and_reap(rng_pid);
        close_unused_usb_net(usb_storage);
        return None;
    }
    let rng_probe = Endpoint::from_bootstrap(sup_rng_ep);
    if !probe_driver_info(&rng_probe, rng_pid) {
        let _ = rng_probe.close();
        reap_with_grace(rng_pid, SHUTDOWN_GRACE_TICKS);
        close_unused_usb_net(usb_storage);
        return None;
    }

    // 2. Probe Ethernet NIC driver (`virtio-net-drv`, `e1000e-drv`, `rtl8169-drv`,
    //    or USB-Ethernet CDC-ECM via `xhci-drv`).
    let nic_found = if let Some(pci_nic) = spawn_and_probe_net_driver(me) {
        close_unused_usb_net(usb_storage);
        Some(pci_nic)
    } else if let Some(usb) = usb_storage.as_mut()
        && let Some(sup_usb_net_ep) = usb.net_ep.take()
    {
        let probe = Endpoint::from_bootstrap(sup_usb_net_ep);
        if probe_driver_info(&probe, usb.pid) {
            Some((usb.pid, sup_usb_net_ep, abi::XHCI_DRV))
        } else {
            send_driver_exit(&probe, NET_OP_EXIT);
            let _ = probe.close();
            None
        }
    } else {
        None
    };

    let Some((net_drv_pid, sup_net_ep, net_drv_id)) = nic_found else {
        send_driver_exit(&rng_probe, RNG_OP_EXIT);
        let _ = rng_probe.close();
        reap_with_grace(rng_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let net_probe = Endpoint::from_bootstrap(sup_net_ep);
    let net_is_shared_usb = net_drv_id == abi::XHCI_DRV;

    // 3. Spawn isolated `net-srv` (no device capability), move both private driver endpoints
    //    exclusively to `net-srv`, and connect `(rbus-broker, net-srv)`.
    let Ok(net_srv_spawned) = runtime::control([abi::SPAWN, abi::NET_SRV, 0, 0, 0, 0, 0, 0]) else {
        send_driver_exit(&net_probe, NET_OP_EXIT);
        let _ = net_probe.close();
        send_driver_exit(&rng_probe, RNG_OP_EXIT);
        let _ = rng_probe.close();
        if !net_is_shared_usb {
            reap_with_grace(net_drv_pid, SHUTDOWN_GRACE_TICKS);
        }
        reap_with_grace(rng_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let net_srv_pid = net_srv_spawned[0];

    let Ok(moved_net) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_net_ep,
        net_srv_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        send_driver_exit(&net_probe, NET_OP_EXIT);
        let _ = net_probe.close();
        send_driver_exit(&rng_probe, RNG_OP_EXIT);
        let _ = rng_probe.close();
        kill_and_reap(net_srv_pid);
        if !net_is_shared_usb {
            reap_with_grace(net_drv_pid, SHUTDOWN_GRACE_TICKS);
        }
        reap_with_grace(rng_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let net_srv_net_ep = moved_net[0];

    let Ok(moved_rng) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_rng_ep,
        net_srv_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        send_driver_exit(&rng_probe, RNG_OP_EXIT);
        let _ = rng_probe.close();
        kill_and_reap(net_srv_pid);
        if !net_is_shared_usb {
            reap_with_grace(net_drv_pid, SHUTDOWN_GRACE_TICKS);
        }
        reap_with_grace(rng_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let net_srv_rng_ep = moved_rng[0];

    let Ok(rbus_pair) = runtime::control([abi::CONNECT, rbus.rbus_pid, net_srv_pid, 0, 0, 0, 0, 0])
    else {
        kill_and_reap(net_srv_pid);
        if !net_is_shared_usb {
            reap_with_grace(net_drv_pid, SHUTDOWN_GRACE_TICKS);
        }
        reap_with_grace(rng_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let (rbus_net_ep, net_srv_client_ep) = (rbus_pair[0], rbus_pair[1]);

    if runtime::control([
        abi::START,
        net_srv_pid,
        net_srv_net_ep,
        net_srv_rng_ep,
        net_srv_client_ep,
        0,
        0,
        0,
    ])
    .is_err()
    {
        let _ = runtime::control([
            abi::CLOSE_ENDPOINT,
            rbus.rbus_pid,
            rbus_net_ep,
            0,
            0,
            0,
            0,
            0,
        ]);
        kill_and_reap(net_srv_pid);
        reap_with_grace(net_drv_pid, SHUTDOWN_GRACE_TICKS);
        reap_with_grace(rng_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    // 4. Attach `net-srv` to `rbus-broker` via admin `broker.attach_net`.
    let attach_req = CallRequest {
        service: String::from("broker"),
        action: String::from("attach_net"),
        resource: String::from("service:net"),
        args: vec![
            (String::from("endpoint"), Value::U64(rbus_net_ep)),
            (String::from("pid"), Value::U64(net_srv_pid)),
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
            rbus_net_ep,
            0,
            0,
            0,
            0,
            0,
        ]);
        kill_and_reap(net_srv_pid);
        reap_with_grace(net_drv_pid, SHUTDOWN_GRACE_TICKS);
        reap_with_grace(rng_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    Some(NetStack {
        rng_pid,
        net_drv_pid,
        net_drv_id,
        net_srv_pid,
    })
}

fn start_input_driver(me: u64) -> Option<InputDriverProbe> {
    for driver_id in [abi::VIRTIO_INPUT_DRV, abi::XHCI_DRV, abi::PS2_DRV] {
        let Ok(spawned) = runtime::control([abi::SPAWN, driver_id, 0, 0, 0, 0, 0, 0]) else {
            continue;
        };
        let input_pid = spawned[0];
        let Ok(pair) = runtime::control([abi::CONNECT, me, input_pid, 0, 0, 0, 0, 0]) else {
            kill_and_reap(input_pid);
            continue;
        };
        let (sup_ep, drv_ep) = (pair[0], pair[1]);

        let (sup_blk_ep, drv_blk_ep, sup_net_ep, drv_net_ep) = if driver_id == abi::XHCI_DRV {
            let (sb, db) = match runtime::control([abi::CONNECT, me, input_pid, 0, 0, 0, 0, 0]) {
                Ok(bpair) => (Some(bpair[0]), bpair[1]),
                Err(_) => (None, 0),
            };
            let (sn, dn) = match runtime::control([abi::CONNECT, me, input_pid, 0, 0, 0, 0, 0]) {
                Ok(npair) => (Some(npair[0]), npair[1]),
                Err(_) => (None, 0),
            };
            (sb, db, sn, dn)
        } else {
            (None, 0, None, 0)
        };
        let packed_aux = (drv_net_ep << 32) | (drv_blk_ep & 0xFFFF_FFFF);

        // Start with `client_pid = 0` so supervisor can probe `DRIVER_OP_INFO` and then move
        // the private endpoint exclusively to `compositor`.
        if runtime::control([abi::START, input_pid, drv_ep, 0, packed_aux, 0, 0, 0]).is_err() {
            let _ = Endpoint::from_bootstrap(sup_ep).close();
            if let Some(bep) = sup_blk_ep {
                let _ = Endpoint::from_bootstrap(bep).close();
            }
            if let Some(nep) = sup_net_ep {
                let _ = Endpoint::from_bootstrap(nep).close();
            }
            kill_and_reap(input_pid);
            continue;
        }

        let probe_ep = Endpoint::from_bootstrap(sup_ep);
        if let Some(words) = probe_driver_info_words(&probe_ep, input_pid)
            && words[1] > 0
        {
            return Some(InputDriverProbe {
                pid: input_pid,
                driver_id,
                sup_ep,
                usb_block_ep: sup_blk_ep,
                usb_net_ep: sup_net_ep,
            });
        }
        send_driver_exit(&probe_ep, INPUT_OP_EXIT);
        let _ = probe_ep.close();
        if let Some(bep) = sup_blk_ep {
            let _ = Endpoint::from_bootstrap(bep).close();
        }
        if let Some(nep) = sup_net_ep {
            let _ = Endpoint::from_bootstrap(nep).close();
        }
        reap_with_grace(input_pid, SHUTDOWN_GRACE_TICKS);
    }
    None
}

fn start_usb_storage_driver(me: u64) -> Option<UsbStorageHandle> {
    let Ok(spawned) = runtime::control([abi::SPAWN, abi::XHCI_DRV, 0, 0, 0, 0, 0, 0]) else {
        return None;
    };
    let xhci_pid = spawned[0];
    let Ok(ctrl_pair) = runtime::control([abi::CONNECT, me, xhci_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(xhci_pid);
        return None;
    };
    let (sup_ctrl_ep, drv_ctrl_ep) = (ctrl_pair[0], ctrl_pair[1]);
    let Ok(blk_pair) = runtime::control([abi::CONNECT, me, xhci_pid, 0, 0, 0, 0, 0]) else {
        let _ = Endpoint::from_bootstrap(sup_ctrl_ep).close();
        kill_and_reap(xhci_pid);
        return None;
    };
    let (sup_blk_ep, drv_blk_ep) = (blk_pair[0], blk_pair[1]);
    let (sup_net_ep, drv_net_ep) =
        match runtime::control([abi::CONNECT, me, xhci_pid, 0, 0, 0, 0, 0]) {
            Ok(npair) => (Some(npair[0]), npair[1]),
            Err(_) => (None, 0),
        };
    let packed_aux = (drv_net_ep << 32) | (drv_blk_ep & 0xFFFF_FFFF);

    if runtime::control([abi::START, xhci_pid, drv_ctrl_ep, 0, packed_aux, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_ctrl_ep).close();
        let _ = Endpoint::from_bootstrap(sup_blk_ep).close();
        if let Some(nep) = sup_net_ep {
            let _ = Endpoint::from_bootstrap(nep).close();
        }
        kill_and_reap(xhci_pid);
        return None;
    }

    let ctrl_ep = Endpoint::from_bootstrap(sup_ctrl_ep);
    if probe_driver_info_words(&ctrl_ep, xhci_pid).is_some() {
        return Some(UsbStorageHandle {
            pid: xhci_pid,
            ctrl_ep: Some(ctrl_ep),
            block_ep: Some(sup_blk_ep),
            net_ep: sup_net_ep,
            last_poll_tick: 0,
        });
    }
    let _ = ctrl_ep.close();
    let _ = Endpoint::from_bootstrap(sup_blk_ep).close();
    if let Some(nep) = sup_net_ep {
        let _ = Endpoint::from_bootstrap(nep).close();
    }
    reap_with_grace(xhci_pid, SHUTDOWN_GRACE_TICKS);
    None
}

fn poll_usb_hotplug(
    me: u64,
    usb_storage: &mut Option<UsbStorageHandle>,
    vfs: &mut VfsStack,
    rbus: Option<&mut RBusStack>,
    notify_desktop: bool,
    force: bool,
) {
    let Some(usb) = usb_storage.as_mut() else {
        return;
    };
    let Some(sup_blk_ep) = usb.block_ep else {
        return;
    };
    let now = runtime::clock();
    if !force && now.saturating_sub(usb.last_poll_tick) < USB_HOTPLUG_POLL_TICKS {
        return;
    }
    usb.last_poll_tick = now;

    let probe_ep = Endpoint::from_bootstrap(sup_blk_ep);
    let Some(sectors) = probe_blk_geometry(&probe_ep, usb.pid) else {
        return;
    };

    let _ = vfs.client.mkdir("/mnt");
    let _ = vfs.client.mkdir("/mnt/usb");

    let Ok(moved) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_blk_ep,
        vfs.vfs_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        return;
    };
    usb.block_ep = None;
    let vfs_usb_ep = moved[0];

    if vfs
        .client
        .mount_fat32(vfs_usb_ep, usb.pid, "/mnt/usb")
        .is_ok()
    {
        vfs.usb_blk_pid = Some(usb.pid);
        if let Some(rbus_stack) = rbus {
            set_usb_mounted_status(rbus_stack, true);
            if notify_desktop {
                let kib = sectors / 2;
                let size_label = if kib >= 1024 {
                    format!("{} MiB", kib / 1024)
                } else {
                    format!("{kib} KiB")
                };
                notify_desktop_toast(
                    rbus_stack,
                    "USB Drive Mounted",
                    &format!("/mnt/usb ({size_label} FAT32 ready)"),
                );
            }
        }
    }
}

fn teardown_input_probe(probe: InputDriverProbe) {
    let ep = Endpoint::from_bootstrap(probe.sup_ep);
    send_driver_exit(&ep, INPUT_OP_EXIT);
    let _ = ep.close();
    if let Some(bep) = probe.usb_block_ep {
        let _ = Endpoint::from_bootstrap(bep).close();
    }
    if let Some(nep) = probe.usb_net_ep {
        let _ = Endpoint::from_bootstrap(nep).close();
    }
    reap_with_grace(probe.pid, SHUTDOWN_GRACE_TICKS);
}

fn start_gpu_driver(me: u64) -> Option<(u64, u64)> {
    let Ok(spawned) = runtime::control([abi::SPAWN, abi::VIRTIO_GPU_DRV, 0, 0, 0, 0, 0, 0]) else {
        return None;
    };
    let gpu_pid = spawned[0];
    let Ok(pair) = runtime::control([abi::CONNECT, me, gpu_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(gpu_pid);
        return None;
    };
    let (sup_ep, drv_ep) = (pair[0], pair[1]);
    if runtime::control([abi::START, gpu_pid, drv_ep, 0, 0, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_ep).close();
        kill_and_reap(gpu_pid);
        return None;
    }
    let probe_ep = Endpoint::from_bootstrap(sup_ep);
    if probe_driver_info(&probe_ep, gpu_pid) {
        return Some((gpu_pid, sup_ep));
    }
    let _ = probe_ep.close();
    reap_with_grace(gpu_pid, SHUTDOWN_GRACE_TICKS);
    None
}

fn teardown_gpu_probe(gpu_pid: u64, sup_ep: u64) {
    let ep = Endpoint::from_bootstrap(sup_ep);
    send_driver_exit(&ep, GPU_OP_EXIT);
    let _ = ep.close();
    reap_with_grace(gpu_pid, SHUTDOWN_GRACE_TICKS);
}

fn start_compositor(
    me: u64,
    rbus: &mut RBusStack,
    input_drv: Option<InputDriverProbe>,
    gpu_drv: Option<(u64, u64)>,
) -> Option<(u64, Option<u64>, Option<u64>)> {
    let Ok(spawned) = runtime::control([abi::SPAWN, abi::COMPOSITOR, 0, 0, 0, 0, 0, 0]) else {
        if let Some(probe) = input_drv {
            teardown_input_probe(probe);
        }
        if let Some((gpu_pid, sup_ep)) = gpu_drv {
            teardown_gpu_probe(gpu_pid, sup_ep);
        }
        return None;
    };
    let comp_pid = spawned[0];
    let Ok(pair) = runtime::control([abi::CONNECT, rbus.rbus_pid, comp_pid, 0, 0, 0, 0, 0]) else {
        if let Some(probe) = input_drv {
            teardown_input_probe(probe);
        }
        if let Some((gpu_pid, sup_ep)) = gpu_drv {
            teardown_gpu_probe(gpu_pid, sup_ep);
        }
        kill_and_reap(comp_pid);
        return None;
    };
    let (rbus_ui_ep, comp_ep) = (pair[0], pair[1]);

    let (comp_input_ep, input_drv_pid) = match input_drv {
        Some(probe) => match runtime::control([
            abi::MOVE_ENDPOINT,
            me,
            probe.sup_ep,
            comp_pid,
            u64::from(ipc::READ | ipc::WRITE),
            0,
            0,
            0,
        ]) {
            Ok(moved) => (moved[0], Some(probe.pid)),
            Err(_) => {
                teardown_input_probe(probe);
                (0, None)
            }
        },
        None => (0, None),
    };

    let (comp_gpu_ep, gpu_drv_pid) = match gpu_drv {
        Some((gpu_pid, sup_ep)) => match runtime::control([
            abi::MOVE_ENDPOINT,
            me,
            sup_ep,
            comp_pid,
            u64::from(ipc::READ | ipc::WRITE),
            0,
            0,
            0,
        ]) {
            Ok(moved) => (moved[0], Some(gpu_pid)),
            Err(_) => {
                teardown_gpu_probe(gpu_pid, sup_ep);
                (0, None)
            }
        },
        None => (0, None),
    };

    let packed_driver_eps = (comp_gpu_ep << 32) | (comp_input_ep & 0xFFFF_FFFF);

    if runtime::control([
        abi::START,
        comp_pid,
        comp_ep,
        rbus.rbus_pid,
        packed_driver_eps,
        0,
        0,
        0,
    ])
    .is_err()
    {
        let _ = runtime::control([
            abi::CLOSE_ENDPOINT,
            rbus.rbus_pid,
            rbus_ui_ep,
            0,
            0,
            0,
            0,
            0,
        ]);
        kill_and_reap(comp_pid);
        if let Some(gpu_pid) = gpu_drv_pid {
            reap_with_grace(gpu_pid, SHUTDOWN_GRACE_TICKS);
        }
        if let Some(inp_pid) = input_drv_pid {
            reap_with_grace(inp_pid, SHUTDOWN_GRACE_TICKS);
        }
        return None;
    }

    let attach_req = CallRequest {
        service: String::from("broker"),
        action: String::from("attach_ui"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("endpoint"), Value::U64(rbus_ui_ep)),
            (String::from("pid"), Value::U64(comp_pid)),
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
            rbus_ui_ep,
            0,
            0,
            0,
            0,
            0,
        ]);
        kill_and_reap(comp_pid);
        if let Some(gpu_pid) = gpu_drv_pid {
            reap_with_grace(gpu_pid, SHUTDOWN_GRACE_TICKS);
        }
        if let Some(inp_pid) = input_drv_pid {
            reap_with_grace(inp_pid, SHUTDOWN_GRACE_TICKS);
        }
        return None;
    }

    Some((comp_pid, input_drv_pid, gpu_drv_pid))
}

fn start_audio_driver(me: u64, rbus: &mut RBusStack) -> Option<(u64, u64)> {
    for driver_id in [abi::VIRTIO_SND_DRV, abi::HDA_DRV] {
        let Ok(spawned) = runtime::control([abi::SPAWN, driver_id, 0, 0, 0, 0, 0, 0]) else {
            continue;
        };
        let snd_pid = spawned[0];
        let Ok(pair) = runtime::control([abi::CONNECT, me, snd_pid, 0, 0, 0, 0, 0]) else {
            kill_and_reap(snd_pid);
            continue;
        };
        let (sup_ep, drv_ep) = (pair[0], pair[1]);

        if runtime::control([abi::START, snd_pid, drv_ep, 0, 0, 0, 0, 0]).is_err() {
            let _ = Endpoint::from_bootstrap(sup_ep).close();
            kill_and_reap(snd_pid);
            continue;
        }
        let probe_ep = Endpoint::from_bootstrap(sup_ep);
        if !probe_driver_info(&probe_ep, snd_pid) {
            let _ = probe_ep.close();
            reap_with_grace(snd_pid, SHUTDOWN_GRACE_TICKS);
            continue;
        }

        let Ok(moved) = runtime::control([
            abi::MOVE_ENDPOINT,
            me,
            sup_ep,
            rbus.rbus_pid,
            u64::from(ipc::READ | ipc::WRITE),
            0,
            0,
            0,
        ]) else {
            send_driver_exit(&probe_ep, SND_OP_EXIT);
            let _ = probe_ep.close();
            reap_with_grace(snd_pid, SHUTDOWN_GRACE_TICKS);
            continue;
        };
        let rbus_audio_ep = moved[0];

        let attach_req = CallRequest {
            service: String::from("broker"),
            action: String::from("attach_audio"),
            resource: String::from("service:audio"),
            args: vec![
                (String::from("endpoint"), Value::U64(rbus_audio_ep)),
                (String::from("pid"), Value::U64(snd_pid)),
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
                rbus_audio_ep,
                0,
                0,
                0,
                0,
                0,
            ]);
            kill_and_reap(snd_pid);
            continue;
        }

        return Some((snd_pid, driver_id));
    }
    None
}

fn publish_live_hardware_inventory(
    me: u64,
    root_driver_id: u64,
    rbus: &mut RBusStack,
    net_drv_id: Option<u64>,
    audio_drv_id: Option<u64>,
    input_drv_id: Option<u64>,
) {
    let mut disks_csv = String::new();
    for driver_id in [abi::AHCI_DRV, abi::NVME_DRV, abi::VIRTIO_BLK_DRV] {
        if driver_id == root_driver_id {
            continue;
        }
        if let Some((blk_pid, sup_ep, sectors)) = spawn_and_probe_block_driver(me, driver_id) {
            let ep = Endpoint::from_bootstrap(sup_ep);
            send_driver_exit(&ep, BLK_OP_EXIT);
            let _ = ep.close();
            reap_with_grace(blk_pid, SHUTDOWN_GRACE_TICKS);
            let mib = (sectors * 512) / (1024 * 1024);
            if !disks_csv.is_empty() {
                disks_csv.push(',');
            }
            disks_csv.push_str(&format!("{}:{sectors}:{mib}", driver_short_name(driver_id)));
        }
    }
    let summary = format!(
        "live=1\n\
         disks={disks_csv}\n\
         net_drv={}\n\
         audio_drv={}\n\
         input_drv={}\n",
        net_drv_id.map_or("none", driver_short_name),
        audio_drv_id.map_or("none", driver_short_name),
        input_drv_id.map_or("none", driver_short_name),
    );
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from("set_hw"),
        resource: String::from("service:sys"),
        args: vec![(String::from("summary"), Value::Str(summary))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.client.call(&req);
}

fn start_llm_bridge(me: u64, rbus: &mut RBusStack) -> Option<u64> {
    let Ok(spawned) = runtime::control([abi::SPAWN, abi::VIRTIO_VSOCK_DRV, 0, 0, 0, 0, 0, 0])
    else {
        return None;
    };
    let llm_pid = spawned[0];
    let Ok(pair) = runtime::control([abi::CONNECT, me, llm_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(llm_pid);
        return None;
    };
    let (sup_ep, drv_ep) = (pair[0], pair[1]);

    if runtime::control([abi::START, llm_pid, drv_ep, 0, LLM_VSOCK_PORT, 0, 0, 0]).is_err() {
        let _ = Endpoint::from_bootstrap(sup_ep).close();
        kill_and_reap(llm_pid);
        return None;
    }
    let probe_ep = Endpoint::from_bootstrap(sup_ep);
    if !probe_driver_info(&probe_ep, llm_pid) {
        let _ = probe_ep.close();
        reap_with_grace(llm_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    }

    let Ok(moved) = runtime::control([
        abi::MOVE_ENDPOINT,
        me,
        sup_ep,
        rbus.rbus_pid,
        u64::from(ipc::READ | ipc::WRITE),
        0,
        0,
        0,
    ]) else {
        send_driver_exit(&probe_ep, VSOCK_OP_EXIT);
        let _ = probe_ep.close();
        reap_with_grace(llm_pid, SHUTDOWN_GRACE_TICKS);
        return None;
    };
    let rbus_llm_ep = moved[0];

    let attach_req = CallRequest {
        service: String::from("broker"),
        action: String::from("attach_llm"),
        resource: String::from("service:llm"),
        args: vec![
            (String::from("endpoint"), Value::U64(rbus_llm_ep)),
            (String::from("pid"), Value::U64(llm_pid)),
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
            rbus_llm_ep,
            0,
            0,
            0,
            0,
            0,
        ]);
        kill_and_reap(llm_pid);
        return None;
    }

    Some(llm_pid)
}

#[allow(clippy::too_many_arguments)]
fn shutdown_rbus_mcp_and_net(
    rbus: Option<RBusStack>,
    mcp: Option<McpStack>,
    net: Option<NetStack>,
    compositor_pid: Option<u64>,
    input_drv_pid: Option<u64>,
    shared_usb_pid: Option<u64>,
    gpu_drv_pid: Option<u64>,
    audio_drv_pid: Option<u64>,
    llm_drv_pid: Option<u64>,
) {
    // Drop supervisor's primary admin `RBusClient` first so `rbus-broker` closes every
    // client endpoint (signaling `mcp-adapter` to send `OP_EXIT` to `virtio-vsock-drv`),
    // sends `OP_EXIT` to `net-srv` (cascading to `virtio-net-drv` & `virtio-rng-drv`),
    // sends `UI_OP_EXIT` to `compositor` (cascading `INPUT_OP_EXIT` and `GPU_OP_EXIT`
    // and releasing its GOP framebuffer cleanly), sends `SND_OP_EXIT` to `virtio-snd-drv`,
    // sends `OP_EXIT` to the dedicated `virtio-vsock-drv` LLM bridge,
    // drops its `VfsClient` while `vfs-srv` is still live, and exits 0 cleanly.
    if let Some(RBusStack { rbus_pid, client }) = rbus {
        drop(client);
        reap_with_grace(rbus_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    if let Some(llm_pid) = llm_drv_pid {
        reap_with_grace(llm_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    if let Some(snd_pid) = audio_drv_pid {
        reap_with_grace(snd_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    if let Some(comp_pid) = compositor_pid {
        reap_with_grace(comp_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    if let Some(gpu_pid) = gpu_drv_pid {
        reap_with_grace(gpu_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    if let Some(inp_pid) = input_drv_pid {
        reap_with_grace(inp_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    if let Some(McpStack { vsock_pid, mcp_pid }) = mcp {
        reap_with_grace(mcp_pid, VFS_SHUTDOWN_GRACE_TICKS);
        reap_with_grace(vsock_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
    if let Some(NetStack {
        rng_pid,
        net_drv_pid,
        net_drv_id: _,
        net_srv_pid,
    }) = net
    {
        reap_with_grace(net_srv_pid, VFS_SHUTDOWN_GRACE_TICKS);
        if Some(net_drv_pid) != shared_usb_pid {
            reap_with_grace(net_drv_pid, VFS_SHUTDOWN_GRACE_TICKS);
        }
        reap_with_grace(rng_pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
}

fn shutdown_vfs_stack(vfs: Option<VfsStack>, usb_storage: Option<UsbStorageHandle>) {
    let mut usb_pid_to_reap = usb_storage.as_ref().map(|u| u.pid);
    if let Some(ref usb) = usb_storage {
        if let Some(unmounted_ep) = usb.block_ep {
            let ep = Endpoint::from_bootstrap(unmounted_ep);
            send_driver_exit(&ep, BLK_OP_EXIT);
            let _ = ep.close();
        }
        if let Some(unused_net_ep) = usb.net_ep {
            let ep = Endpoint::from_bootstrap(unused_net_ep);
            send_driver_exit(&ep, NET_OP_EXIT);
            let _ = ep.close();
        }
    }
    if let Some(VfsStack {
        blk_pid,
        root_driver_id: _,
        fat_blk_pid,
        usb_blk_pid,
        vfs_pid,
        client,
    }) = vfs
    {
        if usb_pid_to_reap.is_none() {
            usb_pid_to_reap = usb_blk_pid;
        }
        // Dropping the primary bootstrap VFS client closes its endpoint, triggering `vfs-srv`
        // to sync all mounts (`/`, `/mnt/fat`, `/mnt/usb`), send `OP_EXIT` to all attached
        // block drivers, and exit cleanly.
        drop(client);
        reap_with_grace(vfs_pid, VFS_SHUTDOWN_GRACE_TICKS);
        if let Some(UsbStorageHandle {
            ctrl_ep: Some(ep), ..
        }) = usb_storage
        {
            send_driver_exit(&ep, INPUT_OP_EXIT);
            let _ = ep.close();
        }
        if let Some(usb_pid) = usb_pid_to_reap {
            reap_with_grace(usb_pid, VFS_SHUTDOWN_GRACE_TICKS);
        }
        if let Some(fat_pid) = fat_blk_pid {
            reap_with_grace(fat_pid, VFS_SHUTDOWN_GRACE_TICKS);
        }
        reap_with_grace(blk_pid, VFS_SHUTDOWN_GRACE_TICKS);
    } else if let Some(usb) = usb_storage {
        if let Some(ep) = usb.ctrl_ep {
            send_driver_exit(&ep, INPUT_OP_EXIT);
            let _ = ep.close();
        }
        reap_with_grace(usb.pid, VFS_SHUTDOWN_GRACE_TICKS);
    }
}

#[allow(clippy::too_many_arguments)]
fn poll_driver_watchdog(
    me: u64,
    vfs: Option<&mut VfsStack>,
    rbus: Option<&mut RBusStack>,
    net: &mut Option<NetStack>,
    usb_storage: &mut Option<UsbStorageHandle>,
    audio_drv_pid: &mut Option<u64>,
    audio_drv_id: &mut Option<u64>,
    services: &mut ServiceEndpoints,
    jobs: &[TrackedJob],
    desktop_session: &mut DesktopSessionState,
    notify_desktop: bool,
) {
    let Some(rbus_stack) = rbus else {
        return;
    };

    // 1. Audio driver watchdog (`virtio-snd-drv` / `hda-drv`).
    if let Some(old_pid) = *audio_drv_pid
        && try_reap(old_pid)
    {
        let prev_name = audio_drv_id.map_or("audio-drv", driver_short_name);
        *audio_drv_pid = None;
        if let Some((new_pid, new_id)) = start_audio_driver(me, rbus_stack) {
            *audio_drv_pid = Some(new_pid);
            *audio_drv_id = Some(new_id);
            let new_name = driver_short_name(new_id);
            desktop_session.driver_recoveries = desktop_session.driver_recoveries.saturating_add(1);
            desktop_session.last_recovery = format!("{new_name} PID {old_pid}->{new_pid}");
            publish_live_telemetry(rbus_stack, jobs, desktop_session, true);
            if notify_desktop {
                notify_desktop_toast(
                    rbus_stack,
                    "Driver Recovered",
                    &format!("{new_name} PID {old_pid}->{new_pid} recovered"),
                );
            }
        } else {
            desktop_session.last_recovery = format!("{prev_name} offline");
            publish_live_telemetry(rbus_stack, jobs, desktop_session, true);
        }
    }

    // 2. Network stack watchdog (`virtio-net-drv` / `e1000e-drv` / `rtl8169-drv` + `net-srv`).
    let net_faulted = if let Some(ns) = net.as_ref() {
        let nic_dead = ns.net_drv_id != abi::XHCI_DRV && try_reap(ns.net_drv_pid);
        let srv_dead = try_reap(ns.net_srv_pid);
        let rng_dead = try_reap(ns.rng_pid);
        if nic_dead || srv_dead || rng_dead {
            Some((ns.net_drv_pid, ns.net_drv_id, ns.net_srv_pid, ns.rng_pid))
        } else {
            None
        }
    } else {
        None
    };

    if let Some((old_nic_pid, old_drv_id, old_srv_pid, old_rng_pid)) = net_faulted {
        *net = None;
        services.net_srv_pid = 0;
        kill_and_reap(old_srv_pid);
        if old_drv_id != abi::XHCI_DRV {
            kill_and_reap(old_nic_pid);
        }
        kill_and_reap(old_rng_pid);

        if let Some(new_stack) = start_net_stack(me, rbus_stack, usb_storage) {
            let new_drv_pid = new_stack.net_drv_pid;
            let new_name = driver_short_name(new_stack.net_drv_id);
            services.net_srv_pid = new_stack.net_srv_pid;
            *net = Some(new_stack);
            if let Some(vfs_stack) = vfs {
                restore_persisted_system_settings(vfs_stack, rbus_stack);
            }
            desktop_session.driver_recoveries = desktop_session.driver_recoveries.saturating_add(1);
            desktop_session.last_recovery = format!("{new_name} PID {old_nic_pid}->{new_drv_pid}");
            publish_live_telemetry(rbus_stack, jobs, desktop_session, true);
            if notify_desktop {
                notify_desktop_toast(
                    rbus_stack,
                    "Driver Recovered",
                    &format!("{new_name} PID {old_nic_pid}->{new_drv_pid} recovered"),
                );
            }
        }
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
    input_drv_pid: Option<u64>,
    gpu_drv_pid: Option<u64>,
    usb_storage: &mut Option<UsbStorageHandle>,
    audio_drv_pid: &mut Option<u64>,
    audio_drv_id: &mut Option<u64>,
    llm_drv_pid: Option<u64>,
    services: &mut ServiceEndpoints,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &mut Vec<PendingRBusChild>,
    desktop_session: &mut DesktopSessionState,
) -> ShutdownAction {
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
                            net_pids,
                            input_drv_pid,
                            gpu_drv_pid,
                            usb_drv_pid: usb_storage.as_ref().map(|u| u.pid),
                            audio_drv_pid: *audio_drv_pid,
                            llm_drv_pid,
                            services: *services,
                            jobs,
                            pending_rbus,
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
                reap_launcher_jobs(jobs, rbus);
                poll_driver_watchdog(
                    me,
                    vfs.as_mut(),
                    rbus.as_mut(),
                    net,
                    usb_storage,
                    audio_drv_pid,
                    audio_drv_id,
                    services,
                    jobs,
                    desktop_session,
                    services.compositor_pid != 0,
                );
                let gui_input_live = services.compositor_pid != 0 && input_drv_pid.is_some();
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
                        audio_drv_pid,
                        audio_drv_id,
                        services,
                        jobs,
                        pending_rbus,
                        desktop_session,
                    ) {
                        return power_action;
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
                let wait_ticks = if gui_input_live { 10 } else { 20 };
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

fn reap_launcher_jobs(jobs: &mut Vec<TrackedJob>, rbus: &mut Option<RBusStack>) {
    let mut idx = 0usize;
    while idx < jobs.len() {
        if jobs[idx].auto_reap && try_reap(jobs[idx].pid) {
            let pid = jobs.swap_remove(idx).pid;
            if let Some(broker) = rbus.as_mut() {
                let _ = broker
                    .client
                    .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, pid));
            }
        } else {
            idx += 1;
        }
    }
}

fn build_arg_vmo(args: &str) -> Option<(Option<Vmo>, usize)> {
    let bytes = args.as_bytes();
    if bytes.is_empty() {
        return Some((None, 0));
    }
    let pages = (bytes.len() as u64).div_ceil(PAGE_SIZE);
    let arg_vmo = Vmo::create(pages).ok()?;
    let mut mapping = arg_vmo.map(true).ok()?;
    let Some(dst) = mapping.as_mut_slice() else {
        let _ = mapping.unmap();
        return None;
    };
    if dst.len() < bytes.len() {
        let _ = mapping.unmap();
        return None;
    }
    dst[..bytes.len()].copy_from_slice(bytes);
    mapping.unmap().ok()?;
    Some((Some(arg_vmo), bytes.len()))
}

fn spawn_launcher_elf(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    spec: LauncherSpec<'_>,
) -> Option<u64> {
    if jobs.len() + pending_rbus.len() >= MAX_JOBS {
        return None;
    }
    let Ok((elf_vmo, elf_len)) = vfs.client.read_into_vmo(spec.elf_path) else {
        return None;
    };
    let Some((arg_vmo, arg_len)) = build_arg_vmo(spec.args) else {
        drop(elf_vmo);
        return None;
    };
    let Ok(spawned) = runtime::control([
        abi::SPAWN_ELF_VMO,
        elf_vmo.handle(),
        elf_len as u64,
        0,
        0,
        0,
        0,
        0,
    ]) else {
        drop(arg_vmo);
        drop(elf_vmo);
        return None;
    };
    let child_pid = spawned[0];
    drop(elf_vmo);

    let Ok(child_arg_vmo) = share_arg_vmo(me, child_pid, arg_vmo) else {
        kill_and_reap(child_pid);
        return None;
    };
    let child_rbus_ep = if spec.admin_rbus {
        let ep = connect_shell_rbus(rbus, child_pid);
        if ep == 0 {
            kill_and_reap(child_pid);
            return None;
        }
        ep
    } else {
        let Ok(ep) = connect_unprivileged_rbus(rbus, child_pid) else {
            kill_and_reap(child_pid);
            return None;
        };
        ep
    };

    let subject = SubjectId::new(DEFAULT_BOOT_GEN, child_pid);
    for (scope, actions, confirmation) in spec.grants {
        let payload = GrantIssuePayload {
            subject,
            scope: scope.clone(),
            actions: *actions,
            autonomy: AutonomyMode::Delegated,
            confirmation: *confirmation,
            expires_tick: None,
            snapshot_name: None,
        };
        if rbus.client.grant_issue(&payload).is_err() {
            let _ = rbus.client.revoke_subject(subject);
            kill_and_reap(child_pid);
            return None;
        }
    }

    if runtime::control([
        abi::START,
        child_pid,
        child_rbus_ep,
        child_arg_vmo,
        arg_len as u64,
        0,
        0,
        0,
    ])
    .is_err()
    {
        let _ = rbus.client.revoke_subject(subject);
        kill_and_reap(child_pid);
        return None;
    }

    let job_name = spec
        .elf_path
        .rsplit('/')
        .next()
        .unwrap_or("app")
        .trim_end_matches(".elf");
    jobs.push(TrackedJob {
        pid: child_pid,
        auto_reap: true,
        name: String::from(job_name),
    });
    Some(child_pid)
}

fn bind_app_firewall_role(rbus: &mut RBusStack, pid: u64, role: &str) {
    let req = CallRequest {
        service: String::from("net"),
        action: String::from("set_app_policy"),
        resource: String::from("service:net"),
        args: vec![
            (String::from("target"), Value::Str(format!("{pid}"))),
            (
                String::from("policy"),
                Value::Str(String::from("bind_role")),
            ),
            (String::from("role"), Value::Str(String::from(role))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.client.call(&req);
}

fn launch_browser_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
) {
    let url = vfs
        .client
        .read_to_vec("/etc/browser/home.txt")
        .ok()
        .and_then(|raw| String::from_utf8(raw).ok())
        .and_then(|text| {
            text.lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(String::from)
        })
        .unwrap_or_else(|| String::from("about:home"));
    let ip_part = if url.contains("fixture.rustic.test") || url.contains("10.0.2.2") {
        " ip=10.0.2.2"
    } else {
        ""
    };
    let args = format!(
        "mode=interactive max_events=0 timeout_ticks=0 win_x=650 win_y=40 win_w=584 win_h=680{ip_part} url={url}"
    );
    let (_, active_home, _) = query_active_session(rbus);
    let user_home = if active_home.starts_with("/home/") {
        active_home
    } else {
        String::from("/home/rustic")
    };
    let _ = vfs.client.mkdir("/home");
    let _ = vfs.client.mkdir(&user_home);
    let grants = [
        (
            ResourceScope::Service(String::from("net")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(user_home),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            ConfirmationPolicy::None,
        ),
    ];
    if let Some(pid) = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/browser-tab.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
        },
    ) {
        bind_app_firewall_role(rbus, pid, "browser");
    }
}

fn launch_assistant_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
) {
    let url = vfs
        .client
        .read_to_vec("/etc/assistant/endpoint.txt")
        .ok()
        .and_then(|raw| String::from_utf8(raw).ok())
        .and_then(|text| {
            text.lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(String::from)
        })
        .unwrap_or_else(|| String::from("https://fixture.rustic.test:443/v1/chat/completions"));
    let ip_part = if url.contains("fixture.rustic.test") || url.contains("10.0.2.2") {
        " ip=10.0.2.2"
    } else {
        ""
    };
    let args = format!("win_x=64 win_y=52 win_w=600 win_h=430{ip_part} url={url}");
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("llm")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/work")),
            ActionMask::READ | ActionMask::SNAPSHOT,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/work")),
            ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::Required,
        ),
    ];
    spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/assistant.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn notes_node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    value: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
    children: &[u64],
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from(role))),
        (String::from("name"), Value::Str(String::from(name))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::from(value))),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(focused)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (
            String::from("actions"),
            Value::List(
                actions
                    .iter()
                    .map(|&a| Value::Str(String::from(a)))
                    .collect(),
            ),
        ),
        (
            String::from("children"),
            Value::List(children.iter().map(|&c| Value::U64(c)).collect()),
        ),
    ])
}

fn launch_notes_window(rbus: &mut RBusStack) {
    let open_req = CallRequest {
        service: String::from("ui"),
        action: String::from("open"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("title"), Value::Str(String::from("Notes"))),
            (String::from("x"), Value::U64(28)),
            (String::from("y"), Value::U64(474)),
            (String::from("w"), Value::U64(420)),
            (String::from("h"), Value::U64(260)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(open_resp) = rbus.client.call(&open_req) else {
        return;
    };
    if open_resp.status.is_err() {
        return;
    }
    let Some(window_id) = open_resp.payload.get("window_id").and_then(Value::as_u64) else {
        return;
    };

    let nodes = vec![
        notes_node(
            0,
            "window",
            "Notes",
            "",
            "",
            false,
            (0, 0, 416, 232),
            &[],
            &[1, 2, 3, 4],
        ),
        notes_node(
            1,
            "heading",
            "NotesHeading",
            "RusticOS Notes",
            "",
            false,
            (14, 12, 388, 22),
            &[],
            &[],
        ),
        notes_node(
            2,
            "label",
            "NotesPrompt",
            "Native semantic scratchpad (click to type):",
            "",
            false,
            (14, 42, 388, 20),
            &[],
            &[],
        ),
        notes_node(
            3,
            "text_input",
            "NoteInput",
            "",
            "Hello RusticOS Desktop!",
            true,
            (14, 72, 388, 32),
            &["focus", "set_value", "submit"],
            &[],
        ),
        notes_node(
            4,
            "button",
            "SaveNote",
            "Save Note",
            "",
            false,
            (14, 118, 120, 30),
            &["focus", "click"],
            &[],
        ),
    ];
    let scene_req = CallRequest {
        service: String::from("ui"),
        action: String::from("set_scene"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("nodes"), Value::List(nodes)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.client.call(&scene_req);
}

fn launch_terminal_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    args: &str,
) {
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ];
    spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/desktop-term.elf",
            args,
            grants: &grants,
            admin_rbus: false,
        },
    );
}

fn launch_files_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    args: &str,
) {
    let (_, home, is_admin) = query_active_session(rbus);
    let effective_args = if !is_admin && !args.contains("path=") {
        if args.is_empty() {
            format!("path={home}")
        } else {
            format!("{args} path={home}")
        }
    } else {
        String::from(args)
    };
    let mut grants = vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ];
    if is_admin {
        grants.push((
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ
                | ActionMask::WRITE
                | ActionMask::CREATE
                | ActionMask::DELETE
                | ActionMask::SNAPSHOT
                | ActionMask::ROLLBACK,
            ConfirmationPolicy::None,
        ));
    } else {
        // Confine standard users strictly to their own `/home/<user>` and `/mnt/usb`.
        grants.push((
            ResourceScope::Workspace(home),
            ActionMask::READ
                | ActionMask::WRITE
                | ActionMask::CREATE
                | ActionMask::DELETE
                | ActionMask::SNAPSHOT
                | ActionMask::ROLLBACK,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/mnt/usb")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ));
    }
    spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/files.elf",
            args: &effective_args,
            grants: &grants,
            admin_rbus: false,
        },
    );
}

fn launch_install_gui_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
) {
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/etc")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ];
    spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/install-gui.elf",
            args: "win_x=210 win_y=110 win_w=860 win_h=560",
            grants: &grants,
            admin_rbus: false,
        },
    );
}

fn launch_login_gui_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
    mode: &str,
) {
    if let Some(pid) = desktop_session.login_gui_pid
        && jobs.iter().any(|j| j.pid == pid)
    {
        return;
    }
    let args = format!("mode={mode} win_x=370 win_y=190 win_w=540 win_h=380");
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
    ];
    desktop_session.login_gui_pid = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/login-gui.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
        },
    );
}

fn launch_settings_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
) {
    let (_, _, is_admin) = query_active_session(rbus);
    let session_mask = if is_admin {
        ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN
    } else {
        ActionMask::READ | ActionMask::WRITE
    };
    let net_mask = if is_admin {
        ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN
    } else {
        ActionMask::READ
    };
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/vault")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            session_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            net_mask,
            ConfirmationPolicy::None,
        ),
    ];
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/settings.elf",
            args: "win_x=220 win_y=44 win_w=600 win_h=548",
            grants: &grants,
            admin_rbus: false,
        },
    );
}

fn launch_sysmon_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
) {
    publish_live_telemetry(rbus, jobs, desktop_session, true);
    let (_, _, is_admin) = query_active_session(rbus);
    let sys_mask = if is_admin {
        ActionMask::READ | ActionMask::ADMIN
    } else {
        ActionMask::READ
    };
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            sys_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/vault")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ];
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/sysmon.elf",
            args: "win_x=150 win_y=54 win_w=580 win_h=462",
            grants: &grants,
            admin_rbus: false,
        },
    );
}

fn launch_wasm_ui_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    module_path: &str,
) {
    let (_, active_home, _) = query_active_session(rbus);
    let user_home = if active_home.starts_with("/home/") {
        active_home
    } else {
        String::from("/home/user")
    };
    let _ = vfs.client.mkdir("/home");
    let _ = vfs.client.mkdir(&user_home);
    let Ok(mod_scope) = ResourceScope::workspace(module_path) else {
        return;
    };
    let Ok(home_scope) = ResourceScope::workspace(&user_home) else {
        return;
    };
    let grants = [
        (mod_scope, ActionMask::READ, ConfirmationPolicy::None),
        (
            home_scope,
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
    ];
    let args = format!("module={module_path} scope={user_home} write=1 ui=1 audio=1");
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/wasm-run.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
        },
    );
}

/// Launches an installed user-space native ELF64 GUI application (e.g. freestanding C11
/// apps installed under `/apps/`, `/opt/`, `/work/`, or `/home/`) with least-privilege
/// `service:ui` and scoped active-user home grants (never `/bin/` system daemons).
fn launch_user_elf_ui_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    elf_path: &str,
) {
    let allowed_prefix = elf_path.starts_with("/apps/")
        || elf_path.starts_with("/opt/")
        || elf_path.starts_with("/work/")
        || elf_path.starts_with("/home/");
    if !allowed_prefix || elf_path.contains("..") || vfs.client.stat(elf_path).is_err() {
        return;
    }
    let (_, active_home, _) = query_active_session(rbus);
    let user_home = if active_home.starts_with("/home/") {
        active_home
    } else {
        String::from("/home/user")
    };
    let _ = vfs.client.mkdir("/home");
    let _ = vfs.client.mkdir(&user_home);
    let Ok(home_scope) = ResourceScope::workspace(&user_home) else {
        return;
    };
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            home_scope,
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            ConfirmationPolicy::None,
        ),
    ];
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path,
            args: "",
            grants: &grants,
            admin_rbus: false,
        },
    );
}

fn builtin_program_name(prog: u64) -> &'static str {
    match prog {
        abi::SUPERVISOR => "supervisor",
        abi::SHELL => "shell",
        abi::VIRTIO_BLK_DRV => "virtio-blk-drv",
        abi::VFS_SRV => "vfs-srv",
        abi::VIRTIO_VSOCK_DRV => "virtio-vsock-drv",
        abi::RBUS_BROKER => "rbus-broker",
        abi::MCP_ADAPTER => "mcp-adapter",
        abi::VIRTIO_RNG_DRV => "virtio-rng-drv",
        abi::VIRTIO_NET_DRV => "virtio-net-drv",
        abi::NET_SRV => "net-srv",
        abi::NVME_DRV => "nvme-drv",
        abi::COMPOSITOR => "compositor",
        abi::VIRTIO_INPUT_DRV => "virtio-input-drv",
        abi::AHCI_DRV => "ahci-drv",
        abi::E1000E_DRV => "e1000e-drv",
        abi::XHCI_DRV => "xhci-drv",
        abi::VIRTIO_GPU_DRV => "virtio-gpu-drv",
        abi::VIRTIO_SND_DRV => "virtio-snd-drv",
        abi::RTL8169_DRV => "rtl8169-drv",
        abi::HDA_DRV => "hda-drv",
        abi::RAMDISK_DRV => "ramdisk-drv",
        abi::PS2_DRV => "ps2-drv",
        _ => "user-elf",
    }
}

fn publish_live_telemetry(
    rbus: &mut RBusStack,
    jobs: &[TrackedJob],
    desktop_session: &mut DesktopSessionState,
    force: bool,
) {
    let now = runtime::clock();
    if !force
        && desktop_session.last_telemetry_tick != 0
        && now.saturating_sub(desktop_session.last_telemetry_tick) < 150
    {
        return;
    }
    desktop_session.last_telemetry_tick = now;
    let Ok(info) = runtime::control([abi::INFO, 0, 0, 0, 0, 0, 0, 0]) else {
        return;
    };
    let free_frames = info[2];
    let capacity = info[3].min(64);
    let ipc_channels = info[5];
    let heap_pages = info[7];
    if desktop_session.baseline_total_frames < free_frames {
        desktop_session.baseline_total_frames = free_frames;
    }
    // Keep a realistic baseline frame estimate so RAM used percentage is meaningful.
    let total_frames = desktop_session
        .baseline_total_frames
        .max(free_frames.saturating_add(heap_pages).saturating_add(4096));

    let (cpu_cores, cpu_busy) = match runtime::control([abi::IPC_INFO, 0, 0, 0, 0, 0, 0, 0]) {
        Ok(ipc_info) => (ipc_info[6].max(1), ipc_info[7]),
        Err(_) => (
            desktop_session.cpu_cores.max(1),
            desktop_session.prev_cpu_busy,
        ),
    };
    desktop_session.cpu_cores = cpu_cores;

    let mut cur_core_busy = desktop_session.prev_core_busy;
    if let Ok(cpu_info) = runtime::control([abi::CPU_INFO, 0, 0, 0, 0, 0, 0, 0]) {
        let src_code = cpu_info[1] & 0xFF;
        desktop_session.aslr_source = if src_code == 2 {
            "RDRAND+TSC"
        } else {
            "TSC+SplitMix64"
        };
        desktop_session.smp_migrations = cpu_info[1] >> 8;
        for (idx, slot) in cur_core_busy.iter_mut().enumerate() {
            *slot = cpu_info[2 + idx];
        }
    } else if desktop_session.aslr_source.is_empty() {
        desktop_session.aslr_source = "TSC+SplitMix64";
    }

    let mut raw_entries: Vec<(u64, u64, u64, u64, u64, u64)> = Vec::new();
    for slot in 0..capacity {
        let Ok(entry) = runtime::control([abi::PROCESS, slot, 0, 0, 0, 0, 0, 0]) else {
            continue;
        };
        let pid = entry[0];
        let state = entry[1];
        if pid == 0 || state == 0 {
            continue;
        }
        let (load_bias, stack_top, heap_base) =
            match runtime::control([abi::PROC_MEM, slot, 0, 0, 0, 0, 0, 0]) {
                Ok(mem) if mem[0] == pid => (mem[1], mem[2], mem[3]),
                _ => (0, 0, 0),
            };
        raw_entries.push((pid, entry[6], entry[7], stack_top, heap_base, load_bias));
    }

    let dt = now.saturating_sub(desktop_session.prev_cpu_wall_tick);
    if desktop_session.prev_cpu_wall_tick == 0 || dt >= 10 {
        let denom = dt.max(1).saturating_mul(cpu_cores);
        let d_busy = cpu_busy.saturating_sub(desktop_session.prev_cpu_busy);
        let mut proc_sum_pct = 0u64;
        let mut next_prev = alloc::collections::BTreeMap::new();
        let mut next_pcts = alloc::collections::BTreeMap::new();
        for &(pid, _, cpu_ticks, _, _, _) in &raw_entries {
            let prev = desktop_session
                .prev_proc_ticks
                .get(&pid)
                .copied()
                .unwrap_or(0);
            let d_proc = cpu_ticks.saturating_sub(prev);
            let pct = if desktop_session.prev_cpu_wall_tick == 0 {
                d_proc
                    .saturating_mul(100)
                    .checked_div(now.max(1).saturating_mul(cpu_cores))
                    .unwrap_or(0)
                    .min(100)
            } else {
                d_proc
                    .saturating_mul(100)
                    .checked_div(denom)
                    .unwrap_or(0)
                    .min(100)
            };
            proc_sum_pct = proc_sum_pct.saturating_add(pct);
            next_prev.insert(pid, cpu_ticks);
            next_pcts.insert(pid, pct);
        }
        let core_denom = if desktop_session.prev_cpu_wall_tick == 0 {
            now.max(1)
        } else {
            dt.max(1)
        };
        let core_count = cpu_cores.min(6) as usize;
        for (idx, &cur_busy) in cur_core_busy.iter().enumerate().take(core_count) {
            let d_core = cur_busy.saturating_sub(desktop_session.prev_core_busy[idx]);
            desktop_session.cpu_core_pcts[idx] = d_core
                .saturating_mul(100)
                .checked_div(core_denom)
                .unwrap_or(0)
                .min(100);
        }
        let total_from_busy = if desktop_session.prev_cpu_wall_tick == 0 {
            cpu_busy
                .saturating_mul(100)
                .checked_div(now.max(1).saturating_mul(cpu_cores))
                .unwrap_or(0)
                .min(100)
        } else {
            d_busy
                .saturating_mul(100)
                .checked_div(denom)
                .unwrap_or(0)
                .min(100)
        };
        desktop_session.cpu_usage_pct = total_from_busy.max(proc_sum_pct.min(100));
        desktop_session.prev_cpu_wall_tick = now;
        desktop_session.prev_cpu_busy = cpu_busy;
        desktop_session.prev_core_busy = cur_core_busy;
        desktop_session.prev_proc_ticks = next_prev;
        desktop_session.last_proc_cpu_pct = next_pcts;
    }

    let mut core_csv = String::new();
    for idx in 0..(cpu_cores.min(6) as usize) {
        if idx > 0 {
            core_csv.push(',');
        }
        core_csv.push_str(&format!("{}", desktop_session.cpu_core_pcts[idx]));
    }

    let mut user_rows = String::new();
    let mut sys_rows = String::new();
    for (pid, prog, _, stack_top, heap_base, load_bias) in raw_entries {
        let cpu_pct = desktop_session
            .last_proc_cpu_pct
            .get(&pid)
            .copied()
            .unwrap_or(0);
        if let Some(job) = jobs.iter().find(|j| j.pid == pid) {
            let killable = !matches!(job.name.as_str(), "login-gui" | "sysmon");
            let role = if killable { "User App" } else { "Desktop" };
            user_rows.push_str(&format!(
                "{pid}|{}|{role}|{}|{cpu_pct}|{stack_top:x}|{heap_base:x}|{load_bias:x}\n",
                job.name,
                u8::from(killable)
            ));
        } else {
            let pname = builtin_program_name(prog);
            sys_rows.push_str(&format!(
                "{pid}|{pname}|System|0|{cpu_pct}|{stack_top:x}|{heap_base:x}|{load_bias:x}\n"
            ));
        }
    }
    let mut procs = user_rows;
    procs.push_str(&sys_rows);

    let _ = rbus.client.call(&CallRequest {
        service: String::from("sys"),
        action: String::from("set_telemetry"),
        resource: String::from("service:sys"),
        args: vec![
            (String::from("free_frames"), Value::U64(free_frames)),
            (String::from("total_frames"), Value::U64(total_frames)),
            (String::from("heap_pages"), Value::U64(heap_pages)),
            (String::from("ipc_channels"), Value::U64(ipc_channels)),
            (String::from("procs"), Value::Str(procs)),
            (
                String::from("driver_recoveries"),
                Value::U64(desktop_session.driver_recoveries),
            ),
            (
                String::from("last_recovery"),
                Value::Str(desktop_session.last_recovery.clone()),
            ),
            (
                String::from("cpu_usage_pct"),
                Value::U64(desktop_session.cpu_usage_pct),
            ),
            (String::from("cpu_cores"), Value::U64(cpu_cores)),
            (String::from("cpu_core_pcts"), Value::Str(core_csv)),
            (
                String::from("aslr_source"),
                Value::Str(String::from(if desktop_session.aslr_source.is_empty() {
                    "TSC+SplitMix64"
                } else {
                    desktop_session.aslr_source
                })),
            ),
            (
                String::from("smp_migrations"),
                Value::U64(desktop_session.smp_migrations),
            ),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

fn close_windows_for_pid(rbus: &mut RBusStack, target_pid: u64) {
    let Ok(resp) = rbus.client.call(&CallRequest {
        service: String::from("ui"),
        action: String::from("windows"),
        resource: String::from("service:ui"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }) else {
        return;
    };
    let Some(Value::List(items)) = resp.payload.get("windows") else {
        return;
    };
    for item in items {
        let owner = item.get("owner_pid").and_then(Value::as_u64).unwrap_or(0);
        let wid = item.get("id").and_then(Value::as_u64).unwrap_or(0);
        if owner == target_pid && wid > 0 {
            let _ = rbus.client.call(&CallRequest {
                service: String::from("ui"),
                action: String::from("close"),
                resource: String::from("service:ui"),
                args: vec![(String::from("window_id"), Value::U64(wid))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            });
        }
    }
}

fn launch_store_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    extra_args: &str,
) {
    let (_, _, is_admin) = query_active_session(rbus);
    let pkg_mask = if is_admin {
        ActionMask::READ | ActionMask::ADMIN | ActionMask::ROLLBACK
    } else {
        ActionMask::READ
    };
    let args = if extra_args.is_empty() {
        String::from("win_x=180 win_y=64 win_w=680 win_h=480")
    } else {
        format!("win_x=180 win_y=64 win_w=680 win_h=480 {extra_args}")
    };
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("pkg")),
            pkg_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/packages")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/apps")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/opt")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/etc/pkg")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ];
    if let Some(pid) = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/store.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
        },
    ) {
        bind_app_firewall_role(rbus, pid, "store");
    }
}

fn launch_editor_gui_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    path: Option<&str>,
) {
    if vfs.client.stat("/bin/editor-gui.elf").is_err() {
        launch_notes_window(rbus);
        return;
    }
    let (_, home, is_admin) = query_active_session(rbus);
    let args = match path {
        Some(p) if p.starts_with('/') && !p.contains("..") => {
            format!("win_x=160 win_y=72 win_w=660 win_h=460 path={p}")
        }
        _ if !is_admin => {
            format!("win_x=160 win_y=72 win_w=660 win_h=460 path={home}/notes.txt")
        }
        _ => String::from("win_x=160 win_y=72 win_w=660 win_h=460 path=/work/notes.txt"),
    };
    let mut grants = vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ];
    if is_admin {
        grants.push((
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::SNAPSHOT,
            ConfirmationPolicy::None,
        ));
    } else {
        grants.push((
            ResourceScope::Workspace(home),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::SNAPSHOT,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/mnt/usb")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            ConfirmationPolicy::None,
        ));
    }
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/editor-gui.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
        },
    );
}

fn is_viewer_media_path(path: &str) -> bool {
    let Some(ext) = path.rsplit('.').next() else {
        return false;
    };
    ext.eq_ignore_ascii_case("png")
        || ext.eq_ignore_ascii_case("jpg")
        || ext.eq_ignore_ascii_case("jpeg")
        || ext.eq_ignore_ascii_case("ppm")
        || ext.eq_ignore_ascii_case("svg")
        || ext.eq_ignore_ascii_case("wav")
}

fn launch_viewer_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    path: &str,
) {
    if vfs.client.stat("/bin/viewer.elf").is_err() || !path.starts_with('/') || path.contains("..")
    {
        return;
    }
    let (_, home, is_admin) = query_active_session(rbus);
    let args = format!("win_x=190 win_y=66 win_w=600 win_h=440 path={path}");
    let mut grants = vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
    ];
    if is_admin {
        grants.push((
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
    } else {
        grants.push((
            ResourceScope::Workspace(home),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/mnt/usb")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
    }
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/viewer.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
        },
    );
}

fn launch_spotlight_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
) {
    if vfs.client.stat("/bin/launcher.elf").is_err() {
        return;
    }
    if let Some(pid) = desktop_session.launcher_pid
        && jobs.iter().any(|j| j.pid == pid)
    {
        return;
    }
    let (_, home, is_admin) = query_active_session(rbus);
    let scope = if is_admin {
        String::from("/work")
    } else {
        home.clone()
    };
    let args = format!("win_x=340 win_y=104 win_w=620 win_h=396 scope={scope}");
    let mut grants = vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
    ];
    if is_admin {
        grants.push((
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
    } else {
        grants.push((
            ResourceScope::Workspace(home),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/apps")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/opt")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
    }
    desktop_session.launcher_pid = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/launcher.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
        },
    );
}

fn launch_hwdiag_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
) {
    if vfs.client.stat("/bin/hwdiag.elf").is_err() {
        return;
    }
    let grants = [
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/vault")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ];
    let _ = spawn_launcher_elf(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/hwdiag.elf",
            args: "win_x=110 win_y=62 win_w=580 win_h=396",
            grants: &grants,
            admin_rbus: false,
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn dispatch_desktop_app_launch(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
    app: &str,
) {
    match app {
        "notes" | "editor" => launch_editor_gui_app(me, vfs, rbus, jobs, pending_rbus, None),
        "store" => launch_store_app(me, vfs, rbus, jobs, pending_rbus, ""),
        "terminal" => launch_terminal_app(
            me,
            vfs,
            rbus,
            jobs,
            pending_rbus,
            "win_x=48 win_y=44 win_w=620 win_h=420",
        ),
        "files" => launch_files_app(
            me,
            vfs,
            rbus,
            jobs,
            pending_rbus,
            "win_x=120 win_y=64 win_w=620 win_h=440",
        ),
        "guard" => {
            let (_, _, is_admin) = query_active_session(rbus);
            if !is_admin {
                notify_desktop_toast(rbus, "Admin Required", "Agent Guard requires admin role");
            } else {
                let _ = spawn_launcher_elf(
                    me,
                    vfs,
                    rbus,
                    jobs,
                    pending_rbus,
                    LauncherSpec {
                        elf_path: "/bin/approvals.elf",
                        args: "win_x=180 win_y=72 win_w=600 win_h=430",
                        grants: &[],
                        admin_rbus: true,
                    },
                );
            }
        }
        "ai" => launch_assistant_app(me, vfs, rbus, jobs, pending_rbus),
        "browser" => launch_browser_app(me, vfs, rbus, jobs, pending_rbus),
        "settings" => launch_settings_app(me, vfs, rbus, jobs, pending_rbus),
        "sysmon" => launch_sysmon_app(me, vfs, rbus, jobs, pending_rbus, desktop_session),
        "hwdiag" => launch_hwdiag_app(me, vfs, rbus, jobs, pending_rbus),
        "launcher" => launch_spotlight_app(me, vfs, rbus, jobs, pending_rbus, desktop_session),
        _ => {}
    }
}

fn query_active_session(rbus: &mut RBusStack) -> (String, String, bool) {
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("status"),
        resource: String::from("service:session"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(resp) = rbus.client.call(&req) else {
        return (String::from("user"), String::from("/home/user"), true);
    };
    if resp.status.is_err() {
        return (String::from("user"), String::from("/home/user"), true);
    }
    let user = resp
        .payload
        .get("user")
        .and_then(Value::as_str)
        .unwrap_or("user");
    let home = resp
        .payload
        .get("home")
        .and_then(Value::as_str)
        .unwrap_or("/home/user");
    let is_admin = resp
        .payload
        .get("is_admin")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    (String::from(user), String::from(home), is_admin)
}

fn set_usb_mounted_status(rbus: &mut RBusStack, mounted: bool) {
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from("set_usb_status"),
        resource: String::from("service:sys"),
        args: vec![(String::from("mounted"), Value::Bool(mounted))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.client.call(&req);
}

fn notify_desktop_toast(rbus: &mut RBusStack, title: &str, body: &str) {
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from("notify"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("title"), Value::Str(String::from(title))),
            (String::from("body"), Value::Str(String::from(body))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = rbus.client.call(&req);
}

fn eject_usb_drive(
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    desktop_session: &mut DesktopSessionState,
) {
    if vfs.usb_blk_pid.is_none() {
        notify_desktop_toast(rbus, "No USB Drive", "No removable USB drive is mounted");
        return;
    }
    match vfs.client.unmount("/mnt/usb") {
        Ok(()) => {
            vfs.usb_blk_pid = None;
            set_usb_mounted_status(rbus, false);
            update_taskbar_status(rbus, desktop_session, true);
            notify_desktop_toast(
                rbus,
                "USB Drive Ejected",
                "Safe to remove /mnt/usb (FAT32 synced)",
            );
        }
        Err(rustic_sdk::vfs::VfsError::Busy) => {
            notify_desktop_toast(rbus, "USB Drive Busy", "Close open files in /mnt/usb first");
        }
        Err(_) => {
            notify_desktop_toast(rbus, "USB Eject Failed", "Could not unmount /mnt/usb");
        }
    }
}

fn terminate_user_desktop_jobs(
    jobs: &mut Vec<TrackedJob>,
    rbus: &mut RBusStack,
    keep_pid: Option<u64>,
) {
    let mut kept = Vec::new();
    for job in jobs.drain(..) {
        if job.auto_reap && Some(job.pid) != keep_pid {
            kill_and_reap(job.pid);
            let _ = rbus
                .client
                .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, job.pid));
        } else {
            kept.push(job);
        }
    }
    *jobs = kept;
}

fn query_session_locked(rbus: &mut RBusStack) -> bool {
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("status"),
        resource: String::from("service:session"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    rbus.client
        .call(&req)
        .ok()
        .and_then(|r| r.payload.get("locked").and_then(Value::as_bool))
        .unwrap_or(false)
}

fn update_taskbar_status(
    rbus: &mut RBusStack,
    desktop_session: &mut DesktopSessionState,
    force: bool,
) {
    let now = runtime::clock();
    if !force && now.saturating_sub(desktop_session.last_status_tick) < 150 {
        return;
    }
    desktop_session.last_status_tick = now;

    let req = CallRequest {
        service: String::from("session"),
        action: String::from("status"),
        resource: String::from("service:session"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(resp) = rbus.client.call(&req) else {
        return;
    };
    if resp.status.is_err() {
        return;
    }
    let user = resp
        .payload
        .get("user")
        .and_then(Value::as_str)
        .unwrap_or("user");
    let locked = resp
        .payload
        .get("locked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let vault_unlocked = resp
        .payload
        .get("vault_unlocked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let keymap = resp
        .payload
        .get("keymap")
        .and_then(Value::as_str)
        .unwrap_or("us");
    let volume = resp
        .payload
        .get("volume")
        .and_then(Value::as_u64)
        .unwrap_or(80);
    let usb_mounted = resp
        .payload
        .get("usb_mounted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tz_offset_min = resp
        .payload
        .get("tz_offset_min")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0)
        .clamp(-720, 840);
    let ntp_offset_secs = resp
        .payload
        .get("ntp_offset_secs")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);

    let wall_ns = runtime::time_wall_ns();
    let (clock_hhmm, cal_ymd) = if wall_ns > 0 {
        let base_secs = wall_ns / rustic_sdk::time::NANOS_PER_SEC;
        let synced_secs = if ntp_offset_secs >= 0 {
            base_secs.saturating_add(ntp_offset_secs as u64)
        } else {
            base_secs.saturating_sub(ntp_offset_secs.unsigned_abs())
        };
        let local_secs = if tz_offset_min >= 0 {
            synced_secs.saturating_add((tz_offset_min as u64) * 60)
        } else {
            synced_secs.saturating_sub(tz_offset_min.unsigned_abs() * 60)
        };
        let dt = rustic_sdk::time::unix_secs_to_utc(local_secs);
        (
            format!("{:02}:{:02}", dt.hour, dt.minute),
            Some((u64::from(dt.year), u64::from(dt.month), u64::from(dt.day))),
        )
    } else {
        (String::from("--:--"), None)
    };

    let km_tag = if keymap == "es" { "ES" } else { "US" };
    let vol_tag = if volume == 0 {
        String::from("MUTE")
    } else {
        format!("V{volume}")
    };
    let usb_tag = if usb_mounted { "USB | " } else { "" };
    let state_tag = if locked {
        "LOCKED"
    } else if vault_unlocked {
        "V:OK"
    } else {
        "V:LCK"
    };
    let status = format!("{user} | {km_tag} | {vol_tag} | {usb_tag}{state_tag} | {clock_hhmm}");
    if !force && status == desktop_session.last_status_text {
        return;
    }

    let mut status_args = vec![
        (String::from("text"), Value::Str(status.clone())),
        (String::from("volume"), Value::U64(volume.min(100))),
    ];
    if let Some((y, m, d)) = cal_ymd {
        status_args.push((String::from("year"), Value::U64(y)));
        status_args.push((String::from("month"), Value::U64(m)));
        status_args.push((String::from("day"), Value::U64(d)));
    }
    let set_req = CallRequest {
        service: String::from("ui"),
        action: String::from("status_bar"),
        resource: String::from("service:ui"),
        args: status_args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    if rbus.client.call(&set_req).is_ok() {
        desktop_session.last_status_text = status;
    }
}

fn launch_autostart_entries(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    apps: &[String],
    notify: Option<&str>,
) {
    for app in apps {
        match app.as_str() {
            "install-gui" => launch_install_gui_app(me, vfs, rbus, jobs, pending_rbus),
            "terminal" => launch_terminal_app(
                me,
                vfs,
                rbus,
                jobs,
                pending_rbus,
                "win_x=24 win_y=28 win_w=590 win_h=350",
            ),
            "files" => launch_files_app(
                me,
                vfs,
                rbus,
                jobs,
                pending_rbus,
                "win_x=24 win_y=392 win_w=590 win_h=360",
            ),
            "notes" => launch_notes_window(rbus),
            _ => {}
        }
    }
    if let Some(msg) = notify
        && !msg.is_empty()
    {
        let req = CallRequest {
            service: String::from("ui"),
            action: String::from("notify"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("title"), Value::Str(String::from("RusticOS"))),
                (String::from("body"), Value::Str(String::from(msg))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let _ = rbus.client.call(&req);
    }
}

#[allow(clippy::too_many_arguments)]
fn poll_sys_control(
    me: u64,
    shell_pid: u64,
    shell_channel_token: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    net: &mut Option<NetStack>,
    usb_storage: &mut Option<UsbStorageHandle>,
    audio_drv_pid: &mut Option<u64>,
    audio_drv_id: &mut Option<u64>,
    services: &mut ServiceEndpoints,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
) -> Option<ShutdownAction> {
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from("poll_control"),
        resource: String::from("service:sys"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(resp) = rbus.client.call(&req) else {
        return None;
    };
    if resp.status.is_err() {
        return None;
    }
    if let Some(power) = resp.payload.get("power_action").and_then(Value::as_str) {
        if power == "reboot" {
            return Some(ShutdownAction::Reboot);
        }
        if power == "poweroff" {
            return Some(ShutdownAction::PowerOff);
        }
    }
    if let Some(sess_ev) = resp.payload.get("session_event").and_then(Value::as_str) {
        if sess_ev == "login_ok" {
            desktop_session.login_gui_pid = None;
            if desktop_session.login_gate_active {
                desktop_session.login_gate_active = false;
                let deferred_apps = core::mem::take(&mut desktop_session.deferred_apps);
                let deferred_notify = desktop_session.deferred_notify.take();
                launch_autostart_entries(
                    me,
                    vfs,
                    rbus,
                    jobs,
                    pending_rbus,
                    &deferred_apps,
                    deferred_notify.as_deref(),
                );
            }
            update_taskbar_status(rbus, desktop_session, true);
        } else if sess_ev == "logout" {
            terminate_user_desktop_jobs(jobs, rbus, None);
            desktop_session.login_gui_pid = None;
            desktop_session.login_gate_active = true;
            launch_login_gui_app(me, vfs, rbus, jobs, pending_rbus, desktop_session, "login");
            update_taskbar_status(rbus, desktop_session, true);
        }
    }
    if resp.payload.get("eject_usb").and_then(Value::as_bool) == Some(true) {
        eject_usb_drive(vfs, rbus, desktop_session);
    }
    if let Some(kill_pid) = resp.payload.get("kill_pid").and_then(Value::as_u64)
        && kill_pid > 0
        && let Some(pos) = jobs.iter().position(|j| j.pid == kill_pid)
        && !matches!(jobs[pos].name.as_str(), "login-gui" | "sysmon")
    {
        let killed_name = jobs[pos].name.clone();
        close_windows_for_pid(rbus, kill_pid);
        let _ = rbus
            .client
            .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, kill_pid));
        kill_and_reap(kill_pid);
        jobs.swap_remove(pos);
        publish_live_telemetry(rbus, jobs, desktop_session, true);
        notify_desktop_toast(
            rbus,
            "Process Terminated",
            &format!("Ended {killed_name} (PID {kill_pid})"),
        );
    }
    if let Some(restart_drv) = resp.payload.get("restart_driver").and_then(Value::as_str)
        && !restart_drv.is_empty()
    {
        if restart_drv == "audio"
            && let Some(pid) = *audio_drv_pid
        {
            let _ = runtime::control([abi::KILL, pid, 0, 0, 0, 0, 0, 0]);
        } else if restart_drv == "net"
            && let Some(ns) = net.as_ref()
            && ns.net_drv_id != abi::XHCI_DRV
        {
            let _ = runtime::control([abi::KILL, ns.net_drv_pid, 0, 0, 0, 0, 0, 0]);
        }
        poll_driver_watchdog(
            me,
            Some(vfs),
            Some(rbus),
            net,
            usb_storage,
            audio_drv_pid,
            audio_drv_id,
            services,
            jobs,
            desktop_session,
            services.compositor_pid != 0,
        );
    }
    if let Some(open_path) = resp.payload.get("open_path").and_then(Value::as_str)
        && !open_path.is_empty()
        && !desktop_session.login_gate_active
        && !query_session_locked(rbus)
    {
        if open_path.ends_with(".rpkg") {
            let arg = format!("pkg={open_path}");
            launch_store_app(me, vfs, rbus, jobs, pending_rbus, &arg);
        } else if open_path.ends_with(".wasm") {
            launch_wasm_ui_app(me, vfs, rbus, jobs, pending_rbus, open_path);
            publish_live_telemetry(rbus, jobs, desktop_session, true);
        } else if open_path.ends_with(".elf") {
            launch_user_elf_ui_app(me, vfs, rbus, jobs, pending_rbus, open_path);
            publish_live_telemetry(rbus, jobs, desktop_session, true);
        } else if is_viewer_media_path(open_path) {
            launch_viewer_app(me, vfs, rbus, jobs, pending_rbus, open_path);
            publish_live_telemetry(rbus, jobs, desktop_session, true);
        } else {
            launch_editor_gui_app(me, vfs, rbus, jobs, pending_rbus, Some(open_path));
        }
    }
    if let Some(launch_app) = resp.payload.get("launch_app").and_then(Value::as_str)
        && !launch_app.is_empty()
        && !desktop_session.login_gate_active
        && !query_session_locked(rbus)
    {
        dispatch_desktop_app_launch(
            me,
            vfs,
            rbus,
            jobs,
            pending_rbus,
            desktop_session,
            launch_app,
        );
        publish_live_telemetry(rbus, jobs, desktop_session, true);
    }
    if resp.payload.get("has_install").and_then(Value::as_bool) == Some(true)
        && let Some(plan) = resp.payload.get("plan").and_then(Value::as_str)
    {
        let _ = vfs.client.unlink("/tmp/install-progress.txt");
        let _ = vfs
            .client
            .write_all("/tmp/install-plan.cfg", plan.as_bytes(), false);
        let requested_driver = parse_requested_disk_driver(plan);
        report_sys_progress(rbus, "running", 10, "Preparing target disk installation...");
        let mut shell_dead = false;
        let result = run_installer_process(
            me,
            shell_pid,
            shell_channel_token,
            vfs,
            Some(rbus),
            requested_driver,
            false,
            &mut shell_dead,
        );
        // Immediately wipe in-RAM plan file so optional vault passphrase never lingers in TmpFs.
        let _ = vfs.client.unlink("/tmp/install-plan.cfg");
        let _ = vfs.client.unlink("/tmp/install-progress.txt");
        match result {
            Ok(out) if out.exit_code == 0 => {
                let mib = (out.target_sectors * 512) / (1024 * 1024);
                let msg = format!(
                    "Installed to {} ({mib} MiB) — GPT, FAT32 EFI A/B & RusticFS verified!",
                    driver_short_name(out.target_driver)
                );
                report_sys_progress(rbus, "done", 100, &msg);
            }
            Ok(out) => {
                let msg = format!("Installer exited with code {}", out.exit_code);
                report_sys_progress(rbus, "failed", 0, &msg);
            }
            Err(_) => {
                report_sys_progress(
                    rbus,
                    "failed",
                    0,
                    "Failed to launch /bin/installer.elf or open target disk",
                );
            }
        }
        if shell_dead {
            return Some(ShutdownAction::Exit);
        }
    }
    None
}

fn restore_persisted_system_settings(vfs: &mut VfsStack, rbus: &mut RBusStack) {
    if let Ok(raw) = vfs.client.read_to_vec("/etc/settings.cfg")
        && let Ok(text) = core::str::from_utf8(&raw)
    {
        for line in text.lines().map(str::trim) {
            if let Some(km) = line.strip_prefix("keymap=")
                && matches!(km, "us" | "es")
            {
                let req = CallRequest {
                    service: String::from("ui"),
                    action: String::from("keymap"),
                    resource: String::from("service:ui"),
                    args: vec![(String::from("layout"), Value::Str(String::from(km)))],
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                };
                let _ = rbus.client.call(&req);
            } else if let Some(mode) = line.strip_prefix("theme=")
                && matches!(mode, "dark" | "light")
            {
                let req = CallRequest {
                    service: String::from("ui"),
                    action: String::from("theme"),
                    resource: String::from("service:ui"),
                    args: vec![(String::from("mode"), Value::Str(String::from(mode)))],
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                };
                let _ = rbus.client.call(&req);
            }
        }
    }

    if let Ok(raw) = vfs.client.read_to_vec("/etc/net/config.cfg")
        && let Ok(text) = core::str::from_utf8(&raw)
    {
        let mut net_profile = "";
        let mut net_mode = "";
        let mut static_ip = "";
        let mut static_mask = "";
        let mut static_gw = "";
        let mut static_dns = "";
        let mut ntp_server = "";
        for line in text.lines().map(str::trim) {
            if let Some(v) = line.strip_prefix("profile=") {
                net_profile = v.trim();
            } else if let Some(v) = line.strip_prefix("mode=") {
                net_mode = v.trim();
            } else if let Some(v) = line.strip_prefix("ip=") {
                static_ip = v.trim();
            } else if let Some(v) = line.strip_prefix("netmask=") {
                static_mask = v.trim();
            } else if let Some(v) = line.strip_prefix("gateway=") {
                static_gw = v.trim();
            } else if let Some(v) = line.strip_prefix("dns=") {
                static_dns = v.trim();
            } else if let Some(v) = line.strip_prefix("ntp_server=") {
                ntp_server = v.trim();
            }
        }
        if net_mode == "static"
            && !static_ip.is_empty()
            && !static_mask.is_empty()
            && !static_gw.is_empty()
            && !static_dns.is_empty()
        {
            let mut args = vec![
                (String::from("ip"), Value::Str(String::from(static_ip))),
                (
                    String::from("netmask"),
                    Value::Str(String::from(static_mask)),
                ),
                (String::from("gateway"), Value::Str(String::from(static_gw))),
                (String::from("dns"), Value::Str(String::from(static_dns))),
            ];
            if !ntp_server.is_empty() {
                args.push((
                    String::from("ntp_server"),
                    Value::Str(String::from(ntp_server)),
                ));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("set_static"),
                resource: String::from("service:net"),
                args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&req);
        }
        let mapped_profile = match net_profile {
            "public_dhcp" | "public_web" => Some("public_web"),
            "strict" => Some("strict"),
            _ => None,
        };
        if let Some(prof) = mapped_profile {
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("set_profile"),
                resource: String::from("service:net"),
                args: vec![(String::from("profile"), Value::Str(String::from(prof)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&req);
        }
        if matches!(net_profile, "public_dhcp" | "public_web")
            && vfs.client.stat("/etc/ssl/ca-bundle.pem").is_ok()
        {
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("load_trust"),
                resource: String::from("service:net"),
                args: vec![
                    (
                        String::from("ca_path"),
                        Value::Str(String::from("/etc/ssl/ca-bundle.pem")),
                    ),
                    (String::from("epoch_path"), Value::Str(String::from("rtc"))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&req);
        }
        if !ntp_server.is_empty() && net_profile != "offline" {
            let allow_req = CallRequest {
                service: String::from("net"),
                action: String::from("allow_egress"),
                resource: String::from("service:net"),
                args: vec![
                    (String::from("protocol"), Value::Str(String::from("udp"))),
                    (String::from("port"), Value::U64(123)),
                    (String::from("ip"), Value::Str(String::from(ntp_server))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&allow_req);
            let ntp_req = CallRequest {
                service: String::from("net"),
                action: String::from("ntp"),
                resource: String::from("service:net"),
                args: vec![(
                    String::from("server_ip"),
                    Value::Str(String::from(ntp_server)),
                )],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&ntp_req);
        }
    }
}

fn run_autostart(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
) {
    restore_persisted_system_settings(vfs, rbus);
    let Ok(raw) = vfs.client.read_to_vec("/etc/sys/autostart.cfg") else {
        update_taskbar_status(rbus, desktop_session, true);
        return;
    };
    let Ok(text) = core::str::from_utf8(&raw) else {
        update_taskbar_status(rbus, desktop_session, true);
        return;
    };

    let mut require_login = false;
    let mut apps = Vec::new();
    let mut notify: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if line == "login=1" {
            require_login = true;
        } else if let Some(apps_csv) = line.strip_prefix("apps=") {
            for app in apps_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                apps.push(String::from(app));
            }
        } else if let Some(msg) = line.strip_prefix("notify=")
            && !msg.is_empty()
        {
            notify = Some(String::from(msg));
        }
    }

    if require_login && vfs.client.stat("/etc/shadow.cfg").is_ok() {
        let lock_req = CallRequest {
            service: String::from("session"),
            action: String::from("lock"),
            resource: String::from("service:session"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let _ = rbus.client.call(&lock_req);
        desktop_session.deferred_apps = apps;
        desktop_session.deferred_notify = notify;
        desktop_session.login_gate_active = true;
        launch_login_gui_app(me, vfs, rbus, jobs, pending_rbus, desktop_session, "login");
    } else {
        launch_autostart_entries(me, vfs, rbus, jobs, pending_rbus, &apps, notify.as_deref());
    }
    update_taskbar_status(rbus, desktop_session, true);
}

fn poll_and_launch_gui_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
    desktop_session: &mut DesktopSessionState,
) -> LaunchOutcome {
    let poll_req = CallRequest {
        service: String::from("ui"),
        action: String::from("poll_launch"),
        resource: String::from("service:ui"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(resp) = rbus.client.call(&poll_req) else {
        return LaunchOutcome::None;
    };
    if resp.status.is_err() || resp.payload.get("has_launch").and_then(Value::as_bool) != Some(true)
    {
        return LaunchOutcome::None;
    }
    let Some(app) = resp.payload.get("app").and_then(Value::as_str) else {
        return LaunchOutcome::None;
    };

    if app == "power" {
        return LaunchOutcome::Shutdown(ShutdownAction::PowerOff);
    }
    if app == "lock" {
        let lock_req = CallRequest {
            service: String::from("session"),
            action: String::from("lock"),
            resource: String::from("service:session"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let _ = rbus.client.call(&lock_req);
        launch_login_gui_app(me, vfs, rbus, jobs, pending_rbus, desktop_session, "lock");
        update_taskbar_status(rbus, desktop_session, true);
        return LaunchOutcome::Handled;
    }

    // Never launch desktop apps from the taskbar while login or lock screen is active.
    if desktop_session.login_gate_active || query_session_locked(rbus) {
        launch_login_gui_app(
            me,
            vfs,
            rbus,
            jobs,
            pending_rbus,
            desktop_session,
            if desktop_session.login_gate_active {
                "login"
            } else {
                "lock"
            },
        );
        return LaunchOutcome::Handled;
    }

    match app {
        "keymap" => {
            let cur_req = CallRequest {
                service: String::from("ui"),
                action: String::from("keymap"),
                resource: String::from("service:ui"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let cur = rbus
                .client
                .call(&cur_req)
                .ok()
                .and_then(|r| {
                    r.payload
                        .get("keymap")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .unwrap_or_else(|| String::from("us"));
            let next = if cur == "es" { "us" } else { "es" };
            let set_req = CallRequest {
                service: String::from("ui"),
                action: String::from("keymap"),
                resource: String::from("service:ui"),
                args: vec![(String::from("layout"), Value::Str(String::from(next)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&set_req);
            update_taskbar_status(rbus, desktop_session, true);
        }
        "volume" | "vol_up" | "vol_down" | "vol_mute" => {
            let cur_req = CallRequest {
                service: String::from("audio"),
                action: String::from("volume"),
                resource: String::from("service:audio"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let cur = rbus
                .client
                .call(&cur_req)
                .ok()
                .and_then(|r| r.payload.get("volume").and_then(Value::as_u64))
                .unwrap_or(80);
            let next = match app {
                "vol_up" => cur.saturating_add(10).min(100),
                "vol_down" => cur.saturating_sub(10),
                "vol_mute" => {
                    if cur == 0 {
                        if desktop_session.last_unmuted_volume > 0 {
                            desktop_session.last_unmuted_volume
                        } else {
                            80
                        }
                    } else {
                        desktop_session.last_unmuted_volume = cur;
                        0
                    }
                }
                _ => {
                    if cur >= 75 {
                        50
                    } else if cur >= 25 {
                        0
                    } else {
                        100
                    }
                }
            };
            if next > 0 {
                desktop_session.last_unmuted_volume = next;
            }
            let set_req = CallRequest {
                service: String::from("audio"),
                action: String::from("volume"),
                resource: String::from("service:audio"),
                args: vec![(String::from("level"), Value::U64(next))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&set_req);
            update_taskbar_status(rbus, desktop_session, true);
        }
        "screenshot" => {
            let shot_req = CallRequest {
                service: String::from("ui"),
                action: String::from("screenshot"),
                resource: String::from("service:ui"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let _ = rbus.client.call(&shot_req);
        }
        "eject_usb" => {
            eject_usb_drive(vfs, rbus, desktop_session);
        }
        "toggle_theme" => {
            let cur = rbus
                .client
                .call(&CallRequest {
                    service: String::from("session"),
                    action: String::from("status"),
                    resource: String::from("service:session"),
                    args: Vec::new(),
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                })
                .ok()
                .and_then(|r| {
                    r.payload
                        .get("theme")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .unwrap_or_else(|| String::from("dark"));
            let next = if cur == "light" { "dark" } else { "light" };
            let _ = rbus.client.call(&CallRequest {
                service: String::from("ui"),
                action: String::from("theme"),
                resource: String::from("service:ui"),
                args: vec![(String::from("mode"), Value::Str(String::from(next)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            });
            update_taskbar_status(rbus, desktop_session, true);
        }
        other => {
            dispatch_desktop_app_launch(me, vfs, rbus, jobs, pending_rbus, desktop_session, other)
        }
    }
    publish_live_telemetry(rbus, jobs, desktop_session, true);
    LaunchOutcome::Handled
}

#[allow(clippy::too_many_arguments)]
fn shutdown(
    me: u64,
    shell_pid: u64,
    channel: Endpoint,
    rbus: Option<RBusStack>,
    mcp: Option<McpStack>,
    net: Option<NetStack>,
    compositor_pid: Option<u64>,
    input_drv_pid: Option<u64>,
    gpu_drv_pid: Option<u64>,
    usb_storage: Option<UsbStorageHandle>,
    audio_drv_pid: Option<u64>,
    llm_drv_pid: Option<u64>,
    vfs: Option<VfsStack>,
    mut jobs: Vec<TrackedJob>,
    mut pending_rbus: Vec<PendingRBusChild>,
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

    // Reap all remaining pending or background jobs before shutting down services.
    for child in pending_rbus.drain(..) {
        kill_and_reap(child.pid);
    }
    for job in jobs.drain(..) {
        kill_and_reap(job.pid);
    }

    let shared_usb_pid = usb_storage.as_ref().map(|u| u.pid);
    shutdown_rbus_mcp_and_net(
        rbus,
        mcp,
        net,
        compositor_pid,
        input_drv_pid.filter(|&p| Some(p) != shared_usb_pid),
        shared_usb_pid,
        gpu_drv_pid,
        audio_drv_pid,
        llm_drv_pid,
    );
    shutdown_vfs_stack(vfs, usb_storage);
    reap_remaining(me);
    let control_op = match action {
        ShutdownAction::Exit => abi::SHUTDOWN,
        ShutdownAction::PowerOff => abi::POWER_OFF,
        ShutdownAction::Reboot => abi::REBOOT,
    };
    let _ = runtime::control([control_op, 0, 0, 0, 0, 0, 0, 0]);
}

fn reap_with_grace(pid: u64, grace_ticks: u64) {
    let deadline = runtime::clock().saturating_add(grace_ticks);
    while !try_reap(pid) {
        if runtime::clock() >= deadline {
            kill_and_reap(pid);
            break;
        }
        let _ = runtime::clock();
    }
}

fn try_reap(pid: u64) -> bool {
    match runtime::control([abi::REAP, pid, 0, 0, 0, 0, 0, 0]) {
        Ok(_) | Err(abi::Error::NotFound) => true,
        Err(_) => false,
    }
}

fn kill_and_reap(pid: u64) {
    let _ = runtime::control([abi::KILL, pid, 0, 0, 0, 0, 0, 0]);
    let _ = runtime::control([abi::REAP, pid, 0, 0, 0, 0, 0, 0]);
}

fn reap_remaining(me: u64) {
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
