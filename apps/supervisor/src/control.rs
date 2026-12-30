// SPDX-License-Identifier: Apache-2.0
//! Pure supervisor IPC request validation, PID protection policy, and dispatch,
//! testable on host.
use rustic_sdk::abi::supervisor;

/// Requested terminal action after supervisor cleanly tears down all services.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownAction {
    Exit,
    PowerOff,
    Reboot,
}

/// Outcome of handling one authenticated shell IPC request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response {
    pub reply: [u64; 8],
    pub shutdown: Option<ShutdownAction>,
}

/// Validated parameters for an [`supervisor::EXEC_VMO`] request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecRequest {
    pub elf_vmo: u64,
    pub elf_len: u64,
    pub flags: u64,
    pub arg_vmo: u64,
    pub arg_len: u64,
}

/// Validated parameters for a [`supervisor::SPAWN_RBUS`] request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnRBusRequest {
    pub elf_vmo: u64,
    pub elf_len: u64,
    pub arg_vmo: u64,
    pub arg_len: u64,
}

/// Result of launching a disk-loaded ELF via [`KernelControl::exec_vmo`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecOutcome {
    pub child_pid: u64,
    pub exit_kind: u64,
    pub exit_code: u64,
}

/// Result of launching `/bin/installer.elf` via [`KernelControl::install_os`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallOutcome {
    pub exit_kind: u64,
    pub exit_code: u64,
    pub target_driver: u64,
    pub target_sectors: u64,
}

/// Completion state returned by [`KernelControl::poll_child`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildStatus {
    Running,
    Exited { kind: u64, code: u64 },
}

/// Provisioned Ring-3 service endpoints and PIDs returned by [`supervisor::GET_SERVICES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ServiceEndpoints {
    pub rbus_ep: u64,
    pub mcp_pid: u64,
    pub rbus_pid: u64,
    pub vsock_pid: u64,
    pub net_srv_pid: u64,
    pub compositor_pid: u64,
}

/// System PIDs protected from shell `KILL_CHILD`, `POLL_CHILD`, and `WAIT_CHILD` requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ProtectedPids {
    pub supervisor_pid: u64,
    pub shell_pid: u64,
    pub blk_pid: Option<u64>,
    pub fat_blk_pid: Option<u64>,
    pub usb_blk_pid: Option<u64>,
    pub vfs_pid: Option<u64>,
    pub rbus_pid: Option<u64>,
    pub vsock_pid: Option<u64>,
    pub mcp_pid: Option<u64>,
    pub rng_pid: Option<u64>,
    pub net_drv_pid: Option<u64>,
    pub net_srv_pid: Option<u64>,
    pub compositor_pid: Option<u64>,
    pub input_drv_pids: [Option<u64>; 3],
    pub gpu_drv_pid: Option<u64>,
    pub audio_drv_pid: Option<u64>,
    pub llm_drv_pid: Option<u64>,
}

/// Ordered primary rootfs block-driver probe sequence.
///
/// [`rustic_sdk::abi::runtime::RAMDISK_DRV`] MUST be probed first: when Limine
/// loaded a Live ISO/USB RAM disk module (`/live/rootfs.rfs`), booting that
/// Live medium on a PC that already has RusticOS installed on internal
/// NVMe/AHCI/VirtIO storage must mount the Live RAM disk and leave all
/// physical disks unclaimed so `/bin/installer.elf` and `/bin/install-gui.elf`
/// can inspect or reinstall onto them. On installed boots, Limine provides no
/// module, so the RAM disk probe returns `None` immediately via `abi::DEVICE`
/// without spawning a driver, and probing continues through
/// [`DISK_BLOCK_CANDIDATES`].
pub const PRIMARY_ROOTFS_PROBE_ORDER: [u64; 4] = [
    rustic_sdk::abi::runtime::RAMDISK_DRV,
    rustic_sdk::abi::runtime::VIRTIO_BLK_DRV,
    rustic_sdk::abi::runtime::NVME_DRV,
    rustic_sdk::abi::runtime::AHCI_DRV,
];

/// Physical/virtual block drivers probed for an installed primary rootfs (after
/// any Live RAM disk) and for optional secondary FAT32 mounts.
pub const DISK_BLOCK_CANDIDATES: [u64; 3] = [
    rustic_sdk::abi::runtime::VIRTIO_BLK_DRV,
    rustic_sdk::abi::runtime::NVME_DRV,
    rustic_sdk::abi::runtime::AHCI_DRV,
];

/// Selects the primary rootfs driver using the canonical probe order so a
/// Limine-loaded Live RAM disk always takes precedence over already-installed
/// physical disks.
pub fn select_primary_rootfs_driver<T, F>(mut probe: F) -> Option<(u64, T)>
where
    F: FnMut(u64) -> Option<T>,
{
    for driver_id in PRIMARY_ROOTFS_PROBE_ORDER {
        if let Some(stack) = probe(driver_id) {
            return Some((driver_id, stack));
        }
    }
    None
}

/// Failure returned by a supervisor control operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlError {
    Invalid,
    Denied,
    Busy,
    Failed,
}

/// Kernel and service operations needed to answer authenticated shell requests.
pub trait KernelControl {
    fn info(&mut self) -> Result<[u64; 8], ControlError>;
    fn process(&mut self, slot: u64) -> Result<[u64; 8], ControlError>;
    fn exec_vmo(&mut self, req: ExecRequest) -> Result<ExecOutcome, ControlError>;
    fn spawn_rbus(&mut self, req: SpawnRBusRequest) -> Result<u64, ControlError>;
    fn start_wait(&mut self, child_pid: u64, flags: u64) -> Result<ExecOutcome, ControlError>;
    fn kill_child(&mut self, pid: u64) -> Result<(), ControlError>;
    fn poll_child(&mut self, pid: u64) -> Result<ChildStatus, ControlError>;
    fn wait_child(&mut self, pid: u64) -> Result<(u64, u64), ControlError>;
    fn services(&mut self) -> Result<ServiceEndpoints, ControlError>;
    fn install_os(&mut self) -> Result<InstallOutcome, ControlError> {
        Err(ControlError::Failed)
    }
}

/// Returns `true` when `pid` refers to a protected core system service that the
/// shell may not kill, poll, or wait on.
pub const fn is_protected_pid(pid: u64, protected: &ProtectedPids) -> bool {
    if pid == 0 || pid == protected.supervisor_pid || pid == protected.shell_pid {
        return true;
    }
    if let Some(blk) = protected.blk_pid
        && pid == blk
    {
        return true;
    }
    if let Some(fat_blk) = protected.fat_blk_pid
        && pid == fat_blk
    {
        return true;
    }
    if let Some(usb_blk) = protected.usb_blk_pid
        && pid == usb_blk
    {
        return true;
    }
    if let Some(vfs) = protected.vfs_pid
        && pid == vfs
    {
        return true;
    }
    if let Some(rbus) = protected.rbus_pid
        && pid == rbus
    {
        return true;
    }
    if let Some(vsock) = protected.vsock_pid
        && pid == vsock
    {
        return true;
    }
    if let Some(mcp) = protected.mcp_pid
        && pid == mcp
    {
        return true;
    }
    if let Some(rng) = protected.rng_pid
        && pid == rng
    {
        return true;
    }
    if let Some(net_drv) = protected.net_drv_pid
        && pid == net_drv
    {
        return true;
    }
    if let Some(net_srv) = protected.net_srv_pid
        && pid == net_srv
    {
        return true;
    }
    if let Some(comp) = protected.compositor_pid
        && pid == comp
    {
        return true;
    }
    let mut i = 0;
    while i < protected.input_drv_pids.len() {
        if let Some(input_drv) = protected.input_drv_pids[i]
            && pid == input_drv
        {
            return true;
        }
        i += 1;
    }
    if let Some(gpu_drv) = protected.gpu_drv_pid
        && pid == gpu_drv
    {
        return true;
    }
    if let Some(audio_drv) = protected.audio_drv_pid
        && pid == audio_drv
    {
        return true;
    }
    if let Some(llm_drv) = protected.llm_drv_pid
        && pid == llm_drv
    {
        return true;
    }
    false
}

pub const fn status(code: u64) -> [u64; 8] {
    [code, 0, 0, 0, 0, 0, 0, 0]
}

const fn error_status(err: ControlError) -> [u64; 8] {
    let code = match err {
        ControlError::Invalid => supervisor::INVALID,
        ControlError::Denied => supervisor::DENIED,
        ControlError::Busy => supervisor::BUSY,
        ControlError::Failed => supervisor::FAILED,
    };
    status(code)
}

pub fn handle(words: [u64; 8], kernel: &mut impl KernelControl) -> Response {
    if !supervisor::validate_request(words) {
        return Response {
            reply: status(supervisor::INVALID),
            shutdown: None,
        };
    }
    match words[0] {
        supervisor::INFO => match kernel.info() {
            Ok(info) => Response {
                // Kernel INFO: [ver, ticks, free, cap, live, channels, block, heap]
                reply: [
                    supervisor::OK,
                    info[1],
                    info[2],
                    info[3],
                    info[4],
                    info[5],
                    info[7],
                    0,
                ],
                shutdown: None,
            },
            Err(err) => Response {
                reply: error_status(err),
                shutdown: None,
            },
        },
        supervisor::PROCESS => match kernel.process(words[1]) {
            Ok(info) => Response {
                // Kernel PROCESS: [pid, state, exit_kind, exit_code, preempt, parent, prog, 0]
                reply: [
                    supervisor::OK,
                    info[0],
                    info[1],
                    info[2],
                    info[3],
                    info[4],
                    info[5],
                    info[6],
                ],
                shutdown: None,
            },
            Err(err) => Response {
                reply: error_status(err),
                shutdown: None,
            },
        },
        supervisor::EXIT => Response {
            reply: status(supervisor::OK),
            shutdown: Some(ShutdownAction::Exit),
        },
        supervisor::POWER_OFF => Response {
            reply: status(supervisor::OK),
            shutdown: Some(ShutdownAction::PowerOff),
        },
        supervisor::REBOOT => Response {
            reply: status(supervisor::OK),
            shutdown: Some(ShutdownAction::Reboot),
        },
        supervisor::INSTALL_OS => match kernel.install_os() {
            Ok(out) => Response {
                reply: [
                    supervisor::OK,
                    out.exit_kind,
                    out.exit_code,
                    out.target_driver,
                    out.target_sectors,
                    0,
                    0,
                    0,
                ],
                shutdown: None,
            },
            Err(err) => Response {
                reply: error_status(err),
                shutdown: None,
            },
        },
        supervisor::EXEC_VMO => {
            let req = ExecRequest {
                elf_vmo: words[1],
                elf_len: words[2],
                flags: words[3],
                arg_vmo: words[4],
                arg_len: words[5],
            };
            match kernel.exec_vmo(req) {
                Ok(out) => Response {
                    reply: [
                        supervisor::OK,
                        out.child_pid,
                        out.exit_kind,
                        out.exit_code,
                        0,
                        0,
                        0,
                        0,
                    ],
                    shutdown: None,
                },
                Err(err) => Response {
                    reply: error_status(err),
                    shutdown: None,
                },
            }
        }
        supervisor::KILL_CHILD => match kernel.kill_child(words[1]) {
            Ok(()) => Response {
                reply: status(supervisor::OK),
                shutdown: None,
            },
            Err(err) => Response {
                reply: error_status(err),
                shutdown: None,
            },
        },
        supervisor::POLL_CHILD => match kernel.poll_child(words[1]) {
            Ok(ChildStatus::Running) => Response {
                reply: [supervisor::OK, supervisor::STATE_RUNNING, 0, 0, 0, 0, 0, 0],
                shutdown: None,
            },
            Ok(ChildStatus::Exited { kind, code }) => Response {
                reply: [
                    supervisor::OK,
                    supervisor::STATE_EXITED,
                    kind,
                    code,
                    0,
                    0,
                    0,
                    0,
                ],
                shutdown: None,
            },
            Err(err) => Response {
                reply: error_status(err),
                shutdown: None,
            },
        },
        supervisor::WAIT_CHILD => match kernel.wait_child(words[1]) {
            Ok((kind, code)) => Response {
                reply: [
                    supervisor::OK,
                    supervisor::STATE_EXITED,
                    kind,
                    code,
                    0,
                    0,
                    0,
                    0,
                ],
                shutdown: None,
            },
            Err(err) => Response {
                reply: error_status(err),
                shutdown: None,
            },
        },
        supervisor::GET_SERVICES => match kernel.services() {
            Ok(svc) => Response {
                reply: [
                    supervisor::OK,
                    svc.rbus_ep,
                    svc.mcp_pid,
                    svc.rbus_pid,
                    svc.vsock_pid,
                    svc.net_srv_pid,
                    svc.compositor_pid,
                    0,
                ],
                shutdown: None,
            },
            Err(err) => Response {
                reply: error_status(err),
                shutdown: None,
            },
        },
        supervisor::SPAWN_RBUS => {
            let req = SpawnRBusRequest {
                elf_vmo: words[1],
                elf_len: words[2],
                arg_vmo: words[4],
                arg_len: words[5],
            };
            match kernel.spawn_rbus(req) {
                Ok(child_pid) => Response {
                    reply: [supervisor::OK, child_pid, 0, 0, 0, 0, 0, 0],
                    shutdown: None,
                },
                Err(err) => Response {
                    reply: error_status(err),
                    shutdown: None,
                },
            }
        }
        supervisor::START_WAIT => match kernel.start_wait(words[1], words[2]) {
            Ok(out) => Response {
                reply: [
                    supervisor::OK,
                    out.child_pid,
                    out.exit_kind,
                    out.exit_code,
                    0,
                    0,
                    0,
                    0,
                ],
                shutdown: None,
            },
            Err(err) => Response {
                reply: error_status(err),
                shutdown: None,
            },
        },
        _ => Response {
            reply: status(supervisor::INVALID),
            shutdown: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeKernel {
        info: Result<[u64; 8], ControlError>,
        process: Result<[u64; 8], ControlError>,
        last_exec: Option<ExecRequest>,
        last_spawn_rbus: Option<SpawnRBusRequest>,
        last_start_wait: Option<(u64, u64)>,
        exec_res: Result<ExecOutcome, ControlError>,
        spawn_rbus_res: Result<u64, ControlError>,
        start_wait_res: Result<ExecOutcome, ControlError>,
        kill_res: Result<(), ControlError>,
        poll_res: Result<ChildStatus, ControlError>,
        wait_res: Result<(u64, u64), ControlError>,
        services_res: Result<ServiceEndpoints, ControlError>,
    }

    impl FakeKernel {
        fn new() -> Self {
            Self {
                info: Ok([1, 42, 900, 16, 2, 1, 0, 3]),
                process: Ok([2, supervisor::STATE_RUNNING, 0, 0, 7, 1, 1, 0]),
                last_exec: None,
                last_spawn_rbus: None,
                last_start_wait: None,
                exec_res: Ok(ExecOutcome {
                    child_pid: 9,
                    exit_kind: supervisor::EXIT_CODE,
                    exit_code: 0,
                }),
                spawn_rbus_res: Ok(12),
                start_wait_res: Ok(ExecOutcome {
                    child_pid: 12,
                    exit_kind: supervisor::EXIT_CODE,
                    exit_code: 0,
                }),
                kill_res: Ok(()),
                poll_res: Ok(ChildStatus::Running),
                wait_res: Ok((supervisor::EXIT_CODE, 0)),
                services_res: Ok(ServiceEndpoints {
                    rbus_ep: 77,
                    mcp_pid: 6,
                    rbus_pid: 5,
                    vsock_pid: 7,
                    net_srv_pid: 10,
                    compositor_pid: 13,
                }),
            }
        }

        fn protected() -> ProtectedPids {
            ProtectedPids {
                supervisor_pid: 1,
                shell_pid: 4,
                blk_pid: Some(2),
                fat_blk_pid: Some(15),
                usb_blk_pid: Some(18),
                vfs_pid: Some(3),
                rbus_pid: Some(5),
                mcp_pid: Some(6),
                vsock_pid: Some(7),
                rng_pid: Some(8),
                net_drv_pid: Some(11),
                net_srv_pid: Some(10),
                compositor_pid: Some(13),
                input_drv_pids: [Some(14), Some(20), Some(21)],
                gpu_drv_pid: Some(19),
                audio_drv_pid: Some(16),
                llm_drv_pid: Some(17),
            }
        }
    }

    impl KernelControl for FakeKernel {
        fn info(&mut self) -> Result<[u64; 8], ControlError> {
            self.info
        }

        fn process(&mut self, slot: u64) -> Result<[u64; 8], ControlError> {
            if slot < 16 {
                self.process
            } else {
                Err(ControlError::Invalid)
            }
        }

        fn exec_vmo(&mut self, req: ExecRequest) -> Result<ExecOutcome, ControlError> {
            self.last_exec = Some(req);
            self.exec_res
        }

        fn spawn_rbus(&mut self, req: SpawnRBusRequest) -> Result<u64, ControlError> {
            self.last_spawn_rbus = Some(req);
            self.spawn_rbus_res
        }

        fn start_wait(&mut self, child_pid: u64, flags: u64) -> Result<ExecOutcome, ControlError> {
            self.last_start_wait = Some((child_pid, flags));
            self.start_wait_res
        }

        fn kill_child(&mut self, pid: u64) -> Result<(), ControlError> {
            if is_protected_pid(pid, &Self::protected()) {
                return Err(ControlError::Denied);
            }
            self.kill_res
        }

        fn poll_child(&mut self, pid: u64) -> Result<ChildStatus, ControlError> {
            if is_protected_pid(pid, &Self::protected()) {
                return Err(ControlError::Denied);
            }
            self.poll_res
        }

        fn wait_child(&mut self, pid: u64) -> Result<(u64, u64), ControlError> {
            if is_protected_pid(pid, &Self::protected()) {
                return Err(ControlError::Denied);
            }
            self.wait_res
        }

        fn services(&mut self) -> Result<ServiceEndpoints, ControlError> {
            self.services_res
        }
    }

    #[test]
    fn maps_info_process_services_and_exit_cleanly() {
        let mut kernel = FakeKernel::new();

        let info = handle([supervisor::INFO, 0, 0, 0, 0, 0, 0, 0], &mut kernel);
        assert!(info.shutdown.is_none());
        assert_eq!(info.reply, [supervisor::OK, 42, 900, 16, 2, 1, 3, 0]);

        let proc_reply = handle([supervisor::PROCESS, 1, 0, 0, 0, 0, 0, 0], &mut kernel);
        assert!(proc_reply.shutdown.is_none());
        let expected_proc = [supervisor::OK, 2, supervisor::STATE_RUNNING, 0, 0, 7, 1, 1];
        assert_eq!(proc_reply.reply, expected_proc);

        let svc_reply = handle([supervisor::GET_SERVICES, 0, 0, 0, 0, 0, 0, 0], &mut kernel);
        assert!(svc_reply.shutdown.is_none());
        assert_eq!(svc_reply.reply, [supervisor::OK, 77, 6, 5, 7, 10, 13, 0]);

        let exit = handle([supervisor::EXIT, 0, 0, 0, 0, 0, 0, 0], &mut kernel);
        assert_eq!(exit.shutdown, Some(ShutdownAction::Exit));
        assert_eq!(exit.reply, status(supervisor::OK));

        let poweroff = handle([supervisor::POWER_OFF, 0, 0, 0, 0, 0, 0, 0], &mut kernel);
        assert_eq!(poweroff.shutdown, Some(ShutdownAction::PowerOff));
        assert_eq!(poweroff.reply, status(supervisor::OK));

        let reboot = handle([supervisor::REBOOT, 0, 0, 0, 0, 0, 0, 0], &mut kernel);
        assert_eq!(reboot.shutdown, Some(ShutdownAction::Reboot));
        assert_eq!(reboot.reply, status(supervisor::OK));
    }

    #[test]
    fn dispatches_exec_kill_poll_and_wait_and_protects_system_pids() {
        let mut kernel = FakeKernel::new();
        let flags = supervisor::EXEC_FLAG_FOREGROUND
            | supervisor::EXEC_FLAG_CONSOLE
            | supervisor::EXEC_FLAG_VFS;

        let exec = handle(
            [supervisor::EXEC_VMO, 100, 4096, flags, 200, 14, 0, 0],
            &mut kernel,
        );
        assert!(exec.shutdown.is_none());
        assert_eq!(
            exec.reply,
            [supervisor::OK, 9, supervisor::EXIT_CODE, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            kernel.last_exec,
            Some(ExecRequest {
                elf_vmo: 100,
                elf_len: 4096,
                flags,
                arg_vmo: 200,
                arg_len: 14,
            })
        );

        // Protected PIDs (supervisor=1, blk=2, vfs=3, shell=4, rbus=5, mcp=6, vsock=7,
        // rng=8, net_srv=10, net_drv=11, compositor=13, input_drvs=14/20/21) are denied.
        for protected in [1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 13, 14, 20, 21] {
            assert_eq!(
                handle(
                    [supervisor::KILL_CHILD, protected, 0, 0, 0, 0, 0, 0],
                    &mut kernel
                )
                .reply,
                status(supervisor::DENIED)
            );
            assert_eq!(
                handle(
                    [supervisor::POLL_CHILD, protected, 0, 0, 0, 0, 0, 0],
                    &mut kernel
                )
                .reply,
                status(supervisor::DENIED)
            );
            assert_eq!(
                handle(
                    [supervisor::WAIT_CHILD, protected, 0, 0, 0, 0, 0, 0],
                    &mut kernel
                )
                .reply,
                status(supervisor::DENIED)
            );
        }

        // Non-system child PID 9: running poll, exited poll, wait, kill.
        assert_eq!(
            handle([supervisor::POLL_CHILD, 9, 0, 0, 0, 0, 0, 0], &mut kernel).reply,
            [supervisor::OK, supervisor::STATE_RUNNING, 0, 0, 0, 0, 0, 0]
        );
        kernel.poll_res = Ok(ChildStatus::Exited {
            kind: supervisor::EXIT_CODE,
            code: 7,
        });
        assert_eq!(
            handle([supervisor::POLL_CHILD, 9, 0, 0, 0, 0, 0, 0], &mut kernel).reply,
            [
                supervisor::OK,
                supervisor::STATE_EXITED,
                supervisor::EXIT_CODE,
                7,
                0,
                0,
                0,
                0
            ]
        );
        kernel.wait_res = Ok((supervisor::EXIT_KILLED, 0));
        assert_eq!(
            handle([supervisor::WAIT_CHILD, 9, 0, 0, 0, 0, 0, 0], &mut kernel).reply,
            [
                supervisor::OK,
                supervisor::STATE_EXITED,
                supervisor::EXIT_KILLED,
                0,
                0,
                0,
                0,
                0
            ]
        );
        assert_eq!(
            handle([supervisor::KILL_CHILD, 9, 0, 0, 0, 0, 0, 0], &mut kernel).reply,
            status(supervisor::OK)
        );

        // Zero-race SPAWN_RBUS + START_WAIT dispatch.
        let spawned = handle(
            [supervisor::SPAWN_RBUS, 300, 8192, 0, 301, 48, 0, 0],
            &mut kernel,
        );
        assert_eq!(spawned.reply, [supervisor::OK, 12, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            kernel.last_spawn_rbus,
            Some(SpawnRBusRequest {
                elf_vmo: 300,
                elf_len: 8192,
                arg_vmo: 301,
                arg_len: 48,
            })
        );
        let started = handle(
            [
                supervisor::START_WAIT,
                12,
                supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE,
                0,
                0,
                0,
                0,
                0,
            ],
            &mut kernel,
        );
        assert_eq!(
            started.reply,
            [supervisor::OK, 12, supervisor::EXIT_CODE, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            kernel.last_start_wait,
            Some((
                12,
                supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE
            ))
        );
    }

    #[test]
    fn rejects_malformed_requests_and_out_of_range_slots() {
        let mut kernel = FakeKernel::new();
        kernel.info = Err(ControlError::Failed);
        kernel.process = Ok([0; 8]);
        assert_eq!(
            handle([99, 0, 0, 0, 0, 0, 0, 0], &mut kernel),
            Response {
                reply: status(supervisor::INVALID),
                shutdown: None,
            }
        );
        assert_eq!(
            handle([supervisor::INFO, 1, 0, 0, 0, 0, 0, 0], &mut kernel),
            Response {
                reply: status(supervisor::INVALID),
                shutdown: None,
            }
        );
        assert_eq!(
            handle([supervisor::GET_SERVICES, 1, 0, 0, 0, 0, 0, 0], &mut kernel),
            Response {
                reply: status(supervisor::INVALID),
                shutdown: None,
            }
        );
        assert_eq!(
            handle([supervisor::INFO, 0, 0, 0, 0, 0, 0, 0], &mut kernel),
            Response {
                reply: status(supervisor::FAILED),
                shutdown: None,
            }
        );
        assert_eq!(
            handle([supervisor::PROCESS, 16, 0, 0, 0, 0, 0, 0], &mut kernel),
            Response {
                reply: status(supervisor::INVALID),
                shutdown: None,
            }
        );
        assert_eq!(
            handle(
                [
                    supervisor::EXEC_VMO,
                    1,
                    4096,
                    supervisor::EXEC_FLAG_CONSOLE,
                    0,
                    0,
                    0,
                    0
                ],
                &mut kernel
            ),
            Response {
                reply: status(supervisor::INVALID),
                shutdown: None,
            }
        );
        assert_eq!(
            handle([supervisor::INSTALL_OS, 0, 0, 0, 0, 0, 0, 0], &mut kernel),
            Response {
                reply: status(supervisor::FAILED),
                shutdown: None,
            }
        );
        assert_eq!(
            handle([supervisor::INSTALL_OS, 1, 0, 0, 0, 0, 0, 0], &mut kernel),
            Response {
                reply: status(supervisor::INVALID),
                shutdown: None,
            }
        );
    }

    #[test]
    fn live_ramdisk_takes_precedence_over_already_installed_physical_disks() {
        use rustic_sdk::abi::runtime;
        let mut probed = alloc::vec::Vec::new();
        let selected = select_primary_rootfs_driver(|driver_id| {
            probed.push(driver_id);
            match driver_id {
                runtime::RAMDISK_DRV => Some("live-ramdisk"),
                runtime::NVME_DRV => Some("installed-nvme"),
                _ => None,
            }
        });
        assert_eq!(selected, Some((runtime::RAMDISK_DRV, "live-ramdisk")));
        assert_eq!(
            probed,
            alloc::vec![runtime::RAMDISK_DRV],
            "physical disks must not be probed or claimed when a Live RAM disk is present"
        );
    }

    #[test]
    fn installed_boot_without_ramdisk_falls_through_to_disk_drivers() {
        use rustic_sdk::abi::runtime;
        let mut probed = alloc::vec::Vec::new();
        let selected = select_primary_rootfs_driver(|driver_id| {
            probed.push(driver_id);
            (driver_id == runtime::NVME_DRV).then_some("installed-nvme")
        });
        assert_eq!(selected, Some((runtime::NVME_DRV, "installed-nvme")));
        assert_eq!(
            probed,
            alloc::vec![
                runtime::RAMDISK_DRV,
                runtime::VIRTIO_BLK_DRV,
                runtime::NVME_DRV,
            ]
        );
    }
}
