// SPDX-License-Identifier: Apache-2.0
//! Pure supervisor IPC request validation, PID protection policy, and dispatch,
//! testable on host.
use rustic_sdk::abi::supervisor;

/// Outcome of handling one authenticated shell IPC request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response {
    pub reply: [u64; 8],
    pub shutdown: bool,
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

/// Result of launching a disk-loaded ELF via [`KernelControl::exec_vmo`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecOutcome {
    pub child_pid: u64,
    pub exit_kind: u64,
    pub exit_code: u64,
}

/// Completion state returned by [`KernelControl::poll_child`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildStatus {
    Running,
    Exited { kind: u64, code: u64 },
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
    fn kill_child(&mut self, pid: u64) -> Result<(), ControlError>;
    fn poll_child(&mut self, pid: u64) -> Result<ChildStatus, ControlError>;
    fn wait_child(&mut self, pid: u64) -> Result<(u64, u64), ControlError>;
}

/// Returns `true` when `pid` refers to a protected core system service that the
/// shell may not kill, poll, or wait on.
pub const fn is_protected_pid(
    pid: u64,
    supervisor_pid: u64,
    shell_pid: u64,
    blk_pid: Option<u64>,
    vfs_pid: Option<u64>,
) -> bool {
    if pid == 0 || pid == supervisor_pid || pid == shell_pid {
        return true;
    }
    if let Some(blk) = blk_pid
        && pid == blk
    {
        return true;
    }
    if let Some(vfs) = vfs_pid
        && pid == vfs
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
            shutdown: false,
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
                shutdown: false,
            },
            Err(err) => Response {
                reply: error_status(err),
                shutdown: false,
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
                shutdown: false,
            },
            Err(err) => Response {
                reply: error_status(err),
                shutdown: false,
            },
        },
        supervisor::EXIT => Response {
            reply: status(supervisor::OK),
            shutdown: true,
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
                    shutdown: false,
                },
                Err(err) => Response {
                    reply: error_status(err),
                    shutdown: false,
                },
            }
        }
        supervisor::KILL_CHILD => match kernel.kill_child(words[1]) {
            Ok(()) => Response {
                reply: status(supervisor::OK),
                shutdown: false,
            },
            Err(err) => Response {
                reply: error_status(err),
                shutdown: false,
            },
        },
        supervisor::POLL_CHILD => match kernel.poll_child(words[1]) {
            Ok(ChildStatus::Running) => Response {
                reply: [supervisor::OK, supervisor::STATE_RUNNING, 0, 0, 0, 0, 0, 0],
                shutdown: false,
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
                shutdown: false,
            },
            Err(err) => Response {
                reply: error_status(err),
                shutdown: false,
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
                shutdown: false,
            },
            Err(err) => Response {
                reply: error_status(err),
                shutdown: false,
            },
        },
        _ => Response {
            reply: status(supervisor::INVALID),
            shutdown: false,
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
        exec_res: Result<ExecOutcome, ControlError>,
        kill_res: Result<(), ControlError>,
        poll_res: Result<ChildStatus, ControlError>,
        wait_res: Result<(u64, u64), ControlError>,
    }

    impl FakeKernel {
        fn new() -> Self {
            Self {
                info: Ok([1, 42, 900, 16, 2, 1, 0, 3]),
                process: Ok([2, supervisor::STATE_RUNNING, 0, 0, 7, 1, 1, 0]),
                last_exec: None,
                exec_res: Ok(ExecOutcome {
                    child_pid: 9,
                    exit_kind: supervisor::EXIT_CODE,
                    exit_code: 0,
                }),
                kill_res: Ok(()),
                poll_res: Ok(ChildStatus::Running),
                wait_res: Ok((supervisor::EXIT_CODE, 0)),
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

        fn kill_child(&mut self, pid: u64) -> Result<(), ControlError> {
            if is_protected_pid(pid, 1, 4, Some(2), Some(3)) {
                return Err(ControlError::Denied);
            }
            self.kill_res
        }

        fn poll_child(&mut self, pid: u64) -> Result<ChildStatus, ControlError> {
            if is_protected_pid(pid, 1, 4, Some(2), Some(3)) {
                return Err(ControlError::Denied);
            }
            self.poll_res
        }

        fn wait_child(&mut self, pid: u64) -> Result<(u64, u64), ControlError> {
            if is_protected_pid(pid, 1, 4, Some(2), Some(3)) {
                return Err(ControlError::Denied);
            }
            self.wait_res
        }
    }

    #[test]
    fn maps_info_process_and_exit_cleanly() {
        let mut kernel = FakeKernel::new();

        let info = handle([supervisor::INFO, 0, 0, 0, 0, 0, 0, 0], &mut kernel);
        assert!(!info.shutdown);
        assert_eq!(info.reply, [supervisor::OK, 42, 900, 16, 2, 1, 3, 0]);

        let proc_reply = handle([supervisor::PROCESS, 1, 0, 0, 0, 0, 0, 0], &mut kernel);
        assert!(!proc_reply.shutdown);
        let expected_proc = [supervisor::OK, 2, supervisor::STATE_RUNNING, 0, 0, 7, 1, 1];
        assert_eq!(proc_reply.reply, expected_proc);

        let exit = handle([supervisor::EXIT, 0, 0, 0, 0, 0, 0, 0], &mut kernel);
        assert!(exit.shutdown);
        assert_eq!(exit.reply, status(supervisor::OK));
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
        assert!(!exec.shutdown);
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

        // Protected PIDs (supervisor=1, blk=2, vfs=3, shell=4) are denied.
        for protected in [1, 2, 3, 4] {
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
                shutdown: false,
            }
        );
        assert_eq!(
            handle([supervisor::INFO, 1, 0, 0, 0, 0, 0, 0], &mut kernel),
            Response {
                reply: status(supervisor::INVALID),
                shutdown: false,
            }
        );
        assert_eq!(
            handle([supervisor::INFO, 0, 0, 0, 0, 0, 0, 0], &mut kernel),
            Response {
                reply: status(supervisor::FAILED),
                shutdown: false,
            }
        );
        assert_eq!(
            handle([supervisor::PROCESS, 16, 0, 0, 0, 0, 0, 0], &mut kernel),
            Response {
                reply: status(supervisor::INVALID),
                shutdown: false,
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
                shutdown: false,
            }
        );
    }
}
