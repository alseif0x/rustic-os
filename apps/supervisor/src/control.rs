// SPDX-License-Identifier: Apache-2.0
//! Pure supervisor IPC request validation and dispatch, testable on host.
use rustic_sdk::abi::supervisor;

/// Outcome of handling one authenticated shell IPC request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response {
    pub reply: [u64; 8],
    pub shutdown: bool,
}

/// Failure returned by a kernel control query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlError;

/// Kernel control queries needed to answer shell requests.
pub trait KernelControl {
    fn info(&mut self) -> Result<[u64; 8], ControlError>;
    fn process(&mut self, slot: u64) -> Result<[u64; 8], ControlError>;
}

pub const fn status(code: u64) -> [u64; 8] {
    [code, 0, 0, 0, 0, 0, 0, 0]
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
            Err(ControlError) => Response {
                reply: status(supervisor::FAILED),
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
            Err(ControlError) => Response {
                reply: status(supervisor::INVALID),
                shutdown: false,
            },
        },
        supervisor::EXIT => Response {
            reply: status(supervisor::OK),
            shutdown: true,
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
    }

    impl KernelControl for FakeKernel {
        fn info(&mut self) -> Result<[u64; 8], ControlError> {
            self.info
        }

        fn process(&mut self, slot: u64) -> Result<[u64; 8], ControlError> {
            if slot < 16 {
                self.process
            } else {
                Err(ControlError)
            }
        }
    }

    #[test]
    fn maps_info_process_and_exit_cleanly() {
        let mut kernel = FakeKernel {
            info: Ok([1, 42, 900, 16, 2, 1, 0, 3]),
            process: Ok([2, supervisor::STATE_RUNNING, 0, 0, 7, 1, 1, 0]),
        };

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
    fn rejects_malformed_requests_and_out_of_range_slots() {
        let mut kernel = FakeKernel {
            info: Err(ControlError),
            process: Ok([0; 8]),
        };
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
    }
}
