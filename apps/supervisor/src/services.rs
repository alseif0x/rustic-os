// SPDX-License-Identifier: Apache-2.0
//! Guest lifecycle owner: brings up optional Ring-3 storage (`virtio-blk-drv` +
//! `vfs-srv`), spawns the interactive shell, serves control & `EXEC_VMO` requests,
//! manages background jobs, and tears down cleanly without leaking frames or handles.

use alloc::vec::Vec;

use crate::control::{
    self, ChildStatus, ControlError, ExecOutcome, ExecRequest, KernelControl, is_protected_pid,
};
use rustic_sdk::{
    Error,
    abi::{ipc, runtime as abi, supervisor},
    ipc::{Endpoint, Message},
    process, runtime,
    vfs::{VfsClient, VfsRights},
    vmo::{RIGHT_MAP, RIGHT_READ, Vmo},
};

const SHUTDOWN_GRACE_TICKS: u64 = 200;
const VFS_SHUTDOWN_GRACE_TICKS: u64 = 400;
const MAX_JOBS: usize = 12;

struct VfsStack {
    blk_pid: u64,
    vfs_pid: u64,
    client: VfsClient,
}

struct RuntimeControl<'a> {
    me: u64,
    shell_pid: u64,
    shell_channel_token: u64,
    vfs: &'a mut Option<VfsStack>,
    jobs: &'a mut Vec<u64>,
    shell_dead: bool,
}

impl RuntimeControl<'_> {
    fn is_protected(&self, pid: u64) -> bool {
        let blk = self.vfs.as_ref().map(|v| v.blk_pid);
        let vfs = self.vfs.as_ref().map(|v| v.vfs_pid);
        is_protected_pid(pid, self.me, self.shell_pid, blk, vfs)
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
                    // Yield so the child and VFS services make progress even if
                    // the shell channel already had an unread message.
                    let _ = runtime::clock();
                }
            }
        }
    }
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
        let foreground = req.flags & supervisor::EXEC_FLAG_FOREGROUND != 0;

        if want_console && !foreground {
            return Err(ControlError::Invalid);
        }
        if want_vfs && self.vfs.is_none() {
            return Err(ControlError::Failed);
        }
        if !foreground && self.jobs.len() >= MAX_JOBS {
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
        // ELF bytes are already loaded into the child's address space.
        drop(elf_vmo);

        // If an argument VMO was supplied, share it read-only/mappable to the dormant child
        // over a short-lived bootstrap channel and close both ends before `START`.
        let child_arg_vmo = if let Some(arg) = arg_vmo {
            let Ok(pair) = runtime::control([abi::CONNECT, self.me, child_pid, 0, 0, 0, 0, 0])
            else {
                kill_and_reap(child_pid);
                return Err(ControlError::Failed);
            };
            let (tmp_sup_ep, tmp_child_ep) = (pair[0], pair[1]);
            let tmp_endpoint = Endpoint::from_bootstrap(tmp_sup_ep);
            let shared = arg.share(&tmp_endpoint, RIGHT_READ | RIGHT_MAP);
            let _ = tmp_endpoint.close();
            let _ = runtime::control([abi::CLOSE_ENDPOINT, child_pid, tmp_child_ep, 0, 0, 0, 0, 0]);
            drop(arg);
            let Ok(child_handle) = shared else {
                kill_and_reap(child_pid);
                return Err(ControlError::Failed);
            };
            child_handle
        } else {
            0
        };

        // Optionally provision a dedicated VFS client channel for the child.
        let child_vfs_ep = if want_vfs {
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
            child_vfs_ep,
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
            self.jobs.push(child_pid);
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
        let Some(pos) = self.jobs.iter().position(|&job| job == pid) else {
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
        let Some(pos) = self.jobs.iter().position(|&job| job == pid) else {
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
        let Some(pos) = self.jobs.iter().position(|&job| job == pid) else {
            return Err(ControlError::Failed);
        };
        let result = self.wait_for_child(pid);
        self.jobs.swap_remove(pos);
        Ok(result)
    }
}

pub fn run() -> u64 {
    let Ok(me) = process::id() else {
        return 1;
    };

    // Attempt to bring up Ring-3 `virtio-blk-drv` + `vfs-srv`. If no modern VirtIO 1.0
    // disk is attached, cleanly tear down both services and fall back to `shell_vfs_ep = 0`.
    let mut vfs = start_vfs_stack(me);

    let Ok(spawned) = runtime::control([abi::SPAWN, abi::SHELL, 0, 0, 0, 0, 0, 0]) else {
        shutdown_vfs_stack(vfs);
        return 2;
    };
    let shell_pid = spawned[0];
    let Ok(pair) = runtime::control([abi::CONNECT, me, shell_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(shell_pid);
        shutdown_vfs_stack(vfs);
        return 3;
    };
    let (supervisor_token, shell_token) = (pair[0], pair[1]);
    let channel = Endpoint::from_bootstrap(supervisor_token);

    let shell_vfs_token = match vfs.as_mut() {
        Some(stack) => {
            match runtime::control([abi::CONNECT, stack.vfs_pid, shell_pid, 0, 0, 0, 0, 0]) {
                Ok(vfs_pair) => {
                    let (vfs_ep, shell_ep) = (vfs_pair[0], vfs_pair[1]);
                    if stack
                        .client
                        .add_client(vfs_ep, shell_pid, VfsRights::ALL, "/")
                        .is_ok()
                    {
                        shell_ep
                    } else {
                        let _ = runtime::control([
                            abi::CLOSE_ENDPOINT,
                            stack.vfs_pid,
                            vfs_ep,
                            0,
                            0,
                            0,
                            0,
                            0,
                        ]);
                        let _ = runtime::control([
                            abi::CLOSE_ENDPOINT,
                            shell_pid,
                            shell_ep,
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
        }
        None => 0,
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
        shutdown_vfs_stack(vfs);
        return 4;
    }

    let mut jobs = Vec::new();
    serve(me, shell_pid, &channel, &mut vfs, &mut jobs);
    shutdown(me, shell_pid, channel, vfs, jobs);
    0
}

fn start_vfs_stack(me: u64) -> Option<VfsStack> {
    let blk_pid = runtime::control([abi::SPAWN, abi::VIRTIO_BLK_DRV, 0, 0, 0, 0, 0, 0]).ok()?[0];
    let Ok(vfs_spawned) = runtime::control([abi::SPAWN, abi::VFS_SRV, 0, 0, 0, 0, 0, 0]) else {
        kill_and_reap(blk_pid);
        return None;
    };
    let vfs_pid = vfs_spawned[0];

    let Ok(blk_pair) = runtime::control([abi::CONNECT, vfs_pid, blk_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(vfs_pid);
        kill_and_reap(blk_pid);
        return None;
    };
    let (vfs_blk_ep, blk_srv_ep) = (blk_pair[0], blk_pair[1]);

    let Ok(sup_pair) = runtime::control([abi::CONNECT, me, vfs_pid, 0, 0, 0, 0, 0]) else {
        kill_and_reap(vfs_pid);
        kill_and_reap(blk_pid);
        return None;
    };
    let (sup_vfs_ep, vfs_sup_ep) = (sup_pair[0], sup_pair[1]);

    if runtime::control([abi::START, blk_pid, blk_srv_ep, 0, 0, 0, 0, 0]).is_err()
        || runtime::control([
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
        kill_and_reap(blk_pid);
        return None;
    }

    let Ok(mut client) = VfsClient::connect(sup_vfs_ep) else {
        kill_and_reap(vfs_pid);
        kill_and_reap(blk_pid);
        return None;
    };
    if client.statfs("/").is_err() {
        drop(client);
        kill_and_reap(vfs_pid);
        kill_and_reap(blk_pid);
        return None;
    }

    Some(VfsStack {
        blk_pid,
        vfs_pid,
        client,
    })
}

fn shutdown_vfs_stack(vfs: Option<VfsStack>) {
    let Some(VfsStack {
        blk_pid,
        vfs_pid,
        client,
    }) = vfs
    else {
        return;
    };
    // Dropping the primary bootstrap VFS client closes its endpoint, triggering `vfs-srv`
    // to sync `/`, send `OP_EXIT` to `virtio-blk-drv`, and exit cleanly.
    drop(client);
    reap_with_grace(vfs_pid, VFS_SHUTDOWN_GRACE_TICKS);
    reap_with_grace(blk_pid, VFS_SHUTDOWN_GRACE_TICKS);
}

fn serve(
    me: u64,
    shell_pid: u64,
    channel: &Endpoint,
    vfs: &mut Option<VfsStack>,
    jobs: &mut Vec<u64>,
) {
    loop {
        match channel.receive() {
            Ok(message) => {
                let mut shell_dead = false;
                let response = if message.sender() != shell_pid {
                    control::Response {
                        reply: control::status(supervisor::DENIED),
                        shutdown: false,
                    }
                } else if let Ok(words) = abi::decode(message.payload()) {
                    if !supervisor::validate_request(words) {
                        if words[0] == supervisor::EXEC_VMO {
                            // Close any VMO handles passed in a malformed EXEC_VMO frame.
                            if words[1] != 0 {
                                let _ = Vmo::from_handle(words[1]).close();
                            }
                            if words[4] != 0 {
                                let _ = Vmo::from_handle(words[4]).close();
                            }
                        }
                        control::Response {
                            reply: control::status(supervisor::INVALID),
                            shutdown: false,
                        }
                    } else {
                        let mut ctrl = RuntimeControl {
                            me,
                            shell_pid,
                            shell_channel_token: channel.token(),
                            vfs,
                            jobs,
                            shell_dead: false,
                        };
                        let resp = control::handle(words, &mut ctrl);
                        shell_dead = ctrl.shell_dead;
                        resp
                    }
                } else {
                    control::Response {
                        reply: control::status(supervisor::INVALID),
                        shutdown: false,
                    }
                };
                if shell_dead {
                    break;
                }
                let encoded = abi::encode(response.reply);
                if let Ok(reply) = Message::new(message.correlation(), &encoded) {
                    let _ = channel.send(&reply);
                }
                if response.shutdown {
                    break;
                }
            }
            Err(Error::Ipc(ipc::Error::WouldBlock)) => {
                if try_reap(shell_pid) {
                    break;
                }
                if matches!(
                    runtime::wait_set(&[channel.token()], 20),
                    Err(abi::Error::Closed)
                ) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

fn shutdown(me: u64, shell_pid: u64, channel: Endpoint, vfs: Option<VfsStack>, mut jobs: Vec<u64>) {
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

    // Reap all remaining background jobs before flushing and stopping VFS.
    for pid in jobs.drain(..) {
        kill_and_reap(pid);
    }

    shutdown_vfs_stack(vfs);
    reap_remaining(me);
    let _ = runtime::control([abi::SHUTDOWN, 0, 0, 0, 0, 0, 0, 0]);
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
