// SPDX-License-Identifier: Apache-2.0
//! RusticOS v2 interactive shell composition root.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod agent_cmds;
pub mod approval_cmds;
pub mod audio_cmds;
pub mod audit_cmds;
pub mod bt_cmds;
pub mod commands;
pub mod compat_cmds;
pub mod continuum_cmds;
pub mod diag_cmds;
pub mod fs_cmds;
pub mod intent_cmds;
pub mod io;
pub mod ios_cmds;
pub mod jobs;
pub mod linux_cmds;
pub mod m19_cmds;
pub mod m21_cmds;
pub mod m22_cmds;
pub mod m4_cmds;
pub mod m58_cmds;
pub mod m5_cmds;
pub(crate) mod m5_grants;
pub mod m61_cmds;
pub mod m63_cmds;
pub mod mobile_cmds;
pub mod ota_cmds;
pub mod parser;
pub mod ping_cmd;
pub mod rbus_cmds;
pub mod run_cmds;
pub mod ssh_cmds;
pub mod tpm_cmds;
pub mod ui_a11y_cmds;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod session {
    use alloc::{string::String, vec::Vec};
    use core::fmt::Write;
    use rustic_sdk::{
        Error as SdkError,
        abi::{ipc as ipc_abi, runtime as runtime_abi, supervisor},
        ipc::Endpoint,
        rbus::{
            AuditEntry, CallRequest, CallResponse, GrantId, GrantIssuePayload, GrantRecord,
            RBusClient, RBusError, ServiceDesc, SubjectId,
        },
        rpc::Rpc,
        runtime,
        vfs::{DiffEntry, DirEntry, FsStats, SnapshotInfo, Stat, VfsClient, VfsError},
        vmo::{self, Vmo},
    };

    use crate::{
        commands::{
            self, ChildStatus, ClientError, ExecOutcome, ServiceInfo, ShellState, SupervisorClient,
        },
        fs_cmds::{ExecVmoBundle, ShellVfs},
        io::{self, LineEditor, LineEvent, PromptEvent, PromptLineReader, SerialConsole},
        m22_cmds,
        rbus_cmds::ShellRBus,
    };

    const BANNER: &str = "RusticOS v2 shell\nType 'help' for commands.\n";
    const PROMPT: &str = "rustic> ";

    struct RpcSupervisor {
        rpc: Rpc,
    }

    impl RpcSupervisor {
        fn words_blocking(&mut self, words: [u64; 8]) -> Result<[u64; 8], ClientError> {
            let encoded = runtime_abi::encode(words);
            loop {
                match self.rpc.begin(&encoded) {
                    Ok(()) => break,
                    Err(SdkError::Ipc(ipc_abi::Error::WouldBlock)) => {
                        runtime::wait_set(&[self.rpc.endpoint.token()], 50)
                            .map_err(|_| ClientError)?;
                    }
                    Err(_) => return Err(ClientError),
                }
            }
            loop {
                match self.rpc.poll() {
                    Ok(Some(reply)) => {
                        return runtime_abi::decode(reply.payload()).map_err(|_| ClientError);
                    }
                    Ok(None) => {
                        runtime::wait_set(&[self.rpc.endpoint.token()], 50)
                            .map_err(|_| ClientError)?;
                    }
                    Err(_) => return Err(ClientError),
                }
            }
        }

        fn close(self) {
            let _ = self.rpc.endpoint.close();
        }
    }

    impl SupervisorClient for RpcSupervisor {
        fn info(&mut self) -> Result<[u64; 8], ClientError> {
            let reply = self
                .rpc
                .words([supervisor::INFO, 0, 0, 0, 0, 0, 0, 0])
                .map_err(|_| ClientError)?;
            if reply[0] == supervisor::OK {
                Ok(reply)
            } else {
                Err(ClientError)
            }
        }

        fn process(&mut self, slot: u64) -> Result<[u64; 8], ClientError> {
            let reply = self
                .rpc
                .words([supervisor::PROCESS, slot, 0, 0, 0, 0, 0, 0])
                .map_err(|_| ClientError)?;
            if reply[0] == supervisor::OK {
                Ok(reply)
            } else {
                Err(ClientError)
            }
        }

        fn request_exit(&mut self) -> Result<(), ClientError> {
            let reply = self
                .rpc
                .words([supervisor::EXIT, 0, 0, 0, 0, 0, 0, 0])
                .map_err(|_| ClientError)?;
            if reply[0] == supervisor::OK {
                Ok(())
            } else {
                Err(ClientError)
            }
        }

        fn request_power_off(&mut self) -> Result<(), ClientError> {
            let reply = self
                .rpc
                .words([supervisor::POWER_OFF, 0, 0, 0, 0, 0, 0, 0])
                .map_err(|_| ClientError)?;
            if reply[0] == supervisor::OK {
                Ok(())
            } else {
                Err(ClientError)
            }
        }

        fn request_reboot(&mut self) -> Result<(), ClientError> {
            let reply = self
                .rpc
                .words([supervisor::REBOOT, 0, 0, 0, 0, 0, 0, 0])
                .map_err(|_| ClientError)?;
            if reply[0] == supervisor::OK {
                Ok(())
            } else {
                Err(ClientError)
            }
        }

        fn install_os(&mut self) -> Result<[u64; 8], ClientError> {
            let reply = self.words_blocking([supervisor::INSTALL_OS, 0, 0, 0, 0, 0, 0, 0])?;
            if reply[0] == supervisor::OK {
                Ok(reply)
            } else {
                Err(ClientError)
            }
        }

        fn exec_vmo(
            &mut self,
            bundle: ExecVmoBundle,
            flags: u64,
        ) -> Result<ExecOutcome, ClientError> {
            let request = [
                supervisor::EXEC_VMO,
                bundle.elf_vmo,
                bundle.elf_len as u64,
                flags,
                bundle.arg_vmo,
                bundle.arg_len as u64,
                0,
                0,
            ];
            let reply = if flags & supervisor::EXEC_FLAG_FOREGROUND != 0 {
                self.words_blocking(request)?
            } else {
                self.rpc.words(request).map_err(|_| ClientError)?
            };
            if reply[0] == supervisor::OK {
                Ok(ExecOutcome {
                    pid: reply[1],
                    exit_kind: reply[2],
                    exit_code: reply[3],
                })
            } else {
                Err(ClientError)
            }
        }

        fn spawn_rbus(&mut self, bundle: ExecVmoBundle) -> Result<u64, ClientError> {
            let reply = self
                .rpc
                .words([
                    supervisor::SPAWN_RBUS,
                    bundle.elf_vmo,
                    bundle.elf_len as u64,
                    0,
                    bundle.arg_vmo,
                    bundle.arg_len as u64,
                    0,
                    0,
                ])
                .map_err(|_| ClientError)?;
            if reply[0] == supervisor::OK && reply[1] != 0 {
                Ok(reply[1])
            } else {
                Err(ClientError)
            }
        }

        fn start_wait(&mut self, pid: u64, flags: u64) -> Result<ExecOutcome, ClientError> {
            let request = [supervisor::START_WAIT, pid, flags, 0, 0, 0, 0, 0];
            let reply = if flags & supervisor::EXEC_FLAG_FOREGROUND != 0 {
                self.words_blocking(request)?
            } else {
                self.rpc.words(request).map_err(|_| ClientError)?
            };
            if reply[0] == supervisor::OK {
                Ok(ExecOutcome {
                    pid: reply[1],
                    exit_kind: reply[2],
                    exit_code: reply[3],
                })
            } else {
                Err(ClientError)
            }
        }

        fn kill_child(&mut self, pid: u64) -> Result<(), ClientError> {
            let reply = self
                .rpc
                .words([supervisor::KILL_CHILD, pid, 0, 0, 0, 0, 0, 0])
                .map_err(|_| ClientError)?;
            if reply[0] == supervisor::OK {
                Ok(())
            } else {
                Err(ClientError)
            }
        }

        fn poll_child(&mut self, pid: u64) -> Result<ChildStatus, ClientError> {
            let reply = self
                .rpc
                .words([supervisor::POLL_CHILD, pid, 0, 0, 0, 0, 0, 0])
                .map_err(|_| ClientError)?;
            if reply[0] != supervisor::OK {
                return Err(ClientError);
            }
            if reply[1] == supervisor::STATE_EXITED {
                Ok(ChildStatus::Exited {
                    exit_kind: reply[2],
                    exit_code: reply[3],
                })
            } else {
                Ok(ChildStatus::Running)
            }
        }

        fn wait_child(&mut self, pid: u64) -> Result<(u64, u64), ClientError> {
            let reply = self.words_blocking([supervisor::WAIT_CHILD, pid, 0, 0, 0, 0, 0, 0])?;
            if reply[0] == supervisor::OK {
                Ok((reply[2], reply[3]))
            } else {
                Err(ClientError)
            }
        }

        fn services(&mut self) -> Result<ServiceInfo, ClientError> {
            let reply = self
                .rpc
                .words([supervisor::GET_SERVICES, 0, 0, 0, 0, 0, 0, 0])
                .map_err(|_| ClientError)?;
            if reply[0] != supervisor::OK {
                return Err(ClientError);
            }
            Ok(ServiceInfo {
                rbus_ep: reply[1],
                mcp_pid: reply[2],
                rbus_pid: reply[3],
                vsock_pid: reply[4],
                net_srv_pid: reply[5],
                compositor_pid: reply[6],
            })
        }

        fn monotonic_ns(&self) -> u64 {
            rustic_sdk::time::monotonic_ns()
        }

        fn wall_ns(&self) -> u64 {
            rustic_sdk::time::wall_ns()
        }
    }

    struct GuestVfs {
        client: Option<VfsClient>,
        supervisor_ep_token: u64,
    }

    impl GuestVfs {
        fn new(vfs_ep: u64, supervisor_ep_token: u64) -> Self {
            let client = if vfs_ep != 0 {
                VfsClient::connect(vfs_ep).ok()
            } else {
                None
            };
            Self {
                client,
                supervisor_ep_token,
            }
        }

        fn client_mut(&mut self) -> Result<&mut VfsClient, VfsError> {
            self.client.as_mut().ok_or(VfsError::Unsupported)
        }
    }

    impl ShellVfs for GuestVfs {
        fn available(&self) -> bool {
            self.client.is_some()
        }

        fn read_to_vec(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
            self.client_mut()?.read_to_vec(path)
        }

        fn write_all(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError> {
            self.client_mut()?.write_all(path, data, append)
        }

        fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
            self.client_mut()?.stat(path)
        }

        fn lstat(&mut self, path: &str) -> Result<Stat, VfsError> {
            self.client_mut()?.lstat(path)
        }

        fn symlink(&mut self, link_path: &str, target: &str) -> Result<u64, VfsError> {
            self.client_mut()?.symlink(link_path, target)
        }

        fn readlink(&mut self, path: &str) -> Result<String, VfsError> {
            self.client_mut()?.readlink(path)
        }

        fn hardlink(
            &mut self,
            existing_path: &str,
            new_path: &str,
        ) -> Result<(u64, u32), VfsError> {
            self.client_mut()?.hardlink(existing_path, new_path)
        }

        fn trim(&mut self, path: &str) -> Result<u64, VfsError> {
            self.client_mut()?.trim(path)
        }

        fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
            self.client_mut()?.readdir(path)
        }

        fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
            self.client_mut()?.mkdir(path)
        }

        fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
            self.client_mut()?.unlink(path)
        }

        fn rmdir(&mut self, path: &str) -> Result<(), VfsError> {
            self.client_mut()?.rmdir(path)
        }

        fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
            self.client_mut()?.rename(old, new)
        }

        fn sync_path(&mut self, path: &str) -> Result<(), VfsError> {
            self.client_mut()?.sync_path(path)
        }

        fn statfs(&mut self, path: &str) -> Result<FsStats, VfsError> {
            self.client_mut()?.statfs(path)
        }

        fn snap_create(&mut self, path: &str, name: &str) -> Result<(u64, u64), VfsError> {
            self.client_mut()?.snap_create(path, name)
        }

        fn snap_list(&mut self, path: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
            self.client_mut()?.snap_list(path)
        }

        fn snap_rollback(&mut self, path: &str, name: &str) -> Result<(), VfsError> {
            self.client_mut()?.snap_rollback(path, name)
        }

        fn snap_delete(&mut self, path: &str, name: &str) -> Result<(), VfsError> {
            self.client_mut()?.snap_delete(path, name)
        }

        fn snap_diff(
            &mut self,
            path: &str,
            from: Option<&str>,
            to: Option<&str>,
        ) -> Result<Vec<DiffEntry>, VfsError> {
            self.client_mut()?.snap_diff(path, from, to)
        }

        fn prepare_exec_vmos(
            &mut self,
            elf_path: &str,
            arg: Option<&[u8]>,
        ) -> Result<ExecVmoBundle, VfsError> {
            let sup_token = self.supervisor_ep_token;
            let (elf_vmo, elf_len) = self.client_mut()?.read_into_vmo(elf_path)?;

            // Allocate and populate any argument VMO before sharing anything with supervisor
            // so allocation/mapping failures leave zero handles in supervisor.
            let (arg_vmo_opt, arg_len) = match arg {
                Some(bytes) if !bytes.is_empty() => {
                    let pages = (bytes.len() as u64).div_ceil(vmo::PAGE_SIZE);
                    let arg_vmo = Vmo::create(pages).map_err(|_| VfsError::NoSpace)?;
                    let mut mapping = arg_vmo.map(true).map_err(|_| VfsError::Io)?;
                    let dst = mapping.as_mut_slice().ok_or(VfsError::Io)?;
                    dst[..bytes.len()].copy_from_slice(bytes);
                    mapping.unmap().map_err(|_| VfsError::Io)?;
                    (Some(arg_vmo), bytes.len())
                }
                _ => (None, 0),
            };

            let sup_ep = Endpoint::from_bootstrap(sup_token);
            let peer_elf_vmo = elf_vmo
                .share(&sup_ep, vmo::RIGHT_READ | vmo::RIGHT_MAP)
                .map_err(|_| VfsError::Io)?;
            let peer_arg_vmo = match arg_vmo_opt {
                Some(arg_vmo) => {
                    let shared = arg_vmo
                        .share(
                            &sup_ep,
                            vmo::RIGHT_READ | vmo::RIGHT_MAP | vmo::RIGHT_TRANSFER,
                        )
                        .map_err(|_| VfsError::Io)?;
                    let _ = arg_vmo.close();
                    shared
                }
                None => 0,
            };
            let _ = elf_vmo.close();

            Ok(ExecVmoBundle {
                elf_vmo: peer_elf_vmo,
                elf_len,
                arg_vmo: peer_arg_vmo,
                arg_len,
            })
        }
    }

    struct GuestRBus {
        client: Option<RBusClient>,
        mcp_pid: u64,
    }

    impl GuestRBus {
        fn new(rbus_ep: u64, mcp_pid: u64) -> Self {
            let client = if rbus_ep != 0 {
                RBusClient::connect(rbus_ep).ok()
            } else {
                None
            };
            Self { client, mcp_pid }
        }

        fn client_mut(&mut self) -> Result<&mut RBusClient, RBusError> {
            self.client.as_mut().ok_or(RBusError::Unsupported)
        }
    }

    impl ShellRBus for GuestRBus {
        fn available(&self) -> bool {
            self.client.is_some()
        }

        fn mcp_pid(&self) -> u64 {
            self.mcp_pid
        }

        fn clock_ticks(&self) -> u64 {
            runtime::clock()
        }

        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            self.client_mut()?.list()
        }

        fn describe(&mut self, service: &str) -> Result<ServiceDesc, RBusError> {
            self.client_mut()?.describe(service)
        }

        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.client_mut()?.call(req)
        }

        fn grant_issue(&mut self, payload: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            self.client_mut()?.grant_issue(payload)
        }

        fn grant_revoke(&mut self, id: GrantId) -> Result<(), RBusError> {
            self.client_mut()?.grant_revoke(id)
        }

        fn revoke_subject(&mut self, subject: SubjectId) -> Result<u64, RBusError> {
            self.client_mut()?.revoke_subject(subject)
        }

        fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            self.client_mut()?.grant_list()
        }

        fn audit_tail(&mut self, max_entries: usize) -> Result<Vec<AuditEntry>, RBusError> {
            self.client_mut()?.audit_tail(max_entries)
        }
    }

    fn read_serial_prompt(
        console: &mut SerialConsole,
        prev_cr: &mut bool,
        echo: bool,
    ) -> Option<String> {
        let mut reader = PromptLineReader::new(echo, *prev_cr);
        loop {
            let byte = console.read_byte()?;
            match reader.feed(byte) {
                PromptEvent::Ignore => {}
                PromptEvent::Echo(ch) => console.write_bytes(&[ch]),
                PromptEvent::Backspace => console.write_bytes(b"\x08 \x08"),
                PromptEvent::Submit => {
                    console.write_bytes(b"\r\n");
                    *prev_cr = reader.prev_cr();
                    return Some(reader.into_string());
                }
            }
        }
    }

    fn sleep_ms(delay_ms: u64) {
        let mut remaining = delay_ms.saturating_mul(rustic_sdk::time::NANOS_PER_MILLI);
        if remaining == 0 {
            return;
        }
        let dummy = core::sync::atomic::AtomicU32::new(0);
        let max_slice = rustic_sdk::time::abi::MAX_WAIT_TIMEOUT_NS;
        while remaining > 0 {
            let chunk = remaining.min(max_slice);
            let _ = rustic_sdk::thread::futex_wait(&dummy, 0, chunk);
            remaining -= chunk;
        }
    }

    fn authenticate_serial_console(
        console: &mut SerialConsole,
        rbus: &mut GuestRBus,
        prev_cr: &mut bool,
    ) -> bool {
        let mut consecutive_failures: u32 = 0;
        loop {
            console.write_bytes(b"RusticOS login: ");
            let Some(raw_user) = read_serial_prompt(console, prev_cr, true) else {
                return false;
            };
            let user = raw_user.trim();
            if user.is_empty() {
                continue;
            }
            console.write_bytes(b"Password: ");
            let Some(pass) = read_serial_prompt(console, prev_cr, false) else {
                return false;
            };
            match m22_cmds::verify_serial_credentials(rbus, user, &pass) {
                Ok((authed_user, role)) if role == "admin" => {
                    let _ = writeln!(console, "Authenticated as {authed_user} ({role}).");
                    return true;
                }
                Ok(_) | Err("admin_required") => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    sleep_ms(m22_cmds::serial_login_backoff_ms(consecutive_failures));
                    console.write_bytes(
                        b"Access denied: serial console requires administrator privileges\r\n",
                    );
                }
                Err(_) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    sleep_ms(m22_cmds::serial_login_backoff_ms(consecutive_failures));
                    console.write_bytes(b"Login incorrect\r\n");
                }
            }
        }
    }

    pub fn run(control: u64, supervisor_pid: u64, vfs_ep: u64) -> u64 {
        let mut console = SerialConsole::new();
        let mut sup = RpcSupervisor {
            rpc: Rpc::new(control, supervisor_pid),
        };
        let mut vfs = GuestVfs::new(vfs_ep, control);
        let svc = sup.services().unwrap_or_default();
        let mut rbus = GuestRBus::new(svc.rbus_ep, svc.mcp_pid);
        let mut state = ShellState::new();
        let mut editor = LineEditor::new();
        if m22_cmds::serial_login_required(&mut vfs) {
            let mut prev_cr = false;
            if !authenticate_serial_console(&mut console, &mut rbus, &mut prev_cr) {
                drop(rbus);
                drop(vfs);
                sup.close();
                return 1;
            }
            editor.set_prev_cr(prev_cr);
        }
        let _ = write!(console, "{BANNER}{PROMPT}");

        loop {
            let Some(byte) = console.read_byte() else {
                drop(rbus);
                drop(vfs);
                sup.close();
                return 1;
            };
            match editor.feed(byte) {
                LineEvent::Ignore => {}
                LineEvent::Echo(ch) => console.write_bytes(&[ch]),
                LineEvent::Backspace => console.write_bytes(b"\x08 \x08"),
                LineEvent::Redraw => {
                    let seq = io::format_redraw(PROMPT, editor.as_str(), editor.cursor());
                    console.write_bytes(seq.as_bytes());
                }
                LineEvent::Submit => {
                    console.write_bytes(b"\r\n");
                    let result = {
                        let history = editor.history();
                        commands::execute_line(
                            editor.as_str(),
                            &mut state,
                            &history,
                            &mut sup,
                            &mut vfs,
                            &mut rbus,
                        )
                    };
                    editor.clear();
                    if !result.output.is_empty() {
                        let text = String::from_utf8_lossy(&result.output);
                        let _ = write!(console, "{text}");
                        if !text.ends_with('\n') {
                            let _ = writeln!(console);
                        }
                    }
                    if result.should_exit {
                        drop(rbus);
                        drop(vfs);
                        sup.close();
                        return 0;
                    }
                    let _ = write!(console, "{PROMPT}");
                }
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use session::run;
