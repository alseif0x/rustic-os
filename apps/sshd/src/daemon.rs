// SPDX-License-Identifier: Apache-2.0
//! Standalone Ring-3 OpenSSH daemon event loop (`net.tcp_*` on `service:net_listen`,
//! host key persistence, live `ssh.list_keys` + `session.verify_admin` auth,
//! up to 4 concurrent SSHv2 sessions, `exec` + interactive `shell`, and runtime telemetry).
#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::{ed25519_public_from_seed, sha256};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_ssh::{
    PtyInfo, SshAuthBackend, SshEvent, SshServerSession, ed25519_fingerprint,
    parse_authorized_key_line,
};

use crate::exec::{ExecContext, execute_command_line};

/// Default TCP listening port for `sshd`.
pub const DEFAULT_SSH_PORT: u16 = 22;
/// Persistent 64-hex-char Ed25519 host key seed path on `RusticFS`.
pub const HOST_KEY_PATH: &str = "/etc/ssh/host_ed25519.key";
/// Maximum simultaneous SSH client sessions served by `sshd`.
pub const MAX_CONCURRENT_SESSIONS: usize = 4;
/// Maximum outbound TCP payload bytes sent per `net.tcp_io` call (fits inside 32 KiB RBus request).
pub const MAX_TCP_TX_CHUNK: usize = 16_384;
/// Maximum inbound TCP bytes pulled per `net.tcp_io` call.
pub const MAX_TCP_RX_CHUNK: u64 = 4096;
/// Poll `ssh.status` at most once every 10 seconds (`1_000` ticks at 100 Hz) to observe
/// graceful `enabled=false` shutdown without spamming the RBus audit log or burning idle CPU.
pub const STATUS_POLL_INTERVAL: u64 = 1_000;
/// Alias expressing the 10-second monotonic tick throttle (`1000` ticks at 100 Hz).
pub const STATUS_POLL_INTERVAL_TICKS: u64 = 1_000;

const EXEC_CLOSE_LINGER_TICKS: u64 = 50;
const MAX_SHELL_LINE_BYTES: usize = 1024;
const SHELL_PROMPT: &str = "rustic-ssh> ";

const NET_LISTEN_RESOURCE: &str = "service:net_listen";
const SSH_RESOURCE: &str = "service:ssh";
const SESSION_RESOURCE: &str = "service:session";

const TCP_STATE_CLOSE_WAIT: u64 = 1;
const TCP_STATE_FIN_WAIT: u64 = 2;
const TCP_STATE_CLOSED: u64 = 3;

/// Abstract `RBus` + monotonic clock transport used by `sshd` (Ring-3 IPC in guest, mock in host tests).
pub trait SshBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;

    fn is_closed(&self) -> bool {
        false
    }

    fn clock_ticks(&self) -> u64;

    fn my_pid(&self) -> u64;

    fn entropy_hint(&self) -> u64 {
        0
    }

    fn sleep_tick(&mut self);
}

/// Outcome of one [`SshDaemon::step`] poll cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaemonStep {
    Active,
    Idle,
    StopRequested,
}

#[derive(Clone, Debug)]
struct ShellChannel {
    channel_id: u32,
    pty: Option<PtyInfo>,
    ctx: ExecContext,
    line_buf: Vec<u8>,
    last_was_cr: bool,
}

struct ActiveConn {
    conn_id: u32,
    session: SshServerSession,
    authorized_keys: Vec<[u8; 32]>,
    pending_tx: Vec<u8>,
    shells: Vec<ShellChannel>,
    last_reported_failed_auths: u32,
    had_channel_activity: bool,
    exec_done_tick: Option<u64>,
    closing_after_tx: bool,
    close_write_sent: bool,
}

impl ActiveConn {
    fn queue_session_tx(&mut self) {
        let tx = self.session.take_tx();
        if !tx.is_empty() {
            self.pending_tx.extend_from_slice(&tx);
        }
    }
}

struct ConnectionAuth<'a, B: SshBus> {
    authorized_keys: &'a [[u8; 32]],
    bus: &'a mut B,
}

impl<B: SshBus> SshAuthBackend for ConnectionAuth<'_, B> {
    fn is_public_key_authorized(&mut self, user: &str, ed25519_pubkey: &[u8; 32]) -> bool {
        if user.is_empty() || user.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return false;
        }
        self.authorized_keys.iter().any(|k| k == ed25519_pubkey)
    }

    fn verify_password(&mut self, user: &str, password: &str) -> bool {
        if user.is_empty() || password.is_empty() {
            return false;
        }
        let req = CallRequest {
            service: String::from("session"),
            action: String::from("verify_admin"),
            resource: String::from(SESSION_RESOURCE),
            args: vec![
                kv("username", Value::Str(String::from(user))),
                kv("password", Value::Str(String::from(password))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        matches!(
            self.bus.call(&req),
            Ok(resp)
                if resp.status.is_ok()
                    && resp.payload.get("verified").and_then(Value::as_bool) == Some(true)
        )
    }
}

/// Live Ring-3 SSHv2 server daemon state machine.
pub struct SshDaemon {
    port: u16,
    pid: u64,
    host_seed: [u8; 32],
    host_fingerprint: String,
    conns: Vec<ActiveConn>,
    conn_counter: u64,
    loop_iters: u64,
    last_status_poll_tick: u64,
    total_logins: u64,
    failed_auths: u64,
    last_published: (u64, u64, u64),
    listening: bool,
}

impl SshDaemon {
    /// Loads or derives the Ed25519 host key, binds `net.tcp_listen(port)`, and
    /// publishes initial live runtime state via `ssh.set_runtime`.
    pub fn start(bus: &mut impl SshBus, port: u16) -> Result<Self, RBusError> {
        let port = if port == 0 { DEFAULT_SSH_PORT } else { port };
        let pid = bus.my_pid();
        let host_seed = load_or_create_host_seed(bus);
        let host_pubkey = ed25519_public_from_seed(&host_seed);
        let host_fingerprint = ed25519_fingerprint(&host_pubkey);

        let listen_req = CallRequest {
            service: String::from("net"),
            action: String::from("tcp_listen"),
            resource: String::from(NET_LISTEN_RESOURCE),
            args: vec![kv("port", Value::U64(u64::from(port)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let listen_resp = bus.call(&listen_req)?;
        if let Err(err) = listen_resp.status {
            publish_runtime(bus, false, 0, port, &host_fingerprint, 0, 0, 0);
            return Err(err);
        }

        publish_runtime(bus, true, pid, port, &host_fingerprint, 0, 0, 0);

        Ok(Self {
            port,
            pid,
            host_seed,
            host_fingerprint,
            conns: Vec::new(),
            conn_counter: 0,
            loop_iters: 0,
            last_status_poll_tick: bus.clock_ticks(),
            total_logins: 0,
            failed_auths: 0,
            last_published: (0, 0, 0),
            listening: true,
        })
    }

    /// Returns the OpenSSH `SHA256:...` host key fingerprint.
    pub fn host_fingerprint(&self) -> &str {
        &self.host_fingerprint
    }

    /// Returns the active TCP listening port.
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the number of live concurrent client connections.
    pub fn active_sessions(&self) -> usize {
        self.conns.len()
    }

    /// Returns cumulative successful SSH authentications.
    pub const fn total_logins(&self) -> u64 {
        self.total_logins
    }

    /// Returns cumulative failed authentication attempts across sessions.
    pub const fn failed_auths(&self) -> u64 {
        self.failed_auths
    }

    /// Executes one non-blocking daemon iteration: accepts new connections, pumps all
    /// active SSH sessions over `net.tcp_io`, updates telemetry, and periodically
    /// checks `ssh.status` for graceful shutdown.
    pub fn step(&mut self, bus: &mut impl SshBus) -> DaemonStep {
        if bus.is_closed() {
            return DaemonStep::StopRequested;
        }

        self.loop_iters = self.loop_iters.wrapping_add(1);
        let now_tick = bus.clock_ticks();
        let should_poll_status = if now_tick > self.last_status_poll_tick {
            now_tick.saturating_sub(self.last_status_poll_tick) >= STATUS_POLL_INTERVAL_TICKS
        } else {
            self.loop_iters.is_multiple_of(STATUS_POLL_INTERVAL)
        };
        if should_poll_status {
            self.last_status_poll_tick = now_tick;
            if !poll_ssh_enabled(bus) {
                return DaemonStep::StopRequested;
            }
        }

        let mut had_activity = false;

        if self.conns.len() < MAX_CONCURRENT_SESSIONS
            && let Some(conn_id) = poll_tcp_accept(bus, self.port)
        {
            self.spawn_connection(bus, conn_id);
            had_activity = true;
        }

        let mut idx = 0usize;
        while idx < self.conns.len() {
            let (conn_active, remove_conn) = self.drive_connection(bus, idx);
            if conn_active {
                had_activity = true;
            }
            if remove_conn {
                let conn = self.conns.swap_remove(idx);
                close_tcp_conn(bus, conn.conn_id);
                had_activity = true;
            } else {
                idx += 1;
            }
        }

        self.sync_runtime_if_changed(bus);

        if had_activity {
            DaemonStep::Active
        } else {
            DaemonStep::Idle
        }
    }

    /// Cleanly closes all active TCP connections, unbinds the listening port, and
    /// publishes `running=false` to `ssh.set_runtime`.
    pub fn shutdown(mut self, bus: &mut impl SshBus) {
        for conn in self.conns.drain(..) {
            close_tcp_conn(bus, conn.conn_id);
        }
        if self.listening {
            let _ = bus.call(&CallRequest {
                service: String::from("net"),
                action: String::from("tcp_unlisten"),
                resource: String::from(NET_LISTEN_RESOURCE),
                args: vec![kv("port", Value::U64(u64::from(self.port)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            });
            self.listening = false;
        }
        publish_runtime(
            bus,
            false,
            0,
            self.port,
            &self.host_fingerprint,
            0,
            self.total_logins,
            self.failed_auths,
        );
    }

    fn spawn_connection(&mut self, bus: &mut impl SshBus, conn_id: u32) {
        self.conn_counter = self.conn_counter.wrapping_add(1);
        let (eph_seed, kex_cookie) = derive_conn_entropy(
            bus.clock_ticks(),
            conn_id,
            self.conn_counter,
            &self.host_seed,
        );
        let authorized_keys = load_authorized_keys(bus);
        let mut session = SshServerSession::new(self.host_seed, eph_seed, kex_cookie);
        let initial_tx = session.take_tx();
        self.conns.push(ActiveConn {
            conn_id,
            session,
            authorized_keys,
            pending_tx: initial_tx,
            shells: Vec::new(),
            last_reported_failed_auths: 0,
            had_channel_activity: false,
            exec_done_tick: None,
            closing_after_tx: false,
            close_write_sent: false,
        });
    }

    fn drive_connection(&mut self, bus: &mut impl SshBus, idx: usize) -> (bool, bool) {
        let mut activity = false;
        let now = bus.clock_ticks();

        {
            let conn = &mut self.conns[idx];
            conn.queue_session_tx();
            if conn.session.is_closed() {
                conn.closing_after_tx = true;
            } else if conn.shells.is_empty()
                && let Some(done_at) = conn.exec_done_tick
                && now.saturating_sub(done_at) >= EXEC_CLOSE_LINGER_TICKS
            {
                conn.closing_after_tx = true;
            }
        }

        let (conn_id, tx_chunk, send_close_write) = {
            let conn = &self.conns[idx];
            let chunk_len = conn.pending_tx.len().min(MAX_TCP_TX_CHUNK);
            let chunk = conn.pending_tx[..chunk_len].to_vec();
            let close_write = conn.closing_after_tx
                && !conn.close_write_sent
                && chunk_len == conn.pending_tx.len();
            (conn.conn_id, chunk, close_write)
        };

        let mut io_args = vec![
            kv("conn_id", Value::U64(u64::from(conn_id))),
            kv("max_rx", Value::U64(MAX_TCP_RX_CHUNK)),
        ];
        if !tx_chunk.is_empty() {
            io_args.push(kv("tx", Value::Bytes(tx_chunk.clone())));
        }
        if send_close_write {
            io_args.push(kv("close_write", Value::Bool(true)));
        }

        let io_resp = match bus.call(&CallRequest {
            service: String::from("net"),
            action: String::from("tcp_io"),
            resource: String::from(NET_LISTEN_RESOURCE),
            args: io_args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }) {
            Ok(resp) if resp.status.is_ok() => resp,
            _ => return (true, true),
        };

        let tx_accepted = io_resp
            .payload
            .get("tx_accepted")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let state_code = io_resp
            .payload
            .get("state_code")
            .and_then(Value::as_u64)
            .unwrap_or(TCP_STATE_CLOSED);
        let rx_bytes: Vec<u8> = match io_resp.payload.get("rx") {
            Some(Value::Bytes(b)) => b.clone(),
            _ => Vec::new(),
        };

        if tx_accepted > 0 {
            let drain = tx_accepted.min(self.conns[idx].pending_tx.len());
            self.conns[idx].pending_tx.drain(..drain);
            activity = true;
        }
        if send_close_write && tx_accepted == tx_chunk.len() {
            self.conns[idx].close_write_sent = true;
        }

        if !rx_bytes.is_empty() {
            activity = true;
            let feed_result = {
                let conn = &mut self.conns[idx];
                let mut auth = ConnectionAuth {
                    authorized_keys: &conn.authorized_keys,
                    bus,
                };
                conn.session.feed(&rx_bytes, &mut auth)
            };

            let current_failed = self.conns[idx].session.failed_auth_attempts();
            if current_failed > self.conns[idx].last_reported_failed_auths {
                let delta = current_failed - self.conns[idx].last_reported_failed_auths;
                self.failed_auths = self.failed_auths.saturating_add(u64::from(delta));
                self.conns[idx].last_reported_failed_auths = current_failed;
            }

            match feed_result {
                Ok(events) => {
                    for event in events {
                        self.handle_ssh_event(bus, idx, event);
                    }
                }
                Err(_) => {
                    self.conns[idx].closing_after_tx = true;
                }
            }
            self.conns[idx].queue_session_tx();
        }

        let conn = &mut self.conns[idx];
        if !conn.pending_tx.is_empty() {
            activity = true;
        }
        if state_code == TCP_STATE_CLOSED {
            return (activity, true);
        }
        if state_code == TCP_STATE_CLOSE_WAIT && conn.pending_tx.is_empty() {
            conn.closing_after_tx = true;
        }
        if conn.closing_after_tx
            && conn.pending_tx.is_empty()
            && (conn.close_write_sent || state_code == TCP_STATE_FIN_WAIT)
        {
            return (activity, true);
        }
        (activity, false)
    }

    fn handle_ssh_event(&mut self, bus: &mut impl SshBus, idx: usize, event: SshEvent) {
        match event {
            SshEvent::Authenticated { .. } => {
                self.total_logins = self.total_logins.saturating_add(1);
            }
            SshEvent::Exec {
                channel_id,
                user,
                command,
            } => {
                let mut ctx = ExecContext::new(user);
                let out = execute_command_line(&command, &mut ctx, bus);
                let conn = &mut self.conns[idx];
                conn.had_channel_activity = true;
                if !out.stdout.is_empty() {
                    conn.session
                        .send_channel_data(channel_id, out.stdout.as_bytes());
                }
                conn.session.send_exit_status(channel_id, out.exit_code);
                conn.session.send_channel_eof(channel_id);
                conn.session.send_channel_close(channel_id);
                conn.exec_done_tick = Some(bus.clock_ticks());
            }
            SshEvent::ShellOpen {
                channel_id,
                user,
                pty,
            } => {
                let has_pty = pty.is_some();
                let conn = &mut self.conns[idx];
                conn.had_channel_activity = true;
                conn.exec_done_tick = None;
                conn.shells.push(ShellChannel {
                    channel_id,
                    pty,
                    ctx: ExecContext::new(user),
                    line_buf: Vec::new(),
                    last_was_cr: false,
                });
                let banner = if has_pty {
                    "RusticOS 5.3 SSH shell (type 'help' or 'exit')\r\nrustic-ssh> "
                } else {
                    SHELL_PROMPT
                };
                conn.session
                    .send_channel_data(channel_id, banner.as_bytes());
            }
            SshEvent::WindowChange {
                channel_id,
                cols,
                rows,
            } => {
                if let Some(shell) = self.conns[idx]
                    .shells
                    .iter_mut()
                    .find(|s| s.channel_id == channel_id)
                    && let Some(pty) = &mut shell.pty
                {
                    pty.cols = cols;
                    pty.rows = rows;
                }
            }
            SshEvent::ChannelData { channel_id, data } => {
                self.handle_shell_input(bus, idx, channel_id, &data);
            }
            SshEvent::ChannelEof { channel_id } => {
                self.handle_shell_eof(bus, idx, channel_id);
            }
            SshEvent::ChannelClose { channel_id } => {
                let conn = &mut self.conns[idx];
                conn.shells.retain(|s| s.channel_id != channel_id);
                if conn.shells.is_empty() && conn.had_channel_activity {
                    conn.closing_after_tx = true;
                }
            }
            SshEvent::Disconnected => {
                self.conns[idx].closing_after_tx = true;
            }
        }
    }

    fn handle_shell_input(
        &mut self,
        bus: &mut impl SshBus,
        idx: usize,
        channel_id: u32,
        data: &[u8],
    ) {
        let Some(shell_pos) = self.conns[idx]
            .shells
            .iter()
            .position(|s| s.channel_id == channel_id)
        else {
            return;
        };

        let mut close_code: Option<u32> = None;

        for &b in data {
            let has_pty = self.conns[idx].shells[shell_pos].pty.is_some();
            if b == b'\n' && self.conns[idx].shells[shell_pos].last_was_cr {
                self.conns[idx].shells[shell_pos].last_was_cr = false;
                continue;
            }
            self.conns[idx].shells[shell_pos].last_was_cr = false;

            match b {
                0x03 => {
                    // Ctrl-C: cancel current line buffer.
                    self.conns[idx].shells[shell_pos].line_buf.clear();
                    let reply = if has_pty {
                        "^C\r\nrustic-ssh> "
                    } else {
                        "\nrustic-ssh> "
                    };
                    self.conns[idx]
                        .session
                        .send_channel_data(channel_id, reply.as_bytes());
                }
                0x04 => {
                    // Ctrl-D on empty line exits cleanly.
                    if self.conns[idx].shells[shell_pos].line_buf.is_empty() {
                        if has_pty {
                            self.conns[idx]
                                .session
                                .send_channel_data(channel_id, b"logout\r\n");
                        }
                        close_code = Some(0);
                        break;
                    }
                }
                0x08 | 0x7f => {
                    if self.conns[idx].shells[shell_pos].line_buf.pop().is_some() && has_pty {
                        self.conns[idx]
                            .session
                            .send_channel_data(channel_id, b"\x08 \x08");
                    }
                }
                b'\r' | b'\n' => {
                    if b == b'\r' {
                        self.conns[idx].shells[shell_pos].last_was_cr = true;
                    }
                    if has_pty {
                        self.conns[idx]
                            .session
                            .send_channel_data(channel_id, b"\r\n");
                    }
                    let raw = core::mem::take(&mut self.conns[idx].shells[shell_pos].line_buf);
                    let line = String::from_utf8_lossy(&raw);
                    let out = execute_command_line(
                        &line,
                        &mut self.conns[idx].shells[shell_pos].ctx,
                        bus,
                    );
                    if !out.stdout.is_empty() {
                        let rendered = if has_pty {
                            format_pty_output(&out.stdout)
                        } else {
                            out.stdout
                        };
                        self.conns[idx]
                            .session
                            .send_channel_data(channel_id, rendered.as_bytes());
                    }
                    if out.should_exit {
                        close_code = Some(out.exit_code);
                        break;
                    }
                    self.conns[idx]
                        .session
                        .send_channel_data(channel_id, SHELL_PROMPT.as_bytes());
                }
                0x20..=0x7e | b'\t' => {
                    let buf = &mut self.conns[idx].shells[shell_pos].line_buf;
                    if buf.len() < MAX_SHELL_LINE_BYTES {
                        buf.push(b);
                        if has_pty {
                            self.conns[idx].session.send_channel_data(channel_id, &[b]);
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(code) = close_code {
            self.close_shell_channel(bus, idx, shell_pos, channel_id, code);
        }
    }

    fn handle_shell_eof(&mut self, bus: &mut impl SshBus, idx: usize, channel_id: u32) {
        let Some(shell_pos) = self.conns[idx]
            .shells
            .iter()
            .position(|s| s.channel_id == channel_id)
        else {
            return;
        };
        let has_pty = self.conns[idx].shells[shell_pos].pty.is_some();
        let raw = core::mem::take(&mut self.conns[idx].shells[shell_pos].line_buf);
        let mut exit_code = 0u32;
        if !raw.is_empty() {
            let line = String::from_utf8_lossy(&raw);
            let out = execute_command_line(&line, &mut self.conns[idx].shells[shell_pos].ctx, bus);
            if !out.stdout.is_empty() {
                let rendered = if has_pty {
                    format_pty_output(&out.stdout)
                } else {
                    out.stdout
                };
                self.conns[idx]
                    .session
                    .send_channel_data(channel_id, rendered.as_bytes());
            }
            exit_code = out.exit_code;
        }
        self.close_shell_channel(bus, idx, shell_pos, channel_id, exit_code);
    }

    fn close_shell_channel(
        &mut self,
        bus: &mut impl SshBus,
        idx: usize,
        shell_pos: usize,
        channel_id: u32,
        exit_code: u32,
    ) {
        let conn = &mut self.conns[idx];
        conn.session.send_exit_status(channel_id, exit_code);
        conn.session.send_channel_eof(channel_id);
        conn.session.send_channel_close(channel_id);
        conn.shells.remove(shell_pos);
        if conn.shells.is_empty() {
            conn.exec_done_tick = Some(bus.clock_ticks());
        }
    }

    fn sync_runtime_if_changed(&mut self, bus: &mut impl SshBus) {
        let current = (
            self.conns.len() as u64,
            self.total_logins,
            self.failed_auths,
        );
        if current != self.last_published {
            self.last_published = current;
            publish_runtime(
                bus,
                true,
                self.pid,
                self.port,
                &self.host_fingerprint,
                current.0,
                current.1,
                current.2,
            );
        }
    }
}

/// Runs the blocking `sshd` server loop until `ssh.status` reports `enabled=false`
/// or the `RBus` channel closes.
pub fn run_daemon(bus: &mut impl SshBus, port: u16) -> Result<(), RBusError> {
    let mut daemon = SshDaemon::start(bus, port)?;
    loop {
        match daemon.step(bus) {
            DaemonStep::Active => {}
            DaemonStep::Idle => bus.sleep_tick(),
            DaemonStep::StopRequested => break,
        }
    }
    daemon.shutdown(bus);
    Ok(())
}

/// Loads a persisted 32-byte Ed25519 seed from `/etc/ssh/host_ed25519.key` (64 hex chars),
/// or derives a fresh seed via `sha256` and persists it best-effort to `RusticFS`.
pub fn load_or_create_host_seed(bus: &mut impl SshBus) -> [u8; 32] {
    let read_req = CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: String::from(HOST_KEY_PATH),
        args: vec![kv("path", Value::Str(String::from(HOST_KEY_PATH)))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    if let Ok(resp) = bus.call(&read_req)
        && resp.status.is_ok()
    {
        let content_opt = match resp.payload.get("content") {
            Some(Value::Str(s)) => Some(s.as_str()),
            Some(Value::Bytes(b)) => core::str::from_utf8(b).ok(),
            _ => None,
        };
        if let Some(text) = content_opt
            && let Some(seed) = decode_hex_seed(text.trim())
        {
            return seed;
        }
    }

    let mut material = [0u8; 47];
    material[0..8].copy_from_slice(&bus.clock_ticks().to_le_bytes());
    material[8..16].copy_from_slice(&bus.my_pid().to_le_bytes());
    material[16..24].copy_from_slice(&bus.entropy_hint().to_le_bytes());
    material[24..47].copy_from_slice(b"rustic-sshd-host-key-v1");
    let seed = sha256(&material);

    // Best-effort persistence (ignore errors gracefully on read-only media).
    let _ = bus.call(&CallRequest {
        service: String::from("vfs"),
        action: String::from("mkdir"),
        resource: String::from("/etc/ssh"),
        args: vec![kv("path", Value::Str(String::from("/etc/ssh")))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
    let mut hex = encode_hex_seed(&seed);
    hex.push('\n');
    let _ = bus.call(&CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: String::from(HOST_KEY_PATH),
        args: vec![
            kv("path", Value::Str(String::from(HOST_KEY_PATH))),
            kv("content", Value::Str(hex)),
            kv("append", Value::Bool(false)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });

    seed
}

fn derive_conn_entropy(
    clock_ticks: u64,
    conn_id: u32,
    counter: u64,
    host_seed: &[u8; 32],
) -> ([u8; 32], [u8; 16]) {
    let mut buf = [0u8; 52];
    buf[0..8].copy_from_slice(&clock_ticks.to_le_bytes());
    buf[8..12].copy_from_slice(&conn_id.to_le_bytes());
    buf[12..20].copy_from_slice(&counter.to_le_bytes());
    buf[20..52].copy_from_slice(host_seed);
    let eph_seed = sha256(&buf);

    let mut cookie_in = [0u8; 36];
    cookie_in[0..32].copy_from_slice(&eph_seed);
    cookie_in[32..36].copy_from_slice(b"KEX!");
    let cookie_digest = sha256(&cookie_in);
    let mut cookie = [0u8; 16];
    cookie.copy_from_slice(&cookie_digest[..16]);
    (eph_seed, cookie)
}

fn load_authorized_keys(bus: &mut impl SshBus) -> Vec<[u8; 32]> {
    let req = CallRequest {
        service: String::from("ssh"),
        action: String::from("list_keys"),
        resource: String::from(SSH_RESOURCE),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(resp) = bus.call(&req) else {
        return Vec::new();
    };
    if resp.status.is_err() {
        return Vec::new();
    }
    let Some(Value::List(items)) = resp.payload.get("keys") else {
        return Vec::new();
    };
    let mut pubkeys = Vec::new();
    for item in items {
        if let Value::Str(line) = item
            && let Ok(Some(parsed)) = parse_authorized_key_line(line)
        {
            pubkeys.push(parsed.pubkey);
        }
    }
    pubkeys
}

fn poll_tcp_accept(bus: &mut impl SshBus, port: u16) -> Option<u32> {
    let resp = bus
        .call(&CallRequest {
            service: String::from("net"),
            action: String::from("tcp_accept"),
            resource: String::from(NET_LISTEN_RESOURCE),
            args: vec![kv("port", Value::U64(u64::from(port)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        })
        .ok()?;
    if resp.status.is_err() {
        return None;
    }
    let conn_id = resp.payload.get("conn_id").and_then(Value::as_u64)?;
    if conn_id == 0 {
        None
    } else {
        u32::try_from(conn_id).ok()
    }
}

fn close_tcp_conn(bus: &mut impl SshBus, conn_id: u32) {
    let _ = bus.call(&CallRequest {
        service: String::from("net"),
        action: String::from("tcp_close"),
        resource: String::from(NET_LISTEN_RESOURCE),
        args: vec![kv("conn_id", Value::U64(u64::from(conn_id)))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

fn poll_ssh_enabled(bus: &mut impl SshBus) -> bool {
    let Ok(resp) = bus.call(&CallRequest {
        service: String::from("ssh"),
        action: String::from("status"),
        resource: String::from(SSH_RESOURCE),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }) else {
        return false;
    };
    if resp.status.is_err() {
        return true;
    }
    resp.payload
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

#[allow(clippy::too_many_arguments)]
fn publish_runtime(
    bus: &mut impl SshBus,
    running: bool,
    pid: u64,
    port: u16,
    host_fingerprint: &str,
    active_sessions: u64,
    total_logins: u64,
    failed_auths: u64,
) {
    let _ = bus.call(&CallRequest {
        service: String::from("ssh"),
        action: String::from("set_runtime"),
        resource: String::from(SSH_RESOURCE),
        args: vec![
            kv("running", Value::Bool(running)),
            kv("pid", Value::U64(pid)),
            kv("port", Value::U64(u64::from(port))),
            kv(
                "host_fingerprint",
                Value::Str(String::from(host_fingerprint)),
            ),
            kv("active_sessions", Value::U64(active_sessions)),
            kv("total_logins", Value::U64(total_logins)),
            kv("failed_auths", Value::U64(failed_auths)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

fn format_pty_output(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    let mut prev_cr = false;
    for ch in text.chars() {
        if ch == '\n' && !prev_cr {
            out.push('\r');
        }
        out.push(ch);
        prev_cr = ch == '\r';
    }
    out
}

fn encode_hex_seed(seed: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &byte in seed {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn decode_hex_seed(hex: &str) -> Option<[u8; 32]> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn kv(k: &str, v: Value) -> (String, Value) {
    (String::from(k), v)
}

#[cfg(test)]
#[path = "daemon_tests.rs"]
mod tests;
