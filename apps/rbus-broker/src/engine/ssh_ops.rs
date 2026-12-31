// SPDX-License-Identifier: Apache-2.0
//! Capability-isolated passive TCP server (`net.tcp_*` on `service:net_listen`)
//! and first-party `ssh` (`service:ssh`) control-plane RBus handlers (`M88`).
#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, ServiceDesc, Value,
};
use rustic_sdk::vfs::VfsError;

use super::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, map_vfs_error, require_str_arg,
};

/// Default SSH server TCP port.
pub const DEFAULT_SSH_PORT: u16 = 22;
/// Persistent SSH daemon configuration directory on `RusticFS`.
pub const SSH_CONFIG_DIR: &str = "/etc/ssh";
/// Persistent SSH daemon configuration file (`enabled=0|1\nport=<p>\n`).
pub const SSH_CONFIG_PATH: &str = "/etc/ssh/sshd.cfg";
/// Persistent OpenSSH `authorized_keys` file on `RusticFS`.
pub const SSH_AUTHORIZED_KEYS_PATH: &str = "/etc/ssh/authorized_keys";
/// Maximum byte length of one `authorized_keys` entry.
pub const MAX_SSH_KEY_LINE_BYTES: usize = 1024;
/// Maximum stored `authorized_keys` entries.
pub const MAX_SSH_AUTHORIZED_KEYS: usize = 64;
/// Maximum payload bytes sent or received in a single `net.tcp_io` call.
pub const MAX_TCP_IO_BYTES: usize = 32_768;
/// Default receive window requested by `net.tcp_io` when `max_rx` is omitted.
pub const DEFAULT_TCP_IO_MAX_RX: usize = 16_384;

const NET_LISTEN_RESOURCE: &str = "service:net_listen";
const SSH_RESOURCE: &str = "service:ssh";

/// Live `ssh` daemon configuration, runtime telemetry, and supervisor control queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SshState {
    pub enabled: bool,
    pub running: bool,
    pub port: u16,
    pub pid: u64,
    pub host_fingerprint: String,
    pub active_sessions: u64,
    pub total_logins: u64,
    pub failed_auths: u64,
    pub pending_control: Option<String>,
    cfg_loaded: bool,
}

impl SshState {
    pub(crate) fn new() -> Self {
        Self {
            enabled: false,
            running: false,
            port: DEFAULT_SSH_PORT,
            pid: 0,
            host_fingerprint: String::new(),
            active_sessions: 0,
            total_logins: 0,
            failed_auths: 0,
            pending_control: None,
            cfg_loaded: false,
        }
    }
}

fn kv(k: &str, v: Value) -> (String, Value) {
    (String::from(k), v)
}

fn ok_res(resource: &str, payload: Value) -> Result<ExecSuccess, ExecFailure> {
    Ok((None, payload, String::from(resource)))
}

fn act(n: &str, d: &str, m: ActionMask, ps: &[(&str, ParamType, bool, &str)]) -> ActionDesc {
    ActionDesc {
        name: String::from(n),
        description: String::from(d),
        required_action: m,
        params: ps
            .iter()
            .map(|&(pn, kind, required, pd)| ParamDesc {
                name: String::from(pn),
                kind,
                required,
                description: String::from(pd),
            })
            .collect(),
    }
}

/// Appends the 5 capability-isolated passive TCP actions (`service:net_listen`) to `"net"`.
pub(super) fn net_listen_action_descs() -> Vec<ActionDesc> {
    use ActionMask as M;
    use ParamType::{Bool, Bytes, U64};
    vec![
        act(
            "tcp_listen",
            "Bind a passive IPv4 TCP listener port (requires service:net_listen)",
            M::WRITE,
            &[("port", U64, true, "TCP listen port 1..=65535")],
        ),
        act(
            "tcp_unlisten",
            "Stop listening on a passive IPv4 TCP port (requires service:net_listen)",
            M::WRITE,
            &[("port", U64, true, "TCP listen port 1..=65535")],
        ),
        act(
            "tcp_accept",
            "Accept one established inbound TCP connection (requires service:net_listen)",
            M::READ,
            &[("port", U64, true, "TCP listen port 1..=65535")],
        ),
        act(
            "tcp_io",
            "Atomically transmit, pump, and receive bytes on an accepted TCP connection",
            M::WRITE,
            &[
                ("conn_id", U64, true, "Accepted TCP connection identifier"),
                ("tx", Bytes, false, "Optional outbound payload bytes"),
                ("max_rx", U64, false, "Maximum inbound bytes to receive"),
                (
                    "close_write",
                    Bool,
                    false,
                    "Send TCP FIN after queuing outbound bytes",
                ),
            ],
        ),
        act(
            "tcp_close",
            "Close and clean up an accepted passive TCP connection",
            M::WRITE,
            &[("conn_id", U64, true, "Accepted TCP connection identifier")],
        ),
    ]
}

/// Builds the 20th first-party RBus service descriptor (`"ssh"`).
pub(super) fn ssh_service_desc() -> ServiceDesc {
    use ActionMask as M;
    use ParamType::{Bool, Str, U64};
    let none: &[(&str, ParamType, bool, &str)] = &[];
    ServiceDesc {
        name: String::from("ssh"),
        version: String::from("0.1.0"),
        description: String::from(
            "OpenSSH-compatible SSHv2 server configuration, authorized keys, and runtime control",
        ),
        actions: vec![
            act(
                "status",
                "Query SSH server config and live telemetry",
                M::READ,
                none,
            ),
            act(
                "enable",
                "Enable SSH server, persist /etc/ssh/sshd.cfg, and queue supervisor start",
                M::WRITE,
                &[("port", U64, false, "TCP listen port 1..=65535 (default 22)")],
            ),
            act(
                "disable",
                "Disable SSH server, persist /etc/ssh/sshd.cfg, and queue supervisor stop",
                M::WRITE,
                none,
            ),
            act(
                "add_key",
                "Validate and append a deduplicated ssh-ed25519 key to /etc/ssh/authorized_keys",
                M::WRITE,
                &[("key", Str, true, "OpenSSH ssh-ed25519 public key line")],
            ),
            act(
                "list_keys",
                "List authorized ssh-ed25519 public keys from /etc/ssh/authorized_keys",
                M::READ,
                none,
            ),
            act(
                "remove_key",
                "Remove one authorized key by zero-based index from /etc/ssh/authorized_keys",
                M::WRITE,
                &[("index", U64, true, "Zero-based index in authorized_keys")],
            ),
            act(
                "set_runtime",
                "Publish live sshd runtime state and session counters",
                M::WRITE,
                &[
                    ("running", Bool, true, "Whether sshd is currently running"),
                    ("pid", U64, false, "Live sshd PID"),
                    ("port", U64, false, "Active listening TCP port"),
                    (
                        "host_fingerprint",
                        Str,
                        false,
                        "SHA256:... host key fingerprint",
                    ),
                    ("active_sessions", U64, false, "Current active SSH sessions"),
                    (
                        "total_logins",
                        U64,
                        false,
                        "Cumulative successful SSH logins",
                    ),
                    (
                        "failed_auths",
                        U64,
                        false,
                        "Cumulative rejected auth attempts",
                    ),
                ],
            ),
            act(
                "poll_control",
                "Admin: pop pending start/stop control directive for supervisor",
                M::ADMIN,
                none,
            ),
        ],
    }
}

const fn tcp_state_name(code: u8) -> &'static str {
    match code {
        0 => "established",
        1 => "close_wait",
        2 => "fin_wait",
        3 => "closed",
        4 => "syn_sent",
        _ => "unknown",
    }
}

fn require_port(req: &CallRequest, key: &str) -> Result<u16, ExecFailure> {
    match req.arg(key) {
        Some(Value::U64(p)) if (1..=u64::from(u16::MAX)).contains(p) => Ok(*p as u16),
        _ => Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port")),
    }
}

fn optional_port(req: &CallRequest, key: &str, default: u16) -> Result<u16, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::U64(p)) if (1..=u64::from(u16::MAX)).contains(p) => Ok(*p as u16),
        _ => Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port")),
    }
}

fn require_conn_id(req: &CallRequest) -> Result<u32, ExecFailure> {
    match req.arg("conn_id") {
        Some(Value::U64(id)) if *id >= 1 && *id <= u64::from(u32::MAX) => Ok(*id as u32),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_conn_id",
        )),
    }
}

fn is_valid_base64_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 4 || !bytes.len().is_multiple_of(4) {
        return false;
    }
    let mut pad_count = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'=' {
            if idx < bytes.len() - 2 {
                return false;
            }
            pad_count += 1;
        } else {
            if pad_count > 0 {
                return false;
            }
            let ok = b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
            if !ok {
                return false;
            }
        }
    }
    pad_count <= 2
}

/// Validates and normalizes an OpenSSH `ssh-ed25519 <base64> [comment]` line.
/// Returns `(normalized_line, key_blob_token)` on success.
fn validate_ed25519_key(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SSH_KEY_LINE_BYTES {
        return None;
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let rest = trimmed.strip_prefix("ssh-ed25519 ")?.trim_start();
    let mut parts = rest.split_whitespace();
    let b64 = parts.next()?;
    if !is_valid_base64_token(b64) {
        return None;
    }
    let comment_rest = rest.strip_prefix(b64).unwrap_or("").trim();
    let normalized = if comment_rest.is_empty() {
        format!("ssh-ed25519 {b64}")
    } else {
        format!("ssh-ed25519 {b64} {comment_rest}")
    };
    Some((normalized, String::from(b64)))
}

fn extract_key_blob(line: &str) -> Option<&str> {
    let mut parts = line.split_whitespace();
    let algo = parts.next()?;
    if algo != "ssh-ed25519" {
        return None;
    }
    parts.next()
}

fn parse_sshd_cfg(bytes: &[u8]) -> (Option<bool>, Option<u16>) {
    let Ok(text) = core::str::from_utf8(bytes) else {
        return (None, None);
    };
    let mut enabled = None;
    let mut port = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "enabled" => match v.trim() {
                "1" | "true" | "yes" => enabled = Some(true),
                "0" | "false" | "no" => enabled = Some(false),
                _ => {}
            },
            "port" => {
                if let Ok(p) = v.trim().parse::<u16>()
                    && p != 0
                {
                    port = Some(p);
                }
            }
            _ => {}
        }
    }
    (enabled, port)
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_net_tcp_server(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !req.resource.is_empty() && req.resource != NET_LISTEN_RESOURCE {
            return Err(ExecFailure::with_detail(
                if caller.is_admin {
                    RBusError::Invalid
                } else {
                    RBusError::Denied
                },
                "net_listen_resource_required",
            ));
        }

        match req.action.as_str() {
            "tcp_listen" => {
                let port = require_port(req, "port")?;
                let net = self.net.as_deref_mut().ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable")
                })?;
                net.tcp_listen(port).map_err(ExecFailure::from_net)?;
                ok_res(
                    NET_LISTEN_RESOURCE,
                    Value::Map(vec![
                        kv("listening", Value::Bool(true)),
                        kv("port", Value::U64(u64::from(port))),
                    ]),
                )
            }
            "tcp_unlisten" => {
                let port = require_port(req, "port")?;
                let net = self.net.as_deref_mut().ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable")
                })?;
                net.tcp_unlisten(port).map_err(ExecFailure::from_net)?;
                ok_res(
                    NET_LISTEN_RESOURCE,
                    Value::Map(vec![
                        kv("listening", Value::Bool(false)),
                        kv("port", Value::U64(u64::from(port))),
                    ]),
                )
            }
            "tcp_accept" => {
                let port = require_port(req, "port")?;
                let net = self.net.as_deref_mut().ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable")
                })?;
                let accepted = net.tcp_accept(port).map_err(ExecFailure::from_net)?;
                let (has_conn, conn_id, peer_ip, peer_port) = match accepted {
                    Some((id, ip, pport)) => (
                        true,
                        u64::from(id),
                        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                        u64::from(pport),
                    ),
                    None => (false, 0, String::new(), 0),
                };
                ok_res(
                    NET_LISTEN_RESOURCE,
                    Value::Map(vec![
                        kv("accepted", Value::Bool(has_conn)),
                        kv("conn_id", Value::U64(conn_id)),
                        kv("peer_ip", Value::Str(peer_ip)),
                        kv("peer_port", Value::U64(peer_port)),
                    ]),
                )
            }
            "tcp_io" => {
                let conn_id = require_conn_id(req)?;
                let tx: &[u8] = match req.arg("tx") {
                    None | Some(Value::Null) => &[],
                    Some(Value::Bytes(b)) if b.len() <= MAX_TCP_IO_BYTES => b.as_slice(),
                    Some(Value::Bytes(_)) => {
                        return Err(ExecFailure::with_detail(
                            RBusError::TooLarge,
                            "tx_too_large",
                        ));
                    }
                    Some(_) => {
                        return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_tx"));
                    }
                };
                let max_rx = match req.arg("max_rx") {
                    None | Some(Value::Null) => DEFAULT_TCP_IO_MAX_RX,
                    Some(Value::U64(v)) if *v <= MAX_TCP_IO_BYTES as u64 => *v as usize,
                    Some(_) => {
                        return Err(ExecFailure::with_detail(
                            RBusError::Invalid,
                            "invalid_max_rx",
                        ));
                    }
                };
                let close_write = match req.arg("close_write") {
                    None | Some(Value::Null) => false,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => {
                        return Err(ExecFailure::with_detail(
                            RBusError::Invalid,
                            "invalid_close_write",
                        ));
                    }
                };
                let net = self.net.as_deref_mut().ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable")
                })?;
                let (rx, state_code, tx_accepted) = net
                    .tcp_io(conn_id, tx, max_rx, close_write)
                    .map_err(ExecFailure::from_net)?;
                let rx_len = rx.len() as u64;
                ok_res(
                    NET_LISTEN_RESOURCE,
                    Value::Map(vec![
                        kv("rx", Value::Bytes(rx)),
                        kv("rx_len", Value::U64(rx_len)),
                        kv("state_code", Value::U64(u64::from(state_code))),
                        kv(
                            "state",
                            Value::Str(String::from(tcp_state_name(state_code))),
                        ),
                        kv("tx_accepted", Value::U64(tx_accepted as u64)),
                    ]),
                )
            }
            "tcp_close" => {
                let conn_id = require_conn_id(req)?;
                let net = self.net.as_deref_mut().ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable")
                })?;
                net.tcp_close(conn_id).map_err(ExecFailure::from_net)?;
                ok_res(
                    NET_LISTEN_RESOURCE,
                    Value::Map(vec![
                        kv("closed", Value::Bool(true)),
                        kv("conn_id", Value::U64(u64::from(conn_id))),
                    ]),
                )
            }
            _ => Err(ExecFailure::simple(RBusError::NotFound, "unknown_action")),
        }
    }

    pub(super) fn exec_ssh_action(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        match req.action.as_str() {
            "status" => self.exec_ssh_status(),
            "enable" => self.exec_ssh_enable(req),
            "disable" => self.exec_ssh_disable(),
            "add_key" => self.exec_ssh_add_key(req),
            "list_keys" => self.exec_ssh_list_keys(),
            "remove_key" => self.exec_ssh_remove_key(req),
            "set_runtime" => self.exec_ssh_set_runtime(req),
            "poll_control" => self.exec_ssh_poll_control(caller),
            _ => Err(ExecFailure::simple(RBusError::NotFound, "unknown_action")),
        }
    }

    fn load_ssh_cfg_if_needed(&mut self) {
        if self.ssh.cfg_loaded {
            return;
        }
        self.ssh.cfg_loaded = true;
        if let Ok(bytes) = self.fs.read_file(SSH_CONFIG_PATH) {
            let (enabled, port) = parse_sshd_cfg(&bytes);
            if let Some(en) = enabled {
                self.ssh.enabled = en;
            }
            if let Some(p) = port {
                self.ssh.port = p;
            }
        }
    }

    fn ensure_ssh_dir(&mut self) -> Result<(), ExecFailure> {
        match self.fs.mkdir("/etc") {
            Ok(_) | Err(VfsError::AlreadyExists) => {}
            Err(err) => return Err(ExecFailure::with_detail(map_vfs_error(err), "mkdir_failed")),
        }
        match self.fs.mkdir(SSH_CONFIG_DIR) {
            Ok(_) | Err(VfsError::AlreadyExists) => Ok(()),
            Err(err) => Err(ExecFailure::with_detail(map_vfs_error(err), "mkdir_failed")),
        }
    }

    fn read_ssh_authorized_keys(&mut self) -> Result<Vec<String>, ExecFailure> {
        match self.fs.read_file(SSH_AUTHORIZED_KEYS_PATH) {
            Ok(bytes) => {
                let text = core::str::from_utf8(&bytes).map_err(|_| {
                    ExecFailure::with_detail(RBusError::Io, "invalid_authorized_keys")
                })?;
                Ok(text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(String::from)
                    .collect())
            }
            Err(VfsError::NotFound) => Ok(Vec::new()),
            Err(err) => Err(ExecFailure::from_vfs(err)),
        }
    }

    fn write_ssh_authorized_keys(&mut self, keys: &[String]) -> Result<(), ExecFailure> {
        self.ensure_ssh_dir()?;
        let mut out = String::new();
        for key in keys {
            out.push_str(key);
            out.push('\n');
        }
        self.fs
            .write_file(SSH_AUTHORIZED_KEYS_PATH, out.as_bytes(), false)
            .map_err(ExecFailure::from_vfs)
    }

    fn ssh_status_payload(&mut self) -> Value {
        self.load_ssh_cfg_if_needed();
        let auth_count = self
            .read_ssh_authorized_keys()
            .map_or(0, |keys| keys.len() as u64);
        Value::Map(vec![
            kv("enabled", Value::Bool(self.ssh.enabled)),
            kv("running", Value::Bool(self.ssh.running)),
            kv("port", Value::U64(u64::from(self.ssh.port))),
            kv("pid", Value::U64(self.ssh.pid)),
            kv(
                "host_fingerprint",
                Value::Str(self.ssh.host_fingerprint.clone()),
            ),
            kv("authorized_keys_count", Value::U64(auth_count)),
            kv("active_sessions", Value::U64(self.ssh.active_sessions)),
            kv("total_logins", Value::U64(self.ssh.total_logins)),
            kv("failed_auths", Value::U64(self.ssh.failed_auths)),
        ])
    }

    fn exec_ssh_status(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let payload = self.ssh_status_payload();
        ok_res(SSH_RESOURCE, payload)
    }

    fn exec_ssh_enable(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        self.load_ssh_cfg_if_needed();
        let port = optional_port(req, "port", DEFAULT_SSH_PORT)?;
        self.ensure_ssh_dir()?;
        let cfg = format!("enabled=1\nport={port}\n");
        self.fs
            .write_file(SSH_CONFIG_PATH, cfg.as_bytes(), false)
            .map_err(ExecFailure::from_vfs)?;
        self.ssh.enabled = true;
        self.ssh.port = port;
        let action = format!("start:{port}");
        self.ssh.pending_control = Some(action.clone());
        ok_res(
            SSH_RESOURCE,
            Value::Map(vec![
                kv("enabled", Value::Bool(true)),
                kv("port", Value::U64(u64::from(port))),
                kv("action", Value::Str(action)),
            ]),
        )
    }

    fn exec_ssh_disable(&mut self) -> Result<ExecSuccess, ExecFailure> {
        self.load_ssh_cfg_if_needed();
        let port = self.ssh.port;
        self.ensure_ssh_dir()?;
        let cfg = format!("enabled=0\nport={port}\n");
        self.fs
            .write_file(SSH_CONFIG_PATH, cfg.as_bytes(), false)
            .map_err(ExecFailure::from_vfs)?;
        self.ssh.enabled = false;
        self.ssh.pending_control = Some(String::from("stop"));
        ok_res(
            SSH_RESOURCE,
            Value::Map(vec![
                kv("enabled", Value::Bool(false)),
                kv("port", Value::U64(u64::from(port))),
                kv("action", Value::Str(String::from("stop"))),
            ]),
        )
    }

    fn exec_ssh_add_key(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let raw_key = require_str_arg(req, "key")?;
        let Some((normalized, new_blob)) = validate_ed25519_key(raw_key) else {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_ssh_ed25519_key",
            ));
        };
        let mut keys = self.read_ssh_authorized_keys()?;
        let exists = keys
            .iter()
            .any(|existing| extract_key_blob(existing) == Some(new_blob.as_str()));
        if exists {
            return ok_res(
                SSH_RESOURCE,
                Value::Map(vec![
                    kv("count", Value::U64(keys.len() as u64)),
                    kv("added", Value::Bool(false)),
                ]),
            );
        }
        if keys.len() >= MAX_SSH_AUTHORIZED_KEYS {
            return Err(ExecFailure::with_detail(
                RBusError::Full,
                "authorized_keys_full",
            ));
        }
        keys.push(normalized);
        self.write_ssh_authorized_keys(&keys)?;
        ok_res(
            SSH_RESOURCE,
            Value::Map(vec![
                kv("count", Value::U64(keys.len() as u64)),
                kv("added", Value::Bool(true)),
            ]),
        )
    }

    fn exec_ssh_list_keys(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let keys = self.read_ssh_authorized_keys()?;
        let count = keys.len() as u64;
        let list = Value::List(keys.into_iter().map(Value::Str).collect());
        ok_res(
            SSH_RESOURCE,
            Value::Map(vec![kv("count", Value::U64(count)), kv("keys", list)]),
        )
    }

    fn exec_ssh_remove_key(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let idx = match req.arg("index") {
            Some(Value::U64(v)) => usize::try_from(*v)
                .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_key_index"))?,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_key_index",
                ));
            }
        };
        let mut keys = self.read_ssh_authorized_keys()?;
        if idx >= keys.len() {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "key_index_out_of_range",
            ));
        }
        keys.remove(idx);
        self.write_ssh_authorized_keys(&keys)?;
        ok_res(
            SSH_RESOURCE,
            Value::Map(vec![
                kv("count", Value::U64(keys.len() as u64)),
                kv("removed", Value::Bool(true)),
                kv("index", Value::U64(idx as u64)),
            ]),
        )
    }

    fn exec_ssh_set_runtime(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        self.load_ssh_cfg_if_needed();
        let running = match req.arg("running") {
            Some(Value::Bool(b)) => *b,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_running_flag",
                ));
            }
        };
        let pid = match req.arg("pid") {
            None | Some(Value::Null) => None,
            Some(Value::U64(v)) => Some(*v),
            Some(_) => return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_pid")),
        };
        let port = match req.arg("port") {
            None | Some(Value::Null) => None,
            Some(Value::U64(v)) if (1..=u64::from(u16::MAX)).contains(v) => Some(*v as u16),
            Some(_) => return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port")),
        };
        let fp = match req.arg("host_fingerprint") {
            None | Some(Value::Null) => None,
            Some(Value::Str(s)) if s.len() <= 128 => Some(s.clone()),
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_host_fingerprint",
                ));
            }
        };
        let active_sessions = match req.arg("active_sessions") {
            None | Some(Value::Null) => None,
            Some(Value::U64(v)) => Some(*v),
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_active_sessions",
                ));
            }
        };
        let total_logins = match req.arg("total_logins") {
            None | Some(Value::Null) => None,
            Some(Value::U64(v)) => Some(*v),
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_total_logins",
                ));
            }
        };
        let failed_auths = match req.arg("failed_auths") {
            None | Some(Value::Null) => None,
            Some(Value::U64(v)) => Some(*v),
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_failed_auths",
                ));
            }
        };

        self.ssh.running = running;
        if let Some(p) = pid {
            self.ssh.pid = p;
        } else if !running {
            self.ssh.pid = 0;
        }
        if let Some(p) = port {
            self.ssh.port = p;
        }
        if let Some(f) = fp {
            self.ssh.host_fingerprint = f;
        }
        if let Some(a) = active_sessions {
            self.ssh.active_sessions = a;
        } else if !running {
            self.ssh.active_sessions = 0;
        }
        if let Some(t) = total_logins {
            self.ssh.total_logins = t;
        }
        if let Some(f) = failed_auths {
            self.ssh.failed_auths = f;
        }

        let payload = self.ssh_status_payload();
        ok_res(SSH_RESOURCE, payload)
    }

    fn exec_ssh_poll_control(&mut self, caller: CallerContext) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        self.load_ssh_cfg_if_needed();
        let action = self.ssh.pending_control.take().unwrap_or_default();
        ok_res(
            SSH_RESOURCE,
            Value::Map(vec![
                kv("action", Value::Str(action)),
                kv("enabled", Value::Bool(self.ssh.enabled)),
                kv("port", Value::U64(u64::from(self.ssh.port))),
            ]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::mock_fs::MockFs;
    use super::super::tests_core::{ADMIN, AGENT};
    use super::*;
    use crate::net_client::{HttpsResult, NetBackend, NetCallError};
    use alloc::boxed::Box;
    use rustic_net::{HttpMethod, Protocol};
    use rustic_rbus::{AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope};

    #[derive(Default)]
    struct MockTcpServerNet {
        listening_port: Option<u16>,
        pending_accept: Option<(u32, [u8; 4], u16)>,
        rx_buf: Vec<u8>,
        tx_seen: Vec<u8>,
        closed_conns: Vec<u32>,
    }

    impl NetBackend for MockTcpServerNet {
        fn set_trust(&mut self, _: &[u8], _: u64) -> Result<(u64, u64), NetCallError> {
            Ok((0, 0))
        }
        fn allow_egress(
            &mut self,
            _: Option<&str>,
            _: Protocol,
            _: u16,
            _: Option<[u8; 4]>,
        ) -> Result<u64, NetCallError> {
            Ok(0)
        }
        fn clear_egress(&mut self) -> Result<(), NetCallError> {
            Ok(())
        }
        fn dns_resolve(&mut self, _: &str, _: [u8; 4], _: u16) -> Result<[u8; 4], NetCallError> {
            Ok([10, 0, 2, 2])
        }
        fn https_request(
            &mut self,
            _: HttpMethod,
            _: &str,
            _: Option<[u8; 4]>,
            _: u16,
            _: &str,
            _: &[u8],
        ) -> Result<HttpsResult, NetCallError> {
            Err(NetCallError::new(RBusError::Unsupported, "unused"))
        }
        fn tcp_listen(&mut self, port: u16) -> Result<(), NetCallError> {
            self.listening_port = Some(port);
            Ok(())
        }
        fn tcp_unlisten(&mut self, port: u16) -> Result<(), NetCallError> {
            if self.listening_port == Some(port) {
                self.listening_port = None;
            }
            Ok(())
        }
        fn tcp_accept(&mut self, port: u16) -> Result<Option<(u32, [u8; 4], u16)>, NetCallError> {
            if self.listening_port == Some(port) {
                Ok(self.pending_accept.take())
            } else {
                Ok(None)
            }
        }
        fn tcp_io(
            &mut self,
            _conn_id: u32,
            tx: &[u8],
            max_rx: usize,
            close_write: bool,
        ) -> Result<(Vec<u8>, u8, usize), NetCallError> {
            self.tx_seen.extend_from_slice(tx);
            let take = self.rx_buf.len().min(max_rx);
            let out: Vec<u8> = self.rx_buf.drain(..take).collect();
            let state = if close_write { 2 } else { 0 };
            Ok((out, state, tx.len()))
        }
        fn tcp_close(&mut self, conn_id: u32) -> Result<(), NetCallError> {
            self.closed_conns.push(conn_id);
            Ok(())
        }
    }

    fn grant_service(e: &mut BrokerEngine<MockFs>, svc: &str, actions: ActionMask, tick: u64) {
        e.handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::Service(String::from(svc)),
                actions,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(10_000),
                snapshot_name: None,
            },
            tick,
        )
        .unwrap();
    }

    fn call(
        e: &mut BrokerEngine<MockFs>,
        caller: CallerContext,
        service: &str,
        action: &str,
        resource: &str,
        args: Vec<(String, Value)>,
        tick: u64,
    ) -> rustic_rbus::CallResponse {
        e.handle_call(
            caller,
            &CallRequest {
                service: String::from(service),
                action: String::from(action),
                resource: String::from(resource),
                args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            tick,
        )
    }

    #[test]
    fn service_net_grant_is_denied_tcp_listen_and_net_listen_grant_succeeds() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let mock = MockTcpServerNet {
            pending_accept: Some((9, [10, 0, 2, 2], 51_111)),
            rx_buf: b"SSH-2.0-Client\r\n".to_vec(),
            ..Default::default()
        };
        engine.attach_net(Box::new(mock));

        // Unprivileged caller holding ONLY `service:net` (e.g. browser-tab).
        grant_service(&mut engine, "net", ActionMask::READ | ActionMask::WRITE, 1);
        assert_eq!(
            call(&mut engine, AGENT, "net", "info", "service:net", vec![], 2).status,
            Ok(())
        );

        // Must be DENIED every passive TCP action regardless of resource string.
        for (action, res, args) in [
            (
                "tcp_listen",
                "service:net",
                vec![kv("port", Value::U64(22))],
            ),
            (
                "tcp_listen",
                NET_LISTEN_RESOURCE,
                vec![kv("port", Value::U64(22))],
            ),
            (
                "tcp_unlisten",
                NET_LISTEN_RESOURCE,
                vec![kv("port", Value::U64(22))],
            ),
            (
                "tcp_accept",
                NET_LISTEN_RESOURCE,
                vec![kv("port", Value::U64(22))],
            ),
            (
                "tcp_io",
                NET_LISTEN_RESOURCE,
                vec![kv("conn_id", Value::U64(9))],
            ),
            (
                "tcp_close",
                NET_LISTEN_RESOURCE,
                vec![kv("conn_id", Value::U64(9))],
            ),
        ] {
            let r = call(&mut engine, AGENT, "net", action, res, args, 3);
            assert_eq!(
                r.status,
                Err(RBusError::Denied),
                "net.{action} must be denied without service:net_listen"
            );
        }

        // Grant explicit `service:net_listen` -> full passive TCP lifecycle succeeds!
        grant_service(
            &mut engine,
            "net_listen",
            ActionMask::READ | ActionMask::WRITE,
            4,
        );

        // Passing wrong resource `"service:net"` is still rejected even with grant.
        let wrong_res = call(
            &mut engine,
            AGENT,
            "net",
            "tcp_listen",
            "service:net",
            vec![kv("port", Value::U64(22))],
            5,
        );
        assert_eq!(wrong_res.status, Err(RBusError::Denied));

        let listen = call(
            &mut engine,
            AGENT,
            "net",
            "tcp_listen",
            NET_LISTEN_RESOURCE,
            vec![kv("port", Value::U64(22))],
            6,
        );
        assert_eq!(listen.status, Ok(()));
        assert_eq!(listen.payload.get("listening"), Some(&Value::Bool(true)));

        let acc = call(
            &mut engine,
            AGENT,
            "net",
            "tcp_accept",
            NET_LISTEN_RESOURCE,
            vec![kv("port", Value::U64(22))],
            7,
        );
        assert_eq!(acc.status, Ok(()));
        assert_eq!(acc.payload.get("conn_id"), Some(&Value::U64(9)));
        assert_eq!(
            acc.payload.get("peer_ip"),
            Some(&Value::Str(String::from("10.0.2.2")))
        );
        assert_eq!(acc.payload.get("peer_port"), Some(&Value::U64(51_111)));

        // Second idle accept returns conn_id=0 and skips audit log spam.
        let idle_acc = call(
            &mut engine,
            AGENT,
            "net",
            "tcp_accept",
            NET_LISTEN_RESOURCE,
            vec![kv("port", Value::U64(22))],
            8,
        );
        assert_eq!(idle_acc.status, Ok(()));
        assert_eq!(idle_acc.payload.get("conn_id"), Some(&Value::U64(0)));
        assert_eq!(idle_acc.audit_seq, 0);

        let io = call(
            &mut engine,
            AGENT,
            "net",
            "tcp_io",
            NET_LISTEN_RESOURCE,
            vec![
                kv("conn_id", Value::U64(9)),
                kv("tx", Value::Bytes(b"SSH-2.0-RusticOS_4.1\r\n".to_vec())),
                kv("max_rx", Value::U64(1024)),
            ],
            9,
        );
        assert_eq!(io.status, Ok(()));
        assert_eq!(io.audit_seq, 0);
        assert_eq!(
            io.payload.get("rx"),
            Some(&Value::Bytes(b"SSH-2.0-Client\r\n".to_vec()))
        );
        assert_eq!(io.payload.get("tx_accepted"), Some(&Value::U64(22)));
        assert_eq!(io.payload.get("state_code"), Some(&Value::U64(0)));

        let close = call(
            &mut engine,
            AGENT,
            "net",
            "tcp_close",
            NET_LISTEN_RESOURCE,
            vec![kv("conn_id", Value::U64(9))],
            10,
        );
        assert_eq!(close.status, Ok(()));
        assert!(close.audit_seq > 0);

        let unlisten = call(
            &mut engine,
            AGENT,
            "net",
            "tcp_unlisten",
            NET_LISTEN_RESOURCE,
            vec![kv("port", Value::U64(22))],
            11,
        );
        assert_eq!(unlisten.status, Ok(()));
        assert_eq!(
            engine.audit_log().entries().last().unwrap().resource,
            NET_LISTEN_RESOURCE
        );
    }

    #[test]
    fn ssh_service_persists_cfg_keys_runtime_and_poll_control() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let valid_key1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyOneForRusticOsSshDaemon000000001 joe@host";
        let valid_key2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyTwoForRusticOsSshDaemon000000002 ci@host";

        // 1. Enable defaults to port 22, writes /etc/ssh/sshd.cfg, queues "start:22".
        let en = call(&mut engine, ADMIN, "ssh", "enable", SSH_RESOURCE, vec![], 1);
        assert_eq!(en.status, Ok(()));
        assert_eq!(
            engine.fs().files.get(SSH_CONFIG_PATH).map(Vec::as_slice),
            Some(b"enabled=1\nport=22\n".as_slice())
        );

        let ctl1 = call(
            &mut engine,
            ADMIN,
            "ssh",
            "poll_control",
            SSH_RESOURCE,
            vec![],
            2,
        );
        assert_eq!(ctl1.status, Ok(()));
        assert_eq!(
            ctl1.payload.get("action"),
            Some(&Value::Str(String::from("start:22")))
        );
        assert_eq!(ctl1.payload.get("enabled"), Some(&Value::Bool(true)));
        assert_eq!(ctl1.payload.get("port"), Some(&Value::U64(22)));

        // Second poll returns empty string, preserves enabled+port, and skips audit spam.
        let ctl_empty = call(
            &mut engine,
            ADMIN,
            "ssh",
            "poll_control",
            SSH_RESOURCE,
            vec![],
            3,
        );
        assert_eq!(ctl_empty.status, Ok(()));
        assert_eq!(
            ctl_empty.payload.get("action"),
            Some(&Value::Str(String::new()))
        );
        assert_eq!(ctl_empty.payload.get("enabled"), Some(&Value::Bool(true)));
        assert_eq!(ctl_empty.payload.get("port"), Some(&Value::U64(22)));
        assert_eq!(ctl_empty.audit_seq, 0);

        // Non-admin is denied poll_control even if granted service:ssh ADMIN.
        grant_service(
            &mut engine,
            "ssh",
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
            4,
        );
        let denied_ctl = call(
            &mut engine,
            AGENT,
            "ssh",
            "poll_control",
            SSH_RESOURCE,
            vec![],
            5,
        );
        assert_eq!(denied_ctl.status, Err(RBusError::Denied));

        // 2. Authorized keys validation, deduplication, listing, and removal.
        for bad in [
            "ssh-rsa AAAAB3NzaC1yc2E= old@host",
            "ssh-ed25519 not!valid@base64",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\ninjected",
        ] {
            let r = call(
                &mut engine,
                AGENT,
                "ssh",
                "add_key",
                SSH_RESOURCE,
                vec![kv("key", Value::Str(String::from(bad)))],
                6,
            );
            assert_eq!(r.status, Err(RBusError::Invalid), "must reject `{bad}`");
        }

        let add1 = call(
            &mut engine,
            AGENT,
            "ssh",
            "add_key",
            SSH_RESOURCE,
            vec![kv("key", Value::Str(String::from(valid_key1)))],
            7,
        );
        assert_eq!(add1.status, Ok(()));
        assert_eq!(add1.payload.get("count"), Some(&Value::U64(1)));
        assert_eq!(add1.payload.get("added"), Some(&Value::Bool(true)));

        // Duplicate key is deduplicated cleanly.
        let dup = call(
            &mut engine,
            AGENT,
            "ssh",
            "add_key",
            SSH_RESOURCE,
            vec![kv("key", Value::Str(String::from(valid_key1)))],
            8,
        );
        assert_eq!(dup.status, Ok(()));
        assert_eq!(dup.payload.get("count"), Some(&Value::U64(1)));
        assert_eq!(dup.payload.get("added"), Some(&Value::Bool(false)));

        let add2 = call(
            &mut engine,
            AGENT,
            "ssh",
            "add_key",
            SSH_RESOURCE,
            vec![kv("key", Value::Str(String::from(valid_key2)))],
            9,
        );
        assert_eq!(add2.status, Ok(()));
        assert_eq!(add2.payload.get("count"), Some(&Value::U64(2)));

        let listed = call(
            &mut engine,
            AGENT,
            "ssh",
            "list_keys",
            SSH_RESOURCE,
            vec![],
            10,
        );
        assert_eq!(listed.status, Ok(()));
        assert_eq!(listed.payload.get("count"), Some(&Value::U64(2)));

        let rm = call(
            &mut engine,
            AGENT,
            "ssh",
            "remove_key",
            SSH_RESOURCE,
            vec![kv("index", Value::U64(0))],
            11,
        );
        assert_eq!(rm.status, Ok(()));
        assert_eq!(rm.payload.get("count"), Some(&Value::U64(1)));
        let persisted =
            core::str::from_utf8(engine.fs().files.get(SSH_AUTHORIZED_KEYS_PATH).unwrap()).unwrap();
        assert_eq!(persisted, format!("{valid_key2}\n"));

        // 3. set_runtime updates live telemetry reflected by ssh.status.
        let rt = call(
            &mut engine,
            AGENT,
            "ssh",
            "set_runtime",
            SSH_RESOURCE,
            vec![
                kv("running", Value::Bool(true)),
                kv("pid", Value::U64(42)),
                kv(
                    "host_fingerprint",
                    Value::Str(String::from("SHA256:rustic")),
                ),
                kv("active_sessions", Value::U64(1)),
                kv("total_logins", Value::U64(3)),
                kv("failed_auths", Value::U64(2)),
            ],
            12,
        );
        assert_eq!(rt.status, Ok(()));
        let st = call(
            &mut engine,
            AGENT,
            "ssh",
            "status",
            SSH_RESOURCE,
            vec![],
            13,
        );
        assert_eq!(st.status, Ok(()));
        assert_eq!(st.payload.get("enabled"), Some(&Value::Bool(true)));
        assert_eq!(st.payload.get("running"), Some(&Value::Bool(true)));
        assert_eq!(st.payload.get("port"), Some(&Value::U64(22)));
        assert_eq!(st.payload.get("pid"), Some(&Value::U64(42)));
        assert_eq!(
            st.payload.get("host_fingerprint"),
            Some(&Value::Str(String::from("SHA256:rustic")))
        );
        assert_eq!(
            st.payload.get("authorized_keys_count"),
            Some(&Value::U64(1))
        );
        assert_eq!(st.payload.get("active_sessions"), Some(&Value::U64(1)));
        assert_eq!(st.payload.get("total_logins"), Some(&Value::U64(3)));
        assert_eq!(st.payload.get("failed_auths"), Some(&Value::U64(2)));

        // 4. Disable writes enabled=0 and queues "stop".
        let dis = call(
            &mut engine,
            ADMIN,
            "ssh",
            "disable",
            SSH_RESOURCE,
            vec![],
            14,
        );
        assert_eq!(dis.status, Ok(()));
        assert_eq!(
            engine.fs().files.get(SSH_CONFIG_PATH).map(Vec::as_slice),
            Some(b"enabled=0\nport=22\n".as_slice())
        );
        let ctl_stop = call(
            &mut engine,
            ADMIN,
            "ssh",
            "poll_control",
            SSH_RESOURCE,
            vec![],
            15,
        );
        assert_eq!(
            ctl_stop.payload.get("action"),
            Some(&Value::Str(String::from("stop")))
        );
        assert_eq!(ctl_stop.payload.get("enabled"), Some(&Value::Bool(false)));
        assert_eq!(ctl_stop.payload.get("port"), Some(&Value::U64(22)));
    }

    #[test]
    fn ssh_poll_control_loads_persisted_cfg_and_returns_enabled_and_port() {
        let mut fs = MockFs::new();
        fs.seed_file(SSH_CONFIG_PATH, b"enabled=1\nport=2222\n");
        let mut engine = BrokerEngine::new(fs);
        let ctl = call(
            &mut engine,
            ADMIN,
            "ssh",
            "poll_control",
            SSH_RESOURCE,
            vec![],
            1,
        );
        assert_eq!(ctl.status, Ok(()));
        assert_eq!(ctl.payload.get("action"), Some(&Value::Str(String::new())));
        assert_eq!(ctl.payload.get("enabled"), Some(&Value::Bool(true)));
        assert_eq!(ctl.payload.get("port"), Some(&Value::U64(2222)));
        assert_eq!(ctl.audit_seq, 0);
    }

    #[test]
    fn ssh_status_loads_persisted_cfg_on_fresh_broker() {
        let mut fs = MockFs::new();
        fs.seed_file(SSH_CONFIG_PATH, b"enabled=1\nport=2222\n");
        fs.seed_file(
            SSH_AUTHORIZED_KEYS_PATH,
            b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForRestartTest0000000000000000000001 a@b\n",
        );
        let mut engine = BrokerEngine::new(fs);
        let st = call(&mut engine, ADMIN, "ssh", "status", SSH_RESOURCE, vec![], 1);
        assert_eq!(st.status, Ok(()));
        assert_eq!(st.payload.get("enabled"), Some(&Value::Bool(true)));
        assert_eq!(st.payload.get("port"), Some(&Value::U64(2222)));
        assert_eq!(
            st.payload.get("authorized_keys_count"),
            Some(&Value::U64(1))
        );
    }
}
