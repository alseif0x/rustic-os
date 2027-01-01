// SPDX-License-Identifier: Apache-2.0
//! Unit tests for the Ring-3 SSH daemon event loop, host key persistence,
//! publickey/password auth, remote exec, interactive PTY shell, and graceful shutdown.
#![forbid(unsafe_code)]

use super::*;
use alloc::collections::{BTreeMap, VecDeque};
use rustic_crypto::{ed25519_sign, ed25519_verify, x25519_base, x25519_diffie_hellman};
use rustic_ssh::{
    ChaCha20Poly1305Ssh, ExchangeHashInputs, SERVER_BANNER, SshReader, SshWriter,
    compute_exchange_hash, decode_ed25519_pubkey_blob, decode_ed25519_signature_blob,
    derive_chachapoly_keys, encode_ed25519_pubkey_blob, encode_ed25519_signature_blob,
    encode_plaintext_packet, format_authorized_key_line, try_decode_plaintext_packet,
};

#[derive(Default)]
struct MockConn {
    c2s: Vec<u8>,
    s2c: Vec<u8>,
    state: u64,
}

struct MockDaemonBus {
    clock: u64,
    pid: u64,
    ssh_enabled: bool,
    listening_ports: Vec<u16>,
    unlistened_ports: Vec<u16>,
    pending_accepts: VecDeque<u32>,
    conns: BTreeMap<u32, MockConn>,
    closed_conns: Vec<u32>,
    authorized_keys: Vec<String>,
    files: BTreeMap<String, String>,
    admin_user: String,
    admin_pass: String,
    runtime_running: bool,
    runtime_fp: String,
    runtime_logins: u64,
    runtime_failed: u64,
    ssh_status_polls: u64,
    sleeps: u64,
    async_ota_enabled: bool,
    ota_poll_queue: VecDeque<Value>,
    ota_last_status: Option<Value>,
}

impl MockDaemonBus {
    fn new() -> Self {
        Self {
            clock: 100,
            pid: 55,
            ssh_enabled: true,
            listening_ports: Vec::new(),
            unlistened_ports: Vec::new(),
            pending_accepts: VecDeque::new(),
            conns: BTreeMap::new(),
            closed_conns: Vec::new(),
            authorized_keys: Vec::new(),
            files: BTreeMap::new(),
            admin_user: String::from("joe"),
            admin_pass: String::from("rustic-admin-pw"),
            runtime_running: false,
            runtime_fp: String::new(),
            runtime_logins: 0,
            runtime_failed: 0,
            ssh_status_polls: 0,
            sleeps: 0,
            async_ota_enabled: false,
            ota_poll_queue: VecDeque::new(),
            ota_last_status: None,
        }
    }

    fn take_s2c(&mut self, conn_id: u32) -> Vec<u8> {
        core::mem::take(&mut self.conns.get_mut(&conn_id).unwrap().s2c)
    }
}

impl SshBus for MockDaemonBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        let ok = |payload| {
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        };
        let err = |e| {
            Ok(CallResponse {
                status: Err(e),
                new_version: None,
                payload: Value::Null,
                audit_seq: 1,
            })
        };

        match (req.service.as_str(), req.action.as_str()) {
            ("net", "tcp_listen") => {
                assert_eq!(req.resource, NET_LISTEN_RESOURCE);
                let port = req.arg("port").and_then(Value::as_u64).unwrap() as u16;
                self.listening_ports.push(port);
                ok(Value::Map(vec![kv("listening", Value::Bool(true))]))
            }
            ("net", "tcp_unlisten") => {
                assert_eq!(req.resource, NET_LISTEN_RESOURCE);
                let port = req.arg("port").and_then(Value::as_u64).unwrap() as u16;
                self.unlistened_ports.push(port);
                ok(Value::Map(vec![kv("listening", Value::Bool(false))]))
            }
            ("net", "tcp_accept") => {
                assert_eq!(req.resource, NET_LISTEN_RESOURCE);
                let cid = self.pending_accepts.pop_front().unwrap_or(0);
                ok(Value::Map(vec![
                    kv("accepted", Value::Bool(cid != 0)),
                    kv("conn_id", Value::U64(u64::from(cid))),
                ]))
            }
            ("net", "tcp_io") => {
                assert_eq!(req.resource, NET_LISTEN_RESOURCE);
                let cid = req.arg("conn_id").and_then(Value::as_u64).unwrap() as u32;
                let max_rx = req.arg("max_rx").and_then(Value::as_u64).unwrap_or(4096) as usize;
                let close_write = req
                    .arg("close_write")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let tx = match req.arg("tx") {
                    Some(Value::Bytes(b)) => b.as_slice(),
                    _ => &[],
                };
                let Some(c) = self.conns.get_mut(&cid) else {
                    return err(RBusError::NotFound);
                };
                c.s2c.extend_from_slice(tx);
                if close_write {
                    c.state = TCP_STATE_FIN_WAIT;
                }
                let take = c.c2s.len().min(max_rx);
                let rx: Vec<u8> = c.c2s.drain(..take).collect();
                ok(Value::Map(vec![
                    kv("rx", Value::Bytes(rx)),
                    kv("state_code", Value::U64(c.state)),
                    kv("tx_accepted", Value::U64(tx.len() as u64)),
                ]))
            }
            ("net", "tcp_close") => {
                assert_eq!(req.resource, NET_LISTEN_RESOURCE);
                let cid = req.arg("conn_id").and_then(Value::as_u64).unwrap() as u32;
                self.closed_conns.push(cid);
                if let Some(c) = self.conns.get_mut(&cid) {
                    c.state = TCP_STATE_CLOSED;
                }
                ok(Value::Map(vec![kv("closed", Value::Bool(true))]))
            }
            ("ssh", "status") => {
                self.ssh_status_polls += 1;
                ok(Value::Map(vec![kv(
                    "enabled",
                    Value::Bool(self.ssh_enabled),
                )]))
            }
            ("ssh", "list_keys") => ok(Value::Map(vec![kv(
                "keys",
                Value::List(
                    self.authorized_keys
                        .iter()
                        .cloned()
                        .map(Value::Str)
                        .collect(),
                ),
            )])),
            ("ssh", "set_runtime") => {
                self.runtime_running = req.arg("running").and_then(Value::as_bool).unwrap_or(false);
                if let Some(fp) = req.arg("host_fingerprint").and_then(Value::as_str) {
                    self.runtime_fp = String::from(fp);
                }
                if let Some(l) = req.arg("total_logins").and_then(Value::as_u64) {
                    self.runtime_logins = l;
                }
                if let Some(f) = req.arg("failed_auths").and_then(Value::as_u64) {
                    self.runtime_failed = f;
                }
                ok(Value::Map(vec![kv(
                    "running",
                    Value::Bool(self.runtime_running),
                )]))
            }
            ("session", "verify_admin") => {
                let user = req.arg("username").and_then(Value::as_str).unwrap_or("");
                let pass = req.arg("password").and_then(Value::as_str).unwrap_or("");
                if user == self.admin_user && pass == self.admin_pass {
                    ok(Value::Map(vec![kv("verified", Value::Bool(true))]))
                } else {
                    err(RBusError::Denied)
                }
            }
            ("vfs", "read") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                match self.files.get(path) {
                    Some(body) => ok(Value::Map(vec![kv("content", Value::Str(body.clone()))])),
                    None => err(RBusError::NotFound),
                }
            }
            ("vfs", "write") => {
                let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                let body = req.arg("content").and_then(Value::as_str).unwrap_or("");
                self.files.insert(String::from(path), String::from(body));
                ok(Value::Map(vec![kv("path", Value::Str(String::from(path)))]))
            }
            ("vfs", "mkdir") => ok(Value::Map(vec![kv("ino", Value::U64(1))])),
            ("net", "wifi_status") => ok(Value::Map(vec![
                kv("vm_running", Value::Bool(true)),
                kv("guest_log", Value::Str(String::from("line1\nBT-OK\n"))),
            ])),
            ("net", "ntp") => ok(Value::Map(vec![
                kv("synced", Value::Bool(true)),
                kv("unix_secs", Value::U64(1_798_723_200)),
                kv("ntp_offset_secs", Value::Str(String::from("0"))),
                kv("stratum", Value::U64(2)),
                kv("server_ip", Value::Str(String::from("162.159.200.1"))),
            ])),
            ("net", "bt_scan_start") => ok(Value::Map(vec![
                kv("running", Value::Bool(false)),
                kv("done", Value::Bool(true)),
                kv("error", Value::Str(String::new())),
                kv("count", Value::U64(1)),
                kv(
                    "devices",
                    Value::List(vec![Value::Map(vec![
                        kv("addr", Value::Str(String::from("11:22:33:44:55:66"))),
                        kv("name", Value::Str(String::from("Earbuds"))),
                        kv("rssi_dbm", Value::Str(String::from("-52"))),
                        kv("paired", Value::Bool(true)),
                    ])]),
                ),
            ])),
            ("ui", "info") => ok(Value::Map(vec![
                kv("width", Value::U64(1280)),
                kv("height", Value::U64(800)),
                kv("scale_pct", Value::U64(100)),
                kv("theme", Value::Str(String::from("dark"))),
                kv("fps", Value::U64(60)),
                kv("windows", Value::U64(1)),
            ])),
            ("ui", "perf") => ok(Value::Map(vec![
                kv("avg_frame_us", Value::U64(1350)),
                kv("last_frame_us", Value::U64(920)),
                kv("frames_rendered", Value::U64(4096)),
                kv("last_dirty_pct", Value::U64(12)),
                kv("simd", Value::Str(String::from("avx2"))),
            ])),
            ("ui", "windows") => ok(Value::Map(vec![kv(
                "windows",
                Value::List(vec![Value::Map(vec![
                    kv("id", Value::U64(7)),
                    kv("title", Value::Str(String::from("Browser"))),
                    kv("x", Value::U64(20)),
                    kv("y", Value::U64(36)),
                    kv("w", Value::U64(900)),
                    kv("h", Value::U64(600)),
                    kv("focused", Value::Bool(true)),
                    kv("minimized", Value::Bool(false)),
                    kv("maximized", Value::Bool(false)),
                ])]),
            )])),
            ("net", "list_egress") => ok(Value::Map(vec![
                kv("profile", Value::Str(String::from("public_web"))),
                kv("count", Value::U64(1)),
                kv(
                    "rules",
                    Value::List(vec![Value::Str(String::from("https *:443"))]),
                ),
                kv("dns_cache_entries", Value::U64(1)),
                kv("dns_cache_hits", Value::U64(2)),
            ])),
            ("sys", "telemetry") => ok(Value::Map(vec![
                kv("free_frames", Value::U64(512)),
                kv("total_frames", Value::U64(1024)),
                kv("heap_pages", Value::U64(16)),
                kv("ipc_channels", Value::U64(6)),
                kv("cpu_usage_pct", Value::U64(5)),
                kv("cpu_cores", Value::U64(4)),
                kv(
                    "procs",
                    Value::List(vec![Value::Map(vec![
                        kv("pid", Value::U64(1)),
                        kv("name", Value::Str(String::from("supervisor"))),
                        kv("role", Value::Str(String::from("System"))),
                        kv("killable", Value::Bool(false)),
                        kv("cpu_pct", Value::U64(1)),
                    ])]),
                ),
            ])),
            ("net", "allow_egress") => ok(Value::Map(vec![
                kv("allowed", Value::Bool(true)),
                kv("rules", Value::U64(2)),
            ])),
            ("pkg", "slots") => ok(Value::Map(vec![
                kv("active_slot", Value::Str(String::from("A"))),
                kv("boot_active_slot", Value::Str(String::from("A"))),
                kv("boot_pending_slot", Value::Str(String::from("-"))),
                kv("health_confirmed", Value::Bool(true)),
                kv("os_version", Value::Str(String::from("4.1.0"))),
                kv("esp_mounted", Value::Bool(true)),
            ])),
            ("pkg", "check_update") => ok(Value::Map(vec![
                kv("update_available", Value::Bool(true)),
                kv("current_version", Value::Str(String::from("4.1.0"))),
                kv("available_version", Value::Str(String::from("4.2.0"))),
                kv("pkg_name", Value::Str(String::from("sys-update"))),
                kv("size_bytes", Value::U64(12_000_000)),
                kv("sha256", Value::Str(String::from("abcdef0123456789"))),
            ])),
            ("pkg", "ota_start") if self.async_ota_enabled => {
                let status = self
                    .ota_poll_queue
                    .pop_front()
                    .unwrap_or_else(|| self.ota_last_status.clone().unwrap_or(Value::Null));
                self.ota_last_status = Some(status.clone());
                ok(status)
            }
            ("pkg", "ota_poll") if self.async_ota_enabled => {
                let status = self
                    .ota_poll_queue
                    .pop_front()
                    .unwrap_or_else(|| self.ota_last_status.clone().unwrap_or(Value::Null));
                self.ota_last_status = Some(status.clone());
                ok(status)
            }
            ("pkg", "ota_cancel") if self.async_ota_enabled => {
                let status = Value::Map(vec![
                    kv("job_id", Value::U64(3)),
                    kv("state", Value::Str(String::from("cancelled"))),
                    kv("running", Value::Bool(false)),
                    kv("done", Value::Bool(true)),
                    kv("error", Value::Str(String::new())),
                ]);
                self.ota_last_status = Some(status.clone());
                self.ota_poll_queue.clear();
                ok(status)
            }
            ("pkg", "sys_upgrade") => ok(Value::Map(vec![
                kv("active_slot", Value::Str(String::from("B"))),
                kv("boot_active_slot", Value::Str(String::from("B"))),
                kv("boot_pending_slot", Value::Str(String::from("B"))),
                kv("esp_flashed", Value::Bool(true)),
                kv("reboot_required", Value::Bool(true)),
                kv("os_version", Value::Str(String::from("4.2.0"))),
                kv(
                    "kernel_sha256",
                    Value::Str(String::from("feedface00112233")),
                ),
            ])),
            ("pkg", "health_confirm") => ok(Value::Map(vec![
                kv("active_slot", Value::Str(String::from("B"))),
                kv("boot_active_slot", Value::Str(String::from("B"))),
                kv("boot_healthy_slot", Value::Str(String::from("B"))),
                kv("boot_pending_slot", Value::Str(String::from("-"))),
                kv("health_confirmed", Value::Bool(true)),
                kv("os_version", Value::Str(String::from("4.2.0"))),
            ])),
            ("sys", "power") => ok(Value::Map(vec![
                kv("accepted", Value::Bool(true)),
                kv(
                    "action",
                    Value::Str(String::from(
                        req.arg("action").and_then(Value::as_str).unwrap_or(""),
                    )),
                ),
            ])),
            _ => err(RBusError::NotFound),
        }
    }

    fn clock_ticks(&self) -> u64 {
        self.clock
    }

    fn my_pid(&self) -> u64 {
        self.pid
    }

    fn entropy_hint(&self) -> u64 {
        0xdead_beef_cafe_0001
    }

    fn sleep_tick(&mut self) {
        self.sleeps += 1;
        self.clock += 1;
    }
}

struct TestSshClient {
    banner: &'static [u8],
    kexinit: Vec<u8>,
    eph_priv: [u8; 32],
    tx_seq: u32,
    rx_seq: u32,
    tx_cipher: Option<ChaCha20Poly1305Ssh>,
    rx_cipher: Option<ChaCha20Poly1305Ssh>,
    rx_buf: Vec<u8>,
    session_id: [u8; 32],
}

impl TestSshClient {
    fn new() -> Self {
        let mut kex = SshWriter::new();
        kex.write_u8(20); // KEXINIT
        kex.write_raw(&[0x5au8; 16]);
        kex.write_name_list(&["curve25519-sha256"]);
        kex.write_name_list(&["ssh-ed25519"]);
        kex.write_name_list(&["chacha20-poly1305@openssh.com"]);
        kex.write_name_list(&["chacha20-poly1305@openssh.com"]);
        kex.write_name_list(&["hmac-sha2-256"]);
        kex.write_name_list(&["hmac-sha2-256"]);
        kex.write_name_list(&["none"]);
        kex.write_name_list(&["none"]);
        kex.write_name_list(&[]);
        kex.write_name_list(&[]);
        kex.write_bool(false);
        kex.write_u32(0);
        Self {
            banner: b"SSH-2.0-TestClient_1.0",
            kexinit: kex.into_bytes(),
            eph_priv: [0x33u8; 32],
            tx_seq: 0,
            rx_seq: 0,
            tx_cipher: None,
            rx_cipher: None,
            rx_buf: Vec::new(),
            session_id: [0u8; 32],
        }
    }

    fn send_pkt(&mut self, payload: &[u8]) -> Vec<u8> {
        let out = match &self.tx_cipher {
            Some(c) => c.seal_packet(self.tx_seq, payload, &[0x22u8; 16]).unwrap(),
            None => encode_plaintext_packet(payload, &[0x22u8; 16]).unwrap(),
        };
        self.tx_seq += 1;
        out
    }

    fn recv_pkt(&mut self) -> Vec<u8> {
        let (payload, used) = match &self.rx_cipher {
            Some(c) => c.try_open_packet(self.rx_seq, &self.rx_buf).unwrap(),
            None => try_decode_plaintext_packet(&self.rx_buf).unwrap(),
        }
        .expect("expected complete SSH packet from server");
        self.rx_buf.drain(..used);
        self.rx_seq += 1;
        payload
    }

    fn handshake(&mut self, daemon: &mut SshDaemon, bus: &mut MockDaemonBus, conn_id: u32) {
        bus.conns.insert(conn_id, MockConn::default());
        bus.pending_accepts.push_back(conn_id);
        assert_eq!(daemon.step(bus), DaemonStep::Active);

        // Server sends banner immediately on first tcp_io.
        let srv_banner = bus.take_s2c(conn_id);
        assert_eq!(srv_banner, b"SSH-2.0-RusticOS_4.1\r\n");

        // Client sends banner + KEXINIT + KEX_ECDH_INIT.
        let mut wire = Vec::new();
        wire.extend_from_slice(self.banner);
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(&self.send_pkt(&self.kexinit.clone()));
        let q_c = x25519_base(&self.eph_priv);
        let mut init = SshWriter::new();
        init.write_u8(30); // KEX_ECDH_INIT
        init.write_string(&q_c);
        wire.extend_from_slice(&self.send_pkt(init.as_slice()));
        bus.conns
            .get_mut(&conn_id)
            .unwrap()
            .c2s
            .extend_from_slice(&wire);

        assert_eq!(daemon.step(bus), DaemonStep::Active);
        assert_eq!(daemon.step(bus), DaemonStep::Active);
        self.rx_buf.extend_from_slice(&bus.take_s2c(conn_id));

        let srv_kexinit = self.recv_pkt();
        let reply = self.recv_pkt();
        assert_eq!(reply[0], 31);
        let mut r = SshReader::new(&reply[1..]);
        let k_s = r.read_string().unwrap();
        let q_s_slice = r.read_string().unwrap();
        let sig_blob = r.read_string().unwrap();
        let mut q_s = [0u8; 32];
        q_s.copy_from_slice(q_s_slice);

        let shared_k = x25519_diffie_hellman(&self.eph_priv, &q_s).unwrap();
        let h = compute_exchange_hash(&ExchangeHashInputs {
            client_banner: self.banner,
            server_banner: SERVER_BANNER.as_bytes(),
            client_kexinit: &self.kexinit,
            server_kexinit: &srv_kexinit,
            host_key_blob: k_s,
            client_eph_pub: &q_c,
            server_eph_pub: &q_s,
            shared_secret: &shared_k,
        });
        self.session_id = h;
        let host_pub = decode_ed25519_pubkey_blob(k_s).unwrap();
        let sig = decode_ed25519_signature_blob(sig_blob).unwrap();
        ed25519_verify(&host_pub, &h, &sig).unwrap();
        assert_eq!(self.recv_pkt(), [21]); // NEWKEYS

        let (c2s_k, s2c_k) = derive_chachapoly_keys(&shared_k, &h, &h);
        self.rx_cipher = Some(ChaCha20Poly1305Ssh::new(&s2c_k));

        let mut msg = self.send_pkt(&[21]);
        self.tx_cipher = Some(ChaCha20Poly1305Ssh::new(&c2s_k));
        let mut svc = SshWriter::new();
        svc.write_u8(5); // SERVICE_REQUEST
        svc.write_str("ssh-userauth");
        msg.extend_from_slice(&self.send_pkt(svc.as_slice()));
        bus.conns
            .get_mut(&conn_id)
            .unwrap()
            .c2s
            .extend_from_slice(&msg);

        daemon.step(bus);
        daemon.step(bus);
        self.rx_buf.extend_from_slice(&bus.take_s2c(conn_id));
        assert_eq!(self.recv_pkt()[0], 6); // SERVICE_ACCEPT
    }
}

#[test]
fn daemon_full_pubkey_exec_and_graceful_disable_lifecycle() {
    let mut bus = MockDaemonBus::new();
    let user_seed = [0x44u8; 32];
    let user_pub = ed25519_public_from_seed(&user_seed);
    bus.authorized_keys
        .push(format_authorized_key_line(&user_pub, Some("joe@host")));

    let mut daemon = SshDaemon::start(&mut bus, 2222).unwrap();
    assert_eq!(bus.listening_ports, vec![2222]);
    assert!(bus.runtime_running);
    assert!(bus.runtime_fp.starts_with("SHA256:"));
    assert!(bus.files.contains_key(HOST_KEY_PATH));

    // Second start on same mock VFS reloads the exact persisted host key fingerprint!
    let persisted_fp = String::from(daemon.host_fingerprint());
    let mut client = TestSshClient::new();
    client.handshake(&mut daemon, &mut bus, 7);

    // Publickey auth with signed SSH_MSG_USERAUTH_REQUEST.
    let pub_blob = encode_ed25519_pubkey_blob(&user_pub);
    let mut signed = SshWriter::new();
    signed.write_string(&client.session_id);
    signed.write_u8(50);
    signed.write_str("joe");
    signed.write_str("ssh-connection");
    signed.write_str("publickey");
    signed.write_bool(true);
    signed.write_str("ssh-ed25519");
    signed.write_string(&pub_blob);
    let sig = ed25519_sign(&user_seed, signed.as_slice());
    let sig_blob = encode_ed25519_signature_blob(&sig);

    let mut auth_req = SshWriter::new();
    auth_req.write_u8(50);
    auth_req.write_str("joe");
    auth_req.write_str("ssh-connection");
    auth_req.write_str("publickey");
    auth_req.write_bool(true);
    auth_req.write_str("ssh-ed25519");
    auth_req.write_string(&pub_blob);
    auth_req.write_string(&sig_blob);

    let mut open = SshWriter::new();
    open.write_u8(90); // CHANNEL_OPEN
    open.write_str("session");
    open.write_u32(0);
    open.write_u32(65536);
    open.write_u32(32768);

    let mut exec_req = SshWriter::new();
    exec_req.write_u8(98); // CHANNEL_REQUEST
    exec_req.write_u32(0);
    exec_req.write_str("exec");
    exec_req.write_bool(true);
    exec_req.write_str("uname -a && whoami");

    let mut batch = client.send_pkt(auth_req.as_slice());
    batch.extend_from_slice(&client.send_pkt(open.as_slice()));
    batch.extend_from_slice(&client.send_pkt(exec_req.as_slice()));
    bus.conns.get_mut(&7).unwrap().c2s.extend_from_slice(&batch);

    daemon.step(&mut bus);
    daemon.step(&mut bus);
    client.rx_buf.extend_from_slice(&bus.take_s2c(7));

    assert_eq!(client.recv_pkt(), [52]); // USERAUTH_SUCCESS
    assert_eq!(client.recv_pkt()[0], 91); // CHANNEL_OPEN_CONFIRMATION
    assert_eq!(client.recv_pkt()[0], 99); // CHANNEL_SUCCESS
    let data_pkt = client.recv_pkt();
    assert_eq!(data_pkt[0], 94); // CHANNEL_DATA
    let mut dr = SshReader::new(&data_pkt[1..]);
    let _peer_ch = dr.read_u32().unwrap();
    let stdout = core::str::from_utf8(dr.read_string().unwrap()).unwrap();
    assert_eq!(stdout, "RusticOS 5.3 x86_64 UEFI\njoe\n");
    let exit_pkt = client.recv_pkt();
    assert_eq!(exit_pkt[0], 98); // exit-status
    assert_eq!(client.recv_pkt()[0], 96); // CHANNEL_EOF
    assert_eq!(client.recv_pkt()[0], 97); // CHANNEL_CLOSE
    assert_eq!(bus.runtime_logins, 1);

    // Client replies CHANNEL_CLOSE -> daemon closes TCP cleanly.
    let mut ch_close = SshWriter::new();
    ch_close.write_u8(97);
    ch_close.write_u32(0);
    let close_wire = client.send_pkt(ch_close.as_slice());
    bus.conns
        .get_mut(&7)
        .unwrap()
        .c2s
        .extend_from_slice(&close_wire);
    daemon.step(&mut bus);
    daemon.step(&mut bus);
    assert_eq!(daemon.active_sessions(), 0);
    assert!(bus.closed_conns.contains(&7));

    // Disabling SSH triggers StopRequested on status poll boundary and clean unlisten.
    bus.ssh_enabled = false;
    let mut stopped = false;
    for _ in 0..=STATUS_POLL_INTERVAL {
        if daemon.step(&mut bus) == DaemonStep::StopRequested {
            stopped = true;
            break;
        }
    }
    assert!(stopped);
    daemon.shutdown(&mut bus);
    assert_eq!(bus.unlistened_ports, vec![2222]);
    assert!(!bus.runtime_running);

    // Restarting reloads the exact persisted host key.
    let daemon2 = SshDaemon::start(&mut bus, 2222).unwrap();
    assert_eq!(daemon2.host_fingerprint(), persisted_fp);
    daemon2.shutdown(&mut bus);
}

#[test]
fn daemon_interactive_shell_with_password_auth_and_ctrl_c() {
    let mut bus = MockDaemonBus::new();
    let mut daemon = SshDaemon::start(&mut bus, 22).unwrap();
    let mut client = TestSshClient::new();
    client.handshake(&mut daemon, &mut bus, 11);

    // Wrong password increments failed_auths, right password authenticates via session.verify_admin.
    let mut bad_pw = SshWriter::new();
    bad_pw.write_u8(50);
    bad_pw.write_str("joe");
    bad_pw.write_str("ssh-connection");
    bad_pw.write_str("password");
    bad_pw.write_bool(false);
    bad_pw.write_str("nope");

    let mut good_pw = SshWriter::new();
    good_pw.write_u8(50);
    good_pw.write_str("joe");
    good_pw.write_str("ssh-connection");
    good_pw.write_str("password");
    good_pw.write_bool(false);
    good_pw.write_str("rustic-admin-pw");

    let mut open = SshWriter::new();
    open.write_u8(90);
    open.write_str("session");
    open.write_u32(0);
    open.write_u32(65536);
    open.write_u32(32768);

    let mut pty = SshWriter::new();
    pty.write_u8(98);
    pty.write_u32(0);
    pty.write_str("pty-req");
    pty.write_bool(true);
    pty.write_str("xterm-256color");
    pty.write_u32(80);
    pty.write_u32(24);
    pty.write_u32(0);
    pty.write_u32(0);
    pty.write_string(&[]);

    let mut shell = SshWriter::new();
    shell.write_u8(98);
    shell.write_u32(0);
    shell.write_str("shell");
    shell.write_bool(true);

    let mut batch = client.send_pkt(bad_pw.as_slice());
    batch.extend_from_slice(&client.send_pkt(good_pw.as_slice()));
    batch.extend_from_slice(&client.send_pkt(open.as_slice()));
    batch.extend_from_slice(&client.send_pkt(pty.as_slice()));
    batch.extend_from_slice(&client.send_pkt(shell.as_slice()));
    bus.conns
        .get_mut(&11)
        .unwrap()
        .c2s
        .extend_from_slice(&batch);

    daemon.step(&mut bus);
    daemon.step(&mut bus);
    assert_eq!(daemon.failed_auths(), 1);
    assert_eq!(daemon.total_logins(), 1);
    client.rx_buf.extend_from_slice(&bus.take_s2c(11));
    assert_eq!(client.recv_pkt()[0], 51); // USERAUTH_FAILURE
    assert_eq!(client.recv_pkt(), [52]); // USERAUTH_SUCCESS
    assert_eq!(client.recv_pkt()[0], 91); // CHANNEL_OPEN_CONFIRMATION
    assert_eq!(client.recv_pkt()[0], 99); // pty-req success
    assert_eq!(client.recv_pkt()[0], 99); // shell success
    let banner_pkt = client.recv_pkt();
    assert_eq!(banner_pkt[0], 94);
    let mut br = SshReader::new(&banner_pkt[1..]);
    let _banner_ch = br.read_u32().unwrap();
    let banner_text = core::str::from_utf8(br.read_string().unwrap()).unwrap();
    assert_eq!(
        banner_text,
        "RusticOS 5.3 SSH shell (type 'help' or 'exit')\r\nrustic-ssh> "
    );

    // Send interactive input: typo + backspace + Ctrl-C + `pwd\r\n` + `exit\r`.
    let mut input = SshWriter::new();
    input.write_u8(94);
    input.write_u32(0);
    input.write_string(b"oops\x7f\x03pwd\r\nexit\r");
    let wire = client.send_pkt(input.as_slice());
    bus.conns.get_mut(&11).unwrap().c2s.extend_from_slice(&wire);

    daemon.step(&mut bus);
    daemon.step(&mut bus);
    client.rx_buf.extend_from_slice(&bus.take_s2c(11));

    let mut collected = String::new();
    let mut saw_close = false;
    while !client.rx_buf.is_empty() {
        let pkt = client.recv_pkt();
        match pkt[0] {
            94 => {
                let mut r = SshReader::new(&pkt[1..]);
                let _ = r.read_u32().unwrap();
                collected.push_str(core::str::from_utf8(r.read_string().unwrap()).unwrap());
            }
            97 => saw_close = true,
            _ => {}
        }
    }
    assert!(collected.contains("^C\r\n"));
    assert!(collected.contains("/\r\n"));
    assert!(saw_close);
    daemon.shutdown(&mut bus);
}

#[test]
fn daemon_exec_runs_remote_net_wifi_and_ps_diagnostics_over_ssh() {
    let mut bus = MockDaemonBus::new();
    let mut daemon = SshDaemon::start(&mut bus, 22).unwrap();
    let mut client = TestSshClient::new();
    client.handshake(&mut daemon, &mut bus, 19);

    let mut pw = SshWriter::new();
    pw.write_u8(50);
    pw.write_str("joe");
    pw.write_str("ssh-connection");
    pw.write_str("password");
    pw.write_bool(false);
    pw.write_str("rustic-admin-pw");

    let mut open = SshWriter::new();
    open.write_u8(90);
    open.write_str("session");
    open.write_u32(0);
    open.write_u32(65536);
    open.write_u32(32768);

    let mut exec_req = SshWriter::new();
    exec_req.write_u8(98);
    exec_req.write_u32(0);
    exec_req.write_str("exec");
    exec_req.write_bool(true);
    exec_req
        .write_str("wifi log 1 && net rules && net ntp && bt scan && ui info && ui windows && ps");

    let mut batch = client.send_pkt(pw.as_slice());
    batch.extend_from_slice(&client.send_pkt(open.as_slice()));
    batch.extend_from_slice(&client.send_pkt(exec_req.as_slice()));
    bus.conns
        .get_mut(&19)
        .unwrap()
        .c2s
        .extend_from_slice(&batch);

    daemon.step(&mut bus);
    daemon.step(&mut bus);
    client.rx_buf.extend_from_slice(&bus.take_s2c(19));

    assert_eq!(client.recv_pkt(), [52]);
    assert_eq!(client.recv_pkt()[0], 91);
    assert_eq!(client.recv_pkt()[0], 99);
    let data_pkt = client.recv_pkt();
    assert_eq!(data_pkt[0], 94);
    let mut dr = SshReader::new(&data_pkt[1..]);
    let _peer_ch = dr.read_u32().unwrap();
    let stdout = core::str::from_utf8(dr.read_string().unwrap()).unwrap();
    assert!(stdout.contains("BT-OK"));
    assert!(stdout.contains("https *:443"));
    assert!(stdout.contains("ntp synced=1 unix_secs=1798723200"));
    assert!(stdout.contains("11:22:33:44:55:66 name=Earbuds rssi=-52dBm paired=1"));
    assert!(stdout.contains("ui width=1280 height=800 scale_pct=100 theme=dark fps=60 windows=1"));
    assert!(
        stdout.contains("win=7 rect=20,36,900,600 focused=1 minimized=0 maximized=0 title=Browser")
    );
    assert!(stdout.contains("cpu=5% cores=4"));
    assert!(stdout.contains("supervisor"));
    daemon.shutdown(&mut bus);
}

#[test]
fn daemon_exec_runs_ota_lifecycle_and_reboot_over_ssh() {
    let mut bus = MockDaemonBus::new();
    bus.files.insert(
        String::from("/etc/pkg/ota.conf"),
        String::from(
            "channel=lan\nlan_url=https://ota.rustic.local:8443/repo/index.sig\nlan_ip=192.168.1.50\n",
        ),
    );
    let mut daemon = SshDaemon::start(&mut bus, 22).unwrap();
    let mut client = TestSshClient::new();
    client.handshake(&mut daemon, &mut bus, 23);

    let mut pw = SshWriter::new();
    pw.write_u8(50);
    pw.write_str("joe");
    pw.write_str("ssh-connection");
    pw.write_str("password");
    pw.write_bool(false);
    pw.write_str("rustic-admin-pw");

    let mut open = SshWriter::new();
    open.write_u8(90);
    open.write_str("session");
    open.write_u32(0);
    open.write_u32(65536);
    open.write_u32(32768);

    let mut exec_req = SshWriter::new();
    exec_req.write_u8(98);
    exec_req.write_u32(0);
    exec_req.write_str("exec");
    exec_req.write_bool(true);
    exec_req.write_str("ota status && ota check lan && ota upgrade lan && ota confirm && reboot");

    let mut batch = client.send_pkt(pw.as_slice());
    batch.extend_from_slice(&client.send_pkt(open.as_slice()));
    batch.extend_from_slice(&client.send_pkt(exec_req.as_slice()));
    bus.conns
        .get_mut(&23)
        .unwrap()
        .c2s
        .extend_from_slice(&batch);

    daemon.step(&mut bus);
    daemon.step(&mut bus);
    client.rx_buf.extend_from_slice(&bus.take_s2c(23));

    assert_eq!(client.recv_pkt(), [52]);
    assert_eq!(client.recv_pkt()[0], 91);
    assert_eq!(client.recv_pkt()[0], 99);
    let data_pkt = client.recv_pkt();
    assert_eq!(data_pkt[0], 94);
    let mut dr = SshReader::new(&data_pkt[1..]);
    let _peer_ch = dr.read_u32().unwrap();
    let stdout = core::str::from_utf8(dr.read_string().unwrap()).unwrap();
    assert!(stdout.contains("ota active_slot=A"));
    assert!(stdout.contains("ota update_available=1 current=4.1.0 available=4.2.0"));
    assert!(stdout.contains("ota upgrade ok active_slot=B"));
    assert!(stdout.contains("esp_flashed=1 reboot_required=1"));
    assert!(stdout.contains("ota confirm ok active_slot=B"));
    assert!(stdout.contains("reboot scheduled"));
    daemon.shutdown(&mut bus);
}

#[test]
fn daemon_exec_runs_async_ota_bg_progress_cancel_and_polled_upgrade_over_ssh() {
    let mk_job = |state: &str, running: bool, done: bool, dl: u64, total: u64, pct: u64| {
        Value::Map(vec![
            kv("job_id", Value::U64(3)),
            kv("state", Value::Str(String::from(state))),
            kv("running", Value::Bool(running)),
            kv("done", Value::Bool(done)),
            kv("pkg_name", Value::Str(String::from("sys-update"))),
            kv("target_version", Value::Str(String::from("4.2.0"))),
            kv("downloaded_bytes", Value::U64(dl)),
            kv("total_bytes", Value::U64(total)),
            kv("percent", Value::U64(pct)),
            kv("error", Value::Str(String::new())),
            kv("esp_flashed", Value::Bool(state == "done")),
            kv("reboot_required", Value::Bool(state == "done")),
            kv(
                "active_slot",
                Value::Str(String::from(if state == "done" { "B" } else { "A" })),
            ),
            kv(
                "boot_active_slot",
                Value::Str(String::from(if state == "done" { "B" } else { "A" })),
            ),
            kv(
                "boot_pending_slot",
                Value::Str(String::from(if state == "done" { "B" } else { "-" })),
            ),
            kv(
                "os_version",
                Value::Str(String::from(if state == "done" {
                    "4.2.0"
                } else {
                    "4.1.0"
                })),
            ),
            kv(
                "kernel_sha256",
                Value::Str(String::from(if state == "done" {
                    "abcd998877665544"
                } else {
                    ""
                })),
            ),
        ])
    };

    let mut bus = MockDaemonBus::new();
    bus.async_ota_enabled = true;
    bus.files.insert(
        String::from("/etc/pkg/ota.conf"),
        String::from(
            "channel=lan\nlan_url=https://ota.rustic.local:8443/repo/index.sig\nlan_ip=192.168.1.50\n",
        ),
    );
    // Queue for `ota upgrade lan --bg` -> `ota progress` -> `ota cancel`,
    // then foreground polled `ota upgrade lan` (`downloading -> verifying -> installing -> done`).
    bus.ota_poll_queue
        .push_back(mk_job("downloading", true, false, 500_000, 10_000_000, 5));
    bus.ota_poll_queue.push_back(mk_job(
        "downloading",
        true,
        false,
        3_700_000,
        10_000_000,
        37,
    ));
    bus.ota_poll_queue
        .push_back(mk_job("downloading", true, false, 0, 10_000_000, 0));
    bus.ota_poll_queue.push_back(mk_job(
        "verifying",
        true,
        false,
        10_000_000,
        10_000_000,
        100,
    ));
    bus.ota_poll_queue.push_back(mk_job(
        "installing",
        true,
        false,
        10_000_000,
        10_000_000,
        100,
    ));
    bus.ota_poll_queue
        .push_back(mk_job("done", false, true, 10_000_000, 10_000_000, 100));

    let mut daemon = SshDaemon::start(&mut bus, 22).unwrap();
    let mut client = TestSshClient::new();
    client.handshake(&mut daemon, &mut bus, 29);

    let mut pw = SshWriter::new();
    pw.write_u8(50);
    pw.write_str("joe");
    pw.write_str("ssh-connection");
    pw.write_str("password");
    pw.write_bool(false);
    pw.write_str("rustic-admin-pw");

    let mut open = SshWriter::new();
    open.write_u8(90);
    open.write_str("session");
    open.write_u32(0);
    open.write_u32(65536);
    open.write_u32(32768);

    let mut exec_req = SshWriter::new();
    exec_req.write_u8(98);
    exec_req.write_u32(0);
    exec_req.write_str("exec");
    exec_req.write_bool(true);
    exec_req.write_str("ota upgrade lan --bg && ota progress && ota cancel");

    let mut batch = client.send_pkt(pw.as_slice());
    batch.extend_from_slice(&client.send_pkt(open.as_slice()));
    batch.extend_from_slice(&client.send_pkt(exec_req.as_slice()));
    bus.conns
        .get_mut(&29)
        .unwrap()
        .c2s
        .extend_from_slice(&batch);

    daemon.step(&mut bus);
    daemon.step(&mut bus);
    client.rx_buf.extend_from_slice(&bus.take_s2c(29));

    assert_eq!(client.recv_pkt(), [52]);
    assert_eq!(client.recv_pkt()[0], 91);
    assert_eq!(client.recv_pkt()[0], 99);
    let data_pkt = client.recv_pkt();
    assert_eq!(data_pkt[0], 94);
    let mut dr = SshReader::new(&data_pkt[1..]);
    let _peer_ch = dr.read_u32().unwrap();
    let stdout = core::str::from_utf8(dr.read_string().unwrap()).unwrap();
    assert!(stdout.contains("ota upgrade started job_id=3 state=downloading"));
    assert!(stdout.contains(
        "ota state=downloading pkg=sys-update version=4.2.0 downloaded=3700000/10000000 (37%)"
    ));
    assert!(stdout.contains("ota cancel state=cancelled"));

    // Now test synchronous async-polled `ota upgrade lan` over a second channel!
    bus.ota_poll_queue
        .push_back(mk_job("downloading", true, false, 0, 10_000_000, 0));
    bus.ota_poll_queue.push_back(mk_job(
        "verifying",
        true,
        false,
        10_000_000,
        10_000_000,
        100,
    ));
    bus.ota_poll_queue.push_back(mk_job(
        "installing",
        true,
        false,
        10_000_000,
        10_000_000,
        100,
    ));
    bus.ota_poll_queue
        .push_back(mk_job("done", false, true, 10_000_000, 10_000_000, 100));

    let mut open2 = SshWriter::new();
    open2.write_u8(90);
    open2.write_str("session");
    open2.write_u32(1);
    open2.write_u32(65536);
    open2.write_u32(32768);

    let mut exec2 = SshWriter::new();
    exec2.write_u8(98);
    exec2.write_u32(1);
    exec2.write_str("exec");
    exec2.write_bool(true);
    exec2.write_str("ota upgrade lan");

    let mut batch2 = client.send_pkt(open2.as_slice());
    batch2.extend_from_slice(&client.send_pkt(exec2.as_slice()));
    bus.conns
        .get_mut(&29)
        .unwrap()
        .c2s
        .extend_from_slice(&batch2);

    daemon.step(&mut bus);
    daemon.step(&mut bus);
    client.rx_buf.extend_from_slice(&bus.take_s2c(29));
    // Drain remaining close/eof packets from channel 0 before channel 1 packets.
    let mut found_ok = false;
    while !client.rx_buf.is_empty() {
        let pkt = client.recv_pkt();
        if pkt[0] == 94 {
            let mut r = SshReader::new(&pkt[1..]);
            let _ch = r.read_u32().unwrap();
            let s = core::str::from_utf8(r.read_string().unwrap()).unwrap();
            if s.contains("ota upgrade ok active_slot=B")
                && s.contains("kernel_sha256=abcd998877665544")
            {
                found_ok = true;
            }
        }
    }
    assert!(found_ok, "expected async-polled ota upgrade ok output");
    daemon.shutdown(&mut bus);
}

#[test]
fn daemon_throttles_ssh_status_to_1000_ticks_and_executes_ui_perf() {
    let mut bus = MockDaemonBus::new();
    let mut daemon = SshDaemon::start(&mut bus, 22).unwrap();
    assert_eq!(STATUS_POLL_INTERVAL, 1_000);
    assert_eq!(STATUS_POLL_INTERVAL_TICKS, 1_000);

    // 999 ticks of idle polling MUST trigger zero `ssh.status` RPCs!
    for _ in 0..999 {
        bus.clock += 1;
        assert_eq!(daemon.step(&mut bus), DaemonStep::Idle);
    }
    assert_eq!(bus.ssh_status_polls, 0);

    // At 1000 ticks (10s), exactly one `ssh.status` poll occurs.
    bus.clock += 1;
    assert_eq!(daemon.step(&mut bus), DaemonStep::Idle);
    assert_eq!(bus.ssh_status_polls, 1);

    // Another 500 ticks still incurs zero additional polls.
    for _ in 0..500 {
        bus.clock += 1;
        assert_eq!(daemon.step(&mut bus), DaemonStep::Idle);
    }
    assert_eq!(bus.ssh_status_polls, 1);

    // `ui perf` prints the exact structured frame timing line.
    let mut ctx = ExecContext::new("joe");
    let perf = execute_command_line("ui perf", &mut ctx, &mut bus);
    assert_eq!(perf.exit_code, 0);
    assert_eq!(
        perf.stdout,
        "ui perf avg_us=1350 last_us=920 frames=4096 dirty_pct=12 simd=avx2\n"
    );
    daemon.shutdown(&mut bus);
}
