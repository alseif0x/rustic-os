// SPDX-License-Identifier: Apache-2.0
//! Real OpenSSH (`/usr/bin/ssh` + `/usr/bin/ssh-keygen`) interoperability
//! integration tests for `rustic-ssh`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustic_ssh::{
    SshAuthBackend, SshEvent, SshServerSession, ed25519_fingerprint, parse_authorized_key_line,
};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rustic_ssh_{prefix}_{}_{}", std::process::id(), id));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir for ssh-keygen");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct SingleKeyAuth {
    expected_user: String,
    allowed_pubkey: [u8; 32],
}

impl SshAuthBackend for SingleKeyAuth {
    fn is_public_key_authorized(&mut self, user: &str, ed25519_pubkey: &[u8; 32]) -> bool {
        user == self.expected_user && ed25519_pubkey == &self.allowed_pubkey
    }

    fn verify_password(&mut self, _user: &str, _password: &str) -> bool {
        false
    }
}

fn generate_ed25519_keypair(dir: &Path, name: &str) -> (PathBuf, [u8; 32], String) {
    let priv_path = dir.join(name);
    let pub_path = dir.join(format!("{name}.pub"));
    let out = Command::new("/usr/bin/ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "joe@rustic-test",
            "-f",
        ])
        .arg(&priv_path)
        .output()
        .expect("run /usr/bin/ssh-keygen");
    assert!(
        out.status.success(),
        "ssh-keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pub_line = fs::read_to_string(&pub_path).expect("read .pub key");
    let parsed = parse_authorized_key_line(&pub_line)
        .expect("parse ssh-keygen .pub line")
        .expect("non-empty .pub line");
    (priv_path, parsed.pubkey, pub_line)
}

fn flush_tx(stream: &mut TcpStream, session: &mut SshServerSession) -> bool {
    let tx = session.take_tx();
    if tx.is_empty() {
        return true;
    }
    stream.write_all(&tx).is_ok() && stream.flush().is_ok()
}

fn spawn_single_connection_server(
    allowed_pubkey: [u8; 32],
    seed_salt: u8,
) -> (u16, thread::JoinHandle<Option<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback ssh server");
    let port = listener.local_addr().expect("listener local_addr").port();

    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept ssh client");
        stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("set_read_timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .expect("set_write_timeout");

        let mut session = SshServerSession::new(
            [0x31u8.wrapping_add(seed_salt); 32],
            [0x52u8.wrapping_add(seed_salt); 32],
            [0x73u8.wrapping_add(seed_salt); 16],
        );
        let mut auth = SingleKeyAuth {
            expected_user: "joe".to_string(),
            allowed_pubkey,
        };

        if !flush_tx(&mut stream, &mut session) {
            return session.authenticated_user().map(str::to_string);
        }

        let mut shell_line_buf = String::new();
        let mut buf = [0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(10);

        while Instant::now() < deadline && !session.is_closed() {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let events = match session.feed(&buf[..n], &mut auth) {
                        Ok(ev) => ev,
                        Err(_) => {
                            let _ = flush_tx(&mut stream, &mut session);
                            break;
                        }
                    };

                    for event in events {
                        match event {
                            SshEvent::Exec {
                                channel_id,
                                user,
                                command,
                            } => {
                                assert_eq!(user, "joe");
                                if let Some(msg) = command.strip_prefix("echo ") {
                                    let reply = format!("{msg}\n");
                                    session.send_channel_data(channel_id, reply.as_bytes());
                                    session.send_exit_status(channel_id, 0);
                                } else if command == "big-output" {
                                    let big = vec![b'R'; 70_000];
                                    session.send_channel_data(channel_id, &big);
                                    session.send_exit_status(channel_id, 0);
                                } else {
                                    session.send_exit_status(channel_id, 127);
                                }
                                session.send_channel_eof(channel_id);
                                session.send_channel_close(channel_id);
                            }
                            SshEvent::ShellOpen { user, .. } => {
                                assert_eq!(user, "joe");
                            }
                            SshEvent::ChannelData { channel_id, data } => {
                                shell_line_buf.push_str(&String::from_utf8_lossy(&data));
                                while let Some(nl) = shell_line_buf.find('\n') {
                                    let line: String = shell_line_buf.drain(..=nl).collect();
                                    let cmd = line.trim();
                                    if cmd == "exit" {
                                        session.send_exit_status(channel_id, 0);
                                        session.send_channel_eof(channel_id);
                                        session.send_channel_close(channel_id);
                                        break;
                                    }
                                    let echoed = format!("{cmd}\n");
                                    session.send_channel_data(channel_id, echoed.as_bytes());
                                }
                            }
                            SshEvent::ChannelClose { .. } | SshEvent::Disconnected => {}
                            SshEvent::Authenticated { .. }
                            | SshEvent::WindowChange { .. }
                            | SshEvent::ChannelEof { .. } => {}
                        }
                    }

                    if !flush_tx(&mut stream, &mut session) {
                        break;
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if !flush_tx(&mut stream, &mut session) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        let _ = flush_tx(&mut stream, &mut session);
        session.authenticated_user().map(str::to_string)
    });

    (port, handle)
}

fn base_ssh_command(key_path: &Path, port: u16) -> Command {
    let mut cmd = Command::new("/usr/bin/ssh");
    cmd.args([
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "LogLevel=ERROR",
        "-i",
    ])
    .arg(key_path)
    .args(["-p", &port.to_string()]);
    cmd
}

#[test]
fn openssh_exec_echo_interop() {
    let tmp = TempDirGuard::new("exec");
    let (key_path, pubkey, _) = generate_ed25519_keypair(tmp.path(), "id_ed25519");

    let (port, server) = spawn_single_connection_server(pubkey, 1);

    let output = base_ssh_command(&key_path, port)
        .args(["joe@127.0.0.1", "echo hello-rustic-ssh"])
        .output()
        .expect("execute /usr/bin/ssh");

    let authed_user = server.join().expect("join ssh server thread");
    assert_eq!(authed_user.as_deref(), Some("joe"));
    assert!(
        output.status.success(),
        "ssh exec failed (code={:?}): stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "hello-rustic-ssh\n"
    );
}

#[test]
fn openssh_interactive_shell_interop() {
    let tmp = TempDirGuard::new("shell");
    let (key_path, pubkey, _) = generate_ed25519_keypair(tmp.path(), "id_shell");

    let (port, server) = spawn_single_connection_server(pubkey, 2);

    let mut child = base_ssh_command(&key_path, port)
        .args(["-T", "joe@127.0.0.1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn /usr/bin/ssh -T");

    {
        let stdin = child.stdin.as_mut().expect("ssh stdin");
        stdin
            .write_all(b"hello\nexit\n")
            .expect("write shell input");
        stdin.flush().expect("flush shell input");
    }
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("wait for /usr/bin/ssh -T");
    let authed_user = server.join().expect("join ssh server thread");

    assert_eq!(authed_user.as_deref(), Some("joe"));
    assert!(
        output.status.success(),
        "ssh shell failed (code={:?}): stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "hello\n");
}

#[test]
fn openssh_rejects_unauthorized_ed25519_key() {
    let tmp = TempDirGuard::new("unauth");
    let (_auth_key_path, allowed_pubkey, _) = generate_ed25519_keypair(tmp.path(), "id_allowed");
    let (unauth_key_path, _unauth_pubkey, _) = generate_ed25519_keypair(tmp.path(), "id_unauth");

    let (port, server) = spawn_single_connection_server(allowed_pubkey, 3);

    let output = base_ssh_command(&unauth_key_path, port)
        .args(["joe@127.0.0.1", "echo should-not-run"])
        .output()
        .expect("execute /usr/bin/ssh with unauthorized key");

    let authed_user = server.join().expect("join ssh server thread");
    assert_eq!(authed_user, None);
    assert!(
        !output.status.success(),
        "unauthorized ssh client unexpectedly succeeded"
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn openssh_keygen_fingerprint_matches_rustic_ssh() {
    let tmp = TempDirGuard::new("fp");
    let (_key_path, pubkey, _) = generate_ed25519_keypair(tmp.path(), "id_fp");
    let pub_path = tmp.path().join("id_fp.pub");

    let out = Command::new("/usr/bin/ssh-keygen")
        .args(["-lf"])
        .arg(&pub_path)
        .output()
        .expect("run ssh-keygen -lf");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Format: "256 SHA256:<base64> joe@rustic-test (ED25519)"
    let expected_fp = stdout
        .split_whitespace()
        .nth(1)
        .expect("fingerprint token in ssh-keygen -lf output");

    assert_eq!(ed25519_fingerprint(&pubkey), expected_fp);
}

#[test]
fn openssh_exec_large_chunked_output_interop() {
    let tmp = TempDirGuard::new("big");
    let (key_path, pubkey, _) = generate_ed25519_keypair(tmp.path(), "id_big");

    let (port, server) = spawn_single_connection_server(pubkey, 4);

    let output = base_ssh_command(&key_path, port)
        .args(["joe@127.0.0.1", "big-output"])
        .output()
        .expect("execute /usr/bin/ssh big-output");

    let authed_user = server.join().expect("join ssh server thread");
    assert_eq!(authed_user.as_deref(), Some("joe"));
    assert!(
        output.status.success(),
        "ssh big-output failed (code={:?}): stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.len(), 70_000);
    assert!(output.stdout.iter().all(|&b| b == b'R'));
}
