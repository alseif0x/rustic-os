// SPDX-License-Identifier: Apache-2.0
//! Local OpenSSL 3.x certificate-issuance and loopback TLS 1.3 test server harness
//! shared by `crates/crypto/tests/tls13_openssl.rs`.

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustic_crypto::error::CryptoError;
use rustic_crypto::tls13::Tls13Client;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustic-crypto-tls13-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("failed to create temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub struct ServerGuard {
    child: Child,
    pub port: u16,
}

impl ServerGuard {
    pub fn spawn(cert_pem: &Path, key_pem: &Path, response_body: &str) -> Self {
        Self::spawn_with_ciphersuite(cert_pem, key_pem, response_body, None)
    }

    pub fn spawn_with_ciphersuite(
        cert_pem: &Path,
        key_pem: &Path,
        response_body: &str,
        ciphersuite: Option<&str>,
    ) -> Self {
        Self::spawn_with_options(cert_pem, key_pem, response_body, ciphersuite, None)
    }

    pub fn spawn_with_options(
        cert_pem: &Path,
        key_pem: &Path,
        response_body: &str,
        ciphersuite: Option<&str>,
        groups: Option<&str>,
    ) -> Self {
        Self::spawn_with_alpn(cert_pem, key_pem, response_body, ciphersuite, groups, None)
    }

    pub fn spawn_with_alpn(
        cert_pem: &Path,
        key_pem: &Path,
        response_body: &str,
        ciphersuite: Option<&str>,
        groups: Option<&str>,
        alpn_csv: Option<&str>,
    ) -> Self {
        Self::spawn_full(
            cert_pem,
            key_pem,
            response_body,
            ciphersuite,
            groups,
            alpn_csv,
            None,
        )
    }

    pub fn spawn_full(
        cert_pem: &Path,
        key_pem: &Path,
        response_body: &str,
        ciphersuite: Option<&str>,
        groups: Option<&str>,
        alpn_csv: Option<&str>,
        sig_algs: Option<&str>,
    ) -> Self {
        let script = r#"
import socket, ssl, sys

cert_path, key_path, body = sys.argv[1], sys.argv[2], sys.argv[3].encode("utf-8")
alpn_csv = sys.argv[4] if len(sys.argv) > 4 else ""
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
if alpn_csv:
    ctx.set_alpn_protocols([p for p in alpn_csv.split(",") if p])

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
port = srv.getsockname()[1]
srv.listen(1)
srv.settimeout(10.0)
print(port, flush=True)

try:
    conn, _ = srv.accept()
    conn.settimeout(5.0)
    with ctx.wrap_socket(conn, server_side=True) as tls:
        _ = tls.recv(4096)
        sel = tls.selected_alpn_protocol() or "none"
        payload = body + f"|alpn={sel}".encode("utf-8") if alpn_csv else body
        resp = (
            b"HTTP/1.1 200 OK\r\n"
            + f"Content-Length: {len(payload)}\r\n".encode("ascii")
            + b"Connection: close\r\n\r\n"
            + payload
        )
        tls.sendall(resp)
except Exception:
    pass
finally:
    srv.close()
"#;
        let mut cmd = Command::new("python3");
        cmd.arg("-u")
            .arg("-c")
            .arg(script)
            .arg(cert_pem)
            .arg(key_pem)
            .arg(response_body)
            .arg(alpn_csv.unwrap_or(""))
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        if ciphersuite.is_some() || groups.is_some() || sig_algs.is_some() {
            let tag = format!(
                "{}-{}-{}",
                ciphersuite.unwrap_or("any"),
                groups.unwrap_or("any"),
                sig_algs.unwrap_or("any").replace(':', "_")
            );
            let conf_path = cert_pem.with_extension(format!("{tag}.openssl.cnf"));
            let mut conf = String::from(
                "openssl_conf = openssl_init\n\
                 [openssl_init]\n\
                 ssl_conf = ssl_sect\n\
                 [ssl_sect]\n\
                 system_default = system_default_sect\n\
                 [system_default_sect]\n",
            );
            if let Some(suite) = ciphersuite {
                conf.push_str(&format!("Ciphersuites = {suite}\n"));
            }
            if let Some(grp) = groups {
                conf.push_str(&format!("Groups = {grp}\n"));
            }
            if let Some(sa) = sig_algs {
                conf.push_str(&format!("SignatureAlgorithms = {sa}\n"));
            }
            fs::write(&conf_path, conf).expect("failed to write OpenSSL conf");
            cmd.env("OPENSSL_CONF", &conf_path);
        }

        let mut child = cmd
            .spawn()
            .expect("failed to launch python3 TLS 1.3 test server");

        let stdout = child.stdout.take().expect("missing stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .expect("failed to read server port");
        let port: u16 = line
            .trim()
            .parse()
            .expect("python3 server did not print valid TCP port");

        Self { child, port }
    }
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn run_openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("failed to invoke openssl");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[allow(clippy::too_many_arguments)]
pub fn issue_openssl_cert(
    d: &Path,
    key: &str,
    subj: &str,
    ca: Option<(&str, &str)>,
    digest_flag: &str,
    ext_file: &str,
    ext_sec: &str,
    extra_x509: &[&str],
    stem: &str,
) -> Vec<u8> {
    let csr = format!("{stem}.csr");
    let pem = format!("{stem}.pem");
    let der = format!("{stem}.der");
    run_openssl(
        d,
        &["req", "-new", "-key", key, "-subj", subj, "-out", &csr],
    );
    let mut args = vec!["x509", "-req", "-in", &csr];
    if let Some((ca_pem, ca_key)) = ca {
        args.extend_from_slice(&["-CA", ca_pem, "-CAkey", ca_key, "-CAcreateserial"]);
    } else {
        args.extend_from_slice(&["-signkey", key]);
    }
    args.extend_from_slice(&[
        digest_flag,
        "-days",
        "3650",
        "-extfile",
        ext_file,
        "-extensions",
        ext_sec,
    ]);
    args.extend_from_slice(extra_x509);
    args.extend_from_slice(&["-out", &pem]);
    run_openssl(d, &args);
    run_openssl(d, &["x509", "-in", &pem, "-outform", "DER", "-out", &der]);
    fs::read(d.join(der)).unwrap()
}

pub fn concat_pems(d: &Path, names: &[&str], out: &str) -> PathBuf {
    let mut buf = Vec::new();
    for name in names {
        buf.extend_from_slice(&fs::read(d.join(name)).unwrap());
    }
    let path = d.join(out);
    fs::write(&path, buf).unwrap();
    path
}

pub fn run_https_exchange(
    port: u16,
    server_name: &str,
    trust_anchors_der: Vec<Vec<u8>>,
    now_unix_secs: i64,
) -> Result<String, CryptoError> {
    run_https_exchange_with_cipher(port, server_name, trust_anchors_der, now_unix_secs)
        .map(|(resp, _)| resp)
}

pub fn run_https_exchange_with_details(
    port: u16,
    server_name: &str,
    trust_anchors_der: Vec<Vec<u8>>,
    now_unix_secs: i64,
) -> Result<(String, Option<u16>, Option<u16>), CryptoError> {
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).expect("failed to connect to test server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let client_random = [0x37u8; 32];
    let x25519_secret = [0x5au8; 32];
    let mut client = Tls13Client::new(
        server_name,
        trust_anchors_der,
        now_unix_secs,
        client_random,
        x25519_secret,
    )?;

    // Send ClientHello
    let ch = client.take_outgoing();
    assert!(!ch.is_empty());
    stream.write_all(&ch).unwrap();
    stream.flush().unwrap();

    // Drive handshake to completion
    let mut buf = [0u8; 4096];
    while !client.is_established() {
        let n = stream.read(&mut buf).expect("TCP read during handshake");
        assert!(n > 0, "server closed connection before TLS established");
        client.feed_bytes(&buf[..n])?;
    }
    let negotiated = client.cipher_suite();
    let group = client.key_exchange_group();

    // Flush Client Finished + HTTP/1.1 GET request
    let req = format!("GET /status HTTP/1.1\r\nHost: {server_name}\r\nConnection: close\r\n\r\n");
    client.write_app_data(req.as_bytes())?;
    let flight = client.take_outgoing();
    stream.write_all(&flight).unwrap();
    stream.flush().unwrap();

    // Read encrypted HTTP response until close_notify or EOF
    let mut response = Vec::new();
    while !client.is_closed() {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                client.feed_bytes(&buf[..n])?;
                response.extend_from_slice(&client.take_app_data());
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                panic!("timed out waiting for TLS 1.3 HTTP response");
            }
            Err(e) => panic!("unexpected socket error: {e}"),
        }
    }

    client.send_close_notify();
    let _ = stream.write_all(&client.take_outgoing());

    Ok((
        String::from_utf8(response).expect("HTTP response should be UTF-8"),
        negotiated,
        group,
    ))
}

pub fn run_https_exchange_with_cipher(
    port: u16,
    server_name: &str,
    trust_anchors_der: Vec<Vec<u8>>,
    now_unix_secs: i64,
) -> Result<(String, Option<u16>), CryptoError> {
    let (resp, cipher, _group) =
        run_https_exchange_with_details(port, server_name, trust_anchors_der, now_unix_secs)?;
    Ok((resp, cipher))
}
