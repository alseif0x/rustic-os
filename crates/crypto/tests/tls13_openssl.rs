// SPDX-License-Identifier: Apache-2.0
//! Live RFC 8446 TLS 1.3 interoperability tests against real OpenSSL 3.x via
//! Python `ssl.SSLContext` using Ed25519 X.509 v3 certificates.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustic_crypto::error::CryptoError;
use rustic_crypto::tls13::Tls13Client;
use rustic_crypto::x509::{X509Cert, verify_chain};

/// Fixed timestamp inside 2025..2035 and after 2021-01-01 (`2026-06-01T00:00:00Z`).
const NOW_UNIX_SECS: i64 = 1_780_272_000;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustic-crypto-tls13-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("failed to create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ServerGuard {
    child: Child,
    port: u16,
}

impl ServerGuard {
    fn spawn(cert_pem: &Path, key_pem: &Path, response_body: &str) -> Self {
        let script = r#"
import socket, ssl, sys

cert_path, key_path, body = sys.argv[1], sys.argv[2], sys.argv[3].encode("utf-8")
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)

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
        resp = (
            b"HTTP/1.1 200 OK\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Connection: close\r\n\r\n"
            + body
        )
        tls.sendall(resp)
except Exception:
    pass
finally:
    srv.close()
"#;
        let mut child = Command::new("python3")
            .arg("-u")
            .arg("-c")
            .arg(script)
            .arg(cert_pem)
            .arg(key_pem)
            .arg(response_body)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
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

fn run_openssl(dir: &Path, args: &[&str]) {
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

struct TestPki {
    dir: TempDir,
    trusted_ca_der: Vec<u8>,
    valid_leaf_pem: PathBuf,
    valid_leaf_der: Vec<u8>,
    expired_leaf_pem: PathBuf,
    wrong_name_pem: PathBuf,
    untrusted_leaf_pem: PathBuf,
    leaf_key_pem: PathBuf,
    untrusted_leaf_key_pem: PathBuf,
}

impl TestPki {
    fn generate() -> Self {
        let dir = TempDir::new("pki");
        let d = dir.path();

        fs::write(
            d.join("ca.ext"),
            "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
        )
        .unwrap();
        fs::write(
            d.join("leaf.ext"),
            "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
             subjectAltName=DNS:api.rustic.test,DNS:*.sub.rustic.test\n",
        )
        .unwrap();
        fs::write(
            d.join("wrong.ext"),
            "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
             subjectAltName=DNS:other.rustic.test\n",
        )
        .unwrap();

        // 1. Trusted Root CA (Ed25519)
        run_openssl(d, &["genpkey", "-algorithm", "ED25519", "-out", "ca.key"]);
        run_openssl(
            d,
            &[
                "req",
                "-new",
                "-key",
                "ca.key",
                "-subj",
                "/CN=RusticOS Test Root CA",
                "-out",
                "ca.csr",
            ],
        );
        run_openssl(
            d,
            &[
                "x509",
                "-req",
                "-in",
                "ca.csr",
                "-signkey",
                "ca.key",
                "-not_before",
                "20250101000000Z",
                "-not_after",
                "20350101000000Z",
                "-extfile",
                "ca.ext",
                "-extensions",
                "v3_ca",
                "-out",
                "ca.pem",
            ],
        );
        run_openssl(
            d,
            &["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"],
        );

        // 2. Valid leaf cert signed by Trusted CA
        run_openssl(d, &["genpkey", "-algorithm", "ED25519", "-out", "leaf.key"]);
        run_openssl(
            d,
            &[
                "req",
                "-new",
                "-key",
                "leaf.key",
                "-subj",
                "/CN=api.rustic.test",
                "-out",
                "leaf.csr",
            ],
        );
        run_openssl(
            d,
            &[
                "x509",
                "-req",
                "-in",
                "leaf.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-not_before",
                "20250101000000Z",
                "-not_after",
                "20350101000000Z",
                "-extfile",
                "leaf.ext",
                "-extensions",
                "v3_leaf",
                "-out",
                "valid_leaf.pem",
            ],
        );
        run_openssl(
            d,
            &[
                "x509",
                "-in",
                "valid_leaf.pem",
                "-outform",
                "DER",
                "-out",
                "valid_leaf.der",
            ],
        );

        // 3. Expired leaf cert (2020..2021) signed by Trusted CA
        run_openssl(
            d,
            &[
                "x509",
                "-req",
                "-in",
                "leaf.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-not_before",
                "20200101000000Z",
                "-not_after",
                "20210101000000Z",
                "-extfile",
                "leaf.ext",
                "-extensions",
                "v3_leaf",
                "-out",
                "expired_leaf.pem",
            ],
        );

        // 4. Wrong-hostname leaf cert signed by Trusted CA
        run_openssl(
            d,
            &[
                "x509",
                "-req",
                "-in",
                "leaf.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-not_before",
                "20250101000000Z",
                "-not_after",
                "20350101000000Z",
                "-extfile",
                "wrong.ext",
                "-extensions",
                "v3_leaf",
                "-out",
                "wrong_name.pem",
            ],
        );

        // 5. Untrusted Rogue CA + leaf cert signed by Rogue CA
        run_openssl(
            d,
            &["genpkey", "-algorithm", "ED25519", "-out", "rogue_ca.key"],
        );
        run_openssl(
            d,
            &[
                "req",
                "-new",
                "-key",
                "rogue_ca.key",
                "-subj",
                "/CN=Untrusted Rogue CA",
                "-out",
                "rogue_ca.csr",
            ],
        );
        run_openssl(
            d,
            &[
                "x509",
                "-req",
                "-in",
                "rogue_ca.csr",
                "-signkey",
                "rogue_ca.key",
                "-not_before",
                "20250101000000Z",
                "-not_after",
                "20350101000000Z",
                "-extfile",
                "ca.ext",
                "-extensions",
                "v3_ca",
                "-out",
                "rogue_ca.pem",
            ],
        );
        run_openssl(
            d,
            &["genpkey", "-algorithm", "ED25519", "-out", "rogue_leaf.key"],
        );
        run_openssl(
            d,
            &[
                "req",
                "-new",
                "-key",
                "rogue_leaf.key",
                "-subj",
                "/CN=api.rustic.test",
                "-out",
                "rogue_leaf.csr",
            ],
        );
        run_openssl(
            d,
            &[
                "x509",
                "-req",
                "-in",
                "rogue_leaf.csr",
                "-CA",
                "rogue_ca.pem",
                "-CAkey",
                "rogue_ca.key",
                "-CAcreateserial",
                "-not_before",
                "20250101000000Z",
                "-not_after",
                "20350101000000Z",
                "-extfile",
                "leaf.ext",
                "-extensions",
                "v3_leaf",
                "-out",
                "untrusted_leaf.pem",
            ],
        );

        let trusted_ca_der = fs::read(d.join("ca.der")).unwrap();
        let valid_leaf_der = fs::read(d.join("valid_leaf.der")).unwrap();
        Self {
            trusted_ca_der,
            valid_leaf_pem: d.join("valid_leaf.pem"),
            valid_leaf_der,
            expired_leaf_pem: d.join("expired_leaf.pem"),
            wrong_name_pem: d.join("wrong_name.pem"),
            untrusted_leaf_pem: d.join("untrusted_leaf.pem"),
            leaf_key_pem: d.join("leaf.key"),
            untrusted_leaf_key_pem: d.join("rogue_leaf.key"),
            dir,
        }
    }
}

fn run_https_exchange(
    port: u16,
    server_name: &str,
    trust_anchors_der: Vec<Vec<u8>>,
    now_unix_secs: i64,
) -> Result<String, CryptoError> {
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

    Ok(String::from_utf8(response).expect("HTTP response should be UTF-8"))
}

#[test]
fn tls13_live_openssl_valid_expired_hostname_and_untrusted_ca() {
    let pki = TestPki::generate();

    // Verify direct X.509 DER parsing and chain validation on OpenSSL certs.
    let parsed_leaf = X509Cert::parse_der(&pki.valid_leaf_der).unwrap();
    assert!(!parsed_leaf.is_ca);
    assert!(parsed_leaf.spki_ed25519_pubkey.is_some());
    assert!(
        parsed_leaf
            .san_dns_names
            .iter()
            .any(|name| name == "api.rustic.test")
    );
    assert_eq!(
        verify_chain(
            &pki.valid_leaf_der,
            &[],
            &[&pki.trusted_ca_der],
            "api.rustic.test",
            1_700_000_000, // Before 2025-01-01
        ),
        Err(CryptoError::CertNotYetValid)
    );

    // 1. Valid Ed25519 cert -> live RFC 8446 TLS 1.3 HTTP 200 exchange succeeds.
    {
        let srv = ServerGuard::spawn(&pki.valid_leaf_pem, &pki.leaf_key_pem, "rustic-tls13-ok");
        let resp = run_https_exchange(
            srv.port,
            "api.rustic.test",
            vec![pki.trusted_ca_der.clone()],
            NOW_UNIX_SECS,
        )
        .expect("valid TLS 1.3 handshake must succeed");
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp={resp}");
        assert!(resp.ends_with("\r\n\r\nrustic-tls13-ok"), "resp={resp}");
    }

    // 1b. Single-label wildcard SAN match (*.sub.rustic.test) succeeds over live TLS 1.3.
    {
        let srv = ServerGuard::spawn(&pki.valid_leaf_pem, &pki.leaf_key_pem, "wildcard-ok");
        let resp = run_https_exchange(
            srv.port,
            "node1.sub.rustic.test",
            vec![pki.trusted_ca_der.clone()],
            NOW_UNIX_SECS,
        )
        .expect("wildcard SAN match must succeed");
        assert!(resp.ends_with("\r\n\r\nwildcard-ok"), "resp={resp}");
    }

    // 2. Expired cert -> returns CryptoError::CertExpired.
    {
        let srv = ServerGuard::spawn(&pki.expired_leaf_pem, &pki.leaf_key_pem, "should-not-read");
        let err = run_https_exchange(
            srv.port,
            "api.rustic.test",
            vec![pki.trusted_ca_der.clone()],
            NOW_UNIX_SECS,
        )
        .expect_err("expired cert must be rejected");
        assert_eq!(err, CryptoError::CertExpired);
    }

    // 3. Wrong hostname -> returns CryptoError::HostnameMismatch.
    {
        let srv = ServerGuard::spawn(&pki.wrong_name_pem, &pki.leaf_key_pem, "should-not-read");
        let err = run_https_exchange(
            srv.port,
            "api.rustic.test",
            vec![pki.trusted_ca_der.clone()],
            NOW_UNIX_SECS,
        )
        .expect_err("wrong hostname must be rejected");
        assert_eq!(err, CryptoError::HostnameMismatch);
    }

    // 4. Untrusted CA -> returns CryptoError::UntrustedCa.
    {
        let srv = ServerGuard::spawn(
            &pki.untrusted_leaf_pem,
            &pki.untrusted_leaf_key_pem,
            "should-not-read",
        );
        let err = run_https_exchange(
            srv.port,
            "api.rustic.test",
            vec![pki.trusted_ca_der.clone()],
            NOW_UNIX_SECS,
        )
        .expect_err("untrusted CA must be rejected");
        assert_eq!(err, CryptoError::UntrustedCa);
    }

    // Keep TempDir alive through the entire test.
    let _ = pki.dir.path();
}
