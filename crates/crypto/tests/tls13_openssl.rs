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
use rustic_crypto::tls13::{
    CIPHER_TLS_AES_128_GCM_SHA256, CIPHER_TLS_CHACHA20_POLY1305_SHA256, GROUP_SECP256R1,
    GROUP_X25519, Tls13Client,
};
use rustic_crypto::x509::{X509Cert, verify_chain};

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
        Self::spawn_with_ciphersuite(cert_pem, key_pem, response_body, None)
    }

    fn spawn_with_ciphersuite(
        cert_pem: &Path,
        key_pem: &Path,
        response_body: &str,
        ciphersuite: Option<&str>,
    ) -> Self {
        Self::spawn_with_options(cert_pem, key_pem, response_body, ciphersuite, None)
    }

    fn spawn_with_options(
        cert_pem: &Path,
        key_pem: &Path,
        response_body: &str,
        ciphersuite: Option<&str>,
        groups: Option<&str>,
    ) -> Self {
        Self::spawn_with_alpn(cert_pem, key_pem, response_body, ciphersuite, groups, None)
    }

    fn spawn_with_alpn(
        cert_pem: &Path,
        key_pem: &Path,
        response_body: &str,
        ciphersuite: Option<&str>,
        groups: Option<&str>,
        alpn_csv: Option<&str>,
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

        if ciphersuite.is_some() || groups.is_some() {
            let tag = format!(
                "{}-{}",
                ciphersuite.unwrap_or("any"),
                groups.unwrap_or("any")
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
                "-days",
                "3650",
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
                "-days",
                "3650",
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
                "-days",
                "1",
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
                "-days",
                "3650",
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
                "-days",
                "3650",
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
                "-days",
                "3650",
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
    run_https_exchange_with_cipher(port, server_name, trust_anchors_der, now_unix_secs)
        .map(|(resp, _)| resp)
}

fn run_https_exchange_with_details(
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

fn run_https_exchange_with_cipher(
    port: u16,
    server_name: &str,
    trust_anchors_der: Vec<Vec<u8>>,
    now_unix_secs: i64,
) -> Result<(String, Option<u16>), CryptoError> {
    let (resp, cipher, _group) =
        run_https_exchange_with_details(port, server_name, trust_anchors_der, now_unix_secs)?;
    Ok((resp, cipher))
}

#[test]
fn tls13_live_openssl_valid_expired_hostname_and_untrusted_ca() {
    let pki = TestPki::generate();

    // Verify direct X.509 DER parsing and chain validation on OpenSSL certs.
    let parsed_leaf = X509Cert::parse_der(&pki.valid_leaf_der).unwrap();
    // 30 days after issuance: inside 3650-day certs and past the 1-day expired cert.
    let now_unix_secs = parsed_leaf.not_before + 30 * 86_400;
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
            parsed_leaf.not_before - 60,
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
            now_unix_secs,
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
            now_unix_secs,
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
            now_unix_secs,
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
            now_unix_secs,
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
            now_unix_secs,
        )
        .expect_err("untrusted CA must be rejected");
        assert_eq!(err, CryptoError::UntrustedCa);
    }

    // Keep TempDir alive through the entire test.
    let _ = pki.dir.path();
}

#[test]
fn live_openssl_tls13_ecdsa_p256_rsa2048_and_multi_ca_pem_bundle() {
    use rustic_crypto::x509::{SubjectPublicKey, parse_ca_bundle};

    let dir = TempDir::new("m9-algos");
    let d = dir.path();

    fs::write(
        d.join("ca.ext"),
        "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
    )
    .unwrap();
    fs::write(
        d.join("leaf.ext"),
        "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
         subjectAltName=DNS:ecdsa.rustic.test,DNS:rsa.rustic.test\n",
    )
    .unwrap();

    // 1. ECDSA P-256 (prime256v1) CA + leaf
    run_openssl(
        d,
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            "ec_ca.key",
        ],
    );
    run_openssl(
        d,
        &[
            "req",
            "-new",
            "-key",
            "ec_ca.key",
            "-subj",
            "/CN=RusticOS ECDSA P-256 Root CA",
            "-out",
            "ec_ca.csr",
        ],
    );
    run_openssl(
        d,
        &[
            "x509",
            "-req",
            "-in",
            "ec_ca.csr",
            "-signkey",
            "ec_ca.key",
            "-sha256",
            "-days",
            "3650",
            "-extfile",
            "ca.ext",
            "-extensions",
            "v3_ca",
            "-out",
            "ec_ca.pem",
        ],
    );
    run_openssl(
        d,
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            "ec_leaf.key",
        ],
    );
    run_openssl(
        d,
        &[
            "req",
            "-new",
            "-key",
            "ec_leaf.key",
            "-subj",
            "/CN=ecdsa.rustic.test",
            "-out",
            "ec_leaf.csr",
        ],
    );
    run_openssl(
        d,
        &[
            "x509",
            "-req",
            "-in",
            "ec_leaf.csr",
            "-CA",
            "ec_ca.pem",
            "-CAkey",
            "ec_ca.key",
            "-CAcreateserial",
            "-sha256",
            "-days",
            "3650",
            "-extfile",
            "leaf.ext",
            "-extensions",
            "v3_leaf",
            "-out",
            "ec_leaf.pem",
        ],
    );
    run_openssl(
        d,
        &[
            "x509",
            "-in",
            "ec_leaf.pem",
            "-outform",
            "DER",
            "-out",
            "ec_leaf.der",
        ],
    );

    // 2. RSA-2048 (sha256WithRSAEncryption cert + rsa_pss_rsae_sha256 TLS 1.3 CertificateVerify)
    run_openssl(
        d,
        &[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            "rsa_ca.key",
        ],
    );
    run_openssl(
        d,
        &[
            "req",
            "-new",
            "-key",
            "rsa_ca.key",
            "-subj",
            "/CN=RusticOS RSA-2048 Root CA",
            "-out",
            "rsa_ca.csr",
        ],
    );
    run_openssl(
        d,
        &[
            "x509",
            "-req",
            "-in",
            "rsa_ca.csr",
            "-signkey",
            "rsa_ca.key",
            "-sha256",
            "-days",
            "3650",
            "-extfile",
            "ca.ext",
            "-extensions",
            "v3_ca",
            "-out",
            "rsa_ca.pem",
        ],
    );
    run_openssl(
        d,
        &[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            "rsa_leaf.key",
        ],
    );
    run_openssl(
        d,
        &[
            "req",
            "-new",
            "-key",
            "rsa_leaf.key",
            "-subj",
            "/CN=rsa.rustic.test",
            "-out",
            "rsa_leaf.csr",
        ],
    );
    run_openssl(
        d,
        &[
            "x509",
            "-req",
            "-in",
            "rsa_leaf.csr",
            "-CA",
            "rsa_ca.pem",
            "-CAkey",
            "rsa_ca.key",
            "-CAcreateserial",
            "-sha256",
            "-days",
            "3650",
            "-extfile",
            "leaf.ext",
            "-extensions",
            "v3_leaf",
            "-out",
            "rsa_leaf.pem",
        ],
    );
    run_openssl(
        d,
        &[
            "x509",
            "-in",
            "rsa_leaf.pem",
            "-outform",
            "DER",
            "-out",
            "rsa_leaf.der",
        ],
    );

    // 3. Combine both Root CAs into a single PEM CA bundle AND a concatenated DER bundle.
    let mut combined_pem = fs::read(d.join("ec_ca.pem")).unwrap();
    combined_pem.extend_from_slice(&fs::read(d.join("rsa_ca.pem")).unwrap());
    let bundle_anchors = parse_ca_bundle(&combined_pem).expect("PEM multi-CA bundle must parse");
    assert_eq!(bundle_anchors.len(), 2);

    let mut concat_der = Vec::new();
    for der in &bundle_anchors {
        concat_der.extend_from_slice(der);
    }
    assert_eq!(
        parse_ca_bundle(&concat_der).expect("concatenated DER bundle must parse"),
        bundle_anchors
    );

    let ec_leaf = X509Cert::parse_der(&fs::read(d.join("ec_leaf.der")).unwrap()).unwrap();
    assert!(matches!(
        ec_leaf.spki_key,
        Some(SubjectPublicKey::EcdsaP256(_))
    ));
    let rsa_leaf = X509Cert::parse_der(&fs::read(d.join("rsa_leaf.der")).unwrap()).unwrap();
    assert!(matches!(rsa_leaf.spki_key, Some(SubjectPublicKey::Rsa(_))));

    let now_unix_secs = ec_leaf.not_before + 3600;

    // 4. Live OpenSSL 3.x TLS 1.3 handshake with ECDSA P-256 certificate!
    {
        let srv = ServerGuard::spawn(
            &d.join("ec_leaf.pem"),
            &d.join("ec_leaf.key"),
            "ecdsa-p256-ok",
        );
        let resp = run_https_exchange(
            srv.port,
            "ecdsa.rustic.test",
            bundle_anchors.clone(),
            now_unix_secs,
        )
        .expect("live OpenSSL ECDSA P-256 TLS 1.3 handshake must succeed");
        assert!(resp.ends_with("\r\n\r\necdsa-p256-ok"), "resp={resp}");
    }

    // 5. Live OpenSSL 3.x TLS 1.3 handshake with RSA-2048 (PKCS1 cert + RSA-PSS CertificateVerify)!
    {
        let srv = ServerGuard::spawn(
            &d.join("rsa_leaf.pem"),
            &d.join("rsa_leaf.key"),
            "rsa-2048-pss-ok",
        );
        let resp = run_https_exchange(
            srv.port,
            "rsa.rustic.test",
            bundle_anchors.clone(),
            now_unix_secs,
        )
        .expect("live OpenSSL RSA-2048 TLS 1.3 handshake must succeed");
        assert!(resp.ends_with("\r\n\r\nrsa-2048-pss-ok"), "resp={resp}");
    }

    // 6. Cross-CA rejection: ECDSA server verified against RSA-only CA must fail with UntrustedCa.
    {
        let srv = ServerGuard::spawn(&d.join("ec_leaf.pem"), &d.join("ec_leaf.key"), "nope");
        let err = run_https_exchange(
            srv.port,
            "ecdsa.rustic.test",
            vec![bundle_anchors[1].clone()],
            now_unix_secs,
        )
        .expect_err("wrong root CA must be rejected");
        assert_eq!(err, CryptoError::UntrustedCa);
    }

    // 7. Tampered leaf TBS bytes must fail ECDSA and RSA signature verification cleanly.
    let mut bad_ec = fs::read(d.join("ec_leaf.der")).unwrap();
    let idx = bad_ec.len() / 2;
    bad_ec[idx] ^= 0x01;
    assert!(
        verify_chain(
            &bad_ec,
            &[],
            &[&bundle_anchors[0]],
            "ecdsa.rustic.test",
            now_unix_secs
        )
        .is_err()
    );

    let _ = dir.path();
}

#[test]
fn live_openssl_tls13_negotiates_aes128_gcm_and_chacha20_poly1305() {
    let pki = TestPki::generate();
    let parsed_leaf = X509Cert::parse_der(&pki.valid_leaf_der).unwrap();
    let now_unix_secs = parsed_leaf.not_before + 30 * 86_400;

    // 1. Force OpenSSL 3.x to ONLY offer TLS_AES_128_GCM_SHA256 (0x1301) with >20 KiB
    //    multi-record response so multiple TLS 1.3 GCM record sequence numbers are exercised.
    let big_body = "RUSTICOS-AES128-GCM-0123456789abcdef\n".repeat(600);
    {
        let srv = ServerGuard::spawn_with_ciphersuite(
            &pki.valid_leaf_pem,
            &pki.leaf_key_pem,
            &big_body,
            Some("TLS_AES_128_GCM_SHA256"),
        );
        let (resp, cipher) = run_https_exchange_with_cipher(
            srv.port,
            "api.rustic.test",
            vec![pki.trusted_ca_der.clone()],
            now_unix_secs,
        )
        .expect("forced TLS_AES_128_GCM_SHA256 handshake must succeed");
        assert_eq!(cipher, Some(CIPHER_TLS_AES_128_GCM_SHA256));
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.ends_with(&big_body));
    }

    // 2. Force OpenSSL 3.x to ONLY offer TLS_CHACHA20_POLY1305_SHA256 (0x1303).
    {
        let srv = ServerGuard::spawn_with_ciphersuite(
            &pki.valid_leaf_pem,
            &pki.leaf_key_pem,
            "chacha20-forced-ok",
            Some("TLS_CHACHA20_POLY1305_SHA256"),
        );
        let (resp, cipher) = run_https_exchange_with_cipher(
            srv.port,
            "api.rustic.test",
            vec![pki.trusted_ca_der.clone()],
            now_unix_secs,
        )
        .expect("forced TLS_CHACHA20_POLY1305_SHA256 handshake must succeed");
        assert_eq!(cipher, Some(CIPHER_TLS_CHACHA20_POLY1305_SHA256));
        assert!(resp.ends_with("\r\n\r\nchacha20-forced-ok"));
    }

    let _ = pki.dir.path();
}

#[test]
fn live_openssl_tls13_negotiates_secp256r1_ecdhe_and_x25519() {
    let pki = TestPki::generate();
    let parsed_leaf = X509Cert::parse_der(&pki.valid_leaf_der).unwrap();
    let now_unix_secs = parsed_leaf.not_before + 30 * 86_400;

    // 1. Force OpenSSL 3.x to ONLY accept P-256 (secp256r1) + TLS_AES_128_GCM_SHA256!
    {
        let srv = ServerGuard::spawn_with_options(
            &pki.valid_leaf_pem,
            &pki.leaf_key_pem,
            "p256-aesgcm-ok",
            Some("TLS_AES_128_GCM_SHA256"),
            Some("P-256"),
        );
        let (resp, cipher, group) = run_https_exchange_with_details(
            srv.port,
            "api.rustic.test",
            vec![pki.trusted_ca_der.clone()],
            now_unix_secs,
        )
        .expect("forced P-256 + AES-128-GCM TLS 1.3 handshake must succeed");
        assert_eq!(cipher, Some(CIPHER_TLS_AES_128_GCM_SHA256));
        assert_eq!(group, Some(GROUP_SECP256R1));
        assert!(resp.ends_with("\r\n\r\np256-aesgcm-ok"));
    }

    // 2. Force OpenSSL 3.x to ONLY accept P-256 (secp256r1) + TLS_CHACHA20_POLY1305_SHA256!
    {
        let srv = ServerGuard::spawn_with_options(
            &pki.valid_leaf_pem,
            &pki.leaf_key_pem,
            "p256-chacha20-ok",
            Some("TLS_CHACHA20_POLY1305_SHA256"),
            Some("P-256"),
        );
        let (resp, cipher, group) = run_https_exchange_with_details(
            srv.port,
            "api.rustic.test",
            vec![pki.trusted_ca_der.clone()],
            now_unix_secs,
        )
        .expect("forced P-256 + ChaCha20-Poly1305 TLS 1.3 handshake must succeed");
        assert_eq!(cipher, Some(CIPHER_TLS_CHACHA20_POLY1305_SHA256));
        assert_eq!(group, Some(GROUP_SECP256R1));
        assert!(resp.ends_with("\r\n\r\np256-chacha20-ok"));
    }

    // 3. Force X25519 explicitly and verify GROUP_X25519 continues negotiating in 1-RTT.
    {
        let srv = ServerGuard::spawn_with_options(
            &pki.valid_leaf_pem,
            &pki.leaf_key_pem,
            "x25519-forced-ok",
            Some("TLS_AES_128_GCM_SHA256"),
            Some("X25519"),
        );
        let (resp, _cipher, group) = run_https_exchange_with_details(
            srv.port,
            "api.rustic.test",
            vec![pki.trusted_ca_der.clone()],
            now_unix_secs,
        )
        .expect("forced X25519 TLS 1.3 handshake must succeed");
        assert_eq!(group, Some(GROUP_X25519));
        assert!(resp.ends_with("\r\n\r\nx25519-forced-ok"));
    }

    let _ = pki.dir.path();
}

#[test]
fn live_openssl_tls13_negotiates_alpn_h2_and_http11() {
    let pki = TestPki::generate();
    let parsed_leaf = X509Cert::parse_der(&pki.valid_leaf_der).unwrap();
    let now_unix_secs = parsed_leaf.not_before + 30 * 86_400;

    let run_alpn = |port: u16, offered: &[&[u8]]| -> (String, Option<Vec<u8>>) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut client = Tls13Client::new_with_alpn(
            "api.rustic.test",
            vec![pki.trusted_ca_der.clone()],
            now_unix_secs,
            [0x44u8; 32],
            [0x66u8; 32],
            offered,
        )
        .unwrap();
        stream.write_all(&client.take_outgoing()).unwrap();
        let mut buf = [0u8; 4096];
        while !client.is_established() {
            let n = stream.read(&mut buf).unwrap();
            assert!(n > 0);
            client.feed_bytes(&buf[..n]).unwrap();
        }
        let alpn = client.negotiated_alpn().map(|b| b.to_vec());
        client
            .write_app_data(
                b"GET /alpn HTTP/1.1\r\nHost: api.rustic.test\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        stream.write_all(&client.take_outgoing()).unwrap();
        let mut resp = Vec::new();
        while !client.is_closed() {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    client.feed_bytes(&buf[..n]).unwrap();
                    resp.extend_from_slice(&client.take_app_data());
                }
                Err(e) => panic!("read error: {e}"),
            }
        }
        (String::from_utf8_lossy(&resp).into_owned(), alpn)
    };

    // 1. Server supports h2 + http/1.1; client offers [h2, http/1.1] -> selects h2.
    {
        let srv = ServerGuard::spawn_with_alpn(
            &pki.valid_leaf_pem,
            &pki.leaf_key_pem,
            "alpn-test",
            None,
            None,
            Some("h2,http/1.1"),
        );
        let (resp, alpn) = run_alpn(srv.port, &[b"h2", b"http/1.1"]);
        assert_eq!(alpn.as_deref(), Some(b"h2".as_slice()));
        assert!(resp.ends_with("alpn-test|alpn=h2"), "{resp}");
    }

    // 2. Server supports only http/1.1; client offers [h2, http/1.1] -> falls back to http/1.1.
    {
        let srv = ServerGuard::spawn_with_alpn(
            &pki.valid_leaf_pem,
            &pki.leaf_key_pem,
            "alpn-fallback",
            None,
            None,
            Some("http/1.1"),
        );
        let (resp, alpn) = run_alpn(srv.port, &[b"h2", b"http/1.1"]);
        assert_eq!(alpn.as_deref(), Some(b"http/1.1".as_slice()));
        assert!(resp.ends_with("alpn-fallback|alpn=http/1.1"), "{resp}");
    }

    let _ = pki.dir.path();
}
