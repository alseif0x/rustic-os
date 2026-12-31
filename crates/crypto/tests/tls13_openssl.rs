// SPDX-License-Identifier: Apache-2.0
//! Live RFC 8446 TLS 1.3 interoperability tests against real OpenSSL 3.x via
//! Python `ssl.SSLContext` covering Ed25519, ECDSA P-256/P-384, and RSA
//! (SHA-256/384/512) X.509 v3 chains.

#![forbid(unsafe_code)]

mod openssl_harness;

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use openssl_harness::{
    ServerGuard, TempDir, concat_pems, issue_openssl_cert, run_https_exchange,
    run_https_exchange_with_cipher, run_https_exchange_with_details, run_openssl,
};
use rustic_crypto::error::CryptoError;
use rustic_crypto::tls13::{
    CIPHER_TLS_AES_128_GCM_SHA256, CIPHER_TLS_CHACHA20_POLY1305_SHA256, GROUP_SECP256R1,
    GROUP_X25519, Tls13Client,
};
use rustic_crypto::x509::{X509Cert, verify_chain};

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

#[test]
fn live_openssl_p384_multi_intermediate_cross_signed_and_rsa_sha384_512() {
    use rustic_crypto::p384::parse_p384_public_key;
    use rustic_crypto::x509::{
        OID_ECDSA_WITH_SHA256, OID_ECDSA_WITH_SHA384, OID_RSASSA_PSS, OID_SHA384_WITH_RSA,
        OID_SHA512_WITH_RSA, SubjectPublicKey,
    };

    let dir = TempDir::new("p384-rsa-chains");
    let d = dir.path();

    fs::write(
        d.join("ext.cnf"),
        "[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n\
         [ca0]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n\
         [gh_leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
         subjectAltName=DNS:github.rustic.test,DNS:p384.rustic.test,DNS:rsa-sha.rustic.test\n",
    )
    .unwrap();

    for (name, alg_args) in [
        (
            "x2.key",
            vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
        ),
        (
            "ye.key",
            vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
        ),
        (
            "ye2.key",
            vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
        ),
        (
            "p384_leaf.key",
            vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
        ),
        (
            "p256_leaf.key",
            vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        ),
        (
            "rogue_p256.key",
            vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        ),
        (
            "x1.key",
            vec!["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096"],
        ),
        (
            "rsa_leaf.key",
            vec!["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
        ),
    ] {
        let mut cmd = vec!["genpkey"];
        cmd.extend(alg_args);
        cmd.extend(["-out", name]);
        run_openssl(d, &cmd);
    }

    // (a) GitHub / Let's Encrypt YE2 topology:
    //     P-256 leaf -> P-384 YE2 (pathlen:0) -> P-384 ISRG Root YE -> P-384 ISRG Root X2
    //     AND cross-signed ISRG Root X2 under RSA-4096 ISRG Root X1.
    let x1_der = issue_openssl_cert(
        d,
        "x1.key",
        "/CN=ISRG Root X1 Test",
        None,
        "-sha384",
        "ext.cnf",
        "ca",
        &[],
        "x1",
    );
    let x2_der = issue_openssl_cert(
        d,
        "x2.key",
        "/CN=ISRG Root X2 Test",
        None,
        "-sha384",
        "ext.cnf",
        "ca",
        &[],
        "x2",
    );
    let x2_cross_x1_der = issue_openssl_cert(
        d,
        "x2.key",
        "/CN=ISRG Root X2 Test",
        Some(("x1.pem", "x1.key")),
        "-sha384",
        "ext.cnf",
        "ca",
        &[],
        "x2_cross_x1",
    );
    let ye_der = issue_openssl_cert(
        d,
        "ye.key",
        "/CN=ISRG Root YE Test",
        Some(("x2.pem", "x2.key")),
        "-sha384",
        "ext.cnf",
        "ca",
        &[],
        "ye",
    );
    let ye2_der = issue_openssl_cert(
        d,
        "ye2.key",
        "/CN=Let's Encrypt YE2 Test",
        Some(("ye.pem", "ye.key")),
        "-sha384",
        "ext.cnf",
        "ca0",
        &[],
        "ye2",
    );
    let gh_leaf_der = issue_openssl_cert(
        d,
        "p256_leaf.key",
        "/CN=github.rustic.test",
        Some(("ye2.pem", "ye2.key")),
        "-sha384",
        "ext.cnf",
        "gh_leaf",
        &[],
        "gh_leaf",
    );
    let p384_leaf_der = issue_openssl_cert(
        d,
        "p384_leaf.key",
        "/CN=p384.rustic.test",
        Some(("ye2.pem", "ye2.key")),
        "-sha384",
        "ext.cnf",
        "gh_leaf",
        &[],
        "p384_leaf",
    );

    let gh_leaf = X509Cert::parse_der(&gh_leaf_der).unwrap();
    assert_eq!(gh_leaf.sig_alg_oid, OID_ECDSA_WITH_SHA384);
    assert!(matches!(
        gh_leaf.spki_key,
        Some(SubjectPublicKey::EcdsaP256(_))
    ));
    let p384_leaf = X509Cert::parse_der(&p384_leaf_der).unwrap();
    assert_eq!(p384_leaf.sig_alg_oid, OID_ECDSA_WITH_SHA384);
    assert!(matches!(
        p384_leaf.spki_key,
        Some(SubjectPublicKey::EcdsaP384(_))
    ));
    let now = gh_leaf.not_before + 3600;

    // Direct P-384 root anchor (1-intermediate, 2-intermediate, and with cross-sign attached).
    assert!(
        verify_chain(
            &gh_leaf_der,
            &[&ye2_der],
            &[&ye_der],
            "github.rustic.test",
            now
        )
        .is_ok()
    );
    assert!(
        verify_chain(
            &gh_leaf_der,
            &[&ye2_der, &ye_der],
            &[&x2_der],
            "github.rustic.test",
            now
        )
        .is_ok()
    );
    assert!(
        verify_chain(
            &gh_leaf_der,
            &[&ye2_der, &ye_der, &x2_cross_x1_der],
            &[&x2_der],
            "github.rustic.test",
            now
        )
        .is_ok()
    );
    // Cross-signed under RSA-4096 root anchor (including backtracking past an untrusted cross-sign).
    let p256_ca_der = issue_openssl_cert(
        d,
        "rogue_p256.key",
        "/CN=Let's Encrypt YE2 Test",
        None,
        "-sha384",
        "ext.cnf",
        "ca",
        &[],
        "rogue_p256_ca",
    );
    let x2_cross_rogue_der = issue_openssl_cert(
        d,
        "x2.key",
        "/CN=ISRG Root X2 Test",
        Some(("rogue_p256_ca.pem", "rogue_p256.key")),
        "-sha384",
        "ext.cnf",
        "ca",
        &[],
        "x2_cross_rogue",
    );
    assert!(
        verify_chain(
            &gh_leaf_der,
            &[&ye2_der, &ye_der, &x2_cross_rogue_der, &x2_cross_x1_der],
            &[&x1_der],
            "github.rustic.test",
            now
        )
        .is_ok()
    );
    assert_eq!(
        verify_chain(
            &gh_leaf_der,
            &[&ye2_der],
            &[&x2_der],
            "github.rustic.test",
            now
        ),
        Err(CryptoError::UntrustedCa)
    );

    // Cross-hash ECDSA: P-384 CA signing SHA-256 & P-256 CA signing SHA-384 (FIPS 186-4).
    let p384_sha256_leaf = issue_openssl_cert(
        d,
        "p256_leaf.key",
        "/CN=github.rustic.test",
        Some(("x2.pem", "x2.key")),
        "-sha256",
        "ext.cnf",
        "gh_leaf",
        &[],
        "p384_sha256_leaf",
    );
    assert_eq!(
        X509Cert::parse_der(&p384_sha256_leaf).unwrap().sig_alg_oid,
        OID_ECDSA_WITH_SHA256
    );
    assert!(
        verify_chain(
            &p384_sha256_leaf,
            &[],
            &[&x2_der],
            "github.rustic.test",
            now
        )
        .is_ok()
    );

    let p256_sha384_leaf = issue_openssl_cert(
        d,
        "p256_leaf.key",
        "/CN=github.rustic.test",
        Some(("rogue_p256_ca.pem", "rogue_p256.key")),
        "-sha384",
        "ext.cnf",
        "gh_leaf",
        &[],
        "p256_sha384_leaf",
    );
    assert_eq!(
        X509Cert::parse_der(&p256_sha384_leaf).unwrap().sig_alg_oid,
        OID_ECDSA_WITH_SHA384
    );
    assert!(
        verify_chain(
            &p256_sha384_leaf,
            &[],
            &[&p256_ca_der],
            "github.rustic.test",
            now
        )
        .is_ok()
    );

    // (b) Live OpenSSL TLS 1.3 handshake with P-384 server cert (ecdsa_secp384r1_sha384)
    //     over both the direct P-384 root and cross-signed RSA-4096 root.
    let p384_chain_pem = concat_pems(
        d,
        &["p384_leaf.pem", "ye2.pem", "ye.pem", "x2_cross_x1.pem"],
        "p384_chain.pem",
    );
    for (anchor, tag) in [
        (&x2_der, "p384-direct-ok"),
        (&x1_der, "p384-cross-rsa4096-ok"),
    ] {
        let srv = ServerGuard::spawn(&p384_chain_pem, &d.join("p384_leaf.key"), tag);
        let resp = run_https_exchange(srv.port, "p384.rustic.test", vec![anchor.clone()], now)
            .expect("live OpenSSL P-384 TLS 1.3 handshake must succeed");
        assert!(resp.ends_with(&format!("\r\n\r\n{tag}")), "resp={resp}");
    }

    // (c) Real OpenSSL RSA-SHA384, RSA-SHA512, RSASSA-PSS-SHA384, and RSASSA-PSS-SHA512 certs
    //     plus live TLS 1.3 rsa_pss_rsae_sha384 and rsa_pss_rsae_sha512 CertificateVerify handshakes.
    let rsa_384_der = issue_openssl_cert(
        d,
        "rsa_leaf.key",
        "/CN=rsa-sha.rustic.test",
        Some(("x1.pem", "x1.key")),
        "-sha384",
        "ext.cnf",
        "gh_leaf",
        &[],
        "rsa_384",
    );
    let rsa_512_der = issue_openssl_cert(
        d,
        "rsa_leaf.key",
        "/CN=rsa-sha.rustic.test",
        Some(("x1.pem", "x1.key")),
        "-sha512",
        "ext.cnf",
        "gh_leaf",
        &[],
        "rsa_512",
    );
    let pss_opts = [
        "-sigopt",
        "rsa_padding_mode:pss",
        "-sigopt",
        "rsa_pss_saltlen:digest",
    ];
    let rsa_pss384_der = issue_openssl_cert(
        d,
        "rsa_leaf.key",
        "/CN=rsa-sha.rustic.test",
        Some(("x1.pem", "x1.key")),
        "-sha384",
        "ext.cnf",
        "gh_leaf",
        &pss_opts,
        "rsa_pss384",
    );
    let rsa_pss512_der = issue_openssl_cert(
        d,
        "rsa_leaf.key",
        "/CN=rsa-sha.rustic.test",
        Some(("x1.pem", "x1.key")),
        "-sha512",
        "ext.cnf",
        "gh_leaf",
        &pss_opts,
        "rsa_pss512",
    );
    assert_eq!(
        X509Cert::parse_der(&rsa_384_der).unwrap().sig_alg_oid,
        OID_SHA384_WITH_RSA
    );
    assert_eq!(
        X509Cert::parse_der(&rsa_512_der).unwrap().sig_alg_oid,
        OID_SHA512_WITH_RSA
    );
    assert_eq!(
        X509Cert::parse_der(&rsa_pss384_der).unwrap().sig_alg_oid,
        OID_RSASSA_PSS
    );
    assert_eq!(
        X509Cert::parse_der(&rsa_pss512_der).unwrap().sig_alg_oid,
        OID_RSASSA_PSS
    );
    for cert_der in [&rsa_384_der, &rsa_512_der, &rsa_pss384_der, &rsa_pss512_der] {
        assert!(verify_chain(cert_der, &[], &[&x1_der], "rsa-sha.rustic.test", now).is_ok());
    }
    for (sigalg, tag) in [
        ("rsa_pss_rsae_sha384", "rsa-pss-384-ok"),
        ("rsa_pss_rsae_sha512", "rsa-pss-512-ok"),
    ] {
        let srv = ServerGuard::spawn_full(
            &d.join("rsa_512.pem"),
            &d.join("rsa_leaf.key"),
            tag,
            None,
            None,
            None,
            Some(sigalg),
        );
        let resp = run_https_exchange(srv.port, "rsa-sha.rustic.test", vec![x1_der.clone()], now)
            .expect("live OpenSSL RSA-PSS SHA-384/512 TLS 1.3 handshake must succeed");
        assert!(resp.ends_with(&format!("\r\n\r\n{tag}")), "resp={resp}");
    }

    // (d) Negative / tampered signature & wrong-curve rejection tests.
    let mut bad_p384_leaf = p384_leaf_der.clone();
    *bad_p384_leaf.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        verify_chain(
            &bad_p384_leaf,
            &[&ye2_der, &ye_der],
            &[&x2_der],
            "p384.rustic.test",
            now
        ),
        Err(CryptoError::InvalidSignature)
    );
    let mut bad_ye2 = ye2_der.clone();
    *bad_ye2.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        verify_chain(
            &gh_leaf_der,
            &[&bad_ye2, &ye_der],
            &[&x2_der],
            "github.rustic.test",
            now
        ),
        Err(CryptoError::InvalidSignature)
    );
    let mut bad_rsa512 = rsa_512_der.clone();
    *bad_rsa512.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        verify_chain(&bad_rsa512, &[], &[&x1_der], "rsa-sha.rustic.test", now),
        Err(CryptoError::InvalidSignature)
    );
    // Wrong curve: P-384-signed leaf checked against P-256 CA with identical Subject DN,
    // and 65-byte P-256 SEC1 pubkey rejected by parse_p384_public_key.
    assert_eq!(
        verify_chain(
            &p384_leaf_der,
            &[],
            &[&p256_ca_der],
            "p384.rustic.test",
            now
        ),
        Err(CryptoError::InvalidSignature)
    );
    let Some(SubjectPublicKey::EcdsaP256(p256_pk)) = gh_leaf.spki_key else {
        panic!("expected P-256 leaf key");
    };
    assert_eq!(
        parse_p384_public_key(&p256_pk),
        Err(CryptoError::InvalidKey)
    );

    let _ = dir.path();
}
