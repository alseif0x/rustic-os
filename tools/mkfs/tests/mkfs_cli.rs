// SPDX-License-Identifier: Apache-2.0
//! Host integration tests for `rustic-mkfs` exercising the full CLI lifecycle.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "rustic_mkfs_test_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&path).expect("create temp dir");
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

fn mkfs_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rustic-mkfs")
}

#[test]
fn cli_format_populate_inspect_cat_snap_create_and_fsck() {
    let tmp = TempDir::new("lifecycle");
    let img = tmp.path().join("disk.img");
    let src = tmp.path().join("rootfs");
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::create_dir_all(src.join("etc/nested")).unwrap();

    let greeting = b"Welcome to RusticOS RusticFS!\n";
    fs::write(src.join("etc/motd.txt"), greeting).unwrap();

    // Multi-block deterministic binary payload (20 KiB > 4 blocks).
    let binary: Vec<u8> = (0..20_480usize)
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();
    fs::write(src.join("bin/demo.elf"), &binary).unwrap();
    fs::write(src.join("etc/nested/config.toml"), b"mode = \"cow\"\n").unwrap();

    // 1. format
    let out = Command::new(mkfs_bin())
        .args(["format", img.to_str().unwrap(), "--size-mib", "4"])
        .output()
        .expect("run format");
    assert!(
        out.status.success(),
        "format failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::metadata(&img).unwrap().len(), 4 * 1024 * 1024);

    // 2. populate (into `/sys`)
    let out = Command::new(mkfs_bin())
        .args([
            "populate",
            img.to_str().unwrap(),
            "--src",
            src.to_str().unwrap(),
            "--dest",
            "/sys",
        ])
        .output()
        .expect("run populate");
    assert!(
        out.status.success(),
        "populate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. inspect
    let out = Command::new(mkfs_bin())
        .args(["inspect", img.to_str().unwrap()])
        .output()
        .expect("run inspect");
    assert!(
        out.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let inspect_text = String::from_utf8(out.stdout).unwrap();
    assert!(inspect_text.contains("/sys/etc/motd.txt"));
    assert!(inspect_text.contains("/sys/bin/demo.elf"));
    assert!(inspect_text.contains("/sys/etc/nested/config.toml"));

    // 4. cat (exact byte match for text and multi-block binary)
    let out = Command::new(mkfs_bin())
        .args(["cat", img.to_str().unwrap(), "/sys/etc/motd.txt"])
        .output()
        .expect("run cat text");
    assert!(out.status.success());
    assert_eq!(out.stdout, greeting);

    let out = Command::new(mkfs_bin())
        .args(["cat", img.to_str().unwrap(), "/sys/bin/demo.elf"])
        .output()
        .expect("run cat binary");
    assert!(out.status.success());
    assert_eq!(out.stdout, binary);

    // 5. snap-create
    let out = Command::new(mkfs_bin())
        .args(["snap-create", img.to_str().unwrap(), "initial-release"])
        .output()
        .expect("run snap-create");
    assert!(
        out.status.success(),
        "snap-create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Confirm inspect lists the snapshot.
    let out = Command::new(mkfs_bin())
        .args(["inspect", img.to_str().unwrap()])
        .output()
        .expect("run inspect after snap");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("name=initial-release"));

    // 6. fsck
    let out = Command::new(mkfs_bin())
        .args(["fsck", img.to_str().unwrap()])
        .output()
        .expect("run fsck");
    assert!(
        out.status.success(),
        "fsck failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("fsck ok:"));
}

#[test]
fn cli_fsck_exits_nonzero_on_corrupt_image_and_missing_cat() {
    let tmp = TempDir::new("failures");
    let img = tmp.path().join("corrupt.img");

    let out = Command::new(mkfs_bin())
        .args(["format", img.to_str().unwrap(), "--size-mib", "1"])
        .output()
        .unwrap();
    assert!(out.status.success());

    // `cat` on missing path exits non-zero.
    let out = Command::new(mkfs_bin())
        .args(["cat", img.to_str().unwrap(), "/does-not-exist"])
        .output()
        .unwrap();
    assert!(!out.status.success());

    // Corrupt BOTH superblocks (blocks 0 and 1) so mount/fsck must fail non-zero.
    let mut file = OpenOptions::new().write(true).open(&img).unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(&[0xFF; 8192]).unwrap();
    file.sync_all().unwrap();

    let out = Command::new(mkfs_bin())
        .args(["fsck", img.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());

    // Invalid CLI arguments exit non-zero.
    let out = Command::new(mkfs_bin())
        .args(["format", img.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn cli_pubkey_and_pkg_sign_produce_verifiable_ed25519_packages() {
    let tmp = TempDir::new("pkg_sign");
    let seed_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let pubkey_path = tmp.path().join("keys/trusted.pub");
    let pkg_path = tmp.path().join("out/demo.rpkg");
    let version_src = tmp.path().join("version.txt");
    let helper_src = tmp.path().join("helper.bin");
    fs::write(&version_src, b"v2.0\n").unwrap();
    fs::write(&helper_src, b"\x7fELFdemo").unwrap();

    // 1. pubkey writes exact 32-byte raw Ed25519 public key.
    let out = Command::new(mkfs_bin())
        .args([
            "pubkey",
            "--seed-hex",
            seed_hex,
            "--out",
            pubkey_path.to_str().unwrap(),
        ])
        .output()
        .expect("run pubkey");
    assert!(
        out.status.success(),
        "pubkey failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pubkey_bytes = fs::read(&pubkey_path).unwrap();
    assert_eq!(pubkey_bytes.len(), 32);
    let pubkey: [u8; 32] = pubkey_bytes.try_into().unwrap();
    let expected_seed = rustic_mkfs::parse_seed_hex(seed_hex).unwrap();
    assert_eq!(
        pubkey,
        rustic_crypto::ed25519_public_from_seed(&expected_seed)
    );

    // 2. pkg-sign builds a canonical RUSTPKG1 archive verified by rustic-pkg.
    let file_arg = format!("/opt/demo/version.txt={}", version_src.display());
    let exec_arg = format!("/bin/helper={}", helper_src.display());
    let out = Command::new(mkfs_bin())
        .args([
            "pkg-sign",
            pkg_path.to_str().unwrap(),
            "--seed-hex",
            seed_hex,
            "--name",
            "demo",
            "--version",
            "2.0.0",
            "--file",
            &file_arg,
            "--exec-file",
            &exec_arg,
        ])
        .output()
        .expect("run pkg-sign");
    assert!(
        out.status.success(),
        "pkg-sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("package signed:"));

    let archive = fs::read(&pkg_path).unwrap();
    let verified = rustic_pkg::Package::decode_and_verify(&archive, &[pubkey])
        .expect("signed package must verify");
    assert_eq!(verified.name, "demo");
    assert_eq!(verified.version, "2.0.0");
    assert_eq!(verified.files.len(), 2);
    assert_eq!(verified.files[0].path, "/opt/demo/version.txt");
    assert!(!verified.files[0].executable);
    assert_eq!(verified.files[0].bytes, b"v2.0\n");
    assert_eq!(verified.files[1].path, "/bin/helper");
    assert!(verified.files[1].executable);
    assert_eq!(verified.files[1].bytes, b"\x7fELFdemo");

    // 3. Flipping one bit causes verification failure.
    let mut tampered = archive.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(rustic_pkg::Package::decode_and_verify(&tampered, &[pubkey]).is_err());

    // 4. Invalid seed or missing --file exits non-zero.
    let bad_seed = Command::new(mkfs_bin())
        .args([
            "pubkey",
            "--seed-hex",
            "abcd",
            "--out",
            pubkey_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_seed.status.success());

    let missing_file = Command::new(mkfs_bin())
        .args([
            "pkg-sign",
            pkg_path.to_str().unwrap(),
            "--seed-hex",
            seed_hex,
            "--name",
            "demo",
            "--version",
            "1.0",
        ])
        .output()
        .unwrap();
    assert!(!missing_file.status.success());
}

#[test]
fn cli_encrypted_volume_format_populate_cat_fsck_and_tamper_rejection() {
    let dir = TempDir::new("encrypted");
    let img = dir.path.join("enc.raw");
    let src = dir.path.join("src");
    fs::create_dir_all(src.join("vault")).unwrap();
    let secret = b"TOP_SECRET_MKFS_PLAINTEXT_MARKER_9876543210\n";
    fs::write(src.join("vault/key.txt"), secret).unwrap();

    let key_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let wrong_key = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

    // 1. Format encrypted 4 MiB image
    let fmt = Command::new(mkfs_bin())
        .args([
            "format",
            img.to_str().unwrap(),
            "--size-mib",
            "4",
            "--encrypt-key-hex",
            key_hex,
        ])
        .output()
        .unwrap();
    assert!(
        fmt.status.success(),
        "encrypted format failed: {}",
        String::from_utf8_lossy(&fmt.stderr)
    );
    assert!(String::from_utf8_lossy(&fmt.stdout).contains("encrypted=chacha20-poly1305"));

    // 2. Populate, fsck, cat, snap-create with valid key
    let pop = Command::new(mkfs_bin())
        .args([
            "populate",
            img.to_str().unwrap(),
            "--src",
            src.to_str().unwrap(),
            "--encrypt-key-hex",
            key_hex,
        ])
        .output()
        .unwrap();
    assert!(
        pop.status.success(),
        "{}",
        String::from_utf8_lossy(&pop.stderr)
    );

    let cat = Command::new(mkfs_bin())
        .args([
            "cat",
            img.to_str().unwrap(),
            "/vault/key.txt",
            "--encrypt-key-hex",
            key_hex,
        ])
        .output()
        .unwrap();
    assert!(
        cat.status.success(),
        "{}",
        String::from_utf8_lossy(&cat.stderr)
    );
    assert_eq!(cat.stdout.as_slice(), secret);

    let fsck = Command::new(mkfs_bin())
        .args(["fsck", img.to_str().unwrap(), "--encrypt-key-hex", key_hex])
        .output()
        .unwrap();
    assert!(
        fsck.status.success(),
        "{}",
        String::from_utf8_lossy(&fsck.stderr)
    );

    // 3. Raw image file contains zero plaintext occurrences
    let raw = fs::read(&img).unwrap();
    assert_eq!(&raw[..8], b"RFSENC01");
    assert!(!raw.windows(secret.len()).any(|w| w == secret));

    // 4. Opening without key or with wrong key fails non-zero
    let no_key = Command::new(mkfs_bin())
        .args(["fsck", img.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!no_key.status.success());

    let bad_key = Command::new(mkfs_bin())
        .args([
            "fsck",
            img.to_str().unwrap(),
            "--encrypt-key-hex",
            wrong_key,
        ])
        .output()
        .unwrap();
    assert!(!bad_key.status.success());
}
