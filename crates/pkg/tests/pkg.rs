// SPDX-License-Identifier: Apache-2.0
//! Tier-1 host tests for `rustic-pkg` signature verification, path safety,
//! atomic installation, auto-rollback on failure, and manual AI-free rollback.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use rustic_crypto::curve25519::{ed25519_public_from_seed, ed25519_sign};
use rustic_pkg::{InstallReceipt, MAGIC, Package, PkgError, PkgFile, PkgFs, PkgManager, VERSION};
use sha2::{Digest, Sha256};

#[derive(Clone, Default)]
struct FsTree {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, (Vec<u8>, bool)>,
}

struct MockCowFs {
    live: FsTree,
    snapshots: BTreeMap<String, FsTree>,
    fail_on_write: Option<String>,
    write_ops: usize,
    snap_ops: usize,
}

impl MockCowFs {
    fn new() -> Self {
        let mut dirs = BTreeSet::new();
        dirs.insert("/".to_string());
        Self {
            live: FsTree {
                dirs,
                files: BTreeMap::new(),
            },
            snapshots: BTreeMap::new(),
            fail_on_write: None,
            write_ops: 0,
            snap_ops: 0,
        }
    }

    fn is_executable(&self, path: &str) -> Option<bool> {
        self.live.files.get(path).map(|(_, exec)| *exec)
    }
}

impl PkgFs for MockCowFs {
    fn mkdir(&mut self, path: &str) -> Result<(), PkgError> {
        self.write_ops += 1;
        if self.live.files.contains_key(path) {
            return Err(PkgError::FsError);
        }
        self.live.dirs.insert(path.to_string());
        Ok(())
    }

    fn write_file(&mut self, path: &str, data: &[u8], executable: bool) -> Result<(), PkgError> {
        self.write_ops += 1;
        if self.fail_on_write.as_deref() == Some(path) {
            return Err(PkgError::FsError);
        }
        self.live
            .files
            .insert(path.to_string(), (data.to_vec(), executable));
        Ok(())
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>, PkgError> {
        self.live
            .files
            .get(path)
            .map(|(data, _)| data.clone())
            .ok_or(PkgError::FsError)
    }

    fn unlink(&mut self, path: &str) -> Result<(), PkgError> {
        self.write_ops += 1;
        self.live
            .files
            .remove(path)
            .map(|_| ())
            .ok_or(PkgError::FsError)
    }

    fn snap_create(&mut self, name: &str) -> Result<(), PkgError> {
        self.snap_ops += 1;
        if self.snapshots.contains_key(name) {
            return Err(PkgError::SnapshotExists);
        }
        self.snapshots.insert(name.to_string(), self.live.clone());
        Ok(())
    }

    fn snap_rollback(&mut self, name: &str) -> Result<(), PkgError> {
        self.snap_ops += 1;
        let saved = self.snapshots.get(name).ok_or(PkgError::FsError)?.clone();
        self.live = saved;
        Ok(())
    }

    fn snap_delete(&mut self, name: &str) -> Result<(), PkgError> {
        self.snap_ops += 1;
        self.snapshots
            .remove(name)
            .map(|_| ())
            .ok_or(PkgError::FsError)
    }
}

/// Crafts a raw Ed25519-signed package wire buffer bypassing `create_signed`
/// path checks so we can verify `decode_and_verify` rejects malicious paths
/// even when signed by a trusted key.
fn craft_raw_signed_pkg(seed: &[u8; 32], name: &str, version: &str, raw_path: &str) -> Vec<u8> {
    let pubkey = ed25519_public_from_seed(seed);

    let mut file_table = Vec::new();
    file_table.extend_from_slice(&(raw_path.len() as u16).to_le_bytes());
    file_table.extend_from_slice(raw_path.as_bytes());
    file_table.push(1);
    file_table.extend_from_slice(&4u32.to_le_bytes());
    file_table.extend_from_slice(b"evil");

    let payload_sha256: [u8; 32] = Sha256::digest(&file_table).into();

    let mut header = Vec::new();
    header.extend_from_slice(&MAGIC);
    header.extend_from_slice(&VERSION.to_le_bytes());
    header.extend_from_slice(&(name.len() as u16).to_le_bytes());
    header.extend_from_slice(name.as_bytes());
    header.extend_from_slice(&(version.len() as u16).to_le_bytes());
    header.extend_from_slice(version.as_bytes());
    header.extend_from_slice(&pubkey);
    header.extend_from_slice(&1u32.to_le_bytes());
    header.extend_from_slice(&payload_sha256);

    let sig = ed25519_sign(seed, &header);

    let mut wire = Vec::with_capacity(header.len() + 64 + file_table.len());
    wire.extend_from_slice(&header);
    wire.extend_from_slice(&sig);
    wire.extend_from_slice(&file_table);
    wire
}

#[test]
fn signed_install_and_activate_round_trip() {
    let seed = [0x11u8; 32];
    let pubkey = ed25519_public_from_seed(&seed);

    let pkg = Package::create_signed(
        &seed,
        "hello-tool",
        "1.0.0",
        vec![
            PkgFile {
                path: "/usr/bin/hello".to_string(),
                executable: true,
                bytes: b"\x7fELF-hello-v1".to_vec(),
            },
            PkgFile {
                path: "/etc/hello/config.toml".to_string(),
                executable: false,
                bytes: b"mode = \"strict\"\n".to_vec(),
            },
        ],
    )
    .expect("create_signed failed");

    let encoded = pkg.encode();
    let decoded = Package::decode_and_verify(&encoded, &[pubkey]).expect("verify failed");
    assert_eq!(decoded, pkg);

    let mut fs = MockCowFs::new();
    let mut mgr = PkgManager::new();
    let receipt = mgr
        .install_and_activate(&mut fs, &encoded, &[pubkey], 4200)
        .expect("install_and_activate failed");

    assert_eq!(receipt.name, "hello-tool");
    assert_eq!(receipt.version, "1.0.0");
    assert_eq!(receipt.signer_pubkey, pubkey);
    assert_eq!(receipt.payload_sha256, pkg.payload_sha256);
    assert_eq!(receipt.snapshot_name, "pkg-pre-hello-tool-1");
    assert_eq!(receipt.installed_tick, 4200);
    assert_eq!(
        receipt.files,
        vec![
            "/usr/bin/hello".to_string(),
            "/etc/hello/config.toml".to_string()
        ]
    );

    assert_eq!(fs.read_file("/usr/bin/hello").unwrap(), b"\x7fELF-hello-v1");
    assert_eq!(fs.is_executable("/usr/bin/hello"), Some(true));
    assert_eq!(
        fs.read_file("/etc/hello/config.toml").unwrap(),
        b"mode = \"strict\"\n"
    );
    assert_eq!(fs.is_executable("/etc/hello/config.toml"), Some(false));

    // Verify receipt persisted to /var/pkg/<name>.meta and parses identically.
    let raw_meta = fs.read_file("/var/pkg/hello-tool.meta").unwrap();
    let parsed_meta = InstallReceipt::decode_meta(&raw_meta).unwrap();
    assert_eq!(parsed_meta, receipt);
    assert_eq!(mgr.read_receipt(&fs, "hello-tool").unwrap(), receipt);
}

#[test]
fn tampered_payload_and_untrusted_signer_rejected_before_fs_writes() {
    let trusted_seed = [0x22u8; 32];
    let trusted_pub = ed25519_public_from_seed(&trusted_seed);
    let rogue_seed = [0x99u8; 32];

    let pkg = Package::create_signed(
        &trusted_seed,
        "net-util",
        "0.2.0",
        vec![PkgFile {
            path: "/bin/net-util".to_string(),
            executable: true,
            bytes: b"trusted-payload-bytes".to_vec(),
        }],
    )
    .unwrap();
    let encoded = pkg.encode();

    let mut fs = MockCowFs::new();
    let mut mgr = PkgManager::new();

    // 1. Tamper with a byte in the file payload -> DigestMismatch, zero fs writes!
    let mut tampered_payload = encoded.clone();
    let last = tampered_payload.len() - 1;
    tampered_payload[last] ^= 0x01;
    assert_eq!(
        mgr.install_and_activate(&mut fs, &tampered_payload, &[trusted_pub], 100),
        Err(PkgError::DigestMismatch)
    );
    assert_eq!(fs.write_ops, 0);
    assert_eq!(fs.snap_ops, 0);

    // 2. Tamper with a header byte -> InvalidSignature, zero fs writes!
    let mut tampered_header = encoded.clone();
    tampered_header[15] ^= 0x01;
    assert_eq!(
        mgr.install_and_activate(&mut fs, &tampered_header, &[trusted_pub], 101),
        Err(PkgError::InvalidSignature)
    );
    assert_eq!(fs.write_ops, 0);
    assert_eq!(fs.snap_ops, 0);

    // 3. Valid package signed by untrusted key -> UntrustedSigner, zero fs writes!
    let rogue_pkg = Package::create_signed(
        &rogue_seed,
        "net-util",
        "0.2.0",
        vec![PkgFile {
            path: "/bin/net-util".to_string(),
            executable: true,
            bytes: b"rogue-payload".to_vec(),
        }],
    )
    .unwrap()
    .encode();
    assert_eq!(
        mgr.install_and_activate(&mut fs, &rogue_pkg, &[trusted_pub], 102),
        Err(PkgError::UntrustedSigner)
    );
    assert_eq!(fs.write_ops, 0);
    assert_eq!(fs.snap_ops, 0);
}

#[test]
fn path_traversal_control_chars_and_duplicates_rejected() {
    let seed = [0x33u8; 32];
    let pubkey = ed25519_public_from_seed(&seed);

    let bad_paths = [
        "relative/bin/tool",
        "/bin/../etc/shadow",
        "/bin/./tool",
        "/bin//tool",
        "/bin/tool/",
        "/",
        "/bin/bad\x00name",
        "/bin/bad\nname",
        "/bin\\tool",
    ];

    let mut fs = MockCowFs::new();
    let mut mgr = PkgManager::new();

    for bad in bad_paths {
        assert_eq!(
            Package::create_signed(
                &seed,
                "bad-pkg",
                "1.0.0",
                vec![PkgFile {
                    path: bad.to_string(),
                    executable: false,
                    bytes: b"x".to_vec(),
                }],
            ),
            Err(PkgError::InvalidPath),
            "create_signed must reject {bad:?}"
        );

        // Even if signed directly on the wire by a trusted key, decode_and_verify rejects it.
        let wire = craft_raw_signed_pkg(&seed, "bad-pkg", "1.0.0", bad);
        assert_eq!(
            mgr.install_and_activate(&mut fs, &wire, &[pubkey], 200),
            Err(PkgError::InvalidPath),
            "install_and_activate must reject signed traversal {bad:?}"
        );
    }

    // Duplicate paths rejected
    assert_eq!(
        Package::create_signed(
            &seed,
            "dup-pkg",
            "1.0.0",
            vec![
                PkgFile {
                    path: "/bin/a".to_string(),
                    executable: true,
                    bytes: b"1".to_vec(),
                },
                PkgFile {
                    path: "/bin/a".to_string(),
                    executable: true,
                    bytes: b"2".to_vec(),
                },
            ],
        ),
        Err(PkgError::InvalidPath)
    );

    // File/directory prefix conflict rejected
    assert_eq!(
        Package::create_signed(
            &seed,
            "conflict-pkg",
            "1.0.0",
            vec![
                PkgFile {
                    path: "/opt/app".to_string(),
                    executable: false,
                    bytes: b"file".to_vec(),
                },
                PkgFile {
                    path: "/opt/app/sub".to_string(),
                    executable: false,
                    bytes: b"child".to_vec(),
                },
            ],
        ),
        Err(PkgError::InvalidPath)
    );

    assert_eq!(fs.write_ops, 0);
    assert_eq!(fs.snap_ops, 0);
}

#[test]
fn simulated_mid_install_failure_auto_rolls_back_snapshot() {
    let seed = [0x44u8; 32];
    let pubkey = ed25519_public_from_seed(&seed);

    let mut fs = MockCowFs::new();
    fs.mkdir("/bin").unwrap();
    fs.write_file("/bin/existing", b"v1-good", true).unwrap();

    let pkg = Package::create_signed(
        &seed,
        "broken-upgrade",
        "2.0.0",
        vec![
            PkgFile {
                path: "/bin/existing".to_string(),
                executable: true,
                bytes: b"v2-partial".to_vec(),
            },
            PkgFile {
                path: "/bin/new-helper".to_string(),
                executable: true,
                bytes: b"helper-bytes".to_vec(),
            },
            PkgFile {
                path: "/etc/broken.conf".to_string(),
                executable: false,
                bytes: b"boom".to_vec(),
            },
        ],
    )
    .unwrap()
    .encode();

    // Inject write failure on the third file after the first two files are written.
    fs.fail_on_write = Some("/etc/broken.conf".to_string());

    let mut mgr = PkgManager::new();
    let res = mgr.install_and_activate(&mut fs, &pkg, &[pubkey], 500);
    assert_eq!(res, Err(PkgError::FsError));

    // Filesystem MUST be completely restored to pre-install state.
    assert_eq!(fs.read_file("/bin/existing").unwrap(), b"v1-good");
    assert_eq!(fs.read_file("/bin/new-helper"), Err(PkgError::FsError));
    assert_eq!(fs.read_file("/etc/broken.conf"), Err(PkgError::FsError));
    assert_eq!(
        fs.read_file("/var/pkg/broken-upgrade.meta"),
        Err(PkgError::FsError)
    );
}

#[test]
fn manual_rollback_restores_previous_version_without_ai() {
    let seed = [0x55u8; 32];
    let pubkey = ed25519_public_from_seed(&seed);

    let pkg_v1 = Package::create_signed(
        &seed,
        "editor",
        "1.0.0",
        vec![PkgFile {
            path: "/bin/editor".to_string(),
            executable: true,
            bytes: b"editor-v1-binary".to_vec(),
        }],
    )
    .unwrap()
    .encode();

    let pkg_v2 = Package::create_signed(
        &seed,
        "editor",
        "2.0.0",
        vec![
            PkgFile {
                path: "/bin/editor".to_string(),
                executable: true,
                bytes: b"editor-v2-buggy".to_vec(),
            },
            PkgFile {
                path: "/etc/editor.cfg".to_string(),
                executable: false,
                bytes: b"v2-config".to_vec(),
            },
        ],
    )
    .unwrap()
    .encode();

    let mut fs = MockCowFs::new();
    let mut mgr = PkgManager::new();

    let r1 = mgr
        .install_and_activate(&mut fs, &pkg_v1, &[pubkey], 1000)
        .unwrap();
    assert_eq!(r1.snapshot_name, "pkg-pre-editor-1");
    assert_eq!(fs.read_file("/bin/editor").unwrap(), b"editor-v1-binary");

    let r2 = mgr
        .install_and_activate(&mut fs, &pkg_v2, &[pubkey], 2000)
        .unwrap();
    assert_eq!(r2.snapshot_name, "pkg-pre-editor-2");
    assert_eq!(fs.read_file("/bin/editor").unwrap(), b"editor-v2-buggy");
    assert_eq!(fs.read_file("/etc/editor.cfg").unwrap(), b"v2-config");
    assert_eq!(mgr.read_receipt(&fs, "editor").unwrap().version, "2.0.0");

    // Human operator invokes direct O(1) snapshot rollback without AI.
    mgr.rollback_package(&mut fs, &r2.snapshot_name).unwrap();

    // v1 binary and v1 receipt are restored; v2-only config file is gone.
    assert_eq!(fs.read_file("/bin/editor").unwrap(), b"editor-v1-binary");
    assert_eq!(fs.read_file("/etc/editor.cfg"), Err(PkgError::FsError));
    assert_eq!(mgr.read_receipt(&fs, "editor").unwrap(), r1);
}

#[test]
fn subsequent_upgrade_after_reboot_advances_past_existing_and_orphan_snapshots() {
    let seed = [0x5Au8; 32];
    let pubkey = ed25519_public_from_seed(&seed);
    let pkg_v1 = Package::create_signed(
        &seed,
        "sys-update",
        "5.3.0+aaa",
        vec![PkgFile {
            path: "/etc/rustic-version".to_string(),
            executable: false,
            bytes: b"5.3.0+aaa\n".to_vec(),
        }],
    )
    .unwrap()
    .encode();
    let pkg_v2 = Package::create_signed(
        &seed,
        "sys-update",
        "5.3.0+bbb",
        vec![PkgFile {
            path: "/etc/rustic-version".to_string(),
            executable: false,
            bytes: b"5.3.0+bbb\n".to_vec(),
        }],
    )
    .unwrap()
    .encode();

    let mut fs = MockCowFs::new();
    let mut boot1_mgr = PkgManager::new();
    let r1 = boot1_mgr
        .install_and_activate(&mut fs, &pkg_v1, &[pubkey], 100)
        .unwrap();
    assert_eq!(r1.snapshot_name, "pkg-pre-sys-update-1");

    // Pre-seed an orphan snapshot from an earlier aborted install so retry-on-SnapshotExists is also covered.
    fs.snap_create("pkg-pre-sys-update-2").unwrap();

    // Simulate a reboot: fresh PkgManager starts with next_seq == 1 against the same persistent FS.
    let mut boot2_mgr = PkgManager::new();
    let r2 = boot2_mgr
        .install_and_activate(&mut fs, &pkg_v2, &[pubkey], 200)
        .unwrap();
    assert_eq!(r2.snapshot_name, "pkg-pre-sys-update-3");
    assert_eq!(fs.read_file("/etc/rustic-version").unwrap(), b"5.3.0+bbb\n");
}
