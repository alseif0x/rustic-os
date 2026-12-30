// SPDX-License-Identifier: Apache-2.0
//! Unit tests for streaming HTTPS A/B OTA downloads and UEFI FAT32 ESP kernel flashing (`M89`).

#![forbid(unsafe_code)]

use super::*;
use crate::engine::mock_fs::MockFs;
use crate::engine::tests_core::{ADMIN, AGENT};
use crate::net_client::{HttpsResult, HttpsStreamChunkResult, HttpsStreamStartResult};
use alloc::collections::BTreeMap;
use rustic_net::Protocol;
use rustic_pkg::{MAX_FILE_BYTES, PkgFile, RepoEntry, RepoIndex};
use rustic_rbus::{AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope};

/// Wraps [`MockFs`] while keeping `/boot/esp` isolated from `/` CoW snapshots,
/// mirroring Ring-3 `vfs-srv` where `/boot/esp` is a separate FAT32 mount.
struct EspSplitMockFs {
    inner: MockFs,
    esp_syncs: u64,
}

impl EspSplitMockFs {
    fn new(inner: MockFs) -> Self {
        Self {
            inner,
            esp_syncs: 0,
        }
    }
}

impl BrokerFs for EspSplitMockFs {
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
        self.inner.read_file(path)
    }
    fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError> {
        self.inner.write_file(path, data, append)
    }
    fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        self.inner.readdir(path)
    }
    fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
        self.inner.stat(path)
    }
    fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
        self.inner.mkdir(path)
    }
    fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
        self.inner.unlink(path)
    }
    fn rmdir(&mut self, path: &str) -> Result<(), VfsError> {
        self.inner.rmdir(path)
    }
    fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
        self.inner.rename(old, new)
    }
    fn sync_path(&mut self, path: &str) -> Result<(), VfsError> {
        if path == ESP_MOUNT_PATH {
            self.esp_syncs += 1;
        }
        Ok(())
    }
    fn snap_create(&mut self, path: &str, name: &str) -> Result<(u64, u64), VfsError> {
        self.inner.snap_create(path, name)
    }
    fn snap_list(&mut self, path: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
        self.inner.snap_list(path)
    }
    fn snap_diff(
        &mut self,
        path: &str,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<DiffEntry>, VfsError> {
        self.inner.snap_diff(path, from, to)
    }
    fn snap_rollback(&mut self, path: &str, name: &str) -> Result<(), VfsError> {
        let esp_files: Vec<(String, Vec<u8>)> = self
            .inner
            .files
            .iter()
            .filter(|(k, _)| k.starts_with(ESP_MOUNT_PATH))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let esp_dirs: Vec<String> = self
            .inner
            .dirs
            .iter()
            .filter(|d| d.starts_with(ESP_MOUNT_PATH))
            .cloned()
            .collect();
        self.inner.snap_rollback(path, name)?;
        self.inner
            .files
            .retain(|k, _| !k.starts_with(ESP_MOUNT_PATH));
        self.inner.dirs.retain(|d| !d.starts_with(ESP_MOUNT_PATH));
        for d in esp_dirs {
            self.inner.dirs.insert(d);
        }
        for (k, v) in esp_files {
            self.inner.files.insert(k, v);
        }
        Ok(())
    }
    fn snap_delete(&mut self, path: &str, name: &str) -> Result<(), VfsError> {
        self.inner.snap_delete(path, name)
    }
    fn vault_unlock(&mut self, passphrase: &str) -> Result<(bool, u64), VfsError> {
        self.inner.vault_unlock(passphrase)
    }
    fn vault_lock(&mut self) -> Result<u64, VfsError> {
        self.inner.vault_lock()
    }
    fn vault_status(&mut self) -> Result<(bool, bool, u64), VfsError> {
        self.inner.vault_status()
    }
}

struct StreamingOtaNet {
    files: BTreeMap<String, Vec<u8>>,
    chunk_size: usize,
    support_streaming: bool,
    active_streams: BTreeMap<u64, (Vec<u8>, usize)>,
    next_stream_id: u64,
}

impl StreamingOtaNet {
    fn new(chunk_size: usize, support_streaming: bool) -> Self {
        Self {
            files: BTreeMap::new(),
            chunk_size,
            support_streaming,
            active_streams: BTreeMap::new(),
            next_stream_id: 1,
        }
    }
}

impl NetBackend for StreamingOtaNet {
    fn set_trust(&mut self, ca_der: &[u8], now: u64) -> Result<(u64, u64), NetCallError> {
        Ok((ca_der.len() as u64, now))
    }
    fn allow_egress(
        &mut self,
        _: Option<&str>,
        _: Protocol,
        _: u16,
        _: Option<[u8; 4]>,
    ) -> Result<u64, NetCallError> {
        Ok(1)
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
        path: &str,
        _: &[u8],
    ) -> Result<HttpsResult, NetCallError> {
        if let Some(bytes) = self.files.get(path) {
            if self.support_streaming && bytes.len() > 224 * 1024 {
                return Err(NetCallError::new(RBusError::TooLarge, "bounds"));
            }
            Ok(HttpsResult {
                status: 200,
                body: bytes.clone(),
                is_h2: false,
                reused: false,
            })
        } else {
            Ok(HttpsResult {
                status: 404,
                body: Vec::new(),
                is_h2: false,
                reused: false,
            })
        }
    }
    fn https_stream_start(
        &mut self,
        _: HttpMethod,
        _: &str,
        _: Option<[u8; 4]>,
        _: u16,
        path: &str,
        _: &str,
        _: &[u8],
    ) -> Result<HttpsStreamStartResult, NetCallError> {
        if !self.support_streaming {
            return Err(NetCallError::new(
                RBusError::Unsupported,
                "https_stream_unsupported",
            ));
        }
        let Some(bytes) = self.files.get(path).cloned() else {
            return Ok(HttpsStreamStartResult {
                status: 404,
                stream_id: 0,
                is_h2: false,
                headers_ready: true,
            });
        };
        let id = self.next_stream_id;
        self.next_stream_id += 1;
        self.active_streams.insert(id, (bytes, 0));
        Ok(HttpsStreamStartResult {
            status: 200,
            stream_id: id,
            is_h2: false,
            headers_ready: true,
        })
    }
    fn https_stream_poll(
        &mut self,
        stream_id: u64,
    ) -> Result<HttpsStreamChunkResult, NetCallError> {
        let Some((buf, pos)) = self.active_streams.get_mut(&stream_id) else {
            return Err(NetCallError::new(RBusError::Invalid, "unknown_stream"));
        };
        let end = (*pos + self.chunk_size).min(buf.len());
        let data = buf[*pos..end].to_vec();
        *pos = end;
        let done = *pos >= buf.len();
        if done {
            self.active_streams.remove(&stream_id);
        }
        Ok(HttpsStreamChunkResult {
            status: 200,
            headers_ready: true,
            is_h2: false,
            data,
            done,
        })
    }
}

fn make_synthetic_elf64(size: usize, fill: u8) -> Vec<u8> {
    let mut elf = vec![fill; size.max(64)];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf
}

fn pkg_call(action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("pkg"),
        action: String::from(action),
        resource: String::from("service:pkg"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

#[test]
fn ota_download_limit_is_64_mib_and_enforced_before_allocation() {
    assert_eq!(MAX_OTA_DOWNLOAD_BYTES, 64 * 1024 * 1024);
    const { assert!(MAX_OTA_DOWNLOAD_BYTES >= MAX_FILE_BYTES) };

    let mut net = StreamingOtaNet::new(65_536, true);
    let err = fetch_https_bytes_streaming(
        &mut net,
        "ota.rustic.local",
        Some(TargetIp::V4([10, 0, 2, 2])),
        8443,
        "/repo/too-big.rpkg",
        Some((MAX_OTA_DOWNLOAD_BYTES as u64) + 1),
    )
    .expect_err("expected_size above 64 MiB must fail immediately");
    assert_eq!(err.error, RBusError::TooLarge);
    assert_eq!(err.detail, "pkg_too_large");

    // 48 MiB expected_size passes the size ceiling check (fails only on 404 from empty mock).
    let not_found = fetch_https_bytes_streaming(
        &mut net,
        "ota.rustic.local",
        Some(TargetIp::V4([10, 0, 2, 2])),
        8443,
        "/repo/missing-48m.rpkg",
        Some(48 * 1024 * 1024),
    )
    .expect_err("48 MiB expected_size should pass ceiling check and hit mock 404");
    assert_eq!(not_found.error, RBusError::NotFound);
    assert_eq!(not_found.detail, "pkg_http_error");
}

#[test]
fn pkg_check_update_verifies_signed_repo_and_compares_os_version() {
    let seed = [0x31u8; 32];
    let pkg = Package::create_signed(
        &seed,
        "sys-update",
        "4.2.0",
        vec![
            PkgFile {
                path: String::from("/etc/rustic-version"),
                executable: false,
                bytes: b"4.2.0\n".to_vec(),
            },
            PkgFile {
                path: String::from("/boot/kernel.elf"),
                executable: false,
                bytes: make_synthetic_elf64(128, 0xAA),
            },
        ],
    )
    .unwrap();
    let pkg_bytes = pkg.encode();
    let pkg_sha = rustic_crypto::sha256(&pkg_bytes);
    let repo = RepoIndex::create_signed(
        &seed,
        "stable",
        vec![RepoEntry {
            name: String::from("sys-update"),
            version: String::from("4.2.0"),
            path: String::from("/repo/sys-update.rpkg"),
            sha256: pkg_sha,
            size_bytes: pkg_bytes.len() as u64,
        }],
    )
    .unwrap();

    let mut fs = MockFs::new();
    fs.seed_file(DEFAULT_PKG_PUBKEY_PATH, &pkg.signer_pubkey);
    fs.seed_file("/etc/rustic-version", b"4.1.0\n");
    let mut net = StreamingOtaNet::new(65_536, false);
    net.files
        .insert(String::from("/repo/index.sig"), repo.encode());
    net.files
        .insert(String::from("/repo/sys-update.rpkg"), pkg_bytes.clone());

    let mut engine = BrokerEngine::new(fs);
    engine.attach_net(Box::new(net));

    // Grant AGENT READ on service:pkg alone -> check_update is denied without net:READ or pkg:ADMIN.
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::service("pkg").unwrap(),
                actions: ActionMask::READ,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(5000),
                snapshot_name: None,
            },
            1,
        )
        .unwrap();

    let check_req = pkg_call(
        "check_update",
        vec![
            kvs("host", "ota.rustic.local"),
            kv("port", Value::U64(8443)),
        ],
    );
    assert_eq!(
        engine.handle_call(AGENT, &check_req, 9).status,
        Err(RBusError::Denied)
    );
    // Grant AGENT READ on service:net as well -> check_update succeeds.
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::service("net").unwrap(),
                actions: ActionMask::READ,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(5000),
                snapshot_name: None,
            },
            9,
        )
        .unwrap();
    let resp = engine.handle_call(AGENT, &check_req, 10);
    assert_eq!(resp.status, Ok(()));
    assert_eq!(
        resp.payload
            .get("update_available")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        resp.payload.get("current_version").and_then(Value::as_str),
        Some("4.1.0")
    );
    assert_eq!(
        resp.payload
            .get("available_version")
            .and_then(Value::as_str),
        Some("4.2.0")
    );
    assert_eq!(
        resp.payload.get("pkg_name").and_then(Value::as_str),
        Some("sys-update")
    );
    assert_eq!(
        resp.payload.get("size_bytes").and_then(Value::as_u64),
        Some(pkg_bytes.len() as u64)
    );
    assert_eq!(
        resp.payload.get("sha256").and_then(Value::as_str),
        Some(hex_encode_32(&pkg_sha).as_str())
    );

    // Graceful fallback when `https_stream_start` returns `https_stream_unsupported`.
    let fetched = engine.handle_call(
        ADMIN,
        &pkg_call(
            "fetch",
            vec![
                kvs("host", "ota.rustic.local"),
                kv("port", Value::U64(8443)),
                kvs("index_path", "/repo/index.sig"),
                kvs("name", "sys-update"),
            ],
        ),
        11,
    );
    assert_eq!(fetched.status, Ok(()));

    // When /etc/rustic-version matches available_version -> update_available == false.
    engine
        .fs
        .write_file("/etc/rustic-version", b"4.2.0\n", false)
        .unwrap();
    let up_to_date = engine.handle_call(AGENT, &check_req, 12);
    assert_eq!(up_to_date.status, Ok(()));
    assert_eq!(
        up_to_date
            .payload
            .get("update_available")
            .and_then(Value::as_bool),
        Some(false)
    );
}

#[test]
fn pkg_sys_upgrade_streams_large_rpkg_flashes_esp_confirms_and_rolls_back() {
    let seed = [0x44u8; 32];
    // > 256 KiB kernel so streaming exercises multiple 64 KiB chunks beyond 224 KiB cap.
    let new_kernel = make_synthetic_elf64(300 * 1024, 0x5B);
    let expected_kernel_sha = hex_encode_32(&rustic_crypto::sha256(&new_kernel));
    let pkg = Package::create_signed(
        &seed,
        "sys-update",
        "4.2.0",
        vec![
            PkgFile {
                path: String::from("/etc/rustic-version"),
                executable: false,
                bytes: b"4.2.0\n".to_vec(),
            },
            PkgFile {
                path: String::from("/boot/kernel.elf"),
                executable: false,
                bytes: new_kernel.clone(),
            },
        ],
    )
    .unwrap();
    let pkg_bytes = pkg.encode();
    let pkg_sha = rustic_crypto::sha256(&pkg_bytes);
    let repo = RepoIndex::create_signed(
        &seed,
        "stable",
        vec![RepoEntry {
            name: String::from("sys-update"),
            version: String::from("4.2.0"),
            path: String::from("/repo/sys-update.rpkg"),
            sha256: pkg_sha,
            size_bytes: pkg_bytes.len() as u64,
        }],
    )
    .unwrap();

    let initial_limine = "\
timeout: 2
serial: yes
default_entry: 1

/RusticOS Slot A
    protocol: limine
    path: boot():/boot/slot-a/kernel.elf
    cmdline: mode=desktop

/RusticOS Slot B
    protocol: limine
    path: boot():/boot/slot-b/kernel.elf
    cmdline: mode=desktop
";

    let mut fs = MockFs::new();
    fs.seed_file(DEFAULT_PKG_PUBKEY_PATH, &pkg.signer_pubkey);
    fs.seed_file("/etc/rustic-version", b"4.1.0\n");
    fs.seed_file(ESP_LIMINE_ROOT, initial_limine.as_bytes());
    fs.seed_file(ESP_LIMINE_SUB, initial_limine.as_bytes());

    let mut net = StreamingOtaNet::new(65_536, true);
    net.files
        .insert(String::from("/repo/index.sig"), repo.encode());
    net.files
        .insert(String::from("/repo/sys-update.rpkg"), pkg_bytes.clone());

    let mut engine = BrokerEngine::new(EspSplitMockFs::new(fs));
    engine.attach_net(Box::new(net));

    // 0. pkg.fetch streams large (>224 KiB) `.rpkg` cleanly beyond single-shot cap.
    let fetched = engine.handle_call(
        ADMIN,
        &pkg_call(
            "fetch",
            vec![
                kvs("host", "ota.rustic.local"),
                kv("port", Value::U64(8443)),
                kvs("index_path", "/repo/index.sig"),
                kvs("name", "sys-update"),
                kvs("dest", "/packages/fetched.rpkg"),
            ],
        ),
        4,
    );
    assert_eq!(fetched.status, Ok(()));
    assert_eq!(
        engine.fs.read_file("/packages/fetched.rpkg").unwrap().len(),
        pkg_bytes.len()
    );

    // Non-admin without ADMIN grant cannot execute sys_upgrade.
    let upgrade_req = pkg_call(
        "sys_upgrade",
        vec![
            kvs("host", "ota.rustic.local"),
            kv("port", Value::U64(8443)),
            kvs("ip", "10.0.2.2"),
        ],
    );
    assert_eq!(
        engine.handle_call(AGENT, &upgrade_req, 5).status,
        Err(RBusError::Denied)
    );

    // 1. Streaming HTTPS sys_upgrade flashes Slot B on /boot/esp and updates limine.conf.
    let up = engine.handle_call(ADMIN, &upgrade_req, 10);
    assert_eq!(up.status, Ok(()));
    assert_eq!(
        up.payload.get("active_slot").and_then(Value::as_str),
        Some("B")
    );
    assert_eq!(
        up.payload.get("active_version").and_then(Value::as_str),
        Some("4.2.0")
    );
    assert_eq!(
        up.payload.get("os_version").and_then(Value::as_str),
        Some("4.2.0")
    );
    assert_eq!(
        up.payload.get("esp_mounted").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        up.payload.get("esp_flashed").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        up.payload.get("reboot_required").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        up.payload.get("boot_active_slot").and_then(Value::as_str),
        Some("B")
    );
    assert_eq!(
        up.payload.get("boot_healthy_slot").and_then(Value::as_str),
        Some("A")
    );
    assert_eq!(
        up.payload.get("boot_pending_slot").and_then(Value::as_str),
        Some("B")
    );
    assert_eq!(
        up.payload.get("kernel_sha256").and_then(Value::as_str),
        Some(expected_kernel_sha.as_str())
    );

    assert_eq!(engine.fs.read_file(ESP_SLOT_B_KERNEL).unwrap(), new_kernel);
    assert_eq!(
        engine.fs.read_file("/packages/sys-update.rpkg").unwrap(),
        pkg_bytes
    );
    let limine_root = String::from_utf8(engine.fs.read_file(ESP_LIMINE_ROOT).unwrap()).unwrap();
    assert!(limine_root.contains("default_entry: 2"), "{limine_root}");
    assert!(
        limine_root.contains("cmdline: mode=desktop"),
        "{limine_root}"
    );
    let limine_sub = String::from_utf8(engine.fs.read_file(ESP_LIMINE_SUB).unwrap()).unwrap();
    assert!(limine_sub.contains("default_entry: 2"), "{limine_sub}");

    let meta_root = BootSlotMeta::decode(&engine.fs.read_file(BOOT_AB_META_PATH).unwrap()).unwrap();
    let meta_esp =
        BootSlotMeta::decode(&engine.fs.read_file(ESP_BOOT_AB_META_PATH).unwrap()).unwrap();
    assert_eq!(meta_root, meta_esp);
    assert_eq!(meta_root.active_slot, SlotId::B);
    assert_eq!(meta_root.slot_b_sha256, expected_kernel_sha);

    // 2. pkg.slots reports all enriched ESP + boot_ab fields.
    let slots_resp = engine.handle_call(ADMIN, &pkg_call("slots", Vec::new()), 11);
    assert_eq!(slots_resp.status, Ok(()));
    assert_eq!(
        slots_resp
            .payload
            .get("esp_mounted")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        slots_resp
            .payload
            .get("boot_active_slot")
            .and_then(Value::as_str),
        Some("B")
    );
    assert_eq!(
        slots_resp
            .payload
            .get("slot_b_sha256")
            .and_then(Value::as_str),
        Some(expected_kernel_sha.as_str())
    );

    // 3. pkg.health_confirm promotes Slot B to healthy in both SystemSlots and BootSlotMeta.
    let hc = engine.handle_call(ADMIN, &pkg_call("health_confirm", Vec::new()), 12);
    assert_eq!(hc.status, Ok(()));
    assert_eq!(
        hc.payload.get("health_confirmed").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        hc.payload.get("boot_healthy_slot").and_then(Value::as_str),
        Some("B")
    );
    assert_eq!(
        hc.payload.get("boot_pending_slot").and_then(Value::as_str),
        Some("-")
    );
    let confirmed_esp =
        BootSlotMeta::decode(&engine.fs.read_file(ESP_BOOT_AB_META_PATH).unwrap()).unwrap();
    assert_eq!(confirmed_esp.healthy_slot, SlotId::B);
    assert_eq!(confirmed_esp.pending_slot, None);

    // 4. pkg.slot_rollback actively rewrites ESP limine.conf to default_entry: 1
    //    (even though EspSplitMockFs does NOT roll back /boot/esp on CoW snap_rollback)
    //    and restores `/` CoW snapshot (/etc/rustic-version back to 4.1.0)!
    let rb = engine.handle_call(ADMIN, &pkg_call("slot_rollback", Vec::new()), 13);
    assert_eq!(rb.status, Ok(()));
    assert_eq!(
        rb.payload.get("active_slot").and_then(Value::as_str),
        Some("A")
    );
    assert_eq!(
        rb.payload.get("boot_active_slot").and_then(Value::as_str),
        Some("A")
    );
    assert_eq!(
        rb.payload.get("boot_healthy_slot").and_then(Value::as_str),
        Some("A")
    );
    assert_eq!(
        rb.payload.get("os_version").and_then(Value::as_str),
        Some("4.1.0")
    );
    assert_eq!(
        engine.fs.read_file("/etc/rustic-version").unwrap(),
        b"4.1.0\n"
    );
    let reverted_root = String::from_utf8(engine.fs.read_file(ESP_LIMINE_ROOT).unwrap()).unwrap();
    assert!(
        reverted_root.contains("default_entry: 1"),
        "{reverted_root}"
    );
    assert!(
        reverted_root.contains("cmdline: mode=desktop"),
        "{reverted_root}"
    );
    let reverted_sub = String::from_utf8(engine.fs.read_file(ESP_LIMINE_SUB).unwrap()).unwrap();
    assert!(reverted_sub.contains("default_entry: 1"), "{reverted_sub}");
    assert!(engine.fs.esp_syncs >= 3);
}

#[test]
fn pkg_sys_upgrade_without_esp_sets_esp_flashed_false_and_rejects_bad_elf() {
    let seed = [0x66u8; 32];
    let good_pkg = Package::create_signed(
        &seed,
        "sys-update",
        "4.3.0",
        vec![
            PkgFile {
                path: String::from("/etc/rustic-version"),
                executable: false,
                bytes: b"4.3.0\n".to_vec(),
            },
            PkgFile {
                path: String::from("/boot/kernel.elf"),
                executable: false,
                bytes: make_synthetic_elf64(128, 0xCC),
            },
        ],
    )
    .unwrap();
    let bad_elf_pkg = Package::create_signed(
        &seed,
        "sys-update",
        "4.3.1",
        vec![PkgFile {
            path: String::from("/boot/kernel.elf"),
            executable: false,
            bytes: b"NOT_AN_ELF_KERNEL_PAYLOAD".to_vec(),
        }],
    )
    .unwrap();

    let mut fs = MockFs::new();
    fs.seed_file(DEFAULT_PKG_PUBKEY_PATH, &good_pkg.signer_pubkey);
    fs.seed_file("/packages/good.rpkg", &good_pkg.encode());
    fs.seed_file("/packages/bad.rpkg", &bad_elf_pkg.encode());
    let mut engine = BrokerEngine::new(fs);

    // Corrupt/non-ELF kernel rejected BEFORE touching slots!
    let bad_resp = engine.handle_call(
        ADMIN,
        &pkg_call("sys_upgrade", vec![kvs("path", "/packages/bad.rpkg")]),
        1,
    );
    assert_eq!(bad_resp.status, Err(RBusError::Invalid));
    assert_eq!(
        bad_resp.payload.get("error").and_then(Value::as_str),
        Some("invalid_kernel_elf")
    );
    assert_eq!(
        engine.load_system_slots().ok().map(|s| s.active_slot),
        Some(SlotId::A)
    );

    // Without /boot/esp (Live RAMDisk), local sys_upgrade succeeds with esp_flashed=false
    // and still persists /etc/sys/boot-ab.meta honestly.
    let ok = engine.handle_call(
        ADMIN,
        &pkg_call("sys_upgrade", vec![kvs("path", "/packages/good.rpkg")]),
        2,
    );
    assert_eq!(ok.status, Ok(()));
    assert_eq!(
        ok.payload.get("esp_mounted").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        ok.payload.get("esp_flashed").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        ok.payload.get("reboot_required").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        ok.payload.get("boot_active_slot").and_then(Value::as_str),
        Some("B")
    );
    assert!(engine.fs.read_file(BOOT_AB_META_PATH).is_ok());
}
