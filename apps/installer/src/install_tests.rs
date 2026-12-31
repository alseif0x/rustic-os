// SPDX-License-Identifier: Apache-2.0
//! Host unit tests for the UEFI GPT + FAT32 + RusticFS bare-metal installer engine.

use super::*;
use crate::target_blk::MemoryTargetDisk;
use alloc::collections::BTreeMap;

struct MockLiveSource {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeMap<String, Vec<LiveEntry>>,
    progress_events: Vec<(u64, String)>,
}

impl MockLiveSource {
    fn sample() -> Self {
        let mut files = BTreeMap::new();
        let mut dirs: BTreeMap<String, Vec<LiveEntry>> = BTreeMap::new();

        files.insert(String::from("/install/BOOTX64.EFI"), vec![0x4D; 2048]);
        files.insert(String::from("/install/kernel.elf"), vec![0x7F; 16_384]);
        files.insert(
            String::from("/install/limine.conf"),
            DEFAULT_INSTALLED_LIMINE_CONF.as_bytes().to_vec(),
        );
        files.insert(
            String::from("/install/licenses/RUSTIC.txt"),
            b"Apache-2.0\n".to_vec(),
        );
        files.insert(String::from("/bin/desktop-term.elf"), vec![0xE1; 4096]);
        files.insert(String::from("/bin/files.elf"), vec![0xE2; 4096]);
        files.insert(
            String::from("/etc/sys/boot-ab.txt"),
            b"active=A\nhealthy=A\n".to_vec(),
        );
        files.insert(String::from("/etc/sys/live.txt"), b"live=1\n".to_vec());
        files.insert(
            String::from("/work/welcome.txt"),
            b"Welcome to RusticOS!\n".to_vec(),
        );

        dirs.insert(
            String::from("/install/licenses"),
            vec![LiveEntry {
                name: String::from("RUSTIC.txt"),
                kind: LiveKind::File,
            }],
        );
        dirs.insert(
            String::from("/bin"),
            vec![
                LiveEntry {
                    name: String::from("desktop-term.elf"),
                    kind: LiveKind::File,
                },
                LiveEntry {
                    name: String::from("files.elf"),
                    kind: LiveKind::File,
                },
            ],
        );
        dirs.insert(
            String::from("/etc"),
            vec![LiveEntry {
                name: String::from("sys"),
                kind: LiveKind::Directory,
            }],
        );
        dirs.insert(
            String::from("/etc/sys"),
            vec![
                LiveEntry {
                    name: String::from("boot-ab.txt"),
                    kind: LiveKind::File,
                },
                LiveEntry {
                    name: String::from("live.txt"),
                    kind: LiveKind::File,
                },
            ],
        );
        dirs.insert(
            String::from("/work"),
            vec![LiveEntry {
                name: String::from("welcome.txt"),
                kind: LiveKind::File,
            }],
        );

        Self {
            files,
            dirs,
            progress_events: Vec::new(),
        }
    }

    fn with_driver_domain_bundle(mut self, bz_len: usize, initrd_len: usize) -> Self {
        let bz: Vec<u8> = (0..bz_len)
            .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
            .collect();
        let initrd: Vec<u8> = (0..initrd_len)
            .map(|i| (i.wrapping_mul(17).wrapping_add(5) & 0xFF) as u8)
            .collect();
        self.files.insert(String::from("/var/pkg/bzImage"), bz);
        self.files
            .insert(String::from("/var/pkg/initramfs.cpio.gz"), initrd);
        self.files.insert(
            String::from("/var/pkg/driver-domain.rpkg"),
            b"RPKG-WIFI\n".to_vec(),
        );
        self.files.insert(
            String::from("/var/pkg/manifest.json"),
            b"{\"kernel\":\"7.0.0\"}\n".to_vec(),
        );
        self.dirs.insert(
            String::from("/var/pkg"),
            vec![
                LiveEntry {
                    name: String::from("bzImage"),
                    kind: LiveKind::File,
                },
                LiveEntry {
                    name: String::from("initramfs.cpio.gz"),
                    kind: LiveKind::File,
                },
                LiveEntry {
                    name: String::from("driver-domain.rpkg"),
                    kind: LiveKind::File,
                },
                LiveEntry {
                    name: String::from("manifest.json"),
                    kind: LiveKind::File,
                },
            ],
        );
        self
    }
}

impl LiveSource for MockLiveSource {
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, InstallError> {
        self.files
            .get(path)
            .cloned()
            .ok_or(InstallError::SourceRead)
    }

    fn readdir(&mut self, path: &str) -> Result<Vec<LiveEntry>, InstallError> {
        self.dirs.get(path).cloned().ok_or(InstallError::SourceRead)
    }

    fn exists(&mut self, path: &str) -> bool {
        self.files.contains_key(path) || self.dirs.contains_key(path)
    }

    fn report_progress(&mut self, percent: u64, line: &str) {
        self.progress_events.push((percent, String::from(line)));
    }
}

struct VecLog(Vec<String>);
impl ProgressSink for VecLog {
    fn log(&mut self, line: &str) {
        self.0.push(String::from(line));
    }
}

fn read_all_rfs<D: BlockDevice>(rfs: &RusticFs<D>, path: &str) -> Vec<u8> {
    let size = rfs.stat(path).unwrap().size as usize;
    let mut out = vec![0u8; size];
    let mut off = 0usize;
    while off < size {
        let n = rfs.read_at(path, off as u64, &mut out[off..]).unwrap();
        assert!(n > 0);
        off += n;
    }
    out
}

#[test]
fn installs_full_gpt_fat32_and_rusticfs_onto_blank_disk() {
    let total_sectors = 327_680u64; // 160 MiB blank disk
    let raw = MemoryTargetDisk::new(total_sectors);
    let mut disk = CachedTargetDisk::new(raw);
    let mut src = MockLiveSource::sample();
    let mut log = VecLog(Vec::new());
    let plan = InstallPlan {
        vault_passphrase: String::from("DefaultTestPass2026!"),
        ..InstallPlan::default()
    };

    let report = install_rusticos_with_plan(&mut disk, &mut src, &plan, &mut log).unwrap();
    assert_eq!(report.esp_files, 5); // BOOTX64, limine.conf, slot-a, slot-b, RUSTIC.txt
    assert_eq!(report.kernel_bytes, 16_384);
    assert_eq!(report.rootfs_files, 14); // 2 bins + boot-ab + welcome + home/README + settings + hostname + user + tz + net + vault + shadow + installed + autostart
    assert!(report.vault_initialized);
    assert!(log.0.iter().any(|l| l.contains("RUSTIC INSTALL ok=1")));

    // Verify granular, monotonically non-decreasing progress across all 5 stages.
    assert!(
        src.progress_events.len() >= 12,
        "expected granular progress updates, got {:?}",
        src.progress_events
    );
    for pair in src.progress_events.windows(2) {
        assert!(
            pair[1].0 >= pair[0].0,
            "progress regressed from {:?} to {:?}",
            pair[0],
            pair[1]
        );
    }
    assert_eq!(src.progress_events.last().map(|(p, _)| *p), Some(100));

    // Verify live.txt was NOT copied to the installed rootfs, while shadow.cfg, installed.txt, autostart.cfg & /home/user exist.
    let root_view = disk
        .block_partition(report.layout.rootfs_first_lba, report.layout.rootfs_blocks)
        .unwrap();
    let rfs = RusticFs::mount(root_view).unwrap();
    assert!(rfs.stat("/etc/sys/live.txt").is_err());
    assert!(rfs.stat("/etc/shadow.cfg").is_ok());
    assert!(rfs.stat("/etc/sys/installed.txt").is_ok());
    assert!(rfs.stat("/etc/sys/autostart.cfg").is_ok());
    assert!(rfs.stat("/home/user/README.txt").is_ok());
    assert!(rfs.stat("/home/user/Downloads").is_ok());
    assert_eq!(rfs.stat("/bin/desktop-term.elf").unwrap().size, 4096);
}

#[test]
fn streams_driver_domain_var_pkg_bundle_intact_across_multiple_chunks() {
    let total_sectors = 327_680u64; // 160 MiB blank disk
    let raw = MemoryTargetDisk::new(total_sectors);
    let mut disk = CachedTargetDisk::new(raw);
    // Multi-chunk payloads (> 256 KiB COPY_CHUNK_BYTES) verifying chunked RusticFS streaming.
    let bz_len = COPY_CHUNK_BYTES * 2 + 12_345;
    let initrd_len = COPY_CHUNK_BYTES * 2 + 77_777;
    let mut src = MockLiveSource::sample().with_driver_domain_bundle(bz_len, initrd_len);
    let expected_bz = src.files.get("/var/pkg/bzImage").unwrap().clone();
    let expected_initrd = src.files.get("/var/pkg/initramfs.cpio.gz").unwrap().clone();
    let mut log = VecLog(Vec::new());
    let plan = InstallPlan {
        vault_passphrase: String::from("WifiBundlePass2026!"),
        ..InstallPlan::default()
    };

    let report = install_rusticos_with_plan(&mut disk, &mut src, &plan, &mut log).unwrap();
    assert_eq!(report.rootfs_files, 18); // 14 base + 4 /var/pkg Driver-Domain files

    let root_view = disk
        .block_partition(report.layout.rootfs_first_lba, report.layout.rootfs_blocks)
        .unwrap();
    let rfs = RusticFs::mount(root_view).unwrap();
    assert_eq!(read_all_rfs(&rfs, "/var/pkg/bzImage"), expected_bz);
    assert_eq!(
        read_all_rfs(&rfs, "/var/pkg/initramfs.cpio.gz"),
        expected_initrd
    );
    assert_eq!(
        read_all_rfs(&rfs, "/var/pkg/driver-domain.rpkg"),
        b"RPKG-WIFI\n"
    );
    assert_eq!(
        read_all_rfs(&rfs, "/var/pkg/manifest.json"),
        b"{\"kernel\":\"7.0.0\"}\n"
    );
    assert!(
        src.progress_events
            .iter()
            .any(|(_, msg)| msg.contains("/var/pkg/bzImage")),
        "expected progress message naming /var/pkg/bzImage: {:?}",
        src.progress_events
    );
    drop(rfs);
    // Bulk ESP + RusticFS population defers intermediate per-chunk hardware FLUSH
    // barriers until explicit phase commits (`flush_all` + `flush_and_invalidate`).
    let raw_after = disk.into_raw();
    assert!(
        (3..=6).contains(&raw_after.flushes),
        "expected 3..=6 explicit hardware flushes across full install, got {}",
        raw_after.flushes
    );
}

#[test]
fn rejects_empty_and_whitespace_password_without_touching_disk() {
    let total_sectors = 327_680u64;
    for blank in ["", "   \t "] {
        let raw = MemoryTargetDisk::new(total_sectors);
        let mut disk = CachedTargetDisk::new(raw);
        let mut src = MockLiveSource::sample();
        let mut log = VecLog(Vec::new());
        let plan = InstallPlan {
            vault_passphrase: String::from(blank),
            ..InstallPlan::default()
        };
        assert_eq!(
            install_rusticos_with_plan(&mut disk, &mut src, &plan, &mut log),
            Err(InstallError::PasswordRequired)
        );
        let mut mbr = [0xAAu8; SECTOR_BYTES];
        disk.read_sector(0, &mut mbr).unwrap();
        assert_eq!(mbr, [0u8; SECTOR_BYTES]);
    }
    // Default empty plan via `install_rusticos` also fails closed.
    let mut disk = CachedTargetDisk::new(MemoryTargetDisk::new(total_sectors));
    let mut src = MockLiveSource::sample();
    let mut log = VecLog(Vec::new());
    assert_eq!(
        install_rusticos(&mut disk, &mut src, &mut log),
        Err(InstallError::PasswordRequired)
    );
}

#[test]
fn installs_custom_wizard_plan_with_app_filter_and_encrypted_vault() {
    let total_sectors = 327_680u64;
    let raw = MemoryTargetDisk::new(total_sectors);
    let mut disk = CachedTargetDisk::new(raw);
    let mut src = MockLiveSource::sample();
    src.files
        .insert(String::from("/bin/browser-tab.elf"), vec![0xB1; 2048]);
    src.files
        .insert(String::from("/bin/wasm-run.elf"), vec![0xB2; 2048]);
    src.files
        .insert(String::from("/bin/install-gui.elf"), vec![0xB3; 2048]);
    src.files
        .insert(String::from("/bin/login-gui.elf"), vec![0xB4; 2048]);
    src.dirs.get_mut("/bin").unwrap().extend([
        LiveEntry {
            name: String::from("browser-tab.elf"),
            kind: LiveKind::File,
        },
        LiveEntry {
            name: String::from("wasm-run.elf"),
            kind: LiveKind::File,
        },
        LiveEntry {
            name: String::from("install-gui.elf"),
            kind: LiveKind::File,
        },
        LiveEntry {
            name: String::from("login-gui.elf"),
            kind: LiveKind::File,
        },
    ]);

    let raw_plan = "\
disk_driver=nvme
lang=es
keymap=es
theme=light
timezone=Europe/Madrid
tz_offset_min=60
net_profile=public_dhcp
hostname=mi-rustic
username=joe
profile=custom
apps=browser-tab
ai_policy=readonly
vault_pass=mi-clave-segura!
";
    let plan = InstallPlan::parse(raw_plan);
    assert_eq!(InstallPlan::parse(&plan.encode()), plan);

    let mut log = VecLog(Vec::new());
    let report = install_rusticos_with_plan(&mut disk, &mut src, &plan, &mut log).unwrap();
    assert!(report.vault_initialized);

    let root_view = disk
        .block_partition(report.layout.rootfs_first_lba, report.layout.rootfs_blocks)
        .unwrap();
    let rfs = RusticFs::mount(root_view).unwrap();
    assert!(rfs.stat("/bin/desktop-term.elf").is_ok());
    assert!(rfs.stat("/bin/login-gui.elf").is_ok());
    assert!(rfs.stat("/bin/browser-tab.elf").is_ok());
    assert!(rfs.stat("/bin/wasm-run.elf").is_err());
    assert!(rfs.stat("/bin/install-gui.elf").is_err());
    assert!(plan.should_install_bin("sshd.elf"));
    assert!(
        InstallPlan {
            profile: String::from("minimal"),
            ..InstallPlan::default()
        }
        .should_install_bin("sshd.elf")
    );
    assert!(rfs.stat("/home/joe/README.txt").is_ok());
    assert!(rfs.stat("/home/joe/Downloads").is_ok());

    // Verify `/etc/shadow.cfg` hashes credentials with HKDF-SHA256 (zero plaintext) and sets `login=1`.
    let shadow_bytes = read_all_rfs(&rfs, "/etc/shadow.cfg");
    let shadow_text = core::str::from_utf8(&shadow_bytes).unwrap();
    assert!(!shadow_text.contains("mi-clave-segura!"));
    let entries = rustic_crypto::parse_shadow_file(shadow_text);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].username, "joe");
    assert!(entries[0].verify("mi-clave-segura!"));
    assert!(!entries[0].verify("wrong"));

    let autostart_bytes = read_all_rfs(&rfs, "/etc/sys/autostart.cfg");
    let autostart_text = core::str::from_utf8(&autostart_bytes).unwrap();
    assert!(autostart_text.contains("login=1"));

    let settings_bytes = read_all_rfs(&rfs, "/etc/settings.cfg");
    let settings = core::str::from_utf8(&settings_bytes).unwrap();
    assert!(settings.contains("lang=es"));
    assert!(settings.contains("keymap=es"));
    assert!(settings.contains("theme=light"));
    assert!(settings.contains("timezone=Europe/Madrid"));
    assert!(settings.contains("tz_offset_min=60"));
    assert!(settings.contains("ai_policy=readonly"));

    // Verify `/var/vault.rfsenc` unlocks cleanly with the chosen passphrase and rejects wrong ones.
    let vault_raw = read_all_rfs(&rfs, "/var/vault.rfsenc");
    assert_eq!(vault_raw.len(), VAULT_PHYS_BLOCKS * 4096);
    let mem = MemoryBlockDevice::from_bytes(&vault_raw).unwrap();
    let salt =
        EncryptedBlockDevice::<MemoryBlockDevice>::read_header_salt(mem.block_bytes(0).unwrap())
            .unwrap();
    let wrong_key = derive_passphrase_key("wrong", &salt, DEFAULT_PASSPHRASE_ROUNDS);
    assert!(EncryptedBlockDevice::open(mem.clone(), &wrong_key).is_err());
    let ok_key = derive_passphrase_key("mi-clave-segura!", &salt, DEFAULT_PASSPHRASE_ROUNDS);
    let enc = EncryptedBlockDevice::open(mem, &ok_key).unwrap();
    assert!(RusticFs::mount(enc).is_ok());
}

#[test]
fn rejects_disk_smaller_than_minimum_uefi_layout() {
    assert_eq!(plan_disk_layout(100_000), Err(InstallError::DiskTooSmall));
    let layout = plan_disk_layout(524_288).unwrap(); // 256 MiB
    assert_eq!(layout.esp_first_lba, 2048);
    assert_eq!(layout.rootfs_first_lba, 133_120);
    assert!(layout.rootfs_blocks >= 16_384);
    // Large NVMe disks (> 1 GiB) receive the full 1 GiB rootfs ceiling.
    let large = plan_disk_layout(1_000_000_000).unwrap();
    assert_eq!(large.rootfs_blocks, MAX_ROOTFS_SECTORS / SECTORS_PER_BLOCK);
}

#[test]
fn install_plan_blocks_newline_injection_and_preserves_passphrase_spaces() {
    let hostile = InstallPlan {
        disk_driver: String::from("nvme"),
        hostname: String::from("good-host\ndisk_driver=ahci\nusername=root"),
        username: String::from("alice\nai_policy=off"),
        vault_passphrase: String::from(" keep outer spaces \nlang=en"),
        ..InstallPlan::default()
    };
    let encoded = hostile.encode();
    let parsed = InstallPlan::parse(&encoded);
    assert_eq!(parsed.disk_driver, "nvme");
    assert_eq!(parsed.hostname, "good-hostdisk_driverahciusername");
    assert_eq!(parsed.username, "aliceai_policyoff");
    assert_eq!(parsed.ai_policy, "confirm");
    assert_eq!(parsed.vault_passphrase, " keep outer spaces lang=en");
    assert!(parsed.has_valid_password());
    assert!(!InstallPlan::default().has_valid_password());
    assert!(
        !InstallPlan {
            vault_passphrase: String::from("   \t "),
            ..InstallPlan::default()
        }
        .has_valid_password()
    );
}

#[test]
fn installer_entropy_produces_distinct_vault_and_shadow_salts() {
    let s1 = generate_installer_entropy(b"RSHDW002", "joe");
    let s2 = generate_installer_entropy(b"RSHDW002", "joe");
    assert_ne!(s1, s2);
    let e1 = ShadowEntry::create("joe", "mi-clave-segura!", &s1).unwrap();
    let e2 = ShadowEntry::create("joe", "mi-clave-segura!", &s2).unwrap();
    assert_ne!(e1.salt, e2.salt);
}

#[test]
fn installs_lib_ld_rustic_and_app_domain_core_binaries_on_full_and_custom_plans() {
    let total_sectors = 327_680u64; // 160 MiB blank disk
    let raw = MemoryTargetDisk::new(total_sectors);
    let mut disk = CachedTargetDisk::new(raw);
    let mut src = MockLiveSource::sample();

    let extra_bins = [
        "app-vm-srv.elf",
        "linux-run.elf",
        "rbus-inspector.elf",
        "rcc.elf",
        "demo3d.elf",
        "std-smoke.elf",
        "hwdiag.elf",
        "sysmon.elf",
        "approvals.elf",
        "assistant.elf",
        "browser-tab.elf",
        "edit.elf",
        "wasm-run.elf",
        "install-gui.elf",
    ];
    for (idx, name) in extra_bins.iter().enumerate() {
        src.files
            .insert(format!("/bin/{name}"), vec![0xA0 + (idx as u8); 1024]);
        src.dirs.get_mut("/bin").unwrap().push(LiveEntry {
            name: String::from(*name),
            kind: LiveKind::File,
        });
    }
    let ld_bytes = vec![0x7F, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00];
    src.files
        .insert(String::from("/lib/ld-rustic.so"), ld_bytes.clone());
    src.dirs.insert(
        String::from("/lib"),
        vec![LiveEntry {
            name: String::from("ld-rustic.so"),
            kind: LiveKind::File,
        }],
    );

    // Full GUI wizard plan populates `apps` with wizard selections; core runtime, compat,
    // diagnostics, `/lib/ld-rustic.so`, and all full-profile apps must still be copied.
    let full_plan = InstallPlan {
        profile: String::from("full"),
        apps: vec![
            String::from("browser-tab"),
            String::from("assistant"),
            String::from("approvals"),
            String::from("wasm-run"),
            String::from("sysmon"),
            String::from("hwdiag"),
            String::from("edit"),
        ],
        vault_passphrase: String::from("ParityPass2026!"),
        ..InstallPlan::default()
    };

    let mut log = VecLog(Vec::new());
    let report = install_rusticos_with_plan(&mut disk, &mut src, &full_plan, &mut log).unwrap();
    let root_view = disk
        .block_partition(report.layout.rootfs_first_lba, report.layout.rootfs_blocks)
        .unwrap();
    let rfs = RusticFs::mount(root_view).unwrap();

    assert_eq!(read_all_rfs(&rfs, "/lib/ld-rustic.so"), ld_bytes);
    for expected in [
        "/bin/app-vm-srv.elf",
        "/bin/linux-run.elf",
        "/bin/rbus-inspector.elf",
        "/bin/rcc.elf",
        "/bin/demo3d.elf",
        "/bin/std-smoke.elf",
        "/bin/hwdiag.elf",
        "/bin/sysmon.elf",
        "/bin/approvals.elf",
        "/bin/assistant.elf",
        "/bin/browser-tab.elf",
        "/bin/edit.elf",
        "/bin/wasm-run.elf",
    ] {
        assert!(rfs.stat(expected).is_ok(), "missing {expected} on full SSD");
    }
    assert!(rfs.stat("/bin/install-gui.elf").is_err());

    // Minimal and custom plans still include core runtime/compat binaries while respecting
    // optional app exclusions (`wasm-run.elf`, `assistant.elf`, `install-gui.elf`).
    let minimal_plan = InstallPlan {
        profile: String::from("minimal"),
        ..InstallPlan::default()
    };
    assert!(minimal_plan.should_install_bin("app-vm-srv.elf"));
    assert!(minimal_plan.should_install_bin("linux-run.elf"));
    assert!(minimal_plan.should_install_bin("rbus-inspector.elf"));
    assert!(minimal_plan.should_install_bin("rcc.elf"));
    assert!(minimal_plan.should_install_bin("demo3d.elf"));
    assert!(minimal_plan.should_install_bin("std-smoke.elf"));
    assert!(minimal_plan.should_install_bin("hwdiag.elf"));
    assert!(minimal_plan.should_install_bin("sysmon.elf"));
    assert!(!minimal_plan.should_install_bin("wasm-run.elf"));
    assert!(!minimal_plan.should_install_bin("install-gui.elf"));
}

#[test]
fn preserves_etc_pkg_ota_trust_and_config_verbatim() {
    let total_sectors = 327_680u64; // 160 MiB blank disk
    let raw = MemoryTargetDisk::new(total_sectors);
    let mut disk = CachedTargetDisk::new(raw);
    let mut src = MockLiveSource::sample();

    let trusted_pub: Vec<u8> = (0..32u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect();
    let ota_conf = b"\
channel=public
repo_url=https://github.com/alseif0x/rustic-os/releases/latest/download/index.sig
lan_url=https://ota.rustic.local:8443/repo/index.sig
lan_ip=192.168.1.42
auto_check=1
auto_confirm=1
"
    .to_vec();
    let ca_bundle = b"-----BEGIN CERTIFICATE-----\nTESTCA\n-----END CERTIFICATE-----\n".to_vec();

    src.files
        .insert(String::from("/etc/pkg/trusted.pub"), trusted_pub.clone());
    src.files
        .insert(String::from("/etc/pkg/ota.conf"), ota_conf.clone());
    src.files
        .insert(String::from("/etc/ssl/ca-bundle.pem"), ca_bundle.clone());
    src.dirs.get_mut("/etc").unwrap().extend([
        LiveEntry {
            name: String::from("pkg"),
            kind: LiveKind::Directory,
        },
        LiveEntry {
            name: String::from("ssl"),
            kind: LiveKind::Directory,
        },
    ]);
    src.dirs.insert(
        String::from("/etc/pkg"),
        vec![
            LiveEntry {
                name: String::from("trusted.pub"),
                kind: LiveKind::File,
            },
            LiveEntry {
                name: String::from("ota.conf"),
                kind: LiveKind::File,
            },
        ],
    );
    src.dirs.insert(
        String::from("/etc/ssl"),
        vec![LiveEntry {
            name: String::from("ca-bundle.pem"),
            kind: LiveKind::File,
        }],
    );

    let plan = InstallPlan {
        vault_passphrase: String::from("OtaPreservePass2026!"),
        ..InstallPlan::default()
    };
    let mut log = VecLog(Vec::new());
    let report = install_rusticos_with_plan(&mut disk, &mut src, &plan, &mut log).unwrap();

    let root_view = disk
        .block_partition(report.layout.rootfs_first_lba, report.layout.rootfs_blocks)
        .unwrap();
    let rfs = RusticFs::mount(root_view).unwrap();
    assert_eq!(read_all_rfs(&rfs, "/etc/pkg/trusted.pub"), trusted_pub);
    assert_eq!(read_all_rfs(&rfs, "/etc/pkg/ota.conf"), ota_conf);
    assert_eq!(read_all_rfs(&rfs, "/etc/ssl/ca-bundle.pem"), ca_bundle);
}
