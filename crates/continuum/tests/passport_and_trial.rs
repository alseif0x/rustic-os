// SPDX-License-Identifier: Apache-2.0
//! Comprehensive real-`RusticFs<MemoryBlockDevice>` integration tests for Wave 4 / M134 Part 2:
//! - `#283` RusticOS Passport staged workspace importer (`continuum-passport-v1`)
//! - `#320` Personal Migration Trial VM / Live-USB rehearsal (`continuum-migration-trial-v1`)

#![forbid(unsafe_code)]

use rustic_continuum::migration_passport::{
    AppInventoryEntry, AppMigrationStatus, CollisionReason, ConflictReasonKind, ExistingDiskRecord,
    ExistingSystemSnapshot, HardwareTestStatus, InventorySource, ItemCategory, LinuxSourceAdapter,
    LiveUsbHardwareModel, MIGRATION_TRIAL_SCHEMA_VERSION, MacOsSourceAdapter,
    MediaWriteConfirmation, PASSPORT_MANIFEST_FILE, PASSPORT_PERMS_FILE, PASSPORT_SCHEMA_VERSION,
    PassportError, PassportPlanOptions, PassportStageSession, PortableTrialPlan,
    ReadOnlySourceAdapter, RepresentativeTask, SampleDocumentPolicy, SourceEntry, SourceEntryKind,
    SourceExportFixture, SourceOs, StageStepOutcome, SymlinkDisposition, TaskChangeKind,
    TaskObservation, TaskStatus, TrialAppNeed, TrialDeviceClass, TrialDeviceNeed, TrialInventory,
    TrialSessionKind, VmHardwareModel, WindowsSourceAdapter, build_migration_manifest,
    compare_trial_reports, execute_trial_rehearsal, run_interrupted_trial_and_cleanup,
};
use rustic_crypto::sha256;
use rustic_rusticfs::{MemoryBlockDevice, RusticFs, TreePath, TreeRef};

fn live(path: &str) -> TreePath<'_> {
    TreePath::new(TreeRef::Live, path)
}

fn fresh_fs() -> RusticFs<MemoryBlockDevice> {
    RusticFs::format(MemoryBlockDevice::new(512), 512).expect("format RusticFS")
}

fn file_e(path: &str, category: ItemCategory, data: &[u8]) -> SourceEntry {
    SourceEntry {
        source_path: path.into(),
        category,
        kind: SourceEntryKind::File(data.to_vec()),
        posix_mode: 0o644,
        unsupported_metadata: Vec::new(),
        contains_secret_or_credential: false,
    }
}

fn sym_e(path: &str, cat: ItemCategory, target: &str, dangling: bool, esc: bool) -> SourceEntry {
    SourceEntry {
        source_path: path.into(),
        category: cat,
        kind: SourceEntryKind::Symlink {
            target: target.into(),
            dangling,
            escapes_source_root: esc,
        },
        posix_mode: 0o777,
        unsupported_metadata: Vec::new(),
        contains_secret_or_credential: false,
    }
}

fn cloud_e(path: &str, provider: &str, bytes: u64) -> SourceEntry {
    SourceEntry {
        source_path: path.into(),
        category: ItemCategory::Documents,
        kind: SourceEntryKind::CloudPlaceholder {
            provider: provider.into(),
            remote_size_bytes: bytes,
        },
        posix_mode: 0o644,
        unsupported_metadata: vec!["cloud_placeholder".into()],
        contains_secret_or_credential: false,
    }
}

fn windows_full_fixture() -> SourceExportFixture {
    use ItemCategory as C;
    let w = |p: &str, c, d: &[u8]| file_e(&format!(r"C:\Users\alice\{p}"), c, d);
    let mut rep = w(
        r"Documents\Report.md",
        C::Documents,
        b"# Report\nOriginal\n",
    );
    rep.unsupported_metadata
        .push("ntfs_ads:Zone.Identifier".into());
    let mut dpapi = w(r"Secrets\dpapi_master.bin", C::SecretCredential, b"DPAPI");
    dpapi.contains_secret_or_credential = true;
    SourceExportFixture {
        source_os: SourceOs::Windows,
        volume_id: "win-nvme0p3".into(),
        dual_boot_detected: true,
        encrypted_or_locked: false,
        encryption_kind: None,
        entries: vec![
            rep,
            w(r"Documents\report.md", C::Documents, b"# Case collide\n"),
            w(r"Documents\Notes:2026?.md", C::Documents, b"sanitized\n"),
            w(r"Photos\family.jpg", C::Photos, b"\xff\xd8PHOTO"),
            w(
                r"Bookmarks\bookmarks.html",
                C::Bookmarks,
                b"<a href=\"https://rusticos.org\">R</a>",
            ),
            w(
                r"Projects\demo\Cargo.toml",
                C::ProjectTrees,
                b"[package]\nname=\"demo\"\n",
            ),
            w(
                r"Contacts\alice.vcf",
                C::Contacts,
                b"BEGIN:VCARD\nFN:Alice\nEND:VCARD\n",
            ),
            w(
                r"Calendars\work.ics",
                C::Calendars,
                b"BEGIN:VCALENDAR\nEND:VCALENDAR\n",
            ),
            w(
                r"Settings\editor.toml",
                C::CompatibleSettings,
                b"tab_width = 4\n",
            ),
            cloud_e(
                r"C:\Users\alice\OneDrive\Taxes2025.pdf",
                "OneDrive",
                2_048_000,
            ),
            w(
                r"AppData\Local\Chrome\Default\Login Data",
                C::CompatibleSettings,
                b"SQLite",
            ),
            w(
                r"Projects\demo\.env",
                C::ProjectTrees,
                b"API_KEY=sk-live-secret\n",
            ),
            dpapi,
        ],
        app_inventory: vec![
            app_e(
                "Rust Toolchain",
                "1.98.1",
                AppMigrationStatus::NativeAvailable {
                    rustic_package: "rust-toolchain".into(),
                },
            ),
            app_e(
                "Odoo ERP",
                "18.0",
                AppMigrationStatus::WebOrPortableAlternative {
                    alternative: "RusticBrowser".into(),
                },
            ),
            app_e(
                "Proprietary CAD Suite",
                "2026",
                AppMigrationStatus::Unsupported {
                    reason: "Windows-only kernel DRM driver".into(),
                    suggested_alternative: "FreeCAD / dual-boot fallback".into(),
                },
            ),
        ],
    }
}

fn app_e(name: &str, ver: &str, status: AppMigrationStatus) -> AppInventoryEntry {
    AppInventoryEntry {
        name: name.into(),
        version: ver.into(),
        category: "app".into(),
        status,
    }
}

#[test]
fn windows_adapter_manifest_handles_all_categories_collisions_cloud_dualboot_and_zero_secrets() {
    let fixture = windows_full_fixture();
    let before = fixture.source_digest();
    let opts = PassportPlanOptions::for_workspace("/work/passport/win-export");
    let m = WindowsSourceAdapter
        .inspect(&fixture, &opts)
        .expect("inspect Windows");

    assert_eq!(m.schema_version, PASSPORT_SCHEMA_VERSION);
    assert_eq!(m.source_os, SourceOs::Windows);
    assert!(m.read_only_source && !m.ai_used && m.network_calls == 0);
    assert_eq!(m.raw_credentials_copied, 0);
    assert!(!m.inventory_promises_compatibility);
    assert!(m.app_inventory.iter().all(|a| !a.compatibility_promised));
    assert_eq!(m.unsupported_apps.len(), 1);
    assert_eq!(m.unsupported_apps[0].name, "Proprietary CAD Suite");

    assert_eq!(m.excluded_secrets.len(), 3);
    assert!(m.items.iter().all(|i| !i.source_path.contains("Login Data")
        && !i.source_path.contains(".env")
        && !i.source_path.contains("dpapi")));
    assert_eq!(m.collisions.len(), 1);
    assert_eq!(m.collisions[0].reason, CollisionReason::CaseInsensitiveName);
    assert!(
        m.collisions[0]
            .resolved_dest_path
            .contains("__conflict2.md")
    );
    assert!(
        m.unsupported_metadata
            .iter()
            .any(|u| u.metadata_key == "ntfs_ads:Zone.Identifier")
    );
    assert!(
        m.unicode_handling
            .iter()
            .any(|u| u.change.contains("sanitized"))
    );

    assert_eq!(m.cloud_placeholders.len(), 1);
    assert!(!m.cloud_placeholders[0].copied && m.cloud_placeholders[0].provider == "OneDrive");
    let db = m.dual_boot_guidance.as_ref().expect("dual boot");
    assert!(
        db.detected
            && db.mount_foreign_os_readonly
            && db.disable_fast_startup_or_hibernation
            && db.preserve_foreign_efi_entries
    );
    assert!(m.estimated_space_bytes > 0);
    assert_eq!(before, fixture.source_digest());

    for bad in [
        "/",
        "/etc/passport",
        "/vault/import",
        "/work/../vault/stage",
    ] {
        assert!(matches!(
            build_migration_manifest(&fixture, &PassportPlanOptions::for_workspace(bad)),
            Err(PassportError::ForbiddenWorkspacePath(_))
        ));
    }
}

#[test]
fn macos_and_linux_adapters_handle_unicode_symlinks_permissions_and_locked_volumes() {
    let mut nfd = file_e(
        "Documents/Cafe\u{0301}.txt",
        ItemCategory::Documents,
        b"mac nfd",
    );
    nfd.unsupported_metadata = vec!["macos_resource_fork".into(), "apfs_finder_tags".into()];
    let mac = SourceExportFixture {
        source_os: SourceOs::MacOs,
        volume_id: "apfs-disk3s5".into(),
        dual_boot_detected: false,
        encrypted_or_locked: false,
        encryption_kind: None,
        entries: vec![
            nfd,
            file_e(
                "Documents/Caf\u{00e9}.txt",
                ItemCategory::Documents,
                b"mac nfc",
            ),
            cloud_e("Documents/Archive.icloud", "iCloud Drive", 512_000),
            file_e(
                "Library/Keychains/login.keychain-db",
                ItemCategory::CompatibleSettings,
                b"kych",
            ),
        ],
        app_inventory: Vec::new(),
    };
    let mm = MacOsSourceAdapter
        .inspect(
            &mac,
            &PassportPlanOptions::for_workspace("/work/passport/mac"),
        )
        .unwrap();
    assert_eq!(mm.raw_credentials_copied, 0);
    assert_eq!(mm.excluded_secrets.len(), 1);
    assert_eq!(mm.cloud_placeholders.len(), 1);
    assert_eq!(
        mm.collisions[0].reason,
        CollisionReason::UnicodeNfcEquivalence
    );
    assert!(mm.unicode_handling.iter().any(|u| u.change.contains("NFD")));
    assert_eq!(mm.unsupported_metadata.len(), 2);

    let mut script = file_e(
        "Projects/tool.sh",
        ItemCategory::ProjectTrees,
        b"#!/bin/sh\necho hi\n",
    );
    script.posix_mode = 0o4777;
    script.unsupported_metadata.push("selinux_xattr".into());
    let linux = SourceExportFixture {
        source_os: SourceOs::Linux,
        volume_id: "ext4-home".into(),
        dual_boot_detected: true,
        encrypted_or_locked: false,
        encryption_kind: None,
        entries: vec![
            script,
            sym_e(
                "Projects/latest.sh",
                ItemCategory::ProjectTrees,
                "tool.sh",
                false,
                false,
            ),
            sym_e(
                "Projects/escape_link",
                ItemCategory::ProjectTrees,
                "../../../etc/shadow",
                false,
                true,
            ),
            sym_e(
                "Projects/broken_link",
                ItemCategory::ProjectTrees,
                "missing.txt",
                true,
                false,
            ),
            file_e(
                ".ssh/id_ed25519",
                ItemCategory::CompatibleSettings,
                b"BEGIN OPENSSH PRIVATE KEY",
            ),
        ],
        app_inventory: Vec::new(),
    };
    let lm = LinuxSourceAdapter
        .inspect(
            &linux,
            &PassportPlanOptions::for_workspace("/work/passport/linux"),
        )
        .unwrap();
    assert_eq!(lm.raw_credentials_copied, 0);
    assert_eq!(lm.excluded_secrets.len(), 1);
    assert_eq!(lm.items.len(), 2);
    assert_eq!(lm.items[0].normalized_mode, 0o755);
    assert!(
        lm.permission_handling
            .iter()
            .any(|p| p.stripped_special_bits)
    );
    assert!(
        lm.symlink_handling
            .iter()
            .any(|s| s.disposition == SymlinkDisposition::PreservedRelative)
    );
    assert!(
        lm.symlink_handling
            .iter()
            .any(|s| s.disposition == SymlinkDisposition::SkippedEscapingRoot)
    );
    assert!(
        lm.symlink_handling
            .iter()
            .any(|s| s.disposition == SymlinkDisposition::SkippedDangling)
    );

    for (os, enc) in [
        (SourceOs::Windows, "BitLocker"),
        (SourceOs::MacOs, "FileVault"),
        (SourceOs::Linux, "LUKS2"),
    ] {
        let locked = SourceExportFixture {
            source_os: os,
            volume_id: format!("locked-{enc}"),
            dual_boot_detected: true,
            encrypted_or_locked: true,
            encryption_kind: Some(enc.into()),
            entries: vec![file_e(
                "Documents/a.txt",
                ItemCategory::Documents,
                b"locked",
            )],
            app_inventory: Vec::new(),
        };
        let m = build_migration_manifest(
            &locked,
            &PassportPlanOptions::for_workspace("/work/passport/locked"),
        )
        .unwrap();
        let g = m.encrypted_volume_guidance.as_ref().unwrap();
        assert!(
            g.raw_partition_import_blocked
                && g.portable_export_fallback
                && !g.bypass_attempted
                && m.items.is_empty()
        );
        assert!(matches!(
            PassportStageSession::new(m),
            Err(PassportError::EncryptedOrLockedVolume {
                portable_export_fallback: true,
                ..
            })
        ));
    }
}

#[test]
fn real_rusticfs_staged_import_disconnect_duplicate_free_resume_and_mount_persistence() {
    let mut fs = fresh_fs();
    let fixture = SourceExportFixture {
        source_os: SourceOs::Linux,
        volume_id: "linux-export-usb".into(),
        dual_boot_detected: false,
        encrypted_or_locked: false,
        encryption_kind: None,
        entries: vec![
            file_e(
                "Documents/guide.md",
                ItemCategory::Documents,
                b"# Guide\nLine 1\n",
            ),
            file_e("Photos/sunset.png", ItemCategory::Photos, b"\x89PNGDATA"),
            file_e(
                "Bookmarks/links.json",
                ItemCategory::Bookmarks,
                b"{\"links\":[]}",
            ),
            sym_e(
                "Projects/escape.md",
                ItemCategory::ProjectTrees,
                "../Documents/guide.md",
                false,
                true,
            ),
            file_e(
                "Projects/app.rs",
                ItemCategory::ProjectTrees,
                b"fn main() {}\n",
            ),
            sym_e(
                "Projects/entry.rs",
                ItemCategory::ProjectTrees,
                "app.rs",
                false,
                false,
            ),
            file_e(
                "Settings/.env",
                ItemCategory::CompatibleSettings,
                b"SECRET=sk-live-never\n",
            ),
        ],
        app_inventory: Vec::new(),
    };
    let manifest = build_migration_manifest(
        &fixture,
        &PassportPlanOptions::for_workspace("/work/passport/linux-stage"),
    )
    .unwrap();
    assert_eq!(manifest.items.len(), 5);
    assert_eq!(manifest.raw_credentials_copied, 0);
    let mut session = PassportStageSession::new(manifest).unwrap();

    // Inject mid-copy storage disconnect after 2 items.
    let partial = session
        .stage_import_with_fault(&mut fs, &fixture, Some(2), 10)
        .unwrap();
    assert!(partial.source_digest_unchanged && partial.raw_credentials_copied == 0);
    assert!(matches!(
        partial.outcome,
        StageStepOutcome::DisconnectedMidCopy {
            copied_so_far: 2,
            remaining: 3,
            fsck_clean: true,
            ..
        }
    ));

    // Remount underlying MemoryBlockDevice to verify crash-safe persistence across disconnect.
    let mut fs = RusticFs::mount(fs.into_device()).expect("remount after disconnect");
    assert!(fs.fsck().is_ok());

    // Tampered source fixture before resume fails closed.
    let mut tampered = fixture.clone();
    tampered.entries.push(file_e(
        "Documents/injected.txt",
        ItemCategory::Documents,
        b"tamper",
    ));
    assert_eq!(
        session.resume_staged_import(&mut fs, &tampered, 20),
        Err(PassportError::SourceModifiedDuringImport)
    );

    // Resume without duplicating already-verified items.
    let resumed = session.resume_staged_import(&mut fs, &fixture, 30).unwrap();
    assert!(resumed.source_digest_unchanged && resumed.raw_credentials_copied == 0);
    assert!(matches!(
        resumed.outcome,
        StageStepOutcome::Completed {
            total_staged: 5,
            newly_written: 3,
            duplicate_writes_avoided: 2,
            fsck_clean: true
        }
    ));
    assert_eq!(
        fs.read_all(live("/work/passport/linux-stage/Documents/guide.md"))
            .unwrap(),
        b"# Guide\nLine 1\n"
    );
    assert_eq!(
        fs.readlink(live("/work/passport/linux-stage/Projects/entry.rs"))
            .unwrap(),
        "app.rs"
    );
    assert!(
        fs.lstat(live("/work/passport/linux-stage/Settings/.env"))
            .is_err()
    );
    let meta = fs
        .read_all(live(&format!(
            "/work/passport/linux-stage/{PASSPORT_MANIFEST_FILE}"
        )))
        .unwrap();
    assert!(
        std::str::from_utf8(&meta)
            .unwrap()
            .contains("raw_credentials_copied=0")
    );
    assert!(
        fs.lstat(live(&format!(
            "/work/passport/linux-stage/{PASSPORT_PERMS_FILE}"
        )))
        .is_ok()
    );
}

#[test]
fn real_rusticfs_selective_undo_and_repeated_import_preserve_local_human_edits() {
    let mut fs = fresh_fs();
    let v1 = windows_full_fixture();
    let opts = PassportPlanOptions::for_workspace("/work/passport/win-stage");
    let mut session =
        PassportStageSession::new(build_migration_manifest(&v1, &opts).unwrap()).unwrap();
    let first = session.stage_import(&mut fs, &v1, 100).unwrap();
    assert!(first.source_digest_unchanged && first.raw_credentials_copied == 0);

    let report_path = "/work/passport/win-stage/Documents/Users/alice/Documents/Report.md";
    let photo_path = "/work/passport/win-stage/Photos/Users/alice/Photos/family.jpg";
    let human_edit = b"# Report\nEdited locally by human on RusticOS!\n";
    fs.truncate(live(report_path), 0, 150).unwrap();
    fs.write_at(live(report_path), 0, human_edit, 150).unwrap();
    fs.sync().unwrap();

    assert!(matches!(
        session.selective_undo(&mut fs, &["/work/unrelated.txt"], &v1, 160),
        Err(PassportError::ItemNotManagedBySession(_))
    ));
    let undo = session
        .selective_undo(&mut fs, &[photo_path, report_path], &v1, 165)
        .unwrap();
    assert_eq!(undo.undone_paths, vec![photo_path.to_string()]);
    assert_eq!(undo.preserved_local_edits, vec![report_path.to_string()]);
    assert!(undo.fsck_clean && undo.source_digest_unchanged && fs.lstat(live(photo_path)).is_err());
    assert_eq!(fs.read_all(live(report_path)).unwrap(), human_edit);

    let mut v2 = v1.clone();
    v2.entries[0].kind = SourceEntryKind::File(b"# Report\nUpstream Windows v2\n".to_vec());
    v2.entries[4].kind =
        SourceEntryKind::File(b"<a href=\"https://rusticos.org/v2\">v2</a>".to_vec());
    v2.entries.push(file_e(
        r"C:\Users\alice\Contacts\bob.vcf",
        ItemCategory::Contacts,
        b"BEGIN:VCARD\nFN:Bob\nEND:VCARD\n",
    ));

    let re = session
        .reimport_after_edits(&mut fs, &v2, &opts, 200)
        .unwrap();
    assert!(re.fsck_clean && re.source_digest_unchanged && re.raw_credentials_copied == 0);
    assert_eq!(re.local_edits_preserved, 1);
    assert_eq!(re.unresolved_conflicts.len(), 1);
    assert_eq!(re.unresolved_conflicts[0].dest_path, report_path);
    assert_eq!(
        re.unresolved_conflicts[0].reason,
        ConflictReasonKind::LocalHumanEditPreserved
    );
    assert!(re.unresolved_conflicts[0].local_edit_preserved);
    assert_eq!(re.unresolved_conflicts[0].local_sha256, sha256(human_edit));
    assert_eq!(fs.read_all(live(report_path)).unwrap(), human_edit);
    assert!(re.updated_unmodified >= 1 && re.newly_imported >= 2);
    assert_eq!(re.unsupported_apps.len(), 1);
    assert_eq!(re.unsupported_apps[0].name, "Proprietary CAD Suite");
}

fn app_need(id: &str, name: &str, lic: Option<&str>, alt: Option<&str>) -> TrialAppNeed {
    TrialAppNeed {
        app_id: id.into(),
        name: name.into(),
        role: name.into(),
        licensed_dependency: lic.map(Into::into),
        acceptable_alternative: alt.map(Into::into),
    }
}

fn task_need(
    id: &str,
    title: &str,
    apps: &[&str],
    devs: &[&str],
    critical: bool,
    phys: bool,
) -> RepresentativeTask {
    RepresentativeTask {
        task_id: id.into(),
        title: title.into(),
        required_apps: apps.iter().map(|s| (*s).into()).collect(),
        required_devices: devs.iter().map(|s| (*s).into()).collect(),
        required_file_types: Vec::new(),
        critical,
        requires_physical_test: phys,
    }
}

fn obs(id: &str, ok: bool, virt: bool, unsup: &[&str], ev: &str, alts: &[&str]) -> TaskObservation {
    TaskObservation {
        task_id: id.into(),
        app_checks_passed: ok,
        virtual_equivalent_worked: virt,
        licensed_dependencies: Vec::new(),
        unsupported_functions: unsup.iter().map(|s| (*s).into()).collect(),
        evidence: vec![ev.into()],
        acceptable_alternatives: alts.iter().map(|s| (*s).into()).collect(),
    }
}

fn mwc(id: &str, sep: bool, ms: u64) -> MediaWriteConfirmation {
    MediaWriteConfirmation {
        target_medium_id: id.into(),
        target_is_disposable_removable: true,
        explicit_separate_confirmation: sep,
        hardware_confirmed: true,
        arming_elapsed_ms: ms,
    }
}

fn sample_trial_inventory() -> TrialInventory {
    TrialInventory {
        source: InventorySource::ConsentedLocalScan {
            consent_recorded: true,
            consent_tick: 42,
        },
        essential_apps: vec![
            app_need("cargo", "Rust / Cargo", None, None),
            app_need("browser", "RusticBrowser", None, Some("Firefox profile")),
            app_need(
                "audio-daw",
                "USB Audio Recorder",
                None,
                Some("Line-in monitor"),
            ),
            app_need(
                "prop-vst",
                "Vendor DRM Plugin",
                Some("Vendor iLok DRM"),
                Some("LV2 open EQ"),
            ),
        ],
        devices: vec![
            TrialDeviceNeed {
                device_id: "usb-audio-scarlett".into(),
                label: "USB Audio Interface (Scarlett 2i2)".into(),
                class: TrialDeviceClass::UsbAudioInterface,
                requires_physical_hardware: true,
            },
            TrialDeviceNeed {
                device_id: "kbd-hid".into(),
                label: "Keyboard".into(),
                class: TrialDeviceClass::Keyboard,
                requires_physical_hardware: false,
            },
        ],
        file_types: vec![
            ".rs".into(),
            ".toml".into(),
            ".csv".into(),
            ".wav".into(),
            ".rs".into(),
        ],
        representative_tasks: vec![
            task_need(
                "rust-dev",
                "Rust development",
                &["cargo"],
                &["kbd-hid"],
                true,
                false,
            ),
            task_need(
                "odoo-browser",
                "Odoo browser ERP",
                &["browser"],
                &[],
                true,
                false,
            ),
            task_need(
                "usb-audio",
                "USB audio workflow",
                &["audio-daw"],
                &["usb-audio-scarlett"],
                true,
                true,
            ),
            task_need(
                "licensed-plugin",
                "Vendor DRM plugin",
                &["prop-vst"],
                &[],
                false,
                false,
            ),
        ],
        optional_machine_hostname: Some("alice-thinkpad-serial-991".into()),
        optional_user_notes: Some("strip-me".into()),
        minimized: false,
        deleted: false,
    }
}

#[test]
fn trial_inventory_consent_minimization_deletion_and_portable_plan_safety_gates() {
    let mut unconsented = sample_trial_inventory();
    unconsented.source = InventorySource::ConsentedLocalScan {
        consent_recorded: false,
        consent_tick: 0,
    };
    assert_eq!(unconsented.validate(), Err(PassportError::ConsentRequired));

    let mut inv = sample_trial_inventory();
    let min = inv.minimize();
    assert!(min.minimized && min.stripped_sensitive_fields == 2 && inv.file_types.len() == 4);
    assert!(inv.optional_machine_hostname.is_none() && inv.optional_user_notes.is_none());

    let disks = vec![ExistingDiskRecord {
        disk_id: "nvme0n1".into(),
        label: "Host".into(),
        read_only_enforced: true,
    }];
    let syn = SampleDocumentPolicy::SyntheticSamplesDefault;
    let b1 = PortableTrialPlan::build("b1", &inv, syn.clone(), disks.clone(), true, false);
    assert_eq!(b1, Err(PassportError::AutoInstallForbidden));
    let b2 = PortableTrialPlan::build("b2", &inv, syn.clone(), disks.clone(), false, true);
    assert_eq!(b2, Err(PassportError::ExistingDisksMustStayReadOnly));
    let bad_pol = SampleDocumentPolicy::ExplicitSelectedCopies {
        approved_paths: vec!["/vault/master.key".into()],
        read_only_copies: true,
    };
    let b3 = PortableTrialPlan::build("b3", &inv, bad_pol, disks.clone(), false, false);
    assert!(matches!(
        b3,
        Err(PassportError::ForbiddenSampleSourcePath(_))
    ));

    let plan = PortableTrialPlan::build("trial-2026-04", &inv, syn, disks, false, false).unwrap();
    assert_eq!(plan.schema_version, MIGRATION_TRIAL_SCHEMA_VERSION);
    assert!(plan.existing_disks_read_only && plan.media_prep_separated);
    assert!(plan.auto_install_forbidden && plan.inventory_minimized);
    assert_eq!(plan.synthetic_samples.len(), 4);

    assert!(matches!(
        plan.prepare_disposable_boot_media(&mwc("nvme0n1", true, 900)),
        Err(PassportError::TargetIsNotDisposableMedium(_))
    ));
    assert!(matches!(
        plan.prepare_disposable_boot_media(&mwc("usb-disp-1", false, 900)),
        Err(PassportError::MediaPrepConfirmationRequired(_))
    ));
    assert!(matches!(
        plan.prepare_disposable_boot_media(&mwc("usb-disp-1", true, 400)),
        Err(PassportError::MediaPrepConfirmationRequired(_))
    ));
    let media = plan
        .prepare_disposable_boot_media(&mwc("usb-disp-1", true, 850))
        .unwrap();
    assert!(media.prepared && media.separated_from_trial);
    assert!(media.existing_disks_untouched && media.auto_install_forbidden);

    let del = inv.delete_all();
    assert!(del.deleted && del.remaining_entries == 0 && del.cleared_tasks == 4);
    assert!(inv.validate().is_err());
}

#[test]
fn trial_vm_vs_live_usb_marks_absent_usb_audio_untested_and_compares_builds_honestly() {
    let mut inv = sample_trial_inventory();
    inv.minimize();
    let plan = PortableTrialPlan::build(
        "trial-hw-compare",
        &inv,
        SampleDocumentPolicy::SyntheticSamplesDefault,
        vec![ExistingDiskRecord {
            disk_id: "nvme0n1".into(),
            label: "Host".into(),
            read_only_enforced: true,
        }],
        false,
        false,
    )
    .unwrap();

    let obs_rc1 = vec![
        obs("rust-dev", true, false, &[], "cargo ok", &[]),
        obs(
            "odoo-browser",
            true,
            false,
            &["POS WebUSB"],
            "Odoo login ok",
            &["PDF print"],
        ),
        obs("usb-audio", true, true, &[], "virtio-sound tone ok", &[]),
        obs("licensed-plugin", false, false, &[], "DRM absent", &[]),
    ];

    let vm = TrialSessionKind::VmSession(VmHardwareModel {
        hypervisor: "QEMU/KVM".into(),
        virtual_audio_present: true,
        virtual_gpu_present: true,
        usb_passthrough_devices: Vec::new(),
        existing_disks_read_only: true,
    });
    let vm_rep = execute_trial_rehearsal(&plan, &inv, &vm, "rusticos-rc1", &obs_rc1).unwrap();
    assert_eq!(
        vm_rep.task("rust-dev").unwrap().status,
        TaskStatus::Verified
    );
    assert_eq!(
        vm_rep.task("odoo-browser").unwrap().status,
        TaskStatus::Partial
    );
    let usb_vm = vm_rep.task("usb-audio").unwrap();
    assert_eq!(usb_vm.hardware_status, HardwareTestStatus::Untested);
    assert_eq!(usb_vm.status, TaskStatus::Unknown);
    assert!(usb_vm.virtual_equivalent_worked && usb_vm.physical_test_required);
    assert_eq!(
        usb_vm.missing_device_passthrough,
        vec!["USB Audio Interface (Scarlett 2i2)"]
    );
    assert_eq!(
        vm_rep.task("licensed-plugin").unwrap().status,
        TaskStatus::Blocked
    );
    let retest_txt = vm_rep.retest_plan.export_text();
    assert!(
        retest_txt.contains("task=usb-audio") && retest_txt.contains("session=live_usb_session")
    );

    let usb = TrialSessionKind::LiveUsbSession(LiveUsbHardwareModel {
        boot_medium_id: "usb-disp-1".into(),
        physical_devices_present: vec!["usb-audio-scarlett".into()],
        existing_disks_read_only: true,
        existing_boot_entries_preserved: true,
        existing_partitions_preserved: true,
    });
    let mut obs_rc2 = obs_rc1;
    obs_rc2[0]
        .unsupported_functions
        .push("proc-macro timeout".into());
    obs_rc2[1].unsupported_functions.clear();
    let usb_rep = execute_trial_rehearsal(&plan, &inv, &usb, "rusticos-rc2", &obs_rc2).unwrap();
    let usb_phys = usb_rep.task("usb-audio").unwrap();
    assert_eq!(
        usb_phys.hardware_status,
        HardwareTestStatus::PhysicalVerified
    );
    assert_eq!(usb_phys.status, TaskStatus::Verified);

    let cmp = compare_trial_reports(&vm_rep, &usb_rep);
    assert!(cmp.collapsed_single_score_omitted);
    assert!(
        cmp.improvements
            .iter()
            .any(|d| d.task_id == "usb-audio" && d.change == TaskChangeKind::Improved)
    );
    assert!(
        cmp.improvements
            .iter()
            .any(|d| d.task_id == "odoo-browser" && d.change == TaskChangeKind::Improved)
    );
    assert!(
        cmp.regressions
            .iter()
            .any(|d| d.task_id == "rust-dev" && d.change == TaskChangeKind::Regressed)
    );
    assert_eq!(cmp.remaining_critical_blockers.len(), 1);
    assert_eq!(cmp.remaining_critical_blockers[0].task_id, "rust-dev");
    assert!(!cmp.ready_for_migration_without_critical_blockers);

    let mut trial_fs = fresh_fs();
    let snap = ExistingSystemSnapshot {
        original_files_digest: sha256(b"host-files-v1"),
        boot_entries: vec!["Boot0001* Windows".into(), "Boot0002* Ubuntu".into()],
        partition_table_digest: sha256(b"gpt-v1"),
    };
    let intr =
        run_interrupted_trial_and_cleanup(&mut trial_fs, &plan, &snap, &snap, "usb-audio", 500)
            .unwrap();
    assert!(
        intr.original_files_preserved && intr.boot_entries_preserved && intr.partitions_preserved
    );
    assert!(
        intr.temp_artifacts_cleaned
            && intr.temp_artifacts_removed >= 4
            && !intr.auto_install_triggered
            && intr.fsck_clean
    );
    assert!(
        trial_fs
            .lstat(live("/tmp/migration-trial/trial-hw-compare"))
            .is_err()
    );
}
