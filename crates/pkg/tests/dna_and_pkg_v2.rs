// SPDX-License-Identifier: Apache-2.0
//! Tier-1 tests for authoritative Application DNA (`#337`), `.rpkg` v2 (`RUSTPKG2`),
//! cross-channel parity, ABI/arch/source gating, and dependency refcount GC (`#285`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use rustic_crypto::curve25519::ed25519_public_from_seed;
use rustic_pkg::{
    APP_DNA_SCHEMA_VERSION, AnyPackage, ApplicationDna, DataClass, DataPathDecl, DependencySpec,
    DistributionChannel, DnaValidationError, FileClass, HostActivationContext, InstallReceipt,
    NoteDocument, Package, PackageV2, PkgError, PkgFile, PkgFileV2, PkgFs, PkgManager, QuotaDecl,
    RequestedPermission, UiControlDecl, UpdatePolicy, UpgradeCompatibility, decode_dna, encode_dna,
    generate_action_discovery, generate_regression_tests, generate_upgrade_report,
    generate_user_help, migrate_note_document, notes_app_dna_v1, notes_app_dna_v2,
    notes_cli_client_dna, preview_document_migration, validate_dna,
};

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

    fn seed(&mut self, path: &str, data: &[u8]) {
        self.live
            .files
            .insert(path.to_string(), (data.to_vec(), false));
    }

    fn exists(&self, path: &str) -> bool {
        self.live.files.contains_key(path)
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

    fn list_dir(&mut self, path: &str) -> Result<Vec<String>, PkgError> {
        let prefix = if path == "/" {
            String::from("/")
        } else {
            format!("{path}/")
        };
        let mut out = Vec::new();
        for key in self.live.files.keys() {
            if let Some(rest) = key.strip_prefix(&prefix)
                && !rest.contains('/')
            {
                out.push(rest.to_string());
            }
        }
        Ok(out)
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
            return Err(PkgError::FsError);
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

fn text_core_dna(version: &str, channel: DistributionChannel) -> ApplicationDna {
    ApplicationDna {
        schema_version: String::from(APP_DNA_SCHEMA_VERSION),
        id: String::from("rustic-text-core"),
        version: String::from(version),
        arch: String::from("x86_64"),
        abi_min: 1,
        abi_max: 3,
        publisher_id: String::from("rusticos.firstparty"),
        channel,
        provenance: String::from("git:rustic-os/libs/text-core@v1.0.0"),
        update_policy: UpdatePolicy::Manual,
        ui_controls: Vec::new(),
        actions: Vec::new(),
        data_schemas: Vec::new(),
        formats: Vec::new(),
        dependencies: Vec::new(),
        requested_permissions: Vec::new(),
        quotas: QuotaDecl {
            max_memory_kib: 2048,
            max_disk_kib: 4096,
            max_open_files: 8,
            max_cpu_pct: 10,
        },
        data_paths: vec![DataPathDecl {
            path: String::from("/lib/rustic-text-core"),
            class: DataClass::PackageOwned,
            description: String::from("Shared markdown/text runtime library"),
        }],
        components: Vec::new(),
        conformance_fixtures: Vec::new(),
    }
}

fn sign_text_core(seed: &[u8; 32], channel: DistributionChannel, source: &str) -> Vec<u8> {
    PackageV2::create_signed(
        seed,
        source,
        text_core_dna("1.2.0", channel),
        vec![PkgFileV2 {
            path: String::from("/lib/rustic-text-core/libtext.so"),
            executable: false,
            file_class: FileClass::PackageOwned,
            bytes: b"text-core-1.2.0".to_vec(),
        }],
    )
    .unwrap()
    .encode()
}

fn sign_notes_v1(seed: &[u8; 32], channel: DistributionChannel, source: &str) -> Vec<u8> {
    let mut dna = notes_app_dna_v1();
    dna.channel = channel;
    PackageV2::create_signed(
        seed,
        source,
        dna,
        vec![
            PkgFileV2 {
                path: String::from("/apps/notes-app/notes.elf"),
                executable: true,
                file_class: FileClass::PackageOwned,
                bytes: b"\x7fELF-notes-v1".to_vec(),
            },
            PkgFileV2 {
                path: String::from("/apps/notes-app/notes.app"),
                executable: false,
                file_class: FileClass::PackageOwned,
                bytes: b"name=Notes\nexec=/apps/notes-app/notes.elf\n".to_vec(),
            },
            PkgFileV2 {
                path: String::from("/var/cache/notes-app/index.cache"),
                executable: false,
                file_class: FileClass::Cache,
                bytes: b"warm-cache-v1".to_vec(),
            },
        ],
    )
    .unwrap()
    .encode()
}

fn sign_notes_v2(seed: &[u8; 32], channel: DistributionChannel, source: &str) -> Vec<u8> {
    let mut dna = notes_app_dna_v2();
    dna.channel = channel;
    PackageV2::create_signed(
        seed,
        source,
        dna,
        vec![
            PkgFileV2 {
                path: String::from("/apps/notes-app/notes.elf"),
                executable: true,
                file_class: FileClass::PackageOwned,
                bytes: b"\x7fELF-notes-v2".to_vec(),
            },
            PkgFileV2 {
                path: String::from("/var/cache/notes-app/index.cache"),
                executable: false,
                file_class: FileClass::Cache,
                bytes: b"warm-cache-v2".to_vec(),
            },
        ],
    )
    .unwrap()
    .encode()
}

#[test]
fn dna_round_trip_and_double_run_deterministic_generators() {
    for dna in [
        notes_app_dna_v1(),
        notes_app_dna_v2(),
        notes_cli_client_dna(),
    ] {
        validate_dna(&dna).expect("built-in DNA fixture must validate");
        let encoded_1 = encode_dna(&dna);
        let encoded_2 = encode_dna(&dna);
        assert_eq!(encoded_1, encoded_2, "encode_dna must be byte-identical");
        let decoded = decode_dna(&encoded_1).expect("decode_dna must round-trip");
        assert_eq!(decoded, dna);

        // Reverse collection ordering to verify generators sort deterministically.
        let mut shuffled = dna.clone();
        shuffled.ui_controls.reverse();
        shuffled.actions.reverse();
        shuffled.requested_permissions.reverse();
        shuffled.data_paths.reverse();

        let help_1 = generate_user_help(&dna);
        let help_2 = generate_user_help(&shuffled);
        assert_eq!(help_1, help_2);
        assert!(help_1.contains("Zero Runtime Authority"));

        let disc_1 = generate_action_discovery(&dna);
        let disc_2 = generate_action_discovery(&shuffled);
        assert_eq!(disc_1, disc_2);
        assert!(disc_1.contains("\"authority_granted\": false"));

        let reg_1 = generate_regression_tests(&dna);
        let reg_2 = generate_regression_tests(&shuffled);
        assert_eq!(reg_1, reg_2);
    }

    let rep_1 = generate_upgrade_report(&notes_app_dna_v1(), &notes_app_dna_v2());
    let rep_2 = generate_upgrade_report(&notes_app_dna_v1(), &notes_app_dna_v2());
    assert_eq!(rep_1.render(), rep_2.render());
    assert_eq!(rep_1.removed_actions, vec!["notes.export_legacy_rtf"]);
    assert_eq!(rep_1.added_actions, vec!["notes.export_markdown"]);
    assert!(
        rep_1
            .permissions_expanded
            .contains(&String::from("/home/user/exports:write"))
    );
    assert_eq!(rep_1.compatibility, UpgradeCompatibility::Breaking);
}

#[test]
fn dna_validator_fails_closed_on_all_invalid_constructs() {
    // 1. Duplicate UI control ID.
    let mut dup_ctrl = notes_app_dna_v1();
    let first = dup_ctrl.ui_controls[0].clone();
    dup_ctrl.ui_controls.push(first);
    assert!(matches!(
        validate_dna(&dup_ctrl),
        Err(DnaValidationError::DuplicateId {
            kind: "ui_control",
            ..
        })
    ));

    // 2. Duplicate action ID.
    let mut dup_act = notes_app_dna_v1();
    let act = dup_act.actions[0].clone();
    dup_act.actions.push(act);
    assert!(matches!(
        validate_dna(&dup_act),
        Err(DnaValidationError::DuplicateId { kind: "action", .. })
    ));

    // 3. Duplicate schema & dependency IDs.
    let mut dup_schema = notes_app_dna_v1();
    let sch = dup_schema.data_schemas[0].clone();
    dup_schema.data_schemas.push(sch);
    assert!(matches!(
        validate_dna(&dup_schema),
        Err(DnaValidationError::DuplicateId {
            kind: "data_schema",
            ..
        })
    ));

    let mut dup_dep = notes_app_dna_v1();
    let dep = dup_dep.dependencies[0].clone();
    dup_dep.dependencies.push(dep);
    assert!(matches!(
        validate_dna(&dup_dep),
        Err(DnaValidationError::DuplicateId {
            kind: "dependency",
            ..
        })
    ));

    // 4. Missing / blank accessibility label.
    let mut blank_a11y = notes_app_dna_v1();
    blank_a11y.ui_controls.push(UiControlDecl {
        id: String::from("btn.unlabeled"),
        a11y_label: String::from("   "),
        role: String::from("button"),
        shortcut: None,
    });
    assert!(matches!(
        validate_dna(&blank_a11y),
        Err(DnaValidationError::BlankAccessibilityLabel(_))
    ));

    // 5. Conflicting permission declarations (deny + grant on same resource, coarse/vault).
    let mut conflict_perm = notes_app_dna_v1();
    conflict_perm
        .requested_permissions
        .push(RequestedPermission {
            resource: String::from("/home/user/notes"),
            action_mask: String::from("deny"),
            reason: String::from("contradictory deny"),
        });
    assert!(matches!(
        validate_dna(&conflict_perm),
        Err(DnaValidationError::ConflictingPermission { .. })
    ));

    let mut vault_perm = notes_app_dna_v1();
    vault_perm.requested_permissions.push(RequestedPermission {
        resource: String::from("/vault/secrets"),
        action_mask: String::from("read"),
        reason: String::from("should never be allowed"),
    });
    assert!(matches!(
        validate_dna(&vault_perm),
        Err(DnaValidationError::ForbiddenPermissionScope { .. })
    ));

    let mut wildcard_perm = notes_app_dna_v1();
    wildcard_perm
        .requested_permissions
        .push(RequestedPermission {
            resource: String::from("/home/user/docs"),
            action_mask: String::from("total"),
            reason: String::from("coarse tier forbidden by ADR-0002"),
        });
    assert!(matches!(
        validate_dna(&wildcard_perm),
        Err(DnaValidationError::ForbiddenPermissionScope { .. })
    ));

    // 6. Invalid arch & ABI window.
    let mut bad_arch = notes_app_dna_v1();
    bad_arch.arch = String::from("mips64");
    assert!(matches!(
        validate_dna(&bad_arch),
        Err(DnaValidationError::InvalidArch(_))
    ));

    let mut bad_abi = notes_app_dna_v1();
    bad_abi.abi_min = 4;
    bad_abi.abi_max = 2;
    assert!(matches!(
        validate_dna(&bad_abi),
        Err(DnaValidationError::InvalidAbiWindow {
            abi_min: 4,
            abi_max: 2
        })
    ));

    // 7. Path traversal & UserData / PackageOwned overlap.
    let mut traversal = notes_app_dna_v1();
    traversal.data_paths.push(DataPathDecl {
        path: String::from("/apps/../etc/shadow"),
        class: DataClass::PackageOwned,
        description: String::from("bad path"),
    });
    assert!(matches!(
        validate_dna(&traversal),
        Err(DnaValidationError::InvalidPath(_))
    ));

    let mut overlap = notes_app_dna_v1();
    overlap.data_paths.push(DataPathDecl {
        path: String::from("/opt/shared/notes"),
        class: DataClass::UserData,
        description: String::from("user folder"),
    });
    overlap.data_paths.push(DataPathDecl {
        path: String::from("/opt/shared/notes/assets"),
        class: DataClass::PackageOwned,
        description: String::from("overlapping pkg folder"),
    });
    assert!(matches!(
        validate_dna(&overlap),
        Err(DnaValidationError::OverlappingDataPaths { .. })
    ));
}

#[test]
fn notes_v1_to_v2_document_migration_preview_preserves_unknowns_and_reports_losses() {
    let v2 = notes_app_dna_v2();
    let mut unknown = BTreeMap::new();
    unknown.insert(String::from("plugin.sync_cursor"), String::from("rev-42"));

    // 1. Clean v1 markdown note migrates losslessly with optional v2 defaults + unknown preserved.
    let clean_doc = NoteDocument {
        schema_id: String::from("note_document"),
        schema_version: 1,
        format_id: String::from("notes-md-v1"),
        id: String::from("note-1"),
        title: String::from("Architecture"),
        body: String::from("Hello v2"),
        tags: None,
        pinned: None,
        legacy_color: None,
        unknown_fields: unknown.clone(),
    };
    let preview = preview_document_migration(&clean_doc, &v2);
    assert!(preview.compatible);
    assert!(!preview.requires_user_confirmation);
    assert_eq!(preview.defaulted_fields, vec!["tags=[]", "pinned=false"]);
    assert_eq!(preview.preserved_unknown_fields, vec!["plugin.sync_cursor"]);
    assert!(preview.losses.is_empty());

    let (migrated, _) = migrate_note_document(&clean_doc, &v2, false).unwrap();
    assert_eq!(migrated.schema_version, 2);
    assert_eq!(migrated.tags, Some(Vec::new()));
    assert_eq!(migrated.pinned, Some(false));
    assert_eq!(
        migrated
            .unknown_fields
            .get("plugin.sync_cursor")
            .map(String::as_str),
        Some("rev-42")
    );

    // 2. Legacy v1 field triggers explicit loss report and requires opt-in before applying.
    let mut color_doc = clean_doc.clone();
    color_doc.legacy_color = Some(String::from("amber"));
    let loss_preview = preview_document_migration(&color_doc, &v2);
    assert!(loss_preview.compatible);
    assert!(loss_preview.requires_user_confirmation);
    assert_eq!(loss_preview.losses.len(), 1);
    assert_eq!(loss_preview.losses[0].field_or_format, "legacy_color");
    assert!(loss_preview.losses[0].preserved_in_unknown);

    assert_eq!(
        migrate_note_document(&color_doc, &v2, false),
        Err(PkgError::InvalidDna)
    );
    let (migrated_lossy, _) = migrate_note_document(&color_doc, &v2, true).unwrap();
    assert_eq!(migrated_lossy.legacy_color, None);
    assert_eq!(
        migrated_lossy
            .unknown_fields
            .get("v1.legacy_color")
            .map(String::as_str),
        Some("amber")
    );
    assert_eq!(
        migrated_lossy
            .unknown_fields
            .get("plugin.sync_cursor")
            .map(String::as_str),
        Some("rev-42")
    );

    // 3. Incompatible legacy RTF format is explicitly refused before applying.
    let mut rtf_doc = clean_doc;
    rtf_doc.format_id = String::from("notes-rtf-v1");
    let bad_preview = preview_document_migration(&rtf_doc, &v2);
    assert!(!bad_preview.compatible);
    assert!(bad_preview.incompatible_reason.is_some());
    assert_eq!(
        migrate_note_document(&rtf_doc, &v2, true),
        Err(PkgError::InvalidFormat)
    );
}

#[test]
fn rustpkg1_and_rustpkg2_backward_compatibility_and_userdata_payload_rejection() {
    let seed = [0x19u8; 32];
    let pubkey = ed25519_public_from_seed(&seed);

    let v1_bytes = Package::create_signed(
        &seed,
        "legacy-cli",
        "0.9.0",
        vec![PkgFile {
            path: String::from("/bin/legacy-cli"),
            executable: true,
            bytes: b"v1-elf".to_vec(),
        }],
    )
    .unwrap()
    .encode();

    let v2_bytes = sign_text_core(&seed, DistributionChannel::Store, "store://official/stable");

    match AnyPackage::decode_and_verify(&v1_bytes, &[pubkey]).unwrap() {
        AnyPackage::V1(p) => {
            assert_eq!(p.name, "legacy-cli");
            assert_eq!(p.version, "0.9.0");
        }
        AnyPackage::V2(_) => panic!("expected V1"),
    }
    match AnyPackage::decode_and_verify(&v2_bytes, &[pubkey]).unwrap() {
        AnyPackage::V2(p) => {
            assert_eq!(p.name, "rustic-text-core");
            assert_eq!(p.channel, DistributionChannel::Store);
        }
        AnyPackage::V1(_) => panic!("expected V2"),
    }

    // Legacy v1 receipt parses identically and preserves byte-identical v1 serialization.
    let legacy_meta = concat!(
        "name=legacy-cli\n",
        "version=0.9.0\n",
        "signer=0101010101010101010101010101010101010101010101010101010101010101\n",
        "sha256=0202020202020202020202020202020202020202020202020202020202020202\n",
        "snapshot=pkg-pre-legacy-cli-1\n",
        "tick=99\n",
        "file=/bin/legacy-cli\n",
    );
    let parsed = InstallReceipt::decode_meta(legacy_meta.as_bytes()).unwrap();
    assert_eq!(parsed.format_version, 1);
    assert_eq!(parsed.channel, None);
    assert_eq!(parsed.source_identity, None);
    assert!(parsed.dependencies.is_empty());
    assert!(!parsed.auto_installed);
    assert_eq!(parsed.encode_meta(), legacy_meta.as_bytes());

    // RUSTPKG2 strictly forbids UserData paths inside package payloads.
    for forbidden in ["/home/user/notes/evil.md", "/var/data/notes.db", "/vault/k"] {
        let res = PackageV2::create_signed(
            &seed,
            "store://official",
            notes_app_dna_v1(),
            vec![PkgFileV2 {
                path: String::from(forbidden),
                executable: false,
                file_class: FileClass::PackageOwned,
                bytes: b"bad".to_vec(),
            }],
        );
        assert_eq!(
            res,
            Err(PkgError::InvalidPath),
            "must reject payload path {forbidden}"
        );
    }
}

#[test]
fn store_and_offline_archive_channels_produce_equivalent_activation_and_cleanup() {
    let seed = [0x2Au8; 32];
    let pubkey = ed25519_public_from_seed(&seed);
    let host = HostActivationContext::default_x86_64();

    let run_channel = |ch: DistributionChannel, src: &str| {
        let mut fs = MockCowFs::new();
        fs.seed("/home/user/notes/personal.md", b"do not touch");
        fs.seed("/var/data/notes-app/local.db", b"user db");
        let mut mgr = PkgManager::new();

        let core = sign_text_core(&seed, ch, src);
        let notes = sign_notes_v1(&seed, ch, src);
        mgr.install_v2_and_activate(&mut fs, &core, &[pubkey], &host, true, 10)
            .unwrap();
        let (receipt, plan) = mgr
            .install_v2_and_activate(&mut fs, &notes, &[pubkey], &host, false, 20)
            .unwrap();
        let inspect = mgr.inspect_package(&mut fs, "notes-app").unwrap();
        let removed = mgr
            .remove_package(&mut fs, "notes-app", false, true)
            .unwrap();

        assert!(fs.exists("/home/user/notes/personal.md"));
        assert!(fs.exists("/var/data/notes-app/local.db"));
        assert!(!fs.exists("/apps/notes-app/notes.elf"));
        assert!(!fs.exists("/var/cache/notes-app/index.cache"));
        assert!(!fs.exists("/lib/rustic-text-core/libtext.so"));

        (receipt, plan, inspect, removed)
    };

    let (r_store, p_store, i_store, rm_store) =
        run_channel(DistributionChannel::Store, "store://rusticos/stable");
    let (r_off, p_off, i_off, rm_off) = run_channel(
        DistributionChannel::OfflineArchive,
        "offline://usb/notes-app-1.0.0.rpkg",
    );

    assert_eq!(p_store.permission_diff, p_off.permission_diff);
    assert_eq!(r_store.files, r_off.files);
    assert_eq!(r_store.cache_files, r_off.cache_files);
    assert_eq!(r_store.user_data_dirs, r_off.user_data_dirs);
    assert_eq!(
        i_store.dna.as_ref().unwrap().actions,
        i_off.dna.as_ref().unwrap().actions
    );
    assert_eq!(rm_store.removed_files, rm_off.removed_files);
    assert_eq!(
        rm_store.preserved_user_data_dirs,
        rm_off.preserved_user_data_dirs
    );
    assert_eq!(
        rm_store.gc_removed_dependencies,
        rm_off.gc_removed_dependencies
    );
}

#[test]
fn activation_rejects_bad_abi_arch_signer_source_and_clean_edition_before_writes() {
    let seed_a = [0x31u8; 32];
    let pub_a = ed25519_public_from_seed(&seed_a);
    let seed_b = [0x32u8; 32];
    let pub_b = ed25519_public_from_seed(&seed_b);

    let mut fs = MockCowFs::new();
    let mut mgr = PkgManager::new();
    let host = HostActivationContext::default_x86_64();

    // 1. Untrusted signer, tampered header, and tampered DNA/payload -> zero writes.
    let rogue = sign_text_core(&seed_b, DistributionChannel::Community, "comm://rogue");
    assert_eq!(
        mgr.install_v2_and_activate(&mut fs, &rogue, &[pub_a], &host, false, 1),
        Err(PkgError::UntrustedSigner)
    );
    let valid_core = sign_text_core(&seed_a, DistributionChannel::Store, "store://official");
    let mut bad_hdr = valid_core.clone();
    bad_hdr[14] ^= 0x01;
    assert_eq!(
        mgr.install_v2_and_activate(&mut fs, &bad_hdr, &[pub_a], &host, false, 1),
        Err(PkgError::InvalidSignature)
    );
    let mut bad_payload = valid_core;
    let last = bad_payload.len() - 1;
    bad_payload[last] ^= 0x01;
    assert_eq!(
        mgr.install_v2_and_activate(&mut fs, &bad_payload, &[pub_a], &host, false, 1),
        Err(PkgError::DigestMismatch)
    );

    // 2. Incompatible arch -> zero writes.
    let mut arm_dna = text_core_dna("1.0.0", DistributionChannel::Store);
    arm_dna.arch = String::from("aarch64");
    let arm_pkg = PackageV2::create_signed(&seed_a, "store://official", arm_dna, Vec::new())
        .unwrap()
        .encode();
    assert_eq!(
        mgr.install_v2_and_activate(&mut fs, &arm_pkg, &[pub_a], &host, false, 2),
        Err(PkgError::IncompatibleArch)
    );

    // 3. Incompatible ABI -> zero writes.
    let mut future_dna = text_core_dna("1.0.0", DistributionChannel::Store);
    future_dna.abi_min = 5;
    future_dna.abi_max = 6;
    let future_pkg = PackageV2::create_signed(&seed_a, "store://official", future_dna, Vec::new())
        .unwrap()
        .encode();
    assert_eq!(
        mgr.install_v2_and_activate(&mut fs, &future_pkg, &[pub_a], &host, false, 3),
        Err(PkgError::IncompatibleAbi)
    );

    // 4. Missing dependency -> zero writes.
    let notes_v1 = sign_notes_v1(&seed_a, DistributionChannel::Store, "store://official");
    assert_eq!(
        mgr.install_v2_and_activate(&mut fs, &notes_v1, &[pub_a], &host, false, 4),
        Err(PkgError::DependencyMissing)
    );

    // 5. Clean Edition blocks AI package -> zero writes.
    let mut ai_dna = text_core_dna("1.0.0", DistributionChannel::Store);
    ai_dna.id = String::from("assistant");
    let ai_pkg = PackageV2::create_signed(
        &seed_a,
        "store://official",
        ai_dna,
        vec![PkgFileV2 {
            path: String::from("/bin/assistant.elf"),
            executable: true,
            file_class: FileClass::PackageOwned,
            bytes: b"ai".to_vec(),
        }],
    )
    .unwrap()
    .encode();
    let mut clean_host = host.clone();
    clean_host.clean_edition_block_ai = true;
    assert_eq!(
        mgr.install_v2_and_activate(&mut fs, &ai_pkg, &[pub_a], &clean_host, false, 5),
        Err(PkgError::CleanEditionAiBlocked)
    );
    assert_eq!(fs.write_ops, 0);
    assert_eq!(fs.snap_ops, 0);

    // 6. Pinned source identity & signer mismatch across upgrade -> SourceMismatch.
    let core_store = sign_text_core(&seed_a, DistributionChannel::Store, "store://official");
    mgr.install_v2_and_activate(&mut fs, &core_store, &[pub_a, pub_b], &host, false, 6)
        .unwrap();
    let core_diff_src = sign_text_core(&seed_a, DistributionChannel::PrivateRepo, "repo://other");
    assert_eq!(
        mgr.install_v2_and_activate(&mut fs, &core_diff_src, &[pub_a, pub_b], &host, false, 7),
        Err(PkgError::SourceMismatch)
    );
    let core_diff_key = sign_text_core(&seed_b, DistributionChannel::Store, "store://official");
    assert_eq!(
        mgr.install_v2_and_activate(&mut fs, &core_diff_key, &[pub_a, pub_b], &host, false, 8),
        Err(PkgError::SourceMismatch)
    );
}

#[test]
fn dependency_refcount_gc_userdata_preservation_and_cow_rollback_recovery() {
    let seed = [0x44u8; 32];
    let pubkey = ed25519_public_from_seed(&seed);
    let host = HostActivationContext::default_x86_64();

    let mut fs = MockCowFs::new();
    fs.seed("/home/user/notes/diary.md", b"precious user note");
    fs.seed("/var/data/notes-app/state.db", b"precious user state");
    let mut mgr = PkgManager::new();

    let core = sign_text_core(&seed, DistributionChannel::Store, "store://official");
    let notes_v1 = sign_notes_v1(&seed, DistributionChannel::Store, "store://official");
    let notes_v2 = sign_notes_v2(&seed, DistributionChannel::Store, "store://official");
    let cli = PackageV2::create_signed(
        &seed,
        "store://official",
        notes_cli_client_dna(),
        vec![PkgFileV2 {
            path: String::from("/apps/notes-cli/notes-cli.elf"),
            executable: true,
            file_class: FileClass::PackageOwned,
            bytes: b"\x7fELF-notes-cli".to_vec(),
        }],
    )
    .unwrap()
    .encode();

    // Install chain: rustic-text-core (auto) <- notes-app v1 <- notes-cli.
    mgr.install_v2_and_activate(&mut fs, &core, &[pubkey], &host, true, 100)
        .unwrap();
    mgr.install_v2_and_activate(&mut fs, &notes_v1, &[pubkey], &host, false, 110)
        .unwrap();
    mgr.install_v2_and_activate(&mut fs, &cli, &[pubkey], &host, false, 120)
        .unwrap();

    assert_eq!(
        mgr.dependency_refcount(&mut fs, "rustic-text-core")
            .unwrap(),
        1
    );
    assert_eq!(mgr.dependency_refcount(&mut fs, "notes-app").unwrap(), 1);
    assert_eq!(mgr.dependency_refcount(&mut fs, "notes-cli").unwrap(), 0);

    // Upgrade diff preview from v1 -> v2 reports removed action and expanded permissions.
    let diff = mgr
        .preview_upgrade_diff(&mut fs, &notes_v2, &[pubkey], &host)
        .unwrap();
    assert!(diff.activation_ok);
    assert_eq!(diff.installed_version.as_deref(), Some("1.0.0"));
    assert_eq!(diff.candidate_version, "2.0.0");
    let report = diff.upgrade_report.unwrap();
    assert_eq!(report.removed_actions, vec!["notes.export_legacy_rtf"]);

    // Mid-install failure auto-rolls back cleanly without corrupting v1.
    fs.fail_on_write = Some(String::from("/var/cache/notes-app/index.cache"));
    assert_eq!(
        mgr.install_v2_and_activate(&mut fs, &notes_v2, &[pubkey], &host, false, 125),
        Err(PkgError::FsError)
    );
    fs.fail_on_write = None;
    assert_eq!(
        fs.read_file("/apps/notes-app/notes.elf").unwrap(),
        b"\x7fELF-notes-v1"
    );

    // Removing notes-app or rustic-text-core is blocked by live refcount.
    assert_eq!(
        mgr.remove_package(&mut fs, "notes-app", false, false),
        Err(PkgError::DependencyInUse)
    );
    assert_eq!(
        mgr.remove_package(&mut fs, "rustic-text-core", false, false),
        Err(PkgError::DependencyInUse)
    );

    // Remove leaf notes-cli first -> notes-app refcount drops to 0.
    let rm_cli = mgr
        .remove_package(&mut fs, "notes-cli", false, false)
        .unwrap();
    assert!(rm_cli.gc_removed_dependencies.is_empty());
    assert_eq!(mgr.dependency_refcount(&mut fs, "notes-app").unwrap(), 0);

    // Remove notes-app without purging cache -> PackageOwned removed, cache kept,
    // auto-installed rustic-text-core GC'd, and /home + /var/data strictly preserved!
    let rm_notes = mgr
        .remove_package(&mut fs, "notes-app", false, false)
        .unwrap();
    assert!(rm_notes.snapshot_name.starts_with("pkg-pre-rm-notes-app-"));
    assert_eq!(rm_notes.gc_removed_dependencies, vec!["rustic-text-core"]);
    assert_eq!(rm_notes.preserved_user_data_dirs, vec!["/home/user/notes"]);
    assert!(!fs.exists("/apps/notes-app/notes.elf"));
    assert!(!fs.exists("/lib/rustic-text-core/libtext.so"));
    assert!(fs.exists("/var/cache/notes-app/index.cache"));
    assert_eq!(
        fs.read_file("/home/user/notes/diary.md").unwrap(),
        b"precious user note"
    );
    assert_eq!(
        fs.read_file("/var/data/notes-app/state.db").unwrap(),
        b"precious user state"
    );

    // O(1) CoW rollback restores notes-app AND its GC'd dependency atomically!
    mgr.rollback_package(&mut fs, &rm_notes.snapshot_name)
        .unwrap();
    assert!(fs.exists("/apps/notes-app/notes.elf"));
    assert!(fs.exists("/lib/rustic-text-core/libtext.so"));

    // Remove again with purge_cache=true -> cache cleaned too, user data still intact.
    let rm_purged = mgr
        .remove_package(&mut fs, "notes-app", false, true)
        .unwrap();
    assert!(!fs.exists("/var/cache/notes-app/index.cache"));
    assert_eq!(
        rm_purged.removed_cache_files,
        vec!["/var/cache/notes-app/index.cache"]
    );
    assert_eq!(
        fs.read_file("/home/user/notes/diary.md").unwrap(),
        b"precious user note"
    );
    assert_eq!(
        fs.read_file("/var/data/notes-app/state.db").unwrap(),
        b"precious user state"
    );

    // Also test non-existent package removal fails cleanly.
    assert_eq!(
        mgr.remove_package(&mut fs, "nonexistent", false, false),
        Err(PkgError::NotInstalled)
    );
    let _ = DependencySpec {
        name: String::from("rustic-text-core"),
        min_version: String::from("1.0.0"),
        max_version: None,
    };
}
