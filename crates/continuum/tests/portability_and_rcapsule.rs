// SPDX-License-Identifier: Apache-2.0
//! Real-`RusticFs<MemoryBlockDevice>` tests for Wave 4 Finale / M135 Part 1:
//! `#323` Open Workspace Exit Export (`rustic-exit-export-v1`), separate `ChaCha20Poly1305`
//! `ProtectedCredentialHandoff` (`rustic-cred-handoff-v1`), and `#305` `.rcapsule`
//! (`rustic-rcapsule-v1`) built on the unified `SecretGrantScrubber`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use rustic_continuum::portability::{
    AuthorizedMemoryRecord, AutomationExportRecord, CalendarEventRecord, CapsuleDependency,
    CapsuleMode, CapsulePackOptions, CapsuleProvenance, CapsuleResumeRecord, CompatibleAppRecord,
    ContactRecord, CredentialHandoffApproval, CredentialPortabilityClass, CredentialSourceItem,
    DocumentSourceSpec, EXIT_EXPORT_SCHEMA_V0, EXIT_EXPORT_SCHEMA_V1, ExitExportOutcome,
    ExitExportSession, HardwareBoundKind, ModelSettingsRecord, PortabilityError,
    ProjectHistoryEntry, RCAPSULE_SCHEMA_V1, RcapsuleSource, RcapsuleStageOptions,
    SecretGrantScrubber, SensitivityLevel, SharedOwnershipNote, SkillExportRecord,
    TargetHostProfile, ThirdPartyRestriction, WorkspaceExportOptions, WorkspaceExportSource,
    compute_fs_snapshot_digest, create_protected_credential_handoff, hex_digest, inspect_rcapsule,
    migrate_exit_manifest_v0_to_v1, open_protected_credential_handoff, pack_rcapsule,
    preview_exit_export, read_protected_handoff_from_fs, read_rcapsule_from_fs,
    stage_rcapsule_into_workspace, verify_exit_export_archive, write_protected_handoff_to_fs,
    write_rcapsule_to_fs,
};
use rustic_crypto::sha256;
use rustic_rusticfs::{MemoryBlockDevice, RusticFs, TreePath, TreeRef};

fn live(path: &str) -> TreePath<'_> {
    TreePath::new(TreeRef::Live, path)
}

fn fresh_fs(blocks: usize) -> RusticFs<MemoryBlockDevice> {
    RusticFs::format(MemoryBlockDevice::new(blocks), blocks as u64).expect("format")
}

fn write_fs(fs: &mut RusticFs<MemoryBlockDevice>, path: &str, bytes: &[u8], tick: u64) {
    if let Some((parent, _)) = path.rsplit_once('/') {
        let mut cur = String::new();
        for seg in parent.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            if fs.lstat(live(&cur)).is_err() {
                fs.mkdir(live(&cur), tick).unwrap();
            }
        }
    }
    if fs.lstat(live(path)).is_err() {
        fs.create_file(live(path), tick).unwrap();
    } else {
        fs.truncate(live(path), 0, tick).unwrap();
    }
    if !bytes.is_empty() {
        fs.write_at(live(path), 0, bytes, tick).unwrap();
    }
}

fn md_doc(fs_path: &str, rel: &str) -> DocumentSourceSpec {
    DocumentSourceSpec {
        fs_path: fs_path.into(),
        export_rel_path: rel.into(),
        media_type: "text/markdown; charset=utf-8".into(),
        is_binary_attachment: false,
        sensitivity: SensitivityLevel::Personal,
        explicit_secret_or_grant: false,
        proprietary_format: None,
        lost_features_on_open_export: Vec::new(),
        third_party_restriction: None,
        shared_ownership: None,
        linked_fs_paths: Vec::new(),
    }
}

fn bin_doc(fs_path: &str, rel: &str, media: &str) -> DocumentSourceSpec {
    let mut d = md_doc(fs_path, rel);
    d.media_type = media.into();
    d.is_binary_attachment = true;
    d
}

fn cal(uid: &str, sum: &str, tz: &str, s: &str, e: &str) -> CalendarEventRecord {
    CalendarEventRecord {
        uid: uid.into(),
        summary: sum.into(),
        iana_timezone: tz.into(),
        dtstart_local: s.into(),
        dtend_local: e.into(),
        location: None,
        description: None,
    }
}

fn cred(
    id: &str,
    lbl: &str,
    orig: &str,
    c: CredentialPortabilityClass,
    s: &[u8],
) -> CredentialSourceItem {
    CredentialSourceItem {
        cred_id: id.into(),
        label: lbl.into(),
        account_or_origin: orig.into(),
        class: c,
        secret_bytes: s.to_vec(),
    }
}

fn dep(
    name: &str,
    ver: &str,
    lic: &str,
    redist: bool,
    ext: Option<&str>,
    b: &[u8],
) -> CapsuleDependency {
    CapsuleDependency {
        name: name.into(),
        pinned_version: ver.into(),
        sha256_hex: hex_digest(&sha256(b)),
        spdx_license: lic.into(),
        redistributable: redist,
        bundled_in_archive: false,
        bundle_rel_path: None,
        external_reference: ext.map(Into::into),
        artifact_bytes: Some(b.to_vec()),
    }
}

fn empty_ws(id: &str, root: &str) -> WorkspaceExportSource {
    WorkspaceExportSource {
        workspace_id: id.into(),
        source_root: root.into(),
        created_utc: "2026-12-29T10:30:00Z".into(),
        clean_edition: true,
        documents: Vec::new(),
        preferences: BTreeMap::new(),
        contacts: Vec::new(),
        calendars: Vec::new(),
        project_history: Vec::new(),
        memories: Vec::new(),
        skills: Vec::new(),
        automations: Vec::new(),
        model_settings: Vec::new(),
        compatible_apps: Vec::new(),
        runtime_state_paths: Vec::new(),
    }
}

fn build_workspace_fixture() -> (RusticFs<MemoryBlockDevice>, WorkspaceExportSource, Vec<u8>) {
    let mut fs = fresh_fs(512);
    let png = vec![
        0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4, 5, 6,
    ];
    let files: [(&str, &[u8]); 11] = [
        (
            "/home/alice/docs/informe-año-2026.md",
            "Informe: energía — España.\n".as_bytes(),
        ),
        (
            "/home/alice/docs/設計書.md",
            "# 設計書\nオフライン互換の標準形式。\n".as_bytes(),
        ),
        (
            "/home/alice/docs/ملاحظات.txt",
            "ملاحظات المشروع باللغة العربية.\n".as_bytes(),
        ),
        ("/home/alice/attachments/diagram.png", &png),
        ("/home/alice/docs/board.rcanvas", b"# Canvas\nA -> B\n"),
        ("/home/alice/docs/team-roadmap.md", b"# Roadmap\nQ4\n"),
        ("/home/alice/licensed/vendor.otf", b"OTTO-RESTRICTED"),
        (
            "/vault/master.key",
            b"-----BEGIN PRIVATE KEY-----\nSECRET\n",
        ),
        (
            "/home/alice/keys/deploy.pem",
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nKEY\n",
        ),
        (
            "/home/alice/docs/leaked.txt",
            b"k=sk-live-98765\ng=ghp_abcdef123\nAuthorization: Bearer top\npassword=hunter2\n",
        ),
        (
            "/home/alice/state/active_grants.json",
            b"{\"active_grants\":[\"grant_id=g-1\"]}\n",
        ),
    ];
    for (i, (p, b)) in files.iter().enumerate() {
        write_fs(&mut fs, p, b, i as u64 + 1);
    }
    fs.sync().unwrap();

    let mut lossy = md_doc("/home/alice/docs/board.rcanvas", "documents/board.md");
    lossy.proprietary_format = Some("rustic-canvas-v2".into());
    lossy.lost_features_on_open_export = vec!["live_vector_constraint_solver".into()];

    let mut shared = md_doc(
        "/home/alice/docs/team-roadmap.md",
        "documents/team-roadmap.md",
    );
    shared.shared_ownership = Some(SharedOwnershipNote {
        item_path: "/home/alice/docs/team-roadmap.md".into(),
        primary_owner: "alice".into(),
        collaborators: vec!["bob".into(), "carol".into()],
        scope_note: "Local copy only; remote ACLs not exported".into(),
    });
    shared.linked_fs_paths = vec!["/home/alice/docs/missing-appendix.md".into()];

    let mut restricted = bin_doc(
        "/home/alice/licensed/vendor.otf",
        "attachments/vendor.otf",
        "font/otf",
    );
    restricted.third_party_restriction = Some(ThirdPartyRestriction {
        item_path: "/home/alice/licensed/vendor.otf".into(),
        vendor_or_owner: "FoundryCorp".into(),
        reason: "Non-redistributable font license".into(),
        exportable: false,
    });

    let mut ws = empty_ws("ws-alice-2026", "/home/alice");
    ws.clean_edition = false;
    ws.documents = vec![
        lossy,
        shared,
        restricted,
        bin_doc(
            "/home/alice/attachments/diagram.png",
            "attachments/diagram.png",
            "image/png",
        ),
    ];
    for (src, rel) in [
        (
            "/home/alice/docs/informe-año-2026.md",
            "documents/informe-año-2026.md",
        ),
        ("/home/alice/docs/設計書.md", "documents/設計書.md"),
        ("/home/alice/docs/ملاحظات.txt", "documents/ملاحظات.txt"),
        ("/vault/master.key", "documents/master.key"),
        ("/home/alice/keys/deploy.pem", "documents/deploy.pem"),
        ("/home/alice/docs/leaked.txt", "documents/leaked.txt"),
        (
            "/home/alice/state/active_grants.json",
            "documents/active_grants.json",
        ),
    ] {
        ws.documents.push(md_doc(src, rel));
    }
    ws.preferences = BTreeMap::from([
        ("theme".into(), "dark".into()),
        ("locale".into(), "es-ES".into()),
        ("api_key".into(), "sk-secret-pref".into()),
        ("session_cookie".into(), "sess-abc".into()),
        ("permission_grant".into(), "fs.write:/home".into()),
    ]);
    ws.contacts = vec![
        ContactRecord {
            uid: "c-1".into(),
            full_name: "María José García".into(),
            emails: vec!["maria@example.org".into()],
            phones: vec!["+34-600-000-001".into()],
            organization: Some("Rustic Labs".into()),
            note: Some("Project collaborator".into()),
        },
        ContactRecord {
            uid: "c-leak".into(),
            full_name: "Leaked".into(),
            emails: vec!["leak@example.org".into()],
            phones: Vec::new(),
            organization: None,
            note: Some("password=do-not-export".into()),
        },
    ];
    ws.calendars = vec![
        cal(
            "ev-1",
            "Revisión",
            "Europe/Madrid",
            "20261230T090000",
            "20261230T100000",
        ),
        cal(
            "ev-2",
            "設計レビュー",
            "Asia/Tokyo",
            "20261231T140000",
            "20261231T153000",
        ),
    ];
    ws.project_history = vec![
        ProjectHistoryEntry {
            project_id: "rusticos".into(),
            revision: 42,
            timestamp_utc: "2026-12-28T18:00:00Z".into(),
            summary: "Finalized open format portability specs".into(),
            changed_paths: vec![
                "documents/informe-año-2026.md".into(),
                "/vault/ignored.key".into(),
            ],
        },
        ProjectHistoryEntry {
            project_id: "rusticos".into(),
            revision: 43,
            timestamp_utc: "2026-12-28T19:00:00Z".into(),
            summary: "Pasted ghp_secret99999".into(),
            changed_paths: Vec::new(),
        },
    ];
    ws.memories = vec![
        AuthorizedMemoryRecord {
            memory_id: "mem-ok".into(),
            scope: "workspace:writing".into(),
            authorized_for_export: true,
            content: "Prefer metric units and ISO-8601 dates.".into(),
            created_utc: "2026-12-20T08:00:00Z".into(),
        },
        AuthorizedMemoryRecord {
            memory_id: "mem-private".into(),
            scope: "personal:private".into(),
            authorized_for_export: false,
            content: "Private note not authorized for export.".into(),
            created_utc: "2026-12-21T08:00:00Z".into(),
        },
    ];
    ws.skills = vec![SkillExportRecord {
        skill_id: "markdown-lint".into(),
        name: "Markdown Linter".into(),
        version: "1.2.0".into(),
        spdx_license: "Apache-2.0".into(),
        definition_markdown: "# Markdown Linter\nCheck UTF-8 links.\n".into(),
    }];
    ws.automations = vec![AutomationExportRecord {
        automation_id: "auto-nightly".into(),
        name: "Nightly Archive".into(),
        trigger_spec: "cron:0 2 * * *".into(),
        action_spec: "archive.snapshot --local".into(),
        was_enabled_on_source: true,
    }];
    ws.model_settings = vec![ModelSettingsRecord {
        profile_name: "local-draft".into(),
        provider_kind: "local-gguf".into(),
        model_id: "none-clean-optional".into(),
        local_only: true,
        parameters: BTreeMap::from([
            ("temperature".into(), "0.2".into()),
            ("api_key".into(), "sk-model-strip".into()),
        ]),
    }];
    ws.compatible_apps = vec![CompatibleAppRecord {
        app_id: "notes-pro".into(),
        app_version: "3.1.0".into(),
        open_format: "commonmark+json".into(),
        payload_json: "{\"folders\":[\"Work\"]}".into(),
        proprietary_extensions_dropped: vec!["cloud_sync_cursor".into()],
    }];
    ws.runtime_state_paths = vec![
        "/run/sessions/alice.session".into(),
        "/proc/412/status".into(),
        "/etc/agents/grants/active.grant".into(),
    ];
    (fs, ws, png)
}

#[test]
fn exit_export_full_open_workspace_and_scrubber_proof() {
    let (source_fs, source, png_bytes) = build_workspace_fixture();
    let src_before = compute_fs_snapshot_digest(&source_fs, "/home/alice").unwrap();

    let pv = preview_exit_export(&source_fs, &source).unwrap();
    assert_eq!(pv.schema_version, EXIT_EXPORT_SCHEMA_V1);
    assert!(pv.estimated_total_bytes > 0 && !pv.sensitivity_breakdown.is_empty());
    assert!(!pv.exclusions.is_empty() && !pv.third_party_restrictions[0].exportable);
    assert_eq!(pv.shared_ownership_notes.len(), 1);
    assert_eq!(pv.unresolved_references.len(), 1);
    assert_eq!(pv.lossy_conversions.len(), 2);
    assert_eq!(pv.automations_disabled_on_import, 1);
    let sc = &pv.scrub_summary;
    assert_eq!((sc.leaked_secret_count, sc.leaked_grant_count), (0, 0));
    assert!(sc.stripped_secrets >= 5 && sc.stripped_grants >= 2);
    assert!(sc.stripped_sessions >= 2 && sc.stripped_live_processes >= 1);

    let mut dest_fs = fresh_fs(512);
    let opts = WorkspaceExportOptions::for_dest("/exports/alice-v1");
    let mut sess = ExitExportSession::prepare(&source_fs, &source, &opts).unwrap();
    let rep = sess
        .export_all(&source_fs, &mut dest_fs, &source, 100)
        .unwrap();
    assert_eq!(rep.schema_version, EXIT_EXPORT_SCHEMA_V1);
    assert!(rep.source_unchanged && rep.imported_automations_disabled);
    assert_eq!((rep.leaked_secret_count, rep.leaked_grant_count), (0, 0));
    assert!(matches!(
        rep.outcome,
        ExitExportOutcome::Completed {
            fsck_clean: true,
            ..
        }
    ));
    assert_eq!(
        src_before,
        compute_fs_snapshot_digest(&source_fs, "/home/alice").unwrap()
    );

    let ver = verify_exit_export_archive(&dest_fs, "/exports/alice-v1").unwrap();
    assert_eq!((ver.leaked_secret_count, ver.leaked_grant_count), (0, 0));
    assert!(ver.automations_disabled_on_import && ver.verified_file_count >= 12);

    let rd = |p: &str| String::from_utf8(dest_fs.read_all(live(p)).unwrap()).unwrap();
    assert!(rd("/exports/alice-v1/documents/informe-año-2026.md").contains("España"));
    assert!(rd("/exports/alice-v1/documents/設計書.md").contains("オフライン互換"));
    assert!(rd("/exports/alice-v1/documents/ملاحظات.txt").contains("العربية"));
    let got_png = dest_fs
        .read_all(live("/exports/alice-v1/attachments/diagram.png"))
        .unwrap();
    assert_eq!(got_png, png_bytes);
    let vcf = rd("/exports/alice-v1/contacts/contacts.vcf");
    assert!(vcf.contains("FN:María José García") && !vcf.contains("Leaked"));
    let ics = rd("/exports/alice-v1/calendars/calendar.ics");
    assert!(ics.contains("TZID:Europe/Madrid") && ics.contains("TZID:Asia/Tokyo"));
    let autos = rd("/exports/alice-v1/automations/automations.json");
    assert!(autos.contains("\"enabled_on_import\": false"));
    assert!(!autos.contains("\"enabled_on_import\": true"));
    let mems = rd("/exports/alice-v1/memories/authorized_memories.json");
    assert!(mems.contains("mem-ok") && !mems.contains("mem-private"));

    let mut clean_src = source.clone();
    clean_src.clean_edition = true;
    clean_src.model_settings.clear();
    let mut clean_dest = fresh_fs(512);
    let clean_opts = WorkspaceExportOptions::for_dest("/exports/clean");
    let mut cs = ExitExportSession::prepare(&source_fs, &clean_src, &clean_opts).unwrap();
    cs.export_all(&source_fs, &mut clean_dest, &clean_src, 200)
        .unwrap();
    let cv = verify_exit_export_archive(&clean_dest, "/exports/clean").unwrap();
    assert!(cv.clean_edition_compatible);
}

#[test]
fn exit_export_resumable_chunked_interruption_and_oos_preserves_source() {
    let (source_fs, source, _) = build_workspace_fixture();
    let src_before = compute_fs_snapshot_digest(&source_fs, "/home/alice").unwrap();

    let mut dest_fs = fresh_fs(512);
    let mut opts = WorkspaceExportOptions::for_dest("/exports/resumable");
    opts.chunk_size_bytes = 256;
    let mut sess = ExitExportSession::prepare(&source_fs, &source, &opts).unwrap();

    let part = sess
        .export_with_fault(&source_fs, &mut dest_fs, &source, Some(3), 10)
        .unwrap();
    assert!(part.source_unchanged && part.leaked_secret_count == 0 && part.leaked_grant_count == 0);
    assert!(matches!(
        part.outcome,
        ExitExportOutcome::Interrupted { completed_entries: 3, remaining_entries, fsck_clean: true, .. }
        if remaining_entries > 0
    ));

    let done = sess
        .resume_export(&source_fs, &mut dest_fs, &source, 50)
        .unwrap();
    assert!(done.source_unchanged);
    assert!(matches!(
        done.outcome,
        ExitExportOutcome::Completed { resumed_skipped: 3, newly_written, fsck_clean: true, .. }
        if newly_written > 0
    ));
    verify_exit_export_archive(&dest_fs, "/exports/resumable").unwrap();

    let mut big_fs = fresh_fs(256);
    let big_data = vec![b'A'; 96 * 1024];
    write_fs(&mut big_fs, "/home/alice/big.bin", &big_data, 1);
    big_fs.sync().unwrap();
    let big_before = compute_fs_snapshot_digest(&big_fs, "/home/alice").unwrap();

    let mut big_src = empty_ws("ws-oos", "/home/alice");
    let big_d = bin_doc(
        "/home/alice/big.bin",
        "attachments/big.bin",
        "application/octet-stream",
    );
    big_src.documents.push(big_d);
    let mut tiny_dest = fresh_fs(20);
    let oos_opts = WorkspaceExportOptions::for_dest("/exports/tiny");
    let mut oos_sess = ExitExportSession::prepare(&big_fs, &big_src, &oos_opts).unwrap();
    let err = oos_sess
        .export_all(&big_fs, &mut tiny_dest, &big_src, 99)
        .unwrap_err();
    assert_eq!(err.code(), "portability_destination_out_of_space");
    assert!(tiny_dest.fsck().is_ok());
    assert_eq!(
        big_before,
        compute_fs_snapshot_digest(&big_fs, "/home/alice").unwrap()
    );
    assert_eq!(
        src_before,
        compute_fs_snapshot_digest(&source_fs, "/home/alice").unwrap()
    );
}

#[test]
fn exit_export_v0_to_v1_schema_migration_and_calendar_tz_guard() {
    let v0 = r#"{"schema":"rustic-exit-export-v0","workspace_id":"legacy","file_count":14,"calendar_tz_default":"America/New_York","automation_auto_start":true,"active_grants":["g-1"]}"#;
    let m = migrate_exit_manifest_v0_to_v1(v0).unwrap();
    assert_eq!(m.migrated_from, EXIT_EXPORT_SCHEMA_V0);
    assert_eq!(m.target_schema, EXIT_EXPORT_SCHEMA_V1);
    assert!(!m.automations_enabled_on_import && m.stripped_legacy_grants == 1);
    assert_eq!(m.default_timezone_mapped, "America/New_York");
    assert!(SecretGrantScrubber::inspect_bytes(m.upgraded_manifest_json.as_bytes()).is_none());
    let bad = migrate_exit_manifest_v0_to_v1(r#"{"schema":"rustic-exit-export-v99"}"#).unwrap_err();
    assert_eq!(bad.code(), "portability_unsupported_schema_version");

    let mut fs = fresh_fs(64);
    write_fs(&mut fs, "/home/alice/note.txt", b"hello", 1);
    let mut ws = empty_ws("ws-tz", "/home/alice");
    ws.documents
        .push(md_doc("/home/alice/note.txt", "documents/note.txt"));
    ws.calendars.push(cal(
        "bad",
        "TZ",
        "EST",
        "20261230T090000",
        "20261230T100000",
    ));
    assert_eq!(
        preview_exit_export(&fs, &ws).unwrap_err().code(),
        "portability_invalid_argument"
    );
    ws.calendars[0].iana_timezone = "America/New_York".into();
    assert!(preview_exit_export(&fs, &ws).is_ok());
}

#[test]
fn protected_credential_handoff_aead_hardware_bound_and_separation() {
    use CredentialPortabilityClass as C;
    use HardwareBoundKind as H;
    let items = vec![
        cred(
            "cred-git",
            "Forge Token",
            "https://forge.example",
            C::PortableSyntheticSecret,
            b"synthetic-secret-9942",
        ),
        cred(
            "cred-tpm",
            "TPM2 Slot",
            "local:tpm2:pcr0",
            C::NonExportableHardwareBound(H::Tpm2SealedKey),
            b"",
        ),
        cred(
            "cred-fido2",
            "YubiKey",
            "https://bank.example",
            C::NonExportableHardwareBound(H::Fido2HardwarePasskey),
            b"",
        ),
        cred(
            "grant-42",
            "Broker Grant",
            "rbus:fs",
            C::NonExportableSessionOrGrant,
            b"grant_token=never",
        ),
    ];
    let (salt, nonce, pass) = (
        [0x42u8; 32],
        [0x11u8; 12],
        "transfer-correct-horse-battery-staple!",
    );
    let seal = |p: &str, arm: &CredentialHandoffApproval| {
        create_protected_credential_handoff("h-2026", &items, p, salt, nonce, Some(8), arm)
    };
    let short_arm = CredentialHandoffApproval {
        hardware_origin: true,
        armed_elapsed_ms: 400,
        explicit_user_intent: true,
    };
    assert!(matches!(
        seal(pass, &short_arm),
        Err(PortabilityError::HardwareConfirmationRequired(_))
    ));
    let ok_arm = CredentialHandoffApproval::verified_hardware(950);
    assert!(matches!(
        seal("short", &ok_arm),
        Err(PortabilityError::InvalidArgument(_))
    ));

    let handoff = seal(pass, &ok_arm).unwrap();
    assert!(
        handoff.separate_from_ordinary_export
            && !handoff.plaintext_leaked
            && handoff.portable_count == 1
    );
    assert_eq!(handoff.non_exportable_hardware_bound.len(), 2);
    assert!(
        handoff
            .non_exportable_hardware_bound
            .iter()
            .all(|g| !g.exported && !g.replacement_steps.is_empty())
    );
    assert_eq!(handoff.refused_sessions_or_grants, vec!["grant-42"]);

    let mut fs = fresh_fs(256);
    write_fs(&mut fs, "/exports/ordinary/manifest.json", b"{}", 1);
    let coloc =
        write_protected_handoff_to_fs(&mut fs, "/exports/ordinary", "c.rchand", &handoff, 2);
    assert!(matches!(coloc, Err(PortabilityError::ForbiddenPath(_))));

    let saved =
        write_protected_handoff_to_fs(&mut fs, "/handoff/creds", "c.rchand", &handoff, 3).unwrap();
    let loaded = read_protected_handoff_from_fs(&fs, &saved).unwrap();
    let dec = open_protected_credential_handoff(&loaded, pass).unwrap();
    assert_eq!(
        (dec.len(), dec[0].secret_bytes.as_slice()),
        (1, b"synthetic-secret-9942".as_slice())
    );
    assert!(matches!(
        open_protected_credential_handoff(&loaded, "wrong-passphrase-value"),
        Err(PortabilityError::CredentialAuthFailed)
    ));
    let mut tampered = loaded.clone();
    tampered.ciphertext[0] ^= 0x01;
    assert!(matches!(
        open_protected_credential_handoff(&tampered, pass),
        Err(PortabilityError::CredentialAuthFailed)
    ));
}

fn build_rcapsule_fixture() -> (RusticFs<MemoryBlockDevice>, RcapsuleSource) {
    let mut fs = fresh_fs(256);
    let files: [(&str, &[u8]); 4] = [
        ("/home/dev/proj/src/main.rs", b"fn main() {}\n"),
        ("/home/dev/proj/README.md", "# App — 日本語 OK\n".as_bytes()),
        ("/home/dev/proj/.env", b"API_KEY=sk-live-no-pack\n"),
        (
            "/home/dev/proj/secret.pem",
            b"-----BEGIN PRIVATE KEY-----\nNO\n",
        ),
    ];
    for (i, (p, b)) in files.iter().enumerate() {
        write_fs(&mut fs, p, b, i as u64 + 1);
    }
    fs.sync().unwrap();

    let selected = [
        (
            "/home/dev/proj/src/main.rs",
            "project/src/main.rs",
            "text/x-rust",
        ),
        (
            "/home/dev/proj/README.md",
            "project/README.md",
            "text/markdown",
        ),
        ("/home/dev/proj/.env", "project/.env", "text/plain"),
        (
            "/home/dev/proj/secret.pem",
            "project/secret.pem",
            "application/x-pem-file",
        ),
    ]
    .into_iter()
    .map(|(a, b, c)| (a.into(), b.into(), c.into()))
    .collect();

    let src = RcapsuleSource {
        capsule_id: "cap-studio-001".into(),
        source_root: "/home/dev/proj".into(),
        app_id: "rustic-studio".into(),
        app_version: "2.4.0".into(),
        app_spdx_license: "Apache-2.0".into(),
        target_arch: "x86_64".into(),
        abi_version: "rustic-abi-v1".into(),
        provenance: CapsuleProvenance {
            source_repo: "https://example.org/rustic-studio".into(),
            commit_or_tag: "v2.4.0".into(),
            built_by: "reproducible-ci".into(),
            reproducible_build_digest: hex_digest(&sha256(b"studio-build-2.4.0")),
            created_utc: "2026-12-29T10:35:00Z".into(),
        },
        dependencies: vec![
            dep(
                "open-audio-dsp",
                "1.4.2",
                "Apache-2.0",
                true,
                None,
                b"RUSTIC-PKG-DSP-1.4.2",
            ),
            dep(
                "vendor-synth-sdk",
                "2.0.0",
                "LicenseRef-Vendor",
                false,
                Some("https://vendor.example/2.0.0"),
                b"VENDOR-SDK",
            ),
        ],
        selected_project_files: selected,
        preferences: BTreeMap::from([
            ("sample_rate".into(), "48000".into()),
            ("session_token".into(), "sess-strip".into()),
            ("grant_capability".into(), "net.egress:*".into()),
        ]),
        resume_records: vec![CapsuleResumeRecord {
            doc_rel_path: "project/src/main.rs".into(),
            cursor_line: 1,
            cursor_col: 12,
            scroll_top: 0,
            inert_only: true,
        }],
        requested_target_capabilities: vec![
            "fs.rw:/workspaces/studio".into(),
            "audio.output:local".into(),
        ],
        source_runtime_grants_or_sessions: vec![
            "active_grants=g-900".into(),
            "/run/sessions/dev".into(),
            "/proc/99/live_process".into(),
        ],
    };
    (fs, src)
}

#[test]
fn rcapsule_portable_recipe_vs_complete_offline_bundle_and_licenses() {
    let (source_fs, source) = build_rcapsule_fixture();

    let (recipe, rr) =
        pack_rcapsule(&source_fs, &source, CapsulePackOptions::portable_recipe()).unwrap();
    assert_eq!(rr.schema_version, RCAPSULE_SCHEMA_V1);
    assert_eq!(rr.mode, CapsuleMode::PortableRecipe);
    assert_eq!(rr.bundled_dependency_count, 0);
    assert_eq!(
        rr.referenced_non_redistributable_deps,
        vec!["vendor-synth-sdk@2.0.0"]
    );
    assert!(!rr.personal_history_included && recipe.manifest.resume_records.is_empty());
    assert!(rr.source_unchanged && rr.source_grants_exported == 0);
    assert_eq!((rr.leaked_secret_count, rr.leaked_grant_count), (0, 0));

    let offline = CapsulePackOptions {
        mode: CapsuleMode::CompleteOfflineBundle,
        include_personal_history: true,
    };
    let (bundle, br) = pack_rcapsule(&source_fs, &source, offline).unwrap();
    assert_eq!(br.mode, CapsuleMode::CompleteOfflineBundle);
    assert_eq!(br.bundled_dependency_count, 1);
    assert!(br.personal_history_included && bundle.manifest.resume_records[0].inert_only);
    assert!(bundle.entries.contains_key("deps/open-audio-dsp-1.4.2.pkg"));
    assert!(
        !bundle
            .entries
            .keys()
            .any(|k| k.contains("vendor-synth-sdk"))
    );

    let mut xfer_fs = fresh_fs(256);
    write_rcapsule_to_fs(&mut xfer_fs, "/transfer/cap", &bundle, 10).unwrap();
    let reloaded = read_rcapsule_from_fs(&xfer_fs, "/transfer/cap", &bundle.manifest).unwrap();

    let mut host = TargetHostProfile::x86_64_default();
    host.available_dependencies
        .insert("vendor-synth-sdk".into(), "2.0.0".into());
    let insp = inspect_rcapsule(&reloaded, &host).unwrap();
    assert!(insp.safe_to_stage && insp.leaked_secret_count == 0 && insp.leaked_grant_count == 0);
    assert_eq!(insp.non_redistributable_references.len(), 1);
    assert_eq!(insp.required_fresh_grants.len(), 2);

    let mut target_fs = fresh_fs(256);
    let opts = RcapsuleStageOptions::default();
    let st = stage_rcapsule_into_workspace(
        &mut target_fs,
        "/workspaces/studio",
        &reloaded,
        &host,
        &opts,
        20,
    )
    .unwrap();
    assert_eq!(st.imported_grants_from_source, 0);
    assert_eq!(
        (
            st.leaked_secret_count,
            st.leaked_grant_count,
            st.staged_files_verified
        ),
        (0, 0, 3)
    );
    assert!(st.requires_fresh_grants && st.personal_history_restored && st.fsck_clean);
    let main_rs = target_fs
        .read_all(live("/workspaces/studio/project/src/main.rs"))
        .unwrap();
    assert_eq!(main_rs, b"fn main() {}\n");
}

#[test]
fn rcapsule_pre_execution_inspector_negative_cases() {
    let (source_fs, source) = build_rcapsule_fixture();
    let (recipe, _) =
        pack_rcapsule(&source_fs, &source, CapsulePackOptions::portable_recipe()).unwrap();

    let mut host = TargetHostProfile::x86_64_default();
    host.available_dependencies
        .insert("open-audio-dsp".into(), "1.4.2".into());
    host.available_dependencies
        .insert("vendor-synth-sdk".into(), "2.0.0".into());
    assert!(inspect_rcapsule(&recipe, &host).is_ok());

    let mut small = host.clone();
    small.max_unpack_bytes = 8;
    assert_eq!(
        inspect_rcapsule(&recipe, &small).unwrap_err().code(),
        "portability_unpack_size_limit_exceeded"
    );

    let mut trav = recipe.clone();
    trav.entries.insert("../escape.sh".into(), b"pwn".to_vec());
    assert_eq!(
        inspect_rcapsule(&trav, &host).unwrap_err().code(),
        "portability_path_traversal_detected"
    );

    let mut abs = recipe.clone();
    abs.entries.insert("/etc/passwd".into(), b"root".to_vec());
    assert_eq!(
        inspect_rcapsule(&abs, &host).unwrap_err().code(),
        "portability_path_traversal_detected"
    );

    let mut arm = host.clone();
    arm.arch = "aarch64".into();
    assert_eq!(
        inspect_rcapsule(&recipe, &arm).unwrap_err().code(),
        "portability_incompatible_architecture"
    );

    let mut abi = host.clone();
    abi.abi_version = "rustic-abi-v99".into();
    assert_eq!(
        inspect_rcapsule(&recipe, &abi).unwrap_err().code(),
        "portability_incompatible_abi_version"
    );

    let mut miss = host.clone();
    miss.available_dependencies.remove("vendor-synth-sdk");
    assert_eq!(
        inspect_rcapsule(&recipe, &miss).unwrap_err().code(),
        "portability_unavailable_dependency"
    );

    let mut corrupt = recipe.clone();
    corrupt
        .entries
        .get_mut("project/src/main.rs")
        .unwrap()
        .push(b'!');
    assert_eq!(
        inspect_rcapsule(&corrupt, &host).unwrap_err().code(),
        "portability_digest_mismatch"
    );

    let mut target_fs = fresh_fs(256);
    let bad = RcapsuleStageOptions {
        attempted_source_grants: vec!["grant-1".into()],
        interrupt_after_entries: None,
    };
    let err = stage_rcapsule_into_workspace(
        &mut target_fs,
        "/workspaces/refused",
        &recipe,
        &host,
        &bad,
        50,
    )
    .unwrap_err();
    assert_eq!(err, PortabilityError::SourceGrantsForbidden);
    assert!(target_fs.lstat(live("/workspaces/refused")).is_err());
}

#[test]
fn rcapsule_interrupted_import_cleanup_preserves_existing_user_files() {
    let (source_fs, source) = build_rcapsule_fixture();
    let (bundle, _) = pack_rcapsule(
        &source_fs,
        &source,
        CapsulePackOptions::complete_offline_bundle(),
    )
    .unwrap();

    let mut host = TargetHostProfile::x86_64_default();
    host.available_dependencies
        .insert("vendor-synth-sdk".into(), "2.0.0".into());

    let mut target_fs = fresh_fs(256);
    write_fs(
        &mut target_fs,
        "/home/bob/notes.md",
        b"Bob's existing notes\n",
        1,
    );
    write_fs(&mut target_fs, "/home/bob/budget.csv", b"2026-12,1200\n", 2);
    target_fs.sync().unwrap();
    let bob_before = compute_fs_snapshot_digest(&target_fs, "/home/bob").unwrap();

    let intr = RcapsuleStageOptions {
        attempted_source_grants: Vec::new(),
        interrupt_after_entries: Some(1),
    };
    let err = stage_rcapsule_into_workspace(
        &mut target_fs,
        "/workspaces/part",
        &bundle,
        &host,
        &intr,
        10,
    )
    .unwrap_err();
    assert_eq!(err.code(), "portability_export_interrupted");
    assert!(target_fs.lstat(live("/workspaces/part")).is_err() && target_fs.fsck().is_ok());
    assert_eq!(
        bob_before,
        compute_fs_snapshot_digest(&target_fs, "/home/bob").unwrap()
    );

    let opts = RcapsuleStageOptions::default();
    let clobber =
        stage_rcapsule_into_workspace(&mut target_fs, "/home/bob", &bundle, &host, &opts, 20)
            .unwrap_err();
    assert_eq!(clobber.code(), "portability_forbidden_path");
    assert_eq!(
        bob_before,
        compute_fs_snapshot_digest(&target_fs, "/home/bob").unwrap()
    );
}
