// SPDX-License-Identifier: Apache-2.0
//! Comprehensive acceptance tests for `#267`: OS-Enforced `SpaceId` Isolation, 7 Editable
//! Space Templates, Fail-Closed Mandatory VPN Enforcement, Explicit Cross-Space Transfer with
//! Preview, and Deterministic Disposable Guest Reboot Cleanup.

use rustic_agent::{
    AppearanceProfile, BackgroundTaskPolicy, BoundaryLayer, DEFAULT_SPACE_ID,
    FORENSIC_ERASURE_CLAIMED, GpuPriority, IoPriority, MAX_TRANSFER_BYTES, MAX_TRANSFER_TTL_TICKS,
    NETWORK_ANONYMITY_CLAIMED, NewTransferParams, OsBoundaryMatrix, ResourceProfile, SPACES_SCHEMA,
    SYSTEM_AUDIT_RECORDS_PRESERVED, SpaceError, SpaceId, SpaceLifecycleState, SpaceRegistry,
    SpaceTemplate, SpaceTemplatePatch, SpaceWorkState, TransferItemKind, TransferStatus, VpnPolicy,
    VpnState, WorkspaceOwner,
};
use rustic_rbus::{ActionMask, AuditEntry, AuditMeta, AuditOutcome, SubjectId};

#[allow(clippy::too_many_arguments)]
fn tx_params(
    src: SpaceId,
    dst: SpaceId,
    by: WorkspaceOwner,
    kind: TransferItemKind,
    label: &str,
    sref: &str,
    dref: &str,
    payload: Vec<u8>,
    now: u64,
    exp: u64,
) -> NewTransferParams {
    NewTransferParams {
        source_space: src,
        destination_space: dst,
        requested_by: by,
        item_kind: kind,
        label: String::from(label),
        source_ref: String::from(sref),
        destination_ref: String::from(dref),
        payload,
        now_tick: now,
        expires_tick: exp,
    }
}

#[allow(clippy::too_many_arguments)]
fn audit_v2(
    seq: u64,
    tick: u64,
    pid: u64,
    svc: &str,
    act: &str,
    res: &str,
    out: AuditOutcome,
    det: &str,
    sid: SpaceId,
) -> AuditEntry {
    AuditEntry::with_meta(
        seq,
        tick,
        SubjectId::new(1, pid),
        None,
        svc,
        act,
        res,
        out,
        det,
        AuditMeta {
            space_id: sid.raw(),
            ..AuditMeta::default()
        },
    )
}

#[test]
fn boundary_matrix_separates_os_enforced_boundaries_from_visual_layout_honestly() {
    assert_eq!(SPACES_SCHEMA, "rustic-spaces-v1");
    assert_eq!(SpaceId::new(0), Err(SpaceError::InvalidSpaceId));
    let id = SpaceId::new(7).unwrap();
    assert_eq!((id.raw(), id.as_u32()), (7, 7));

    let a = audit_v2(
        1,
        100,
        42,
        "agent",
        "space_switch",
        "space:7",
        AuditOutcome::Allowed,
        "ok",
        id,
    );
    assert_eq!(a.space_id, id.raw());

    let m = OsBoundaryMatrix::canonical();
    assert_eq!(m.schema_version, SPACES_SCHEMA);
    assert!(m.storage_root_enforced && m.secret_handles_enforced && m.app_profiles_enforced);
    assert!(m.recent_files_enforced && m.search_index_enforced && m.agent_memory_enforced);
    assert!(
        m.notifications_enforced
            && m.clipboard_enforced
            && m.grants_enforced
            && m.network_vpn_policy_enforced
    );

    assert!(!m.visual_layout_is_security_boundary);
    assert!(!m.theme_or_wallpaper_is_security_boundary);
    assert!(!m.virtual_desktop_is_security_boundary);

    const {
        assert!(
            !FORENSIC_ERASURE_CLAIMED
                && !NETWORK_ANONYMITY_CLAIMED
                && SYSTEM_AUDIT_RECORDS_PRESERVED
        );
    }
    assert!(
        !m.forensic_erasure_claimed
            && !m.network_anonymity_claimed
            && m.system_audit_records_preserved
    );

    for name in m.os_enforced_boundaries() {
        assert_eq!(m.classify(name), Some(BoundaryLayer::OsEnforced));
    }
    for name in m.visual_presentation_only() {
        assert_eq!(
            m.classify(name),
            Some(BoundaryLayer::VisualPresentationOnly)
        );
    }
    assert_eq!(m.classify("unknown_surface"), None);
}

#[test]
fn same_app_opened_in_personal_and_work_spaces_is_strictly_isolated() {
    let mut reg = SpaceRegistry::new(10);
    let p = DEFAULT_SPACE_ID;
    let w = reg
        .create_space("Work", SpaceTemplate::Work, None, 11)
        .unwrap();
    let hp = WorkspaceOwner::Human { space_id: p };
    let hw = WorkspaceOwner::Human { space_id: w };
    let ap = WorkspaceOwner::Agent {
        space_id: p,
        session_id: 101,
        mission_id: Some(1),
    };
    let aw = WorkspaceOwner::Agent {
        space_id: w,
        session_id: 202,
        mission_id: Some(2),
    };

    let pm = reg
        .open_app_in_space(p, "mail", "alice@personal.example")
        .unwrap()
        .clone();
    let wm = reg
        .open_app_in_space(w, "mail", "alice@acme.corp")
        .unwrap()
        .clone();
    assert_ne!(pm.storage_root, wm.storage_root);
    assert_ne!(pm.profile_dir, wm.profile_dir);
    assert_eq!(
        (pm.storage_root.as_str(), wm.storage_root.as_str()),
        ("/spaces/1/apps/mail/data", "/spaces/2/apps/mail/data")
    );
    assert_eq!(
        (pm.profile_dir.as_str(), wm.profile_dir.as_str()),
        ("/spaces/1/apps/mail/profile", "/spaces/2/apps/mail/profile")
    );

    let pf = reg
        .write_space_file(hp, p, "mail", "inbox/family.txt", b"dinner")
        .unwrap();
    let ps = reg
        .store_secret_handle(hp, p, "mail", "oauth_token", b"personal-secret-123")
        .unwrap();
    reg.index_search_document(
        hp,
        p,
        "mail",
        "dp1",
        "inbox/family.txt",
        "Family Dinner",
        "Sunday recipe",
    )
    .unwrap();
    reg.write_agent_memory(ap, p, "pref", "Personal summaries", 15)
        .unwrap();
    reg.post_notification(hp, p, "mail", "Mom", "See you Sunday!", 16)
        .unwrap();
    reg.set_clipboard_item(hp, p, "mail", "personal-clip", 17)
        .unwrap();
    reg.issue_space_grant(p, 50, "/spaces/1/apps/mail", ActionMask::READ, 10_000, 18)
        .unwrap();

    reg.switch_space(w, 20).unwrap();
    let wf = reg
        .write_space_file(hw, w, "mail", "inbox/q4.txt", b"board deck")
        .unwrap();
    let ws = reg
        .store_secret_handle(hw, w, "mail", "oauth_token", b"corp-secret-999")
        .unwrap();
    reg.index_search_document(
        hw,
        w,
        "mail",
        "dw1",
        "inbox/q4.txt",
        "Q4 Roadmap",
        "Enterprise launch",
    )
    .unwrap();
    reg.write_agent_memory(aw, w, "sprint", "Enterprise release checklist", 25)
        .unwrap();
    reg.post_notification(hw, w, "mail", "VP Eng", "Board review at 3pm", 26)
        .unwrap();
    reg.set_clipboard_item(hw, w, "mail", "work-clip", 27)
        .unwrap();
    reg.issue_space_grant(
        w,
        50,
        "/spaces/2/apps/mail",
        ActionMask::READ | ActionMask::WRITE,
        10_000,
        28,
    )
    .unwrap();

    assert_ne!(ps, ws);
    assert_eq!(reg.recent_files(hp, p, "mail").unwrap(), &[pf]);
    assert_eq!(reg.recent_files(hw, w, "mail").unwrap(), &[wf]);
    assert_eq!(
        reg.resolve_secret_handle(hp, p, "mail", "oauth_token")
            .unwrap()
            .secret_bytes(),
        b"personal-secret-123"
    );
    assert_eq!(
        reg.resolve_secret_handle(hw, w, "mail", "oauth_token")
            .unwrap()
            .secret_bytes(),
        b"corp-secret-999"
    );
    assert_eq!(reg.search_space(hp, p, "enterprise").unwrap().len(), 0);
    assert_eq!(reg.search_space(hp, p, "recipe").unwrap().len(), 1);
    assert_eq!(reg.search_space(hw, w, "recipe").unwrap().len(), 0);
    assert_eq!(reg.search_space(hw, w, "enterprise").unwrap().len(), 1);
    assert_eq!(reg.read_agent_memory(hp, p).unwrap()[0].key, "pref");
    assert_eq!(reg.read_agent_memory(hw, w).unwrap()[0].key, "sprint");
    assert_eq!(reg.list_notifications(hp, p).unwrap()[0].title, "Mom");
    assert_eq!(reg.list_notifications(hw, w).unwrap()[0].title, "VP Eng");
    assert_eq!(
        reg.read_clipboard_items(hp, p).unwrap()[0].content,
        "personal-clip"
    );
    assert_eq!(
        reg.read_clipboard_items(hw, w).unwrap()[0].content,
        "work-clip"
    );
    assert!(
        reg.check_space_grant(hp, p, 50, "/spaces/1/apps/mail/inbox", ActionMask::READ, 30)
            .unwrap()
    );
    assert!(
        !reg.check_space_grant(
            hp,
            p,
            50,
            "/spaces/1/apps/mail/inbox",
            ActionMask::WRITE,
            30
        )
        .unwrap()
    );
    assert!(
        !reg.check_space_grant(hw, w, 50, "/spaces/1/apps/mail/inbox", ActionMask::READ, 30)
            .unwrap()
    );

    // Every cross-space read/write/secret/search/memory/notification/clipboard attempt fails closed.
    assert_eq!(
        reg.read_space_file(hw, p, "mail", "inbox/family.txt"),
        Err(SpaceError::CrossSpaceAccessDenied)
    );
    assert_eq!(
        reg.resolve_secret_handle(hw, p, "mail", "oauth_token"),
        Err(SpaceError::CrossSpaceAccessDenied)
    );
    assert_eq!(
        reg.search_space(hw, p, "recipe"),
        Err(SpaceError::CrossSpaceAccessDenied)
    );
    assert_eq!(
        reg.read_agent_memory(hw, p),
        Err(SpaceError::CrossSpaceAccessDenied)
    );
    assert_eq!(
        reg.list_notifications(hw, p),
        Err(SpaceError::CrossSpaceAccessDenied)
    );
    assert_eq!(
        reg.read_clipboard_items(hw, p),
        Err(SpaceError::CrossSpaceAccessDenied)
    );
    assert_eq!(
        reg.write_space_file(hw, p, "mail", "leak.txt", b"x"),
        Err(SpaceError::CrossSpaceWriteBlocked)
    );

    // Protected /vault paths, traversal, and ADR-0002 coarse tiers fail closed.
    assert_eq!(
        reg.write_space_file(hw, w, "mail", "/vault/keys.dat", b"x"),
        Err(SpaceError::ProtectedPathForbidden)
    );
    assert_eq!(
        reg.write_space_file(hw, w, "mail", "../escape.txt", b"x"),
        Err(SpaceError::InvalidPath)
    );
    assert_eq!(
        reg.create_space("high", SpaceTemplate::Personal, None, 31),
        Err(SpaceError::CoarseTierForbidden)
    );
}

#[test]
fn all_seven_editable_templates_support_customization_and_fail_closed_validation() {
    let mut reg = SpaceRegistry::new(1);
    assert_eq!(reg.templates().len(), 7);
    for tmpl in SpaceTemplate::ALL {
        let cfg = reg.template_config(tmpl);
        assert_eq!(
            cfg.is_disposable,
            matches!(tmpl, SpaceTemplate::Private | SpaceTemplate::Guest)
        );
        assert_eq!(SpaceTemplate::parse(tmpl.as_str()), Some(tmpl));
    }
    assert_eq!(
        reg.template_config(SpaceTemplate::Music)
            .resources
            .io_priority,
        IoPriority::RealtimeAudio
    );
    assert_eq!(
        reg.template_config(SpaceTemplate::Gaming)
            .resources
            .gpu_priority,
        GpuPriority::LowLatency
    );
    assert!(
        reg.template_config(SpaceTemplate::Work)
            .vpn_policy
            .requires_vpn()
    );
    assert!(
        reg.template_config(SpaceTemplate::Private)
            .vpn_policy
            .requires_vpn()
    );

    let bad_vpn = SpaceTemplatePatch {
        vpn_policy: Some(VpnPolicy::MandatoryFailClosed {
            profile_id: String::new(),
        }),
        ..SpaceTemplatePatch::default()
    };
    assert_eq!(
        reg.edit_template(SpaceTemplate::Development, bad_vpn),
        Err(SpaceError::VpnProfileRequired)
    );

    let dev_patch = SpaceTemplatePatch {
        appearance: Some(AppearanceProfile::new(
            "dark", "#10b981", "RUST-DEV", "matrix",
        )),
        resources: Some(ResourceProfile {
            cpu_weight: 200,
            memory_quota_mib: 12_288,
            io_priority: IoPriority::High,
            gpu_priority: GpuPriority::LowLatency,
        }),
        vpn_policy: Some(VpnPolicy::MandatoryFailClosed {
            profile_id: String::from("dev-wg0"),
        }),
        background_tasks: Some(BackgroundTaskPolicy::ThrottleOnSwitch),
        ..SpaceTemplatePatch::default()
    };
    reg.edit_template(SpaceTemplate::Development, dev_patch)
        .unwrap();

    let mut ids = Vec::new();
    for (idx, tmpl) in SpaceTemplate::ALL.iter().enumerate() {
        let id = reg
            .create_space(
                &format!("S-{}-{idx}", tmpl.as_str()),
                *tmpl,
                None,
                10 + idx as u64,
            )
            .unwrap();
        ids.push((id, *tmpl));
    }
    let dev_id = ids
        .iter()
        .find(|(_, t)| *t == SpaceTemplate::Development)
        .unwrap()
        .0;
    let ds = reg.get(dev_id).unwrap();
    assert_eq!(ds.config.appearance.badge_label, "RUST-DEV");
    assert_eq!(ds.config.resources.memory_quota_mib, 12_288);
    assert_eq!(
        ds.config.background_tasks,
        BackgroundTaskPolicy::ThrottleOnSwitch
    );
    assert_eq!(ds.vpn_state, VpnState::Disconnected);

    // Upgrading an existing Personal space to MandatoryFailClosed immediately fails closed.
    let home_vpn = SpaceTemplatePatch {
        vpn_policy: Some(VpnPolicy::MandatoryFailClosed {
            profile_id: String::from("home-vpn"),
        }),
        ..SpaceTemplatePatch::default()
    };
    reg.update_space_config(DEFAULT_SPACE_ID, home_vpn).unwrap();
    assert_eq!(
        reg.get(DEFAULT_SPACE_ID).unwrap().vpn_state,
        VpnState::Disconnected
    );
    assert_eq!(
        reg.authorize_network_egress(
            WorkspaceOwner::Human {
                space_id: DEFAULT_SPACE_ID
            },
            DEFAULT_SPACE_ID,
            "example.org",
            443
        ),
        Err(SpaceError::VpnRequiredTrafficBlocked)
    );
}

#[test]
fn switching_spaces_during_live_agent_work_fences_writes_and_vpn_loss_blocks_all_traffic() {
    let mut reg = SpaceRegistry::new(100);
    let p = DEFAULT_SPACE_ID;
    let vpn = VpnPolicy::MandatoryFailClosed {
        profile_id: String::from("corp-wg0"),
    };
    let w = reg
        .create_space("WorkSecure", SpaceTemplate::Work, Some(vpn), 101)
        .unwrap();
    reg.switch_space(w, 102).unwrap();
    reg.open_app_in_space(w, "code-agent", "work-bot").unwrap();
    reg.open_app_in_space(p, "code-agent", "personal-bot")
        .unwrap();

    let aw = WorkspaceOwner::Agent {
        space_id: w,
        session_id: 42,
        mission_id: Some(9),
    };
    let hw = WorkspaceOwner::Human { space_id: w };
    let wid = reg.start_agent_work(aw, "refactor-service", 105).unwrap();

    // Mandatory VPN starts Disconnected -> ALL outbound traffic blocked fail-closed.
    assert_eq!(
        reg.authorize_network_egress(aw, w, "api.corp.internal", 443),
        Err(SpaceError::VpnRequiredTrafficBlocked)
    );
    assert_eq!(
        reg.authorize_network_egress(hw, w, "api.corp.internal", 443),
        Err(SpaceError::VpnRequiredTrafficBlocked)
    );

    // Connect VPN -> traffic allowed strictly via corp-wg0; live agent writes work in active Work.
    reg.set_vpn_state(w, VpnState::Connected).unwrap();
    let permit = reg
        .authorize_network_egress(aw, w, "api.corp.internal", 443)
        .unwrap();
    assert!(permit.vpn_required && !permit.unencrypted_fallback_used);
    assert_eq!(permit.via_vpn_profile.as_deref(), Some("corp-wg0"));
    reg.write_space_file(aw, w, "code-agent", "draft.rs", b"fn ok() {}")
        .unwrap();

    // Simulate VPN loss (Disconnected & Degraded) -> ZERO unencrypted fallback!
    reg.set_vpn_state(w, VpnState::Disconnected).unwrap();
    assert_eq!(
        reg.authorize_network_egress(aw, w, "api.corp.internal", 443),
        Err(SpaceError::VpnRequiredTrafficBlocked)
    );
    reg.set_vpn_state(w, VpnState::Degraded).unwrap();
    assert_eq!(
        reg.authorize_network_egress(hw, w, "api.corp.internal", 443),
        Err(SpaceError::VpnRequiredTrafficBlocked)
    );
    assert_eq!(reg.get(w).unwrap().blocked_vpn_traffic, 4);

    // Reconnect VPN, then switch space to Personal DURING active agent work!
    reg.set_vpn_state(w, VpnState::Connected).unwrap();
    let sw = reg.switch_space(p, 120).unwrap();
    assert_eq!((sw.previous_space, sw.active_space), (w, p));
    assert_eq!(
        (sw.fenced_work_ids, sw.suspended_agent_sessions),
        (vec![wid], vec![42])
    );
    assert_eq!(sw.previous_state, SpaceLifecycleState::Suspended);
    assert_eq!(
        reg.get(w).unwrap().active_work[0].state,
        SpaceWorkState::FencedSuspended
    );

    // Work agent CANNOT write or send traffic into newly active Personal OR fenced Work!
    assert_eq!(
        reg.write_space_file(aw, p, "code-agent", "leak.rs", b"bad"),
        Err(SpaceError::CrossSpaceWriteBlocked)
    );
    assert_eq!(
        reg.write_space_file(aw, w, "code-agent", "late.rs", b"bad"),
        Err(SpaceError::CrossSpaceWriteBlocked)
    );
    assert_eq!(
        reg.write_agent_memory(aw, p, "leak", "cross", 121),
        Err(SpaceError::CrossSpaceWriteBlocked)
    );
    assert_eq!(
        reg.post_notification(aw, p, "code-agent", "leak", "bad", 122),
        Err(SpaceError::CrossSpaceWriteBlocked)
    );
    assert_eq!(
        reg.authorize_network_egress(aw, p, "attacker.example", 443),
        Err(SpaceError::CrossSpaceTrafficBlocked)
    );
    assert_eq!(
        reg.authorize_network_egress(aw, w, "api.corp.internal", 443),
        Err(SpaceError::CrossSpaceTrafficBlocked)
    );

    let ps = reg.get(p).unwrap();
    assert!(
        ps.storage_files.is_empty() && ps.notifications.is_empty() && ps.agent_memory.is_empty()
    );
    assert!(ps.blocked_cross_space_writes >= 3 && ps.blocked_cross_space_traffic >= 1);

    // Lifecycle: lock blocks switch; unlock, suspend, resume, delete work cleanly.
    reg.lock_space(w, 130).unwrap();
    assert_eq!(reg.switch_space(w, 131), Err(SpaceError::SpaceLocked));
    reg.unlock_space(w, 132).unwrap();
    reg.suspend_space(w, 133).unwrap();
    assert_eq!(reg.get(w).unwrap().state, SpaceLifecycleState::Suspended);
    reg.resume_space(w, 134).unwrap();
    assert_eq!(
        reg.delete_space(p, 135),
        Err(SpaceError::CannotDeleteActiveSpace)
    );
    reg.delete_space(w, 136).unwrap();
    assert_eq!(
        reg.delete_space(p, 137),
        Err(SpaceError::CannotDeleteLastSpace)
    );
}

#[test]
fn explicit_cross_space_transfer_enforces_preview_human_approval_and_expiry() {
    let mut reg = SpaceRegistry::new(200);
    let p = DEFAULT_SPACE_ID;
    let w = reg
        .create_space("Work", SpaceTemplate::Work, None, 201)
        .unwrap();
    let hw = WorkspaceOwner::Human { space_id: w };
    let hp = WorkspaceOwner::Human { space_id: p };
    let aw = WorkspaceOwner::Agent {
        space_id: w,
        session_id: 77,
        mission_id: Some(3),
    };

    assert_eq!(
        reg.propose_transfer(tx_params(
            w,
            w,
            hw,
            TransferItemKind::FileCopy,
            "s",
            "/a",
            "/b",
            b"x".to_vec(),
            210,
            300
        )),
        Err(SpaceError::TransferSameSpace)
    );
    assert_eq!(
        reg.propose_transfer(tx_params(
            w,
            p,
            hw,
            TransferItemKind::FileCopy,
            "t",
            "/a",
            "/b",
            b"x".to_vec(),
            210,
            210 + MAX_TRANSFER_TTL_TICKS + 1
        )),
        Err(SpaceError::TransferInvalidTtl)
    );
    assert_eq!(
        reg.propose_transfer(tx_params(
            w,
            p,
            hw,
            TransferItemKind::FileCopy,
            "h",
            "/a",
            "/b",
            vec![b'a'; MAX_TRANSFER_BYTES + 1],
            210,
            300
        )),
        Err(SpaceError::TransferPayloadTooLarge)
    );
    assert_eq!(
        reg.propose_transfer(tx_params(
            w,
            p,
            hw,
            TransferItemKind::FileCopy,
            "v",
            "/vault/k",
            "/i/k",
            b"x".to_vec(),
            210,
            300
        )),
        Err(SpaceError::ProtectedPathForbidden)
    );

    let payload = b"Expense report Q4: total 1450 EUR".to_vec();
    let (tid, init_prev) = reg
        .propose_transfer(tx_params(
            w,
            p,
            aw,
            TransferItemKind::FileCopy,
            "Q4 Expense",
            "/exports/q4.txt",
            "/imports/q4.txt",
            payload.clone(),
            220,
            500,
        ))
        .unwrap();
    assert_eq!(
        (init_prev.exact_bytes, init_prev.payload_sha256_hex.len()),
        (payload.len(), 64)
    );

    assert_eq!(
        reg.deliver_transfer(tid, 221),
        Err(SpaceError::TransferNotApproved)
    );
    assert_eq!(
        reg.approve_transfer(tid, hp, "alice", &init_prev.payload_sha256_hex, 222),
        Err(SpaceError::TransferPreviewRequired)
    );

    let prev = reg.preview_transfer(tid, 223).unwrap();
    assert_eq!(prev, init_prev);
    assert_eq!(
        reg.approve_transfer(tid, aw, "bot", &prev.payload_sha256_hex, 224),
        Err(SpaceError::HumanApprovalRequired)
    );
    assert_eq!(
        reg.approve_transfer(tid, hp, "alice", "0000", 225),
        Err(SpaceError::TransferDigestMismatch)
    );

    reg.approve_transfer(tid, hp, "alice", &prev.payload_sha256_hex, 226)
        .unwrap();
    let del = reg.deliver_transfer(tid, 227).unwrap();
    assert_eq!(
        (del.exact_bytes, del.approved_by_human.as_str()),
        (payload.len(), "alice")
    );
    assert_eq!(
        reg.get(p)
            .unwrap()
            .storage_files
            .get("/spaces/1/imports/q4.txt")
            .map(Vec::as_slice),
        Some(payload.as_slice())
    );
    assert!(reg.get_transfer(tid).unwrap().payload_bytes().is_empty());
    assert_eq!(
        reg.deliver_transfer(tid, 228),
        Err(SpaceError::TransferAlreadyDecided)
    );

    // Short-lived transfer expires cleanly and wipes payload.
    let (eid, eprev) = reg
        .propose_transfer(tx_params(
            w,
            p,
            hw,
            TransferItemKind::ClipboardSnippet,
            "Tmp",
            "/c/1",
            "/c/1",
            b"temp".to_vec(),
            300,
            350,
        ))
        .unwrap();
    assert_eq!(
        reg.preview_transfer(eid, 350),
        Err(SpaceError::TransferExpired)
    );
    assert_eq!(
        reg.approve_transfer(eid, hp, "alice", &eprev.payload_sha256_hex, 351),
        Err(SpaceError::TransferExpired)
    );
    assert_eq!(
        reg.deliver_transfer(eid, 352),
        Err(SpaceError::TransferExpired)
    );
    assert_eq!(
        reg.get_transfer(eid).unwrap().status,
        TransferStatus::Expired
    );
    assert!(reg.get_transfer(eid).unwrap().payload_bytes().is_empty());

    let (rid, _) = reg
        .propose_transfer(tx_params(
            w,
            p,
            hw,
            TransferItemKind::AppExport,
            "Declined",
            "/e/no",
            "/i/no",
            b"no".to_vec(),
            360,
            460,
        ))
        .unwrap();
    reg.reject_transfer(rid, 365).unwrap();
    assert_eq!(
        reg.deliver_transfer(rid, 366),
        Err(SpaceError::TransferNotApproved)
    );
}

#[test]
fn abrupt_disposable_guest_kill_and_reboot_purges_all_data_and_reports_preserved_audit_v2() {
    let mut reg = SpaceRegistry::new(500);
    let p = DEFAULT_SPACE_ID;
    let g = reg
        .create_space("GuestKiosk", SpaceTemplate::Guest, None, 501)
        .unwrap();
    assert!(reg.get(g).unwrap().config.is_disposable);

    let hp = WorkspaceOwner::Human { space_id: p };
    reg.open_app_in_space(p, "notes", "alice").unwrap();
    reg.write_space_file(hp, p, "notes", "keep.txt", b"persist-me")
        .unwrap();
    reg.issue_space_grant(p, 90, "/spaces/1/apps/notes", ActionMask::READ, 9999, 502)
        .unwrap();

    reg.switch_space(g, 510).unwrap();
    let hg = WorkspaceOwner::Human { space_id: g };
    reg.open_app_in_space(g, "browser", "guest-browser")
        .unwrap();
    reg.open_app_in_space(g, "notes", "guest-notes").unwrap();
    reg.write_space_file(hg, g, "browser", "downloads/pass.pdf", b"PDF-GUEST")
        .unwrap();
    reg.store_secret_handle(hg, g, "browser", "cookie", b"guest-cookie")
        .unwrap();
    reg.index_search_document(
        hg,
        g,
        "notes",
        "g1",
        "scratch.txt",
        "Boarding Pass",
        "Gate B12",
    )
    .unwrap();
    reg.post_notification(hg, g, "browser", "Download", "pass.pdf saved", 515)
        .unwrap();
    reg.set_clipboard_item(hg, g, "browser", "guest-code", 516)
        .unwrap();
    reg.issue_space_grant(
        g,
        120,
        "/spaces/2/apps/browser",
        ActionMask::READ,
        5000,
        517,
    )
    .unwrap();
    reg.start_agent_work(hg, "guest-render", 518).unwrap();
    assert_eq!(
        reg.write_agent_memory(hg, g, "m1", "denied", 519),
        Err(SpaceError::AgentMemoryDisabled)
    );
    let (gtx, _) = reg
        .propose_transfer(tx_params(
            g,
            p,
            hg,
            TransferItemKind::FileCopy,
            "Guest File",
            "/apps/browser/data/pass.pdf",
            "/imports/pass.pdf",
            b"PDF-GUEST".to_vec(),
            520,
            900,
        ))
        .unwrap();

    let audit_log = vec![
        audit_v2(
            10,
            502,
            1,
            "agent",
            "space_create",
            "space:1",
            AuditOutcome::Allowed,
            "personal",
            p,
        ),
        audit_v2(
            11,
            510,
            1,
            "agent",
            "space_switch",
            "space:2",
            AuditOutcome::Allowed,
            "guest_started",
            g,
        ),
        audit_v2(
            12,
            521,
            120,
            "net",
            "https_get",
            "airline.example",
            AuditOutcome::Denied,
            "guest_egress",
            g,
        ),
    ];

    // Abruptly kill Guest session and reboot without clean logout.
    let rep = reg.reconcile_disposable_guest_after_reboot(&audit_log, 1000);
    assert_eq!(reg.get(g), None);
    assert_eq!(reg.active_space_id(), p);
    assert_eq!(
        (rep.schema_version, rep.cleaned_spaces.len()),
        (SPACES_SCHEMA, 1)
    );

    let c = &rep.cleaned_spaces[0];
    assert_eq!(
        (c.space_id, c.space_name.as_str(), c.template),
        (g, "GuestKiosk", SpaceTemplate::Guest)
    );
    assert_eq!(c.purged_storage_root, format!("/spaces/{}", g.raw()));
    assert_eq!(
        (
            c.purged_storage_files,
            c.purged_app_profiles,
            c.purged_secret_handles
        ),
        (1, 2, 1)
    );
    assert_eq!(
        (
            c.purged_recent_files,
            c.purged_search_docs,
            c.purged_notifications,
            c.purged_clipboard_items
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(
        (
            c.revoked_grants,
            c.cancelled_transfers,
            c.aborted_work_items
        ),
        (1, 1, 1)
    );

    assert_eq!(
        reg.get_transfer(gtx).unwrap().status,
        TransferStatus::Cancelled
    );
    assert!(reg.get_transfer(gtx).unwrap().payload_bytes().is_empty());

    // Persistent Personal file survives while ADR-0002 transient grants do NOT revive.
    assert_eq!(
        reg.read_space_file(hp, p, "notes", "keep.txt").unwrap(),
        b"persist-me"
    );
    assert_eq!(rep.revoked_persistent_grants, 1);
    assert!(
        !reg.check_space_grant(hp, p, 90, "/spaces/1/apps/notes", ActionMask::READ, 1001)
            .unwrap()
    );

    // Honest audit preservation: Guest's AuditEntry v2 records explicitly listed, no overclaims!
    assert!(
        !rep.forensic_erasure_claimed
            && !rep.network_anonymity_claimed
            && rep.system_audit_records_preserved
    );
    assert!(rep.honest_limitation_notice.contains("AuditEntry v2"));
    assert_eq!(rep.preserved_system_audit_entries.len(), 2);
    assert_eq!(
        (
            rep.preserved_system_audit_entries[0].seq,
            rep.preserved_system_audit_entries[1].seq
        ),
        (11, 12)
    );
    assert!(
        rep.preserved_system_audit_entries
            .iter()
            .all(|e| e.space_id == g.raw())
    );
}
