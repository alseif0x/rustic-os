// SPDX-License-Identifier: Apache-2.0
//! `#353` 2PC Revision-Aware Causal Journal integration tests.

use rustic_context_srv::{
    AttestationKind, CAUSAL_JOURNAL_SCHEMA_VERSION, CallerAuthView, CausalJournal, CausalRelation,
    CommitPhase, EffectClass, JournalActionKind, JournalError, JournalQuery, PrepareOutcome,
    derive_unique_object_id, parse_journal, serialize_journal,
};

use super::support::{MemoryFsOracle, prep, prep_2pc, rev, s};

#[test]
fn journal_opt_in_overhead_object_identity_and_fail_closed_exclusions() {
    let mut j = CausalJournal::new(false);
    let obj_a1 = derive_unique_object_id("ws-alpha", "/work/app/deps.toml", 42, 1);
    let p_off = prep(
        "ws-alpha",
        &obj_a1,
        "/work/app/deps.toml",
        JournalActionKind::DependencySelection,
        10,
    );
    assert_eq!(
        j.prepare_op(p_off).unwrap(),
        PrepareOutcome::CaptureDisabled
    );
    let m_off = j.metrics();
    assert_eq!(
        (
            m_off.bytes_written,
            m_off.op_count,
            m_off.memory_estimate_bytes,
            m_off.skipped_when_disabled
        ),
        (0, 0, 0, 1)
    );

    // Unique object_id across workspaces and across delete+recreate replacements at same path.
    let obj_b1 = derive_unique_object_id("ws-beta", "/work/app/deps.toml", 42, 1);
    let obj_a2 = derive_unique_object_id("ws-alpha", "/work/app/deps.toml", 42, 2);
    assert!(obj_a1 != obj_b1 && obj_a1 != obj_a2);

    j.set_capture_enabled(true);
    let kinds = [
        (
            JournalActionKind::DependencySelection,
            "/work/app/deps.toml",
            EffectClass::ScopedSnapshotRestore,
        ),
        (
            JournalActionKind::DocumentEdit,
            "/work/app/README.md",
            EffectClass::DirectInverse,
        ),
        (
            JournalActionKind::ArtifactGeneration,
            "/work/app/dist/bundle.txt",
            EffectClass::DeterministicReplay,
        ),
        (
            JournalActionKind::Rename,
            "/work/app/docs/guide.md",
            EffectClass::DirectInverse,
        ),
        (
            JournalActionKind::Deletion,
            "/work/app/tmp/old.txt",
            EffectClass::Irreversible,
        ),
    ];
    for (idx, (kind, path, effect)) in kinds.into_iter().enumerate() {
        let oid = derive_unique_object_id("ws-alpha", path, 100 + idx as u64, 1);
        let mut r = prep("ws-alpha", &oid, path, kind, 20 + idx as u64);
        r.effect_class = effect;
        if kind == JournalActionKind::Rename {
            r.old_path = Some(s("/work/app/docs/draft.md"));
        }
        let op_id = j.prepare_op(r).unwrap().op_id().unwrap();
        let out = (kind != JournalActionKind::Deletion).then(|| rev(&oid, path, 1, "sha-ok"));
        j.commit_op(
            op_id,
            out,
            Some(format!("rcpt-{op_id}")),
            Some(s("ci")),
            30 + idx as u64,
        )
        .unwrap();
    }
    let m_on = j.metrics();
    assert_eq!(m_on.op_count, 5);
    assert!(m_on.bytes_written > m_off.bytes_written && m_on.memory_estimate_bytes > 0);

    // Fail-closed exclusions: /vault, secret tokens, coarse tiers, oversized payload notes.
    assert_eq!(
        j.prepare_op(prep(
            "ws-alpha",
            "o1",
            "/vault/k.pem",
            JournalActionKind::DocumentEdit,
            40
        )),
        Err(JournalError::ExcludedOrSecretForbidden)
    );
    let mut bad = prep(
        "ws-alpha",
        "o2",
        "/work/app/a.txt",
        JournalActionKind::DocumentEdit,
        41,
    );
    bad.note = Some(s("token=secret123"));
    assert_eq!(
        j.prepare_op(bad.clone()),
        Err(JournalError::ExcludedOrSecretForbidden)
    );
    bad.note = Some("X".repeat(300));
    assert_eq!(j.prepare_op(bad.clone()), Err(JournalError::InvalidField));
    bad.note = None;
    bad.actor = s("high");
    assert_eq!(j.prepare_op(bad), Err(JournalError::CoarseTierForbidden));
}

#[test]
fn journal_2pc_idempotency_crash_reconciliation_and_conservative_causality() {
    let mut j = CausalJournal::new(true);
    let mut fs = MemoryFsOracle::default();

    let o_deps = derive_unique_object_id("ws-1", "/work/p/deps.toml", 10, 1);
    let o_rd = derive_unique_object_id("ws-1", "/work/p/README.md", 11, 1);
    let o_bun = derive_unique_object_id("ws-1", "/work/p/dist/bundle.txt", 12, 1);
    let o_pre = derive_unique_object_id("ws-1", "/work/p/pre.txt", 13, 1);
    let o_post = derive_unique_object_id("ws-1", "/work/p/post.txt", 14, 1);
    let o_amb = derive_unique_object_id("ws-1", "/work/p/ambig.txt", 15, 1);

    // op1 with idempotent prepare & commit retry deduplication.
    let mut p1 = prep(
        "ws-1",
        &o_deps,
        "/work/p/deps.toml",
        JournalActionKind::DependencySelection,
        100,
    );
    p1.idempotency_key = Some(s("idem-deps-1"));
    let op1 = j.prepare_op(p1.clone()).unwrap().op_id().unwrap();
    assert_eq!(
        j.prepare_op(p1).unwrap(),
        PrepareOutcome::Prepared {
            op_id: op1,
            deduplicated: true
        }
    );
    let deps_r1 = rev(&o_deps, "/work/p/deps.toml", 1, "sha-deps-1");
    assert!(
        !j.commit_op(op1, Some(deps_r1.clone()), None, None, 101)
            .unwrap()
            .already_committed
    );
    assert!(
        j.commit_op(op1, Some(deps_r1.clone()), None, None, 102)
            .unwrap()
            .already_committed
    );
    fs.put("ws-1", "/work/p/deps.toml", &o_deps, 1, "sha-deps-1");

    // Sibling op2 in same mission (chronological only) & downstream op3 reading deps.toml@rev1.
    let op2 = j
        .prepare_op(prep(
            "ws-1",
            &o_rd,
            "/work/p/README.md",
            JournalActionKind::DocumentEdit,
            110,
        ))
        .unwrap()
        .op_id()
        .unwrap();
    j.commit_op(
        op2,
        Some(rev(&o_rd, "/work/p/README.md", 1, "sha-rd-1")),
        None,
        None,
        111,
    )
    .unwrap();
    fs.put("ws-1", "/work/p/README.md", &o_rd, 1, "sha-rd-1");

    let mut p3 = prep(
        "ws-1",
        &o_bun,
        "/work/p/dist/bundle.txt",
        JournalActionKind::ArtifactGeneration,
        120,
    );
    p3.input_revisions = vec![deps_r1.clone()];
    p3.effect_class = EffectClass::DeterministicReplay;
    let op3 = j.prepare_op(p3).unwrap().op_id().unwrap();
    j.commit_op(
        op3,
        Some(rev(&o_bun, "/work/p/dist/bundle.txt", 1, "sha-bun-1")),
        None,
        None,
        121,
    )
    .unwrap();
    fs.put("ws-1", "/work/p/dist/bundle.txt", &o_bun, 1, "sha-bun-1");

    assert_eq!(
        j.causal_dependence(op1, op2),
        CausalRelation::ChronologicalOnly
    );
    assert_eq!(
        j.causal_dependence(op1, op3),
        CausalRelation::DataFlow {
            via: deps_r1,
            attestation: AttestationKind::AuthoritativeBoundary
        }
    );

    // 2PC crash matrix: pre-FS (Aborted), post-FS (Committed), ambiguous (Uncertain + Gap), OOB drift.
    fs.put("ws-1", "/work/p/pre.txt", &o_pre, 1, "sha-pre-1");
    let op_pre = prep_2pc(
        &mut j,
        &o_pre,
        "/work/p/pre.txt",
        Some((1, "sha-pre-1")),
        Some((2, "sha-pre-2")),
        JournalActionKind::DocumentEdit,
        130,
    );
    fs.put("ws-1", "/work/p/post.txt", &o_post, 2, "sha-post-2");
    let op_post = prep_2pc(
        &mut j,
        &o_post,
        "/work/p/post.txt",
        Some((1, "sha-post-1")),
        Some((2, "sha-post-2")),
        JournalActionKind::DocumentEdit,
        131,
    );
    fs.put("ws-1", "/work/p/ambig.txt", &o_amb, 9, "sha-mystery-9");
    let op_amb = prep_2pc(
        &mut j,
        &o_amb,
        "/work/p/ambig.txt",
        Some((1, "sha-amb-1")),
        Some((2, "sha-amb-2")),
        JournalActionKind::DocumentEdit,
        132,
    );
    fs.put("ws-1", "/work/p/README.md", &o_rd, 2, "sha-oob-2");

    let wire = serialize_journal(&j);
    assert!(wire.starts_with(&format!("schema_version={CAUSAL_JOURNAL_SCHEMA_VERSION}")));
    let mut rebooted = parse_journal(&wire).unwrap();
    assert_eq!(rebooted, j);

    let rep = rebooted.reconcile_on_startup(&fs, 200);
    assert_eq!(
        (
            rep.aborted_ops,
            rep.finalized_committed_ops,
            rep.marked_uncertain_ops
        ),
        (vec![op_pre], vec![op_post], vec![op_amb])
    );
    assert!(rep.recorded_gap_ids.len() >= 2 && rep.recorded_uninstrumented_ids.len() >= 2);
    assert_eq!(
        rebooted.get_operation(op_pre).unwrap().commit_phase,
        CommitPhase::Aborted
    );
    assert_eq!(
        rebooted.get_operation(op_post).unwrap().commit_phase,
        CommitPhase::Committed
    );
    assert_eq!(
        rebooted.get_operation(op_amb).unwrap().commit_phase,
        CommitPhase::Uncertain
    );
    // Unrecorded gap blocks claiming independence for README.md!
    assert!(matches!(
        rebooted.causal_dependence(op1, op2),
        CausalRelation::UnknownDueToGap { .. }
    ));

    // Re-running startup reconciliation is idempotent; deletion reconciliation finalizes cleanly.
    let rep2 = rebooted.reconcile_on_startup(&fs, 201);
    assert!(rep2.aborted_ops.is_empty() && rep2.recorded_uninstrumented_ids.is_empty());

    let o_del = derive_unique_object_id("ws-1", "/work/p/gone.txt", 16, 1);
    fs.put("ws-1", "/work/p/gone.txt", &o_del, 1, "sha-gone-1");
    let op_del = prep_2pc(
        &mut rebooted,
        &o_del,
        "/work/p/gone.txt",
        Some((1, "sha-gone-1")),
        None,
        JournalActionKind::Deletion,
        210,
    );
    fs.remove("ws-1", "/work/p/gone.txt");
    assert_eq!(
        rebooted
            .reconcile_on_startup(&fs, 220)
            .finalized_committed_ops,
        vec![op_del]
    );
}

#[test]
fn journal_codec_fail_closed_and_caller_auth_view_isolation() {
    let mut j = CausalJournal::new(true);
    let op_pub = j
        .prepare_op(prep(
            "ws-a",
            "o1",
            "/work/public/n.md",
            JournalActionKind::DocumentEdit,
            10,
        ))
        .unwrap()
        .op_id()
        .unwrap();
    let op_priv = j
        .prepare_op(prep(
            "ws-a",
            "o2",
            "/work/private/p.csv",
            JournalActionKind::DocumentEdit,
            12,
        ))
        .unwrap()
        .op_id()
        .unwrap();
    let op_wsb = j
        .prepare_op(prep(
            "ws-b",
            "o3",
            "/work/public/n.md",
            JournalActionKind::DocumentEdit,
            14,
        ))
        .unwrap()
        .op_id()
        .unwrap();
    for id in [op_pub, op_priv, op_wsb] {
        j.commit_op(id, None, None, None, 15).unwrap();
    }

    let caller = CallerAuthView::scoped("ws-a", vec![s("/work/public")]);
    let vis = j.query_operations(&JournalQuery::default(), &caller);
    assert_eq!(vis.len(), 1);
    assert_eq!(vis[0].op_id, op_pub);

    j.revoke_scope("/work/public").unwrap();
    let rebooted = parse_journal(&serialize_journal(&j)).unwrap();
    assert!(
        rebooted
            .query_operations(&JournalQuery::default(), &caller)
            .is_empty()
    );
    assert_eq!(
        parse_journal("schema_version=rustic-causal-journal-v99\n"),
        Err(JournalError::CodecBadVersion)
    );
    assert_eq!(
        parse_journal(&format!(
            "schema_version={CAUSAL_JOURNAL_SCHEMA_VERSION}\ngrant_id=42\n"
        )),
        Err(JournalError::CodecForbiddenField)
    );
}
