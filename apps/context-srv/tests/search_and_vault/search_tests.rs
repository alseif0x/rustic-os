// SPDX-License-Identifier: Apache-2.0
//! `#256` ACL-enforced faceted, temporal & optional local semantic search integration tests.

use rustic_agent::CallerAuthView;
use rustic_context_srv::search::{
    CLOUD_EMBEDDINGS_ALLOWED, CONTINUOUS_SCREENSHOTS_ALLOWED, ClarificationReason,
    ExcludedTimeWindow, PauseReason, RAW_KEYSTROKES_ALLOWED, SEARCH_INDEX_SCHEMA_VERSION,
    SearchConfig, SearchError, SearchIndex, SearchQuery, SearchResultKind, TestStatus,
    parse_search_store, serialize_search_store,
};

use crate::{doc, s};

#[test]
fn search_two_projects_similar_titles_time_bounded_verified_and_clarification() {
    let mut index = SearchIndex::new();
    let docs = [
        doc(
            "alpha-r1",
            "dev",
            "proj-alpha",
            "editor",
            "/work/proj-alpha/plan.md",
            "Release Plan",
            "rev-a1",
            TestStatus::VerifiedFail,
            1_700_000_100,
            "Storage migration draft failed smoke",
            "receipt:101",
        ),
        doc(
            "alpha-r2",
            "dev",
            "proj-alpha",
            "editor",
            "/work/proj-alpha/plan.md",
            "Release Plan",
            "rev-a2",
            TestStatus::VerifiedPass,
            1_700_000_500,
            "Storage migration passed full integration checklist",
            "receipt:102",
        ),
        doc(
            "alpha-old",
            "dev",
            "proj-alpha",
            "editor",
            "/work/proj-alpha/plan-old.md",
            "Release Plan",
            "rev-a0",
            TestStatus::VerifiedPass,
            1_699_000_000,
            "Old storage migration outside window",
            "receipt:100",
        ),
        doc(
            "beta-r1",
            "dev",
            "proj-beta",
            "editor",
            "/work/proj-beta/plan.md",
            "Release Plan",
            "rev-b1",
            TestStatus::VerifiedPass,
            1_700_000_550,
            "Storage migration beta branch verified checklist",
            "receipt:201",
        ),
    ];
    for d in docs {
        index.index_document(d).unwrap();
    }

    let both = CallerAuthView::scoped("dev", vec![s("/work/proj-alpha"), s("/work/proj-beta")]);
    let q_amb = SearchQuery {
        text: Some(s("release plan storage")),
        verified_only: true,
        time_start_secs: Some(1_700_000_000),
        time_end_secs: Some(1_700_001_000),
        ambiguous_date_hint: Some(s("last Tuesday")),
        ..SearchQuery::default()
    };
    let resp = index.query(&q_amb, &both).unwrap();
    assert_eq!(resp.visible_match_count, 2);
    assert!(
        resp.hits
            .iter()
            .all(|h| h.result_kind == SearchResultKind::ConfirmedExact)
    );
    assert!(
        resp.hits
            .iter()
            .all(|h| h.verified_test_status == TestStatus::VerifiedPass)
    );

    let clar = resp
        .clarification_needed
        .as_ref()
        .expect("clarification required");
    assert_eq!(
        clar.reason,
        ClarificationReason::AmbiguousDateAndDuplicateTitles
    );
    assert_eq!(
        clar.candidate_projects,
        vec![s("proj-alpha"), s("proj-beta")]
    );
    assert!(clar.prompt.contains("last Tuesday") && clar.prompt.contains("proj-alpha"));

    let q_exact = SearchQuery {
        text: Some(s("release plan storage")),
        project_id: Some(s("proj-alpha")),
        verified_only: true,
        time_start_secs: Some(1_700_000_000),
        time_end_secs: Some(1_700_001_000),
        ..SearchQuery::default()
    };
    let exact = index.query(&q_exact, &both).unwrap();
    assert_eq!(exact.hits.len(), 1);
    assert_eq!(exact.hits[0].revision, "rev-a2");
    assert_eq!(exact.hits[0].provenance_ref, "receipt:102");
    assert!(exact.clarification_needed.is_none());

    // Caller restricted to proj-alpha never learns proj-beta exists via clarification prompt.
    let alpha_only = CallerAuthView::scoped("dev", vec![s("/work/proj-alpha")]);
    let r = index.query(&q_amb, &alpha_only).unwrap();
    assert_eq!(r.visible_match_count, 1);
    let rc = r.clarification_needed.unwrap();
    assert_eq!(rc.reason, ClarificationReason::AmbiguousDateHint);
    assert!(rc.candidate_projects.is_empty() && !rc.prompt.contains("proj-beta"));
}

#[test]
fn search_source_revocation_zero_leakage_across_accounts() {
    let mut index = SearchIndex::new();
    index
        .index_document(doc(
            "alice-pub",
            "alice",
            "open",
            "editor",
            "/work/public/notes.md",
            "Public Notes",
            "r1",
            TestStatus::VerifiedPass,
            1_700_100_000,
            "Kernel IPC overview",
            "ref:10",
        ))
        .unwrap();
    index
        .index_document(doc(
            "alice-conf",
            "alice",
            "secret",
            "editor",
            "/work/confidential/zephyr.md",
            "Zephyr Merger Dossier",
            "r9",
            TestStatus::VerifiedPass,
            1_700_100_100,
            "Confidential zephyr valuation numbers",
            "ref:99",
        ))
        .unwrap();

    let alice = CallerAuthView::scoped("alice", vec![s("/work/public"), s("/work/confidential")]);
    let bob = CallerAuthView::scoped("bob", vec![s("/work/public"), s("/work/confidential")]);
    let q = SearchQuery {
        text: Some(s("zephyr")),
        enable_local_semantic_ranking: true,
        ..SearchQuery::default()
    };

    // Cross-account isolation: bob sees zero titles, snippets, counts, summaries, or autocomplete.
    let bob_r = index.query(&q, &bob).unwrap();
    assert_eq!(bob_r.visible_match_count, 0);
    assert!(bob_r.hits.is_empty() && index.autocomplete("zeph", &bob, 10).is_empty());
    assert!(
        index.derived_summary("alice-conf", &bob).is_none()
            && index.suggestions(&bob, 10).is_empty()
    );
    assert_eq!(index.visible_doc_count(&bob), 0);

    assert_eq!(index.visible_doc_count(&alice), 2);
    assert!(!index.autocomplete("zeph", &alice, 10).is_empty());

    // Source revocation immediately scrubs derived summaries, suggestions, and autocomplete.
    let rep = index.revoke_source("/work/confidential").unwrap();
    assert_eq!(
        (
            rep.removed_docs,
            rep.scrubbed_summaries,
            rep.scrubbed_suggestions
        ),
        (1, 1, 1)
    );
    assert!(rep.scrubbed_autocomplete_entries >= 1);

    let after = index.query(&q, &alice).unwrap();
    assert_eq!(after.visible_match_count, 0);
    assert!(index.autocomplete("zeph", &alice, 10).is_empty());
    assert!(index.derived_summary("alice-conf", &alice).is_none());
    assert!(
        index
            .suggestions(&alice, 10)
            .iter()
            .all(|sg| !sg.label.contains("Zephyr"))
    );
    assert_eq!(index.visible_doc_count(&alice), 1);

    let err = index
        .index_document(doc(
            "new-conf",
            "alice",
            "secret",
            "editor",
            "/work/confidential/x.md",
            "X",
            "r10",
            TestStatus::Unverified,
            1_700_100_200,
            "Denied",
            "ref:100",
        ))
        .unwrap_err();
    assert_eq!(err, SearchError::SourceRevoked);
}

#[test]
fn search_forget_serialize_reboot_and_rebuild_clean() {
    let mut index = SearchIndex::new();
    index
        .index_document(doc(
            "keep-1",
            "alice",
            "core",
            "editor",
            "/work/core/boot.md",
            "Boot Sequence",
            "r4",
            TestStatus::VerifiedPass,
            1_700_200_000,
            "UEFI handover to microkernel",
            "ref:41",
        ))
        .unwrap();
    index
        .index_document(doc(
            "forget-me",
            "alice",
            "core",
            "editor",
            "/work/core/cobalt.md",
            "Cobalt Ephemeral Draft",
            "r5",
            TestStatus::Unverified,
            1_700_200_100,
            "Unique cobaltdraft snippet",
            "ref:42",
        ))
        .unwrap();

    let alice = CallerAuthView::scoped("alice", vec![s("/work/core")]);
    assert!(!index.autocomplete("cobalt", &alice, 10).is_empty());
    assert!(index.forget_item("forget-me").unwrap());
    assert!(index.autocomplete("cobalt", &alice, 10).is_empty());

    let raw = serialize_search_store(&index);
    assert!(raw.starts_with(&format!("schema_version={SEARCH_INDEX_SCHEMA_VERSION}\n")));
    assert!(!raw.contains("Cobalt") && !raw.contains("cobaltdraft") && !raw.contains("cobalt.md"));

    // Simulate reboot + explicit index rebuild.
    let mut rebooted = parse_search_store(&raw).unwrap();
    rebooted.rebuild_index();
    assert_eq!(rebooted.visible_doc_count(&alice), 1);
    assert!(rebooted.autocomplete("cobalt", &alice, 10).is_empty());
    assert!(rebooted.derived_summary("forget-me", &alice).is_none());
    let boot = rebooted
        .query(
            &SearchQuery {
                text: Some(s("microkernel")),
                ..SearchQuery::default()
            },
            &alice,
        )
        .unwrap();
    assert_eq!(boot.hits.len(), 1);
    assert_eq!(boot.hits[0].doc_id, "keep-1");

    let err = rebooted
        .index_document(doc(
            "forget-me",
            "alice",
            "core",
            "editor",
            "/work/core/cobalt.md",
            "Back",
            "r6",
            TestStatus::Unverified,
            1_700_200_200,
            "Blocked",
            "ref:43",
        ))
        .unwrap_err();
    assert_eq!(err, SearchError::ItemForgotten);

    assert_eq!(
        parse_search_store("schema_version=bad-v99\n").unwrap_err(),
        SearchError::BadSchemaVersion
    );
    let tampered = format!(
        "{raw}[doc]\ndoc_id=e\nspace_id=alice\nproject_id=p\napp_id=a\npath=/vault/k\ntitle=K\nrevision=r1\nverified_test_status=unverified\ntimestamp_secs=1\ntz_offset_mins=0\nexcerpt_text=x\nprovenance_ref=r\n"
    );
    assert_eq!(
        parse_search_store(&tampered).unwrap_err(),
        SearchError::HardExcludedPath
    );
}

#[test]
fn search_exclusions_structural_guards_quotas_and_pause_low_battery_input() {
    const {
        assert!(
            !CONTINUOUS_SCREENSHOTS_ALLOWED && !RAW_KEYSTROKES_ALLOWED && !CLOUD_EMBEDDINGS_ALLOWED
        );
    }

    let cfg = SearchConfig {
        max_index_bytes: 1_500,
        max_docs: 2,
        excluded_folders: vec![s("/work/scratch")],
        excluded_apps: vec![s("private-diary")],
        excluded_time_windows: vec![ExcludedTimeWindow {
            start_secs: 5_000,
            end_secs: 6_000,
        }],
        synthetic_secret_markers: vec![s("CANARY_TOKEN_99")],
    };
    let mut index = SearchIndex::with_config(cfg).unwrap();

    let bad_cases = [
        (
            doc(
                "d1",
                "alice",
                "p1",
                "editor",
                "/vault/keys.txt",
                "V",
                "r1",
                TestStatus::Unverified,
                100,
                "text",
                "ref:1",
            ),
            SearchError::HardExcludedPath,
        ),
        (
            doc(
                "d2",
                "alice",
                "p1",
                "editor",
                "/work/p/n.md",
                "N",
                "r1",
                TestStatus::Unverified,
                100,
                "leaked sk-live-123456",
                "ref:2",
            ),
            SearchError::SensitiveMarkerRejected,
        ),
        (
            doc(
                "d3",
                "alice",
                "p1",
                "editor",
                "/work/p/n.md",
                "N",
                "r1",
                TestStatus::Unverified,
                100,
                "contains CANARY_TOKEN_99",
                "ref:3",
            ),
            SearchError::SensitiveMarkerRejected,
        ),
        (
            doc(
                "d4",
                "alice",
                "p1",
                "screenshot-daemon",
                "/work/p/f.png",
                "F",
                "r1",
                TestStatus::Unverified,
                100,
                "capture",
                "ref:4",
            ),
            SearchError::ForbiddenCaptureSource,
        ),
        (
            doc(
                "d5",
                "alice",
                "p1",
                "editor",
                "/work/p/d.md",
                "D",
                "r1",
                TestStatus::Unverified,
                100,
                "text",
                "cloud-embedding:v3",
            ),
            SearchError::ForbiddenCaptureSource,
        ),
        (
            doc(
                "d6",
                "high",
                "p1",
                "editor",
                "/work/p/d.md",
                "D",
                "r1",
                TestStatus::Unverified,
                100,
                "text",
                "ref:6",
            ),
            SearchError::CoarseTierForbidden,
        ),
        (
            doc(
                "u1",
                "alice",
                "p1",
                "editor",
                "/work/scratch/t.md",
                "T",
                "r1",
                TestStatus::Unverified,
                100,
                "scratch",
                "ref:u1",
            ),
            SearchError::UserExcluded,
        ),
        (
            doc(
                "u2",
                "alice",
                "p1",
                "private-diary",
                "/work/p/e.md",
                "E",
                "r1",
                TestStatus::Unverified,
                100,
                "diary",
                "ref:u2",
            ),
            SearchError::UserExcluded,
        ),
        (
            doc(
                "u3",
                "alice",
                "p1",
                "editor",
                "/work/p/t.md",
                "T",
                "r1",
                TestStatus::Unverified,
                5_500,
                "timed",
                "ref:u3",
            ),
            SearchError::UserExcluded,
        ),
    ];
    for (d, expected) in bad_cases {
        assert_eq!(index.index_document(d).unwrap_err(), expected);
    }

    index
        .index_document(doc(
            "ok1",
            "alice",
            "p1",
            "editor",
            "/work/p/ok1.md",
            "Kernel Guide",
            "r1",
            TestStatus::VerifiedPass,
            100,
            "Valid doc",
            "ref:ok1",
        ))
        .unwrap();

    index.set_paused(true, Some(PauseReason::LowBattery));
    assert!(index.is_paused() && index.metrics().paused_for_power_or_input);
    assert_eq!(
        index
            .index_document(doc(
                "ok2",
                "alice",
                "p1",
                "editor",
                "/work/p/ok2.md",
                "Two",
                "r2",
                TestStatus::VerifiedPass,
                200,
                "Paused",
                "ref:ok2",
            ))
            .unwrap_err(),
        SearchError::IndexingPaused
    );
    assert_eq!(index.metrics().paused_skips, 1);

    index.set_paused(true, Some(PauseReason::InputContention));
    assert!(index.metrics().paused_for_power_or_input);
    let alice = CallerAuthView::scoped("alice", vec![s("/work/p")]);
    assert_eq!(
        index
            .query(
                &SearchQuery {
                    text: Some(s("kernel")),
                    ..SearchQuery::default()
                },
                &alice,
            )
            .unwrap()
            .hits
            .len(),
        1
    );

    index.set_paused(false, None);
    assert!(!index.metrics().paused_for_power_or_input);
    index
        .index_document(doc(
            "ok2",
            "alice",
            "p1",
            "editor",
            "/work/p/ok2.md",
            "Two",
            "r2",
            TestStatus::VerifiedPass,
            200,
            "After resume",
            "ref:ok2",
        ))
        .unwrap();
    assert_eq!(
        index
            .index_document(doc(
                "ok3",
                "alice",
                "p1",
                "editor",
                "/work/p/ok3.md",
                "Three",
                "r3",
                TestStatus::VerifiedPass,
                300,
                "Over cap",
                "ref:ok3",
            ))
            .unwrap_err(),
        SearchError::QuotaExceeded
    );
}

#[test]
fn search_keyword_vs_local_semantic_ranking_and_metrics_with_acl() {
    let mut index = SearchIndex::new();
    index
        .index_document(doc(
            "auth",
            "alice",
            "fs",
            "editor",
            "/work/fs/mig.md",
            "Storage Migration Guide",
            "r12",
            TestStatus::VerifiedPass,
            1_700_300_000,
            "Deterministic copy-on-write snapshot verification for RusticFS storage",
            "ref:301",
        ))
        .unwrap();
    index
        .index_document(doc(
            "unauth",
            "alice",
            "hidden",
            "editor",
            "/work/hidden/mig.md",
            "Migrating Snapshots Secret",
            "r13",
            TestStatus::VerifiedPass,
            1_700_300_100,
            "Migrating snapshots restricted partition",
            "ref:302",
        ))
        .unwrap();

    let caller = CallerAuthView::scoped("alice", vec![s("/work/fs")]);
    let kw = index
        .query(
            &SearchQuery {
                text: Some(s("migrating snapshots")),
                enable_local_semantic_ranking: false,
                ..SearchQuery::default()
            },
            &caller,
        )
        .unwrap();
    assert!(kw.hits.is_empty() && !kw.semantic_ranking_used);

    let sem = index
        .query(
            &SearchQuery {
                text: Some(s("migrating snapshots")),
                enable_local_semantic_ranking: true,
                ..SearchQuery::default()
            },
            &caller,
        )
        .unwrap();
    assert!(sem.semantic_ranking_used && sem.hits.len() == 1);
    assert_eq!(sem.hits[0].doc_id, "auth");
    assert_eq!(sem.hits[0].result_kind, SearchResultKind::SuggestedSemantic);
    assert!(
        sem.hits[0]
            .match_reason
            .starts_with("local_semantic_ngram_tf(")
    );

    let exact = index
        .query(
            &SearchQuery {
                text: Some(s("storage migration")),
                enable_local_semantic_ranking: true,
                ..SearchQuery::default()
            },
            &caller,
        )
        .unwrap();
    assert_eq!(exact.hits.len(), 1);
    assert_eq!(exact.hits[0].result_kind, SearchResultKind::ConfirmedExact);

    let m = index.metrics();
    assert_eq!((m.keyword_hits, m.semantic_hits, m.doc_count), (1, 1, 2));
    assert!(m.index_bytes > 0 && m.avg_work_units > 0 && sem.work_units >= kw.work_units);
}
