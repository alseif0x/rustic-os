// SPDX-License-Identifier: Apache-2.0
//! `search_rpc` 11-action standalone `RBus` schema validation and RPC dispatcher tests.

use rustic_context_srv::search_rpc::{SearchVaultRuntime, search_and_vault_action_descs};
use rustic_rbus::{RBusError, ServiceDesc, Value};

use crate::{SHA_A, SHA_B, req, s, vs};

#[test]
fn search_rpc_schema_validates_and_dispatches_all_11_actions() {
    let descs = search_and_vault_action_descs();
    assert_eq!(descs.len(), 11);
    let svc = ServiceDesc {
        name: s("context-engine"),
        version: s("1.0.0"),
        description: s("Context search & vault"),
        actions: descs,
    };
    svc.validate().unwrap();
    assert_eq!(ServiceDesc::decode(&svc.encode().unwrap()).unwrap(), svc);

    let mut rt = SearchVaultRuntime::new();
    let scopes = vec![s("/work/proj-a")];

    assert!(
        rt.handle_action(
            "journal_prepare",
            &req("journal_prepare", vec![]),
            "alice",
            &scopes,
            false,
            1
        )
        .is_none()
    );

    // 1. search_index_doc + non-admin space spoofing denial
    let r_spoof = rt
        .handle_action(
            "search_index_doc",
            &req(
                "search_index_doc",
                vec![
                    ("doc_id", vs("s")),
                    ("project_id", vs("p")),
                    ("app_id", vs("a")),
                    ("path", vs("/work/proj-a/x.md")),
                    ("title", vs("X")),
                    ("revision", vs("r1")),
                    ("excerpt_text", vs("x")),
                    ("provenance_ref", vs("r")),
                    ("space_id", vs("other")),
                ],
            ),
            "alice",
            &scopes,
            false,
            10,
        )
        .unwrap();
    assert_eq!(r_spoof.status, Err(RBusError::Denied));

    let r_idx = rt
        .handle_action(
            "search_index_doc",
            &req(
                "search_index_doc",
                vec![
                    ("doc_id", vs("d1")),
                    ("project_id", vs("proj-a")),
                    ("app_id", vs("editor")),
                    ("path", vs("/work/proj-a/spec.md")),
                    ("title", vs("Design Spec")),
                    ("revision", vs("rev-7")),
                    ("verified_test_status", vs("verified_pass")),
                    ("timestamp_secs", Value::U64(1_700_500_000)),
                    ("excerpt_text", vs("Verified RBus dynamic forwarding spec")),
                    ("provenance_ref", vs("receipt:77")),
                ],
            ),
            "alice",
            &scopes,
            false,
            1_700_500_000,
        )
        .unwrap();
    assert_eq!(r_idx.status, Ok(()));

    // 2. search_query (non-admin hides global index_bytes/doc_count)
    let r_q = rt
        .handle_action(
            "search_query",
            &req(
                "search_query",
                vec![
                    ("text", vs("forwarding")),
                    ("verified_only", Value::Bool(true)),
                    ("autocomplete_prefix", vs("forw")),
                ],
            ),
            "alice",
            &scopes,
            false,
            1_700_500_010,
        )
        .unwrap();
    assert_eq!(
        (
            r_q.status,
            r_q.payload
                .get("visible_match_count")
                .and_then(Value::as_u64)
        ),
        (Ok(()), Some(1))
    );
    let m = r_q.payload.get("metrics").unwrap();
    assert!(m.get("index_bytes").is_none() && m.get("doc_count").is_none());

    // 3. search_pause blocks writes on low battery, then resumes
    let r_p = rt
        .handle_action(
            "search_pause",
            &req(
                "search_pause",
                vec![("paused", Value::Bool(true)), ("reason", vs("low_battery"))],
            ),
            "alice",
            &scopes,
            false,
            1_700_500_020,
        )
        .unwrap();
    assert_eq!(
        r_p.payload
            .get("paused_for_power_or_input")
            .and_then(Value::as_bool),
        Some(true)
    );
    let r_blk = rt
        .handle_action(
            "search_index_doc",
            &req(
                "search_index_doc",
                vec![
                    ("doc_id", vs("d2")),
                    ("project_id", vs("proj-a")),
                    ("app_id", vs("editor")),
                    ("path", vs("/work/proj-a/b.md")),
                    ("title", vs("B")),
                    ("revision", vs("r8")),
                    ("excerpt_text", vs("B")),
                    ("provenance_ref", vs("r")),
                ],
            ),
            "alice",
            &scopes,
            false,
            1_700_500_021,
        )
        .unwrap();
    assert_eq!(r_blk.status, Err(RBusError::Unavailable));
    let _ = rt.handle_action(
        "search_pause",
        &req("search_pause", vec![("paused", Value::Bool(false))]),
        "alice",
        &scopes,
        false,
        1_700_500_022,
    );

    // 4-6. search_forget, search_revoke_source, search_rebuild
    assert_eq!(
        rt.handle_action(
            "search_forget",
            &req("search_forget", vec![("doc_id", vs("d1"))]),
            "alice",
            &scopes,
            false,
            30
        )
        .unwrap()
        .status,
        Ok(())
    );
    assert_eq!(
        rt.handle_action(
            "search_revoke_source",
            &req("search_revoke_source", vec![("scope", vs("/work/proj-a"))]),
            "alice",
            &scopes,
            false,
            31
        )
        .unwrap()
        .status,
        Ok(())
    );
    assert_eq!(
        rt.handle_action(
            "search_rebuild",
            &req("search_rebuild", vec![]),
            "alice",
            &scopes,
            false,
            32
        )
        .unwrap()
        .payload
        .get("rebuilt")
        .and_then(Value::as_bool),
        Some(true)
    );

    // 7. vault_install_collection (rejects Proprietary + installs two editions)
    let r_bad = rt
        .handle_action(
            "vault_install_collection",
            &req(
                "vault_install_collection",
                vec![
                    ("collection_id", vs("c")),
                    ("title", vs("C")),
                    ("origin", vs("o")),
                    ("license", vs("Proprietary")),
                    ("author", vs("a")),
                    ("language", vs("en")),
                    ("edition", vs("1")),
                    ("retrieval_date", vs("2026-12-28")),
                    ("integrity_sha256_hex", vs(SHA_A)),
                ],
            ),
            "alice",
            &scopes,
            false,
            40,
        )
        .unwrap();
    assert_eq!(r_bad.status, Err(RBusError::Invalid));

    for (ed, sha, body, rev) in [
        ("v1", SHA_A, "RBus wire v1 framing.", "r1"),
        ("v2", SHA_B, "RBus wire v2 framing.", "r2"),
    ] {
        let r = rt
            .handle_action(
                "vault_install_collection",
                &req(
                    "vault_install_collection",
                    vec![
                        ("collection_id", vs("rbus-spec")),
                        ("title", vs("RBus Spec")),
                        ("origin", vs("docs")),
                        ("license", vs("Apache-2.0")),
                        ("author", vs("RusticOS")),
                        ("language", vs("en")),
                        ("edition", vs(ed)),
                        ("retrieval_date", vs("2026-12-28")),
                        ("integrity_sha256_hex", vs(sha)),
                        ("section_anchor", vs("#framing")),
                        ("passage_title", vs("Framing")),
                        ("passage_body", vs(body)),
                        ("revision_id", vs(rev)),
                    ],
                ),
                "alice",
                &scopes,
                false,
                41,
            )
            .unwrap();
        assert_eq!(r.status, Ok(()));
    }

    // 8-11. vault_query, vault_compare_editions, vault_remove_edition, vault_revoke_collection
    let r_vq = rt
        .handle_action(
            "vault_query",
            &req("vault_query", vec![("text", vs("wire framing"))]),
            "alice",
            &scopes,
            false,
            45,
        )
        .unwrap();
    assert_eq!(
        (
            r_vq.status,
            r_vq.payload
                .get("visible_match_count")
                .and_then(Value::as_u64),
            r_vq.payload.get("network_calls").and_then(Value::as_u64),
            r_vq.payload.get("model_calls").and_then(Value::as_u64)
        ),
        (Ok(()), Some(2), Some(0), Some(0))
    );

    let r_cmp = rt
        .handle_action(
            "vault_compare_editions",
            &req(
                "vault_compare_editions",
                vec![
                    ("collection_id", vs("rbus-spec")),
                    ("edition_a", vs("v1")),
                    ("edition_b", vs("v2")),
                ],
            ),
            "alice",
            &scopes,
            false,
            46,
        )
        .unwrap();
    assert_eq!(
        r_cmp
            .payload
            .get("changed_passages")
            .and_then(Value::as_list)
            .map(|l| l.len()),
        Some(1)
    );

    let r_rem = rt
        .handle_action(
            "vault_remove_edition",
            &req(
                "vault_remove_edition",
                vec![("collection_id", vs("rbus-spec")), ("edition", vs("v1"))],
            ),
            "alice",
            &scopes,
            false,
            47,
        )
        .unwrap();
    assert_eq!(
        r_rem.payload.get("status").and_then(Value::as_str),
        Some("stale_removed")
    );

    let r_rev = rt
        .handle_action(
            "vault_revoke_collection",
            &req(
                "vault_revoke_collection",
                vec![("collection_id", vs("rbus-spec"))],
            ),
            "alice",
            &scopes,
            false,
            48,
        )
        .unwrap();
    assert_eq!(
        r_rev
            .payload
            .get("removed_editions")
            .and_then(Value::as_u64),
        Some(1)
    );
}
