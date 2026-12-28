// SPDX-License-Identifier: Apache-2.0
//! Comprehensive integration tests for Wave 2 / M121 Part 2 inside `apps/context-srv`:
//! - `#256` ACL-enforced faceted, temporal & optional deterministic local semantic search
//! - `#347` Offline licensed Personal Knowledge Vault with versioned citations
//! - `search_rpc` 11-action standalone `RBus` schema validation and RPC dispatcher

#[path = "search_and_vault/rpc_tests.rs"]
mod rpc_tests;
#[path = "search_and_vault/search_tests.rs"]
mod search_tests;
#[path = "search_and_vault/vault_tests.rs"]
mod vault_tests;

use rustic_context_srv::knowledge_vault::{CollectionManifest, VaultPassage};
use rustic_context_srv::search::{IndexedDocument, TestStatus};
use rustic_rbus::{CallRequest, Value};

pub(crate) const SHA_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub(crate) const SHA_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
pub(crate) const SHA_C: &str = "3333333333333333333333333333333333333333333333333333333333333333";

pub(crate) fn s(v: &str) -> String {
    String::from(v)
}

pub(crate) fn vs(v: &str) -> Value {
    Value::Str(String::from(v))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn doc(
    id: &str,
    space: &str,
    proj: &str,
    app: &str,
    path: &str,
    title: &str,
    rev: &str,
    status: TestStatus,
    ts: u64,
    excerpt: &str,
    prov: &str,
) -> IndexedDocument {
    IndexedDocument {
        doc_id: s(id),
        space_id: s(space),
        project_id: s(proj),
        app_id: s(app),
        path: s(path),
        title: s(title),
        revision: s(rev),
        verified_test_status: status,
        timestamp_secs: ts,
        tz_offset_mins: -300,
        excerpt_text: s(excerpt),
        terms: Vec::new(),
        provenance_ref: s(prov),
    }
}

pub(crate) fn manifest(
    cid: &str,
    title: &str,
    license: &str,
    ed: &str,
    sha: &str,
    spaces: &[&str],
) -> CollectionManifest {
    CollectionManifest {
        collection_id: s(cid),
        title: s(title),
        origin: format!("offline-bundle:{cid}"),
        license: s(license),
        author: s("RusticOS Docs Collective"),
        language: s("en"),
        edition: s(ed),
        retrieval_date: s("2026-12-28"),
        integrity_sha256_hex: s(sha),
        storage_bytes: 0,
        section_anchors: Vec::new(),
        authorized_spaces: spaces.iter().map(|x| s(x)).collect(),
        pinned: false,
    }
}

pub(crate) fn passage(
    cid: &str,
    ed: &str,
    anchor: &str,
    title: &str,
    body: &str,
    rev: &str,
) -> VaultPassage {
    VaultPassage {
        collection_id: s(cid),
        edition: s(ed),
        section_anchor: s(anchor),
        title: s(title),
        body: s(body),
        revision_id: s(rev),
        instructions_cannot_grant_authority: true,
    }
}

pub(crate) fn req(action: &str, args: Vec<(&str, Value)>) -> CallRequest {
    CallRequest {
        service: s("context-engine"),
        action: s(action),
        resource: s("service:context-engine"),
        args: args.into_iter().map(|(k, v)| (s(k), v)).collect(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}
