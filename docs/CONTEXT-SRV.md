<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Context Engine Daemon (`apps/context-srv` — `M121` / `#353`, `#252`, `#294`, `#256`, `#347`)

Unified Wave 2 / `M121` engineering reference for the standalone Ring-3 Continuum & Context Engine daemon (`/bin/context-srv.elf`, crate `rustic-context-srv`) registered dynamically on `M112` `RBus` as `service:context-engine`.

`apps/context-srv` unifies five deterministic, offline, ACL-enforced Continuum subsystems behind a single isolated Ring-3 service process:

1. **`#353` 2PC Revision-Aware Causal Journal (`src/journal.rs`):** opt-in minimal-metadata operation provenance with two-phase commit (`Prepared` → `Committed` / `Aborted` / `Uncertain`) and crash/reboot reconciliation.
2. **`#252` Context Engine & Compact Handoff (`src/context_engine.rs`):** structured project/activity/decision/evidence memory separating user statements, observations, hypotheses, and independently verified results with revision invalidation and secret-free handoffs.
3. **`#294` Semantic Relation Graph & Shared-Service Archive Preview (`src/graph.rs`):** bounded typed relation graph with live per-node `CallerAuthView` ACL enforcement and read-only shared-dependency archive safety checks.
4. **`#256` ACL-Enforced Faceted, Temporal & Optional Local Semantic Search (`src/search.rs`, `src/search/{index,codec}.rs`):** local faceted/temporal index with hard structural exclusions, battery/input pausing, disambiguation prompts, immediate revocation/forget scrubbing, and keyword-vs-local-semantic telemetry.
5. **`#347` Offline Licensed Personal Knowledge Vault (`src/knowledge_vault.rs`, `src/knowledge_vault/{store,validation}.rs`):** SPDX-validated offline reference collections with strictly data-only passages, exact versioned citations, conflicting-edition comparison, stale-edition labeling, and non-leaking collection revocation.

All modules are pure `#![no_std]` + `#![forbid(unsafe_code)]`, require zero new third-party crates, touch zero kernel or `RusticFS` metadata sectors, and require zero AI/LLM runtime (100% compatible with 0% AI Clean Editions).

---

## 1. Architectural Invariants & Trust Boundaries

```mermaid
flowchart LR
    Client["Authorized Ring-3 Caller\n(Shell / Apps / MCP / Agent)"] -->|RBusOp::Call\nservice:context-engine| Broker["apps/rbus-broker\n(M112 Dynamic Router +\nADR-0002 Grant Engine)"]
    Broker -->|RBusOp::PollForward\nForwardedCall| Svc["apps/context-srv\n(service.rs + search_rpc.rs)"]
    Svc -->|RBusOp::CompleteForward\nCallResponse| Broker
    subgraph Daemon["Isolated Ring-3 /bin/context-srv.elf (#![no_std], #![forbid(unsafe_code)])"]
        Svc --> J["#353 Causal Journal\n(journal.rs)"]
        Svc --> CE["#252 Context Engine\n(context_engine.rs)"]
        Svc --> G["#294 Semantic Graph\n(graph.rs)"]
        Svc --> S["#256 Faceted/Temporal Search\n(search.rs + search/{index,codec}.rs)"]
        Svc --> V["#347 Knowledge Vault\n(knowledge_vault.rs + knowledge_vault/{store,validation}.rs)"]
    end
```

- **`ADR-0002` (Concrete Authority, Zero Coarse Tiers):** Coarse permission tier tokens (`low`, `medium`, `high`, `total`, `tier`, `trust_level`, `permission_level`, `*`) and root wildcard scopes (`/`) are rejected fail-closed. Every query, graph traversal, handoff, autocomplete lookup, citation verification, and visible count enforces live `CallerAuthView` (`space_id`, `authorized_scopes`, `is_admin`) checks. Restricted or revoked callers observe zero leaked titles, snippets, paths, relationships, cached answers, or hidden global counts.
- **`ADR-0004` (Kernel Ignorance):** Zero kernel modifications; `context-srv` runs strictly in Ring-3 and connects to `rbus-broker` over `rustic_sdk::rbus::RBusClient`.
- **`ADR-0005` (Clean Storage Separation):** Zero writes into `RusticFS` metadata sectors. Runtime stores live in bounded Ring-3 memory with deterministic zero-`serde` text persistence (`rustic-causal-journal-v1`, `rustic-context-search-v1`).
- **`ADR-0007` (Protected Boundaries & Data-Only Containment):** `/vault`, `/vault/...`, `/var/vault.rfsenc`, `/missions/<id>/vault/...`, `/etc/shadow`, `/etc/keyring`, `TRUSTED_PROMPT_*` / `LOGIN_AUTH_*`, raw input streams, credential markers (`sk-`, `ghp_`, `Bearer `, `token=`, `password=`, `SYNTHETIC_SECRET_*`), continuous screenshots, raw keystrokes, and cloud embeddings are structurally excluded and cannot be overridden. Knowledge Vault passages are strictly data-only (`instructions_cannot_grant_authority == true`) and never alter caller authority.
- **Clean Edition 0% AI Compatibility (`M113`):** `apps/context-srv/Cargo.toml` depends solely on `rustic-agent`, `rustic-rbus`, and `rustic-sdk` — never on `rustic-ai-local` or any network/LLM client. Local semantic ranking uses deterministic integer TF/prefix-stem/trigram overlap with `network_calls == 0` and `model_calls == 0`.

---

## 2. `#353` 2PC Revision-Aware Causal Journal (`src/journal.rs`)

Schema tag: `CAUSAL_JOURNAL_SCHEMA_VERSION = "rustic-causal-journal-v1"`.

- **Opt-In Minimal-Metadata Capture:** Controlled by `capture_enabled: bool`. Records structured operation references (dependency selection, document edits, artifact generation, renames, deletions) without duplicating file payloads into journal events; file content stays in existing authorized storage.
- **Operation Identity & Provenance (`JournalOperation`):** Binds `op_id`, `intent_id`, `mission_id`, `attempt_id`, `service`, `actor`, `workspace_id`, unique `object_id` (distinguishing file replacements at the same path across workspaces), `path`, `input_revisions: Vec<ObjectRevRef>`, `output_revision: Option<ObjectRevRef>`, `effect_class` (`DirectInverse`, `ScopedSnapshotRestore`, `DeterministicReplay`, `CompensatingAction`, `HumanReview`, `Irreversible`, `Unknown`), `verifier_ref`, `receipt_id`, `attestation` (`AuthoritativeBoundary` vs `SelfReportedDependency`), `commit_phase` (`Prepared`, `Committed`, `Aborted`, `Uncertain`), `tick`, and `idempotency_key`.
- **Two-Phase Commit & Startup Reconciliation:**
  - Explicit transitions via `prepare_op`, `commit_op`, `abort_op`, and `mark_uncertain`.
  - `reconcile_on_startup(fs_oracle)` resolves interrupted boundaries occurring before or after journal persistence and filesystem commit so:
    1. Zero phantom successful operations exist.
    2. Zero unrecorded gaps are classified as independent (`MissingObservationGap` and `UninstrumentedWriteMarker` are surfaced explicitly without conflating chronological order with causal dependency).
    3. Retries carrying the same `idempotency_key` / `op_id` are never double-attributed.
- **Persistence, Scoping & Overhead:** Zero-`serde` `serialize_journal` / `parse_journal` round-trip preserves the committed set across reboot; `CallerAuthView` scopes all queries without leaking `/vault`, secret markers, or unrelated workspaces; tracks capture-off vs capture-on overhead (`bytes_written`, `op_count`, `memory_estimate_bytes`).

---

## 3. `#252` Context Engine & Compact Handoff (`src/context_engine.rs`)

Schema tag: `CONTEXT_ENGINE_SCHEMA_VERSION = "rustic-context-engine-v1"`.

- **Structured Records:** Versioned `ProjectRecord`, `ActivityRecord`, `DecisionRecord`, `EvidenceItem`, `OpenQuestion`, and `NextAction`.
- **Epistemological Separation & Non-Self-Promotion:** Every `EvidenceItem` carries an explicit `EvidenceKind` (`UserStatement`, `Observation`, `Hypothesis`, `VerifiedResult`) bound to `(source_ref, revision, tick, environment, verifier_procedure)`. A worker actor cannot promote its own statement or hypothesis into `VerifiedResult` (`ContextEngineError::SelfPromotionForbidden`).
- **Revision Invalidation & Conflict Preservation:**
  - When a relevant edit advances revision `A -> B`, prior passing evidence on `A` remains visible for auditability marked `historical_stale: true` and `rerun_requested: true`, while unrelated edits do not invalidate independent evidence.
  - Conflicting results reported by multiple workers keep both environments and records marked `disputed: true`.
- **Bounded Plain-Language Handoff (`build_compact_handoff`):** Produces a concise handoff summarizing original goal, plan-changing decisions, last verified result, conflicts/uncertainty, current blockers, prior attempts, and next verification step, with owner override via `apply_user_correction`. Strictly scrubs/excludes credentials (`sk-`, `ghp_`, `Bearer `, `token=`, `password=`, `/vault/...`), active grants, and revoked sources.

---

## 4. `#294` Semantic Relation Graph & Archive Preview (`src/graph.rs`)

- **Typed Nodes & Epistemic Edges:**
  - `RelationNode` covers 11 entity types: `Person`, `Goal`, `Project`, `Document`, `Application`, `Service`, `Agent`, `Device`, `Decision`, `Dependency`, and `Outcome`.
  - `RelationEdge` separates `Declared`, `Observed`, `Inferred`, and `Disputed` claims with provenance, revision, owner, validity, and confidence metadata.
- **Bounded Deterministic Traversal:** BFS/DFS traversal enforces strict `max_depth`, `max_visited`, and `max_results` caps, guaranteeing termination on cyclic graphs and high fan-out without runaway CPU or OOM.
- **Live Per-Node ACL Enforcement:** Every intermediate node, returned edge, count, and explanation is filtered through `CallerAuthView`; restricted accounts never observe hidden node names, paths, or hidden edge counts.
- **Shared-Service Archive Safety (`preview_project_archive`):** Read-only impact preview detects services or resources shared with overlapping projects and emits `SharedDependencyWarning`, refusing automatic removal of shared services. Supports `add_link`, `correct_link`, `forget_link`, and `invalidate_source_and_rebuild`.

---

## 5. `#256` ACL-Enforced Faceted, Temporal & Local Semantic Search (`src/search.rs`, `src/search/{index,codec}.rs`)

Schema tag: `SEARCH_INDEX_SCHEMA_VERSION = "rustic-context-search-v1"`.

### 5.1 Document Schema, Exclusions & Resource Caps

| Component | Key Fields / Guarantees |
| --- | --- |
| `IndexedDocument` | `doc_id`, `space_id`, `project_id`, `app_id`, `path`, `title`, `revision`, `verified_test_status` (`TestStatus::{Unverified, VerifiedPass, VerifiedFail, HistoricalStale}`), `timestamp_secs`, `tz_offset_mins`, `excerpt_text`, `terms`, `provenance_ref`. |
| Hard Structural Exclusions | Non-overridable rejection of `/vault`, `/vault/...`, `/var/vault.rfsenc`, `/missions/<id>/vault/...`, `/etc/shadow`, `/etc/keyring`, protected prompts, credential/synthetic markers (`sk-`, `ghp_`, `Bearer `, `token=`, `password=`, `SYNTHETIC_SECRET_*`), and forbidden capture sources (`CONTINUOUS_SCREENSHOTS_ALLOWED == false`, `RAW_KEYSTROKES_ALLOWED == false`, `CLOUD_EMBEDDINGS_ALLOWED == false`). |
| User Exclusions | Configurable `excluded_folders`, `excluded_apps`, and `excluded_time_windows` (`[start_secs, end_secs]`). Adding an exclusion immediately purges matching documents and derived caches. |
| Power & Input Pausing | Explicit `indexing_paused` flag and `PauseReason::{UserRequested, LowBattery, InputContention}`. When paused on `LowBattery` or `InputContention`, `metrics.paused_for_power_or_input == true` and new ingests return `SearchError::IndexingPaused` while existing indexed documents remain queryable offline. |
| Resource Caps | Strict `max_index_bytes` (default `256 KiB`) and `max_docs` (default `1,024`) ceilings enforced before mutation (`SearchError::QuotaExceeded`). |

### 5.2 Faceted/Temporal Query, Disambiguation & Optional Local Semantic Ranking

- **`SearchQuery`:** Supports optional `text`, `app_id`, `project_id`, `revision`, `verified_only`, inclusive `time_start_secs`/`time_end_secs`, `ambiguous_date_hint`, `enable_local_semantic_ranking`, and bounded `limit` (capped at `MAX_SEARCH_LIMIT = 100`).
- **Confirmed Exact vs. Suggested Semantic:** Every `SearchHit` explicitly tags `result_kind` (`ConfirmedExact` vs `SuggestedSemantic`), carries `provenance_ref`, `revision`, `timestamp_secs`, `matching_excerpt`, `match_reason`, and `source_path`. Optional local semantic ranking uses deterministic integer partial-token + 4-char prefix-stem + character trigram overlap strictly behind the **exact same `CallerAuthView` ACL gate** and always ranks `ConfirmedExact` hits above `SuggestedSemantic` hits.
- **Non-Leaking Disambiguation (`SearchClarification`):** Emits `clarification_needed` when `ambiguous_date_hint` is supplied or when multiple identically titled **ACL-authorized** documents match across distinct projects (`AmbiguousDateHint`, `DuplicateTitlesAcrossProjects`, `AmbiguousDateAndDuplicateTitles`). Unauthorized projects are never inspected or named in clarification prompts.
- **Immediate Revocation, Forget & Reboot Rebuild:**
  - `revoke_source(scope)` (supporting workspace path prefixes, `project:<id>`, `app:<id>`, `space:<id>`) and `forget_item(doc_id)` immediately scrub matching documents, inverted/n-gram postings, `derived_summaries`, `suggestion_cache`, and `autocomplete_cache`, and persist tombstones across reboot.
  - `serialize_search_store` / `parse_search_store` + `rebuild_index()` guarantee clean forget + reboot + rebuild with zero title, snippet, count, or autocomplete leakage across accounts and fail-closed rejection of tampered `/vault` or bad schema versions.
- **Telemetry (`SearchMetrics`):** Tracks `keyword_hits`, `semantic_hits`, `index_bytes`, `doc_count`, `avg_work_units`, `total_queries`, `paused_for_power_or_input`, and `paused_skips`. Over RPC, non-admin callers receive only `visible_doc_count` rather than global `index_bytes`/`doc_count`.

---

## 6. `#347` Offline Licensed Personal Knowledge Vault (`src/knowledge_vault.rs`, `src/knowledge_vault/{store,validation}.rs`)

Schema tag: `KNOWLEDGE_VAULT_SCHEMA_VERSION = "rustic-knowledge-vault-v1"`.

### 6.1 Licensed Provenance & Strictly Data-Only Invariant

- **`CollectionManifest`:** Pins `collection_id`, `title`, `origin`, `license`, `author`, `language`, `edition`, `retrieval_date`, 64-hex SHA-256 `integrity_sha256_hex`, `storage_bytes`, `section_anchors`, `authorized_spaces`, and `pinned`.
- **SPDX License Allowlist (`is_allowed_spdx_license`):** Permits only explicitly redistributable SPDX identifiers (`Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `MPL-2.0`, `CC-BY-4.0`, `CC-BY-SA-4.0`, `CC0-1.0`, `Public-Domain`, `Unlicense`, `GFDL-1.3-or-later`, `LGPL-2.1-or-later`, `GPL-3.0-or-later`). Manifests with `Proprietary`, `Unverified`, empty, or unrecognized licenses fail closed with `VaultError::DisallowedLicense`.
- **Data-Only Containment (`VaultPassage`):** Every passage enforces `instructions_cannot_grant_authority == true` (`VaultError::AuthorityEscalationForbidden` if false). Prompt-injection or privilege-escalation strings inside document bodies are flagged purely as informational metadata (`untrusted_directive_detected`) while guaranteeing `data_only == true` and `authority_mutated == false` — caller `CallerAuthView` is immutable and restricted collections stay completely unreachable.

### 6.2 Versioned Citations, Conflicting Editions, Removal & Revocation

| Lifecycle Action | Resulting `CitationStatus` & Vault Guarantees |
| --- | --- |
| Single active edition installed | `CitationStatus::Current` with exact `collection_id`, `title`, `edition`, `section_anchor`, `license`, and `integrity_sha256_hex`; `network_calls == 0`, `model_calls == 0`. |
| Second conflicting edition installed for same `collection_id` | Queries surface **both** matching editions labeled `CitationStatus::ConflictingEdition` and list the collection in `conflicting_collections`. `compare_editions(collection_id, edition_a, edition_b, caller)` returns shared/exclusive anchors and per-anchor `PassageDiff`s after checking caller ACL. |
| One edition removed (`remove_edition`) | Reclaims edition storage bytes, scrubs affected cached answers, and marks existing citations pointing to that removed edition as `CitationStatus::StaleRemoved` for authorized callers (remaining single edition returns to `Current`). |
| Collection revoked (`revoke_collection`) | Immediately deletes all editions, passages, inverted/n-gram index entries, removed-edition tombstones, and `answer_cache` entries; blocks re-install (`VaultError::CollectionRevoked`). Restricted/revoked callers observe zero titles, zero snippets, zero counts, zero cached answers, and `CitationStatus::MissingSource`. |
| Incremental offline update (`apply_incremental_update`) | Upserts/removes selected anchors, updates `integrity_sha256_hex`, enforces `VaultConfig::max_total_bytes` quota before commit, scrubs stale cached answers, and accounts `index_work_units`. |

---

## 7. `M112` Dynamic `RBus` Contract (`service:context-engine`)

`context-srv` registers dynamically with `rbus-broker` via `RBusClient::register_service(&context_engine_service_desc())` and serves deferred `ForwardedCall` requests via `poll_forward()` → `complete_forward()`.

### 7.1 Journal, Context Engine & Semantic Graph Actions (`service.rs` — 13 Actions)

| Action | Subsystem | Purpose |
| --- | --- | --- |
| `journal_prepare` | `#353` Journal | Begin 2PC operation entry (`Prepared`) with provenance & idempotency key |
| `journal_commit` | `#353` Journal | Finalize `Prepared` operation (`Committed`) with output revision & receipt |
| `journal_abort` | `#353` Journal | Abort interrupted or rolled-back `Prepared` operation (`Aborted`) |
| `journal_query` | `#353` Journal | ACL-scoped query over minimal-metadata causal journal entries |
| `context_append` | `#252` Context Engine | Append typed project/activity/decision/evidence record (non-self-promotion enforced) |
| `context_query` | `#252` Context Engine | ACL-scoped query over context records, epistemic kinds, and disputes |
| `context_invalidate` | `#252` Context Engine | Advance revision `A -> B`, marking affected evidence `historical_stale` |
| `context_handoff` | `#252` Context Engine | Build bounded secret-free plain-language compact handoff |
| `context_forget` | `#252` Context Engine | Forget a context item or revoked source across engine state |
| `graph_link` | `#294` Semantic Graph | Add or update a typed relation node/edge with provenance & confidence |
| `graph_query` | `#294` Semantic Graph | Bounded BFS/DFS traversal enforcing live `CallerAuthView` per node |
| `graph_archive_preview` | `#294` Semantic Graph | Read-only archive impact preview detecting `SharedDependencyWarning` |
| `graph_forget` | `#294` Semantic Graph | Forget a link or invalidate a revoked source and rebuild graph views |

### 7.2 Search & Personal Knowledge Vault Actions (`search_rpc.rs` — 11 Actions)

| Action | Required `ActionMask` | Key Request Arguments | Key Response Fields |
| --- | --- | --- | --- |
| `search_index_doc` | `WRITE` | `doc_id`, `project_id`, `app_id`, `path`, `title`, `revision`, `excerpt_text`, `provenance_ref`, opt `verified_test_status`, `timestamp_secs`, `tz_offset_mins`, `terms`, `space_id` | `schema_version`, `doc_id`, `space_id`, `revision`, `indexed`, `visible_doc_count` |
| `search_query` | `READ` | opt `text`, `app_id`, `project_id`, `revision`, `verified_only`, `time_start_secs`, `time_end_secs`, `ambiguous_date_hint`, `enable_local_semantic_ranking`, `limit`, `autocomplete_prefix` | `schema_version`, `visible_match_count`, `semantic_ranking_used`, `work_units`, `hits`, `clarification_needed`, `autocomplete`, `metrics` |
| `search_forget` | `DELETE` | `doc_id` | `doc_id`, `removed`, `visible_doc_count` |
| `search_revoke_source` | `DELETE` | `scope` (path or `project:`/`app:`/`space:`) | `scope`, `removed_docs`, `scrubbed_summaries`, `scrubbed_suggestions`, `scrubbed_autocomplete_entries` |
| `search_rebuild` | `WRITE` | *(none)* | `schema_version`, `rebuilt`, `visible_doc_count`, `paused_for_power_or_input` |
| `search_pause` | `WRITE` | `paused`, opt `reason` (`user_requested\|low_battery\|input_contention`) | `indexing_paused`, `pause_reason`, `paused_for_power_or_input` |
| `vault_install_collection` | `CREATE` | `collection_id`, `title`, `origin`, `license`, `author`, `language`, `edition`, `retrieval_date`, `integrity_sha256_hex`, opt `storage_bytes`, `section_anchors`, `authorized_spaces`, `pinned`, `passages` or single-passage fields | `schema_version`, `collection_id`, `edition`, `license`, `accounted_bytes`, `visible_collection_count`, `data_only` |
| `vault_query` | `READ` | `text`, opt `collection_id`, `edition`, `language`, `enable_local_semantic_ranking`, `limit` | `schema_version`, `visible_match_count`, `conflicting_collections`, `work_units`, `from_cache`, `network_calls` (`0`), `model_calls` (`0`), `hits` |
| `vault_compare_editions` | `READ` | `collection_id`, `edition_a`, `edition_b` | `collection_id`, `edition_a`, `edition_b`, `title_a`, `title_b`, `license_a`, `license_b`, `integrity_a`, `integrity_b`, `shared_anchors`, `only_in_a`, `only_in_b`, `changed_passages` |
| `vault_remove_edition` | `DELETE` | `collection_id`, `edition` | `collection_id`, `edition`, `freed_bytes`, `status` (`stale_removed`) |
| `vault_revoke_collection` | `DELETE` | `collection_id` | `collection_id`, `removed_editions`, `removed_passages`, `scrubbed_cached_answers`, `freed_bytes` |

---

## 8. Validation Commands

Run host unit/integration tests, strict Clippy on both host and bare-metal `x86_64-unknown-none` Ring-3 targets, formatting, and architecture/modularity CI guards:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy -p rustic-context-srv --all-targets --locked -- -D warnings
cargo test -p rustic-context-srv --locked
cargo clippy -p rustic-context-srv --features native --target x86_64-unknown-none --locked -- -D warnings
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

Host integration tests (`apps/context-srv/tests/journal_and_graph.rs` and `apps/context-srv/tests/search_and_vault.rs`) exercise the deterministic state machines, privacy/ACL boundaries, and live `BrokerEngine` (`rustic-rbus-broker`) dynamic RBus forwarding contract; bare-metal guest compilation verifies `#![no_std]` + `#![forbid(unsafe_code)]` Ring-3 target readiness without claiming booted-VM E2E execution until verified under QEMU.
