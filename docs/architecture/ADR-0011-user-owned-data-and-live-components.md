<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0011: User-Owned Shared Record Store, Inert Live Components, and Declarative Personal App Recipes

Status and date: **Adopted design decision & Tier-1 `#![no_std]` implementation (2026-12-29)** for Wave 5 (`M136` Part 1, Issues `#292`, `#293`, `#298`, and `#291` vertical slice).

Preserved ADRs (zero ADRs superseded):
- [ADR-0002](ADR-0002-authority-and-delegation.md): kernel-authenticated subjects, explicit scoped resource/action grants with finite TTLs and O(1) revocation, zero coarse tiers, zero ambient/global read access, and fresh-grant requirements for replacement clients.
- [ADR-0005](ADR-0005-vfs-and-rusticfs-cow.md): `RusticFS` superblock, B+Tree, extent, and snapshot layout remain 100% unchanged; shared records and transactional schema migrations layer cleanly over standard `RusticFS` files, directories, and CoW snapshots.
- [ADR-0007](ADR-0007-agent-system.md): Clean Edition 0% AI and 100% offline-first guarantees, hardware-confirmed privilege escalation boundaries (`>= 800 ms` arming delay), and zero vendor accounts or telemetry.

---

## 1. Context: App-Private Stores vs. Shared User-Space Record Services

Traditional desktop and mobile operating systems silo user data inside app-private directories or proprietary cloud accounts. Switching note-taking or calendar applications forces lossy export/import cycles, breaks cross-app links, or ties personal history to an installed package. Conversely, a naive global database readable by all installed applications collapses least privilege and violates `ADR-0002`.

**Decision:** RusticOS adopts a **hybrid storage boundary** that keeps specialized app-private formats intact while introducing scoped, user-owned shared record services (`rustic-data-ownership-v1`) for core personal data:

| Dimension | App-Private Store (Retained) | Shared User-Space Record Service (Adopted for Core Personal Data) |
| --- | --- | --- |
| **Target Data** | Specialized/proprietary app formats (DAW projects, CAD scenes, game saves), private UI settings, local caches | Core personal records (`Notes`, `CalendarEvents`; mapped follow-up adapters: `Contacts`, `Media`, `Tasks`, `Documents`, `Projects`, `Knowledge`) |
| **Authority Model** | Isolated to owning app instance | **Explicit `ADR-0002` per-client, per-`SpaceId`, per-type, per-field grants.** Sharing a service NEVER implies global read access. |
| **App Replacement** | Requires app-specific export/import | Uninstalling writer app #1 revokes app #1's grants (`old_client_revoked == true`) while keeping records, attachments, and relationships intact; replacement app #2 requires a **fresh grant** (`fresh_grant_required == true`) and zero vendor account. |
| **Format Portability** | App-defined; preserved unchanged | Open, versioned UTF-8 JSON schemas + checksummed binary attachments; unknown fields preserved verbatim across compatible edits. |
| **Cross-App Views** | Fragile polling or copy-paste | Inert declarative Live Components (`rustic-live-components-v1`) subscribed to ordered revisions from the owning service. |

---

## 2. User-Owned Record Store Contract (`rustic-data-ownership-v1`, `#292`)

### 2.1 Four Explicit Storage Partitions
On `RusticFS`, user-space data under each `SpaceId` is partitioned into four disjoint trees so uninstalling an app or exporting personal data never confuses durable user ownership with app internals:
1. **Personal Records (`/data/spaces/<space_id>/{records,attachments,relationships}/`)**: User-owned open-schema records, checksummed binary attachments, and typed relationship edges. Survives app uninstall unchanged.
2. **Private App Settings (`/data/spaces/<space_id>/apps/<app_id>/settings/`)**: App-specific UI/workflow state. Excluded from personal record exports; removable on app uninstall.
3. **Derived Indexes (`/data/spaces/<space_id>/indexes/`)**: Reconstructible per-type indexes updated transactionally with records.
4. **Ephemeral Caches (`/data/spaces/<space_id>/caches/<app_id>/`)**: Disposable performance caches. Always excluded from exports and wiped on revocation/uninstall.

### 2.2 Identity, `SpaceId` Ownership, Revisions, and Field-Level Scope
- **Stable IDs:** Every record receives a user-owned opaque `record_id` independent of package IDs, filesystem mount names, or vendor accounts.
- **`SpaceId` Ownership:** Reuses OS-enforced `rustic_agent::SpaceId` (`id >= 1`; `SpaceId(0)` rejected fail-closed). Grants are strictly bound to one `SpaceId`; cross-space access fails closed.
- **Monotonic Revisions & Conflict Handling:** Every committed write bumps `revision: u64` and `store_sequence: u64` and records a SHA-256 content digest. Every mutation supplies `expected_revision`; racing concurrent edits fail closed with `ConcurrentRevisionConflict { record_id, expected, current }` with **zero silent overwrite**.
- **Field-Level Scope & Relationships:** `RecordGrant` restricts clients by `(space_id, record_types, actions, field_scope, allow_attachments, allow_relationships, expires_at_tick)`. Coarse tiers (`"all"`, `"*"`, `"total"`, `"admin"`) and indefinite TTLs are rejected. **Relationships never grant authority:** traversing a relationship from record `A` to record `B` checks an independent valid grant for `B`'s `(space_id, record_type)` and fails closed with `RelationshipDoesNotGrantAuthority` otherwise.

### 2.3 Deletion vs. App Uninstall Separation & Retention
- **App Uninstall:** Revokes all grants for the uninstalled app (`old_client_revoked == true`) and optionally cleans its `PrivateAppSettings` and `Caches`, leaving `PersonalRecords`, attachments, and relationships untouched.
- **Explicit User Deletion & Retention:** Deleting a record requires an explicit user-authorized `Delete` grant. Soft deletion records `deleted_at_tick` under a configurable `RetentionPolicy` window allowing recovery before explicit manual purge or retention expiry.

### 2.4 Open Schemas, Negotiation & Transactional Migration
- **v1 Open Schemas:** `Notes` (`rustic.note`, full Unicode, binary attachments, unknown-field preservation) and `CalendarEvents` (`rustic.calendar_event`, recurrence rules, validated explicit IANA timezones, relationships, unknown-field preservation). Six follow-up domains (`Contacts`, `Media`, `Tasks`, `Documents`, `Projects`, `Knowledge`) are mapped via `DomainAdapterDescriptor` without claiming premature full implementation.
- **Schema Negotiation:** Versioned `(major, minor)` negotiation allows compatible minor readers/editors to patch known fields while preserving all unknown extension fields verbatim.
- **Atomic Migration with Rollback:** Schema evolution takes a real `RusticFS` CoW snapshot (`ADR-0005`) before mutating records. Any mid-migration interruption rolls back to the pre-migration snapshot, leaving every record at the prior schema version with `dangling_records == 0` and `fsck()` clean.
- **Offline Export & Clean-Profile Restore:** Exports personal records, attachments, and relationships in open JSON + raw checksummed blobs while scrubbing credentials, private settings, caches, and grants (`leaked_credentials_count == 0`, `exported_grant_count == 0`). Restoring onto a fresh profile verifies SHA-256 digests and grants zero inherited authority (`fresh_grant_required == true`).

---

## 3. Inert Typed Live Components (`rustic-live-components-v1`, `#293`)

- **Strict Inert Boundary (Executable Components Deferred):** A `ComponentDescriptor` declares `source_identity`, `schema`, `revision_policy`, `renderer_requirements`, `accessible_fallback`, and `edit_capabilities`. In v1, **`executable_code_allowed` MUST be `false`**; any descriptor requesting embedded scripts or third-party executable renderers fails closed. Executable/sandboxed third-party components are **explicitly deferred to an independent isolation review** before any runtime support may be added.
- **Three Distinct Reference Modes:**
  1. `LiveReference`: subscribes to ordered revisions from the owning service.
  2. `PinnedReference`: frozen to `(pinned_revision, pinned_digest)`; stays stable across live updates and rejects live mutations (`PinnedReferenceImmutable`).
  3. `ExportedCopy`: detached user-held snapshot with zero live subscription and an explicit non-recallability notice.
- **Subscription Bus Guarantees:**
  - **Ordered revisions & coalescing:** Subscribers receive monotonic revisions; rapid updates to the same record coalesce in-place without unbounded backlog.
  - **Cyclic-reference loop detection:** Reference graph edges are validated via DFS before insertion; self-loops and indirect cycles fail closed with `CyclicReferenceRejected`.
  - **Bounded queues & teardown:** Every subscription enforces a hard queue ceiling (`QueueCapacityExceeded`) and frees all queue entries, cached payloads, and graph edges on close (returning active subscriptions and cached memory to `0`).
  - **Offline catch-up & stale outage:** Disconnected views catch up **exactly once** from a known revision upon reconnect (after re-verifying grants); source outages mark views `StaleOutage` rather than falsely claiming live status.
  - **Edits & revocation cleanup:** All component edits route through the owning `UserOwnedRecordStore` with full conflict resolution. Revocation stops updates immediately, wipes all protected cached content, and honestly explains why previously created `ExportedCopy` files cannot be remotely recalled.

---

## 4. Declarative Personal App Recipes (`rustic-recipes-v1`, `#298` / `#291`)

- **Reusable Definition vs. Personal Data:** An `AppRecipe` binds registered native components, open-schema record views, and explicit least-privilege permission requests. Exported recipe templates omit personal records, attachments, and grants by default.
- **Zero Arbitrary Code Generation/Execution:** Recipes resolve **only** against `NativeComponentRegistry` (`UnregisteredComponentRejected`). Missing system capabilities fail closed (`MissingCapabilities`), unsupported custom imperative logic is handed cleanly to the **RusticOS Studio** developer boundary (`StudioHandoffRequired`), and importing a recipe requesting broader access blocks activation until explicit human permission-diff review (`PermissionDiffReviewRequired`).
- **Vertical Slice (`#291` Rehearsal Planner):** Ships as a 100% offline, 0% AI declarative template over `CalendarEvent` records (dates/timezones, songs, musical keys, role-aware musician availability, local audio player binding; sharing and invitations disabled by default), demonstrating cross-client interoperability, transactional schema evolution + rollback, and clean removal preserving all personal rehearsal records.

---

## 5. Storage & Service Overhead vs. App-Private Baseline

Because shared record services add open-schema envelopes, revision digests, relationship manifests, and per-type indexes over raw app-private files, `crates/continuum/src/data_ownership/records.rs` includes `measure_overhead_vs_app_private_baseline` benchmarking identical record sets and binary attachments across two real `RusticFs<MemoryBlockDevice>` volumes:
- Measures exact `RusticFS` `used_blocks`, raw payload bytes, total serialized bytes, metadata byte overhead per record, and basis-point overhead ratio against an app-private baseline.
- `LiveComponentBus::metrics()` tracks live subscriptions, queued events, cached bytes, and reference edges so idle/closed views guarantee `0` residual subscriptions and `0` retained cache bytes.

---

## 6. Verification Scope & Honest Boundaries

- **Tier-1 Host & `#![no_std]` Verification (Implemented in `M136` Part 1):** `crates/continuum/src/data_ownership.rs` (`records`, `live_components`, `recipes`) and `crates/continuum/tests/data_ownership_and_recipes.rs` verify real `RusticFs<MemoryBlockDevice>` persistence, `fsck()` integrity, `ADR-0002` revocation & fresh-grant enforcement, relationship non-escalation, field-level scope, concurrent edit conflicts, interrupted schema migration rollback (`dangling_records == 0`), offline export/restore scrubbing, measured overhead vs. app-private baseline, 5-view Live Component convergence/pinning/catch-up/revocation/cleanup, and the complete Rehearsal Planner vertical slice.
- **Explicit Limits & Deferred Scope:** Executable third-party Live Components remain deferred pending independent isolation review; six follow-up domain adapters (`Contacts`, `Media`, `Tasks`, `Documents`, `Projects`, `Knowledge`) are mapped as descriptors rather than full CRUD engines; Ring-3 daemon IPC packaging over live UEFI QEMU remains a Tier-2 integration step.
