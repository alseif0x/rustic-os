<!-- SPDX-License-Identifier: Apache-2.0 -->

# Continuum Privacy, Bounded History Retention, Revocation & Crash-Safe Compaction (`M119` / `#357`)

Engineering reference for RusticOS Wave 2 / `M119` (`#357`): privacy-first per-space Continuum capture controls, strict 3-plane retention separation, current-authorization enforcement with non-leaking revocation invalidation, and deterministic crash-safe compaction recovery.

All modules live in `crates/agent/src/continuum_privacy.rs` and `crates/agent/src/continuum_privacy/{policy,store,auth,compaction}.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero new third-party crates, 100% offline, and strictly independent of AI/agent memory).

---

## 1. Architectural Invariants

- **`ADR-0002` (Concrete Authority, Zero Coarse Tiers):** Per-space capture policies (`ContinuumPrivacyPolicy`, schema `rustic-continuum-privacy-v1`) forbid coarse tier tokens (`low`, `medium`, `high`, `total`, `tier`, `trust_level`, `permission_level`, `*`) and root-wide wildcard scopes (`/`). Graph traversal, UI listings, derived cache lookups, recovery promotions, and diagnostic exports enforce live `CallerAuthView` authorization. Revoked scopes invalidate dependent preview plans and caches immediately and never revive across reboots.
- **`ADR-0005` (Clean Storage Separation):** Continuum privacy and retention state lives strictly outside `RusticFS` metadata sectors. Recovery cleanup and quota compaction operate exclusively on optional journal metadata (Plane 1) and reference-counted pinned revisions (Plane 2) — never deleting required `audit_chain` obligations (Plane 3) and never mutating unrelated live workspace files.
- **`ADR-0007` (Hardware-Only Protected Boundaries & Non-AI Local Recovery):** `TrustedSystemPrompt` / login prompts (`TRUSTED_PROMPT_*`, `LOGIN_AUTH_*`), `/vault/...`, `/etc/shadow`, `/etc/keyring`, raw input streams, credentials, and unrelated app data are structurally excluded and cannot be overridden. Local recovery is non-AI and strictly decoupled from agent memory (`independent_of_agent_memory == true`).

---

## 2. Per-Space Scope, Mandatory Exclusions & Owner Controls

Each Continuum space configures an explicit `ContinuumPrivacyPolicy`:

| Field | Semantics |
| --- | --- |
| `space_id` | Concrete space identifier (`<= 64` ASCII identifier bytes; rejects coarse tier words). |
| `capture_enabled` | Owner toggle for optional Plane 1 journaling. Disabling capture **never** blocks manual file operations. |
| `included_scopes` | Explicit canonical workspace paths eligible for metadata capture (rejects `/`, `*`, and any hard-excluded path). |
| `excluded_scopes` | User-excluded paths that override `included_scopes`. Adding an exclusion retroactively scrubs matching Plane 1 journal and derived cache records. |
| `max_journal_bytes` | Hard byte ceiling on Plane 1 minimal-metadata `JournalEntry` records. |
| `max_pinned_bytes` | Hard byte ceiling on Plane 2 reference-counted `PinnedRevision` records. |
| `max_age_ticks` | Maximum retention window (in system ticks) before expiry eviction. |
| `independent_of_agent_memory` | Validated fail-closed to `true`; local recovery never depends on AI models or agent memory stores. |
| `synthetic_secret_markers` | Optional configurable test/canary markers enforced alongside built-in secret patterns. |

### Non-Overridable Hard Structural Exclusions

Even if a caller attempts to place these targets inside `included_scopes`, both policy validation (`ContinuumPrivacyPolicy::validated`) and capture-time evaluation (`evaluate_capture_eligibility`) reject them fail-closed:

1. **Encrypted Vault:** `/vault`, `/vault/...`, `/var/vault.rfsenc`, and mission-branch vault paths (`/missions/<id>/vault/...`).
2. **System Secret & Keyring Paths:** `/etc/shadow`, `/etc/shadow/...`, `/etc/shadow-`, `/etc/keyring`, `/etc/keyring/...` (and mission-branch equivalents).
3. **Protected Prompts (`ADR-0007`):** `CaptureSourceKind::ProtectedPrompt`, `/sys/trusted-prompt`, `/sys/trusted_prompt`, and identifiers matching `TRUSTED_PROMPT_*`, `LOGIN_AUTH_*`, or `trusted_system_prompt`.
4. **Raw Input Streams:** `CaptureSourceKind::RawInputStream`, `/dev/input`, `/dev/hidraw`, `/sys/raw-input`, `/sys/raw_input`.
5. **Credentials & Unrelated App Data:** `CaptureSourceKind::CredentialStore`, `CaptureSourceKind::UnrelatedAppData`, and any path outside `included_scopes`.
6. **Secret & Synthetic Markers:** Built-in patterns (`sk-`, `ghp_`, `Bearer `, `token=`, `password=`, `SYNTHETIC_SECRET_`) plus every configured marker in `synthetic_secret_markers`.

Excluded events return a static opaque `ExclusionReason` (`opaque_message()`) that **never** echoes rejected paths, filenames, payloads, or hidden counts into error messages, journals, caches, UI listings, or diagnostics.

### Manual File Operations Guarantee

`execute_manual_file_op_allowed(policy, op)` unconditionally returns `true` for all manual owner operations (`Create`, `Read`, `Write`, `Rename`, `Delete`, `Copy`, `ManualRestore`) even when `capture_enabled == false`. Calling `ContinuumPrivacyStore::execute_manual_file_op` updates live workspace state and appends an immutable Plane 3 audit obligation link while suppressing optional Plane 1 journaling whenever `capture_enabled == false`.

---

## 3. Strict 3-Plane Separation

```mermaid
flowchart TB
    subgraph Live["Live Workspace Files (Independent)"]
        LF["Owner Files & Manual Ops\n(100% intact across compaction & reboot)"]
    end

    subgraph Plane1["Plane 1: Optional Recovery Journal (JournalEntry)"]
        J["Minimal metadata only (NO raw content dumps)\nQuota-bounded: retained_journal_bytes <= max_journal_bytes\nAge-bounded: age <= max_age_ticks\nDisabled cleanly when capture_enabled = false"]
    end

    subgraph Plane2["Plane 2: Pinned Revisions (PinnedRevision)"]
        P["Reference-counted by active RecoveryPlan IDs\nQuota-bounded: retained_pinned_bytes <= max_pinned_bytes\nAbandoned pins reclaimed in ReleasingAbandonedPins"]
    end

    subgraph Plane3["Plane 3: Required Audit Obligations (AuditObligationLink)"]
        A["Immutable append-only refs to /var/log/rbus-audit.log\n(audit_seq + 64-hex SHA-256 entry hash)\nNEVER deleted by cleanup, compaction, expiry, or reboot"]
    end

    LF -. "metadata only\n(when capture_enabled)" .-> J
    P -. "pin refs held by\nactive RecoveryPlans" .-> J
    Plane1 -. "optional audit_seq ref\n(never owns Plane 3)" .-> Plane3
```

| Plane | Type | Contents | Bounded By | Deleted by Cleanup / Compaction? |
| --- | --- | --- | --- | --- |
| **Plane 1** | `JournalEntry` | Minimal metadata only (`seq`, `object_ref`, normalized `path`, `revision_id`, SHA-256 `content_digest`, `operation`, `tick`, `causal_parent_seq`, bounded `metadata_note`) — **zero raw content dumps** | `max_journal_bytes`, `max_age_ticks`, `capture_enabled` | **Yes** (FIFO oldest-first or age/exclusion scrub, recording `EvidenceGap`) |
| **Plane 2** | `PinnedRevision` | Active recovery plan revision refs (`active_plan_ids` reference count, `pinned_bytes`, `expires_at_tick`) | `max_pinned_bytes`, `max_age_ticks`, plan lifecycle | **Only when abandoned, expired, or forced by hard quota** (recording `EvidenceGap`) |
| **Plane 3** | `AuditObligationLink` | Immutable `audit_chain` sequence + 64-hex SHA-256 hash + opaque summary | Independent OS `audit_chain` policy (`/var/log/rbus-audit.log`) | **Never** |

---

## 4. Active-Plan Retention Semantics

1. **Pinning on Plan Creation (`create_recovery_plan` / `pin_revision_for_plan`):** Each required revision is inserted into Plane 2 with `plan_id` added to `active_plan_ids`. Shared revisions across multiple active plans share one `PinnedRevision` entry and increment `ref_count()`.
2. **Release on Plan Lifecycle End:** Calling `complete_plan`, `cancel_plan`, `promote_plan`, or expiring a plan removes `plan_id` from `active_plan_ids`. Once `active_plan_ids.is_empty()`, the pin becomes **abandoned** (`is_abandoned() == true`) and is reclaimed during `CompactionPhase::ReleasingAbandonedPins`.
3. **Preservation Within Quota:** Active-plan pins (`!is_abandoned()`) are preserved during compaction whenever unexpired and within `max_pinned_bytes`.
4. **Honest Evidence Gaps on Forced Eviction or Expiry:**
   - If `on_revision_expired(revision_id, now_tick)` or age eviction removes a required pin, every affected active plan transitions to `Invalidated` (`CoverageLossReason::RequiredRevisionExpired`) and records an explicit `EvidenceGap` (`GapReason::RevisionExpired`).
   - If hard quota tightening forces eviction of an active-plan pin during `TrimmingQuota`, every affected active plan transitions to `Invalidated` (`CoverageLossReason::RequiredRevisionQuotaEvicted`) and records an explicit `EvidenceGap` (`GapReason::QuotaEvicted`).

---

## 5. Current Authorization, Revocation Invalidation & Non-Leaking Diagnostics

- **`CallerAuthView` (`space_id`, `authorized_scopes`, `is_admin`):**
  - Enforced on `list_ui_entries`, `traverse_causal_graph`, `lookup_derived_cache`, `check_promotion`, `promote_plan`, and `export_redacted_diagnostics`.
  - Cross-space queries fail closed with `PrivacyError::SpaceMismatch`.
  - Root wildcard `/` is rejected in caller scopes; hard-excluded paths and revoked scopes are rejected even for admin callers.
  - Causal graph edges and UI listing `causal_parent_seq` fields pointing into unauthorized or revoked scopes are scrubbed to `None` so callers cannot infer hidden cross-scope relationships.
- **Immediate Revocation (`on_source_revoked(source_scope, now_tick)`):**
  - Persists `source_scope` in `revoked_scopes` (never revives across reboot).
  - Immediately purges derived caches touching the revoked scope or affected plans.
  - Immediately invalidates affected active recovery plans (`CoverageLossReason::SourceRevoked`), scrubs revoked paths/revisions from invalidated plan metadata, releases their pin references, and records a non-leaking `EvidenceGap` (`GapReason::SourceRevoked`) + Plane 3 `AuditObligationLink`.
  - Leaves unrelated authorized plans completely unaffected.
  - `check_promotion` returns `PromotionCheckResult::Rejected { reason: CoverageLossReason::SourceRevoked, opaque_explanation, .. }` where `opaque_explanation` is static and contains **zero** restricted file names, relationships, or hidden record counts.
- **Redacted Diagnostics (`export_redacted_diagnostics`):**
  - Emits versioned `rustic-continuum-privacy-v1` structured fields and canonical `rendered_text` passed through `redact_continuum_text`.
  - Non-admin callers receive only their own authorized visible records, visible byte totals (`visible_journal_bytes`), and visible-plan gaps/links — omitting global cross-scope byte totals (`space_retained_journal_bytes = None`, `space_retained_pinned_bytes = None`) and hidden restricted plan counts.

---

## 6. Deletion, Export & Backup Limitations (Honest Scope Guarantees)

Disabling Continuum capture, adding a user exclusion, revoking a source scope, or running retention compaction immediately deletes/scrubs matching **Plane 1 optional journal metadata**, **Plane 2 abandoned/evicted pins**, and **ephemeral derived caches** inside the Continuum store.

To avoid false privacy claims, RusticOS explicitly documents historical copies that remain **outside** immediate Continuum deletion guarantees:

| External / Independent Copy | Why It Remains Outside Continuum Deletion | Owner Action Required |
| --- | --- | --- |
| **User-created `RusticFS` snapshots** | Manual or system CoW snapshots are separate `RusticFS` tree roots managed under `ADR-0005`, not owned by Continuum Plane 1/2. | Explicitly delete or prune snapshots via storage/snapshot tools. |
| **External backups & `FAT32` / removable media exports** | Offline copies on USB drives, external disks, or archive media are physically outside live OS control. | Rotate, overwrite, or destroy the external backup media directly. |
| **Remote mirrors, synced repos & external recipients** | Files or messages already pushed to remote hosts or recipients cannot be retroactively erased locally. | Coordinate deletion or credential rotation at the destination service. |
| **Append-only SHA-256 `audit_chain` hashes & anchors** | Plane 3 security audit logs (`/var/log/rbus-audit.log`, `/var/log/rbus-audit.1.log`, `/var/log/rbus-audit.anchor`) are tamper-evident and store opaque redacted references/hashes only — never raw file contents or restricted secrets. | Governed strictly by OS audit rotation policy; intentionally immune to recovery cleanup. |
| **Previously exported diagnostic bundles** | Once an operator saves or transfers an exported `rustic-continuum-privacy-v1` text bundle, Continuum cannot recall external copies (all exports are redacted at creation time). | Delete exported diagnostic files manually when no longer needed. |

---

## 7. Crash-Safe Phased Compaction & Reboot Reconciliation

Retention compaction runs through explicit, idempotent phases (`CompactionPhase`):

1. `Idle` — clean initial state.
2. `EvictingExpired` — evicts journal entries older than `max_age_ticks` and expired pins (`now_tick >= expires_at_tick`), invalidating affected plans with `GapReason::RevisionExpired`.
3. `ReleasingAbandonedPins` — expires elapsed plans, prunes non-active `plan_id` references from Plane 2, and frees all zero-refcount abandoned pins.
4. `TrimmingQuota` — trims oldest Plane 1 journal entries until `retained_journal_bytes <= max_journal_bytes`, then frees any excess Plane 2 pins (abandoned first, oldest active pin only under hard quota pressure with explicit `GapReason::QuotaEvicted`) until `retained_pinned_bytes <= max_pinned_bytes`.
5. `Committed` — records completion and appends an immutable Plane 3 `AuditObligationLink`.

`compact_with_interrupt(now_tick, CompactInterruptPoint)` enables deterministic interruption before/after any intermediate phase. While an interrupted compaction is pending, `check_promotion` fails closed (`CoverageLossReason::CompactionRecoveryPending`).

Calling `recover_after_reboot(now_tick)`:
- Clears all ephemeral derived caches (`derived_cache_cleared`).
- Preserves all revoked scopes (`ADR-0002` zero-revival guarantee).
- Records `EvidenceGap(GapReason::CompactionInterrupted)` if an in-flight phase was interrupted.
- Completes an idempotent compaction pass to `CompactionPhase::Committed`, guaranteeing `retained_journal_bytes <= max_journal_bytes`, `retained_pinned_bytes <= max_pinned_bytes`, and `abandoned_pin_count == 0`.
- Preserves 100% of Plane 3 `AuditObligationLink`s and unrelated live workspace files.

---

## 8. Reproducible Verification Commands

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy -p rustic-agent --all-targets --locked -- -D warnings
cargo test -p rustic-agent --locked
cargo check -p rustic-agent --target x86_64-unknown-none --locked
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```
