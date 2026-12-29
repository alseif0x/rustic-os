<!-- SPDX-License-Identifier: Apache-2.0 -->

# Data Ownership, Live Components, Recipes, Morph & Ambient Desktop (`M136`)

**Schemas:** `rustic-data-ownership-v1` (`#292`) · `rustic-live-components-v1` (`#293`) · `rustic-recipes-v1` (`#298`) · `rustic-morph-v1` (`#297`) · `rustic-ambient-v1` (`#299`) · `rustic-composable-broker-v1` · **ADRs:** `ADR-0002`, `ADR-0005`, `ADR-0006`, `ADR-0007`, `ADR-0011` · **Editions:** `#![no_std]` + `#![forbid(unsafe_code)]`, 100% offline, Clean Edition (`--no-default-features`, `0% AI`).

Wave 5 (`M136`) separates **user-owned personal data** from applications, composes live views safely across spaces without executable widget sprawl, lets users adapt application presentation reversibly via **Morph**, and mounts permission-scoped read-only **Ambient Desktop** panels that never leak across spaces or stall desktop input.

---

## 1. Vertical Slice (`#291`): Offline Rehearsal Planner

The `#291` **Rehearsal Planner** ties all five pillars together end-to-end offline with zero vendor accounts:

1. **User-Owned Shared Records (`#292`, `ADR-0011`):** Rehearsal dates, songs, musical keys, role-aware musician availability, and audio player bindings live in the user-owned shared record store over `RusticFS` (`Notes` & `CalendarEvents` schemas preserving unknown fields, explicit IANA timezones, and attachments), strictly separated from private app settings, indexes, and caches.
2. **Declarative Personal App Recipe (`#298`):** The Rehearsal Planner is defined as a portable `AppRecipe` referencing only registered native components (`UnregisteredComponentRejected` for arbitrary/unregistered code). Sharing/invitations default to **disabled**, exported templates omit personal records by default, and imported recipes requesting broader scopes require explicit permission-diff review.
3. **Live Components (`#293`):** Updating one rehearsal key (`"C major" -> "D major"`) propagates across live-referenced views (`LiveReference`), leaves pinned views frozen (`PinnedReference`), catches offline views up exactly once from their last revision, and routes edits through the owning record service with optimistic concurrency (`ConcurrentRevisionConflict`). Uninstalling app #1 revokes its grants while leaving user records intact for an independently authorized client #2 (`fresh_grant_required == true`).
4. **Reversible Morph Presentation (`#297`):** Users switch the app surface across 6 presets (`Professional`, `Simplified`, `SmallScreen`, `ChildFriendly`, `OlderUser`, `LowVision`), adjust individual controls, keep `Save`/`Print`/`Share` pinned in the common strip, preview changes safely, and reset anytime via `Super+Alt+M` without altering stored rehearsal records.
5. **Ambient Desktop Visibility (`#299`):** A read-only `CalendarEvents` / `ServiceHealth` ambient panel surfaces upcoming rehearsals in the authorized `SpaceId`, pauses automatically when hidden or locked, and routes consequential actions to the Decision Inbox (`ADR-0007`).

---

## 2. Architecture & Module Responsibilities

| Issue | Subsystem & Schema | Primary Modules | Core Guarantees |
| --- | --- | --- | --- |
| `#292` | User-Owned Record Store (`rustic-data-ownership-v1`) | `docs/architecture/ADR-0011-user-owned-data-and-live-components.md`, `crates/continuum/src/data_ownership/{records,records_types,records_codec,records_export}.rs` | Open `Notes` & `CalendarEvents` schemas over real `RusticFS`; uninstall revokes writer grants without deleting records; zero global read; transactional revision conflicts & rollback on interrupted schema migration. |
| `#293` | Live Components Bus (`rustic-live-components-v1`) | `crates/continuum/src/data_ownership/{live_components,live_descriptor}.rs` | Inert typed `ComponentDescriptor` (`LiveReference`, `PinnedReference`, `ExportedCopy`), ordered coalescing, cycle rejection (`CyclicReferenceRejected`), single offline catch-up, stale outage state, and revocation wipe (zero lingering subscriptions). |
| `#298` | Declarative Recipes & `#291` Rehearsal Planner (`rustic-recipes-v1`) | `crates/continuum/src/data_ownership/{recipes,recipes_rehearsal}.rs` | Reusable template separated from personal data; registered native components only; Studio handoff for unsupported logic; permission-diff review; schema evolution & clean recipe removal retaining records. |
| `#297` | Morph Reversible Semantic Layouts (`rustic-morph-v1`) | `crates/ui/src/composable_desktop/{morph_contract,morph,morph_verify}.rs` | Declarative layout contract, 6 presets, pinned `Save`/`Print`/`Share`, visual editor + validated offline text-to-layout proposal, non-mutating preview, `Super+Alt+M` reset, schema-upgrade fallback, interrupted-save recovery, unconditional mandatory-warning/`ADR-0007`-approval/security protection, `simplified_layout_is_not_access_control == true`. |
| `#299` | Permission-Scoped Ambient Desktop (`rustic-ambient-v1`) | `crates/ui/src/composable_desktop/{ambient,ambient_fixtures}.rs` | 9 fixture panels (`ServiceHealth`, `Backups`, `PullRequests`, `OdooTasks`, `Builds`, `Agents`, `CalendarEvents`, `Devices`, `ResourceConsumption`), honest `Healthy`/`Stale`/`Unavailable`/`Error` states, read-only connectors (`credentials_embedded == false`), view-vs-action Decision Inbox handoff, batched updates, hidden-panel pausing, lock/space redaction, and fault isolation (`desktop_input_stalled == false`). |
| `M136` | Live `service:sys` Broker Actions (`rustic-composable-broker-v1`) | `apps/rbus-broker/src/composable_ops.rs` | Exposes `sys.record_store_op`, `sys.live_component_sync`, `sys.morph_layout_apply`, and `sys.ambient_panel_status` under `ADR-0002` `READ`/`WRITE` gating and Clean Edition (`0% AI`). |

---

## 3. Overhead & Idle Wakeup Baselines

### 3.1 Ambient Desktop Idle Wakeup & Traffic Scaling (`benchmark_idle_scaling`, 60 s window, 10 s batch cadence, 4 hidden panels)

| Active Panels | Hidden Panels | Coalesced Wakeups / min | Unbatched Polls / min | Saved Wakeups | Traffic / min (128 B/poll) | Memory Budget |
| --- | --- | --- | --- | --- | --- | --- |
| `0` | `4` | `0` | `0` | `0` | `0 B` | `0 B` (`<= 128 KiB`) |
| `1` | `4` | `6` | `6` | `0` | `768 B` | Bounded (`<= 16 KiB`/panel) |
| `3` | `4` | `6` | `18` | `12` | `2,304 B` | Bounded (`<= 128 KiB` total) |
| `9` | `4` | `6` | `54` | `48` | `6,912 B` | Bounded (`<= 128 KiB` total) |

- **Coalescing:** Active panels share a single scheduled cadence wakeup (`6/min` at `10 s` cadence regardless of mounting `1`, `3`, or `9` panels), while hidden/other-space/locked panels generate **0 wakeups and 0 bytes**.
- **Fault Isolation:** Any poll exceeding `MAX_PANEL_POLL_BUDGET_MS` (`50 ms`) or returning malformed/oversized/secret-tainted payloads isolates to `AmbientHealthStatus::Error` with quarantine backoff while sibling panels stay `Healthy` and `desktop_input_stalled == false`.
- **Shared Record Store vs App-Private Baseline (`#292`):** Measured in `crates/continuum` over real `RusticFS` comparing shared schema metadata + revision journal overhead against duplicated per-app private stores (detailed in `ADR-0011`).

---

## 4. Verified Negative Cases & Fail-Closed Security Boundaries

| Negative Case | Issue | Trigger | Guaranteed Fail-Closed Result |
| --- | --- | --- | --- |
| Global read or vendor lock-in | `#292` | Client requests `global_read=true`, `vendor_account=true`, `/vault` path, or uses revoked uninstalled client ID | `RBusError::Denied` / `RBusError::Revoked`; records survive uninstall intact for fresh-granted clients. |
| Racing concurrent record edits | `#292` | Two writers submit updates against stale `expected_rev` | `ConcurrentRevisionConflict` / `RBusError::Conflict`; zero silent overwrite. |
| Cyclic live component graph | `#293` | Self-referential or cyclic `LiveReference` subscription | `CyclicReferenceRejected` / `RBusError::Invalid`; bounded queues prevent loops. |
| Live outage or revoked access | `#293` | Source outage or grant revocation on live views + prior exported copies | Views mark `stale` (never `healthy`), revocation drops subscriptions & wipes cache; explicitly reports `exported_copy_recallable == false`. |
| Unregistered recipe component | `#298` | Recipe invokes arbitrary code or unregistered widget | `UnregisteredComponentRejected`; unsupported logic handed off to Studio boundary. |
| Hiding mandatory warning / relabeling approval | `#297` | Visual edit, text proposal, broker call, or crafted serialized profile tries to hide `MandatoryWarning` or hide/relabel `Adr0007Approval` / `SecurityIndicator` | Unconditionally rejected with `MandatoryControlProtected` / `RBusError::Denied`. |
| Treating simplified UI as ACL | `#297` | Checking whether `Simplified` / `ChildFriendly` grants or restricts protected actions | `simplified_layout_is_not_access_control == true`, `authority_unchanged == true`; `ADR-0002` governs access solely. |
| Malformed / interrupted layout save | `#297` | Truncated profile missing `MORPH_PROFILE_END` or bad checksum | `InterruptedSave` / `MalformedLayout`; `recover_morph_profile` restores LKG or clean default with mandatory controls intact. |
| Stale/unknown/failed ambient shown Healthy | `#299` | Never-polled, `Unknown`, past `update_deadline_ms`, `Disconnected`, `Timeout`, `Fault`, or `>50 ms` slow poll | Strictly `Unavailable`, `Stale` (including authorized offline snapshots), or `Error`; `stale_or_bad_shown_as_healthy == false`. |
| Write connector or embedded credentials | `#299` | Panel spec/prompt with `read_only=false`, `credentials_embedded=true`, `sk-`, `Bearer `, `password=`, `/vault` | `WriteConnectorForbidden` / `EmbeddedCredentialsForbidden` / `RBusError::Denied`. |
| Lock-screen or cross-space ambient leak | `#299` | Screen locked or switching `work -> personal` with planted private strings | Panels pause & redact (`[REDACTED: LOCKED]` / `[REDACTED: HIDDEN SPACE]`); `leaked_private_or_cred_count == 0`. |
| Inline consequential action in panel | `#299` | Triggering service restart / PR merge / payment from ambient panel | `executed_in_panel == false`, `routed_to_decision_inbox == true`, `requires_adr0007_confirmation == true`. |

---

## 5. Reproduction & Verification Steps

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# 1. Formatting and strict Clippy lints (host + bare-metal #![no_std])
cargo fmt --all -- --check
cargo clippy -p rustic-ui -p rustic-rbus-broker --all-targets --locked -- -D warnings
cargo clippy -p rustic-ui -p rustic-rbus-broker --target x86_64-unknown-none --locked -- -D warnings

# 2. UI Morph & Ambient tests (default features + Clean Edition --no-default-features)
cargo test -p rustic-ui --locked
cargo test -p rustic-ui --no-default-features --test morph_and_ambient --locked

# 3. Live RBus Broker tests (default features + Clean Edition --no-default-features)
cargo test -p rustic-rbus-broker --locked
cargo test -p rustic-rbus-broker --no-default-features --locked

# 4. Data Ownership, Live Components & Recipes tests (crates/continuum)
cargo test -p rustic-continuum --locked

# 5. Workspace modularity ceilings & architectural invariants
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

---

## 6. Honest Scope & Limitations

1. **Inert Components & Declarative Recipes Only (`ADR-0011`):** Live Components (`#293`) and App Recipes (`#298`) intentionally support inert typed views and registered native components only; arbitrary executable third-party widgets remain deferred pending independent sandbox isolation review.
2. **Exported Copies Cannot Be Recalled (`#293`):** Revoking a Live Component subscription stops future updates and wipes protected caches, but previously exported standalone copies (`ExportedCopy`) are ordinary data outside live revocation (`exported_copy_recallable == false`).
3. **Deterministic Offline Proposals (`#297`/`#299`):** Optional text-to-layout and ambient panel proposals use deterministic local keyword parsers validated against declarative contracts and security boundaries, preserving 0% AI Clean Edition parity; free-form generative layout synthesis is not claimed.
4. **Host Fixture vs Booted Compositor/Network Scope:** Automated tests verify `#![no_std]` compilation (`x86_64-unknown-none`), two fixture Morph apps across LargeText/HighContrast/Compact viewports, 9 fixture Ambient panels, coalesced wakeup benchmarks, fault isolation, and live `rbus-broker` authorization; live third-party SaaS connectors (GitHub/Odoo/CalDAV) over physical networks remain out of offline fixture scope.
