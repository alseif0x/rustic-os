<!-- SPDX-License-Identifier: Apache-2.0 -->

# Living Objects, Frozen Object Offers, Bidirectional DLP, and Typed Universal Clipboard (`M125`)

This guide is the unified user and developer reference for RusticOS Wave 3 / `M125`:

- **Living Objects Registry & Keyboard Action Picker** (`#263` — `rustic-living-objects-v1`, `crates/agent/src/living_objects.rs`)
- **Frozen `ObjectOffer`, Bidirectional Outbound/Inbound DLP Gate & Anchored Patches** (`#255` + `#250` §2 — `rustic-object-offer-v1`, `crates/agent/src/object_offer.rs`, `apps/rbus-broker/src/living_object_ops.rs`)
- **Typed Universal Clipboard, Local Table Transformations & Secret Exclusion** (`#269` — `rustic-universal-clipboard-v1`, `crates/ui/src/universal_clipboard.rs`, `crates/ui/src/compositor/shell_state.rs`)
- **Unified Workflows, Security Guarantees & Honest Boundaries** (`#262` — this document)

All components enforce the active RusticOS security invariants from [ADR-0002](architecture/ADR-0002-authority-and-delegation.md), [ADR-0006](architecture/ADR-0006-rbus-semantic-ui-and-web.md), and [ADR-0007](architecture/ADR-0007-agent-system.md): zero ambient authority, zero coarse permission tiers, hardware-only confirmation for side effects, strict local-vs-remote disclosure separation, and passive-data-only handling of untrusted content.

---

## 1. Architecture Overview

```mermaid
flowchart LR
    Sel["User Selection / Copy"] --> Sniff["Bounded Sniffer (<= 4 KiB)\nextension_mismatch check"]
    Sniff --> Reg["LivingObjectRegistry\n(rustic-living-objects-v1)"]
    Reg --> AP["Keyboard Action Picker\n0 content bytes sent on discovery"]
    AP --> Offer["ObjectOffer (FrozenReadOnly)\nrustic-object-offer-v1"]
    Offer --> OutDLP["Outbound DLP Gate\nLocalAgent vs RemoteModel"]
    OutDLP --> Worker["Deterministic Local Engine\nor Authorized Worker"]
    Worker --> InDLP["Inbound DLP + AnchoredPatch\nrevision check + conflict guard"]

    Sel --> Clip["UniversalClipboard\nrustic-universal-clipboard-v1"]
    Clip --> Sens["Sensitivity & Secret Guard\nSecret/ProtectedInput -> ephemeral only"]
    Clip --> Picker["ClipboardTransformPicker\nHTML/MD/JSON/CSV/TSV + target recheck"]
    Clip --> Peer["PeerTransferOffer\nsingle-item only + live PeerGrant"]
```

### 1.1 Living Objects Registry & Action Picker (`#263`)

Implemented in `#![no_std]` + `#![forbid(unsafe_code)]` under `crates/agent/src/living_objects.rs`:

- **Bounded Content-Type Detection (`detect_content_type`):** Inspects magic bytes and structural headers (`%PDF-`, PNG/JPEG magic, JSON object/array, invoice fixture header, HTML/CSV/Markdown/UTF-8 text) strictly bounded by `MAX_SNIFF_BYTES = 4096`. Flags **misleading extensions** explicitly via `extension_mismatch: bool` (for example, an ELF binary or JSON object renamed to `.txt` or `.invoice`).
- **Authenticated Handler Registry (`LivingObjectRegistry`):** Registers `ObjectHandlerDesc` records bound to an authenticated `publisher_id`, `schema_version`, supported `ContentType`s, `min_selection..=max_selection`, `max_bytes`, required `ActionMask`/scopes, `EffectClass` (`ReadOnly`, `LocalWrite`, `AccountingWrite`, `RemoteEnrichment`), `ExecutionLocation` (`LocalDeterministic` vs `RemoteModelEnrichment`), and `confirmation_required: bool` (mandatory for accounting writes or reminder mutations).
- **Explicit Collision Resolution (`PreferredHandlerPolicy`):** When two handlers compete for the same type and action, RusticOS never silently replaces an existing preferred handler (`CollisionResolution::ExplicitChoiceRequired` or explicit pinned preference).
- **Package Lifecycle Cache Invalidation:** Upgrading or removing a handler package calls `invalidate_package_handlers(package_id, new_version)` so stale descriptors are never dispatched.
- **Zero-Content Discovery (`ActionPickerView`, `discover_object_actions`):** Discovery inspects only bounded metadata and content-type tags (`content_bytes_sent_during_discovery == 0`). Each keyboard-indexed entry displays provider identity, local-vs-remote execution badge, default flag, preview summary, and concrete disabled reasons (incompatible version, oversized payload, selection count mismatch, missing grant, malformed input).
- **Deterministic Offline Invoice Fixture Engine:** `InvoiceDocument`, `extract_invoice`, `compare_invoices`, and `detect_duplicate_invoices` compare two selected invoice fixtures completely offline using exact integer minor-unit totals, field citations, and explicit uncertainty markers, reading **only** the passed scoped object references (unrelated sibling files in the same folder are never opened).
- **Post-Preview Re-Authorization (`dispatch_living_action`):** Re-checks live `CallerAuthView` grants after preview; grants revoked between preview and dispatch fail closed with zero modification to originals.

### 1.2 Frozen `ObjectOffer`, Bidirectional DLP Gate & Anchored Patches (`#255` + `#250` §2)

Implemented in `crates/agent/src/object_offer.rs` and wired into `apps/rbus-broker/src/living_object_ops.rs` (`5` typed `service:agent` RBus actions: `object_discover`, `object_offer_create`, `object_offer_preview`, `object_offer_apply`, `object_offer_revoke`, compatible with Clean Edition `--no-default-features`):

- **Default `OfferMode::FrozenReadOnly`:** Every `ObjectOffer` (`rustic-object-offer-v1`) freezes `offer_id`, `source_app`, `source_path`, `source_revision`, `representation` (`SelectedText`, `SelectedTable`, `DiagnosticSnapshot`, `DocumentExcerpt`, `FolderListing`, `TwoDocComparison`), `purpose`, `recipient`, `destination` (`LocalAgent` vs `RemoteModel`), `expires_tick`, `max_bytes`, and `allowed_ops`. `LiveReference` and `RecursiveFolder` require explicit opt-in flags.
- **Exact Serialized Payload Preview (`preview_object_offer`):** Produces the exact bytes that would cross the boundary, stripping neighboring paragraphs, hidden table columns, comments, adjacent paths, and unselected metadata before approval.
- **Bidirectional DLP Gate (`DlpGate`, `DlpScanResult`):**
  - *Outbound:* Scans for private markers (`PRIVATE_MARKER`, `sk-`, `ghp_`, `Bearer `, `password=`, `/vault/`, PEM private keys, card/SSN-style markers) before bytes leave the source app. Enforces strict `LocalAgent` vs `RemoteModel` separation (`RemoteDisclosureDenied` whenever only local access was granted).
  - *Inbound:* Scans returned `AnchoredPatch` responses against prompt-injection and authority-escalation attempts (`instructions_cannot_grant_authority`), re-verifies `expected_revision` and `offer_id` scope at apply time, builds a diff preview, supports clean rejection, and detects concurrent human edits without silently overwriting user work.
- **Concrete Adapters:** `EditorSelectionAdapter`, `DiagnosticAdapter`, bounded `FolderPreviewAdapter` (`max_entries` + explicit recursion opt-in), and `TwoDocComparisonAdapter`.

### 1.3 Typed Universal Clipboard & Compositor Secret Guard (`#269`)

Implemented in `#![no_std]` + `#![forbid(unsafe_code)]` under `crates/ui/src/universal_clipboard.rs` (`sensitivity.rs`, `table.rs`, `table_json.rs`, `store.rs`, `picker.rs`) with a minimal secret-exclusion hook in `crates/ui/src/compositor/shell_state.rs`:

- **Versioned Typed Entries (`rustic-universal-clipboard-v1`):** Supports `ClipboardRepresentation::{PlainText, Markdown, HtmlTable, Json, TabularCsv, ImageRef}` bounded by `MAX_CLIPBOARD_ITEM_BYTES = 65_536`, `MAX_CLIPBOARD_HISTORY_ITEMS = 16`, `MAX_TABLE_ROWS = 256`, and `MAX_TABLE_COLS = 64`. Every `ClipboardEntry` carries `entry_id`, `origin_app`, `origin_space_id` (`SpaceId`), `sensitivity` (`Normal`, `Confidential`, `Secret`, `ProtectedInput`), `created_tick`, `expires_tick`, `representations`, and `content_as_data_only = true`.
- **Strict Secret & Protected-Input Exclusion:**
  - `classify_sensitivity` honors authoritative explicit `Sensitivity::Secret` / `ProtectedInput` tags and protected origin apps (`password_field`, `vault`, `keyring`, `login_auth`, `trusted_prompt`), plus defense-in-depth heuristic detection (`is_excluded_secret_text`) for markers (`SECRET:`, `PRIVATE_MARKER`, `sk-`, `ghp_`, `Bearer `, `password=`, `/vault/`, `/etc/shadow`, `/etc/keyring`, PEM private keys, AWS `AKIA...`).
  - Excluded items set `excluded_from_history = true` and `active_ephemeral_only = true`: they **never** enter clipboard history, audit logs (logged only as `[REDACTED:SECRET]`), remote peer transfer offers, or transformation suggestions, and their buffers are zeroized immediately on `on_session_lock()` or `purge_expired(now_tick)`.
  - In the Aurora Forge compositor (`crates/ui/src/compositor/shell_state.rs`), `record_clipboard` and `record_clipboard_with_sensitivity` guard the `Super+V` `clipboard_history` ring using `is_excluded_secret_text` without altering ordinary desktop copy/paste behavior (`"hello"`, `"RusticOS"`, etc.), and `Desktop::clear_clipboard_on_lock()` wipes the ephemeral desktop clipboard buffer and closes the clipboard overlay.
- **Deterministic Local Table Conversions (`convert_representation`):** Converts cleanly across `PlainText` (TSV / pipe-table), `Markdown`, `HtmlTable` (`<table><tr><th>/<td>`), `Json` (array-of-objects and 2D matrix), and `TabularCsv` (RFC 4180), preserving UTF-8 Unicode (`ñ`, `€`, CJK, emoji), empty cells, and embedded delimiters (`\|`, quoted CSV commas/quotes, HTML entities `&amp;`/`&lt;`/`&gt;`/`&quot;`/numeric entities, JSON escapes & surrogate pairs). Ragged grids, `colspan`/`rowspan > 1`, nested tables, malformed syntax, and oversized inputs fail visibly (`AmbiguousTable`, `MalformedInput`, `OversizedInput`).
- **Keyboard Transformation Picker & Target-Change Revalidation (`ClipboardTransformPicker`):** Lists built-in offline converters (`provider_id = "rusticos.clipboard.builtin"`, `confidence_pct = 100`) and optional registered handlers (`TransformHandlerDesc`: OCR, translation, code conversion) with explicit `Local` vs `Remote` destination, confidence, and `requires_separate_auth` (mandatory fail-closed for remote processing and database writes). Every preview freezes `(target_app, target_space_id, target_remote_peer, preview_generation)`; if the paste target changes before `commit_paste()`, commit fails closed with `TargetChangedRevalidationRequired`, wipes the stale preview, and preserves the original clipboard item intact.
- **Per-Space Isolation & Explicit Single-Item Peer Transfer:** Cross-space pastes (`Space A -> Space B`) require a live, matching `CrossSpaceApproval` (`SpaceBoundaryDenied` otherwise). Cross-device `PeerTransferOffer` structurally forbids bulk history synchronization (`single_item_only = true`, `history_synced = false`, `BulkHistorySyncForbidden`), rejects secrets (`SecretExcludedFromPeerTransfer`), and re-verifies the live `PeerGrant` at commit (`StaleRemoteGrant` if revoked or expired).

---

## 2. Offline / 0% AI Clean Edition Manual Workflows

Every core workflow works offline on Clean Edition profiles (`core`, `desktop`, `server`) with zero AI runtime installed:

1. **Manual Two-Invoice Comparison (No Model Required):**
   - Select two invoice fixtures in `Files` or pass both scoped references into `ActionPickerView`.
   - Choose the `LocalDeterministic` invoice comparison handler (`extract_invoice` -> `compare_invoices` -> `detect_duplicate_invoices`).
   - Review exact minor-unit totals, field citations, and uncertainty markers locally. Unselected sibling files in the directory are never accessed (`access_count == 0`).
2. **Manual Exact-Payload Inspection Without AI:**
   - Construct a `FrozenReadOnly` `ObjectOffer` using `EditorSelectionAdapter`, `DiagnosticAdapter`, or `FolderPreviewAdapter`.
   - Inspect `preview_object_offer` to verify neighboring paragraphs, comments, and hidden columns are excluded before handing bytes to any local tool.
   - Apply or reject returned `AnchoredPatch` diffs manually; concurrent human edits in the editor always trigger conflict review instead of silent overwrite.
3. **Offline Table Format Conversion (`UniversalClipboard`):**
   - Copy an HTML, Markdown, CSV, JSON, or TSV table in any app (`Ctrl+C`).
   - Open `ClipboardTransformPicker`, navigate with keyboard arrows/indices to the desired target format (`Markdown Table`, `HTML Table`, `JSON`, `CSV Table`, `Plain Text`), inspect `TransformPreview.diff_summary` and `transformed_output`, and commit paste (`Enter`) or cancel (`Escape`) without touching any remote service.

---

## 3. Keyboard Shortcuts & Accessibility

| Surface | Shortcut / Control | Behavior |
| --- | --- | --- |
| Desktop / Editor | `Ctrl+C` / `Ctrl+X` / `Ctrl+V` | Standard copy, cut, and paste; marked secrets stay ephemeral and never enter `Super+V` history. |
| Compositor Clipboard Ring | `Super+V`, `Escape` | Opens/closes Floating Clipboard History (`<= 8` non-secret items). `clear_clipboard_on_lock()` closes overlay and wipes active ephemeral buffer. |
| Living Objects Picker | Keyboard index `1..N`, `Up`/`Down`, `Enter`, `Escape` | Navigates `ActionPickerView` options sorted deterministically with local/remote badge and explicit disabled reasons; zero content bytes leave during discovery. |
| Clipboard Transform Picker | `select_next` / `select_prev` / `select_index`, `preview`, `commit_paste`, `cancel` | Keyboard-only format selection, diff preview inspection, target-change revalidation on commit, and lossless cancellation. |
| Side-Effect Confirmations | `ADR-0007` Trusted System Prompt (`>= 800 ms` hardware-only arming) | Required for accounting writes, remote model disclosure, database-writing transforms, and mission merges; synthetic RBus input is ignored. |

---

## 4. Negative Cases & Security Invariants

| Negative Case | Trigger | Guaranteed Fail-Closed Result |
| --- | --- | --- |
| Misleading file extension | ELF or JSON payload named `.txt` / `.invoice` | `detect_content_type` inspects `<= 4096` bytes and flags `extension_mismatch = true`; incompatible handlers disabled. |
| Unselected private sibling file | 3rd private file exists in same directory as 2 selected invoices | Scoped invoice comparison reads only the 2 selected objects (`3rd file access_count == 0`). |
| Competing handlers | Two publishers register handlers for the same content type + action | `CollisionResolution::ExplicitChoiceRequired`; existing preferred handler is never silently replaced. |
| Package upgrade / removal | Handler package upgraded or removed | `invalidate_package_handlers` clears stale entries immediately. |
| Private marker outside selection | `PRIVATE_MARKER` or `sk-...` placed in adjacent paragraph, hidden column, or comment | Stripped before serialization in `preview_object_offer`; outbound DLP confirms zero marker leakage. |
| Local-only grant vs remote model | Caller attempts `RemoteModel` offer with only local permission | Outbound DLP rejects with `RemoteDisclosureDenied`; zero bytes transmitted. |
| Prompt injection in returned patch | Returned `AnchoredPatch` attempts to self-authorize extra actions | Inbound DLP enforces `instructions_cannot_grant_authority` and rejects escalation. |
| Concurrent human edit | User edits target document while worker builds `AnchoredPatch` | `expected_revision` mismatch surfaces explicit conflict; human edits are preserved intact. |
| Ragged, merged, or oversized table | Unbalanced columns, `colspan="2"`, nested `<table>`, `> 64 KiB`, `> 256` rows, `> 64` cols | Fails visibly with `AmbiguousTable`, `MalformedInput`, or `OversizedInput`. |
| Marked secret / password field copy | `Sensitivity::Secret`, `ProtectedInput`, `password_field`, `SECRET:`, `sk-`, `ghp_`, `Bearer `, `password=`, `/vault/` | `excluded_from_history = true`, `active_ephemeral_only = true`; absent from history, logs (`[REDACTED:SECRET]`), transforms (`SecretExcludedFromTransform`), and peer offers (`SecretExcludedFromPeerTransfer`); wiped on lock or expiry. |
| Target change after preview | Active app, space, or remote peer changes between `preview()` and `commit_paste()` | Stale preview wiped, `TargetChangedRevalidationRequired` returned, original clipboard item preserved byte-for-byte. |
| Stale remote peer grant / bulk sync | `PeerGrant` revoked/expired between prepare and commit, or `single_item_only == false` | Rejected with `StaleRemoteGrant` or `BulkHistorySyncForbidden`; original clipboard item preserved intact. |

---

## 5. Reproduction & Verification Commands

Run all commands from the repository root with Rust toolchain on `PATH`:

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# 1. Formatting
cargo fmt --all -- --check

# 2. Universal Clipboard & Compositor Secret Guard (Part 2 — #269)
cargo clippy -p rustic-ui --all-targets --locked -- -D warnings
cargo test -p rustic-ui --locked
cargo test -p rustic-ui --test universal_clipboard --locked
cargo clippy -p rustic-ui --target x86_64-unknown-none --locked -- -D warnings

# 3. Living Objects, Frozen ObjectOffer, Bidirectional DLP & RBus Broker (Part 1 — #263 / #255)
cargo clippy -p rustic-agent -p rustic-rbus-broker --all-targets --locked -- -D warnings
cargo test -p rustic-agent -p rustic-rbus-broker --locked
cargo test -p rustic-rbus-broker --no-default-features --locked
cargo clippy -p rustic-agent -p rustic-rbus-broker --target x86_64-unknown-none --locked -- -D warnings

# 4. Workspace Modularity & Architecture Invariant Guards
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

---

## 6. Explicit Limits & Honest Validation Boundaries

### 6.1 Limits of Automatic Sensitivity & Secret Detection

- **Defense-in-depth, not magic:** Heuristic pattern matching (`is_excluded_secret_text` and outbound DLP patterns) catches explicit markers (`SECRET:`, `PRIVATE_MARKER`, `sk-`, `ghp_`, `Bearer `, `password=`, `/vault/`, PEM blocks, `AKIA...`) but **cannot** identify arbitrary unmarked human passwords, custom internal token prefixes, or obfuscated/base64-encoded secrets. Source applications MUST still tag sensitive copies explicitly with `Sensitivity::Secret` or `Sensitivity::ProtectedInput`.
- **False positives on documentation/code:** Copying documentation snippets or test vectors containing literal `sk-`, `ghp_`, `Bearer `, `password=`, or `/vault/` treats those snippets as ephemeral secrets (excluded from history and remote transfers) rather than failing open.
- **Pure safe-Rust buffer wiping (`#![forbid(unsafe_code)]`):** `wipe_string_buffer` and `wipe_bytes_buffer` overwrite backing `Vec<u8>` bytes with zeroes and pass the slice through `core::hint::black_box` before dropping capacity. Copies created by external host allocators, compiler register spills, or host OS swap are outside the guarantee boundary of an in-memory `#![no_std]` crate.

### 6.2 Limits of PDF, OCR, and Cross-Device Peer Transfers

- **PDF & binary sniffing:** Bounded sniffing (`MAX_SNIFF_BYTES = 4096`) verifies magic headers and extension mismatches without embedding a full PDF parser or rendering engine in `crates/agent`.
- **OCR & external transforms:** Built-in deterministic converters cover tabular text formats only. `ImageRef` OCR, translation, or code conversion require an explicitly registered `TransformHandlerDesc`; any `Remote` or `writes_database` handler is fail-closed unless paired with an active `SeparateTransformAuth`.
- **Cross-device peer transport:** `PeerTransferOffer` / `PeerGrant` enforce single-item transfer invariants, space boundaries, secret exclusion, and live grant re-checks at the clipboard contract layer. Encrypted network transport pairing and live multi-device synchronization daemons are out of scope for `M125`.

### 6.3 Honest Validation Scope Matrix

| Validation Domain | Status | What Is Proven |
| --- | --- | --- |
| `host_fixture` | **Verified** | All `#![no_std]` + `#![forbid(unsafe_code)]` unit/integration tests for `rustic-ui` (`universal_clipboard`, `v5_overlays_tiling`, compositor tests), `rustic-agent` (`living_objects_and_offer`), `rustic-rbus-broker` (default + Clean Edition `--no-default-features`), `x86_64-unknown-none` cross-target clippy, and Python modularity/arch invariant suites. |
| `booted_qemu` | **Partial (existing baseline only)** | Existing UEFI `-smp 2` QEMU suites verify the underlying compositor, `Super+V` clipboard ring, `RBus` broker, and `ADR-0007` Trusted Prompt; no new dedicated M125 guest-only QEMU scenario was added in this deliverable. |
| `physical_hardware` | **`untested`** | Real bare-metal x86_64 execution, physical multi-device peer transport, hardware IOMMU/TPM key sealing, and external OCR hardware accelerators are not tested in host CI. |
