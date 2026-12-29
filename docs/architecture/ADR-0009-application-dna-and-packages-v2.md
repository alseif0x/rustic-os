<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0009: Authoritative Application DNA (`rustic-app-dna-v1`) and Backward-Compatible Packages v2 (`RUSTPKG2`)

Status and date: **Adopted design decision & Tier-1/broker implementation (2026-12-29)** for Wave 3 (`M124`, issues `#337` and `#285`).

Preserved ADRs (zero ADRs superseded):
- [ADR-0002](ADR-0002-authority-and-delegation.md): kernel-authenticated subjects, zero coarse tiers, `authority != autonomy != confirmation`, explicit finite-TTL grants, O(1) revocation, discovery grants zero authority, manual-first recovery without AI.
- [ADR-0004](ADR-0004-capability-microkernel-and-smp.md): Ring-0 kernel remains completely ignorant of Application DNA, `.rpkg` formats, and package receipts.
- [ADR-0005](ADR-0005-vfs-and-rusticfs-cow.md): `RusticFS` on-disk layout remains 100% unchanged; receipts (`/var/pkg/*.meta`, `/var/pkg/*.dna`) are ordinary files and pre-install/pre-remove rollback uses existing O(1) CoW snapshots.
- [ADR-0006](ADR-0006-rbus-semantic-ui-and-web.md): typed binary `RBus` schema discovery (`list`/`describe`) and semantic UI remain live runtime interfaces.
- [ADR-0007](ADR-0007-agent-system.md): Clean Edition no-silent-AI-reinstall gates, exact-content approvals, hardware-only Trusted System Prompts, and SHA-256 chained audit logs are preserved verbatim.

---

## 1. Context and Inventory of the Four Existing Descriptors

Prior to `M124`, RusticOS accumulated four separate application/package descriptors serving distinct lifecycle stages with overlapping or duplicated fields and no unified contract for UI controls, typed actions, data ownership, document migration, or dependency lifecycle:

| # | Existing Descriptor | Location | Wire / Text Format | Current Fields & Role | Gaps Addressed by `ADR-0009` |
| --- | --- | --- | --- | --- | --- |
| **1** | **Bootstrap Admission Manifest** | `tools/application.py` (`apps/*/app.toml` -> `*.manifest`) | 128-byte binary `RUSTAPP\0` (`schema = 2`, `process_abi = 65536`, `ipc_version = 1`) | `identity`, `executable`, 3-part `version`, 6 kernel bootstrap request bits (`ipc`, `diagnostic`, `block`, `console`, `control`, `device`), `artifact_sha256` | Scoped strictly to Ring-0/supervisor bootstrap admission of first-party boot binaries; carries zero UI, action, schema, dependency, or user-data ownership metadata. |
| **2** | **Signed Package Archive v1** | `crates/pkg/src/format.rs` | Binary `RUSTPKG1` (`VERSION = 1`), Ed25519 header signature + SHA-256 file table | `name`, `version`, `signer_pubkey`, `files: [{path, executable, bytes}]` | Verifies archive integrity and path safety, but lacks target `arch`, host ABI window, distribution `channel`, pinned `source_identity`, typed DNA, dependency specs, and `PackageOwned`/`Cache`/`UserData` classification. |
| **3** | **External SDK / Launcher `.app` Stub** | `tools/rustic_pkg_sdk.py` (`rustic-app.toml` -> `/apps/<name>.app`) | Plain UTF-8 `key=value` text | `name` (title), `exec`, `desc`, `keywords` | Used by Spotlight/App Store UI for display & launch, but unvalidated against package signatures, permissions, actions, or upgrade compatibility. |
| **4** | **Live `RBus` Service Schema** | `crates/rbus/src/schema.rs` | Binary `RBSD` / `RBSL` / `RBSR` (`SCHEMA_WIRE_VERSION = 1`) | `ServiceDesc { name, version, description, actions: [ActionDesc { name, required_action: ActionMask, params }] }` | Authoritative for live runtime `RBus` service introspection (`list`/`describe`), but only exists while a service is running; does not cover static install-time verification, UI controls, data schemas, document migration, or package removal. |

**Problem:** Without a single authoritative static application descriptor embedded inside signed packages, documentation, action discovery, accessibility labels, regression tests, upgrade diffs, and package uninstall boundaries drift apart across tools and channels.

---

## 2. Decision: Authoritative Application DNA (`rustic-app-dna-v1`)

Introduce **`ApplicationDna`** (`APP_DNA_SCHEMA_VERSION = "rustic-app-dna-v1"`) in pure `#![no_std]` `#![forbid(unsafe_code)]` `crates/pkg/src/dna.rs` (with cohesive submodules `validate`, `codec`, `generate`, `migration`) as the **single authoritative static source of truth** for packaged applications.

### 2.1 Authoritative Field Ownership Matrix

Each subsystem keeps one clear, acyclic responsibility:

| Layer / Artifact | Authoritative Owner | Exclusively Owned Fields | Strictly Non-Authoritative / Derived |
| --- | --- | --- | --- |
| **`ApplicationDna` (`rustic-app-dna-v1`)** | `crates/pkg/src/dna.rs` (embedded & signed in `RUSTPKG2`) | Package identity (`id`, `version`, `arch`, `abi_min`, `abi_max`, `publisher_id`, `channel`, `provenance`, `update_policy`), `UiControlDecl` (`id`, `a11y_label`, `role`, `shortcut`), `ActionDecl` (`id`, `schema_version`, `params`, `effect_class`, `human_only`, `deprecated`, `removed_in`), `DataSchemaDecl`, `FormatDecl`, `DependencySpec`, advisory `RequestedPermission`, `QuotaDecl`, `DataPathDecl` (`PackageOwned` / `UserData` / `Cache`), `ComponentDecl`, `ConformanceFixtureDecl` | NEVER grants runtime `ADR-0002` authority; cannot override live broker grants or edition policy. |
| **Bootstrap `RUSTAPP\0`** | `tools/application.py` + `apps/supervisor` | Static boot-module ELF SHA-256 and Ring-0 bootstrap channel/device admission bits for early init | Not used for userland `.rpkg` installation or app capability discovery. |
| **Launcher `.app` stub** | `tools/rustic_pkg_sdk.py` / desktop launcher | Lightweight display shortcut (`name`, `exec`, `desc`, `keywords`) projected for Spotlight/Store UI | Subordinated to signed `ApplicationDna` for install/upgrade/inspect truth. |
| **Live `RBus` `ServiceDesc`** | `crates/rbus/src/schema.rs` + `apps/rbus-broker` | Active runtime RPC contract (`list`/`describe`) and required `ActionMask` per live endpoint | Runtime introspection only; static install-time validation and uninstall ownership stay in `crates/pkg`. |
| **Runtime Authority & Audit** | `apps/rbus-broker` (`AuthorityTable`, `AuditChain`) | Live `ADR-0002` grants, TTLs, O(1) revocation, exact-content approval tickets, Clean Edition enforcement | Never inferred from DNA `requested_permissions` or discovery output. |

### 2.2 Fail-Closed Validation Rules (`validate_dna`)

`validate_dna` runs before signing, during `decode_dna`, and during `PackageV2::decode_and_verify` strictly before any filesystem write. It rejects:
1. Unrecognized `schema_version` (`!= "rustic-app-dna-v1"`).
2. Duplicate IDs across `ui_controls`, `actions`, action `params`, `data_schemas`, schema `fields`, `formats`, `dependencies`, `components`, `conformance_fixtures`, and `data_paths`.
3. Missing or whitespace-only `a11y_label` on any `UiControlDecl`.
4. Conflicting or forbidden `RequestedPermission` declarations:
   - Mixing `deny`/`exclusive` with positive grant tokens (`read`, `write`, etc.) in one entry or declaring the same `resource` as both denied/exclusive and granted;
   - Wildcard scopes (`*`, `/`) or coarse `ADR-0002`-forbidden tiers (`all`, `total`, `low`, `medium`, `high`);
   - Sensitive system/vault paths (`/vault`, `/vault/...`, `/etc/shadow`, `/etc/agents/policy`).
5. Unsupported `arch` (outside `x86_64`, `aarch64`, `riscv64`, `wasm32`, `noarch`) or invalid ABI window (`abi_min == 0 || abi_min > abi_max`).
6. Path traversal (`..`, `.`, `//`, relative paths, control chars, backslashes), `PackageOwned`/`Cache` targeting `/home` or `/var/data`, `UserData` targeting `/bin`/`/usr`/`/lib`/`/boot`/`/etc/pkg`/`/var/pkg`, or any exact/prefix overlap between `UserData` and `PackageOwned`/`Cache` paths.
7. Self-dependencies or inverted dependency version windows (`min_version > max_version`).

### 2.3 Deterministic Artifact Generation & Versioned Document Migration

Four pure, order-independent generators sort all records by stable ID so repeated runs are byte-identical (`run1 == run2`):
- `generate_user_help(&dna)` — Markdown user help including UI shortcuts, action signatures, formats, advisory permissions disclaimer, and data classes.
- `generate_action_discovery(&dna)` — canonical JSON action & UI discovery manifest explicitly stamping `"authority_granted": false`.
- `generate_regression_tests(&dna)` — deterministic conformance/a11y/revocation/data-preservation test matrix.
- `generate_upgrade_report(&old_dna, &new_dna)` — structured diff (`added_actions`, `removed_actions`, `changed_actions`, `permissions_expanded`, `permissions_narrowed`, `schema_changes`, `format_changes`, `abi_changed`, and `UpgradeCompatibility::{Compatible, CompatibleWithMigration, Breaking}`).

For document evolution, `preview_document_migration` and `migrate_note_document` (illustrated by the built-in **Notes App v1 -> v2** fixture and `notes-cli` second client) enforce:
- Explicit read-only preview BEFORE mutating any user document;
- Default population for newly added optional v2 fields (`tags`, `pinned`);
- Lossless round-trip preservation of unrecognized extension keys (`unknown_fields`);
- Explicit `MigrationLoss` reporting (requiring explicit `allow_lossy` opt-in when v1 `legacy_color` moves into `unknown_fields["v1.legacy_color"]`);
- Hard refusal of incompatible formats (`notes-rtf-v1` against Notes v2) and lossy downgrades.

---

## 3. Backward-Compatible `.rpkg` v2 (`RUSTPKG2`) Evolution

### 3.1 Why `.rpkg` Stays Canonical (No Competing Extension)

We explicitly keep **`.rpkg`** as RusticOS's single canonical package file extension rather than introducing a second extension (such as `.rpkg2` or `.rdna`):
- Users, offline archives, `RepoIndex` manifests, `pkg install`, `pkg fetch`, and external SDK workflows continue using one uniform `.rpkg` artifact type.
- Format version dispatch uses the 8-byte magic header inside the file (`RUSTPKG1` vs `RUSTPKG2`) via `AnyPackage::decode_and_verify`, guaranteeing 100% backward compatibility with all existing `RUSTPKG1` packages and `tools/mkfs` tests.
- Existing `/var/pkg/<name>.meta` v1 receipts parse identically into `InstallReceipt` with all v2 fields defaulting cleanly (`format_version = 1`, `channel = None`, `source_identity = None`, `dna_sha256 = None`, empty dependency/cache/user-data lists, `auto_installed = false`), and v1 receipts re-encode byte-identically.

### 3.2 `RUSTPKG2` Binary Layout & Fail-Closed Verification Order

All integers are little-endian:

1. **Signed Header** (covered verbatim by Ed25519 signature):
   `magic ("RUSTPKG2", 8B) || format_version (2u32) || name (u16+UTF-8) || version (u16+UTF-8) || channel (u8: 1=Store, 2=PrivateRepo, 3=Community, 4=OfflineArchive) || source_identity (u16+UTF-8) || signer_pubkey (32B) || dna_len (u32) || dna_sha256 (32B) || file_count (u32) || payload_sha256 (32B)`
2. **Signature:** 64-byte Ed25519 signature over the exact Signed Header bytes.
3. **DNA Payload:** `dna_len` bytes of canonical `encode_dna(&dna)` UTF-8 text (`<= 64 KiB`).
4. **File Table v2:** `file_count` entries of `path (u16+UTF-8) || flags (u8: 0x01=executable) || file_class (u8: 1=PackageOwned, 2=Cache) || data_len (u32) || data`. `UserData` has **no** valid `FileClass` tag and `/home`, `/var/data`, `/vault`, `/var/pkg`, and DNA `UserData` overlaps are rejected unconditionally.

Verification executes strictly in order BEFORE any filesystem write or snapshot creation:
`framing & bounds -> trusted signer key (constant-time) -> Ed25519 signature -> SHA-256(dna_bytes) & SHA-256(file_table_v2) -> decode_dna + validate_dna -> header/DNA consistency -> classified path safety`.

### 3.3 Shared Cross-Channel Activation Gate (`validate_activation`)

Packages arriving via `Store`, `PrivateRepo`, `Community`, or `OfflineArchive` pass through the exact same `validate_activation` check:
1. Target `arch` matches host (`noarch` or exact host arch) -> else `PkgError::IncompatibleArch`.
2. Host ABI lies inside `abi_min..=abi_max` -> else `PkgError::IncompatibleAbi`.
3. Clean Edition policy blocks AI/assistant/MCP packages unless `allow_ai = true` -> else `PkgError::CleanEditionAiBlocked`.
4. Upgrades pin both `source_identity` and `signer_pubkey` against the installed receipt unless `allow_source_migration = true` -> else `PkgError::SourceMismatch`.
5. Every `DependencySpec` in `dna.dependencies` is installed and within `[min_version, max_version]` -> else `PkgError::DependencyMissing`.
6. Computes advisory `PermissionDiff` and `UpgradeReport` prior to disk mutation.

---

## 4. Dependency Refcount GC, UserData Preservation, and Live `service:pkg` RBus API (`#285`)

### 4.1 Receipt Persistence & Refcount Removal

- Installing a `RUSTPKG2` archive captures an O(1) `RusticFS` CoW snapshot (`pkg-pre-<name>-<seq>`), writes `PackageOwned` and `Cache` files, stores verified canonical DNA at `/var/pkg/<name>.dna`, and writes an extended `/var/pkg/<name>.meta` receipt (rolling back automatically on any write failure).
- Removing a package via `PkgManager::remove_package(fs, name, force, purge_cache)`:
  1. Scans `/var/pkg/*.meta` receipts to compute live `dependents` and `dependency_refcount`.
  2. Fails closed with `PkgError::DependencyInUse` if any installed package depends on `name` (unless `force == true`), with zero disk writes.
  3. Captures an O(1) pre-remove CoW snapshot (`pkg-pre-rm-<name>-<seq>`).
  4. Unlinks ONLY `PackageOwned` files (and `Cache` files if `purge_cache == true`), strictly preserving all `/home`, `/var/data`, `/vault`, and DNA-declared `UserData` paths.
  5. Removes `/var/pkg/<name>.meta` and `/var/pkg/<name>.dna`.
  6. Iteratively garbage-collects orphaned `auto_installed` dependencies whose refcount dropped to `0` within the same pre-remove CoW snapshot, returning `RemoveReceipt` with removed files, preserved user-data dirs, and `gc_removed_dependencies`. Manual `pkg.rollback` restores both the package and GC'd dependencies in O(1) without AI.

### 4.2 Live `service:pkg` RBus Endpoints

| Action | Required `ADR-0002` Right | Behavior |
| --- | --- | --- |
| `pkg.install` | `service:pkg:ADMIN` | Transparently verifies and installs both `RUSTPKG1` and `RUSTPKG2` (preserving dev-key rejection and Clean Edition AI checks). |
| `pkg.remove` | `service:pkg:ADMIN` | Enforces dependency refcount blocking, captures `pkg-pre-rm-*` snapshot, unlinks package-owned (and optional cache) files, preserves `/home` and `/var/data`, GCs orphaned `auto_installed` deps. |
| `pkg.inspect` | `service:pkg:READ` | Returns installed receipt metadata, verified `ApplicationDna` actions/controls/advisory permissions, and live `dependents` / `dependency_refcount`. |
| `pkg.upgrade_diff` | `service:pkg:READ` + workspace `READ` on `path` | Read-only verification and upgrade diff preview (`added_actions`, `removed_actions`, permission diffs, schema changes, compatibility verdict, activation check) with zero disk writes. |

---

## 5. `ADR-0002`, `ADR-0005`, and `ADR-0007` Preservation & Verification Scope

- **`ADR-0002` preserved:** `RequestedPermission` in DNA and `generate_action_discovery` never confer runtime grants. All `UI`, `CLI`, and `agent` callers are authorized strictly by `rbus-broker` live grants on every call; post-discovery revocation immediately rejects `pkg.inspect`, `pkg.upgrade_diff`, and `pkg.remove` with zero mutations.
- **`ADR-0005` preserved:** Zero `RusticFS` superblock, B+Tree, or block-format changes.
- **`ADR-0007` preserved:** Clean Edition AI blocking runs before disk writes on both v1 and v2 packages, dev signing keys remain rejected without explicit `/etc/pkg/allow-dev-keys`, and audit anchors flush before every install/remove/rollback snapshot.
- **Honest verification boundary:** Tier-1 host Rust tests (`crates/pkg/tests/dna_and_pkg_v2.rs`, `apps/rbus-broker/src/engine/pkg_v2_ops.rs`) and `x86_64-unknown-none` `#![no_std]` compilation validate the codec, validator, generators, migration preview, refcount GC, Clean Edition blocking, and post-discovery grant revocation. Full guest-booted UEFI QEMU interactive install/remove/rollback smoke tests remain a separate Tier-2 validation step and are not claimed complete by Tier-1 host tests alone.
