<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Open Exit Export (`#323`) & `.rcapsule` Environment Transfer (`#305`) Guide

**Schemas:** `rustic-exit-export-v1` (with `v0 -> v1` migration) · `rustic-rcapsule-v1` · `rustic-portability-broker-v1` · **Invariants:** `ADR-0002` concrete fresh authority (`source_grants_copied == false`), `ADR-0005` zero `RusticFS` format changes, `ADR-0007` hardware-only confirmation, Clean Edition (`--no-default-features`, `0% AI`, `network_calls == 0`), `requires_rusticos_binary == false`.

Wave 4 Finale (`M135`) guarantees that users can leave RusticOS cleanly at any time with zero vendor lock-in (`#323`) and move reproducible app environments across compatible machines without carrying secrets or live grants (`#305`).

---

## 1. Open Exit Archive Format (`rustic-exit-export-v1`, `#323`)

An exit export is a standard **ZIP archive or plain directory** readable on Linux, macOS, or Windows without any RusticOS binary. Every file is indexed in UTF-8 `manifest.json` with exact `size_bytes`, 64-hex `sha256`, `kind`, `export_state: "complete"`, `expected_chunks`/`completed_chunks`, `lossy_conversions`, and `unresolved_references`.

### 1.1 Interoperability Coverage & Lossy Conversion Notes

| Data Category | Open Export Format | Interoperability Guarantee | Lossy Conversion / Honest Notes |
| --- | --- | --- | --- |
| **Documents** | UTF-8 Markdown / plain text (`.md`/`.txt`) | Preserves multilingual Unicode filenames & content (CJK, Arabic, Cyrillic, Latin). | Rich live app canvas states degrade to static UTF-8 text; noted in `lossy_conversions`. |
| **Attachments** | Raw binary/media files (`attachments/*`) | Verified byte-for-byte via SHA-256 against inventory & internal links. | Filesystem-specific xattrs/snapshots are flattened into manifest metadata. |
| **Contacts** | UTF-8 vCard 4.0 (`.vcf`) | Standard `BEGIN:VCARD` / `END:VCARD` importable by Thunderbird, macOS, Android, etc. | Local trust tags without vCard equivalents are serialized as notes or logged lossy. |
| **Calendars** | RFC 5545 iCalendar (`.ics`) | Preserves explicit IANA timezones (`TZID=`, `X-WR-TIMEZONE:`) validated offline. | Proprietary alarm hooks flatten to standard `VALARM` or text notes. |
| **Preferences & App Records** | Open UTF-8 JSON (`preferences/`, `apps/`) | Human-readable settings, compatible app inventory, and model settings. | App-internal binary caches and window geometry are omitted. |
| **Links & Project History** | Open UTF-8 JSON (`links/`, `history/`) | Internal targets cross-checked against inventory; deleted/external refs tracked. | Continuum causal CoW DAGs flatten into chronological revision JSON (`lossy_conversions`). |
| **Authorized Memories & Skills** | Open UTF-8 JSON / Markdown | Portable declarative skills and explicitly authorized non-`/vault` memories. | Excluded `/vault` items and private prompts are never exported. |
| **Automations** | Open UTF-8 JSON (`automations/*.json`) | **Always disabled on export & restore** (`enabled: false`, `enabled_on_import: false`). | Must be explicitly reviewed and re-enabled by the user after migration. |

- **Schema Evolution (`v0 -> v1`):** Legacy `rustic-exit-export-v0` manifests (`files`/`digest`/`bytes`/`type`/`workspace`/`created`/`status`/scalar `timezone`) deterministically migrate to `rustic-exit-export-v1` while forcing all automations disabled on restore.
- **Zero Secrets or Grants in Ordinary Exports:** Active sessions, `ADR-0002` grants (`active_grants`/`source_grants`), `/vault` paths, `.pem`/`.key` private keys, API keys (`sk-`, `ghp_`, `Bearer `), and `password=` material are unconditionally stripped (`leaked_secrets == 0`, `source_grants_copied == false`).

### 1.2 Separate Protected Credential Handoff & Hardware-Bound TPM/FIDO2 Replacement

Ordinary exit exports and `.rcapsule` archives **never** carry secrets. Exportable synthetic credentials require a strictly separate, explicitly invoked `ProtectedCredentialHandoff` encrypted with `ChaCha20-Poly1305` under a user-supplied transfer passphrase.

Hardware-bound credentials (TPM 2.0 PCR0-sealed keys and FIDO2/WebAuthn resident passkeys) are classified `NonExportableHardwareBound` and **cannot** be extracted:

1. **Before leaving or swapping machines:** Export your offline recovery key or secondary passphrase while the original system is unlocked.
2. **On the destination machine / OS:** Re-enroll a fresh FIDO2 security key with each relying party and bind new local disk/TPM sealing keys to the new hardware's PCRs.
3. **Never downgrade or bypass:** Hardware-bound keys fail closed with actionable replacement instructions rather than attempting insecure extraction.

---

## 2. `.rcapsule` Reproducible Environment Format (`rustic-rcapsule-v1`, `#305`)

A `.rcapsule` archive (ZIP or directory with `manifest.json`) packages an application's reproducible configuration, pinned dependencies, SPDX licenses, provenance, SHA-256 digests, and selected project files for transfer to another compatible machine.

### 2.1 `PortableRecipe` vs `CompleteOfflineBundle`

| Mode | Bundled Artifacts | Target Host Expectations | License & Redistribution Rule |
| --- | --- | --- | --- |
| **`portable_recipe`** | Manifest, pinned versions, SHA-256 hashes, project files & preferences. | Resolves pinned dependencies from target host / local mirror. | Open SPDX allowlist for redistributable deps; non-redistributable deps referenced only (`bundled: false`, `source_url`). |
| **`complete_offline_bundle`** | Same as above **plus** open-licensed redistributable dependency payloads for air-gapped transfer. | Stages offline without network access for bundled open deps. | **Never bundles non-redistributable/proprietary blobs** (`non_redistributable_bundled` fails closed); proprietary items remain external references. |

- **Personal History Opt-In:** `include_personal_history` defaults to `false`; resume/history records are excluded unless explicitly opted in.
- **Fresh Authority Required (`ADR-0002`):** Source-machine grants and sessions are never copied (`source_grants_copied == false`, `requires_fresh_grants == true`); destination staging creates an isolated workspace requiring brand-new local grants.

---

## 3. Standalone Non-RusticOS CLI Usage (`tools/rustic_exit_validator.py`)

Pure Python 3.11+ standard library only — **zero RusticOS binaries, zero third-party packages, zero network calls** (`REQUIRES_RUSTICOS_BINARY = False`):

```bash
# 1. Independently validate an open exit ZIP or directory archive (v1 or v0 -> v1)
python3 tools/rustic_exit_validator.py validate /path/to/exit-export.zip --json

# 2. Restore into a clean non-RusticOS directory (bounded unpack, all automations disabled)
python3 tools/rustic_exit_validator.py restore /path/to/exit-export.zip /path/to/clean-dir --json

# 3. Pre-execution static inspection of a .rcapsule archive or manifest.json
python3 tools/rustic_exit_validator.py inspect-capsule /path/to/workspace.rcapsule \
  --target-arch x86_64 --target-abi rusticos-abi-v1 --available-dep rust-std@1.98.1 --json
```

---

## 4. Live `service:sys` Broker Portability Actions (`apps/rbus-broker/src/portability_ops.rs`)

| Action | Required `service:sys` Right | Guaranteed Invariants |
| --- | --- | --- |
| `sys.exit_export_preview` | `READ` | Rejects `/vault`, `..` traversal, and `include_credentials=true`; reports `v0 -> v1`, lossy notes, & hardware-bound count. |
| `sys.exit_export_run` | `WRITE` | Scrubs secrets (`leaked_secrets: 0`), forces `imported_automations_disabled: true`, `source_grants_copied: false`, rejects partial/overflow. |
| `sys.rcapsule_pack` | `WRITE` | Enforces `x86_64` + `rusticos-abi-v1`, open SPDX allowlist, rejects source grants & bundled non-redistributables; `personal_history_included: false` default. |
| `sys.rcapsule_inspect` | `READ` | Pre-execution static check (`executed: false`), rejects arch/ABI mismatch, missing deps, path traversal, secret/grant leaks, & unpack overflow. |

All four actions are self-contained inside `rbus-broker` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero `rustic-continuum` dependency) and operate identically in Clean Edition (`--no-default-features`, `ai_enabled: false`, `network_calls: 0`).

---

## 5. Verified Negative Cases

| Negative Case | Trigger | Guaranteed Fail-Closed Result |
| --- | --- | --- |
| Secret or grant leak | `sk-`, `ghp_`, `Bearer `, `password=`, `BEGIN PRIVATE KEY`, `active_grants`, `/vault` | `secret_leak_detected` / `grant_leak_detected` / `Denied`; raw secrets never echoed |
| Path traversal or symlink | `../escape.txt`, `/etc/passwd`, Windows drive `C:\`, ZIP `S_IFLNK` | `path_traversal_rejected` / `symlink_not_allowed` before any write |
| Partial / interrupted export | `export_state: "interrupted"`, missing chunks/payloads, `.partial` file, truncated ZIP | `interrupted_export` / `missing_payload` / `corrupt_archive`; target untouched |
| Unpack bomb or destination OOS | Exceeds `MAX_UNPACK_BYTES` (64 MiB) or destination quota / `ENOSPC` | `unpack_size_exceeded` / `out_of_space`; staging purged, unrelated files preserved |
| Enabled automations in archive | Automation JSON with `enabled: true` (v0 or v1) | Restored unconditionally with `enabled: false` & `enabled_on_import: false` |
| Incompatible `.rcapsule` host | `arch: "aarch64"`, unsupported ABI, or missing host dependency | `incompatible_arch` / `incompatible_abi` / `missing_dependency` |
| Illegal proprietary bundling | Non-redistributable dependency with `bundled: true` | `non_redistributable_bundled` / `Denied` (`non_redistributable_must_be_referenced`) |
| Unauthorized broker call | Ungranted caller or `READ`-only caller invoking write export/pack | `RBusError::Denied` (`ADR-0002`) |

---

## 6. Honest Limitations & Offline Verification

- **No Live Process Migration:** Neither exit exports nor `.rcapsule` freeze/migrate running PIDs, RAM pages, open TCP sockets, or kernel handles (`live_process_migration_supported: false`).
- **No Universal Binary Portability:** `.rcapsule` pins target CPU architecture (`x86_64`) and ABI (`rusticos-abi-v1`) and refuses incompatible hosts (`universal_binary_portability: false`) rather than attempting binary translation.
- **Fixture vs Multi-Machine Hardware Scope:** Automated verification covers standalone non-RusticOS Python roundtrips, `RusticFS` staging, and live `rbus-broker` Clean Edition calls; physical cross-machine TPM/FIDO2 re-enrollment remains a manual hardware workflow.

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy -p rustic-rbus-broker --all-targets --locked -- -D warnings
cargo test -p rustic-rbus-broker --locked && cargo test -p rustic-rbus-broker --no-default-features --locked
cargo clippy -p rustic-rbus-broker --target x86_64-unknown-none --locked -- -D warnings
python3 -m unittest tools/tests/test_rustic_exit_validator.py tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```
