<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Migration Suite Guide (`M134`: `#274`, `#283`, `#320`, `#275`)

**Schemas:** `continuum-compat-doctor-v1` · `continuum-community-recipe-v1` · `continuum-passport-v1` · `continuum-migration-trial-v1` · `continuum-migration-broker-v1` · **Invariants:** `ADR-0002` concrete authority, `ADR-0005` zero `RusticFS` format changes, `ADR-0007` hardware-only confirmation (`>= 800 ms`), Clean Edition (`--no-default-features`, `0% AI`, `network_calls == 0`).

RusticOS Wave 4 / `M134` delivers an end-to-end, offline-first, non-destructive migration toolkit built in pure `#![no_std]` `#![forbid(unsafe_code)]` Rust with zero new third-party crates and zero proprietary or GPL/LGPL blobs:

1. **Offline Compatibility Doctor (`#274`)** — `crates/continuum/src/migration_doctor.rs` + `migration_doctor/{inventory,matcher,live_boot}.rs`, `tools/compat_doctor.py` (`compat-doctor-v1`), & `sys.compat_doctor_scan`
2. **RusticOS Passport Staged Workspace Importer (`#283`)** — `crates/continuum/src/migration_passport.rs` + `migration_passport/{adapters,staged_import}.rs` & `sys.passport_preview`
3. **Personal Migration Trial Rehearsal (`#320`)** — `crates/continuum/src/migration_passport/trial_rehearsal.rs` & `sys.trial_plan`
4. **Declarative Community Migration Recipes (`#275`)** — `crates/continuum/src/migration_doctor/{recipes,recipe_sandbox}.rs` & `sys.recipe_verify`

---

## 1. Offline Compatibility Doctor (`#274`)

- Performs 100% offline (`network_calls == 0`), read-only assessments of source OS applications, hardware peripherals, and file workflows before the user touches a disk.
- Classifies items honestly (`supported`, `partial`, `blocked`, `untested`) without fabricating physical hardware certification (`physical_hardware_certified: false` in host/VM fixtures).
- Never triggers automatic installation (`auto_install_forbidden: true`) and never elevates privileges or uploads machine telemetry.

---

## 2. RusticOS Passport Staged Workspace Importer (`#283`)

Implemented in `crates/continuum/src/migration_passport/{adapters,staged_import}.rs` over real `RusticFs<MemoryBlockDevice>`:

- **Read-Only OS Adapters (`Windows`, `MacOs`, `Linux`):** Inspect export fixtures covering documents, photos, bookmarks, project trees, contacts, calendars, compatible settings, and application inventory. Source fixtures are hashed end-to-end (`source_digest_unchanged == true`).
- **Deterministic `MigrationManifest`:** Reports source, dedicated staging destination (forbidding `/`, `/boot`, `/etc`, `/vault`, `/bin`, `/lib`), estimated 4 KiB block space, case-insensitive and NFD/NFC Unicode collisions, reserved-character sanitization, safe relative vs escaping/dangling symlinks, stripped setuid/setgid/world-write permission bits, and foreign unsupported metadata (NTFS ADS, macOS resource forks/Finder tags, Linux SELinux xattrs).
- **Zero Credential Copying & Honest Inventory:** Raw secrets and credential stores (DPAPI, Chrome `Login Data`, macOS `.keychain-db`, SSH/GPG private keys, `.env`, API tokens) are excluded unconditionally (`raw_credentials_copied == 0`). Application inventory alone never promises compatibility (`inventory_promises_compatibility == false`).
- **Crash-Safe Staging, Undo & Conflict-Preserving Re-Import:** Writes into a separate workspace on real `RusticFS`, reads back every file to verify SHA-256 digests, survives mid-copy disconnects with duplicate-free resume (`duplicate_writes_avoided > 0`, `fsck` clean), supports selective undo (protecting locally edited files), and preserves local human edits during repeated imports while surfacing `unresolved_conflicts` and `unsupported_apps`.
- **Dual-Boot, Cloud Placeholders & Locked Volumes:**
  - *Dual-Boot:* Advises mounting foreign partitions strictly read-only, disabling Windows Fast Startup/hibernation, preserving foreign UEFI boot entries, and staging copies in a dedicated workspace.
  - *Cloud Placeholders (OneDrive / iCloud / Dropbox):* Never copied as broken stubs (`copied == false`); emits explicit hydration/web-export steps.
  - *Encrypted / Locked Volumes (BitLocker / FileVault / LUKS2):* Never bypassed (`bypass_attempted == false`); blocks raw partition import and sets `portable_export_fallback: true` instructing the user to unlock in the original OS or export a portable archive.

---

## 3. Personal Migration Trial (`#320`)

Implemented in `crates/continuum/src/migration_passport/trial_rehearsal.rs`:

- **Consented & Minimized Inventory:** Accepts manual selection or consented local scan (`ConsentRequired` if unconsented), strips hostnames/notes via `minimize()`, and supports complete purge via `delete_all()` (`remaining_entries == 0`).
- **Non-Destructive Portable Plan:** Uses deterministic synthetic sample documents by default (or explicitly approved read-only non-`/vault` copies), keeps existing disks strictly read-only (`existing_disks_read_only == true`), separates disposable boot media preparation behind explicit `ADR-0007` hardware confirmation (`>= 800 ms`, refusing existing OS disks), and forbids automatic installation (`auto_install_forbidden == true`).
- **`VmSession` vs `LiveUsbSession` Honesty:** Distinct hardware access models flag missing device passthrough, licensed dependencies, unsupported functions, and tasks requiring physical testing. Rehearsing Rust development, Odoo browser access, and USB audio marks absent USB audio hardware `Untested` (`status: Unknown`, `physical_test_required: true`) in a VM **even when virtual `virtio-sound` audio works**, certifying `PhysicalVerified` only under a physical `LiveUsbSession` (or verified passthrough).
- **Retest Plan, Interruption Cleanup & Cross-Build Comparison:** Emits per-task `Verified`/`Partial`/`Blocked`/`Unknown` verdicts with first blocker, evidence, acceptable alternatives, and an exportable retest plan; cleans temporary trial artifacts on real `RusticFS` after abrupt interruption while proving original files, UEFI boot entries, and partitions stay unchanged; compares builds by improvements, regressions, and remaining critical blockers without collapsing blockers into a single score (`collapsed_single_score_omitted == true`).

---

## 4. Declarative Community Migration Recipes (`#275`)

- Recipes are strictly **declarative metadata** (`continuum-community-recipe-v1` / `format = "declarative-v1"`), verified offline (`network_calls == 0`) with Ed25519 + SHA-256 integrity (`rustic_crypto`), publisher-vs-independent-verifier separation, and isolated rollbackable reproduction.
- **Executable Rejection:** Any recipe marked `executable=true` or containing shell shebangs (`#!/`), `sh -c`/`bash`/`powershell`/`cmd.exe`, `curl`/`wget`, `eval`/`exec`, `sudo`, `rm -rf`, `chmod +x`, NUL bytes, or ELF/PE/DLL/SO artifacts fails closed (`Denied: executable_recipe_rejected`).
- **Licensing, Moderation & Takedown Scope:** Community recipes must carry an approved open license (`Apache-2.0`, `MIT`, `CC0-1.0`, `CC-BY-4.0`) with zero proprietary blobs or third-party credentials. Community publication requires maintainer moderation review (`moderation_required_for_community: true`) and supports revocation/takedown (`takedown_supported: true`) for licensing disputes, inaccurate guidance, or abusive payloads.

---

## 5. Live `service:sys` Broker Actions (`apps/rbus-broker/src/migration_ops.rs`)

| Action | Required Scope / Right | Key Safety Guarantees |
| --- | --- | --- |
| `sys.compat_doctor_scan` | `service:sys` (`READ`) | `network_calls: 0`, `auto_install_forbidden: true`, `physical_hardware_certified: false` |
| `sys.passport_preview` | `service:sys` (`READ`) | `raw_credentials_copied: 0`, rejects `/vault` & system paths, dual-boot & `portable_export_fallback` |
| `sys.trial_plan` | `service:sys` (`READ`; `ADMIN` for `media_prep_confirmed=true`) | Rejects `auto_install=true` & writable existing disks; VM USB audio stays `untested` |
| `sys.recipe_verify` | `service:sys` (`READ`) | Rejects executable payloads (`Denied`) & proprietary licenses (`Invalid`); offline SHA-256 digest |

All four actions are self-contained inside `rbus-broker` (zero `rustic-continuum` crate dependency) and pass in Clean Edition (`--no-default-features`, `ai_enabled: false`).

---

## 6. Verified Negative Cases

| Negative Case | Trigger | Guaranteed Fail-Closed Result |
| --- | --- | --- |
| Credential exfiltration via Passport | DPAPI, Chrome `Login Data`, `.keychain-db`, SSH key, `.env`, `sk-live-` | Excluded in manifest; `raw_credentials_copied == 0`; absent on `RusticFS` |
| Forbidden staging or sample path | Target `/`, `/etc`, `/vault`, or `..` traversal | `ForbiddenWorkspacePath` / `ForbiddenSampleSourcePath` / `Denied` |
| Locked foreign disk bypass | BitLocker / FileVault / LUKS2 source fixture | `EncryptedOrLockedVolume` (`bypass_attempted: false`, `portable_export_fallback: true`) |
| Source mutation before resume | Source export altered between disconnect and resume | `SourceModifiedDuringImport` |
| Overwriting local human edit | Re-import after editing staged file on `RusticFS` | Human edit preserved byte-for-byte; `LocalHumanEditPreserved` conflict reported |
| Unconsented scan / auto-install / RW host disk | `consent_recorded: false`, `auto_install: true`, or RW existing disk | `ConsentRequired` / `AutoInstallForbidden` / `ExistingDisksMustStayReadOnly` |
| Unsafe disposable media write | Host OS disk target, missing separate confirm, or `< 800 ms` hold | `TargetIsNotDisposableMedium` / `MediaPrepConfirmationRequired` |
| Virtual audio masking USB audio | VM with `virtio-sound` working and no USB passthrough | USB audio remains `HardwareTestStatus::Untested` (`status: Unknown`) |
| Executable community recipe | `executable=true`, `#!/bin/sh`, `curl \| sh`, `powershell`, ELF header | `Denied` (`executable_recipe_rejected`) |
| Unauthorized broker call | Caller without `service:sys` grant or non-admin `media_prep_confirmed` | `RBusError::Denied` (`ADR-0002`) |

---

## 7. Reproduction & Honest Fixture-vs-Physical Limits

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy -p rustic-continuum -p rustic-rbus-broker --all-targets --locked -- -D warnings
cargo test -p rustic-continuum --locked
cargo test -p rustic-rbus-broker --locked && cargo test -p rustic-rbus-broker --no-default-features --locked
cargo clippy -p rustic-continuum -p rustic-rbus-broker --target x86_64-unknown-none --locked -- -D warnings
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

- **What These Tests Prove:** Real `RusticFs<MemoryBlockDevice>` staging, digest read-back verification, crash-consistent remount + `fsck` after mid-copy disconnect, duplicate-free resume, selective undo, local-edit conflict preservation, trial interruption temp cleanup, Clean Edition (`--no-default-features`) `0% AI` broker enforcement, and fail-closed rejection of unsafe plans and executable recipes.
- **Honest Physical Hardware Limits:** In-memory `RusticFs<MemoryBlockDevice>` and fixture adapters do **not** mount live physical NTFS/APFS/ext4/BitLocker/FileVault/LUKS partitions, flash physical USB sticks, exercise real xHCI USB-Audio class silicon, or test physical dual-boot UEFI NVRAM across arbitrary vendor firmware. Those remain physical Live-USB / bare-metal validation steps explicitly tracked in each trial's exportable retest plan.
