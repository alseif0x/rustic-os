<!-- SPDX-License-Identifier: Apache-2.0 -->

# Versioned Reverse-Compatibility Runtimes & Sanitized Digital Twin (`M138`)

**Schemas:** `rustic-versioned-runtimes-v1` (`#341`) · `rustic-digital-twin-snapshot-v1` (`#339`) · `rustic-digital-twin-bundle-v1` (`#339`) · `rustic-runtime-twin-broker-v1` · **ADRs:** `ADR-0002`, `ADR-0005`, `ADR-0006`, `ADR-0007`, `ADR-0009` · **Editions:** `#![no_std]` + `#![forbid(unsafe_code)]`, 100% offline, Clean Edition (`--no-default-features`, `0% AI`) safe.

Wave 5 (`M138`) addresses two long-horizon operability challenges without weakening isolation or making dishonest hardware/compatibility claims:

1. **Versioned Native Reverse-Compatibility Runtimes (`#341`):** Signed (`Ed25519`) and digest-checked (`SHA-256`) co-installable native runtime bundles (`crates/pkg/src/runtimes*`) with deterministic newest-compatible resolution, tested support windows, explicit pinning within security policy, strict per-app state/credential/device/network isolation, refcounted shared runtime storage with safe GC and rollback, and mandatory offline user-data export fallbacks for revoked, unavailable, or obsolete runtimes.
2. **Sanitized Digital Twin for Diagnostics & Change Triage (`#339`):** Timestamped, strictly allowlisted host snapshots (`crates/continuum/src/digital_twin*`) stripped of credentials, unique hardware/machine identifiers, personal paths, `/vault` paths, raw logs, and user documents, paired with local pre-export preview, explicit residual identification risk disclosure, disposable clean guest fixture reproduction, strict 4-class epistemic findings (`Observed`, `Simulated`, `Inferred`, `Unknown`), automatic invalidation on baseline component drift, and complete derived-artifact deletion.

---

## 1. Architecture & Module Responsibilities

| Issue | Subsystem & Schema | Primary Modules | Core Guarantees |
| --- | --- | --- | --- |
| `#341` | Versioned Runtimes (`rustic-versioned-runtimes-v1`) | `crates/pkg/src/runtimes.rs`, `crates/pkg/src/runtimes/{manifest,resolver,gc}.rs`, `crates/pkg/tests/versioned_runtimes.rs` | Signed `RuntimeManifest` (`Ed25519` + `SHA-256`), tested support windows, deterministic newest-compatible resolver blocking silent downgrade and permission broadening, per-app sandbox isolation, hardened obsolete EOS restrictions, refcounted shared storage + safe GC + rollback, and offline data export without executing revoked/broken runtimes. |
| `#339` | Sanitized Digital Twin (`rustic-digital-twin-snapshot-v1`, `rustic-digital-twin-bundle-v1`) | `crates/continuum/src/digital_twin.rs`, `crates/continuum/src/digital_twin/{snapshot,repro,bundle}.rs`, `crates/continuum/tests/digital_twin.rs` | Allowlisted timestamped snapshots with per-entry `EvidenceSource` & `UncertaintyNote`, fail-closed `SnapshotSanitizer` (`leaked_private_markers == 0`), local `ExportPreview` + `ResidualIdentificationRisk`, disposable guest evaluator (`second_gpu` + driver update & fixture service regression), SHA-256 deterministic `ReproBundle`, component-change invalidation, and zero-remnant `delete_snapshot`. |
| `M138` | Live `service:sys` Broker Actions (`rustic-runtime-twin-broker-v1`) | `apps/rbus-broker/src/runtime_twin_ops.rs` | Exposes `sys.runtime_resolve`, `sys.runtime_gc`, `sys.digital_twin_snapshot`, and `sys.digital_twin_repro` under `ADR-0002` `READ`/`WRITE` gating, `/vault` & traversal refusal, and Clean Edition (`0% AI`) honesty. |

---

## 2. Tested Support Window & Native vs Guest Evidence Separation (`#341`)

### 2.1 Tested Runtime Support Window

| Runtime & Version | Target Arch & ABI | Servicing Status | Tested App Window | Activation & Pinning Policy |
| --- | --- | --- | --- | --- |
| `rustic-rt 2.2.0` / `2.1.0` | `x86_64` · `RusticNativeAbiV2` | `Active` | `2.0.0..=2.9.9` | Default newest-compatible resolution; explicit pinning allowed; shared read-only mount across sibling apps with isolated per-app state dirs. |
| `rustic-rt 1.4.0` | `x86_64` · `RusticNativeAbiV1` | `SecurityMaintenance` | `1.0.0..=1.9.9` | Co-installed alongside `2.x` across host OS upgrades (`5.0 -> 6.0`); explicit pinning allowed within security floor. |
| `rustic-rt 0.9.0` | `x86_64` · `RusticNativeAbiV1` (`native_abi_v0` broker fixture) | `EndOfSupportObsolete` | `0.8.0..=0.9.9` | Hardened restrictions enforced (`network_restricted=true`, `device_passthrough_restricted=true`, `readonly_runtime_mount=true`, `offline_export_offered=true`); new pinning denied. |
| `rustic-rt 1.0.0-revoked` | `x86_64` · `RusticNativeAbiV1` | `Revoked` | `1.0.0..=1.0.9` | Execution & pinning unconditionally refused (`RBusError::Revoked`); offline user-data export path offered without executing runtime (`runtime_executed == false`). |
| `rustic-rt 2.2.0` (`aarch64`) | `aarch64` · `RusticNativeAbiV2` | `Active` | `2.0.0..=2.9.9` | Refused on `x86_64` host (`IncompatibleArchitecture` / `RBusError::Unsupported`) with explicit diagnosis and offline export fallback. |

### 2.2 Strict Separation of Compatibility Evidence Classes

| Evidence Class | Meaning | Allowed to Prove Native Compatibility? |
| --- | --- | --- |
| `CompatibilityEvidenceKind::NativeAbiVerified` | Signed native runtime manifest verified against `RusticNativeAbi` fixtures, host OS upgrade tests, and per-app isolation invariants. | **Yes** (within explicit tested support window). |
| `CompatibilityEvidenceKind::GuestDomainAdapter` | Foreign-guest / isolated domain execution adapter (e.g. `guest-win-adapter`); tracked in its own evidence lane and never blended into native ABI claims. | **No** (guest-domain evidence only). |
| `CompatibilityEvidenceKind::LauncherRecognitionOnly` | Desktop launcher icon, file association, or binary header detection alone. | **Never** (`launcher_recognition_establishes_compat == false`; rejected fail-closed). |

---

## 3. Digital Twin 4-Class Findings Taxonomy (`#339`)

Every finding emitted by `DigitalTwinEngine` and `sys.digital_twin_repro` carries one mandatory epistemic class and an explicit `guest_cannot_validate` boolean:

| `FindingClass` | Epistemic Basis | `guest_cannot_validate` | Concrete Example in `M138` |
| --- | --- | --- | --- |
| `Observed` | Directly observed from allowlisted host snapshot fields or reference `KnownGoodBaseline`. | `false` | Baseline primary GPU PCI class (`0x030000`), installed `gpu-discrete-drv 5.2.0`, drifted `service.net_srv.dns_mode=plaintext-fallback` vs `doh-strict`. |
| `Simulated` | Executed inside an offline, synthetic-only `DisposableGuestRun` (`disposed_after_run == true`). | `false` | Virtual PCI class binding + Ring-3 `gpu-discrete-drv@5.4.0` module load; clean-guest reproduction of `net-srv` config regression. |
| `Inferred` | Analytically derived from package dependency graphs or host resource counters without direct physical execution. | `false` | RAM headroom check for dual-GPU driver domains; primary root-cause correlation from first config mismatch. |
| `Unknown` | Physical hardware, firmware, power, display, or live external-peer properties that a disposable virtual guest cannot validate. | **`true`** | **Mandatory for second-GPU triage:** (1) physical PCIe slot topology & lane bifurcation, (2) PSU wattage rail & power cabling, (3) UEFI/ACPI 64-bit BAR / Above-4G / IOMMU allocation, and (4) physical display EDID & DP/HDMI port routing. |

---

## 4. Verified Negative Cases & Fail-Closed Boundaries

| Negative Case | Issue | Trigger | Guaranteed Fail-Closed Result |
| --- | --- | --- | --- |
| Silent downgrade or permission broadening | `#341` | Candidate runtime older than active version, or requested permissions exceed app `ADR-0002` grant | `SilentDowngradeForbidden` / `RBusError::Denied`; `permissions_broadened == false`. |
| Launcher recognition used as compat proof | `#341` | Manifest/request asserting `LauncherRecognitionOnly` / `launcher_only=true` | Rejected (`RBusError::Denied`, `launcher_recognition_establishes_compat == false`, `offline_export_offered == true`). |
| Revoked, missing, or wrong-arch runtime | `#341` | `Revoked` release, unknown runtime ID, or `aarch64` runtime on `x86_64` host | Structured diagnosis (`RBusError::Revoked` / `NotFound` / `Unsupported`), `runtime_executed == false`, safe offline export succeeds. |
| Shared state dir or unsafe GC | `#341` | Two apps colliding on `state_dir`, or running `gc` after removing one of two sibling apps | Collision rejected (`RBusError::Conflict`); GC preserves runtimes with `refcount > 0` (`surviving_apps_intact == true`) and reclaims only `refcount == 0` orphans. |
| Planted secrets, PII, UUID/MAC, paths, vault, raw docs | `#339` | Distinct markers planted in logs, `/home/...`, `/Users/...`, `C:\Users\...`, `sk-`, `Bearer`, `/vault`, UUID, MAC, serial, raw docs, unallowlisted keys | Stripped or substituted (`synthetic_data_used == true`); `leaked_private_markers == 0` across both `ExportPreview` and `ReproBundle`; `ResidualIdentificationRisk` always attached. |
| Stale prediction after host component drift | `#339` | Changing `driver_version`, `firmware_constraint`, `package_version`, or `device_class` after prediction/bundle generation | Automatic `PredictionValidity::Invalidated { changed_component }`; `require_fresh_prediction`, `require_fresh_bundle`, and `sys.digital_twin_repro op=bundle` refuse stale evidence (`PredictionInvalidated` / `RBusError::Conflict`) until rerun. |
| Residual artifacts after snapshot deletion | `#339` | Calling `delete_snapshot` / `sys.digital_twin_snapshot op=delete` after creating previews, diffs, predictions, and bundles | Permanently deletes snapshot and 100% of derived artifacts (`remaining_derived_artifacts == 0`); subsequent preview/bundle calls return `NotFound`. |
| Unauthorized or `READ`-only broker mutation | `M138` | Untrusted caller, `READ`-only caller invoking mutating ops, or `/vault` / `..` path args | `RBusError::Denied` enforced in `runtime_twin_call_requirements` prior to state mutation. |

---

## 5. Reproduction & Verification Commands

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# 1. Formatting and strict Clippy lints (host + bare-metal #![no_std])
cargo fmt --all -- --check
cargo clippy -p rustic-pkg -p rustic-continuum -p rustic-rbus-broker --tests -- -D warnings
cargo clippy -p rustic-pkg -p rustic-continuum -p rustic-rbus-broker --target x86_64-unknown-none --locked -- -D warnings

# 2. #341 Versioned Reverse-Compatibility Runtimes (crates/pkg)
cargo test -p rustic-pkg --locked

# 3. #339 Sanitized Digital Twin acceptance tests (crates/continuum)
cargo test -p rustic-continuum --test digital_twin --locked

# 4. Live RBus Broker actions (Clean Edition 0% AI + Default features)
cargo test -p rustic-rbus-broker --no-default-features --locked
cargo test -p rustic-rbus-broker --locked

# 5. Modularity ceilings (<= 1,500 LOC) & architectural invariant guards
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

---

## 6. Honest Scope & Known Limitations

1. **Host Fixture Execution vs Bare-Metal Physical Hardware (`#339`):** Disposable guest runs in `crates/continuum` and `apps/rbus-broker` execute deterministic offline clean-guest models in pure `#![no_std]` Rust. Physical PCIe slot mechanics, PSU electrical rails, motherboard UEFI BAR allocators, silicon errata, and real monitor EDID/cable handshakes cannot be validated inside any virtual guest and are intentionally reported as `FindingClass::Unknown` (`guest_cannot_validate == true`).
2. **Residual Configuration Fingerprinting Risk (`#339`):** Even with `leaked_private_markers == 0` (all direct PII, secrets, serials, MACs, UUIDs, personal paths, `/vault` paths, raw logs, and user documents removed), uncommon combinations of device classes, firmware flags, driver versions, and installed package graphs can still narrow down a specific machine. Every snapshot, `ExportPreview`, and `ReproBundle` therefore mandates local review and displays an explicit `ResidualIdentificationRisk` warning.
3. **Offline Deterministic Fixtures vs Live Remote Repositories (`#341`):** Runtime signature verification (`Ed25519` + `SHA-256`), support-window resolution, refcounted shared storage GC, failed-migration rollback, and host OS upgrade preservation (`5.0 -> 6.0`) are verified deterministically offline (`network_calls == 0`). Live remote CDN delta transport and real multi-year third-party binary ABI corpora remain outside offline unit/integration test claims.
4. **Clean Edition (`0% AI`) Parity:** Both `#341` and `#339` compile and pass 100% under `--no-default-features` and `x86_64-unknown-none` with zero AI/LLM dependencies (`ai_enabled == false` on Clean Edition profiles).
