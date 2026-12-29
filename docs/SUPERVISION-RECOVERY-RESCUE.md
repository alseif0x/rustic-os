<!-- SPDX-License-Identifier: Apache-2.0 -->

# Supervision, Live Evolution, Verified Trial Repair, and Offline RusticOS Rescue (`M130`)

This guide documents RusticOS Wave 4 / `M130`, unifying four resilience subsystems built in pure `#![no_std]` + `#![forbid(unsafe_code)]` Rust (plus minimal Ring-0 IPC generation & crash PCIe FLR fencing) with zero third-party crates, zero `RusticFS` metadata format changes (`ADR-0005`), strict `ADR-0002` concrete authority, `ADR-0007` hardware-only approval boundaries, and 100% offline / 0% AI Clean Edition compatibility:

1. **Supervision DAG & Ring-0 IPC/FLR Fencing (`#279`)** — `kernel/src/ipc/*`, `kernel/src/process/runtime/manager.rs`, `crates/continuum/src/supervision.rs` (`continuum-supervision-v1`)
2. **Live Evolution Planned Handover (`#340`)** — `crates/continuum/src/live_evolution.rs` (`continuum-live-evolution-v1`)
3. **Verified Trial Repair (`#258`)** — `crates/continuum/src/repair.rs` (`continuum-repair-v1`)
4. **Independent Offline RusticOS Rescue (`#282`)** — `crates/continuum/src/rescue.rs` (`continuum-rescue-v1`), `profiles/rescue.toml`, and live `service:sys` broker operations (`apps/rbus-broker/src/supervision_ops.rs`)

---

## 1. Architecture Overview

```mermaid
flowchart LR
    K["Ring-0 IPC endpoint_gen\n& Crash PCIe FLR (#279)"] --> Sup["Supervision DAG\nBackoff & Circuit Breaker"]
    Sup -->|"instance_gen fence\n0 revived grants"| Evo["Live Evolution Handover (#340)\nSchema Check & GrantRevalidator"]
    Evo -->|"Major mismatch /\nRebootRequired"| Maint["MaintenanceWindowFallback\n(Apps Kept Open)"]

    Ev["Scoped EvidenceCollector\nRead-Only & Redacted (#258)"] --> Diag["Offline Diagnosis\nCandidate != Confirmed"]
    Diag --> Trial["Isolated RusticFs CoW Trial\nReject Misleading Fixes"]
    Trial -->|"ADR-0007 Hardware Confirm\n& Rollback Snapshot"| Apply["Verified Apply\nBounded <= 3 Attempts"]

    USB["Offline 0% AI Rescue Profile\nprofiles/rescue.toml (#282)"] --> Disc["Read-Only Discovery\nPre/Post Disk SHA-256"]
    Disc -->|"Authorized Unlock &\nVerified Export"| RPlan["Explicit-Target Reversible Ops\nDual-Boot & Docs Preserved"]
    RPlan -->|"Interrupted USB Restart"| Jrn["RescueJournal\nSafe Retry or Rollback"]
```

---

## 2. Supervision DAG & Ring-0 Fencing (`#279`)

- **Ring-0 IPC `endpoint_gen` (`kernel/src/ipc/{handles,channel,broker}.rs`):** Every IPC endpoint carries a monotonic `generation: u64`. On restart, `rebind_generation` bumps the generation and drains stale queued messages so `send_with_generation` rejects late messages from prior instances with `Error::Denied`.
- **Automatic Crash PCIe FLR (`kernel/src/process/runtime/manager.rs`):** On abnormal driver exit (`!matches!(exit, Exit::Code(0))`), the kernel clears PCI Bus Master (`0x0004`) and invokes `pcie::function_level_reset` before unmapping MMIO, freeing DMA buffers, or unbinding IOMMU mappings.
- **Declarative Supervision (`crates/continuum/src/supervision.rs`):** Rejects dependency cycles, distinguishes `Healthy`, `Slow`, `Blocked`, `Terminated`, `Degraded`, `CircuitOpen`, and `RebootRequired`, enforces bounded exponential backoff + circuit breaker to prevent restart storms, revokes stale handles (`leaked_handles == 0`), guarantees `revived_grants == 0`, keeps `emergency_diagnostics_reachable == true`, blocks `ADR-0007` prompt bypass during restarts, and separates user-space process restarts from hardware requiring reboot (`DeviceResetSupport::RebootRequired`).

---

## 3. Live Evolution Planned Handover (`#340`)

- **Lifecycle (`crates/continuum/src/live_evolution.rs`):** `Preflight -> Quiescing -> DrainingPending -> BoundedStateExport -> CandidateValidation -> Rebinding -> HealthCheck -> Committed` (or `RolledBack` / `MaintenanceWindowFallback`).
- **Schema & Authority Invariants:** Major version mismatches transition to `MaintenanceWindowFallback` while keeping apps open. Live handover never copies authority blindly (`grants_copied == false`); every live grant passes `GrantRevalidator`, dropping revoked grants immediately.
- **Idempotency & Crash Recovery:** `RetryClass::{IdempotentRetryable, NonRetryableReconcile, ConcurrentDraftProtected}` prevents duplicate external operations via `operation_id`. Candidate crashes before/after cutover or simulated power loss (`reconcile_handover_after_power_loss`) always leave **exactly one** authoritative instance.

| Class | Live Handover Support | Notes |
| --- | --- | --- |
| Stateless user-space service | Supported | Bump `handle_gen`, revalidate grants, zero dropped requests |
| Stateful user-space service | Supported (compatible major) | Bounded state export; incompatible major -> `MaintenanceWindowFallback` |
| Compositor handover | Supported | Surface ownership preserved; `ADR-0007` trusted prompt integrity kept |
| Compatible PCIe FLR driver | Supported with FLR reset | Requires hardware FLR capability and IOMMU quiesce |
| Cooperative process migration | Experimental / scoped | Requires explicit quiesce & state checkpoint contract |
| Kernel / firmware / non-FLR GPU | Planned reboot required | Reported honestly as `RebootRequired` / `MaintenanceWindowFallback` |

---

## 4. Verified Trial Repair (`#258`)

Implemented in `crates/continuum/src/repair.rs` (`evidence`, `diagnose`, `verify`):

- **Read-Only Redacted Evidence (`EvidenceCollector`):** Borrows `&RusticFs<D>` strictly read-only, scopes strictly to one affected component, rejects `/vault` and coarse tiers, redacts `sk-`, `ghp_`, `Bearer `, `password=`, `token=`, `/vault`, `/etc/shadow`, `/etc/keyring`, and PEM private keys, and outputs a tick-ordered timeline.
- **Epistemic Separation:** Strictly distinguishes `CandidateExplanation` from `ConfirmedCause`. Insufficient evidence returns `DiagnosisConfidence::Uncertain` with safe next steps. Structurally enforces `model_self_certification_forbidden == true` and `guest_test_proves_physical_driver_compat == false`.
- **Offline Deterministic CoW Trials:** Runs with `inference_enabled == false` and `network_available == false` over real `RusticFs<MemoryBlockDevice>` via `TrialSession`. Compares a working fix against a misleading symptom-masking fix (`suppress_errors=true`, `health_check=bypass`, `tls_verify=false`, `logging_enabled=false`) and rejects the misleading fix via independent regression checks while keeping live state byte-identical.
- **Explicit User Control & Recovery:** Surfaces `RepairUserAction::{ReviewDetails, ApplyVerifiedRepair, RestorePreviousVersion, Dismiss}`. Applying requires independent `RepairPolicyGate` check, `ADR-0007` hardware confirmation (`>= 800 ms` arming delay), exact `plan_digest` & `target_revision` match (refusing stale plans), pre-apply `RusticFS` rollback snapshot, post-apply health checks (auto-rollback on failure), bounded retries (`MAX_REPAIR_ATTEMPTS = 3`), and offline crash recovery (`recover_interrupted_repair`) preserving user data.

---

## 5. Independent Offline RusticOS Rescue (`#282`)

Implemented in `crates/continuum/src/rescue.rs` (`discovery`, `export`, `repair_plan`, `journal`) and `profiles/rescue.toml`:

- **0% AI Offline Console:** Keyboard-navigable `RescueSession` carrying `RescueVersionInfo` (`offline_capable: true`, `ai_enabled: false`, `network_required: false`).
- **Read-Only Discovery Default:** Uses `ReadOnlyBlockDevice` (`write_block` -> `Error::ReadOnly`) and pre/post disk SHA-256 digests proving source installations remain byte-unchanged during inspection, unlock, checks, and export.
- **Safe Failure Modes:** Fails closed with actionable next steps on `AmbiguousDiskSelection`, `UnsupportedFilesystem`, `UnavailableCredentials`, and `AuthenticationFailed` (existing `EncryptedBlockDevice` ChaCha20-Poly1305 encryption is strictly enforced).
- **Verified Export & Diagnostics:** Exports user files from deliberately unbootable `RusticFS` installations with byte-for-byte SHA-256 verification while source blocks stay untouched, runs real `RusticFs::fsck` + bounded memory pattern checks, and exports secret-redacted diagnostic bundles.
- **Previewed Reversible Operations & USB Restart Journal:** Supports `BootRepair`, `DriverDisablement`, `ConfigRestore`, `SlotRollback`, and `ReinstallPreservingDocuments` only after explicit target selection + backup verification + physical confirmation. Preserves unrelated dual-boot entries (`/boot/efi/entries.cfg`, `unrelated_boot_entries_preserved: true`) and `/home` user documents. Bounded serialized `RescueJournal` survives interrupted repairs + USB restarts via `reconcile_after_usb_restart` (`RollbackToSnapshot` or `RetryOperation`).

### Creating and Validating Rescue Media from Another Machine

1. **Validate the 0% AI offline Rescue profile & dependencies:**
   ```bash
   python3 tools/boot.py profile verify --profile rescue
   python3 -m unittest tools/tests/test_image_profiles.py
   ```
2. **Build the reproducible offline Rescue ISO (`target/profiles/rescue/shell/`):**
   ```bash
   export PATH="$HOME/.cargo/bin:$PATH"
   python3 tools/boot.py iso --profile rescue
   ```
3. **Verify checksum & zero-AI manifest before flashing:** Confirm `sha256sum` matches the generated manifest and verify `edition.conf` reports `profile=rescue`, `ai_local=0`, `llm_bridge=0`, `allow_ai_reinstall_on_upgrade=0`.
4. **Write to removable USB media from a Linux/macOS/BSD host:**
   ```bash
   sudo dd if=target/profiles/rescue/shell/rusticos-rescue.iso of=/dev/sdX bs=4M status=progress conv=fsync
   sync
   ```
   *(Replace `/dev/sdX` with the verified removable USB block device — never a host system disk.)*
5. **Boot via UEFI:** Select the USB drive in UEFI boot menu (keyboard-only, no network required). Inspect disks read-only first (`1`), unlock if encrypted (`2`), export & verify `/home` documents (`3`), run storage/memory checks (`4`), and only elevate to writes (`6`) after backup verification.

---

## 6. Live `service:sys` Broker Operations (`apps/rbus-broker/src/supervision_ops.rs`)

| Action | Required Right | Behavior |
| --- | --- | --- |
| `sys.supervision_status` | `READ` | Declarative DAG, health states, generations, open breaker count, diagnostics reachability |
| `sys.supervision_report_fault` | `ADMIN` | Records fault/hang, enforces backoff & breaker, bumps generation, `revived_agent_grants == 0`, reports `reboot_required` |
| `sys.live_evolution_plan` | `ADMIN` | Previews/executes handover, checks major schema (`maintenance_window_fallback`), `grants_copied == false` |
| `sys.repair_diagnose` | `READ` / `ADMIN` (`op=apply`) | Redacts secrets, separates candidate vs confirmed, forbids model self-certification, refuses stale plans |
| `sys.rescue_inspect` | `READ` | Strictly read-only rescue discovery & version boundary report (`ai_enabled == false`) |

---

## 7. Verification, Negative Cases & Honest Limits

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy -p rustic-continuum -p rustic-rbus-broker --all-targets --locked -- -D warnings
cargo test -p rustic-continuum --locked
cargo test -p rustic-rbus-broker --locked && cargo test -p rustic-rbus-broker --no-default-features --locked
cargo clippy -p rustic-continuum -p rustic-rbus-broker --target x86_64-unknown-none --locked -- -D warnings
python3 -m unittest tools/tests/test_image_profiles.py tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

- **Tested Negative Cases:** Coarse tiers & `/vault` scopes rejected; unverified model self-certification rejected; symptom-masking misleading fixes rejected; stale `plan_digest` & drifted `target_revision` rejected; retry loop capped at `MAX_REPAIR_ATTEMPTS = 3`; ambiguous disks, NTFS/ext4, missing/wrong encryption passphrases, read-only writes, dual-boot edits, and `/home` overwrites fail closed; interrupted repair + USB restart reconciles cleanly.
- **Honest Guest vs. Physical Hardware Limits:** Host fixtures (`EvidenceDomain::HostFixture`) and QEMU UEFI guests prove storage CoW semantics, redaction, authority fencing, and workflow invariants, **not** physical driver compatibility (`guest_test_proves_physical_driver_compat: false`), physical PCIe FLR reliability across all vendor GPUs/NICs, or full physical DIMM burn-in memory diagnostics.
