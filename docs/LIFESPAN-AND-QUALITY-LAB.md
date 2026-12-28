<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Quality Lab (`#278`) and Lifespan Matrix (`#290`)

This document specifies the **Quality Lab** (`HW-EVIDENCE v1`, regression comparator, deterministic fault-drill suite, and local zero-CDN redacted HTML dashboard) and the **Lifespan** hardware-tier, release-channel, and ABI contract matrix introduced in Wave 0 / M114.

All tooling lives in `tools/boot_support/quality_lab.py` and `tools/quality_lab.py` using the **Python 3 standard library only** (zero third-party Python dependencies).

---

## Honesty and Scope Discipline

1. **QEMU vs. Physical Targets:** Virtual QEMU/OVMF runs (`target_class = "qemu_virtual"`, `backend = "qemu-kvm"` or `"qemu-tcg"`) are strictly labeled and never presented as bare-metal certification. Every physical hardware tier currently carries `physical_validation_status = "unmeasured_physical"` until real physical machines submit validated `HW-EVIDENCE v1` reports.
2. **No Masked Missing Data:** `missing_telemetry` and `skipped` are never classified as `pass`. Missing samples produce `count = 0` and `null` statistics rather than fabricated zeroes.
3. **Disposable State Only:** Fault drills and endurance tests operate strictly on temporary disposable workspaces (`tempfile.TemporaryDirectory`) or disposable disk images — never host user documents or live repository state.

---

## Quality Lab (`#278`)

### `HW-EVIDENCE v1` Schema (`rustic-hw-evidence-v1`)

Every evidence artifact is validated fail-closed by `validate_hw_evidence(doc)`:

| Field | Type / Constraint | Description |
| --- | --- | --- |
| `format` | `"rustic-hw-evidence-v1"` | Fixed schema format tag. |
| `schema_version` | `1` (strict integer) | Versioned schema revision. |
| `build_id` | non-empty `str` | Build or ISO identifier. |
| `source_commit` | non-empty `str` | Git revision SHA. |
| `profile` | slug (`^[a-z][a-z0-9-]{0,31}$`) | Declarative profile (`core`, `desktop`, `developer`, `intelligence`, etc.). |
| `hardware` | object | Required keys: `cpu`, `vcpus` (`int >= 1`), `ram_mib` (`int >= 64`), `storage`, `firmware`, `backend`, `power_profile`. |
| `warmup` | `int >= 0` | Number of discarded warmup runs before sampling. |
| `sample_count` | `int >= 1` | Number of measured runs. |
| `metrics` | object | Map of metric names to summary objects (`status`, `count`, `min`, `median`, `p95`, `worst`). |
| `redacted` | `true` (strict boolean) | Mandatory attestation that `redact_record()` ran and zero unredacted paths/keys remain. |

### Metric Definitions & Initial Target Hypotheses

For every collected sample series, `summarize_samples(samples)` rejects `bool`, `NaN`, `Inf`, and negative values, and computes `count`, `min`, `median`, `p95` (nearest-rank), and `worst` (`max`). Empty inputs return `status = "missing_telemetry"`.

| Metric | Unit | Initial Hypothesis (`#278`) | Default Status | Measurement Notes |
| --- | --- | --- | --- | --- |
| `boot_ms` | ms | `< 5000.0` | `hypothesis_not_enforced_until_calibrated` | Loader-to-`rustic> ` shell prompt wall-clock time. |
| `idle_used_mib` | MiB | `< 256.0` | `hypothesis_not_enforced_until_calibrated` | Derived from `ram_mib - free_frames * 4 KiB`; reported with `kernel_heap_mib = heap_pages * 4 KiB` and `non_heap_used_mib` (which includes the 1 MiB-capped RusticFS LRU cache). |
| `idle_cpu_pct` | % | `< 1.0` | `hypothesis_not_enforced_until_calibrated` | Explicitly `missing_telemetry` until guest CPU idle counters are sampled. |
| `native_launch_ms` | ms | `< 200.0` | `hypothesis_not_enforced_until_calibrated` | Explicitly `missing_telemetry` until Ring-3 app launch probe is sampled. |
| `service_recovery_ms` | ms | `< 2000.0` | `hypothesis_not_enforced_until_calibrated` | Explicitly `missing_telemetry` until supervised restart latency is sampled. |
| `kernel_elf_bytes` | bytes | optional | diagnostic | Kernel ELF binary size when present. |
| `iso_bytes` | bytes | optional | diagnostic | Bootable UEFI ISO artifact size. |

Initial hypotheses remain advisory (`hypothesis_not_enforced_until_calibrated`) until calibrated against real baseline runs, unless callers explicitly pass `enforce=True` to `evaluate_hypotheses()`.

### Regression Classification

`compare_runs(baseline, candidate, *, noise_floor_pct=5.0, regression_threshold_pct=10.0)` validates both inputs and classifies every tracked lower-is-better metric into exactly one of six states:

| Classification | Rule |
| --- | --- |
| `regression` | `delta_pct >= regression_threshold_pct` (or baseline median was `0` and candidate `> 0`). |
| `improvement` | `delta_pct <= -noise_floor_pct`. |
| `noise` | Non-zero delta strictly within `±noise_floor_pct`. |
| `pass` | `delta_pct == 0.0` or minor non-regressing slowdown strictly between `noise_floor_pct` and `regression_threshold_pct`. |
| `skipped` | Either run marked the metric `skipped`. Never treated as `pass`. |
| `missing_telemetry` | Either run omitted the metric or marked it `missing_telemetry`. Never treated as `pass`. |

Overall verdict:
- **`regression`** (CLI exit code `1`) if **any** tracked metric (required or optional) regressed.
- **`incomplete`** (CLI exit code `2`) if no metric regressed, but any required metric is `missing_telemetry` or `skipped`.
- **`pass`** (CLI exit code `0`) only when all required metrics are present and non-regressing.

### Fault-Drill Framework (8 Classes)

`run_fault_drill_suite(seed=20261228, inject_failure=None)` executes deterministic, disposable-workspace simulations covering all eight `#278` fault classes:

1. `memory_pressure` — bounded frame-budget OOM rejection and zero-leak reclamation (`free_before == free_after`).
2. `full_storage` — `ENOSPC` refusal preserving committed durable data without partial overwrite.
3. `hot_unplug` — unexpected removable volume disconnect with zero dangling handles.
4. `lost_network` — bounded offline error handling while local offline workflows continue cleanly.
5. `hung_service` — watchdog stall detection and recovery within budget while preserving configuration.
6. `corrupt_fixture` — fail-closed checksum rejection of bit-flipped artifacts with rollback to last verified snapshot.
7. `concurrent_two_agents` — optimistic CAS `expected_version` conflict denial preventing silent clobber between concurrent agents.
8. `interrupted_upgrade` — mid-write A/B slot abort keeping `active=A`, Clean Edition `/etc/sys/edition.conf`, and durable data intact.

Every run preserves `seed`, `first_failure` (with a copy-pasteable reproduction command), `incident_counts`, and `durable_state_verified`.

### Execution Schedules (`SCHEDULE_PROFILES`)

| Schedule | Scope | Warmup / Samples | Endurance Targets |
| --- | --- | --- | --- |
| `pr` | Short fast checks | `0` / `1` | Unit tests, schema checks, deterministic fault drills, regression compare. |
| `nightly` | Stress | `1` / `5` | Multi-sample QEMU telemetry across profiles, fault sweeps, trend reports. |
| `release` | Long endurance targets | `2` / `10` | **72h uptime**, **100 suspend cycles**, **1,000 install/remove cycles**, **100 interrupted writes** on disposable images only (`defined_targets_pending_endurance_runner`). |

### Redaction Policy & Local HTML Dashboard

Before any report is persisted or rendered into HTML, `redact_record(obj)` recursively strips:
- Home directory usernames (`/home/<user>` → `/home/<redacted>`, `/Users/<user>` → `/Users/<redacted>`, `C:\Users\<user>` → `C:\Users\<redacted>`).
- Hostnames (sensitive keys `hostname`/`host_name`/`fqdn`, inline `hostname=...`, and the local machine's non-generic hostname).
- Network identifiers (IPv4 addresses → `<redacted-ipv4>`, MAC addresses → `<redacted-mac>`).
- Secrets and key files (`Bearer` tokens, `API_KEY`/`SECRET`/`PASSWORD` assignments, PEM private key blocks, `db.key`, `id_rsa`, `id_ed25519`, `id_ecdsa`, SSH host keys).

`render_dashboard_html(reports, comparison=None)` produces a single self-contained HTML5 file with inline CSS and **zero external CDN, font, or script links**.

---

## Lifespan Matrix (`#290`)

### 5-Tier Hardware Profiles (`LIFESPAN_TIERS`)

| Tier ID | RAM | Workload Role | Recommended Profile | QEMU Boot Profile | Physical Status | Notes & Limitations |
| --- | --- | --- | --- | --- | --- | --- |
| `minimal_512m` | 512 MiB | Console | `core` | Supported | `unmeasured_physical` | Headless 0% AI base profile. |
| `lite_1g` | 1024 MiB | Desktop | `desktop` | Supported | `unmeasured_physical` | Lightweight 0% AI Clean Edition desktop. |
| `standard_2_4g` | 2048–4096 MiB | Everyday work | `desktop` | Supported | `unmeasured_physical` | Reference everyday desktop workstation tier. |
| `professional_8_16g` | 8192–16384 MiB | Dev | `developer` | Supported | `unmeasured_physical` | Upper bound matches current `MAX_MEMORY_MIB = 16384` boot-profile limit. |
| `ai_workstation_32g` | 32768+ MiB | AI | `intelligence` | **Not yet supported** | `unmeasured_physical` | **Known 16 GiB limitation:** `tools/boot_support/image.py` still enforces `MAX_MEMORY_MIB = 16384` (from the legacy 16 GiB frame-bitmap budget documented in `docs/MEMORY.md`). Although `kernel/src/arch/x86_64/memory/physical.rs` was dynamically expanded in M75 to `MAX_PHYS_LIMIT = 256 GiB` (unit-tested up to 33 GiB), live 32+ GiB UEFI QEMU and bare-metal boots remain unmeasured. |

### Release Channels (`RELEASE_CHANNELS`)

- **`canary`:** Per-merge / nightly development tip gated by `pr` and `nightly` checks. Breaking contract changes require explicit version bumps.
- **`stable`:** Tagged milestone releases gated by `pr`, `nightly`, and `release` checks, reproducible ISO/IMG + `SHA256SUMS`, verified A/B slot rollback, and Clean Edition non-reinstall guarantees (`allow_ai_reinstall_on_upgrade=false`).
- **`lts-candidate`:** Frozen ABI/wire contract branch accepting security and correctness backports only; requires full `#278` release endurance targets before promoting from candidate to certified LTS.

### Versioned ABI & Contract Guarantees (`CONTRACT_VERSIONS`)

| Contract | Pinned Version | Source Reference |
| --- | --- | --- |
| `process_abi` | `65536` (`0x0001_0000`) | `crates/abi/src/process.rs` |
| `ipc_version` | `1` | `crates/abi/src/ipc.rs` |
| `rbus_wire` | `"v2"` | `crates/rbus/src/{wire,dynamic}.rs` (M112 dynamic routing v2 contract) |
| `audit_entry` | `"v2"` | `crates/rbus/src/audit.rs` (`AUDIT_WIRE_VERSION = 2`) |
| `agent_policy` | `"rustic-agent-policy-v1"` | `/etc/agents/policy` (ADR-0002) |
| `image_profile` | `"rustic-image-profile-v1"` | `tools/image_profiles.py` (M113) |
| `hw_evidence` | `"rustic-hw-evidence-v1"` | `tools/boot_support/quality_lab.py` (M114) |
| `rpkg` | `"v1"` | `crates/pkg/` signed package format |

---

## CLI Usage (`tools/quality_lab.py`)

```sh
# Print Lifespan 5-tier matrix, release channels, and contract versions:
python3 tools/quality_lab.py matrix
python3 tools/quality_lab.py matrix --json

# Run all 8 deterministic fault drills in disposable storage:
python3 tools/quality_lab.py fault-check --seed 20261228 --json

# Collect live QEMU/OVMF HW-EVIDENCE v1 telemetry from a bootable UEFI ISO:
python3 tools/quality_lab.py collect --profile desktop --ram-mib 512 --samples 1 --warmup 0 \
  --output artifacts/quality-lab/desktop-512m.json \
  --html artifacts/quality-lab/desktop-512m.html

# Compare baseline vs candidate runs:
python3 tools/quality_lab.py compare baseline.json candidate.json --json

# Render a self-contained local redacted HTML dashboard:
python3 tools/quality_lab.py dashboard run1.json run2.json \
  --baseline run1.json --candidate run2.json \
  --output artifacts/quality-lab/dashboard.html
```
