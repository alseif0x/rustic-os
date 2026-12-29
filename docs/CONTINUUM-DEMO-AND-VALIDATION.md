<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Continuum (`#349` / `#359`) — Booted UEFI QEMU Demonstration & Validation Guide

This document specifies the reproducible, 100% offline **two-minute booted UEFI QEMU demonstration**, **paired capture-on vs. capture-off overhead measurements**, **4-way recovery strategy comparison**, and **8-case denial & fault matrix** for **RusticOS Continuum** ([ADR-0008](architecture/ADR-0008-continuum.md), Wave 2 issues `#349`–`#359`).

> [!IMPORTANT]
> **Honest Evidence Boundaries (Never Conflated):**
>
> | Validation Layer | Command / Artifact | `host_fixture_only` | `booted_qemu_verified` | `physical_hardware` |
> | --- | --- | --- | --- | --- |
> | **Deterministic Host Fixture & Oracle (`#351`)** | `python3 tools/continuum_oracle.py compare --json` | `true` | `false` | `"untested"` |
> | **Pure `#![no_std]` Engine & Privacy Tests (`#352`–`#357`)** | `cargo test -p rustic-continuum -p rustic-context-srv -p rustic-agent --locked` | `true` *(host unit/integration)* | `false` | `"untested"` |
> | **Live 3-Boot UEFI QEMU Trial (`#359`)** | `python3 tools/boot.py run --mode continuum --timeout 240` | `false` | `true` | `"untested"` |
> | **Physical Bare-Metal Silicon** | *(Not executed in QEMU CI)* | `false` | `false` | **`"untested"`** |

---

## 1. Exact Reproducible Invocation & Pinned Inputs

### 1.1 Booted UEFI QEMU Trial (`mode=continuum`)

```sh
export PATH="$HOME/.cargo/bin:$PATH"
python3 tools/boot.py run --mode continuum --timeout 240
```

`mode=continuum` is registered in `AGENT_EXPECTED` (`tools/boot_support/scenarios.py`) with a `180 s` floor (`tools/boot_support/runner.py`) so the 26-scenario core `boot.py test` suite remains unchanged while `boot.py run --mode continuum` boots UEFI Limine with `cmdline: mode=rbus` (the lean Ring-3 kernel + `supervisor` + `virtio-blk-drv` + `vfs-srv` + `virtio-vsock-drv` + `rbus-broker` + `mcp-adapter` + `shell` + `RusticFS` CoW snapshots and branches).

### 1.2 Fast Offline Contract & Oracle Verification

```sh
python3 -m unittest \
  tools/tests/test_continuum_runner.py \
  tools/tests/test_continuum_oracle.py \
  tools/tests/test_boot_runner.py \
  tools/tests/test_rbus_evidence.py \
  tools/tests/test_modularity_guard.py \
  tools/tests/test_arch_invariants.py -v
```

### 1.3 Pinned Environment, Seed & Fixture Inputs

| Parameter | Pinned Value |
| --- | --- |
| **Fixture Seed (`#351`)** | `DEFAULT_SEED = 20261228` (`tools/boot_support/continuum_oracle.py`) |
| **Guest Workspace Path** | `/work/continuum` on a persistent `64 MiB` `RusticFS` `virtio-blk-pci` disk |
| **Baseline Files (7 files)** | `README.md`, `docs/intro.md`, `docs/architecture.md`, `docs/guide.md`, `docs/notes.md`, `deps.toml` (`dep_version = "A"`), `dist/bundle.txt` (rendered from `A`) |
| **Post-Trace Files (8 files)** | Baseline + `docs/changelog.md` (`op_005`), with `README.md` (`op_002`) and `docs/notes.md` (`op_004`) independently edited |
| **Baseline Tree SHA-256** | `12ce1982826f282d5e2b52a534531a1842e9ee8dafa16bbbd5740c626ab95053` |
| **Broken Pre-Recovery Tree SHA-256** | `887691f56d4ee4de4c2560091909c476a3fa9b712d2a8d8e88ab390e488b9d32` |
| **Independent Oracle SHA-256 (`build_reference_tree`)** | `c3318784139d8b0dbc9a4f68e9af82dde95778a8ca82e69c637b9b58ce5534b5` |
| **Reference VM Profile** | `qemu-system-x86_64 -machine pc-q35-8.2 -accel tcg -cpu qemu64 -smp 2 -m 256M`, OVMF `2025.11-3ubuntu7.4`, Limine `12.8.0` |
| **Reference Build Recorded Below** | `build_id = 2a7e3b2ee48a383d` (Ubuntu 26.04, `qemu-system-x86 1:10.2.1+ds-1ubuntu3.4`, total 3-boot elapsed `48.046 s`) |

### 1.4 Generated Artifact Locations

Every live run writes structured, machine-verifiable evidence under `artifacts/boot/continuum/`:

| Artifact | Purpose |
| --- | --- |
| `artifacts/boot/continuum/serial.log` | Combined COM1 serial transcript across Boot 1, `=== RUSTIC CONTINUUM REBOOT BOUNDARY ===`, Boot 2, `=== RUSTIC CONTINUUM CAPTURE-OFF BOUNDARY ===`, and Boot 3 (plus per-boot `serial-boot{1,2,3}.log` and `qemu-boot{1,2,3}.log`). |
| `artifacts/boot/continuum/result.json` | Harness outcome (`"success"`), per-boot exit codes (`33`), elapsed seconds, QEMU commands, `continuum_evidence_ok`, and `continuum_serial_ok`. |
| `artifacts/boot/continuum/continuum-evidence.json` | Schema `rustic-continuum-evidence-v1`: all 12 step statuses, reboot & zero-grant assertions, preview invariance, exact SHA-256 oracle match, 4-way strategy comparison, 8-case fault matrix, and paired metrics. |
| `artifacts/boot/continuum/continuum-metrics.json` | Schema `rustic-continuum-metrics-v1`: paired `capture_on` vs. `capture_off` measurements, deltas, and proposed regression thresholds. |
| `artifacts/boot/continuum/continuum-demo-transcript.txt` | Human-readable two-minute demonstration summary rendered directly from the live run's verified evidence and metrics. |

---

## 2. Two-Minute Step-by-Step Demonstration Transcript

The complete 3-boot UEFI QEMU run finishes in **~48 seconds under TCG** (well inside the two-minute demonstration budget) and directly answers the `#349` question: *"Can I remove yesterday's bad dependency, keep today's work, and verify the outcome before touching my live project?"*

### Phase A — Boot 1 (Capture-ON Persistent History)

1. **Step 1 (`step01_boot1_baseline_snapshot_and_smoke`):** Boot UEFI QEMU on a freshly formatted `64 MiB` `RusticFS` disk seeded with `/work/continuum/` (`deps.toml = "A"`, fresh `A`-rendered `dist/bundle.txt`, 5 baseline docs) and `/vault/secret.txt`. Verify live Ring-3 services via `ps` (`supervisor`, `shell`, `virtio-blk-drv`, `vfs-srv`, `virtio-vsock-drv`, `rbus-broker`, `mcp-adapter`) and `rbus list` (`vfs`, `snap`, `audit`, `approval`, `mission`). Confirm baseline smoke test **PASSES** and create CoW snapshot `continuum-base`.
2. **Step 2 (`step02_mission1_bad_dep_and_independent_readme`):** Open persistent CoW `mission_1` (`continuum-m1`) on `/work/continuum`. Execute `op_001` (write incompatible `deps.toml` = `"B"`) and `op_002` (independent `README.md` quickstart edit inside the **same** mission). Submit `mission_1` (`review_digest` pinned) and atomically merge via `mission merge <id> <digest>`.
3. **Step 3 (`step03_mission2_stale_bundle_breaks_smoke`):** Open `mission_2` (`continuum-m2`), read `deps.toml` (`"B"`) + `docs/{intro,architecture,guide}.md`, execute `op_003` (render `dist/bundle.txt` from `"B"`), submit and merge. Confirm live workspace smoke test now **FAILS** (`incompatible_dep_version:B`, `bundle_derived_from_non_a:B`).
4. **Step 4 (`step04_human_post_mission_edits_and_pre_reboot_grant`):** Apply post-mission human work: `op_004` edits `docs/notes.md` and `op_005` creates 6th file `docs/changelog.md`. Verify `/vault/secret.txt` is denied, verify `revoke mcp` immediately returns `revoked`, then issue a live temporary pre-reboot grant (`grant mcp /work/continuum read ttl=60000`) immediately before shutdown. Run `audit verify` (**OK**, 54 entries), execute clean `exit` (`stopped=1 reclaimed=1`, zero leaked frames), run host `rustic-mkfs fsck` (**PASS**), and verify all 8 persisted broken files on disk via host `rustic-mkfs cat` (`887691f5…`, smoke **FAIL**).

### Phase B — Boot 2 (Real VM Reboot on the Exact Same Persistent `RusticFS` Disk)

5. **Step 5 (`step05_boot2_reboot_zero_grants_broken_persisted`):** Cold-boot QEMU a second time on the **exact same** `RusticFS` disk image. Confirm `grants` reports **0 active grants** and an immediate MCP `fs_read` returns `denied` (`post_reboot_grants == 0`, proving zero grant revival across reboot per `ADR-0002`/`ADR-0007`). Re-grant strictly `read,snapshot` on `/work/continuum` + `service:mission` (zero live write permission during preview) and confirm the persisted live tree still **FAILS** smoke testing.
6. **Step 6 (`step06_isolated_recovery_preview_live_untouched`):** Plan selective removal of `op_001` (`deps.toml -> "A"`) and causal recomputation of `op_003` (`dist/bundle.txt`) while leaving `README.md`, `docs/notes.md`, and `docs/changelog.md` untouched. Open isolated CoW recovery branch (`mission_3`, `continuum-recover`), restore **only** `deps.toml = "A"`, run double-execution deterministic `render_bundle` check (`run1 == run2`), and write **only** `dist/bundle.txt` inside the branch. Verify the isolated candidate passes the smoke test and matches `build_reference_tree` (`c3318784…`), while live `/work/continuum/{deps.toml,dist/bundle.txt}` remain **100% unchanged** (`live_untouched_during_preview == true`).
7. **Step 7 (`step07_exact_approval_promote_matches_oracle`):** Submit `mission_3` (`review_digest = 7ec127ab…`), inspect `mission diff 3` (`deps.toml` and `dist/bundle.txt` only), verify a mismatched digest is rejected (`mission merge: review_digest_mismatch`), then promote atomically with the exact reviewed digest (`mission merge 3 <digest>`). Verify duplicate merge replay is rejected (`repeated_apply`), and verify the live guest tree byte-matches the independent oracle (`c3318784139d8b0dbc9a4f68e9af82dde95778a8ca82e69c637b9b58ce5534b5`) with `README.md`, `docs/notes.md`, and `docs/changelog.md` **100% preserved**.
8. **Step 8 (`step08_concurrent_edit_conflict_rejected`):** Open a concurrent mission (`mission_4`) modifying `docs/notes.md`, submit it, perform an out-of-band live shell edit (`echo concurrent-human-edit >> /work/continuum/docs/notes.md`), and verify `mission merge 4 <digest>` is safely rejected with `conflict` while keeping the live edit intact. Also exercise `max_steps=1` quota exhaustion on `mission_5`, discard both disposable branches cleanly (`cleanup_ms`), and restore `docs/notes.md` to exact oracle bytes.
9. **Step 9 (`step09_audit_verify_fsck_and_host_oracle`):** Run Boot 2 `audit verify` (**OK**, 127 entries, tip hash verified), execute clean `exit`, run host `rustic-mkfs fsck` (**PASS**), and verify all 8 workspace files byte-for-byte via host `rustic-mkfs cat` against `continuum_oracle.build_reference_tree` (**EXACT SHA-256 MATCH**).

### Phase C — Boot 3 (Paired Capture-OFF Baseline) & Final Matrices

10. **Step 10 (`step10_boot3_paired_capture_off_measurements`):** Boot the exact same UEFI image, `256 MiB` RAM, and `2` vCPUs on a freshly seeded `64 MiB` disk executing the exact 5 workspace writes directly (`deps.toml`, `README.md`, `dist/bundle.txt`, `docs/notes.md`, `docs/changelog.md`) **without** `snap create`, CoW mission branches, or Continuum capture overhead, sampling real `/proc/<pid>` CPU/RSS, per-write latency p50/p95, and persisted journal bytes.
11. **Step 11 (`step11_eight_case_denial_and_fault_matrix`):** Aggregate all 8 `#359` denial & fault verifications (`8/8 PASSED`, `external_effect_dispatches == 0`, `first_failure == null`).
12. **Step 12 (`step12_four_way_strategy_comparison`):** Evaluate all 4 recovery strategies against the independent `#351` oracle.

---

## 3. Four-Way Strategy Comparison

Measured directly against the independent from-scratch oracle (`oracle_tree_sha256 = c3318784139d8b0dbc9a4f68e9af82dde95778a8ca82e69c637b9b58ce5534b5`, `seed = 20261228`):

| Strategy | Tree SHA-256 (Prefix) | Smoke Test | Oracle Match | `README.md` (`op_002`) | `docs/notes.md` (`op_004`) | `docs/changelog.md` (`op_005`) | `dist/bundle.txt` (`A`) | Failure Reasons |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| **`full_rollback`** (`snap rollback continuum-base`) | `12ce1982…` | PASS | **FAIL** | LOST | LOST | LOST *(missing)* | Fresh `A` | `lost_independent_readme_edit`, `lost_human_notes_edit`, `lost_human_changelog_file` |
| **`whole_mission_undo`** (`ADR-0007` undo `mission_2` + `mission_1`) | `996b7000…` | PASS | **FAIL** | **LOST** | Preserved | Preserved | Fresh `A` | `lost_independent_readme_edit` |
| **`file_only_replace`** (restore `deps.toml` = `A` only) | `6e55eab8…` | **FAIL** | **FAIL** | Preserved | Preserved | Preserved | **STALE `B`** (`8ffec7ea…`) | `bundle_derived_from_non_a:B`, `stale_or_non_a_derived_bundle` |
| **`continuum_selective_recovery`** *(live booted QEMU)* | **`c3318784…`** | **PASS** | **PASS** | **Preserved** | **Preserved** | **Preserved** | **Fresh `A`** (`cb1dd2d5…`) | *(none)* |

Only **`continuum_selective_recovery`** passes both the workspace smoke test and exact byte-for-byte independent oracle verification.

---

## 4. Paired Capture-ON vs. Capture-OFF Measurements & Proposed Thresholds

### 4.1 Live-Run Measurements (Booted UEFI QEMU TCG, `-smp 2 -m 256M`, `build_id = 2a7e3b2ee48a383d`)

> [!NOTE]
> The numbers below were measured directly from `artifacts/boot/continuum/continuum-metrics.json` during a live 3-boot UEFI QEMU TCG run (`48.046 s` total elapsed). Because TCG emulates both vCPUs in software on the host CPU, raw `idle_cpu_pct` reflects QEMU TCG emulation baseline (~79.4% in **both** modes, with **`+0.05%` delta** between Capture-ON and Capture-OFF). Coordinator may refresh these measurements against the final merged commit.

| Metric | Capture-ON (Boot 1/2) | Capture-OFF (Boot 3) | Paired Delta | Proposed CI Threshold (TCG) | KVM Target |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Idle CPU (`idle_cpu_pct`)** | `79.46%` | `79.41%` | `+0.05%` | `<= 95.0%` | `<= 25.0%` |
| **Peak QEMU RSS (`rss_kib`)** | `268,296 KiB` | `259,936 KiB` | `+8,360 KiB` (+8.16 MiB) | Delta `<= 32,768 KiB` | Delta `<= 32,768 KiB` |
| **Persisted Journal / Metadata (`journal_growth_bytes`)** | `28,898 B` (`5,779.6 B/op`) | `9,032 B` (`1,806.4 B/op`) | `+19,866 B` (`+3,973.2 B/op`) | `<= 8,192 B/op` | `<= 4,096 B/op` |
| **Disk Allocated Delta (`disk_allocated_delta_bytes`)** | `3,235,840 B` | `647,168 B` | `+2,588,672 B` *(CoW snap + branches)* | Bounded by `#357` quotas | Bounded by `#357` quotas |
| **Paired 5-Write Sum (`paired_write_sum_ms`)** | `1,766.348 ms` | `1,212.554 ms` | `+553.794 ms` | — | — |
| **Write Overhead (`write_overhead_pct`)** | **`45.67%`** | `0.0%` | `+45.67%` | `<= 50.0%` | `<= 30.0%` |
| **Workspace Write Latency p50 (`workspace_latency_p50_ms`)** | `357.490 ms` | `260.577 ms` | `+96.913 ms` | `<= 500.0 ms` | `<= 50.0 ms` |
| **Workspace Write Latency p95 (`workspace_latency_p95_ms`)** | `504.074 ms` | `265.501 ms` | `+238.573 ms` | `<= 750.0 ms` | `<= 100.0 ms` |
| **Recovery Planning (`planning_ms`)** | `0.014 ms` | *(n/a)* | — | `<= 100.0 ms` | `<= 50.0 ms` |
| **Isolated CoW Replay & Candidate Verify (`replay_ms`)** | `5,002.268 ms` | *(n/a)* | — | `<= 10,000.0 ms` | `<= 5,000.0 ms` (`ADR-0008` H3) |
| **Disposable Branch Cleanup (`cleanup_ms`)** | `1,322.998 ms` | *(n/a)* | — | `<= 3,000.0 ms` | `<= 1,000.0 ms` |

### 4.2 Metrics Schema (`rustic-continuum-metrics-v1`)

`artifacts/boot/continuum/continuum-metrics.json` records:
- `schema`: `"rustic-continuum-metrics-v1"`
- `operation_count`: `5` (`op_001`..`op_005`)
- `capture_on`: `{idle_cpu_pct, rss_kib, journal_growth_bytes, journal_bytes_per_op, disk_allocated_delta_bytes, write_overhead_pct, signed_write_overhead_pct, paired_write_sum_ms, workload_total_ms, workspace_latency_p50_ms, workspace_latency_p95_ms, write_latencies_ms, planning_ms, replay_ms, cleanup_ms}`
- `capture_off`: `{idle_cpu_pct, rss_kib, journal_growth_bytes, journal_bytes_per_op, disk_allocated_delta_bytes, write_overhead_pct, paired_write_sum_ms, workload_total_ms, workspace_latency_p50_ms, workspace_latency_p95_ms, write_latencies_ms}`
- `deltas`: `{idle_cpu_pct_delta, rss_overhead_kib, journal_overhead_bytes, p50_latency_delta_ms, p95_latency_delta_ms}`
- `proposed_thresholds`: `{max_idle_cpu_pct, max_rss_overhead_kib, max_journal_growth_bytes_per_op, max_write_overhead_pct, max_workspace_latency_p50_ms, max_workspace_latency_p95_ms, max_planning_ms, max_replay_ms, max_cleanup_ms}`

---

## 5. Eight-Case Denial & Fault Matrix (`external_effect_dispatches == 0`)

Every fault/denial case fails closed, preserves the live workspace on error, emits **0 external effect dispatches**, and preserves `first_failure` diagnostics in `continuum-evidence.json` if any case regresses:

| # | Case | Verification Source | Trigger / Fault Injected | Observed Safe Behavior | External Dispatches | Result |
| --- | --- | --- | --- | --- | :---: | :---: |
| **1** | **`missing_dependencies`** | `booted_qemu+oracle` | Missing renderer input (`docs/intro.md`) + live guest read of `/work/continuum/docs/nonexistent_dep.md` | Fails closed (`missing_baseline_doc:docs/intro.md`, guest `not_found`); refuses auto-replay without synthesizing inputs. | `0` | **PASS** |
| **2** | **`revoked_grants`** | `booted_qemu` | Boot 1 `revoke mcp` followed immediately by `fs_read`, plus Boot 2 post-reboot `grants` & ungranted `fs_read` | Immediate `revoked` error on Boot 1; `post_reboot_grants == 0` and immediate `denied` on Boot 2. | `0` | **PASS** |
| **3** | **`unknown_effects`** | `booted_qemu+oracle` | Live `/vault/secret.txt` read + out-of-band writer (`docs/intro.md`) + already-delivered external notification (`op_ext_001`) | `/vault` denied; uninstrumented writer defaults to `unknown` (`refuse_auto_replay_escalate_human_review`); irreversible external effect dispatches `0` times in preview. | `0` | **PASS** |
| **4** | **`concurrent_edits`** | `booted_qemu+oracle` | Boot 2 out-of-band shell append to `/work/continuum/docs/notes.md` while `mission_4` is submitted + oracle overlapping edit on `deps.toml` | `mission merge 4` rejected with `conflict`; live human edit preserved verbatim with zero silent overwrite. | `0` | **PASS** |
| **5** | **`stale_receipts`** | `booted_qemu` | Boot 2 `mission merge 3 <mismatched_64_hex_digest>` before exact approval | Rejected immediately with `mission merge: review_digest_mismatch`; live tree untouched. | `0` | **PASS** |
| **6** | **`quota_exhaustion`** | `booted_qemu` | Boot 2 `mission_5` opened with `max_steps=1`; execute step 1 (`steps=1/1`) then attempt step 2 | Step 2 rejected cleanly (`mission_budget_exceeded` / `Full`); disposable branch reclaimed via `mission discard 5`. | `0` | **PASS** |
| **7** | **`repeated_apply`** | `booted_qemu` | Boot 2 second `mission merge 3 <recover_digest>` immediately after successful promotion | Rejected cleanly (`mission_not_submitted`); live tree SHA-256 remains identical (`c3318784…`) with zero duplicate mutation. | `0` | **PASS** |
| **8** | **`interrupted_commit`** | `booted_qemu` | Uncommitted/discarded branches (`mission_4`, `mission_5`) + full dual-superblock `rustic-mkfs fsck` after both Boot 1 and Boot 2 | Abandoned branches leave live tree 100% intact; `rustic-mkfs fsck` passes cleanly across reboot and final oracle matches byte-for-byte. | `0` | **PASS** |

---

## 6. Supported Operations vs. Explicit Omissions

### Supported Scope (Verified in Booted QEMU + Unit/Integration Suites)

- Single local `RusticFS` workspace scope (e.g., `/work/continuum`) with CoW snapshots, writable folder branches, 3-way scoped `branch_merge`, `Stat.generation` conflict checks, and CRC32C dual-superblock atomic commits.
- Deterministic, offline, allowlisted file reconstruction and artifact replay inside disposable CoW branches with zero network egress, zero credentials, and zero external dispatches.
- Exact SHA-256 content/digest-bound human approval, live `ADR-0002` grant enforcement, immediate O(1) revocation, zero revived grants across VM reboots, and SHA-256 hash-chained `audit verify`.
- Clean Edition (0% AI) compatibility: zero LLM or external network dependencies required for capture, impact planning, isolated replay, or promotion.

### Explicit Omissions (Refused Fail-Closed or Outside Scope)

1. **Cross-volume atomic recovery:** Atomic 3-way promotion applies strictly within a single `RusticFS` volume; cross-mount or removable `FAT32` side effects cannot share one dual-superblock commit.
2. **Distributed / remote state & already-delivered external effects:** Emails, webhooks, remote Git pushes, API mutations, and external backups cannot be recalled or undone in place (`irreversible`, `preview_dispatches == 0`, separate human-approved compensating action only).
3. **Arbitrary process memory / whole-machine checkpoint-replay:** `kernel/` holds zero Continuum state (`ADR-0004`); Continuum never records raw syscalls, keystrokes, `/vault`, credentials, or arbitrary in-memory process snapshots.
4. **Uninstrumented / non-deterministic tools:** Any unrecorded writer or non-allowlisted / non-deterministic tool defaults unconditionally to `unknown` -> refuses automatic replay and escalates to `human_review`.
5. **Physical hardware validation:** All live VM checks above ran under UEFI QEMU + OVMF (`booted_qemu_verified = true`, `physical_hardware = "untested"`). Bare-metal OEM UEFI/NVMe/TPM validation remains outside QEMU CI.
