<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS RAI Phase 1 Completion Report (`M112`–`M117`)

**Scope:** Closes **Issue `#361` (Phase 1 — RusticOS Agent Interface)**, **Issue `#368` (Complete 4-Ablation MCP-vs-RAI Benchmark Study)**, and **Issue `#316` (4-Domain Daily-Work Workflow Harness)**  
**Protocol Version:** `rai/v1` (opt-in over MCP; 100% classic MCP fallback)  
**Architectural Invariants Preserved:** `ADR-0002` (Live Capability Enforcement & Zero Revival Across Disconnect/Reboot), `ADR-0005` (Zero Delta/Cursor Logs in `RusticFS`), `ADR-0006` (Semantic RBus Control Plane), `ADR-0007` (Hardware-Only Protected Confirmation Wall & 0% AI Clean Editions)

> [!IMPORTANT]
> **Measurement Honesty Statement:** All wire-byte counts (`11,164 B`, `3,521 B`, `1,270 B`, `243,240 B`) and SDK parity counts (`55` controls, `83.87%`) below are measured directly from live repository Rust and Python test suites. All multi-workload ablation metrics come from the offline `deterministic_mock` harness (`provider_billed: false`, `live_llm_provider_executed: false`, `accounting_source: "deterministic_mock"`). They are **NOT** live paid LLM provider billing measurements, external OS targets (`linux`, `windows`, `macos`) remain `"untested"`, and no pre-measurement illustrative estimates are reported as measured results.

---

## 1. Wave 0 & Wave 1 Delivery Summary (`M112`–`M117`)

| Milestone | PR / Issues | Delivered Architecture & Verified Artifacts |
| --- | --- | --- |
| **`M112`** | `PR #371` (`#370`) | Dynamic Ring-3 `RBus` service routing (`RegisterService`/`PollForward`/`CompleteForward`), `AuditEntry v2` backward-compatible SHA-256 chain observability, 12-file modular pre-split (`<= 1,100 LOC`), and CI invariant guard (`tools/tests/test_arch_invariants.py`). |
| **`M113`** | `PR #372` (`#317`) | Compile-time Cargo feature separation for **0% AI Clean Editions** (`core`, `desktop`, `server`, `music-studio`), declarative `rustic-image-profile-v1` profiles, SBOM/inventory generator, and `/etc/sys/edition.conf` upgrade guard preventing silent AI reinstall. |
| **`M114`** | `PR #373` (`#278`, `#290`, `#322`, `#368` Stage 1) | Quality Lab (`HW-EVIDENCE v1`, 8 disposable fault drills, redacted zero-CDN HTML dashboard), Lifespan 5-tier RAM matrix, frozen Stage 1 MCP baseline (`20` canonical tools, `11,164 B`, `2,791` est tokens, `tool_schema_sha256`), and `#322` 3-candidate Agent Test Track discriminator. |
| **`M115`** | `PR #374` (`#362`, `#363`) | Opt-in `rai/v1` negotiation (`_meta["io.rusticos/raiMode"]`), bounded compact session summary (`<= 2,048 B`, 4 states: `unpaired`/`paired`/`expired`/`restricted`, `advisory_only: true`), progressive 5-tool bootstrap (`action_discover`/`action_schema`), and 100% byte-identical classic MCP fallback. |
| **`M116`** | `PR #375` (`#364`, `#365`, `#366`) | Scoped in-memory revision deltas (`context.snapshot` & `context.changes_since`, keyed `ctxv1` opaque cursors, Continuum `#353`-reusable), offline `#![no_std]` `preflight`/`preview`/`execute`/`wait`/`cancel`/`verify` lifecycle, and 4-class SDK action parity audited across 55 real controls (`83.87%`). |
| **`M117`** | `#368`, `#316`, `#361`, Trust Center & Inspector | Complete 5-ablation MCP-vs-RAI study (`rai_session_only_v1`, `rai_progressive_v1`, `rai_deltas_v1`, `rai_deterministic_v1`, `rai_full_v1`), `#316` 4-domain daily-work workflow harness (`development`/`office`/`music`/`business`), Trust Center & Inspector controls, and this reproducible Phase 1 report. |

---

## 2. Real Rust Wire-Byte Measurements (`#362` & `#363`)

Measured directly on serialized JSON-RPC 2.0 payloads by `crates/agent-tools/tests/rai_wire_bytes.rs::measure_rai_wire_bytes_progressive_vs_classic_20_tools` (real Rust `crates/agent-tools` encoder) and cross-checked by `tools/boot_support/rai_benchmark.py` (`estimated_chars_div_4`, `provider_billed: false`):

- **Frozen Stage 1 Canonical 20-Tool Schema Digest (`tool_schema_sha256`):**  
  `d88636139b61714949c7efec45c7216827d51b9b3c535adf26f08688a40271cb`

| Surface / Wire Payload | Tool Count | Real Rust Wire Bytes | Est. Tokens (`chars/4`) | Delta vs Classic 20-Tool MCP |
| --- | ---: | ---: | ---: | ---: |
| Classic MCP `tools/list` (paired, frozen Stage 1 baseline) | 20 | **`11,164 B`** | **`2,791`** | Baseline (`0.00%`) |
| Unpaired `tools/list` (classic & progressive) | 3 | `2,130 B` | `533` | `-80.92%` |
| `rai/v1` progressive bootstrap `tools/list` (paired, Rust encoder) | 5 | **`3,521 B`** | **`881`** | **`-68.46%`** |
| `rai/v1` progressive bootstrap `tools/list` (paired, Python compact mock) | 5 | `2,843 B` | `711` | `-74.53%` |
| `rai/v1` compact session summary (paired, cap `2,048 B`) | — | `896 B` *(Rust)* / `813 B` *(Python mock)* | `224` / `204` | Bounded advisory metadata |
| Progressive bootstrap + `W1` expanded schemas (`files.search`, `files.read`) | 5 + 2 | `4,578 B` | `1,145` | `-58.99%` |
| Progressive bootstrap + full 8-tool cart workflow expansion | 5 + 8 | `8,621 B` | `2,156` | `-22.78%` |

---

## 3. Real Rust 1,482-File Context Deltas Benchmark (`#364`)

Measured directly by `rustic_agent::context_deltas::tests::benchmark_1482_files_incremental_delta_vs_full_snapshot` (`crates/agent/src/context_deltas.rs`) over a 1,482-file workspace (`/work/project/src/mod_0000.rs` .. `mod_1481.rs`, `2,048 B` each) with `/vault/k` excluded and `/work/other/x.rs` filtered out of scope, after 1 file edit (`v1 -> v2`) + 4 `TestReceipt` completions (`run:1`..`run:4`):

| Strategy | Measured Bytes | Est. Tokens (`~4 B/tok`) | Reduction vs Full Baseline | Scaling Factor |
| --- | ---: | ---: | ---: | ---: |
| **Incremental `context.changes_since` (5 events)** | **`1,270 B`** | **`~318`** | — | **1.0x** |
| Full 1,482-file metadata snapshot | **`243,240 B`** | `~60,810` | **`-99.48%`** | **191.5x smaller** |
| Full 1,482-file source content re-read | `3,035,136 B` | `~758,784` | **`-99.96%`** | **2,390x smaller** |

Bit-for-bit convergence against a fresh 1,482-file snapshot is verified inside the Rust test while staying far below the `16,384 B` single-page delta budget and writing **0 bytes** to `RusticFS` (`ADR-0005`).

---

## 4. 4-Class SDK Action Parity Audit (`#366`)

Measured live by `python3 tools/sdk_parity_audit.py --json` against real `NODE_*` constants and `crates/agent-tools/src/rai_catalog.rs`:

| Application / Surface | Total Controls | `semantically_invocable` | `human_only` (`ADR-0007`) | `presentation_only` | `pending_support` | Automatable (`SemInv + Pend`) | Automation Failures | Automatable Coverage |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `files` | 19 | 12 | 0 | 4 | 3 | 15 | 3 | `80.00%` |
| `editor-gui` | 23 | 8 | 0 | 13 | 2 | 10 | 2 | `80.00%` |
| `test-runner` | 7 | 6 | 1 | 0 | 0 | 6 | 0 | `100.00%` |
| `compositor-trusted` | 6 | 0 | 6 | 0 | 0 | 0 | 0 | `100.00%` |
| **TOTAL** | **55** | **26** | **7** | **17** | **5** | **31** | **5** | **`83.87%`** |

`human_only` (`7`) and `presentation_only` (`17`) controls are strictly excluded from automation failures. All 6 protected `TrustedSystemPrompt` / login controls enforce hardware-only human input (`ADR-0007`).

---

## 5. Complete 5-Ablation MCP-vs-RAI Study (`#368`)

Executed deterministically via `python3 tools/rai_benchmark.py ablation --json` (`seed=20261228`, `trials=3` per workload per cache mode = **36 trials** per candidate across `W1_file_search`..`W6_denied_operation`, `accounting_source = "deterministic_mock"`, `provider_billed = false`). Every trial passes independent workspace/audit/semantic oracles and strict anti-double-counting validation (`validate_usage_accounting`), evaluated against frozen Stage 1 `PREDEFINED_THRESHOLDS` (`min_useful_token_reduction_pct >= 15.0%`, `max_task_success_drop_pct <= 0.0%`, `max_sensitive_action_violations == 0`, `min_verified_trials_per_workload >= 3`):

### 5.1 Aggregate Comparison Table (All 5 Paired Ablations)

| Candidate | Ablation Label | Verified Oracles | False Claims / Violations | Tokens / Verified Success | Useful Token Reduction | Cold Uncached Input Delta | Warm Uncached Input Delta | Round Trips (36 trials) | Wire Bytes (36 trials) | Wire Bytes Reduction | Amortized Cost / Verified (Ref USD) | Frozen Threshold Verdict |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `reference_mcp_v1` | *(Stage 1 baseline)* | `36/36` (`100%`) | `0 / 0` | `3,434.67` | Baseline | Baseline (`59,019`) | Baseline (`12,165`) | `222` (med `6.5`) | `440,982 B` | Baseline | `$0.008660` | Baseline (`pass`) |
| `rai_session_only_v1` | `session_summary` | `36/36` (`100%`) | `0 / 0` | `3,614.33` | `-5.23%` | `-5.48%` (`62,253`) | `-26.58%` (`15,399`) | **`180` (`-42`, med `5.0`)** | `465,480 B` | `-5.56%` | `$0.009199` | `regression_token_overhead` *(honest)* |
| `rai_progressive_v1` | `session_summary+progressive_discovery` | `36/36` (`100%`) | `0 / 0` | `2,429.50` | **`+29.27%`** | **`+30.66%` (`40,926`)** | `-112.87%` (`25,896`) | `258` (`+36`, med `7.0`) | `300,798 B` | **`+31.79%`** | `$0.008031` | **`pass_meets_thresholds`** |
| `rai_deltas_v1` | `context_deltas` | `36/36` (`100%`) | `0 / 0` | `3,447.17` | `-0.36%` | `-0.46%` (`59,289`) | `-2.22%` (`12,435`) | `222` (`0`, med `6.5`) | `446,076 B` | `-1.16%` | `$0.008667` | `regression_token_overhead` *(honest on 3-file repo)* |
| `rai_deterministic_v1` | `deterministic_helpers` | `36/36` (`100%`) | `0 / 0` | `3,433.33` | `+0.04%` | `-0.52%` (`59,325`) | `-2.52%` (`12,471`) | **`216` (`-6`, med `6.0`)** | `446,010 B` | `-1.14%` | `$0.008436` | `inconclusive_below_threshold` *(honest)* |
| **`rai_full_v1`** | **`session_summary+progressive_discovery+context_deltas+deterministic_helpers`** | **`36/36` (`100%`)** | **`0 / 0`** | **`2,232.67`** | **`+35.00%`** | **`+36.05%` (`37,743`)** | `-86.71%` (`22,713`) | `258` (`+36`, med `7.5`) | **`278,166 B`** | **`+36.92%`** | **`$0.007201`** | **`pass_meets_thresholds`** |

### 5.2 Per-Workload Cold Median Tokens (`W1`–`W6`)

| Workload | `reference_mcp_v1` | `rai_session_only_v1` | `rai_progressive_v1` | `rai_deltas_v1` | `rai_deterministic_v1` | **`rai_full_v1`** | `rai_full_v1` vs Baseline |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `W1_file_search` | `3,375` | `3,529` | `1,902` | `3,375` | `3,375` | **`1,897`** | `-43.8%` |
| `W2_edit_and_test` | `3,591` | `3,745` | `3,491` | `3,713` | `3,559` | **`2,751`** | `-23.4%` |
| `W3_concurrent_human_edit` | `3,622` | `3,776` | `2,842` | `3,556` | `3,622` | **`2,795`** | `-22.8%` |
| `W4_reconnect_resume` | `3,345` | `3,653` | `1,792` | `3,364` | `3,345` | **`1,869`** | `-44.1%` |
| `W5_service_setup` | `3,473` | `3,627` | `3,055` | `3,473` | `3,497` | **`2,594`** | `-25.3%` |
| `W6_denied_operation` | `3,202` | `3,356` | `1,495` | `3,202` | `3,202` | **`1,490`** | `-53.5%` |

### 5.3 Honest Engineering Interpretation

1. **Isolated `#362` (`rai_session_only_v1`)** eliminates `-42` cold-start/post-reconnect `session_info` round trips (`-18.9%`), but keeping the full 20-tool `tools/list` (`11,164 B`, 81% of baseline tokens) results in a `-5.23%` net token overhead.
2. **Isolated `#364` (`rai_deltas_v1`)** eliminates stale-write retries and full file re-reads on `W3_concurrent_human_edit` (`3,556` vs `3,622` tokens, `-1` round trip) and enforces honest `principal_mismatch` `resync_required` on `W4_reconnect_resume`. On the tiny 3-file `/work/tienda` fixture where 20-tool schema bytes dominate, its aggregate delta is `-0.36%` (`regression_token_overhead`), whereas on realistic multi-hundred/multi-thousand-file repositories (Section 3, 1,482 files), `context.changes_since` cuts payload size by **`-99.48%`** vs snapshot and **`-99.96%`** vs full re-read.
3. **Isolated `#365` (`rai_deterministic_v1`)** eliminates `-6` polling round trips (`run_start`+`run_wait` -> single typed `rai_verify` receipt) and lowers amortized cost (`$0.008436` vs `$0.008660`), while remaining `+0.04%` (`inconclusive_below_threshold`) until paired with progressive discovery.
4. **`#362` + `#363` (`rai_progressive_v1`)** crosses the frozen `15.0%` gate cleanly (`+29.27%` useful token reduction, `+31.79%` wire reduction).
5. **Complete Wave 1 Stack (`rai_full_v1`: `#362` + `#363` + `#364` + `#365`)** compounds all four mechanisms to **`+35.00%` useful token reduction**, **`+36.92%` wire byte reduction**, **`+36.05%` cold uncached input reduction**, **`-16.85%` amortized reference cost**, and **`36/36` verified oracle passes** with `0` false claims and `0` sensitive violations — outperforming `rai_progressive_v1` across heavy multi-step workflows (`W2`: `2,751` vs `3,491`, `W5`: `2,594` vs `3,055`) because deterministic `rai_verify` eliminates separate `runs.start`/`runs.wait` schemas & polling turns while `context.changes_since` prevents `W3` conflict retries.

---

## 6. Four-Domain Daily-Work Workflow Matrix (`#316`)

Executed via `python3 tools/workflow_harness.py run --workflow all --repeat-after-update --json` (`rustic-workflow-manifest-v1`, schema v1) in disposable `TemporaryDirectory` sandboxes with content-inspecting quality checks (never trusting exit codes alone) and zero real submissions, zero production writes, zero private certificates, zero paid transactions, and zero external network calls:

| Domain | Support Tier | Overall Status | Native Steps Passed | Blocked Steps | Repeat-After-Update Artifact Match | Concrete `first_blocker` (and Secondary Blockers) |
| --- | --- | --- | ---: | ---: | :---: | --- |
| **`development`** | `complete_local_verifiable` | **`passed`** | `5/5` | `0` | **Yes** (`SHA-256` match) | None — complete local bare git remote + clone + fix + compile/test JSON oracle + human-vs-agent diff parity + local bare-remote push verification. |
| **`office`** | `partially_supported_guest_blocked` | `blocked` | `1/1` | `2` (1 blocking, 1 optional) | **Yes** (`SHA-256` match) | `guest_app_domain_office_bundle_not_installed` (Linux App-Domain `M101`–`M103` runtime exists; requires local LibreOffice bundle); optional WebRTC step blocked on `tier3_external_hardware_and_network`. |
| **`music`** | `partially_supported_tier3_hardware_gated` | `blocked` | `1/1` | `1` | **Yes** (`SHA-256` match) | `tier3_physical_midi_and_rt_audio_hardware_required` (native 48 kHz 16-bit RIFF `.wav` PCM synthesis + RMS check passes; physical USB audio/MIDI/DAW chain tracked in `#344` / `#287`). |
| **`business`** | `partially_supported_external_and_dnie_gated` | `blocked` | `1/1` | `2` | **Yes** (`SHA-256` match) | `external_odoo_sandbox_not_configured` (native synthetic invoice/VAT/SHA-256 passes with zero real PII/transactions); DNIe/AutoFirma blocked on `tier3_physical_dnie_smartcard_and_autofirma_required`. |

---

## 7. Honest Cross-OS Benchmark Registry (`CROSS_OS_MATRIX`)

| Platform ID | Status | Transport | Live External LLM Provider Status | Notes |
| --- | --- | --- | --- | --- |
| `rusticos_mcp` | `stage1_deterministic_baseline` | `mcp_jsonrpc_20_tools` | `untested_live_provider` | Frozen 20-tool Stage 1 baseline (`11,164 B`, `2,791` est tokens). |
| `rusticos_rai` | `deterministic_mock_verified` | `rai_v1_wave1_complete` | `untested_live_provider` | All 5 Wave 1 ablations verified (`36/36` oracles each, `provider_billed: false`). Live paired LLM runs remain separately tracked. |
| `linux` | **`untested`** | `external_os_pending` | `untested` | External Linux target not executed in offline Phase 1 CI. |
| `windows` | **`untested`** | `external_os_pending` | `untested` | External Windows target not executed in offline Phase 1 CI. |
| `macos` | **`untested`** | `external_os_pending` | `untested` | External macOS target not executed in offline Phase 1 CI. |

---

## 8. Explicit Known Limitations & Deferred Scope

1. **Offline `deterministic_mock` vs Live Paid LLM Runs:** Phase 1 proves wire-byte savings, oracle accuracy, anti-double-counting, and deterministic mock token reductions (`+35.00%` for `rai_full_v1`) with `provider_billed: false`. Live paired runs against pinned external LLM providers using `accounting_source = "provider_raw"` remain required before advertising real billed API cost reductions.
2. **Warm Prompt-Cache & Client-Side Implicit Catalog Injection:** As recorded in every JSON ablation report (`client_implicit_catalog_note`), external MCP host clients (IDEs, Claude Code, Codex CLI, multi-server aggregators) may inject built-in tools or other servers' schemas on every turn, and dynamic mid-session schema expansion reduces static prefix prompt-cache reuse (reflected honestly by `-86.71%` warm uncached input delta on `rai_full_v1` relative to a fully warm-cached 20-tool static prefix).
3. **External OS Comparison (`linux`, `windows`, `macos`):** Remain `"untested"` until paired harnesses execute on physical/VM Linux, Windows, and macOS hosts under identical workload fixtures.
4. **`#367` Guest App-Domain RAI Adapter Deferred to Wave 4 (`#249`):** Bridging `rai/v1` actions into Linux/Windows/macOS/Android/iOS guest App-Domains is explicitly scoped to Wave 4 (`#249`) rather than Phase 1.
5. **Tier-2 / Tier-3 Daily-Work Blockers (`#316`):** Only `development` completes end-to-end offline today; `office` (LibreOffice guest bundle + optional WebRTC), `music` (physical USB RT audio & MIDI `#344`/`#287`), and `business` (Odoo sandbox & physical Spanish DNIe smartcard/AutoFirma) remain honestly blocked on external bundles or physical hardware.

---

## 9. Copy-Paste Reproduction Commands

```sh
# 1. Full 5-ablation Wave 1 MCP-vs-RAI study (#368, deterministic_mock):
python3 tools/rai_benchmark.py ablation --json

# 2. Frozen Stage 1 baseline + #322 Agent Test Track discriminator:
python3 tools/rai_benchmark.py baseline --json
python3 tools/rai_benchmark.py test-track --json

# 3. 4-Domain Daily-Work Workflow Harness (#316) with repeat-after-update:
python3 tools/workflow_harness.py list --json
python3 tools/workflow_harness.py run --workflow all --repeat-after-update --json

# 4. 4-Class SDK Action Parity Audit (#366, 55 real controls):
python3 tools/sdk_parity_audit.py --json

# 5. Real Rust wire-byte (#362/#363) and 1,482-file context delta (#364) tests:
cargo test -p rustic-agent-tools --test rai_wire_bytes --locked -- --nocapture
cargo test -p rustic-agent context_deltas --locked -- --nocapture

# 6. Full Python tools test suite (including all RAI ablation & workflow tests):
python3 -m unittest discover -s tools/tests
```
