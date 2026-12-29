<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Agents Ecosystem, Narrow Linux Guest Adapter & RAI Completion Report (`M132`)

**Scope:** Completes **Wave 4 / `M132`** covering **Issue `#249` (WP1–WP8)**, **Issue `#250` (Outbound MCP Client, Bidirectional Privacy Release Gate, Portable Skills, Visual History & Teach/Replay)**, **Issue `#367` (WP6 Narrow Linux Guest Semantic Adapter & 5-Domain Capability Matrix)**, and **closes Issue `#361` (RusticOS Agent Interface)** by fulfilling the final deferred Phase 1 item (`docs/RAI-PHASE1-REPORT.md` §8.4).

All modules are pure `#![no_std]` + `#![forbid(unsafe_code)]` Rust with zero new third-party crates, zero GPL/LGPL/proprietary blobs, full Clean Edition (`--no-default-features`, 0% AI) operation, and strict adherence to `ADR-0002`, `ADR-0005`, `ADR-0006`, and `ADR-0007`.

---

## 1. `#249` Opening Cart-Test Story & All 8 Work Packages

**Opening Cart-Test Story (`/work/tienda`):** A user opens the checkout tax bug in `/work/tienda` without ever handing an agent ambient credentials or full-disk access. The session starts with a bounded `rai/v1` summary, selects an explicit provider/destination route (`agent.router_select`) honoring Clean Edition and `PrivacyReleaseGate`, reads issue `#250` via a drift-pinned `github.issue_read` connector bound strictly to `acct-work` (never falling back to `acct-personal`), opens a scoped CoW mission branch, executes a portable `SkillManifest` identically across planner or manual stepper, stages edits with exact-content `ADR-0007` hardware approval, inspects separated `[SYSTEM FACT]` vs `[AGENT EXPLANATION]` rows and 4-state costs (`estimated`/`reserved`/`settled`/`unknown`) in the WP8 Agents UI, merges or recovers without clobbering later user edits, and exports a secret-free audit bundle.

| WP | Focus Area | Delivered Code & Contract |
| --- | --- | --- |
| **WP1** | Scoped Agent Sessions & Live Policy | `crates/agent/src/{session,policy,stop}.rs`, `apps/rbus-broker/src/agent_session_ops.rs` (`ADR-0002`, finite TTL, zero coarse tiers). |
| **WP2** | Pre-Mission Contracts & Proof Receipts | `crates/agent/src/{contract,receipts}.rs`, `apps/rbus-broker/src/{contract_ops,receipt_ops}.rs`. |
| **WP3** | AI Routing, Multi-Agent & Privacy Gate | Worker 1 `ai_router`/`multi_agent` + `crates/agent/src/mcp_ecosystem/privacy_gate.rs` + `agent.router_select`. |
| **WP4** | Outbound MCP Client & Portable Skills | `crates/agent/src/mcp_ecosystem/{connector,skills}.rs` + `agent.connector_call` + `agent.skill_run`. |
| **WP5** | Visual History, Recovery & Teach/Replay | `crates/agent/src/mcp_ecosystem/timeline.rs` (`MissionTimeline` + opt-in `SemanticRecorder`). |
| **WP6** | Narrow Linux Guest Adapter & 5-Domain Matrix (`#367`) | `crates/agent/src/guest_adapter/{inventory,linux_adapter,matrix}.rs` + `agent.guest_action` (closes `#361`). |
| **WP7** | OS-Enforced Spaces & Isolated Workspaces | `crates/agent/src/spaces.rs`, `crates/ui/src/agent_workspaces.rs`, `apps/rbus-broker/src/spaces_ops.rs`. |
| **WP8** | Agents Controls, Usage View & Clean Edition | `apps/approvals/src/app/ecosystem_view.rs` (pure `rustic-sdk` + `rustic-ui`, zero `rustic-agent` dep). |

---

## 2. `#250` Outbound MCP Client, Privacy Gate, Portable Skills & Visual History

Implemented in [`crates/agent/src/mcp_ecosystem.rs`](../crates/agent/src/mcp_ecosystem.rs) (`schema_version = "rustic-mcp-ecosystem-v1"`) and exposed via live `service:agent` broker actions in [`apps/rbus-broker/src/ecosystem_ops.rs`](../apps/rbus-broker/src/ecosystem_ops.rs):

- **Outbound MCP Client (`#250` §1 — `connector.rs`):** Explicit registration (`LocalFixture` / `AuthenticatedRemote`), pinned identity verification & capability negotiation, timeouts, cancellation, bounded responses, grants pinned to `(server_identity, account, tool_schema_digest, scope)` invalidated automatically on identity/schema drift, connector-namespaced tools (`github.issue_read`, `odoo.task_lookup`, `mail.draft_local`), untrusted descriptions/results (`trusted: false`), project-config arbitrary command rejection, strict inbound/outbound isolation (external inbound MCP clients see `0` outbound tools and `0` credentials), and **zero silent fallback** when disconnecting one of two accounts sharing an identical tool.
- **Bidirectional Privacy Gate (`#250` §2 — `privacy_gate.rs`):** Evaluates inbound and outbound payloads *before* serialization or streaming across `Offline`, `ScopedConnectorRead`, `OnDeviceInference`, and `ApprovedLanPeer`, enforcing `Deny`, `FieldAllowlist`, `Redact`, or `RequireApproval`. Fails closed on unavailable classification or failed redaction, guarantees **0 protected bytes released on denial (including streamed prefixes)**, blocks inbound authority-injection phrases, and records **0 raw secrets** in audit logs (`contains_raw_secret == false`).
- **Portable Skills (`#250` §3 — `skills.rs`):** `System`/`User`/`Project` catalogs with explicit collision policies blocking silent project shadowing, separate install/trust/execution grants, dependency-cycle and runtime-version validation, automatic `PausedForPermissionReview` on permission-expanding updates, document-preserving rollback, and 1 unchanged `SkillManifest` producing bit-identical `effects_digest` across 2 planner fixtures + 1 manual stepper with distinct caller attribution.
- **Visual History & Teach/Replay (`#250` §4 & §6 — `timeline.rs`):** Classifies effects (`Reversible`, `Compensable`, `Irreversible`, `Unknown`), preserves later user edits during mission recovery, reports simulated external sends as `UnaffectedIrreversible` (never labeling local draft restore as a recalled email), guarantees zero duplicate external effects on repeated idempotent recovery, and requires explicit opt-in for `SemanticRecorder` with an explanation and manual alternative per step.

---

## 3. `#367` ADR: Narrow Explicit Guest RPC vs Generic AT-SPI Bridge

**Decision:** RusticOS adopts a **Narrow Explicit Guest Semantic RPC Adapter** (`LinuxGuestAdapter`, `schema_version = "rustic-guest-adapter-v1"`) over approved host-to-guest object sharing (`ObjectShareBinding`) instead of exposing a generic guest-wide AT-SPI accessibility tree over vsock.

| Dimension | Generic AT-SPI Bridge (Rejected) | Narrow Explicit Guest RPC (Adopted) |
| --- | --- | --- |
| **Attack & leak surface** | Exposes entire guest desktop tree, password widgets, notifications, and unrelated open apps. | Scoped strictly to one approved shared document handle `(guest_instance_id, session_id, revision)`. |
| **Host `ADR-0002` / `ADR-0007` enforcement** | Hard to prevent silent downgrade into synthetic keystrokes, desktop capture, or approval-dialog clicking. | Enforces host `ADR-0002` grants on every call, excludes protected fields/`ADR-0007` prompts, and refuses silent downgrade (`UnrestrictedInputInjection`, `DesktopCapture`, `GuestShell`, `BroaderMount`). |
| **Token & round-trip overhead** | Large noisy widget trees requiring multi-turn tree walks and coordinate retries. | Bounded compact normalized payloads (`<= 4 KiB`), exact SHA-256 content parity with native open/read, explicit overhead telemetry (`extra_round_trips`, `extra_tokens_est`, `extra_latency_us`). |
| **Unsupported actions** | Often fails obscurely or silently falls back to pixel clicking. | Returns concise `UnsupportedActionGuidance` with explicit `reason`, `manual_alternative`, and `downgrade_refused: true`. |

### 3.1 Versioned 5-Domain App Evidence Matrix (`#367`)

Recorded deterministically by `recorded_app_domain_inventory()` (25 cells) and `build_default_capability_matrix()`:

| Domain (Runtime) | Detection | Launch | ObjectAccess | SemanticControl | Verification |
| --- | --- | --- | --- | --- | --- |
| **Linux** (`Firefox/Wayland`, `M101`–`M103`) | Supported (`BootedQemuVm`) | Supported (`BootedQemuVm`) | Narrow Fixture (`HostMockFixture`) | Narrow Fixture (`HostMockFixture`) | Narrow Fixture (`HostMockFixture`) |
| **Windows** (`Wine`, `M104`) | Supported (`BootedQemuVm`) | Supported (`HostMockFixture`) | Manual Fallback (`HostMockFixture`) | Manual Fallback (`Untested`) | Blocked Ext. Runtime (`Untested`) |
| **macOS** (`Darling`, `M106`) | Supported (`BootedQemuVm`) | Supported (`HostMockFixture`) | Manual Fallback (`HostMockFixture`) | Manual Fallback (`Untested`) | Blocked Ext. Runtime (`Untested`) |
| **Android** (`Waydroid`, `M108`) | Supported (`BootedQemuVm`) | Supported (`HostMockFixture`) | Manual Fallback (`HostMockFixture`) | Manual Fallback (`Untested`) | Blocked Ext. Runtime (`Untested`) |
| **iOS** (`touchHLE`, `M110`) | Supported (`BootedQemuVm`) | Supported (`HostMockFixture`) | Manual Fallback (`HostMockFixture`) | Manual Fallback (`Untested`) | Blocked Ext. Runtime (`Untested`) |

---

## 4. `#361` RAI Closure Criteria & Honest Evidence Boundaries

Issue `#361` is now **closed** with all 6 sub-deliverables complete: `#362` (session summary), `#363` (progressive discovery), `#364` (scoped revision deltas), `#365` (deterministic verification lifecycle), `#366` (4-class SDK parity), `#368` (5-ablation benchmark), and `#367` (this narrow Linux guest semantic adapter + 5-domain matrix + native-vs-guest open/read parity).

**Honest Boundaries:**
- **HostMockFixture (Verified in CI):** Outbound MCP pilot connectors, two-account disconnect zero-fallback, bidirectional privacy streaming gate, portable skills 3-executor parity, visual history recovery, narrow `LinuxGuestAdapter` open/read/anchored-edit/save/restart/revocation, native-vs-guest parity comparison, Clean Edition broker handlers, and WP8 Agents UI presenter.
- **BootedQemuVm (Prior Milestones `M101`–`M110`):** App-domain detection/prefix inventory and Linux Wayland VM launch plumbing verified in booted QEMU; live guest-OS LibreOffice/Wine/Darling/Waydroid/touchHLE external bundles are **not** bundled in the Apache-2.0 source tree.
- **PhysicalHardware (`Untested`):** Bare-metal GPU/display passthrough, physical external OS hosts, and live paid LLM provider billing remain explicitly marked `Untested` / non-billed.

---

## 5. Negative Cases & Reproduction Commands

| Negative Case | Trigger | Guaranteed Fail-Closed Result |
| --- | --- | --- |
| Project-config arbitrary command | `ConfigOrigin::ProjectConfig` with `command_spec` | `ProjectConfigCommandBlocked` |
| Two-account disconnect | Disconnect `acct-work` while `acct-personal` is connected | `AccountDisconnected` (0 silent fallback) |
| External inbound MCP client | List or invoke outbound connectors | `0` tools listed, `InboundOutboundIsolationViolation`, `0` creds |
| Streamed secret in chunk #2 | Secret/canary in later stream chunk | `allowed == false`, `0` prefix bytes released, `0` audit secrets |
| Silent project skill shadowing | Project skill matching System/User `skill_id` | `SilentProjectShadowBlocked` |
| Guest downgrade / stale handle | `run_guest_shell` / `capture_desktop` / post-restart handle | `SilentDowngradeRefused` or `StaleGuestInstance` + manual alternative |
| Synthetic click on WP8 control | `InputOrigin::Synthetic` on `merge`/`stop_all`/`undo` | Rejected (`ADR-0007` hardware input required) |

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo fmt --all -- --check
cargo clippy -p rustic-agent -p rustic-rbus-broker -p rustic-approvals --all-targets --locked -- -D warnings
cargo test -p rustic-agent --locked && cargo test -p rustic-approvals --locked
cargo test -p rustic-rbus-broker --locked && cargo test -p rustic-rbus-broker --no-default-features --locked
cargo clippy -p rustic-agent -p rustic-rbus-broker -p rustic-approvals --target x86_64-unknown-none --locked -- -D warnings
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```
