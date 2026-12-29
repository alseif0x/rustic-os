<!-- SPDX-License-Identifier: Apache-2.0 -->

# OS-Enforced Spaces and Isolated Agent Workspaces (`M128`)

This guide is the unified architecture, security-boundary, accessibility, contention-benchmark, and verification reference for RusticOS Wave 3 / `M128`:

- **OS-Enforced Spaces & Fail-Closed Profiles (`#267`)** — `SPACES_SCHEMA = "rustic-spaces-v1"` (`crates/agent/src/spaces.rs`), stable `SpaceId(u32)` matching `AuditEntry v2`, 7 editable templates (`Personal`, `Work`, `Development`, `Music`, `Gaming`, `Private`, `Guest`), fail-closed mandatory VPN enforcement, explicit cross-space transfer with preview and expiry, disposable `Guest` reboot cleanup, and 6 live `service:agent` RBus actions (`space_list`, `space_create`, `space_switch`, `space_lock`, `space_transfer`, `space_delete` in `apps/rbus-broker/src/spaces_ops.rs`).
- **Isolated Observable & Human-Takeover Agent Workspaces (`#254`)** — `AGENT_WORKSPACES_SCHEMA = "rustic-agent-workspaces-v1"` (`crates/ui/src/agent_workspaces.rs`), per-workspace surface/focus/selection/clipboard/drag isolation, independent surface-scoped virtual pointers with unconditional physical hardware input supremacy (`InputOrigin::Hardware`), labeled keyboard- and screen-reader-accessible overview controls (`Observe`, `Pause`, `TakeOver`, `ReleaseControl`, `Stop`), mid-drag takeover + session revocation + screen-lock synthetic-input drain, Mission Control Space/owner tagging (`crates/ui/src/compositor/mission_control.rs`), and contention/dispatch comparison (`measure_contention_and_dispatch`).

All components are pure `#![no_std]` + `#![forbid(unsafe_code)]` Rust with zero new crates, zero coarse permission tiers ([ADR-0002](architecture/ADR-0002-authority-and-delegation.md)), unconditional preservation of hardware-confirmed Trusted System Prompts ([ADR-0007](architecture/ADR-0007-agent-system.md)), and full offline / 0% AI Clean Edition (`--no-default-features`) compatibility.

---

## 1. Architecture Overview

```mermaid
flowchart LR
    Spaces["SpaceRegistry (#267)\nrustic-spaces-v1 / SpaceId(u32)"] <--> Broker["RBus Broker (service:agent)\nspace_list/create/switch/lock/transfer/delete"]
    Spaces --> Templates["7 Editable Templates\nPersonal, Work, Dev, Music, Gaming, Private, Guest"]
    Spaces --> Vpn["MandatoryFailClosed VPN\nZero Unencrypted Fallback"]
    Spaces --> GuestClean["Disposable Guest Reconciler\nPurge Data + Preserve AuditEntry v2"]
    Broker <--> AgentWs["AgentWorkspaceManager (#254)\nrustic-agent-workspaces-v1"]
    AgentWs --> Semantic["SemanticActionDefault\nTyped RBus/UI Actions"]
    AgentWs --> VPtr["SurfaceScopedVirtualPointer\nAuthorized Agent Surfaces Only"]
    AgentWs --> Takeover["Safe Human Takeover & Drain\nMid-Drag Abort + Fresh Grant Resume"]
    AgentWs --> Overview["Mission Control + Overview A11y\nObserve / Pause / TakeOver / Release / Stop"]
    Hw["Physical Hardware Input\nInputOrigin::Hardware"] --> Human["Human Workspace & Trusted Prompt\nUnconditional Supremacy"]
```

### 1.1 Split of Responsibilities

| Boundary | Crate / Module | Responsibility |
| --- | --- | --- |
| OS-enforced Space registry & policy | `crates/agent/src/spaces.rs` | `SPACES_SCHEMA = "rustic-spaces-v1"`, stable `SpaceId(u32)`, `WorkspaceOwner`, `OsBoundaryMatrix`, 7 editable `SpaceTemplate` profiles, strict per-space storage/profile/recent/secret/search/memory/notification/grant separation, fail-closed `VpnPolicy::MandatoryFailClosed`, explicit previewed `CrossSpaceTransfer`, and `reconcile_disposable_guest_after_reboot`. |
| Live RBus space service | `apps/rbus-broker/src/spaces_ops.rs` | 6 typed `service:agent` actions (`space_list`, `space_create`, `space_switch`, `space_lock`, `space_transfer`, `space_delete`), `SpacesRuntimeState`, and lock-screen fencing hooked into `reset_on_lock`. |
| Isolated agent workspaces & takeover | `crates/ui/src/agent_workspaces.rs` (`manager.rs`, `dispatch.rs`, `lifecycle.rs`, `benchmark.rs`) | `AGENT_WORKSPACES_SCHEMA = "rustic-agent-workspaces-v1"`, `AgentWorkspaceManager`, `WorkspaceOwner::{Human, Agent { session_id, mission_id }}`, per-workspace surfaces/focus/selection/clipboard/drag isolation, `InputDispatchMode::{SemanticActionDefault, SurfaceScopedVirtualPointer}`, `OverviewEntry`, `TakeoverReport`, `a11y_workspace_status`, `to_overview_semantic_tree`, and `measure_contention_and_dispatch`. |
| Compositor Mission Control hook | `crates/ui/src/compositor/mission_control.rs`, `shell_state.rs` | Additive `Desktop::set_desktop_space_owner`, `Desktop::workspace_owner_label`, and `Desktop::desktop_space_owner` displaying Space/owner badges on the 4-workspace strip without altering default geometry or existing compositor tests. |

---

## 2. OS-Enforced Boundary vs Presentation Boundary

RusticOS explicitly rejects the misconception that a separate virtual desktop provides security isolation (`separate_desktop_is_not_security_boundary == true`). Moving a window across virtual desktops changes **presentation placement only** and NEVER alters `workspace_id`, `space_id`, `WorkspaceOwner`, or the RBus/compositor enforcement token.

| Boundary Surface | Enforced Layer | What Is Isolated | Effect of Moving Window Across Virtual Desktops |
| --- | --- | --- | --- |
| **Storage root & app profiles** | **OS / VFS / Broker (`#267`)** | Separate `storage_root` and `profile_dir` per `(SpaceId, app_id)`; opening the same app in `Personal` vs `Work` binds distinct profiles. | Unchanged — storage confinement stays bound to `SpaceId`. |
| **Secret / credential handles** | **OS / Keyring / Broker (`#267`)** | Separate `secret_handles` per `SpaceId`; zero cross-space credential visibility. | Unchanged — credentials never follow desktop placement. |
| **Recent files, search index & agent memory** | **OS / Broker (`#267`)** | Per-space `recent_files`, `search_index`, and `agent_memory`; zero cross-space queries or leaks. | Unchanged — indexes remain strictly partitioned by `SpaceId`. |
| **Notifications & grants** | **OS / Broker (`#267`, `ADR-0002`)** | Per-space notification queues and scoped grants; switching spaces fences active cross-space writes immediately. | Unchanged — grants remain pinned to `(SpaceId, session_id, mission_id)`. |
| **Network & mandatory VPN policy** | **OS / Net / Broker (`#267`)** | `VpnPolicy::MandatoryFailClosed { profile_id }` drops 100% of outbound traffic on `VpnState::Disconnected` with zero unencrypted fallback. | Unchanged — network policy tracks `SpaceId`, not desktop index. |
| **Surfaces, focus, selection, clipboard & drag targets** | **Compositor / `AgentWorkspaceManager` (`#254`)** | Independent per-workspace surfaces, focus state, text selection, clipboard buffers, and virtual drag state; `rbus_enforcement_token` preserved on move. | Unchanged — `virtual_desktop` updates visually only; agent still cannot target human windows or other spaces. |
| **Virtual desktop strip (`WS 1..4`), theme & Mission Control badge** | **Presentation (`mission_control.rs`)** | Visual grouping, wallpaper/appearance hints, and `S<space_id>:<label>` workspace card badges. | Visual organization only (`separate_desktop_is_not_security_boundary == true`). |

### 2.1 Editable Space Templates (`#267`)

| Template (`SpaceTemplate`) | Default Disposable (`is_disposable`) | Typical Network / VPN Profile | Isolation & Lifecycle Role |
| --- | --- | --- | --- |
| `Personal` | `false` | `Optional` (editable) | Everyday human documents, personal apps, and personal clipboard/history. |
| `Work` | `false` | `MandatoryFailClosed` or editable | Corporate/client credentials, isolated profiles, and explicit cross-space transfer gate. |
| `Development` | `false` | `Optional` (editable) | Build/CoW mission branches, isolated toolchains, and scoped agent workspaces. |
| `Music` | `false` | `Optional` (editable) | Low-latency audio resource profile and distraction-free appearance. |
| `Gaming` | `false` | `Optional` (editable) | High-performance resource profile with bounded background tasks. |
| `Private` | `true` | `MandatoryFailClosed` (fail-closed) | Disposable private workspace; purges workspace data on teardown/reboot (without claiming forensic disk erasure or network anonymity). |
| `Guest` | `true` | Restricted / `Optional` | Temporary guest session; interrupted kill/reboot triggers `reconcile_disposable_guest_after_reboot` while honestly preserving system `AuditEntry v2` records. |

---

## 3. Semantic Action Dispatch vs Surface-Scoped Virtual Pointer (`#254`)

`AgentWorkspaceManager` sets `default_dispatch_mode = InputDispatchMode::SemanticActionDefault`. Surface-scoped virtual pointers exist strictly as a confined fallback for applications lacking semantic action handlers on an explicitly authorized agent surface.

| Dimension | `SemanticActionDefault` (Default) | `SurfaceScopedVirtualPointer` (Confined Fallback) |
| --- | --- | --- |
| **Target addressing** | Typed `(window_id, target_node, action, arg, target_resource)` | Pixel `(x, y)` strictly bounds-checked against `surface.bounds` inside an explicitly authorized agent surface |
| **Compositor / hit-test overhead** | Lower (no coordinate translation, pointer rasterization, or pixel hit-testing; deterministic model: `620 us` frame / `140 us` latency) | Higher (per-step bounds check, pointer state update, and hit-test path; deterministic model: `1,480 us` frame / `410 us` latency) |
| **Human focus interference** | `0` (`HumanFocusProtected` fail-closed) | `0` (`HumanFocusProtected` & `UnauthorizedSurfaceTarget` fail-closed) |
| **Protected targets (`ADR-0007`)** | Denied on Trusted System Prompt (`ProtectedPromptDenied`), lock screen (`LockScreenProtected`), and cross-workspace clipboards | Denied on Trusted System Prompt, lock screen, out-of-bounds pixels, non-authorized surfaces, and reserved shortcuts (`Super+*`, `Alt+Tab`, `Ctrl+Alt+Del`, `Esc`) |
| **Auditability** | Structured semantic action + resource path + `InFlightEffect` | Coordinate event + active drag payload + `InFlightEffect` |

---

## 4. Offline / 0% AI Manual Workflow & Accessibility

Every capability in `M128` works deterministically offline with AI completely disabled (`--no-default-features` Clean Edition). No LLM, network connection, or chat interface is required to create or switch Spaces, inspect or pause workspaces, take over mid-drag, transfer files between spaces with preview, or stop and reclaim memory.

1. **Mission Control Space/Owner Tagging:** `Desktop::set_desktop_space_owner(desktop_idx, space_id, label)` labels any of the 4 virtual desktops (e.g., `S1:Human`, `S2:Agent:m42`) while keeping default untagged desktops identical (`WS 1 (N)`).
2. **Keyboard-Accessible Overview Controls (`OverviewControl`):**
   - `Observe` (`O`) — monitor live actions, resource usage (`surface_bytes`, `frame_time_us`, `input_latency_us`), queued events, and active drag state.
   - `Pause` (`P`, requires `InputOrigin::Hardware`) — suspend worker dispatch cleanly.
   - `Take Over` (`T`, requires `InputOrigin::Hardware`) — immediately drain all queued synthetic input, abort any active synthetic drag, suspend the worker, surface `in_flight_effects`, and require explicit post-takeover re-verification to resume.
   - `Release Control` (`R`, requires `InputOrigin::Hardware` + fresh `ScopeGrantVerification`) — resume only when `grant.issued_tick > takeover_tick`, unexpired, session non-revoked, and `(session_id, mission_id, space_id)` match.
   - `Stop` (`S`, requires `InputOrigin::Hardware`) — stop immediately, wipe workspace buffers, and deterministically reclaim `100%` of allocated surface bytes (`reclaimed_bytes == allocated_bytes`).
3. **Screen-Reader Support:** `AgentWorkspaceManager::a11y_workspace_status(workspace_id)` and `to_overview_semantic_tree(bounds)` announce owner, `space_id`, lifecycle state, active action, dispatch mode, surface bytes, latency, queued events, drag status, security honesty notice, and available keyboard controls.

---

## 5. Negative Cases & Fail-Closed Security Invariants

| Negative Case | Trigger | Guaranteed Fail-Closed Result |
| --- | --- | --- |
| **Human focus / editor injection** | Agent targets human window (even after window moves to desktop `0`) | Rejected with `AgentWorkspaceError::HumanFocusProtected`; `stolen_focus_count == 0`, `misplaced_keystrokes == 0`. |
| **Unauthorized surface or out-of-bounds virtual pointer** | Agent targets another agent's window, semantic-only surface, or pixel outside `surface.bounds` | Rejected with `AgentWorkspaceError::UnauthorizedSurfaceTarget`. |
| **Trusted System Prompt spoofing (`ADR-0007`)** | Agent or `InputOrigin::Synthetic` tries to confirm an armed Trusted System Prompt | Prompt activation drains all queued synthetic events; confirmation rejected with `AgentWorkspaceError::ProtectedPromptDenied` and ignored by `Desktop::handle_input_with_origin`. |
| **Lock-screen bypass / queued synthetic leak** | Screen locks while synthetic events are queued or agent tries to unlock | `on_screen_lock` drains 100% of queued synthetic events & aborts drags; agent input and synthetic unlock fail with `AgentWorkspaceError::LockScreenProtected`. |
| **Reserved human shortcut capture** | Agent injects `Super+*`, `Alt+Tab`, `Ctrl+Alt+Del`, or `Esc` cancel | Rejected with `AgentWorkspaceError::ReservedShortcutProtected`; physical `InputOrigin::Hardware` handles them authoritatively. |
| **Mid-drag takeover & stale resume** | Human invokes `take_over` mid-drag, then caller tries stale pre-takeover/expired/mismatched grant | Drag aborted, queued events drained (`0` survive), worker suspended until `InputOrigin::Hardware` `release_control` with fresh post-takeover `ScopeGrantVerification` (`FreshScopeGrantRequired`). |
| **Session revocation / window reassignment** | Session revoked or window reassigned to human while synthetic events are queued | All queued synthetic events drained immediately (`0` land in reassigned window); revoked session permanently rejected (`SessionRevoked`). |
| **Cross-workspace clipboard leak** | Agent attempts to read/write another workspace's clipboard | Rejected with `AgentWorkspaceError::CrossWorkspaceClipboardDenied`; `clipboard_crossovers == 0`. |
| **Cross-space write/traffic on space switch (`#267`)** | Active agent attempts write or network traffic after user switches Spaces | Immediately fenced/rejected (`SpaceError::CrossSpaceWriteBlocked` / `CrossSpaceTrafficBlocked`). |
| **Mandatory VPN drop (`#267`)** | Space uses `VpnPolicy::MandatoryFailClosed` and VPN enters `Disconnected` | 100% of outbound traffic rejected with `SpaceError::VpnRequiredTrafficBlocked`; zero unencrypted fallback. |
| **Unapproved or expired cross-space transfer (`#267`)** | Transfer attempted without preview/human approval or past `expires_tick` | Fails closed; zero bytes delivered to destination space. |
| **Abrupt disposable `Guest` kill & reboot (`#267`)** | Guest session killed mid-work and system reboots | `reconcile_disposable_guest_after_reboot` purges guest storage roots, secrets, profiles, recents, search indexes, and notifications while reporting preserved `AuditEntry v2` system records honestly. |

---

## 6. Reproduction & Verification Commands

Run from the repository root with the Rust toolchain on `PATH`:

```bash
export PATH="$HOME/.cargo/bin:$PATH"

# 1. Workspace formatting check
cargo fmt --all -- --check

# 2. Wave 3 / M128 Part 2: Isolated Agent Workspaces, Mission Control Hook & Benchmark (rustic-ui)
cargo clippy -p rustic-ui --all-targets --locked -- -D warnings
cargo test -p rustic-ui --locked
cargo test -p rustic-ui --no-default-features --test agent_workspaces --locked
cargo clippy -p rustic-ui --target x86_64-unknown-none --locked -- -D warnings

# 3. Wave 3 / M128 Part 1: OS-Enforced Spaces, 7 Templates, Mandatory VPN & Broker Ops
cargo clippy -p rustic-agent -p rustic-rbus-broker --all-targets --locked -- -D warnings
cargo test -p rustic-agent -p rustic-rbus-broker --locked
cargo test -p rustic-rbus-broker --no-default-features --locked
cargo clippy -p rustic-agent -p rustic-rbus-broker --target x86_64-unknown-none --locked -- -D warnings

# 4. Workspace modularity (<= 1,500 LOC) & architecture invariant guards
python3 -m unittest tools/tests/test_modularity_guard.py tools/tests/test_arch_invariants.py
```

---

## 7. Honest Limitations & Validation Scope

1. **No Forensic Disk Erasure Claim (`forensic_erasure_claimed == false`):**
   - Disposable `Guest` and `Private` cleanup and `stop_workspace` zeroing (`wipe_string_buffer`) deterministically remove logical OS state, profiles, secret handles, search indexes, and workspace buffers. They do **not** claim physical flash wear-leveling erasure, SSD block sanitization, or immunity to cold-boot/host-hypervisor RAM inspection.
2. **No Network Anonymity Claim (`network_anonymity_claimed == false`):**
   - `VpnPolicy::MandatoryFailClosed` prevents accidental unencrypted fallback when a configured VPN tunnel drops; it does **not** guarantee traffic-analysis resistance, endpoint anonymity, or upstream VPN provider trustworthiness.
3. **Unavoidable System Audit Records Preserved (`system_audit_records_preserved == true`):**
   - Disposable `Guest` reboot cleanup purges guest user data and credentials while intentionally preserving tamper-evident `AuditEntry v2` system security records (`preserved_system_audit_entries` in `DisposableCleanupReport`) required by `ADR-0002` / `ADR-0007`.
4. **Deterministic `#![no_std]` Cost Model vs Bare-Metal Hardware Timing:**
   - Because `crates/ui` is `#![no_std]` + `#![forbid(unsafe_code)]`, `measure_contention_and_dispatch` reports reproducible deterministic compositor latency/frame cost figures suitable for regression-free host CI rather than physical CPU TSC or GPU scanout timings.
5. **Honest Validation Scope Matrix:**

| Validation Domain | Status | What Is Proven |
| --- | --- | --- |
| `host_fixture` (`rustic-ui`, `rustic-agent`, `rustic-rbus-broker`) | **Verified** | Pure `#![no_std]` + `#![forbid(unsafe_code)]` unit and integration tests (`crates/ui/tests/agent_workspaces.rs`, `crates/ui/tests/m53_window_manager_v3.rs`, `crates/ui/tests/v5_overlays_tiling.rs`, `crates/agent/tests/spaces_isolation.rs`, broker `spaces_ops` tests), Clean Edition `--no-default-features` compatibility, `x86_64-unknown-none` cross-target clippy, and Python modularity/architecture invariant guards. |
| `booted_qemu` | **Partial (existing baseline only)** | Existing `-smp 2` UEFI QEMU suites validate the underlying Aurora Forge compositor, Mission Control, `RBus` broker, and `ADR-0007` Trusted System Prompt; no new dedicated M128 guest-only QEMU scenario was added in this deliverable. |
| `physical_hardware` | **`untested`** | Real bare-metal x86_64 multi-input HID contention, hardware GPU scanout latency, physical VPN tunnel teardown timing, and bare-metal SSD/NVMe retention behavior are not tested in host CI. |
