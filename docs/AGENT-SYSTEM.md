<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Agent System Guide

RusticOS gives humans and AI agents first-class, auditable, reversible control over workspaces using persistent Copy-on-Write (`RusticFS`) mission branches, fail-closed `ADR-0002` policies, hardware-confirmed Trusted System Prompts, and isolated execution. Every capability works 100% manually and offline without any AI agent.

See [ADR-0007](architecture/ADR-0007-agent-system.md) for the architectural design and threat model.

---

## 1. Quickstart Demos

### Interactive Agent Demo (`demo agents`)

Launches a persistent **512 MiB** `RusticFS` desktop pre-seeded with `/work/tienda` (`cart.js`, `test.js`, `test_cart.wasm`, `README.md`), `/vault/secret.txt`, and `/etc/agents/policy`, and exposes the host MCP Unix socket (`/tmp/rusticos-mcp.sock` by default):

```sh
python3 tools/boot.py demo agents
```

Custom disk or socket paths:

```sh
python3 tools/boot.py demo agents --disk ./my-agents.img --mcp-socket /tmp/my-rustic.sock
```

### Offline Scripted 11-Step Demo (`demo agents --scripted`)

Runs the entire 11-step demo—including hardware-confirmed pairing, isolated WASI test execution, concurrent edit conflict rebase, an actual VM reboot on the persistent disk, atomic merge, targeted `mission undo`, and `audit verify`—100% offline in QEMU:

```sh
python3 tools/boot.py demo agents --scripted
```

### Persistent Desktop Agent Mode (`gui --agents`)

To boot your own persistent 512 MiB agent desktop without the `/work/tienda` demo banner:

```sh
python3 tools/boot.py gui --agents --disk ./rustic-agents.img --mcp-socket /tmp/rusticos-mcp.sock
```

---

## 2. Connecting External MCP Agents (Claude Code & Codex)

> [!WARNING]
> **External Provider Privacy Warning:** Files read by an external agent are sent to its external provider (Anthropic/OpenAI). RusticOS only controls actions inside RusticOS—keep secrets inside `/vault` (always denied to agents) and grant only the narrowest workspace folder needed (for example `/work/tienda`, never `/`).

RusticOS ships a stdlib-only stdio-to-Unix-socket MCP bridge at [`tools/rustic_mcp.py`](../tools/rustic_mcp.py). It supports both standard MCP `initialize` (`2025-11-25` / `2024-11-05`) and `2026-07-28` `server/discover`.

### Claude Code

Register RusticOS as a stdio MCP server pointing at the running VM's socket:

```sh
claude mcp add --transport stdio rusticos -- python3 /path/to/rustic-os/tools/rustic_mcp.py --socket /tmp/rusticos-mcp.sock
```

Restrict Claude Code to the specific folder you intend to delegate when pairing (for example `/work/tienda`) and verify the 6-character pairing code shown in the compositor **Trusted System Prompt** before pressing **Pair & Allow** (after the 800 ms arming delay).

### Codex CLI

Register RusticOS with Codex CLI:

```sh
codex mcp add rusticos -- python3 /path/to/rustic-os/tools/rustic_mcp.py --socket /tmp/rusticos-mcp.sock
```

Or add an explicit entry to `~/.codex/config.toml`:

```toml
[mcp_servers.rusticos]
command = "python3"
args = ["/path/to/rustic-os/tools/rustic_mcp.py", "--socket", "/tmp/rusticos-mcp.sock"]
```

### Canonical 20-Tool Catalog & Dynamic Filtering

Before pairing, `tools/list` exposes only **3 tools** (`session_info`, `permission_request`, `permission_wait`). After hardware confirmation of `rustic/pair` (or explicit admin grants), `tools/list` exposes only the subset authorized by live broker grants—up to all **20 canonical tools**:

| Group | Tools |
| --- | --- |
| **Session (1)** | `session_info` |
| **Mission (7)** | `mission_open`, `mission_status`, `mission_diff`, `mission_submit`, `mission_wait`, `mission_refresh`, `mission_abandon` |
| **Files (7)** | `fs_list`, `fs_read`, `fs_search`, `fs_write`, `fs_edit`, `fs_move`, `fs_delete` |
| **Runs (3)** | `run_start`, `run_wait`, `run_cancel` |
| **Permissions (2)** | `permission_request`, `permission_wait` |

Raw internal admin services (`snap.rollback`, `sys.power_off`, `pkg.install`, `agent.session_open`, etc.) are never exposed through MCP and are rejected at the adapter boundary. Disconnecting the external client immediately stops its paired `AgentSession` and revokes its grants.

---

## 3. Policy File Syntax (`/etc/agents/policy`)

`/etc/agents/policy` uses a strict, fail-closed INI-like format (`rustic-agent-policy-v1`) implementing [ADR-0002](architecture/ADR-0002-authority-and-delegation.md). **Coarse tiers (`low`, `medium`, `high`, `total`, `all`) are forbidden**; every rule specifies concrete scopes, actions, confirmation requirements, and a finite `max_ttl_ms` (`1..=28800000`, max 8 hours).

```ini
format = rustic-agent-policy-v1

[rule external-tienda]
agent = *
kind = external_mcp
scope = /work/tienda
actions = read, snapshot
confirmation = none
max_ttl_ms = 3600000

[rule external-mission]
agent = *
kind = external_mcp
scope = service:mission
actions = read, write, create, snapshot
confirmation = none
max_ttl_ms = 3600000

[rule external-run]
agent = *
kind = external_mcp
scope = service:run
actions = read, write, exec
confirmation = none
max_ttl_ms = 3600000

[rule guarded-config]
agent = *
kind = external_mcp
scope = /work/guarded
actions = read, write, create
confirmation = required
max_ttl_ms = 1800000
```

Fail-closed guarantees & Rule 1 vs Rule 3 boundaries:
- **Rule 1 (Isolated Mission Branch Edits):** Paired external agents receive only `read, snapshot` on their live workspace folder (never direct live `write`, `create`, or `delete`) together with `service:mission` (`read, write, create, snapshot`), `service:run` (`read, write, exec`), `service:agent` (`read, write`), and `service:approval` (`read, create`). Agents freely open CoW mission branches (`mission_open`), edit/move/delete files inside `/missions/<branch_id>` by passing `mission_id`, and run isolated tests without touching live human files.
- **Rule 3 (No Unapproved Live Mutations & Mandatory Submitted Merge Digest):** Direct live `fs_write` / `fs_edit` / `fs_move` / `fs_delete` calls omitting `mission_id` are denied on paired folders unless explicitly authorized by a confirmation-gated policy rule or an approved `permission_request` (and any approved live workspace `permission_request` containing `write`, `create`, or `delete` ALWAYS issues the mutating bits with `ConfirmationPolicy::Required` so every live mutation still requires exact-content confirmation). Merging a mission into the live workspace (`mission.merge`) strictly requires the mission to be in `submitted` state (frozen via `mission submit`) and passing the matching mandatory `expected_review_digest` (or `expected_digest`); unsubmitted `open` missions and missing or mismatched digests are refused.
- `/vault`, `/missions`, `/`, and path traversal (`..`) are rejected in `scope`.
- `max_ttl_ms = 0` or values above 8 hours (`28_800_000` ms = `2_880_000` ticks at 100 Hz) are rejected.
- If `/etc/agents/policy` is corrupt, `agent policy reload` reports the exact parse error and the broker blocks opening **any** new agent session until the file is repaired.
- If `/etc/agents/policy` is absent, policy defaults to deny-all auto-grants (explicit human pairing or manual admin grants are required).

---

## 4. Console Command Reference

All human oversight workflows work identically from the serial or desktop terminal without AI:

### Agent Sessions & Policy
```sh
agent sessions                  # List active, stopping, expired, and stopped agent sessions
agent info [session_id]         # Show scopes, expiry tick, active grants, pairing info, and stop stage
agent policy                    # Display loaded /etc/agents/policy status and rendered rules
agent policy reload             # Re-parse and validate /etc/agents/policy (fail-closed)
agent stop <session_id>         # Fence access immediately, kill active runs, and stop session cleanly
```

### Persistent CoW Missions
```sh
mission open <name> [scope]     # Open a persistent CoW branch mission under /missions/<branch_id>
mission list                    # List missions and any reconciled post-crash orphans
mission status <id|name>        # Inspect state, branch generation, change count, and conflicts
mission diff <id|name>          # Show branch diff, live conflict paths, and SHA-256 review digest
mission submit <id|name>        # Seal branch and compute exact SHA-256 review digest
mission request-changes <id> "comment"   # Reopen submitted mission with reviewer feedback
mission refresh <id|name>       # Rebase mission branch onto latest live workspace changes
mission merge <id|name> <expected_review_digest> # Atomically 3-way merge a submitted mission matching its frozen review digest
mission undo <id|name>          # Revert ONLY this mission's merged files (preserves later human files)
mission resume <id|name>        # Resume a suspended mission after VM reboot
mission abandon <id|name>       # Discard branch without modifying live files
```

### Isolated Mission Runs
```sh
run start <mission_id> <wasm|js|elf> <entry> [--timeout <s>] [--] [args...]
run wait <run_id> [--max-wait <s>] [--offset <n>] [--max-bytes <n>]
run output <run_id> [--offset <n>] [--max-bytes <n>]
run cancel <run_id>
run list [mission_id]
```

### Exact-Content Approvals, Host-Bound Credentials & Audit Chain
```sh
approvals                       # List pending-first approval tickets with short_code and digest prefix
approval show <id> [offset=<n>] [max_bytes=<n>]  # Inspect full payload content, preview, SHA-256 digest, precondition, and short code
approve <id> code=<hex6> [once|mission=<mid>] [exec=1] [comment="..."]
deny <id> code=<hex6> [request_changes] [mission=<mid>] [comment...]

# Store a host-bound provider credential (non-admin callers cannot read raw secret or send to wrong host)
keyring set credentials openai <secret> hosts=api.openai.com header="Authorization: Bearer <secret>"

# Verify tamper-evident SHA-256 chained audit log
audit 20
audit verify
```

---

## 5. Aurora Forge `Agents` App (`/bin/approvals.elf`)

Open **Agents** from the Aurora Forge Dock, Spotlight, or shell (`approvals`) for graphical human-in-the-loop control across 4 tabs:

1. **Active:** Live agent sessions, remaining TTL, active scopes, isolated runs, and 1-click **Stop** (triggers staged stop and revokes all grants immediately).
2. **Missions:** Persistent CoW branches (including `suspended` post-reboot missions), side-by-side diff inspection, **Resume**, **Request Changes**, **Merge**, **Undo**, and **Abandon**.
3. **Approvals:** Pending exact-content confirmation tickets showing the SHA-256 digest, short confirmation code, target resource, and clearly tagged `[agent reason: ...]` banner, with **Approve Once**, **Approve for Mission**, and **Deny**.
4. **Policy & Audit:** Rendered `/etc/agents/policy` status with **Reload**, plus live chained audit verification (`audit verify`).

Whenever an external client initiates pairing, the compositor displays a modal **Trusted System Prompt** with the 6-character pairing code, requested scope, external-egress warning, and an 800 ms arming delay before accepting hardware pointer click or hardware `Enter` (`Esc` denies immediately).

---

## 6. Automated Live Verification & CI

A dedicated `agents` CI job in [`.github/workflows/check.yml`](../.github/workflows/check.yml) runs two full live `-smp 2` UEFI QEMU verification suites on every PR and push to `main`:

```sh
# 11-step end-to-end demo & reboot persistence (artifacts/boot/agent/agent-evidence.json)
python3 tools/boot.py run --mode agent --timeout 180

# 19-attack live adversarial redteam suite (artifacts/boot/agent-redteam/redteam-evidence.json)
python3 tools/boot.py run --mode agent-redteam --timeout 180
```

The `agent-redteam` suite verifies live blocking of all 16 attack classes: forged `confirmed: true` (MCP & direct RBus), unprivileged `ui.action` on admin windows, Trusted System Prompt spoofing/visibility/capture, symlink escape to `/vault` & `/etc`, cross-scope rename/hardlink escape, path traversal, direct `/vault` reads, unapproved agent egress (despite global allowlist), wrong-host credential exfiltration & raw keyring reads, revoked/stopped session replay, stale `Stat.generation` overwrites, double-approve & single-use replay, modified payloads against approved tickets, cross-session mission/run hijack, raw internal admin MCP tool calls, and hostile isolated runs (timeout kill, 256 KiB output cap + flood kill, sandbox escape, and staged stop waiting for run termination).

---

## 7. Honest Bare-Metal Prerequisites (Outside QEMU Scope)

The Agent System guarantees above are verified end-to-end in live `-smp 2` UEFI QEMU/OVMF. Before deploying RusticOS with agents on physical bare-metal hardware or untrusted LANs, note three prerequisites that remain outside QEMU CI scope:

1. **Lock default empty-password admin login:** Run `passwd user <strong-passphrase>` (and enable session lock) before connecting physical hardware to shared networks; default interactive images ship without a pre-set user password for convenient local QEMU bring-up.
2. **Rotate development Ed25519 package signing keys:** Built-in CI fixtures use deterministic test Ed25519 seeds; production deployments must generate offline signing keys and provision `/etc/pkg/trusted.pub` explicitly.
3. **AMD-Vi IOMMU enforcement:** Intel VT-d multi-DRHD per-driver DMA isolation is active, whereas AMD-Vi currently implements ACPI `IVRS` discovery/parsing without full hardware page-table enforcement on physical AMD platforms.
