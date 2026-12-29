<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Agent System Guide

RusticOS gives humans and AI agents first-class, auditable, reversible control over workspaces using persistent Copy-on-Write (`RusticFS`) mission branches, fail-closed `ADR-0002` policies, hardware-confirmed Trusted System Prompts, and isolated execution. Every capability works 100% manually and offline without any AI agent.

See [ADR-0007](architecture/ADR-0007-agent-system.md) for the architectural design and threat model.

---

## 1. Quickstart Demos

### Interactive Agent Demo (`demo agents`)

Launches a persistent **512 MiB** `RusticFS` desktop pre-seeded with `/work/tienda` (`cart.js`, `test.js`, `test_cart.wasm`, `README.md`), `/apps/qjs.elf` (QuickJS isolated JS engine), `/vault/secret.txt`, and `/etc/agents/policy`, and exposes the host MCP Unix socket (`/tmp/rusticos-mcp.sock` by default):

```sh
python3 tools/boot.py demo agents
```

Custom disk or socket paths:

```sh
python3 tools/boot.py demo agents --disk ./my-agents.img --mcp-socket /tmp/my-rustic.sock
```

### Offline Scripted 12-Step Demo (`demo agents --scripted`)

Runs the entire 12-step demo—including hardware-confirmed pairing, isolated WASI and QuickJS (`js`) test execution, concurrent edit conflict rebase, an actual VM reboot on the persistent disk, atomic merge, targeted `mission undo`, abrupt VM power-cut (`SIGKILL`) crash recovery with `rustic-mkfs fsck` and atomic SHA oracle, and `audit verify`—100% offline in QEMU:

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

RusticOS ships a stdlib-only stdio-to-Unix-socket MCP bridge at [`tools/rustic_mcp.py`](../tools/rustic_mcp.py). It supports standard MCP `initialize` (`2025-11-25` / `2024-11-05`), `2026-07-28` `server/discover`, and `--scope <dir>` (or `$RUSTIC_MCP_SCOPE`), which injects `_meta["io.rusticos/requestedScope"]` into both `initialize` and `server/discover` frames so standard MCP clients (Codex CLI and Claude Code) automatically trigger the compositor **Trusted System Prompt** pairing dialog on connect.

### Claude Code

Register RusticOS as a stdio MCP server pointing at the running VM's socket and desired workspace scope:

```sh
claude mcp add --transport stdio rusticos -- python3 /path/to/rustic-os/tools/rustic_mcp.py --socket /tmp/rusticos-mcp.sock --scope /work/tienda
```

Restrict Claude Code to the specific folder you intend to delegate (for example `/work/tienda`) and verify the 6-character pairing code shown in the compositor **Trusted System Prompt** before pressing **Pair & Allow** (after the 800 ms arming delay).

### Codex CLI

Register RusticOS with Codex CLI:

```sh
codex mcp add rusticos -- python3 /path/to/rustic-os/tools/rustic_mcp.py --socket /tmp/rusticos-mcp.sock --scope /work/tienda
```

Or add an explicit entry to `~/.codex/config.toml`:

```toml
[mcp_servers.rusticos]
command = "python3"
args = ["/path/to/rustic-os/tools/rustic_mcp.py", "--socket", "/tmp/rusticos-mcp.sock", "--scope", "/work/tienda"]
```

See [Phase 5 Real External Agent Session Evidence](evidence/phase5-real-agent-sessions.md) for live UEFI QEMU verification traces with external MCP CLIs.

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
# 12-step end-to-end demo, QuickJS run, reboot persistence & abrupt SIGKILL power-cut crash recovery
python3 tools/boot.py run --mode agent --timeout 180

# 20-attack live adversarial redteam suite (artifacts/boot/agent-redteam/redteam-evidence.json)
python3 tools/boot.py run --mode agent-redteam --timeout 180

# 3-boot Continuum selective-recovery demo, paired capture-on/off metrics & 8-case fault matrix (#349/#359)
python3 tools/boot.py run --mode continuum --timeout 240
```

For Continuum persistent-intent selective recovery across VM reboots (removing an earlier bad dependency while preserving sibling mission edits and post-mission human work), paired capture-on vs. capture-off overhead measurements, and the 8-case denial/fault matrix, see [ADR-0008 (Continuum)](architecture/ADR-0008-continuum.md) and [Continuum Demonstration & Validation Guide](CONTINUUM-DEMO-AND-VALIDATION.md).

The `agent-redteam` suite verifies live blocking of all 20 adversarial checks across every threat boundary: forged `confirmed: true` (MCP & direct RBus), unprivileged `ui.action` on admin windows, Trusted System Prompt spoofing/visibility/capture plus Attack 20 unprivileged Ring-3 window impersonation while a real Trusted System Prompt is active, symlink escape to `/vault` & `/etc`, cross-scope rename/hardlink escape, path traversal, direct `/vault` reads, Rule 3 live workspace write rejection (`for_mission` rejected on live writes), scoped agent egress (method/IP pinning and expiry), wrong-host credential exfiltration & raw keyring reads, revoked/stopped session replay, stale `Stat.generation` overwrites, double-approve & single-use replay, modified payloads against approved tickets, Attack 19c post-approval ELF swap rejection, cross-session mission/run hijack, raw internal admin MCP tool calls, and hostile isolated runs (timeout kill, 256 KiB output cap + flood kill, sandbox escape, and staged stop waiting for run termination).

---

## 7. Bare-Metal Hardware Security Hardening

In addition to Agent System enforcement, RusticOS implements and tests full bare-metal security hardening (`PR #238`–`#243`):

1. **Hardened shadow authentication, admin-only serial login & hardware CSPRNG salts:** Empty or whitespace passwords are rejected (`empty_password_denied`), unconfigured or corrupt `/etc/shadow.cfg` fails closed (`shadow_not_configured` / `shadow_corrupt`), installed systems (`/etc/sys/installed.txt`, failing closed on VFS errors other than `NotFound`) treat a deleted `/etc/shadow.cfg` as corrupt and enforce authentication on **both** `login-gui` and the serial console (`RusticOS login:` / suppressed-echo `Password:` via `session.verify_user`, restricted exclusively to `admin` accounts with bounded exponential backoff on failures), per-user 32-byte salts come from `rustic_sdk::runtime::getrandom` (CPUID-gated `RDSEED`/`RDRAND` mixed with `RDTSC` and monotonic clock through SHA-256), and all installation paths (`install-gui`, `sys.install_start`, `/bin/installer`, shell `install-os <password>`) enforce a non-empty password before writing a single sector.
2. **No hardcoded development Ed25519 signing keys in production:** `rbus-broker`'s `pkg.*` service rejects published test/development Ed25519 public keys (`dev_signing_key_rejected`) unless an explicit test image opts in via `/etc/pkg/allow-dev-keys`. Use `rustic-mkfs pkg-keygen --seed-out <seed> --pubkey-out <pub>` to generate `0o600` offline production keys from OS CSPRNG; host packaging and OTA tools generate ephemeral CSPRNG keys by default instead of deterministic seeds.
3. **Fail-safe Intel VT-d & AMD-Vi (IOMMUv2) DMA isolation with IVMD/RMRR reserved regions:** Both Intel VT-d (`kernel/src/arch/x86_64/iommu.rs`) and AMD-Vi (`kernel/src/acpi/ivrs.rs`, `kernel/src/arch/x86_64/amd_vi.rs`) validate and identity-map all firmware-declared reserved memory regions (`RMRR` / `IVMD`, up to 64 entries and 512 MiB per region via `kernel/src/acpi/reserved_dma.rs`) into the host and matching per-driver domains **before** enabling DMA translation — aborting cleanly with zero leaked frames and leaving DMA translation disabled if any reserved region overflows or fails to map — and enforce strict default-deny per-driver I/O page tables (`mode=hardware` in CI verifies both `-device intel-iommu` and `-device amd-iommu` live in UEFI QEMU Q35, including VirtIO devices with `iommu_platform=on`).
4. **End-to-end Custom UEFI Secure Boot & TPM 2.0 tooling:** See [docs/SECURE-BOOT.md](SECURE-BOOT.md) and [`tools/secure_boot.py`](../tools/secure_boot.py) for offline `PK`/`KEK`/`db` key & UEFI `.esl` generation, `seal-esp` (`limine.conf` `#<blake2b-512>` kernel/module sealing + Limine `enroll-config` + `sbsign`/`sbverify` PE signing), live 4-case OVMF UEFI Secure Boot negative tamper verification (`verify-ovmf`), and `rustic-boot-manifest-v2` SHA-256/BLAKE2b-512 manifests.

**Remaining physical-silicon verification outside QEMU CI:** UEFI/ACPI bring-up on physical OEM motherboards, enrolling your generated `PK`/`KEK`/`db` keys in physical UEFI Setup, and discrete motherboard TPM 2.0 attestation require physical target hardware beyond QEMU/OVMF emulation.
