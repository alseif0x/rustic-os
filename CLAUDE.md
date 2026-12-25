<!-- SPDX-License-Identifier: Apache-2.0 -->

# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Repository rules

@AGENTS.md

[AGENTS.md](AGENTS.md) is the authoritative set of engineering rules (modularity,
dependency direction, visibility, `unsafe` boundaries, validation and scope). It
applies to every change here; this file adds the practical context Claude needs
to act on it.

Also required reading before non-trivial work:

- [CONTRIBUTING.md](CONTRIBUTING.md) — change criteria, evidence and licensing.
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) — environment and every runnable check.
- [docs/ARCHITECTURE-V2.md](docs/ARCHITECTURE-V2.md), [docs/ROADMAP-V2.md](docs/ROADMAP-V2.md), and [docs/WORK-STATE.md](docs/WORK-STATE.md) — shipped `RusticOS v2.0` (`M0`–`M64`) architecture, ADRs (`ADR-0002`–`ADR-0006`), and active work state.

## What this project is

RusticOS `v2.0` is an independent `#![no_std]` Rust operating system for `x86_64` UEFI
(booted with Limine `12.8.0` on QEMU or bare-metal UEFI hardware). The SMP capability
microkernel enforces memory, handles, VMOs, futexes, and hardware capabilities; all
drivers, filesystems (`RusticFS` CoW + `FAT32` + `tmpfs`), networking (`TLS 1.3`, `HTTP/2`,
`IPv6`, `SSE`), `RBus` broker + `MCP` adapter, semantic UEFI GOP compositor, browser, and
desktop apps run as isolated Ring-3 ELF64 processes.

## Layout (`61` workspace packages)

| Path | Contents |
| --- | --- |
| `kernel/` | `#![no_std]` SMP capability kernel (`arch`, `acpi`, `boot`, `memory`, `process`, `ipc`, `handles`, `hw`, `time`). `lib.rs` is `#![forbid(unsafe_code)]`; `main.rs` is the boot entry. |
| `crates/` | Shared `#![no_std]` libraries: `abi`, `sdk`, `rustic-std`, `rustic-std-pal`, `rustic-libc` (v3 C11/POSIX shim), `rusticfs`, `fat32`, `vfs`, `rbus`, `crypto`, `pkg`, `net`, `ui`, `web`, `wasm`. |
| `apps/` | 23 bootstrap Ring-3 drivers/daemons (`supervisor`, `shell`, `vfs-srv`, `rbus-broker`, `mcp-adapter`, `net-srv`, `compositor`, VirtIO 1.0 + NVMe/AHCI/xHCI/e1000e/RTL8169/HDA/PS2 drivers) and 20 standalone `/bin/*.elf` apps (`browser-tab`, `desktop-term`, `files`, `approvals`, `assistant`, `rbus-inspector`, `editor-gui`, `store`, `settings`, `sysmon`, `hwdiag`, `installer`, `install-gui`, `login-gui`, `launcher`, `viewer`, `wasm-run`, `edit`, `guest-agent`, `disk-probe`). |
| `tools/` | `xtask`, `mkfs` (`rustic-mkfs`), pinned environment manager (`environment.py`), ELF packager (`application.py`), QEMU/ISO/release runner (`boot.py`), C11/WASI `.rpkg` builders (`build_*.py`), External App SDK v2 (`rustic-pkg-sdk`), and `tools/tests/` (107 unit + modularity guard tests). |
| `sdk-template/`, `examples/` | External app templates and sample C11/WASI apps. |
| `docs/` | Architecture v2, ADRs (`ADR-0001`–`ADR-0006`), Bare-Metal Guide, External SDK v2, Servo readiness gate, and subsystem specs. |
| `artifacts/` | Recorded evidence and release kits (`artifacts/release/v2.0/`). Do not hand-edit. |

Dependency direction is strictly acyclic: the kernel never depends on the SDK, VFS,
`RBus`, networking, UI, apps, or host tools. New and refactored Rust files must stay
`<= 1,500` LOC under `tools/tests/test_modularity_guard.py`.

## Commands

Verified baselines are Ubuntu 24.04 (CI) and Ubuntu 26.04 (local/WSL2) with Rust `1.98.1`
pinned by `rust-toolchain.toml` (`x86_64-unknown-none` + `wasm32-wasip1`):

```sh
cargo xtask check                                   # fmt, clippy -D warnings (host + guest), unit tests, ELF builds
cargo fmt --all                                     # apply formatting
bash tools/check-failure.sh                         # verify failure propagation
python3 -m unittest discover -s tools/tests -v      # 107 host tooling + modularity guard tests
python3 tools/boot.py test --timeout 60             # all 26 live -smp 2 UEFI QEMU boot scenarios
python3 tools/boot.py vm-install --wizard --timeout 90  # 7-phase bare-metal graphical installer wizard
python3 tools/boot.py gui                           # launch interactive graphical desktop (GTK/SDL/VNC)
python3 tools/boot.py release --version v2.0        # build reproducible UEFI .iso + GPT .img release kit
```

## Working rules for Claude

- For nontrivial work invoke `/rustic-orchestrator` and delegate with the
  `explorer`, `worker`, `tester`, `researcher` and `reviewer` subagents in
  `.claude/agents` (Opus high; Fable low for review). Root runs Fable medium.
  See [docs/ORCHESTRATION.md](docs/ORCHESTRATION.md).
- Never report a check as passing without running it. Host tests and host
  fixtures do not demonstrate guest behavior — say which one you ran.
- Every visual GUI change requires live VNC screenshot inspection before merge.
- Do not tick checkboxes, mark an issue done or claim a capability exists
  because documentation mentions it. Evidence first.
- Keep every new file's `SPDX-License-Identifier: Apache-2.0` header in the
  comment syntax of its format.
- Documentation, issues, commit messages and pull requests are written in
  English, even when the conversation is in another language.
- Add behavior and failure tests in the layer that owns the contract; a test
  that restates the implementation is not useful here.
- Every new `unsafe` block needs a documented safety comment (`clippy::undocumented_unsafe_blocks` is denied).
- `artifacts/` records real runs; regenerate with the harness instead of hand-editing.
