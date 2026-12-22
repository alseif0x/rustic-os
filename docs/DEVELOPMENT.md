<!-- SPDX-License-Identifier: Apache-2.0 -->

# Development and Checks

## Pinned Environment Baselines

Verified host baselines are **Ubuntu 24.04 amd64** (CI reference) and **Ubuntu 26.04 amd64** (local developer reference, including WSL2), with **Rust 1.98.1** and **rustup 1.29.1**.

`tools/environment.toml` pins exact package versions and firmware SHA-256 hashes per Ubuntu release, and `tools/environment.py` selects the baseline matching `/etc/os-release`. Unreviewed releases are refused rather than silently resolving floating apt packages.

| Baseline | `qemu-system-x86` | `ovmf` | `OVMF_CODE_4M.fd` SHA-256 |
| --- | --- | --- | --- |
| Ubuntu 24.04 (CI) | `1:8.2.2+ds-0ubuntu1.18` | `2024.02-2ubuntu0.10` | `ad23261d43116abc3747d59a7837fbf578c9586a8993f4eeba064cd07eccb083` |
| Ubuntu 26.04 (local) | `1:10.2.1+ds-1ubuntu3.4` | `2025.11-3ubuntu7.4` | `0d362a7daf354c9b16cf6b257f6853a3e4e10b274de414060652b33d4e8f3730` |

Both baselines share `OVMF_VARS_4M.fd` SHA-256 `5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e` and Limine `12.8.0` (SHA-256 pinned in `tools/environment.toml`). See [dependencies.md](dependencies.md) for complete crate, firmware, and notice provenance.

### Initial Setup

Install base host packages on Ubuntu (requires sudo):

```sh
sudo apt-get update
sudo apt-get install -y build-essential curl python3 python3-venv git
```

Install Rust `1.98.1` via [rustup](https://rust-lang.github.io/rustup/installation/index.html) (`--profile minimal --no-modify-path`) and activate the toolchain selected by `rust-toolchain.toml`:

```sh
. "$HOME/.cargo/env"
rustup toolchain install 1.98.1 --profile minimal --component rustfmt --component clippy --target x86_64-unknown-none
```

Nightly Rust is not required. `Cargo.lock` pins `limine 0.5.0`, `bitflags 2.13.1`, and `sha2 =0.11.0` (`sha2_backend="soft"` for `x86_64-unknown-none` manifest SHA-256 verification). All checks run with `--locked`.

### Boot and VM Tools

Not required for `cargo xtask check`; required for building and running UEFI images in QEMU:

```sh
python3 tools/environment.py install
python3 tools/environment.py verify
python3 tools/environment.py fetch-bootloader
```

- `install` installs the exact pinned versions for the host Ubuntu release (with `-o Acquire::Retries=3`).
- `verify` confirms package versions, firmware SHA-256 hashes, and QEMU `pc-q35-8.2` machine availability.
- `fetch-bootloader` downloads Limine `12.8.0` into ignored `.cache/` and verifies its SHA-256 digest.

## Workspace Organization

The M0 workspace contains 7 core Rust packages aligned with [AGENTS.md](../AGENTS.md):

| Path | Role |
| --- | --- |
| `kernel/` | Pure `no_std` library (`#![forbid(unsafe_code)]`) plus `x86_64` boot, interrupts, memory, processes, IPC, and block drivers |
| `crates/abi/` | Shared `no_std`, unsafe-free binary ABI constants, codecs, and manifest schema v2 |
| `crates/sdk/` | Guest entry macro, syscall boundary, bounded user heap, and typed IPC/block/process clients |
| `apps/sdk-probe/` | Native Ring-3 acceptance probe run inside `BootMode::Ok` |
| `apps/supervisor/` | Lean v2 bootstrap supervisor (`main.rs`, `lib.rs`, `control.rs`, `services.rs`) |
| `apps/shell/` | Lean v2 interactive serial shell (`main.rs`, `lib.rs`, `parser.rs`, `commands.rs`, `io.rs`) |
| `tools/xtask/` | Host check orchestrator (`cargo xtask check`) |

Start continuation work from [WORK-STATE.md](WORK-STATE.md) and [ARCHITECTURE-V2.md](ARCHITECTURE-V2.md). Optional Codex / Claude Code role profiles are documented in [ORCHESTRATION.md](ORCHESTRATION.md); they are never required to build, test, or run RusticOS.

## Verification Pyramid and Commands

Architecture v2 enforces a fast, three-tier verification pyramid:

### Tier 1 — Host Rust & Tooling Checks (Seconds)

```sh
# Formatting, Clippy (-D warnings), host unit tests, guest ELF builds, and kernel target checks:
cargo xtask check

# Auto-format workspace:
cargo fmt --all

# Host Python boot-runner & packager unit tests:
python3 -m unittest discover -s tools/tests -v

# Build native guest ELFs and binary manifests independently:
python3 tools/application.py
```

`cargo xtask check` sequentially validates `cargo fmt --check`, `cargo clippy --workspace --all-targets`, `cargo test --workspace`, `rustic-kernel` `no_std` library build/Clippy, `python3 tools/application.py` (`sdk-probe`, `supervisor`, `shell`), guest Clippy for all three native apps, and `rustic-os` boot-image binary Clippy with `RUSTIC_APPLICATION_DIRECTORY`.

Host tests verify pure contracts (`memory/frames.rs`, `process/elf.rs`, `process/lifecycle.rs`, `ipc/`, `handles/`, `crates/abi`, `crates/sdk`, `apps/supervisor`, `apps/shell`); they do **not** establish guest Ring-3 execution or hardware behavior.

### Tier 2 — Fast QEMU Boot & Smoke Suite (`<5 min` PR Budget)

```sh
# Full M0 UEFI/QEMU smoke suite:
python3 tools/boot.py test --timeout 45

# Single mode (build + boot):
python3 tools/boot.py run --mode ok
python3 tools/boot.py run --mode shell

# Build UEFI FAT32 image without booting:
python3 tools/boot.py image --mode ok
```

The M0 Tier-2 suite verifies:
- `ok` (UEFI boot, interrupts/timers, physical & virtual memory, Ring-3 processes, IPC/handles, and `sdk-probe` admission/IPC/heap checks)
- Terminal negative diagnostics (`panic`, `hang`, `invalid`, `exception`, `gp`, `doublefault`, `timer-stall`, `memory-ro`, `memory-nx`, `memory-unmapped`, `memory-text-alias`, `memory-guard`)
- Kernel `virtio-blk` storage (`block-persist`, `block-readonly`, `block-error`, `block-timeout`, `block-missing`)
- Interactive v2 userspace smoke test (`shell`: boots `supervisor` + `shell`, exercises `help`, `echo`, `ps`, `exit` over serial, and verifies zero leaked processes, IPC channels, or physical frames)

See [BOOT.md](BOOT.md) for exit codes, evidence artifacts, and diagnostic markers.

### Optional Targeted Checks

```sh
# Multi-profile guest RAM verification (256, 512, 2048, 4096 MiB):
python3 tools/memory_profiles_test.py

# Negative check ensuring `cargo xtask check` rejects a deliberate failing test (run only in a disposable checkout):
bash tools/check-failure.sh
```

## Continuous Integration

`.github/workflows/check.yml` runs on **Ubuntu 24.04** for pull requests and pushes to `main`, with PR concurrency cancellation (`cancel-in-progress`), SHA-pinned actions, `contents: read` permissions, and `persist-credentials: false`.

CI is organized into **two fast jobs** targeting **`<5 min` total wall time**:
1. **`check`:** Runs `cargo xtask check` and `python3 -m unittest discover -s tools/tests -v`, uploading logs and build metadata.
2. **`boot`:** Installs pinned 24.04 QEMU/OVMF and Limine `12.8.0`, then runs `python3 tools/boot.py test --timeout 45` and preserves boot evidence artifacts.

Long-running fault sweeps, stress tests, and performance benchmarks belong in separate Tier-3 nightly/release workflows rather than slowing down every PR.
