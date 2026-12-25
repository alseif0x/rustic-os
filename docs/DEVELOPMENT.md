<!-- SPDX-License-Identifier: Apache-2.0 -->

# Development and Checks

## Pinned Environment Baselines

Verified host baselines are **Ubuntu 24.04 amd64** (CI reference) and **Ubuntu 26.04 amd64** (local developer reference, including WSL2), with **Rust 1.98.1** and **rustup 1.29.1**.

`tools/environment.toml` pins exact package versions and firmware SHA-256 hashes per Ubuntu release, and `tools/environment.py` selects the baseline matching `/etc/os-release`. Unreviewed releases are refused rather than silently resolving floating apt packages.

| Baseline | `qemu-system-x86` | `ovmf` | `OVMF_CODE_4M.fd` SHA-256 |
| --- | --- | --- | --- |
| Ubuntu 24.04 (CI) | `1:8.2.2+ds-0ubuntu1.18` | `2024.02-2ubuntu0.10` | `ad23261d43116abc3747d59a7837fbf578c9586a8993f4eeba064cd07eccb083` |
| Ubuntu 26.04 (local) | `1:10.2.1+ds-1ubuntu3.4` | `2025.11-3ubuntu7.4` | `0d362a7daf354c9b16cf6b257f6853a3e4e10b274de414060652b33d4e8f3730` |

Both baselines share `OVMF_VARS_4M.fd` SHA-256 `5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e` and Limine `12.8.0` (SHA-256 pinned in `tools/environment.toml`). See [dependencies.md](dependencies.md) for complete crate, firmware, font, and notice provenance.

### Initial Setup

Install base host packages on Ubuntu (requires sudo):

```sh
sudo apt-get update
sudo apt-get install -y build-essential curl python3 python3-venv git openssl
```

Install Rust `1.98.1` via [rustup](https://rust-lang.github.io/rustup/installation/index.html) (`--profile minimal --no-modify-path`) and install the targets pinned in `rust-toolchain.toml`:

```sh
. "$HOME/.cargo/env"
rustup toolchain install 1.98.1 --profile minimal --component rustfmt --component clippy \
  --target x86_64-unknown-none --target wasm32-wasip1
```

Nightly Rust is not required. `Cargo.lock` pins only `limine 0.5.0`, `bitflags 2.13.1`, and `sha2 =0.11.0` (`sha2_backend="soft"` for `x86_64-unknown-none`) alongside RusticOS's **61 original Apache-2.0 workspace packages**. All checks run with `--locked`.

### Boot and VM Tools

Not required for `cargo xtask check`; required for building and running UEFI images, live ISOs, and QEMU acceptance suites:

```sh
python3 tools/environment.py install
python3 tools/environment.py verify
python3 tools/environment.py fetch-bootloader
```

- `install` installs the exact pinned versions of `qemu-system-x86`, `ovmf`, `mtools`, `dosfstools`, and `xorriso` for the host Ubuntu release.
- `verify` confirms package versions, firmware SHA-256 hashes, and QEMU `pc-q35-8.2` machine availability.
- `fetch-bootloader` downloads Limine `12.8.0` into ignored `.cache/` and verifies its SHA-256 digest.

## Workspace Organization (`61` Rust Packages)

Aligned with [AGENTS.md](../AGENTS.md) and enforced by `tools/tests/test_modularity_guard.py` (`<= 1,500` LOC ceiling for all new and refactored Rust source files):

| Area | Packages | Role |
| --- | --- | --- |
| **Kernel** | `kernel/` | Pure `#![forbid(unsafe_code)]` kernel logic + narrow `x86_64` SMP/KASLR/ACPI/paging/SYSCALL/PCIe/MSI-X/GOP layer |
| **Core Crates (`15`)** | `abi`, `sdk`, `rustic-std`, `rustic-std-pal`, `rustic-libc`, `rusticfs`, `fat32`, `vfs`, `rbus`, `crypto`, `pkg`, `net`, `ui`, `web`, `wasm` | Zero-bloat `#![no_std]` OS libraries (CoW filesystem, TLS 1.3 + HTTP/2 + SSE, TrueType UI compositor, HTML/CSS/WebP/SVG, WASI, `RBus`/MCP, C11/POSIX shim) |
| **Ring-3 Drivers & Daemons (`23`)** | `supervisor`, `shell`, `sdk-probe`, `vfs-srv`, `rbus-broker`, `mcp-adapter`, `net-srv`, `compositor`, VirtIO 1.0 (`blk`, `vsock`, `rng`, `net`, `input`, `gpu`, `snd`), bare-metal (`nvme`, `ahci`, `e1000e`, `rtl8169`, `xhci`, `ps2`, `hda`, `ramdisk`) | Capability-isolated user-space hardware drivers and OS services |
| **Standalone `/bin/*.elf` Apps (`20`)** | `browser-tab`, `desktop-term`, `files`, `approvals` (Agent Guard), `assistant` (Copilot), `rbus-inspector`, `editor-gui`, `store`, `settings`, `sysmon`, `hwdiag`, `install-gui`, `installer`, `login-gui`, `launcher`, `viewer`, `wasm-run`, `edit`, `guest-agent`, `disk-probe` | Disk-resident Ring-3 desktop, AI-native, and CLI applications |
| **Host Tooling (`2`)** | `tools/xtask`, `tools/mkfs` (`rustic-mkfs`) | Workspace check runner and single-sourced `RusticFS` formatting/fsck/signing CLI |

Start continuation work from [WORK-STATE.md](WORK-STATE.md), [ARCHITECTURE-V2.md](ARCHITECTURE-V2.md), and [ROADMAP-V2.md](ROADMAP-V2.md).

## Verification Pyramid and Commands

RusticOS `v2.0` enforces a three-tier verification pyramid:

### Tier 1 — Host Rust, Guest Clippy & Tooling Checks (~45 s)

```sh
# Formatting, Clippy (-D warnings across host + guest x86_64-unknown-none), all unit tests, and 42 native ELFs:
cargo xtask check

# Auto-format workspace:
cargo fmt --all

# Negative failure-propagation guard:
bash tools/check-failure.sh

# Host Python tooling, SDK, persistence, and modularity-guard tests (107 tests):
python3 -m unittest discover -s tools/tests -v
```

### Tier 2 — Live `-smp 2` UEFI QEMU Boot & Installer Suites

```sh
# Full 26-scenario live -smp 2 UEFI QEMU acceptance suite:
python3 tools/boot.py test --timeout 60

# 7-phase bare-metal graphical UEFI installer wizard (Live ISO -> 2 blank disks -> NVMe GPT install -> cold reboot):
python3 tools/boot.py vm-install --wizard --timeout 90

# Single mode (build + boot):
python3 tools/boot.py run --mode ok
python3 tools/boot.py run --mode desktop
python3 tools/boot.py run --mode hardware

# Launch the interactive graphical desktop (GTK / SDL / VNC auto-detected):
python3 tools/boot.py gui
```

See [BOOT.md](BOOT.md) for exit codes, all 26 scenarios, and diagnostic evidence artifacts.

### Tier 3 — Release Kit & External Package Ecosystem

```sh
# Build reproducible UEFI Live ISO + raw GPT USB disk image + SHA256SUMS + release-manifest.json:
python3 tools/boot.py release --version v2.0

# Build & Ed25519-sign third-party C11 / WASI .rpkg packages:
python3 tools/build_c11_lua.py --rpkg-out /tmp/lua-5.4.rpkg --seed-hex "$SEED"
python3 tools/build_c11_sqlite.py --rpkg-out /tmp/sqlite3.rpkg --seed-hex "$SEED"
python3 tools/build_c11_quickjs.py --rpkg-out /tmp/quickjs.rpkg --seed-hex "$SEED"
python3 tools/build_c11_doom.py --rpkg-out /tmp/rustic-doom3d.rpkg --seed-hex "$SEED"
python3 tools/build_wasm_rust_app.py --sign-rpkg /tmp/wasm-rust-notes.rpkg --seed-hex "$SEED"
```

See [EXTERNAL-SDK.md](EXTERNAL-SDK.md) for scaffolding, signing, and QEMU-verifying external apps with `./tools/rustic-pkg-sdk`.

## Continuous Integration

- **`.github/workflows/check.yml`** runs on **Ubuntu 24.04** for every PR and push to `main` with SHA-pinned actions and `contents: read`:
  1. **`check` (~3 min):** `cargo xtask check`, `tools/tests` (107 tests), and `bash tools/check-failure.sh`.
  2. **`boot` (~7 min):** Installs pinned Ubuntu 24.04 QEMU/OVMF + Limine `12.8.0` and verifies all 26 live `-smp 2` UEFI boot scenarios (`python3 tools/boot.py test --timeout 30`).
- **`.github/workflows/release.yml`** runs on `v*` tag pushes (or `workflow_dispatch`) to build, Ed25519-sign, checksum-verify (`sha256sum -c SHA256SUMS`), and publish the complete 14-asset GitHub Release Kit.
