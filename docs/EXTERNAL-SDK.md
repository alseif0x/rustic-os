<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS External App SDK v2 (`rustic-pkg-sdk`)

Build, Ed25519-sign, publish, and live-verify third-party Ring-3 RusticOS applications completely outside the RusticOS monorepo using standard Rust (`wasm32-wasip1`), freestanding C11 (`rustic-libc` v3), or native `x86_64-unknown-none` Rust.

## Supported Templates

| Template | Toolchain / Runtime | Target Binary | Capabilities |
| --- | --- | --- | --- |
| `wasm-rust` (default) | Standard Rust `std` (`cargo build --target wasm32-wasip1 --release`) | `/apps/<name>.wasm` | Zero OS crate dependencies; runs sandboxed on `/bin/wasm-run.elf` with full WASI Preview 1 (`fs`, `args`, `env`, `clock`, `random`). |
| `c11` | Freestanding C11 (`gcc`/`clang` + `crates/rustic-libc` v3 sysroot) | `/apps/<name>.elf` | Full C11/POSIX subset (`<stdio.h>`, `<stdlib.h>`, `<math.h>`, `<setjmp.h>`, `<time.h>`, `RBus`-scoped VFS), strict `W^X`. |
| `c11-gui` | Freestanding C11 + `<rustic_ui.h>` (`rustic-libc` v3) | `/apps/<name>.elf` | Desktop RGBA8888 surface (`rustic_ui_present_rgba`), semantic buttons, keyboard/mouse input, and 48 kHz PCM audio; launchable from **App Store** & **Spotlight**. |
| `rust-native` | `no_std` Rust (`x86_64-unknown-none` + `rustic-sdk`) | `/apps/<name>.elf` | Direct `RBus` & kernel capability IPC. |

## End-to-End External Workflow

```bash
SEED=1111111111111111111111111111111111111111111111111111111111111111

# 1. Scaffold external projects outside the monorepo (e.g. /tmp/my-repo)
./tools/rustic-pkg-sdk new hello-wasi --dir /tmp/hello-wasi --template wasm-rust
./tools/rustic-pkg-sdk new hello-c11  --dir /tmp/hello-c11  --template c11

# 2. Build, auto-generate Spotlight/Store .app manifests, and Ed25519-sign .rpkg archives
mkdir -p /tmp/my-repo
./tools/rustic-pkg-sdk pack --project /tmp/hello-wasi --seed-hex "$SEED" \
  --out /tmp/my-repo/hello-wasi.rpkg --pubkey-out /tmp/my-repo/trusted.pub
./tools/rustic-pkg-sdk pack --project /tmp/hello-c11  --seed-hex "$SEED" \
  --out /tmp/my-repo/hello-c11.rpkg

# 3. Verify cryptographic signatures offline
./tools/rustic-pkg-sdk verify --pkg /tmp/my-repo/hello-wasi.rpkg --pubkey /tmp/my-repo/trusted.pub
./tools/rustic-pkg-sdk verify --pkg /tmp/my-repo/hello-c11.rpkg  --pubkey /tmp/my-repo/trusted.pub

# 4. Generate a self-hosted Ed25519-signed remote repository catalog (index.sig + catalog.json)
./tools/rustic-pkg-sdk repo-index --dir /tmp/my-repo --seed-hex "$SEED" \
  --channel stable --url-prefix /repo --out /tmp/my-repo/index.sig

# 5. One-command live UEFI QEMU verification (install + execute + ACPI S5 + RusticFS fsck)
./tools/rustic-pkg-sdk qemu-verify --pkg /tmp/my-repo/hello-wasi.rpkg \
  --pubkey /tmp/my-repo/trusted.pub --args "demo_tag" --expect "RUSTIC_SDK_WASM_OK"
./tools/rustic-pkg-sdk qemu-verify --pkg /tmp/my-repo/hello-c11.rpkg \
  --pubkey /tmp/my-repo/trusted.pub --args "demo_tag" --expect "RUSTIC_SDK_C11_OK"
```

## Self-Hosting a Remote Package Catalog

Serve `/tmp/my-repo/` over HTTPS (TLS 1.3) at `/repo/` so `index.sig` is reachable at `https://<host>/repo/index.sig` and each `.rpkg` at `https://<host>/repo/<name>.rpkg`. Place `trusted.pub` at `/etc/pkg/trusted.pub` inside RusticOS, then synchronize and install from **App Store** or the shell:

```sh
pkg repo https://<host>/repo/index.sig
pkg sync
pkg repo-install hello-wasi
```
