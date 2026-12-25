<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS External App SDK Templates (`sdk-template/`)

Standalone project templates used by `tools/rustic-pkg-sdk` (SDK v2) and `tools/rustic_sdk_cli.py` to scaffold, compile, sign, publish, and verify external Ring-3 RusticOS applications outside the monorepo:

- `sdk-template/wasm-rust/` — Standard Rust `std` (`wasm32-wasip1`, zero RusticOS crate dependencies)
- `sdk-template/c11-app/` — Freestanding C11 CLI (`rustic-libc` v3 sysroot)
- `sdk-template/c11-gui/` — Freestanding C11 Desktop GUI + Audio (`rustic-libc` v3 + `<rustic_ui.h>`)
- `sdk-template/` (root) — Native `no_std` Rust (`x86_64-unknown-none` + `rustic-sdk`)

See [docs/EXTERNAL-SDK.md](../docs/EXTERNAL-SDK.md) for the complete external developer workflow, self-hosted signed repository catalog generation (`repo-index`), and one-command live UEFI QEMU verification (`qemu-verify`).
