<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS External App SDK Template (`sdk-template/`)

This directory contains the standalone project template used by `tools/rustic_sdk_cli.py` to scaffold, compile, sign, and verify external Ring-3 RusticOS applications completely outside the monorepo.

## Quickstart

```bash
# 1. Scaffold a new standalone external app in /tmp/my-app
python3 tools/rustic_sdk_cli.py new my-app --dir /tmp/my-app

# 2. Build the static W^X x86_64-unknown-none ELF64 binary
python3 tools/rustic_sdk_cli.py build --project /tmp/my-app

# 3. Package & sign into an Ed25519-signed RUSTPKG1 archive (.rpkg)
python3 tools/rustic_sdk_cli.py pack \
  --project /tmp/my-app \
  --version 0.1.0 \
  --seed-hex 1111111111111111111111111111111111111111111111111111111111111111 \
  --out /tmp/my-app.rpkg \
  --pubkey-out /tmp/my-app.pub

# 4. Cryptographically verify the signed .rpkg archive
python3 tools/rustic_sdk_cli.py verify --pkg /tmp/my-app.rpkg --pubkey /tmp/my-app.pub
```

Install the signed package inside RusticOS via `pkg install /packages/my-app.rpkg` (with your trusted key under `/etc/pkg/trusted.pub`) or distribute it from a signed HTTPS repository via `rustic-mkfs repo-sign`.
