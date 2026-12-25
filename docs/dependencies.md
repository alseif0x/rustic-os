<!-- SPDX-License-Identifier: Apache-2.0 -->

# Dependency and Tool Inventory

Updated: 2026-12-23 (Architecture v2 M0–M26: Pure AES-128-GCM TLS 1.3, Browser v4 ES6+, Ring-3 i8042 PS/2 Driver, USB Mass Storage FAT32 Hotplug & VirtIO-GPU 2D Compositor Acceleration). Reviewed by the implementing agent; no independent audit. Complements [LICENSING.md](LICENSING.md).

`Cargo.lock` contains the **58 original Apache-2.0 workspace packages** plus only `limine 0.5.0`, `bitflags 2.13.1`, and the reviewed `sha2 =0.11.0` dependency graph below. Zero additional third-party Rust crates were introduced across M1–M26+ISO+Wizard: filesystems (`rustic-rusticfs`, `rustic-fat32`, `rustic-vfs`, including ChaCha20-Poly1305 authenticated volume encryption, runtime `/vault` unlock, and pure-Rust UEFI GPT partitioning/discovery), the `std`-compatible PAL runtime (`rustic-std`, `rustic-std-pal`, including non-blocking sockets and `WAIT_SET`-backed `Poll`), the narrow Ring-3 C/POSIX shim (`rustic-libc` + `rustic_libc.h`), the `RBus`/MCP protocol (`rustic-rbus`), TLS 1.3/AES-128-GCM/Ed25519/ECDSA P-256/RSA-PKCS1/PSS/X25519/ChaCha20-Poly1305/HKDF-SHA256 constant-time shadow cryptography (`rustic-crypto`, reusing `sha2 =0.11.0`), signed packages/HTTPS repository index/atomic A/B CoW system & kernel boot slots (`rustic-pkg`), TCP/IP/IPv6/DHCPv4/SNTPv4/DNS/HTTP/DEFLATE/gzip/Cookies/RFC 6455 WebSockets (`rustic-net`), semantic UI/Unicode/ISO-ES keymap/PS/2 Set-1 + mouse decoders/TrueType SFNT rasterizer/dark+light themes/toast notifications/taskbar tray/compositor (`rustic-ui`), native HTML5/CSS Flexbox+Grid+Custom Properties/Inline SVG/JS ES6+(`Promise`/`async`/`await`/`try`/`catch`/`Map`/`Set`/`Object`/`JSON`/`Array`/`querySelector`/`fetch`/`localStorage`/`classList`/`dataset`)/Forms/PNG/JPEG browser engine (`rustic-web`), pure WebAssembly 1.0 + WASI-over-`RBus` runtime (`rustic-wasm`), and all Ring-3 drivers/daemons/apps (including `rustic-ahci-drv`, `rustic-e1000e-drv`, `rustic-rtl8169-drv`, `rustic-xhci-drv`, `rustic-ps2-drv`, `rustic-virtio-gpu-drv`, `rustic-virtio-snd-drv`, `rustic-hda-drv`, `rustic-ramdisk-drv`, `rustic-approvals`, `rustic-assistant`, `rustic-sysmon`, `rustic-settings`, `rustic-hwdiag`, `rustic-wasm-run`, `rustic-installer`, `rustic-install-gui`, `rustic-login-gui`, `rustic-store`, and `rustic-editor-gui`) are 100% original Apache-2.0 Rust, alongside the standalone external app template (`sdk-template/`) and CLI (`tools/rustic_sdk_cli.py`). Original RusticOS code is Apache-2.0; third-party crates retain their own licenses. The UEFI boot image includes Limine's `BOOTX64.EFI`, the kernel ELF (with separately linked bootstrap apps), and complete component notices under `/licenses`. OVMF, QEMU, and OpenSSL (host TLS test fixture generator/server) remain external tools and are never packaged in images or CI artifacts.

Historical inventories for retired pre-redesign host validators (`tools/contracts` PyPI wheels), the Docker executor (`tools/sandbox_support`), and removed storage crates are preserved in Git tag `archive/pre-redesign-v7` (`b92e91e`).

## External Toolchain and VM Components

| Component | Version / Source | Use and Distribution |
| --- | --- | --- |
| Rust / Cargo / `rust-lld` | Rust `1.98.1`, commit `48a229ceaefd4985c50990b14116b6d856af0985`; LLVM `22.1.8`; `static.rust-lang.org` | External toolchain; not redistributed in the repo. Rust uses MIT/Apache-2.0; LLVM retains its terms and exceptions. |
| `rustup` | `1.29.1`, official installation | External toolchain manager; not distributed. |
| QEMU (`qemu-system-x86`) | `1:8.2.2+ds-0ubuntu1.18` on Ubuntu 24.04 (CI); `1:10.2.1+ds-1ubuntu3.4` on Ubuntu 26.04 (local) | External VM executor (GPL-2.0 and component notices); not distributed or linked into RusticOS. |
| OVMF (`ovmf`) | `2024.02-2ubuntu0.10` on Ubuntu 24.04 (CI); `2025.11-3ubuntu7.4` on Ubuntu 26.04 (local) | External UEFI firmware (EDK II / BSD-2-Clause-Patent and component notices); not distributed. |
| `mtools` / `dosfstools` / `xorriso` | Exact versions pinned per Ubuntu release in `tools/environment.toml` (24.04 and 26.04) | External image-creation utilities; not distributed. |
| Limine | `12.8.0`, [official release](https://github.com/Limine-Bootloader/Limine/releases/tag/v12.8.0) | `BOOTX64.EFI` extracted from SHA-256-verified archive into UEFI boot image. Complete BSD-2-Clause `LICENSE` copied to `/licenses/LIMINE.txt`. |
| GitHub Actions (`checkout`, `upload-artifact`) | SHA-pinned in `.github/workflows/check.yml` | Remote CI actions; not vendored and do not license project code. |

`tools/environment.toml` records exact package versions, Limine archive URL/SHA-256, and verified OVMF firmware SHA-256 digests:
- **Ubuntu 24.04 (CI):** `OVMF_CODE_4M.fd` = `ad23261d43116abc3747d59a7837fbf578c9586a8993f4eeba064cd07eccb083`
- **Ubuntu 26.04 (local):** `OVMF_CODE_4M.fd` = `0d362a7daf354c9b16cf6b257f6853a3e4e10b274de414060652b33d4e8f3730`
- **Shared `OVMF_VARS_4M.fd`:** `5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e`

## Third-Party Crates Linked into the Kernel ELF

| Component | Version / Lockfile Checksum | Preserved Notice |
| --- | --- | --- |
| `limine` (Rust bindings) | `0.5.0` / `af6d2ee42712e7bd2c787365cd1dab06ef59a61becbf87bec7b32b970bd2594b` | [limine-rust-MIT.txt](../licenses/limine-rust-MIT.txt) (MIT OR Apache-2.0) |
| `bitflags` | `2.13.1` / `b588b76d00fde79687d7646a9b5bdf3cc0f655e0bbd080335a95d7e96f3587da` | [bitflags-MIT.txt](../licenses/bitflags-MIT.txt) (MIT) |
| Rust `core` / runtime | Toolchain `1.98.1` | [rust-MIT.txt](../licenses/rust-MIT.txt) |

The pure `rustic-kernel` library has no Limine dependency; `limine` bindings are enabled only for the `boot-image` binary (tested with base revision 3 and loader `12.8.0`). `limine 0.6.5` was previously inspected and not adopted because it requires unstable `ptr_metadata`.

### SHA-256 Manifest Verification Graph (`sha2 =0.11.0`)

The kernel uses RustCrypto's `sha2 = "=0.11.0"` (`default-features = false`) to verify that admitted schema v2 application manifests match their ELF executable bytes. `.cargo/config.toml` sets `sha2_backend="soft"` for `x86_64-unknown-none` because M0 disables user/kernel FP/SIMD instructions until M1 adds `FXSAVE/XSAVE`. `rustic-abi` has zero external dependencies. These integrity checks do not authenticate a publisher or confer authority.

| Component | Version / Archive SHA-256 | Preserved Notice |
| --- | --- | --- |
| [sha2](https://crates.io/crates/sha2/0.11.0) | `0.11.0` / `446ba717509524cb3f22f17ecc096f10f4822d76ab5c0b9822c5f9c284e825f4` | [sha2-MIT.txt](../licenses/sha2-MIT.txt) |
| [digest](https://crates.io/crates/digest/0.11.3) | `0.11.3` / `f1dd6dbb5841937940781866fa1281a1ff7bd3bf827091440879f9994983d5c2` | [digest-MIT.txt](../licenses/digest-MIT.txt) |
| [block-buffer](https://crates.io/crates/block-buffer/0.12.1) | `0.12.1` / `d2f6c7dbe95a6ed67ad9f18e57daf93a2f034c524b99fd2b76d18fdfeb6660aa` | [block-buffer-MIT.txt](../licenses/block-buffer-MIT.txt) |
| [crypto-common](https://crates.io/crates/crypto-common/0.2.2) | `0.2.2` / `ce6e4c961d6cd6c9a86db418387425e8bdeaf05b3c8bc1411e6dca4c252f1453` | [crypto-common-MIT.txt](../licenses/crypto-common-MIT.txt) |
| [hybrid-array](https://crates.io/crates/hybrid-array/0.4.15) | `0.4.15` / `27f864f10dfb56725ce5ce5472bc52252c8f93a4ab86327122cebf62c5f59a17` | [hybrid-array-MIT.txt](../licenses/hybrid-array-MIT.txt) |
| [typenum](https://crates.io/crates/typenum/1.20.1) | `1.20.1` / `b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20` | [typenum-MIT.txt](../licenses/typenum-MIT.txt) |
| [cfg-if](https://crates.io/crates/cfg-if/1.0.4) | `1.0.4` / `9330f8b2ff13f34540b44e946ef35111825727b38d33286ef986142615121801` | [cfg-if-MIT.txt](../licenses/cfg-if-MIT.txt) |
| [cpufeatures](https://crates.io/crates/cpufeatures/0.3.1) | `0.3.1` / `5ca28b0ae3115b884660db4118d803791fd6756b6e88f39c0f3f7859060d7566` | [cpufeatures-MIT.txt](../licenses/cpufeatures-MIT.txt) |

All eight crates are dual-licensed `MIT OR Apache-2.0`; this distribution preserves their MIT notices under `licenses/` and copies them into `/licenses` inside the UEFI boot image alongside `RUSTIC.txt`. `Cargo.lock` also records `libc 0.2.189` (`3eaf3ede3fee6db1a4c2ee091bf8a8b4dccdc6d17f656fb07896ee72867612f2`, MIT OR Apache-2.0) as a conditional `cpufeatures` target dependency for non-x86 platforms; no `libc` code is compiled into `x86_64-unknown-none` or x86_64 host targets.

## Original Workspace Packages and Tooling

- **Rust workspace (58 original Apache-2.0 packages):**
  - Core kernel & ABI/SDK/PAL/shim: `rustic-kernel`, `rustic-abi`, `rustic-sdk`, `rustic-std`, `rustic-std-pal`, `rustic-libc`
  - Pure `#![no_std]` + `#![forbid(unsafe_code)]` libraries: `rustic-rusticfs`, `rustic-fat32`, `rustic-vfs`, `rustic-rbus`, `rustic-crypto`, `rustic-pkg`, `rustic-net`, `rustic-ui`, `rustic-web`, `rustic-wasm`
  - Embedded Ring-3 bootstrap & isolated system services/drivers: `rustic-sdk-probe`, `rustic-supervisor`, `rustic-shell`, `rustic-virtio-blk-drv`, `rustic-virtio-vsock-drv`, `rustic-virtio-rng-drv`, `rustic-virtio-net-drv`, `rustic-virtio-input-drv`, `rustic-ps2-drv`, `rustic-virtio-gpu-drv`, `rustic-virtio-snd-drv`, `rustic-nvme-drv`, `rustic-ahci-drv`, `rustic-e1000e-drv`, `rustic-rtl8169-drv`, `rustic-xhci-drv`, `rustic-hda-drv`, `rustic-ramdisk-drv`, `rustic-vfs-srv`, `rustic-rbus-broker`, `rustic-mcp-adapter`, `rustic-net-srv`, `rustic-compositor`
  - Standalone disk-resident Ring-3 ELF64 apps (`/bin/*.elf`): `rustic-disk-probe`, `rustic-edit`, `rustic-guest-agent`, `rustic-browser-tab`, `rustic-desktop-term`, `rustic-files`, `rustic-approvals`, `rustic-assistant`, `rustic-sysmon`, `rustic-settings`, `rustic-hwdiag`, `rustic-wasm-run`, `rustic-installer`, `rustic-install-gui`, `rustic-login-gui`, `rustic-store`, `rustic-editor-gui`
  - Host Rust tooling: `xtask`, `rustic-mkfs`
- **Host Python tooling (Apache-2.0):** `tools/*.py` and `tools/boot_support/*.py` use only the Python standard library (plus external `openssl` CLI for generating test TLS 1.3 PKI fixtures) with zero third-party pip/wheel dependencies.
- **Driver & font provenance:** All VirtIO 1.0 modern drivers (`blk`, `vsock`/`serial`, `rng`, `net`, `input`, `gpu`, `snd`), i8042 PS/2 keyboard + auxiliary mouse (`ps2-drv`), PCIe NVMe 1.4 (`nvme-drv`), PCIe AHCI 1.3.1 SATA (`ahci-drv`), Intel 82574L `e1000e` (`e1000e-drv`), Realtek `RTL8168`/`RTL8169`/`RTL8136`/`RTL8139` (`rtl8169-drv`), Intel HDA Audio (`hda-drv`), USB xHCI 1.2 + HID + Mass Storage BOT/SCSI hotplug block server + USB-Ethernet CDC-ECM/RNDIS (`xhci-drv`), Intel `VT-d` IOMMU + ACPI `DMAR`/`FADT`/`DSDT` `\_S5` parsers, UEFI GOP & VirtIO-GPU 2D accelerated compositor (`compositor`), pure `#![no_std]` crypto primitives (FIPS 197 AES-128 + NIST SP 800-38D GHASH AES-128-GCM, Ed25519, ECDSA P-256, RSA-PKCS1/PSS, X25519, ChaCha20-Poly1305, TLS 1.3), RFC 2131 DHCPv4 client, and embedded 8×16 Unicode bitmap fallback glyphs (`crates/ui/src/font/`) are original Apache-2.0 Rust code written from public specifications (Intel VT-d, Intel HDA 1.0a, IBM PC/AT i8042 PS/2, VirtIO 1.2, NVMe 1.4, AHCI 1.3.1, Intel 82574L, Realtek RTL8168/8169/8139, xHCI 1.2, USB CDC-ECM/MSC BOT/SPC-4/SBC-3, ACPI 6.5, FIPS 197, NIST SP 800-38D, FIPS 186-4, RFC 2131/8017/8446/8032/8439/7748/1035/8259). No third-party driver binary data was copied.
- **Bundled TrueType font subsets (M51):** `crates/ui/assets/rustic-sans.ttf` (42.5 KiB) and `crates/ui/assets/rustic-mono.ttf` (32.8 KiB) are reproducible SFNT vector subsets (ASCII, Latin-1/Spanish, Greek, UI punctuation, Box Drawing/Blocks, composite outlines, and format-0 kerning) generated via `tools/subset_ttf.py` from DejaVu Fonts 2.37 (`DejaVuSans.ttf`, `DejaVuSansMono.ttf`, Debian `fonts-dejavu-core`). Derivative subsets are renamed without "Bitstream" or "Vera" per the Bitstream Vera / DejaVu license, and the complete verbatim license notice is preserved in [dejavu-fonts-Bitstream-Vera.txt](../licenses/dejavu-fonts-Bitstream-Vera.txt) and copied into `/licenses/` on both UEFI disk images and live ISOs. Only `rustic-compositor` (and host `rustic-ui` unit tests) link the `bundled-fonts` feature.
- **Development orchestration provenance:** Optional project-local Codex/Claude configuration (`.codex/`, `.claude/`, `.agents/`) is original Apache-2.0 material informed by `donvito/codex-astra-luna-orchestrator` (`575e74e`), with no upstream code vendored and no guest/build dependency. See [ORCHESTRATION.md](ORCHESTRATION.md).

External review references: [Rust copyright](https://github.com/rust-lang/rust/blob/master/COPYRIGHT), [QEMU license](https://www.qemu.org/docs/master/about/license.html), and package copyright metadata under `/usr/share/doc`. Adding future third-party crates (for example for Stage 2 Servo integration tracked in [SERVO-READINESS.md](SERVO-READINESS.md)) requires a fresh dependency and license-notice review under [LICENSING.md](LICENSING.md) before merging.
