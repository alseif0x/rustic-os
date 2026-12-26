<!-- SPDX-License-Identifier: Apache-2.0 -->

# RusticOS Master Roadmap (`v3.1` → `v4.0`, Milestones `M75`–`M86`)

Status: **Active — Block 1 (`M75`) in progress following the post-`v3.0` engineering gap audit.**

This document specifies the post-`v3.0` roadmap (`M75`–`M86`) designed to bridge RusticOS from a verified QEMU/KVM capability microkernel into a hardened bare-metal daily-driver OS without sacrificing its Apache-2.0 license, `#![forbid(unsafe_code)]` Ring-3 driver isolation, or AI-native control plane. Completed `v2.1`–`v3.0` milestones (`M65`–`M74`) remain archived in [ROADMAP-V3.md](ROADMAP-V3.md), and `v1.4`–`v2.0` (`M0`–`M64`) remain archived in [ROADMAP-V2.md](ROADMAP-V2.md).

## Honest `v3.0` Baseline & Gap Audit Summary

`RusticOS v3.0` (`M0`–`M74`, 64 workspace crates, ~272k Rust LOC) already ships an uncommon set of strengths:

- **Where RusticOS `v3.0` leads mainstream and Rust OSes:** a kernel-authenticated typed capability bus (`RBus`, 18 services) with non-ambient `ADR-0002` grants, monotonic TTLs, O(1) non-revivable revocation, and append-only audit logs; OS-native **CoW Mission Sandboxes** (`RusticFS` O(1) snapshots, step budgets, pinned egress, single-use approvals, and side-by-side visual diff with 1-click merge/rollback in `Agent Guard`); first-class `SemanticTree` UI contracts shared by humans and agents; dual `#![forbid(unsafe_code)]` + Ring-3 hardware fault containment across every driver and service; and built-in Ring-0 VT-x/EPT + VT-d driver-domain primitives.
- **Concrete engineering gaps audited in `v3.0` that `v4.0` directly closes:**
  1. **Kernel memory & CPU hardening ceilings:** `v3.0` enforced a static 16 GiB physical RAM limit (`AddressLimit` panic on >16 GiB machines or 16 GiB PCs with PCIe MMIO holes above 3 GiB), a 10 MiB kernel heap ceiling, 32–36 MiB per-process memory quotas, no SMEP/SMAP/UMIP, `FXSAVE64`-only FPU (no XSAVE/AVX), single-DRHD Intel VT-d with one shared `DOMAIN_ID = 1` across native Ring-3 drivers, and no AMD-Vi (`IVRS`) or AMD-V (`SVM`).
  2. **Bare-metal reality & hardware verification:** 100% of `v3.0` evidence ran on QEMU/OVMF/nested-KVM; there is no certified physical hardware HCL, no UEFI Secure Boot / TPM 2.0 measured boot, static AML substring/FieldOp scanning instead of a real ACPI AML interpreter, and no S3/S0ix sleep or CPU P-state/HWP scaling.
  3. **Real Wi-Fi/Bluetooth & peripheral depth:** `apps/driver-vm-srv` in `v3.0` ran a 32 KiB embedded test stub returning synthetic SSIDs rather than a real Linux 802.11/BlueZ driver micro-VM over VT-d passthrough; xHCI lacks multi-tier USB hubs, and audio (`hda-drv`/`uac`/`virtio-snd`) is playback-only with no microphone capture.
  4. **Storage, POSIX & developer ecosystem:** `RusticFS` lacks symlinks, hardlinks, `xattr`, `flock`, Unix-epoch timestamps, file-backed `mmap`, NVMe `DSM`/TRIM, and a unified block/page cache (currently issuing two synchronous `flush()` barriers per write). The kernel rejects `PT_INTERP` (no `.so` dynamic linking), `apps/rcc` handles only an `i64` C subset, and `x86_64-unknown-rustic` is not yet wired for upstream `-Z build-std` builds or unmodified Linux dev toolchains.
  5. **Modern web, 3D graphics & offline AI:** Bare-metal graphics is static UEFI GOP only (no Intel/AMD/NVIDIA DRM modesetting, no OpenGL/Vulkan, no HiDPI/multi-monitor); `RusticBrowser v8` runs QuickJS in a single-shot JSON DOM bridge without a persistent event loop, Canvas2D/WebGL, or `<video>` codecs; `SemanticTree` is not yet wired into a full accessibility suite; and `[AI]` Copilot relies on remote SSE APIs or host Ollama with no local `ai.infer` service.

---

## Block 1 — `v3.1`: Bare-Metal Reality, Memory Scale & Kernel Hardening (`M75`–`M77`)

| Milestone | Status | Target Scope & Verification Gate |
| --- | --- | --- |
| **`M75`** | **In Progress** | **Kernel Bare-Metal Hardening & Memory Ceiling Removal:** Replace static 16 GiB `.bss` frame bitmaps with dynamic HHDM-allocated bitmaps supporting up to **256 GiB** physical RAM (handling 32 GiB+ maps with PCIe MMIO holes); expand kernel heap grow cap to **64 MiB** and make per-process memory/VMO quotas RAM-proportional (preserving `<= 1 GiB` CI OOM tests while scaling up to 256 MiB/proc on large-RAM hosts); enable **SMEP/SMAP/UMIP** across BSP + APs and **XSAVE/XRSTOR + AVX** 64-byte-aligned 832-byte FPU switching; upgrade Intel VT-d to **multi-DRHD (up to 4 units)** and **per-driver isolated VT-d domains** (`DOMAIN_ID 2..=17`, disjoint from host `1` and VM passthrough `>= 34`) with strict zero-frame-leak teardown; add pure `#![forbid(unsafe_code)]` AMD-Vi ACPI **`IVRS`** parser (`IVHD` `0x10`/`0x11`/`0x40`); publish `docs/ROADMAP-V4.md` and correct `README.md` ASLR wording. Verified via host unit tests (32 GiB sparse frame import, quota scaling, `IVRS` parser), live QEMU/KVM telemetry (`smep`, `smap`, `umip`, `xsave`, `avx`, `phys_gib`, `vtd_units`, `ivrs`), `mode=hardware` zero-leak per-driver VT-d DMA, 26/26 boot, and 7/7 wizard. |
| **`M76`** | Planned | **UEFI Secure Boot, TPM 2.0 Measured Boot & Physical Hardware HCL Lab:** Add UEFI Secure Boot (`Shim`/MOK signing) to release builds so physical PCs boot without disabling Secure Boot; implement minimal **TPM 2.0** (`CRB`/`TIS` via ACPI `TPM2`) PCR measurement and hardware-sealed `/vault` key unsealing; certify an initial **3–5 machine physical HCL** (Intel ThinkPad, AMD Ryzen/Framework laptop, x86 mini-PC) via `HwDiag` USB diagnostic captures, resolving real UEFI GOP, xHCI hub, PHY/NVM (`igc`/`RTL8125`), and NVMe quirks with explicit QEMU-vs-bare-metal evidence separation. |
| **`M77`** | Planned | **Pure-Rust ACPI AML Interpreter, S3/S0ix Sleep & Power Scaling:** Replace static AML byte-scanning with a bounded `#![forbid(unsafe_code)]` **ACPI AML bytecode interpreter** executing real `_BIF`/`_BIX`/`_BST`/`_TMP`/`_BCL`/`_BCM` methods and I2C/SMBus ECs; add hardware **S3 Suspend-to-RAM** (and S0ix readiness), Intel/AMD CPU thermal sensors, **HWP/P-state/C-state** frequency management, **AMD-Vi** DMA translation enablement (building on `M75`'s `IVRS` parser), and Intel VT-d **Interrupt Remapping (`IRTE`)**. |

## Block 2 — `v3.2`: Real Hardware Wi-Fi, Bluetooth & AMD Virtualization (`M78`–`M80`)

| Milestone | Status | Target Scope & Verification Gate |
| --- | --- | --- |
| **`M78`** | Planned | **Real VT-x/VT-d Linux Driver Micro-VM for PCIe Wi-Fi:** Replace `apps/driver-vm-srv`'s 32 KiB stub and mock SSIDs with a real VirtIO/VMO-ring VMM booting an optional Ed25519-signed `.rpkg` minimal Linux driver micro-VM (`~6 MiB` `bzImage` + `initramfs` carrying `iwlwifi`/`ath11k`/`rtw89` + `wpa_supplicant`) over live VT-d PCIe passthrough — keeping zero GPL code in the RusticOS kernel or base image. Bridge real 802.11 scanning, WPA2/WPA3-SAE association, and live L2 Ethernet frames into `apps/net-srv` (DHCP/IPv6/TLS 1.3/HTTP/2 over real Wi-Fi). |
| **`M79`** | Planned | **AMD-V (`SVM` + `NPT`) Hypervisor & Bluetooth Driver Domain:** Implement minimal Ring-0 **AMD-V (`SVM` + Nested Page Tables)** alongside Intel VT-x behind the unified capability-scoped `VmHandle` syscalls (`52..=57`) paired with AMD-Vi PCIe passthrough so AMD laptops run `driver-vm-srv` identically. Extend `driver-vm-srv` with BlueZ HCI bridging (`bt.*` `RBus` service) for Bluetooth HID peripherals and A2DP/HFP audio routing. |
| **`M80`** | Planned | **USB Hub Topology, Full-Duplex Audio Capture & Peripheral Completeness:** Implement multi-tier **xHCI USB Hub** enumeration and hotplug re-enumeration, USB-C/UVC webcam capture framing, and multi-touch touchpad gestures in `apps/i2c-hid-drv`. Add **full-duplex microphone capture** across `hda-drv`, `xhci-drv` (`UAC 1.0` capture endpoints), `virtio-snd-drv`, and `apps/audio-srv` gated by an explicit revocable `audio.capture` `RBus` capability with a live taskbar recording indicator. |

## Block 3 — `v3.3`: Storage Performance, POSIX Completeness & Real Developer Ecosystem (`M81`–`M83`)

| Milestone | Status | Target Scope & Verification Gate |
| --- | --- | --- |
| **`M81`** | Planned | **`RusticFS` POSIX Semantics, Unified Block/Page Cache, File `mmap` & NVMe TRIM:** Add symlinks, hardlinks, Unix-epoch timestamps, `O_EXCL`/`O_NOFOLLOW`, `flock`, `xattr`, and `DSM`/TRIM discard propagation through `nvme-drv` and `ahci-drv`. Introduce a bounded CoW **block/page cache** with batched write-back transactions (removing dual synchronous `flush()` stalls per mutation), **file-backed `mmap` (`MAP_SHARED`/`MAP_PRIVATE`)**, and compressed **zram/swap** memory pressure handling. |
| **`M82`** | Planned | **ELF Dynamic Linking (`.so`/`ld-rustic.so`) & Upstreamable `-Z build-std` Rust Target:** Add kernel `PT_INTERP` + Ring-3 dynamic linker (`ld-rustic.so`) supporting `DT_NEEDED`, `GOT`/`PLT` relocation, `PT_GNU_RELRO`, and `dlopen`/`dlsym`. Integrate `rustic-std-pal` cleanly into a real `-Z build-std` `x86_64-unknown-rustic` target compiling upstream Rust CLI/TUI crates (`ripgrep`, `gitoxide`, `tokio`) directly to RusticOS ELFs, and extend `apps/rcc` with pointers, structs, headers, and linking. |
| **`M83`** | Planned | **Capability-Confined Linux Dev Sandbox & Native Self-Hosting Toolchain:** Reuse the Block-2 VT-x/SVM micro-VM substrate (or Starnix-style syscall translation) to provide an optional **CoW-Mission-confined Linux developer sandbox** mounting `mission/<id>` over `virtio-fs`/VMO — unlocking unmodified `rustc`, `cargo`, `clang`, `git`, `python`, `node`, and `ssh` strictly inside `ADR-0002` egress and filesystem boundaries alongside signed native toolchain `.rpkg` bundles. |

## Block 4 — `v4.0`: Modern Web, GPU Acceleration, Accessibility & Offline AI Flagship (`M84`–`M86`)

| Milestone | Status | Target Scope & Verification Gate |
| --- | --- | --- |
| **`M84`** | Planned | **3D GPU Acceleration, Multi-Monitor, HiDPI & Semantic Accessibility Suite:** Complete VirtIO-GPU **VirGL / Venus (Vulkan)** 3D rendering and introduce Ring-3 **DRM/KMS modesetting** foundations (Intel Xe/i915 & AMD `amdgpu` modeset, DPMS, HDMI/DP hotplug) with multi-monitor and fractional HiDPI scaling in `apps/compositor`. Build a flagship **Accessibility suite** directly atop RusticOS's `SemanticTree`: complete keyboard focus traversal, high-contrast/colorblind palettes, screen magnifier, offline TTS screen reader, multi-layout keymaps, and IME/BiDi text shaping. |
| **`M85`** | Planned | **Persistent Modern Web Engine (Stage-2 Servo / Live DOM) & Media Codecs:** Replace the single-shot JSON QuickJS bridge with either an embedded **Stage-2 Servo** engine (`swgl` → WebRender via `ui.present_surface` + live DOM-to-`SemanticTree` bridge) or a persistent QuickJS live-DOM event loop with full CSS positioning/layout, Canvas2D, and `<video>`/`<audio>` decoding (Opus/AV1/H.264), bringing real interactive web apps natively to `RusticBrowser`. |
| **`M86`** | Planned | **Offline Local AI Inference (`ai.infer`), `aarch64` Readiness & `RusticOS v4.0` Certification:** Ship a first-party `ai.infer` `RBus` service running local CPU-quantized (AVX/SIMD) and GPU/micro-VM-accelerated models so CoW Mission Sandboxes and `[AI]` Copilot run **100% offline**. Establish clean architecture separation + initial **`aarch64` (ARM64 UEFI/GICv3)** kernel bring-up, and execute full Tier-3 **`RusticOS v4.0`** release certification across automated QEMU/KVM CI and the physical hardware HCL lab. |

---

## Engineering Invariants

- **Modularity guard:** Every newly added or refactored Rust file stays strictly `<= 1,500` LOC under `tools/tests/test_modularity_guard.py`.
- **Dual isolation:** All Ring-3 drivers, services, filesystems, network stacks, compilers, and apps compile under `#![forbid(unsafe_code)]`; `unsafe` stays confined to narrow kernel `arch`/`mm` boundaries with documented `// SAFETY:` invariants.
- **Zero-leak & real-evidence discipline:** Every milestone preserves `free_before == free_after`, never claims capabilities based on stubs or docs alone, and explicitly separates QEMU/OVMF/nested-KVM test evidence from physical bare-metal HCL captures.
- **Release gate:** Every milestone merges via one scoped PR only after milestone E2E QA, `cargo fmt --all -- --check`, `cargo xtask check`, `bash tools/check-failure.sh`, `tools/tests`, full `tools/boot.py test`, `tools/boot.py vm-install --wizard`, and GitHub Actions CI pass cleanly.
