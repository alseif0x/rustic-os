<!-- SPDX-License-Identifier: Apache-2.0 -->

# Custom UEFI Secure Boot & TPM 2.0 Bare-Metal Guide

RusticOS ships self-contained host tooling at [`tools/secure_boot.py`](../tools/secure_boot.py) to enforce a **verified UEFI-to-kernel boot chain** under owner-controlled Custom UEFI Secure Boot (`PK`, `KEK`, `db`) with zero Microsoft shim dependency:

1. **UEFI Firmware -> `BOOTX64.EFI`:** UEFI Secure Boot verifies the Authenticode PE/COFF signature on `BOOTX64.EFI` against your enrolled `db` certificate.
2. **`BOOTX64.EFI` -> `limine.conf`:** `tools/secure_boot.py` embeds the 128-hex-character BLAKE2b-512 hash of `limine.conf` directly into Limine's `++CONFIG_B2SUM_SIGNATURE++` slot (`enroll-config`) **before** `sbsign` signs `BOOTX64.EFI`, so Limine refuses to load any tampered `limine.conf`.
3. **`limine.conf` -> `kernel.elf` (and boot modules):** `tools/secure_boot.py` pins every `path:` and `module_path:` directive in `limine.conf` with `#<blake2b-512>`, so Limine refuses to execute any tampered `kernel.elf` or boot module.

**Scope boundary:** UEFI Secure Boot protects `BOOTX64.EFI`, `limine.conf`, `kernel.elf`, and any Limine `module_path:` boot assets. User-space applications loaded afterward from `RusticFS` are not UEFI PE/COFF binaries and are protected separately by `RusticFS` CRC32C block integrity, Ed25519 `.rpkg` package verification on install, and TPM 2.0 PCR measurements.

Signing `BOOTX64.EFI` *alone* without BLAKE2b config enrollment and kernel hashes does **not** protect `kernel.elf`; always use `seal-esp` (which strips stale signatures, enrolls, signs, and commits atomically).

---

## 1. Generate Offline Owner Keys (`PK`, `KEK`, `db`) & UEFI `.esl` Lists

Generate your private keys (`0o600` permissions), X.509 certificates, and standard UEFI `EFI_SIGNATURE_LIST` (`.esl`, `EFI_CERT_X509_GUID`) files into an offline directory outside the repository:

```sh
python3 tools/secure_boot.py keygen --out-dir ~/rusticos-sb-keys --cn-prefix "MyRusticPC"
```

Outputs created inside `~/rusticos-sb-keys/` (directory mode `0700`, private `.key` files mode `0600`):
- `PK.key`, `PK.crt`, `PK.der`, `PK.esl` — Platform Key
- `KEK.key`, `KEK.crt`, `KEK.der`, `KEK.esl` — Key Exchange Key
- `db.key`, `db.crt`, `db.der`, `db.esl` — Authorized Signature Database Key
- `GUID.txt` & `keys-manifest.json` — Owner GUID and SHA-256 fingerprints

Keep `PK.key`, `KEK.key`, and `db.key` strictly offline; never commit them to Git.

---

## 2. Seal `limine.conf`, Enroll Config Hash, and Sign `BOOTX64.EFI`

Requires `sbsigntool` (`sbsign`, `sbverify`). Mount your installed RusticOS FAT32 EFI System Partition (for example at `/mnt/esp`) and run `seal-esp`:

```sh
python3 tools/secure_boot.py seal-esp \
  --key ~/rusticos-sb-keys/db.key \
  --cert ~/rusticos-sb-keys/db.crt \
  --esp-dir /mnt/esp \
  --conf limine.conf \
  --efi EFI/BOOT/BOOTX64.EFI \
  --manifest ~/rusticos-sb-keys/boot-manifest.json
```

If dual-booting with `/EFI/RusticOS/BOOTX64.EFI`, pass `--efi EFI/RusticOS/BOOTX64.EFI` as well. `seal-esp` works safely on both initial sealing and subsequent re-seals after kernel/config updates:
1. Computes the sealed `limine.conf` (`#<blake2b-512>` on every `path:` and `module_path:`) in memory without touching the ESP yet.
2. Copies each `BOOTX64.EFI` to a temporary directory, strips any previous Authenticode signatures (`sbattach --remove`) so re-sealing never stacks stale signatures, enrolls the new `limine.conf` BLAKE2b-512 digest into `++CONFIG_B2SUM_SIGNATURE++`, signs with `sbsign`, and verifies both `sbverify` and enrolled digest readback.
3. Only after every EFI binary passes verification, atomically replaces `limine.conf` (plus `/mnt/esp/boot/limine/limine.conf` if present) and each `BOOTX64.EFI` via sibling temporary files + `fsync` + `os.replace`. If signing fails (for example, wrong `--key`), zero bytes on the ESP are modified.
4. Emits a `rustic-boot-manifest-v2` JSON manifest containing SHA-256 and BLAKE2b-512 digests of every sealed boot artifact for TPM 2.0 auditing.

### A/B OTA Updates Under Secure Boot

> [!IMPORTANT]
> Because `limine.conf` is cryptographically bound to the Authenticode-signed `BOOTX64.EFI` via `enroll-config`, **in-guest A/B kernel slot swaps or kernel updates that rewrite `limine.conf` or `kernel.elf` on the ESP require re-running `seal-esp` with your offline `db.key`** before rebooting with Secure Boot enforced. Leaving `limine.conf` unsigned would break kernel integrity; RusticOS intentionally refuses to weaken the chain.

---

## 3. Verify the Full Chain in OVMF Secure Boot (Negative Tamper Test)

You can verify all four enforcement properties locally in QEMU with OVMF Secure Boot (`OVMF_CODE_4M.snakeoil.fd` + `OVMF_VARS_4M.snakeoil.fd`):

```sh
python3 tools/secure_boot.py verify-ovmf \
  --kernel target/x86_64-unknown-none/release/rustic-os \
  --limine-efi /path/to/BOOTX64.EFI
```

`verify-ovmf` proves all six properties live under UEFI Secure Boot:
1. Unsigned `BOOTX64.EFI` is rejected by OVMF firmware (`Access Denied`).
2. Sealed `limine.conf` + enrolled & signed `BOOTX64.EFI` + authentic `kernel.elf` boots (`RUSTIC START`).
3. Tampering with `kernel.elf` (`RUSTIC START` -> `TAMPER START`) is rejected by Limine's BLAKE2b check (`PANIC:`; tampered kernel never runs).
4. Tampering with `limine.conf` (stripping `#<blake2b-512>`) is rejected by Limine's enrolled config hash check (`PANIC:`).
5. Updating `kernel.elf` (`RUSTIC V2UPD`) and re-running `seal-esp` on the already-sealed ESP strips the prior Authenticode signature cleanly, re-enrolls, re-signs, and boots the updated kernel (`RUSTIC V2UPD`).
6. A failed re-seal (for example, missing/wrong key) leaves the existing sealed ESP completely untouched and still verifiable.

This 6-case verification also runs automatically inside `tools/tests/test_secure_boot.py` whenever OVMF Secure Boot firmware, `qemu-system-x86_64`, `sbsigntool`, `mtools`, and a built `kernel.elf` are present.

---

## 4. Enroll Keys in Physical UEFI Firmware (Custom Secure Boot Mode)

1. Copy only the **public** `.esl` / `.crt` files (`db.esl`, `KEK.esl`, `PK.esl`) onto a FAT32 USB stick (never copy `.key` files).
2. Reboot into UEFI Setup (`F2` / `Del` / `F12`) -> **Security** -> **Secure Boot**.
3. Switch Secure Boot Mode from *Standard* to **Custom** and clear factory keys (entering *Setup Mode*).
4. Enroll keys in strict reverse order:
   1. **Authorized Signatures (`db`):** append `db.esl` (or `db.crt`) — optionally keep the Microsoft UEFI CA if dual-booting Windows.
   2. **Key Exchange Keys (`KEK`):** enroll `KEK.esl`.
   3. **Platform Key (`PK`):** enroll `PK.esl` last (this transitions firmware out of *Setup Mode* into *User Mode*).
5. Enable **Secure Boot** and save/reboot. Firmware + Limine now refuse unsigned `BOOTX64.EFI`, tampered `limine.conf`, and tampered `kernel.elf`.

---

## 5. Runtime Hardware Checks on Installed Systems

Once booted on physical hardware:
- **Admin-Only Serial Console Authentication:** Installed disks (`/etc/sys/installed.txt`) enforce `RusticOS login:` / `Password:` authentication (verified via `session.verify_user` against `/etc/shadow.cfg` with echo suppressed and exponential backoff on failures), granting the privileged serial console exclusively to `admin` accounts without unlocking the graphical desktop lock screen or `/vault`.
- **Fail-Safe IOMMU Reserved Regions:** Both Intel VT-d (ACPI `DMAR` `RMRR`) and AMD-Vi (ACPI `IVRS` `IVMD`) validate and identity-map all firmware-declared reserved memory ranges (up to 64 entries / 512 MiB per region) before enabling DMA translation, and refuse to enable DMA translation if any reserved region cannot be completely mapped.
- **TPM 2.0 Verification:** Run `tpm status` and `tpm seal-check` inside RusticOS to confirm hardware TPM 2.0 CRB/TIS availability and PCR0 vault measurement continuity.
- **Production Package Signing Keys:** Generate offline Ed25519 keys with `rustic-mkfs pkg-keygen --seed-out <seed> --pubkey-out /etc/pkg/trusted.pub`; published development keys are rejected by default (`dev_signing_key_rejected`).
