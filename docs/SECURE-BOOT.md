<!-- SPDX-License-Identifier: Apache-2.0 -->

# Custom UEFI Secure Boot & TPM 2.0 Bare-Metal Guide

RusticOS ships self-contained host tooling at [`tools/secure_boot.py`](../tools/secure_boot.py) so bare-metal deployments can enroll owner-controlled UEFI Secure Boot keys (`PK`, `KEK`, `db`) without depending on third-party Microsoft shims, sign `BOOTX64.EFI`, and audit boot chain hashes alongside TPM 2.0 PCR measurements.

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

## 2. Sign `BOOTX64.EFI` and Verify the Authenticode Signature

Requires `sbsigntool` (`sbsign`, `sbverify`):

```sh
python3 tools/secure_boot.py sign-efi \
  --key ~/rusticos-sb-keys/db.key \
  --cert ~/rusticos-sb-keys/db.crt \
  --in /path/to/esp/EFI/BOOT/BOOTX64.EFI \
  --out /path/to/esp/EFI/BOOT/BOOTX64.signed.EFI

python3 tools/secure_boot.py verify-efi \
  --cert ~/rusticos-sb-keys/db.crt \
  --efi /path/to/esp/EFI/BOOT/BOOTX64.signed.EFI
```

Replace `/EFI/BOOT/BOOTX64.EFI` and `/EFI/RusticOS/BOOTX64.EFI` on the installed FAT32 EFI System Partition with the verified signed binary, and generate a boot manifest for TPM 2.0 auditing:

```sh
python3 tools/secure_boot.py manifest \
  --out ~/rusticos-sb-keys/boot-manifest.json \
  /path/to/esp/EFI/BOOT/BOOTX64.EFI \
  /path/to/esp/boot/limine/limine.conf \
  /path/to/esp/boot/slot-a/kernel.elf
```

---

## 3. Enroll Keys in Physical UEFI Firmware (Custom Secure Boot Mode)

1. Copy only the **public** `.esl` / `.crt` files (`db.esl`, `KEK.esl`, `PK.esl`) onto a FAT32 USB stick (never copy `.key` files).
2. Reboot into UEFI Setup (`F2` / `Del` / `F12`) -> **Security** -> **Secure Boot**.
3. Switch Secure Boot Mode from *Standard* to **Custom** and clear factory keys (entering *Setup Mode*).
4. Enroll keys in strict reverse order:
   1. **Authorized Signatures (`db`):** append `db.esl` (or `db.crt`) — optionally keep the Microsoft UEFI CA if dual-booting Windows.
   2. **Key Exchange Keys (`KEK`):** enroll `KEK.esl`.
   3. **Platform Key (`PK`):** enroll `PK.esl` last (this transitions firmware out of *Setup Mode* into *User Mode*).
5. Enable **Secure Boot** and save/reboot. Firmware will now refuse to execute any unsigned or tampered `BOOTX64.EFI`.

---

## 4. Runtime Hardware Checks on Installed Systems

Once booted on physical hardware:
- **Serial Console Authentication:** Installed disks (`/etc/sys/installed.txt`) enforce `RusticOS login:` / `Password:` authentication (verified via `session.verify_user` against `/etc/shadow.cfg` with echo suppressed) before granting a shell prompt.
- **IOMMU Reserved Regions:** Both Intel VT-d (ACPI `DMAR` `RMRR`) and AMD-Vi (ACPI `IVRS` `IVMD`) identity-map firmware-declared reserved memory ranges before enabling DMA translation and bind per-driver isolated I/O page tables.
- **TPM 2.0 Verification:** Run `tpm status` and `tpm seal-check` inside RusticOS to confirm hardware TPM 2.0 CRB/TIS availability and PCR0 vault measurement continuity.
- **Production Package Signing Keys:** Generate offline Ed25519 keys with `rustic-mkfs pkg-keygen --seed-out <seed> --pubkey-out /etc/pkg/trusted.pub`; published development keys are rejected by default (`dev_signing_key_rejected`).
