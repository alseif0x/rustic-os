<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0010: Full-Volume Encryption, Multi-Keyslot Recovery, and Safe Migration

Status and date: **Adopted design decision & Tier-1 `#![no_std]` implementation (2026-12-29)** for Wave 4 (`M133` Part 1, Issue `#288`).

Preserved ADRs (zero ADRs superseded):
- [ADR-0002](ADR-0002-authority-and-delegation.md): kernel-authenticated subjects, zero coarse tiers, manual-first recovery without AI, and explicit confirmation boundaries.
- [ADR-0004](ADR-0004-capability-microkernel-and-smp.md): Ring-0 kernel remains ignorant of volume-header parsing, keyslots, and user passphrases; it exposes only hardware RNG and TPM 2.0 MMIO / `PCR0` measurement (`kernel/src/arch/x86_64/tpm2.rs`).
- [ADR-0005](ADR-0005-vfs-and-rusticfs-cow.md): `RusticFS` superblock, B+Tree, and extent layout remain 100% unchanged; encryption lives strictly below `RusticFS` at the `BlockDevice` boundary (`crates/rusticfs/src/crypto_dev.rs`, `RFSENC01`).
- [ADR-0007](ADR-0007-agent-system.md): Clean Edition 0% AI and offline-first guarantees, hardware-confirmed enrollment/migration transitions, and non-overridable `/vault` + `/etc/keyring` exclusions remain intact.

---

## 1. Context and Complete Data Boundary Inventory

Prior to `M133`, RusticOS shipped authenticated ChaCha20-Poly1305 encryption for the runtime `/vault` container (`/var/vault.rfsenc` via `crates/vfs/src/vault.rs`) and `RFSENC01` block encryption (`crates/rusticfs/src/crypto_dev.rs`), where a single passphrase derived the volume master key directly. That design lacked multi-keyslot DEK wrapping, hardware-swap recovery, live migration rollback guarantees, and an explicit inventory separating `/vault` from full-volume protection.

Table 1 inventories every persistent and transient data boundary honestly, distinguishing what is protected today from what remains planned:

| # | Data Boundary | Scope / Path | Separate from FDE? | Current Coverage Status (Honest) | Cryptographic / Policy Contract |
| --- | --- | --- | --- | --- | --- |
| **1** | **Boot / ESP** | UEFI `FAT32` ESP, bootloader, kernel ELF, initramfs | Yes | **Unencrypted (Integrity-Measured)** | UEFI firmware requires readable boot artifacts; protected by `TPM 2.0 PCR0` measurement and signed kernels, never holds DEKs or user secrets. |
| **2** | **Root Volume (`/`)** | OS binaries, `/etc`, `/var` | No (FDE target) | **Tier-1 `RFSENC01` + Multi-Keyslot Ready; Early-Boot Prompt Pending** | Authenticated `EncryptedBlockDevice` (`RFSENC01`) wrapped by `continuum-volume-crypto-v1` multi-keyslot `VolumeHeader`. Live UEFI/initramfs interactive root unlock is a separate Tier-2 boot step. |
| **3** | **Home Volume (`/home`)** | User documents, configs, app `UserData` | No (FDE target) | **Tier-1 `RFSENC01` + Multi-Keyslot Ready; Boot/Login Integration Pending** | Protected identically under `RFSENC01` + `VolumeHeader` (shared or dedicated encrypted volume) with offline recovery key and HW-swap restore rehearsal. |
| **4** | **`/vault` & Per-User Keyrings** | `/var/vault.rfsenc` -> `/vault`, `/etc/keyring`, `service:keyring` | **Yes (Explicitly Separate)** | **Encrypted & Implemented Today** | Inventoried **separately** from FDE: retains its own encrypted `RusticFS` container (`crates/vfs/src/vault.rs`) and `ADR-0002` / `ADR-0007` access isolation as defense-in-depth against live-session or agent compromise. |
| **5** | **Swap** | Disk paging area | Yes | **Not Implemented (Policy Reserved)** | RusticOS currently has zero disk swap (per-process VMO/heap quotas + OOM containment). If disk swap is ever added, it MUST use an ephemeral per-boot 256-bit random key zeroed on shutdown — never plaintext swap. |
| **6** | **Hibernation** | Suspend-to-disk RAM image | Yes | **Not Implemented (Disabled by Policy)** | Only ACPI `\_S5` poweroff/reset exists today. Hibernation MUST stay disabled until RAM images are AEAD-encrypted and authenticated under a volume/session-bound key to block offline RAM extraction and evil-maid resume. |
| **7** | **Audit & Diagnostic Logs** | `/var/log`, `AuditChain`, diagnostic bundles | Partial | **Encrypted Under FDE + Secret-Redacted Export** | At-rest confidentiality follows Root FDE; exported diagnostic bundles (`crates/continuum/src/rescue/export.rs`, `repair/evidence.rs`) MUST always run `redact_repair_text` and exclude `/vault` and `/etc/keyring`. |
| **8** | **Encrypted Backups** | Offline volume backup archives | Yes | **Implemented (`continuum-volume-crypto-v1`)** | `ChaCha20-Poly1305` authenticated archive keyed via `HKDF-SHA256` from the volume DEK, carrying encoded `VolumeHeader`, file SHA-256 digests, and inode/logical permissions; restorable offline with zero vendor account. |
| **9** | **Independent Offline Rescue Media** | `#282` (`continuum-rescue-v1` USB/ISO) | Yes | **Implemented (Read-Only Default, Zero Target Keys)** | 0% AI, 100% offline media carrying zero target keys. Unlocks encrypted volumes strictly upon user-supplied passphrase or offline recovery key; never bypasses encryption. |

---

## 2. Cryptographic & Storage Format Decision

### 2.1 Evaluation of Established Primitives & Formats

1. **Block-Layer Cipher (`ChaCha20-Poly1305` vs `AES-256-GCM` / `AES-XTS`):**
   - **Decision:** Keep RFC 8439 **`ChaCha20-Poly1305`** over 4 KiB blocks (`crates/rusticfs/src/crypto_dev.rs`, `RFSENC01`) as RusticOS's primary FDE cipher.
   - **Rationale:**
     - `crates/crypto/src/chacha20.rs` already provides a pure-Rust `#![no_std]` `#![forbid(unsafe_code)]` constant-time implementation with zero cache-timing S-box tables (`crates/crypto/src/aes_gcm.rs` currently provides table-driven AES-128-GCM for TLS 1.3 only).
     - Unlike unauthenticated `AES-XTS`, per-block AEAD with a monotonic 64-bit `write_gen` (`nonce = lba || write_gen`, `aad = lba || write_gen || salt[0..16]`) guarantees zero `(key, nonce)` reuse and detects single-bit ciphertext flips, block swaps, and cross-volume splicing immediately.
     - `VolumeHeader` includes an explicit `CipherSuite` agility tag so hardware-accelerated constant-time `AES-256-GCM` can be added in a future revision without changing keyslot semantics.
2. **Passphrase KDF (`Argon2id` vs Iterated `HKDF-SHA256`):**
   - **Evaluation:** RFC 9106 **`Argon2id`** is the preferred memory-hard KDF for human passphrases because it penalizes GPU/ASIC brute-force attacks.
   - **Honest Workspace Constraint & Agility Decision:** RusticOS enforces zero new third-party dependencies, `#![no_std]`, and `#![forbid(unsafe_code)]`. Therefore `continuum-volume-crypto-v1` ships with **`KdfAlgorithm::IteratedHkdfSha256`** (matching `derive_passphrase_key` in `crates/rusticfs/src/crypto_dev.rs`) and reserves **`KdfAlgorithm::Argon2idPlanned`** in the versioned slot header (failing closed if an unimplemented KDF tag is decoded). Because KDF parameters live strictly inside per-slot metadata, upgrading passphrases to a reviewed pure-Rust `Argon2id` implementation later requires **only keyslot re-wrapping — zero volume re-encryption**. Until `Argon2id` lands, provisioning recommends high-entropy passphrases paired with the 256-bit offline recovery key.
3. **`LUKS2`-Style Multi-Keyslot Volume Header (`RFSHDR01`) Wrapping a Random 256-Bit DEK:**
   - Instead of deriving `RFSENC01`'s `master_key` directly from a single passphrase, a random 256-bit **Data Encryption Key (DEK)** encrypts the `RFSENC01` volume, and an authenticated `VolumeHeader` (`continuum-volume-crypto-v1`, binary magic `RFSHDR01`, up to `8` keyslots) wraps that DEK independently for each unlock factor:
     - `KeySlotKind::Passphrase` — KEK derived via slot KDF + 32-byte salt; wraps DEK with `ChaCha20-Poly1305` and AAD binding `(schema, volume_id, slot_id, kind, epoch, board_id)`.
     - `KeySlotKind::Tpm2Pcr0Sealed` — optional PCR0-bound sealing via `crates/crypto/src/tpm2.rs` (`seal_vault_blob` / `unseal_vault_blob`) binding hardware `PCR0`, optional PIN, and board identity.
     - `KeySlotKind::OfflineRecoveryKey` — KEK derived from the 256-bit offline recovery key via domain-separated `HKDF-SHA256`; wraps DEK with `ChaCha20-Poly1305`.
   - The entire header carries a DEK-derived `HMAC-SHA256` (`header_mac`) and `dek_fingerprint` (`SHA-256("continuum-dek-fp-v1" || volume_salt || dek)`), rejecting slot injection, metadata tampering, or silent downgrade immediately on unlock.
   - **Zero Re-Encryption on Rotation or Motherboard Replacement:** Adding, rotating, or revoking a passphrase, recovery key, or TPM slot mutates only `VolumeHeader` keyslots while preserving the identical 256-bit DEK and `volume_salt`.

---

## 3. Provisioning, Optional TPM 2.0, Offline Recovery Key & Rotation

- **Provisioning:** Generates a 256-bit DEK and 32-byte `volume_salt`, formats `RFSENC01`, creates both a primary `Passphrase` slot and a mandatory `OfflineRecoveryKey` slot, and optionally enrolls a `Tpm2Pcr0Sealed` slot.
- **Offline Recovery Key Format:** 256 bits encoded as human-transcribable, case-insensitive grouped hexadecimal with a SHA-256 integrity suffix:
  `RUSTIC-REC1-<16 groups of 4 uppercase hex>-<4 hex checksum>`
  (`OfflineRecoveryKey::parse_formatted` catches transcription typos fail-closed with `RecoveryKeyChecksumMismatch`).
- **TPM 2.0 Is Strictly Optional (Never Mandatory):**
  - If TPM hardware is absent or disabled (`TpmUnavailable`), enrollment and boot proceed cleanly using `Passphrase` or `OfflineRecoveryKey` with zero data loss.
  - After firmware updates or motherboard replacement (`old_tpm_pcr0 != new_tpm_pcr0`, `old_board_id != new_board_id`), TPM unseal fails constant-time Poly1305 verification (`TpmPcr0Mismatch`) and exposes active fallback slots so the user unlocks via passphrase or offline recovery key, then revokes the stale TPM slot and enrolls the new board's TPM without re-encrypting the volume.
- **Safe Rotation & Revocation Invariant:** Rotating a credential first verifies an active credential to obtain the DEK, writes and verifies the replacement slot against the same DEK, revokes the superseded slot, and bumps `header_generation`. Revoking a slot that would leave zero active non-TPM (`Passphrase` or `OfflineRecoveryKey`) slots fails closed with `CannotRevokeLastRecoveryPath`.

---

## 4. Live Migration, Mandatory Disposable Rehearsal & Failure Safety

- **Mandatory Guided Rehearsal Prerequisite:** Before migrating an existing volume, the user MUST complete a guided disposable HW-swap rehearsal (`run_guided_hw_swap_rehearsal`) proving that:
  1. An encrypted backup is captured read-only from real `RusticFS`;
  2. The old board's TPM slot is rejected on simulated replacement hardware (`old_tpm_pcr0 != new_tpm_pcr0`);
  3. The `OfflineRecoveryKey` unlocks the archive offline with zero vendor account;
  4. Restoring onto a fresh `EncryptedBlockDevice<MemoryBlockDevice>` + `RusticFs` passes `fs.fsck()` and matches every file's bytes, `FileKind`, `Stat.mode`, and logical permissions verbatim.
- **Non-Destructive Staged Copy & Rollback State Machine (`LiveMigrationSession`):**
  - Attempting live migration without a verified rehearsal receipt fails closed (`RehearsalRequiredBeforeMigration`) with zero writes.
  - Cancelling enrollment (`EnrollmentCancelled`) leaves the existing Last Known-Good (LKG) volume byte-unchanged.
  - Hardware confirmation (`ADR-0007`, `>= 800 ms` arming delay) is required before flipping the active volume header.
  - Interruptions at `BeforeCopy`, `DuringCopy`, or `BeforeHeaderFlip` discard only the disposable staging target and preserve the LKG volume byte-for-byte (`lkg_preserved == true`, verified by pre/post block-device SHA-256 digest).

---

## 5. Honest Data-Loss Disclosure (Zero Vendor Account, Zero Backdoor)

RusticOS is **100% offline-capable and Clean Edition safe (0% AI)**:
- There is **NO mandatory vendor account**, **NO cloud key escrow**, and **NO OS/vendor recovery backdoor**.
- If **ALL** active unlock methods (passphrase, offline recovery key, and matching TPM hardware) are lost, destroyed, or unrecoverable, the 256-bit DEK cannot be reconstructed by RusticOS, Rescue media, or any third party. The system reports `AllRecoveryMethodsLostPermanentDataLoss` honestly: **data loss is permanent**.
- Users MUST store their printed/offline `RUSTIC-REC1-...` recovery key physically separate from the machine and complete the guided rehearsal before relying on FDE.

---

## 6. Verification Scope & Honest Boundaries

- **Tier-1 Host Rust & `#![no_std]` Verification (Implemented in `M133` Part 1):** `crates/continuum/src/volume_crypto.rs` (`keyslots`, `migration`, `rehearsal`) and `crates/continuum/tests/volume_crypto_and_hw_swap.rs` verify multi-keyslot wrapping, header tamper detection, zero-re-encrypt passphrase rotation & TPM re-enrollment, unavailable TPM fallback, cancelled enrollment, interrupted migration (`BeforeCopy`/`DuringCopy`/`BeforeHeaderFlip`) LKG preservation, permanent data-loss reporting, and full HW-swap offline recovery over real `EncryptedBlockDevice<MemoryBlockDevice>` + `RusticFs` + `fs.fsck()`.
- **Tier-2 Bare-Metal / UEFI Boot Verification (Explicitly Pending):** Interactive early-boot UEFI/initramfs FDE passphrase prompt, live kernel TPM 2.0 MMIO unseal during boot, and physical NVMe migration remain separate Tier-2 milestones and are not claimed complete by Tier-1 tests.
