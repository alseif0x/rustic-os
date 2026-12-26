// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` kernel/bootloader A/B slot state machine and boot-failure watchdog.
//!
//! Coordinates two independent UEFI/Limine boot slots (`/boot/slot-a/kernel.elf` and
//! `/boot/slot-b/kernel.elf`) with automatic watchdog rollback: if a newly staged kernel
//! fails to call `confirm_boot_health()` before `attempts_remaining` reaches zero, the
//! next boot automatically reverts to `healthy_slot`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::PkgError;
use crate::slots::SlotId;

/// Persistent metadata path on `RusticFS` and mirrored onto ESP `/boot/ab-boot.meta`.
pub const BOOT_AB_META_PATH: &str = "/etc/sys/boot-ab.meta";
/// Canonical header line identifying M20 A/B kernel boot metadata.
pub const BOOT_AB_MAGIC: &str = "RUSTBOOT1";
/// Default maximum unconfirmed boot attempts before automatic watchdog rollback.
pub const DEFAULT_MAX_BOOT_ATTEMPTS: u8 = 3;

/// Kernel-level A/B boot state persisted across reboots and verified with CRC32C.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootSlotMeta {
    pub active_slot: SlotId,
    pub healthy_slot: SlotId,
    pub pending_slot: Option<SlotId>,
    pub attempts_remaining: u8,
    pub boot_count: u64,
    pub watchdog_rollbacks: u64,
    pub slot_a_sha256: String,
    pub slot_b_sha256: String,
}

impl Default for BootSlotMeta {
    fn default() -> Self {
        Self::new_baseline("0000000000000000000000000000000000000000000000000000000000000000")
    }
}

impl BootSlotMeta {
    /// Creates a baseline confirmed Slot-A boot metadata record.
    pub fn new_baseline(kernel_sha256: &str) -> Self {
        Self {
            active_slot: SlotId::A,
            healthy_slot: SlotId::A,
            pending_slot: None,
            attempts_remaining: 0,
            boot_count: 1,
            watchdog_rollbacks: 0,
            slot_a_sha256: String::from(kernel_sha256),
            slot_b_sha256: String::from(kernel_sha256),
        }
    }

    /// Stages a new kernel SHA-256 into the inactive slot with `max_attempts` boot tries.
    pub fn stage_kernel_upgrade(
        &mut self,
        kernel_sha256: &str,
        max_attempts: u8,
    ) -> Result<SlotId, PkgError> {
        if kernel_sha256.len() != 64 || !kernel_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PkgError::InvalidFormat);
        }
        let target = self.healthy_slot.other();
        match target {
            SlotId::A => self.slot_a_sha256 = String::from(kernel_sha256),
            SlotId::B => self.slot_b_sha256 = String::from(kernel_sha256),
        }
        self.active_slot = target;
        self.pending_slot = Some(target);
        self.attempts_remaining = max_attempts.max(1);
        Ok(target)
    }

    /// Evaluates the boot watchdog at startup:
    /// - If `pending_slot` is active and `attempts_remaining > 0`, decrements attempts and
    ///   boots `pending_slot`.
    /// - If `pending_slot` is active and `attempts_remaining == 0`, automatically rolls back
    ///   `active_slot` to `healthy_slot`, clears `pending_slot`, and increments `watchdog_rollbacks`.
    ///
    /// Returns `(selected_slot, watchdog_rolled_back)`.
    pub fn record_boot_attempt(&mut self) -> (SlotId, bool) {
        self.boot_count = self.boot_count.saturating_add(1);
        if let Some(pending) = self.pending_slot {
            if self.attempts_remaining > 0 {
                self.attempts_remaining -= 1;
                self.active_slot = pending;
                (pending, false)
            } else {
                self.active_slot = self.healthy_slot;
                self.pending_slot = None;
                self.watchdog_rollbacks = self.watchdog_rollbacks.saturating_add(1);
                (self.healthy_slot, true)
            }
        } else {
            self.active_slot = self.healthy_slot;
            (self.healthy_slot, false)
        }
    }

    /// Marks the currently active boot slot as confirmed-healthy, disarming the watchdog.
    pub fn confirm_boot_health(&mut self) {
        self.healthy_slot = self.active_slot;
        self.pending_slot = None;
        self.attempts_remaining = 0;
    }

    /// Immediately rolls back the active boot slot to the last confirmed healthy slot
    /// and clears any pending unconfirmed upgrade state.
    pub fn rollback_to_healthy(&mut self) {
        self.active_slot = self.healthy_slot;
        self.pending_slot = None;
        self.attempts_remaining = 0;
    }

    /// Renders a valid dual-slot Limine bootloader configuration (`limine.conf`) with
    /// `default_entry` automatically pointing to the active slot (1 = Slot A, 2 = Slot B).
    pub fn render_limine_conf(&self) -> String {
        let default_entry = match self.active_slot {
            SlotId::A => 1,
            SlotId::B => 2,
        };
        format!(
            "timeout: 2\n\
             default_entry: {default_entry}\n\
             \n\
             /RusticOS Slot A\n\
                 protocol: limine\n\
                 path: boot():/boot/slot-a/kernel.elf\n\
             \n\
             /RusticOS Slot B\n\
                 protocol: limine\n\
                 path: boot():/boot/slot-b/kernel.elf\n"
        )
    }

    /// Renders a valid dual-slot Limine bootloader configuration (`limine.conf`) with
    /// `default_entry` pointing to the active slot (`1` = Slot A, `2` = Slot B) and
    /// preserving the given kernel `cmdline` (sanitized to a single line, defaulting to
    /// `"mode=desktop"` when empty).
    pub fn render_limine_conf_with_cmdline(&self, cmdline: &str) -> String {
        let default_entry = match self.active_slot {
            SlotId::A => 1,
            SlotId::B => 2,
        };
        let effective = cmdline
            .lines()
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("mode=desktop");
        format!(
            "timeout: 2\n\
             serial: yes\n\
             default_entry: {default_entry}\n\
             \n\
             /RusticOS Slot A\n\
                 protocol: limine\n\
                 path: boot():/boot/slot-a/kernel.elf\n\
                 cmdline: {effective}\n\
             \n\
             /RusticOS Slot B\n\
                 protocol: limine\n\
                 path: boot():/boot/slot-b/kernel.elf\n\
                 cmdline: {effective}\n"
        )
    }

    /// Encodes metadata into a deterministic UTF-8 text payload protected by a CRC32C line.
    pub fn encode(&self) -> Vec<u8> {
        let pending = match self.pending_slot {
            Some(s) => s.as_str(),
            None => "none",
        };
        let body = format!(
            "{BOOT_AB_MAGIC}\n\
             active={}\n\
             healthy={}\n\
             pending={pending}\n\
             attempts={}\n\
             boot_count={}\n\
             rollbacks={}\n\
             sha_a={}\n\
             sha_b={}\n",
            self.active_slot.as_str(),
            self.healthy_slot.as_str(),
            self.attempts_remaining,
            self.boot_count,
            self.watchdog_rollbacks,
            self.slot_a_sha256,
            self.slot_b_sha256,
        );
        let crc = crc32c_bytes(body.as_bytes());
        format!("{body}crc32c={crc:08x}\n").into_bytes()
    }

    /// Decodes and CRC32C-verifies a persisted [`BootSlotMeta`] payload.
    pub fn decode(raw: &[u8]) -> Result<Self, PkgError> {
        let text = core::str::from_utf8(raw).map_err(|_| PkgError::InvalidFormat)?;
        let Some(crc_pos) = text.rfind("crc32c=") else {
            return Err(PkgError::InvalidFormat);
        };
        let body = &text[..crc_pos];
        let crc_line = text[crc_pos + "crc32c=".len()..].trim();
        let expected_crc =
            u32::from_str_radix(crc_line, 16).map_err(|_| PkgError::InvalidFormat)?;
        if crc32c_bytes(body.as_bytes()) != expected_crc {
            return Err(PkgError::DigestMismatch);
        }

        let mut lines = body.lines();
        if lines.next() != Some(BOOT_AB_MAGIC) {
            return Err(PkgError::InvalidFormat);
        }

        let mut active = None;
        let mut healthy = None;
        let mut pending = None;
        let mut attempts = None;
        let mut boot_count = None;
        let mut rollbacks = None;
        let mut sha_a = None;
        let mut sha_b = None;

        for line in lines {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k {
                "active" => active = SlotId::parse(v).ok(),
                "healthy" => healthy = SlotId::parse(v).ok(),
                "pending" => {
                    pending = if v == "none" {
                        Some(None)
                    } else {
                        SlotId::parse(v).ok().map(Some)
                    };
                }
                "attempts" => attempts = v.parse::<u8>().ok(),
                "boot_count" => boot_count = v.parse::<u64>().ok(),
                "rollbacks" => rollbacks = v.parse::<u64>().ok(),
                "sha_a" => sha_a = Some(String::from(v)),
                "sha_b" => sha_b = Some(String::from(v)),
                _ => {}
            }
        }

        Ok(Self {
            active_slot: active.ok_or(PkgError::InvalidFormat)?,
            healthy_slot: healthy.ok_or(PkgError::InvalidFormat)?,
            pending_slot: pending.ok_or(PkgError::InvalidFormat)?,
            attempts_remaining: attempts.ok_or(PkgError::InvalidFormat)?,
            boot_count: boot_count.ok_or(PkgError::InvalidFormat)?,
            watchdog_rollbacks: rollbacks.ok_or(PkgError::InvalidFormat)?,
            slot_a_sha256: sha_a.ok_or(PkgError::InvalidFormat)?,
            slot_b_sha256: sha_b.ok_or(PkgError::InvalidFormat)?,
        })
    }
}

/// Extracts the trimmed kernel command-line value from the first `cmdline:` entry in an
/// existing Limine configuration, defaulting to `"mode=desktop"` when absent or empty.
pub fn extract_limine_cmdline(existing_conf: &str) -> String {
    for line in existing_conf.lines() {
        let trimmed = line.trim();
        if let Some((key, value)) = trimmed.split_once(':')
            && key.trim().eq_ignore_ascii_case("cmdline")
        {
            let val = value.trim();
            if !val.is_empty() {
                return String::from(val);
            }
        }
    }
    String::from("mode=desktop")
}

fn crc32c_bytes(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn watchdog_auto_rolls_back_failed_kernel_and_confirm_promotes_healthy() {
        let mut meta = BootSlotMeta::new_baseline(SHA_A);
        assert_eq!(meta.stage_kernel_upgrade(SHA_B, 2), Ok(SlotId::B));
        assert!(meta.render_limine_conf().contains("default_entry: 2"));

        // Boot attempt 1 & 2 try pending Slot B without health confirmation.
        assert_eq!(meta.record_boot_attempt(), (SlotId::B, false));
        assert_eq!(meta.attempts_remaining, 1);
        assert_eq!(meta.record_boot_attempt(), (SlotId::B, false));
        assert_eq!(meta.attempts_remaining, 0);

        // Attempt 3: exhausted attempts trigger automatic watchdog fallback to healthy Slot A!
        assert_eq!(meta.record_boot_attempt(), (SlotId::A, true));
        assert_eq!(meta.active_slot, SlotId::A);
        assert_eq!(meta.pending_slot, None);
        assert_eq!(meta.watchdog_rollbacks, 1);
        assert!(meta.render_limine_conf().contains("default_entry: 1"));

        // Re-stage Slot B, boot once, confirm health -> Slot B becomes healthy permanently.
        assert_eq!(meta.stage_kernel_upgrade(SHA_B, 3), Ok(SlotId::B));
        assert_eq!(meta.record_boot_attempt(), (SlotId::B, false));
        meta.confirm_boot_health();
        assert_eq!(meta.healthy_slot, SlotId::B);
        assert_eq!(meta.pending_slot, None);

        // Round-trip codec and CRC32C tamper rejection.
        let mut encoded = meta.encode();
        let decoded = BootSlotMeta::decode(&encoded).unwrap();
        assert_eq!(decoded, meta);
        encoded[12] ^= 0x01;
        assert_eq!(
            BootSlotMeta::decode(&encoded),
            Err(PkgError::DigestMismatch)
        );
    }

    #[test]
    fn limine_cmdline_extraction_rendering_and_manual_rollback() {
        let existing = "\
timeout: 2
serial: yes
default_entry: 1

/RusticOS Slot A
    protocol: limine
    path: boot():/boot/slot-a/kernel.elf
    cmdline: mode=desktop console=serial
";
        assert_eq!(
            extract_limine_cmdline(existing),
            "mode=desktop console=serial"
        );
        assert_eq!(
            extract_limine_cmdline("timeout: 2\n# cmdline: ignored\n"),
            "mode=desktop"
        );
        assert_eq!(extract_limine_cmdline("    cmdline:   \n"), "mode=desktop");

        let mut meta = BootSlotMeta::new_baseline(SHA_A);
        let conf_a = meta.render_limine_conf_with_cmdline("mode=desktop console=serial");
        assert!(conf_a.contains("default_entry: 1"));
        assert!(conf_a.contains("/RusticOS Slot A"));
        assert!(conf_a.contains("path: boot():/boot/slot-a/kernel.elf"));
        assert!(conf_a.contains("/RusticOS Slot B"));
        assert!(conf_a.contains("path: boot():/boot/slot-b/kernel.elf"));
        assert_eq!(
            conf_a
                .matches("cmdline: mode=desktop console=serial")
                .count(),
            2
        );

        // Stage Slot B -> default_entry switches to 2.
        assert_eq!(meta.stage_kernel_upgrade(SHA_B, 3), Ok(SlotId::B));
        let conf_b = meta.render_limine_conf_with_cmdline(&extract_limine_cmdline(existing));
        assert!(conf_b.contains("default_entry: 2"));
        assert_eq!(
            conf_b
                .matches("cmdline: mode=desktop console=serial")
                .count(),
            2
        );

        // Manual rollback reverts immediately to healthy Slot A.
        meta.rollback_to_healthy();
        assert_eq!(meta.active_slot, SlotId::A);
        assert_eq!(meta.healthy_slot, SlotId::A);
        assert_eq!(meta.pending_slot, None);
        assert_eq!(meta.attempts_remaining, 0);
        assert!(
            meta.render_limine_conf_with_cmdline("mode=desktop")
                .contains("default_entry: 1")
        );
    }

    #[test]
    fn package_format_accepts_boot_kernel_and_etc_rustic_version_paths() {
        use crate::format::{Package, PkgFile, validate_pkg_path};
        use alloc::vec;

        assert_eq!(validate_pkg_path("/boot/kernel.elf"), Ok(()));
        assert_eq!(validate_pkg_path("/etc/rustic-version"), Ok(()));

        let seed = [0x5Au8; 32];
        let mut fake_elf = vec![0u8; 64];
        fake_elf[0..4].copy_from_slice(b"\x7fELF");
        let pkg = Package::create_signed(
            &seed,
            "sys-update",
            "4.2.0",
            vec![
                PkgFile {
                    path: String::from("/boot/kernel.elf"),
                    executable: false,
                    bytes: fake_elf,
                },
                PkgFile {
                    path: String::from("/etc/rustic-version"),
                    executable: false,
                    bytes: b"4.2.0\n".to_vec(),
                },
            ],
        )
        .unwrap();
        let raw = pkg.encode();
        let verified = Package::decode_and_verify(&raw, &[pkg.signer_pubkey]).unwrap();
        assert_eq!(verified.files.len(), 2);
    }
}
