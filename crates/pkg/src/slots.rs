// SPDX-License-Identifier: Apache-2.0
//! Atomic A/B system update slots backed by O(1) `RusticFS` CoW snapshots & health-check rollback.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::error::PkgError;
use crate::format::{Package, validate_pkg_version};
use crate::manager::{InstallReceipt, PkgFs, PkgManager};

/// Persistent A/B slot state file stored on `RusticFS`.
pub const SLOTS_META_PATH: &str = "/etc/sys/slots.meta";
/// Initial baseline OS version prior to any A/B upgrade.
pub const BASELINE_VERSION: &str = "0.1.0";

/// System update slot identifier (`A` or `B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotId {
    A,
    B,
}

impl SlotId {
    /// Returns the inactive counterpart slot.
    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
        }
    }

    pub fn parse(s: &str) -> Result<Self, PkgError> {
        match s {
            "A" => Ok(Self::A),
            "B" => Ok(Self::B),
            _ => Err(PkgError::InvalidFormat),
        }
    }
}

/// Persistent atomic A/B update slot metadata (`/etc/sys/slots.meta`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemSlots {
    pub active_slot: SlotId,
    pub active_version: String,
    pub pending_slot: Option<SlotId>,
    pub pending_version: Option<String>,
    pub rollback_snapshot: Option<String>,
    pub health_confirmed: bool,
    pub upgrade_seq: u64,
}

impl Default for SystemSlots {
    fn default() -> Self {
        Self {
            active_slot: SlotId::A,
            active_version: String::from(BASELINE_VERSION),
            pending_slot: None,
            pending_version: None,
            rollback_snapshot: None,
            health_confirmed: true,
            upgrade_seq: 0,
        }
    }
}

impl SystemSlots {
    /// Serializes slot metadata into deterministic key=value UTF-8 lines.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = String::new();
        let _ = writeln!(out, "active_slot={}", self.active_slot.as_str());
        let _ = writeln!(out, "active_version={}", self.active_version);
        if let Some(ps) = self.pending_slot {
            let _ = writeln!(out, "pending_slot={}", ps.as_str());
        }
        if let Some(ref pv) = self.pending_version {
            let _ = writeln!(out, "pending_version={pv}");
        }
        if let Some(ref snap) = self.rollback_snapshot {
            let _ = writeln!(out, "rollback_snapshot={snap}");
        }
        let _ = writeln!(out, "health_confirmed={}", u8::from(self.health_confirmed));
        let _ = writeln!(out, "upgrade_seq={}", self.upgrade_seq);
        out.into_bytes()
    }

    /// Parses slot metadata serialized by [`Self::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, PkgError> {
        let text = core::str::from_utf8(bytes).map_err(|_| PkgError::InvalidFormat)?;
        let mut active_slot: Option<SlotId> = None;
        let mut active_version: Option<String> = None;
        let mut pending_slot: Option<SlotId> = None;
        let mut pending_version: Option<String> = None;
        let mut rollback_snapshot: Option<String> = None;
        let mut health_confirmed: Option<bool> = None;
        let mut upgrade_seq: Option<u64> = None;

        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            let (k, v) = line.split_once('=').ok_or(PkgError::InvalidFormat)?;
            match k {
                "active_slot" => active_slot = Some(SlotId::parse(v)?),
                "active_version" => {
                    validate_pkg_version(v)?;
                    active_version = Some(v.to_string());
                }
                "pending_slot" => pending_slot = Some(SlotId::parse(v)?),
                "pending_version" => {
                    validate_pkg_version(v)?;
                    pending_version = Some(v.to_string());
                }
                "rollback_snapshot" => {
                    if v.is_empty() || v.len() > 128 {
                        return Err(PkgError::InvalidFormat);
                    }
                    rollback_snapshot = Some(v.to_string());
                }
                "health_confirmed" => {
                    health_confirmed = Some(match v {
                        "1" => true,
                        "0" => false,
                        _ => return Err(PkgError::InvalidFormat),
                    });
                }
                "upgrade_seq" => {
                    upgrade_seq = Some(v.parse::<u64>().map_err(|_| PkgError::InvalidFormat)?);
                }
                _ => return Err(PkgError::InvalidFormat),
            }
        }

        Ok(Self {
            active_slot: active_slot.ok_or(PkgError::InvalidFormat)?,
            active_version: active_version.ok_or(PkgError::InvalidFormat)?,
            pending_slot,
            pending_version,
            rollback_snapshot,
            health_confirmed: health_confirmed.ok_or(PkgError::InvalidFormat)?,
            upgrade_seq: upgrade_seq.ok_or(PkgError::InvalidFormat)?,
        })
    }

    /// Loads `/etc/sys/slots.meta` or returns the default healthy Slot A baseline if absent.
    pub fn load_or_default<F: PkgFs>(fs: &F) -> Result<Self, PkgError> {
        match fs.read_file(SLOTS_META_PATH) {
            Ok(bytes) => Self::decode(&bytes),
            Err(PkgError::FsError) => Ok(Self::default()),
            Err(other) => Err(other),
        }
    }

    /// Persists `/etc/sys/slots.meta`, creating `/etc` and `/etc/sys` if needed.
    pub fn save<F: PkgFs>(&self, fs: &mut F) -> Result<(), PkgError> {
        fs.mkdir("/etc")?;
        fs.mkdir("/etc/sys")?;
        fs.write_file(SLOTS_META_PATH, &self.encode(), false)
    }

    /// Atomically upgrades the inactive slot from an Ed25519-signed `.rpkg` archive:
    /// 1. Verifies signature, trust, digest, and paths BEFORE touching the filesystem.
    /// 2. Persists current slot baseline & takes an O(1) `RusticFS` CoW rollback snapshot.
    /// 3. Applies package files and activates the target slot as pending health confirmation.
    /// 4. Auto-rolls back atomically if any write fails mid-upgrade.
    pub fn stage_and_activate_upgrade<F: PkgFs>(
        &mut self,
        fs: &mut F,
        pkg_mgr: &mut PkgManager,
        pkg_bytes: &[u8],
        trusted_pubkeys: &[[u8; 32]],
        tick: u64,
    ) -> Result<InstallReceipt, PkgError> {
        // Verify signature & integrity strictly before modifying any state.
        let verified = Package::decode_and_verify(pkg_bytes, trusted_pubkeys)?;

        // Ensure current healthy slot baseline exists on disk before capturing rollback snapshot.
        self.save(fs)?;

        let next_seq = self.upgrade_seq.saturating_add(1);
        let snap_name = format!("sys-slot-{}-{next_seq}-{tick}", self.active_slot.as_str());
        fs.snap_create(&snap_name)?;

        let receipt = match pkg_mgr.install_and_activate(fs, pkg_bytes, trusted_pubkeys, tick) {
            Ok(r) => r,
            Err(err) => {
                let _ = fs.snap_rollback(&snap_name);
                return Err(err);
            }
        };

        let target_slot = self.active_slot.other();
        self.active_slot = target_slot;
        self.active_version = verified.version.clone();
        self.pending_slot = Some(target_slot);
        self.pending_version = Some(verified.version);
        self.rollback_snapshot = Some(snap_name.clone());
        self.health_confirmed = false;
        self.upgrade_seq = next_seq;

        if let Err(err) = self.save(fs) {
            let _ = fs.snap_rollback(&snap_name);
            return Err(err);
        }
        Ok(receipt)
    }

    /// Marks the currently active A/B slot as healthy, clearing pending upgrade state.
    pub fn confirm_health<F: PkgFs>(&mut self, fs: &mut F) -> Result<(), PkgError> {
        self.pending_slot = None;
        self.pending_version = None;
        self.health_confirmed = true;
        self.save(fs)
    }

    /// Atomically rolls the entire `RusticFS` volume back to the pre-upgrade CoW snapshot
    /// of the previous healthy slot and reloads the restored [`SystemSlots`] metadata.
    pub fn rollback_slot<F: PkgFs>(
        &mut self,
        fs: &mut F,
        pkg_mgr: &PkgManager,
    ) -> Result<String, PkgError> {
        let snap = self
            .rollback_snapshot
            .clone()
            .ok_or(PkgError::RollbackFailed)?;
        pkg_mgr.rollback_package(fs, &snap)?;
        *self = Self::load_or_default(fs)?;
        Ok(snap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::PkgFile;
    use alloc::collections::BTreeMap;
    use alloc::vec;
    use rustic_crypto::curve25519::ed25519_public_from_seed;

    #[derive(Clone, Default)]
    struct MemPkgFs {
        files: BTreeMap<String, Vec<u8>>,
        snaps: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    }

    impl PkgFs for MemPkgFs {
        fn mkdir(&mut self, _path: &str) -> Result<(), PkgError> {
            Ok(())
        }
        fn write_file(
            &mut self,
            path: &str,
            data: &[u8],
            _executable: bool,
        ) -> Result<(), PkgError> {
            self.files.insert(path.to_string(), data.to_vec());
            Ok(())
        }
        fn read_file(&self, path: &str) -> Result<Vec<u8>, PkgError> {
            self.files.get(path).cloned().ok_or(PkgError::FsError)
        }
        fn unlink(&mut self, path: &str) -> Result<(), PkgError> {
            self.files.remove(path);
            Ok(())
        }
        fn snap_create(&mut self, name: &str) -> Result<(), PkgError> {
            self.snaps.insert(name.to_string(), self.files.clone());
            Ok(())
        }
        fn snap_rollback(&mut self, name: &str) -> Result<(), PkgError> {
            let snap = self.snaps.get(name).cloned().ok_or(PkgError::FsError)?;
            self.files = snap;
            Ok(())
        }
        fn snap_delete(&mut self, name: &str) -> Result<(), PkgError> {
            self.snaps.remove(name);
            Ok(())
        }
    }

    #[test]
    fn ab_slot_upgrade_rollback_and_health_confirm_cycle() {
        let seed = [0x17u8; 32];
        let pubkey = ed25519_public_from_seed(&seed);
        let pkg = Package::create_signed(
            &seed,
            "sys-update",
            "0.2.0",
            vec![PkgFile {
                path: String::from("/etc/sys/release.txt"),
                executable: false,
                bytes: b"RusticOS 0.2.0\n".to_vec(),
            }],
        )
        .unwrap();
        let pkg_bytes = pkg.encode();

        let mut fs = MemPkgFs::default();
        let mut mgr = PkgManager::new();
        let mut slots = SystemSlots::load_or_default(&fs).unwrap();
        assert_eq!(slots.active_slot, SlotId::A);
        assert!(slots.health_confirmed);

        // 1. Upgrade A -> B (unconfirmed until health check passes).
        slots
            .stage_and_activate_upgrade(&mut fs, &mut mgr, &pkg_bytes, &[pubkey], 100)
            .unwrap();
        assert_eq!(slots.active_slot, SlotId::B);
        assert_eq!(slots.active_version, "0.2.0");
        assert!(!slots.health_confirmed);
        assert_eq!(
            fs.read_file("/etc/sys/release.txt").unwrap(),
            b"RusticOS 0.2.0\n"
        );

        // 2. Simulate failed health check -> atomic CoW rollback back to Slot A.
        let rolled = slots.rollback_slot(&mut fs, &mgr).unwrap();
        assert_eq!(rolled, "sys-slot-A-1-100");
        assert_eq!(slots.active_slot, SlotId::A);
        assert_eq!(slots.active_version, BASELINE_VERSION);
        assert!(slots.health_confirmed);
        assert!(fs.read_file("/etc/sys/release.txt").is_err());

        // 3. Re-upgrade A -> B and confirm health.
        slots
            .stage_and_activate_upgrade(&mut fs, &mut mgr, &pkg_bytes, &[pubkey], 200)
            .unwrap();
        slots.confirm_health(&mut fs).unwrap();
        let persisted = SystemSlots::load_or_default(&fs).unwrap();
        assert_eq!(persisted.active_slot, SlotId::B);
        assert_eq!(persisted.active_version, "0.2.0");
        assert!(persisted.health_confirmed);
        assert_eq!(persisted.pending_slot, None);
    }
}
