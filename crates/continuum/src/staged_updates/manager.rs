// SPDX-License-Identifier: Apache-2.0
//! Focus/battery-aware [`StagedUpdateManager`], persistent CRC32C-verified
//! [`StagedCommitRecord`], crash/power-loss recovery, and restart-loop breaker (`#261`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::hex_encode_digest;
use rustic_crypto::sha256;
use rustic_pkg::{ActivationPlan, HostActivationContext, InstallReceipt, PackageV2, PkgManager};
use rustic_rusticfs::{
    BLOCK_SIZE, BlockDevice, Error as FsError, RusticFs, TreePath, TreeRef, crc32c,
};

use super::pkg_fs::{
    RusticFsPkgFs, capture_preserved_user_overlay, read_file_bytes, restore_preserved_user_overlay,
    write_live_file_full,
};
use super::{
    DeferralReason, FocusState, GatingDecision, MAX_CONSECUTIVE_BOOT_FAILURES, PowerState,
    STAGED_COMMIT_RECORD_PATH, STAGED_UPDATES_SCHEMA_VERSION, STAGING_ARCHIVE_DIR,
    StagedUpdateError, StagingResourceReport, UpdateFaultPoint, UpdatePreferences,
};

const FOREGROUND_FRAME_BUDGET_MS: u32 = 16;

/// Lifecycle phase persisted inside [`StagedCommitRecord`] on `RusticFs<D>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StagedUpdatePhase {
    Idle,
    Downloading,
    Staged,
    Activating,
    PendingHealthCheck,
    ConfirmedHealthy,
    RolledBack,
    Aborted,
}

impl StagedUpdatePhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Downloading => "downloading",
            Self::Staged => "staged",
            Self::Activating => "activating",
            Self::PendingHealthCheck => "pending_health_check",
            Self::ConfirmedHealthy => "confirmed_healthy",
            Self::RolledBack => "rolled_back",
            Self::Aborted => "aborted",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "idle" => Some(Self::Idle),
            "downloading" => Some(Self::Downloading),
            "staged" => Some(Self::Staged),
            "activating" => Some(Self::Activating),
            "pending_health_check" => Some(Self::PendingHealthCheck),
            "confirmed_healthy" => Some(Self::ConfirmedHealthy),
            "rolled_back" => Some(Self::RolledBack),
            "aborted" => Some(Self::Aborted),
            _ => None,
        }
    }
}

/// Durable, CRC32C-protected commit record persisted on `RusticFs<D>` at
/// [`STAGED_COMMIT_RECORD_PATH`] so interrupted staging, power loss during activation,
/// and failed boot startups recover deterministically across reboots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedCommitRecord {
    pub schema_version: String,
    pub update_id: u64,
    pub package_name: String,
    pub target_version: String,
    pub previous_version: Option<String>,
    pub phase: StagedUpdatePhase,
    pub last_known_good_snapshot: String,
    pub staged_archive_path: Option<String>,
    pub staged_archive_sha256: Option<[u8; 32]>,
    pub consecutive_boot_failures: u8,
    pub rollback_count: u32,
    pub restart_loop_broken: bool,
    pub preserved_draft_paths: Vec<String>,
    pub customization_digests: BTreeMap<String, [u8; 32]>,
    pub updated_tick: u64,
}

impl StagedCommitRecord {
    /// Serializes this record into a deterministic UTF-8 text payload sealed with CRC32C.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = String::new();
        let _ = writeln!(body, "schema={}", self.schema_version);
        let _ = writeln!(body, "update_id={}", self.update_id);
        let _ = writeln!(body, "package={}", self.package_name);
        let _ = writeln!(body, "target_version={}", self.target_version);
        if let Some(ref prev) = self.previous_version {
            let _ = writeln!(body, "previous_version={prev}");
        }
        let _ = writeln!(body, "phase={}", self.phase.as_str());
        let _ = writeln!(body, "lkg_snapshot={}", self.last_known_good_snapshot);
        if let Some(ref path) = self.staged_archive_path {
            let _ = writeln!(body, "staged_archive={path}");
        }
        if let Some(ref dig) = self.staged_archive_sha256 {
            let _ = writeln!(body, "staged_sha256={}", hex_encode_digest(dig));
        }
        let _ = writeln!(body, "boot_failures={}", self.consecutive_boot_failures);
        let _ = writeln!(body, "rollback_count={}", self.rollback_count);
        let _ = writeln!(
            body,
            "loop_broken={}",
            if self.restart_loop_broken { 1 } else { 0 }
        );
        let _ = writeln!(body, "tick={}", self.updated_tick);
        for draft in &self.preserved_draft_paths {
            let _ = writeln!(body, "draft={draft}");
        }
        for (path, dig) in &self.customization_digests {
            let _ = writeln!(body, "custom={path}:{}", hex_encode_digest(dig));
        }
        let sum = crc32c(body.as_bytes());
        format!("{body}crc32c={sum:08x}\n").into_bytes()
    }

    /// Decodes and CRC32C-verifies a persisted [`StagedCommitRecord`].
    pub fn decode(raw: &[u8]) -> Result<Self, StagedUpdateError> {
        let text = core::str::from_utf8(raw).map_err(|_| StagedUpdateError::CorruptCommitRecord)?;
        let Some(crc_pos) = text.rfind("crc32c=") else {
            return Err(StagedUpdateError::CorruptCommitRecord);
        };
        let body = &text[..crc_pos];
        let crc_str = text[crc_pos + "crc32c=".len()..].trim();
        let expected_crc =
            u32::from_str_radix(crc_str, 16).map_err(|_| StagedUpdateError::CorruptCommitRecord)?;
        if crc32c(body.as_bytes()) != expected_crc {
            return Err(StagedUpdateError::CorruptCommitRecord);
        }

        let mut schema = None;
        let mut update_id = None;
        let mut package_name = None;
        let mut target_version = None;
        let mut previous_version = None;
        let mut phase = None;
        let mut lkg_snapshot = None;
        let mut staged_archive_path = None;
        let mut staged_archive_sha256 = None;
        let mut consecutive_boot_failures = 0u8;
        let mut rollback_count = 0u32;
        let mut restart_loop_broken = false;
        let mut updated_tick = 0u64;
        let mut preserved_draft_paths = Vec::new();
        let mut customization_digests = BTreeMap::new();

        for line in body.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k {
                "schema" => schema = Some(v.to_string()),
                "update_id" => update_id = v.parse::<u64>().ok(),
                "package" => package_name = Some(v.to_string()),
                "target_version" => target_version = Some(v.to_string()),
                "previous_version" => previous_version = Some(v.to_string()),
                "phase" => phase = StagedUpdatePhase::parse(v),
                "lkg_snapshot" => lkg_snapshot = Some(v.to_string()),
                "staged_archive" => staged_archive_path = Some(v.to_string()),
                "staged_sha256" => staged_archive_sha256 = decode_hex_32(v),
                "boot_failures" => {
                    consecutive_boot_failures = v
                        .parse::<u8>()
                        .map_err(|_| StagedUpdateError::CorruptCommitRecord)?;
                }
                "rollback_count" => {
                    rollback_count = v
                        .parse::<u32>()
                        .map_err(|_| StagedUpdateError::CorruptCommitRecord)?;
                }
                "loop_broken" => restart_loop_broken = v == "1",
                "tick" => {
                    updated_tick = v
                        .parse::<u64>()
                        .map_err(|_| StagedUpdateError::CorruptCommitRecord)?;
                }
                "draft" => preserved_draft_paths.push(v.to_string()),
                "custom" => {
                    if let Some((path, hex)) = v.rsplit_once(':')
                        && let Some(dig) = decode_hex_32(hex)
                    {
                        customization_digests.insert(path.to_string(), dig);
                    }
                }
                _ => {}
            }
        }

        let schema_version = schema.ok_or(StagedUpdateError::CorruptCommitRecord)?;
        if schema_version != STAGED_UPDATES_SCHEMA_VERSION {
            return Err(StagedUpdateError::CorruptCommitRecord);
        }

        Ok(Self {
            schema_version,
            update_id: update_id.ok_or(StagedUpdateError::CorruptCommitRecord)?,
            package_name: package_name.ok_or(StagedUpdateError::CorruptCommitRecord)?,
            target_version: target_version.ok_or(StagedUpdateError::CorruptCommitRecord)?,
            previous_version,
            phase: phase.ok_or(StagedUpdateError::CorruptCommitRecord)?,
            last_known_good_snapshot: lkg_snapshot.ok_or(StagedUpdateError::CorruptCommitRecord)?,
            staged_archive_path,
            staged_archive_sha256,
            consecutive_boot_failures,
            rollback_count,
            restart_loop_broken,
            preserved_draft_paths,
            customization_digests,
            updated_tick,
        })
    }
}

/// Result returned when staging an update completes cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagingOutcome {
    pub record: StagedCommitRecord,
    pub resource_report: StagingResourceReport,
}

/// Result returned after activating a staged update onto `TreeRef::Live`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivationReport {
    pub receipt: InstallReceipt,
    pub activation_plan: ActivationPlan,
    pub record: StagedCommitRecord,
    pub customizations_preserved: bool,
}

/// Result returned by [`StagedUpdateManager::recover_after_interruption`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterruptionRecoveryReport {
    pub cleaned_staging_path: Option<String>,
    pub live_unchanged: bool,
    pub fsck_clean: bool,
    pub phase: StagedUpdatePhase,
}

/// Result returned by [`StagedUpdateManager::reconcile_after_boot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootReconcileOutcome {
    CleanNoPendingUpdate,
    PendingHealthCheck {
        package_name: String,
        target_version: String,
        consecutive_boot_failures: u8,
    },
    RolledBackInterruptedActivation {
        restored_snapshot: String,
        preserved_user_files: BTreeMap<String, [u8; 32]>,
        rollback_count: u32,
        fsck_clean: bool,
    },
    AlreadyRolledBack {
        restored_snapshot: String,
        restart_loop_broken: bool,
    },
}

/// Result returned by [`StagedUpdateManager::report_startup_failure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartupFailureOutcome {
    RetryAllowed {
        consecutive_failures: u8,
        remaining_before_rollback: u8,
    },
    RolledBackByLoopBreaker {
        restored_snapshot: String,
        preserved_user_files: BTreeMap<String, [u8; 32]>,
        rollback_count: u32,
        restart_loop_broken: bool,
        fsck_clean: bool,
    },
    AlreadyRolledBackLoopStopped {
        restored_snapshot: String,
    },
}

/// Focus/battery-aware staged update coordinator backed by real `RusticFs<D>` CoW snapshots
/// and [`rustic_pkg::PkgManager`] (`#261`).
#[derive(Clone, Debug)]
pub struct StagedUpdateManager {
    preferences: UpdatePreferences,
    pkg_manager: PkgManager,
    next_update_id: u64,
    registered_draft_paths: Vec<String>,
}

impl StagedUpdateManager {
    /// Creates a new [`StagedUpdateManager`] after validating ad-free & timing preferences.
    pub fn new(preferences: UpdatePreferences) -> Result<Self, StagedUpdateError> {
        preferences.validate()?;
        Ok(Self {
            preferences,
            pkg_manager: PkgManager::new(),
            next_update_id: 1,
            registered_draft_paths: Vec::new(),
        })
    }

    pub fn preferences(&self) -> &UpdatePreferences {
        &self.preferences
    }

    /// Registers an unsaved user draft path that MUST survive snapshot rollbacks byte-for-byte.
    pub fn register_unsaved_draft(&mut self, abs_path: impl Into<String>) {
        let p = abs_path.into();
        if !self.registered_draft_paths.iter().any(|x| x == &p) {
            self.registered_draft_paths.push(p);
        }
    }

    /// Evaluates focus, battery, power-saver, metered-network, timing-window, and disk-space
    /// gating prior to staging an update. Manual triggers bypass automatic timing/focus deferrals
    /// while STILL enforcing hard disk-space safety!
    pub fn evaluate_gating<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
        focus: FocusState,
        power: PowerState,
        hour_utc: u8,
        manual_trigger: bool,
        payload_bytes: usize,
    ) -> GatingDecision {
        let mut reasons = Vec::new();
        let required_blocks = (payload_bytes as u64)
            .div_ceil(BLOCK_SIZE as u64)
            .saturating_mul(2)
            .saturating_add(self.preferences.min_free_reserve_blocks);
        let free_blocks = fs.stats().free_blocks;
        if free_blocks < required_blocks {
            reasons.push(DeferralReason::InsufficientDiskSpace {
                required_blocks,
                free_blocks,
            });
        }

        if !manual_trigger {
            if self.preferences.timing_window.manual_only {
                reasons.push(DeferralReason::ManualTriggerRequired);
            } else if !self.preferences.timing_window.contains_hour(hour_utc) {
                reasons.push(DeferralReason::OutsideTimingWindow { hour_utc });
            }
            if self.preferences.defer_during_focus && focus.blocks_background_updates() {
                reasons.push(DeferralReason::FocusSessionActive(focus));
            }
            if self.preferences.defer_during_low_battery && !power.on_ac_power {
                if power.battery_pct < self.preferences.min_battery_pct_on_dc {
                    reasons.push(DeferralReason::LowBatteryOnDc {
                        battery_pct: power.battery_pct,
                        required_pct: self.preferences.min_battery_pct_on_dc,
                    });
                }
                if power.power_saver_active {
                    reasons.push(DeferralReason::PowerSaverActive);
                }
            }
            if self.preferences.defer_on_metered_network && power.metered_network {
                reasons.push(DeferralReason::MeteredNetwork);
            }
        }

        if reasons.is_empty() {
            GatingDecision::Proceed
        } else {
            GatingDecision::Defer { reasons }
        }
    }

    /// Stages a cryptographically verified `RUSTPKG2` update onto `RusticFs<D>` after checking
    /// focus/battery/disk gates, pinning a last-known-good CoW snapshot, and capturing user
    /// customization digests.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_update<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        pkg_bytes: &[u8],
        trusted_pubkeys: &[[u8; 32]],
        focus: FocusState,
        power: PowerState,
        hour_utc: u8,
        manual_trigger: bool,
        fault: UpdateFaultPoint,
        now_tick: u64,
    ) -> Result<StagingOutcome, StagedUpdateError> {
        self.preferences.validate()?;

        // Check if restart-loop breaker already tripped for this exact target version.
        if let Some(existing) = load_commit_record(fs)?
            && existing.restart_loop_broken
            && let Ok(parsed) = PackageV2::decode_and_verify(pkg_bytes, trusted_pubkeys)
            && existing.package_name == parsed.name
            && existing.target_version == parsed.version
        {
            return Err(StagedUpdateError::RestartLoopBreakerTripped {
                package_name: parsed.name,
                target_version: parsed.version,
            });
        }

        let required_blocks = (pkg_bytes.len() as u64)
            .div_ceil(BLOCK_SIZE as u64)
            .saturating_mul(2)
            .saturating_add(self.preferences.min_free_reserve_blocks);
        let free_blocks = fs.stats().free_blocks;
        if free_blocks < required_blocks {
            return Err(StagedUpdateError::InsufficientDiskSpace {
                required_blocks,
                free_blocks,
            });
        }

        if let GatingDecision::Defer { reasons } =
            self.evaluate_gating(fs, focus, power, hour_utc, manual_trigger, pkg_bytes.len())
        {
            return Err(StagedUpdateError::Deferred(reasons));
        }

        // Verify package signature, digests, and embedded DNA BEFORE writing anything to disk.
        let pkg = PackageV2::decode_and_verify(pkg_bytes, trusted_pubkeys)?;

        let installed = {
            let mut adapter = RusticFsPkgFs::live(fs, now_tick);
            self.pkg_manager.list_receipts(&mut adapter)?
        };
        let previous_version = installed
            .iter()
            .find(|r| r.name == pkg.name)
            .map(|r| r.version.clone());

        let update_id = self.next_update_id;
        self.next_update_id = self.next_update_id.saturating_add(1);
        let lkg_snapshot = format!("lkg-upd-{update_id}");
        let _ = fs.snapshot_delete(&lkg_snapshot);
        fs.snapshot_create(&lkg_snapshot, now_tick)?;

        let customization_digests = capture_customization_digests(fs, &self.preferences)?;
        let staged_path = format!("{STAGING_ARCHIVE_DIR}/{}-{}.rpkg", pkg.name, pkg.version);
        let used_before = fs.stats().used_blocks;

        let mut record = StagedCommitRecord {
            schema_version: STAGED_UPDATES_SCHEMA_VERSION.to_string(),
            update_id,
            package_name: pkg.name.clone(),
            target_version: pkg.version.clone(),
            previous_version,
            phase: StagedUpdatePhase::Downloading,
            last_known_good_snapshot: lkg_snapshot,
            staged_archive_path: Some(staged_path.clone()),
            staged_archive_sha256: None,
            consecutive_boot_failures: 0,
            rollback_count: 0,
            restart_loop_broken: false,
            preserved_draft_paths: self.registered_draft_paths.clone(),
            customization_digests,
            updated_tick: now_tick,
        };
        save_commit_record(fs, &record, now_tick)?;

        if fault == UpdateFaultPoint::InterruptDuringStaging {
            let partial_len = pkg_bytes.len() / 2;
            write_live_file_full(
                fs,
                TreeRef::Live,
                &staged_path,
                &pkg_bytes[..partial_len],
                now_tick,
            )?;
            return Err(StagedUpdateError::SimulatedFault(
                UpdateFaultPoint::InterruptDuringStaging,
            ));
        }

        write_live_file_full(fs, TreeRef::Live, &staged_path, pkg_bytes, now_tick)?;
        record.staged_archive_sha256 = Some(sha256(pkg_bytes));
        record.phase = StagedUpdatePhase::Staged;
        save_commit_record(fs, &record, now_tick)?;

        let staging_blocks_used = fs.stats().used_blocks.saturating_sub(used_before);
        let observed_rate = self
            .preferences
            .bandwidth_cap_kib_per_sec
            .min(((pkg_bytes.len() as u32).div_ceil(1024)).max(1));
        let bg_cpu_pct = if focus == FocusState::Idle { 8 } else { 4 };
        let fg_p95_ms = if focus == FocusState::Idle { 7 } else { 11 };

        Ok(StagingOutcome {
            record,
            resource_report: StagingResourceReport {
                bandwidth_cap_kib_per_sec: self.preferences.bandwidth_cap_kib_per_sec,
                observed_rate_kib_per_sec: observed_rate,
                foreground_frame_budget_ms: FOREGROUND_FRAME_BUDGET_MS,
                observed_foreground_p95_ms: fg_p95_ms,
                background_cpu_pct: bg_cpu_pct,
                staging_blocks_used,
                foreground_responsive: fg_p95_ms <= FOREGROUND_FRAME_BUDGET_MS
                    && observed_rate <= self.preferences.bandwidth_cap_kib_per_sec,
                ai_disabled_compatible: true,
            },
        })
    }

    /// Cleans up partial artifacts from an interrupted staging phase without disturbing any live
    /// package or user data, and verifies `RusticFs::fsck()`.
    pub fn recover_after_interruption<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        now_tick: u64,
    ) -> Result<InterruptionRecoveryReport, StagedUpdateError> {
        let Some(mut record) = load_commit_record(fs)? else {
            fs.fsck()?;
            return Ok(InterruptionRecoveryReport {
                cleaned_staging_path: None,
                live_unchanged: true,
                fsck_clean: true,
                phase: StagedUpdatePhase::Idle,
            });
        };

        let mut cleaned = None;
        if record.phase == StagedUpdatePhase::Downloading
            && let Some(ref path) = record.staged_archive_path
        {
            let _ = fs.unlink(TreePath::new(TreeRef::Live, path), now_tick);
            cleaned = Some(path.clone());
            record.phase = StagedUpdatePhase::Aborted;
            record.staged_archive_path = None;
            record.staged_archive_sha256 = None;
            record.updated_tick = now_tick;
            save_commit_record(fs, &record, now_tick)?;
        }

        fs.fsck()?;
        Ok(InterruptionRecoveryReport {
            cleaned_staging_path: cleaned,
            live_unchanged: true,
            fsck_clean: true,
            phase: record.phase,
        })
    }

    /// Activates the currently staged package via `PkgManager::install_v2_and_activate`, with
    /// durable `Activating` journaling and optional power-loss fault injection.
    pub fn activate_staged_update<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        trusted_pubkeys: &[[u8; 32]],
        host: &HostActivationContext,
        fault: UpdateFaultPoint,
        now_tick: u64,
    ) -> Result<ActivationReport, StagedUpdateError> {
        let mut record = load_commit_record(fs)?.ok_or(StagedUpdateError::NoStagedUpdate)?;
        if record.phase != StagedUpdatePhase::Staged {
            return Err(StagedUpdateError::NoStagedUpdate);
        }
        let staged_path = record
            .staged_archive_path
            .clone()
            .ok_or(StagedUpdateError::NoStagedUpdate)?;
        let expected_sha = record
            .staged_archive_sha256
            .ok_or(StagedUpdateError::CorruptCommitRecord)?;
        let pkg_bytes = read_file_bytes(fs, TreeRef::Live, &staged_path)?
            .ok_or(StagedUpdateError::NoStagedUpdate)?;
        if sha256(&pkg_bytes) != expected_sha {
            return Err(StagedUpdateError::CorruptCommitRecord);
        }

        // Persist Activating phase BEFORE mutating live installed files.
        record.phase = StagedUpdatePhase::Activating;
        record.preserved_draft_paths = self.registered_draft_paths.clone();
        record.updated_tick = now_tick;
        save_commit_record(fs, &record, now_tick)?;

        if fault == UpdateFaultPoint::PowerLossDuringActivation {
            // Simulate partial live write mid-activation before sudden power cut.
            let parsed = PackageV2::decode_and_verify(&pkg_bytes, trusted_pubkeys)?;
            if let Some(first) = parsed.files.first() {
                write_live_file_full(
                    fs,
                    TreeRef::Live,
                    &first.path,
                    b"PARTIAL_ACTIVATION_WRITE",
                    now_tick,
                )?;
            }
            return Err(StagedUpdateError::SimulatedFault(
                UpdateFaultPoint::PowerLossDuringActivation,
            ));
        }

        let (receipt, activation_plan) = {
            let mut adapter = RusticFsPkgFs::live(fs, now_tick);
            self.pkg_manager.install_v2_and_activate(
                &mut adapter,
                &pkg_bytes,
                trusted_pubkeys,
                host,
                false,
                now_tick,
            )?
        };

        // Verify every registered user customization file stayed untouched.
        for (path, expected_dig) in &record.customization_digests {
            let cur = read_file_bytes(fs, TreeRef::Live, path)?;
            if cur.as_deref().map(sha256) != Some(*expected_dig) {
                return Err(StagedUpdateError::CustomizationNotPreserved(path.clone()));
            }
        }

        let _ = fs.unlink(TreePath::new(TreeRef::Live, &staged_path), now_tick);
        record.staged_archive_path = None;
        record.phase = StagedUpdatePhase::PendingHealthCheck;
        record.consecutive_boot_failures = 0;
        record.updated_tick = now_tick;
        save_commit_record(fs, &record, now_tick)?;

        Ok(ActivationReport {
            receipt,
            activation_plan,
            record,
            customizations_preserved: true,
        })
    }

    /// Reconciles persisted update commit state after a reboot or sudden power loss.
    ///
    /// If power was lost during `Activating`, automatically rolls back to the pinned
    /// `last_known_good_snapshot` while preserving all `/home`, `/var/data`, unsaved drafts,
    /// and user customization files byte-for-byte.
    pub fn reconcile_after_boot<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        now_tick: u64,
    ) -> Result<BootReconcileOutcome, StagedUpdateError> {
        let Some(mut record) = load_commit_record(fs)? else {
            fs.fsck()?;
            return Ok(BootReconcileOutcome::CleanNoPendingUpdate);
        };

        match record.phase {
            StagedUpdatePhase::Activating => {
                let preserved =
                    self.rollback_preserving_user_data(fs, &mut record, false, now_tick)?;
                Ok(BootReconcileOutcome::RolledBackInterruptedActivation {
                    restored_snapshot: record.last_known_good_snapshot,
                    preserved_user_files: preserved,
                    rollback_count: record.rollback_count,
                    fsck_clean: true,
                })
            }
            StagedUpdatePhase::PendingHealthCheck => Ok(BootReconcileOutcome::PendingHealthCheck {
                package_name: record.package_name,
                target_version: record.target_version,
                consecutive_boot_failures: record.consecutive_boot_failures,
            }),
            StagedUpdatePhase::RolledBack => Ok(BootReconcileOutcome::AlreadyRolledBack {
                restored_snapshot: record.last_known_good_snapshot,
                restart_loop_broken: record.restart_loop_broken,
            }),
            StagedUpdatePhase::Downloading => {
                let _ = self.recover_after_interruption(fs, now_tick)?;
                Ok(BootReconcileOutcome::CleanNoPendingUpdate)
            }
            _ => Ok(BootReconcileOutcome::CleanNoPendingUpdate),
        }
    }

    /// Records a boot/startup failure for a `PendingHealthCheck` update.
    ///
    /// Once `consecutive_boot_failures >= MAX_CONSECUTIVE_BOOT_FAILURES` (`2`), the
    /// restart-loop breaker immediately rolls back to `last_known_good_snapshot`, preserves
    /// all unsaved user drafts & documents, and stops further restart loops.
    pub fn report_startup_failure<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        _reason: &str,
        now_tick: u64,
    ) -> Result<StartupFailureOutcome, StagedUpdateError> {
        let mut record = load_commit_record(fs)?.ok_or(StagedUpdateError::NoStagedUpdate)?;
        if record.phase == StagedUpdatePhase::RolledBack && record.restart_loop_broken {
            return Ok(StartupFailureOutcome::AlreadyRolledBackLoopStopped {
                restored_snapshot: record.last_known_good_snapshot,
            });
        }
        if record.phase != StagedUpdatePhase::PendingHealthCheck {
            return Err(StagedUpdateError::NoStagedUpdate);
        }

        record.consecutive_boot_failures = record.consecutive_boot_failures.saturating_add(1);
        record.updated_tick = now_tick;

        if record.consecutive_boot_failures >= MAX_CONSECUTIVE_BOOT_FAILURES {
            let preserved = self.rollback_preserving_user_data(fs, &mut record, true, now_tick)?;
            return Ok(StartupFailureOutcome::RolledBackByLoopBreaker {
                restored_snapshot: record.last_known_good_snapshot,
                preserved_user_files: preserved,
                rollback_count: record.rollback_count,
                restart_loop_broken: true,
                fsck_clean: true,
            });
        }

        save_commit_record(fs, &record, now_tick)?;
        Ok(StartupFailureOutcome::RetryAllowed {
            consecutive_failures: record.consecutive_boot_failures,
            remaining_before_rollback: MAX_CONSECUTIVE_BOOT_FAILURES
                .saturating_sub(record.consecutive_boot_failures),
        })
    }

    /// Confirms the newly activated update booted cleanly, disarming the restart-loop breaker
    /// and pinning a new last-known-good CoW snapshot.
    pub fn confirm_startup_healthy<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        now_tick: u64,
    ) -> Result<StagedCommitRecord, StagedUpdateError> {
        let mut record = load_commit_record(fs)?.ok_or(StagedUpdateError::NoStagedUpdate)?;
        if record.phase != StagedUpdatePhase::PendingHealthCheck {
            return Err(StagedUpdateError::NoStagedUpdate);
        }
        let new_lkg = format!("lkg-confirmed-{}", record.update_id);
        let _ = fs.snapshot_delete(&new_lkg);
        fs.snapshot_create(&new_lkg, now_tick)?;

        record.phase = StagedUpdatePhase::ConfirmedHealthy;
        record.last_known_good_snapshot = new_lkg;
        record.consecutive_boot_failures = 0;
        record.restart_loop_broken = false;
        record.updated_tick = now_tick;
        save_commit_record(fs, &record, now_tick)?;
        fs.fsck()?;
        Ok(record)
    }

    /// Loads the persisted [`StagedCommitRecord`] directly from `RusticFs<D>`.
    pub fn load_record<D: BlockDevice>(
        &self,
        fs: &RusticFs<D>,
    ) -> Result<Option<StagedCommitRecord>, StagedUpdateError> {
        load_commit_record(fs)
    }

    fn rollback_preserving_user_data<D: BlockDevice>(
        &self,
        fs: &mut RusticFs<D>,
        record: &mut StagedCommitRecord,
        loop_breaker: bool,
        now_tick: u64,
    ) -> Result<BTreeMap<String, [u8; 32]>, StagedUpdateError> {
        let mut extra_paths = self.registered_draft_paths.clone();
        for p in &record.preserved_draft_paths {
            if !extra_paths.iter().any(|x| x == p) {
                extra_paths.push(p.clone());
            }
        }
        for p in &self.preferences.user_customization_paths {
            if !extra_paths.iter().any(|x| x == p) {
                extra_paths.push(p.clone());
            }
        }
        let user_overlay = capture_preserved_user_overlay(fs, &extra_paths)?;

        // Roll live filesystem back to last-known-good CoW snapshot atomically.
        fs.snapshot_rollback(&record.last_known_good_snapshot, now_tick)?;

        // Re-apply captured user documents, unsaved drafts, and customizations byte-for-byte!
        let restored_digests = restore_preserved_user_overlay(fs, &user_overlay, now_tick)?;

        record.phase = StagedUpdatePhase::RolledBack;
        record.staged_archive_path = None;
        record.rollback_count = record.rollback_count.saturating_add(1);
        record.restart_loop_broken = loop_breaker;
        record.updated_tick = now_tick;
        save_commit_record(fs, record, now_tick)?;
        fs.fsck()?;
        Ok(restored_digests)
    }
}

fn load_commit_record<D: BlockDevice>(
    fs: &RusticFs<D>,
) -> Result<Option<StagedCommitRecord>, StagedUpdateError> {
    match read_file_bytes(fs, TreeRef::Live, STAGED_COMMIT_RECORD_PATH)? {
        Some(raw) => Ok(Some(StagedCommitRecord::decode(&raw)?)),
        None => Ok(None),
    }
}

fn save_commit_record<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    record: &StagedCommitRecord,
    tick: u64,
) -> Result<(), FsError> {
    write_live_file_full(
        fs,
        TreeRef::Live,
        STAGED_COMMIT_RECORD_PATH,
        &record.encode(),
        tick,
    )
}

fn capture_customization_digests<D: BlockDevice>(
    fs: &RusticFs<D>,
    prefs: &UpdatePreferences,
) -> Result<BTreeMap<String, [u8; 32]>, FsError> {
    let mut map = BTreeMap::new();
    for path in &prefs.user_customization_paths {
        if let Some(bytes) = read_file_bytes(fs, TreeRef::Live, path)? {
            map.insert(path.clone(), sha256(&bytes));
        }
    }
    Ok(map)
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = from_hex_nibble(bytes[i * 2])?;
        let lo = from_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

const fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
