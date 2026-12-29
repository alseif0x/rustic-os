// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RusticOS Continuum causal recovery and Multiverse engine:
//! - Conservative revision-indexed Impact Graph & bounded `RecoveryPlan` (`#354`)
//! - Allowlisted zero-egress CoW What-If Replay over `RusticFS` branches (`#355`)
//! - Exact-approval atomic 3-way Promotion with crash recovery & `fsck` verification (`#356`)
//! - Isolated multi-branch Multiverse trials & selective side-by-side merge (`#302`)
//! - Unified `TrialSession` CoW Change Preview engine (`#257`)
//! - Focus/Battery-Aware Staged Updates & Clean Uninstall Accounting (`#261`)
//! - Disposable Ghost Apps (`#270`)
//!
//! Zero kernel changes, zero `RusticFS` on-disk format changes (`ADR-0005`),
//! zero coarse tiers (`ADR-0002`), and zero AI/LLM dependencies (100% offline & Clean Edition safe).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod adaptive_core;
pub mod currency_ledger;
pub mod data_ownership;
pub mod digital_twin;
pub mod fixture5;
pub mod ghost_apps;
pub mod impact;
pub mod live_evolution;
pub mod migration_doctor;
pub mod migration_passport;
pub mod multiverse;
pub mod objective_ui;
pub mod optimization_labs;
pub mod portability;
pub mod promotion;
pub mod repair;
pub mod replay;
pub mod rescue;
pub mod resource_exchange;
pub mod resource_pressure;
pub mod staged_updates;
pub mod supervision;
pub mod task_resume;
pub mod trial;
pub mod volume_crypto;
