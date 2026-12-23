// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` Ed25519-signed atomic package format and CoW snapshot
//! package manager for RusticOS.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod boot_ab;
pub mod error;
pub mod format;
pub mod manager;
pub mod repo;
pub mod slots;

pub use boot_ab::{BOOT_AB_MAGIC, BOOT_AB_META_PATH, BootSlotMeta, DEFAULT_MAX_BOOT_ATTEMPTS};

pub use error::PkgError;
pub use format::{
    MAGIC, MAX_FILE_BYTES, MAX_FILES, MAX_NAME_LEN, MAX_PATH_LEN, MAX_VERSION_LEN, Package,
    PkgFile, VERSION, validate_pkg_name, validate_pkg_path, validate_pkg_version,
};
pub use manager::{InstallReceipt, PkgFs, PkgManager, RECEIPT_DIR};
pub use repo::{MAX_REPO_ENTRIES, REPO_MAGIC, RepoEntry, RepoIndex};
pub use slots::{BASELINE_VERSION, SLOTS_META_PATH, SlotId, SystemSlots};
