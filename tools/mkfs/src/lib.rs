// SPDX-License-Identifier: Apache-2.0
//! Host image provisioning, inspection, and verification library for `RusticFS`.

#![forbid(unsafe_code)]

pub mod cli;
pub mod device;
pub mod error;
pub mod ops;

pub use device::FileBlockDevice;
pub use error::MkfsError;
pub use ops::{
    PkgFileSpec, PkgKeygenReport, PkgSignReport, PopulateReport, cat_file, cat_file_in_branch,
    create_snapshot, format_image, fsck_image, generate_pkg_keypair, inspect_image, list_branches,
    parse_seed_hex, populate_image, sign_package, write_pubkey,
};
