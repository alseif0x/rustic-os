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
    PopulateReport, cat_file, create_snapshot, format_image, fsck_image, inspect_image,
    populate_image,
};
