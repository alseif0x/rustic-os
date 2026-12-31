// SPDX-License-Identifier: Apache-2.0
//! Pure physical ownership and page policy; no CPU instructions or pointer access.
mod frames;
pub mod kheap;
mod page;
pub mod vmo;

pub use frames::{FrameAllocator, FrameError};
pub use page::{
    PAGE_SIZE, PagePermissions, VirtualPage, canonical, insert_coalesced_page_range,
    page_ranges_contain,
};
