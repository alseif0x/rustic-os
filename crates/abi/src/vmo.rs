// SPDX-License-Identifier: Apache-2.0
//! Virtual Memory Object (VMO) capability extension 1.
//!
//! VMOs represent reference-counted collections of zeroed 4 KiB physical frames
//! addressed through owner-bound capability handles. Handles may be mapped into
//! the caller's VMO window and shared with an IPC channel peer with attenuated
//! rights. Errors reuse [`crate::runtime::Error`].
//!
//! | RAX | Name | RDI | RSI | RDX | Result |
//! | --- | --- | --- | --- | --- | --- |
//! | 24 | [`CREATE`] | Pages (`1..=1024`) | 0 | 0 | `vmo_handle` |
//! | 25 | [`MAP`] | `vmo_handle` | Hint address or 0 | Flags (`MAP_READ`/`MAP_WRITE`) | Mapped VA |
//! | 26 | [`UNMAP`] | Base address | 0 | 0 | 0 |
//! | 27 | [`SHARE`] | `vmo_handle` | `ipc_channel_handle` | Attenuated rights | Peer `vmo_handle` |
//! | 28 | [`CLOSE`] | `vmo_handle` | 0 | 0 | 0 |
//! | 29 | [`INFO`] | `vmo_handle` | 0 | 0 | Page count |

pub use crate::runtime::Error;

/// Extension version of the VMO contract.
pub const VERSION: u32 = 1;

pub const CREATE: u64 = 24;
pub const MAP: u64 = 25;
pub const UNMAP: u64 = 26;
pub const SHARE: u64 = 27;
pub const CLOSE: u64 = 28;
pub const INFO: u64 = 29;

/// Size of one VMO page in bytes.
pub const PAGE_SIZE: u64 = 4096;
/// Maximum number of 4 KiB pages in a single VMO (4 MiB).
pub const MAX_PAGES: u64 = 1024;

/// Capability right to read VMO contents or metadata.
pub const RIGHT_READ: u8 = 1;
/// Capability right to create writable mappings of the VMO.
pub const RIGHT_WRITE: u8 = 2;
/// Capability right to map the VMO into an address space.
pub const RIGHT_MAP: u8 = 4;
/// Capability right to share attenuated handles over an IPC channel.
pub const RIGHT_TRANSFER: u8 = 8;
/// Full set of VMO capability rights granted to the creator.
pub const RIGHT_ALL: u8 = RIGHT_READ | RIGHT_WRITE | RIGHT_MAP | RIGHT_TRANSFER;

/// Read-only mapping flag for [`MAP`]; mappings are never executable.
pub const MAP_READ: u64 = 0;
/// Read-write mapping flag for [`MAP`]; requires [`RIGHT_WRITE`].
pub const MAP_WRITE: u64 = 1;

/// Valid VMO page counts are non-zero and bounded by [`MAX_PAGES`].
pub const fn pages_valid(pages: u64) -> bool {
    pages >= 1 && pages <= MAX_PAGES
}

/// Only [`MAP_READ`] and [`MAP_WRITE`] are accepted as [`MAP`] flags.
pub const fn map_flags_valid(flags: u64) -> bool {
    flags & !MAP_WRITE == 0
}

/// Non-empty subset of [`RIGHT_ALL`], passed in a register word to [`SHARE`].
pub const fn rights_valid(rights: u64) -> bool {
    rights != 0 && rights & !(RIGHT_ALL as u64) == 0
}
