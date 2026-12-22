// SPDX-License-Identifier: Apache-2.0
//! Safe guest Virtual Memory Object (VMO) handles and virtual mappings.
//!
//! Pure ABI constants and error types are available on every target; the
//! syscall-backed `Vmo` and `VmoMapping` types exist on the guest target.

pub use rustic_abi::runtime::Error;
pub use rustic_abi::vmo::{
    MAP_READ, MAP_WRITE, MAX_PAGES, PAGE_SIZE, RIGHT_ALL, RIGHT_MAP, RIGHT_READ, RIGHT_TRANSFER,
    RIGHT_WRITE,
};

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::{arch, ipc::Endpoint};
    use core::ptr::NonNull;
    use rustic_abi::vmo as abi;

    /// An owned local capability handle for a kernel Virtual Memory Object.
    ///
    /// Dropping a [`Vmo`] closes only this handle; any active [`VmoMapping`]s
    /// and handles held by peers keep the underlying physical frames alive.
    pub struct Vmo {
        handle: Option<u64>,
    }

    impl Vmo {
        /// Allocates a new zeroed VMO of `pages` 4 KiB pages (`1..=MAX_PAGES`).
        pub fn create(pages: u64) -> Result<Self, Error> {
            // SAFETY: VMO_CREATE passes only integer arguments; no pointer crosses the call.
            let handle = Error::decode(unsafe { arch::call(abi::CREATE, pages, 0, 0) })?;
            if handle == 0 {
                return Err(Error::Protocol);
            }
            Ok(Self {
                handle: Some(handle),
            })
        }

        /// Wraps a VMO handle token previously shared into this process (e.g. over IPC).
        pub fn from_handle(handle: u64) -> Self {
            Self {
                handle: Some(handle),
            }
        }

        /// Returns the raw local capability handle token.
        pub fn handle(&self) -> u64 {
            self.handle.unwrap_or(0)
        }

        /// Queries the VMO's size in 4 KiB pages from the kernel.
        pub fn pages(&self) -> Result<u64, Error> {
            let handle = self.handle.ok_or(Error::NotFound)?;
            // SAFETY: VMO_INFO passes only an integer handle; no pointer crosses the call.
            let pages = Error::decode(unsafe { arch::call(abi::INFO, handle, 0, 0) })?;
            if !abi::pages_valid(pages) {
                return Err(Error::Protocol);
            }
            Ok(pages)
        }

        /// Shares this VMO with the peer of `ipc_channel` under attenuated `rights`,
        /// returning the peer's new handle token to pass over IPC.
        pub fn share(&self, ipc_channel: &Endpoint, rights: u8) -> Result<u64, Error> {
            let handle = self.handle.ok_or(Error::NotFound)?;
            // SAFETY: VMO_SHARE passes integer tokens and rights bits only.
            let peer_handle = Error::decode(unsafe {
                arch::call(abi::SHARE, handle, ipc_channel.token(), u64::from(rights))
            })?;
            if peer_handle == 0 {
                return Err(Error::Protocol);
            }
            Ok(peer_handle)
        }

        /// Maps the entire VMO at a kernel-chosen non-overlapping address inside
        /// the process's VMO window.
        pub fn map(&self, writable: bool) -> Result<VmoMapping, Error> {
            self.map_inner(0, writable)
        }

        /// Maps the entire VMO at an explicit page-aligned address `hint`.
        pub fn map_at(&self, hint: u64, writable: bool) -> Result<VmoMapping, Error> {
            if hint == 0 {
                return Err(Error::Address);
            }
            self.map_inner(hint, writable)
        }

        fn map_inner(&self, hint: u64, writable: bool) -> Result<VmoMapping, Error> {
            let handle = self.handle.ok_or(Error::NotFound)?;
            let pages = self.pages()?;
            let len = pages
                .checked_mul(abi::PAGE_SIZE)
                .and_then(|bytes| usize::try_from(bytes).ok())
                .ok_or(Error::Size)?;
            let flags = if writable {
                abi::MAP_WRITE
            } else {
                abi::MAP_READ
            };
            // SAFETY: VMO_MAP passes integer arguments only; no pointer crosses the call.
            let base = Error::decode(unsafe { arch::call(abi::MAP, handle, hint, flags) })?;
            if base == 0 || !base.is_multiple_of(abi::PAGE_SIZE) || (hint != 0 && base != hint) {
                return Err(Error::Protocol);
            }
            let address = usize::try_from(base).map_err(|_| Error::Address)?;
            let ptr = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(address))
                .ok_or(Error::Address)?;
            Ok(VmoMapping {
                base: Some(base),
                ptr,
                len,
                writable,
            })
        }

        /// Explicitly closes the VMO handle, reporting any kernel error.
        pub fn close(mut self) -> Result<(), Error> {
            let Some(handle) = self.handle.take() else {
                return Ok(());
            };
            // SAFETY: VMO_CLOSE passes only an integer handle.
            if Error::decode(unsafe { arch::call(abi::CLOSE, handle, 0, 0) })? != 0 {
                return Err(Error::Protocol);
            }
            Ok(())
        }
    }

    impl Drop for Vmo {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                // SAFETY: VMO_CLOSE passes only an integer handle.
                let _ = unsafe { arch::call(abi::CLOSE, handle, 0, 0) };
            }
        }
    }

    /// An owned mapping of a VMO inside the calling process's virtual address space.
    ///
    /// Automatically unmaps on [`Drop`]. For concurrent cross-process sharing,
    /// synchronize accesses via [`crate::ring::SharedRing`] rather than holding
    /// plain Rust slices across concurrent writes.
    pub struct VmoMapping {
        base: Option<u64>,
        ptr: NonNull<u8>,
        len: usize,
        writable: bool,
    }

    impl VmoMapping {
        /// Base virtual address of this mapping.
        pub fn base(&self) -> u64 {
            self.base.unwrap_or(0)
        }

        /// Total mapped byte length (`pages * 4096`).
        pub fn len(&self) -> usize {
            self.len
        }

        /// Returns `true` if the mapped length is zero (never true for valid VMOs).
        pub fn is_empty(&self) -> bool {
            self.len == 0
        }

        /// Returns `true` if this mapping was created with write permission.
        pub fn writable(&self) -> bool {
            self.writable
        }

        pub(crate) fn as_non_null(&self) -> NonNull<u8> {
            self.ptr
        }

        /// Views the mapped VMO bytes as an immutable slice.
        pub fn as_slice(&self) -> &[u8] {
            // SAFETY: The kernel mapped `self.len` zero-initialized readable bytes
            // at `self.ptr`, remaining valid until `unmap` or `Drop`.
            unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
        }

        /// Views the mapped VMO bytes as a mutable slice when mapped writable.
        pub fn as_mut_slice(&mut self) -> Option<&mut [u8]> {
            if !self.writable {
                return None;
            }
            // SAFETY: `self.writable` is true, so the kernel mapped `self.len`
            // zero-initialized writable bytes at `self.ptr`, and `&mut self`
            // prevents local aliasing within this mapping.
            Some(unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) })
        }

        /// Explicitly unmaps this VMO range, reporting any kernel error.
        pub fn unmap(mut self) -> Result<(), Error> {
            let Some(base) = self.base.take() else {
                return Ok(());
            };
            // SAFETY: VMO_UNMAP passes only an integer base address; `self` is
            // consumed so no references derived from it can outlive this call.
            if Error::decode(unsafe { arch::call(abi::UNMAP, base, 0, 0) })? != 0 {
                return Err(Error::Protocol);
            }
            Ok(())
        }
    }

    impl Drop for VmoMapping {
        fn drop(&mut self) {
            if let Some(base) = self.base.take() {
                // SAFETY: VMO_UNMAP passes only an integer base address; no
                // borrows derived from `self` can remain alive during `Drop`.
                let _ = unsafe { arch::call(abi::UNMAP, base, 0, 0) };
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::{Vmo, VmoMapping};
