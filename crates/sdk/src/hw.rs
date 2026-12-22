// SPDX-License-Identifier: Apache-2.0
//! Safe guest hardware-capability wrappers: PCIe devices, uncached MMIO BARs,
//! and physically contiguous user DMA buffers.
//!
//! Pure ABI constants and decoded descriptor structs are available on every
//! target; syscall-backed `PciDevice`, `MmioBar`, and `DmaBuffer` live on the
//! guest target only.

pub use rustic_abi::hw::{
    BAR_IO, BAR_MEM32, BAR_MEM64, BAR_NONE, DISABLE_INTX, ENABLE_ALL, ENABLE_BUS_MASTER,
    ENABLE_MEM, MAX_BARS, MAX_DMA_PAGES, MAX_VIRTIO_CAPS, PAGE_SIZE, PciBarInfo, PciDeviceInfo,
    VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_ISR_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG, VIRTIO_PCI_CAP_PCI_CFG, VirtioCapInfo,
};
pub use rustic_abi::runtime::Error;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::arch;
    use core::ptr::NonNull;
    use rustic_abi::hw as abi;

    /// An exclusively claimed PCIe device capability handle owned by this process.
    ///
    /// Dropping or calling [`PciDevice::release`] disables Bus Master DMA, unmaps
    /// all BARs previously mapped from this device, and releases the kernel claim.
    pub struct PciDevice {
        handle: Option<u64>,
    }

    impl PciDevice {
        /// Finds and exclusively claims the `index`-th PCIe device matching
        /// `(vendor_id, device_id)`.
        pub fn find(vendor_id: u16, device_id: u16, index: u64) -> Result<Self, Error> {
            let packed = abi::pack_vendor_device(vendor_id, device_id);
            // SAFETY: PCI_FIND passes only integer arguments; no pointer crosses the call.
            let handle = Error::decode(unsafe { arch::call(abi::PCI_FIND, packed, index, 0) })?;
            if handle == 0 {
                return Err(Error::Protocol);
            }
            Ok(Self {
                handle: Some(handle),
            })
        }

        /// Returns the raw local domain-3 capability handle token.
        pub fn handle(&self) -> u64 {
            self.handle.unwrap_or(0)
        }

        /// Queries the device's BDF, BAR descriptors, and decoded VirtIO capabilities.
        pub fn info(&self) -> Result<PciDeviceInfo, Error> {
            let handle = self.handle.ok_or(Error::NotFound)?;
            let mut bytes = [0u8; PciDeviceInfo::ENCODED_LEN];
            // SAFETY: `bytes` is an exclusive initialized stack buffer remaining live
            // for the synchronous PCI_INFO syscall; kernel never retains its pointer.
            let written = Error::decode(unsafe {
                arch::call(
                    abi::PCI_INFO,
                    handle,
                    bytes.as_mut_ptr() as u64,
                    bytes.len() as u64,
                )
            })?;
            if written != bytes.len() as u64 {
                return Err(Error::Protocol);
            }
            PciDeviceInfo::decode(&bytes)
        }

        /// Applies PCI Command register enable flags ([`ENABLE_MEM`],
        /// [`ENABLE_BUS_MASTER`], [`DISABLE_INTX`]).
        pub fn enable(&self, flags: u64) -> Result<(), Error> {
            let handle = self.handle.ok_or(Error::NotFound)?;
            if !abi::enable_flags_valid(flags) {
                return Err(Error::Invalid);
            }
            // SAFETY: PCI_ENABLE passes only integer handle and flag arguments.
            let result = Error::decode(unsafe { arch::call(abi::PCI_ENABLE, handle, flags, 0) })?;
            if result != 0 {
                return Err(Error::Protocol);
            }
            Ok(())
        }

        /// Maps memory BAR `bar_index` (`0..6`) uncached into this process's user MMIO
        /// window. Each distinct BAR may be mapped once until [`Self::release`].
        pub fn map_bar(&self, bar_index: u8) -> Result<MmioBar, Error> {
            let handle = self.handle.ok_or(Error::NotFound)?;
            if usize::from(bar_index) >= abi::MAX_BARS {
                return Err(Error::Invalid);
            }
            let info = self.info()?;
            let bar = info.bars[usize::from(bar_index)];
            if !bar.is_mmio() {
                return Err(if bar.is_present() {
                    Error::Invalid
                } else {
                    Error::NotFound
                });
            }
            let len = usize::try_from(bar.size).map_err(|_| Error::Size)?;
            // SAFETY: MMIO_MAP passes only integer arguments; kernel maps uncached BAR pages.
            let base = Error::decode(unsafe {
                arch::call(abi::MMIO_MAP, handle, u64::from(bar_index), 0)
            })?;
            if base == 0 || !base.is_multiple_of(abi::PAGE_SIZE) {
                return Err(Error::Protocol);
            }
            let address = usize::try_from(base).map_err(|_| Error::Address)?;
            let ptr = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(address))
                .ok_or(Error::Address)?;
            Ok(MmioBar { base, ptr, len })
        }

        /// Explicitly disables Bus Master, unmaps all BARs for this device, and
        /// releases the PCIe claim, reporting any kernel error.
        pub fn release(mut self) -> Result<(), Error> {
            let Some(handle) = self.handle.take() else {
                return Ok(());
            };
            // SAFETY: DEVICE_RELEASE passes only an integer handle; kernel tears down
            // device access and unmaps its BARs synchronously.
            let result = Error::decode(unsafe { arch::call(abi::DEVICE_RELEASE, handle, 0, 0) })?;
            if result != 0 {
                return Err(Error::Protocol);
            }
            Ok(())
        }
    }

    impl Drop for PciDevice {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                // SAFETY: DEVICE_RELEASE passes only an integer handle.
                let _ = unsafe { arch::call(abi::DEVICE_RELEASE, handle, 0, 0) };
            }
        }
    }

    /// Bounds- and alignment-checked handle to an uncached Ring-3 PCIe MMIO BAR mapping.
    ///
    /// Lifetime invariant: this mapping remains valid until the owning [`PciDevice`]
    /// is released or dropped (which unmaps all BARs belonging to that device).
    pub struct MmioBar {
        base: u64,
        ptr: NonNull<u8>,
        len: usize,
    }

    impl MmioBar {
        /// Base user virtual address of this uncached MMIO BAR mapping.
        pub fn base(&self) -> u64 {
            self.base
        }

        /// Byte length of this BAR register window.
        pub fn len(&self) -> usize {
            self.len
        }

        /// Returns `true` if the BAR length is zero (never true for valid MMIO BARs).
        pub fn is_empty(&self) -> bool {
            self.len == 0
        }

        fn checked_ptr<T>(&self, offset: usize) -> Result<*mut T, Error> {
            let size = core::mem::size_of::<T>();
            if !offset.is_multiple_of(size)
                || offset.checked_add(size).is_none_or(|end| end > self.len)
            {
                return Err(Error::Address);
            }
            // SAFETY: `offset + size <= self.len` stays within the mapped BAR region;
            // `self.base` is 4 KiB-aligned and `offset` is a multiple of `size`, so the
            // resulting raw pointer is naturally aligned for `T`.
            let byte_ptr = unsafe { self.ptr.as_ptr().add(offset) };
            Ok(byte_ptr.cast::<T>())
        }

        pub fn read8(&self, offset: usize) -> Result<u8, Error> {
            let ptr = self.checked_ptr::<u8>(offset)?;
            // SAFETY: Bounds-checked aligned volatile load from uncached MMIO; creates no reference.
            Ok(unsafe { ptr.read_volatile() })
        }

        pub fn read16(&self, offset: usize) -> Result<u16, Error> {
            let ptr = self.checked_ptr::<u16>(offset)?;
            // SAFETY: Bounds-checked aligned volatile load from uncached MMIO; creates no reference.
            Ok(unsafe { ptr.read_volatile() })
        }

        pub fn read32(&self, offset: usize) -> Result<u32, Error> {
            let ptr = self.checked_ptr::<u32>(offset)?;
            // SAFETY: Bounds-checked aligned volatile load from uncached MMIO; creates no reference.
            Ok(unsafe { ptr.read_volatile() })
        }

        pub fn read64(&self, offset: usize) -> Result<u64, Error> {
            let ptr = self.checked_ptr::<u64>(offset)?;
            // SAFETY: Bounds-checked aligned volatile load from uncached MMIO; creates no reference.
            Ok(unsafe { ptr.read_volatile() })
        }

        pub fn write8(&self, offset: usize, value: u8) -> Result<(), Error> {
            let ptr = self.checked_ptr::<u8>(offset)?;
            // SAFETY: Bounds-checked aligned volatile store to uncached MMIO; creates no reference.
            unsafe { ptr.write_volatile(value) };
            Ok(())
        }

        pub fn write16(&self, offset: usize, value: u16) -> Result<(), Error> {
            let ptr = self.checked_ptr::<u16>(offset)?;
            // SAFETY: Bounds-checked aligned volatile store to uncached MMIO; creates no reference.
            unsafe { ptr.write_volatile(value) };
            Ok(())
        }

        pub fn write32(&self, offset: usize, value: u32) -> Result<(), Error> {
            let ptr = self.checked_ptr::<u32>(offset)?;
            // SAFETY: Bounds-checked aligned volatile store to uncached MMIO; creates no reference.
            unsafe { ptr.write_volatile(value) };
            Ok(())
        }

        pub fn write64(&self, offset: usize, value: u64) -> Result<(), Error> {
            let ptr = self.checked_ptr::<u64>(offset)?;
            // SAFETY: Bounds-checked aligned volatile store to uncached MMIO; creates no reference.
            unsafe { ptr.write_volatile(value) };
            Ok(())
        }
    }

    /// A physically contiguous, zero-initialized user DMA buffer mapped RW/NX in Ring 3.
    ///
    /// Automatically reclaimed by the kernel when this process exits or faults.
    /// Use the volatile `read*`/`write*` helpers for descriptors and rings shared
    /// concurrently with device DMA, and `as_slice`/`as_mut_slice` only for
    /// quiescent data regions not currently offered to the device.
    pub struct DmaBuffer {
        va: u64,
        phys: u64,
        ptr: NonNull<u8>,
        len: usize,
    }

    impl DmaBuffer {
        /// Allocates `pages` (`1..=MAX_DMA_PAGES`) contiguous zeroed 4 KiB DMA frames.
        pub fn alloc(pages: u64) -> Result<Self, Error> {
            if !abi::dma_pages_valid(pages) {
                return Err(Error::Size);
            }
            let len = pages
                .checked_mul(abi::PAGE_SIZE)
                .and_then(|bytes| usize::try_from(bytes).ok())
                .ok_or(Error::Size)?;
            let mut phys: u64 = 0;
            // SAFETY: `&raw mut phys` points to an exclusive writable 8-byte stack local
            // valid for the synchronous DMA_ALLOC syscall; kernel never retains it.
            let va = Error::decode(unsafe {
                arch::call(abi::DMA_ALLOC, pages, (&raw mut phys) as u64, 0)
            })?;
            if va == 0
                || !va.is_multiple_of(abi::PAGE_SIZE)
                || phys == 0
                || !phys.is_multiple_of(abi::PAGE_SIZE)
            {
                return Err(Error::Protocol);
            }
            let address = usize::try_from(va).map_err(|_| Error::Address)?;
            let ptr = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(address))
                .ok_or(Error::Address)?;
            Ok(Self { va, phys, ptr, len })
        }

        /// Base user virtual address of this DMA buffer.
        pub fn va(&self) -> u64 {
            self.va
        }

        /// Contiguous physical base address suitable for programming into device DMA rings.
        pub fn phys(&self) -> u64 {
            self.phys
        }

        /// Total buffer length in bytes (`pages * 4096`).
        pub fn len(&self) -> usize {
            self.len
        }

        /// Returns `true` if the buffer length is zero (never true for valid DMA buffers).
        pub fn is_empty(&self) -> bool {
            self.len == 0
        }

        /// Views the mapped DMA buffer as an immutable byte slice when quiescent.
        pub fn as_slice(&self) -> &[u8] {
            // SAFETY: The kernel mapped `self.len` zero-initialized readable bytes
            // at `self.ptr` for the lifetime of this process.
            unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
        }

        /// Views the mapped DMA buffer as a mutable byte slice when quiescent.
        pub fn as_mut_slice(&mut self) -> &mut [u8] {
            // SAFETY: The kernel mapped `self.len` zero-initialized writable bytes
            // at `self.ptr` and `&mut self` prevents local aliasing within this process.
            unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
        }

        fn checked_ptr<T>(&self, offset: usize) -> Result<*mut T, Error> {
            let size = core::mem::size_of::<T>();
            if !offset.is_multiple_of(size)
                || offset.checked_add(size).is_none_or(|end| end > self.len)
            {
                return Err(Error::Address);
            }
            // SAFETY: `offset + size <= self.len` stays within the kernel-mapped DMA
            // allocation; `self.va` is 4 KiB-aligned and `offset` is a multiple of `size`.
            let byte_ptr = unsafe { self.ptr.as_ptr().add(offset) };
            Ok(byte_ptr.cast::<T>())
        }

        pub fn read8(&self, offset: usize) -> Result<u8, Error> {
            let ptr = self.checked_ptr::<u8>(offset)?;
            // SAFETY: Bounds-checked aligned volatile load from resident DMA RAM; creates no reference.
            Ok(unsafe { ptr.read_volatile() })
        }

        pub fn read16(&self, offset: usize) -> Result<u16, Error> {
            let ptr = self.checked_ptr::<u16>(offset)?;
            // SAFETY: Bounds-checked aligned volatile load from resident DMA RAM; creates no reference.
            Ok(unsafe { ptr.read_volatile() })
        }

        pub fn read32(&self, offset: usize) -> Result<u32, Error> {
            let ptr = self.checked_ptr::<u32>(offset)?;
            // SAFETY: Bounds-checked aligned volatile load from resident DMA RAM; creates no reference.
            Ok(unsafe { ptr.read_volatile() })
        }

        pub fn read64(&self, offset: usize) -> Result<u64, Error> {
            let ptr = self.checked_ptr::<u64>(offset)?;
            // SAFETY: Bounds-checked aligned volatile load from resident DMA RAM; creates no reference.
            Ok(unsafe { ptr.read_volatile() })
        }

        pub fn write8(&self, offset: usize, value: u8) -> Result<(), Error> {
            let ptr = self.checked_ptr::<u8>(offset)?;
            // SAFETY: Bounds-checked aligned volatile store to resident DMA RAM; creates no reference.
            unsafe { ptr.write_volatile(value) };
            Ok(())
        }

        pub fn write16(&self, offset: usize, value: u16) -> Result<(), Error> {
            let ptr = self.checked_ptr::<u16>(offset)?;
            // SAFETY: Bounds-checked aligned volatile store to resident DMA RAM; creates no reference.
            unsafe { ptr.write_volatile(value) };
            Ok(())
        }

        pub fn write32(&self, offset: usize, value: u32) -> Result<(), Error> {
            let ptr = self.checked_ptr::<u32>(offset)?;
            // SAFETY: Bounds-checked aligned volatile store to resident DMA RAM; creates no reference.
            unsafe { ptr.write_volatile(value) };
            Ok(())
        }

        pub fn write64(&self, offset: usize, value: u64) -> Result<(), Error> {
            let ptr = self.checked_ptr::<u64>(offset)?;
            // SAFETY: Bounds-checked aligned volatile store to resident DMA RAM; creates no reference.
            unsafe { ptr.write_volatile(value) };
            Ok(())
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::{DmaBuffer, MmioBar, PciDevice};
