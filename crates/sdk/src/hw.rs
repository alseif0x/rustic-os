// SPDX-License-Identifier: Apache-2.0
//! Safe guest hardware-capability wrappers: PCIe devices, uncached MMIO BARs,
//! physically contiguous user DMA buffers, and the UEFI GOP linear framebuffer.
//!
//! Pure ABI constants and decoded descriptor structs are available on every
//! target; syscall-backed `PciDevice`, `MmioBar`, `DmaBuffer`, and `Framebuffer`
//! live on the guest target only.

pub use rustic_abi::hw::{
    BAR_IO, BAR_MEM32, BAR_MEM64, BAR_NONE, DISABLE_INTX, ENABLE_ALL, ENABLE_BUS_MASTER,
    ENABLE_MEM, FB_INFO, FB_MAP, FramebufferInfo, IRQ_ACK, IRQ_BIND, IRQ_BIND_PREFER_MSI,
    IRQ_HANDLE_DOMAIN, KLOG_READ, MAX_BARS, MAX_DMA_PAGES, MAX_MSIX_VECTORS, MAX_VIRTIO_CAPS,
    PAGE_SIZE, PCI_LIST, PCI_RESET, PORT_IN8, PORT_OUT8, PS2_DATA_PORT, PS2_STATUS_PORT,
    PciBarInfo, PciDeviceInfo, PciListEntry, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_ISR_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG, VIRTIO_PCI_CAP_PCI_CFG, VirtioCapInfo,
    is_allowed_io_port, pci_class_name,
};
pub use rustic_abi::runtime::Error;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::arch;
    use alloc::{vec, vec::Vec};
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

        /// Binds PCIe MSI-X table entry `entry_index` on this claimed device to a
        /// dedicated kernel IDT vector, returning an [`IrqHandle`] usable with
        /// `runtime::wait_set` and [`IrqHandle::ack`].
        ///
        /// Returns `Err(Error::NotFound)` if this device does not expose an MSI-X capability.
        pub fn bind_irq(&self, entry_index: u16) -> Result<IrqHandle, Error> {
            self.bind_irq_with_flags(entry_index, 0)
        }

        /// Binds single-vector PCI MSI (disabling MSI-X if present) on this claimed device,
        /// falling back to MSI-X entry 0 only if the device does not advertise PCI MSI.
        pub fn bind_irq_msi(&self) -> Result<IrqHandle, Error> {
            self.bind_irq_with_flags(0, abi::IRQ_BIND_PREFER_MSI)
        }

        fn bind_irq_with_flags(&self, entry_index: u16, flags: u64) -> Result<IrqHandle, Error> {
            let handle = self.handle.ok_or(Error::NotFound)?;
            // SAFETY: IRQ_BIND passes integer device handle, entry index, and validated flags only.
            let irq_handle = Error::decode(unsafe {
                arch::call(abi::IRQ_BIND, handle, u64::from(entry_index), flags)
            })?;
            if irq_handle == 0 {
                return Err(Error::Protocol);
            }
            Ok(IrqHandle { handle: irq_handle })
        }

        /// Requests a PCIe Function Level Reset (FLR) on this exclusively claimed device.
        ///
        /// Returns `Ok(true)` if the device advertised PCIe FLR capability and the kernel
        /// completed the 100 ms FLR sequence (restoring BARs and leaving Bus Master cleared),
        /// or `Ok(false)` if the device does not advertise PCIe FLR support.
        pub fn reset_flr(&self) -> Result<bool, Error> {
            let handle = self.handle.ok_or(Error::NotFound)?;
            // SAFETY: PCI_RESET passes only an integer device capability handle; no pointer crosses the call.
            let ran = Error::decode(unsafe { arch::call(abi::PCI_RESET, handle, 0, 0) })?;
            match ran {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(Error::Protocol),
            }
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

    /// Capability handle bound to one PCIe MSI-X interrupt vector on a claimed [`PciDevice`].
    ///
    /// Pass [`Self::handle`] to `rustic_sdk::runtime::wait_set` alongside IPC endpoint tokens
    /// to sleep until either an IPC message or a hardware MSI-X interrupt arrives, then call
    /// [`Self::ack`] to consume pending interrupt counts. Automatically revoked when the owning
    /// [`PciDevice`] is released or the process exits.
    #[derive(Clone, Copy, Debug)]
    pub struct IrqHandle {
        handle: u64,
    }

    impl IrqHandle {
        /// Returns the raw domain-4 kernel IRQ capability token (passable to `wait_set`).
        pub const fn handle(&self) -> u64 {
            self.handle
        }

        /// Consumes and returns the number of hardware MSI-X interrupts observed since
        /// the previous acknowledgement.
        pub fn ack(&self) -> Result<u64, Error> {
            // SAFETY: IRQ_ACK passes only an integer capability handle.
            Error::decode(unsafe { arch::call(abi::IRQ_ACK, self.handle, 0, 0) })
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

    /// Bounds- and alignment-checked handle to an exclusively mapped UEFI GOP
    /// linear framebuffer in Ring 3.
    ///
    /// Mapped write-combining and non-executable in this process's MMIO window and
    /// automatically unmapped by the kernel when the owning process exits.
    pub struct Framebuffer {
        info: FramebufferInfo,
        base: u64,
        ptr: NonNull<u8>,
        len: usize,
    }

    impl Framebuffer {
        /// Queries framebuffer metadata ([`FB_INFO`]) and exclusively maps the
        /// linear framebuffer ([`FB_MAP`]) into this process's user MMIO window.
        pub fn open() -> Result<Self, Error> {
            let mut bytes = [0u8; FramebufferInfo::ENCODED_LEN];
            // SAFETY: `bytes` is an exclusive initialized stack buffer remaining live
            // for the synchronous FB_INFO syscall; kernel never retains its pointer.
            let written = Error::decode(unsafe {
                arch::call(
                    abi::FB_INFO,
                    bytes.as_mut_ptr() as u64,
                    bytes.len() as u64,
                    0,
                )
            })?;
            if written != bytes.len() as u64 {
                return Err(Error::Protocol);
            }
            let info = FramebufferInfo::decode(&bytes)?;
            let len = usize::try_from(info.size_bytes).map_err(|_| Error::Size)?;
            if len == 0 {
                return Err(Error::Size);
            }
            // SAFETY: FB_MAP passes zero integer arguments; kernel maps write-combining framebuffer pages.
            let base = Error::decode(unsafe { arch::call(abi::FB_MAP, 0, 0, 0) })?;
            if base == 0 || !base.is_multiple_of(abi::PAGE_SIZE) {
                return Err(Error::Protocol);
            }
            let address = usize::try_from(base).map_err(|_| Error::Address)?;
            let ptr = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(address))
                .ok_or(Error::Address)?;
            Ok(Self {
                info,
                base,
                ptr,
                len,
            })
        }

        /// Returns the decoded UEFI GOP framebuffer geometry and pixel format.
        pub fn info(&self) -> FramebufferInfo {
            self.info
        }

        /// Base user virtual address of the mapped framebuffer.
        pub fn base(&self) -> u64 {
            self.base
        }

        /// Total mapped framebuffer size in bytes.
        pub fn len(&self) -> usize {
            self.len
        }

        /// Returns `true` if the framebuffer length is zero (never true for valid mappings).
        pub fn is_empty(&self) -> bool {
            self.len == 0
        }

        /// Drains CPU write-combining buffers so previously written framebuffer rows become
        /// visible to the display scanout engine without stalling after every scanline.
        pub fn flush(&self) {
            #[cfg(target_arch = "x86_64")]
            // SAFETY: `sfence` is a non-privileged SSE2 ordering instruction present on all x86_64 CPUs.
            unsafe {
                core::arch::asm!("sfence", options(nostack, preserves_flags));
            }
            #[cfg(not(target_arch = "x86_64"))]
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        }

        /// Writes a contiguous `w x h` rectangle of 32-bit pixels into the write-combining
        /// framebuffer starting at `(dst_x, dst_y)` using a single SSE2 `movntdq` streaming asm
        /// block across all `h` rows (saving/restoring XMM registers once per rect; caller calls
        /// [`Self::flush`] once per frame).
        #[allow(clippy::too_many_arguments)]
        pub fn write_rect_u32_wc(
            &self,
            dst_x: usize,
            dst_y: usize,
            pitch_bytes: usize,
            src: &[u32],
            src_stride: usize,
            w: usize,
            h: usize,
        ) -> Result<(), Error> {
            self.write_rect_u32_dimmed_wc(dst_x, dst_y, pitch_bytes, src, src_stride, w, h, 256)
        }

        /// Writes a `w x h` rectangle of 32-bit pixels dimmed in-register by `scale_0_256 / 256`
        /// directly into the write-combining framebuffer using a single SSE2 `pmullw` + `movntdq`
        /// asm block across all `h` rows with zero heap allocation (caller calls [`Self::flush`]
        /// once per frame).
        #[allow(clippy::too_many_arguments)]
        pub fn write_rect_u32_dimmed_wc(
            &self,
            dst_x: usize,
            dst_y: usize,
            pitch_bytes: usize,
            src: &[u32],
            src_stride: usize,
            w: usize,
            h: usize,
            scale_0_256: u32,
        ) -> Result<(), Error> {
            if w == 0 || h == 0 {
                return Ok(());
            }
            if !pitch_bytes.is_multiple_of(4) || src_stride < w {
                return Err(Error::Address);
            }
            let dst_stride = pitch_bytes / 4;
            if dst_x.checked_add(w).is_none_or(|end| end > dst_stride) {
                return Err(Error::Address);
            }
            let start_off = dst_y
                .checked_mul(pitch_bytes)
                .and_then(|r| dst_x.checked_mul(4).and_then(|x| r.checked_add(x)))
                .ok_or(Error::Address)?;
            let last_row_off = (h - 1)
                .checked_mul(pitch_bytes)
                .and_then(|r| start_off.checked_add(r))
                .and_then(|r| w.checked_mul(4).and_then(|wb| r.checked_add(wb)))
                .ok_or(Error::Size)?;
            if last_row_off > self.len {
                return Err(Error::Address);
            }
            let src_needed = (h - 1)
                .checked_mul(src_stride)
                .and_then(|r| r.checked_add(w))
                .ok_or(Error::Size)?;
            if src_needed > src.len() {
                return Err(Error::Size);
            }
            // SAFETY: Bounds checks above prove every written pixel lies within `[0, self.len)`
            // of the mapped WC framebuffer (4-byte aligned, disjoint from `src`) and every read
            // pixel lies within `src[..src_needed]`.
            unsafe {
                let dst_base = self.ptr.as_ptr().add(start_off).cast::<u32>();
                #[cfg(target_arch = "x86_64")]
                if scale_0_256 >= 256 {
                    super::wc_blit::write_rect_u32_wc(
                        dst_base,
                        dst_stride,
                        src.as_ptr(),
                        src_stride,
                        w,
                        h,
                    );
                } else {
                    super::wc_blit::write_rect_u32_dimmed_wc(
                        dst_base,
                        dst_stride,
                        src.as_ptr(),
                        src_stride,
                        w,
                        h,
                        scale_0_256,
                    );
                }
                #[cfg(not(target_arch = "x86_64"))]
                for row in 0..h {
                    let s_row = &src[row * src_stride..row * src_stride + w];
                    let d_row = dst_base.add(row * dst_stride);
                    if scale_0_256 >= 256 {
                        core::ptr::copy_nonoverlapping(s_row.as_ptr(), d_row, w);
                    } else {
                        for (i, &px) in s_row.iter().enumerate() {
                            let r = (((px >> 16) & 0xFF) * scale_0_256) >> 8;
                            let g = (((px >> 8) & 0xFF) * scale_0_256) >> 8;
                            let b = ((px & 0xFF) * scale_0_256) >> 8;
                            d_row
                                .add(i)
                                .write((px & 0xFF00_0000) | (r << 16) | (g << 8) | b);
                        }
                    }
                }
            }
            Ok(())
        }

        /// Writes a contiguous row of 32-bit pixels at 4-byte-aligned `byte_offset` into the
        /// write-combining framebuffer using SSE2 non-temporal streaming bursts (caller invokes
        /// [`Self::flush`] once per frame).
        pub fn write_row_u32_unflushed(
            &self,
            byte_offset: usize,
            pixels: &[u32],
        ) -> Result<(), Error> {
            if !byte_offset.is_multiple_of(4) {
                return Err(Error::Address);
            }
            let byte_len = pixels.len().checked_mul(4).ok_or(Error::Size)?;
            if byte_offset
                .checked_add(byte_len)
                .is_none_or(|end| end > self.len)
            {
                return Err(Error::Address);
            }
            if pixels.is_empty() {
                return Ok(());
            }
            // SAFETY: `byte_offset + pixels.len() * 4 <= self.len` stays strictly within the
            // kernel-mapped WC framebuffer; `self.ptr` is 4 KiB-aligned and `byte_offset` is
            // 4-byte aligned, disjoint from the caller's RAM slice `pixels`.
            unsafe {
                let dst = self.ptr.as_ptr().add(byte_offset).cast::<u32>();
                #[cfg(target_arch = "x86_64")]
                super::wc_blit::copy_u32_wc_sse2(pixels.as_ptr(), dst, pixels.len());
                #[cfg(not(target_arch = "x86_64"))]
                core::ptr::copy_nonoverlapping(pixels.as_ptr(), dst, pixels.len());
            }
            Ok(())
        }

        /// Writes a 2x horizontally pixel-doubled row of 32-bit pixels at 4-byte-aligned
        /// `byte_offset` into the write-combining framebuffer using SSE2 streaming bursts
        /// (for crisp 2:1 integer HiDPI scanout on `>= 2200px` panels; caller invokes
        /// [`Self::flush`] once per frame).
        pub fn write_row_u32_2x_unflushed(
            &self,
            byte_offset: usize,
            pixels: &[u32],
        ) -> Result<(), Error> {
            if !byte_offset.is_multiple_of(4) {
                return Err(Error::Address);
            }
            let byte_len = pixels.len().checked_mul(8).ok_or(Error::Size)?;
            if byte_offset
                .checked_add(byte_len)
                .is_none_or(|end| end > self.len)
            {
                return Err(Error::Address);
            }
            if pixels.is_empty() {
                return Ok(());
            }
            // SAFETY: `byte_offset + pixels.len() * 8 <= self.len` stays strictly within the
            // kernel-mapped WC framebuffer; `self.ptr` is 4 KiB-aligned and `byte_offset` is
            // 4-byte aligned, disjoint from `pixels`.
            unsafe {
                let dst = self.ptr.as_ptr().add(byte_offset).cast::<u32>();
                #[cfg(target_arch = "x86_64")]
                super::wc_blit::copy_u32_wc_2x_sse2(pixels.as_ptr(), dst, pixels.len());
                #[cfg(not(target_arch = "x86_64"))]
                for (i, &px) in pixels.iter().enumerate() {
                    dst.add(i * 2).write(px);
                    dst.add(i * 2 + 1).write(px);
                }
            }
            Ok(())
        }

        /// Writes a contiguous row of 32-bit pixels at 4-byte-aligned `byte_offset`
        /// into the write-combining framebuffer and drains write-combining buffers.
        pub fn write_row_u32(&self, byte_offset: usize, pixels: &[u32]) -> Result<(), Error> {
            self.write_row_u32_unflushed(byte_offset, pixels)?;
            self.flush();
            Ok(())
        }

        /// Writes a contiguous row of raw bytes (e.g. 24-bpp packed pixels) at `byte_offset`
        /// without per-row WC fencing (caller invokes [`Self::flush`] once per frame).
        pub fn write_row_bytes_unflushed(
            &self,
            byte_offset: usize,
            bytes: &[u8],
        ) -> Result<(), Error> {
            if byte_offset
                .checked_add(bytes.len())
                .is_none_or(|end| end > self.len)
            {
                return Err(Error::Address);
            }
            if bytes.is_empty() {
                return Ok(());
            }
            // SAFETY: `byte_offset + bytes.len() <= self.len` stays strictly within the mapped
            // WC framebuffer and is disjoint from the caller's RAM slice `bytes`.
            unsafe {
                let dst = self.ptr.as_ptr().add(byte_offset);
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
            }
            Ok(())
        }

        /// Writes a contiguous row of raw bytes (e.g. 24-bpp packed pixels) at `byte_offset`
        /// and drains write-combining buffers.
        pub fn write_row_bytes(&self, byte_offset: usize, bytes: &[u8]) -> Result<(), Error> {
            self.write_row_bytes_unflushed(byte_offset, bytes)?;
            self.flush();
            Ok(())
        }
    }

    /// Reads one byte from an allowlisted legacy x86_64 I/O port (`0x60` or `0x64` for i8042 PS/2).
    ///
    /// Requires the process's kernel `device` capability; returns `Err(Error::Denied)` for
    /// unauthorized callers or any non-allowlisted I/O port.
    pub fn port_in8(port: u16) -> Result<u8, Error> {
        if !abi::is_allowed_io_port(port) {
            return Err(Error::Denied);
        }
        // SAFETY: PORT_IN8 passes integer port only; kernel enforces device capability and port allowlist.
        let value = Error::decode(unsafe { arch::call(abi::PORT_IN8, u64::from(port), 0, 0) })?;
        u8::try_from(value).map_err(|_| Error::Protocol)
    }

    /// Writes one byte to an allowlisted legacy x86_64 I/O port (`0x60` or `0x64` for i8042 PS/2).
    ///
    /// Requires the process's kernel `device` capability; returns `Err(Error::Denied)` for
    /// unauthorized callers or any non-allowlisted I/O port.
    pub fn port_out8(port: u16, value: u8) -> Result<(), Error> {
        if !abi::is_allowed_io_port(port) {
            return Err(Error::Denied);
        }
        // SAFETY: PORT_OUT8 passes integer port and byte value only; kernel enforces allowlist.
        let result = Error::decode(unsafe {
            arch::call(abi::PORT_OUT8, u64::from(port), u64::from(value), 0)
        })?;
        if result != 0 {
            return Err(Error::Protocol);
        }
        Ok(())
    }

    /// Reads up to `max_bytes` of the Ring-0 kernel log (`dmesg`) ring buffer tail.
    ///
    /// Requires the process's kernel `device` capability; returns `Err(Error::Denied)` for
    /// unauthorized callers.
    pub fn read_klog(max_bytes: usize) -> Result<Vec<u8>, Error> {
        const MAX_KLOG_READ: usize = 16 * 1024;
        let cap = max_bytes.min(MAX_KLOG_READ);
        if cap == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; cap];
        // SAFETY: `buf` is an exclusive initialized heap buffer of `cap` writable bytes
        // remaining live for the synchronous `KLOG_READ` syscall; kernel never retains it.
        let copied = Error::decode(unsafe {
            arch::call(abi::KLOG_READ, buf.as_mut_ptr() as u64, buf.len() as u64, 0)
        })?;
        let copied = usize::try_from(copied).map_err(|_| Error::Protocol)?;
        if copied > buf.len() {
            return Err(Error::Protocol);
        }
        buf.truncate(copied);
        Ok(buf)
    }

    /// Enumerates all PCIe devices discovered by the kernel during boot, including BAR0
    /// metadata and whether each device is currently claimed by a Ring-3 driver.
    ///
    /// Requires the process's kernel `device` capability; returns `Err(Error::Denied)` for
    /// unauthorized callers.
    pub fn list_pci_devices() -> Result<Vec<PciListEntry>, Error> {
        const CHUNK_ENTRIES: usize = 64;
        const MAX_TOTAL_ENTRIES: usize = 1024;
        let entry_len = PciListEntry::ENCODED_LEN;
        let mut buf = vec![0u8; CHUNK_ENTRIES * entry_len];
        let mut out = Vec::new();
        let mut start_index = 0u64;

        loop {
            // SAFETY: `buf` is an exclusive initialized heap buffer remaining live for the
            // synchronous `PCI_LIST` syscall; kernel validates bounds and never retains it.
            let copied = Error::decode(unsafe {
                arch::call(
                    abi::PCI_LIST,
                    buf.as_mut_ptr() as u64,
                    buf.len() as u64,
                    start_index,
                )
            })?;
            let copied = usize::try_from(copied).map_err(|_| Error::Protocol)?;
            if copied == 0 {
                break;
            }
            if copied > buf.len() || !copied.is_multiple_of(entry_len) {
                return Err(Error::Protocol);
            }
            let count = copied / entry_len;
            for chunk in buf[..copied].chunks_exact(entry_len) {
                out.push(PciListEntry::decode(chunk)?);
            }
            start_index = start_index
                .checked_add(count as u64)
                .ok_or(Error::Protocol)?;
            if count < CHUNK_ENTRIES || out.len() >= MAX_TOTAL_ENTRIES {
                break;
            }
        }
        Ok(out)
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", test)))]
mod wc_blit {
    /// Copies `count` 32-bit pixels using 128-bit SSE2 non-temporal (`movntdq`) write-combining
    /// bursts. Preserves `xmm0..xmm3` in a caller stack buffer so the asm compiles cleanly on
    /// `x86_64-unknown-none` (`-sse,-sse2,+soft-float`) without XMM register constraints and is
    /// also red-zone/ABI-safe on host x86_64 tests.
    ///
    /// # Safety
    /// Caller guarantees `src` and `dst` are valid for `count` `u32` elements, 4-byte aligned,
    /// non-overlapping, and SSE2 is enabled (`CR4.OSFXSR=1`, `CR0.EM=0` — set by RusticOS kernel
    /// on every CPU and guaranteed on all x86_64 hosts).
    pub(super) unsafe fn copy_u32_wc_sse2(
        mut src: *const u32,
        mut dst: *mut u32,
        mut count: usize,
    ) {
        // SAFETY: Caller guarantees `src` and `dst` are valid for `count` `u32` elements,
        // 4-byte aligned, non-overlapping, and SSE2 is enabled on the executing x86_64 CPU.
        unsafe {
            while count > 0 && !(dst as usize).is_multiple_of(16) {
                dst.write(*src);
                src = src.add(1);
                dst = dst.add(1);
                count -= 1;
            }
            if count >= 4 && (dst as usize).is_multiple_of(16) {
                let mut xmm_save = [0u8; 64];
                let chunks16 = count / 16;
                if chunks16 > 0 {
                    core::arch::asm!(
                        "movdqu [{save}], xmm0",
                        "movdqu [{save} + 16], xmm1",
                        "movdqu [{save} + 32], xmm2",
                        "movdqu [{save} + 48], xmm3",
                        "2:",
                        "movdqu xmm0, [{src}]",
                        "movdqu xmm1, [{src} + 16]",
                        "movdqu xmm2, [{src} + 32]",
                        "movdqu xmm3, [{src} + 48]",
                        "movntdq [{dst}], xmm0",
                        "movntdq [{dst} + 16], xmm1",
                        "movntdq [{dst} + 32], xmm2",
                        "movntdq [{dst} + 48], xmm3",
                        "add {src}, 64",
                        "add {dst}, 64",
                        "dec {n}",
                        "jnz 2b",
                        "movdqu xmm0, [{save}]",
                        "movdqu xmm1, [{save} + 16]",
                        "movdqu xmm2, [{save} + 32]",
                        "movdqu xmm3, [{save} + 48]",
                        save = in(reg) xmm_save.as_mut_ptr(),
                        src = inout(reg) src,
                        dst = inout(reg) dst,
                        n = inout(reg) chunks16 => _,
                        options(nostack),
                    );
                    count -= chunks16 * 16;
                }
                let chunks4 = count / 4;
                if chunks4 > 0 {
                    core::arch::asm!(
                        "movdqu [{save}], xmm0",
                        "2:",
                        "movdqu xmm0, [{src}]",
                        "movntdq [{dst}], xmm0",
                        "add {src}, 16",
                        "add {dst}, 16",
                        "dec {n}",
                        "jnz 2b",
                        "movdqu xmm0, [{save}]",
                        save = in(reg) xmm_save.as_mut_ptr(),
                        src = inout(reg) src,
                        dst = inout(reg) dst,
                        n = inout(reg) chunks4 => _,
                        options(nostack),
                    );
                    count -= chunks4 * 4;
                }
            }
            while count > 0 {
                dst.write(*src);
                src = src.add(1);
                dst = dst.add(1);
                count -= 1;
            }
        }
    }

    /// Writes `src_count` 32-bit pixels horizontally pixel-doubled (`src_count * 2` output pixels)
    /// using SSE2 `punpckldq`/`punpckhdq` + `movntdq` streaming bursts.
    ///
    /// # Safety
    /// Caller guarantees `src` is valid for `src_count` `u32` elements and `dst` is valid for
    /// `src_count * 2` `u32` elements, 4-byte aligned, non-overlapping, and SSE2 is enabled.
    pub(super) unsafe fn copy_u32_wc_2x_sse2(
        mut src: *const u32,
        mut dst: *mut u32,
        mut src_count: usize,
    ) {
        // SAFETY: Caller guarantees `src` is valid for `src_count` `u32`s and `dst` is valid
        // for `src_count * 2` `u32`s, 4-byte aligned, non-overlapping, and SSE2 is enabled.
        unsafe {
            if (dst as usize).is_multiple_of(8) {
                while src_count > 0 && !(dst as usize).is_multiple_of(16) {
                    let px = *src;
                    dst.write(px);
                    dst.add(1).write(px);
                    src = src.add(1);
                    dst = dst.add(2);
                    src_count -= 1;
                }
            }
            if src_count >= 4 && (dst as usize).is_multiple_of(16) {
                let mut xmm_save = [0u8; 64];
                let chunks8 = src_count / 8;
                if chunks8 > 0 {
                    core::arch::asm!(
                        "movdqu [{save}], xmm0",
                        "movdqu [{save} + 16], xmm1",
                        "movdqu [{save} + 32], xmm2",
                        "movdqu [{save} + 48], xmm3",
                        "2:",
                        "movdqu xmm0, [{src}]",
                        "movdqa xmm1, xmm0",
                        "punpckldq xmm0, xmm0",
                        "punpckhdq xmm1, xmm1",
                        "movdqu xmm2, [{src} + 16]",
                        "movdqa xmm3, xmm2",
                        "punpckldq xmm2, xmm2",
                        "punpckhdq xmm3, xmm3",
                        "movntdq [{dst}], xmm0",
                        "movntdq [{dst} + 16], xmm1",
                        "movntdq [{dst} + 32], xmm2",
                        "movntdq [{dst} + 48], xmm3",
                        "add {src}, 32",
                        "add {dst}, 64",
                        "dec {n}",
                        "jnz 2b",
                        "movdqu xmm0, [{save}]",
                        "movdqu xmm1, [{save} + 16]",
                        "movdqu xmm2, [{save} + 32]",
                        "movdqu xmm3, [{save} + 48]",
                        save = in(reg) xmm_save.as_mut_ptr(),
                        src = inout(reg) src,
                        dst = inout(reg) dst,
                        n = inout(reg) chunks8 => _,
                        options(nostack),
                    );
                    src_count -= chunks8 * 8;
                }
                let chunks4 = src_count / 4;
                if chunks4 > 0 {
                    core::arch::asm!(
                        "movdqu [{save}], xmm0",
                        "movdqu [{save} + 16], xmm1",
                        "2:",
                        "movdqu xmm0, [{src}]",
                        "movdqa xmm1, xmm0",
                        "punpckldq xmm0, xmm0",
                        "punpckhdq xmm1, xmm1",
                        "movntdq [{dst}], xmm0",
                        "movntdq [{dst} + 16], xmm1",
                        "add {src}, 16",
                        "add {dst}, 32",
                        "dec {n}",
                        "jnz 2b",
                        "movdqu xmm0, [{save}]",
                        "movdqu xmm1, [{save} + 16]",
                        save = in(reg) xmm_save.as_mut_ptr(),
                        src = inout(reg) src,
                        dst = inout(reg) dst,
                        n = inout(reg) chunks4 => _,
                        options(nostack),
                    );
                    src_count -= chunks4 * 4;
                }
            }
            while src_count > 0 {
                let px = *src;
                dst.write(px);
                dst.add(1).write(px);
                src = src.add(1);
                dst = dst.add(2);
                src_count -= 1;
            }
        }
    }

    /// Blits a `w x h` 32-bit pixel rectangle into a write-combining framebuffer using ONE SSE2
    /// `movntdq` asm block over all `h` rows, saving and restoring `xmm0..xmm3` once per rect.
    ///
    /// # Safety
    /// Caller guarantees `dst_base` is valid for `h` rows of `w` `u32` elements spaced by
    /// `dst_stride` `u32`s, `src` is valid for `h` rows of `w` `u32` elements spaced by
    /// `src_stride` `u32`s, 4-byte aligned, non-overlapping, and SSE2 is enabled.
    pub(super) unsafe fn write_rect_u32_wc(
        dst_base: *mut u32,
        dst_stride: usize,
        src: *const u32,
        src_stride: usize,
        w: usize,
        h: usize,
    ) {
        if w == 0 || h == 0 {
            return;
        }
        let mut xmm_save = [0u8; 64];
        let params: [usize; 3] = [w, src_stride * 4, dst_stride * 4];
        // SAFETY: Caller guarantees valid disjoint `src` and `dst_base` rectangles for `w x h`
        // pixels with strides `src_stride` and `dst_stride`, and SSE2 availability; `xmm0..xmm3`
        // are saved and restored once around the entire multi-row loop.
        unsafe {
            core::arch::asm!(
                "movdqu [{save}], xmm0",
                "movdqu [{save} + 16], xmm1",
                "movdqu [{save} + 32], xmm2",
                "movdqu [{save} + 48], xmm3",
                // Outer row loop: {h} rows remaining
                "2:",
                "mov {cs}, {rs}",
                "mov {cd}, {rd}",
                "mov {rem}, qword ptr [{params}]",
                // Align {cd} up to 16 bytes (0..3 scalar u32 stores)
                "3:",
                "test {rem}, {rem}",
                "jz 8f",
                "test {cd}, 15",
                "jz 4f",
                "mov {tmp:e}, dword ptr [{cs}]",
                "mov dword ptr [{cd}], {tmp:e}",
                "add {cs}, 4",
                "add {cd}, 4",
                "dec {rem}",
                "jmp 3b",
                // 16-pixel (64-byte) streaming bursts
                "4:",
                "cmp {rem}, 16",
                "jb 5f",
                "movdqu xmm0, [{cs}]",
                "movdqu xmm1, [{cs} + 16]",
                "movdqu xmm2, [{cs} + 32]",
                "movdqu xmm3, [{cs} + 48]",
                "movntdq [{cd}], xmm0",
                "movntdq [{cd} + 16], xmm1",
                "movntdq [{cd} + 32], xmm2",
                "movntdq [{cd} + 48], xmm3",
                "add {cs}, 64",
                "add {cd}, 64",
                "sub {rem}, 16",
                "jmp 4b",
                // 4-pixel (16-byte) streaming bursts
                "5:",
                "cmp {rem}, 4",
                "jb 6f",
                "movdqu xmm0, [{cs}]",
                "movntdq [{cd}], xmm0",
                "add {cs}, 16",
                "add {cd}, 16",
                "sub {rem}, 4",
                "jmp 5b",
                // 0..3 scalar tail
                "6:",
                "test {rem}, {rem}",
                "jz 8f",
                "7:",
                "mov {tmp:e}, dword ptr [{cs}]",
                "mov dword ptr [{cd}], {tmp:e}",
                "add {cs}, 4",
                "add {cd}, 4",
                "dec {rem}",
                "jnz 7b",
                "8:",
                "add {rs}, qword ptr [{params} + 8]",
                "add {rd}, qword ptr [{params} + 16]",
                "dec {h}",
                "jnz 2b",
                "movdqu xmm0, [{save}]",
                "movdqu xmm1, [{save} + 16]",
                "movdqu xmm2, [{save} + 32]",
                "movdqu xmm3, [{save} + 48]",
                save = in(reg) xmm_save.as_mut_ptr(),
                params = in(reg) params.as_ptr(),
                rs = inout(reg) src => _,
                rd = inout(reg) dst_base => _,
                h = inout(reg) h => _,
                cs = out(reg) _,
                cd = out(reg) _,
                rem = out(reg) _,
                tmp = out(reg) _,
                options(nostack),
            );
        }
    }

    /// Blits a `w x h` 32-bit pixel rectangle dimmed in-register by `scale_0_256 / 256`
    /// (`RGB' = (RGB * scale_0_256) >> 8`, alpha preserved) directly into a write-combining
    /// framebuffer using ONE SSE2 `pmullw` + `movntdq` asm block over all `h` rows with zero
    /// intermediate buffer allocation.
    ///
    /// # Safety
    /// Caller guarantees `dst_base` is valid for `h` rows of `w` `u32` elements spaced by
    /// `dst_stride` `u32`s, `src` is valid for `h` rows of `w` `u32` elements spaced by
    /// `src_stride` `u32`s, 4-byte aligned, non-overlapping, and SSE2 is enabled.
    pub(super) unsafe fn write_rect_u32_dimmed_wc(
        dst_base: *mut u32,
        dst_stride: usize,
        src: *const u32,
        src_stride: usize,
        w: usize,
        h: usize,
        scale_0_256: u32,
    ) {
        if w == 0 || h == 0 {
            return;
        }
        if scale_0_256 >= 256 {
            // SAFETY: Forwarding identical pointer/stride/SSE2 invariants to `write_rect_u32_wc`.
            unsafe { write_rect_u32_wc(dst_base, dst_stride, src, src_stride, w, h) };
            return;
        }
        let s = scale_0_256 as u16;
        // Lane 3 & 7 use 256 so `(alpha * 256) >> 8 == alpha` (preserves alpha bit-for-bit).
        let scale_vec: [u16; 8] = [s, s, s, 256, s, s, s, 256];
        let mut xmm_save = [0u8; 6 * 16];
        let params: [usize; 3] = [w, src_stride * 4, dst_stride * 4];
        // SAFETY: Caller guarantees valid disjoint `src` and `dst_base` rectangles for `w x h`
        // pixels with strides `src_stride` and `dst_stride`, and SSE2 availability; `xmm0..xmm5`
        // are saved and restored once around the entire multi-row loop.
        unsafe {
            core::arch::asm!(
                "movdqu [{save}], xmm0",
                "movdqu [{save} + 16], xmm1",
                "movdqu [{save} + 32], xmm2",
                "movdqu [{save} + 48], xmm3",
                "movdqu [{save} + 64], xmm4",
                "movdqu [{save} + 80], xmm5",
                "pxor xmm4, xmm4",
                "movdqu xmm5, [{svec}]",
                // Outer row loop: {h} rows remaining
                "2:",
                "mov {cs}, {rs}",
                "mov {cd}, {rd}",
                "mov {rem}, qword ptr [{params}]",
                // Align {cd} up to 16 bytes (0..3 single-pixel dimmed stores)
                "3:",
                "test {rem}, {rem}",
                "jz 8f",
                "test {cd}, 15",
                "jz 4f",
                "movd xmm0, dword ptr [{cs}]",
                "punpcklbw xmm0, xmm4",
                "pmullw xmm0, xmm5",
                "psrlw xmm0, 8",
                "packuswb xmm0, xmm4",
                "movd dword ptr [{cd}], xmm0",
                "add {cs}, 4",
                "add {cd}, 4",
                "dec {rem}",
                "jmp 3b",
                // 8-pixel (32-byte) dimmed streaming bursts
                "4:",
                "cmp {rem}, 8",
                "jb 5f",
                "movdqu xmm0, [{cs}]",
                "movdqa xmm1, xmm0",
                "punpcklbw xmm0, xmm4",
                "punpckhbw xmm1, xmm4",
                "pmullw xmm0, xmm5",
                "pmullw xmm1, xmm5",
                "psrlw xmm0, 8",
                "psrlw xmm1, 8",
                "packuswb xmm0, xmm1",
                "movdqu xmm2, [{cs} + 16]",
                "movdqa xmm3, xmm2",
                "punpcklbw xmm2, xmm4",
                "punpckhbw xmm3, xmm4",
                "pmullw xmm2, xmm5",
                "pmullw xmm3, xmm5",
                "psrlw xmm2, 8",
                "psrlw xmm3, 8",
                "packuswb xmm2, xmm3",
                "movntdq [{cd}], xmm0",
                "movntdq [{cd} + 16], xmm2",
                "add {cs}, 32",
                "add {cd}, 32",
                "sub {rem}, 8",
                "jmp 4b",
                // 4-pixel (16-byte) dimmed streaming bursts
                "5:",
                "cmp {rem}, 4",
                "jb 6f",
                "movdqu xmm0, [{cs}]",
                "movdqa xmm1, xmm0",
                "punpcklbw xmm0, xmm4",
                "punpckhbw xmm1, xmm4",
                "pmullw xmm0, xmm5",
                "pmullw xmm1, xmm5",
                "psrlw xmm0, 8",
                "psrlw xmm1, 8",
                "packuswb xmm0, xmm1",
                "movntdq [{cd}], xmm0",
                "add {cs}, 16",
                "add {cd}, 16",
                "sub {rem}, 4",
                "jmp 5b",
                // 0..3 single-pixel dimmed tail
                "6:",
                "test {rem}, {rem}",
                "jz 8f",
                "7:",
                "movd xmm0, dword ptr [{cs}]",
                "punpcklbw xmm0, xmm4",
                "pmullw xmm0, xmm5",
                "psrlw xmm0, 8",
                "packuswb xmm0, xmm4",
                "movd dword ptr [{cd}], xmm0",
                "add {cs}, 4",
                "add {cd}, 4",
                "dec {rem}",
                "jnz 7b",
                "8:",
                "add {rs}, qword ptr [{params} + 8]",
                "add {rd}, qword ptr [{params} + 16]",
                "dec {h}",
                "jnz 2b",
                "movdqu xmm0, [{save}]",
                "movdqu xmm1, [{save} + 16]",
                "movdqu xmm2, [{save} + 32]",
                "movdqu xmm3, [{save} + 48]",
                "movdqu xmm4, [{save} + 64]",
                "movdqu xmm5, [{save} + 80]",
                save = in(reg) xmm_save.as_mut_ptr(),
                params = in(reg) params.as_ptr(),
                svec = in(reg) scale_vec.as_ptr(),
                rs = inout(reg) src => _,
                rd = inout(reg) dst_base => _,
                h = inout(reg) h => _,
                cs = out(reg) _,
                cd = out(reg) _,
                rem = out(reg) _,
                options(nostack),
            );
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::{
    DmaBuffer, Framebuffer, IrqHandle, MmioBar, PciDevice, list_pci_devices, port_in8, port_out8,
    read_klog,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_hw_reexports_klog_pci_list_and_pci_reset_contracts() {
        assert_eq!(KLOG_READ, 61);
        assert_eq!(PCI_LIST, 62);
        assert_eq!(PCI_RESET, 64);
        assert_eq!(PciListEntry::ENCODED_LEN, 32);
        assert_eq!(pci_class_name(0x01, 0x08), "NVMe Controller");
        let entry = PciListEntry {
            bus: 0,
            device: 4,
            function: 0,
            class: 0x02,
            subclass: 0x00,
            prog_if: 0,
            revision: 1,
            bar0_kind: BAR_MEM32,
            vendor_id: 0x8086,
            device_id: 0x100e,
            claimed: 1,
            bar0_addr: 0xfebc_0000,
            bar0_size: 0x20000,
        };
        assert_eq!(PciListEntry::decode(&entry.encode()), Ok(entry));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn sse2_wc_blit_1x_and_2x_handle_all_alignments_and_lengths() {
        let src: alloc::vec::Vec<u32> = (0..73u32)
            .map(|i| 0xFF00_0000 | (i * 0x0102_0305))
            .collect();
        for dst_off in 0..4usize {
            for len in [0usize, 1, 3, 4, 7, 8, 15, 16, 17, 37, 64, 73] {
                let mut dst = alloc::vec![0xDEAD_BEEFu32; dst_off + len + 4];
                // SAFETY: `src[..len]` and `dst[dst_off..dst_off+len]` are valid, aligned, disjoint.
                unsafe {
                    wc_blit::copy_u32_wc_sse2(src.as_ptr(), dst.as_mut_ptr().add(dst_off), len);
                    core::arch::asm!("sfence", options(nostack, preserves_flags));
                }
                assert_eq!(&dst[dst_off..dst_off + len], &src[..len]);
                assert!(dst[..dst_off].iter().all(|&v| v == 0xDEAD_BEEF));
                assert!(dst[dst_off + len..].iter().all(|&v| v == 0xDEAD_BEEF));

                let mut dst2 = alloc::vec![0xCAFE_BABEu32; dst_off + len * 2 + 4];
                // SAFETY: `src[..len]` and `dst2[dst_off..dst_off+len*2]` are valid, aligned, disjoint.
                unsafe {
                    wc_blit::copy_u32_wc_2x_sse2(src.as_ptr(), dst2.as_mut_ptr().add(dst_off), len);
                    core::arch::asm!("sfence", options(nostack, preserves_flags));
                }
                for i in 0..len {
                    assert_eq!(dst2[dst_off + i * 2], src[i]);
                    assert_eq!(dst2[dst_off + i * 2 + 1], src[i]);
                }
                assert!(dst2[..dst_off].iter().all(|&v| v == 0xCAFE_BABE));
                assert!(dst2[dst_off + len * 2..].iter().all(|&v| v == 0xCAFE_BABE));
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn sse2_wc_rect_and_dimmed_rect_match_scalar_across_alignments_strides_and_scales() {
        let src_stride = 41usize;
        let dst_stride = 47usize;
        let h = 5usize;
        let src: alloc::vec::Vec<u32> = (0..(src_stride * h))
            .map(|i| {
                let a = ((i * 31 + 7) & 0xFF) as u32;
                let r = ((i * 17 + 13) & 0xFF) as u32;
                let g = ((i * 53 + 29) & 0xFF) as u32;
                let b = ((i * 97 + 3) & 0xFF) as u32;
                (a << 24) | (r << 16) | (g << 8) | b
            })
            .collect();

        for dst_x in 0..4usize {
            for w in [0usize, 1, 3, 4, 7, 8, 15, 16, 17, 37] {
                let mut dst = alloc::vec![0xDEAD_BEEFu32; dst_stride * h];
                // SAFETY: Sub-rect `[dst_x..dst_x+w] x [0..h]` fits within `dst`, disjoint from `src`.
                unsafe {
                    wc_blit::write_rect_u32_wc(
                        dst.as_mut_ptr().add(dst_x),
                        dst_stride,
                        src.as_ptr(),
                        src_stride,
                        w,
                        h,
                    );
                    core::arch::asm!("sfence", options(nostack, preserves_flags));
                }
                for row in 0..h {
                    let s_row = &src[row * src_stride..row * src_stride + w];
                    let d_row = &dst[row * dst_stride + dst_x..row * dst_stride + dst_x + w];
                    assert_eq!(d_row, s_row, "rect wc dst_x={dst_x} w={w} row={row}");
                    assert!(
                        dst[row * dst_stride..row * dst_stride + dst_x]
                            .iter()
                            .all(|&v| v == 0xDEAD_BEEF)
                    );
                    assert!(
                        dst[row * dst_stride + dst_x + w..(row + 1) * dst_stride]
                            .iter()
                            .all(|&v| v == 0xDEAD_BEEF)
                    );
                }

                for scale in [0u32, 1, 38, 128, 200, 255, 256] {
                    let mut dst_dim = alloc::vec![0xCAFE_BABEu32; dst_stride * h];
                    // SAFETY: Sub-rect fits within `dst_dim`, disjoint from `src`.
                    unsafe {
                        wc_blit::write_rect_u32_dimmed_wc(
                            dst_dim.as_mut_ptr().add(dst_x),
                            dst_stride,
                            src.as_ptr(),
                            src_stride,
                            w,
                            h,
                            scale,
                        );
                        core::arch::asm!("sfence", options(nostack, preserves_flags));
                    }
                    for row in 0..h {
                        for col in 0..w {
                            let px = src[row * src_stride + col];
                            let expected = if scale >= 256 {
                                px
                            } else {
                                let r = (((px >> 16) & 0xFF) * scale) >> 8;
                                let g = (((px >> 8) & 0xFF) * scale) >> 8;
                                let b = ((px & 0xFF) * scale) >> 8;
                                (px & 0xFF00_0000) | (r << 16) | (g << 8) | b
                            };
                            assert_eq!(
                                dst_dim[row * dst_stride + dst_x + col],
                                expected,
                                "dimmed dst_x={dst_x} w={w} scale={scale} row={row} col={col}"
                            );
                        }
                    }
                }
            }
        }
    }
}
