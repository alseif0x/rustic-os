// SPDX-License-Identifier: Apache-2.0
//! Narrow Ring-0 volatile MMIO adapter for the early UEFI GOP boot console and
//! deadlock-free bare-metal on-screen kernel panic renderer.
//!
//! Ownership & Concurrency Invariants:
//! - `init` runs once on the BSP immediately after `Memory::initialize` before
//!   AP bring-up or Ring-3 execution, mapping `[phys_base, phys_base + pages)`
//!   into the permanent uncached kernel MMIO window (`KERNEL_MMIO_BASE`).
//! - Normal early-boot logging serializes through a non-blocking atomic spin
//!   lock and stops permanently once `release_to_userspace` is called by `FB_MAP`.
//! - Terminal `render_panic` reads the immutable `(PANIC_VA, PANIC_DESC)` slots
//!   published with `Release`/`Acquire` ordering without acquiring any lock or
//!   heap memory, guaranteeing deadlock-free on-screen diagnostics on real PCs.

use crate::arch::memory::Memory;
use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use rustic_kernel::{
    boot::fb_console::{BootConsole, FbPixelSink, render_panic_screen_with_log},
    hw::FramebufferDesc,
    memory::PAGE_SIZE,
};

struct SyncCell<T>(UnsafeCell<T>);
// SAFETY: `CONSOLE` is mutated exclusively while `CONSOLE_LOCK` is held;
// `PANIC_DESC` is written once in single-threaded BSP `init` before
// `PANIC_READY.store(true, Release)` and read-only afterwards.
unsafe impl<T: Send> Sync for SyncCell<T> {}

static CONSOLE_LOCK: AtomicBool = AtomicBool::new(false);
static HANDED_OFF: AtomicBool = AtomicBool::new(false);
static CONSOLE: SyncCell<Option<(u64, BootConsole)>> = SyncCell(UnsafeCell::new(None));

static PANIC_READY: AtomicBool = AtomicBool::new(false);
static PANIC_VA: AtomicU64 = AtomicU64::new(0);
static PANIC_DESC: SyncCell<Option<FramebufferDesc>> = SyncCell(UnsafeCell::new(None));

struct MmioFbSink {
    va_base: u64,
    desc: FramebufferDesc,
}

impl FbPixelSink for MmioFbSink {
    #[inline]
    fn desc(&self) -> FramebufferDesc {
        self.desc
    }

    #[inline]
    fn write_u32(&mut self, byte_offset: usize, pixel: u32) {
        if byte_offset
            .checked_add(4)
            .is_some_and(|end| end as u64 <= self.desc.size_bytes)
        {
            let ptr = (self.va_base as usize + byte_offset) as *mut u32;
            // SAFETY: `va_base` is a permanent uncached writable kernel MMIO mapping
            // covering `desc.size_bytes` bytes of the UEFI GOP framebuffer; volatile
            // scalar writes avoid creating Rust references to MMIO.
            unsafe { ptr.write_volatile(pixel) };
        }
    }

    #[inline]
    fn write_u8(&mut self, byte_offset: usize, byte: u8) {
        if (byte_offset as u64) < self.desc.size_bytes {
            let ptr = (self.va_base as usize + byte_offset) as *mut u8;
            // SAFETY: Same permanent uncached GOP MMIO bounds invariant as `write_u32`.
            unsafe { ptr.write_volatile(byte) };
        }
    }
}

/// Maps the UEFI GOP framebuffer (if provided by Limine) into the kernel MMIO
/// window and paints the early Ring-0 boot console banner.
pub(crate) fn init(
    memory: &mut Memory,
    fb: Option<FramebufferDesc>,
    build: &str,
    usable_bytes: u64,
) -> Option<FramebufferDesc> {
    let desc = fb?;
    let pages = desc.size_bytes.div_ceil(PAGE_SIZE);
    let va_base = memory.map_mmio(desc.phys_base, pages).ok()?;

    // Publish lock-free panic fallback state before enabling normal logging.
    // SAFETY: Single-threaded BSP early boot before `PANIC_READY` becomes `true`.
    unsafe {
        *PANIC_DESC.0.get() = Some(desc);
    }
    PANIC_VA.store(va_base, Ordering::Relaxed);
    PANIC_READY.store(true, Ordering::Release);

    let mut console = BootConsole::new(desc);
    let mut sink = MmioFbSink { va_base, desc };
    console.init_screen(&mut sink, "RusticOS x86_64 - Bare-Metal UEFI Boot Console");
    console.write_str(&mut sink, "Build: ");
    console.write_line(&mut sink, build);
    let mut line_buf = [0u8; 96];
    let info_line = format_boot_info(&mut line_buf, desc, usable_bytes);
    console.write_line(&mut sink, info_line);

    if CONSOLE_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        // SAFETY: Protected by `CONSOLE_LOCK`.
        unsafe {
            *CONSOLE.0.get() = Some((va_base, console));
        }
        CONSOLE_LOCK.store(false, Ordering::Release);
    }
    Some(desc)
}

/// Appends one early-boot status line to the UEFI GOP console if still owned by Ring 0,
/// mirroring it into the global Ring-0 kernel log ring (`dmesg`).
pub(crate) fn log_line(line: &str) {
    crate::drivers::klog::record(line.as_bytes());
    if !line.ends_with('\n') {
        crate::drivers::klog::record(b"\n");
    }
    if HANDED_OFF.load(Ordering::Acquire) {
        return;
    }
    if CONSOLE_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    // SAFETY: Exclusively protected by `CONSOLE_LOCK`.
    unsafe {
        if let Some((va_base, ref mut console)) = *CONSOLE.0.get() {
            let mut sink = MmioFbSink {
                va_base,
                desc: console.desc(),
            };
            console.write_line(&mut sink, line);
        }
    }
    CONSOLE_LOCK.store(false, Ordering::Release);
}

/// Yields the UEFI GOP framebuffer to Ring-3 userspace (`compositor` `FB_MAP`)
/// so Ring-0 early logging never overwrites graphical desktop frames.
pub(crate) fn release_to_userspace() {
    HANDED_OFF.store(true, Ordering::Release);
}

/// Terminal deadlock-free panic / fatal screen renderer (zero locks, zero heap).
pub(crate) fn render_panic(build: &str, banner: &str, message: &str) {
    if !PANIC_READY.load(Ordering::Acquire) {
        return;
    }
    HANDED_OFF.store(true, Ordering::Release);
    let va_base = PANIC_VA.load(Ordering::Relaxed);
    if va_base == 0 {
        return;
    }
    // SAFETY: `PANIC_DESC` is immutable after `PANIC_READY` becomes `true`.
    let Some(desc) = (unsafe { *PANIC_DESC.0.get() }) else {
        return;
    };
    // Prefer the rich global Ring-0 `klog` tail (`dmesg`), falling back to `CONSOLE`'s
    // early boot log ring if `klog` is empty or contended — strictly non-blocking so
    // bare-metal panic rendering can never deadlock.
    let log_snapshot = crate::drivers::klog::snapshot_console_ring().or_else(|| {
        if CONSOLE_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            // SAFETY: Protected by `CONSOLE_LOCK`.
            let snap = unsafe { (*CONSOLE.0.get()).as_ref().map(|(_, con)| *con.log_ring()) };
            CONSOLE_LOCK.store(false, Ordering::Release);
            snap
        } else {
            None
        }
    });
    let mut sink = MmioFbSink { va_base, desc };
    render_panic_screen_with_log(&mut sink, build, banner, message, log_snapshot.as_ref());
}

fn format_boot_info(buf: &mut [u8; 96], desc: FramebufferDesc, usable_bytes: u64) -> &str {
    let mut len = 0usize;
    len += copy_bytes(&mut buf[len..], b"Display: ");
    len += write_u64(&mut buf[len..], u64::from(desc.width));
    len += copy_bytes(&mut buf[len..], b"x");
    len += write_u64(&mut buf[len..], u64::from(desc.height));
    len += copy_bytes(&mut buf[len..], b"@");
    len += write_u64(&mut buf[len..], u64::from(desc.bpp));
    len += copy_bytes(&mut buf[len..], b"bpp UEFI GOP | RAM: ");
    len += write_u64(&mut buf[len..], usable_bytes / (1024 * 1024));
    len += copy_bytes(&mut buf[len..], b" MiB usable");
    core::str::from_utf8(&buf[..len]).unwrap_or("UEFI GOP ready")
}

fn copy_bytes(dst: &mut [u8], src: &[u8]) -> usize {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    n
}

fn write_u64(dst: &mut [u8], mut n: u64) -> usize {
    let mut digits = [0u8; 20];
    let mut count = 0usize;
    if n == 0 {
        digits[0] = b'0';
        count = 1;
    } else {
        while n > 0 && count < digits.len() {
            digits[count] = b'0' + (n % 10) as u8;
            n /= 10;
            count += 1;
        }
    }
    let mut written = 0usize;
    while written < count && written < dst.len() {
        dst[written] = digits[count - 1 - written];
        written += 1;
    }
    written
}
