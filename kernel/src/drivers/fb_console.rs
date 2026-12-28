// SPDX-License-Identifier: Apache-2.0
//! Narrow Ring-0 volatile MMIO adapter for the early UEFI GOP boot console and
//! deadlock-free bare-metal on-screen kernel panic renderer.
//!
//! Ownership & Concurrency Invariants:
//! - `init_early` runs on line 1 of `boot::entry::run()` on the single-threaded BSP
//!   against Limine's pre-mapped HHDM GOP framebuffer so early stage logs and
//!   terminal panic/exception diagnostics work before `Memory::initialize()`.
//! - `init` runs once on the BSP immediately after `Memory::initialize()` before
//!   AP bring-up or Ring-3 execution, mapping `[phys_base, phys_base + pages)`
//!   into the permanent write-combining kernel MMIO window (`KERNEL_MMIO_BASE`) and
//!   seamlessly rebinding `CONSOLE` without clearing early line-1 logs when
//!   dimensions match.
//! - Normal early-boot logging serializes through a non-blocking atomic spin
//!   lock and stops permanently once `release_to_userspace` is called by `FB_MAP`.
//! - Terminal `render_panic` reads the `(PANIC_VA, PANIC_DESC)` slots published
//!   with `Release`/`Acquire` ordering (updated only on single-threaded BSP with
//!   IF=0) without acquiring any lock or heap memory, guaranteeing deadlock-free
//!   on-screen diagnostics on real PCs.

use crate::arch::{interrupts::Mask, memory::Memory};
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
// `PANIC_DESC` is written only during single-threaded BSP boot with IF=0
// before AP bring-up and published via `PANIC_READY`/`PANIC_VA` Release stores.
unsafe impl<T: Send> Sync for SyncCell<T> {}

static CONSOLE_LOCK: AtomicBool = AtomicBool::new(false);
static HANDED_OFF: AtomicBool = AtomicBool::new(false);
static CONSOLE: SyncCell<Option<(u64, BootConsole)>> = SyncCell(UnsafeCell::new(None));

static PANIC_READY: AtomicBool = AtomicBool::new(false);
static PANIC_VA: AtomicU64 = AtomicU64::new(0);
static PANIC_DESC: SyncCell<Option<FramebufferDesc>> = SyncCell(UnsafeCell::new(None));

const MAX_FB_BYTES: u64 = 64 * 1024 * 1024;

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
        let Some(end) = byte_offset
            .checked_add(4)
            .and_then(|end| u64::try_from(end).ok())
        else {
            return;
        };
        if end <= self.desc.size_bytes
            && let Some(addr) = (self.va_base as usize).checked_add(byte_offset)
        {
            if addr.is_multiple_of(core::mem::align_of::<u32>()) {
                let ptr = addr as *mut u32;
                // SAFETY: `va_base` covers `desc.size_bytes` bytes of a valid writable
                // UEFI GOP framebuffer mapping (Limine HHDM early, permanent write-combining
                // `KERNEL_MMIO_BASE` after `init`); `addr` is 4-byte aligned and bounds-checked.
                unsafe { ptr.write_volatile(pixel) };
            } else {
                for (i, &b) in pixel.to_le_bytes().iter().enumerate() {
                    let ptr = (addr + i) as *mut u8;
                    // SAFETY: Each byte offset lies within `[va_base, va_base + desc.size_bytes)`.
                    unsafe { ptr.write_volatile(b) };
                }
            }
        }
    }

    #[inline]
    fn write_u8(&mut self, byte_offset: usize, byte: u8) {
        if u64::try_from(byte_offset).is_ok_and(|off| off < self.desc.size_bytes)
            && let Some(addr) = (self.va_base as usize).checked_add(byte_offset)
        {
            let ptr = addr as *mut u8;
            // SAFETY: Same bounds-checked volatile GOP framebuffer invariant as `write_u32`.
            unsafe { ptr.write_volatile(byte) };
        }
    }
}

/// Initializes the line-1 early UEFI GOP console against Limine's pre-mapped
/// HHDM framebuffer address before `Memory::initialize()` runs, and immediately
/// arms the lock-free bare-metal panic/exception renderer.
pub(crate) fn init_early(
    virt_base: usize,
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u16,
    is_rgb: bool,
) -> bool {
    if virt_base == 0 || width == 0 || height == 0 || (bpp != 32 && bpp != 24) {
        return false;
    }
    let bpp_u8 = bpp as u8;
    let Some(min_pitch) = u64::from(width).checked_mul(u64::from(bpp_u8 / 8)) else {
        return false;
    };
    if u64::from(pitch) < min_pitch {
        return false;
    }
    let Some(size_bytes) = u64::from(pitch).checked_mul(u64::from(height)) else {
        return false;
    };
    if size_bytes == 0 || size_bytes > MAX_FB_BYTES {
        return false;
    }
    let Ok(size_usize) = usize::try_from(size_bytes) else {
        return false;
    };
    if virt_base.checked_add(size_usize).is_none() {
        return false;
    }
    let (red_shift, green_shift, blue_shift) = if is_rgb { (0, 8, 16) } else { (16, 8, 0) };
    let desc = FramebufferDesc {
        phys_base: 0,
        width,
        height,
        pitch,
        bpp: bpp_u8,
        red_shift,
        green_shift,
        blue_shift,
        size_bytes,
    };
    let va_base = virt_base as u64;

    // Publish lock-free panic fallback state immediately so any crash during
    // Limine inspection, IDT/PIC setup, or `Memory::initialize()` is visible on screen.
    // SAFETY: Single-threaded BSP line-1 boot before interrupts are enabled or APs start.
    unsafe {
        *PANIC_DESC.0.get() = Some(desc);
    }
    PANIC_VA.store(va_base, Ordering::Release);
    PANIC_READY.store(true, Ordering::Release);

    let mut console = BootConsole::new(desc);
    let mut sink = MmioFbSink { va_base, desc };
    console.init_screen(&mut sink, "RusticOS early UEFI GOP console");
    console.write_line(&mut sink, "RusticOS early UEFI GOP console");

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
    true
}

/// Maps the UEFI GOP framebuffer (if provided by Limine) into the permanent
/// write-combining kernel MMIO window (`KERNEL_MMIO_BASE`). When `init_early` already
/// initialized the same framebuffer geometry, rebinds `va_base` seamlessly
/// without clearing early line-1 boot logs or resetting the cursor.
pub(crate) fn init(
    memory: &mut Memory,
    fb: Option<FramebufferDesc>,
    build: &str,
    usable_bytes: u64,
) -> Option<FramebufferDesc> {
    let desc = fb?;
    let expected_size = u64::from(desc.pitch).checked_mul(u64::from(desc.height))?;
    if desc.size_bytes == 0 || desc.size_bytes > MAX_FB_BYTES || desc.size_bytes < expected_size {
        return None;
    }
    let pages = desc.size_bytes.div_ceil(PAGE_SIZE);
    let va_base = memory.map_framebuffer(desc.phys_base, pages).ok()?;
    let size_usize = usize::try_from(desc.size_bytes).ok()?;
    (va_base as usize).checked_add(size_usize)?;

    // Atomically rebind lock-free panic fallback state to permanent write-combining window.
    {
        let _guard = Mask::acquire();
        // SAFETY: Single-threaded BSP boot before AP bring-up with IF=0.
        unsafe {
            *PANIC_DESC.0.get() = Some(desc);
        }
        PANIC_VA.store(va_base, Ordering::Release);
        PANIC_READY.store(true, Ordering::Release);
    }

    let mut line_buf = [0u8; 96];
    let info_line = format_boot_info(&mut line_buf, desc, usable_bytes);

    if CONSOLE_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        // SAFETY: Protected by `CONSOLE_LOCK`.
        unsafe {
            let mut rebound = false;
            if let Some((ref mut existing_va, ref mut console)) = *CONSOLE.0.get() {
                let prev = console.desc();
                if prev.width == desc.width
                    && prev.height == desc.height
                    && prev.pitch == desc.pitch
                    && prev.bpp == desc.bpp
                    && prev.red_shift == desc.red_shift
                    && prev.green_shift == desc.green_shift
                    && prev.blue_shift == desc.blue_shift
                {
                    *existing_va = va_base;
                    let mut sink = MmioFbSink { va_base, desc };
                    console.write_str(&mut sink, "Build: ");
                    console.write_line(&mut sink, build);
                    console.write_line(&mut sink, info_line);
                    rebound = true;
                }
            }
            if !rebound {
                let mut console = BootConsole::new(desc);
                let mut sink = MmioFbSink { va_base, desc };
                console.init_screen(&mut sink, "RusticOS x86_64 - Bare-Metal UEFI Boot Console");
                console.write_str(&mut sink, "Build: ");
                console.write_line(&mut sink, build);
                console.write_line(&mut sink, info_line);
                *CONSOLE.0.get() = Some((va_base, console));
            }
        }
        CONSOLE_LOCK.store(false, Ordering::Release);
    }
    Some(desc)
}

/// Writes raw text bytes directly to the UEFI GOP console if still owned by Ring 0
/// (without re-recording into `klog`, used to mirror `Serial` output on UART-less laptops).
pub(crate) fn write_bytes(bytes: &[u8]) {
    if bytes.is_empty() || HANDED_OFF.load(Ordering::Acquire) {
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
            if let Ok(text) = core::str::from_utf8(bytes) {
                console.write_str(&mut sink, text);
            } else {
                for &b in bytes {
                    let safe = if (0x20..=0x7e).contains(&b) || matches!(b, b'\r' | b'\n' | b'\t') {
                        b
                    } else {
                        b'?'
                    };
                    let buf = [safe];
                    if let Ok(s) = core::str::from_utf8(&buf) {
                        console.write_str(&mut sink, s);
                    }
                }
            }
        }
    }
    CONSOLE_LOCK.store(false, Ordering::Release);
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
    let va_base = PANIC_VA.load(Ordering::Acquire);
    if va_base == 0 {
        return;
    }
    // SAFETY: `PANIC_DESC` was published with IF=0 before `PANIC_READY`/`PANIC_VA` Release stores.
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
