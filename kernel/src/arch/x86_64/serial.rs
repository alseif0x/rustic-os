// SPDX-License-Identifier: Apache-2.0
use super::io;
use core::{
    fmt,
    sync::atomic::{AtomicBool, Ordering},
};

static INITIALIZED: AtomicBool = AtomicBool::new(false);
static CLAIMED: AtomicBool = AtomicBool::new(false);
static UART_PRESENT: AtomicBool = AtomicBool::new(true);
const COM1: u16 = 0x3f8;
const COM1_LSR: u16 = COM1 + 5;
const COM1_SCR: u16 = COM1 + 7;

/// Sole owner of R0's polled UART. No locks, interrupts, or allocation.
pub(crate) struct Serial;

/// Probe COM1 (`0x3F8`) via LSR floating-bus detection (`0x3FD == 0xFF`) and
/// 16550A scratch-register (`0x3FF`) round-trip (`0xA5` / `0x5A`), then program
/// 115200 8N1 FIFO mode only when real UART hardware responds.
///
/// # Safety
/// Caller executes at ring 0 and exclusively owns the COM1 I/O port range
/// (`0x3F8..=0x3FF`) during one-time bootstrap initialization.
unsafe fn probe_and_init_uart() -> bool {
    // SAFETY: Caller guarantees exclusive ring-0 ownership of COM1 ports.
    unsafe {
        // On modern laptops without an LPC 16550A UART, reading LSR returns 0xFF (floating bus).
        if io::read_u8(COM1_LSR) == 0xff {
            return false;
        }
        let orig_scr = io::read_u8(COM1_SCR);
        io::write_u8(COM1_SCR, 0xa5);
        let read_a5 = io::read_u8(COM1_SCR);
        io::write_u8(COM1_SCR, 0x5a);
        let read_5a = io::read_u8(COM1_SCR);
        if read_a5 != 0xa5 || read_5a != 0x5a {
            return false;
        }
        io::write_u8(COM1_SCR, orig_scr);

        io::write_u8(COM1 + 1, 0x00);
        io::write_u8(COM1 + 3, 0x80);
        io::write_u8(COM1, 0x01);
        io::write_u8(COM1 + 1, 0x00);
        io::write_u8(COM1 + 3, 0x03);
        io::write_u8(COM1 + 2, 0xc7);
        io::write_u8(COM1 + 4, 0x0b);
    }
    true
}

impl Serial {
    /// Probe COM1 hardware presence and initialize the 16550A UART once.
    /// Returns `true` if a physical/emulated 16550A UART responded at `0x3F8`.
    pub(crate) fn init() -> bool {
        let _guard = Self::take();
        Self::is_present()
    }

    /// Returns `true` if COM1 (`0x3F8`) passed the 16550A presence probe.
    pub(crate) fn is_present() -> bool {
        UART_PRESENT.load(Ordering::Acquire)
    }

    pub(crate) fn take() -> Option<Self> {
        if CLAIMED.swap(true, Ordering::AcqRel) {
            return None;
        }
        if !INITIALIZED.swap(true, Ordering::AcqRel) {
            // SAFETY: Single claimed UART token in ring-0 boot environment.
            let present = unsafe { probe_and_init_uart() };
            UART_PRESENT.store(present, Ordering::Release);
        }
        Some(Self)
    }

    pub(crate) fn ready(&self) -> bool {
        if !UART_PRESENT.load(Ordering::Acquire) {
            return false;
        }
        // SAFETY: Token owns this R0 UART; polling never consumes input.
        let lsr = unsafe { io::read_u8(COM1_LSR) };
        lsr != 0xff && (lsr & 1 != 0)
    }
    pub(crate) fn read(&mut self) -> Option<u8> {
        if !self.ready() {
            return None;
        }
        // SAFETY: UART has a byte and this token exclusively owns its receive register.
        Some(unsafe { io::read_u8(COM1) })
    }
    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> fmt::Result {
        if !UART_PRESENT.load(Ordering::Acquire) {
            crate::drivers::klog::record(bytes);
            crate::drivers::fb_console::write_bytes(bytes);
            return Ok(());
        }
        for b in bytes {
            self.byte(*b)?;
        }
        Ok(())
    }
    fn byte(&mut self, byte: u8) -> fmt::Result {
        if !UART_PRESENT.load(Ordering::Acquire) {
            return Ok(());
        }
        for _ in 0..100_000 {
            // SAFETY: This token exclusively owns the configured R0 UART.
            let lsr = unsafe { io::read_u8(COM1_LSR) };
            if lsr == 0xff {
                return Ok(());
            }
            if lsr & 0x20 != 0 {
                // SAFETY: UART reports transmit capacity; token owns the port.
                unsafe { io::write_u8(COM1, byte) };
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(fmt::Error)
    }

    /// Drain the UART before exiting QEMU. Bounded even if the device fails.
    pub(crate) fn flush(&mut self) {
        if !UART_PRESENT.load(Ordering::Acquire) {
            return;
        }
        for _ in 0..100_000 {
            // SAFETY: The token owns this R0 UART register.
            let lsr = unsafe { io::read_u8(COM1_LSR) };
            if lsr == 0xff || (lsr & 0x40 != 0) {
                break;
            }
            core::hint::spin_loop();
        }
    }
}

impl fmt::Write for Serial {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        crate::drivers::klog::record(text.as_bytes());
        if !UART_PRESENT.load(Ordering::Acquire) {
            crate::drivers::fb_console::write_bytes(text.as_bytes());
            return Ok(());
        }
        for byte in text.bytes() {
            if byte == b'\n' {
                self.byte(b'\r')?;
            }
            self.byte(byte)?;
        }
        Ok(())
    }
}

impl Drop for Serial {
    fn drop(&mut self) {
        CLAIMED.store(false, Ordering::Release);
    }
}
