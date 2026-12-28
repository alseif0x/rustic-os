// SPDX-License-Identifier: Apache-2.0
pub(crate) mod amd_vi;
pub(crate) mod apic;
mod cache;
pub(crate) mod entropy;
pub(crate) mod fpu;
pub(crate) mod interrupts;
mod io;
pub(crate) mod iommu;
pub(crate) mod memory;
pub(crate) mod msr;
pub(crate) mod pci;
pub(crate) mod pcie;
pub(crate) mod percpu;
pub(crate) mod power;
pub(crate) mod rtc;
mod serial;
pub(crate) mod smp;
pub(crate) mod svm;
pub(crate) mod tpm2;
pub(crate) mod vmx;

pub(crate) use serial::Serial;

/// Stop this CPU with maskable interrupts disabled.
pub(crate) fn halt() -> ! {
    loop {
        // SAFETY: Kernel runs at ring 0. This is a terminal path with IF disabled.
        unsafe { core::arch::asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

/// Polled write on the R0 UART for the terminal panic path only. It exists so a
/// panic that interrupts a fixture holding the `Serial` token still reports the
/// reason instead of exiting silently. It never waits forever: a stuck
/// transmitter drops the remaining bytes because the machine is already dying.
pub(crate) fn panic_bytes(bytes: &[u8]) {
    // SAFETY: Ring-0 terminal path. The UART line is either unclaimed or owned by
    // the panicking fixture, which cannot run again; polling cannot deadlock and
    // no other writer is scheduled.
    unsafe {
        for byte in bytes {
            for _ in 0..100_000 {
                if io::read_u8(0x3f8 + 5) & 0x20 != 0 {
                    io::write_u8(0x3f8, *byte);
                    break;
                }
            }
        }
    }
}

/// QEMU test device only. Physical machines need a different shutdown mechanism.
pub(crate) fn test_exit(code: u32) -> ! {
    // SAFETY: R0 reserves 0xf4 for isa-debug-exit; this binary is for R0 only.
    unsafe { io::write_u32(0xf4, code) };
    halt()
}

/// Reads an 8-bit register strictly from allowlisted legacy PS/2 i8042 ports (`0x60`/`0x64`).
pub(crate) fn ps2_read_u8(port: u16) -> Option<u8> {
    if !rustic_abi::hw::is_allowed_io_port(port) {
        return None;
    }
    // SAFETY: Caller is the Ring-0 syscall gate after checking `process.allow_device`
    // and restricting `port` strictly to i8042 `0x60`/`0x64`.
    Some(unsafe { io::read_u8(port) })
}

/// Writes an 8-bit register strictly to allowlisted legacy PS/2 i8042 ports (`0x60`/`0x64`).
pub(crate) fn ps2_write_u8(port: u16, value: u8) -> bool {
    if !rustic_abi::hw::is_allowed_io_port(port) {
        return false;
    }
    // SAFETY: Caller is the Ring-0 syscall gate after checking `process.allow_device`
    // and restricting `port` strictly to i8042 `0x60`/`0x64`.
    unsafe { io::write_u8(port, value) };
    true
}
