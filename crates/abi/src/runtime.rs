// SPDX-License-Identifier: Apache-2.0
//! Native runtime extension 1, explicit integer arrays and disjoint error range.
pub const VERSION: u64 = 1;
pub const CLOCK: u64 = 15;
pub const CONSOLE_WRITE: u64 = 16;
pub const CONSOLE_READ: u64 = 17;
pub const CONSOLE_WAIT: u64 = 18;
pub const WAIT_SET: u64 = 19;
/// Most endpoint tokens one [`WAIT_SET`] call accepts.
pub const MAX_WAIT_HANDLES: usize = 32;
pub const CONTROL: u64 = 20;
pub const INFO: u64 = 0;
pub const SPAWN: u64 = 1;
pub const START: u64 = 2;
pub const CONNECT: u64 = 3;
pub const BLOCK_GRANT: u64 = 4;
pub const CONSOLE_GRANT: u64 = 5;
pub const PROCESS: u64 = 6;
pub const KILL: u64 = 7;
pub const REAP: u64 = 8;
pub const SHUTDOWN: u64 = 9;
/// Native supervisor resource snapshot: channel/endpoint limits and live use.
pub const IPC_INFO: u64 = 10;
pub const DEVICE: u64 = 11;
pub const CLOSE_ENDPOINT: u64 = 12;
pub const MOVE_ENDPOINT: u64 = 13;
/// Spawn a dormant process from a validated ELF64 image held in a supervisor-owned VMO.
pub const SPAWN_ELF_VMO: u64 = 14;
/// Trigger ACPI S5 soft power-off after clean supervisor/kernel teardown.
pub const POWER_OFF: u64 = 15;
/// Trigger ACPI / 8042 hardware reboot after clean supervisor/kernel teardown.
pub const REBOOT: u64 = 16;
/// Query SMP per-core CPU busy ticks (`CPU0..CPU5`) and kernel ASLR entropy source.
pub const CPU_INFO: u64 = 17;
/// Query per-process ASLR memory layout (`load_base`, `stack_top`, `heap_base`, `heap_pages`).
pub const PROC_MEM: u64 = 18;
/// Query ACPI AC/battery/thermal/EC and CPU DTS power telemetry.
pub const POWER_INFO: u64 = 19;
/// Query/configure Intel HWP/P-state power mode and ACPI S3 readiness.
pub const POWER_CONTROL: u64 = 20;
/// Query kernel-probed TPM 2.0 CRB/TIS status and PCR0 boot digest.
pub const TPM_INFO: u64 = 21;
/// Spawn a dormant dynamically linked ELF64 process (`PT_INTERP`) from app + interpreter VMOs.
pub const SPAWN_DYN_ELF_VMO: u64 = 22;
/// Grant least-privilege hypervisor (`VM_*`) capability without PCI/DMA/MMIO device access.
pub const VM_GRANT: u64 = 23;
/// Query physical memory frame totals, bounded emergency reserve, and pressure level (`#280`).
pub const MEM_STATS: u64 = 24;
/// Non-blocking pressure-level query against an explicit threshold (`0..=PRESSURE_EMERGENCY`).
pub const PRESSURE_WAIT: u64 = 25;
/// Assign a supervisor-owned process to one of the three scheduling classes (`0..=2`).
pub const SCHED_SET_CLASS: u64 = 26;

/// Scheduling class constants for [`SCHED_SET_CLASS`] (`#280` / `#268`).
pub const SCHED_CLASS_INTERACTIVE: u64 = 0;
pub const SCHED_CLASS_NORMAL: u64 = 1;
pub const SCHED_CLASS_BACKGROUND: u64 = 2;

/// Memory pressure levels reported by [`MEM_STATS`] and checked by [`PRESSURE_WAIT`].
pub const PRESSURE_NORMAL: u64 = 0;
pub const PRESSURE_ELEVATED: u64 = 1;
pub const PRESSURE_CRITICAL: u64 = 2;
pub const PRESSURE_EMERGENCY: u64 = 3;

/// Upper bound on emergency reserve frames (4096 x 4 KiB = 16 MiB).
pub const EMERGENCY_RESERVE_MAX_FRAMES: u64 = 4096;
/// Clean v2 embedded catalog identifiers.
pub const SUPERVISOR: u64 = 0;
pub const SHELL: u64 = 1;
pub const VIRTIO_BLK_DRV: u64 = 2;
pub const VFS_SRV: u64 = 3;
pub const VIRTIO_VSOCK_DRV: u64 = 4;
pub const RBUS_BROKER: u64 = 5;
pub const MCP_ADAPTER: u64 = 6;
pub const VIRTIO_RNG_DRV: u64 = 7;
pub const VIRTIO_NET_DRV: u64 = 8;
pub const NET_SRV: u64 = 9;
pub const NVME_DRV: u64 = 10;
pub const COMPOSITOR: u64 = 11;
pub const VIRTIO_INPUT_DRV: u64 = 12;
pub const AHCI_DRV: u64 = 13;
pub const E1000E_DRV: u64 = 14;
pub const XHCI_DRV: u64 = 15;
pub const VIRTIO_GPU_DRV: u64 = 16;
pub const VIRTIO_SND_DRV: u64 = 17;
pub const RTL8169_DRV: u64 = 18;
pub const HDA_DRV: u64 = 19;
pub const RAMDISK_DRV: u64 = 20;
pub const PS2_DRV: u64 = 21;
pub const I2C_HID_DRV: u64 = 22;
pub const DRIVER_VM_SRV: u64 = 23;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Error {
    Denied = 0,
    Address = 1,
    Size = 2,
    Invalid = 3,
    Busy = 4,
    NotFound = 5,
    Full = 6,
    WouldBlock = 7,
    Closed = 8,
    Protocol = 9,
}

impl Error {
    pub const fn code(self) -> u64 {
        u64::MAX - 64 - self as u64
    }

    pub fn decode(value: u64) -> Result<u64, Self> {
        for e in [
            Self::Denied,
            Self::Address,
            Self::Size,
            Self::Invalid,
            Self::Busy,
            Self::NotFound,
            Self::Full,
            Self::WouldBlock,
            Self::Closed,
            Self::Protocol,
        ] {
            if value == e.code() {
                return Err(e);
            }
        }
        if value > u64::MAX - 4096 {
            Err(Self::Protocol)
        } else {
            Ok(value)
        }
    }
}

/// Strict shape validation is shared with host contract tests.
pub fn validate_control(w: [u64; 8]) -> Result<(), Error> {
    let end = match w[0] {
        INFO | IPC_INFO | SHUTDOWN | DEVICE | POWER_OFF | REBOOT | CPU_INFO | POWER_INFO
        | TPM_INFO | MEM_STATS => 1,
        SPAWN | CONSOLE_GRANT | PROCESS | PROC_MEM | KILL | REAP | VM_GRANT => 2,
        PRESSURE_WAIT => {
            if w[1] > PRESSURE_EMERGENCY {
                return Err(Error::Invalid);
            }
            2
        }
        CONNECT | CLOSE_ENDPOINT | POWER_CONTROL => 3,
        SCHED_SET_CLASS => {
            if w[1] == 0 || w[2] > SCHED_CLASS_BACKGROUND {
                return Err(Error::Invalid);
            }
            3
        }
        SPAWN_ELF_VMO => {
            if w[1] == 0 || w[2] == 0 || w[3] != 0 {
                return Err(Error::Invalid);
            }
            4
        }
        SPAWN_DYN_ELF_VMO => {
            if w[1] == 0 || w[2] == 0 || w[3] == 0 || w[4] == 0 {
                return Err(Error::Invalid);
            }
            5
        }
        START | BLOCK_GRANT | MOVE_ENDPOINT => 5,
        _ => return Err(Error::Invalid),
    };
    if w[end..].iter().any(|v| *v != 0) {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub fn encode(words: [u64; 8]) -> [u8; 64] {
    let mut bytes = [0; 64];
    for (word, b) in words.iter().zip(bytes.as_chunks_mut::<8>().0) {
        b.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

pub fn decode(bytes: &[u8]) -> Result<[u64; 8], Error> {
    if bytes.len() != 64 {
        return Err(Error::Size);
    }
    let mut words = [0; 8];
    for (word, b) in words.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*b);
    }
    Ok(words)
}
