// SPDX-License-Identifier: Apache-2.0
//! Guest PCIe MMIO binding and 64-byte Input IPC loop for `apps/i2c-hid-drv`
//! (`#![forbid(unsafe_code)]`).

use alloc::vec::Vec;
use core::sync::atomic::AtomicU32;
use rustic_sdk::{
    abi::{hw::PciListEntry, ipc as ipc_abi},
    hw::{self, DISABLE_INTX, ENABLE_BUS_MASTER, ENABLE_MEM, MmioBar, PciDevice},
    ipc::{Endpoint, Message},
    runtime as sdk_runtime, thread,
    time::monotonic_ns,
};
use rustic_ui::hid_report::HidReportKind;

use crate::{
    device::I2cHidDevice,
    discovery::{DiscoveryError, discover},
    dw_i2c::{DwI2cController, I2cError, I2cMmio, LPSS_I2C_PCI_CLASSES, is_supported_i2c_pci},
    event_queue::EventQueue,
    i2c_hid::{InputReply, InputRequest, MAX_EVENT_QUEUE, MAX_POLL_EVENTS, STATUS_INVALID},
};

const PCI_VENDOR_INTEL: u16 = 0x8086;
const MAX_CONTROLLERS: usize = 8;
/// Pauses between polls: every 10 ms tick while touched, half as often when idle.
const ACTIVE_WAIT_TICKS: u64 = 1;
const IDLE_WAIT_TICKS: u64 = 2;
/// Shortest delay worth a trip through the scheduler, whose timeouts have tick granularity.
const MIN_SLEEP_US: u64 = 2_000;

/// Process exit codes naming the furthest stage that bring-up reached.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum OpenError {
    /// No known I2C controller in the PCI inventory.
    NoController = 3,
    /// The kernel refused the claim or the Command register update.
    ClaimRefused = 4,
    /// BAR0 cannot be mapped, usually because firmware left it unassigned.
    BarUnavailable = 5,
    /// Registers read as all-ones: the function is still in a D3 power state.
    Unpowered = 6,
    /// The function is mapped but is not a working DesignWare controller.
    BadController = 7,
    NoAnswer = 8,
    BusHung = 9,
    DeviceRejected = 10,
}

impl From<DiscoveryError> for OpenError {
    fn from(error: DiscoveryError) -> Self {
        match error {
            DiscoveryError::NoAnswer => Self::NoAnswer,
            DiscoveryError::BusHung => Self::BusHung,
            DiscoveryError::Rejected => Self::DeviceRejected,
        }
    }
}

struct GuestMmio {
    bar: MmioBar,
}

impl I2cMmio for GuestMmio {
    fn len(&self) -> usize {
        self.bar.len()
    }

    fn read32(&self, offset: usize) -> Result<u32, I2cError> {
        self.bar.read32(offset).map_err(|_| I2cError::Hardware)
    }

    fn write32(&self, offset: usize, value: u32) -> Result<(), I2cError> {
        self.bar
            .write32(offset, value)
            .map_err(|_| I2cError::Hardware)
    }

    fn now_us(&self) -> u64 {
        monotonic_ns() / 1_000
    }

    fn delay_us(&self, us: u64) {
        let deadline = self.now_us().saturating_add(us);
        // Not `wait_set` on the client endpoint: a queued request would end every delay.
        let never_woken = AtomicU32::new(0);
        loop {
            let left = deadline.saturating_sub(self.now_us());
            if left == 0 {
                return;
            }
            if left < MIN_SLEEP_US {
                core::hint::spin_loop();
            } else {
                let _ = thread::futex_wait(&never_woken, 0, left * 1_000);
            }
        }
    }
}

struct LiveI2cHid {
    pci: PciDevice,
    device: I2cHidDevice<GuestMmio>,
    queue: EventQueue,
}

fn is_i2c_controller(entry: &PciListEntry) -> bool {
    is_supported_i2c_pci(entry.vendor_id, entry.device_id)
        && LPSS_I2C_PCI_CLASSES.contains(&(entry.class, entry.subclass))
}

/// Claims, enables and initializes the `index`-th function with `entry`'s PCI ID.
fn open_controller(
    entry: &PciListEntry,
    index: u64,
) -> Result<(PciDevice, DwI2cController<GuestMmio>), OpenError> {
    let pci = PciDevice::find(entry.vendor_id, entry.device_id, index)
        .map_err(|_| OpenError::ClaimRefused)?;
    pci.enable(ENABLE_MEM | ENABLE_BUS_MASTER | DISABLE_INTX)
        .map_err(|_| OpenError::ClaimRefused)?;
    let bar = pci.map_bar(0).map_err(|_| OpenError::BarUnavailable)?;
    let is_intel = entry.vendor_id == PCI_VENDOR_INTEL;
    match DwI2cController::init(GuestMmio { bar }, is_intel) {
        Ok(ctrl) => Ok((pci, ctrl)),
        Err(I2cError::Unreachable) => Err(OpenError::Unpowered),
        Err(_) => Err(OpenError::BadController),
    }
}

impl LiveI2cHid {
    fn open() -> Result<Self, OpenError> {
        let inventory = hw::list_pci_devices().map_err(|_| OpenError::ClaimRefused)?;
        let candidates: Vec<&PciListEntry> = inventory
            .iter()
            .filter(|e| is_i2c_controller(e))
            .take(MAX_CONTROLLERS)
            .collect();

        let mut error = OpenError::NoController;
        let mut functions = Vec::new();
        let mut controllers = Vec::new();
        for (position, entry) in candidates.iter().enumerate() {
            let same_id = |e: &&&PciListEntry| {
                (e.vendor_id, e.device_id) == (entry.vendor_id, entry.device_id)
            };
            let index = candidates[..position].iter().filter(same_id).count() as u64;
            match open_controller(entry, index) {
                Ok((pci, ctrl)) => {
                    functions.push(pci);
                    controllers.push(ctrl);
                }
                Err(e) => error = error.max(e),
            }
        }
        if controllers.is_empty() {
            return Err(error);
        }
        // Dropping the other functions releases their claims.
        let (index, device) = discover(controllers)?;
        Ok(Self {
            pci: functions.swap_remove(index),
            device,
            queue: EventQueue::new(MAX_EVENT_QUEUE),
        })
    }

    fn poll_hardware(&mut self) {
        let mut batch = Vec::new();
        self.device.poll_events(&mut batch);
        for event in batch {
            self.queue.push(event);
        }
    }

    fn wait_ticks(&self) -> u64 {
        if self.device.is_engaged() {
            ACTIVE_WAIT_TICKS
        } else {
            IDLE_WAIT_TICKS
        }
    }

    fn shutdown(self) {
        self.device.sleep_device();
        let _ = self.pci.release();
    }
}

fn send_reply(
    endpoint: &Endpoint,
    correlation: u64,
    reply: InputReply,
) -> Result<(), rustic_sdk::Error> {
    let message = Message::new(correlation, &reply.encode())?;
    loop {
        match endpoint.send(&message) {
            Ok(()) => return Ok(()),
            Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                sdk_runtime::wait_set(&[endpoint.token()], 1)
                    .map_err(|_| rustic_sdk::Error::Protocol)?;
            }
            Err(err) => return Err(err),
        }
    }
}

pub fn run(client_channel: u64, client_pid: u64, _reserved: u64) -> u64 {
    if client_channel == 0 {
        return 1;
    }
    let endpoint = Endpoint::from_bootstrap(client_channel);
    let mut driver = match LiveI2cHid::open() {
        Ok(d) => d,
        Err(error) => {
            let _ = endpoint.close();
            return error as u64;
        }
    };

    loop {
        // Service queued compositor IPC first so `INPUT_OP_POLL` replies immediately from
        // `driver.queue` without blocking the compositor behind synchronous I2C MMIO reads.
        match endpoint.receive() {
            Ok(msg) => {
                let correlation = msg.correlation();
                if client_pid != 0 && msg.sender() != client_pid {
                    if send_reply(&endpoint, correlation, InputReply::error(STATUS_INVALID))
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                match InputRequest::decode(msg.payload()) {
                    Err(st) => {
                        if send_reply(&endpoint, correlation, InputReply::error(st)).is_err() {
                            break;
                        }
                    }
                    Ok(InputRequest::Info) => {
                        let (kbds, ptrs) = match driver.device.kind() {
                            HidReportKind::Keyboard | HidReportKind::Consumer => (1, 0),
                            HidReportKind::Mouse
                            | HidReportKind::Touchpad
                            | HidReportKind::Generic => (0, 1),
                        };
                        if send_reply(&endpoint, correlation, InputReply::info(1, kbds, ptrs))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(InputRequest::Poll) => {
                        let events = driver.queue.take(MAX_POLL_EVENTS);
                        if send_reply(&endpoint, correlation, InputReply::events(&events)).is_err()
                        {
                            break;
                        }
                    }
                    Ok(InputRequest::Exit) => {
                        let _ = send_reply(&endpoint, correlation, InputReply::ok());
                        break;
                    }
                }
            }
            Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                driver.poll_hardware();
                if sdk_runtime::wait_set(&[endpoint.token()], driver.wait_ticks()).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let _ = endpoint.close();
    driver.shutdown();
    0
}
