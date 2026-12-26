// SPDX-License-Identifier: Apache-2.0
//! Guest PCIe MMIO binding and 64-byte Input IPC loop for `apps/i2c-hid-drv`
//! (`#![forbid(unsafe_code)]`).

use alloc::{collections::VecDeque, vec::Vec};
use rustic_sdk::{
    abi::{hw as hw_abi, ipc as ipc_abi},
    hw::{self, DISABLE_INTX, ENABLE_BUS_MASTER, ENABLE_MEM, MmioBar, PciDevice},
    ipc::{Endpoint, Message},
    runtime as sdk_runtime,
};
use rustic_ui::hid_report::{HidEvdevEvent, HidReportKind};

use crate::{
    dw_i2c::{DwI2cController, I2cError, I2cMmio, PCI_CLASS_SERIAL_OTHER, is_supported_i2c_pci},
    i2c_hid::{
        COMMON_HID_DESC_REGS, COMMON_TOUCHPAD_ADDRS, I2cHidDevice, InputReply, InputRequest,
        MAX_EVENT_QUEUE, MAX_POLL_EVENTS, STATUS_INVALID,
    },
};

const MAX_PCI_SCAN: u64 = 16;
const IDLE_WAIT_TICKS: u64 = 4;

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
}

struct LiveI2cHid {
    pci: PciDevice,
    device: I2cHidDevice<GuestMmio>,
    queue: VecDeque<HidEvdevEvent>,
}

impl LiveI2cHid {
    fn open() -> Result<Self, u64> {
        for index in 0..MAX_PCI_SCAN {
            let pci = match PciDevice::find(hw_abi::PCI_MATCH_CLASS, PCI_CLASS_SERIAL_OTHER, index)
            {
                Ok(dev) => dev,
                Err(hw::Error::NotFound | hw::Error::Denied) => break,
                Err(_) => continue,
            };
            let Ok(info) = pci.info() else {
                let _ = pci.release();
                continue;
            };
            if !is_supported_i2c_pci(info.vendor_id, info.device_id) {
                let _ = pci.release();
                continue;
            }
            if pci
                .enable(ENABLE_MEM | ENABLE_BUS_MASTER | DISABLE_INTX)
                .is_err()
            {
                let _ = pci.release();
                continue;
            }
            let Ok(bar) = pci.map_bar(0) else {
                let _ = pci.release();
                continue;
            };
            let is_intel = info.vendor_id == 0x8086;
            let Ok(mut ctrl) = DwI2cController::init(GuestMmio { bar }, is_intel) else {
                let _ = pci.release();
                continue;
            };

            let mut found = None;
            'probe: for &addr7 in COMMON_TOUCHPAD_ADDRS {
                for &desc_reg in COMMON_HID_DESC_REGS {
                    match I2cHidDevice::probe_at(ctrl, addr7, desc_reg) {
                        Ok(dev) => {
                            found = Some(dev);
                            break 'probe;
                        }
                        Err((returned_ctrl, _)) => {
                            ctrl = returned_ctrl;
                        }
                    }
                }
            }
            if let Some(device) = found {
                return Ok(Self {
                    pci,
                    device,
                    queue: VecDeque::with_capacity(MAX_EVENT_QUEUE),
                });
            }
            let _ = pci.release();
        }
        Err(3)
    }

    fn poll_hardware(&mut self) {
        let mut batch = Vec::new();
        self.device.poll_events(&mut batch);
        for ev in batch {
            if self.queue.len() >= MAX_EVENT_QUEUE {
                let _ = self.queue.pop_front();
            }
            self.queue.push_back(ev);
        }
    }

    fn drain_events(&mut self) -> ([HidEvdevEvent; MAX_POLL_EVENTS], usize) {
        self.poll_hardware();
        let mut out = [HidEvdevEvent::new(0, 0, 0); MAX_POLL_EVENTS];
        let mut count = 0usize;
        while count < MAX_POLL_EVENTS {
            let Some(ev) = self.queue.pop_front() else {
                break;
            };
            out[count] = ev;
            count += 1;
        }
        (out, count)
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
        Err(code) => {
            let _ = endpoint.close();
            return code;
        }
    };

    loop {
        driver.poll_hardware();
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
                        let (events, count) = driver.drain_events();
                        if send_reply(&endpoint, correlation, InputReply::events(&events[..count]))
                            .is_err()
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
                if sdk_runtime::wait_set(&[endpoint.token()], IDLE_WAIT_TICKS).is_err() {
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
