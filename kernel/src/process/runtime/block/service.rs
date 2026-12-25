// SPDX-License-Identifier: Apache-2.0
use crate::{arch::memory::Memory, drivers::block::Device};
use rustic_abi::block::{Error, Operation, SECTOR, Status};
use rustic_kernel::block::{Error as DeviceError, Geometry, access::Broker};

#[derive(Clone, Copy)]
struct RamDisk {
    phys_base: u64,
    sectors: u64,
}

pub(in super::super) struct Service {
    pub(in super::super) broker: Broker,
    device: Option<Device>,
    ramdisk: Option<RamDisk>,
    geometry: Geometry,
}

impl Service {
    pub(in super::super) fn new() -> Self {
        Self {
            broker: Broker::new(),
            device: None,
            ramdisk: None,
            geometry: Geometry {
                sectors: 0,
                read_only: false,
            },
        }
    }

    pub(in super::super) fn attach_ramdisk(&mut self, phys_base: u64, sectors: u64) {
        if phys_base == 0 || sectors == 0 {
            return;
        }
        self.ramdisk = Some(RamDisk { phys_base, sectors });
        self.geometry = Geometry {
            sectors,
            read_only: false,
        };
    }

    pub(in super::super) const fn is_ramdisk(&self) -> bool {
        self.ramdisk.is_some() && self.device.is_none()
    }

    pub(in super::super) fn has_pending(&self) -> bool {
        self.broker.counts().1 > 0
    }

    pub(in super::super) fn geometry(&self) -> Result<Geometry, Error> {
        if self.device.is_none() && self.ramdisk.is_none() {
            return Err(Error::Unavailable);
        }
        Ok(self.geometry)
    }

    pub(in super::super) fn tick(&mut self, memory: &mut Memory) {
        if let Some(ram) = self.ramdisk
            && self.device.is_none()
        {
            let hhdm = memory.hhdm();
            while let Some(request) = self.broker.start() {
                match request.operation {
                    Operation::Flush => {
                        self.broker.finish(request.id, Status::Success, [0; SECTOR]);
                    }
                    Operation::Read | Operation::Write => {
                        let Some(byte_off) = request.sector.checked_mul(SECTOR as u64) else {
                            self.broker.finish(request.id, Status::Io, [0; SECTOR]);
                            continue;
                        };
                        if request.sector >= ram.sectors {
                            self.broker.finish(request.id, Status::Io, [0; SECTOR]);
                            continue;
                        }
                        let Some(addr) = ram
                            .phys_base
                            .checked_add(byte_off)
                            .and_then(|p| hhdm.checked_add(p))
                        else {
                            self.broker.finish(request.id, Status::Io, [0; SECTOR]);
                            continue;
                        };
                        if request.operation == Operation::Read {
                            let mut data = [0u8; SECTOR];
                            // SAFETY: `ram` points to a Limine-loaded `BOOTLOADER_RECLAIMABLE`
                            // module validated to cover `ram.sectors * 512` bytes, mapped RW/NX
                            // in the kernel HHDM and disjoint from `memory`'s free-frame pool.
                            // `request.sector < ram.sectors` keeps the 512-byte copy strictly
                            // within the module bounds, and `data` is disjoint stack storage.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    addr as *const u8,
                                    data.as_mut_ptr(),
                                    SECTOR,
                                );
                            }
                            self.broker.finish(request.id, Status::Success, data);
                        } else {
                            // SAFETY: Same module lifetime, HHDM validity, and bounds invariant
                            // as above; `request.data` is disjoint kernel memory and kernel block
                            // tick executes exclusively without concurrent module writers.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    request.data.as_ptr(),
                                    addr as *mut u8,
                                    SECTOR,
                                );
                            }
                            self.broker.finish(request.id, Status::Success, [0; SECTOR]);
                        }
                    }
                }
            }
            return;
        }
        if let Some(id) = self.broker.active() {
            let mut data = [0; SECTOR];
            if let Some(result) = self
                .device
                .as_mut()
                .expect("active request owns device")
                .poll_request(&mut data, id)
            {
                let status = match result {
                    Ok(()) => Status::Success,
                    Err(DeviceError::Timeout) => Status::Timeout,
                    Err(DeviceError::Protocol) => Status::Protocol,
                    Err(_) => Status::Io,
                };
                self.broker.finish(id, status, data);
                if matches!(result, Err(DeviceError::Timeout | DeviceError::Protocol)) {
                    self.recover(memory);
                }
            }
        }
        if let Some(request) = self.broker.start() {
            let Some(device) = self.device.as_mut() else {
                self.broker
                    .finish(request.id, Status::Unavailable, [0; SECTOR]);
                return;
            };
            let kind = match request.operation {
                Operation::Read => 0,
                Operation::Write => 1,
                Operation::Flush => 4,
            };
            let length = if request.operation == Operation::Flush {
                0
            } else {
                SECTOR
            };
            if let Err(error) = device.start(kind, request.sector, &request.data[..length], true) {
                crate::drivers::block::diagnostics::start_failure(
                    request.id,
                    request.owner,
                    request.operation,
                    request.sector,
                    crate::arch::interrupts::ticks(),
                    error,
                );
                self.broker
                    .finish(request.id, Status::Unavailable, [0; SECTOR]);
                if error == DeviceError::Protocol {
                    self.recover(memory);
                }
            }
        }
    }

    fn recover(&mut self, memory: &mut Memory) {
        // A reset failure deliberately retains DMA frames/PCI claim. Pending grants
        // cannot start more requests while unavailable; completions remain readable.
        if self.device.take().unwrap().shutdown(memory).is_err() {
            return;
        }
        if let Ok(device) = Device::open(memory) {
            if device.geometry() == self.geometry {
                self.device = Some(device);
            } else {
                let _ = device.shutdown(memory);
            }
        }
    }
}
