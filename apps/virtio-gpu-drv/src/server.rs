// SPDX-License-Identifier: Apache-2.0
//! IPC + shared-VMO GPU scanout dispatcher and Ring-3 event loop for `virtio-gpu-drv`.

use crate::protocol::{
    DisplayInfo, Rect, Reply, Request, STATUS_INVALID, STATUS_NO_VMO, validate_present_rect,
};

pub trait GpuBackend {
    fn info(&self) -> DisplayInfo;
    fn present(&mut self, rect: Rect, pixels: &[u8]) -> Result<u64, u64>;
}

pub fn dispatch_gpu_request(
    backend: &mut impl GpuBackend,
    request: Request,
    vmo: Option<&[u8]>,
) -> Reply {
    match request {
        Request::Info => Reply::info(backend.info()),
        Request::Present {
            x,
            y,
            w,
            h,
            vmo_offset,
        } => {
            let Some(buf) = vmo else {
                return Reply::error(STATUS_NO_VMO);
            };
            let info = backend.info();
            let requested = Rect {
                x,
                y,
                width: w,
                height: h,
            };
            let (rect, off) = match validate_present_rect(
                info.width,
                info.height,
                requested,
                vmo_offset,
                buf.len(),
            ) {
                Ok(v) => v,
                Err(status) => return Reply::error(status),
            };
            let byte_len = (rect.width as usize) * (rect.height as usize) * 4;
            match backend.present(rect, &buf[off..off + byte_len]) {
                Ok(flushes) => Reply::presented(flushes),
                Err(status) => Reply::error(status),
            }
        }
        Request::AttachVmo { .. } | Request::Exit => Reply::error(STATUS_INVALID),
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::driver::VirtioGpuDriver;
    use crate::protocol::STATUS_BOUNDS;
    use rustic_sdk::{
        abi::ipc as ipc_abi,
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
        vmo::{Vmo, VmoMapping},
    };

    const IDLE_WAIT_TICKS: u64 = 20;

    struct AttachedVmo {
        vmo: Vmo,
        mapping: VmoMapping,
        active_bytes: usize,
    }

    impl AttachedVmo {
        fn detach(self) {
            let _ = self.mapping.unmap();
            let _ = self.vmo.close();
        }

        fn slice(&self) -> Option<&[u8]> {
            self.mapping.as_slice().get(..self.active_bytes)
        }
    }

    impl GpuBackend for VirtioGpuDriver {
        fn info(&self) -> DisplayInfo {
            VirtioGpuDriver::info(self)
        }

        fn present(&mut self, rect: Rect, pixels: &[u8]) -> Result<u64, u64> {
            VirtioGpuDriver::present(self, rect, pixels)
        }
    }

    fn send_reply(
        endpoint: &Endpoint,
        correlation: u64,
        reply: Reply,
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

    fn attach_vmo(slot: &mut Option<AttachedVmo>, handle: u64, vmo_bytes: u64) -> Reply {
        if let Some(old) = slot.take() {
            old.detach();
        }
        let vmo = Vmo::from_handle(handle);
        let Ok(mapping) = vmo.map(false) else {
            let _ = vmo.close();
            return Reply::error(STATUS_INVALID);
        };
        let active_bytes = if vmo_bytes == 0 {
            mapping.len()
        } else {
            let Ok(requested) = usize::try_from(vmo_bytes) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return Reply::error(STATUS_BOUNDS);
            };
            if requested > mapping.len() {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return Reply::error(STATUS_BOUNDS);
            }
            requested
        };
        if active_bytes == 0 {
            let _ = mapping.unmap();
            let _ = vmo.close();
            return Reply::error(STATUS_BOUNDS);
        }
        *slot = Some(AttachedVmo {
            vmo,
            mapping,
            active_bytes,
        });
        Reply::attached(active_bytes as u64)
    }

    pub fn run(client_channel: u64, client_pid: u64, _: u64) -> u64 {
        if client_channel == 0 {
            return 1;
        }
        let endpoint = Endpoint::from_bootstrap(client_channel);

        let Ok(mut driver) = VirtioGpuDriver::open() else {
            let _ = endpoint.close();
            return 3;
        };

        let mut vmo_state: Option<AttachedVmo> = None;
        let wait_token = endpoint.token();

        loop {
            let msg = match endpoint.receive() {
                Ok(message) => message,
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if sdk_runtime::wait_set(&[wait_token], IDLE_WAIT_TICKS).is_ok() {
                        continue;
                    }
                    break;
                }
                Err(_) => break,
            };

            let correlation = msg.correlation();
            if client_pid != 0 && msg.sender() != client_pid {
                if send_reply(&endpoint, correlation, Reply::error(STATUS_INVALID)).is_err() {
                    break;
                }
                continue;
            }

            let request = match Request::decode(msg.payload()) {
                Ok(req) => req,
                Err(_) => {
                    if send_reply(&endpoint, correlation, Reply::error(STATUS_INVALID)).is_err() {
                        break;
                    }
                    continue;
                }
            };

            match request {
                Request::AttachVmo { handle, bytes } => {
                    let reply = attach_vmo(&mut vmo_state, handle, bytes);
                    if send_reply(&endpoint, correlation, reply).is_err() {
                        break;
                    }
                }
                Request::Exit => {
                    driver.shutdown();
                    if let Some(attached) = vmo_state.take() {
                        attached.detach();
                    }
                    let _ = send_reply(&endpoint, correlation, Reply::ok());
                    let _ = endpoint.close();
                    return 0;
                }
                other => {
                    let vmo_slice = vmo_state.as_ref().and_then(AttachedVmo::slice);
                    let reply = dispatch_gpu_request(&mut driver, other, vmo_slice);
                    if send_reply(&endpoint, correlation, reply).is_err() {
                        break;
                    }
                }
            }
        }

        driver.shutdown();
        if let Some(attached) = vmo_state.take() {
            attached.detach();
        }
        let _ = endpoint.close();
        0
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{STATUS_OK, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM};
    use alloc::vec;

    struct MockGpu {
        flushes: u64,
        last_rect: Option<Rect>,
    }

    impl GpuBackend for MockGpu {
        fn info(&self) -> DisplayInfo {
            DisplayInfo {
                width: 640,
                height: 480,
                stride: 2560,
                format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
                scanout_count: 1,
            }
        }
        fn present(&mut self, rect: Rect, pixels: &[u8]) -> Result<u64, u64> {
            assert_eq!(pixels.len(), (rect.width * rect.height * 4) as usize);
            self.flushes += 1;
            self.last_rect = Some(rect);
            Ok(self.flushes)
        }
    }

    #[test]
    fn dispatches_gpu_info_and_present() {
        let mut gpu = MockGpu {
            flushes: 0,
            last_rect: None,
        };
        let info = dispatch_gpu_request(&mut gpu, Request::Info, None);
        assert_eq!(info.words[0], STATUS_OK);
        assert_eq!(info.words[1], 640);
        assert_eq!(info.words[2], 480);

        let vmo = vec![0x7fu8; 64 * 64 * 4];
        let pres = dispatch_gpu_request(
            &mut gpu,
            Request::Present {
                x: 8,
                y: 12,
                w: 64,
                h: 64,
                vmo_offset: 0,
            },
            Some(&vmo),
        );
        assert_eq!(pres.words[0], STATUS_OK);
        assert_eq!(pres.words[1], 1);
        assert_eq!(
            gpu.last_rect,
            Some(Rect {
                x: 8,
                y: 12,
                width: 64,
                height: 64
            })
        );
    }
}
