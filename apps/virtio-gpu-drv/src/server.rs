// SPDX-License-Identifier: Apache-2.0
//! IPC + shared-VMO GPU scanout dispatcher and Ring-3 event loop for `virtio-gpu-drv`.

use crate::protocol::{
    DisplayInfo, Rect, Reply, Request, STATUS_BOUNDS, STATUS_INVALID, STATUS_NO_VMO,
    validate_mode_dimensions, validate_present_rect,
};
use crate::virgl::{MAX_SUBMIT_3D_BYTES, validate_virgl_stream};

pub trait GpuBackend {
    fn info(&self) -> DisplayInfo;
    fn present(&mut self, rect: Rect, pixels: &[u8]) -> Result<u64, u64>;
    fn set_mode(&mut self, width: u32, height: u32) -> Result<DisplayInfo, u64>;
    fn submit_3d(&mut self, ctx_id: u32, cmd_stream: &[u8]) -> Result<u64, u64>;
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
        Request::SetMode { width, height } => {
            if let Err(status) = validate_mode_dimensions(width, height) {
                return Reply::error(status);
            }
            match backend.set_mode(width, height) {
                Ok(info) => Reply::mode_set(info),
                Err(status) => Reply::error(status),
            }
        }
        Request::Submit3d {
            ctx_id,
            vmo_offset,
            byte_len,
        } => {
            let Some(buf) = vmo else {
                return Reply::error(STATUS_NO_VMO);
            };
            let len = byte_len as usize;
            if ctx_id == 0 || len == 0 || !len.is_multiple_of(4) {
                return Reply::error(STATUS_INVALID);
            }
            if len > MAX_SUBMIT_3D_BYTES {
                return Reply::error(STATUS_BOUNDS);
            }
            let Ok(off) = usize::try_from(vmo_offset) else {
                return Reply::error(STATUS_BOUNDS);
            };
            let Some(end) = off.checked_add(len) else {
                return Reply::error(STATUS_BOUNDS);
            };
            if end > buf.len() {
                return Reply::error(STATUS_BOUNDS);
            }
            if validate_virgl_stream(&buf[off..end]).is_err() {
                return Reply::error(STATUS_INVALID);
            }
            match backend.submit_3d(ctx_id, &buf[off..end]) {
                Ok(count) => Reply::submitted_3d(count),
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

        fn set_mode(&mut self, width: u32, height: u32) -> Result<DisplayInfo, u64> {
            VirtioGpuDriver::set_mode(self, width, height)
        }

        fn submit_3d(&mut self, ctx_id: u32, cmd_stream: &[u8]) -> Result<u64, u64> {
            VirtioGpuDriver::submit_3d(self, ctx_id, cmd_stream)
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
    use crate::protocol::{
        DEFAULT_VSYNC_HZ, STATUS_OK, STATUS_UNSUPPORTED, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
    };
    use crate::virgl::encode_virgl_nop_stream;
    use alloc::vec;

    struct MockGpu {
        width: u32,
        height: u32,
        virgl_enabled: bool,
        flushes: u64,
        submits_3d: u64,
        last_rect: Option<Rect>,
    }

    impl GpuBackend for MockGpu {
        fn info(&self) -> DisplayInfo {
            DisplayInfo {
                width: self.width,
                height: self.height,
                stride: self.width * 4,
                format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
                scanout_count: 1,
                virgl_enabled: self.virgl_enabled,
                vsync_hz: DEFAULT_VSYNC_HZ,
            }
        }
        fn present(&mut self, rect: Rect, pixels: &[u8]) -> Result<u64, u64> {
            assert_eq!(pixels.len(), (rect.width * rect.height * 4) as usize);
            self.flushes += 1;
            self.last_rect = Some(rect);
            Ok(self.flushes)
        }
        fn set_mode(&mut self, width: u32, height: u32) -> Result<DisplayInfo, u64> {
            self.width = width;
            self.height = height;
            Ok(self.info())
        }
        fn submit_3d(&mut self, _ctx_id: u32, _cmd_stream: &[u8]) -> Result<u64, u64> {
            if !self.virgl_enabled {
                return Err(STATUS_UNSUPPORTED);
            }
            self.submits_3d += 1;
            Ok(self.submits_3d)
        }
    }

    #[test]
    fn dispatches_gpu_info_present_dynamic_mode_and_virgl_submit_3d() {
        let mut gpu = MockGpu {
            width: 640,
            height: 480,
            virgl_enabled: false,
            flushes: 0,
            submits_3d: 0,
            last_rect: None,
        };
        let info = dispatch_gpu_request(&mut gpu, Request::Info, None);
        assert_eq!(info.words[0], STATUS_OK);
        assert_eq!(info.words[1], 640);
        assert_eq!(info.words[2], 480);
        assert_eq!(info.words[6], (u64::from(DEFAULT_VSYNC_HZ)) << 8);

        // Dynamic modeset to 1280x800 and 1920x1080.
        let m1 = dispatch_gpu_request(
            &mut gpu,
            Request::SetMode {
                width: 1280,
                height: 800,
            },
            None,
        );
        assert_eq!(m1.words[0], STATUS_OK);
        assert_eq!(m1.words[1], 1280);
        assert_eq!(m1.words[2], 800);
        assert_eq!(m1.words[3], 1280 * 4);

        let m2 = dispatch_gpu_request(
            &mut gpu,
            Request::SetMode {
                width: 1920,
                height: 1080,
            },
            None,
        );
        assert_eq!(m2.words[0], STATUS_OK);
        assert_eq!(m2.words[1], 1920);
        assert_eq!(m2.words[2], 1080);

        // Out-of-bounds mode rejected cleanly.
        let bad = dispatch_gpu_request(
            &mut gpu,
            Request::SetMode {
                width: 2560,
                height: 1440,
            },
            None,
        );
        assert_eq!(bad.words[0], STATUS_BOUNDS);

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

        // VirGL Submit3d cleanly returns STATUS_UNSUPPORTED on 2D-only GPU, succeeds when enabled.
        let nop = encode_virgl_nop_stream();
        let s_unsup = dispatch_gpu_request(
            &mut gpu,
            Request::Submit3d {
                ctx_id: 1,
                vmo_offset: 0,
                byte_len: 4,
            },
            Some(&nop),
        );
        assert_eq!(s_unsup.words[0], STATUS_UNSUPPORTED);

        gpu.virgl_enabled = true;
        let s_ok = dispatch_gpu_request(
            &mut gpu,
            Request::Submit3d {
                ctx_id: 1,
                vmo_offset: 0,
                byte_len: 4,
            },
            Some(&nop),
        );
        assert_eq!(s_ok.words[0], STATUS_OK);
        assert_eq!(s_ok.words[1], 1);

        // Full VirGL 3D draw command stream submits cleanly; truncated header is rejected.
        let mut stream = crate::virgl::VirglCmdStream::new();
        stream
            .set_viewport_state(0, &[crate::virgl::ViewportState::from_dims(360, 240)])
            .clear(
                crate::virgl::PIPE_CLEAR_COLOR0,
                [0.1, 0.2, 0.3, 1.0],
                1.0,
                0,
            )
            .draw_vbo(crate::virgl::DrawVboDesc {
                start: 0,
                count: 36,
                mode: crate::virgl::PIPE_PRIM_TRIANGLES,
                indexed: false,
                instance_count: 1,
                index_bias: 0,
                start_instance: 0,
                min_index: 0,
                max_index: 35,
            });
        let raw = stream.to_le_bytes().unwrap();
        let s_draw = dispatch_gpu_request(
            &mut gpu,
            Request::Submit3d {
                ctx_id: 1,
                vmo_offset: 0,
                byte_len: raw.len() as u32,
            },
            Some(&raw),
        );
        assert_eq!(s_draw.words[0], STATUS_OK);
        assert_eq!(s_draw.words[1], 2);

        let bad_hdr = crate::virgl::virgl_cmd0(crate::virgl::VIRGL_CCMD_CLEAR, 0, 8).to_le_bytes();
        let s_bad = dispatch_gpu_request(
            &mut gpu,
            Request::Submit3d {
                ctx_id: 1,
                vmo_offset: 0,
                byte_len: 4,
            },
            Some(&bad_hdr),
        );
        assert_eq!(s_bad.words[0], STATUS_INVALID);
    }
}
