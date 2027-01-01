// SPDX-License-Identifier: Apache-2.0
//! Guest Ring-3 compositor IPC server and hardware display/input event loop.

use super::*;
use rustic_sdk::{
    abi::{ipc as ipc_abi, runtime as rt_abi},
    hw::Framebuffer,
    ipc::{Endpoint, Message},
    runtime as sdk_runtime,
    vmo::{RIGHT_MAP, RIGHT_READ, Vmo, VmoMapping},
};

const IDLE_WAIT_TICKS: u64 = 50;
const INPUT_WAIT_TICKS: u64 = 1;
/// While the user is interacting, drivers are polled every tick so motion stays smooth.
const INPUT_ACTIVE_WAIT_TICKS: u64 = 1;
const INPUT_ACTIVE_WINDOW_TICKS: u64 = 50;
const ANIM_WAIT_TICKS: u64 = 1;
const INPUT_OP_INFO: u64 = 2;
const INPUT_OP_POLL: u64 = 3;
const INPUT_OP_EXIT: u64 = 4;
const INPUT_STATUS_OK: u64 = 0;
const INPUT_RPC_TIMEOUT_TICKS: u64 = 25;
const REPLY_SEND_TIMEOUT_TICKS: u64 = 200;

const GPU_OP_ATTACH_VMO: u64 = 1;
const GPU_OP_INFO: u64 = 2;
const GPU_OP_PRESENT: u64 = 3;
const GPU_OP_EXIT: u64 = 4;
const GPU_OP_SET_MODE: u64 = 5;
const GPU_STATUS_OK: u64 = 0;
/// 256 pages = 1 MiB staging VMO (4x fewer IPC strips per 1920x1080 full-frame present).
const GPU_STAGING_PAGES: u64 = 256;
const GPU_RPC_TIMEOUT_TICKS: u64 = 250;
/// Cooperative 60 Hz frame pacing budget (`16 ms` -> alternating 1..=2 ticks on 100 Hz clock).
const FRAME_PACING_MS: u64 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputRpcError {
    Timeout,
    Closed,
}

struct InputClient {
    endpoint: Endpoint,
    next_corr: u64,
    backoff: InputBackoffState,
}

impl InputClient {
    fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            next_corr: 1,
            backoff: InputBackoffState::default(),
        }
    }

    fn rpc(&mut self, words: [u64; 8]) -> Result<[u64; 8], InputRpcError> {
        let corr = self.next_corr;
        self.next_corr = corr.wrapping_add(1).max(1);
        let encoded = rt_abi::encode(words);
        let msg = Message::new(corr, &encoded).map_err(|_| InputRpcError::Closed)?;
        let deadline = sdk_runtime::clock().saturating_add(INPUT_RPC_TIMEOUT_TICKS);

        loop {
            match self.endpoint.send(&msg) {
                Ok(()) => break,
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if sdk_runtime::clock() >= deadline {
                        return Err(InputRpcError::Timeout);
                    }
                    sdk_runtime::wait_set(&[self.endpoint.token()], 2)
                        .map_err(|_| InputRpcError::Closed)?;
                }
                Err(_) => return Err(InputRpcError::Closed),
            }
        }

        loop {
            match self.endpoint.receive() {
                Ok(reply) => {
                    if reply.correlation() < corr {
                        // Discard stale reply from an earlier timed-out poll and keep waiting.
                        continue;
                    }
                    if reply.correlation() != corr {
                        return Err(InputRpcError::Timeout);
                    }
                    return rt_abi::decode(reply.payload()).map_err(|_| InputRpcError::Closed);
                }
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if sdk_runtime::clock() >= deadline {
                        return Err(InputRpcError::Timeout);
                    }
                    sdk_runtime::wait_set(&[self.endpoint.token()], 2)
                        .map_err(|_| InputRpcError::Closed)?;
                }
                Err(_) => return Err(InputRpcError::Closed),
            }
        }
    }

    fn info(&mut self) -> Option<u64> {
        let reply = self.rpc([INPUT_OP_INFO, 0, 0, 0, 0, 0, 0, 0]).ok()?;
        (reply[0] == INPUT_STATUS_OK).then_some(reply[1])
    }

    fn poll(&mut self) -> Result<(usize, [u64; 6]), InputRpcError> {
        let reply = self.rpc([INPUT_OP_POLL, 0, 0, 0, 0, 0, 0, 0])?;
        if reply[0] != INPUT_STATUS_OK {
            return Err(InputRpcError::Timeout);
        }
        let count = (reply[1] as usize).min(6);
        Ok((
            count,
            [reply[2], reply[3], reply[4], reply[5], reply[6], reply[7]],
        ))
    }

    fn shutdown(mut self) {
        let _ = self.rpc([INPUT_OP_EXIT, 0, 0, 0, 0, 0, 0, 0]);
        let _ = self.endpoint.close();
    }
}

struct VirtioGpuClient {
    endpoint: Option<Endpoint>,
    vmo: Option<Vmo>,
    mapping: Option<VmoMapping>,
    width: u32,
    height: u32,
    stride: u32,
    virgl: bool,
    vsync_hz: u32,
    next_corr: u64,
}

impl VirtioGpuClient {
    fn open(gpu_ep: u64) -> Option<Self> {
        let endpoint = Endpoint::from_bootstrap(gpu_ep);
        let mut client = Self {
            endpoint: Some(endpoint),
            vmo: None,
            mapping: None,
            width: 0,
            height: 0,
            stride: 0,
            virgl: false,
            vsync_hz: 60,
            next_corr: 1,
        };
        let Ok(info) = client.rpc([GPU_OP_INFO, 0, 0, 0, 0, 0, 0, 0]) else {
            client.shutdown_inner();
            return None;
        };
        if info[0] != GPU_STATUS_OK {
            client.shutdown_inner();
            return None;
        }
        let Ok(width) = u32::try_from(info[1]) else {
            client.shutdown_inner();
            return None;
        };
        let Ok(height) = u32::try_from(info[2]) else {
            client.shutdown_inner();
            return None;
        };
        let Ok(stride) = u32::try_from(info[3]) else {
            client.shutdown_inner();
            return None;
        };
        if width == 0 || height == 0 || stride != width.saturating_mul(4) {
            client.shutdown_inner();
            return None;
        }
        let Ok(vmo) = Vmo::create(GPU_STAGING_PAGES) else {
            client.shutdown_inner();
            return None;
        };
        let Ok(mapping) = vmo.map(true) else {
            let _ = vmo.close();
            client.shutdown_inner();
            return None;
        };
        let peer_handle = {
            let Some(ep) = client.endpoint.as_ref() else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return None;
            };
            match vmo.share(ep, RIGHT_READ | RIGHT_MAP) {
                Ok(h) => h,
                Err(_) => {
                    let _ = mapping.unmap();
                    let _ = vmo.close();
                    client.shutdown_inner();
                    return None;
                }
            }
        };
        let vmo_bytes = mapping.len() as u64;
        client.vmo = Some(vmo);
        client.mapping = Some(mapping);
        let Ok(attach) = client.rpc([GPU_OP_ATTACH_VMO, peer_handle, vmo_bytes, 0, 0, 0, 0, 0])
        else {
            client.shutdown_inner();
            return None;
        };
        if attach[0] != GPU_STATUS_OK {
            client.shutdown_inner();
            return None;
        }
        client.width = width;
        client.height = height;
        client.stride = stride;
        client.virgl = (info[6] & 1) != 0;
        let hz = ((info[6] >> 8) & 0xFFFF) as u32;
        client.vsync_hz = if hz == 0 { 60 } else { hz };
        Some(client)
    }

    fn set_mode(&mut self, width: u32, height: u32) -> Result<(u32, u32), u64> {
        let reply = self
            .rpc([
                GPU_OP_SET_MODE,
                u64::from(width),
                u64::from(height),
                0,
                0,
                0,
                0,
                0,
            ])
            .map_err(|()| UI_STATUS_INVALID)?;
        if reply[0] != GPU_STATUS_OK {
            return Err(UI_STATUS_BOUNDS);
        }
        let new_w = u32::try_from(reply[1]).map_err(|_| UI_STATUS_INVALID)?;
        let new_h = u32::try_from(reply[2]).map_err(|_| UI_STATUS_INVALID)?;
        let new_stride = u32::try_from(reply[3]).map_err(|_| UI_STATUS_INVALID)?;
        if new_w == 0 || new_h == 0 || new_stride != new_w.saturating_mul(4) {
            return Err(UI_STATUS_INVALID);
        }
        self.width = new_w;
        self.height = new_h;
        self.stride = new_stride;
        Ok((new_w, new_h))
    }

    fn rpc(&mut self, words: [u64; 8]) -> Result<[u64; 8], ()> {
        let endpoint = self.endpoint.as_ref().ok_or(())?;
        let corr = self.next_corr;
        self.next_corr = corr.wrapping_add(1).max(1);
        let encoded = rt_abi::encode(words);
        let msg = Message::new(corr, &encoded).map_err(|_| ())?;
        let deadline = sdk_runtime::clock().saturating_add(GPU_RPC_TIMEOUT_TICKS);

        loop {
            match endpoint.send(&msg) {
                Ok(()) => break,
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if sdk_runtime::clock() >= deadline {
                        return Err(());
                    }
                    sdk_runtime::wait_set(&[endpoint.token()], 2).map_err(|_| ())?;
                }
                Err(_) => return Err(()),
            }
        }

        loop {
            match endpoint.receive() {
                Ok(reply) => {
                    if reply.correlation() < corr {
                        // Discard stale reply from an earlier timed-out GPU RPC and keep waiting.
                        continue;
                    }
                    if reply.correlation() != corr {
                        return Err(());
                    }
                    return rt_abi::decode(reply.payload()).map_err(|_| ());
                }
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if sdk_runtime::clock() >= deadline {
                        return Err(());
                    }
                    sdk_runtime::wait_set(&[endpoint.token()], 2).map_err(|_| ())?;
                }
                Err(_) => return Err(()),
            }
        }
    }

    fn present_rect(&mut self, rect: Rect, surface: &Surface, brightness_pct: u8) -> bool {
        if rect.w == 0 || rect.h == 0 || self.endpoint.is_none() {
            return false;
        }
        let row_bytes = (rect.w as usize).saturating_mul(4);
        let vmo_len = self.mapping.as_ref().map_or(0, VmoMapping::len);
        if row_bytes == 0 || vmo_len < row_bytes {
            return false;
        }
        let max_rows = (vmo_len / row_bytes).max(1);
        let surf_w = surface.width() as usize;
        let pixels = surface.pixels();
        let x0 = rect.x as usize;
        let cols = rect.w as usize;
        let dim = brightness_pct < 100;
        let scale = (u32::from(brightness_pct.clamp(15, 100)) * 256 + 50) / 100;
        let mut y_off = 0usize;
        while y_off < rect.h as usize {
            let strip_h = (rect.h as usize - y_off).min(max_rows);
            {
                let Some(mapping) = self.mapping.as_mut() else {
                    return false;
                };
                let Some(dst) = mapping.as_mut_slice() else {
                    return false;
                };
                for row in 0..strip_h {
                    let y = rect.y as usize + y_off + row;
                    let src_start = y * surf_w + x0;
                    let dst_row_start = row * row_bytes;
                    // Surface pixels are `0xAARRGGBB`; little-endian `0x00RRGGBB` is native BGRX32.
                    let dst_row = &mut dst[dst_row_start..dst_row_start + row_bytes];
                    let (dst_chunks, _) = dst_row.as_chunks_mut::<4>();
                    if dim {
                        for (dst_px, &argb) in dst_chunks
                            .iter_mut()
                            .zip(&pixels[src_start..src_start + cols])
                        {
                            let r = (((argb >> 16) & 0xFF) * scale) >> 8;
                            let g = (((argb >> 8) & 0xFF) * scale) >> 8;
                            let b = ((argb & 0xFF) * scale) >> 8;
                            *dst_px = ((r << 16) | (g << 8) | b).to_le_bytes();
                        }
                    } else {
                        for (dst_px, &argb) in dst_chunks
                            .iter_mut()
                            .zip(&pixels[src_start..src_start + cols])
                        {
                            *dst_px = (argb & 0x00FF_FFFF).to_le_bytes();
                        }
                    }
                }
            }
            let Ok(reply) = self.rpc([
                GPU_OP_PRESENT,
                rect.x as u64,
                (rect.y as usize + y_off) as u64,
                u64::from(rect.w),
                strip_h as u64,
                0,
                0,
                0,
            ]) else {
                return false;
            };
            if reply[0] != GPU_STATUS_OK {
                return false;
            }
            y_off += strip_h;
        }
        true
    }

    fn shutdown_inner(&mut self) {
        if self.endpoint.is_some() {
            let _ = self.rpc([GPU_OP_EXIT, 0, 0, 0, 0, 0, 0, 0]);
        }
        if let Some(mapping) = self.mapping.take() {
            let _ = mapping.unmap();
        }
        if let Some(vmo) = self.vmo.take() {
            let _ = vmo.close();
        }
        if let Some(endpoint) = self.endpoint.take() {
            let _ = endpoint.close();
        }
    }
}

impl Drop for VirtioGpuClient {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

enum GuestSinkKind {
    VirtioGpu(VirtioGpuClient),
    Gop(Framebuffer),
    Headless,
}

struct GuestSink {
    kind: GuestSinkKind,
    brightness_pct: u8,
}

impl GuestSink {
    const fn new(kind: GuestSinkKind) -> Self {
        Self {
            kind,
            brightness_pct: 100,
        }
    }
}

impl BlitSink for GuestSink {
    fn is_gop(&self) -> bool {
        matches!(
            self.kind,
            GuestSinkKind::Gop(_) | GuestSinkKind::VirtioGpu(_)
        )
    }

    fn is_gpu_accel(&self) -> bool {
        matches!(self.kind, GuestSinkKind::VirtioGpu(_))
    }

    fn is_virgl(&self) -> bool {
        match &self.kind {
            GuestSinkKind::VirtioGpu(gpu) => gpu.virgl,
            GuestSinkKind::Gop(_) | GuestSinkKind::Headless => false,
        }
    }

    fn vsync_hz(&self) -> u32 {
        match &self.kind {
            GuestSinkKind::VirtioGpu(gpu) => gpu.vsync_hz,
            GuestSinkKind::Gop(_) | GuestSinkKind::Headless => 60,
        }
    }

    fn set_display_mode(&mut self, width: u32, height: u32) -> Result<(u32, u32), u64> {
        match &mut self.kind {
            GuestSinkKind::VirtioGpu(gpu) => gpu.set_mode(width, height),
            GuestSinkKind::Gop(_) | GuestSinkKind::Headless => Err(UI_STATUS_UNSUPPORTED),
        }
    }

    fn set_brightness_pct(&mut self, pct: u8) {
        self.brightness_pct = pct.clamp(15, 100);
    }

    fn bpp(&self) -> u8 {
        match &self.kind {
            GuestSinkKind::VirtioGpu(_) => 32,
            GuestSinkKind::Gop(fb) => fb.info().bpp,
            GuestSinkKind::Headless => 32,
        }
    }

    fn pitch(&self) -> u32 {
        match &self.kind {
            GuestSinkKind::VirtioGpu(gpu) => gpu.stride,
            GuestSinkKind::Gop(fb) => fb.info().pitch,
            GuestSinkKind::Headless => 0,
        }
    }

    fn fb_width(&self) -> u32 {
        match &self.kind {
            GuestSinkKind::VirtioGpu(gpu) => gpu.width,
            GuestSinkKind::Gop(fb) => fb.info().width,
            GuestSinkKind::Headless => 0,
        }
    }

    fn fb_height(&self) -> u32 {
        match &self.kind {
            GuestSinkKind::VirtioGpu(gpu) => gpu.height,
            GuestSinkKind::Gop(fb) => fb.info().height,
            GuestSinkKind::Headless => 0,
        }
    }

    fn pixel_format(&self) -> PixelFormat {
        match &self.kind {
            GuestSinkKind::VirtioGpu(_) => PixelFormat::BGRX32,
            GuestSinkKind::Gop(fb) => {
                let info = fb.info();
                PixelFormat {
                    bytes_per_pixel: info.bpp / 8,
                    red_shift: info.red_shift,
                    green_shift: info.green_shift,
                    blue_shift: info.blue_shift,
                }
            }
            GuestSinkKind::Headless => PixelFormat::BGRX32,
        }
    }

    fn write_row_u32(&mut self, byte_offset: usize, pixels: &[u32]) {
        if let GuestSinkKind::Gop(fb) = &self.kind {
            if self.brightness_pct < 100 {
                let scale = (u32::from(self.brightness_pct) * 256 + 50) / 100;
                if byte_offset.is_multiple_of(4) {
                    let pixel_off = byte_offset / 4;
                    let pitch_bytes = (pixel_off + pixels.len()).saturating_mul(4);
                    let _ = fb.write_rect_u32_dimmed_wc(
                        pixel_off,
                        0,
                        pitch_bytes,
                        pixels,
                        pixels.len(),
                        pixels.len(),
                        1,
                        scale,
                    );
                }
            } else {
                let _ = fb.write_row_u32_unflushed(byte_offset, pixels);
            }
        }
    }

    fn write_row_bytes(&mut self, byte_offset: usize, bytes: &[u8]) {
        if let GuestSinkKind::Gop(fb) = &self.kind {
            let _ = fb.write_row_bytes_unflushed(byte_offset, bytes);
        }
    }

    fn flush_frame(&mut self) {
        if let GuestSinkKind::Gop(fb) = &self.kind {
            fb.flush();
        }
    }

    fn present_rect(&mut self, rect: Rect, surface: &Surface) -> Option<bool> {
        let brightness = self.brightness_pct;
        match &mut self.kind {
            GuestSinkKind::VirtioGpu(gpu) => Some(gpu.present_rect(rect, surface, brightness)),
            GuestSinkKind::Gop(fb) => {
                let info = fb.info();
                let is_native_bgrx = info.bpp == 32
                    && info.red_shift == 16
                    && info.green_shift == 8
                    && info.blue_shift == 0
                    && (info.pitch as usize).is_multiple_of(4);
                if !is_native_bgrx || rect.is_empty() {
                    return None;
                }
                let surf_w = surface.width() as usize;
                let x0 = rect.x as usize;
                let y0 = rect.y as usize;
                let start = y0.checked_mul(surf_w)?.checked_add(x0)?;
                let src = surface.pixels().get(start..)?;
                let res = if brightness < 100 {
                    let scale = (u32::from(brightness) * 256 + 50) / 100;
                    fb.write_rect_u32_dimmed_wc(
                        x0,
                        y0,
                        info.pitch as usize,
                        src,
                        surf_w,
                        rect.w as usize,
                        rect.h as usize,
                        scale,
                    )
                } else {
                    fb.write_rect_u32_wc(
                        x0,
                        y0,
                        info.pitch as usize,
                        src,
                        surf_w,
                        rect.w as usize,
                        rect.h as usize,
                    )
                };
                Some(res.is_ok())
            }
            GuestSinkKind::Headless => None,
        }
    }

    fn timestamp_ns(&self) -> Option<u64> {
        Some(sdk_runtime::time_monotonic_ns())
    }

    fn shutdown(&mut self) {
        if let GuestSinkKind::VirtioGpu(gpu) = &mut self.kind {
            gpu.shutdown_inner();
        }
    }
}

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

    fn slice_mut(&mut self) -> Option<&mut [u8]> {
        let len = self.active_bytes;
        self.mapping
            .as_mut_slice()
            .and_then(|buf| buf.get_mut(..len))
    }
}

fn attach_vmo(slot: &mut Option<AttachedVmo>, handle: u64, vmo_bytes: u64) -> Reply {
    if let Some(old) = slot.take() {
        old.detach();
    }
    let vmo = Vmo::from_handle(handle);
    let Ok(mapping) = vmo.map(true) else {
        let _ = vmo.close();
        return Reply::error(UI_STATUS_INVALID);
    };
    let active_bytes = if vmo_bytes == 0 {
        mapping.len()
    } else {
        let Ok(requested) = usize::try_from(vmo_bytes) else {
            let _ = mapping.unmap();
            let _ = vmo.close();
            return Reply::error(UI_STATUS_BOUNDS);
        };
        if requested > mapping.len() {
            let _ = mapping.unmap();
            let _ = vmo.close();
            return Reply::error(UI_STATUS_BOUNDS);
        }
        requested
    };
    if active_bytes == 0 {
        let _ = mapping.unmap();
        let _ = vmo.close();
        return Reply::error(UI_STATUS_BOUNDS);
    }
    *slot = Some(AttachedVmo {
        vmo,
        mapping,
        active_bytes,
    });
    Reply::attached(active_bytes as u64)
}

fn send_reply(
    endpoint: &Endpoint,
    correlation: u64,
    reply: Reply,
) -> Result<(), rustic_sdk::Error> {
    let message = Message::new(correlation, &reply.encode())?;
    let deadline = sdk_runtime::clock().saturating_add(REPLY_SEND_TIMEOUT_TICKS);
    loop {
        match endpoint.send(&message) {
            Ok(()) => return Ok(()),
            Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                if sdk_runtime::clock() >= deadline {
                    return Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock));
                }
                sdk_runtime::wait_set(&[endpoint.token()], 2)
                    .map_err(|_| rustic_sdk::Error::Protocol)?;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Ring-3 entry point for `compositor`.
///
/// Bootstrap arguments:
/// - `client_ep`: IPC endpoint connected to `rbus-broker`
/// - `expected_pid`: kernel PID of `rbus-broker` (`0` disables sender pinning)
/// - `packed_driver_eps`: up to 3 concurrent 16-bit input driver endpoints + 1 GPU endpoint:
///   - bits `0..16`: optional input driver endpoint 0 (`0` if absent)
///   - bits `16..32`: optional input driver endpoint 1 (`0` if absent)
///   - bits `32..48`: optional `virtio-gpu-drv` endpoint (`0` to use UEFI GOP / headless)
///   - bits `48..64`: optional input driver endpoint 2 (`0` if absent)
pub fn run(client_ep: u64, expected_pid: u64, packed_driver_eps: u64) -> u64 {
    let input_eps = [
        packed_driver_eps & 0xFFFF,
        (packed_driver_eps >> 16) & 0xFFFF,
        (packed_driver_eps >> 48) & 0xFFFF,
    ];
    let gpu_ep = (packed_driver_eps >> 32) & 0xFFFF;
    if client_ep == 0 {
        for ep in input_eps {
            if ep != 0 {
                let _ = Endpoint::from_bootstrap(ep).close();
            }
        }
        if gpu_ep != 0 {
            let _ = Endpoint::from_bootstrap(gpu_ep).close();
        }
        return 1;
    }
    let client = Endpoint::from_bootstrap(client_ep);
    let (width, height, display_scale, sink) = if gpu_ep != 0
        && let Some(gpu) = VirtioGpuClient::open(gpu_ep)
    {
        (
            gpu.width.min(MAX_DESKTOP_WIDTH),
            gpu.height.min(MAX_DESKTOP_HEIGHT),
            1u8,
            GuestSink::new(GuestSinkKind::VirtioGpu(gpu)),
        )
    } else {
        match Framebuffer::open() {
            Ok(fb) => {
                let info = fb.info();
                let is_bgrx32 = info.bpp == 32
                    && info.red_shift == 16
                    && info.green_shift == 8
                    && info.blue_shift == 0;
                let ds = if is_bgrx32 && info.width >= 2200 && info.height >= 1200 {
                    2u8
                } else {
                    1u8
                };
                (
                    info.width.min(MAX_DESKTOP_WIDTH),
                    info.height.min(MAX_DESKTOP_HEIGHT),
                    ds,
                    GuestSink::new(GuestSinkKind::Gop(fb)),
                )
            }
            Err(_) => (640, 480, 1u8, GuestSink::new(GuestSinkKind::Headless)),
        }
    };

    let mut service = CompositorService::new_hidpi(width, height, display_scale, sink);
    service.set_graceful_close_enabled(true);
    let mut last_input_tick: Option<u64> = None;
    let mut last_input_poll_tick: Option<u64> = None;
    let mut input_clients: Vec<InputClient> = Vec::with_capacity(input_eps.len());
    let mut total_dev_count: u64 = 0;
    for ep in input_eps {
        if ep == 0 {
            continue;
        }
        let mut drv = InputClient::new(Endpoint::from_bootstrap(ep));
        if let Some(dev_count) = drv.info() {
            total_dev_count = total_dev_count.saturating_add(dev_count);
            input_clients.push(drv);
        } else {
            let _ = drv.endpoint.close();
        }
    }
    if !input_clients.is_empty() {
        service.set_input_devices(total_dev_count);
    }
    let mut vmo_state: Option<AttachedVmo> = None;
    let mut pending_input_blit = false;
    let init_tick = sdk_runtime::clock();
    let mut next_frame_ms = init_tick.saturating_mul(10);
    let mut last_anim_tick = init_tick;

    loop {
        let poll_tick = sdk_runtime::clock();
        let mut got_input = false;
        let mut discrete_input = false;
        // Poll input drivers at most once per kernel tick (100 Hz) so bursty client IPC
        // (`ui.poll_event` / `ui.windows`) never triggers a spin-storm of `INPUT_OP_POLL` RPCs.
        if !input_clients.is_empty() && last_input_poll_tick != Some(poll_tick) {
            last_input_poll_tick = Some(poll_tick);
            let mut idx = 0usize;
            while idx < input_clients.len() {
                if input_clients[idx].backoff.is_backed_off(poll_tick) {
                    idx += 1;
                    continue;
                }
                let mut input_dead = false;
                for _ in 0..8 {
                    match input_clients[idx].poll() {
                        Ok((0, _)) => {
                            input_clients[idx].backoff.record_success();
                            break;
                        }
                        Ok((count, packed)) => {
                            input_clients[idx].backoff.record_success();
                            got_input = true;
                            for &raw in &packed[..count] {
                                let ev_type = (raw & 0xffff) as u16;
                                let code = ((raw >> 16) & 0xffff) as u16;
                                let value = (raw >> 32) as u32;
                                if ev_type == rustic_ui::EV_KEY {
                                    discrete_input = true;
                                }
                                service.handle_raw_evdev_deferred(ev_type, code, value);
                            }
                            if count < 6 {
                                break;
                            }
                        }
                        Err(InputRpcError::Timeout) => {
                            // Never close/drop the I2C touchpad or input client on transient timeout;
                            // apply exponential backoff (5 -> 20 -> 50 -> 100 ticks) so rendering stays fluid.
                            let _ = input_clients[idx]
                                .backoff
                                .record_timeout(sdk_runtime::clock());
                            break;
                        }
                        Err(InputRpcError::Closed) => {
                            input_dead = true;
                            break;
                        }
                    }
                }
                if input_dead {
                    let dead = input_clients.remove(idx);
                    let _ = dead.endpoint.close();
                } else {
                    idx += 1;
                }
            }
            if got_input {
                service.flush_pending_rel();
                pending_input_blit = true;
            }
        }
        let now_tick = sdk_runtime::clock();
        let now_ms = now_tick.saturating_mul(10);
        if got_input {
            last_input_tick = Some(now_tick);
        }
        if service.sync_clock_ms(now_ms) {
            pending_input_blit = true;
            discrete_input = true;
        }
        let frame_due = now_ms >= next_frame_ms;
        if pending_input_blit && (discrete_input || frame_due) {
            service.render_and_blit();
            pending_input_blit = false;
            next_frame_ms = if now_ms > next_frame_ms.saturating_add(FRAME_PACING_MS * 2) {
                now_ms.saturating_add(FRAME_PACING_MS)
            } else {
                next_frame_ms
                    .saturating_add(FRAME_PACING_MS)
                    .max(now_ms.saturating_add(10))
            };
        }
        if service.has_active_animations() {
            if now_ms >= next_frame_ms && now_tick > last_anim_tick {
                let dt_ms = (now_tick.saturating_sub(last_anim_tick) * 10).clamp(10, 100) as u32;
                last_anim_tick = now_tick;
                if service.tick_m92_animations(dt_ms) {
                    service.render_and_blit();
                    pending_input_blit = false;
                    next_frame_ms = if now_ms > next_frame_ms.saturating_add(FRAME_PACING_MS * 2) {
                        now_ms.saturating_add(FRAME_PACING_MS)
                    } else {
                        next_frame_ms
                            .saturating_add(FRAME_PACING_MS)
                            .max(now_ms.saturating_add(10))
                    };
                }
            }
        } else {
            last_anim_tick = now_tick;
        }

        let mut exit_requested = false;
        let mut ipc_closed = false;
        let mut serviced_any = false;
        for _ in 0..8 {
            let msg = match client.receive() {
                Ok(message) => message,
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => break,
                Err(_) => {
                    ipc_closed = true;
                    break;
                }
            };
            serviced_any = true;

            let correlation = msg.correlation();
            if expected_pid != 0 && msg.sender() != expected_pid {
                match send_reply(&client, correlation, Reply::error(UI_STATUS_UNAUTHORIZED)) {
                    Ok(()) => {}
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => break,
                    Err(_) => {
                        ipc_closed = true;
                        break;
                    }
                }
                continue;
            }

            let request = match Request::decode(msg.payload()) {
                Ok(req) => req,
                Err(_) => {
                    match send_reply(&client, correlation, Reply::error(UI_STATUS_INVALID)) {
                        Ok(()) => {}
                        Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => break,
                        Err(_) => {
                            ipc_closed = true;
                            break;
                        }
                    }
                    continue;
                }
            };

            match request {
                Request::AttachVmo { handle, bytes } => {
                    let reply = attach_vmo(&mut vmo_state, handle, bytes);
                    match send_reply(&client, correlation, reply) {
                        Ok(()) => {}
                        Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => break,
                        Err(_) => {
                            ipc_closed = true;
                            break;
                        }
                    }
                }
                Request::Exit => {
                    for input in input_clients.drain(..) {
                        input.shutdown();
                    }
                    service.shutdown_sink();
                    let _ = send_reply(&client, correlation, Reply::ok());
                    exit_requested = true;
                    break;
                }
                other => {
                    let _ = service.sync_clock_ms(sdk_runtime::clock().saturating_mul(10));
                    let vmo_slice = vmo_state.as_mut().and_then(AttachedVmo::slice_mut);
                    let reply = service.dispatch(other, vmo_slice);
                    match send_reply(&client, correlation, reply) {
                        Ok(()) => {}
                        Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => break,
                        Err(_) => {
                            ipc_closed = true;
                            break;
                        }
                    }
                }
            }
        }
        if exit_requested || ipc_closed {
            break;
        }
        if !serviced_any {
            let wait_ticks = if service.has_active_animations() || service.has_active_key_repeat() {
                ANIM_WAIT_TICKS
            } else if last_input_tick
                .is_some_and(|t| now_tick.saturating_sub(t) < INPUT_ACTIVE_WINDOW_TICKS)
            {
                INPUT_ACTIVE_WAIT_TICKS
            } else if !input_clients.is_empty() || service.has_pending_hung_app_checks() {
                INPUT_WAIT_TICKS
            } else {
                IDLE_WAIT_TICKS
            };
            if sdk_runtime::wait_set(&[client.token()], wait_ticks).is_err() {
                break;
            }
        }
    }

    for input in input_clients.drain(..) {
        input.shutdown();
    }
    service.shutdown_sink();
    if let Some(attached) = vmo_state.take() {
        attached.detach();
    }
    drop(service);
    let _ = client.close();
    0
}
