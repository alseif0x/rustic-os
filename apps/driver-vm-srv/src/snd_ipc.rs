// SPDX-License-Identifier: Apache-2.0
//! Ring-3 `SND_OP_*` IPC+VMO audio server bridging `rbus-broker`'s `AudioDriverClient`
//! onto the isolated Linux Audio Driver-Domain VM over `DD-CTRL v1` (`M99`).
//!
//! Wire parity matches `apps/virtio-snd-drv/src/protocol.rs` and
//! `apps/rbus-broker/src/audio_client.rs` byte-for-byte.

use alloc::{boxed::Box, vec};

use crate::{
    dd_ctrl::{
        DD_AUDIO_CAP_CMD_INFO, DD_AUDIO_CAP_CMD_READ, DD_AUDIO_CAP_CMD_START,
        DD_AUDIO_CAP_CMD_STOP, DD_AUDIO_CAP_FLAG_CAPTURING, DD_AUDIO_CAP_FLAG_HW_PRESENT,
        DD_AUDIO_CAP_FLAG_LOOPBACK, DD_AUDIO_MAX_PCM_BYTES, DD_AUDIO_STATUS_INVALID,
        DD_AUDIO_STATUS_OK, DdCtrlMsg,
    },
    guest_mem::GuestMem,
    runtime::{DriverDomainRuntime, PciIrqForwarder, RunSliceResult},
    vmm::VcpuRunner,
};

/// Locked `SND_OP_*` wire opcodes matching `apps/virtio-snd-drv/src/protocol.rs`.
pub const SND_OP_SET_VOLUME: u64 = 1;
pub const SND_OP_INFO: u64 = 2;
pub const SND_OP_PLAY_TONE: u64 = 3;
pub const SND_OP_EXIT: u64 = 4;
pub const SND_OP_ATTACH_VMO: u64 = 5;
pub const SND_OP_PLAY_PCM: u64 = 6;
pub const SND_OP_CAPTURE_INFO: u64 = 7;
pub const SND_OP_CAPTURE_START: u64 = 8;
pub const SND_OP_CAPTURE_READ: u64 = 9;
pub const SND_OP_CAPTURE_STOP: u64 = 10;

/// Locked `SND_STATUS_*` wire status codes returned in `reply[0]`.
pub const SND_STATUS_OK: u64 = 0;
pub const SND_STATUS_INVALID: u64 = 1;
pub const SND_STATUS_IO: u64 = 2;
pub const SND_STATUS_TIMEOUT: u64 = 3;

/// Word-1 bit layout for `SND_OP_CAPTURE_{INFO,START,STOP}` replies.
pub const CAPTURE_FLAG_HW_PRESENT: u64 = 1 << 32;
pub const CAPTURE_FLAG_CAPTURING: u64 = 1 << 33;
pub const CAPTURE_FLAG_LOOPBACK: u64 = 1 << 34;

pub const MAX_PCM_VMO_BYTES: usize = 65_536;
pub const CAPTURE_RING_BYTES: usize = 16_384;
pub const DEFAULT_SAMPLE_RATE: u32 = 48_000;
pub const DEFAULT_CHANNELS: u8 = 2;
pub const DEFAULT_VOLUME_PCT: u8 = 80;
pub const MIN_TONE_FREQ_HZ: u32 = 60;
pub const MAX_TONE_FREQ_HZ: u32 = 8_000;
pub const MIN_TONE_DURATION_MS: u32 = 10;
pub const MAX_TONE_DURATION_MS: u32 = 2_000;

const DEFAULT_IO_PUMP_ROUNDS: u32 = 200;
const DEFAULT_INFO_PUMP_ROUNDS: u32 = 4;
const DEFAULT_SLICE_STEPS: u32 = 512;
const DEFAULT_SLICE_EXT_INTR: u32 = 128;

/// Maps a guest `DD-CTRL` audio status byte onto the Ring-3 `SND_STATUS_*` wire code.
pub const fn map_dd_audio_status(status: u8) -> u64 {
    match status {
        DD_AUDIO_STATUS_OK => SND_STATUS_OK,
        DD_AUDIO_STATUS_INVALID => SND_STATUS_INVALID,
        _ => SND_STATUS_IO,
    }
}

/// Pure fixed-point triangle-wave S16_LE PCM synthesizer (zero floating point).
pub fn synthesize_pcm_period(
    freq_hz: u32,
    sample_rate: u32,
    channels: u8,
    volume_pct: u8,
    start_frame: u64,
    frames: usize,
    out: &mut [u8],
) -> usize {
    let ch = usize::from(channels.clamp(1, 2));
    let frame_bytes = ch * 2;
    let max_frames = (out.len() / frame_bytes).min(frames);
    let freq = u64::from(freq_hz.clamp(MIN_TONE_FREQ_HZ, MAX_TONE_FREQ_HZ));
    let rate = u64::from(sample_rate.max(8_000));
    let peak = (i32::from(volume_pct.min(100)) * 20_000) / 100;

    for i in 0..max_frames {
        let frame_idx = start_frame.wrapping_add(i as u64);
        let phase = ((frame_idx.wrapping_mul(freq).wrapping_mul(1024)) / rate) % 1024;
        let tri: i32 = if phase < 256 {
            phase as i32
        } else if phase < 768 {
            512 - phase as i32
        } else {
            phase as i32 - 1024
        };
        let sample = ((tri * peak) / 256).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        let bytes = sample.to_le_bytes();
        let off = i * frame_bytes;
        for c in 0..ch {
            out[off + c * 2] = bytes[0];
            out[off + c * 2 + 1] = bytes[1];
        }
    }
    max_frames * frame_bytes
}

/// Scales little-endian S16_LE PCM bytes by `volume_pct` (`0..=100`) into `dst`.
pub fn scale_pcm_s16_volume(src: &[u8], volume_pct: u8, dst: &mut [u8]) {
    let vol = i32::from(volume_pct.min(100));
    let copy_len = src.len().min(dst.len()) & !1;
    let mut i = 0usize;
    while i < copy_len {
        let sample = i16::from_le_bytes([src[i], src[i + 1]]);
        let scaled = ((i32::from(sample) * vol) / 100)
            .clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        let le = scaled.to_le_bytes();
        dst[i] = le[0];
        dst[i + 1] = le[1];
        i += 2;
    }
    for byte in &mut dst[copy_len..] {
        *byte = 0;
    }
}

/// Bounded 16 KiB FIFO capture ring buffer (drops oldest bytes on wrap).
pub struct SndCaptureRing {
    buf: Box<[u8]>,
    read_pos: usize,
    len: usize,
}

impl Default for SndCaptureRing {
    fn default() -> Self {
        Self::new()
    }
}

impl SndCaptureRing {
    pub fn new() -> Self {
        Self {
            buf: vec![0u8; CAPTURE_RING_BYTES].into_boxed_slice(),
            read_pos: 0,
            len: 0,
        }
    }

    pub fn push_bytes(&mut self, data: &[u8]) {
        let cap = self.buf.len();
        if data.is_empty() || cap == 0 {
            return;
        }
        let slice = if data.len() >= cap {
            self.read_pos = 0;
            self.len = 0;
            &data[data.len() - cap..]
        } else {
            let overflow = (self.len + data.len()).saturating_sub(cap);
            if overflow > 0 {
                self.read_pos = (self.read_pos + overflow) % cap;
                self.len -= overflow;
            }
            data
        };
        let write_pos = (self.read_pos + self.len) % cap;
        let first = (cap - write_pos).min(slice.len());
        self.buf[write_pos..write_pos + first].copy_from_slice(&slice[..first]);
        let rem = slice.len() - first;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&slice[first..]);
        }
        self.len += slice.len();
    }

    pub fn read_bytes(&mut self, dst: &mut [u8]) -> usize {
        let cap = self.buf.len();
        let to_read = dst.len().min(self.len);
        if to_read == 0 || cap == 0 {
            return 0;
        }
        let first = (cap - self.read_pos).min(to_read);
        dst[..first].copy_from_slice(&self.buf[self.read_pos..self.read_pos + first]);
        let rem = to_read - first;
        if rem > 0 {
            dst[first..to_read].copy_from_slice(&self.buf[..rem]);
        }
        self.read_pos = (self.read_pos + to_read) % cap;
        self.len -= to_read;
        to_read
    }

    pub const fn available_bytes(&self) -> usize {
        self.len
    }

    pub fn clear(&mut self) {
        self.read_pos = 0;
        self.len = 0;
    }
}

/// Outcome of dispatching one `[u64; 8]` `SND_OP_*` request against [`SndIpcCore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SndDispatchOutcome {
    Reply {
        words: [u64; 8],
        injected_guest_work: bool,
        vm_stopped: bool,
    },
    /// Detaches VMO on `SND_OP_EXIT` without terminating the Driver-Domain VM.
    DetachAndReply([u64; 8]),
}

const fn status_reply(status: u64) -> [u64; 8] {
    [status, 0, 0, 0, 0, 0, 0, 0]
}

enum PumpResp {
    Got(DdCtrlMsg),
    Timeout,
    VmStopped,
}

/// Pure host-testable core for the `SND_OP_*` IPC+VMO server bridged over `DD-CTRL v1`.
pub struct SndIpcCore {
    volume_pct: u8,
    tones_played: u64,
    frames_sent: u64,
    hw_capture_present: bool,
    capturing: bool,
    loopback: bool,
    frames_captured: u64,
    capture_ring: SndCaptureRing,
    io_pump_rounds: u32,
    info_pump_rounds: u32,
    slice_steps: u32,
    slice_ext_intr: u32,
}

impl Default for SndIpcCore {
    fn default() -> Self {
        Self::new()
    }
}

impl SndIpcCore {
    pub fn new() -> Self {
        Self::with_budgets(
            DEFAULT_IO_PUMP_ROUNDS,
            DEFAULT_INFO_PUMP_ROUNDS,
            DEFAULT_SLICE_STEPS,
            DEFAULT_SLICE_EXT_INTR,
        )
    }

    pub fn with_budgets(
        io_pump_rounds: u32,
        info_pump_rounds: u32,
        slice_steps: u32,
        slice_ext_intr: u32,
    ) -> Self {
        Self {
            volume_pct: DEFAULT_VOLUME_PCT,
            tones_played: 0,
            frames_sent: 0,
            hw_capture_present: false,
            capturing: false,
            loopback: false,
            frames_captured: 0,
            capture_ring: SndCaptureRing::new(),
            io_pump_rounds,
            info_pump_rounds,
            slice_steps,
            slice_ext_intr,
        }
    }

    fn capture_info_reply(&self) -> [u64; 8] {
        let input_stream_id = 1u64;
        let flags_and_stream = input_stream_id
            | if self.hw_capture_present {
                CAPTURE_FLAG_HW_PRESENT
            } else {
                0
            }
            | if self.capturing {
                CAPTURE_FLAG_CAPTURING
            } else {
                0
            }
            | if self.loopback {
                CAPTURE_FLAG_LOOPBACK
            } else {
                0
            };
        [
            SND_STATUS_OK,
            flags_and_stream,
            u64::from(DEFAULT_SAMPLE_RATE),
            u64::from(DEFAULT_CHANNELS),
            self.frames_captured,
            self.capture_ring.available_bytes() as u64,
            0,
            0,
        ]
    }

    fn sync_capture_flags(&mut self, flags: u8) {
        self.hw_capture_present = (flags & DD_AUDIO_CAP_FLAG_HW_PRESENT) != 0;
        self.capturing = (flags & DD_AUDIO_CAP_FLAG_CAPTURING) != 0;
        self.loopback = (flags & DD_AUDIO_CAP_FLAG_LOOPBACK) != 0;
    }

    fn active_streams(rt: &DriverDomainRuntime) -> u32 {
        if !rt.dd_audio_devices.is_empty() {
            rt.dd_audio_devices.len() as u32
        } else if !rt.report.audio_pci.is_empty() && rt.report.audio_pci != "none" {
            1
        } else {
            0
        }
    }

    fn pump_for_resp<F: PciIrqForwarder>(
        &self,
        rt: &mut DriverDomainRuntime,
        mem: &mut dyn GuestMem,
        runner: &mut impl VcpuRunner,
        forwarder: &mut F,
        expected_seq: u32,
        on_halted_wait: &mut impl FnMut(&mut DriverDomainRuntime, &mut F, Option<u64>) -> bool,
    ) -> PumpResp {
        rt.pump_dataplane(mem);
        if let Some(resp) = rt.pop_audio_resp(expected_seq) {
            return PumpResp::Got(resp);
        }
        rt.halted = false;

        for _ in 0..self.io_pump_rounds {
            match rt.run_slice_budget(
                runner,
                mem,
                forwarder,
                self.slice_steps,
                self.slice_ext_intr,
            ) {
                RunSliceResult::Stopped => return PumpResp::VmStopped,
                RunSliceResult::Halted { next_deadline_ns } => {
                    rt.pump_dataplane(mem);
                    if let Some(resp) = rt.pop_audio_resp(expected_seq) {
                        return PumpResp::Got(resp);
                    }
                    if !on_halted_wait(rt, forwarder, next_deadline_ns) {
                        break;
                    }
                }
                RunSliceResult::BudgetExhausted => {
                    rt.pump_dataplane(mem);
                    if let Some(resp) = rt.pop_audio_resp(expected_seq) {
                        return PumpResp::Got(resp);
                    }
                }
            }
        }
        PumpResp::Timeout
    }

    fn forward_pcm_chunks<F: PciIrqForwarder>(
        &mut self,
        pcm: &[u8],
        rt: &mut DriverDomainRuntime,
        mem: &mut dyn GuestMem,
        runner: &mut impl VcpuRunner,
        forwarder: &mut F,
        on_halted_wait: &mut impl FnMut(&mut DriverDomainRuntime, &mut F, Option<u64>) -> bool,
    ) -> Result<u64, (u64, bool)> {
        let mut total_frames = 0u64;
        for chunk in pcm.chunks(DD_AUDIO_MAX_PCM_BYTES) {
            if self.capturing && self.loopback {
                let mut scaled = vec![0u8; chunk.len()];
                scale_pcm_s16_volume(chunk, self.volume_pct, &mut scaled);
                self.capture_ring.push_bytes(&scaled);
            }
            let seq = rt.send_dd_ctrl(&DdCtrlMsg::AudioPcmTxReq {
                stream_id: 0,
                volume_pct: self.volume_pct,
                channels: DEFAULT_CHANNELS,
                sample_rate: DEFAULT_SAMPLE_RATE,
                pcm_s16le: chunk.to_vec(),
            });
            match self.pump_for_resp(rt, mem, runner, forwarder, seq, on_halted_wait) {
                PumpResp::Got(DdCtrlMsg::AudioPcmTxResp {
                    status,
                    frames_written,
                }) => {
                    if status != DD_AUDIO_STATUS_OK {
                        return Err((map_dd_audio_status(status), false));
                    }
                    total_frames = total_frames.saturating_add(u64::from(frames_written));
                }
                PumpResp::Got(_) => return Err((SND_STATUS_IO, false)),
                PumpResp::Timeout => return Err((SND_STATUS_TIMEOUT, false)),
                PumpResp::VmStopped => return Err((SND_STATUS_IO, true)),
            }
        }
        self.frames_sent = self.frames_sent.saturating_add(total_frames);
        Ok(total_frames)
    }

    /// Dispatches one `[u64; 8]` `SND_OP_*` request (except `SND_OP_ATTACH_VMO`, handled by the
    /// Ring-3 VMO wrapper).
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_snd_request<F: PciIrqForwarder>(
        &mut self,
        words: [u64; 8],
        rt: &mut DriverDomainRuntime,
        mem: &mut dyn GuestMem,
        runner: &mut impl VcpuRunner,
        forwarder: &mut F,
        vmo: Option<&mut [u8]>,
        on_halted_wait: &mut impl FnMut(&mut DriverDomainRuntime, &mut F, Option<u64>) -> bool,
    ) -> SndDispatchOutcome {
        let reply = |w: [u64; 8], injected: bool, stopped: bool| SndDispatchOutcome::Reply {
            words: w,
            injected_guest_work: injected,
            vm_stopped: stopped,
        };

        match words[0] {
            SND_OP_INFO => {
                if words[1..].iter().any(|&w| w != 0) {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                }
                let mut injected = false;
                let mut vm_stopped = false;
                if rt.dd_audio_devices.is_empty() && rt.dd_agent_ready {
                    let prev_gen = rt.dd_audio_list_gen;
                    let _ = rt.send_dd_ctrl(&DdCtrlMsg::AudioListReq);
                    rt.pump_dataplane(mem);
                    rt.halted = false;
                    injected = true;
                    for _ in 0..self.info_pump_rounds {
                        if rt.dd_audio_list_gen != prev_gen {
                            break;
                        }
                        match rt.run_slice_budget(
                            runner,
                            mem,
                            forwarder,
                            self.slice_steps,
                            self.slice_ext_intr,
                        ) {
                            RunSliceResult::Stopped => {
                                vm_stopped = true;
                                break;
                            }
                            RunSliceResult::Halted { next_deadline_ns } => {
                                rt.pump_dataplane(mem);
                                if rt.dd_audio_list_gen != prev_gen
                                    || !on_halted_wait(rt, forwarder, next_deadline_ns)
                                {
                                    break;
                                }
                            }
                            RunSliceResult::BudgetExhausted => rt.pump_dataplane(mem),
                        }
                    }
                }
                let streams = Self::active_streams(rt);
                reply(
                    [
                        SND_STATUS_OK,
                        u64::from(streams),
                        u64::from(self.volume_pct),
                        self.tones_played,
                        u64::from(DEFAULT_SAMPLE_RATE),
                        u64::from(DEFAULT_CHANNELS),
                        self.frames_sent,
                        0,
                    ],
                    injected,
                    vm_stopped,
                )
            }
            SND_OP_SET_VOLUME => {
                if words[2..].iter().any(|&w| w != 0) {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                }
                let clamped = words[1].min(100) as u8;
                self.volume_pct = clamped;
                if rt.dd_agent_ready {
                    let seq = rt.send_dd_ctrl(&DdCtrlMsg::AudioSetVolReq {
                        volume_pct: clamped,
                    });
                    match self.pump_for_resp(rt, mem, runner, forwarder, seq, on_halted_wait) {
                        PumpResp::Got(DdCtrlMsg::AudioSetVolResp {
                            status: DD_AUDIO_STATUS_OK,
                            volume_pct,
                        }) => {
                            self.volume_pct = volume_pct.min(100);
                            return reply(
                                [SND_STATUS_OK, u64::from(self.volume_pct), 0, 0, 0, 0, 0, 0],
                                true,
                                false,
                            );
                        }
                        PumpResp::VmStopped => {
                            return reply(status_reply(SND_STATUS_IO), true, true);
                        }
                        _ => {}
                    }
                }
                reply(
                    [SND_STATUS_OK, u64::from(self.volume_pct), 0, 0, 0, 0, 0, 0],
                    rt.dd_agent_ready,
                    false,
                )
            }
            SND_OP_PLAY_TONE => {
                if words[3..].iter().any(|&w| w != 0) {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                }
                let Ok(freq_hz) = u32::try_from(words[1]) else {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                };
                let Ok(duration_ms) = u32::try_from(words[2]) else {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                };
                if !(MIN_TONE_FREQ_HZ..=MAX_TONE_FREQ_HZ).contains(&freq_hz)
                    || !(MIN_TONE_DURATION_MS..=MAX_TONE_DURATION_MS).contains(&duration_ms)
                {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                }
                if !rt.dd_agent_ready {
                    return reply(status_reply(SND_STATUS_IO), false, false);
                }
                let total_frames = ((u64::from(DEFAULT_SAMPLE_RATE) * u64::from(duration_ms))
                    / 1_000)
                    .max(1) as usize;
                let max_chunk_frames = DD_AUDIO_MAX_PCM_BYTES / 4;
                let mut sent_in_call = 0u64;
                let mut frame_cursor = 0usize;
                let mut chunk_buf = vec![0u8; DD_AUDIO_MAX_PCM_BYTES];
                while frame_cursor < total_frames {
                    let take_frames = (total_frames - frame_cursor).min(max_chunk_frames);
                    // Synthesize at 100% peak; guest agent applies `self.volume_pct` once.
                    let byte_len = synthesize_pcm_period(
                        freq_hz,
                        DEFAULT_SAMPLE_RATE,
                        DEFAULT_CHANNELS,
                        100,
                        frame_cursor as u64,
                        take_frames,
                        &mut chunk_buf,
                    );
                    match self.forward_pcm_chunks(
                        &chunk_buf[..byte_len],
                        rt,
                        mem,
                        runner,
                        forwarder,
                        on_halted_wait,
                    ) {
                        Ok(n) => sent_in_call = sent_in_call.saturating_add(n),
                        Err((st, stopped)) => return reply(status_reply(st), true, stopped),
                    }
                    frame_cursor += take_frames;
                }
                self.tones_played = self.tones_played.saturating_add(1);
                reply(
                    [
                        SND_STATUS_OK,
                        sent_in_call,
                        self.tones_played,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ],
                    true,
                    false,
                )
            }
            SND_OP_PLAY_PCM => {
                if words[3..].iter().any(|&w| w != 0)
                    || words[2] == 0
                    || words[2] > MAX_PCM_VMO_BYTES as u64
                    || !words[2].is_multiple_of(4)
                {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                }
                let Some(buf) = vmo else {
                    return reply(status_reply(SND_STATUS_IO), false, false);
                };
                let (Ok(off), Ok(len)) = (usize::try_from(words[1]), usize::try_from(words[2]))
                else {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                };
                let Some(end) = off.checked_add(len) else {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                };
                if end > buf.len() {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                }
                if !rt.dd_agent_ready {
                    return reply(status_reply(SND_STATUS_IO), false, false);
                }
                let pcm_copy = buf[off..end].to_vec();
                match self.forward_pcm_chunks(&pcm_copy, rt, mem, runner, forwarder, on_halted_wait)
                {
                    Ok(sent) => reply(
                        [SND_STATUS_OK, sent, self.tones_played, 0, 0, 0, 0, 0],
                        true,
                        false,
                    ),
                    Err((st, stopped)) => reply(status_reply(st), true, stopped),
                }
            }
            SND_OP_CAPTURE_INFO => {
                if words[1..].iter().any(|&w| w != 0) {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                }
                let mut injected = false;
                let mut vm_stopped = false;
                if !self.hw_capture_present && rt.dd_agent_ready {
                    injected = true;
                    let seq = rt.send_dd_ctrl(&DdCtrlMsg::AudioCaptureReq {
                        cmd: DD_AUDIO_CAP_CMD_INFO,
                        loopback: false,
                        max_bytes: 0,
                    });
                    rt.pump_dataplane(mem);
                    rt.halted = false;
                    for _ in 0..self.info_pump_rounds {
                        if let Some(resp) = rt.pop_audio_resp(seq) {
                            if let DdCtrlMsg::AudioCaptureResp {
                                status: DD_AUDIO_STATUS_OK,
                                flags,
                                ..
                            } = resp
                            {
                                self.sync_capture_flags(flags);
                            }
                            break;
                        }
                        match rt.run_slice_budget(
                            runner,
                            mem,
                            forwarder,
                            self.slice_steps,
                            self.slice_ext_intr,
                        ) {
                            RunSliceResult::Stopped => {
                                vm_stopped = true;
                                break;
                            }
                            RunSliceResult::Halted { next_deadline_ns } => {
                                rt.pump_dataplane(mem);
                                if let Some(resp) = rt.pop_audio_resp(seq) {
                                    if let DdCtrlMsg::AudioCaptureResp {
                                        status: DD_AUDIO_STATUS_OK,
                                        flags,
                                        ..
                                    } = resp
                                    {
                                        self.sync_capture_flags(flags);
                                    }
                                    break;
                                }
                                if !on_halted_wait(rt, forwarder, next_deadline_ns) {
                                    break;
                                }
                            }
                            RunSliceResult::BudgetExhausted => rt.pump_dataplane(mem),
                        }
                    }
                }
                reply(self.capture_info_reply(), injected, vm_stopped)
            }
            SND_OP_CAPTURE_START => {
                if words[1] > 1 || words[2..].iter().any(|&w| w != 0) {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                }
                let loopback = words[1] != 0;
                self.capture_ring.clear();
                if rt.dd_agent_ready {
                    let seq = rt.send_dd_ctrl(&DdCtrlMsg::AudioCaptureReq {
                        cmd: DD_AUDIO_CAP_CMD_START,
                        loopback,
                        max_bytes: 0,
                    });
                    match self.pump_for_resp(rt, mem, runner, forwarder, seq, on_halted_wait) {
                        PumpResp::Got(DdCtrlMsg::AudioCaptureResp { status, flags, .. }) => {
                            self.sync_capture_flags(flags);
                            if status != DD_AUDIO_STATUS_OK {
                                return reply(
                                    status_reply(map_dd_audio_status(status)),
                                    true,
                                    false,
                                );
                            }
                            return reply(self.capture_info_reply(), true, false);
                        }
                        PumpResp::Got(_) => return reply(status_reply(SND_STATUS_IO), true, false),
                        PumpResp::Timeout => {
                            return reply(status_reply(SND_STATUS_TIMEOUT), true, false);
                        }
                        PumpResp::VmStopped => {
                            return reply(status_reply(SND_STATUS_IO), true, true);
                        }
                    }
                }
                if !loopback {
                    return reply(status_reply(SND_STATUS_IO), false, false);
                }
                self.capturing = true;
                self.loopback = true;
                reply(self.capture_info_reply(), false, false)
            }
            SND_OP_CAPTURE_READ => {
                if words[3..].iter().any(|&w| w != 0)
                    || words[2] == 0
                    || words[2] > MAX_PCM_VMO_BYTES as u64
                    || !words[2].is_multiple_of(4)
                {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                }
                if !self.capturing {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                }
                let Some(buf) = vmo else {
                    return reply(status_reply(SND_STATUS_IO), false, false);
                };
                let (Ok(off), Ok(len)) = (usize::try_from(words[1]), usize::try_from(words[2]))
                else {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                };
                let Some(end) = off.checked_add(len) else {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                };
                if end > buf.len() {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                }

                let mut written = 0usize;
                let mut injected = false;
                if rt.dd_agent_ready {
                    injected = true;
                    while written < len {
                        let req_chunk = (len - written).min(DD_AUDIO_MAX_PCM_BYTES) & !3;
                        if req_chunk == 0 {
                            break;
                        }
                        let seq = rt.send_dd_ctrl(&DdCtrlMsg::AudioCaptureReq {
                            cmd: DD_AUDIO_CAP_CMD_READ,
                            loopback: self.loopback,
                            max_bytes: req_chunk as u16,
                        });
                        match self.pump_for_resp(rt, mem, runner, forwarder, seq, on_halted_wait) {
                            PumpResp::Got(DdCtrlMsg::AudioCaptureResp {
                                status,
                                flags,
                                pcm_s16le,
                            }) => {
                                self.sync_capture_flags(flags);
                                if status != DD_AUDIO_STATUS_OK {
                                    return reply(
                                        status_reply(map_dd_audio_status(status)),
                                        true,
                                        false,
                                    );
                                }
                                let take = (pcm_s16le.len().min(len - written)) & !3;
                                if take == 0 {
                                    break;
                                }
                                buf[off + written..off + written + take]
                                    .copy_from_slice(&pcm_s16le[..take]);
                                written += take;
                                if take < req_chunk {
                                    break;
                                }
                            }
                            PumpResp::Got(_) => {
                                return reply(status_reply(SND_STATUS_IO), true, false);
                            }
                            PumpResp::Timeout => {
                                return reply(status_reply(SND_STATUS_TIMEOUT), true, false);
                            }
                            PumpResp::VmStopped => {
                                return reply(status_reply(SND_STATUS_IO), true, true);
                            }
                        }
                    }
                    if written > 0 {
                        // Drain mirrored local loopback bytes so available_bytes stays coherent.
                        let mut discard = vec![0u8; written.min(CAPTURE_RING_BYTES)];
                        let _ = self.capture_ring.read_bytes(&mut discard);
                    }
                }
                if written == 0 && self.loopback {
                    let avail = self.capture_ring.available_bytes() & !3;
                    let want = len.min(avail);
                    if want > 0 {
                        written = self.capture_ring.read_bytes(&mut buf[off..off + want]);
                    }
                }
                self.frames_captured = self.frames_captured.saturating_add((written / 4) as u64);
                reply(
                    [
                        SND_STATUS_OK,
                        written as u64,
                        self.frames_captured,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ],
                    injected,
                    false,
                )
            }
            SND_OP_CAPTURE_STOP => {
                if words[1..].iter().any(|&w| w != 0) {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                }
                let mut injected = false;
                if rt.dd_agent_ready {
                    injected = true;
                    let seq = rt.send_dd_ctrl(&DdCtrlMsg::AudioCaptureReq {
                        cmd: DD_AUDIO_CAP_CMD_STOP,
                        loopback: false,
                        max_bytes: 0,
                    });
                    if let PumpResp::Got(DdCtrlMsg::AudioCaptureResp { flags, .. }) =
                        self.pump_for_resp(rt, mem, runner, forwarder, seq, on_halted_wait)
                    {
                        self.sync_capture_flags(flags);
                    }
                }
                self.capturing = false;
                self.loopback = false;
                self.capture_ring.clear();
                reply(self.capture_info_reply(), injected, false)
            }
            SND_OP_EXIT => {
                if words[1..].iter().any(|&w| w != 0) {
                    return reply(status_reply(SND_STATUS_INVALID), false, false);
                }
                self.capturing = false;
                self.loopback = false;
                self.capture_ring.clear();
                SndDispatchOutcome::DetachAndReply(status_reply(SND_STATUS_OK))
            }
            _ => reply(status_reply(SND_STATUS_INVALID), false, false),
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::ipc_reply::{OutboundReplyQueue, ReplyDelivery, try_send_endpoint};
    use crate::vmm::guest_hw::HardwareIrqForwarder;
    use alloc::vec::Vec;
    use rustic_sdk::{
        Error,
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::Endpoint,
        runtime as sdk_runtime, time,
        vmo::{Vmo, VmoMapping},
    };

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

    fn attach_vmo(slot: &mut Option<AttachedVmo>, handle: u64, vmo_bytes: u64) -> [u64; 8] {
        if handle == 0 || vmo_bytes == 0 || vmo_bytes > MAX_PCM_VMO_BYTES as u64 {
            return status_reply(SND_STATUS_INVALID);
        }
        if let Some(old) = slot.take() {
            old.detach();
        }
        let vmo = Vmo::from_handle(handle);
        let Ok(mapping) = vmo.map(true) else {
            let _ = vmo.close();
            return status_reply(SND_STATUS_INVALID);
        };
        let Ok(requested) = usize::try_from(vmo_bytes) else {
            let _ = mapping.unmap();
            let _ = vmo.close();
            return status_reply(SND_STATUS_INVALID);
        };
        if requested > mapping.len() {
            let _ = mapping.unmap();
            let _ = vmo.close();
            return status_reply(SND_STATUS_INVALID);
        }
        *slot = Some(AttachedVmo {
            vmo,
            mapping,
            active_bytes: requested,
        });
        [SND_STATUS_OK, requested as u64, 0, 0, 0, 0, 0, 0]
    }

    /// Result of polling `snd_ep` during one iteration of the persistent VMM loop.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct SndPollResult {
        pub injected_guest_work: bool,
        pub vm_stopped: bool,
    }

    /// Ring-3 non-blocking `SND_OP_*` IPC+VMO server bound to `snd_ep`.
    pub struct GuestSndIpcServer {
        endpoint: Option<Endpoint>,
        vmo: Option<AttachedVmo>,
        core: SndIpcCore,
        outbound: OutboundReplyQueue,
    }

    impl GuestSndIpcServer {
        pub fn new(endpoint: Option<Endpoint>) -> Self {
            Self {
                endpoint,
                vmo: None,
                core: SndIpcCore::new(),
                outbound: OutboundReplyQueue::new(),
            }
        }

        pub fn attach_endpoint(&mut self, endpoint: Endpoint) {
            self.close();
            self.endpoint = Some(endpoint);
        }

        pub fn token(&self) -> Option<u64> {
            self.endpoint.as_ref().map(Endpoint::token)
        }

        pub fn pending_remaining_ticks(&self) -> Option<u64> {
            self.outbound.pending_remaining_ticks()
        }

        fn flush_outbound(&mut self, now_tick: u64) {
            let closed = if let Some(ep) = self.endpoint.as_ref() {
                self.outbound
                    .flush(now_tick, |c, w| try_send_endpoint(ep, c, w))
                    == ReplyDelivery::PeerClosed
            } else {
                false
            };
            if closed {
                self.close();
            }
        }

        fn deliver_reply(&mut self, corr: u64, words: [u64; 8], now_tick: u64) {
            let closed = if let Some(ep) = self.endpoint.as_ref() {
                self.outbound
                    .send_or_queue(corr, words, now_tick, |c, w| try_send_endpoint(ep, c, w))
                    == ReplyDelivery::PeerClosed
            } else {
                false
            };
            if closed {
                self.close();
            }
        }

        pub(crate) fn poll_requests(
            &mut self,
            rt: &mut DriverDomainRuntime,
            mem: &mut dyn GuestMem,
            runner: &mut impl VcpuRunner,
            forwarder: &mut HardwareIrqForwarder<'_>,
        ) -> SndPollResult {
            self.flush_outbound(sdk_runtime::clock());
            let mut result = SndPollResult::default();
            let mut wait_tokens = Vec::with_capacity(4);
            let mut last_ns = time::monotonic_ns();

            loop {
                let msg = {
                    let Some(ep) = self.endpoint.as_ref() else {
                        break;
                    };
                    match ep.receive() {
                        Ok(m) => m,
                        Err(Error::Ipc(ipc_abi::Error::WouldBlock)) => break,
                        Err(_) => {
                            self.close();
                            break;
                        }
                    }
                };
                let corr = msg.correlation();
                let Ok(words) = rt_abi::decode(msg.payload()) else {
                    self.deliver_reply(
                        corr,
                        status_reply(SND_STATUS_INVALID),
                        sdk_runtime::clock(),
                    );
                    continue;
                };

                if words[0] == SND_OP_ATTACH_VMO {
                    let reply = if words[3..].iter().any(|&w| w != 0) {
                        status_reply(SND_STATUS_INVALID)
                    } else {
                        attach_vmo(&mut self.vmo, words[1], words[2])
                    };
                    self.deliver_reply(corr, reply, sdk_runtime::clock());
                    continue;
                }

                let vmo_slice = self.vmo.as_mut().and_then(AttachedVmo::slice_mut);
                let mut wait_hw = |rt_ref: &mut DriverDomainRuntime,
                                   fwd_ref: &mut HardwareIrqForwarder<'_>,
                                   _next_ns: Option<u64>| {
                    wait_tokens.clear();
                    fwd_ref.append_wait_tokens(&mut wait_tokens);
                    let _ = sdk_runtime::wait_set(&wait_tokens, 1);
                    let now_ns = time::monotonic_ns();
                    let delta_ns = now_ns.saturating_sub(last_ns);
                    last_ns = now_ns;
                    rt_ref.tick_timers(delta_ns, now_ns);
                    if fwd_ref.poll_hardware_wakeup() || rt_ref.inject_pending_lapic_irq() {
                        rt_ref.halted = false;
                    }
                    true
                };

                match self.core.dispatch_snd_request(
                    words,
                    rt,
                    mem,
                    runner,
                    forwarder,
                    vmo_slice,
                    &mut wait_hw,
                ) {
                    SndDispatchOutcome::Reply {
                        words: reply,
                        injected_guest_work,
                        vm_stopped,
                    } => {
                        if injected_guest_work {
                            result.injected_guest_work = true;
                        }
                        if vm_stopped {
                            result.vm_stopped = true;
                        }
                        self.deliver_reply(corr, reply, sdk_runtime::clock());
                        if result.vm_stopped {
                            break;
                        }
                    }
                    SndDispatchOutcome::DetachAndReply(reply) => {
                        if let Some(attached) = self.vmo.take() {
                            attached.detach();
                        }
                        self.deliver_reply(corr, reply, sdk_runtime::clock());
                    }
                }
            }
            result
        }

        pub fn close(&mut self) {
            self.outbound.clear();
            if let Some(attached) = self.vmo.take() {
                attached.detach();
            }
            if let Some(ep) = self.endpoint.take() {
                let _ = ep.close();
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::{GuestSndIpcServer, SndPollResult};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dd_ctrl::{DdCtrlStream, encode_frame},
        devices::PlatformDevices,
        guest_mem::SliceGuestMem,
        protocol::DriverDomainReport,
        runtime::NoopIrqForwarder,
        virtio_mmio::VirtioMmioBus,
    };
    use alloc::{string::String, vec, vec::Vec};
    use rustic_sdk::vm::{EXIT_HLT, VmVcpuState};

    struct HaltingVcpu;
    impl VcpuRunner for HaltingVcpu {
        fn run_slice(&mut self, state: &mut VmVcpuState) -> Option<u32> {
            state.exit_reason = EXIT_HLT;
            state.exit_instr_len = 0;
            Some(EXIT_HLT)
        }
    }

    #[test]
    fn snd_ipc_info_volume_tone_pcm_loopback_capture_and_exit() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut rt = DriverDomainRuntime::new(
            VmVcpuState::new_protected_mode(0x1000, 0x3000),
            VirtioMmioBus::new(),
            PlatformDevices::new(),
            DriverDomainReport::default(),
        );
        let mut core = SndIpcCore::with_budgets(8, 4, 8, 8);
        let mut fwd = NoopIrqForwarder;
        let mut vmo = vec![0u8; 4096];

        // 1. Before any audio device or passthrough, SND_OP_INFO reports streams == 0.
        {
            let mut mem = SliceGuestMem::new(&mut ram);
            let mut vcpu = HaltingVcpu;
            let mut idle =
                |_: &mut DriverDomainRuntime, _: &mut NoopIrqForwarder, _: Option<u64>| false;
            let out = core.dispatch_snd_request(
                [SND_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
                &mut rt,
                &mut mem,
                &mut vcpu,
                &mut fwd,
                None,
                &mut idle,
            );
            assert_eq!(
                out,
                SndDispatchOutcome::Reply {
                    words: [SND_STATUS_OK, 0, 80, 0, 48_000, 2, 0, 0],
                    injected_guest_work: false,
                    vm_stopped: false,
                }
            );
        }

        // 2. Activate mock guest agent over DD-CTRL console loopback.
        rt.dd_agent_ready = true;
        let mut agent_loopback_buf: Vec<u8> = Vec::new();
        let mut agent_cap_flags: u8 = 0;
        let run_req = |core: &mut SndIpcCore,
                       words: [u64; 8],
                       rt_ref: &mut DriverDomainRuntime,
                       ram_ref: &mut [u8],
                       vmo_opt: Option<&mut [u8]>,
                       lb_buf: &mut Vec<u8>,
                       cap_flags: &mut u8| {
            let mut mem = SliceGuestMem::new(ram_ref);
            let mut vcpu = HaltingVcpu;
            let mut fwd_l = NoopIrqForwarder;
            let mut stream = DdCtrlStream::new();
            let mut on_wait = |r: &mut DriverDomainRuntime,
                               _: &mut NoopIrqForwarder,
                               _: Option<u64>| {
                let tx = r.bus.console.take_rx_pending_for_test();
                if tx.is_empty() {
                    return false;
                }
                stream.push_bytes(&tx);
                let mut responded = false;
                while let Some(f) = stream.pop_frame() {
                    let resp = match f.msg {
                        DdCtrlMsg::AudioListReq => {
                            DdCtrlMsg::AudioListResp(String::from("card0\tsofhdadsp\tsof\n"))
                        }
                        DdCtrlMsg::AudioSetVolReq { volume_pct } => DdCtrlMsg::AudioSetVolResp {
                            status: DD_AUDIO_STATUS_OK,
                            volume_pct: volume_pct.min(100),
                        },
                        DdCtrlMsg::AudioPcmTxReq {
                            volume_pct,
                            pcm_s16le,
                            ..
                        } => {
                            let mut scaled = vec![0u8; pcm_s16le.len()];
                            scale_pcm_s16_volume(&pcm_s16le, volume_pct, &mut scaled);
                            if (*cap_flags
                                & (DD_AUDIO_CAP_FLAG_CAPTURING | DD_AUDIO_CAP_FLAG_LOOPBACK))
                                == (DD_AUDIO_CAP_FLAG_CAPTURING | DD_AUDIO_CAP_FLAG_LOOPBACK)
                            {
                                lb_buf.extend_from_slice(&scaled);
                            }
                            DdCtrlMsg::AudioPcmTxResp {
                                status: DD_AUDIO_STATUS_OK,
                                frames_written: (pcm_s16le.len() / 4) as u32,
                            }
                        }
                        DdCtrlMsg::AudioCaptureReq {
                            cmd,
                            loopback,
                            max_bytes,
                        } => match cmd {
                            DD_AUDIO_CAP_CMD_START => {
                                lb_buf.clear();
                                *cap_flags = DD_AUDIO_CAP_FLAG_CAPTURING
                                    | if loopback {
                                        DD_AUDIO_CAP_FLAG_LOOPBACK
                                    } else {
                                        0
                                    };
                                DdCtrlMsg::AudioCaptureResp {
                                    status: DD_AUDIO_STATUS_OK,
                                    flags: *cap_flags,
                                    pcm_s16le: Vec::new(),
                                }
                            }
                            DD_AUDIO_CAP_CMD_READ => {
                                let take = lb_buf.len().min(usize::from(max_bytes)) & !3;
                                let chunk: Vec<u8> = lb_buf.drain(..take).collect();
                                DdCtrlMsg::AudioCaptureResp {
                                    status: DD_AUDIO_STATUS_OK,
                                    flags: *cap_flags,
                                    pcm_s16le: chunk,
                                }
                            }
                            DD_AUDIO_CAP_CMD_INFO => DdCtrlMsg::AudioCaptureResp {
                                status: DD_AUDIO_STATUS_OK,
                                flags: *cap_flags | DD_AUDIO_CAP_FLAG_HW_PRESENT,
                                pcm_s16le: Vec::new(),
                            },
                            _ => {
                                *cap_flags = 0;
                                lb_buf.clear();
                                DdCtrlMsg::AudioCaptureResp {
                                    status: DD_AUDIO_STATUS_OK,
                                    flags: 0,
                                    pcm_s16le: Vec::new(),
                                }
                            }
                        },
                        _ => continue,
                    };
                    r.dd_ctrl.push_bytes(&encode_frame(f.seq, &resp));
                    responded = true;
                }
                responded
            };
            core.dispatch_snd_request(
                words,
                rt_ref,
                &mut mem,
                &mut vcpu,
                &mut fwd_l,
                vmo_opt,
                &mut on_wait,
            )
        };

        // SND_OP_INFO discovers card0 -> streams == 1
        let info = run_req(
            &mut core,
            [SND_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
            &mut rt,
            &mut ram,
            None,
            &mut agent_loopback_buf,
            &mut agent_cap_flags,
        );
        assert!(matches!(
            info,
            SndDispatchOutcome::Reply {
                words: [SND_STATUS_OK, 1, 80, 0, 48_000, 2, 0, 0],
                ..
            }
        ));

        // SND_OP_SET_VOLUME clamps > 100 and sets 50%
        let vol = run_req(
            &mut core,
            [SND_OP_SET_VOLUME, 150, 0, 0, 0, 0, 0, 0],
            &mut rt,
            &mut ram,
            None,
            &mut agent_loopback_buf,
            &mut agent_cap_flags,
        );
        assert!(matches!(
            vol,
            SndDispatchOutcome::Reply {
                words: [SND_STATUS_OK, 100, 0, 0, 0, 0, 0, 0],
                ..
            }
        ));
        let _ = run_req(
            &mut core,
            [SND_OP_SET_VOLUME, 50, 0, 0, 0, 0, 0, 0],
            &mut rt,
            &mut ram,
            None,
            &mut agent_loopback_buf,
            &mut agent_cap_flags,
        );

        // Start loopback capture -> PlayTone (440 Hz, 20 ms = 960 frames) -> Read loopback PCM
        let cap_start = run_req(
            &mut core,
            [SND_OP_CAPTURE_START, 1, 0, 0, 0, 0, 0, 0],
            &mut rt,
            &mut ram,
            None,
            &mut agent_loopback_buf,
            &mut agent_cap_flags,
        );
        match cap_start {
            SndDispatchOutcome::Reply { words, .. } => {
                assert_eq!(words[0], SND_STATUS_OK);
                assert_ne!(words[1] & CAPTURE_FLAG_CAPTURING, 0);
                assert_ne!(words[1] & CAPTURE_FLAG_LOOPBACK, 0);
            }
            _ => panic!("expected reply"),
        }

        let tone = run_req(
            &mut core,
            [SND_OP_PLAY_TONE, 440, 20, 0, 0, 0, 0, 0],
            &mut rt,
            &mut ram,
            None,
            &mut agent_loopback_buf,
            &mut agent_cap_flags,
        );
        assert!(matches!(
            tone,
            SndDispatchOutcome::Reply {
                words: [SND_STATUS_OK, 960, 1, 0, 0, 0, 0, 0],
                ..
            }
        ));

        let cap_read = run_req(
            &mut core,
            [SND_OP_CAPTURE_READ, 0, 1024, 0, 0, 0, 0, 0],
            &mut rt,
            &mut ram,
            Some(&mut vmo),
            &mut agent_loopback_buf,
            &mut agent_cap_flags,
        );
        assert!(matches!(
            cap_read,
            SndDispatchOutcome::Reply {
                words: [SND_STATUS_OK, 1024, 256, 0, 0, 0, 0, 0],
                ..
            }
        ));
        assert!(vmo[..1024].iter().any(|&b| b != 0));

        // PlayPcm with valid alignment succeeds; unaligned length is rejected.
        vmo[0..16].copy_from_slice(&[0x00, 0x40, 0x00, 0xC0].repeat(4));
        let pcm_ok = run_req(
            &mut core,
            [SND_OP_PLAY_PCM, 0, 16, 0, 0, 0, 0, 0],
            &mut rt,
            &mut ram,
            Some(&mut vmo),
            &mut agent_loopback_buf,
            &mut agent_cap_flags,
        );
        assert!(matches!(
            pcm_ok,
            SndDispatchOutcome::Reply {
                words: [SND_STATUS_OK, 4, 1, 0, 0, 0, 0, 0],
                ..
            }
        ));
        let pcm_bad = run_req(
            &mut core,
            [SND_OP_PLAY_PCM, 0, 3, 0, 0, 0, 0, 0],
            &mut rt,
            &mut ram,
            Some(&mut vmo),
            &mut agent_loopback_buf,
            &mut agent_cap_flags,
        );
        assert!(matches!(
            pcm_bad,
            SndDispatchOutcome::Reply {
                words: [SND_STATUS_INVALID, ..],
                ..
            }
        ));

        // CaptureStop + Exit detaches VMO without killing VM.
        let _ = run_req(
            &mut core,
            [SND_OP_CAPTURE_STOP, 0, 0, 0, 0, 0, 0, 0],
            &mut rt,
            &mut ram,
            None,
            &mut agent_loopback_buf,
            &mut agent_cap_flags,
        );
        let exit = run_req(
            &mut core,
            [SND_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
            &mut rt,
            &mut ram,
            None,
            &mut agent_loopback_buf,
            &mut agent_cap_flags,
        );
        assert_eq!(
            exit,
            SndDispatchOutcome::DetachAndReply(status_reply(SND_STATUS_OK))
        );

        // Fresh CaptureInfo queries DD_AUDIO_CAP_CMD_INFO and surfaces hw_capture_present.
        let mut core2 = SndIpcCore::with_budgets(16, 4, 8, 8);
        let cap_info = run_req(
            &mut core2,
            [SND_OP_CAPTURE_INFO, 0, 0, 0, 0, 0, 0, 0],
            &mut rt,
            &mut ram,
            None,
            &mut agent_loopback_buf,
            &mut agent_cap_flags,
        );
        assert!(matches!(
            cap_info,
            SndDispatchOutcome::Reply {
                words: [SND_STATUS_OK, w1, 48_000, 2, 0, 0, 0, 0],
                injected_guest_work: true,
                vm_stopped: false,
            } if (w1 & CAPTURE_FLAG_HW_PRESENT) != 0
        ));
    }
}
