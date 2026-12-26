// SPDX-License-Identifier: Apache-2.0
//! Capability-isolated `audio.capture_*` (`service:audio_capture`) handlers and
//! `audio` RBus schema definition (`M84`).

use alloc::{string::String, vec};
use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, ServiceDesc, Value,
};

use super::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess};
use crate::audio_client::{AudioBackend, AudioCaptureInfo};

/// Default PCM bytes requested by `audio.capture_read` when `bytes` is omitted.
pub const DEFAULT_CAPTURE_READ_BYTES: usize = 4_096;
/// Maximum PCM bytes returned in a single `audio.capture_read` call.
pub const MAX_CAPTURE_READ_BYTES: usize = 16_384;

const CAPTURE_RESOURCE: &str = "service:audio_capture";

fn kv(k: &str, v: Value) -> (String, Value) {
    (String::from(k), v)
}

fn ok_capture(payload: Value) -> Result<ExecSuccess, ExecFailure> {
    Ok((None, payload, String::from(CAPTURE_RESOURCE)))
}

fn act(n: &str, d: &str, m: ActionMask, ps: &[(&str, ParamType, bool, &str)]) -> ActionDesc {
    ActionDesc {
        name: String::from(n),
        description: String::from(d),
        required_action: m,
        params: ps
            .iter()
            .map(|&(pn, kind, required, pd)| ParamDesc {
                name: String::from(pn),
                kind,
                required,
                description: String::from(pd),
            })
            .collect(),
    }
}

/// Builds the complete `audio` [`ServiceDesc`] covering playback, 4-channel mixer,
/// WAV streaming, and capability-isolated PCM capture (`service:audio_capture`).
pub(super) fn audio_service_desc() -> ServiceDesc {
    use ActionMask as M;
    use ParamType::{Bool, Bytes, Str, U64};
    let none: &[(&str, ParamType, bool, &str)] = &[];
    let wav = &[("path", Str, true, "Absolute VFS .wav path")];
    let ch = ("channel", U64, false, "Channel 0..=3");
    ServiceDesc {
        name: String::from("audio"),
        version: String::from("0.1.0"),
        description: String::from(
            "Isolated Ring-3 VirtIO/HDA PCM playback, 4-channel mixer, and capture service",
        ),
        actions: vec![
            act("info", "Query PCM output stream", M::READ, none),
            act(
                "volume",
                "Set/query master volume",
                M::WRITE,
                &[("level", U64, false, "0..=100")],
            ),
            act(
                "mute",
                "Mute master or channel",
                M::WRITE,
                &[("muted", Bool, false, "Mute"), ch],
            ),
            act(
                "channel_volume",
                "Set/query per-channel gain",
                M::WRITE,
                &[
                    ("channel", U64, true, "0..=3"),
                    ("level", U64, false, "0..=100"),
                    ("label", Str, false, "Label"),
                ],
            ),
            act("mixer_info", "Inspect 4-ch PCM mixer", M::READ, none),
            act(
                "pcm_write",
                "Queue S16_LE PCM on channel",
                M::WRITE,
                &[
                    ("pcm", Bytes, true, "S16_LE <=16KiB"),
                    ch,
                    ("flush", Bool, false, "Flush"),
                    ("label", Str, false, "Label"),
                ],
            ),
            act("mixer_flush", "Mix and flush via VMO", M::WRITE, none),
            act(
                "tone",
                "Play S16_LE test tone",
                M::WRITE,
                &[
                    ("freq_hz", U64, false, "60..=8000"),
                    ("duration_ms", U64, false, "10..=2000"),
                ],
            ),
            act("play_wav", "Stream VFS PCM .wav", M::WRITE, wav),
            act(
                "mix_wav",
                "Mix 1..=4 VFS .wav files",
                M::WRITE,
                &[("paths", Str, true, "1..=4 .wav paths")],
            ),
            act("wav_info", "Inspect VFS .wav metadata", M::READ, wav),
            act("capture_info", "Query capture status", M::READ, none),
            act(
                "capture_start",
                "Start mic/loopback capture",
                M::WRITE,
                &[("loopback", Bool, false, "Loopback")],
            ),
            act(
                "capture_read",
                "Read captured S16_LE PCM",
                M::READ,
                &[("bytes", U64, false, "4..=16384")],
            ),
            act("capture_stop", "Stop active PCM capture", M::WRITE, none),
        ],
    }
}

fn capture_info_payload(info: AudioCaptureInfo) -> Value {
    Value::Map(vec![
        kv("input_stream", Value::U64(u64::from(info.input_stream_id))),
        kv("hw_present", Value::Bool(info.hw_capture_present)),
        kv("active", Value::Bool(info.capturing)),
        kv("loopback", Value::Bool(info.loopback)),
        kv("sample_rate", Value::U64(u64::from(info.sample_rate))),
        kv("channels", Value::U64(u64::from(info.channels))),
        kv(
            "available_bytes",
            Value::U64(u64::from(info.available_bytes)),
        ),
        kv("frames", Value::U64(info.frames_captured)),
    ])
}

/// Computes `(peak_sample, rms_level, nonzero_samples)` over little-endian S16_LE PCM.
fn analyze_pcm_s16le(pcm: &[u8]) -> (u64, u64, u64) {
    let (mut peak, mut sum_sq, mut nonzero, mut count) = (0u64, 0u64, 0u64, 0u64);
    for &c in pcm.as_chunks::<2>().0 {
        let s = i16::from_le_bytes(c);
        let abs = u64::from(i32::from(s).unsigned_abs());
        nonzero += u64::from(s != 0);
        peak = peak.max(abs);
        sum_sq = sum_sq.saturating_add(abs * abs);
        count += 1;
    }
    let rms = sum_sq.checked_div(count).map_or(0, u64::isqrt);
    (peak, rms, nonzero)
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn audio_mut(&mut self) -> Result<&mut (dyn AudioBackend + 'static), ExecFailure> {
        self.audio
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "audio_unavailable"))
    }

    pub(super) fn exec_audio_capture_info(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let info = self
            .audio_mut()?
            .capture_info()
            .map_err(ExecFailure::from_audio)?;
        ok_capture(capture_info_payload(info))
    }

    pub(super) fn exec_audio_capture_start(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let loopback = match req.arg("loopback") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_loopback_flag",
                ));
            }
        };
        let info = self
            .audio_mut()?
            .capture_start(loopback)
            .map_err(ExecFailure::from_audio)?;
        ok_capture(capture_info_payload(info))
    }

    pub(super) fn exec_audio_capture_read(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let req_bytes = match req.arg("bytes") {
            None | Some(Value::Null) => DEFAULT_CAPTURE_READ_BYTES,
            Some(Value::U64(v))
                if *v >= 4 && *v <= MAX_CAPTURE_READ_BYTES as u64 && v.is_multiple_of(4) =>
            {
                *v as usize
            }
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_capture_bytes",
                ));
            }
        };
        let (pcm, total_frames) = self
            .audio_mut()?
            .capture_read(req_bytes)
            .map_err(ExecFailure::from_audio)?;
        let (bytes, frames) = (pcm.len() as u64, (pcm.len() / 4) as u64);
        let (peak, rms, nonzero) = analyze_pcm_s16le(&pcm);
        ok_capture(Value::Map(vec![
            kv("bytes", Value::U64(bytes)),
            kv("frames", Value::U64(frames)),
            kv("peak_sample", Value::U64(peak)),
            kv("rms_level", Value::U64(rms)),
            kv("nonzero_samples", Value::U64(nonzero)),
            kv("total_frames", Value::U64(total_frames)),
            kv("pcm", Value::Bytes(pcm)),
        ]))
    }

    pub(super) fn exec_audio_capture_stop(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let info = self
            .audio_mut()?
            .capture_stop()
            .map_err(ExecFailure::from_audio)?;
        ok_capture(capture_info_payload(info))
    }
}

#[cfg(test)]
mod tests {
    use super::super::mock_fs::MockFs;
    use super::super::tests_core::{ADMIN, AGENT};
    use super::*;
    use crate::audio_client::{AudioCallError, AudioStatus};
    use alloc::{boxed::Box, vec::Vec};
    use rustic_rbus::{AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope};

    #[derive(Default)]
    struct LoopbackMockAudio {
        capturing: bool,
        loopback: bool,
        frames_captured: u64,
        ring: Vec<u8>,
    }

    impl LoopbackMockAudio {
        fn snap(&self) -> AudioCaptureInfo {
            AudioCaptureInfo {
                input_stream_id: 1,
                hw_capture_present: false,
                capturing: self.capturing,
                loopback: self.loopback,
                sample_rate: 48_000,
                channels: 2,
                frames_captured: self.frames_captured,
                available_bytes: self.ring.len() as u32,
            }
        }
    }

    impl AudioBackend for LoopbackMockAudio {
        fn info(&mut self) -> Result<AudioStatus, AudioCallError> {
            Ok(AudioStatus {
                streams: 2,
                output_stream_id: 0,
                volume_pct: 80,
                sample_rate: 48_000,
                channels: 2,
                tones_played: 0,
                frames_sent: 0,
            })
        }
        fn set_volume(&mut self, level: u8) -> Result<u8, AudioCallError> {
            Ok(level.min(100))
        }
        fn play_tone(&mut self, _freq: u32, _ms: u32) -> Result<(u64, u64), AudioCallError> {
            if self.capturing && self.loopback {
                for i in 0..256i16 {
                    let le = (if i % 8 < 4 { 12_000i16 } else { -12_000i16 }).to_le_bytes();
                    self.ring.extend_from_slice(&[le[0], le[1], le[0], le[1]]);
                }
            }
            Ok((256, 1))
        }
        fn play_pcm(&mut self, pcm: &[u8]) -> Result<(u64, u64), AudioCallError> {
            if self.capturing && self.loopback {
                self.ring.extend_from_slice(pcm);
            }
            Ok(((pcm.len() / 4) as u64, 1))
        }
        fn capture_info(&mut self) -> Result<AudioCaptureInfo, AudioCallError> {
            Ok(self.snap())
        }
        fn capture_start(&mut self, loopback: bool) -> Result<AudioCaptureInfo, AudioCallError> {
            if !loopback {
                return Err(AudioCallError::new(RBusError::Io, "hw_capture_absent"));
            }
            self.ring.clear();
            self.capturing = true;
            self.loopback = true;
            Ok(self.snap())
        }
        fn capture_read(&mut self, max_bytes: usize) -> Result<(Vec<u8>, u64), AudioCallError> {
            if !self.capturing {
                return Err(AudioCallError::new(RBusError::Invalid, "not_capturing"));
            }
            let take = self.ring.len().min(max_bytes) & !3;
            let out: Vec<u8> = self.ring.drain(..take).collect();
            self.frames_captured += (out.len() / 4) as u64;
            Ok((out, self.frames_captured))
        }
        fn capture_stop(&mut self) -> Result<AudioCaptureInfo, AudioCallError> {
            self.capturing = false;
            self.loopback = false;
            Ok(self.snap())
        }
    }

    fn grant_svc(e: &mut BrokerEngine<MockFs>, svc: &str, tick: u64) {
        let p = GrantIssuePayload {
            subject: AGENT.subject,
            scope: ResourceScope::Service(String::from(svc)),
            actions: ActionMask::READ | ActionMask::WRITE,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(10_000),
            snapshot_name: None,
        };
        e.handle_grant_issue(ADMIN, p, tick).unwrap();
    }

    fn call(
        e: &mut BrokerEngine<MockFs>,
        action: &str,
        resource: &str,
        args: Vec<(String, Value)>,
        tick: u64,
    ) -> rustic_rbus::CallResponse {
        let req = CallRequest {
            service: String::from("audio"),
            action: String::from(action),
            resource: String::from(resource),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        e.handle_call(AGENT, &req, tick)
    }

    #[test]
    fn playback_grant_denied_on_capture_and_explicit_capture_grant_succeeds() {
        let mut e = BrokerEngine::new(MockFs::new());
        e.attach_audio(Box::new(LoopbackMockAudio::default()));
        grant_svc(&mut e, "audio", 1);

        assert_eq!(
            call(&mut e, "info", "service:audio", Vec::new(), 2).status,
            Ok(())
        );
        for (a, args) in [
            ("capture_info", Vec::new()),
            ("capture_start", vec![kv("loopback", Value::Bool(true))]),
            ("capture_read", vec![kv("bytes", Value::U64(1024))]),
            ("capture_stop", Vec::new()),
        ] {
            let r = call(&mut e, a, "service:audio", args, 3);
            assert_eq!(r.status, Err(RBusError::Denied), "audio.{a} denied");
        }

        grant_svc(&mut e, "audio_capture", 4);
        let info = call(&mut e, "capture_info", CAPTURE_RESOURCE, Vec::new(), 5);
        assert_eq!(info.status, Ok(()));
        assert_eq!(info.payload.get("active"), Some(&Value::Bool(false)));

        let lb = vec![kv("loopback", Value::Bool(true))];
        let start = call(&mut e, "capture_start", CAPTURE_RESOURCE, lb, 6);
        assert_eq!(start.status, Ok(()));
        assert_eq!(start.payload.get("active"), Some(&Value::Bool(true)));
        assert_eq!(start.payload.get("loopback"), Some(&Value::Bool(true)));

        assert_eq!(
            call(&mut e, "tone", "service:audio", Vec::new(), 7).status,
            Ok(())
        );

        let read_args = vec![kv("bytes", Value::U64(1024))];
        let read = call(&mut e, "capture_read", CAPTURE_RESOURCE, read_args, 8);
        assert_eq!(read.status, Ok(()));
        assert_eq!(read.payload.get("bytes"), Some(&Value::U64(1024)));
        assert_eq!(read.payload.get("frames"), Some(&Value::U64(256)));
        assert_eq!(read.payload.get("peak_sample"), Some(&Value::U64(12_000)));
        assert_eq!(read.payload.get("rms_level"), Some(&Value::U64(12_000)));
        assert_eq!(read.payload.get("nonzero_samples"), Some(&Value::U64(512)));
        assert_eq!(read.payload.get("total_frames"), Some(&Value::U64(256)));
        assert!(matches!(read.payload.get("pcm"), Some(Value::Bytes(b)) if b.len() == 1024));

        let bad = vec![kv("bytes", Value::U64(3))];
        assert_eq!(
            call(&mut e, "capture_read", CAPTURE_RESOURCE, bad, 9).status,
            Err(RBusError::Invalid)
        );

        let stop = call(&mut e, "capture_stop", CAPTURE_RESOURCE, Vec::new(), 10);
        assert_eq!(stop.status, Ok(()));
        assert_eq!(stop.payload.get("active"), Some(&Value::Bool(false)));
        assert_eq!(stop.payload.get("frames"), Some(&Value::U64(256)));
        assert_eq!(
            e.audit_log().entries().last().unwrap().resource,
            CAPTURE_RESOURCE
        );
    }
}
