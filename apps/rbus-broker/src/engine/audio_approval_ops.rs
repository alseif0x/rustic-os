// SPDX-License-Identifier: Apache-2.0
//! `approval.*` human-in-the-loop confirmation queue and `audio.*` mixer/WAV handlers.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionMask, CallRequest, RBusError, ResourceScope, SubjectId, Value, normalize_workspace_path,
};

use super::*;

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn find_approved_ticket(
        &self,
        subject: SubjectId,
        service: &str,
        action: &str,
        resource: &str,
        tick: u64,
    ) -> Option<usize> {
        self.approvals.iter().position(|rec| {
            rec.state == ApprovalState::Approved
                && rec.subject == subject
                && rec.service == service
                && rec.action == action
                && rec.resource == resource
                && tick < rec.expires_tick
        })
    }

    pub(super) fn enqueue_pending_approval(
        &mut self,
        subject: SubjectId,
        service: &str,
        action: &str,
        resource: &str,
        tick: u64,
    ) -> u64 {
        if let Some(existing) = self.approvals.iter().find(|rec| {
            rec.state == ApprovalState::Pending
                && rec.subject == subject
                && rec.service == service
                && rec.action == action
                && rec.resource == resource
                && tick < rec.expires_tick
        }) {
            return existing.id;
        }
        if self.approvals.len() >= MAX_APPROVAL_ENTRIES {
            self.approvals.remove(0);
        }
        let id = self.next_approval_id;
        self.next_approval_id = self.next_approval_id.saturating_add(1);
        self.approvals.push(ApprovalRecord {
            id,
            subject,
            service: String::from(service),
            action: String::from(action),
            resource: String::from(resource),
            state: ApprovalState::Pending,
            created_tick: tick,
            expires_tick: tick.saturating_add(DEFAULT_APPROVAL_TTL_TICKS),
        });
        id
    }

    pub(super) fn exec_approval_list(
        &self,
        caller: CallerContext,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::simple(RBusError::Denied, "admin_required"));
        }
        let entries = self
            .approvals
            .iter()
            .map(|rec| {
                let state_str = if rec.state == ApprovalState::Pending && tick >= rec.expires_tick {
                    "expired"
                } else {
                    rec.state.as_str()
                };
                Value::Map(vec![
                    (String::from("id"), Value::U64(rec.id)),
                    (String::from("pid"), Value::U64(rec.subject.pid)),
                    (String::from("service"), Value::Str(rec.service.clone())),
                    (String::from("action"), Value::Str(rec.action.clone())),
                    (String::from("resource"), Value::Str(rec.resource.clone())),
                    (String::from("state"), Value::Str(String::from(state_str))),
                    (String::from("created_tick"), Value::U64(rec.created_tick)),
                    (String::from("expires_tick"), Value::U64(rec.expires_tick)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("entries"), Value::List(entries))]);
        Ok((None, payload, String::from("service:approval")))
    }

    pub(super) fn exec_approval_decide(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        approve: bool,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::simple(RBusError::Denied, "admin_required"));
        }
        let id = match req.arg("id") {
            Some(Value::U64(v)) if *v > 0 => *v,
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "missing_id")),
        };
        let Some(rec) = self.approvals.iter_mut().find(|r| r.id == id) else {
            return Err(ExecFailure::simple(
                RBusError::NotFound,
                "approval_not_found",
            ));
        };
        if approve {
            if rec.state != ApprovalState::Pending {
                return Err(ExecFailure::simple(
                    RBusError::Invalid,
                    "approval_not_pending",
                ));
            }
            if tick >= rec.expires_tick {
                return Err(ExecFailure::simple(RBusError::Expired, "approval_expired"));
            }
            rec.state = ApprovalState::Approved;
        } else {
            if matches!(rec.state, ApprovalState::Consumed | ApprovalState::Denied) {
                return Err(ExecFailure::simple(
                    RBusError::Invalid,
                    "approval_already_final",
                ));
            }
            rec.state = ApprovalState::Denied;
        }
        let payload = Value::Map(vec![
            (String::from("id"), Value::U64(rec.id)),
            (String::from("pid"), Value::U64(rec.subject.pid)),
            (String::from("service"), Value::Str(rec.service.clone())),
            (String::from("action"), Value::Str(rec.action.clone())),
            (String::from("resource"), Value::Str(rec.resource.clone())),
            (
                String::from("state"),
                Value::Str(String::from(rec.state.as_str())),
            ),
        ]);
        let res = format!("approval:{id}");
        Ok((None, payload, res))
    }

    pub(super) fn exec_audio_info(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let audio = self
            .audio
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "audio_unavailable"))?;
        let info = audio.info().map_err(ExecFailure::from_audio)?;
        self.audio_volume = u64::from(info.volume_pct);
        let payload = Value::Map(vec![
            (String::from("streams"), Value::U64(u64::from(info.streams))),
            (
                String::from("output_stream"),
                Value::U64(u64::from(info.output_stream_id)),
            ),
            (
                String::from("volume"),
                Value::U64(u64::from(info.volume_pct)),
            ),
            (
                String::from("sample_rate"),
                Value::U64(u64::from(info.sample_rate)),
            ),
            (
                String::from("channels"),
                Value::U64(u64::from(info.channels)),
            ),
            (String::from("tones"), Value::U64(info.tones_played)),
            (String::from("frames"), Value::U64(info.frames_sent)),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }

    pub(super) fn exec_audio_volume(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let audio = self
            .audio
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "audio_unavailable"))?;
        let volume = match req.arg("level") {
            None | Some(Value::Null) => audio.info().map_err(ExecFailure::from_audio)?.volume_pct,
            Some(Value::U64(v)) if *v <= 100 => audio
                .set_volume(*v as u8)
                .map_err(ExecFailure::from_audio)?,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_volume",
                ));
            }
        };
        self.audio_volume = u64::from(volume);
        let payload = Value::Map(vec![(
            String::from("volume"),
            Value::U64(u64::from(volume)),
        )]);
        Ok((None, payload, String::from("service:audio")))
    }

    pub(super) fn exec_audio_tone(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let freq_hz = match req.arg("freq_hz") {
            None | Some(Value::Null) => 440u32,
            Some(Value::U64(v)) if (60..=8000).contains(v) => *v as u32,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_freq_hz",
                ));
            }
        };
        let duration_ms = match req.arg("duration_ms") {
            None | Some(Value::Null) => 120u32,
            Some(Value::U64(v)) if (10..=2000).contains(v) => *v as u32,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_duration_ms",
                ));
            }
        };
        let audio = self
            .audio
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "audio_unavailable"))?;
        let (frames, tones) = audio
            .play_tone(freq_hz, duration_ms)
            .map_err(ExecFailure::from_audio)?;
        let payload = Value::Map(vec![
            (String::from("freq_hz"), Value::U64(u64::from(freq_hz))),
            (
                String::from("duration_ms"),
                Value::U64(u64::from(duration_ms)),
            ),
            (String::from("frames"), Value::U64(frames)),
            (String::from("tones"), Value::U64(tones)),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }

    pub(super) fn read_authorized_wav_bytes(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<(String, Vec<u8>), ExecFailure> {
        let raw_path = require_str_arg(req, "path")?;
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        if !caller.is_admin {
            self.authority
                .authorize(
                    caller.subject,
                    &ResourceScope::Workspace(norm.clone()),
                    ActionMask::READ,
                    tick,
                    false,
                )
                .map_err(|_| ExecFailure::with_detail(RBusError::Denied, "vfs_read_denied"))?;
        }
        let bytes = self
            .fs
            .read_file(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        Ok((norm, bytes))
    }

    pub(super) fn exec_audio_wav_info(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let (norm, bytes) = self.read_authorized_wav_bytes(caller, req, tick)?;
        let wav = crate::wav::parse_wav(&bytes)
            .map_err(|e| ExecFailure::with_detail(RBusError::Invalid, e.as_str()))?;
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm)),
            (
                String::from("sample_rate"),
                Value::U64(u64::from(wav.sample_rate)),
            ),
            (
                String::from("channels"),
                Value::U64(u64::from(wav.channels)),
            ),
            (
                String::from("bits_per_sample"),
                Value::U64(u64::from(wav.bits_per_sample)),
            ),
            (
                String::from("source_frames"),
                Value::U64(wav.source_frames as u64),
            ),
            (String::from("duration_ms"), Value::U64(wav.duration_ms)),
            (String::from("bytes"), Value::U64(bytes.len() as u64)),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }

    pub(super) fn exec_audio_play_wav(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if self.audio.is_none() {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "audio_unavailable",
            ));
        }
        let (norm, bytes) = self.read_authorized_wav_bytes(caller, req, tick)?;
        let wav = crate::wav::parse_wav(&bytes)
            .map_err(|e| ExecFailure::with_detail(RBusError::Invalid, e.as_str()))?;
        let total_out_frames = crate::wav::output_frame_count(&wav);
        let sample_rate = wav.sample_rate;
        let channels = wav.channels;
        let bits_per_sample = wav.bits_per_sample;
        let duration_ms = wav.duration_ms;

        let audio = self
            .audio
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "audio_unavailable"))?;

        let mut chunk_buf = vec![0u8; crate::audio_client::PCM_VMO_BYTES];
        let mut out_cursor = 0usize;
        let mut frames_sent = 0u64;
        let mut tones = 0u64;
        while out_cursor < total_out_frames {
            let (written_frames, written_bytes) = crate::wav::resample_chunk_to_48k_s16_stereo(
                &wav,
                out_cursor,
                total_out_frames,
                &mut chunk_buf,
            );
            if written_frames == 0 || written_bytes == 0 {
                break;
            }
            let (sent, t) = audio
                .play_pcm(&chunk_buf[..written_bytes])
                .map_err(ExecFailure::from_audio)?;
            frames_sent = frames_sent.saturating_add(sent);
            tones = t;
            out_cursor += written_frames;
        }

        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm)),
            (
                String::from("sample_rate"),
                Value::U64(u64::from(sample_rate)),
            ),
            (String::from("channels"), Value::U64(u64::from(channels))),
            (
                String::from("bits_per_sample"),
                Value::U64(u64::from(bits_per_sample)),
            ),
            (String::from("duration_ms"), Value::U64(duration_ms)),
            (String::from("frames"), Value::U64(frames_sent)),
            (String::from("tones"), Value::U64(tones)),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }
}
