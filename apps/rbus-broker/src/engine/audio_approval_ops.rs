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

/// Longest label a ticket carries for the approver.
const MAX_TICKET_LABEL_BYTES: usize = 1024;

/// Canonical encoded call bytes for approval tickets and idempotency binding.
fn canonical_call_bytes(req: &CallRequest) -> Option<Vec<u8>> {
    let mut call = req.clone();
    call.confirmed = false;
    call.idempotency_key = None;
    call.args
        .retain(|(key, _)| !matches!(key.as_str(), "tick" | "confirmed" | "idempotency_key"));
    call.encode().ok()
}

/// SHA-256 fingerprint of a call without transient replay/confirmation fields.
pub(super) fn canonical_call_hash(req: &CallRequest) -> Option<[u8; 32]> {
    canonical_call_bytes(req).map(|bytes| rustic_crypto::sha256(&bytes))
}

/// What a ticket approves: the whole encoded call, service and action included, without the
/// fields that do not change its effect. The encoded form keeps the queue's memory bounded.
fn ticket_call(req: &CallRequest) -> Result<Vec<u8>, ExecFailure> {
    canonical_call_bytes(req)
        .filter(|encoded| encoded.len() <= MAX_TICKET_CALL_BYTES)
        .ok_or_else(|| ExecFailure::with_detail(RBusError::TooLarge, "call_too_large_to_approve"))
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Finds the live approval for exactly this call, given under the `grants` that ask for it:
    /// same subject, label and arguments.
    pub(super) fn find_approved_ticket(
        &self,
        subject: SubjectId,
        req: &CallRequest,
        label: &str,
        grants: &[GrantId],
        tick: u64,
    ) -> Option<usize> {
        let caller_session_id = self.active_agent_session_id(subject);
        let mut approved = self
            .approvals
            .iter()
            .enumerate()
            .filter(|(_, rec)| rec.state == ApprovalState::Approved && rec.is_live(tick))
            .filter(|(_, rec)| {
                rec.subject == subject
                    && rec.session_id == caller_session_id
                    && rec.resource == label
            })
            .filter(|(_, rec)| rec.grants == grants)
            .peekable();
        approved.peek()?;
        let call = ticket_call(req).ok()?;
        approved
            .find(|(_, rec)| rec.call == call)
            .map(|(idx, _)| idx)
    }

    /// Returns the id of the live pending ticket for this call, queueing one if needed.
    ///
    /// The queue is shared, so one subject may hold only a bounded number of live pending
    /// tickets and room is made only by dropping finished or expired ones, oldest first.
    pub(super) fn enqueue_pending_approval(
        &mut self,
        subject: SubjectId,
        req: &CallRequest,
        label: &str,
        grants: Vec<GrantId>,
        tick: u64,
    ) -> Result<u64, ExecFailure> {
        let call = ticket_call(req)?;
        if label.len() > MAX_TICKET_LABEL_BYTES {
            return Err(ExecFailure::with_detail(
                RBusError::TooLarge,
                "label_too_long_to_approve",
            ));
        }
        let caller_session = self.agent_sessions.active_for_subject(subject);
        let caller_session_id = caller_session.map(|s| s.id);
        let session_expires_cap = caller_session.map(|s| s.expires_tick);
        let mut live_subject: Vec<&mut ApprovalRecord> = self
            .approvals
            .iter_mut()
            .filter(|rec| {
                rec.subject == subject && rec.session_id == caller_session_id && rec.is_live(tick)
            })
            .collect();
        if let Some(existing) = live_subject.iter_mut().find(|rec| {
            rec.state == ApprovalState::Pending && rec.resource == label && rec.call == call
        }) {
            // Nobody has decided yet, so the decision will be about the present grants.
            existing.grants = grants;
            return Ok(existing.id);
        }
        if live_subject.len() >= MAX_PENDING_APPROVALS_PER_SUBJECT {
            return Err(ExecFailure::with_detail(
                RBusError::Full,
                "too_many_pending_approvals",
            ));
        }
        if self.approvals.len() >= MAX_APPROVAL_ENTRIES {
            let oldest_done = self
                .approvals
                .iter()
                .position(|rec| !rec.is_live(tick))
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Full, "approval_queue_full"))?;
            self.approvals.remove(oldest_done);
        }
        let id = self.next_approval_id;
        self.next_approval_id = self.next_approval_id.saturating_add(1);
        let default_exp = tick.saturating_add(DEFAULT_APPROVAL_TTL_TICKS);
        let expires_tick = session_expires_cap.map_or(default_exp, |cap| default_exp.min(cap));
        self.approvals.push(ApprovalRecord {
            id,
            subject,
            session_id: caller_session_id,
            service: req.service.clone(),
            action: req.action.clone(),
            resource: String::from(label),
            call,
            grants,
            state: ApprovalState::Pending,
            created_tick: tick,
            expires_tick,
        });
        Ok(id)
    }

    /// Closes the unfinished tickets that `ended` selects.
    pub(crate) fn close_approvals(&mut self, ended: impl Fn(&ApprovalRecord) -> bool) {
        for rec in &mut self.approvals {
            if matches!(rec.state, ApprovalState::Pending | ApprovalState::Approved) && ended(rec) {
                rec.finish(ApprovalState::Closed);
            }
        }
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
                let state_str =
                    if matches!(rec.state, ApprovalState::Pending | ApprovalState::Approved)
                        && tick >= rec.expires_tick
                    {
                        "expired"
                    } else {
                        rec.state.as_str()
                    };
                Value::Map(vec![
                    (String::from("id"), Value::U64(rec.id)),
                    (String::from("pid"), Value::U64(rec.subject.pid)),
                    (
                        String::from("session_id"),
                        rec.session_id.map_or(Value::Null, Value::U64),
                    ),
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
        let rec_idx = self
            .approvals
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| ExecFailure::simple(RBusError::NotFound, "approval_not_found"))?;
        if approve {
            let session_inactive = self.approvals[rec_idx]
                .session_id
                .is_some_and(|sid| self.agent_sessions.get(sid).is_none_or(|s| !s.is_active()));
            let rec = &mut self.approvals[rec_idx];
            if rec.state != ApprovalState::Pending {
                return Err(ExecFailure::simple(
                    RBusError::Invalid,
                    "approval_not_pending",
                ));
            }
            if session_inactive {
                rec.finish(ApprovalState::Closed);
                return Err(ExecFailure::simple(
                    RBusError::Revoked,
                    "agent_session_inactive",
                ));
            }
            if tick >= rec.expires_tick {
                return Err(ExecFailure::simple(RBusError::Expired, "approval_expired"));
            }
            rec.state = ApprovalState::Approved;
        } else {
            let rec = &mut self.approvals[rec_idx];
            if !matches!(rec.state, ApprovalState::Pending | ApprovalState::Approved) {
                return Err(ExecFailure::simple(
                    RBusError::Invalid,
                    "approval_already_final",
                ));
            }
            rec.finish(ApprovalState::Denied);
        }
        let rec = &self.approvals[rec_idx];
        let payload = Value::Map(vec![
            (String::from("id"), Value::U64(rec.id)),
            (String::from("pid"), Value::U64(rec.subject.pid)),
            (
                String::from("session_id"),
                rec.session_id.map_or(Value::Null, Value::U64),
            ),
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
        self.mixer.set_master_volume(info.volume_pct);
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
            (
                String::from("muted"),
                Value::Bool(self.mixer.master_muted()),
            ),
            (
                String::from("mixer_channels"),
                Value::U64(crate::mixer::MIXER_CHANNELS as u64),
            ),
            (
                String::from("active_channels"),
                Value::U64(self.mixer.active_channel_count() as u64),
            ),
            (
                String::from("mixed_frames"),
                Value::U64(self.mixer.mixed_frames()),
            ),
            (
                String::from("streams_mixed"),
                Value::U64(self.mixer.streams_mixed()),
            ),
            (
                String::from("multi_stream_mixes"),
                Value::U64(self.mixer.multi_stream_mixes()),
            ),
            (
                String::from("clipped_samples"),
                Value::U64(self.mixer.clipped_samples()),
            ),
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
        self.mixer.set_master_volume(volume);
        let payload = Value::Map(vec![
            (String::from("volume"), Value::U64(u64::from(volume))),
            (
                String::from("muted"),
                Value::Bool(self.mixer.master_muted()),
            ),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }

    pub(super) fn exec_audio_mute(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let ch_opt = match req.arg("channel") {
            None | Some(Value::Null) => None,
            Some(Value::U64(v)) if (*v as usize) < crate::mixer::MIXER_CHANNELS => {
                Some(*v as usize)
            }
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_mixer_channel",
                ));
            }
        };
        let explicit = match req.arg("muted") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_muted_flag",
                ));
            }
        };

        let mut fields = Vec::new();
        if let Some(ch) = ch_opt {
            let (vol, prev_muted) = self
                .mixer
                .channel_gain(ch)
                .map_err(|d| ExecFailure::with_detail(RBusError::Invalid, d))?;
            let next = explicit.unwrap_or(!prev_muted);
            let muted = self
                .mixer
                .set_channel_mute(ch, next)
                .map_err(|d| ExecFailure::with_detail(RBusError::Invalid, d))?;
            fields.push((String::from("channel"), Value::U64(ch as u64)));
            fields.push((String::from("muted"), Value::Bool(muted)));
            fields.push((String::from("volume"), Value::U64(u64::from(vol))));
            fields.push((
                String::from("master_muted"),
                Value::Bool(self.mixer.master_muted()),
            ));
        } else {
            let next = explicit.unwrap_or(!self.mixer.master_muted());
            let muted = self.mixer.set_master_mute(next);
            fields.push((String::from("muted"), Value::Bool(muted)));
            fields.push((String::from("master_muted"), Value::Bool(muted)));
            fields.push((
                String::from("volume"),
                Value::U64(u64::from(self.mixer.master_volume())),
            ));
        }
        Ok((None, Value::Map(fields), String::from("service:audio")))
    }

    pub(super) fn exec_audio_channel_volume(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let ch = match req.arg("channel") {
            Some(Value::U64(v)) if (*v as usize) < crate::mixer::MIXER_CHANNELS => *v as usize,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_mixer_channel",
                ));
            }
        };
        let label = match req.arg("label") {
            None | Some(Value::Null) => None,
            Some(Value::Str(s)) => Some(s.as_str()),
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_channel_label",
                ));
            }
        };
        let level = match req.arg("level") {
            None | Some(Value::Null) => {
                if let Some(lbl) = label {
                    let _ = self.mixer.set_channel_label(ch, lbl);
                }
                self.mixer
                    .channel_gain(ch)
                    .map_err(|d| ExecFailure::with_detail(RBusError::Invalid, d))?
                    .0
            }
            Some(Value::U64(v)) if *v <= 100 => self
                .mixer
                .set_channel_volume(ch, *v as u8, label)
                .map_err(|d| ExecFailure::with_detail(RBusError::Invalid, d))?,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_volume",
                ));
            }
        };
        let snap = self.mixer.snapshot();
        let ch_snap = &snap.channels[ch];
        let payload = Value::Map(vec![
            (String::from("channel"), Value::U64(ch as u64)),
            (String::from("volume"), Value::U64(u64::from(level))),
            (String::from("muted"), Value::Bool(ch_snap.muted)),
            (String::from("label"), Value::Str(ch_snap.label.clone())),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }

    pub(super) fn exec_audio_mixer_info(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let (hw_frames, hw_tones) = if let Some(audio) = self.audio.as_deref_mut() {
            match audio.info() {
                Ok(info) => {
                    self.audio_volume = u64::from(info.volume_pct);
                    self.mixer.set_master_volume(info.volume_pct);
                    (info.frames_sent, info.tones_played)
                }
                Err(_) => (0, 0),
            }
        } else {
            (0, 0)
        };
        let snap = self.mixer.snapshot();
        let channels = snap
            .channels
            .into_iter()
            .map(|c| {
                Value::Map(vec![
                    (String::from("id"), Value::U64(u64::from(c.id))),
                    (String::from("label"), Value::Str(c.label)),
                    (String::from("volume"), Value::U64(u64::from(c.volume_pct))),
                    (String::from("muted"), Value::Bool(c.muted)),
                    (
                        String::from("queued_frames"),
                        Value::U64(c.queued_frames as u64),
                    ),
                    (String::from("frames_written"), Value::U64(c.frames_written)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (
                String::from("sample_rate"),
                Value::U64(u64::from(snap.sample_rate)),
            ),
            (
                String::from("stereo_channels"),
                Value::U64(u64::from(snap.stereo_channels)),
            ),
            (
                String::from("master_volume"),
                Value::U64(u64::from(snap.master_volume)),
            ),
            (String::from("master_muted"), Value::Bool(snap.master_muted)),
            (
                String::from("active_channels"),
                Value::U64(snap.active_channels as u64),
            ),
            (String::from("mixed_frames"), Value::U64(snap.mixed_frames)),
            (
                String::from("streams_mixed"),
                Value::U64(snap.streams_mixed),
            ),
            (
                String::from("multi_stream_mixes"),
                Value::U64(snap.multi_stream_mixes),
            ),
            (
                String::from("clipped_samples"),
                Value::U64(snap.clipped_samples),
            ),
            (String::from("hw_frames"), Value::U64(hw_frames)),
            (String::from("hw_tones"), Value::U64(hw_tones)),
            (String::from("channels"), Value::List(channels)),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }

    pub(super) fn exec_audio_pcm_write(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if self.audio.is_none() {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "audio_unavailable",
            ));
        }
        let pcm = match req.arg("pcm") {
            Some(Value::Bytes(b))
                if !b.is_empty() && b.len() <= crate::mixer::MAX_PCM_WRITE_BYTES =>
            {
                b.as_slice()
            }
            Some(Value::Bytes(b)) if b.len() > crate::mixer::MAX_PCM_WRITE_BYTES => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "pcm_chunk_too_large",
                ));
            }
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_pcm_bytes",
                ));
            }
        };
        let channel = match req.arg("channel") {
            None | Some(Value::Null) => 0usize,
            Some(Value::U64(v)) if (*v as usize) < crate::mixer::MIXER_CHANNELS => *v as usize,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_mixer_channel",
                ));
            }
        };
        let flush = match req.arg("flush") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_flush_flag",
                ));
            }
        };
        let label = req.arg("label").and_then(Value::as_str);
        let queued_frames = self
            .mixer
            .queue_pcm(channel, pcm, label)
            .map_err(|d| ExecFailure::with_detail(RBusError::Invalid, d))?;

        let mut mixed_frames = 0u64;
        let mut contributing = 0u64;
        let mut clipped = 0u64;
        let mut hw_frames = 0u64;
        let mut tones = 0u64;
        if flush {
            let mut mixed = Vec::new();
            let stats = self.mixer.mix_pending_into(false, &mut mixed);
            mixed_frames = stats.mixed_frames as u64;
            contributing = stats.contributing_channels as u64;
            clipped = stats.clipped_samples;
            if !mixed.is_empty() {
                let audio = self.audio.as_deref_mut().ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Unsupported, "audio_unavailable")
                })?;
                let (sent, t) = audio.play_pcm(&mixed).map_err(ExecFailure::from_audio)?;
                hw_frames = sent;
                tones = t;
            }
        }

        let payload = Value::Map(vec![
            (String::from("channel"), Value::U64(channel as u64)),
            (
                String::from("queued_frames"),
                Value::U64(queued_frames as u64),
            ),
            (String::from("flushed"), Value::Bool(flush)),
            (String::from("mixed_frames"), Value::U64(mixed_frames)),
            (
                String::from("contributing_channels"),
                Value::U64(contributing),
            ),
            (String::from("clipped_samples"), Value::U64(clipped)),
            (String::from("hw_frames"), Value::U64(hw_frames)),
            (String::from("tones"), Value::U64(tones)),
            (
                String::from("muted"),
                Value::Bool(self.mixer.master_muted()),
            ),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }

    pub(super) fn exec_audio_mixer_flush(&mut self) -> Result<ExecSuccess, ExecFailure> {
        if self.audio.is_none() {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "audio_unavailable",
            ));
        }
        let mut mixed = Vec::new();
        let stats = self.mixer.mix_pending_into(false, &mut mixed);
        let mut hw_frames = 0u64;
        let mut tones = 0u64;
        if !mixed.is_empty() {
            let audio = self.audio.as_deref_mut().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Unsupported, "audio_unavailable")
            })?;
            let (sent, t) = audio.play_pcm(&mixed).map_err(ExecFailure::from_audio)?;
            hw_frames = sent;
            tones = t;
        }
        let payload = Value::Map(vec![
            (
                String::from("mixed_frames"),
                Value::U64(stats.mixed_frames as u64),
            ),
            (
                String::from("contributing_channels"),
                Value::U64(stats.contributing_channels as u64),
            ),
            (
                String::from("clipped_samples"),
                Value::U64(stats.clipped_samples),
            ),
            (String::from("hw_frames"), Value::U64(hw_frames)),
            (String::from("tones"), Value::U64(tones)),
            (String::from("muted"), Value::Bool(stats.master_muted)),
        ]);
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

    pub(super) fn read_authorized_wav_path(
        &mut self,
        caller: CallerContext,
        raw_path: &str,
        tick: u64,
    ) -> Result<(String, Vec<u8>), ExecFailure> {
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

    pub(super) fn read_authorized_wav_bytes(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<(String, Vec<u8>), ExecFailure> {
        let raw_path = require_str_arg(req, "path")?;
        self.read_authorized_wav_path(caller, raw_path, tick)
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
        let waveform = crate::wav::compute_waveform_bars(&wav, 24)
            .into_iter()
            .map(|b| Value::U64(u64::from(b)))
            .collect();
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
            (String::from("waveform"), Value::List(waveform)),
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
        let sample_rate = wav.sample_rate;
        let channels = wav.channels;
        let bits_per_sample = wav.bits_per_sample;
        let duration_ms = wav.duration_ms;

        let Some(audio) = self.audio.as_deref_mut() else {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "audio_unavailable",
            ));
        };
        let mut frames_sent = 0u64;
        let mut tones = 0u64;
        let stats = self.mixer.stream_mix_wavs(
            &[(norm.as_str(), wav)],
            crate::audio_client::PCM_VMO_BYTES,
            false,
            |chunk| -> Result<(), ExecFailure> {
                let (sent, t) = audio.play_pcm(chunk).map_err(ExecFailure::from_audio)?;
                frames_sent = frames_sent.saturating_add(sent);
                tones = t;
                Ok(())
            },
        )?;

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
            (String::from("muted"), Value::Bool(stats.master_muted)),
            (
                String::from("clipped_samples"),
                Value::U64(stats.clipped_samples),
            ),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }

    pub(super) fn exec_audio_mix_wav(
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
        let raw_paths = match req.arg("paths") {
            Some(Value::List(items))
                if !items.is_empty() && items.len() <= crate::mixer::MIXER_CHANNELS =>
            {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let Some(s) = item.as_str() else {
                        return Err(ExecFailure::with_detail(
                            RBusError::Invalid,
                            "invalid_wav_path_list",
                        ));
                    };
                    out.push(String::from(s));
                }
                out
            }
            Some(Value::Str(csv)) => {
                let out: Vec<String> = csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                if out.is_empty() || out.len() > crate::mixer::MIXER_CHANNELS {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "invalid_wav_path_list",
                    ));
                }
                out
            }
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_wav_path_list",
                ));
            }
        };

        let mut loaded: Vec<(String, Vec<u8>)> = Vec::with_capacity(raw_paths.len());
        for raw in &raw_paths {
            let entry = self.read_authorized_wav_path(caller, raw, tick)?;
            loaded.push(entry);
        }

        let mut parsed: Vec<(&str, crate::wav::WavInfo<'_>)> = Vec::with_capacity(loaded.len());
        for (norm, bytes) in &loaded {
            let wav = crate::wav::parse_wav(bytes)
                .map_err(|e| ExecFailure::with_detail(RBusError::Invalid, e.as_str()))?;
            parsed.push((norm.as_str(), wav));
        }

        let Some(audio) = self.audio.as_deref_mut() else {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "audio_unavailable",
            ));
        };
        let mut hw_frames = 0u64;
        let mut tones = 0u64;
        let stats = self.mixer.stream_mix_wavs(
            &parsed,
            crate::audio_client::PCM_VMO_BYTES,
            false,
            |chunk| -> Result<(), ExecFailure> {
                let (sent, t) = audio.play_pcm(chunk).map_err(ExecFailure::from_audio)?;
                hw_frames = hw_frames.saturating_add(sent);
                tones = t;
                Ok(())
            },
        )?;

        let path_values = loaded.iter().map(|(p, _)| Value::Str(p.clone())).collect();
        let payload = Value::Map(vec![
            (String::from("paths"), Value::List(path_values)),
            (String::from("tracks"), Value::U64(loaded.len() as u64)),
            (
                String::from("mixed_frames"),
                Value::U64(stats.mixed_frames as u64),
            ),
            (String::from("hw_frames"), Value::U64(hw_frames)),
            (String::from("tones"), Value::U64(tones)),
            (
                String::from("clipped_samples"),
                Value::U64(stats.clipped_samples),
            ),
            (String::from("muted"), Value::Bool(stats.master_muted)),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }
}
