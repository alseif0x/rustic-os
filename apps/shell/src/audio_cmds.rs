// SPDX-License-Identifier: Apache-2.0
//! Shell `audio` command family for the Ring-3 4-channel 48 kHz stereo PCM mixer,
//! RIFF `.wav` single/multi-track playback, volume, mute, and tone synthesis.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, Value};

use crate::{fs_cmds::resolve_path, m5_cmds::ui_error_detail, rbus_cmds::ShellRBus};

fn require_rbus(rbus: &impl ShellRBus) -> Result<(), String> {
    if rbus.available() {
        Ok(())
    } else {
        Err(String::from("error: rbus service unavailable"))
    }
}

fn parse_u64_arg(raw: &str, label: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("{label}: invalid integer '{raw}'"))
}

fn parse_bool_toggle(raw: &str) -> Result<bool, String> {
    match raw {
        "on" | "1" | "true" => Ok(true),
        "off" | "0" | "false" => Ok(false),
        other => Err(format!("invalid mute value '{other}' (expected on|off)")),
    }
}

fn call_audio_with_resource(
    rbus: &mut impl ShellRBus,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
) -> Result<CallResponse, String> {
    let req = CallRequest {
        service: String::from("audio"),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus
        .call(&req)
        .map_err(|e| format!("audio {action}: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("audio {action}: {}", ui_error_detail(&resp, err)));
    }
    Ok(resp)
}

fn call_audio(
    rbus: &mut impl ShellRBus,
    action: &str,
    args: Vec<(String, Value)>,
) -> Result<CallResponse, String> {
    call_audio_with_resource(rbus, action, "service:audio", args)
}

fn call_audio_capture(
    rbus: &mut impl ShellRBus,
    action: &str,
    args: Vec<(String, Value)>,
) -> Result<CallResponse, String> {
    call_audio_with_resource(rbus, action, "service:audio_capture", args)
}

fn cmd_audio_capture(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.is_empty() {
        return Err(String::from(
            "usage: audio capture <info|start [loopback]|read [bytes]|stop>",
        ));
    }
    match args[0].as_str() {
        "info" => {
            if args.len() != 1 {
                return Err(String::from("usage: audio capture info"));
            }
            let resp = call_audio_capture(rbus, "capture_info", Vec::new())?;
            let hw = u8::from(
                resp.payload
                    .get("hw_present")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let stream = resp
                .payload
                .get("input_stream")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let active = u8::from(
                resp.payload
                    .get("active")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let loopback = u8::from(
                resp.payload
                    .get("loopback")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let rate = resp
                .payload
                .get("sample_rate")
                .and_then(Value::as_u64)
                .unwrap_or(48_000);
            let ch = resp
                .payload
                .get("channels")
                .and_then(Value::as_u64)
                .unwrap_or(2);
            let avail = resp
                .payload
                .get("available_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let frames = resp
                .payload
                .get("frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(
                format!(
                    "audio capture hw={hw} stream={stream} active={active} loopback={loopback} rate={rate}Hz ch={ch} avail={avail} frames={frames}\n"
                )
                .as_bytes(),
            );
            Ok(())
        }
        "start" => {
            let loopback = match args.len() {
                1 => false,
                2 if args[1] == "loopback" => true,
                _ => return Err(String::from("usage: audio capture start [loopback]")),
            };
            let resp = call_audio_capture(
                rbus,
                "capture_start",
                vec![(String::from("loopback"), Value::Bool(loopback))],
            )?;
            let lb = u8::from(
                resp.payload
                    .get("loopback")
                    .and_then(Value::as_bool)
                    .unwrap_or(loopback),
            );
            let hw = u8::from(
                resp.payload
                    .get("hw_present")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let rate = resp
                .payload
                .get("sample_rate")
                .and_then(Value::as_u64)
                .unwrap_or(48_000);
            out.extend_from_slice(
                format!("audio capture started loopback={lb} hw={hw} rate={rate}Hz\n").as_bytes(),
            );
            Ok(())
        }
        "read" => {
            if args.len() > 2 {
                return Err(String::from("usage: audio capture read [bytes]"));
            }
            let mut call_args = Vec::new();
            if args.len() == 2 {
                call_args.push((
                    String::from("bytes"),
                    Value::U64(parse_u64_arg(&args[1], "bytes")?),
                ));
            }
            let resp = call_audio_capture(rbus, "capture_read", call_args)?;
            let bytes = resp
                .payload
                .get("bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let frames = resp
                .payload
                .get("frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let nz = resp
                .payload
                .get("nonzero_samples")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let peak = resp
                .payload
                .get("peak_sample")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let rms = resp
                .payload
                .get("rms_level")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let total = resp
                .payload
                .get("total_frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(
                format!(
                    "audio capture read bytes={bytes} frames={frames} nonzero={nz} peak={peak} rms={rms} total_frames={total}\n"
                )
                .as_bytes(),
            );
            Ok(())
        }
        "stop" => {
            if args.len() != 1 {
                return Err(String::from("usage: audio capture stop"));
            }
            let resp = call_audio_capture(rbus, "capture_stop", Vec::new())?;
            let frames = resp
                .payload
                .get("frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(format!("audio capture stopped frames={frames}\n").as_bytes());
            Ok(())
        }
        other => Err(format!("audio capture: unknown subcommand '{other}'")),
    }
}

/// Manages the Ring-3 4-channel PCM mixer & VirtIO/HDA audio service:
/// `audio <info|mixer|volume [0..100]|mute [on|off]|chvol <0..3> [0..100]|chmute <0..3> [on|off]|tone [freq] [ms]|play <path.wav>|mix <a.wav> <b.wav> ...>`.
pub fn cmd_audio(
    cwd: &str,
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    if args.is_empty() {
        return Err(String::from(
            "usage: audio <info|mixer|volume [0..100]|mute [on|off]|chvol <0..3> [0..100]|chmute <0..3> [on|off]|tone [freq_hz] [ms]|play <path.wav>|mix <a.wav> <b.wav> ...|capture <info|start [loopback]|read [bytes]|stop>>",
        ));
    }
    match args[0].as_str() {
        "info" => {
            if args.len() != 1 {
                return Err(String::from("usage: audio info"));
            }
            let resp = call_audio(rbus, "info", Vec::new())?;
            let streams = resp
                .payload
                .get("streams")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let vol = resp
                .payload
                .get("volume")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let rate = resp
                .payload
                .get("sample_rate")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ch = resp
                .payload
                .get("channels")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let tones = resp
                .payload
                .get("tones")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let frames = resp
                .payload
                .get("frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let muted = u8::from(
                resp.payload
                    .get("muted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let mixer_ch = resp
                .payload
                .get("mixer_channels")
                .and_then(Value::as_u64)
                .unwrap_or(4);
            let mixed_frames = resp
                .payload
                .get("mixed_frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!(
                "audio streams={streams} rate={rate}Hz ch={ch} volume={vol}% muted={muted} mixer_ch={mixer_ch} mixed_frames={mixed_frames} tones={tones} frames={frames}\n"
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "mixer" => {
            if args.len() != 1 {
                return Err(String::from("usage: audio mixer"));
            }
            let resp = call_audio(rbus, "mixer_info", Vec::new())?;
            let master_vol = resp
                .payload
                .get("master_volume")
                .and_then(Value::as_u64)
                .unwrap_or(80);
            let master_muted = u8::from(
                resp.payload
                    .get("master_muted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let rate = resp
                .payload
                .get("sample_rate")
                .and_then(Value::as_u64)
                .unwrap_or(48_000);
            let mixed_frames = resp
                .payload
                .get("mixed_frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let streams_mixed = resp
                .payload
                .get("streams_mixed")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let multi_mixes = resp
                .payload
                .get("multi_stream_mixes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let clipped = resp
                .payload
                .get("clipped_samples")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let hw_frames = resp
                .payload
                .get("hw_frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(
                format!(
                    "mixer rate={rate}Hz master={master_vol}% muted={master_muted} mixed_frames={mixed_frames} streams={streams_mixed} multi={multi_mixes} clipped={clipped} hw_frames={hw_frames}\n"
                )
                .as_bytes(),
            );
            if let Some(Value::List(channels)) = resp.payload.get("channels") {
                for c in channels {
                    let id = c.get("id").and_then(Value::as_u64).unwrap_or(0);
                    let label = c.get("label").and_then(Value::as_str).unwrap_or("ch");
                    let vol = c.get("volume").and_then(Value::as_u64).unwrap_or(100);
                    let muted = u8::from(c.get("muted").and_then(Value::as_bool).unwrap_or(false));
                    let queued = c.get("queued_frames").and_then(Value::as_u64).unwrap_or(0);
                    let written = c.get("frames_written").and_then(Value::as_u64).unwrap_or(0);
                    out.extend_from_slice(
                        format!(
                            "  ch{id} label={label} vol={vol}% muted={muted} queued={queued} written={written}\n"
                        )
                        .as_bytes(),
                    );
                }
            }
            Ok(())
        }
        "volume" => {
            if args.len() > 2 {
                return Err(String::from("usage: audio volume [0..100]"));
            }
            let mut call_args = Vec::new();
            if args.len() == 2 {
                let lvl = parse_u64_arg(&args[1], "level")?;
                call_args.push((String::from("level"), Value::U64(lvl)));
            }
            let resp = call_audio(rbus, "volume", call_args)?;
            let vol = resp
                .payload
                .get("volume")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(format!("audio volume={vol}%\n").as_bytes());
            Ok(())
        }
        "mute" => {
            if args.len() > 2 {
                return Err(String::from("usage: audio mute [on|off]"));
            }
            let mut call_args = Vec::new();
            if args.len() == 2 {
                call_args.push((
                    String::from("muted"),
                    Value::Bool(parse_bool_toggle(&args[1])?),
                ));
            }
            let resp = call_audio(rbus, "mute", call_args)?;
            let muted = u8::from(
                resp.payload
                    .get("muted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let vol = resp
                .payload
                .get("volume")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(format!("audio mute={muted} volume={vol}%\n").as_bytes());
            Ok(())
        }
        "chvol" => {
            if args.len() < 2 || args.len() > 4 {
                return Err(String::from("usage: audio chvol <0..3> [0..100] [label]"));
            }
            let ch = parse_u64_arg(&args[1], "channel")?;
            let mut call_args = vec![(String::from("channel"), Value::U64(ch))];
            if args.len() >= 3 {
                call_args.push((
                    String::from("level"),
                    Value::U64(parse_u64_arg(&args[2], "level")?),
                ));
            }
            if args.len() == 4 {
                call_args.push((String::from("label"), Value::Str(args[3].clone())));
            }
            let resp = call_audio(rbus, "channel_volume", call_args)?;
            let vol = resp
                .payload
                .get("volume")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let muted = u8::from(
                resp.payload
                    .get("muted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let label = resp
                .payload
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("ch");
            out.extend_from_slice(
                format!("audio ch{ch} label={label} volume={vol}% muted={muted}\n").as_bytes(),
            );
            Ok(())
        }
        "chmute" => {
            if args.len() < 2 || args.len() > 3 {
                return Err(String::from("usage: audio chmute <0..3> [on|off]"));
            }
            let ch = parse_u64_arg(&args[1], "channel")?;
            let mut call_args = vec![(String::from("channel"), Value::U64(ch))];
            if args.len() == 3 {
                call_args.push((
                    String::from("muted"),
                    Value::Bool(parse_bool_toggle(&args[2])?),
                ));
            }
            let resp = call_audio(rbus, "mute", call_args)?;
            let muted = u8::from(
                resp.payload
                    .get("muted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            out.extend_from_slice(format!("audio ch{ch} muted={muted}\n").as_bytes());
            Ok(())
        }
        "tone" => {
            if args.len() > 3 {
                return Err(String::from("usage: audio tone [freq_hz] [duration_ms]"));
            }
            let mut call_args = Vec::new();
            if args.len() >= 2 {
                call_args.push((
                    String::from("freq_hz"),
                    Value::U64(parse_u64_arg(&args[1], "freq_hz")?),
                ));
            }
            if args.len() == 3 {
                call_args.push((
                    String::from("duration_ms"),
                    Value::U64(parse_u64_arg(&args[2], "duration_ms")?),
                ));
            }
            let resp = call_audio(rbus, "tone", call_args)?;
            let freq = resp
                .payload
                .get("freq_hz")
                .and_then(Value::as_u64)
                .unwrap_or(440);
            let ms = resp
                .payload
                .get("duration_ms")
                .and_then(Value::as_u64)
                .unwrap_or(120);
            let frames = resp
                .payload
                .get("frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let tones = resp
                .payload
                .get("tones")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(
                format!("audio tone {freq}Hz {ms}ms ok frames={frames} tones={tones}\n").as_bytes(),
            );
            Ok(())
        }
        "play" => {
            if args.len() != 2 {
                return Err(String::from("usage: audio play <path.wav>"));
            }
            let resolved = resolve_path(cwd, &args[1])
                .map_err(|_| format!("audio play: invalid path '{}'", args[1]))?;
            let resp = call_audio(
                rbus,
                "play_wav",
                vec![(String::from("path"), Value::Str(resolved.clone()))],
            )?;
            let rate = resp
                .payload
                .get("sample_rate")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ch = resp
                .payload
                .get("channels")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let bits = resp
                .payload
                .get("bits_per_sample")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ms = resp
                .payload
                .get("duration_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let frames = resp
                .payload
                .get("frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let tones = resp
                .payload
                .get("tones")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.extend_from_slice(
                format!(
                    "audio play {resolved} ok rate={rate}Hz ch={ch} bits={bits} duration={ms}ms frames={frames} tones={tones}\n"
                )
                .as_bytes(),
            );
            Ok(())
        }
        "mix" => {
            if args.len() < 3 || args.len() > 5 {
                return Err(String::from(
                    "usage: audio mix <a.wav> <b.wav> [c.wav] [d.wav]",
                ));
            }
            let mut paths = Vec::with_capacity(args.len() - 1);
            for p in &args[1..] {
                let resolved =
                    resolve_path(cwd, p).map_err(|_| format!("audio mix: invalid path '{p}'"))?;
                paths.push(Value::Str(resolved));
            }
            let resp = call_audio(
                rbus,
                "mix_wav",
                vec![(String::from("paths"), Value::List(paths))],
            )?;
            let tracks = resp
                .payload
                .get("tracks")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let mixed = resp
                .payload
                .get("mixed_frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let hw = resp
                .payload
                .get("hw_frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let clipped = resp
                .payload
                .get("clipped_samples")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let muted = u8::from(
                resp.payload
                    .get("muted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            out.extend_from_slice(
                format!(
                    "audio mix tracks={tracks} mixed_frames={mixed} hw_frames={hw} clipped={clipped} muted={muted}\n"
                )
                .as_bytes(),
            );
            Ok(())
        }
        "capture" => cmd_audio_capture(&args[1..], rbus, out),
        other => Err(format!("audio: unknown subcommand '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_sdk::rbus::{
        AuditEntry, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc, SubjectId,
    };

    struct MockAudioRBus {
        last_action: String,
        last_resource: String,
        muted: bool,
        ch_vols: [u64; 4],
        capture_active: bool,
        capture_loopback: bool,
    }

    impl MockAudioRBus {
        fn new() -> Self {
            Self {
                last_action: String::new(),
                last_resource: String::new(),
                muted: false,
                ch_vols: [100, 100, 100, 100],
                capture_active: false,
                capture_loopback: false,
            }
        }
    }

    impl ShellRBus for MockAudioRBus {
        fn available(&self) -> bool {
            true
        }
        fn mcp_pid(&self) -> u64 {
            0
        }
        fn clock_ticks(&self) -> u64 {
            1
        }
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(Vec::new())
        }
        fn describe(&mut self, _service: &str) -> Result<ServiceDesc, RBusError> {
            Err(RBusError::NotFound)
        }
        fn grant_issue(&mut self, _p: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            Ok(GrantId(1))
        }
        fn grant_revoke(&mut self, _id: GrantId) -> Result<(), RBusError> {
            Ok(())
        }
        fn revoke_subject(&mut self, _s: SubjectId) -> Result<u64, RBusError> {
            Ok(0)
        }
        fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            Ok(Vec::new())
        }
        fn audit_tail(&mut self, _n: usize) -> Result<Vec<AuditEntry>, RBusError> {
            Ok(Vec::new())
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.last_action = req.action.clone();
            self.last_resource = req.resource.clone();
            let payload = match req.action.as_str() {
                "mute" => {
                    self.muted = req
                        .arg("muted")
                        .and_then(Value::as_bool)
                        .unwrap_or(!self.muted);
                    Value::Map(vec![
                        (String::from("muted"), Value::Bool(self.muted)),
                        (String::from("volume"), Value::U64(80)),
                    ])
                }
                "channel_volume" => {
                    let ch = req.arg("channel").and_then(Value::as_u64).unwrap_or(0) as usize;
                    if let Some(v) = req.arg("level").and_then(Value::as_u64) {
                        self.ch_vols[ch] = v;
                    }
                    Value::Map(vec![
                        (String::from("channel"), Value::U64(ch as u64)),
                        (String::from("volume"), Value::U64(self.ch_vols[ch])),
                        (String::from("muted"), Value::Bool(false)),
                        (String::from("label"), Value::Str(String::from("lead"))),
                    ])
                }
                "mix_wav" => {
                    let count = match req.arg("paths") {
                        Some(Value::List(l)) => l.len() as u64,
                        _ => 0,
                    };
                    Value::Map(vec![
                        (String::from("tracks"), Value::U64(count)),
                        (String::from("mixed_frames"), Value::U64(9_600)),
                        (String::from("hw_frames"), Value::U64(9_600)),
                        (String::from("clipped_samples"), Value::U64(0)),
                        (String::from("muted"), Value::Bool(self.muted)),
                    ])
                }
                "mixer_info" => Value::Map(vec![
                    (String::from("sample_rate"), Value::U64(48_000)),
                    (String::from("master_volume"), Value::U64(80)),
                    (String::from("master_muted"), Value::Bool(self.muted)),
                    (String::from("mixed_frames"), Value::U64(9_600)),
                    (String::from("streams_mixed"), Value::U64(1)),
                    (String::from("multi_stream_mixes"), Value::U64(1)),
                    (String::from("clipped_samples"), Value::U64(0)),
                    (String::from("hw_frames"), Value::U64(9_600)),
                    (
                        String::from("channels"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("id"), Value::U64(0)),
                            (String::from("label"), Value::Str(String::from("a.wav"))),
                            (String::from("volume"), Value::U64(100)),
                            (String::from("muted"), Value::Bool(false)),
                            (String::from("queued_frames"), Value::U64(0)),
                            (String::from("frames_written"), Value::U64(9_600)),
                        ])]),
                    ),
                ]),
                "capture_info" => Value::Map(vec![
                    (String::from("input_stream"), Value::U64(1)),
                    (String::from("hw_present"), Value::Bool(true)),
                    (String::from("active"), Value::Bool(self.capture_active)),
                    (String::from("loopback"), Value::Bool(self.capture_loopback)),
                    (String::from("sample_rate"), Value::U64(48_000)),
                    (String::from("channels"), Value::U64(2)),
                    (String::from("available_bytes"), Value::U64(1024)),
                    (String::from("frames"), Value::U64(256)),
                ]),
                "capture_start" => {
                    self.capture_active = true;
                    self.capture_loopback = req
                        .arg("loopback")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    Value::Map(vec![
                        (String::from("hw_present"), Value::Bool(true)),
                        (String::from("active"), Value::Bool(true)),
                        (String::from("loopback"), Value::Bool(self.capture_loopback)),
                        (String::from("sample_rate"), Value::U64(48_000)),
                    ])
                }
                "capture_read" => {
                    let bytes = req.arg("bytes").and_then(Value::as_u64).unwrap_or(4096);
                    Value::Map(vec![
                        (String::from("bytes"), Value::U64(bytes)),
                        (String::from("frames"), Value::U64(bytes / 4)),
                        (String::from("nonzero_samples"), Value::U64(bytes / 2)),
                        (String::from("peak_sample"), Value::U64(12_000)),
                        (String::from("rms_level"), Value::U64(9_500)),
                        (String::from("total_frames"), Value::U64(bytes / 4)),
                    ])
                }
                "capture_stop" => {
                    self.capture_active = false;
                    self.capture_loopback = false;
                    Value::Map(vec![
                        (String::from("active"), Value::Bool(false)),
                        (String::from("frames"), Value::U64(512)),
                    ])
                }
                _ => Value::Map(Vec::new()),
            };
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }
    }

    #[test]
    fn audio_mixer_mute_chvol_and_mix_wav_commands_format_cleanly() {
        let mut bus = MockAudioRBus::new();
        let mut out = Vec::new();
        cmd_audio(
            "/work",
            &[String::from("chvol"), String::from("1"), String::from("65")],
            &mut bus,
            &mut out,
        )
        .unwrap();
        assert!(
            core::str::from_utf8(&out)
                .unwrap()
                .contains("ch1 label=lead volume=65%")
        );

        out.clear();
        cmd_audio(
            "/work",
            &[String::from("mute"), String::from("on")],
            &mut bus,
            &mut out,
        )
        .unwrap();
        assert!(core::str::from_utf8(&out).unwrap().contains("audio mute=1"));

        out.clear();
        cmd_audio(
            "/work",
            &[
                String::from("mix"),
                String::from("a.wav"),
                String::from("b.wav"),
            ],
            &mut bus,
            &mut out,
        )
        .unwrap();
        let text = core::str::from_utf8(&out).unwrap();
        assert!(text.contains("audio mix tracks=2 mixed_frames=9600 hw_frames=9600"));

        out.clear();
        cmd_audio("/work", &[String::from("mixer")], &mut bus, &mut out).unwrap();
        let mtext = core::str::from_utf8(&out).unwrap();
        assert!(mtext.contains("mixer rate=48000Hz master=80% muted=1"));
        assert!(mtext.contains("ch0 label=a.wav"));
    }

    #[test]
    fn audio_capture_cli_targets_isolated_resource_and_formats_output() {
        let mut bus = MockAudioRBus::new();
        let mut out = Vec::new();

        cmd_audio(
            "/work",
            &[String::from("capture"), String::from("info")],
            &mut bus,
            &mut out,
        )
        .unwrap();
        assert_eq!(bus.last_resource, "service:audio_capture");
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "audio capture hw=1 stream=1 active=0 loopback=0 rate=48000Hz ch=2 avail=1024 frames=256\n"
        );

        out.clear();
        cmd_audio(
            "/work",
            &[
                String::from("capture"),
                String::from("start"),
                String::from("loopback"),
            ],
            &mut bus,
            &mut out,
        )
        .unwrap();
        assert_eq!(bus.last_resource, "service:audio_capture");
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "audio capture started loopback=1 hw=1 rate=48000Hz\n"
        );

        out.clear();
        cmd_audio(
            "/work",
            &[
                String::from("capture"),
                String::from("read"),
                String::from("1024"),
            ],
            &mut bus,
            &mut out,
        )
        .unwrap();
        assert_eq!(bus.last_resource, "service:audio_capture");
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "audio capture read bytes=1024 frames=256 nonzero=512 peak=12000 rms=9500 total_frames=256\n"
        );

        out.clear();
        cmd_audio(
            "/work",
            &[String::from("capture"), String::from("stop")],
            &mut bus,
            &mut out,
        )
        .unwrap();
        assert_eq!(bus.last_resource, "service:audio_capture");
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "audio capture stopped frames=512\n"
        );

        assert!(
            cmd_audio(
                "/work",
                &[
                    String::from("capture"),
                    String::from("start"),
                    String::from("bogus"),
                ],
                &mut bus,
                &mut out,
            )
            .is_err()
        );
    }
}
