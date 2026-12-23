// SPDX-License-Identifier: Apache-2.0
//! Abstract audio backend for `BrokerEngine` and Ring-3 IPC client for `virtio-snd-drv`.

use rustic_rbus::RBusError;

/// Audio driver IPC wire opcodes (mirroring `apps/virtio-snd-drv/src/protocol.rs`).
pub const SND_OP_SET_VOLUME: u64 = 1;
pub const SND_OP_INFO: u64 = 2;
pub const SND_OP_PLAY_TONE: u64 = 3;
pub const SND_OP_EXIT: u64 = 4;
pub const SND_OP_ATTACH_VMO: u64 = 5;
pub const SND_OP_PLAY_PCM: u64 = 6;

pub const PCM_VMO_PAGES: u64 = 16;
pub const PCM_VMO_BYTES: usize = 65_536;

pub const SND_STATUS_OK: u64 = 0;
pub const SND_STATUS_INVALID: u64 = 1;
pub const SND_STATUS_IO: u64 = 2;
pub const SND_STATUS_TIMEOUT: u64 = 3;

/// Live status snapshot returned by `audio.info`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioStatus {
    pub streams: u32,
    pub output_stream_id: u32,
    pub volume_pct: u8,
    pub sample_rate: u32,
    pub channels: u8,
    pub tones_played: u64,
    pub frames_sent: u64,
}

/// Error returned by an [`AudioBackend`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioCallError {
    pub rbus_error: RBusError,
    pub detail: &'static str,
}

impl AudioCallError {
    pub const fn new(rbus_error: RBusError, detail: &'static str) -> Self {
        Self { rbus_error, detail }
    }
}

/// Abstract audio service backend implemented by the Ring-3 `virtio-snd-drv` IPC client
/// and mocked in host unit tests.
pub trait AudioBackend {
    fn info(&mut self) -> Result<AudioStatus, AudioCallError>;
    fn set_volume(&mut self, level: u8) -> Result<u8, AudioCallError>;
    fn play_tone(&mut self, freq_hz: u32, duration_ms: u32) -> Result<(u64, u64), AudioCallError>;
    fn play_pcm(&mut self, pcm_s16le_48k_stereo: &[u8]) -> Result<(u64, u64), AudioCallError>;
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use rustic_sdk::{
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
        vmo::{RIGHT_MAP, RIGHT_READ, Vmo, VmoMapping},
    };

    const RPC_TIMEOUT_TICKS: u64 = 600;

    /// Ring-3 IPC client connected to isolated `virtio-snd-drv` or `hda-drv`.
    pub struct AudioDriverClient {
        endpoint: Option<Endpoint>,
        expected_pid: u64,
        next_corr: u64,
        pcm_vmo: Option<(Vmo, VmoMapping)>,
    }

    impl AudioDriverClient {
        pub fn connect(endpoint_token: u64, expected_pid: u64) -> Result<Self, AudioCallError> {
            if endpoint_token == 0 {
                return Err(AudioCallError::new(RBusError::Invalid, "missing_endpoint"));
            }
            let mut client = Self {
                endpoint: Some(Endpoint::from_bootstrap(endpoint_token)),
                expected_pid,
                next_corr: 1,
                pcm_vmo: None,
            };
            // Verify live responsiveness immediately on attach.
            let _ = client.info()?;
            Ok(client)
        }

        fn ensure_pcm_vmo(&mut self) -> Result<(), AudioCallError> {
            if self.pcm_vmo.is_some() {
                return Ok(());
            }
            let vmo = Vmo::create(PCM_VMO_PAGES)
                .map_err(|_| AudioCallError::new(RBusError::Io, "audio_vmo_create_failed"))?;
            let mapping = vmo
                .map(true)
                .map_err(|_| AudioCallError::new(RBusError::Io, "audio_vmo_map_failed"))?;
            let peer_handle = {
                let endpoint = self
                    .endpoint
                    .as_ref()
                    .ok_or_else(|| AudioCallError::new(RBusError::Io, "audio_closed"))?;
                vmo.share(endpoint, RIGHT_READ | RIGHT_MAP)
                    .map_err(|_| AudioCallError::new(RBusError::Io, "audio_vmo_share_failed"))?
            };
            if let Err(err) = self.rpc([
                SND_OP_ATTACH_VMO,
                peer_handle,
                PCM_VMO_BYTES as u64,
                0,
                0,
                0,
                0,
                0,
            ]) {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return Err(err);
            }
            self.pcm_vmo = Some((vmo, mapping));
            Ok(())
        }

        fn rpc(&mut self, words: [u64; 8]) -> Result<[u64; 8], AudioCallError> {
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or_else(|| AudioCallError::new(RBusError::Io, "audio_closed"))?;
            let corr = self.next_corr;
            self.next_corr = self.next_corr.wrapping_add(1).max(1);
            let payload = rt_abi::encode(words);
            let msg = Message::new(corr, &payload)
                .map_err(|_| AudioCallError::new(RBusError::Io, "encode_failed"))?;

            let deadline = sdk_runtime::clock().saturating_add(RPC_TIMEOUT_TICKS);
            loop {
                match endpoint.send(&msg) {
                    Ok(()) => break,
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if sdk_runtime::clock() >= deadline {
                            return Err(AudioCallError::new(RBusError::Io, "audio_send_timeout"));
                        }
                        let _ = sdk_runtime::wait_set(&[endpoint.token()], 5);
                    }
                    Err(_) => return Err(AudioCallError::new(RBusError::Io, "audio_send_failed")),
                }
            }

            loop {
                match endpoint.receive() {
                    Ok(reply) => {
                        if self.expected_pid != 0 && reply.sender() != self.expected_pid {
                            continue;
                        }
                        if reply.correlation() != corr {
                            continue;
                        }
                        let decoded = rt_abi::decode(reply.payload())
                            .map_err(|_| AudioCallError::new(RBusError::Io, "audio_bad_reply"))?;
                        return match decoded[0] {
                            SND_STATUS_OK => Ok(decoded),
                            SND_STATUS_INVALID => {
                                Err(AudioCallError::new(RBusError::Invalid, "invalid_audio_arg"))
                            }
                            SND_STATUS_TIMEOUT => {
                                Err(AudioCallError::new(RBusError::Io, "audio_hw_timeout"))
                            }
                            _ => Err(AudioCallError::new(RBusError::Io, "audio_io_error")),
                        };
                    }
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if sdk_runtime::clock() >= deadline {
                            return Err(AudioCallError::new(RBusError::Io, "audio_recv_timeout"));
                        }
                        let _ = sdk_runtime::wait_set(&[endpoint.token()], 10);
                    }
                    Err(_) => return Err(AudioCallError::new(RBusError::Io, "audio_recv_failed")),
                }
            }
        }
    }

    impl AudioBackend for AudioDriverClient {
        fn info(&mut self) -> Result<AudioStatus, AudioCallError> {
            let w = self.rpc([SND_OP_INFO, 0, 0, 0, 0, 0, 0, 0])?;
            Ok(AudioStatus {
                streams: w[1] as u32,
                volume_pct: (w[2].min(100)) as u8,
                tones_played: w[3],
                sample_rate: w[4] as u32,
                channels: w[5] as u8,
                frames_sent: w[6],
                output_stream_id: w[7] as u32,
            })
        }

        fn set_volume(&mut self, level: u8) -> Result<u8, AudioCallError> {
            let w = self.rpc([SND_OP_SET_VOLUME, u64::from(level), 0, 0, 0, 0, 0, 0])?;
            Ok((w[1].min(100)) as u8)
        }

        fn play_tone(
            &mut self,
            freq_hz: u32,
            duration_ms: u32,
        ) -> Result<(u64, u64), AudioCallError> {
            let w = self.rpc([
                SND_OP_PLAY_TONE,
                u64::from(freq_hz),
                u64::from(duration_ms),
                0,
                0,
                0,
                0,
                0,
            ])?;
            Ok((w[1], w[2]))
        }

        fn play_pcm(&mut self, pcm_s16le_48k_stereo: &[u8]) -> Result<(u64, u64), AudioCallError> {
            if pcm_s16le_48k_stereo.is_empty() || !pcm_s16le_48k_stereo.len().is_multiple_of(4) {
                return Err(AudioCallError::new(RBusError::Invalid, "invalid_pcm_len"));
            }
            self.ensure_pcm_vmo()?;
            let mut cursor = 0usize;
            let mut total_frames = 0u64;
            let mut last_tones = 0u64;
            while cursor < pcm_s16le_48k_stereo.len() {
                let chunk = (pcm_s16le_48k_stereo.len() - cursor).min(PCM_VMO_BYTES);
                {
                    let Some((_, ref mut map)) = self.pcm_vmo else {
                        return Err(AudioCallError::new(RBusError::Io, "audio_vmo_missing"));
                    };
                    let Some(dst) = map.as_mut_slice() else {
                        return Err(AudioCallError::new(RBusError::Io, "audio_vmo_readonly"));
                    };
                    dst[..chunk].copy_from_slice(&pcm_s16le_48k_stereo[cursor..cursor + chunk]);
                }
                let w = self.rpc([SND_OP_PLAY_PCM, 0, chunk as u64, 0, 0, 0, 0, 0])?;
                total_frames = total_frames.saturating_add(w[1]);
                last_tones = w[2];
                cursor += chunk;
            }
            Ok((total_frames, last_tones))
        }
    }

    impl Drop for AudioDriverClient {
        fn drop(&mut self) {
            if let Some((vmo, map)) = self.pcm_vmo.take() {
                let _ = map.unmap();
                let _ = vmo.close();
            }
            let _ = self.rpc([SND_OP_EXIT, 0, 0, 0, 0, 0, 0, 0]);
            if let Some(ep) = self.endpoint.take() {
                let _ = ep.close();
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::AudioDriverClient;
