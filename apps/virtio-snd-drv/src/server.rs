// SPDX-License-Identifier: Apache-2.0
//! IPC dispatcher and Ring-3 event loop for `virtio-snd-drv`.

use crate::protocol::{AudioInfo, Reply, Request, STATUS_INVALID};

pub trait AudioDriverBackend {
    fn info(&self) -> AudioInfo;
    fn set_volume(&mut self, level: u8) -> u8;
    fn play_tone(&mut self, freq_hz: u32, duration_ms: u32) -> Result<(u64, u64), u64>;
    fn attach_vmo(&mut self, handle: u64, bytes: u64) -> Result<(), u64>;
    fn play_pcm(&mut self, offset: u64, byte_len: u64) -> Result<(u64, u64), u64>;
}

pub fn dispatch_snd_request(backend: &mut impl AudioDriverBackend, request: Request) -> Reply {
    match request {
        Request::Info => Reply::info(backend.info()),
        Request::SetVolume { level } => Reply::volume(backend.set_volume(level)),
        Request::PlayTone {
            freq_hz,
            duration_ms,
        } => match backend.play_tone(freq_hz, duration_ms) {
            Ok((frames, tones)) => Reply::tone(frames, tones),
            Err(status) => Reply::error(status),
        },
        Request::AttachVmo { handle, bytes } => match backend.attach_vmo(handle, bytes) {
            Ok(()) => Reply::ok(),
            Err(status) => Reply::error(status),
        },
        Request::PlayPcm { offset, byte_len } => match backend.play_pcm(offset, byte_len) {
            Ok((frames, tones)) => Reply::tone(frames, tones),
            Err(status) => Reply::error(status),
        },
        Request::Exit => Reply::error(STATUS_INVALID),
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::driver::VirtioSndDriver;
    use rustic_sdk::{
        abi::ipc as ipc_abi,
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
    };

    const IDLE_WAIT_TICKS: u64 = 20;

    impl AudioDriverBackend for VirtioSndDriver {
        fn info(&self) -> AudioInfo {
            VirtioSndDriver::info(self)
        }

        fn set_volume(&mut self, level: u8) -> u8 {
            VirtioSndDriver::set_volume(self, level)
        }

        fn play_tone(&mut self, freq_hz: u32, duration_ms: u32) -> Result<(u64, u64), u64> {
            VirtioSndDriver::play_tone(self, freq_hz, duration_ms)
        }

        fn attach_vmo(&mut self, handle: u64, bytes: u64) -> Result<(), u64> {
            VirtioSndDriver::attach_vmo(self, handle, bytes)
        }

        fn play_pcm(&mut self, offset: u64, byte_len: u64) -> Result<(u64, u64), u64> {
            VirtioSndDriver::play_pcm(self, offset, byte_len)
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

    pub fn run(client_channel: u64, client_pid: u64, _: u64) -> u64 {
        if client_channel == 0 {
            return 1;
        }
        let endpoint = Endpoint::from_bootstrap(client_channel);

        let Ok(mut driver) = VirtioSndDriver::open() else {
            let _ = endpoint.close();
            return 3;
        };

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

            if request == Request::Exit {
                driver.shutdown();
                let _ = send_reply(&endpoint, correlation, Reply::ok());
                let _ = endpoint.close();
                return 0;
            }

            let reply = dispatch_snd_request(&mut driver, request);
            if send_reply(&endpoint, correlation, reply).is_err() {
                break;
            }
        }

        driver.shutdown();
        let _ = endpoint.close();
        0
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::STATUS_OK;

    struct MockAudio {
        volume: u8,
        tones: u64,
        frames: u64,
        vmo_bytes: u64,
    }

    impl AudioDriverBackend for MockAudio {
        fn info(&self) -> AudioInfo {
            AudioInfo {
                streams: 2,
                output_stream_id: 0,
                volume_pct: self.volume,
                sample_rate: 48_000,
                channels: 2,
                tones_played: self.tones,
                frames_sent: self.frames,
            }
        }

        fn set_volume(&mut self, level: u8) -> u8 {
            self.volume = level.min(100);
            self.volume
        }

        fn play_tone(&mut self, _freq_hz: u32, duration_ms: u32) -> Result<(u64, u64), u64> {
            let frames = (48_000 * u64::from(duration_ms)) / 1000;
            self.tones += 1;
            self.frames += frames;
            Ok((frames, self.tones))
        }

        fn attach_vmo(&mut self, _handle: u64, bytes: u64) -> Result<(), u64> {
            self.vmo_bytes = bytes;
            Ok(())
        }

        fn play_pcm(&mut self, offset: u64, byte_len: u64) -> Result<(u64, u64), u64> {
            if offset + byte_len > self.vmo_bytes {
                return Err(STATUS_INVALID);
            }
            let frames = byte_len / 4;
            self.tones += 1;
            self.frames += frames;
            Ok((frames, self.tones))
        }
    }

    #[test]
    fn dispatches_info_volume_and_tone() {
        let mut dev = MockAudio {
            volume: 80,
            tones: 0,
            frames: 0,
            vmo_bytes: 0,
        };
        let info = dispatch_snd_request(&mut dev, Request::Info);
        assert_eq!(info.words[0], STATUS_OK);
        assert_eq!(info.words[1], 2);
        assert_eq!(info.words[2], 80);

        let vol = dispatch_snd_request(&mut dev, Request::SetVolume { level: 65 });
        assert_eq!(vol.words[0], STATUS_OK);
        assert_eq!(vol.words[1], 65);

        let tone = dispatch_snd_request(
            &mut dev,
            Request::PlayTone {
                freq_hz: 440,
                duration_ms: 50,
            },
        );
        assert_eq!(tone.words[0], STATUS_OK);
        assert_eq!(tone.words[1], 2400);
        assert_eq!(tone.words[2], 1);

        let vmo_ok = dispatch_snd_request(
            &mut dev,
            Request::AttachVmo {
                handle: 9,
                bytes: 4096,
            },
        );
        assert_eq!(vmo_ok.words[0], STATUS_OK);

        let pcm_ok = dispatch_snd_request(
            &mut dev,
            Request::PlayPcm {
                offset: 0,
                byte_len: 1024,
            },
        );
        assert_eq!(pcm_ok.words[0], STATUS_OK);
        assert_eq!(pcm_ok.words[1], 256);
        assert_eq!(pcm_ok.words[2], 2);
    }
}
