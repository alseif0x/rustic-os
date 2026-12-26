// SPDX-License-Identifier: Apache-2.0
//! IPC dispatcher and Ring-3 event loop for `virtio-snd-drv`.

use crate::protocol::{AudioInfo, CaptureInfo, Reply, Request, STATUS_INVALID};

pub trait AudioDriverBackend {
    fn info(&self) -> AudioInfo;
    fn set_volume(&mut self, level: u8) -> u8;
    fn play_tone(&mut self, freq_hz: u32, duration_ms: u32) -> Result<(u64, u64), u64>;
    fn attach_vmo(&mut self, handle: u64, bytes: u64) -> Result<(), u64>;
    fn play_pcm(&mut self, offset: u64, byte_len: u64) -> Result<(u64, u64), u64>;
    fn capture_info(&self) -> CaptureInfo;
    fn capture_start(&mut self, loopback: bool) -> Result<CaptureInfo, u64>;
    fn capture_read(&mut self, offset: u64, byte_len: u64) -> Result<(u64, u64), u64>;
    fn capture_stop(&mut self) -> Result<CaptureInfo, u64>;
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
        Request::CaptureInfo => Reply::capture_info(backend.capture_info()),
        Request::CaptureStart { loopback } => match backend.capture_start(loopback) {
            Ok(info) => Reply::capture_info(info),
            Err(status) => Reply::error(status),
        },
        Request::CaptureRead { offset, byte_len } => match backend.capture_read(offset, byte_len) {
            Ok((bytes_written, frames_captured)) => {
                Reply::capture_read(bytes_written, frames_captured)
            }
            Err(status) => Reply::error(status),
        },
        Request::CaptureStop => match backend.capture_stop() {
            Ok(info) => Reply::capture_info(info),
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

        fn capture_info(&self) -> CaptureInfo {
            VirtioSndDriver::capture_info(self)
        }

        fn capture_start(&mut self, loopback: bool) -> Result<CaptureInfo, u64> {
            VirtioSndDriver::capture_start(self, loopback)
        }

        fn capture_read(&mut self, offset: u64, byte_len: u64) -> Result<(u64, u64), u64> {
            VirtioSndDriver::capture_read(self, offset, byte_len)
        }

        fn capture_stop(&mut self) -> Result<CaptureInfo, u64> {
            VirtioSndDriver::capture_stop(self)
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
    use crate::protocol::{CaptureRing, STATUS_IO, STATUS_OK, synthesize_pcm_period};

    struct MockAudio {
        volume: u8,
        tones: u64,
        frames: u64,
        vmo_bytes: u64,
        hw_capture: bool,
        capturing: bool,
        loopback: bool,
        frames_captured: u64,
        ring: CaptureRing,
    }

    impl MockAudio {
        fn new(hw_capture: bool) -> Self {
            Self {
                volume: 80,
                tones: 0,
                frames: 0,
                vmo_bytes: 0,
                hw_capture,
                capturing: false,
                loopback: false,
                frames_captured: 0,
                ring: CaptureRing::new(),
            }
        }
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

        fn play_tone(&mut self, freq_hz: u32, duration_ms: u32) -> Result<(u64, u64), u64> {
            let frames = (48_000 * u64::from(duration_ms)) / 1000;
            if self.capturing && self.loopback {
                let mut buf = [0u8; 1024];
                synthesize_pcm_period(freq_hz, 48_000, 2, self.volume, 0, 256, &mut buf);
                self.ring.push_bytes(&buf);
            }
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

        fn capture_info(&self) -> CaptureInfo {
            CaptureInfo {
                input_stream_id: 1,
                hw_capture_present: self.hw_capture,
                capturing: self.capturing,
                loopback: self.loopback,
                sample_rate: 48_000,
                channels: 2,
                frames_captured: self.frames_captured,
                available_bytes: self.ring.available_bytes() as u32,
            }
        }

        fn capture_start(&mut self, loopback: bool) -> Result<CaptureInfo, u64> {
            if !loopback && !self.hw_capture {
                return Err(STATUS_IO);
            }
            self.ring.clear();
            self.capturing = true;
            self.loopback = loopback;
            Ok(self.capture_info())
        }

        fn capture_read(&mut self, offset: u64, byte_len: u64) -> Result<(u64, u64), u64> {
            if !self.capturing || offset + byte_len > self.vmo_bytes {
                return Err(STATUS_INVALID);
            }
            let to_read = self.ring.available_bytes().min(byte_len as usize) & !3;
            let mut tmp = alloc::vec![0u8; to_read];
            let n = self.ring.read_bytes(&mut tmp);
            self.frames_captured += (n / 4) as u64;
            Ok((n as u64, self.frames_captured))
        }

        fn capture_stop(&mut self) -> Result<CaptureInfo, u64> {
            self.capturing = false;
            self.loopback = false;
            Ok(self.capture_info())
        }
    }

    #[test]
    fn dispatches_info_volume_tone_and_capture() {
        let mut dev = MockAudio::new(false);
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

        // Non-loopback fails when hardware capture is absent; read fails while stopped.
        let hw_err = dispatch_snd_request(&mut dev, Request::CaptureStart { loopback: false });
        assert_eq!(hw_err.words[0], STATUS_IO);
        let read_stopped = dispatch_snd_request(
            &mut dev,
            Request::CaptureRead {
                offset: 0,
                byte_len: 512,
            },
        );
        assert_eq!(read_stopped.words[0], STATUS_INVALID);

        // Loopback capture receives mirrored tone PCM and stops cleanly.
        let started = dispatch_snd_request(&mut dev, Request::CaptureStart { loopback: true });
        assert_eq!(started.words[0], STATUS_OK);
        let sinfo = CaptureInfo::from_reply_words(started.words);
        assert!(sinfo.capturing && sinfo.loopback && !sinfo.hw_capture_present);

        let _ = dispatch_snd_request(
            &mut dev,
            Request::PlayTone {
                freq_hz: 440,
                duration_ms: 20,
            },
        );
        let cinfo = CaptureInfo::from_reply_words(
            dispatch_snd_request(&mut dev, Request::CaptureInfo).words,
        );
        assert_eq!(cinfo.available_bytes, 1024);

        let read_ok = dispatch_snd_request(
            &mut dev,
            Request::CaptureRead {
                offset: 0,
                byte_len: 1024,
            },
        );
        assert_eq!(read_ok.words[0], STATUS_OK);
        assert_eq!(read_ok.words[1], 1024);
        assert_eq!(read_ok.words[2], 256);

        let stopped = dispatch_snd_request(&mut dev, Request::CaptureStop);
        assert_eq!(stopped.words[0], STATUS_OK);
        let st_info = CaptureInfo::from_reply_words(stopped.words);
        assert!(!st_info.capturing && !st_info.loopback && st_info.frames_captured == 256);
    }
}
