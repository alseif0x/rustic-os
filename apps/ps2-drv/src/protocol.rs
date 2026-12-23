// SPDX-License-Identifier: Apache-2.0
//! Pure 64-byte `[u64; 8]` Input IPC wire codecs and i8042 PS/2 controller constants.
//!
//! Speaks the exact same Input IPC wire ABI as `virtio-input-drv` and `xhci-drv`
//! (`INPUT_OP_INFO = 2`, `INPUT_OP_POLL = 3`, `INPUT_OP_EXIT = 4`) so `compositor`
//! consumes PS/2 keyboard + mouse input without any special casing.

use rustic_sdk::abi::runtime;

/// Ring buffer capacity for queued hardware input events.
pub const MAX_EVENT_QUEUE: usize = 128;
/// Maximum packed events returned in one `INPUT_OP_POLL` 64-byte IPC reply.
pub const MAX_POLL_EVENTS: usize = 6;

/// i8042 PS/2 status register bits (`0x64` read).
pub const STATUS_OBF: u8 = 0x01;
pub const STATUS_IBF: u8 = 0x02;
pub const STATUS_AUXB: u8 = 0x20;

/// i8042 PS/2 controller commands (`0x64` write).
pub const CMD_READ_CONFIG: u8 = 0x20;
pub const CMD_WRITE_CONFIG: u8 = 0x60;
pub const CMD_DISABLE_PORT2: u8 = 0xA7;
pub const CMD_ENABLE_PORT2: u8 = 0xA8;
pub const CMD_TEST_PORT2: u8 = 0xA9;
pub const CMD_TEST_PORT1: u8 = 0xAB;
pub const CMD_DISABLE_PORT1: u8 = 0xAD;
pub const CMD_ENABLE_PORT1: u8 = 0xAE;
pub const CMD_WRITE_AUX: u8 = 0xD4;

/// PS/2 controller configuration byte flags.
pub const CFG_IRQ1_ENABLE: u8 = 0x01;
pub const CFG_IRQ12_ENABLE: u8 = 0x02;
pub const CFG_PORT1_CLOCK_DISABLE: u8 = 0x10;
pub const CFG_PORT2_CLOCK_DISABLE: u8 = 0x20;
pub const CFG_PORT1_TRANSLATION: u8 = 0x40;

/// PS/2 keyboard / auxiliary mouse device commands (`0x60` write).
pub const DEV_CMD_GET_DEVICE_ID: u8 = 0xF2;
pub const DEV_CMD_SET_SAMPLE_RATE: u8 = 0xF3;
pub const DEV_CMD_ENABLE_SCANNING: u8 = 0xF4;
pub const DEV_CMD_DISABLE_SCANNING: u8 = 0xF5;
pub const DEV_CMD_SET_DEFAULTS: u8 = 0xF6;
pub const DEV_REPLY_ACK: u8 = 0xFA;

/// Microsoft IntelliMouse PS/2 Device ID returned by `0xF2` after magic rate `200, 100, 80`.
pub const DEV_ID_INTELLIMOUSE: u8 = 0x03;

/// IPC wire opcodes (64-byte `[u64; 8]` little-endian messages).
pub const INPUT_OP_INFO: u64 = 2;
pub const INPUT_OP_POLL: u64 = 3;
pub const INPUT_OP_EXIT: u64 = 4;

/// IPC reply status codes (word 0 of reply payload).
pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    Size,
    Invalid,
}

/// 8-byte little-endian evdev wire event matching `virtio-input-drv` and `compositor`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputWireEvent {
    pub ev_type: u16,
    pub code: u16,
    pub value: u32,
}

impl InputWireEvent {
    pub const fn new(ev_type: u16, code: u16, value: u32) -> Self {
        Self {
            ev_type,
            code,
            value,
        }
    }

    /// Packs this event into a single 64-bit IPC wire word.
    pub const fn pack_u64(self) -> u64 {
        (self.ev_type as u64) | ((self.code as u64) << 16) | ((self.value as u64) << 32)
    }

    /// Unpacks a 64-bit IPC wire word into an [`InputWireEvent`].
    pub const fn unpack_u64(raw: u64) -> Self {
        Self {
            ev_type: (raw & 0xffff) as u16,
            code: ((raw >> 16) & 0xffff) as u16,
            value: (raw >> 32) as u32,
        }
    }
}

/// Decoded 64-byte IPC client request to `ps2-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Queries `[STATUS_OK, device_count, keyboard_count, pointer_count, 0, 0, 0, 0]`.
    Info,
    /// Polls the i8042 controller and drains up to 6 queued [`InputWireEvent`]s.
    Poll,
    /// Disables mouse data reporting and exits `0`.
    Exit,
}

impl Request {
    pub fn encode(self) -> [u8; 64] {
        let op = match self {
            Self::Info => INPUT_OP_INFO,
            Self::Poll => INPUT_OP_POLL,
            Self::Exit => INPUT_OP_EXIT,
        };
        runtime::encode([op, 0, 0, 0, 0, 0, 0, 0])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        let request = match words[0] {
            INPUT_OP_INFO => Self::Info,
            INPUT_OP_POLL => Self::Poll,
            INPUT_OP_EXIT => Self::Exit,
            _ => return Err(ProtocolError::Invalid),
        };
        if words[1..].iter().any(|&w| w != 0) {
            return Err(ProtocolError::Invalid);
        }
        Ok(request)
    }
}

/// Decoded 64-byte IPC reply from `ps2-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub words: [u64; 8],
}

impl Reply {
    pub const fn ok() -> Self {
        Self {
            words: [STATUS_OK, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn error(status: u64) -> Self {
        Self {
            words: [status, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn info(device_count: u64, keyboard_count: u64, pointer_count: u64) -> Self {
        Self {
            words: [
                STATUS_OK,
                device_count,
                keyboard_count,
                pointer_count,
                0,
                0,
                0,
                0,
            ],
        }
    }

    /// Encodes up to `MAX_POLL_EVENTS` (6) input events into `[0, count, ev0..ev5]`.
    pub fn events(events: &[InputWireEvent]) -> Self {
        let count = events.len().min(MAX_POLL_EVENTS);
        let mut words = [0u64; 8];
        words[0] = STATUS_OK;
        words[1] = count as u64;
        for (slot, ev) in words[2..2 + count].iter_mut().zip(events.iter()) {
            *slot = ev.pack_u64();
        }
        Self { words }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode(self.words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        Ok(Self { words })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_event_and_ipc_codecs_round_trip() {
        let ev = InputWireEvent::new(1, 30, 1);
        assert_eq!(InputWireEvent::unpack_u64(ev.pack_u64()), ev);

        for req in [Request::Info, Request::Poll, Request::Exit] {
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }
        assert_eq!(Request::decode(&[0u8; 63]), Err(ProtocolError::Size));
        assert_eq!(Request::decode(&[0u8; 64]), Err(ProtocolError::Invalid));

        let reply = Reply::info(2, 1, 1);
        assert_eq!(Reply::decode(&reply.encode()), Ok(reply));

        let batch = [
            InputWireEvent::new(2, 0, 12),
            InputWireEvent::new(2, 1, (-4i32) as u32),
            InputWireEvent::new(0, 0, 0),
        ];
        let polled = Reply::events(&batch);
        assert_eq!(polled.words[0], STATUS_OK);
        assert_eq!(polled.words[1], 3);
        assert_eq!(InputWireEvent::unpack_u64(polled.words[2]), batch[0]);
        assert_eq!(InputWireEvent::unpack_u64(polled.words[3]), batch[1]);
        assert_eq!(InputWireEvent::unpack_u64(polled.words[4]), batch[2]);
    }
}
