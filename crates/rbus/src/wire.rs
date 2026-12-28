// SPDX-License-Identifier: Apache-2.0
//! Versioned binary `RBus` wire protocol: 64-byte `[u64; 8]` IPC control frames and
//! bounded shared-VMO payload codecs.

use alloc::string::String;
use alloc::vec::Vec;

use crate::authority::{
    ActionMask, AutonomyMode, ConfirmationPolicy, GrantId, GrantRecord, ResourceScope, SubjectId,
};
use crate::codec::{
    BinaryReader, BinaryWriter, MAX_BYTES_LEN, MAX_COLLECTION_ITEMS, MAX_STRING_BYTES,
    MAX_VALUE_DEPTH, MAX_WIRE_PAYLOAD_BYTES,
};
use crate::error::RBusError;

/// Current binary `RBus` IPC control-frame and payload wire version.
pub const RBUS_WIRE_VERSION: u16 = 1;
/// Size of one RusticOS IPC control frame in bytes (`[u64; 8]`).
pub const RBUS_FRAME_BYTES: usize = 64;

const REGISTER_CLIENT_FLAG_ADMIN: u32 = 1 << 0;

const VALUE_TAG_NULL: u8 = 0;
const VALUE_TAG_BOOL: u8 = 1;
const VALUE_TAG_U64: u8 = 2;
const VALUE_TAG_STR: u8 = 3;
const VALUE_TAG_BYTES: u8 = 4;
const VALUE_TAG_LIST: u8 = 5;
const VALUE_TAG_MAP: u8 = 6;

const SCOPE_TAG_WORKSPACE: u8 = 1;
const SCOPE_TAG_SERVICE: u8 = 2;
const SCOPE_TAG_PROCESS: u8 = 3;
const SCOPE_TAG_GLOBAL: u8 = 4;

const GRANT_LIST_MAGIC: [u8; 4] = *b"RBGL";
const GRANT_RECORD_MIN_BYTES: usize = 51;

/// Wire opcodes for the `RBus` IPC broker control channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum RBusOp {
    AttachVmo = 1,
    List = 2,
    Describe = 3,
    Call = 4,
    State = 5,
    Events = 6,
    GrantIssue = 7,
    GrantRevoke = 8,
    GrantList = 9,
    AuditTail = 10,
    RevokeSubject = 11,
    RegisterClient = 12,
    RegisterService = 13,
    UnregisterService = 14,
    PollForward = 15,
    CompleteForward = 16,
}

impl RBusOp {
    /// Returns the stable 16-bit wire opcode discriminant.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Decodes a raw 16-bit opcode discriminant.
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::AttachVmo),
            2 => Some(Self::List),
            3 => Some(Self::Describe),
            4 => Some(Self::Call),
            5 => Some(Self::State),
            6 => Some(Self::Events),
            7 => Some(Self::GrantIssue),
            8 => Some(Self::GrantRevoke),
            9 => Some(Self::GrantList),
            10 => Some(Self::AuditTail),
            11 => Some(Self::RevokeSubject),
            12 => Some(Self::RegisterClient),
            13 => Some(Self::RegisterService),
            14 => Some(Self::UnregisterService),
            15 => Some(Self::PollForward),
            16 => Some(Self::CompleteForward),
            _ => None,
        }
    }
}

/// Decoded 64-byte `RBus` IPC request control frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RBusRequest {
    pub request_id: u64,
    pub payload: RBusRequestPayload,
}

/// Operation-specific control words carried in an [`RBusRequest`] frame.
///
/// Every `tick` is advisory and kept for wire compatibility: the broker times grants, tickets
/// and audit records with its own clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RBusRequestPayload {
    AttachVmo {
        vmo_handle: u64,
        vmo_bytes: u64,
    },
    List {
        out_offset: u64,
        out_capacity: u64,
    },
    Describe {
        name_offset: u64,
        name_len: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    Call {
        req_offset: u64,
        req_len: u64,
        out_offset: u64,
        out_capacity: u64,
        tick: u64,
    },
    State {
        req_offset: u64,
        req_len: u64,
        out_offset: u64,
        out_capacity: u64,
        tick: u64,
    },
    Events {
        since_seq: u64,
        max_events: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    GrantIssue {
        req_offset: u64,
        req_len: u64,
        tick: u64,
    },
    GrantRevoke {
        grant_id: u64,
        tick: u64,
    },
    GrantList {
        out_offset: u64,
        out_capacity: u64,
    },
    AuditTail {
        max_entries: u64,
        out_offset: u64,
        out_capacity: u64,
    },
    RevokeSubject {
        boot_gen: u64,
        pid: u64,
        tick: u64,
    },
    RegisterClient {
        endpoint_token: u64,
        boot_gen: u64,
        pid: u64,
        is_admin: bool,
    },
    RegisterService {
        desc_offset: u64,
        desc_len: u64,
    },
    UnregisterService {
        name_offset: u64,
        name_len: u64,
    },
    PollForward {
        out_offset: u64,
        out_capacity: u64,
    },
    CompleteForward {
        forward_id: u64,
        resp_offset: u64,
        resp_len: u64,
    },
}

impl RBusRequestPayload {
    /// Returns the wire opcode corresponding to this request payload.
    pub const fn op(self) -> RBusOp {
        match self {
            Self::AttachVmo { .. } => RBusOp::AttachVmo,
            Self::List { .. } => RBusOp::List,
            Self::Describe { .. } => RBusOp::Describe,
            Self::Call { .. } => RBusOp::Call,
            Self::State { .. } => RBusOp::State,
            Self::Events { .. } => RBusOp::Events,
            Self::GrantIssue { .. } => RBusOp::GrantIssue,
            Self::GrantRevoke { .. } => RBusOp::GrantRevoke,
            Self::GrantList { .. } => RBusOp::GrantList,
            Self::AuditTail { .. } => RBusOp::AuditTail,
            Self::RevokeSubject { .. } => RBusOp::RevokeSubject,
            Self::RegisterClient { .. } => RBusOp::RegisterClient,
            Self::RegisterService { .. } => RBusOp::RegisterService,
            Self::UnregisterService { .. } => RBusOp::UnregisterService,
            Self::PollForward { .. } => RBusOp::PollForward,
            Self::CompleteForward { .. } => RBusOp::CompleteForward,
        }
    }
}

impl RBusRequest {
    /// Encodes the request frame into 8 little-endian `u64` words.
    pub const fn encode_words(self) -> [u64; 8] {
        let op = self.payload.op().code() as u64;
        let (flags, a0, a1, a2, a3, a4, a5) = match self.payload {
            RBusRequestPayload::AttachVmo {
                vmo_handle,
                vmo_bytes,
            } => (0u32, vmo_handle, vmo_bytes, 0, 0, 0, 0),
            RBusRequestPayload::List {
                out_offset,
                out_capacity,
            }
            | RBusRequestPayload::GrantList {
                out_offset,
                out_capacity,
            } => (0, out_offset, out_capacity, 0, 0, 0, 0),
            RBusRequestPayload::Describe {
                name_offset,
                name_len,
                out_offset,
                out_capacity,
            } => (0, name_offset, name_len, out_offset, out_capacity, 0, 0),
            RBusRequestPayload::Call {
                req_offset,
                req_len,
                out_offset,
                out_capacity,
                tick,
            }
            | RBusRequestPayload::State {
                req_offset,
                req_len,
                out_offset,
                out_capacity,
                tick,
            } => (0, req_offset, req_len, out_offset, out_capacity, tick, 0),
            RBusRequestPayload::Events {
                since_seq,
                max_events,
                out_offset,
                out_capacity,
            } => (0, since_seq, max_events, out_offset, out_capacity, 0, 0),
            RBusRequestPayload::GrantIssue {
                req_offset,
                req_len,
                tick,
            } => (0, req_offset, req_len, tick, 0, 0, 0),
            RBusRequestPayload::GrantRevoke { grant_id, tick } => (0, grant_id, tick, 0, 0, 0, 0),
            RBusRequestPayload::AuditTail {
                max_entries,
                out_offset,
                out_capacity,
            } => (0, max_entries, out_offset, out_capacity, 0, 0, 0),
            RBusRequestPayload::RevokeSubject {
                boot_gen,
                pid,
                tick,
            } => (0, boot_gen, pid, tick, 0, 0, 0),
            RBusRequestPayload::RegisterClient {
                endpoint_token,
                boot_gen,
                pid,
                is_admin,
            } => (
                if is_admin {
                    REGISTER_CLIENT_FLAG_ADMIN
                } else {
                    0
                },
                endpoint_token,
                boot_gen,
                pid,
                0,
                0,
                0,
            ),
            RBusRequestPayload::RegisterService {
                desc_offset,
                desc_len,
            } => (0, desc_offset, desc_len, 0, 0, 0, 0),
            RBusRequestPayload::UnregisterService {
                name_offset,
                name_len,
            } => (0, name_offset, name_len, 0, 0, 0, 0),
            RBusRequestPayload::PollForward {
                out_offset,
                out_capacity,
            } => (0, out_offset, out_capacity, 0, 0, 0, 0),
            RBusRequestPayload::CompleteForward {
                forward_id,
                resp_offset,
                resp_len,
            } => (0, forward_id, resp_offset, resp_len, 0, 0, 0),
        };
        let header = (RBUS_WIRE_VERSION as u64) | (op << 16) | ((flags as u64) << 32);
        [header, self.request_id, a0, a1, a2, a3, a4, a5]
    }

    /// Encodes the request into a 64-byte little-endian IPC control frame.
    pub fn encode(self) -> [u8; RBUS_FRAME_BYTES] {
        words_to_bytes(self.encode_words())
    }

    /// Decodes a request control frame from 8 `u64` words with strict validation.
    pub fn decode_words(words: [u64; 8]) -> Result<Self, RBusError> {
        let version = (words[0] & 0xFFFF) as u16;
        if version != RBUS_WIRE_VERSION {
            return Err(RBusError::BadVersion);
        }
        let op_raw = ((words[0] >> 16) & 0xFFFF) as u16;
        let op = RBusOp::from_u16(op_raw).ok_or(RBusError::ParseError)?;
        let flags = (words[0] >> 32) as u32;
        let request_id = words[1];

        let (payload, used_args, allow_flags) = match op {
            RBusOp::AttachVmo => {
                if words[2] == 0 || words[3] == 0 {
                    return Err(RBusError::Invalid);
                }
                (
                    RBusRequestPayload::AttachVmo {
                        vmo_handle: words[2],
                        vmo_bytes: words[3],
                    },
                    2,
                    false,
                )
            }
            RBusOp::List => (
                RBusRequestPayload::List {
                    out_offset: words[2],
                    out_capacity: words[3],
                },
                2,
                false,
            ),
            RBusOp::Describe => (
                RBusRequestPayload::Describe {
                    name_offset: words[2],
                    name_len: words[3],
                    out_offset: words[4],
                    out_capacity: words[5],
                },
                4,
                false,
            ),
            RBusOp::Call => (
                RBusRequestPayload::Call {
                    req_offset: words[2],
                    req_len: words[3],
                    out_offset: words[4],
                    out_capacity: words[5],
                    tick: words[6],
                },
                5,
                false,
            ),
            RBusOp::State => (
                RBusRequestPayload::State {
                    req_offset: words[2],
                    req_len: words[3],
                    out_offset: words[4],
                    out_capacity: words[5],
                    tick: words[6],
                },
                5,
                false,
            ),
            RBusOp::Events => (
                RBusRequestPayload::Events {
                    since_seq: words[2],
                    max_events: words[3],
                    out_offset: words[4],
                    out_capacity: words[5],
                },
                4,
                false,
            ),
            RBusOp::GrantIssue => (
                RBusRequestPayload::GrantIssue {
                    req_offset: words[2],
                    req_len: words[3],
                    tick: words[4],
                },
                3,
                false,
            ),
            RBusOp::GrantRevoke => (
                RBusRequestPayload::GrantRevoke {
                    grant_id: words[2],
                    tick: words[3],
                },
                2,
                false,
            ),
            RBusOp::GrantList => (
                RBusRequestPayload::GrantList {
                    out_offset: words[2],
                    out_capacity: words[3],
                },
                2,
                false,
            ),
            RBusOp::AuditTail => (
                RBusRequestPayload::AuditTail {
                    max_entries: words[2],
                    out_offset: words[3],
                    out_capacity: words[4],
                },
                3,
                false,
            ),
            RBusOp::RevokeSubject => (
                RBusRequestPayload::RevokeSubject {
                    boot_gen: words[2],
                    pid: words[3],
                    tick: words[4],
                },
                3,
                false,
            ),
            RBusOp::RegisterClient => {
                if (flags & !REGISTER_CLIENT_FLAG_ADMIN) != 0 {
                    return Err(RBusError::ParseError);
                }
                (
                    RBusRequestPayload::RegisterClient {
                        endpoint_token: words[2],
                        boot_gen: words[3],
                        pid: words[4],
                        is_admin: (flags & REGISTER_CLIENT_FLAG_ADMIN) != 0,
                    },
                    3,
                    true,
                )
            }
            RBusOp::RegisterService => (
                RBusRequestPayload::RegisterService {
                    desc_offset: words[2],
                    desc_len: words[3],
                },
                2,
                false,
            ),
            RBusOp::UnregisterService => (
                RBusRequestPayload::UnregisterService {
                    name_offset: words[2],
                    name_len: words[3],
                },
                2,
                false,
            ),
            RBusOp::PollForward => (
                RBusRequestPayload::PollForward {
                    out_offset: words[2],
                    out_capacity: words[3],
                },
                2,
                false,
            ),
            RBusOp::CompleteForward => (
                RBusRequestPayload::CompleteForward {
                    forward_id: words[2],
                    resp_offset: words[3],
                    resp_len: words[4],
                },
                3,
                false,
            ),
        };

        if !allow_flags && flags != 0 {
            return Err(RBusError::ParseError);
        }
        for &pad in &words[2 + used_args..] {
            if pad != 0 {
                return Err(RBusError::ParseError);
            }
        }

        Ok(Self {
            request_id,
            payload,
        })
    }

    /// Decodes a request from a 64-byte little-endian IPC control frame slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, RBusError> {
        let words = bytes_to_words(bytes)?;
        Self::decode_words(words)
    }
}

/// Decoded 64-byte `RBus` IPC reply control frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RBusReply {
    pub request_id: u64,
    pub status: Result<(), RBusError>,
    pub bytes_written: u64,
    pub value0: u64,
    pub value1: u64,
    pub audit_seq: u64,
}

impl RBusReply {
    /// Constructs a successful reply frame.
    pub const fn ok(
        request_id: u64,
        bytes_written: u64,
        value0: u64,
        value1: u64,
        audit_seq: u64,
    ) -> Self {
        Self {
            request_id,
            status: Ok(()),
            bytes_written,
            value0,
            value1,
            audit_seq,
        }
    }

    /// Constructs an error reply frame.
    pub const fn err(request_id: u64, error: RBusError, audit_seq: u64) -> Self {
        Self {
            request_id,
            status: Err(error),
            bytes_written: 0,
            value0: 0,
            value1: 0,
            audit_seq,
        }
    }

    /// Encodes the reply into 8 little-endian `u64` words.
    pub const fn encode_words(self) -> [u64; 8] {
        let status_code = match self.status {
            Ok(()) => 0u16,
            Err(err) => err.code(),
        };
        let header = (RBUS_WIRE_VERSION as u64) | ((status_code as u64) << 16);
        [
            header,
            self.request_id,
            self.bytes_written,
            self.value0,
            self.value1,
            self.audit_seq,
            0,
            0,
        ]
    }

    /// Encodes the reply into a 64-byte little-endian IPC control frame.
    pub fn encode(self) -> [u8; RBUS_FRAME_BYTES] {
        words_to_bytes(self.encode_words())
    }

    /// Decodes a reply frame from 8 `u64` words with strict validation.
    pub fn decode_words(words: [u64; 8]) -> Result<Self, RBusError> {
        let version = (words[0] & 0xFFFF) as u16;
        if version != RBUS_WIRE_VERSION {
            return Err(RBusError::BadVersion);
        }
        let status_raw = ((words[0] >> 16) & 0xFFFF) as u16;
        let reserved_flags = (words[0] >> 32) as u32;
        if reserved_flags != 0 || words[6] != 0 || words[7] != 0 {
            return Err(RBusError::ParseError);
        }
        let status = if status_raw == 0 {
            Ok(())
        } else {
            Err(RBusError::from_code(status_raw).ok_or(RBusError::ParseError)?)
        };
        Ok(Self {
            request_id: words[1],
            status,
            bytes_written: words[2],
            value0: words[3],
            value1: words[4],
            audit_seq: words[5],
        })
    }

    /// Decodes a reply from a 64-byte little-endian IPC control frame slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, RBusError> {
        let words = bytes_to_words(bytes)?;
        Self::decode_words(words)
    }
}

/// Compact typed value tree carried inside `RBus` VMO call requests and responses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Map(Vec<(String, Value)>),
}

impl Value {
    /// Returns the boolean if this value is [`Value::Bool`].
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the integer if this value is [`Value::U64`].
    pub const fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(n) => Some(*n),
            _ => None,
        }
    }

    /// Returns the string slice if this value is [`Value::Str`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the byte slice if this value is [`Value::Bytes`].
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    /// Returns the element slice if this value is [`Value::List`].
    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Self::List(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns the key/value entry slice if this value is [`Value::Map`].
    pub fn as_map(&self) -> Option<&[(String, Value)]> {
        match self {
            Self::Map(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    /// Looks up a field on a [`Value::Map`] by key.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_map()?
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    /// Encodes this value into little-endian binary bytes with strict depth and size bounds.
    pub fn encode(&self) -> Result<Vec<u8>, RBusError> {
        let mut w = BinaryWriter::new();
        write_value(&mut w, self, 0)?;
        Ok(w.into_vec())
    }

    /// Decodes a [`Value`] from little-endian binary bytes with depth and OOM-bomb protection.
    pub fn decode(bytes: &[u8]) -> Result<Self, RBusError> {
        let mut r = BinaryReader::new(bytes)?;
        let val = read_value(&mut r, 0)?;
        r.finish()?;
        Ok(val)
    }
}

/// Typed `RBus` service call request payload carried inside a shared VMO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallRequest {
    pub service: String,
    pub action: String,
    pub resource: String,
    pub args: Vec<(String, Value)>,
    pub expected_version: Option<u64>,
    pub idempotency_key: Option<u64>,
    /// Advisory only, kept for wire compatibility. The broker ignores it when authorizing:
    /// a caller cannot confirm its own call, only an approved single-use ticket can.
    pub confirmed: bool,
}

impl CallRequest {
    /// Looks up a named argument inside `self.args`.
    pub fn arg(&self, name: &str) -> Option<&Value> {
        self.args
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
    }

    /// Encodes this call request into a versioned binary VMO payload.
    pub fn encode(&self) -> Result<Vec<u8>, RBusError> {
        let mut w = BinaryWriter::new();
        w.write_u16(RBUS_WIRE_VERSION)?;
        write_call_request(&mut w, self)?;
        Ok(w.into_vec())
    }

    /// Decodes a [`CallRequest`] from a versioned binary VMO payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, RBusError> {
        let mut r = BinaryReader::new(bytes)?;
        let version = r.read_u16()?;
        if version != RBUS_WIRE_VERSION {
            return Err(RBusError::BadVersion);
        }
        let req = read_call_request(&mut r)?;
        r.finish()?;
        Ok(req)
    }
}

pub(crate) fn write_call_request(w: &mut BinaryWriter, req: &CallRequest) -> Result<(), RBusError> {
    w.write_str(&req.service)?;
    w.write_str(&req.action)?;
    w.write_str(&req.resource)?;
    w.write_count(req.args.len())?;
    for (key, val) in &req.args {
        w.write_str(key)?;
        write_value(w, val, 0)?;
    }
    w.write_opt_u64(req.expected_version)?;
    w.write_opt_u64(req.idempotency_key)?;
    w.write_bool(req.confirmed)?;
    Ok(())
}

pub(crate) fn read_call_request(r: &mut BinaryReader<'_>) -> Result<CallRequest, RBusError> {
    let service = r.read_str()?;
    let action = r.read_str()?;
    let resource = r.read_str()?;
    let arg_count = r.read_count(5)?;
    let mut args = Vec::with_capacity(arg_count.min(32));
    for _ in 0..arg_count {
        let key = r.read_str()?;
        let val = read_value(r, 0)?;
        args.push((key, val));
    }
    let expected_version = r.read_opt_u64()?;
    let idempotency_key = r.read_opt_u64()?;
    let confirmed = r.read_bool()?;
    Ok(CallRequest {
        service,
        action,
        resource,
        args,
        expected_version,
        idempotency_key,
        confirmed,
    })
}

/// Typed `RBus` service call response payload carried inside a shared VMO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallResponse {
    pub status: Result<(), RBusError>,
    pub new_version: Option<u64>,
    pub payload: Value,
    pub audit_seq: u64,
}

impl CallResponse {
    /// Encodes this call response into a versioned binary VMO payload.
    pub fn encode(&self) -> Result<Vec<u8>, RBusError> {
        let mut w = BinaryWriter::new();
        w.write_u16(RBUS_WIRE_VERSION)?;
        let status_code = match self.status {
            Ok(()) => 0u16,
            Err(err) => err.code(),
        };
        w.write_u16(status_code)?;
        w.write_opt_u64(self.new_version)?;
        write_value(&mut w, &self.payload, 0)?;
        w.write_u64(self.audit_seq)?;
        Ok(w.into_vec())
    }

    /// Decodes a [`CallResponse`] from a versioned binary VMO payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, RBusError> {
        let mut r = BinaryReader::new(bytes)?;
        let version = r.read_u16()?;
        if version != RBUS_WIRE_VERSION {
            return Err(RBusError::BadVersion);
        }
        let status_code = r.read_u16()?;
        let status = if status_code == 0 {
            Ok(())
        } else {
            Err(RBusError::from_code(status_code).ok_or(RBusError::ParseError)?)
        };
        let new_version = r.read_opt_u64()?;
        let payload = read_value(&mut r, 0)?;
        let audit_seq = r.read_u64()?;
        r.finish()?;
        Ok(Self {
            status,
            new_version,
            payload,
            audit_seq,
        })
    }
}

/// Binary VMO payload for `RBusOp::GrantIssue`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantIssuePayload {
    pub subject: SubjectId,
    pub scope: ResourceScope,
    pub actions: ActionMask,
    pub autonomy: AutonomyMode,
    pub confirmation: ConfirmationPolicy,
    pub expires_tick: Option<u64>,
    pub snapshot_name: Option<String>,
}

impl GrantIssuePayload {
    /// Encodes this grant-issuance payload into a versioned binary VMO buffer.
    pub fn encode(&self) -> Result<Vec<u8>, RBusError> {
        let mut w = BinaryWriter::new();
        w.write_u16(RBUS_WIRE_VERSION)?;
        w.write_u64(self.subject.boot_gen)?;
        w.write_u64(self.subject.pid)?;
        write_scope(&mut w, &self.scope)?;
        w.write_u32(self.actions.bits())?;
        w.write_u8(self.autonomy.code())?;
        w.write_u8(self.confirmation.code())?;
        w.write_opt_u64(self.expires_tick)?;
        w.write_opt_str(self.snapshot_name.as_deref())?;
        Ok(w.into_vec())
    }

    /// Decodes a [`GrantIssuePayload`] from a versioned binary VMO buffer.
    pub fn decode(bytes: &[u8]) -> Result<Self, RBusError> {
        let mut r = BinaryReader::new(bytes)?;
        let version = r.read_u16()?;
        if version != RBUS_WIRE_VERSION {
            return Err(RBusError::BadVersion);
        }
        let boot_gen = r.read_u64()?;
        let pid = r.read_u64()?;
        let scope = read_scope(&mut r)?;
        let actions = ActionMask::from_bits(r.read_u32()?).ok_or(RBusError::ParseError)?;
        let autonomy = AutonomyMode::from_code(r.read_u8()?).ok_or(RBusError::ParseError)?;
        let confirmation =
            ConfirmationPolicy::from_code(r.read_u8()?).ok_or(RBusError::ParseError)?;
        let expires_tick = r.read_opt_u64()?;
        let snapshot_name = r.read_opt_str()?;
        r.finish()?;
        Ok(Self {
            subject: SubjectId::new(boot_gen, pid),
            scope,
            actions,
            autonomy,
            confirmation,
            expires_tick,
            snapshot_name,
        })
    }
}

/// Wire-serializable grant summary returned by `RBusOp::GrantList`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantSummary {
    pub id: GrantId,
    pub subject: SubjectId,
    pub scope: ResourceScope,
    pub actions: ActionMask,
    pub autonomy: AutonomyMode,
    pub confirmation: ConfirmationPolicy,
    pub issued_tick: u64,
    pub expires_tick: Option<u64>,
    pub generation: u64,
    pub revoked: bool,
    pub revoked_tick: Option<u64>,
    pub snapshot_name: Option<String>,
}

impl From<&GrantRecord> for GrantSummary {
    fn from(record: &GrantRecord) -> Self {
        Self {
            id: record.id,
            subject: record.subject,
            scope: record.scope.clone(),
            actions: record.actions,
            autonomy: record.autonomy,
            confirmation: record.confirmation,
            issued_tick: record.issued_tick,
            expires_tick: record.expires_tick,
            generation: record.generation,
            revoked: record.revoked,
            revoked_tick: record.revoked_tick,
            snapshot_name: record.snapshot_name.clone(),
        }
    }
}

impl From<GrantSummary> for GrantRecord {
    fn from(summary: GrantSummary) -> Self {
        Self {
            id: summary.id,
            subject: summary.subject,
            scope: summary.scope,
            actions: summary.actions,
            autonomy: summary.autonomy,
            confirmation: summary.confirmation,
            issued_tick: summary.issued_tick,
            expires_tick: summary.expires_tick,
            generation: summary.generation,
            revoked: summary.revoked,
            revoked_tick: summary.revoked_tick,
            snapshot_name: summary.snapshot_name,
        }
    }
}

impl GrantSummary {
    /// Encodes a single grant summary into a versioned binary payload.
    pub fn encode(&self) -> Result<Vec<u8>, RBusError> {
        let mut w = BinaryWriter::new();
        w.write_u16(RBUS_WIRE_VERSION)?;
        write_grant_summary(&mut w, self)?;
        Ok(w.into_vec())
    }

    /// Decodes a single grant summary from a versioned binary payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, RBusError> {
        let mut r = BinaryReader::new(bytes)?;
        let version = r.read_u16()?;
        if version != RBUS_WIRE_VERSION {
            return Err(RBusError::BadVersion);
        }
        let summary = read_grant_summary(&mut r)?;
        r.finish()?;
        Ok(summary)
    }
}

/// Encodes a slice of [`GrantSummary`] entries for `RBusOp::GrantList` VMO responses.
pub fn encode_grant_summaries(grants: &[GrantSummary]) -> Result<Vec<u8>, RBusError> {
    let mut w = BinaryWriter::new();
    w.write_raw(&GRANT_LIST_MAGIC)?;
    w.write_u16(RBUS_WIRE_VERSION)?;
    w.write_count(grants.len())?;
    for grant in grants {
        write_grant_summary(&mut w, grant)?;
    }
    Ok(w.into_vec())
}

/// Decodes a list of [`GrantSummary`] entries produced by [`encode_grant_summaries`].
pub fn decode_grant_summaries(bytes: &[u8]) -> Result<Vec<GrantSummary>, RBusError> {
    let mut r = BinaryReader::new(bytes)?;
    let magic = r.read_exact(4)?;
    if magic != GRANT_LIST_MAGIC {
        return Err(RBusError::ParseError);
    }
    let version = r.read_u16()?;
    if version != RBUS_WIRE_VERSION {
        return Err(RBusError::BadVersion);
    }
    let count = r.read_count(GRANT_RECORD_MIN_BYTES)?;
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        out.push(read_grant_summary(&mut r)?);
    }
    r.finish()?;
    Ok(out)
}

/// Encodes a slice of [`GrantRecord`] entries directly into the same `GrantList` VMO format.
pub fn encode_grant_records(records: &[GrantRecord]) -> Result<Vec<u8>, RBusError> {
    let mut w = BinaryWriter::new();
    w.write_raw(&GRANT_LIST_MAGIC)?;
    w.write_u16(RBUS_WIRE_VERSION)?;
    w.write_count(records.len())?;
    for record in records {
        write_grant_record(&mut w, record)?;
    }
    Ok(w.into_vec())
}

/// Decodes a list of [`GrantRecord`] entries from the `GrantList` VMO format.
pub fn decode_grant_records(bytes: &[u8]) -> Result<Vec<GrantRecord>, RBusError> {
    decode_grant_summaries(bytes).map(|list| list.into_iter().map(GrantRecord::from).collect())
}

/// Re-exported wire protocol limit constants.
pub const WIRE_MAX_PAYLOAD_BYTES: usize = MAX_WIRE_PAYLOAD_BYTES;
pub const WIRE_MAX_COLLECTION_ITEMS: usize = MAX_COLLECTION_ITEMS;
pub const WIRE_MAX_STRING_BYTES: usize = MAX_STRING_BYTES;
pub const WIRE_MAX_BYTES_LEN: usize = MAX_BYTES_LEN;
pub const WIRE_MAX_VALUE_DEPTH: usize = MAX_VALUE_DEPTH;

fn write_scope(w: &mut BinaryWriter, scope: &ResourceScope) -> Result<(), RBusError> {
    match scope {
        ResourceScope::Workspace(path) => {
            w.write_u8(SCOPE_TAG_WORKSPACE)?;
            w.write_str(path)
        }
        ResourceScope::Service(name) => {
            w.write_u8(SCOPE_TAG_SERVICE)?;
            w.write_str(name)
        }
        ResourceScope::Process(pid) => {
            w.write_u8(SCOPE_TAG_PROCESS)?;
            w.write_u64(*pid)
        }
        ResourceScope::Global => w.write_u8(SCOPE_TAG_GLOBAL),
    }
}

fn read_scope(r: &mut BinaryReader<'_>) -> Result<ResourceScope, RBusError> {
    match r.read_u8()? {
        SCOPE_TAG_WORKSPACE => r.read_str().map(ResourceScope::Workspace),
        SCOPE_TAG_SERVICE => r.read_str().map(ResourceScope::Service),
        SCOPE_TAG_PROCESS => r.read_u64().map(ResourceScope::Process),
        SCOPE_TAG_GLOBAL => Ok(ResourceScope::Global),
        _ => Err(RBusError::ParseError),
    }
}

fn write_grant_summary(w: &mut BinaryWriter, grant: &GrantSummary) -> Result<(), RBusError> {
    w.write_u64(grant.id.raw())?;
    w.write_u64(grant.subject.boot_gen)?;
    w.write_u64(grant.subject.pid)?;
    write_scope(w, &grant.scope)?;
    w.write_u32(grant.actions.bits())?;
    w.write_u8(grant.autonomy.code())?;
    w.write_u8(grant.confirmation.code())?;
    w.write_u64(grant.issued_tick)?;
    w.write_opt_u64(grant.expires_tick)?;
    w.write_u64(grant.generation)?;
    w.write_bool(grant.revoked)?;
    w.write_opt_u64(grant.revoked_tick)?;
    w.write_opt_str(grant.snapshot_name.as_deref())?;
    Ok(())
}

fn write_grant_record(w: &mut BinaryWriter, grant: &GrantRecord) -> Result<(), RBusError> {
    w.write_u64(grant.id.raw())?;
    w.write_u64(grant.subject.boot_gen)?;
    w.write_u64(grant.subject.pid)?;
    write_scope(w, &grant.scope)?;
    w.write_u32(grant.actions.bits())?;
    w.write_u8(grant.autonomy.code())?;
    w.write_u8(grant.confirmation.code())?;
    w.write_u64(grant.issued_tick)?;
    w.write_opt_u64(grant.expires_tick)?;
    w.write_u64(grant.generation)?;
    w.write_bool(grant.revoked)?;
    w.write_opt_u64(grant.revoked_tick)?;
    w.write_opt_str(grant.snapshot_name.as_deref())?;
    Ok(())
}

fn read_grant_summary(r: &mut BinaryReader<'_>) -> Result<GrantSummary, RBusError> {
    let id = GrantId(r.read_u64()?);
    let boot_gen = r.read_u64()?;
    let pid = r.read_u64()?;
    let scope = read_scope(r)?;
    let actions = ActionMask::from_bits(r.read_u32()?).ok_or(RBusError::ParseError)?;
    let autonomy = AutonomyMode::from_code(r.read_u8()?).ok_or(RBusError::ParseError)?;
    let confirmation = ConfirmationPolicy::from_code(r.read_u8()?).ok_or(RBusError::ParseError)?;
    let issued_tick = r.read_u64()?;
    let expires_tick = r.read_opt_u64()?;
    let generation = r.read_u64()?;
    let revoked = r.read_bool()?;
    let revoked_tick = r.read_opt_u64()?;
    let snapshot_name = r.read_opt_str()?;
    Ok(GrantSummary {
        id,
        subject: SubjectId::new(boot_gen, pid),
        scope,
        actions,
        autonomy,
        confirmation,
        issued_tick,
        expires_tick,
        generation,
        revoked,
        revoked_tick,
        snapshot_name,
    })
}

fn write_value(w: &mut BinaryWriter, value: &Value, depth: usize) -> Result<(), RBusError> {
    match value {
        Value::Null => w.write_u8(VALUE_TAG_NULL),
        Value::Bool(b) => {
            w.write_u8(VALUE_TAG_BOOL)?;
            w.write_bool(*b)
        }
        Value::U64(n) => {
            w.write_u8(VALUE_TAG_U64)?;
            w.write_u64(*n)
        }
        Value::Str(s) => {
            w.write_u8(VALUE_TAG_STR)?;
            w.write_str(s)
        }
        Value::Bytes(bytes) => {
            w.write_u8(VALUE_TAG_BYTES)?;
            w.write_bytes(bytes)
        }
        Value::List(items) => {
            let next_depth = depth.checked_add(1).ok_or(RBusError::TooLarge)?;
            if next_depth > MAX_VALUE_DEPTH {
                return Err(RBusError::TooLarge);
            }
            w.write_u8(VALUE_TAG_LIST)?;
            w.write_count(items.len())?;
            for item in items {
                write_value(w, item, next_depth)?;
            }
            Ok(())
        }
        Value::Map(entries) => {
            let next_depth = depth.checked_add(1).ok_or(RBusError::TooLarge)?;
            if next_depth > MAX_VALUE_DEPTH {
                return Err(RBusError::TooLarge);
            }
            w.write_u8(VALUE_TAG_MAP)?;
            w.write_count(entries.len())?;
            for (key, val) in entries {
                w.write_str(key)?;
                write_value(w, val, next_depth)?;
            }
            Ok(())
        }
    }
}

fn read_value(r: &mut BinaryReader<'_>, depth: usize) -> Result<Value, RBusError> {
    match r.read_u8()? {
        VALUE_TAG_NULL => Ok(Value::Null),
        VALUE_TAG_BOOL => r.read_bool().map(Value::Bool),
        VALUE_TAG_U64 => r.read_u64().map(Value::U64),
        VALUE_TAG_STR => r.read_str().map(Value::Str),
        VALUE_TAG_BYTES => r.read_bytes().map(Value::Bytes),
        VALUE_TAG_LIST => {
            let next_depth = depth.checked_add(1).ok_or(RBusError::TooLarge)?;
            if next_depth > MAX_VALUE_DEPTH {
                return Err(RBusError::TooLarge);
            }
            let count = r.read_count(1)?;
            let mut items = Vec::with_capacity(count.min(64));
            for _ in 0..count {
                items.push(read_value(r, next_depth)?);
            }
            Ok(Value::List(items))
        }
        VALUE_TAG_MAP => {
            let next_depth = depth.checked_add(1).ok_or(RBusError::TooLarge)?;
            if next_depth > MAX_VALUE_DEPTH {
                return Err(RBusError::TooLarge);
            }
            let count = r.read_count(5)?;
            let mut entries = Vec::with_capacity(count.min(64));
            for _ in 0..count {
                let key = r.read_str()?;
                let val = read_value(r, next_depth)?;
                entries.push((key, val));
            }
            Ok(Value::Map(entries))
        }
        _ => Err(RBusError::ParseError),
    }
}

fn words_to_bytes(words: [u64; 8]) -> [u8; RBUS_FRAME_BYTES] {
    let mut out = [0u8; RBUS_FRAME_BYTES];
    for (idx, word) in words.iter().enumerate() {
        let start = idx * 8;
        out[start..start + 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn bytes_to_words(bytes: &[u8]) -> Result<[u64; 8], RBusError> {
    if bytes.len() != RBUS_FRAME_BYTES {
        return Err(RBusError::ParseError);
    }
    let mut words = [0u64; 8];
    for (idx, word) in words.iter_mut().enumerate() {
        let start = idx * 8;
        let chunk: [u8; 8] = bytes[start..start + 8]
            .try_into()
            .map_err(|_| RBusError::ParseError)?;
        *word = u64::from_le_bytes(chunk);
    }
    Ok(words)
}
