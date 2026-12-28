// SPDX-License-Identifier: Apache-2.0
//! Dynamic Ring-3 `RBus` service routing wire payloads (`ForwardedCall`).
//!
//! `ForwardedCall` carries a broker-authorized `CallRequest` plus its authenticated
//! caller metadata and monotonic `forward_id`/`correlation_id` from `rbus-broker` to
//! an isolated Ring-3 dynamic service provider via `RBusOp::PollForward`.

use alloc::vec::Vec;

use crate::authority::SubjectId;
use crate::codec::{BinaryReader, BinaryWriter};
use crate::error::RBusError;
use crate::wire::{CallRequest, read_call_request, write_call_request};

const FORWARDED_CALL_MAGIC: [u8; 4] = *b"RBFC";

/// Current binary wire version for [`ForwardedCall`] VMO payloads.
pub const FORWARDED_CALL_WIRE_VERSION: u16 = 1;

/// Broker-authorized call envelope delivered to a Ring-3 dynamic service provider
/// via `RBusOp::PollForward` and completed via `RBusOp::CompleteForward`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardedCall {
    pub forward_id: u64,
    pub correlation_id: u64,
    pub caller_subject: SubjectId,
    pub caller_is_admin: bool,
    pub tick: u64,
    pub request: CallRequest,
}

impl ForwardedCall {
    /// Encodes this [`ForwardedCall`] into a versioned binary shared-VMO payload,
    /// strictly bounded by [`crate::wire::WIRE_MAX_PAYLOAD_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, RBusError> {
        let mut w = BinaryWriter::new();
        w.write_raw(&FORWARDED_CALL_MAGIC)?;
        w.write_u16(FORWARDED_CALL_WIRE_VERSION)?;
        w.write_u64(self.forward_id)?;
        w.write_u64(self.correlation_id)?;
        w.write_u64(self.caller_subject.boot_gen)?;
        w.write_u64(self.caller_subject.pid)?;
        w.write_bool(self.caller_is_admin)?;
        w.write_u64(self.tick)?;
        write_call_request(&mut w, &self.request)?;
        Ok(w.into_vec())
    }

    /// Decodes a [`ForwardedCall`] from a versioned binary shared-VMO payload,
    /// enforcing magic, wire version, payload size bounds, and zero trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, RBusError> {
        let mut r = BinaryReader::new(bytes)?;
        let magic = r.read_exact(4)?;
        if magic != FORWARDED_CALL_MAGIC {
            return Err(RBusError::ParseError);
        }
        let version = r.read_u16()?;
        if version != FORWARDED_CALL_WIRE_VERSION {
            return Err(RBusError::BadVersion);
        }
        let forward_id = r.read_u64()?;
        let correlation_id = r.read_u64()?;
        let boot_gen = r.read_u64()?;
        let pid = r.read_u64()?;
        let caller_is_admin = r.read_bool()?;
        let tick = r.read_u64()?;
        let request = read_call_request(&mut r)?;
        r.finish()?;
        Ok(Self {
            forward_id,
            correlation_id,
            caller_subject: SubjectId::new(boot_gen, pid),
            caller_is_admin,
            tick,
            request,
        })
    }
}
