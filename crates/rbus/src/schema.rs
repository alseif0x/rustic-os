// SPDX-License-Identifier: Apache-2.0
//! Typed `RBus` service discovery and introspection schema registry (`list`/`describe`).
//!
//! Schema discovery exposes service structure only and never grants operational authority.

use alloc::string::String;
use alloc::vec::Vec;

use crate::authority::{ActionMask, is_valid_service_name};
use crate::codec::{BinaryReader, BinaryWriter};
use crate::error::RBusError;

const SCHEMA_LIST_MAGIC: [u8; 4] = *b"RBSL";
const SCHEMA_DESC_MAGIC: [u8; 4] = *b"RBSD";
const SCHEMA_REG_MAGIC: [u8; 4] = *b"RBSR";
const SCHEMA_WIRE_VERSION: u16 = 1;

const PARAM_DESC_MIN_BYTES: usize = 10;
const ACTION_DESC_MIN_BYTES: usize = 16;
const SERVICE_DESC_MIN_BYTES: usize = 16;

/// Typed parameter kinds advertised by an `RBus` action descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ParamType {
    Str = 1,
    U64 = 2,
    Bool = 3,
    Bytes = 4,
}

impl ParamType {
    /// Returns the stable wire tag for this parameter type.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Decodes a wire tag back into a [`ParamType`].
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Str),
            2 => Some(Self::U64),
            3 => Some(Self::Bool),
            4 => Some(Self::Bytes),
            _ => None,
        }
    }

    /// Returns the JSON Schema primitive type used when exposing this parameter over MCP.
    pub const fn json_schema_type(self) -> &'static str {
        match self {
            Self::Str | Self::Bytes => "string",
            Self::U64 => "integer",
            Self::Bool => "boolean",
        }
    }
}

/// Introspection metadata for a single action parameter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamDesc {
    pub name: String,
    pub kind: ParamType,
    pub required: bool,
    pub description: String,
}

/// Introspection metadata for a single action exposed by an `RBus` service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionDesc {
    pub name: String,
    pub description: String,
    pub required_action: ActionMask,
    pub params: Vec<ParamDesc>,
}

/// Introspection metadata for a registered `RBus` service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceDesc {
    pub name: String,
    pub version: String,
    pub description: String,
    pub actions: Vec<ActionDesc>,
}

/// Maximum UTF-8 byte length of a registered service or action identifier.
pub const MAX_SCHEMA_NAME_BYTES: usize = 64;

impl ServiceDesc {
    /// Validates service, action, and parameter names and requires non-empty capability masks.
    pub fn validate(&self) -> Result<(), RBusError> {
        if !is_valid_schema_ident(&self.name) {
            return Err(RBusError::Invalid);
        }
        for (idx, action) in self.actions.iter().enumerate() {
            if !is_valid_schema_ident(&action.name) || action.required_action.is_empty() {
                return Err(RBusError::Invalid);
            }
            if self.actions[..idx]
                .iter()
                .any(|prev| prev.name == action.name)
            {
                return Err(RBusError::Invalid);
            }
            for (pidx, param) in action.params.iter().enumerate() {
                if !is_valid_schema_ident(&param.name) {
                    return Err(RBusError::Invalid);
                }
                if action.params[..pidx]
                    .iter()
                    .any(|prev| prev.name == param.name)
                {
                    return Err(RBusError::Invalid);
                }
            }
        }
        Ok(())
    }

    /// Encodes this [`ServiceDesc`] into a versioned binary VMO payload.
    pub fn encode(&self) -> Result<Vec<u8>, RBusError> {
        let mut w = BinaryWriter::new();
        w.write_raw(&SCHEMA_DESC_MAGIC)?;
        w.write_u16(SCHEMA_WIRE_VERSION)?;
        write_service_desc(&mut w, self)?;
        Ok(w.into_vec())
    }

    /// Decodes a [`ServiceDesc`] from a versioned binary VMO payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, RBusError> {
        let mut r = BinaryReader::new(bytes)?;
        let magic = r.read_exact(4)?;
        if magic != SCHEMA_DESC_MAGIC {
            return Err(RBusError::ParseError);
        }
        let version = r.read_u16()?;
        if version != SCHEMA_WIRE_VERSION {
            return Err(RBusError::BadVersion);
        }
        let desc = read_service_desc(&mut r)?;
        r.finish()?;
        Ok(desc)
    }
}

/// Encodes a list of service names (for `RBusOp::List` VMO responses).
pub fn encode_service_list(services: &[&str]) -> Result<Vec<u8>, RBusError> {
    let mut w = BinaryWriter::new();
    w.write_raw(&SCHEMA_LIST_MAGIC)?;
    w.write_u16(SCHEMA_WIRE_VERSION)?;
    w.write_count(services.len())?;
    for name in services {
        w.write_str(name)?;
    }
    Ok(w.into_vec())
}

/// Decodes a list of service names produced by [`encode_service_list`].
pub fn decode_service_list(bytes: &[u8]) -> Result<Vec<String>, RBusError> {
    let mut r = BinaryReader::new(bytes)?;
    let magic = r.read_exact(4)?;
    if magic != SCHEMA_LIST_MAGIC {
        return Err(RBusError::ParseError);
    }
    let version = r.read_u16()?;
    if version != SCHEMA_WIRE_VERSION {
        return Err(RBusError::BadVersion);
    }
    let count = r.read_count(4)?;
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        out.push(r.read_str()?);
    }
    r.finish()?;
    Ok(out)
}

/// Registry of typed `RBus` service descriptors used for discovery (`list`/`describe`).
///
/// Discovery is read-only introspection and never confers capability authority.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchemaRegistry {
    services: Vec<ServiceDesc>,
}

impl SchemaRegistry {
    /// Creates an empty schema registry.
    pub const fn new() -> Self {
        Self {
            services: Vec::new(),
        }
    }

    /// Registers a service descriptor, replacing any existing entry with the same name.
    pub fn register(&mut self, desc: ServiceDesc) {
        if let Some(existing) = self.services.iter_mut().find(|s| s.name == desc.name) {
            *existing = desc;
        } else {
            self.services.push(desc);
        }
    }

    /// Removes a service descriptor by name, returning `true` if one existed.
    pub fn unregister(&mut self, service: &str) -> bool {
        let before = self.services.len();
        self.services.retain(|s| s.name != service);
        self.services.len() != before
    }

    /// Returns `true` when `service` is present in this registry.
    pub fn contains(&self, service: &str) -> bool {
        self.services.iter().any(|s| s.name == service)
    }

    /// Lists all registered service names in registration order.
    pub fn list_services(&self) -> Vec<&str> {
        self.services.iter().map(|s| s.name.as_str()).collect()
    }

    /// Looks up the full typed descriptor for `service`.
    pub fn describe(&self, service: &str) -> Option<&ServiceDesc> {
        self.services.iter().find(|s| s.name == service)
    }

    /// Looks up a single action descriptor by `(service, action)` name.
    pub fn find_action(&self, service: &str, action: &str) -> Option<&ActionDesc> {
        let svc = self.describe(service)?;
        svc.actions.iter().find(|a| a.name == action)
    }

    /// Returns all registered service descriptors as a slice.
    pub fn all(&self) -> &[ServiceDesc] {
        &self.services
    }

    /// Returns the number of registered services.
    pub fn len(&self) -> usize {
        self.services.len()
    }

    /// Returns `true` when no services are registered.
    pub fn is_empty(&self) -> bool {
        self.services.is_empty()
    }

    /// Encodes the full schema registry into a versioned binary VMO payload.
    pub fn encode(&self) -> Result<Vec<u8>, RBusError> {
        let mut w = BinaryWriter::new();
        w.write_raw(&SCHEMA_REG_MAGIC)?;
        w.write_u16(SCHEMA_WIRE_VERSION)?;
        w.write_count(self.services.len())?;
        for svc in &self.services {
            write_service_desc(&mut w, svc)?;
        }
        Ok(w.into_vec())
    }

    /// Decodes a full [`SchemaRegistry`] from a versioned binary VMO payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, RBusError> {
        let mut r = BinaryReader::new(bytes)?;
        let magic = r.read_exact(4)?;
        if magic != SCHEMA_REG_MAGIC {
            return Err(RBusError::ParseError);
        }
        let version = r.read_u16()?;
        if version != SCHEMA_WIRE_VERSION {
            return Err(RBusError::BadVersion);
        }
        let count = r.read_count(SERVICE_DESC_MIN_BYTES)?;
        let mut registry = Self::new();
        for _ in 0..count {
            let desc = read_service_desc(&mut r)?;
            registry.register(desc);
        }
        r.finish()?;
        Ok(registry)
    }
}

fn is_valid_schema_ident(name: &str) -> bool {
    is_valid_service_name(name)
        && name.len() <= MAX_SCHEMA_NAME_BYTES
        && !name.chars().any(char::is_whitespace)
}

fn write_param_desc(w: &mut BinaryWriter, param: &ParamDesc) -> Result<(), RBusError> {
    w.write_str(&param.name)?;
    w.write_u8(param.kind.code())?;
    w.write_bool(param.required)?;
    w.write_str(&param.description)?;
    Ok(())
}

fn read_param_desc(r: &mut BinaryReader<'_>) -> Result<ParamDesc, RBusError> {
    let name = r.read_str()?;
    let kind = ParamType::from_code(r.read_u8()?).ok_or(RBusError::ParseError)?;
    let required = r.read_bool()?;
    let description = r.read_str()?;
    Ok(ParamDesc {
        name,
        kind,
        required,
        description,
    })
}

fn write_action_desc(w: &mut BinaryWriter, action: &ActionDesc) -> Result<(), RBusError> {
    w.write_str(&action.name)?;
    w.write_str(&action.description)?;
    w.write_u32(action.required_action.bits())?;
    w.write_count(action.params.len())?;
    for param in &action.params {
        write_param_desc(w, param)?;
    }
    Ok(())
}

fn read_action_desc(r: &mut BinaryReader<'_>) -> Result<ActionDesc, RBusError> {
    let name = r.read_str()?;
    let description = r.read_str()?;
    let required_action = ActionMask::from_bits(r.read_u32()?).ok_or(RBusError::ParseError)?;
    let count = r.read_count(PARAM_DESC_MIN_BYTES)?;
    let mut params = Vec::with_capacity(count.min(32));
    for _ in 0..count {
        params.push(read_param_desc(r)?);
    }
    Ok(ActionDesc {
        name,
        description,
        required_action,
        params,
    })
}

fn write_service_desc(w: &mut BinaryWriter, svc: &ServiceDesc) -> Result<(), RBusError> {
    w.write_str(&svc.name)?;
    w.write_str(&svc.version)?;
    w.write_str(&svc.description)?;
    w.write_count(svc.actions.len())?;
    for action in &svc.actions {
        write_action_desc(w, action)?;
    }
    Ok(())
}

fn read_service_desc(r: &mut BinaryReader<'_>) -> Result<ServiceDesc, RBusError> {
    let name = r.read_str()?;
    let version = r.read_str()?;
    let description = r.read_str()?;
    let count = r.read_count(ACTION_DESC_MIN_BYTES)?;
    let mut actions = Vec::with_capacity(count.min(32));
    for _ in 0..count {
        actions.push(read_action_desc(r)?);
    }
    Ok(ServiceDesc {
        name,
        version,
        description,
        actions,
    })
}
