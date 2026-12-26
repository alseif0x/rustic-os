// SPDX-License-Identifier: Apache-2.0
//! C type representation and struct layout table for RusticOS `rcc` v2 (`M82`).

use alloc::{boxed::Box, collections::BTreeMap, format, string::String, vec::Vec};

/// Static C type representation supported by `rcc` v2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CType {
    Void,
    Char,
    Int,
    Long,
    Ptr(Box<CType>),
    Array(Box<CType>, usize),
    Struct(String),
}

impl CType {
    /// Returns `true` for 1-byte `char` values.
    pub fn is_char(&self) -> bool {
        matches!(self, Self::Char)
    }

    /// Returns `true` for integer scalar types (`char`, `int`, `long`).
    pub fn is_integer(&self) -> bool {
        matches!(self, Self::Char | Self::Int | Self::Long)
    }

    /// Returns `true` for pointer types (`T *`).
    pub fn is_ptr(&self) -> bool {
        matches!(self, Self::Ptr(_))
    }

    /// Returns `true` for scalar values (`char`, `int`, `long`, `T *`).
    pub fn is_scalar(&self) -> bool {
        self.is_integer() || self.is_ptr()
    }

    /// Decays an array type `T[N]` into `T *`; leaves all other types unchanged.
    pub fn decay(&self) -> Self {
        match self {
            Self::Array(elem, _) => Self::Ptr(elem.clone()),
            other => other.clone(),
        }
    }
}

/// Returns `true` if `ty` is `CType::Char`.
pub fn is_char(ty: &CType) -> bool {
    ty.is_char()
}

/// A single laid-out field inside a [`StructDef`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructField {
    pub name: String,
    pub ty: CType,
    pub offset: usize,
}

/// Computed memory layout for a `struct` definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructDef {
    pub name: String,
    pub fields: Vec<StructField>,
    pub size: usize,
}

fn align_up(value: usize, align: usize) -> Result<usize, String> {
    if align <= 1 {
        return Ok(value);
    }
    let rem = value % align;
    if rem == 0 {
        Ok(value)
    } else {
        value
            .checked_add(align - rem)
            .ok_or_else(|| String::from("type size overflow"))
    }
}

/// Registry of declared `struct` definitions and layout queries.
#[derive(Clone, Debug, Default)]
pub struct TypeTable {
    structs: BTreeMap<String, StructDef>,
}

impl TypeTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a `struct` definition, computing aligned field offsets and 8-byte rounded size.
    pub fn register_struct(
        &mut self,
        name: String,
        raw_fields: &[(String, CType)],
    ) -> Result<&StructDef, String> {
        if self.structs.contains_key(&name) {
            return Err(format!("duplicate struct definition '{name}'"));
        }
        if raw_fields.is_empty() {
            return Err(format!("struct '{name}' must have at least one field"));
        }
        let mut fields = Vec::with_capacity(raw_fields.len());
        let mut offset = 0usize;
        for (fname, fty) in raw_fields {
            if fields.iter().any(|f: &StructField| f.name == *fname) {
                return Err(format!("duplicate field '{fname}' in struct '{name}'"));
            }
            if matches!(fty, CType::Void) {
                return Err(format!("field '{fname}' in struct '{name}' cannot be void"));
            }
            let falign = self.alignof(fty)?;
            let fsize = self.sizeof(fty)?;
            offset = align_up(offset, falign)?;
            fields.push(StructField {
                name: fname.clone(),
                ty: fty.clone(),
                offset,
            });
            offset = offset
                .checked_add(fsize)
                .ok_or_else(|| format!("size overflow in struct '{name}'"))?;
        }
        let size = align_up(offset, 8)?;
        let def = StructDef {
            name: name.clone(),
            fields,
            size,
        };
        self.structs.insert(name.clone(), def);
        Ok(&self.structs[&name])
    }

    /// Looks up a registered struct definition by name.
    pub fn get_struct(&self, name: &str) -> Option<&StructDef> {
        self.structs.get(name)
    }

    /// Returns the alignment requirement in bytes (`1` for `char`, `8` for `int`/`long`/`ptr`/`struct`).
    pub fn alignof(&self, ty: &CType) -> Result<usize, String> {
        match ty {
            CType::Void => Err(String::from("cannot take alignment of void")),
            CType::Char => Ok(1),
            CType::Int | CType::Long | CType::Ptr(_) => Ok(8),
            CType::Array(elem, _) => self.alignof(elem),
            CType::Struct(name) => {
                if self.structs.contains_key(name) {
                    Ok(8)
                } else {
                    Err(format!("unknown struct '{name}'"))
                }
            }
        }
    }

    /// Returns the size in bytes of `ty`.
    pub fn sizeof(&self, ty: &CType) -> Result<usize, String> {
        match ty {
            CType::Void => Err(String::from("cannot take sizeof(void)")),
            CType::Char => Ok(1),
            CType::Int | CType::Long | CType::Ptr(_) => Ok(8),
            CType::Array(elem, len) => {
                let elem_sz = self.sizeof(elem)?;
                elem_sz
                    .checked_mul(*len)
                    .ok_or_else(|| String::from("array size overflow"))
            }
            CType::Struct(name) => self
                .structs
                .get(name)
                .map(|def| def.size)
                .ok_or_else(|| format!("unknown struct '{name}'")),
        }
    }

    /// Returns the pointer/array element stride in bytes (`pointee` size for `Ptr`, element size for `Array`).
    pub fn stride(&self, ty: &CType) -> Result<usize, String> {
        match ty {
            CType::Ptr(inner) => {
                if matches!(inner.as_ref(), CType::Void) {
                    Ok(1)
                } else {
                    self.sizeof(inner)
                }
            }
            CType::Array(elem, _) => self.sizeof(elem),
            other => Err(format!("type {other:?} has no pointer/array stride")),
        }
    }

    /// Looks up `(byte_offset, field_type)` for `field` inside `struct_name`.
    pub fn field_info(&self, struct_name: &str, field: &str) -> Result<(usize, CType), String> {
        let def = self
            .structs
            .get(struct_name)
            .ok_or_else(|| format!("unknown struct '{struct_name}'"))?;
        def.fields
            .iter()
            .find(|f| f.name == field)
            .map(|f| (f.offset, f.ty.clone()))
            .ok_or_else(|| format!("struct '{struct_name}' has no field '{field}'"))
    }

    /// Returns `true` if `ty` is `CType::Char`.
    pub fn is_char(ty: &CType) -> bool {
        is_char(ty)
    }
}
