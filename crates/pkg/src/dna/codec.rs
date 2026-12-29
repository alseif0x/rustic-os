// SPDX-License-Identifier: Apache-2.0
//! Deterministic zero-`serde` UTF-8 text codec for [`ApplicationDna`] (`rustic-app-dna-v1`).

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::dna::{
    APP_DNA_SCHEMA_VERSION, ActionDecl, ActionParamDecl, ApplicationDna, ComponentDecl,
    ConformanceFixtureDecl, DataClass, DataPathDecl, DataSchemaDecl, DependencySpec,
    DistributionChannel, EffectClass, FormatDecl, MAX_DNA_BYTES, MAX_DNA_ITEMS, QuotaDecl,
    RequestedPermission, SchemaFieldDecl, UiControlDecl, UpdatePolicy, validate_dna,
};
use crate::error::PkgError;

/// Serializes `dna` into canonical, deterministic LF-terminated UTF-8 text suitable for
/// embedding inside a signed `RUSTPKG2` archive.
pub fn encode_dna(dna: &ApplicationDna) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "schema={}", dna.schema_version);
    let _ = writeln!(out, "id={}", dna.id);
    let _ = writeln!(out, "version={}", dna.version);
    let _ = writeln!(out, "arch={}", dna.arch);
    let _ = writeln!(out, "abi_min={}", dna.abi_min);
    let _ = writeln!(out, "abi_max={}", dna.abi_max);
    let _ = writeln!(out, "publisher_id={}", esc(&dna.publisher_id));
    let _ = writeln!(out, "channel={}", dna.channel.as_str());
    let _ = writeln!(out, "provenance={}", esc(&dna.provenance));
    let _ = writeln!(out, "update_policy={}", dna.update_policy.as_str());
    let _ = writeln!(
        out,
        "quota={}|{}|{}|{}",
        dna.quotas.max_memory_kib,
        dna.quotas.max_disk_kib,
        dna.quotas.max_open_files,
        dna.quotas.max_cpu_pct,
    );

    for c in &dna.ui_controls {
        let sc = c.shortcut.as_deref().map(esc).unwrap_or_default();
        let _ = writeln!(
            out,
            "control={}|{}|{}|{}",
            esc(&c.id),
            esc(&c.a11y_label),
            esc(&c.role),
            sc
        );
    }

    for a in &dna.actions {
        let rem = a.removed_in.as_deref().map(esc).unwrap_or_default();
        let mut params_csv = String::new();
        for (idx, p) in a.params.iter().enumerate() {
            if idx > 0 {
                params_csv.push(',');
            }
            let _ = write!(
                params_csv,
                "{}:{}:{}",
                esc(&p.name),
                esc(&p.param_type),
                u8::from(p.required)
            );
        }
        let _ = writeln!(
            out,
            "action={}|{}|{}|{}|{}|{}|{}",
            esc(&a.id),
            a.schema_version,
            a.effect_class.as_str(),
            u8::from(a.human_only),
            u8::from(a.deprecated),
            rem,
            params_csv
        );
    }

    for s in &dna.data_schemas {
        let mut fields_csv = String::new();
        for (idx, f) in s.fields.iter().enumerate() {
            if idx > 0 {
                fields_csv.push(',');
            }
            let def = match &f.default_value {
                Some(val) => {
                    let mut d = String::from("=");
                    d.push_str(&esc(val));
                    d
                }
                None => String::new(),
            };
            let _ = write!(
                fields_csv,
                "{}:{}:{}:{}",
                esc(&f.name),
                esc(&f.field_type),
                u8::from(f.required),
                def
            );
        }
        let _ = writeln!(
            out,
            "data_schema={}|{}|{}",
            esc(&s.id),
            s.version,
            fields_csv
        );
    }

    for f in &dna.formats {
        let _ = writeln!(
            out,
            "format={}|{}|{}|{}|{}|{}",
            esc(&f.id),
            esc(&f.media_type),
            f.version,
            u8::from(f.can_import),
            u8::from(f.can_export),
            u8::from(f.lossless)
        );
    }

    for d in &dna.dependencies {
        let max_v = d.max_version.as_deref().map(esc).unwrap_or_default();
        let _ = writeln!(
            out,
            "dep={}|{}|{}",
            esc(&d.name),
            esc(&d.min_version),
            max_v
        );
    }

    for p in &dna.requested_permissions {
        let _ = writeln!(
            out,
            "perm={}|{}|{}",
            esc(&p.resource),
            esc(&p.action_mask),
            esc(&p.reason)
        );
    }

    for dp in &dna.data_paths {
        let _ = writeln!(
            out,
            "data_path={}|{}|{}",
            esc(&dp.path),
            dp.class.as_str(),
            esc(&dp.description)
        );
    }

    for c in &dna.components {
        let _ = writeln!(
            out,
            "component={}|{}|{}",
            esc(&c.id),
            esc(&c.version),
            esc(&c.interface)
        );
    }

    for fx in &dna.conformance_fixtures {
        let _ = writeln!(
            out,
            "fixture={}|{}|{}|{}",
            esc(&fx.id),
            esc(&fx.target_action),
            esc(&fx.input_spec),
            esc(&fx.expected_outcome)
        );
    }

    out
}

/// Decodes UTF-8 bytes into a strictly validated [`ApplicationDna`].
pub fn decode_dna_bytes(bytes: &[u8]) -> Result<ApplicationDna, PkgError> {
    if bytes.is_empty() || bytes.len() > MAX_DNA_BYTES {
        return Err(PkgError::TooLarge);
    }
    let text = core::str::from_utf8(bytes).map_err(|_| PkgError::InvalidFormat)?;
    decode_dna(text)
}

/// Decodes canonical UTF-8 text into a strictly validated [`ApplicationDna`].
pub fn decode_dna(text: &str) -> Result<ApplicationDna, PkgError> {
    if text.is_empty() || text.len() > MAX_DNA_BYTES {
        return Err(PkgError::TooLarge);
    }

    let mut schema_version: Option<String> = None;
    let mut id: Option<String> = None;
    let mut version: Option<String> = None;
    let mut arch: Option<String> = None;
    let mut abi_min: Option<u32> = None;
    let mut abi_max: Option<u32> = None;
    let mut publisher_id: Option<String> = None;
    let mut channel: Option<DistributionChannel> = None;
    let mut provenance: Option<String> = None;
    let mut update_policy: Option<UpdatePolicy> = None;
    let mut quotas: Option<QuotaDecl> = None;
    let mut ui_controls = Vec::new();
    let mut actions = Vec::new();
    let mut data_schemas = Vec::new();
    let mut formats = Vec::new();
    let mut dependencies = Vec::new();
    let mut requested_permissions = Vec::new();
    let mut data_paths = Vec::new();
    let mut components = Vec::new();
    let mut conformance_fixtures = Vec::new();

    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(PkgError::InvalidFormat)?;
        match key {
            "schema" => {
                if value != APP_DNA_SCHEMA_VERSION {
                    return Err(PkgError::UnsupportedVersion);
                }
                schema_version = Some(value.to_string());
            }
            "id" => id = Some(value.to_string()),
            "version" => version = Some(value.to_string()),
            "arch" => arch = Some(value.to_string()),
            "abi_min" => abi_min = Some(value.parse::<u32>().map_err(|_| PkgError::InvalidFormat)?),
            "abi_max" => abi_max = Some(value.parse::<u32>().map_err(|_| PkgError::InvalidFormat)?),
            "publisher_id" => publisher_id = Some(unesc(value)?),
            "channel" => {
                channel = Some(DistributionChannel::parse(value).ok_or(PkgError::InvalidFormat)?);
            }
            "provenance" => provenance = Some(unesc(value)?),
            "update_policy" => {
                update_policy = Some(UpdatePolicy::parse(value).ok_or(PkgError::InvalidFormat)?);
            }
            "quota" => quotas = Some(parse_quota(value)?),
            "control" => {
                check_cap(ui_controls.len())?;
                ui_controls.push(parse_control(value)?);
            }
            "action" => {
                check_cap(actions.len())?;
                actions.push(parse_action(value)?);
            }
            "data_schema" => {
                check_cap(data_schemas.len())?;
                data_schemas.push(parse_data_schema(value)?);
            }
            "format" => {
                check_cap(formats.len())?;
                formats.push(parse_format(value)?);
            }
            "dep" => {
                check_cap(dependencies.len())?;
                dependencies.push(parse_dep(value)?);
            }
            "perm" => {
                check_cap(requested_permissions.len())?;
                requested_permissions.push(parse_perm(value)?);
            }
            "data_path" => {
                check_cap(data_paths.len())?;
                data_paths.push(parse_data_path(value)?);
            }
            "component" => {
                check_cap(components.len())?;
                components.push(parse_component(value)?);
            }
            "fixture" => {
                check_cap(conformance_fixtures.len())?;
                conformance_fixtures.push(parse_fixture(value)?);
            }
            _ => return Err(PkgError::InvalidFormat),
        }
    }

    let dna = ApplicationDna {
        schema_version: schema_version.ok_or(PkgError::InvalidFormat)?,
        id: id.ok_or(PkgError::InvalidFormat)?,
        version: version.ok_or(PkgError::InvalidFormat)?,
        arch: arch.ok_or(PkgError::InvalidFormat)?,
        abi_min: abi_min.ok_or(PkgError::InvalidFormat)?,
        abi_max: abi_max.ok_or(PkgError::InvalidFormat)?,
        publisher_id: publisher_id.ok_or(PkgError::InvalidFormat)?,
        channel: channel.ok_or(PkgError::InvalidFormat)?,
        provenance: provenance.ok_or(PkgError::InvalidFormat)?,
        update_policy: update_policy.ok_or(PkgError::InvalidFormat)?,
        ui_controls,
        actions,
        data_schemas,
        formats,
        dependencies,
        requested_permissions,
        quotas: quotas.ok_or(PkgError::InvalidFormat)?,
        data_paths,
        components,
        conformance_fixtures,
    };
    validate_dna(&dna).map_err(PkgError::from)?;
    Ok(dna)
}

fn check_cap(len: usize) -> Result<(), PkgError> {
    if len >= MAX_DNA_ITEMS {
        Err(PkgError::TooLarge)
    } else {
        Ok(())
    }
}

fn split_exact<const N: usize>(raw: &str, sep: char) -> Result<[&str; N], PkgError> {
    let mut iter = raw.split(sep);
    let mut out = [""; N];
    for slot in &mut out {
        *slot = iter.next().ok_or(PkgError::InvalidFormat)?;
    }
    if iter.next().is_some() {
        return Err(PkgError::InvalidFormat);
    }
    Ok(out)
}

fn parse_flag(raw: &str) -> Result<bool, PkgError> {
    match raw {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(PkgError::InvalidFormat),
    }
}

fn parse_quota(raw: &str) -> Result<QuotaDecl, PkgError> {
    let [mem, disk, files, cpu] = split_exact::<4>(raw, '|')?;
    Ok(QuotaDecl {
        max_memory_kib: mem.parse::<u64>().map_err(|_| PkgError::InvalidFormat)?,
        max_disk_kib: disk.parse::<u64>().map_err(|_| PkgError::InvalidFormat)?,
        max_open_files: files.parse::<u32>().map_err(|_| PkgError::InvalidFormat)?,
        max_cpu_pct: cpu.parse::<u8>().map_err(|_| PkgError::InvalidFormat)?,
    })
}

fn parse_control(raw: &str) -> Result<UiControlDecl, PkgError> {
    let [id, a11y, role, sc] = split_exact::<4>(raw, '|')?;
    let shortcut = if sc.is_empty() {
        None
    } else {
        Some(unesc(sc)?)
    };
    Ok(UiControlDecl {
        id: unesc(id)?,
        a11y_label: unesc(a11y)?,
        role: unesc(role)?,
        shortcut,
    })
}

fn parse_action(raw: &str) -> Result<ActionDecl, PkgError> {
    let [id, ver, effect, human, depr, rem, params_csv] = split_exact::<7>(raw, '|')?;
    let mut params = Vec::new();
    if !params_csv.is_empty() {
        for item in params_csv.split(',') {
            let [name, ptype, req] = split_exact::<3>(item, ':')?;
            params.push(ActionParamDecl {
                name: unesc(name)?,
                param_type: unesc(ptype)?,
                required: parse_flag(req)?,
            });
        }
    }
    Ok(ActionDecl {
        id: unesc(id)?,
        schema_version: ver.parse::<u32>().map_err(|_| PkgError::InvalidFormat)?,
        params,
        effect_class: EffectClass::parse(effect).ok_or(PkgError::InvalidFormat)?,
        human_only: parse_flag(human)?,
        deprecated: parse_flag(depr)?,
        removed_in: if rem.is_empty() {
            None
        } else {
            Some(unesc(rem)?)
        },
    })
}

fn parse_data_schema(raw: &str) -> Result<DataSchemaDecl, PkgError> {
    let [id, ver, fields_csv] = split_exact::<3>(raw, '|')?;
    let mut fields = Vec::new();
    if !fields_csv.is_empty() {
        for item in fields_csv.split(',') {
            let [name, ftype, req, def] = split_exact::<4>(item, ':')?;
            let default_value = if def.is_empty() {
                None
            } else if let Some(rest) = def.strip_prefix('=') {
                Some(unesc(rest)?)
            } else {
                return Err(PkgError::InvalidFormat);
            };
            fields.push(SchemaFieldDecl {
                name: unesc(name)?,
                field_type: unesc(ftype)?,
                required: parse_flag(req)?,
                default_value,
            });
        }
    }
    Ok(DataSchemaDecl {
        id: unesc(id)?,
        version: ver.parse::<u32>().map_err(|_| PkgError::InvalidFormat)?,
        fields,
    })
}

fn parse_format(raw: &str) -> Result<FormatDecl, PkgError> {
    let [id, media, ver, imp, exp, lossless] = split_exact::<6>(raw, '|')?;
    Ok(FormatDecl {
        id: unesc(id)?,
        media_type: unesc(media)?,
        version: ver.parse::<u32>().map_err(|_| PkgError::InvalidFormat)?,
        can_import: parse_flag(imp)?,
        can_export: parse_flag(exp)?,
        lossless: parse_flag(lossless)?,
    })
}

fn parse_dep(raw: &str) -> Result<DependencySpec, PkgError> {
    let [name, min_v, max_v] = split_exact::<3>(raw, '|')?;
    Ok(DependencySpec {
        name: unesc(name)?,
        min_version: unesc(min_v)?,
        max_version: if max_v.is_empty() {
            None
        } else {
            Some(unesc(max_v)?)
        },
    })
}

fn parse_perm(raw: &str) -> Result<RequestedPermission, PkgError> {
    let [res, mask, reason] = split_exact::<3>(raw, '|')?;
    Ok(RequestedPermission {
        resource: unesc(res)?,
        action_mask: unesc(mask)?,
        reason: unesc(reason)?,
    })
}

fn parse_data_path(raw: &str) -> Result<DataPathDecl, PkgError> {
    let [path, class, desc] = split_exact::<3>(raw, '|')?;
    Ok(DataPathDecl {
        path: unesc(path)?,
        class: DataClass::parse(class).ok_or(PkgError::InvalidFormat)?,
        description: unesc(desc)?,
    })
}

fn parse_component(raw: &str) -> Result<ComponentDecl, PkgError> {
    let [id, ver, iface] = split_exact::<3>(raw, '|')?;
    Ok(ComponentDecl {
        id: unesc(id)?,
        version: unesc(ver)?,
        interface: unesc(iface)?,
    })
}

fn parse_fixture(raw: &str) -> Result<ConformanceFixtureDecl, PkgError> {
    let [id, target, input, expected] = split_exact::<4>(raw, '|')?;
    Ok(ConformanceFixtureDecl {
        id: unesc(id)?,
        target_action: unesc(target)?,
        input_spec: unesc(input)?,
        expected_outcome: unesc(expected)?,
    })
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '|' => out.push_str("%7C"),
            ',' => out.push_str("%2C"),
            ':' => out.push_str("%3A"),
            '=' => out.push_str("%3D"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            _ => out.push(ch),
        }
    }
    out
}

fn unesc(s: &str) -> Result<String, PkgError> {
    let bytes = s.as_bytes();
    let mut raw = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PkgError::InvalidFormat);
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            raw.push((hi << 4) | lo);
            i += 3;
        } else {
            raw.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(raw).map_err(|_| PkgError::InvalidFormat)
}

fn hex_nibble(b: u8) -> Result<u8, PkgError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(PkgError::InvalidFormat),
    }
}
