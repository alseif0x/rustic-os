// SPDX-License-Identifier: Apache-2.0
//! Strict fail-closed validator for [`ApplicationDna`] (`rustic-app-dna-v1`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use crate::dna::{
    APP_DNA_SCHEMA_VERSION, ApplicationDna, DataClass, MAX_DNA_ITEMS, MAX_DNA_TEXT_LEN,
};
use crate::error::PkgError;
use crate::format::{validate_pkg_name, validate_pkg_path, validate_pkg_version};

const ALLOWED_ARCHS: [&str; 5] = ["x86_64", "aarch64", "riscv64", "wasm32", "noarch"];
const ALLOWED_PARAM_TYPES: [&str; 6] = ["str", "u64", "i64", "bool", "bytes", "str_list"];
const POSITIVE_ACTION_TOKENS: [&str; 9] = [
    "read",
    "write",
    "create",
    "delete",
    "exec",
    "snapshot",
    "rollback",
    "admin",
    "audit_read",
];
const EXCLUSIVE_ACTION_TOKENS: [&str; 2] = ["deny", "exclusive"];
const FORBIDDEN_COARSE_TOKENS: [&str; 6] = ["*", "all", "total", "low", "medium", "high"];

/// Detailed fail-closed diagnostic error returned by [`validate_dna`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnaValidationError {
    UnsupportedSchemaVersion(String),
    InvalidIdentity(&'static str),
    InvalidArch(String),
    InvalidAbiWindow {
        abi_min: u32,
        abi_max: u32,
    },
    TooManyItems(&'static str),
    DuplicateId {
        kind: &'static str,
        id: String,
    },
    BlankAccessibilityLabel(String),
    InvalidField {
        context: &'static str,
        detail: String,
    },
    InvalidDependency {
        name: String,
        detail: &'static str,
    },
    ConflictingPermission {
        resource: String,
        detail: &'static str,
    },
    ForbiddenPermissionScope {
        resource: String,
        detail: &'static str,
    },
    InvalidQuota(&'static str),
    InvalidPath(String),
    OverlappingDataPaths {
        user_path: String,
        other_path: String,
    },
}

impl From<DnaValidationError> for PkgError {
    fn from(_err: DnaValidationError) -> Self {
        Self::InvalidDna
    }
}

impl fmt::Display for DnaValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(v) => write!(f, "unsupported DNA schema version: {v}"),
            Self::InvalidIdentity(field) => write!(f, "invalid DNA identity field: {field}"),
            Self::InvalidArch(arch) => write!(f, "unsupported target architecture: {arch}"),
            Self::InvalidAbiWindow { abi_min, abi_max } => {
                write!(
                    f,
                    "invalid ABI window: abi_min={abi_min} > abi_max={abi_max}"
                )
            }
            Self::TooManyItems(section) => write!(f, "DNA section exceeds item limit: {section}"),
            Self::DuplicateId { kind, id } => write!(f, "duplicate {kind} id: {id}"),
            Self::BlankAccessibilityLabel(id) => {
                write!(
                    f,
                    "UI control '{id}' has missing or blank accessibility label"
                )
            }
            Self::InvalidField { context, detail } => write!(f, "invalid {context}: {detail}"),
            Self::InvalidDependency { name, detail } => {
                write!(f, "invalid dependency '{name}': {detail}")
            }
            Self::ConflictingPermission { resource, detail } => {
                write!(f, "conflicting permission for '{resource}': {detail}")
            }
            Self::ForbiddenPermissionScope { resource, detail } => {
                write!(f, "forbidden permission scope '{resource}': {detail}")
            }
            Self::InvalidQuota(detail) => write!(f, "invalid quota declaration: {detail}"),
            Self::InvalidPath(path) => write!(f, "invalid or forbidden DNA path: {path}"),
            Self::OverlappingDataPaths {
                user_path,
                other_path,
            } => write!(
                f,
                "UserData path '{user_path}' overlaps non-UserData path '{other_path}'"
            ),
        }
    }
}

impl core::error::Error for DnaValidationError {}

/// Returns `true` if `path` resides inside a user-data reserved tree (`/home` or `/var/data`).
pub fn is_user_data_reserved_path(path: &str) -> bool {
    path == "/home"
        || path.starts_with("/home/")
        || path == "/var/data"
        || path.starts_with("/var/data/")
}

fn is_forbidden_sensitive_path(path: &str) -> bool {
    path == "/vault"
        || path.starts_with("/vault/")
        || path == "/etc/shadow"
        || path == "/etc/agents/policy"
        || path.starts_with("/etc/agents/policy/")
}

fn is_system_reserved_path(path: &str) -> bool {
    matches!(
        path,
        "/bin" | "/usr" | "/lib" | "/boot" | "/etc/pkg" | "/var/pkg"
    ) || path.starts_with("/bin/")
        || path.starts_with("/usr/")
        || path.starts_with("/lib/")
        || path.starts_with("/boot/")
        || path.starts_with("/etc/pkg/")
        || path.starts_with("/var/pkg/")
}

fn paths_overlap(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let a_prefix = b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'));
    let b_prefix = a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'));
    a_prefix || b_prefix
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && !s.starts_with('.')
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

fn is_valid_text(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_DNA_TEXT_LEN && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Deterministic numeric-aware semver comparison (`1.10.0 > 1.2.0`, with lexical tie-breaker).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (a_main, a_pre) = a.split_once('-').unwrap_or((a, ""));
    let (b_main, b_pre) = b.split_once('-').unwrap_or((b, ""));
    let mut a_parts = a_main.split('.');
    let mut b_parts = b_main.split('.');
    loop {
        match (a_parts.next(), b_parts.next()) {
            (None, None) => break,
            (pa, pb) => {
                let sa = pa.unwrap_or("0");
                let sb = pb.unwrap_or("0");
                let ord = match (sa.parse::<u64>(), sb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    _ => sa.cmp(sb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
    match (a_pre.is_empty(), b_pre.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => a_pre.cmp(b_pre),
    }
}

/// Parses and validates a permission `action_mask` string (e.g. `"read|write"` or `"deny"`).
///
/// Returns `(is_deny_or_exclusive, sorted_unique_tokens)`.
pub fn parse_permission_tokens(
    resource: &str,
    mask: &str,
) -> Result<(bool, BTreeSet<String>), DnaValidationError> {
    let trimmed = mask.trim();
    if trimmed.is_empty() {
        return Err(DnaValidationError::ConflictingPermission {
            resource: String::from(resource),
            detail: "empty action_mask",
        });
    }
    let mut has_positive = false;
    let mut has_exclusive = false;
    let mut tokens = BTreeSet::new();

    for raw in trimmed.split(['|', ',']) {
        let tok = raw.trim().to_ascii_lowercase();
        if tok.is_empty() {
            return Err(DnaValidationError::ConflictingPermission {
                resource: String::from(resource),
                detail: "empty token in action_mask",
            });
        }
        if FORBIDDEN_COARSE_TOKENS.contains(&tok.as_str()) {
            return Err(DnaValidationError::ForbiddenPermissionScope {
                resource: String::from(resource),
                detail: "wildcard or coarse ADR-0002 tier forbidden",
            });
        }
        if EXCLUSIVE_ACTION_TOKENS.contains(&tok.as_str()) {
            has_exclusive = true;
            tokens.insert(tok);
        } else if POSITIVE_ACTION_TOKENS.contains(&tok.as_str()) {
            has_positive = true;
            tokens.insert(tok);
        } else {
            return Err(DnaValidationError::ConflictingPermission {
                resource: String::from(resource),
                detail: "unknown action token",
            });
        }
    }

    if has_positive && has_exclusive {
        return Err(DnaValidationError::ConflictingPermission {
            resource: String::from(resource),
            detail: "cannot combine deny/exclusive with grant tokens",
        });
    }
    Ok((has_exclusive, tokens))
}

/// Strictly validates an [`ApplicationDna`] descriptor (fail-closed).
pub fn validate_dna(dna: &ApplicationDna) -> Result<(), DnaValidationError> {
    validate_identity(dna)?;
    validate_controls_and_actions(dna)?;
    validate_schemas_formats_deps(dna)?;
    validate_permissions(dna)?;
    validate_quotas_and_paths(dna)?;
    validate_components_and_fixtures(dna)?;
    Ok(())
}

fn validate_identity(dna: &ApplicationDna) -> Result<(), DnaValidationError> {
    if dna.schema_version != APP_DNA_SCHEMA_VERSION {
        return Err(DnaValidationError::UnsupportedSchemaVersion(
            dna.schema_version.clone(),
        ));
    }
    validate_pkg_name(&dna.id).map_err(|_| DnaValidationError::InvalidIdentity("id"))?;
    validate_pkg_version(&dna.version)
        .map_err(|_| DnaValidationError::InvalidIdentity("version"))?;
    if !ALLOWED_ARCHS.contains(&dna.arch.as_str()) {
        return Err(DnaValidationError::InvalidArch(dna.arch.clone()));
    }
    if dna.abi_min == 0 || dna.abi_min > dna.abi_max {
        return Err(DnaValidationError::InvalidAbiWindow {
            abi_min: dna.abi_min,
            abi_max: dna.abi_max,
        });
    }
    if !is_valid_ident(&dna.publisher_id) {
        return Err(DnaValidationError::InvalidIdentity("publisher_id"));
    }
    if !is_valid_text(&dna.provenance) {
        return Err(DnaValidationError::InvalidIdentity("provenance"));
    }
    Ok(())
}

fn validate_controls_and_actions(dna: &ApplicationDna) -> Result<(), DnaValidationError> {
    if dna.ui_controls.len() > MAX_DNA_ITEMS {
        return Err(DnaValidationError::TooManyItems("ui_controls"));
    }
    let mut control_ids = BTreeSet::new();
    for ctrl in &dna.ui_controls {
        if !is_valid_ident(&ctrl.id) {
            return Err(DnaValidationError::InvalidField {
                context: "ui_control.id",
                detail: ctrl.id.clone(),
            });
        }
        if !control_ids.insert(ctrl.id.as_str()) {
            return Err(DnaValidationError::DuplicateId {
                kind: "ui_control",
                id: ctrl.id.clone(),
            });
        }
        if !is_valid_text(&ctrl.a11y_label) {
            return Err(DnaValidationError::BlankAccessibilityLabel(ctrl.id.clone()));
        }
        if !is_valid_ident(&ctrl.role) {
            return Err(DnaValidationError::InvalidField {
                context: "ui_control.role",
                detail: ctrl.role.clone(),
            });
        }
        if let Some(ref sc) = ctrl.shortcut
            && !is_valid_text(sc)
        {
            return Err(DnaValidationError::InvalidField {
                context: "ui_control.shortcut",
                detail: sc.clone(),
            });
        }
    }

    if dna.actions.len() > MAX_DNA_ITEMS {
        return Err(DnaValidationError::TooManyItems("actions"));
    }
    let mut action_ids = BTreeSet::new();
    for act in &dna.actions {
        if !is_valid_ident(&act.id) {
            return Err(DnaValidationError::InvalidField {
                context: "action.id",
                detail: act.id.clone(),
            });
        }
        if !action_ids.insert(act.id.as_str()) {
            return Err(DnaValidationError::DuplicateId {
                kind: "action",
                id: act.id.clone(),
            });
        }
        if act.schema_version == 0 {
            return Err(DnaValidationError::InvalidField {
                context: "action.schema_version",
                detail: act.id.clone(),
            });
        }
        if let Some(ref rem) = act.removed_in {
            validate_pkg_version(rem).map_err(|_| DnaValidationError::InvalidField {
                context: "action.removed_in",
                detail: rem.clone(),
            })?;
        }
        let mut param_names = BTreeSet::new();
        for param in &act.params {
            if !is_valid_ident(&param.name)
                || !ALLOWED_PARAM_TYPES.contains(&param.param_type.as_str())
            {
                return Err(DnaValidationError::InvalidField {
                    context: "action.param",
                    detail: param.name.clone(),
                });
            }
            if !param_names.insert(param.name.as_str()) {
                return Err(DnaValidationError::DuplicateId {
                    kind: "action_param",
                    id: param.name.clone(),
                });
            }
        }
    }
    Ok(())
}

fn validate_schemas_formats_deps(dna: &ApplicationDna) -> Result<(), DnaValidationError> {
    if dna.data_schemas.len() > MAX_DNA_ITEMS {
        return Err(DnaValidationError::TooManyItems("data_schemas"));
    }
    let mut schema_ids = BTreeSet::new();
    for schema in &dna.data_schemas {
        if !is_valid_ident(&schema.id) || schema.version == 0 || schema.fields.is_empty() {
            return Err(DnaValidationError::InvalidField {
                context: "data_schema",
                detail: schema.id.clone(),
            });
        }
        if !schema_ids.insert(schema.id.as_str()) {
            return Err(DnaValidationError::DuplicateId {
                kind: "data_schema",
                id: schema.id.clone(),
            });
        }
        let mut field_names = BTreeSet::new();
        for field in &schema.fields {
            if !is_valid_ident(&field.name)
                || !ALLOWED_PARAM_TYPES.contains(&field.field_type.as_str())
            {
                return Err(DnaValidationError::InvalidField {
                    context: "data_schema.field",
                    detail: field.name.clone(),
                });
            }
            if !field_names.insert(field.name.as_str()) {
                return Err(DnaValidationError::DuplicateId {
                    kind: "schema_field",
                    id: field.name.clone(),
                });
            }
        }
    }

    if dna.formats.len() > MAX_DNA_ITEMS {
        return Err(DnaValidationError::TooManyItems("formats"));
    }
    let mut format_ids = BTreeSet::new();
    for fmt in &dna.formats {
        if !is_valid_ident(&fmt.id) || fmt.version == 0 || !is_valid_text(&fmt.media_type) {
            return Err(DnaValidationError::InvalidField {
                context: "format",
                detail: fmt.id.clone(),
            });
        }
        if !fmt.can_import && !fmt.can_export {
            return Err(DnaValidationError::InvalidField {
                context: "format.direction",
                detail: fmt.id.clone(),
            });
        }
        if !format_ids.insert(fmt.id.as_str()) {
            return Err(DnaValidationError::DuplicateId {
                kind: "format",
                id: fmt.id.clone(),
            });
        }
    }

    if dna.dependencies.len() > MAX_DNA_ITEMS {
        return Err(DnaValidationError::TooManyItems("dependencies"));
    }
    let mut dep_names = BTreeSet::new();
    for dep in &dna.dependencies {
        if validate_pkg_name(&dep.name).is_err() {
            return Err(DnaValidationError::InvalidDependency {
                name: dep.name.clone(),
                detail: "invalid dependency package name",
            });
        }
        if dep.name == dna.id {
            return Err(DnaValidationError::InvalidDependency {
                name: dep.name.clone(),
                detail: "self-dependency is forbidden",
            });
        }
        if !dep_names.insert(dep.name.as_str()) {
            return Err(DnaValidationError::DuplicateId {
                kind: "dependency",
                id: dep.name.clone(),
            });
        }
        if validate_pkg_version(&dep.min_version).is_err() {
            return Err(DnaValidationError::InvalidDependency {
                name: dep.name.clone(),
                detail: "invalid min_version",
            });
        }
        if let Some(ref max_v) = dep.max_version {
            if validate_pkg_version(max_v).is_err() {
                return Err(DnaValidationError::InvalidDependency {
                    name: dep.name.clone(),
                    detail: "invalid max_version",
                });
            }
            if compare_versions(&dep.min_version, max_v) == Ordering::Greater {
                return Err(DnaValidationError::InvalidDependency {
                    name: dep.name.clone(),
                    detail: "min_version exceeds max_version",
                });
            }
        }
    }
    Ok(())
}

fn validate_permissions(dna: &ApplicationDna) -> Result<(), DnaValidationError> {
    if dna.requested_permissions.len() > MAX_DNA_ITEMS {
        return Err(DnaValidationError::TooManyItems("requested_permissions"));
    }
    let mut seen: BTreeMap<&str, (bool, BTreeSet<String>)> = BTreeMap::new();
    for perm in &dna.requested_permissions {
        let res = perm.resource.trim();
        if res.is_empty() || res != perm.resource || res.contains('*') || res == "/" {
            return Err(DnaValidationError::ForbiddenPermissionScope {
                resource: perm.resource.clone(),
                detail: "wildcard or root permission scope is forbidden",
            });
        }
        if res.starts_with('/') {
            if validate_pkg_path(res).is_err() {
                return Err(DnaValidationError::InvalidPath(perm.resource.clone()));
            }
            if is_forbidden_sensitive_path(res) {
                return Err(DnaValidationError::ForbiddenPermissionScope {
                    resource: perm.resource.clone(),
                    detail: "vault and sensitive system secrets cannot be requested in DNA",
                });
            }
        } else if !is_valid_ident(res) {
            return Err(DnaValidationError::ForbiddenPermissionScope {
                resource: perm.resource.clone(),
                detail: "invalid service resource identifier",
            });
        }
        if !is_valid_text(&perm.reason) {
            return Err(DnaValidationError::InvalidField {
                context: "requested_permission.reason",
                detail: perm.resource.clone(),
            });
        }
        let parsed = parse_permission_tokens(res, &perm.action_mask)?;
        if let Some((prev_excl, _)) = seen.get(res) {
            let detail = if *prev_excl != parsed.0 {
                "resource declared both denied/exclusive and granted"
            } else {
                "duplicate permission declaration for same resource"
            };
            return Err(DnaValidationError::ConflictingPermission {
                resource: perm.resource.clone(),
                detail,
            });
        }
        seen.insert(res, parsed);
    }
    Ok(())
}

fn validate_quotas_and_paths(dna: &ApplicationDna) -> Result<(), DnaValidationError> {
    if dna.quotas.max_memory_kib == 0 {
        return Err(DnaValidationError::InvalidQuota(
            "max_memory_kib must be > 0",
        ));
    }
    if dna.quotas.max_disk_kib == 0 {
        return Err(DnaValidationError::InvalidQuota("max_disk_kib must be > 0"));
    }
    if dna.quotas.max_open_files == 0 {
        return Err(DnaValidationError::InvalidQuota(
            "max_open_files must be > 0",
        ));
    }
    if dna.quotas.max_cpu_pct == 0 || dna.quotas.max_cpu_pct > 100 {
        return Err(DnaValidationError::InvalidQuota(
            "max_cpu_pct must be within 1..=100",
        ));
    }

    if dna.data_paths.len() > MAX_DNA_ITEMS {
        return Err(DnaValidationError::TooManyItems("data_paths"));
    }
    let mut seen_paths = BTreeSet::new();
    let mut user_paths: Vec<&str> = Vec::new();
    let mut non_user_paths: Vec<&str> = Vec::new();

    for decl in &dna.data_paths {
        if validate_pkg_path(&decl.path).is_err() {
            return Err(DnaValidationError::InvalidPath(decl.path.clone()));
        }
        if is_forbidden_sensitive_path(&decl.path) {
            return Err(DnaValidationError::InvalidPath(decl.path.clone()));
        }
        if !seen_paths.insert(decl.path.as_str()) {
            return Err(DnaValidationError::DuplicateId {
                kind: "data_path",
                id: decl.path.clone(),
            });
        }
        if !is_valid_text(&decl.description) {
            return Err(DnaValidationError::InvalidField {
                context: "data_path.description",
                detail: decl.path.clone(),
            });
        }
        match decl.class {
            DataClass::PackageOwned => {
                if is_user_data_reserved_path(&decl.path) {
                    return Err(DnaValidationError::InvalidPath(decl.path.clone()));
                }
                non_user_paths.push(&decl.path);
            }
            DataClass::Cache => {
                if is_user_data_reserved_path(&decl.path) {
                    return Err(DnaValidationError::InvalidPath(decl.path.clone()));
                }
                non_user_paths.push(&decl.path);
            }
            DataClass::UserData => {
                if is_system_reserved_path(&decl.path) {
                    return Err(DnaValidationError::InvalidPath(decl.path.clone()));
                }
                user_paths.push(&decl.path);
            }
        }
    }

    for user_path in &user_paths {
        for other_path in &non_user_paths {
            if paths_overlap(user_path, other_path) {
                return Err(DnaValidationError::OverlappingDataPaths {
                    user_path: String::from(*user_path),
                    other_path: String::from(*other_path),
                });
            }
        }
    }
    Ok(())
}

fn validate_components_and_fixtures(dna: &ApplicationDna) -> Result<(), DnaValidationError> {
    if dna.components.len() > MAX_DNA_ITEMS {
        return Err(DnaValidationError::TooManyItems("components"));
    }
    let mut comp_ids = BTreeSet::new();
    for comp in &dna.components {
        if !is_valid_ident(&comp.id)
            || validate_pkg_version(&comp.version).is_err()
            || !is_valid_ident(&comp.interface)
        {
            return Err(DnaValidationError::InvalidField {
                context: "component",
                detail: comp.id.clone(),
            });
        }
        if !comp_ids.insert(comp.id.as_str()) {
            return Err(DnaValidationError::DuplicateId {
                kind: "component",
                id: comp.id.clone(),
            });
        }
    }

    if dna.conformance_fixtures.len() > MAX_DNA_ITEMS {
        return Err(DnaValidationError::TooManyItems("conformance_fixtures"));
    }
    let action_ids: BTreeSet<&str> = dna.actions.iter().map(|a| a.id.as_str()).collect();
    let mut fix_ids = BTreeSet::new();
    for fix in &dna.conformance_fixtures {
        if !is_valid_ident(&fix.id)
            || !is_valid_text(&fix.input_spec)
            || !is_valid_text(&fix.expected_outcome)
        {
            return Err(DnaValidationError::InvalidField {
                context: "conformance_fixture",
                detail: fix.id.clone(),
            });
        }
        if !fix_ids.insert(fix.id.as_str()) {
            return Err(DnaValidationError::DuplicateId {
                kind: "conformance_fixture",
                id: fix.id.clone(),
            });
        }
        if !action_ids.contains(fix.target_action.as_str()) {
            return Err(DnaValidationError::InvalidField {
                context: "conformance_fixture.target_action",
                detail: fix.target_action.clone(),
            });
        }
    }
    Ok(())
}
