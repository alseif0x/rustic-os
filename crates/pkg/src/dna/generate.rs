// SPDX-License-Identifier: Apache-2.0
//! Deterministic artifact generators derived solely from [`ApplicationDna`].
//!
//! Every generator sorts collections canonically by stable ID so repeated runs produce
//! byte-identical outputs (`run1 == run2`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::dna::{
    ActionDecl, ApplicationDna, ConformanceFixtureDecl, DataPathDecl, DataSchemaDecl, FormatDecl,
    RequestedPermission, UiControlDecl, parse_permission_tokens,
};

/// Compatibility classification produced by [`generate_upgrade_report`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpgradeCompatibility {
    /// Fully backward compatible (no removed actions, no breaking schema/format drops).
    Compatible,
    /// Compatible once user documents or formats are migrated.
    CompatibleWithMigration,
    /// Breaking contract change (removed actions, narrowed ABI, or incompatible schemas/formats).
    Breaking,
}

impl UpgradeCompatibility {
    /// Canonical lowercase label for serialization and RBus payloads.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compatible => "compatible",
            Self::CompatibleWithMigration => "compatible_with_migration",
            Self::Breaking => "breaking",
        }
    }
}

/// Structured diff report comparing an installed [`ApplicationDna`] against a candidate upgrade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeReport {
    pub package_id: String,
    pub from_version: String,
    pub to_version: String,
    pub added_actions: Vec<String>,
    pub removed_actions: Vec<String>,
    pub changed_actions: Vec<String>,
    pub permissions_expanded: Vec<String>,
    pub permissions_narrowed: Vec<String>,
    pub schema_changes: Vec<String>,
    pub format_changes: Vec<String>,
    pub abi_changed: bool,
    pub compatibility: UpgradeCompatibility,
}

impl UpgradeReport {
    /// Renders this upgrade report into deterministic UTF-8 text.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# Upgrade Report: {} ({} -> {})",
            self.package_id, self.from_version, self.to_version
        );
        let _ = writeln!(out, "compatibility: {}", self.compatibility.as_str());
        let _ = writeln!(out, "abi_changed: {}", self.abi_changed);
        render_list(&mut out, "added_actions", &self.added_actions);
        render_list(&mut out, "removed_actions", &self.removed_actions);
        render_list(&mut out, "changed_actions", &self.changed_actions);
        render_list(&mut out, "permissions_expanded", &self.permissions_expanded);
        render_list(&mut out, "permissions_narrowed", &self.permissions_narrowed);
        render_list(&mut out, "schema_changes", &self.schema_changes);
        render_list(&mut out, "format_changes", &self.format_changes);
        out
    }
}

fn render_list(out: &mut String, heading: &str, items: &[String]) {
    let _ = writeln!(out, "## {heading}");
    if items.is_empty() {
        out.push_str("- (none)\n");
        return;
    }
    for item in items {
        let _ = writeln!(out, "- {item}");
    }
}

/// Generates deterministic Markdown user help directly from `dna`.
pub fn generate_user_help(dna: &ApplicationDna) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# {} v{}", dna.id, dna.version);
    let _ = writeln!(
        out,
        "Schema: {} | Arch: {} | ABI: {}..={} | Channel: {} | Publisher: {} | Update Policy: {}",
        dna.schema_version,
        dna.arch,
        dna.abi_min,
        dna.abi_max,
        dna.channel.as_str(),
        dna.publisher_id,
        dna.update_policy.as_str()
    );
    let _ = writeln!(out, "Provenance: {}\n", dna.provenance);

    out.push_str("## UI Controls\n");
    let mut controls: Vec<&UiControlDecl> = dna.ui_controls.iter().collect();
    controls.sort_by(|a, b| a.id.cmp(&b.id));
    for c in controls {
        let sc = c.shortcut.as_deref().unwrap_or("none");
        let _ = writeln!(
            out,
            "- `{}` [{}]: {} (shortcut: {})",
            c.id, c.role, c.a11y_label, sc
        );
    }

    out.push_str("\n## Actions\n");
    let mut actions: Vec<&ActionDecl> = dna.actions.iter().collect();
    actions.sort_by(|a, b| a.id.cmp(&b.id));
    for a in actions {
        let mut params = String::new();
        for (idx, p) in a.params.iter().enumerate() {
            if idx > 0 {
                params.push_str(", ");
            }
            let req = if p.required { "required" } else { "optional" };
            let _ = write!(params, "{}: {} ({})", p.name, p.param_type, req);
        }
        let status = if let Some(ref rem) = a.removed_in {
            format!("deprecated; removed_in={rem}")
        } else if a.deprecated {
            String::from("deprecated")
        } else {
            String::from("active")
        };
        let _ = writeln!(
            out,
            "- `{}` v{} [effect={}, human_only={}, status={}]({})",
            a.id,
            a.schema_version,
            a.effect_class.as_str(),
            a.human_only,
            status,
            params
        );
    }

    out.push_str("\n## Supported Formats\n");
    let mut formats: Vec<&FormatDecl> = dna.formats.iter().collect();
    formats.sort_by(|a, b| a.id.cmp(&b.id));
    for f in formats {
        let _ = writeln!(
            out,
            "- `{}` v{} ({}, import={}, export={}, lossless={})",
            f.id, f.version, f.media_type, f.can_import, f.can_export, f.lossless
        );
    }

    out.push_str("\n## Requested Permissions (Advisory Metadata Only — Zero Runtime Authority)\n");
    let mut perms: Vec<&RequestedPermission> = dna.requested_permissions.iter().collect();
    perms.sort_by(|a, b| a.resource.cmp(&b.resource));
    for p in perms {
        let _ = writeln!(out, "- `{}` [{}]: {}", p.resource, p.action_mask, p.reason);
    }

    out.push_str("\n## Data Ownership & Quotas\n");
    let _ = writeln!(
        out,
        "- Quotas: mem={} KiB, disk={} KiB, open_files={}, cpu={}%",
        dna.quotas.max_memory_kib,
        dna.quotas.max_disk_kib,
        dna.quotas.max_open_files,
        dna.quotas.max_cpu_pct
    );
    let mut paths: Vec<&DataPathDecl> = dna.data_paths.iter().collect();
    paths.sort_by(|a, b| a.path.cmp(&b.path));
    for dp in paths {
        let _ = writeln!(
            out,
            "- `{}` [{}]: {}",
            dp.path,
            dp.class.as_str(),
            dp.description
        );
    }
    out
}

/// Generates a deterministic canonical JSON action/UI discovery manifest from `dna`.
///
/// Discovery is strictly read-only metadata (`"authority_granted": false`).
pub fn generate_action_discovery(dna: &ApplicationDna) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(
        out,
        "  \"schema_version\": \"{}\",",
        json_esc(&dna.schema_version)
    );
    let _ = writeln!(out, "  \"package_id\": \"{}\",", json_esc(&dna.id));
    let _ = writeln!(out, "  \"version\": \"{}\",", json_esc(&dna.version));
    let _ = writeln!(out, "  \"arch\": \"{}\",", json_esc(&dna.arch));
    let _ = writeln!(out, "  \"abi_min\": {},", dna.abi_min);
    let _ = writeln!(out, "  \"abi_max\": {},", dna.abi_max);
    out.push_str("  \"authority_granted\": false,\n");

    let mut actions: Vec<&ActionDecl> = dna.actions.iter().collect();
    actions.sort_by(|a, b| a.id.cmp(&b.id));
    out.push_str("  \"actions\": [\n");
    for (idx, a) in actions.iter().enumerate() {
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"id\": \"{}\",", json_esc(&a.id));
        let _ = writeln!(out, "      \"schema_version\": {},", a.schema_version);
        let _ = writeln!(
            out,
            "      \"effect_class\": \"{}\",",
            a.effect_class.as_str()
        );
        let _ = writeln!(out, "      \"human_only\": {},", a.human_only);
        let _ = writeln!(out, "      \"deprecated\": {},", a.deprecated);
        match &a.removed_in {
            Some(rem) => {
                let _ = writeln!(out, "      \"removed_in\": \"{}\",", json_esc(rem));
            }
            None => out.push_str("      \"removed_in\": null,\n"),
        }
        out.push_str("      \"params\": [");
        for (pidx, p) in a.params.iter().enumerate() {
            if pidx > 0 {
                out.push_str(", ");
            }
            let _ = write!(
                out,
                "{{\"name\": \"{}\", \"type\": \"{}\", \"required\": {}}}",
                json_esc(&p.name),
                json_esc(&p.param_type),
                p.required
            );
        }
        out.push_str("]\n");
        out.push_str(if idx + 1 < actions.len() {
            "    },\n"
        } else {
            "    }\n"
        });
    }
    out.push_str("  ],\n");

    let mut controls: Vec<&UiControlDecl> = dna.ui_controls.iter().collect();
    controls.sort_by(|a, b| a.id.cmp(&b.id));
    out.push_str("  \"ui_controls\": [\n");
    for (idx, c) in controls.iter().enumerate() {
        let sc = match &c.shortcut {
            Some(s) => format!("\"{}\"", json_esc(s)),
            None => String::from("null"),
        };
        let _ = write!(
            out,
            "    {{\"id\": \"{}\", \"a11y_label\": \"{}\", \"role\": \"{}\", \"shortcut\": {}}}",
            json_esc(&c.id),
            json_esc(&c.a11y_label),
            json_esc(&c.role),
            sc
        );
        out.push_str(if idx + 1 < controls.len() {
            ",\n"
        } else {
            "\n"
        });
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Generates a deterministic regression & conformance test specification from `dna`.
pub fn generate_regression_tests(dna: &ApplicationDna) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Conformance & Regression Matrix: {} v{}",
        dna.id, dna.version
    );
    let _ = writeln!(out, "schema_version={}", dna.schema_version);

    let mut controls: Vec<&UiControlDecl> = dna.ui_controls.iter().collect();
    controls.sort_by(|a, b| a.id.cmp(&b.id));
    for c in controls {
        let _ = writeln!(
            out,
            "case=a11y:{}|role={}|label_non_empty=true|label={}",
            c.id, c.role, c.a11y_label
        );
    }

    let mut actions: Vec<&ActionDecl> = dna.actions.iter().collect();
    actions.sort_by(|a, b| a.id.cmp(&b.id));
    for a in actions {
        let _ = writeln!(
            out,
            "case=action:{}|v={}|effect={}|human_only={}|enforce_live_grant=true|reject_after_revoke=true",
            a.id,
            a.schema_version,
            a.effect_class.as_str(),
            a.human_only
        );
    }

    let mut paths: Vec<&DataPathDecl> = dna.data_paths.iter().collect();
    paths.sort_by(|a, b| a.path.cmp(&b.path));
    for dp in paths {
        let preserve = matches!(dp.class, crate::dna::DataClass::UserData);
        let _ = writeln!(
            out,
            "case=data_path:{}|class={}|preserve_on_remove={}",
            dp.path,
            dp.class.as_str(),
            preserve
        );
    }

    let mut fixtures: Vec<&ConformanceFixtureDecl> = dna.conformance_fixtures.iter().collect();
    fixtures.sort_by(|a, b| a.id.cmp(&b.id));
    for fx in fixtures {
        let _ = writeln!(
            out,
            "case=fixture:{}|action={}|input={}|expected={}",
            fx.id, fx.target_action, fx.input_spec, fx.expected_outcome
        );
    }
    out
}

/// Compares `old_dna` against `new_dna` and produces a deterministic [`UpgradeReport`].
pub fn generate_upgrade_report(
    old_dna: &ApplicationDna,
    new_dna: &ApplicationDna,
) -> UpgradeReport {
    let old_actions: BTreeMap<&str, &ActionDecl> =
        old_dna.actions.iter().map(|a| (a.id.as_str(), a)).collect();
    let new_actions: BTreeMap<&str, &ActionDecl> =
        new_dna.actions.iter().map(|a| (a.id.as_str(), a)).collect();

    let mut added_actions = Vec::new();
    let mut removed_actions = Vec::new();
    let mut changed_actions = Vec::new();

    for id in new_actions.keys() {
        if !old_actions.contains_key(id) {
            added_actions.push(String::from(*id));
        }
    }
    for (id, old_act) in &old_actions {
        match new_actions.get(id) {
            None => removed_actions.push(String::from(*id)),
            Some(new_act) if *old_act != *new_act => {
                changed_actions.push(format!(
                    "{id} (v{}->v{}, effect:{}->{})",
                    old_act.schema_version,
                    new_act.schema_version,
                    old_act.effect_class.as_str(),
                    new_act.effect_class.as_str()
                ));
            }
            Some(_) => {}
        }
    }

    let (permissions_expanded, permissions_narrowed) = diff_permissions(
        &old_dna.requested_permissions,
        &new_dna.requested_permissions,
    );
    let (schema_changes, schema_breaking, schema_migrates) =
        diff_schemas(&old_dna.data_schemas, &new_dna.data_schemas);
    let (format_changes, format_breaking) = diff_formats(&old_dna.formats, &new_dna.formats);

    let abi_changed = old_dna.abi_min != new_dna.abi_min || old_dna.abi_max != new_dna.abi_max;
    let abi_narrowed = new_dna.abi_min > old_dna.abi_min || new_dna.abi_max < old_dna.abi_max;

    let compatibility =
        if !removed_actions.is_empty() || schema_breaking || format_breaking || abi_narrowed {
            UpgradeCompatibility::Breaking
        } else if schema_migrates || !changed_actions.is_empty() || !format_changes.is_empty() {
            UpgradeCompatibility::CompatibleWithMigration
        } else {
            UpgradeCompatibility::Compatible
        };

    UpgradeReport {
        package_id: new_dna.id.clone(),
        from_version: old_dna.version.clone(),
        to_version: new_dna.version.clone(),
        added_actions,
        removed_actions,
        changed_actions,
        permissions_expanded,
        permissions_narrowed,
        schema_changes,
        format_changes,
        abi_changed,
        compatibility,
    }
}

fn parse_perm_map(perms: &[RequestedPermission]) -> BTreeMap<&str, BTreeSet<String>> {
    let mut map = BTreeMap::new();
    for p in perms {
        let tokens = parse_permission_tokens(&p.resource, &p.action_mask)
            .map(|(_, t)| t)
            .unwrap_or_default();
        map.insert(p.resource.as_str(), tokens);
    }
    map
}

fn diff_permissions(
    old_perms: &[RequestedPermission],
    new_perms: &[RequestedPermission],
) -> (Vec<String>, Vec<String>) {
    let old_map = parse_perm_map(old_perms);
    let new_map = parse_perm_map(new_perms);
    let mut expanded = Vec::new();
    let mut narrowed = Vec::new();

    let mut all_res: BTreeSet<&str> = BTreeSet::new();
    all_res.extend(old_map.keys().copied());
    all_res.extend(new_map.keys().copied());

    for res in all_res {
        let old_set = old_map.get(res);
        let new_set = new_map.get(res);
        match (old_set, new_set) {
            (None, Some(ns)) => {
                for tok in ns {
                    expanded.push(format!("{res}:{tok}"));
                }
            }
            (Some(os), None) => {
                for tok in os {
                    narrowed.push(format!("{res}:{tok}"));
                }
            }
            (Some(os), Some(ns)) => {
                for tok in ns.difference(os) {
                    expanded.push(format!("{res}:{tok}"));
                }
                for tok in os.difference(ns) {
                    narrowed.push(format!("{res}:{tok}"));
                }
            }
            (None, None) => {}
        }
    }
    (expanded, narrowed)
}

fn diff_schemas(
    old_schemas: &[DataSchemaDecl],
    new_schemas: &[DataSchemaDecl],
) -> (Vec<String>, bool, bool) {
    let old_map: BTreeMap<&str, &DataSchemaDecl> =
        old_schemas.iter().map(|s| (s.id.as_str(), s)).collect();
    let new_map: BTreeMap<&str, &DataSchemaDecl> =
        new_schemas.iter().map(|s| (s.id.as_str(), s)).collect();

    let mut changes = Vec::new();
    let mut breaking = false;
    let mut migrates = false;

    for (id, ns) in &new_map {
        if !old_map.contains_key(id) {
            changes.push(format!("added schema {id} v{}", ns.version));
        }
    }
    for (id, os) in &old_map {
        match new_map.get(id) {
            None => {
                breaking = true;
                changes.push(format!("removed schema {id} v{}", os.version));
            }
            Some(ns) if *os != *ns => {
                migrates = true;
                let old_fields: BTreeMap<&str, _> =
                    os.fields.iter().map(|f| (f.name.as_str(), f)).collect();
                let new_fields: BTreeMap<&str, _> =
                    ns.fields.iter().map(|f| (f.name.as_str(), f)).collect();
                for fname in old_fields.keys() {
                    if !new_fields.contains_key(fname) {
                        changes.push(format!("{id}: removed field '{fname}'"));
                    }
                }
                for (fname, nf) in &new_fields {
                    if !old_fields.contains_key(fname) {
                        if nf.required && nf.default_value.is_none() {
                            breaking = true;
                        }
                        changes.push(format!(
                            "{id}: added {} field '{fname}:{}'",
                            if nf.required { "required" } else { "optional" },
                            nf.field_type
                        ));
                    }
                }
                if os.version != ns.version {
                    changes.push(format!(
                        "{id}: schema version v{} -> v{}",
                        os.version, ns.version
                    ));
                }
            }
            Some(_) => {}
        }
    }
    (changes, breaking, migrates)
}

fn diff_formats(old_fmts: &[FormatDecl], new_fmts: &[FormatDecl]) -> (Vec<String>, bool) {
    let old_map: BTreeMap<&str, &FormatDecl> =
        old_fmts.iter().map(|f| (f.id.as_str(), f)).collect();
    let new_map: BTreeMap<&str, &FormatDecl> =
        new_fmts.iter().map(|f| (f.id.as_str(), f)).collect();

    let mut changes = Vec::new();
    let mut breaking = false;

    for (id, nf) in &new_map {
        if !old_map.contains_key(id) {
            changes.push(format!("added format {id} ({})", nf.media_type));
        }
    }
    for (id, of) in &old_map {
        match new_map.get(id) {
            None => {
                breaking = true;
                changes.push(format!("removed format {id} ({})", of.media_type));
            }
            Some(nf) if *of != *nf => {
                if of.can_import && !nf.can_import {
                    breaking = true;
                }
                changes.push(format!(
                    "modified format {id} v{} -> v{}",
                    of.version, nf.version
                ));
            }
            Some(_) => {}
        }
    }
    (changes, breaking)
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}
