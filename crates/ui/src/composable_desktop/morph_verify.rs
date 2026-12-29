// SPDX-License-Identifier: Apache-2.0
//! Morph profile codec/recovery, two fixture apps, preset equivalence verifier, and
//! large-text / high-contrast / compact-resolution comparison (`#297`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::semantic::Role;

use super::morph::{
    MorphControlOverride, MorphControlProtection, MorphControlSpec, MorphEffectiveLayout,
    MorphLayoutContract, MorphPreset, MorphSession, MorphUserProfile, PinnedActionKind,
    materialize_layout,
};
use super::{ComposableError, MORPH_SCHEMA};

const PROFILE_END_SENTINEL: &str = "MORPH_PROFILE_END";

/// Classification of how a malformed layout or interrupted save was recovered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MorphRecoveryKind {
    LoadedClean,
    RecoveredLastKnownGood,
    RecoveredCleanDefault,
}

/// Report returned by [`recover_morph_profile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphRecoveryReport {
    pub kind: MorphRecoveryKind,
    pub reason: Option<String>,
    pub profile: MorphUserProfile,
    pub mandatory_controls_intact: bool,
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Deterministically serializes `profile` with integrity checksum and commit sentinel.
pub fn encode_morph_profile(profile: &MorphUserProfile) -> String {
    let mut body = String::new();
    let _ = writeln!(body, "schema={}", profile.schema);
    let _ = writeln!(body, "app_id={}", profile.app_id);
    let _ = writeln!(body, "app_schema_version={}", profile.app_schema_version);
    let _ = writeln!(body, "preset={}", profile.preset.as_str());
    let _ = writeln!(body, "text_scale_pct={}", profile.text_scale_pct);
    let _ = writeln!(body, "high_contrast={}", profile.high_contrast);
    let _ = writeln!(body, "compact_resolution={}", profile.compact_resolution);
    for ov in &profile.overrides {
        let vis = ov.visible.map(|b| if b { "1" } else { "0" }).unwrap_or("-");
        let ord = ov
            .reading_order
            .map(|n| format!("{n}"))
            .unwrap_or_else(|| String::from("-"));
        let pin = ov
            .pinned_common
            .map(|b| if b { "1" } else { "0" })
            .unwrap_or("-");
        let lbl = ov.custom_label.as_deref().unwrap_or("-");
        let _ = writeln!(body, "override={}|{vis}|{ord}|{pin}|{lbl}", ov.control_id);
    }
    let csum = fnv1a_64(body.as_bytes());
    let _ = writeln!(body, "checksum={csum:016x}");
    let _ = writeln!(body, "{PROFILE_END_SENTINEL}");
    body
}

/// Fail-closed parser verifying commit sentinel, checksum, contract, and mandatory protections.
pub fn decode_morph_profile(
    contract: &MorphLayoutContract,
    raw: &str,
) -> Result<MorphUserProfile, ComposableError> {
    contract.validate()?;
    let lines: Vec<&str> = raw.lines().collect();
    if lines.last().copied() != Some(PROFILE_END_SENTINEL) {
        return Err(ComposableError::InterruptedSave(
            "missing MORPH_PROFILE_END commit sentinel",
        ));
    }
    if lines.len() < 8 {
        return Err(ComposableError::MalformedLayout("truncated profile header"));
    }
    let want_hex = lines[lines.len() - 2]
        .strip_prefix("checksum=")
        .ok_or(ComposableError::MalformedLayout("missing checksum line"))?;
    let mut body = String::new();
    for line in &lines[..lines.len() - 2] {
        body.push_str(line);
        body.push('\n');
    }
    if want_hex != format!("{:016x}", fnv1a_64(body.as_bytes())) {
        return Err(ComposableError::MalformedLayout("checksum mismatch"));
    }

    let (mut schema, mut app_id, mut app_schema_version) = (String::new(), String::new(), 0u32);
    let (mut preset, mut text_scale_pct, mut high_contrast, mut compact_resolution) =
        (None, 100u16, false, false);
    let mut overrides = Vec::new();

    for line in &lines[..lines.len() - 2] {
        let (k, v) = line
            .split_once('=')
            .ok_or(ComposableError::MalformedLayout("invalid key=value line"))?;
        match k {
            "schema" => schema = String::from(v),
            "app_id" => app_id = String::from(v),
            "app_schema_version" => {
                app_schema_version = v
                    .parse()
                    .map_err(|_| ComposableError::MalformedLayout("bad app_schema_version"))?;
            }
            "preset" => {
                preset = Some(
                    MorphPreset::parse(v)
                        .ok_or_else(|| ComposableError::UnknownPreset(String::from(v)))?,
                );
            }
            "text_scale_pct" => {
                text_scale_pct = v
                    .parse()
                    .map_err(|_| ComposableError::MalformedLayout("bad text_scale_pct"))?;
            }
            "high_contrast" => {
                high_contrast = parse_bool_strict(v)?;
            }
            "compact_resolution" => {
                compact_resolution = parse_bool_strict(v)?;
            }
            "override" => overrides.push(parse_override_row(v)?),
            _ => return Err(ComposableError::MalformedLayout("unknown field")),
        }
    }

    let profile = MorphUserProfile {
        schema,
        app_id,
        app_schema_version,
        preset: preset.ok_or(ComposableError::MalformedLayout("missing preset"))?,
        text_scale_pct,
        high_contrast,
        compact_resolution,
        overrides,
    };
    let _ = materialize_layout(contract, &profile, (1280, 720))?;
    Ok(profile)
}

fn parse_bool_strict(v: &str) -> Result<bool, ComposableError> {
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(ComposableError::MalformedLayout("invalid bool")),
    }
}

fn parse_opt_flag(v: &str) -> Result<Option<bool>, ComposableError> {
    match v {
        "1" => Ok(Some(true)),
        "0" => Ok(Some(false)),
        "-" => Ok(None),
        _ => Err(ComposableError::MalformedLayout("invalid flag")),
    }
}

fn parse_override_row(v: &str) -> Result<MorphControlOverride, ComposableError> {
    let parts: Vec<&str> = v.splitn(5, '|').collect();
    if parts.len() != 5 {
        return Err(ComposableError::MalformedLayout("bad override row"));
    }
    let reading_order = match parts[2] {
        "-" => None,
        n => Some(
            n.parse()
                .map_err(|_| ComposableError::MalformedLayout("bad reading_order"))?,
        ),
    };
    let custom_label = match parts[4] {
        "-" => None,
        s => Some(String::from(s)),
    };
    Ok(MorphControlOverride {
        control_id: String::from(parts[0]),
        visible: parse_opt_flag(parts[1])?,
        custom_label,
        reading_order,
        pinned_common: parse_opt_flag(parts[3])?,
    })
}

/// Recovers cleanly from a malformed layout or interrupted save without crashing or losing safety.
pub fn recover_morph_profile(
    contract: &MorphLayoutContract,
    last_known_good: Option<&str>,
    candidate_raw: &str,
    default_preset: MorphPreset,
) -> MorphRecoveryReport {
    match decode_morph_profile(contract, candidate_raw) {
        Ok(profile) => MorphRecoveryReport {
            kind: MorphRecoveryKind::LoadedClean,
            reason: None,
            profile,
            mandatory_controls_intact: true,
        },
        Err(err) => {
            let reason = Some(format!("{err}"));
            if let Some(lkg) = last_known_good
                && let Ok(profile) = decode_morph_profile(contract, lkg)
            {
                return MorphRecoveryReport {
                    kind: MorphRecoveryKind::RecoveredLastKnownGood,
                    reason,
                    profile,
                    mandatory_controls_intact: true,
                };
            }
            MorphRecoveryReport {
                kind: MorphRecoveryKind::RecoveredCleanDefault,
                reason,
                profile: MorphUserProfile::default_for(contract, default_preset),
                mandatory_controls_intact: true,
            }
        }
    }
}

/// Fixture App 1: RusticOS Notes & Document Editor layout contract (`#297`).
pub fn fixture_document_editor_contract() -> MorphLayoutContract {
    MorphLayoutContract {
        schema: MORPH_SCHEMA,
        app_id: String::from("rustic.notes_editor"),
        app_title: String::from("Rustic Notes Editor"),
        schema_version: 1,
        controls: vec![
            MorphControlSpec::new(
                "action.save",
                "Save",
                "Save document",
                Role::Button,
                "doc.save",
                10,
                32,
                14,
                MorphControlProtection::PinnedCommon(PinnedActionKind::Save),
                false,
            ),
            MorphControlSpec::new(
                "action.print",
                "Print",
                "Print document",
                Role::Button,
                "doc.print",
                20,
                32,
                14,
                MorphControlProtection::PinnedCommon(PinnedActionKind::Print),
                false,
            ),
            MorphControlSpec::new(
                "action.share",
                "Share",
                "Share document",
                Role::Button,
                "doc.share",
                30,
                32,
                14,
                MorphControlProtection::PinnedCommon(PinnedActionKind::Share),
                false,
            ),
            MorphControlSpec::new(
                "editor.body",
                "Document Body",
                "Main document editor",
                Role::TextInput,
                "doc.edit_body",
                40,
                40,
                14,
                MorphControlProtection::Optional,
                false,
            ),
            MorphControlSpec::new(
                "editor.advanced_macros",
                "Macro Pipeline",
                "Advanced macro pipeline",
                Role::Button,
                "doc.run_macro",
                50,
                32,
                14,
                MorphControlProtection::Optional,
                true,
            ),
            MorphControlSpec::new(
                "warning.unsaved_loss",
                "Warning: Unsaved changes",
                "Mandatory warning: unsaved document changes",
                Role::StatusBar,
                "doc.warning_ack",
                60,
                36,
                14,
                MorphControlProtection::MandatoryWarning,
                false,
            ),
            MorphControlSpec::new(
                "approval.adr0007_export",
                "Approve External Export (ADR-0007)",
                "ADR-0007 approval required for external export",
                Role::Button,
                "approval.confirm_export",
                70,
                40,
                14,
                MorphControlProtection::Adr0007Approval,
                false,
            ),
            MorphControlSpec::new(
                "security.space_isolation_badge",
                "Space Isolated",
                "Security indicator: Space isolation active",
                Role::StatusBar,
                "security.inspect_space",
                80,
                36,
                14,
                MorphControlProtection::SecurityIndicator,
                false,
            ),
        ],
    }
}

/// Fixture App 2: RusticOS Personal Finance & Rehearsal Budget Ledger layout contract (`#297`).
pub fn fixture_finance_ledger_contract() -> MorphLayoutContract {
    MorphLayoutContract {
        schema: MORPH_SCHEMA,
        app_id: String::from("rustic.budget_ledger"),
        app_title: String::from("Rustic Budget Ledger"),
        schema_version: 1,
        controls: vec![
            MorphControlSpec::new(
                "action.save",
                "Save",
                "Save ledger",
                Role::Button,
                "ledger.save",
                10,
                32,
                14,
                MorphControlProtection::PinnedCommon(PinnedActionKind::Save),
                false,
            ),
            MorphControlSpec::new(
                "action.print",
                "Print",
                "Print ledger",
                Role::Button,
                "ledger.print",
                20,
                32,
                14,
                MorphControlProtection::PinnedCommon(PinnedActionKind::Print),
                false,
            ),
            MorphControlSpec::new(
                "action.share",
                "Share",
                "Share ledger summary",
                Role::Button,
                "ledger.share",
                30,
                32,
                14,
                MorphControlProtection::PinnedCommon(PinnedActionKind::Share),
                false,
            ),
            MorphControlSpec::new(
                "ledger.add_entry",
                "Add Entry",
                "Add ledger transaction entry",
                Role::Button,
                "ledger.add_entry",
                40,
                40,
                14,
                MorphControlProtection::Optional,
                false,
            ),
            MorphControlSpec::new(
                "ledger.advanced_reconcile",
                "Batch Reconcile",
                "Advanced ledger batch reconciliation",
                Role::Button,
                "ledger.reconcile",
                50,
                32,
                14,
                MorphControlProtection::Optional,
                true,
            ),
            MorphControlSpec::new(
                "warning.irreversible_transfer",
                "Warning: Irreversible posting",
                "Mandatory warning: irreversible ledger posting",
                Role::StatusBar,
                "ledger.warning_ack",
                60,
                36,
                14,
                MorphControlProtection::MandatoryWarning,
                false,
            ),
            MorphControlSpec::new(
                "approval.adr0007_payment",
                "Approve Payment (ADR-0007)",
                "ADR-0007 hardware approval required for payment",
                Role::Button,
                "approval.confirm_payment",
                70,
                40,
                14,
                MorphControlProtection::Adr0007Approval,
                false,
            ),
            MorphControlSpec::new(
                "security.vault_lock_badge",
                "Vault Protected",
                "Security indicator: Vault credentials isolated",
                Role::StatusBar,
                "security.inspect_vault",
                80,
                36,
                14,
                MorphControlProtection::SecurityIndicator,
                false,
            ),
        ],
    }
}

/// Deterministic fixture document/ledger state verifying preset invariance and `ADR-0002` checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixtureDocumentState {
    pub app_id: String,
    pub content: String,
    pub revision: u64,
    pub saved_revision: u64,
    pub printed_count: u64,
    pub shared_count: u64,
    pub executed_commands: Vec<String>,
}

impl FixtureDocumentState {
    pub fn new(app_id: &str, content: &str) -> Self {
        Self {
            app_id: String::from(app_id),
            content: String::from(content),
            revision: 1,
            saved_revision: 1,
            printed_count: 0,
            shared_count: 0,
            executed_commands: Vec::new(),
        }
    }

    /// Executes a canonical command gated ONLY by `caller_has_adr0002_grant`, never by layout preset.
    pub fn execute_command(
        &mut self,
        command_id: &str,
        caller_has_adr0002_grant: bool,
    ) -> Result<(), ComposableError> {
        if !caller_has_adr0002_grant {
            return Err(ComposableError::AuthorityDenied(
                "missing ADR-0002 capability grant",
            ));
        }
        match command_id {
            "doc.edit_body" | "ledger.add_entry" => {
                self.revision = self.revision.saturating_add(1);
                self.content.push_str("|edit");
            }
            "doc.save" | "ledger.save" => self.saved_revision = self.revision,
            "doc.print" | "ledger.print" => {
                self.printed_count = self.printed_count.saturating_add(1);
            }
            "doc.share" | "ledger.share" => {
                self.shared_count = self.shared_count.saturating_add(1);
            }
            _ => self.revision = self.revision.saturating_add(1),
        }
        self.executed_commands.push(String::from(command_id));
        Ok(())
    }
}

/// Proves that `Simplified` / `ChildFriendly` layouts NEVER substitute for `ADR-0002` access control.
pub fn verify_simplified_not_access_control(
    contract: &MorphLayoutContract,
    doc: &FixtureDocumentState,
    command_id: &str,
) -> bool {
    let mut d_simplified_granted = doc.clone();
    let mut d_pro_denied = doc.clone();
    let mut d_simplified_denied = doc.clone();
    let ok_in_simplified = d_simplified_granted
        .execute_command(command_id, true)
        .is_ok();
    let denied_in_pro = d_pro_denied.execute_command(command_id, false).is_err();
    let denied_in_simplified = d_simplified_denied
        .execute_command(command_id, false)
        .is_err();
    let simp_profile = MorphUserProfile::default_for(contract, MorphPreset::Simplified);
    let eff = materialize_layout(contract, &simp_profile, (1280, 720));
    ok_in_simplified
        && denied_in_pro
        && denied_in_simplified
        && !MorphPreset::Simplified.is_access_control()
        && !MorphPreset::ChildFriendly.is_access_control()
        && eff.is_ok_and(|e| e.simplified_layout_is_not_access_control)
}

/// Equivalence verification report across two Morph presets on one fixture application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphEquivalenceReport {
    pub app_id: String,
    pub preset_a: MorphPreset,
    pub preset_b: MorphPreset,
    pub commands_equivalent: bool,
    pub document_state_identical: bool,
    pub keyboard_traversal_valid: bool,
    pub screen_reader_labels_valid: bool,
    pub pinned_strip_present: bool,
    pub mandatory_controls_intact: bool,
    pub simplified_layout_is_not_access_control: bool,
}

/// Verifies equivalent commands, document state, keyboard traversal, and screen-reader labels.
pub fn verify_preset_equivalence(
    contract: &MorphLayoutContract,
    initial_doc: &FixtureDocumentState,
    preset_a: MorphPreset,
    preset_b: MorphPreset,
    control_ids: &[&str],
    viewport: (u32, u32),
) -> Result<MorphEquivalenceReport, ComposableError> {
    let eff_a = MorphSession::new(contract.clone(), preset_a)?.render_effective(viewport)?;
    let eff_b = MorphSession::new(contract.clone(), preset_b)?.render_effective(viewport)?;
    let mut doc_a = initial_doc.clone();
    let mut doc_b = initial_doc.clone();
    for cid in control_ids {
        let cmd = contract
            .control(cid)
            .ok_or_else(|| ComposableError::UnknownControl(String::from(*cid)))?
            .command_id
            .clone();
        doc_a.execute_command(&cmd, true)?;
        doc_b.execute_command(&cmd, true)?;
    }
    Ok(MorphEquivalenceReport {
        app_id: contract.app_id.clone(),
        preset_a,
        preset_b,
        commands_equivalent: doc_a.executed_commands == doc_b.executed_commands,
        document_state_identical: doc_a == doc_b,
        keyboard_traversal_valid: verify_keyboard_traversal(&eff_a)
            && verify_keyboard_traversal(&eff_b),
        screen_reader_labels_valid: verify_screen_reader_labels(&eff_a)
            && verify_screen_reader_labels(&eff_b),
        pinned_strip_present: has_all_pinned(&eff_a) && has_all_pinned(&eff_b),
        mandatory_controls_intact: eff_a.mandatory_controls_intact
            && eff_b.mandatory_controls_intact,
        simplified_layout_is_not_access_control: eff_a.simplified_layout_is_not_access_control
            && eff_b.simplified_layout_is_not_access_control,
    })
}

fn verify_keyboard_traversal(eff: &MorphEffectiveLayout) -> bool {
    let mut tree = eff.semantic_tree.clone();
    let focusable = tree.focusable_ids();
    if focusable.is_empty() {
        return false;
    }
    let mut visited = Vec::with_capacity(focusable.len());
    for _ in 0..focusable.len() {
        let Some(next) = tree.focus_next() else {
            return false;
        };
        if visited.contains(&next) {
            return false;
        }
        visited.push(next);
    }
    tree.focus_next() == Some(visited[0]) && visited == focusable
}

fn verify_screen_reader_labels(eff: &MorphEffectiveLayout) -> bool {
    eff.controls
        .iter()
        .filter(|c| c.visible)
        .all(|c| !c.sr_label.trim().is_empty() && !c.label.trim().is_empty())
        && eff
            .semantic_tree
            .nodes
            .iter()
            .all(|n| !n.name.trim().is_empty())
}

fn has_all_pinned(eff: &MorphEffectiveLayout) -> bool {
    PinnedActionKind::ALL.iter().all(|k| {
        eff.pinned_common_strip
            .iter()
            .any(|id| id == k.default_control_id())
    })
}

/// Display stress conditions evaluated by [`compare_rendering_conditions`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MorphDisplayCondition {
    LargeText,
    HighContrast,
    CompactResolution,
}

/// Metrics measured under one [`MorphDisplayCondition`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphConditionMetrics {
    pub condition: MorphDisplayCondition,
    pub viewport: (u32, u32),
    pub text_scale_pct: u16,
    pub min_effective_text_px: u16,
    pub min_effective_hit_px: u16,
    pub wcag_contrast_x100: u16,
    pub all_visible_within_width: bool,
    pub keyboard_traversal_valid: bool,
    pub screen_reader_labels_valid: bool,
    pub mandatory_controls_intact: bool,
    pub pinned_strip_present: bool,
}

/// Structured comparison across large-text, high-contrast, and compact-resolution conditions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphConditionComparison {
    pub app_id: String,
    pub preset: MorphPreset,
    pub large_text: MorphConditionMetrics,
    pub high_contrast: MorphConditionMetrics,
    pub compact_resolution: MorphConditionMetrics,
}

/// Evaluates `contract` + `preset` across LargeText (200%), HighContrast (AAA), and Compact (800x480).
pub fn compare_rendering_conditions(
    contract: &MorphLayoutContract,
    preset: MorphPreset,
) -> Result<MorphConditionComparison, ComposableError> {
    let eval = |condition: MorphDisplayCondition,
                viewport: (u32, u32),
                scale_pct: u16,
                hc: bool,
                compact: bool|
     -> Result<MorphConditionMetrics, ComposableError> {
        let mut profile = MorphUserProfile::default_for(contract, preset);
        profile.text_scale_pct = scale_pct;
        profile.high_contrast = hc;
        profile.compact_resolution = compact;
        let eff = materialize_layout(contract, &profile, viewport)?;
        let within_w = eff.controls.iter().filter(|c| c.visible).all(|c| {
            c.hit_rect.x >= 0 && (c.hit_rect.x as u32).saturating_add(c.hit_rect.w) <= viewport.0
        });
        let min_contrast = eff
            .controls
            .iter()
            .filter(|c| c.visible)
            .map(|c| c.wcag_contrast_x100)
            .min()
            .unwrap_or(0);
        Ok(MorphConditionMetrics {
            condition,
            viewport,
            text_scale_pct: eff.text_scale_pct,
            min_effective_text_px: eff.min_effective_text_px,
            min_effective_hit_px: eff.min_effective_hit_px,
            wcag_contrast_x100: min_contrast,
            all_visible_within_width: within_w,
            keyboard_traversal_valid: verify_keyboard_traversal(&eff),
            screen_reader_labels_valid: verify_screen_reader_labels(&eff),
            mandatory_controls_intact: eff.mandatory_controls_intact,
            pinned_strip_present: has_all_pinned(&eff),
        })
    };

    Ok(MorphConditionComparison {
        app_id: contract.app_id.clone(),
        preset,
        large_text: eval(
            MorphDisplayCondition::LargeText,
            (1280, 800),
            200,
            false,
            false,
        )?,
        high_contrast: eval(
            MorphDisplayCondition::HighContrast,
            (1280, 800),
            125,
            true,
            false,
        )?,
        compact_resolution: eval(
            MorphDisplayCondition::CompactResolution,
            (800, 480),
            100,
            false,
            true,
        )?,
    })
}
