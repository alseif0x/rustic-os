// SPDX-License-Identifier: Apache-2.0
//! Multi-Layout Shortcut Translator, Conflict Detector & Trusted Shortcut Guard (`#313`).
//!
//! Maps familiar legacy chords (`Ctrl+Shift+Esc`, `Win+E`, `Cmd+Space`, `PrtSc`, `Alt+Tab`)
//! and localized natural descriptions (`US`, `ISO-ES`, `DE`, `FR`) to native RusticOS commands
//! while enforcing non-overridable protection for `ADR-0007` trusted system shortcuts and
//! assistive technology chords (`Super+Alt+S` screen reader, `Super+Plus` magnifier).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::input::Keymap;

use super::shortcut_catalog::{
    ASSISTIVE_SHORTCUTS, CATALOG, COMMON_APP_BINDINGS, RESERVED_TRUSTED_SHORTCUTS,
    SAFE_ALTERNATIVE_POOL,
};
use super::{ExperienceError, MAX_CUSTOM_BINDINGS, UserExperienceState, UserShortcutBinding};

pub use super::shortcut_catalog::{ShortcutCatalogEntry, shortcut_catalog};

/// Supported keyboard layouts for multi-layout shortcut translation (`#313`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyboardLayout {
    #[default]
    Us = 0,
    IsoEs = 1,
    De = 2,
    Fr = 3,
}

impl KeyboardLayout {
    /// All supported shortcut translation keyboard layouts.
    pub const ALL: [Self; 4] = [Self::Us, Self::IsoEs, Self::De, Self::Fr];

    /// Canonical lowercase identifier (`"us"`, `"es"`, `"de"`, `"fr"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Us => "us",
            Self::IsoEs => "es",
            Self::De => "de",
            Self::Fr => "fr",
        }
    }

    /// Standard physical layout label (`ANSI-US`, `ISO-ES`, `ISO-DE`, `ISO-FR`).
    pub const fn iso_code(self) -> &'static str {
        match self {
            Self::Us => "ANSI-US",
            Self::IsoEs => "ISO-ES",
            Self::De => "ISO-DE",
            Self::Fr => "ISO-FR",
        }
    }

    /// Parses layout codes (`us`, `es`, `iso-es`, `de`, `fr`, case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("us")
            || s.eq_ignore_ascii_case("en")
            || s.eq_ignore_ascii_case("ansi-us")
        {
            Some(Self::Us)
        } else if s.eq_ignore_ascii_case("es")
            || s.eq_ignore_ascii_case("iso-es")
            || s.eq_ignore_ascii_case("iso_es")
        {
            Some(Self::IsoEs)
        } else if s.eq_ignore_ascii_case("de")
            || s.eq_ignore_ascii_case("iso-de")
            || s.eq_ignore_ascii_case("qwertz")
        {
            Some(Self::De)
        } else if s.eq_ignore_ascii_case("fr")
            || s.eq_ignore_ascii_case("iso-fr")
            || s.eq_ignore_ascii_case("azerty")
        {
            Some(Self::Fr)
        } else {
            None
        }
    }

    /// Maps to the compositor's active hardware [`Keymap`].
    pub const fn to_compositor_keymap(self) -> Keymap {
        match self {
            Self::IsoEs => Keymap::Es,
            Self::Us | Self::De | Self::Fr => Keymap::Us,
        }
    }

    /// Localized key/modifier display token for `canonical_token` on this physical layout.
    pub fn format_token(self, canonical_token: &str) -> &'static str {
        match (self, canonical_token) {
            (Self::IsoEs, "Shift") => "Mayús",
            (Self::IsoEs, "Delete") => "Supr",
            (Self::IsoEs, "PrintScreen") => "ImprPant",
            (Self::IsoEs, "Space") => "Espacio",
            (Self::IsoEs, "Plus") => "Más",
            (Self::IsoEs, "Minus") => "Menos",
            (Self::IsoEs, "Escape") => "Esc",
            (Self::IsoEs, "Enter") => "Intro",
            (Self::De, "Ctrl") => "Strg",
            (Self::De, "Shift") => "Umschalt",
            (Self::De, "Delete") => "Entf",
            (Self::De, "PrintScreen") => "Druck",
            (Self::De, "Space") => "Leertaste",
            (Self::De, "Plus") => "Plus",
            (Self::De, "Minus") => "Minus",
            (Self::De, "Escape") => "Esc",
            (Self::De, "Enter") => "Eingabe",
            (Self::Fr, "Shift") => "Maj",
            (Self::Fr, "Delete") => "Suppr",
            (Self::Fr, "PrintScreen") => "ImprÉcran",
            (Self::Fr, "Space") => "Espace",
            (Self::Fr, "Escape") => "Échap",
            (Self::Fr, "Enter") => "Entrée",
            (_, "Ctrl") => "Ctrl",
            (_, "Alt") => "Alt",
            (_, "AltGr") => "AltGr",
            (_, "Super") => "Super",
            (_, "Shift") => "Shift",
            (_, "Delete") => "Del",
            (_, "PrintScreen") => "PrtSc",
            (_, "Space") => "Space",
            (_, "Plus") => "Plus",
            (_, "Minus") => "Minus",
            (_, "Escape") => "Esc",
            (_, "Enter") => "Enter",
            (_, "Tab") => "Tab",
            _ => "",
        }
    }

    /// Formats a canonical shortcut string (e.g. `"Ctrl+Shift+Escape"`) for this layout.
    pub fn localize_shortcut(self, canonical: &str) -> String {
        let mut out = String::new();
        for (idx, part) in canonical.split('+').enumerate() {
            if idx > 0 {
                out.push('+');
            }
            let mapped = self.format_token(part);
            if mapped.is_empty() {
                out.push_str(part);
            } else {
                out.push_str(mapped);
            }
        }
        out
    }
}

/// Classification of a detected shortcut collision (`#313`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShortcutConflictKind {
    /// No conflict; binding is available for assignment.
    None,
    /// Conflicts with a standard application shortcut or another custom user binding.
    AppBinding {
        owner_app: String,
        existing_command: String,
    },
    /// Conflicts with an assistive technology shortcut (screen reader, magnifier, high contrast, TTS).
    AssistiveTechnology {
        a11y_feature: &'static str,
        shortcut: &'static str,
    },
    /// Conflicts with a non-overridable reserved trusted system shortcut (`ADR-0007`).
    ReservedTrustedSystem {
        protection_reason: &'static str,
        adr_ref: &'static str,
    },
}

impl ShortcutConflictKind {
    /// Returns `true` when any conflict was detected.
    pub const fn is_conflict(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Returns `true` only when no trusted-system or assistive-technology boundary blocks binding.
    pub const fn is_overridable(&self) -> bool {
        matches!(self, Self::None | Self::AppBinding { .. })
    }

    /// Stable lowercase tag for RBus payloads and audit records.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AppBinding { .. } => "app_binding",
            Self::AssistiveTechnology { .. } => "assistive_technology",
            Self::ReservedTrustedSystem { .. } => "reserved_trusted_system",
        }
    }
}

/// Result of translating a legacy shortcut or natural query via [`translate_shortcut_or_query`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutTranslation {
    pub query: String,
    pub normalized_shortcut: Option<String>,
    pub keyboard_layout: KeyboardLayout,
    pub matched: bool,
    pub command_id: Option<&'static str>,
    pub localized_name: String,
    pub localized_description: String,
    pub native_shortcut: String,
    pub localized_native_shortcut: String,
    pub active_user_binding: Option<String>,
    pub conflict: ShortcutConflictKind,
    pub safe_alternatives: Vec<String>,
    pub screen_reader_label: String,
}

/// Outcome of attempting to bind a custom shortcut via [`assign_custom_binding`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutBindingOutcome {
    pub command_id: String,
    pub requested_shortcut: String,
    pub normalized_shortcut: String,
    pub localized_shortcut: String,
    pub accepted: bool,
    pub overridable: bool,
    pub conflict: ShortcutConflictKind,
    pub safe_alternatives: Vec<String>,
    pub screen_reader_label: String,
}

/// Normalizes a shortcut string across `US`, `ISO-ES`, `DE`, and `FR` key/modifier names
/// into canonical form (`Ctrl+Alt+AltGr+Super+Shift+<Key>`).
pub fn canonicalize_shortcut(raw: &str, _layout: KeyboardLayout) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    let bytes = trimmed.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            if i > start {
                parts.push(String::from(trimmed[start..i].trim()));
            } else if i + 1 == bytes.len() {
                parts.push(String::from("Plus"));
            }
            start = i + 1;
            if start < bytes.len() && bytes[start] == b'+' {
                parts.push(String::from("Plus"));
                start += 1;
                i = start;
                continue;
            }
        }
        i += 1;
    }
    if start < bytes.len() {
        let tail = trimmed[start..].trim();
        if !tail.is_empty() {
            parts.push(String::from(tail));
        }
    }
    if parts.is_empty() {
        return None;
    }

    let (mut ctrl, mut alt, mut altgr, mut sup, mut shift) = (false, false, false, false, false);
    let mut primary_key: Option<String> = None;

    for raw_tok in parts {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        match lower.as_str() {
            "ctrl" | "control" | "strg" => ctrl = true,
            "alt" | "option" | "opt" => alt = true,
            "altgr" | "alt_gr" => altgr = true,
            "super" | "win" | "cmd" | "command" | "meta" | "logo" => sup = true,
            "shift" | "mayus" | "mayús" | "umschalt" | "maj" => shift = true,
            _ => {
                if primary_key.is_some() {
                    return None;
                }
                primary_key = Some(normalize_primary_key(tok));
            }
        }
    }

    let key = primary_key?;
    let mut out = Vec::new();
    if ctrl {
        out.push(String::from("Ctrl"));
    }
    if sup {
        out.push(String::from("Super"));
    }
    if alt {
        out.push(String::from("Alt"));
    }
    if altgr {
        out.push(String::from("AltGr"));
    }
    if shift {
        out.push(String::from("Shift"));
    }
    out.push(key);
    Some(out.join("+"))
}

fn normalize_primary_key(tok: &str) -> String {
    let lower = tok.to_ascii_lowercase();
    match lower.as_str() {
        "esc" | "escape" | "echap" | "échap" => String::from("Escape"),
        "del" | "delete" | "supr" | "entf" | "suppr" => String::from("Delete"),
        "prtsc" | "prtscr" | "printscreen" | "print" | "imprpant" | "druck" | "imprecran"
        | "imprécran" => String::from("PrintScreen"),
        "space" | "espacio" | "espace" | "leertaste" => String::from("Space"),
        "tab" => String::from("Tab"),
        "enter" | "return" | "intro" | "eingabe" | "entree" | "entrée" | "kp_enter" => {
            String::from("Enter")
        }
        "plus" | "mas" | "más" | "+" | "=" | "equal" => String::from("Plus"),
        "minus" | "menos" | "-" => String::from("Minus"),
        "," | "comma" | "coma" => String::from("Comma"),
        s if s.len() == 1 => s.to_ascii_uppercase(),
        s if s.starts_with('f') && s.len() <= 3 && s[1..].bytes().all(|b| b.is_ascii_digit()) => {
            s.to_ascii_uppercase()
        }
        _ => {
            let mut chars = tok.chars();
            match chars.next() {
                Some(first) => {
                    let mut cap = String::new();
                    cap.push(first.to_ascii_uppercase());
                    cap.push_str(&chars.as_str().to_ascii_lowercase());
                    cap
                }
                None => String::new(),
            }
        }
    }
}

/// Detects whether `raw_shortcut` collides with reserved trusted shortcuts (`ADR-0007`),
/// assistive technology shortcuts, standard app bindings, or existing user customizations.
pub fn detect_shortcut_conflict(
    state: &UserExperienceState,
    raw_shortcut: &str,
    target_command: Option<&str>,
) -> ShortcutConflictKind {
    let Some(canon) = canonicalize_shortcut(raw_shortcut, state.keyboard_layout) else {
        return ShortcutConflictKind::None;
    };

    for &(reserved, reason, adr_ref) in RESERVED_TRUSTED_SHORTCUTS {
        if canon.eq_ignore_ascii_case(reserved) {
            return ShortcutConflictKind::ReservedTrustedSystem {
                protection_reason: reason,
                adr_ref,
            };
        }
    }
    if canon.eq_ignore_ascii_case("Alt+Tab")
        && target_command.is_some_and(|cmd| !cmd.eq_ignore_ascii_case("window_switch"))
    {
        return ShortcutConflictKind::ReservedTrustedSystem {
            protection_reason: "Reserved human window focus switcher",
            adr_ref: "ADR-0007",
        };
    }

    for &(a11y_chord, feature) in ASSISTIVE_SHORTCUTS {
        if canon.eq_ignore_ascii_case(a11y_chord) {
            return ShortcutConflictKind::AssistiveTechnology {
                a11y_feature: feature,
                shortcut: a11y_chord,
            };
        }
    }

    for existing in &state.custom_bindings {
        if target_command.is_some_and(|cmd| existing.command_id.eq_ignore_ascii_case(cmd)) {
            continue;
        }
        let existing_canon = canonicalize_shortcut(&existing.shortcut, state.keyboard_layout)
            .unwrap_or_else(|| existing.shortcut.clone());
        if existing_canon.eq_ignore_ascii_case(&canon) {
            return ShortcutConflictKind::AppBinding {
                owner_app: String::from("User Custom Binding"),
                existing_command: existing.command_id.clone(),
            };
        }
    }

    for &(app_chord, app_name, cmd) in COMMON_APP_BINDINGS {
        if canon.eq_ignore_ascii_case(app_chord) {
            return ShortcutConflictKind::AppBinding {
                owner_app: String::from(app_name),
                existing_command: String::from(cmd),
            };
        }
    }

    ShortcutConflictKind::None
}

/// Returns up to 3 conflict-free, layout-localized alternative shortcuts for `command_id`.
pub fn suggest_safe_alternatives(
    state: &UserExperienceState,
    command_id: &str,
    layout: KeyboardLayout,
) -> Vec<String> {
    let mut out = Vec::new();
    for &candidate in SAFE_ALTERNATIVE_POOL {
        if !detect_shortcut_conflict(state, candidate, Some(command_id)).is_conflict() {
            out.push(layout.localize_shortcut(candidate));
            if out.len() >= 3 {
                break;
            }
        }
    }
    out
}

/// Formats a concise, localized screen-reader announcement describing a shortcut and any conflict.
pub fn screen_reader_shortcut_label(
    command_name: &str,
    shortcut: &str,
    layout: KeyboardLayout,
    conflict: &ShortcutConflictKind,
) -> String {
    let localized = layout.localize_shortcut(shortcut);
    let joiner = if layout == KeyboardLayout::IsoEs {
        " más "
    } else {
        " plus "
    };
    let spoken = localized.replace('+', joiner);
    let iso = layout.iso_code();
    match (layout, conflict) {
        (KeyboardLayout::IsoEs, ShortcutConflictKind::None) => {
            format!("Atajo {spoken} ({iso}) para {command_name}, disponible.")
        }
        (
            KeyboardLayout::IsoEs,
            ShortcutConflictKind::ReservedTrustedSystem {
                protection_reason,
                adr_ref,
            },
        ) => format!(
            "Atajo protegido {spoken} ({iso}): reservado por el sistema de confianza ({adr_ref}: {protection_reason}). No se puede sobrescribir."
        ),
        (KeyboardLayout::IsoEs, ShortcutConflictKind::AssistiveTechnology { a11y_feature, .. }) => {
            format!(
                "Atajo de accesibilidad {spoken} ({iso}): reservado para {a11y_feature}. Elige una alternativa segura."
            )
        }
        (
            KeyboardLayout::IsoEs,
            ShortcutConflictKind::AppBinding {
                owner_app,
                existing_command,
            },
        ) => format!("Conflicto en {spoken} ({iso}): en uso por {owner_app} ({existing_command})."),
        (_, ShortcutConflictKind::None) => {
            format!("Shortcut {spoken} ({iso}) for {command_name}, available.")
        }
        (
            _,
            ShortcutConflictKind::ReservedTrustedSystem {
                protection_reason,
                adr_ref,
            },
        ) => format!(
            "Protected shortcut {spoken} ({iso}): reserved trusted system shortcut ({adr_ref}: {protection_reason}). Cannot be overridden."
        ),
        (_, ShortcutConflictKind::AssistiveTechnology { a11y_feature, .. }) => format!(
            "Assistive technology shortcut {spoken} ({iso}): reserved for {a11y_feature}. Choose a safe alternative."
        ),
        (
            _,
            ShortcutConflictKind::AppBinding {
                owner_app,
                existing_command,
            },
        ) => format!(
            "Shortcut conflict on {spoken} ({iso}): currently bound by {owner_app} ({existing_command})."
        ),
    }
}

/// Translates either a familiar legacy shortcut or localized natural query into the native
/// RusticOS command under `state.keyboard_layout`.
pub fn translate_shortcut_or_query(
    state: &UserExperienceState,
    query: &str,
) -> ShortcutTranslation {
    let layout = state.keyboard_layout;
    let trimmed = query.trim();
    let normalized = canonicalize_shortcut(trimmed, layout);
    let lower_query = trimmed.to_ascii_lowercase();

    let matched_entry = normalized
        .as_deref()
        .and_then(|canon| {
            CATALOG.iter().find(|entry| {
                entry.native_shortcut.eq_ignore_ascii_case(canon)
                    || entry
                        .legacy_shortcuts
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(canon))
            })
        })
        .or_else(|| {
            if lower_query.is_empty() {
                return None;
            }
            CATALOG.iter().find(|entry| {
                entry.command_id.eq_ignore_ascii_case(&lower_query)
                    || entry
                        .query_aliases
                        .iter()
                        .any(|a| lower_query.contains(a) || a.contains(lower_query.as_str()))
                    || entry.name_en.to_ascii_lowercase().contains(&lower_query)
                    || entry.name_es.to_ascii_lowercase().contains(&lower_query)
                    || entry.name_de.to_ascii_lowercase().contains(&lower_query)
                    || entry.name_fr.to_ascii_lowercase().contains(&lower_query)
            })
        });

    if let Some(entry) = matched_entry {
        let query_conflict = normalized
            .as_deref()
            .map(|c| detect_shortcut_conflict(state, c, Some(entry.command_id)))
            .unwrap_or(ShortcutConflictKind::None);
        let safe_alternatives = suggest_safe_alternatives(state, entry.command_id, layout);
        let active_user_binding = state
            .custom_binding_for(entry.command_id)
            .map(|b| layout.localize_shortcut(&b.shortcut));
        let localized_native = layout.localize_shortcut(entry.native_shortcut);
        let name = String::from(entry.localized_name(layout));
        let desc = String::from(entry.localized_description(layout));
        let label =
            screen_reader_shortcut_label(&name, entry.native_shortcut, layout, &query_conflict);
        return ShortcutTranslation {
            query: String::from(trimmed),
            normalized_shortcut: normalized,
            keyboard_layout: layout,
            matched: true,
            command_id: Some(entry.command_id),
            localized_name: name,
            localized_description: desc,
            native_shortcut: String::from(entry.native_shortcut),
            localized_native_shortcut: localized_native,
            active_user_binding,
            conflict: query_conflict,
            safe_alternatives,
            screen_reader_label: label,
        };
    }

    let conflict = normalized
        .as_deref()
        .map(|c| detect_shortcut_conflict(state, c, None))
        .unwrap_or(ShortcutConflictKind::None);
    let safe_alternatives = suggest_safe_alternatives(state, "custom", layout);
    let label = if let Some(ref canon) = normalized {
        screen_reader_shortcut_label(trimmed, canon, layout, &conflict)
    } else if layout == KeyboardLayout::IsoEs {
        format!("Sin coincidencia para '{trimmed}' ({}).", layout.iso_code())
    } else {
        format!(
            "No native command matched '{trimmed}' ({}).",
            layout.iso_code()
        )
    };

    ShortcutTranslation {
        query: String::from(trimmed),
        normalized_shortcut: normalized,
        keyboard_layout: layout,
        matched: false,
        command_id: None,
        localized_name: String::new(),
        localized_description: String::new(),
        native_shortcut: String::new(),
        localized_native_shortcut: String::new(),
        active_user_binding: None,
        conflict,
        safe_alternatives,
        screen_reader_label: label,
    }
}

/// Assigns `raw_shortcut` to native command `command_id` when conflict-free, or rejects
/// reserved trusted / assistive / conflicting shortcuts with safe alternatives and a
/// screen-reader announcement without mutating `state.custom_bindings`.
pub fn assign_custom_binding(
    state: &mut UserExperienceState,
    command_id: &str,
    raw_shortcut: &str,
) -> Result<ShortcutBindingOutcome, ExperienceError> {
    let entry = CATALOG
        .iter()
        .find(|e| e.command_id.eq_ignore_ascii_case(command_id))
        .ok_or_else(|| ExperienceError::UnknownCommand(String::from(command_id)))?;
    let layout = state.keyboard_layout;
    let canon = canonicalize_shortcut(raw_shortcut, layout)
        .ok_or_else(|| ExperienceError::InvalidShortcut(String::from(raw_shortcut)))?;

    let conflict = detect_shortcut_conflict(state, &canon, Some(entry.command_id));
    let safe_alternatives = suggest_safe_alternatives(state, entry.command_id, layout);
    let localized = layout.localize_shortcut(&canon);
    let label =
        screen_reader_shortcut_label(entry.localized_name(layout), &canon, layout, &conflict);

    if conflict.is_conflict() {
        return Ok(ShortcutBindingOutcome {
            command_id: String::from(entry.command_id),
            requested_shortcut: String::from(raw_shortcut),
            normalized_shortcut: canon,
            localized_shortcut: localized,
            accepted: false,
            overridable: conflict.is_overridable(),
            conflict,
            safe_alternatives,
            screen_reader_label: label,
        });
    }

    if let Some(existing) = state
        .custom_bindings
        .iter_mut()
        .find(|b| b.command_id.eq_ignore_ascii_case(entry.command_id))
    {
        existing.shortcut = canon.clone();
        existing.layout = layout;
        existing.explicit_user_override = true;
    } else {
        if state.custom_bindings.len() >= MAX_CUSTOM_BINDINGS {
            return Err(ExperienceError::CapacityExceeded);
        }
        state.custom_bindings.push(UserShortcutBinding {
            command_id: String::from(entry.command_id),
            shortcut: canon.clone(),
            layout,
            explicit_user_override: true,
        });
    }

    Ok(ShortcutBindingOutcome {
        command_id: String::from(entry.command_id),
        requested_shortcut: String::from(raw_shortcut),
        normalized_shortcut: canon,
        localized_shortcut: localized,
        accepted: true,
        overridable: true,
        conflict: ShortcutConflictKind::None,
        safe_alternatives,
        screen_reader_label: label,
    })
}
