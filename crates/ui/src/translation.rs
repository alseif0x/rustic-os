// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` Clean Edition (`--no-default-features`, 0% AI)
//! native translation engine, opt-in accessibility-tree overlay, terminology overrides,
//! uncertainty indicators, hard protected-surface exclusions, and authorized live captions (`#271`).

pub mod captions;
pub mod fixtures;
pub mod overlay;

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::a11y_boot::contains_secret_or_vault_marker;
use crate::font::{BidiLayout, TextDirection, reorder_bidi_text};

use fixtures::translate_prose;

pub use captions::{
    AudioCaptionChunk, AudioSourceKind, AudioSourceSelection, CaptionError, LiveCaptionEntry,
    LiveCaptionMetrics, LiveCaptionSession, MAX_CAPTION_RING_ENTRIES,
};
pub use fixtures::{
    CoverageBreakdownReport, DomainFixtureSample, SurfaceCoverageEntry,
    build_coverage_breakdown_report, fixture_domain_samples, fixture_multilingual_form,
    fixture_swedish_spanish_captions, fixture_trusted_prompt_form,
};
pub use overlay::{
    AccessibilityTranslationOverlay, OverlayActionDispatch, OverlayBuildOptions,
    OverlayControlSpec, OverlayTranslationReport, SurfaceSecurityTag, TranslatedNodeEntry,
};

/// Stable schema identifier for RusticOS Native Translation (`#271`).
pub const NATIVE_TRANSLATION_SCHEMA: &str = "rustic-native-translation-v1";
/// Stable schema identifier for RusticOS Authorized Live Captions (`#271`).
pub const LIVE_CAPTIONS_SCHEMA: &str = "rustic-live-captions-v1";

const SENTINEL_START: char = '\u{E000}';
const SENTINEL_END: char = '\u{E001}';

/// Supported BCP-47 language codes in the deterministic offline translation engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum LanguageCode {
    En = 0,
    Es = 1,
    Sv = 2,
    Ar = 3,
    He = 4,
    De = 5,
    Fr = 6,
}

impl LanguageCode {
    pub const ALL: [Self; 7] = [
        Self::En,
        Self::Es,
        Self::Sv,
        Self::Ar,
        Self::He,
        Self::De,
        Self::Fr,
    ];

    pub const fn code(self) -> &'static str {
        const CODES: [&str; 7] = ["en", "es", "sv", "ar", "he", "de", "fr"];
        CODES[self as usize]
    }

    pub const fn display_name(self) -> &'static str {
        const NAMES: [&str; 7] = [
            "English", "Spanish", "Swedish", "Arabic", "Hebrew", "German", "French",
        ];
        NAMES[self as usize]
    }

    pub const fn direction(self) -> TextDirection {
        match self {
            Self::Ar | Self::He => TextDirection::Rtl,
            _ => TextDirection::Ltr,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let p = raw.trim().split(['-', '_']).next().unwrap_or("");
        Self::ALL
            .into_iter()
            .find(|l| p.eq_ignore_ascii_case(l.code()))
            .or_else(|| p.eq_ignore_ascii_case("iw").then_some(Self::He))
    }
}

/// Distinct surface/domain categories reported separately in [`CoverageBreakdownReport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TranslationSurfaceKind {
    NativeAccessibility = 0,
    ErrorMessage = 1,
    DocumentExcerpt = 2,
    Email = 3,
    WebContent = 4,
    Ocr = 5,
    AudioCaption = 6,
}

impl TranslationSurfaceKind {
    pub const ALL: [Self; 7] = [
        Self::NativeAccessibility,
        Self::ErrorMessage,
        Self::DocumentExcerpt,
        Self::Email,
        Self::WebContent,
        Self::Ocr,
        Self::AudioCaption,
    ];

    pub const fn as_str(self) -> &'static str {
        const NAMES: [&str; 7] = [
            "native_accessibility",
            "error_message",
            "document_excerpt",
            "email",
            "web_content",
            "ocr",
            "audio_caption",
        ];
        NAMES[self as usize]
    }
}

/// Explicit translation confidence / uncertainty level exposed to the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum UncertaintyIndicator {
    Exact = 0,
    Reviewed = 1,
    HeuristicLowConfidence = 2,
    UntranslatedFallback = 3,
}

impl UncertaintyIndicator {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Reviewed => "reviewed",
            Self::HeuristicLowConfidence => "heuristic_low_confidence",
            Self::UntranslatedFallback => "untranslated_fallback",
        }
    }

    pub const fn is_uncertain(self) -> bool {
        matches!(
            self,
            Self::HeuristicLowConfidence | Self::UntranslatedFallback
        )
    }
}

/// Mandatory security exclusion reason preventing translation or forwarding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TranslationExclusionReason {
    PasswordField = 0,
    TrustedSystemPrompt = 1,
    ProtectedOrVaultSurface = 2,
    SecretMarkerDetected = 3,
}

impl TranslationExclusionReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PasswordField => "password_field",
            Self::TrustedSystemPrompt => "trusted_system_prompt",
            Self::ProtectedOrVaultSurface => "protected_or_vault_surface",
            Self::SecretMarkerDetected => "secret_marker_detected",
        }
    }
}

/// Provider used to fulfill a translation request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TranslationProvider {
    LocalOfflinePack,
    ExternalDisclosed,
}

/// Explicit user review required before any text may leave the device when a local pack is absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalDisclosureReview {
    pub approved: bool,
    pub provider_name: String,
    pub destination_region: String,
    pub reviewed_surface: TranslationSurfaceKind,
    pub user_confirmed_data_leaves_device: bool,
}

impl ExternalDisclosureReview {
    pub fn is_valid_for(&self, surface: TranslationSurfaceKind) -> bool {
        self.approved
            && self.user_confirmed_data_leaves_device
            && !self.provider_name.trim().is_empty()
            && !self.destination_region.trim().is_empty()
            && self.reviewed_surface == surface
    }
}

/// User-defined glossary rule overriding default lexical translation for a language pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminologyOverride {
    pub source_lang: LanguageCode,
    pub target_lang: LanguageCode,
    pub source_term: String,
    pub target_term: String,
    pub case_sensitive: bool,
}

/// Classification of a verbatim-preserved token inside translated text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtectedTokenKind {
    CodeBlock,
    InlineCode,
    Placeholder,
    Identifier,
    Numeric,
    Url,
}

/// One token extracted prior to translation and restored byte-for-byte verbatim afterward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedToken {
    pub kind: ProtectedTokenKind,
    pub text: String,
}

/// Structured error returned by translation operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TranslationError {
    ProtectedSurface {
        reason: TranslationExclusionReason,
        detail: &'static str,
    },
    PackUnavailableOffline {
        source_lang: LanguageCode,
        target_lang: LanguageCode,
        pack_lang: LanguageCode,
        silent_cloud_fallback: bool,
        external_requests: u64,
        explanation: String,
    },
    ExternalDisclosureRequired {
        target_lang: LanguageCode,
        external_requests: u64,
        reason: &'static str,
    },
    AutoActionForbidden(&'static str),
    EmptySelection,
    InvalidLanguage(String),
}

impl fmt::Display for TranslationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProtectedSurface { reason, detail } => {
                write!(f, "protected surface ({}): {detail}", reason.as_str())
            }
            Self::PackUnavailableOffline { explanation, .. } => f.write_str(explanation),
            Self::ExternalDisclosureRequired {
                target_lang,
                reason,
                ..
            } => write!(f, "disclosure required ({}): {reason}", target_lang.code()),
            Self::AutoActionForbidden(msg) => write!(f, "auto action forbidden: {msg}"),
            Self::EmptySelection => f.write_str("empty translation selection"),
            Self::InvalidLanguage(tag) => write!(f, "invalid language tag: {tag}"),
        }
    }
}

/// Input parameters for opt-in selected-text translation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedTextRequest {
    pub text: String,
    pub source_lang: LanguageCode,
    pub target_lang: LanguageCode,
    pub surface: TranslationSurfaceKind,
    pub security_tag: SurfaceSecurityTag,
    pub external_disclosure: Option<ExternalDisclosureReview>,
}

impl SelectedTextRequest {
    pub fn new(
        text: impl Into<String>,
        source_lang: LanguageCode,
        target_lang: LanguageCode,
        surface: TranslationSurfaceKind,
    ) -> Self {
        Self {
            text: text.into(),
            source_lang,
            target_lang,
            surface,
            security_tag: SurfaceSecurityTag::Normal,
            external_disclosure: None,
        }
    }
}

/// Result of translating one selected text span with side-by-side original and BiDi visual layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedTextTranslation {
    pub schema: &'static str,
    pub original_text: String,
    pub translated_text: String,
    pub visual_text: String,
    pub bidi_lines: Vec<BidiLayout>,
    pub source_lang: LanguageCode,
    pub target_lang: LanguageCode,
    pub direction: TextDirection,
    pub surface: TranslationSurfaceKind,
    pub provider: TranslationProvider,
    pub uncertainty: UncertaintyIndicator,
    pub preserved_tokens: Vec<ProtectedToken>,
    pub applied_overrides: Vec<String>,
    pub expansion_ratio_pct: u32,
    pub external_requests: u64,
    pub silent_cloud_fallback: bool,
    pub auto_submitted: bool,
}

/// Deterministic offline-first native translation engine (0% AI Clean Edition compatible).
#[derive(Clone, Debug)]
pub struct NativeTranslationEngine {
    installed_packs: BTreeSet<LanguageCode>,
    networking_enabled: bool,
    terminology: Vec<TerminologyOverride>,
    external_requests: u64,
}

impl Default for NativeTranslationEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeTranslationEngine {
    pub fn new() -> Self {
        Self {
            installed_packs: LanguageCode::ALL.into_iter().collect(),
            networking_enabled: false,
            terminology: Vec::new(),
            external_requests: 0,
        }
    }

    pub fn set_networking_enabled(&mut self, enabled: bool) {
        self.networking_enabled = enabled;
    }
    pub fn networking_enabled(&self) -> bool {
        self.networking_enabled
    }
    pub fn install_pack(&mut self, lang: LanguageCode) {
        self.installed_packs.insert(lang);
    }
    pub fn remove_pack(&mut self, lang: LanguageCode) -> bool {
        self.installed_packs.remove(&lang)
    }
    pub fn has_pack(&self, lang: LanguageCode) -> bool {
        self.installed_packs.contains(&lang)
    }
    pub fn add_terminology_override(&mut self, rule: TerminologyOverride) {
        self.terminology.push(rule);
    }
    pub fn clear_terminology_overrides(&mut self) {
        self.terminology.clear();
    }
    pub fn external_requests(&self) -> u64 {
        self.external_requests
    }

    /// Translation overlays NEVER auto-reply or auto-submit user forms or messages.
    pub fn attempt_auto_reply_or_submit(&self, _action: &str) -> Result<(), TranslationError> {
        Err(TranslationError::AutoActionForbidden(
            "translation_overlay_never_auto_replies_or_submits",
        ))
    }

    pub fn missing_pack_for(
        &self,
        source_lang: LanguageCode,
        target_lang: LanguageCode,
    ) -> Option<LanguageCode> {
        if !self.installed_packs.contains(&target_lang) {
            Some(target_lang)
        } else if source_lang != LanguageCode::En && !self.installed_packs.contains(&source_lang) {
            Some(source_lang)
        } else {
            None
        }
    }

    pub fn translate_selected_text(
        &mut self,
        req: &SelectedTextRequest,
    ) -> Result<SelectedTextTranslation, TranslationError> {
        if req.text.trim().is_empty() {
            return Err(TranslationError::EmptySelection);
        }
        if let Some(reason) = check_surface_security(&req.text, req.security_tag) {
            return Err(TranslationError::ProtectedSurface {
                reason,
                detail: "protected_surface_excluded_from_translation",
            });
        }
        let provider = self.resolve_provider(
            req.source_lang,
            req.target_lang,
            req.surface,
            req.external_disclosure.as_ref(),
        )?;
        let req_ext = u64::from(provider == TranslationProvider::ExternalDisclosed);
        self.external_requests = self.external_requests.saturating_add(req_ext);
        let (translated_text, uncertainty, preserved_tokens, applied_overrides) =
            self.translate_preserving_tokens(&req.text, req.source_lang, req.target_lang);
        let direction = req.target_lang.direction();
        let bidi_lines = reorder_bidi_text(&translated_text, direction);
        let visual_text = join_visual_lines(&bidi_lines);
        let expansion_ratio_pct = compute_expansion_ratio_pct(&req.text, &translated_text);
        Ok(SelectedTextTranslation {
            schema: NATIVE_TRANSLATION_SCHEMA,
            original_text: req.text.clone(),
            translated_text,
            visual_text,
            bidi_lines,
            source_lang: req.source_lang,
            target_lang: req.target_lang,
            direction,
            surface: req.surface,
            provider,
            uncertainty,
            preserved_tokens,
            applied_overrides,
            expansion_ratio_pct,
            external_requests: req_ext,
            silent_cloud_fallback: false,
            auto_submitted: false,
        })
    }

    pub(crate) fn resolve_provider(
        &self,
        source_lang: LanguageCode,
        target_lang: LanguageCode,
        surface: TranslationSurfaceKind,
        disclosure: Option<&ExternalDisclosureReview>,
    ) -> Result<TranslationProvider, TranslationError> {
        if source_lang == target_lang {
            return Ok(TranslationProvider::LocalOfflinePack);
        }
        let Some(missing) = self.missing_pack_for(source_lang, target_lang) else {
            return Ok(TranslationProvider::LocalOfflinePack);
        };
        if !self.networking_enabled {
            return Err(TranslationError::PackUnavailableOffline {
                source_lang,
                target_lang,
                pack_lang: missing,
                silent_cloud_fallback: false,
                external_requests: 0,
                explanation: format!(
                    "Offline language pack '{}' is not installed and networking is disabled; \
                     no silent cloud fallback performed.",
                    missing.code()
                ),
            });
        }
        match disclosure {
            Some(rev) if rev.is_valid_for(surface) => Ok(TranslationProvider::ExternalDisclosed),
            _ => Err(TranslationError::ExternalDisclosureRequired {
                target_lang,
                external_requests: 0,
                reason: "explicit_external_disclosure_review_required",
            }),
        }
    }

    pub(crate) fn translate_preserving_tokens(
        &self,
        text: &str,
        source_lang: LanguageCode,
        target_lang: LanguageCode,
    ) -> (
        String,
        UncertaintyIndicator,
        Vec<ProtectedToken>,
        Vec<String>,
    ) {
        let (masked, tokens) = extract_protected_tokens(text);
        if source_lang == target_lang {
            return (
                String::from(text),
                UncertaintyIndicator::Exact,
                tokens,
                Vec::new(),
            );
        }
        let mut applied_overrides = Vec::new();
        let (ov_masked, ov_tokens) = apply_terminology_overrides(
            &masked,
            source_lang,
            target_lang,
            &self.terminology,
            tokens.len(),
            &mut applied_overrides,
        );
        let (tr_masked, mut uncertainty) = translate_prose(&ov_masked, source_lang, target_lang);
        if !applied_overrides.is_empty() && has_only_sentinels_and_punct(&ov_masked) {
            uncertainty = UncertaintyIndicator::Exact;
        } else if !applied_overrides.is_empty()
            && uncertainty == UncertaintyIndicator::UntranslatedFallback
        {
            uncertainty = UncertaintyIndicator::HeuristicLowConfidence;
        }
        let mut restore: Vec<&str> = tokens.iter().map(|t| t.text.as_str()).collect();
        restore.extend(ov_tokens.iter().map(String::as_str));
        (
            restore_protected_tokens(&tr_masked, &restore),
            uncertainty,
            tokens,
            applied_overrides,
        )
    }
}

/// Convenience free function for opt-in selected-text translation.
pub fn translate_selected_text(
    engine: &mut NativeTranslationEngine,
    request: &SelectedTextRequest,
) -> Result<SelectedTextTranslation, TranslationError> {
    engine.translate_selected_text(request)
}

/// Checks whether a text payload or surface security tag must be unconditionally excluded.
pub fn check_surface_security(
    text: &str,
    security_tag: SurfaceSecurityTag,
) -> Option<TranslationExclusionReason> {
    match security_tag {
        SurfaceSecurityTag::PasswordInput => Some(TranslationExclusionReason::PasswordField),
        SurfaceSecurityTag::TrustedSystemPrompt => {
            Some(TranslationExclusionReason::TrustedSystemPrompt)
        }
        SurfaceSecurityTag::ProtectedVault => {
            Some(TranslationExclusionReason::ProtectedOrVaultSurface)
        }
        SurfaceSecurityTag::Normal if contains_secret_or_vault_marker(text) => {
            Some(TranslationExclusionReason::SecretMarkerDetected)
        }
        SurfaceSecurityTag::Normal => None,
    }
}

pub(crate) fn join_visual_lines(lines: &[BidiLayout]) -> String {
    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&line.visual);
    }
    out
}

pub(crate) fn compute_expansion_ratio_pct(original: &str, translated: &str) -> u32 {
    let orig_len = original.chars().count().max(1) as u32;
    (translated.chars().count() as u32).saturating_mul(100) / orig_len
}

/// Extracts code blocks, inline code, placeholders, URLs, technical IDs, and numbers verbatim.
pub fn extract_protected_tokens(input: &str) -> (String, Vec<ProtectedToken>) {
    let mut out = String::with_capacity(input.len());
    let mut tokens = Vec::new();
    let b = input.as_bytes();
    let mut i = 0usize;

    while i < b.len() {
        let rest = &input[i..];
        let matched = if let Some(after) = rest.strip_prefix("```") {
            after
                .find("```")
                .map(|r| (ProtectedTokenKind::CodeBlock, r + 6))
        } else if let Some(after) = rest.strip_prefix('`') {
            after
                .find('`')
                .map(|r| (ProtectedTokenKind::InlineCode, r + 2))
        } else if let Some(after) = rest.strip_prefix("{{") {
            match_brace_tok(after, "}}", 4)
        } else if let Some(after) = rest.strip_prefix('{') {
            match_brace_tok(after, "}", 2)
        } else if b[i] == b'%' {
            match_printf_bytes(&b[i..]).map(|l| (ProtectedTokenKind::Placeholder, l))
        } else if rest.starts_with("https://") || rest.starts_with("http://") {
            match_url_bytes(&b[i..]).map(|l| (ProtectedTokenKind::Url, l))
        } else if i == 0
            || !input[..i]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric)
        {
            match_id_or_number(rest)
        } else {
            None
        };

        if let Some((kind, len)) = matched {
            let idx = tokens.len();
            tokens.push(ProtectedToken {
                kind,
                text: String::from(&input[i..i + len]),
            });
            let _ = fmt::write(
                &mut out,
                format_args!("{SENTINEL_START}{idx}{SENTINEL_END}"),
            );
            i += len;
        } else {
            let ch = rest.chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    (out, tokens)
}

fn match_brace_tok(
    after_open: &str,
    close: &str,
    overhead: usize,
) -> Option<(ProtectedTokenKind, usize)> {
    let rel = after_open.find(close)?;
    if rel > 0
        && after_open[..rel]
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'_' | b'-' | b'.' | b':'))
    {
        Some((ProtectedTokenKind::Placeholder, rel + overhead))
    } else {
        None
    }
}

fn match_printf_bytes(b: &[u8]) -> Option<usize> {
    let mut j = 1;
    while j < b.len() && (b[j].is_ascii_digit() || matches!(b[j], b'.' | b'$' | b'+' | b'-')) {
        j += 1;
    }
    (j < b.len()
        && matches!(
            b[j],
            b's' | b'd' | b'u' | b'f' | b'x' | b'X' | b'i' | b'c' | b'p'
        ))
    .then_some(j + 1)
}

fn match_url_bytes(b: &[u8]) -> Option<usize> {
    let mut j = 0;
    while j < b.len()
        && !b[j].is_ascii_whitespace()
        && !matches!(b[j], b')' | b']' | b'}' | b'>' | b'"' | b'\'')
    {
        j += 1;
    }
    while j > 0 && matches!(b[j - 1], b'.' | b',' | b';' | b':' | b'!' | b'?') {
        j -= 1;
    }
    (j > 7).then_some(j)
}

fn match_id_or_number(rest: &str) -> Option<(ProtectedTokenKind, usize)> {
    let b = rest.as_bytes();
    if b.is_empty() {
        return None;
    }
    let num_start = b[0].is_ascii_digit()
        || (matches!(b[0], b'$' | b'+' | b'-') && b.len() > 1 && b[1].is_ascii_digit());
    if num_start {
        let mut j = usize::from(!b[0].is_ascii_digit());
        while j < b.len() {
            let sep_digit = matches!(b[j], b'.' | b',' | b':' | b'-')
                && b.get(j + 1).is_some_and(u8::is_ascii_digit);
            if b[j].is_ascii_digit() || sep_digit {
                j += 1;
            } else if b[j] == b'%' {
                j += 1;
                break;
            } else {
                break;
            }
        }
        let u_start = j;
        while j < b.len() && b[j].is_ascii_alphabetic() {
            j += 1;
        }
        if j - u_start > 5 {
            j = u_start;
        }
        return Some((ProtectedTokenKind::Numeric, j));
    }
    if b[0].is_ascii_uppercase() {
        let (mut j, mut has_digit, mut has_sep) = (0, false, false);
        while j < b.len() {
            if b[j].is_ascii_uppercase() || b[j].is_ascii_digit() {
                has_digit |= b[j].is_ascii_digit();
                j += 1;
            } else if matches!(b[j], b'_' | b'-')
                && b.get(j + 1)
                    .is_some_and(|x| x.is_ascii_uppercase() || x.is_ascii_digit())
            {
                has_sep = true;
                j += 1;
            } else {
                break;
            }
        }
        if j >= 3 && has_sep && has_digit {
            return Some((ProtectedTokenKind::Identifier, j));
        }
    }
    None
}

fn apply_terminology_overrides(
    masked: &str,
    src: LanguageCode,
    dst: LanguageCode,
    rules: &[TerminologyOverride],
    base_idx: usize,
    applied: &mut Vec<String>,
) -> (String, Vec<String>) {
    let (mut cur, mut injected) = (String::from(masked), Vec::new());
    for r in rules {
        if r.source_lang != src || r.target_lang != dst || r.source_term.is_empty() {
            continue;
        }
        if let Some(next) = replace_term_with_sentinel(
            &cur,
            &r.source_term,
            r.case_sensitive,
            base_idx + injected.len(),
        ) {
            cur = next;
            injected.push(r.target_term.clone());
            applied.push(format!("{} -> {}", r.source_term, r.target_term));
        }
    }
    (cur, injected)
}

fn replace_term_with_sentinel(
    text: &str,
    term: &str,
    case_sensitive: bool,
    sentinel_idx: usize,
) -> Option<String> {
    let needle = if case_sensitive {
        String::from(term)
    } else {
        term.to_lowercase()
    };
    let hay = if case_sensitive {
        String::from(text)
    } else {
        text.to_lowercase()
    };
    if hay.len() != text.len() {
        return None;
    }
    let sentinel = format!("{SENTINEL_START}{sentinel_idx}{SENTINEL_END}");
    let (mut out, mut cursor, mut matched) = (String::with_capacity(text.len()), 0usize, false);
    while let Some(rel) = hay[cursor..].find(&needle) {
        let (pos, end) = (cursor + rel, cursor + rel + needle.len());
        let left_ok = pos == 0
            || !text[..pos]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric);
        let right_ok = end == text.len()
            || !text[end..]
                .chars()
                .next()
                .is_some_and(char::is_alphanumeric);
        if left_ok && right_ok {
            out.push_str(&text[cursor..pos]);
            out.push_str(&sentinel);
            cursor = end;
            matched = true;
        } else {
            let step = text[pos..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&text[cursor..pos + step]);
            cursor = pos + step;
        }
    }
    if !matched {
        return None;
    }
    out.push_str(&text[cursor..]);
    Some(out)
}

fn restore_protected_tokens(text: &str, tokens: &[&str]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == SENTINEL_START {
            let mut num = String::new();
            while let Some(&next) = chars.peek() {
                chars.next();
                if next == SENTINEL_END {
                    break;
                }
                num.push(next);
            }
            if let Ok(idx) = num.parse::<usize>()
                && let Some(tok) = tokens.get(idx)
            {
                out.push_str(tok);
                continue;
            }
        }
        out.push(ch);
    }
    out
}

fn has_only_sentinels_and_punct(text: &str) -> bool {
    let mut in_s = false;
    for ch in text.chars() {
        if ch == SENTINEL_START {
            in_s = true;
        } else if ch == SENTINEL_END {
            in_s = false;
        } else if !in_s && ch.is_alphabetic() {
            return false;
        }
    }
    true
}
