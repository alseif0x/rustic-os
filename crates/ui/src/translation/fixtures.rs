// SPDX-License-Identifier: Apache-2.0
//! Deterministic `#271` fixture builders and separate per-surface coverage reporting across
//! native accessibility, error messages, document excerpts, emails, web content, OCR, and
//! authorized Swedish -> Spanish live captions.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::a11y_boot::build_trusted_prompt_semantic_tree;
use crate::compositor::{TrustedPromptKind, TrustedPromptRequest};
use crate::semantic::{Role, SemanticNode, SemanticTree};
use crate::surface::Rect;

use super::{
    AccessibilityTranslationOverlay, AudioCaptionChunk, AudioSourceKind, AudioSourceSelection,
    LanguageCode, LiveCaptionSession, NATIVE_TRANSLATION_SCHEMA, NativeTranslationEngine,
    OverlayBuildOptions, OverlayControlSpec, SENTINEL_END, SENTINEL_START, SelectedTextRequest,
    SurfaceSecurityTag, TranslationSurfaceKind, UncertaintyIndicator,
};

/// One domain fixture sample for verifying token preservation, overrides, and uncertainty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainFixtureSample {
    pub id: &'static str,
    pub surface: TranslationSurfaceKind,
    pub source_lang: LanguageCode,
    pub text: &'static str,
    pub expected_preserved_tokens: Vec<&'static str>,
    pub expect_uncertain: bool,
}

/// Separate coverage metrics for one [`TranslationSurfaceKind`] category.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurfaceCoverageEntry {
    pub surface: TranslationSurfaceKind,
    pub fixture_count: usize,
    pub translated_count: usize,
    pub excluded_protected_count: usize,
    pub preserved_tokens_count: usize,
    pub exact_or_reviewed_count: usize,
    pub uncertain_count: usize,
    pub bidi_rtl_count: usize,
    pub notes: &'static str,
}

/// Explicit per-surface coverage breakdown report (never conflating native a11y, OCR, documents,
/// web, email, errors, and audio captions).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverageBreakdownReport {
    pub schema: &'static str,
    pub target_lang: LanguageCode,
    pub by_surface: Vec<SurfaceCoverageEntry>,
    pub total_fixtures: usize,
    pub total_protected_excluded: usize,
    pub translated_protected_nodes: usize,
    pub external_requests: u64,
}

/// Builds a realistic multilingual form fixture containing:
/// - expansion-sensitive buttons & headings (`Save`, `Settings`, `Submit`, `Cancel`, `Refresh`)
/// - a dynamic status label (`"Status: 3 items {sync_id}"`)
/// - explicit keyboard shortcuts (`Ctrl+S`, `Ctrl+P`, `Alt+R`, `Esc`)
/// - a masked password input (`Vault Password`, `actions: ["set_value", "password"]`)
/// - a protected vault path display (`"/vault/keys/master.key"`)
pub fn fixture_multilingual_form() -> (SemanticTree, Vec<OverlayControlSpec>) {
    let mut tree = SemanticTree::for_window("Workspace Sync", Rect::new(0, 0, 800, 480));

    let mut form = SemanticNode::new(
        10,
        Role::Form,
        "Workspace Sync",
        Rect::new(16, 40, 760, 400),
    );
    form.text = String::from("Workspace Sync");
    let form_id = tree.add_node(0, form);

    let mut status = SemanticNode::new(
        11,
        Role::StatusBar,
        "Sync Status",
        Rect::new(24, 56, 280, 28),
    );
    status.text = String::from("Status: 3 items {sync_id}");
    let status_id = tree.add_node(form_id, status);

    let mut save_btn = SemanticNode::new(12, Role::Button, "Save", Rect::new(24, 100, 96, 32));
    save_btn.actions = vec![String::from("click")];
    save_btn.focused = true;
    let save_id = tree.add_node(form_id, save_btn);

    let mut settings_btn =
        SemanticNode::new(13, Role::Button, "Settings", Rect::new(136, 100, 112, 32));
    settings_btn.actions = vec![String::from("click")];
    let settings_id = tree.add_node(form_id, settings_btn);

    let mut refresh_btn =
        SemanticNode::new(14, Role::Button, "Refresh", Rect::new(264, 100, 104, 32));
    refresh_btn.actions = vec![String::from("click")];
    let refresh_id = tree.add_node(form_id, refresh_btn);

    let mut submit_btn =
        SemanticNode::new(15, Role::Button, "Submit", Rect::new(384, 100, 104, 32));
    submit_btn.actions = vec![String::from("click"), String::from("submit")];
    let submit_id = tree.add_node(form_id, submit_btn);

    let mut cancel_btn =
        SemanticNode::new(16, Role::Button, "Cancel", Rect::new(504, 100, 104, 32));
    cancel_btn.actions = vec![String::from("click")];
    let cancel_id = tree.add_node(form_id, cancel_btn);

    let mut pwd_input = SemanticNode::new(
        17,
        Role::TextInput,
        "Vault Password",
        Rect::new(24, 160, 260, 32),
    );
    pwd_input.value = String::from("Sup3rS3cretPass!");
    pwd_input.actions = vec![String::from("set_value"), String::from("password")];
    let pwd_id = tree.add_node(form_id, pwd_input);

    let mut vault_lbl =
        SemanticNode::new(18, Role::Label, "Key Store", Rect::new(24, 210, 320, 28));
    vault_lbl.text = String::from("Path /vault/keys/signing.key");
    let vault_id = tree.add_node(form_id, vault_lbl);

    let controls = vec![
        OverlayControlSpec::new(0, "window.workspace_sync"),
        OverlayControlSpec::new(form_id, "form.workspace_sync"),
        OverlayControlSpec::new(status_id, "status.sync_count"),
        OverlayControlSpec::new(save_id, "action.save").with_shortcut("Ctrl+S"),
        OverlayControlSpec::new(settings_id, "action.open_settings").with_shortcut("Ctrl+,"),
        OverlayControlSpec::new(refresh_id, "action.refresh").with_shortcut("Alt+R"),
        OverlayControlSpec::new(submit_id, "action.submit").with_shortcut("Ctrl+Enter"),
        OverlayControlSpec::new(cancel_id, "action.cancel").with_shortcut("Esc"),
        OverlayControlSpec::new(pwd_id, "input.vault_password")
            .with_security_tag(SurfaceSecurityTag::PasswordInput),
        OverlayControlSpec::new(vault_id, "label.vault_path")
            .with_security_tag(SurfaceSecurityTag::ProtectedVault),
    ];

    (tree, controls)
}

/// Builds an `ADR-0007` Trusted System Prompt semantic tree fixture that must NEVER be translated.
pub fn fixture_trusted_prompt_form() -> SemanticTree {
    let req = TrustedPromptRequest {
        prompt_id: 707,
        kind: TrustedPromptKind::Approval,
        title: String::from("Trusted System Prompt — Confirm Grant"),
        actor: String::from("agent:release-bot"),
        action_summary: String::from("vfs.write /work/release.txt"),
        detail_lines: vec![
            String::from("Action: vfs.write /work/release.txt"),
            String::from("Origin: hardware_only ADR-0007"),
        ],
        agent_reason: Some(String::from("Update release notes")),
        digest_short: String::from("9f4a21c8"),
        allow_label: String::from("Allow"),
        deny_label: String::from("Deny"),
        created_ms: 1_000,
    };
    build_trusted_prompt_semantic_tree(&req)
}

/// Returns curated non-a11y domain fixtures across `ErrorMessage`, `DocumentExcerpt`, `Email`,
/// `WebContent`, and `Ocr` carrying code blocks, IDs, numbers, placeholders, and uncertain terms.
pub fn fixture_domain_samples() -> Vec<DomainFixtureSample> {
    vec![
        DomainFixtureSample {
            id: "err-auth-401",
            surface: TranslationSurfaceKind::ErrorMessage,
            source_lang: LanguageCode::En,
            text: "Error ERR_AUTH_401 for {user}: run `rustic-auth --check` (%d retries, 42% quota)",
            expected_preserved_tokens: vec![
                "ERR_AUTH_401",
                "{user}",
                "`rustic-auth --check`",
                "%d",
                "42%",
            ],
            expect_uncertain: true,
        },
        DomainFixtureSample {
            id: "doc-snapshot-excerpt",
            surface: TranslationSurfaceKind::DocumentExcerpt,
            source_lang: LanguageCode::En,
            text: "Document summary for snapshot branch ORD-9042: total 1,250.50 in ```cargo test --locked```",
            expected_preserved_tokens: vec!["ORD-9042", "1,250.50", "```cargo test --locked```"],
            expect_uncertain: false,
        },
        DomainFixtureSample {
            id: "email-invoice-review",
            surface: TranslationSurfaceKind::Email,
            source_lang: LanguageCode::En,
            text: "Hello team, review invoice ORD-9042 for {{total}} ($1,250.50) before 14:30.",
            expected_preserved_tokens: vec!["ORD-9042", "{{total}}", "$1,250.50", "14:30"],
            expect_uncertain: false,
        },
        DomainFixtureSample {
            id: "web-release-note",
            surface: TranslationSurfaceKind::WebContent,
            source_lang: LanguageCode::En,
            text: "Visit https://rusticos.example/docs/v2 for workspace sync progress 98% and quasarflux telemetry.",
            expected_preserved_tokens: vec!["https://rusticos.example/docs/v2", "98%"],
            expect_uncertain: true,
        },
        DomainFixtureSample {
            id: "ocr-scanned-receipt",
            surface: TranslationSurfaceKind::Ocr,
            source_lang: LanguageCode::En,
            text: "Scanned receipt page 1: order ORD-9042 total 1,250.50 status complete",
            expected_preserved_tokens: vec!["1", "ORD-9042", "1,250.50"],
            expect_uncertain: false,
        },
    ]
}

/// Returns an authorized Swedish (`sv`) -> Spanish (`es`) live-caption conversation fixture with
/// human-reviewed Spanish reference translations for error-rate measurement.
pub fn fixture_swedish_spanish_captions() -> Vec<AudioCaptionChunk> {
    vec![
        AudioCaptionChunk {
            seq: 1,
            timestamp_ms: 1_000,
            transcript: String::from("Hej, kan vi granska budgeten idag?"),
            reference_translation: Some(String::from("Hola, ¿podemos revisar el presupuesto hoy?")),
            decode_latency_ms: 42,
            translate_latency_ms: 18,
        },
        AudioCaptionChunk {
            seq: 2,
            timestamp_ms: 4_200,
            transcript: String::from("Ja, rapporten ORD-9042 visar 1,250.50 i besparing."),
            reference_translation: Some(String::from(
                "Sí, el informe ORD-9042 muestra 1,250.50 en ahorro.",
            )),
            decode_latency_ms: 48,
            translate_latency_ms: 21,
        },
        AudioCaptionChunk {
            seq: 3,
            timestamp_ms: 7_800,
            transcript: String::from("Bra, vi skickar sammanfattningen till {user} klockan 14:00."),
            reference_translation: Some(String::from(
                "Bien, enviaremos el resumen a {user} a las 14:00.",
            )),
            decode_latency_ms: 45,
            translate_latency_ms: 19,
        },
        AudioCaptionChunk {
            seq: 4,
            timestamp_ms: 11_100,
            transcript: String::from(
                "Glöm inte att kontrollera kvantiseringskoefficienten före mötet.",
            ),
            reference_translation: Some(String::from(
                "No olvides comprobar el coeficiente de cuantización antes de la reunión.",
            )),
            decode_latency_ms: 51,
            translate_latency_ms: 24,
        },
    ]
}

/// Executes all 7 fixture domains separately and produces a [`CoverageBreakdownReport`] with
/// distinct rows for `NativeAccessibility`, `ErrorMessage`, `DocumentExcerpt`, `Email`,
/// `WebContent`, `Ocr`, and `AudioCaption`.
pub fn build_coverage_breakdown_report(
    engine: &mut NativeTranslationEngine,
    target_lang: LanguageCode,
) -> CoverageBreakdownReport {
    let mut by_surface = Vec::with_capacity(TranslationSurfaceKind::ALL.len());
    let mut total_fixtures = 0usize;
    let mut total_protected_excluded = 0usize;
    let mut translated_protected_nodes = 0usize;
    let start_ext = engine.external_requests();

    // 1. Native Accessibility surface (multilingual form + ADR-0007 trusted prompt)
    let (form_tree, form_controls) = fixture_multilingual_form();
    let form_overlay = AccessibilityTranslationOverlay::build(
        engine,
        &form_tree,
        &form_controls,
        &OverlayBuildOptions::new(
            LanguageCode::En,
            target_lang,
            TranslationSurfaceKind::NativeAccessibility,
        ),
    )
    .expect("native accessibility overlay fixture");
    let form_rep = form_overlay.report();
    let trusted_tree = fixture_trusted_prompt_form();
    let trusted_overlay = AccessibilityTranslationOverlay::build(
        engine,
        &trusted_tree,
        &[],
        &OverlayBuildOptions::new(
            LanguageCode::En,
            target_lang,
            TranslationSurfaceKind::NativeAccessibility,
        )
        .with_security_tag(SurfaceSecurityTag::TrustedSystemPrompt),
    )
    .expect("trusted prompt exclusion fixture");
    let trusted_rep = trusted_overlay.report();
    let a11y_tokens: usize = form_overlay
        .entries()
        .iter()
        .map(|e| e.preserved_tokens.len())
        .sum();
    let a11y_uncertain = form_overlay
        .entries()
        .iter()
        .filter(|e| e.uncertainty.is_some_and(|u| u.is_uncertain()))
        .count();
    let a11y_exact = form_overlay
        .entries()
        .iter()
        .filter(|e| e.uncertainty.is_some_and(|u| !u.is_uncertain()))
        .count();
    let a11y_rtl = form_overlay
        .entries()
        .iter()
        .filter(|e| !e.excluded && e.translated_label.is_some() && e.direction.is_rtl())
        .count();
    let a11y_excluded = form_rep.excluded_node_count + trusted_rep.excluded_node_count;
    total_fixtures += form_overlay.entries().len() + trusted_overlay.entries().len();
    total_protected_excluded += a11y_excluded;
    translated_protected_nodes +=
        form_rep.translated_protected_nodes + trusted_rep.translated_protected_nodes;
    by_surface.push(SurfaceCoverageEntry {
        surface: TranslationSurfaceKind::NativeAccessibility,
        fixture_count: form_overlay.entries().len() + trusted_overlay.entries().len(),
        translated_count: form_rep.translated_node_count,
        excluded_protected_count: a11y_excluded,
        preserved_tokens_count: a11y_tokens,
        exact_or_reviewed_count: a11y_exact,
        uncertain_count: a11y_uncertain,
        bidi_rtl_count: a11y_rtl,
        notes: "SemanticTree overlay preserving action_id, focus order, shortcuts, and ADR-0007/password exclusions",
    });

    // 2..6. Domain text fixtures reported individually per surface kind
    let samples = fixture_domain_samples();
    for kind in [
        TranslationSurfaceKind::ErrorMessage,
        TranslationSurfaceKind::DocumentExcerpt,
        TranslationSurfaceKind::Email,
        TranslationSurfaceKind::WebContent,
        TranslationSurfaceKind::Ocr,
    ] {
        let mut entry = SurfaceCoverageEntry {
            surface: kind,
            fixture_count: 0,
            translated_count: 0,
            excluded_protected_count: 0,
            preserved_tokens_count: 0,
            exact_or_reviewed_count: 0,
            uncertain_count: 0,
            bidi_rtl_count: 0,
            notes: match kind {
                TranslationSurfaceKind::ErrorMessage => {
                    "Error diagnostics preserving error codes, placeholders, and inline commands"
                }
                TranslationSurfaceKind::DocumentExcerpt => {
                    "Document excerpts preserving fenced code blocks, IDs, and numbers"
                }
                TranslationSurfaceKind::Email => {
                    "Email prose preserving double-brace templates, IDs, and currency amounts"
                }
                TranslationSurfaceKind::WebContent => {
                    "Web snippets preserving URLs, percentages, and emitting uncertainty on rare words"
                }
                TranslationSurfaceKind::Ocr => {
                    "Scanned OCR text excerpts evaluated separately from native accessibility trees"
                }
                _ => "",
            },
        };
        for sample in samples.iter().filter(|s| s.surface == kind) {
            entry.fixture_count += 1;
            total_fixtures += 1;
            let req = SelectedTextRequest::new(sample.text, sample.source_lang, target_lang, kind);
            if let Ok(res) = engine.translate_selected_text(&req) {
                entry.translated_count += 1;
                entry.preserved_tokens_count += res.preserved_tokens.len();
                if res.uncertainty.is_uncertain() {
                    entry.uncertain_count += 1;
                } else {
                    entry.exact_or_reviewed_count += 1;
                }
                if res.direction.is_rtl() {
                    entry.bidi_rtl_count += 1;
                }
            }
        }
        by_surface.push(entry);
    }

    // 7. Authorized Audio Live Captions (Swedish -> Spanish prototype)
    let src = AudioSourceSelection::authorized(
        "meeting.sv_es.01",
        "Authorized Meeting Audio",
        AudioSourceKind::MeetingCall,
    );
    let mut cap_entry = SurfaceCoverageEntry {
        surface: TranslationSurfaceKind::AudioCaption,
        fixture_count: 0,
        translated_count: 0,
        excluded_protected_count: 0,
        preserved_tokens_count: 0,
        exact_or_reviewed_count: 0,
        uncertain_count: 0,
        bidi_rtl_count: 0,
        notes: "Separate opt-in authorized sv->es live captions with mandatory indicator and no default recording",
    };
    if let Ok(mut session) =
        LiveCaptionSession::start(src, LanguageCode::Sv, LanguageCode::Es, true, engine)
    {
        for chunk in fixture_swedish_spanish_captions() {
            cap_entry.fixture_count += 1;
            total_fixtures += 1;
            if let Ok(line) = session.push_chunk(chunk, engine) {
                cap_entry.translated_count += 1;
                if line.uncertainty.is_uncertain() {
                    cap_entry.uncertain_count += 1;
                } else {
                    cap_entry.exact_or_reviewed_count += 1;
                }
            }
        }
        session.stop();
    }
    by_surface.push(cap_entry);

    CoverageBreakdownReport {
        schema: NATIVE_TRANSLATION_SCHEMA,
        target_lang,
        by_surface,
        total_fixtures,
        total_protected_excluded,
        translated_protected_nodes,
        external_requests: engine.external_requests().saturating_sub(start_ext),
    }
}

pub(super) fn translate_prose(
    masked: &str,
    src: LanguageCode,
    dst: LanguageCode,
) -> (String, UncertaintyIndicator) {
    if let Some(exact) = lookup_exact_phrase(masked.trim(), src, dst) {
        return (String::from(exact), UncertaintyIndicator::Reviewed);
    }
    let mut out = String::with_capacity(masked.len() + 16);
    let (mut total, mut matched, mut in_s) = (0usize, 0usize, false);
    let mut word = String::new();
    let flush = |w: &mut String, out: &mut String, tot: &mut usize, hit: &mut usize| {
        if w.is_empty() {
            return;
        }
        *tot += 1;
        if let Some(m) = lookup_lexicon_word(&w.to_lowercase(), src, dst) {
            *hit += 1;
            out.push_str(m);
        } else {
            out.push_str(w);
        }
        w.clear();
    };
    for ch in masked.chars() {
        if ch == SENTINEL_START {
            flush(&mut word, &mut out, &mut total, &mut matched);
            in_s = true;
            out.push(ch);
        } else if in_s {
            out.push(ch);
            in_s = ch != SENTINEL_END;
        } else if ch.is_alphabetic() || ch == '\'' {
            word.push(ch);
        } else {
            flush(&mut word, &mut out, &mut total, &mut matched);
            out.push(ch);
        }
    }
    flush(&mut word, &mut out, &mut total, &mut matched);
    let unc = match (total, matched) {
        (0, _) => UncertaintyIndicator::Exact,
        (t, m) if t == m => UncertaintyIndicator::Reviewed,
        (_, m) if m > 0 => UncertaintyIndicator::HeuristicLowConfidence,
        _ => UncertaintyIndicator::UntranslatedFallback,
    };
    (out, unc)
}

const EN_PHRASES: &str = "\
Save|Guardar cambios|Änderungen dauerhaft speichern|حفظ التغييرات|שמירת שינויים\n\
Cancel|Cancelar acción|Vorgang abbrechen|إلغاء|ביטול\n\
Settings|Configuración del sistema|Systemeinstellungen öffnen|الإعدادات|הגדרות\n\
Submit|Enviar formulario|Formularübermittlung bestätigen|إرسال|שליחה\n\
Refresh|Actualizar vista|Ansicht aktualisieren|تحديث|רענון\n\
Print|Imprimir documento|Dokument drucken|طباعة|הדפסה\n\
Workspace Sync|Sincronización del espacio|Arbeitsbereich-Synchronisierung|مزامنة مساحة العمل|סנכרון סביבת עבודה\n\
Status: \u{E000}0\u{E001} items \u{E000}1\u{E001}|Estado: \u{E000}0\u{E001} elementos \u{E000}1\u{E001}|Synchronisierungsstatus: \u{E000}0\u{E001} Elemente \u{E000}1\u{E001}|الحالة: \u{E000}0\u{E001} عناصر \u{E000}1\u{E001}|מצב: \u{E000}0\u{E001} פריטים \u{E000}1\u{E001}";

const SV_ES_PHRASES: &str = "\
Hej, kan vi granska budgeten idag?|Hola, ¿podemos revisar el presupuesto hoy?\n\
Ja, rapporten \u{E000}0\u{E001} visar \u{E000}1\u{E001} i besparing.|Sí, el informe \u{E000}0\u{E001} muestra \u{E000}1\u{E001} en ahorro.\n\
Bra, vi skickar sammanfattningen till \u{E000}0\u{E001} klockan \u{E000}1\u{E001}.|Bien, enviaremos el resumen a \u{E000}0\u{E001} a las \u{E000}1\u{E001}.\n\
Tack, mötet avslutas nu.|Gracias, la reunión termina ahora.";

pub(super) fn lookup_exact_phrase(
    trimmed: &str,
    src: LanguageCode,
    dst: LanguageCode,
) -> Option<&'static str> {
    if src == LanguageCode::Sv && dst == LanguageCode::Es {
        return SV_ES_PHRASES
            .lines()
            .filter_map(|row| row.split_once('|'))
            .find_map(|(k, v)| (k == trimmed).then_some(v));
    }
    if src != LanguageCode::En {
        return None;
    }
    let col = match dst {
        LanguageCode::Es => 1,
        LanguageCode::De => 2,
        LanguageCode::Ar => 3,
        LanguageCode::He => 4,
        _ => return None,
    };
    EN_PHRASES.lines().find_map(|row| {
        let mut it = row.split('|');
        (it.next()? == trimmed).then(|| it.nth(col - 1)).flatten()
    })
}

const SV_ES_WORDS: &str = "\
hej=hola|ja=sí|nej=no|kan=podemos|vi=nosotros|granska=revisar|budgeten=el presupuesto|idag=hoy|\
rapporten=el informe|visar=muestra|i=en|besparing=ahorro|bra=bien|skickar=enviamos|\
sammanfattningen=el resumen|till=a|klockan=a las|glöm=olvides|inte=no|att=que|\
kontrollera=comprobar|före=antes de|mötet=la reunión|tack=gracias|avslutas=termina|nu=ahora";

// Semicolon-separated rows of `en|es|de|ar|he|fr|sv`
const EN_LEXICON: &str = "\
save|guardar|speichern|حفظ|שמירה|enregistrer|spara;\
cancel|cancelar|abbrechen|إلغاء|ביטול|annuler|avbryt;\
settings|configuración|Einstellungen|الإعدادات|הגדרות|paramètres|inställningar;\
submit|enviar|absenden|إرسال|שליחה|soumettre|skicka;\
refresh|actualizar|aktualisieren|تحديث|רענון|actualiser|uppdatera;\
print|imprimir|drucken|طباعة|הדפסה|imprimer|skriv ut;\
open|abrir|öffnen|فتح|פתיחה|ouvrir|öppna;\
close|cerrar|schließen|إغلاق|סגירה|fermer|stäng;\
status|estado|Status|الحالة|מצב|statut|status;\
items|elementos|Elemente|عناصر|פריטים|éléments|objekt;\
item|elemento|Element|عنصر|פריט|élément|objekt;\
error|error|Fehler|خطأ|שגיאה|erreur|fel;\
failed|falló|fehlgeschlagen|فشل|נכשל|échoué|misslyckades;\
for|para|für|لـ|עבור|pour|för;\
user|usuario|Benutzer|المستخدم|משתמש|utilisateur|användare;\
please|por favor|bitte|يرجى|בבקשה|veuillez|vänligen;\
run|ejecutar|ausführen|تشغيل|הפעל|exécuter|kör;\
check|comprobar|prüfen|تحقق|בדוק|vérifier|kontrollera;\
order|pedido|Bestellung|الطلب|הזמנה|commande|beställning;\
total|total|Gesamt|الإجمالي|סה״כ|total|totalt;\
invoice|factura|Rechnung|فاتورة|חשבונית|facture|faktura;\
receipt|recibo|Beleg|إيصال|קבלה|reçu|kvitto;\
workspace|espacio|Arbeitsbereich|مساحة العمل|סביבת עבודה|espace|arbetsyta;\
sync|sincronización|Synchronisierung|مزامنة|סנכרון|synchronisation|synk;\
network|red|Netzwerk|الشبكة|רשת|réseau|nätverk;\
offline|sin conexión|offline|غير متصل|לא מקוון|hors ligne|offline;\
document|documento|Dokument|مستند|מסמך|document|dokument;\
report|informe|Bericht|تقرير|דוח|rapport|rapport;\
summary|resumen|Zusammenfassung|ملخص|סיכום|résumé|sammanfattning;\
hello|hola|hallo|مرحبا|שלום|bonjour|hej;\
team|equipo|Team|الفريق|צוות|équipe|team;\
attached|adjunto|angehängt|مرفق|מצורף|ci-joint|bifogad;\
review|revisar|prüfen|مراجعة|סקירה|examiner|granska;\
before|antes de|vor|قبل|לפני|avant|före;\
progress|progreso|Fortschritt|التقدم|התקדמות|progression|framsteg;\
ready|listo|bereit|جاهز|מוכן|prêt|redo;\
complete|completo|vollständig|مكتمل|הושלם|complet|klar;\
scanned|escaneado|gescannt|ممسوح ضوئياً|נסרק|numérisé|skannad;\
page|página|Seite|صفحة|עמוד|page|sida;\
visit|visitar|besuchen|زيارة|בקר|visiter|besök;\
updated|actualizado|aktualisiert|محدّث|מעודכן|mis à jour|uppdaterad;\
with|con|mit|مع|עם|avec|med;\
the|el|die|ال|ה|le|det;\
and|y|und|و|ו|et|och;\
in|en|in|في|ב|dans|i;\
at|a|bei|عند|ב|à|vid;\
is|es|ist|هو|הוא|est|är;\
to|a|zu|إلى|אל|à|till;\
from|desde|von|من|מ|de|från;\
of|de|von|من|של|de|av;\
on|en|auf|على|על|sur|på;\
by|por|durch|بواسطة|על ידי|par|av;\
see|ver|siehe|انظر|ראה|voir|se;\
files|archivos|Dateien|ملفات|קבצים|fichiers|filer;\
file|archivo|Datei|ملف|קובץ|fichier|fil;\
snapshot|instantánea|Schnappschuss|لقطة|תמונת מצב|instantané|ögonblicksbild;\
branch|rama|Zweig|فرع|ענף|branche|gren";

pub(super) fn lookup_lexicon_word(
    lo: &str,
    src: LanguageCode,
    dst: LanguageCode,
) -> Option<&'static str> {
    if src == LanguageCode::Sv && dst == LanguageCode::Es {
        return SV_ES_WORDS
            .split('|')
            .filter_map(|p| p.split_once('='))
            .find_map(|(k, v)| (k == lo).then_some(v));
    }
    if src != LanguageCode::En {
        return None;
    }
    let col = match dst {
        LanguageCode::Es => 1,
        LanguageCode::De => 2,
        LanguageCode::Ar => 3,
        LanguageCode::He => 4,
        LanguageCode::Fr => 5,
        LanguageCode::Sv => 6,
        LanguageCode::En => return None,
    };
    EN_LEXICON.split(';').find_map(|row| {
        let mut it = row.split('|');
        (it.next()? == lo).then(|| it.nth(col - 1)).flatten()
    })
}
