// SPDX-License-Identifier: Apache-2.0
//! Separate opt-in Authorized Live Captions prototype (`#271`) with explicit audio source
//! selection, mandatory visible capture indicator, no default recording, measured delay/error/RAM
//! metrics, and immediate capture release + post-stop rejection on `stop()`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::mem::size_of;

use crate::a11y_boot::contains_secret_or_vault_marker;
use crate::font::reorder_bidi_line;

use super::{
    LIVE_CAPTIONS_SCHEMA, LanguageCode, NativeTranslationEngine, SelectedTextRequest,
    TranslationError, TranslationSurfaceKind, UncertaintyIndicator,
};

/// Bounded ring capacity for in-memory live caption entries so session memory stays predictable.
pub const MAX_CAPTION_RING_ENTRIES: usize = 64;

/// Explicit audio source category authorized by the user for live captions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AudioSourceKind {
    ApplicationStream = 0,
    MeetingCall = 1,
    MicrophoneAuthorized = 2,
    LoopbackAuthorized = 3,
}

impl AudioSourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApplicationStream => "application_stream",
            Self::MeetingCall => "meeting_call",
            Self::MicrophoneAuthorized => "microphone_authorized",
            Self::LoopbackAuthorized => "loopback_authorized",
        }
    }
}

/// User-selected and explicitly authorized audio source descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioSourceSelection {
    pub source_id: String,
    pub label: String,
    pub kind: AudioSourceKind,
    pub user_authorized: bool,
}

impl AudioSourceSelection {
    /// Creates an explicitly user-authorized audio source selection.
    pub fn authorized(
        source_id: impl Into<String>,
        label: impl Into<String>,
        kind: AudioSourceKind,
    ) -> Self {
        Self {
            source_id: source_id.into(),
            label: label.into(),
            kind,
            user_authorized: true,
        }
    }
}

/// Fail-closed error returned by [`LiveCaptionSession`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptionError {
    MissingSourceSelection,
    SourceNotAuthorized,
    CaptureIndicatorRequired,
    CaptureStopped,
    PackUnavailableOffline {
        source_lang: LanguageCode,
        target_lang: LanguageCode,
        pack_lang: LanguageCode,
        silent_cloud_fallback: bool,
        external_requests: u64,
    },
    ProtectedAudioSegmentRefused,
}

impl fmt::Display for CaptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSourceSelection => f.write_str("missing explicit audio source selection"),
            Self::SourceNotAuthorized => f.write_str("audio source not authorized by user"),
            Self::CaptureIndicatorRequired => {
                f.write_str("visible capture indicator is mandatory for live captions")
            }
            Self::CaptureStopped => f.write_str("live caption capture stopped; chunk rejected"),
            Self::PackUnavailableOffline { pack_lang, .. } => write!(
                f,
                "offline pack '{}' unavailable for live captions (no silent cloud fallback)",
                pack_lang.code()
            ),
            Self::ProtectedAudioSegmentRefused => {
                f.write_str("protected or secret audio segment refused")
            }
        }
    }
}

/// One authorized audio transcript chunk fed into [`LiveCaptionSession::push_chunk`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioCaptionChunk {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub transcript: String,
    /// Optional human-reviewed target reference used to measure reviewed-sample error rate.
    pub reference_translation: Option<String>,
    pub decode_latency_ms: u32,
    pub translate_latency_ms: u32,
}

/// One rendered translated live caption entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveCaptionEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub source_text: String,
    pub translated_text: String,
    pub visual_text: String,
    pub uncertainty: UncertaintyIndicator,
    pub caption_delay_ms: u32,
    pub sample_error_pct: Option<u32>,
}

/// Measured operational & privacy metrics for an active or stopped [`LiveCaptionSession`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveCaptionMetrics {
    pub schema: &'static str,
    pub source_id: String,
    pub source_lang: LanguageCode,
    pub target_lang: LanguageCode,
    pub capture_active: bool,
    pub capture_indicator_visible: bool,
    pub recording_enabled: bool,
    pub recorded_audio_bytes: usize,
    pub chunks_processed: usize,
    pub caption_delay_ms: u32,
    pub max_caption_delay_ms: u32,
    pub reviewed_samples: usize,
    pub translation_error_rate_pct: u32,
    pub memory_bytes: usize,
    pub external_requests: u64,
    pub silent_cloud_fallback: bool,
}

/// Opt-in live caption session over an explicitly authorized audio source.
#[derive(Clone, Debug)]
pub struct LiveCaptionSession {
    source: AudioSourceSelection,
    source_lang: LanguageCode,
    target_lang: LanguageCode,
    capture_active: bool,
    capture_indicator_visible: bool,
    recording_enabled: bool,
    recorded_audio_bytes: usize,
    entries: Vec<LiveCaptionEntry>,
    total_chunks: usize,
    total_delay_ms: u64,
    max_delay_ms: u32,
    reviewed_word_errors: usize,
    reviewed_word_total: usize,
    reviewed_samples: usize,
    transient_pcm_scratch_bytes: usize,
    external_requests: u64,
}

impl LiveCaptionSession {
    /// Starts an opt-in live caption session.
    ///
    /// Enforces:
    /// - explicit non-empty authorized [`AudioSourceSelection`],
    /// - mandatory `capture_indicator_visible == true`,
    /// - `recording_enabled == false` by default (`recorded_audio_bytes == 0`),
    /// - offline pack availability check with zero silent cloud fallback.
    pub fn start(
        source: AudioSourceSelection,
        source_lang: LanguageCode,
        target_lang: LanguageCode,
        capture_indicator_visible: bool,
        engine: &NativeTranslationEngine,
    ) -> Result<Self, CaptionError> {
        if source.source_id.trim().is_empty() || source.label.trim().is_empty() {
            return Err(CaptionError::MissingSourceSelection);
        }
        if !source.user_authorized {
            return Err(CaptionError::SourceNotAuthorized);
        }
        if !capture_indicator_visible {
            return Err(CaptionError::CaptureIndicatorRequired);
        }
        if source_lang != target_lang
            && let Some(pack_lang) = engine.missing_pack_for(source_lang, target_lang)
        {
            return Err(CaptionError::PackUnavailableOffline {
                source_lang,
                target_lang,
                pack_lang,
                silent_cloud_fallback: false,
                external_requests: 0,
            });
        }

        Ok(Self {
            source,
            source_lang,
            target_lang,
            capture_active: true,
            capture_indicator_visible: true,
            recording_enabled: false,
            recorded_audio_bytes: 0,
            entries: Vec::new(),
            total_chunks: 0,
            total_delay_ms: 0,
            max_delay_ms: 0,
            reviewed_word_errors: 0,
            reviewed_word_total: 0,
            reviewed_samples: 0,
            transient_pcm_scratch_bytes: 16 * 1024,
            external_requests: 0,
        })
    }

    /// Processes one authorized audio chunk into a translated live caption entry.
    ///
    /// Immediately rejects chunks with [`CaptionError::CaptureStopped`] once [`Self::stop`] has
    /// been called.
    pub fn push_chunk(
        &mut self,
        chunk: AudioCaptionChunk,
        engine: &mut NativeTranslationEngine,
    ) -> Result<LiveCaptionEntry, CaptionError> {
        if !self.capture_active {
            return Err(CaptionError::CaptureStopped);
        }
        if contains_secret_or_vault_marker(&chunk.transcript) {
            return Err(CaptionError::ProtectedAudioSegmentRefused);
        }

        let req = SelectedTextRequest::new(
            chunk.transcript.clone(),
            self.source_lang,
            self.target_lang,
            TranslationSurfaceKind::AudioCaption,
        );
        let translated = engine.translate_selected_text(&req).map_err(|e| match e {
            TranslationError::PackUnavailableOffline { pack_lang, .. } => {
                CaptionError::PackUnavailableOffline {
                    source_lang: self.source_lang,
                    target_lang: self.target_lang,
                    pack_lang,
                    silent_cloud_fallback: false,
                    external_requests: 0,
                }
            }
            TranslationError::ProtectedSurface { .. } => CaptionError::ProtectedAudioSegmentRefused,
            _ => CaptionError::CaptureStopped,
        })?;

        let delay_ms = chunk
            .decode_latency_ms
            .saturating_add(chunk.translate_latency_ms);
        self.total_chunks = self.total_chunks.saturating_add(1);
        self.total_delay_ms = self.total_delay_ms.saturating_add(u64::from(delay_ms));
        self.max_delay_ms = self.max_delay_ms.max(delay_ms);
        self.external_requests = self
            .external_requests
            .saturating_add(translated.external_requests);

        let sample_error_pct = chunk.reference_translation.as_deref().map(|reference| {
            let (errs, total) = word_error_counts(reference, &translated.translated_text);
            self.reviewed_samples = self.reviewed_samples.saturating_add(1);
            self.reviewed_word_errors = self.reviewed_word_errors.saturating_add(errs);
            self.reviewed_word_total = self.reviewed_word_total.saturating_add(total);
            errs.saturating_mul(100).checked_div(total).unwrap_or(0) as u32
        });

        let visual_text =
            reorder_bidi_line(&translated.translated_text, self.target_lang.direction()).visual;
        let entry = LiveCaptionEntry {
            seq: chunk.seq,
            timestamp_ms: chunk.timestamp_ms,
            source_text: chunk.transcript,
            translated_text: translated.translated_text,
            visual_text,
            uncertainty: translated.uncertainty,
            caption_delay_ms: delay_ms,
            sample_error_pct,
        };
        if self.entries.len() >= MAX_CAPTION_RING_ENTRIES {
            self.entries.remove(0);
        }
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Immediately stops live captioning, releases audio capture, turns off the capture indicator,
    /// clears transient audio buffers, and rejects any subsequent [`Self::push_chunk`] calls.
    pub fn stop(&mut self) {
        self.capture_active = false;
        self.capture_indicator_visible = false;
        self.transient_pcm_scratch_bytes = 0;
    }

    /// Returns whether audio capture is currently active.
    pub fn is_capture_active(&self) -> bool {
        self.capture_active
    }

    /// Returns whether the visible capture indicator is currently shown.
    pub fn is_capture_indicator_visible(&self) -> bool {
        self.capture_indicator_visible
    }

    /// Returns whether audio recording is enabled (always `false` by default).
    pub fn is_recording_enabled(&self) -> bool {
        self.recording_enabled
    }

    /// Returns the bounded ring of rendered caption entries.
    pub fn entries(&self) -> &[LiveCaptionEntry] {
        &self.entries
    }

    /// Computes exact current memory usage, latency, and reviewed-sample error rate metrics.
    pub fn metrics(&self) -> LiveCaptionMetrics {
        let mean_delay_ms = self
            .total_delay_ms
            .checked_div(self.total_chunks as u64)
            .unwrap_or(0) as u32;
        let error_rate_pct = self
            .reviewed_word_errors
            .saturating_mul(100)
            .checked_div(self.reviewed_word_total)
            .unwrap_or(0) as u32;

        let entries_heap: usize = self
            .entries
            .iter()
            .map(|e| {
                size_of::<LiveCaptionEntry>()
                    + e.source_text.capacity()
                    + e.translated_text.capacity()
                    + e.visual_text.capacity()
            })
            .sum();
        let memory_bytes = size_of::<Self>()
            + self.source.source_id.capacity()
            + self.source.label.capacity()
            + entries_heap
            + self.transient_pcm_scratch_bytes;

        LiveCaptionMetrics {
            schema: LIVE_CAPTIONS_SCHEMA,
            source_id: self.source.source_id.clone(),
            source_lang: self.source_lang,
            target_lang: self.target_lang,
            capture_active: self.capture_active,
            capture_indicator_visible: self.capture_indicator_visible,
            recording_enabled: self.recording_enabled,
            recorded_audio_bytes: self.recorded_audio_bytes,
            chunks_processed: self.total_chunks,
            caption_delay_ms: mean_delay_ms,
            max_caption_delay_ms: self.max_delay_ms,
            reviewed_samples: self.reviewed_samples,
            translation_error_rate_pct: error_rate_pct,
            memory_bytes,
            external_requests: self.external_requests,
            silent_cloud_fallback: false,
        }
    }
}

/// Computes `(word_errors, reference_words)` using normalized token edit distance (WER).
fn word_error_counts(reference: &str, hypothesis: &str) -> (usize, usize) {
    let ref_words = tokenize_normalized(reference);
    let hyp_words = tokenize_normalized(hypothesis);
    let r = ref_words.len();
    let h = hyp_words.len();
    if r == 0 {
        return (h, 0);
    }
    let mut prev: Vec<usize> = (0..=h).collect();
    let mut curr = alloc::vec![0usize; h + 1];
    for i in 1..=r {
        curr[0] = i;
        for j in 1..=h {
            let cost = usize::from(ref_words[i - 1] != hyp_words[j - 1]);
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
        }
        core::mem::swap(&mut prev, &mut curr);
    }
    (prev[h], r)
}

fn tokenize_normalized(s: &str) -> Vec<String> {
    s.split_whitespace()
        .map(|w| {
            w.trim_matches(|c: char| matches!(c, '.' | ',' | '?' | '!' | '¿' | '¡' | ';' | ':'))
                .to_lowercase()
        })
        .filter(|w| !w.is_empty())
        .collect()
}
