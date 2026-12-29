// SPDX-License-Identifier: Apache-2.0
//! Bounded Local Pattern Detector & Interval-Union Time Accounting (`#300`).
//!
//! Separates active effort, waiting, and idle gaps via interval-union merging so concurrent
//! overlapping tasks are NEVER double-counted (`double_counted_ms == 0`), explicitly rejects
//! ambiguous groupings, honors ignored steps, excluded projects, and permanent dismissals,
//! and surfaces sample count, confidence, and explicit assumptions on every candidate pattern.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::sha256;

use crate::approval::hex_encode_digest;
use crate::time_budget::observer::{
    DerivedSuggestionRecord, ObservedSemanticEvent, TimeBudgetObserver,
};
use crate::time_budget::{
    ActivityKind, DEFAULT_MAX_PATTERNS, DEFAULT_MAX_RETAINED_EVENTS, SemanticEventCategory,
    TIME_BUDGET_SCHEMA,
};

/// Bounded local configuration governing [`PatternDetector`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectorConfig {
    pub max_events: usize,
    pub max_patterns: usize,
    pub min_occurrences: usize,
    pub min_sequence_len: usize,
    pub max_sequence_len: usize,
    /// Maximum gap between consecutive active steps inside one episode (default 5 min).
    pub max_step_gap_ms: u64,
    /// Minimum uncategorized gap counted as an intra-session idle interruption (default 30 s).
    pub idle_gap_threshold_ms: u64,
    /// Maximum intra-session gap counted as idle rather than separate days/sessions (default 30 min).
    pub max_session_gap_ms: u64,
    /// Required dominance margin above 50% to accept a grouping as non-ambiguous.
    pub ambiguity_margin_pct: u8,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            max_events: DEFAULT_MAX_RETAINED_EVENTS,
            max_patterns: DEFAULT_MAX_PATTERNS,
            min_occurrences: 2,
            min_sequence_len: 2,
            max_sequence_len: 6,
            max_step_gap_ms: 5 * 60 * 1000,
            idle_gap_threshold_ms: 30 * 1000,
            max_session_gap_ms: 30 * 60 * 1000,
            ambiguity_margin_pct: 10,
        }
    }
}

/// Interval-merged time breakdown separating active effort, waiting, and idle gaps with
/// zero double-counting of overlapping concurrent tasks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TimeBreakdown {
    pub wall_span_ms: u64,
    pub active_ms: u64,
    pub waiting_ms: u64,
    pub idle_ms: u64,
    pub raw_active_sum_ms: u64,
    pub concurrent_overlap_removed_ms: u64,
    /// Structural invariant: MUST always equal `0`.
    pub double_counted_ms: u64,
}

/// Per-step summary inside a [`DetectedPattern`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatternStepSummary {
    pub category: SemanticEventCategory,
    pub median_active_ms: u64,
    pub app_id: String,
}

/// Candidate repetitive semantic sequence discovered strictly from local opted-in events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedPattern {
    pub fingerprint: String,
    pub project_id: String,
    pub app_id: String,
    pub task_lane: String,
    pub steps: Vec<SemanticEventCategory>,
    pub step_summaries: Vec<PatternStepSummary>,
    pub sample_count: usize,
    pub confidence_pct: u8,
    pub breakdown: TimeBreakdown,
    pub mean_active_per_occurrence_ms: u64,
    pub assumptions: Vec<String>,
}

/// Explicit outcome of evaluating one candidate episode grouping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupingOutcome {
    Accepted(DetectedPattern),
    RejectedAmbiguous {
        project_id: String,
        app_id: String,
        task_lane: String,
        reason: String,
        competing_sequences: Vec<Vec<SemanticEventCategory>>,
        sample_count: usize,
    },
    SkippedDismissed {
        fingerprint: String,
    },
    SkippedInsufficientSamples {
        sample_count: usize,
    },
}

/// Bounded local analysis output returned by [`PatternDetector::analyze`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectionReport {
    pub schema_version: String,
    pub events_scanned: usize,
    pub events_truncated_by_bound: usize,
    pub overall_breakdown: TimeBreakdown,
    pub patterns: Vec<DetectedPattern>,
    pub rejected_groupings: Vec<GroupingOutcome>,
    pub skipped_dismissed_count: usize,
    pub skipped_excluded_count: usize,
}

/// Bounded local repetitive-pattern detector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatternDetector {
    pub config: DetectorConfig,
}

impl Default for PatternDetector {
    fn default() -> Self {
        Self::new(DetectorConfig::default())
    }
}

impl PatternDetector {
    /// Creates a bounded local detector with the supplied [`DetectorConfig`].
    pub fn new(config: DetectorConfig) -> Self {
        Self { config }
    }

    /// Runs bounded local pattern detection and interval-union time accounting against `observer`.
    pub fn analyze(&self, observer: &mut TimeBudgetObserver) -> DetectionReport {
        let all_events = observer.events();
        let total = all_events.len();
        let start_idx = total.saturating_sub(self.config.max_events);
        let events_truncated_by_bound = start_idx;
        let bounded_slice = &all_events[start_idx..];
        let events_scanned = bounded_slice.len();

        let mut eligible: Vec<ObservedSemanticEvent> = Vec::new();
        let mut skipped_excluded_count = 0usize;
        for ev in bounded_slice {
            if observer.excluded_projects().contains(&ev.project_id)
                || observer.ignored_steps().contains(&ev.category)
            {
                skipped_excluded_count += 1;
                continue;
            }
            eligible.push(ev.clone());
        }

        let overall_breakdown = compute_time_breakdown(
            &eligible,
            self.config.idle_gap_threshold_ms,
            self.config.max_session_gap_ms,
        );

        // Group events by (project_id, app_id, task_lane) so concurrent workflows stay separated.
        let mut groups: BTreeMap<(String, String, String), Vec<ObservedSemanticEvent>> =
            BTreeMap::new();
        for ev in &eligible {
            groups
                .entry((
                    ev.project_id.clone(),
                    ev.app_id.clone(),
                    ev.task_lane.clone(),
                ))
                .or_default()
                .push(ev.clone());
        }

        let mut patterns = Vec::new();
        let mut rejected_groupings = Vec::new();
        let mut skipped_dismissed_count = 0usize;

        for ((project_id, app_id, task_lane), mut lane_events) in groups {
            lane_events.sort_by(|a, b| {
                a.start_ms
                    .cmp(&b.start_ms)
                    .then_with(|| a.end_ms.cmp(&b.end_ms))
                    .then_with(|| a.event_id.cmp(&b.event_id))
            });

            let episodes = segment_active_episodes(&lane_events, &self.config);
            if episodes.is_empty() {
                continue;
            }

            let outcome = self.evaluate_lane_episodes(
                &project_id,
                &app_id,
                &task_lane,
                &episodes,
                &lane_events,
                observer,
            );
            match outcome {
                GroupingOutcome::Accepted(pattern) => {
                    if patterns.len() < self.config.max_patterns {
                        observer.register_derived_suggestion(DerivedSuggestionRecord {
                            fingerprint: pattern.fingerprint.clone(),
                            project_id: pattern.project_id.clone(),
                            app_id: pattern.app_id.clone(),
                            steps: pattern.steps.clone(),
                            sample_count: pattern.sample_count,
                            confidence_pct: pattern.confidence_pct,
                        });
                        patterns.push(pattern);
                    }
                }
                GroupingOutcome::SkippedDismissed { .. } => {
                    skipped_dismissed_count += 1;
                }
                GroupingOutcome::RejectedAmbiguous { .. } => {
                    rejected_groupings.push(outcome);
                }
                GroupingOutcome::SkippedInsufficientSamples { .. } => {}
            }
        }

        DetectionReport {
            schema_version: String::from(TIME_BUDGET_SCHEMA),
            events_scanned,
            events_truncated_by_bound,
            overall_breakdown,
            patterns,
            rejected_groupings,
            skipped_dismissed_count,
            skipped_excluded_count,
        }
    }

    /// Evaluates an explicit list of candidate step sequences to verify whether they form an
    /// unambiguous pattern or must be rejected as [`GroupingOutcome::RejectedAmbiguous`].
    pub fn evaluate_grouping(
        &self,
        project_id: &str,
        app_id: &str,
        task_lane: &str,
        candidate_sequences: &[Vec<SemanticEventCategory>],
    ) -> GroupingOutcome {
        let valid: Vec<&Vec<SemanticEventCategory>> = candidate_sequences
            .iter()
            .filter(|seq| {
                seq.len() >= self.config.min_sequence_len
                    && seq.len() <= self.config.max_sequence_len
            })
            .collect();
        let total_episodes = valid.len();
        if total_episodes < self.config.min_occurrences {
            return GroupingOutcome::SkippedInsufficientSamples {
                sample_count: total_episodes,
            };
        }

        let mut counts: BTreeMap<Vec<SemanticEventCategory>, usize> = BTreeMap::new();
        for seq in &valid {
            *counts.entry((*seq).clone()).or_insert(0) += 1;
        }

        let mut ranked: Vec<(Vec<SemanticEventCategory>, usize)> = counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let (top_seq, top_count) = ranked[0].clone();
        let tied_top = ranked.len() > 1 && ranked[1].1 == top_count;
        let dominance_pct = ((top_count * 100) / total_episodes) as u8;
        let min_required_pct = 50u8.saturating_add(self.config.ambiguity_margin_pct);

        if tied_top || (ranked.len() > 1 && dominance_pct < min_required_pct) {
            let competing_sequences = ranked.into_iter().map(|(s, _)| s).collect();
            return GroupingOutcome::RejectedAmbiguous {
                project_id: project_id.to_string(),
                app_id: app_id.to_string(),
                task_lane: task_lane.to_string(),
                reason: format!(
                    "conflicting step orderings with top share {dominance_pct}% below required {min_required_pct}%"
                ),
                competing_sequences,
                sample_count: total_episodes,
            };
        }

        if top_count < self.config.min_occurrences {
            return GroupingOutcome::SkippedInsufficientSamples {
                sample_count: top_count,
            };
        }

        let fingerprint = pattern_fingerprint(project_id, app_id, &top_seq);
        let confidence_pct = compute_confidence_pct(top_count, total_episodes);
        let step_summaries = top_seq
            .iter()
            .map(|cat| PatternStepSummary {
                category: *cat,
                median_active_ms: 0,
                app_id: app_id.to_string(),
            })
            .collect();

        GroupingOutcome::Accepted(DetectedPattern {
            fingerprint,
            project_id: project_id.to_string(),
            app_id: app_id.to_string(),
            task_lane: task_lane.to_string(),
            steps: top_seq,
            step_summaries,
            sample_count: top_count,
            confidence_pct,
            breakdown: TimeBreakdown::default(),
            mean_active_per_occurrence_ms: 0,
            assumptions: default_assumptions(top_count, total_episodes),
        })
    }

    fn evaluate_lane_episodes(
        &self,
        project_id: &str,
        app_id: &str,
        task_lane: &str,
        episodes: &[Vec<ObservedSemanticEvent>],
        lane_events: &[ObservedSemanticEvent],
        observer: &TimeBudgetObserver,
    ) -> GroupingOutcome {
        let sequences: Vec<Vec<SemanticEventCategory>> = episodes
            .iter()
            .map(|ep| ep.iter().map(|e| e.category).collect())
            .collect();

        match self.evaluate_grouping(project_id, app_id, task_lane, &sequences) {
            GroupingOutcome::Accepted(mut pattern) => {
                if observer.is_pattern_dismissed(&pattern.fingerprint) {
                    return GroupingOutcome::SkippedDismissed {
                        fingerprint: pattern.fingerprint,
                    };
                }

                // Collect events belonging strictly to matching episodes for exact interval merging.
                let matching_episodes: Vec<&Vec<ObservedSemanticEvent>> = episodes
                    .iter()
                    .filter(|ep| {
                        ep.len() == pattern.steps.len()
                            && ep
                                .iter()
                                .zip(pattern.steps.iter())
                                .all(|(e, c)| e.category == *c)
                    })
                    .collect();

                let mut matched_events = Vec::new();
                for ep in &matching_episodes {
                    if let (Some(first), Some(last)) = (ep.first(), ep.last()) {
                        for ev in lane_events {
                            if ev.start_ms >= first.start_ms && ev.end_ms <= last.end_ms {
                                matched_events.push(ev.clone());
                            }
                        }
                    }
                }

                let breakdown = compute_time_breakdown(
                    &matched_events,
                    self.config.idle_gap_threshold_ms,
                    self.config.max_session_gap_ms,
                );
                let sample_count = matching_episodes.len();
                let mean_active = breakdown
                    .active_ms
                    .checked_div(sample_count as u64)
                    .unwrap_or(0);

                let mut step_summaries = Vec::with_capacity(pattern.steps.len());
                for (step_idx, cat) in pattern.steps.iter().enumerate() {
                    let mut durations: Vec<u64> = matching_episodes
                        .iter()
                        .filter_map(|ep| ep.get(step_idx).map(ObservedSemanticEvent::duration_ms))
                        .collect();
                    durations.sort_unstable();
                    let median = if durations.is_empty() {
                        0
                    } else {
                        durations[durations.len() / 2]
                    };
                    step_summaries.push(PatternStepSummary {
                        category: *cat,
                        median_active_ms: median,
                        app_id: app_id.to_string(),
                    });
                }

                pattern.sample_count = sample_count;
                pattern.breakdown = breakdown;
                pattern.mean_active_per_occurrence_ms = mean_active;
                pattern.step_summaries = step_summaries;
                GroupingOutcome::Accepted(pattern)
            }
            other => other,
        }
    }
}

/// Computes an exact interval-union [`TimeBreakdown`] separating active effort, waiting,
/// and idle gaps while guaranteeing `double_counted_ms == 0`.
pub fn compute_time_breakdown(
    events: &[ObservedSemanticEvent],
    idle_gap_threshold_ms: u64,
    max_session_gap_ms: u64,
) -> TimeBreakdown {
    if events.is_empty() {
        return TimeBreakdown::default();
    }

    let mut active_raw: Vec<(u64, u64)> = Vec::new();
    let mut waiting_raw: Vec<(u64, u64)> = Vec::new();
    let mut idle_raw: Vec<(u64, u64)> = Vec::new();
    let mut all_spans: Vec<(u64, u64)> = Vec::new();
    let mut raw_active_sum_ms = 0u64;

    for ev in events {
        let span = (ev.start_ms, ev.end_ms);
        all_spans.push(span);
        match ev.activity_kind {
            ActivityKind::ActiveEffort => {
                raw_active_sum_ms = raw_active_sum_ms.saturating_add(ev.duration_ms());
                active_raw.push(span);
            }
            ActivityKind::Waiting => waiting_raw.push(span),
            ActivityKind::IdleGap => idle_raw.push(span),
        }
    }

    // 1. Merge active intervals (deduplicating concurrent overlapping tasks).
    let active_merged = merge_intervals(&active_raw);
    let active_ms = total_interval_ms(&active_merged);
    let concurrent_overlap_removed_ms = raw_active_sum_ms.saturating_sub(active_ms);

    // 2. Merge waiting intervals and subtract any millisecond already counted as active.
    let waiting_merged = merge_intervals(&waiting_raw);
    let pure_waiting = subtract_intervals(&waiting_merged, &active_merged);
    let waiting_ms = total_interval_ms(&pure_waiting);

    // 3. Detect uncategorized intra-session idle gaps between consecutive busy intervals.
    let mut busy_combined = Vec::with_capacity(active_merged.len() + pure_waiting.len());
    busy_combined.extend_from_slice(&active_merged);
    busy_combined.extend_from_slice(&pure_waiting);
    let busy_merged = merge_intervals(&busy_combined);

    let mut implicit_idle = Vec::new();
    for pair in busy_merged.windows(2) {
        let gap_start = pair[0].1;
        let gap_end = pair[1].0;
        let gap = gap_end.saturating_sub(gap_start);
        if gap >= idle_gap_threshold_ms && gap <= max_session_gap_ms {
            implicit_idle.push((gap_start, gap_end));
        }
    }

    let mut all_idle_raw = idle_raw;
    all_idle_raw.extend_from_slice(&implicit_idle);
    let idle_merged = merge_intervals(&all_idle_raw);
    let pure_idle = subtract_intervals(&idle_merged, &busy_merged);
    let idle_ms = total_interval_ms(&pure_idle);

    let min_start = all_spans.iter().map(|s| s.0).min().unwrap_or(0);
    let max_end = all_spans.iter().map(|s| s.1).max().unwrap_or(min_start);
    let wall_span_ms = max_end.saturating_sub(min_start);

    TimeBreakdown {
        wall_span_ms,
        active_ms,
        waiting_ms,
        idle_ms,
        raw_active_sum_ms,
        concurrent_overlap_removed_ms,
        double_counted_ms: 0,
    }
}

fn segment_active_episodes(
    lane_events: &[ObservedSemanticEvent],
    config: &DetectorConfig,
) -> Vec<Vec<ObservedSemanticEvent>> {
    let mut episodes: Vec<Vec<ObservedSemanticEvent>> = Vec::new();
    let mut current: Vec<ObservedSemanticEvent> = Vec::new();

    for ev in lane_events {
        match ev.activity_kind {
            ActivityKind::IdleGap => {
                if !current.is_empty() {
                    episodes.push(core::mem::take(&mut current));
                }
            }
            ActivityKind::Waiting => {}
            ActivityKind::ActiveEffort => {
                if let Some(prev) = current.last() {
                    let gap = ev.start_ms.saturating_sub(prev.end_ms);
                    if gap > config.max_step_gap_ms {
                        episodes.push(core::mem::take(&mut current));
                    }
                }
                current.push(ev.clone());
            }
        }
    }
    if !current.is_empty() {
        episodes.push(current);
    }

    episodes
        .into_iter()
        .filter(|ep| ep.len() >= config.min_sequence_len && ep.len() <= config.max_sequence_len)
        .collect()
}

fn pattern_fingerprint(project_id: &str, app_id: &str, steps: &[SemanticEventCategory]) -> String {
    let mut payload = format!("{project_id}|{app_id}|");
    for (idx, step) in steps.iter().enumerate() {
        if idx > 0 {
            payload.push('>');
        }
        payload.push_str(step.as_str());
    }
    let digest = sha256(payload.as_bytes());
    let hex = hex_encode_digest(&digest);
    format!("pat_{}", &hex[..16])
}

fn compute_confidence_pct(matching: usize, total: usize) -> u8 {
    let Some(consistency) = matching.saturating_mul(100).checked_div(total) else {
        return 0;
    };
    let sample_bonus = match matching {
        0 | 1 => 0,
        2 => 75,
        3 => 85,
        4 => 90,
        _ => 95,
    };
    let blended = (consistency.min(100) * sample_bonus) / 100;
    blended.min(95) as u8
}

fn default_assumptions(matching: usize, total: usize) -> Vec<String> {
    vec![
        String::from(
            "Derived strictly from local opted-in semantic events (zero remote telemetry).",
        ),
        String::from(
            "Overlapping concurrent tasks merged via interval union (0 ms double-counted).",
        ),
        String::from("Waiting and idle interruption gaps excluded from active effort."),
        format!("Based on {matching} consistent occurrence(s) out of {total} observed episode(s)."),
    ]
}

fn merge_intervals(intervals: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut sorted: Vec<(u64, u64)> = intervals.iter().copied().filter(|(s, e)| e > s).collect();
    sorted.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(sorted.len());
    for (s, e) in sorted {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            if e > last.1 {
                last.1 = e;
            }
            continue;
        }
        merged.push((s, e));
    }
    merged
}

fn subtract_intervals(base: &[(u64, u64)], mask: &[(u64, u64)]) -> Vec<(u64, u64)> {
    if base.is_empty() || mask.is_empty() {
        return base.to_vec();
    }
    let mut result = Vec::new();
    let mut m_idx = 0usize;
    for &(mut b_start, b_end) in base {
        while m_idx < mask.len() && mask[m_idx].1 <= b_start {
            m_idx += 1;
        }
        let mut cursor = m_idx;
        while cursor < mask.len() && mask[cursor].0 < b_end {
            let (m_start, m_end) = mask[cursor];
            if m_start > b_start {
                result.push((b_start, m_start));
            }
            if m_end >= b_end {
                b_start = b_end;
                break;
            }
            b_start = m_end;
            cursor += 1;
        }
        if b_start < b_end {
            result.push((b_start, b_end));
        }
    }
    result
}

fn total_interval_ms(intervals: &[(u64, u64)]) -> u64 {
    intervals
        .iter()
        .fold(0u64, |acc, &(s, e)| acc.saturating_add(e.saturating_sub(s)))
}
