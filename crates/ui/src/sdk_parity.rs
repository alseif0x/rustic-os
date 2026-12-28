// SPDX-License-Identifier: Apache-2.0
//! Canonical 4-class `#366` SDK Action Parity contract and compact UI receipt attribution
//! metadata (`ADR-0006` / `ADR-0007`). Compiles identically with or without `ai-ui`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Canonical 4-class parity taxonomy for every GUI and service control (`#366`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionClass {
    SemanticallyInvocable,
    HumanOnly,
    PresentationOnly,
    PendingSupport,
}

impl ActionClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SemanticallyInvocable => "semantically_invocable",
            Self::HumanOnly => "human_only",
            Self::PresentationOnly => "presentation_only",
            Self::PendingSupport => "pending_support",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("semantically_invocable") {
            Some(Self::SemanticallyInvocable)
        } else if s.eq_ignore_ascii_case("human_only") {
            Some(Self::HumanOnly)
        } else if s.eq_ignore_ascii_case("presentation_only") {
            Some(Self::PresentationOnly)
        } else if s.eq_ignore_ascii_case("pending_support") {
            Some(Self::PendingSupport)
        } else {
            None
        }
    }
}

/// Authoritative inventory entry binding one UI/service control to its parity classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParityControlEntry {
    pub app: &'static str,
    pub node_const: &'static str,
    pub node_id: u64,
    pub class: ActionClass,
    pub canonical_action_id: Option<&'static str>,
    pub expected_effect: Option<&'static str>,
    pub reason: &'static str,
}

/// Compact attribution metadata carried into UI status bars without relying on chat transcripts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiReceiptAttribution {
    pub actor: String,
    pub object_revision: u64,
    pub mission_id: Option<u64>,
    pub receipt_id: String,
}

impl UiReceiptAttribution {
    pub fn format_status_badge(&self) -> String {
        let (a, rev, r) = (&self.actor, self.object_revision, &self.receipt_id);
        match self.mission_id {
            Some(m) => format!("actor={a} rev={rev} mission={m} receipt={r}"),
            None => format!("actor={a} rev={rev} receipt={r}"),
        }
    }
}

/// Per-application parity coverage (`HumanOnly`/`PresentationOnly` excluded from failures).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppParityCoverage {
    pub app: String,
    pub total_controls: usize,
    pub semantically_invocable: usize,
    pub human_only: usize,
    pub presentation_only: usize,
    pub pending_support: usize,
    pub automatable_controls: usize,
    pub automation_failures: usize,
    pub coverage_bps: u32,
}

/// Aggregated parity validation report across all audited applications.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParityCoverageReport {
    pub apps: Vec<AppParityCoverage>,
    pub total_controls: usize,
    pub total_semantically_invocable: usize,
    pub total_human_only: usize,
    pub total_presentation_only: usize,
    pub total_pending_support: usize,
    pub total_automation_failures: usize,
}

/// Fail-closed validation errors returned by [`validate_parity_inventory`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParityValidationError {
    EmptyApp(usize),
    EmptyNodeConst(usize),
    DuplicateControl(&'static str, &'static str),
    MissingCanonicalAction(&'static str, &'static str),
    MissingExpectedEffect(&'static str, &'static str),
    MissingReason(&'static str, &'static str, ActionClass),
    ProtectedControlNotHumanOnly(&'static str, &'static str, ActionClass),
}

impl fmt::Display for ParityValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyApp(i) => write!(f, "entry {i}: empty app"),
            Self::EmptyNodeConst(i) => write!(f, "entry {i}: empty node_const"),
            Self::DuplicateControl(a, n) => write!(f, "duplicate control {a}:{n}"),
            Self::MissingCanonicalAction(a, n) => write!(f, "{a}:{n}: missing canonical_action_id"),
            Self::MissingExpectedEffect(a, n) => write!(f, "{a}:{n}: missing expected_effect"),
            Self::MissingReason(a, n, c) => write!(f, "{a}:{n} ({}): missing reason", c.as_str()),
            Self::ProtectedControlNotHumanOnly(a, n, c) => {
                write!(f, "ADR-0007 {a}:{n} must be human_only, got {}", c.as_str())
            }
        }
    }
}

impl core::error::Error for ParityValidationError {}

/// Returns `true` for protected `ADR-0007` controls (`TRUSTED_PROMPT_*`, `LOGIN_AUTH_*`).
pub fn is_protected_human_only_control(node_const: &str) -> bool {
    let n = node_const.trim();
    n.starts_with("TRUSTED_PROMPT_")
        || n.starts_with("NODE_TRUSTED_PROMPT_")
        || n.starts_with("LOGIN_AUTH_")
        || n.starts_with("NODE_LOGIN_AUTH_")
}

#[derive(Default)]
struct Counts {
    total: usize,
    sem: usize,
    human: usize,
    pres: usize,
    pending: usize,
}

/// Validates a `#366` parity inventory and computes per-app coverage without counting
/// `HumanOnly` or `PresentationOnly` controls as automation failures.
pub fn validate_parity_inventory(
    entries: &[ParityControlEntry],
) -> Result<ParityCoverageReport, ParityValidationError> {
    use ParityValidationError as E;
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut by_app: BTreeMap<&str, Counts> = BTreeMap::new();

    for (idx, e) in entries.iter().enumerate() {
        if e.app.trim().is_empty() {
            return Err(E::EmptyApp(idx));
        }
        if e.node_const.trim().is_empty() {
            return Err(E::EmptyNodeConst(idx));
        }
        if !seen.insert((e.app, e.node_const)) {
            return Err(E::DuplicateControl(e.app, e.node_const));
        }
        if is_protected_human_only_control(e.node_const) && e.class != ActionClass::HumanOnly {
            return Err(E::ProtectedControlNotHumanOnly(
                e.app,
                e.node_const,
                e.class,
            ));
        }
        match e.class {
            ActionClass::SemanticallyInvocable => {
                if !e.canonical_action_id.is_some_and(|s| !s.trim().is_empty()) {
                    return Err(E::MissingCanonicalAction(e.app, e.node_const));
                }
                if !e.expected_effect.is_some_and(|s| !s.trim().is_empty()) {
                    return Err(E::MissingExpectedEffect(e.app, e.node_const));
                }
            }
            _ if e.reason.trim().is_empty() => {
                return Err(E::MissingReason(e.app, e.node_const, e.class));
            }
            _ => {}
        }
        let c = by_app.entry(e.app).or_default();
        c.total += 1;
        match e.class {
            ActionClass::SemanticallyInvocable => c.sem += 1,
            ActionClass::HumanOnly => c.human += 1,
            ActionClass::PresentationOnly => c.pres += 1,
            ActionClass::PendingSupport => c.pending += 1,
        }
    }

    let mut apps = Vec::with_capacity(by_app.len());
    let mut tot = Counts::default();
    for (app, c) in by_app {
        let auto = c.sem + c.pending;
        let bps = (c.sem * 10_000).checked_div(auto).unwrap_or(10_000) as u32;
        tot.total += c.total;
        tot.sem += c.sem;
        tot.human += c.human;
        tot.pres += c.pres;
        tot.pending += c.pending;
        apps.push(AppParityCoverage {
            app: String::from(app),
            total_controls: c.total,
            semantically_invocable: c.sem,
            human_only: c.human,
            presentation_only: c.pres,
            pending_support: c.pending,
            automatable_controls: auto,
            automation_failures: c.pending,
            coverage_bps: bps,
        });
    }
    Ok(ParityCoverageReport {
        apps,
        total_controls: tot.total,
        total_semantically_invocable: tot.sem,
        total_human_only: tot.human,
        total_presentation_only: tot.pres,
        total_pending_support: tot.pending,
        total_automation_failures: tot.pending,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ActionClass::*;
    use ParityValidationError as E;

    const fn inv(a: &'static str, n: &'static str, act: &'static str) -> ParityControlEntry {
        ParityControlEntry {
            app: a,
            node_const: n,
            node_id: 1,
            class: SemanticallyInvocable,
            canonical_action_id: Some(act),
            expected_effect: Some("eff"),
            reason: "",
        }
    }

    const fn non(
        a: &'static str,
        n: &'static str,
        c: ActionClass,
        r: &'static str,
    ) -> ParityControlEntry {
        ParityControlEntry {
            app: a,
            node_const: n,
            node_id: 2,
            class: c,
            canonical_action_id: None,
            expected_effect: None,
            reason: r,
        }
    }

    #[test]
    fn valid_inventory_excludes_human_only_and_presentation_from_failures() {
        let entries = [
            inv("files", "NODE_UP", "files.list"),
            non("files", "NODE_STATUS", PresentationOnly, "ui"),
            non("files", "NODE_CTX_ARCHIVE", PendingSupport, "todo"),
            non("trusted", "TRUSTED_PROMPT_ALLOW", HumanOnly, "adr7"),
            non("trusted", "LOGIN_AUTH_SIGN_IN", HumanOnly, "adr7"),
            inv("editor-gui", "NODE_BTN_SAVE", "files.write"),
        ];
        let rep = validate_parity_inventory(&entries).expect("valid");
        assert_eq!(rep.total_controls, 6);
        assert_eq!(rep.total_human_only, 2);
        assert_eq!(rep.total_automation_failures, 1);
        let tr = rep.apps.iter().find(|a| a.app == "trusted").unwrap();
        assert_eq!(
            (
                tr.human_only,
                tr.automatable_controls,
                tr.automation_failures
            ),
            (2, 0, 0)
        );
        assert_eq!(tr.coverage_bps, 10_000);
        let f = rep.apps.iter().find(|a| a.app == "files").unwrap();
        assert_eq!(
            (
                f.automatable_controls,
                f.automation_failures,
                f.coverage_bps
            ),
            (2, 1, 5_000)
        );
    }

    #[test]
    fn rejects_protected_controls_duplicates_and_missing_metadata() {
        let tp = validate_parity_inventory(&[inv("t", "TRUSTED_PROMPT_ALLOW", "permissions.wait")]);
        assert!(matches!(tp, Err(E::ProtectedControlNotHumanOnly(..))));
        let auth = validate_parity_inventory(&[non("t", "LOGIN_AUTH_PASS", PendingSupport, "x")]);
        assert!(matches!(auth, Err(E::ProtectedControlNotHumanOnly(..))));
        let one = inv("files", "NODE_UP", "files.list");
        assert!(matches!(
            validate_parity_inventory(&[one, one]),
            Err(E::DuplicateControl(..))
        ));
        let mut na = one;
        na.canonical_action_id = None;
        assert!(matches!(
            validate_parity_inventory(&[na]),
            Err(E::MissingCanonicalAction(..))
        ));
        let mut ne = one;
        ne.expected_effect = Some(" ");
        assert!(matches!(
            validate_parity_inventory(&[ne]),
            Err(E::MissingExpectedEffect(..))
        ));
        let nr = non("files", "NODE_CTX_ARCHIVE", PendingSupport, " ");
        assert!(matches!(
            validate_parity_inventory(&[nr]),
            Err(E::MissingReason(..))
        ));
    }

    #[test]
    fn receipt_attribution_formats_compact_badges_without_chat_transcripts() {
        let a = UiReceiptAttribution {
            actor: String::from("agent:7/codex"),
            object_revision: 4,
            mission_id: Some(12),
            receipt_id: String::from("rcpt-4"),
        };
        assert_eq!(
            a.format_status_badge(),
            "actor=agent:7/codex rev=4 mission=12 receipt=rcpt-4"
        );
        let h = UiReceiptAttribution {
            actor: String::from("gui:alice"),
            object_revision: 5,
            mission_id: None,
            receipt_id: String::from("rcpt-5"),
        };
        assert_eq!(
            h.format_status_badge(),
            "actor=gui:alice rev=5 receipt=rcpt-5"
        );
        assert_eq!(ActionClass::parse("human_only"), Some(HumanOnly));
        assert_eq!(PendingSupport.as_str(), "pending_support");
    }
}
