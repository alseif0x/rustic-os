// SPDX-License-Identifier: Apache-2.0
//! WP8 Agents Ecosystem Controls & Usage View (`#249` WP8, `#250`) for `/bin/approvals.elf`.
//! Pure `#![no_std]` + `#![forbid(unsafe_code)]` presenter using ONLY `rustic-sdk` + `rustic-ui`.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, RADIUS_LG, SceneBuilder, TEXT_ALIGN_LEFT,
    ThemePalette, WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD,
};
use rustic_ui::InputOrigin;

pub const NODE_ECO_PAUSE: u64 = 800;
pub const NODE_ECO_STOP_ALL: u64 = 801;
pub const NODE_ECO_REVIEW: u64 = 802;
pub const NODE_ECO_REQUEST_CHANGES: u64 = 803;
pub const NODE_ECO_RESUME: u64 = 804;
pub const NODE_ECO_MERGE: u64 = 805;
pub const NODE_ECO_UNDO: u64 = 806;
pub const NODE_ECO_TREE_LABEL: u64 = 820;
pub const NODE_ECO_COST_LABEL: u64 = 821;
pub const NODE_ECO_FACT_LABEL: u64 = 822;
pub const NODE_ECO_EXPLANATION_LABEL: u64 = 823;

/// Strictly separated usage/spend accounting states (never merged or guessed).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CostAccountingState {
    Estimated,
    Reserved,
    Settled,
    Unknown,
}

impl CostAccountingState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Estimated => "estimated",
            Self::Reserved => "reserved",
            Self::Settled => "settled",
            Self::Unknown => "unknown",
        }
    }
}

/// Visual provenance separating authoritative system facts from untrusted agent text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PresentationOrigin {
    SystemFact,
    AgentExplanation,
}

impl PresentationOrigin {
    pub const fn badge(self) -> (&'static str, BadgeTone) {
        match self {
            Self::SystemFact => ("[SYSTEM FACT]", BadgeTone::Info),
            Self::AgentExplanation => ("[AGENT EXPLANATION]", BadgeTone::Warning),
        }
    }
}

/// Accessible keyboard and button controls exposed by the WP8 Agents view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EcosystemControl {
    Pause,
    StopAll,
    Review,
    RequestChanges,
    Resume,
    Merge,
    Undo,
}

type CtrlSpec = (
    EcosystemControl,
    char,
    u64,
    &'static str,
    &'static str,
    ButtonStyle,
);

fn ctrl_table() -> [CtrlSpec; 7] {
    use ButtonStyle as B;
    use EcosystemControl as C;
    [
        (C::Pause, 'p', 800, "pause", "[p] Pause", B::Warning),
        (C::StopAll, 'x', 801, "stop_all", "[x] Stop", B::Danger),
        (C::Review, 'v', 802, "review", "[v] Review", B::Secondary),
        (
            C::RequestChanges,
            'c',
            803,
            "request_changes",
            "[c] Chg",
            B::Secondary,
        ),
        (C::Resume, 'r', 804, "resume", "[r] Resume", B::Secondary),
        (C::Merge, 'm', 805, "merge", "[m] Merge", B::Success),
        (C::Undo, 'u', 806, "undo", "[u] Undo", B::Warning),
    ]
}

impl EcosystemControl {
    pub fn meta(self) -> (u64, &'static str, &'static str, ButtonStyle) {
        let (_, _, id, act, lbl, st) = ctrl_table().into_iter().find(|r| r.0 == self).unwrap();
        (id, act, lbl, st)
    }

    pub const fn requires_hardware_origin(self) -> bool {
        !matches!(self, Self::Review)
    }

    pub fn from_key(key: &str) -> Option<Self> {
        let ch = key
            .chars()
            .next()
            .filter(|_| key.len() == 1)?
            .to_ascii_lowercase();
        ctrl_table().into_iter().find(|r| r.1 == ch).map(|r| r.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissionTreeNode {
    pub mission_id: u64,
    pub parent_mission_id: Option<u64>,
    pub title: String,
    pub status: String,
    pub provider: String,
    pub destination: String,
    pub effective_scopes: Vec<String>,
    pub remaining_grant_ttl_ms: u64,
    pub active_branch: String,
    pub dependencies: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageCostRow {
    pub mission_id: u64,
    pub provider: String,
    pub state: CostAccountingState,
    pub amount_minor: Option<u64>,
    pub currency: String,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaggedDetailLine {
    pub origin: PresentationOrigin,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditExportRow {
    pub seq: u64,
    pub actor: String,
    pub action: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedAuditBundle {
    pub rows: Vec<AuditExportRow>,
    pub contains_raw_secret: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlDispatchOutcome {
    pub control: EcosystemControl,
    pub allowed: bool,
    pub message: String,
}

/// Self-contained WP8 Agents Ecosystem Controls & Usage presenter model.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EcosystemOverviewModel {
    pub missions: Vec<MissionTreeNode>,
    pub cost_rows: Vec<UsageCostRow>,
    pub details: Vec<TaggedDetailLine>,
    pub audit_rows: Vec<AuditExportRow>,
    pub last_control_status: String,
}

fn lbl(sb: &mut SceneBuilder, id: u64, nm: &str, txt: &str, r: (u64, u64, u64, u64)) {
    sb.push_node(id, "label", nm, txt, "", false, r, &[]);
}
fn mono(sb: &mut SceneBuilder, x: u64, y: u64, max_w: u64, wt: u64, col: u32, txt: &str) {
    let mw = max_w.min(u64::from(u16::MAX)) as u16;
    if mw > 0 && !txt.is_empty() {
        sb.text_v6(
            x,
            y,
            mw,
            10,
            wt,
            FAMILY_MONO,
            TEXT_ALIGN_LEFT,
            true,
            col,
            txt,
        );
    }
}

impl EcosystemOverviewModel {
    pub fn cost_state_counts(&self) -> (usize, usize, usize, usize) {
        let mut c = (0, 0, 0, 0);
        for r in &self.cost_rows {
            match r.state {
                CostAccountingState::Estimated => c.0 += 1,
                CostAccountingState::Reserved => c.1 += 1,
                CostAccountingState::Settled => c.2 += 1,
                CostAccountingState::Unknown => c.3 += 1,
            }
        }
        c
    }

    pub fn lines_by_origin(&self, origin: PresentationOrigin) -> Vec<&TaggedDetailLine> {
        self.details.iter().filter(|d| d.origin == origin).collect()
    }

    pub fn export_redacted_audit(&self) -> RedactedAuditBundle {
        let rows: Vec<AuditExportRow> = self
            .audit_rows
            .iter()
            .map(|r| AuditExportRow {
                seq: r.seq,
                actor: redact_ui_secret_text(&r.actor),
                action: redact_ui_secret_text(&r.action),
                detail: redact_ui_secret_text(&r.detail),
            })
            .collect();
        let leaked = rows
            .iter()
            .any(|r| has_secret(&r.actor) || has_secret(&r.action) || has_secret(&r.detail));
        RedactedAuditBundle {
            rows,
            contains_raw_secret: leaked,
        }
    }

    pub fn handle_key(&mut self, key: &str, origin: InputOrigin) -> Option<ControlDispatchOutcome> {
        Some(self.dispatch_control(EcosystemControl::from_key(key)?, origin))
    }

    pub fn dispatch_control(
        &mut self,
        control: EcosystemControl,
        origin: InputOrigin,
    ) -> ControlDispatchOutcome {
        let allowed = !control.requires_hardware_origin() || origin.is_hardware();
        let verb = if allowed {
            "Executed"
        } else {
            "Rejected synthetic"
        };
        let message = format!("[SYSTEM FACT] {verb} {} ({origin:?})", control.meta().1);
        self.last_control_status = message.clone();
        ControlDispatchOutcome {
            control,
            allowed,
            message,
        }
    }

    pub fn render_panel(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        rect: (u64, u64, u64, u64),
    ) {
        let (x, y, w, h) = rect;
        sb.card(pal, x, y, w, h, RADIUS_LG);
        let (lx, lw) = (x + 10, w.saturating_sub(20));
        sb.text_v6(
            lx,
            y + 8,
            lw.min(u64::from(u16::MAX)) as u16,
            12,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_primary,
            "Agents Ecosystem (WP8)",
        );
        let tree = self.missions.first().map_or_else(
            || String::from("No active missions"),
            |m| {
                let sc = m.effective_scopes.join(",");
                format!(
                    "m{} [{}] prov={} dest={} br={} ttl={}ms sc={sc} deps={}",
                    m.mission_id,
                    m.status,
                    m.provider,
                    m.destination,
                    m.active_branch,
                    m.remaining_grant_ttl_ms,
                    m.dependencies.len()
                )
            },
        );
        lbl(
            sb,
            NODE_ECO_TREE_LABEL,
            "eco_tree",
            &tree,
            (lx, y + 28, lw, 18),
        );
        let (e, r, s, u) = self.cost_state_counts();
        let cost = format!("Usage: est={e} | res={r} | set={s} | unk={u}");
        mono(sb, lx, y + 50, lw, WEIGHT_MEDIUM, pal.text_secondary, &cost);
        lbl(
            sb,
            NODE_ECO_COST_LABEL,
            "eco_costs",
            &cost,
            (lx, y + 50, lw, 18),
        );

        for (orig, nid, nm, ry, bw, col) in [
            (
                PresentationOrigin::SystemFact,
                NODE_ECO_FACT_LABEL,
                "eco_fact",
                y + 74,
                104,
                pal.text_primary,
            ),
            (
                PresentationOrigin::AgentExplanation,
                NODE_ECO_EXPLANATION_LABEL,
                "eco_expl",
                y + 98,
                132,
                pal.text_muted,
            ),
        ] {
            let txt = self
                .lines_by_origin(orig)
                .first()
                .map_or("-", |l| l.text.as_str());
            let (tag, tone) = orig.badge();
            sb.badge(tag, tone, lx, ry, bw, 18, pal);
            mono(
                sb,
                lx + bw + 6,
                ry + 3,
                lw.saturating_sub(bw + 6),
                WEIGHT_REGULAR,
                col,
                txt,
            );
            lbl(sb, nid, nm, &format!("{tag} {txt}"), (lx, ry, lw, 18));
        }
        let ctrl_count = 7u64;
        let gap = 4u64;
        let avail = lw.saturating_sub(gap * (ctrl_count - 1));
        let cw = (avail / ctrl_count).max(32);
        let by = y + h.saturating_sub(30);
        let mut bx = lx;
        let max_bx = x + w.saturating_sub(10);
        for (_, _, nid, act, lb, st) in ctrl_table() {
            let bw = cw.min(max_bx.saturating_sub(bx));
            if bw < 28 {
                break;
            }
            sb.button(nid, act, lb, st, bx, by, bw, 22, pal);
            bx += bw + gap;
        }
    }
}

/// Returns `true` for WP8 Ecosystem controls that mutate agent/mission state and therefore
/// require hardware input origin (`InputOrigin::Hardware`).
pub(super) fn is_ecosystem_privileged_node(node_id: u64) -> bool {
    matches!(
        node_id,
        NODE_ECO_PAUSE
            | NODE_ECO_STOP_ALL
            | NODE_ECO_REQUEST_CHANGES
            | NODE_ECO_RESUME
            | NODE_ECO_MERGE
            | NODE_ECO_UNDO
    )
}

/// Builds a live WP8 [`EcosystemOverviewModel`] from current [`super::state::GuardState`].
pub(super) fn build_live_ecosystem_model(
    state: &super::state::GuardState,
) -> EcosystemOverviewModel {
    let mut model = EcosystemOverviewModel::default();
    let active_sess = state.selected_session().or_else(|| state.sessions.first());
    let provider = active_sess.map_or("local", |s| s.kind_label());
    let destination = active_sess.map_or("on_device", |s| s.name.as_str());
    let rem_ttl_ms = active_sess
        .map(|s| {
            s.expires_tick
                .saturating_sub(state.last_tick)
                .saturating_mul(10)
        })
        .unwrap_or(0);

    for m in &state.missions {
        model.missions.push(MissionTreeNode {
            mission_id: m.id,
            parent_mission_id: None,
            title: m.title.clone(),
            status: m.state.clone(),
            provider: String::from(provider),
            destination: String::from(destination),
            effective_scopes: alloc::vec![m.scope.clone()],
            remaining_grant_ttl_ms: rem_ttl_ms,
            active_branch: m.display_branch.clone(),
            dependencies: Vec::new(),
        });
        let cost_state = match m.state.as_str() {
            "merged" => CostAccountingState::Settled,
            "submitted" => CostAccountingState::Reserved,
            "open" => CostAccountingState::Estimated,
            _ => CostAccountingState::Unknown,
        };
        model.cost_rows.push(UsageCostRow {
            mission_id: m.id,
            provider: String::from(provider),
            state: cost_state,
            amount_minor: None,
            currency: String::from("TOK"),
            note: m.title.clone(),
        });
    }

    let fact_text = format!(
        "sessions={} missions={} pending_approvals={} policy={}",
        state.sessions.len(),
        state.missions.len(),
        state.pending_approval_count(),
        state.policy_status.status
    );
    model.details.push(TaggedDetailLine {
        origin: PresentationOrigin::SystemFact,
        text: fact_text,
    });
    let explanation = state
        .selected_approval()
        .and_then(|a| a.agent_reason.as_deref())
        .unwrap_or("No untrusted agent rationale attached to active selection.");
    model.details.push(TaggedDetailLine {
        origin: PresentationOrigin::AgentExplanation,
        text: redact_ui_secret_text(explanation),
    });

    for row in &state.audit_rows {
        model.audit_rows.push(AuditExportRow {
            seq: row.seq,
            actor: format!("pid:{}", row.pid),
            action: format!("{}.{}", row.service, row.action),
            detail: redact_ui_secret_text(&row.resource),
        });
    }
    model.last_control_status = state.status_line.clone();
    model
}

const SECRETS: &str =
    "sk-|ghp_|Bearer |password=|passwd=|secret=|PRIVATE_MARKER|SYNTHETIC_SECRET_|-----BEGIN ";
fn has_secret(text: &str) -> bool {
    SECRETS.split('|').any(|p| text.contains(p))
}

/// Scrubs inline credential/secret tokens from UI audit export strings.
pub fn redact_ui_secret_text(raw: &str) -> String {
    if raw.contains("-----BEGIN ") {
        return String::from("[REDACTED_KEY_BLOCK]");
    }
    let out: Vec<String> = raw
        .split_whitespace()
        .map(|t| {
            if has_secret(t) {
                "[REDACTED]".into()
            } else {
                t.into()
            }
        })
        .collect();
    out.join(" ").replace("Bearer ", "[REDACTED] ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn wp8_ecosystem_view_renders_tree_costs_separation_redaction_and_keyboard_controls() {
        let mut m = EcosystemOverviewModel::default();
        m.missions.push(MissionTreeNode {
            mission_id: 12,
            parent_mission_id: None,
            title: "Cart tax".into(),
            status: "submitted".into(),
            provider: "local-q8".into(),
            destination: "on_device_inference".into(),
            effective_scopes: vec!["/work/tienda".into()],
            remaining_grant_ttl_ms: 42_000,
            active_branch: "mission/12".into(),
            dependencies: vec![11],
        });
        let r = |state, amount_minor, note: &str| UsageCostRow {
            mission_id: 12,
            provider: "remote".into(),
            state,
            amount_minor,
            currency: "EUR".into(),
            note: note.into(),
        };
        m.cost_rows = vec![
            r(CostAccountingState::Estimated, Some(0), "est"),
            r(CostAccountingState::Reserved, Some(25), "res"),
            r(CostAccountingState::Settled, Some(18), "set"),
            r(CostAccountingState::Unknown, None, "unk"),
        ];
        let dl = |origin, text: &str| TaggedDetailLine {
            origin,
            text: text.into(),
        };
        m.details = vec![
            dl(PresentationOrigin::SystemFact, "SHA-256 ok"),
            dl(PresentationOrigin::AgentExplanation, "Tax fix"),
        ];
        m.audit_rows = vec![AuditExportRow {
            seq: 99,
            actor: "agent:7".into(),
            action: "connector_call".into(),
            detail: "sk-live-99999 ghp_abc123 password=hunter2".into(),
        }];

        assert_eq!(m.cost_state_counts(), (1, 1, 1, 1));
        assert_eq!(m.lines_by_origin(PresentationOrigin::SystemFact).len(), 1);
        assert_eq!(
            m.lines_by_origin(PresentationOrigin::AgentExplanation)
                .len(),
            1
        );
        assert_ne!(
            PresentationOrigin::SystemFact.badge().0,
            PresentationOrigin::AgentExplanation.badge().0
        );
        let exp = m.export_redacted_audit();
        assert!(!exp.contains_raw_secret);
        for s in ["sk-live-99999", "ghp_abc123", "hunter2"] {
            assert!(!exp.rows[0].detail.contains(s));
        }
        for k in ["p", "x", "c", "r", "m", "u"] {
            assert!(!m.handle_key(k, InputOrigin::Synthetic).unwrap().allowed);
            assert!(m.handle_key(k, InputOrigin::Hardware).unwrap().allowed);
        }
        assert!(m.handle_key("v", InputOrigin::Synthetic).unwrap().allowed);
        let mut sb = SceneBuilder::new();
        let pal = ThemePalette::dark();
        m.render_panel(&mut sb, &pal, (8, 8, 800, 220));
        let (nodes, cmds) = sb.finish("Agents", 820, 240);
        assert!(nodes.len() >= 11 && !cmds.is_empty());
    }
}
