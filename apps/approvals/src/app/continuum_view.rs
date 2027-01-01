// SPDX-License-Identifier: Apache-2.0
//! Desktop Objective View (`#358`) and Opt-in Task Resume Switcher (`#253`) tab inside
//! the Aurora Forge **Agents** app (`/bin/approvals.elf`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, Value};
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle as Bs, FAMILY_MONO, FAMILY_SANS, RADIUS_LG, SceneBuilder, ThemePalette,
    WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD,
};

use super::GuardBus;
use super::render::draw_text_v6;
use super::state::GuardState;

pub(super) const NODE_CONT_VIEW_TOGGLE: u64 = 700;
pub(super) const NODE_CONT_FILTER_CYCLE: u64 = 701;
pub(super) const NODE_CONT_TL_PREV: u64 = 702;
pub(super) const NODE_CONT_TL_NEXT: u64 = 703;
pub(super) const NODE_CONT_PREVIEW: u64 = 704;
pub(super) const NODE_CONT_COMPARE: u64 = 705;
pub(super) const NODE_CONT_DISCARD: u64 = 706;
pub(super) const NODE_CONT_APPLY: u64 = 707;
pub(super) const NODE_CONT_STOP_OBJ: u64 = 708;
pub(super) const NODE_CONT_RESUME_APPLY: u64 = 709;
pub(super) const NODE_CONT_RESUME_REVIEW: u64 = 710;
pub(super) const NODE_CONT_RESUME_DISMISS: u64 = 711;
pub(super) const NODE_CONT_SUMMARY_LABEL: u64 = 720;
pub(super) const NODE_CONT_PREVIEW_LABEL: u64 = 721;
pub(super) const NODE_CONT_RESUME_LABEL: u64 = 722;

const FILTERS: [&str; 4] = ["", "deps.toml", "bundle", "README.md"];
const DEF_SPACE: &str = "space_fixture5";
const DEF_RESUME: &str = "Task Resume ready (0 revived grants, 0 shell replay)";

/// Returns `true` for Continuum controls requiring `ADR-0007` `InputOrigin::Hardware`.
pub(super) fn is_continuum_privileged_node(id: u64) -> bool {
    matches!(
        id,
        NODE_CONT_DISCARD | NODE_CONT_APPLY | NODE_CONT_STOP_OBJ | NODE_CONT_RESUME_APPLY
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ObjRow {
    id: String,
    owner: String,
    evidence: String,
    line: String,
    redacted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PreviewBanner {
    plan_id: u64,
    phase: String,
    digest: String,
    stale: bool,
    stale_reason: String,
    summary: String,
}

/// Self-contained UI state for the `Objectives` Continuum tab.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ContinuumUiState {
    pub(super) process_mode: bool,
    pub(super) space_id: String,
    pub(super) filter_idx: usize,
    pub(super) selected_tl_idx: usize,
    pub(super) objectives: Vec<ObjRow>,
    pub(super) processes: Vec<String>,
    pub(super) timeline: Vec<(String, String, bool)>,
    pub(super) resume_cards: Vec<(String, String)>,
    pub(super) preview: Option<PreviewBanner>,
    pub(super) resume_status: String,
    pub(super) apply_seq: u64,
}

fn non_empty<'a>(s: &'a str, def: &'a str) -> &'a str {
    if s.is_empty() { def } else { s }
}

impl ContinuumUiState {
    fn space(&self) -> &str {
        non_empty(&self.space_id, DEF_SPACE)
    }
    fn rmsg(&self) -> &str {
        non_empty(&self.resume_status, DEF_RESUME)
    }
    pub(super) fn active_filter(&self) -> &'static str {
        FILTERS[self.filter_idx % FILTERS.len()]
    }
    pub(super) fn status_summary(&self) -> String {
        let m = if self.process_mode {
            "Process"
        } else {
            "Objective"
        };
        let pv = self.preview.as_ref().map_or("idle", |p| &p.phase);
        format!(
            "Continuum [{m}] {} obj | {} tl | pv={pv}",
            self.objectives.len(),
            self.timeline.len()
        )
    }
    fn oid(&self) -> &str {
        self.objectives
            .first()
            .filter(|o| !o.redacted)
            .map_or("intent_001", |o| &o.id)
    }
    fn pid(&self) -> &str {
        self.resume_cards.first().map_or("proj_fixture5", |c| &c.0)
    }
    fn op(&self) -> &str {
        self.timeline
            .get(self.selected_tl_idx)
            .filter(|t| !t.2 && !t.0.is_empty())
            .map_or("op_001", |t| &t.0)
    }
}

fn call_ctx(
    bus: &mut impl GuardBus,
    act: &str,
    kv: &[(&str, &str)],
    hw: bool,
) -> Option<(bool, Value)> {
    let args = kv
        .iter()
        .map(|&(k, v)| (String::from(k), Value::Str(String::from(v))))
        .collect();
    let req = CallRequest {
        service: String::from("context-engine"),
        action: String::from(act),
        resource: String::from("service:context-engine"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: hw,
    };
    bus.call(&req).ok().map(|r| (r.status.is_ok(), r.payload))
}

fn gs<'a>(v: &'a Value, k: &str, d: &'a str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or(d)
}
fn gstr(v: &Value, k: &str, d: &str) -> String {
    String::from(gs(v, k, d))
}
fn gu(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(0)
}
fn gb(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}
fn ev_tone(tag: &str) -> BadgeTone {
    match tag {
        "[OBSERVED]" => BadgeTone::Success,
        "[INFERRED]" => BadgeTone::Info,
        "[UNKNOWN]" => BadgeTone::Warning,
        _ => BadgeTone::Danger,
    }
}

type Btn<'a> = (u64, &'a str, &'a str, Bs);

struct Draw<'a> {
    sb: &'a mut SceneBuilder,
    pal: &'a ThemePalette,
    x: u64,
    cw: u64,
}

impl Draw<'_> {
    fn card(&mut self, y: u64, h: u64, div: bool) {
        self.sb.card(self.pal, self.x, y, self.cw, h, RADIUS_LG);
        if div {
            self.sb
                .divider(self.pal, self.x + 1, y + 29, self.cw.saturating_sub(2));
        }
    }
    fn rbs(&mut self, y: u64, btns: &[(Btn<'_>, u64, u64)]) {
        for &((id, suf, lb, st), roff, w) in btns {
            let bx = self.x + self.cw.saturating_sub(roff);
            let nm = format!("continuum_{suf}");
            self.sb.button(id, &nm, lb, st, bx, y, w, 20, self.pal);
        }
    }
    fn lbl(&mut self, id: u64, suf: &str, t: &str, y: u64) {
        let r = (self.x + 10, y, self.cw.saturating_sub(20), 18);
        let nm = format!("continuum_{suf}");
        self.sb.push_node(id, "label", &nm, t, "", false, r, &[]);
    }
    fn hdr(&mut self, y: u64, px: u16, rpad: u64, t: &str) {
        let w = self.cw.saturating_sub(rpad + 10);
        draw_text_v6(
            self.sb,
            self.x + 10,
            y,
            w,
            px,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            self.pal.text_secondary,
            t,
        );
    }
    fn mono(&mut self, dx: u64, y: u64, px: u16, wt: u64, muted: bool, t: &str) {
        let w = self.cw.saturating_sub(dx + 12);
        let c = if muted {
            self.pal.text_muted
        } else {
            self.pal.text_primary
        };
        draw_text_v6(self.sb, self.x + dx, y, w, px, wt, FAMILY_MONO, c, t);
    }
    fn row(&mut self, y: u64, h: u64, btns: &[Btn<'_>]) {
        let n = btns.len() as u64;
        let bw = (self.cw.saturating_sub(20 + (n - 1) * 6) / n).max(44);
        let mut bx = self.x + 10;
        for &(id, suf, lb, st) in btns {
            let nm = format!("continuum_{suf}");
            self.sb.button(id, &nm, lb, st, bx, y, bw, h, self.pal);
            bx += bw + 6;
        }
    }
}

impl GuardState {
    pub(super) fn refresh_continuum(&mut self, bus: &mut impl GuardBus) {
        let vm = if self.continuum.process_mode {
            "process"
        } else {
            "objective"
        };
        if let Some((true, p)) = call_ctx(bus, "continuum_list", &[("view_mode", vm)], false) {
            let c = &mut self.continuum;
            let cur = String::from(c.space());
            c.space_id = gstr(&p, "space_id", &cur);
            if let Some(ls) = p.get("objectives").and_then(Value::as_list) {
                c.objectives = ls
                    .iter()
                    .map(|it| {
                        let (id, ev) = (
                            gstr(it, "objective_id", "?"),
                            gstr(it, "evidence_label", "[UNKNOWN]"),
                        );
                        let line = format!(
                            "{ev} {id} [{}] {}",
                            gs(it, "status", "unknown"),
                            gs(it, "title", "[UNAVAILABLE]")
                        );
                        ObjRow {
                            id,
                            owner: gstr(it, "owner", "[UNAVAILABLE]"),
                            evidence: ev,
                            line,
                            redacted: gb(it, "redacted"),
                        }
                    })
                    .collect();
            }
            if let Some(ls) = p.get("processes").and_then(Value::as_list) {
                c.processes = ls
                    .iter()
                    .map(|r| {
                        format!(
                            "pid:{} {} [{}]",
                            gu(r, "pid"),
                            gs(r, "name", "?"),
                            gs(r, "state", "?")
                        )
                    })
                    .collect();
            }
            if let Some(ls) = p.get("resume_cards").and_then(Value::as_list) {
                c.resume_cards = ls
                    .iter()
                    .map(|r| {
                        let pid = gstr(r, "project_id", "?");
                        let st = if gb(r, "locked") { "locked" } else { "ready" };
                        (
                            pid.clone(),
                            format!("{pid} [{st}] {}", gs(r, "last_activity", "-")),
                        )
                    })
                    .collect();
            }
        }
        let oid = String::from(self.continuum.oid());
        let args = [
            ("objective_id", oid.as_str()),
            ("query", self.continuum.active_filter()),
        ];
        if let Some((true, p)) = call_ctx(bus, "continuum_inspect", &args, false)
            && let Some(ls) = p.get("timeline").and_then(Value::as_list)
        {
            let c = &mut self.continuum;
            c.timeline = ls
                .iter()
                .enumerate()
                .map(|(i, t)| {
                    let eid = gstr(t, "entry_id", &format!("row_{i}"));
                    let ln = format!(
                        "[{}] {} {eid} {}",
                        gu(t, "index"),
                        gs(t, "evidence_label", "[UNKNOWN]"),
                        gs(t, "explanation", "")
                    );
                    (eid, ln, gb(t, "redacted"))
                })
                .collect();
            c.selected_tl_idx = c.selected_tl_idx.min(c.timeline.len().saturating_sub(1));
        }
        self.status_line = self.continuum.status_summary();
    }

    pub(super) fn scroll_continuum(&mut self, delta: isize) {
        let c = &mut self.continuum;
        let max = c.timeline.len().saturating_sub(1) as isize;
        c.selected_tl_idx = (c.selected_tl_idx as isize + delta).clamp(0, max) as usize;
    }

    pub(super) fn handle_continuum_key(&mut self, key: &str, hw: bool, bus: &mut impl GuardBus) {
        let nid = match key {
            "m" | "M" => NODE_CONT_VIEW_TOGGLE,
            "f" | "F" | "/" => NODE_CONT_FILTER_CYCLE,
            "Up" | "k" => return self.scroll_continuum(-1),
            "Down" | "j" => return self.scroll_continuum(1),
            "p" | "P" => NODE_CONT_PREVIEW,
            "c" | "C" => NODE_CONT_COMPARE,
            "d" | "D" => NODE_CONT_DISCARD,
            "a" | "A" => NODE_CONT_APPLY,
            "r" | "R" => NODE_CONT_RESUME_APPLY,
            "x" | "X" => NODE_CONT_STOP_OBJ,
            _ => return,
        };
        if is_continuum_privileged_node(nid) && !hw {
            self.status_line =
                String::from("Rejected non-hardware synthetic click on decision control");
            return;
        }
        let _ = self.handle_continuum_click(nid, bus);
    }

    pub(super) fn handle_continuum_click(&mut self, id: u64, bus: &mut impl GuardBus) -> bool {
        match id {
            NODE_CONT_VIEW_TOGGLE => {
                self.continuum.process_mode = !self.continuum.process_mode;
                self.refresh_continuum(bus);
            }
            NODE_CONT_FILTER_CYCLE => {
                self.continuum.filter_idx = (self.continuum.filter_idx + 1) % FILTERS.len();
                self.continuum.selected_tl_idx = 0;
                self.refresh_continuum(bus);
            }
            NODE_CONT_TL_PREV => self.scroll_continuum(-1),
            NODE_CONT_TL_NEXT => self.scroll_continuum(1),
            NODE_CONT_PREVIEW => self.run_continuum_preview(bus),
            NODE_CONT_COMPARE => self.run_continuum_compare(bus),
            NODE_CONT_DISCARD => self.run_continuum_discard(bus),
            NODE_CONT_APPLY => self.run_continuum_apply(bus),
            NODE_CONT_STOP_OBJ => self.run_continuum_resume("stop_objective", bus),
            NODE_CONT_RESUME_APPLY => self.run_continuum_resume("resume", bus),
            NODE_CONT_RESUME_REVIEW => self.run_continuum_resume("review", bus),
            NODE_CONT_RESUME_DISMISS => self.run_continuum_resume("dismiss", bus),
            _ => return false,
        }
        true
    }

    fn run_continuum_preview(&mut self, bus: &mut impl GuardBus) {
        let op = String::from(self.continuum.op());
        let Some((true, p)) = call_ctx(bus, "continuum_preview", &[("target_op_id", &op)], false)
        else {
            self.status_line = format!("[UNKNOWN] Continuum preview failed for {op}");
            return;
        };
        let dig = gstr(&p, "approval_digest", "");
        let sh = &dig[..dig.len().min(12)];
        let (lw, lo, co) = (
            gu(&p, "live_writes"),
            gb(&p, "live_smoke_passed"),
            gb(&p, "candidate_smoke_passed"),
        );
        let summary = format!("[OBSERVED] Preview -{op}: lw={lw} live={lo} cand={co} dig={sh}");
        self.status_line = summary.clone();
        self.continuum.preview = Some(PreviewBanner {
            plan_id: gu(&p, "plan_id"),
            phase: gstr(&p, "phase", "preview_ready"),
            digest: dig,
            stale: gb(&p, "stale"),
            stale_reason: String::new(),
            summary,
        });
    }

    fn run_continuum_compare(&mut self, bus: &mut impl GuardBus) {
        let Some((true, p)) = call_ctx(bus, "continuum_compare", &[], false) else {
            self.status_line = String::from("[UNKNOWN] No active comparison");
            return;
        };
        let (stale, why) = (gb(&p, "stale"), gstr(&p, "stale_reason", ""));
        if let Some(ref mut pv) = self.continuum.preview {
            pv.stale = stale;
            pv.phase = gstr(&p, "phase", &pv.phase);
            pv.stale_reason = why.clone();
            if stale {
                pv.summary = format!("[UNKNOWN] STALE: {why}");
            }
        }
        self.status_line = if stale {
            format!("[UNKNOWN] Stale: {why}")
        } else {
            String::from("[OBSERVED] Comparison fresh (0 live writes)")
        };
    }

    fn run_continuum_discard(&mut self, bus: &mut impl GuardBus) {
        let Some((true, _)) = call_ctx(bus, "continuum_discard", &[], true) else {
            self.status_line = String::from("[UNKNOWN] Failed to discard preview");
            return;
        };
        self.decisions += 1;
        let msg = String::from("[OBSERVED] Discarded Continuum preview (0 live writes)");
        if let Some(ref mut pv) = self.continuum.preview {
            pv.phase = String::from("discarded");
            pv.summary = msg.clone();
        }
        self.status_line = msg;
    }

    fn run_continuum_apply(&mut self, bus: &mut impl GuardBus) {
        let Some(pv) = self.continuum.preview.clone() else {
            self.status_line = String::from("[UNKNOWN] Run Preview before Apply");
            return;
        };
        if pv.stale {
            self.status_line = format!("[UNKNOWN] Apply refused: stale ({})", pv.stale_reason);
            return;
        }
        self.continuum.apply_seq += 1;
        let key = format!("ui-apply-{}-{}", pv.plan_id, self.continuum.apply_seq);
        let args = [
            ("approval_digest", pv.digest.as_str()),
            ("idempotency_key", &key),
        ];
        match call_ctx(bus, "continuum_apply", &args, true) {
            Some((true, p)) => {
                self.decisions += 1;
                let msg = format!(
                    "[OBSERVED] Applied recovery (live_smoke={})",
                    gb(&p, "live_smoke_passed")
                );
                if let Some(ref mut b) = self.continuum.preview {
                    b.phase = String::from("applied");
                    b.summary = msg.clone();
                }
                self.status_line = msg;
            }
            Some((false, p)) => {
                self.status_line = format!("[UNKNOWN] Apply blocked: {}", gs(&p, "error", "err"))
            }
            None => self.status_line = String::from("[UNKNOWN] Continuum apply IPC error"),
        }
    }

    fn run_continuum_resume(&mut self, mode: &str, bus: &mut impl GuardBus) {
        let proj = String::from(self.continuum.pid());
        let tgt = if mode == "stop_objective" {
            String::from(self.continuum.oid())
        } else {
            proj.clone()
        };
        let hw = matches!(mode, "resume" | "stop_objective");
        let args = [("mode", mode), ("project_id", &proj), ("target", &tgt)];
        let msg = if let Some((true, p)) = call_ctx(bus, "continuum_resume", &args, hw) {
            if hw {
                self.decisions += 1;
            }
            let (rg, ec) = (
                gu(&p, "revived_grants"),
                gu(&p, "executed_commands_on_restore"),
            );
            format!("[OBSERVED] {mode} ok (revived_grants={rg}, shell_replayed={ec})")
        } else {
            format!("[UNKNOWN] Task Resume {mode} unavailable")
        };
        self.continuum.resume_status = msg.clone();
        self.status_line = msg;
        if matches!(mode, "dismiss" | "stop_objective") {
            self.refresh_continuum(bus);
        }
    }

    pub(super) fn render_objectives_tab(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y0: u64,
        cw: u64,
        status_y: u64,
    ) {
        let c = &self.continuum;
        let tot = status_y.saturating_sub(y0 + 6);
        let top_h = ((tot * 30) / 100).clamp(84, 138);
        let mid_y = y0 + top_h + 6;
        let mid_h = ((tot * 42) / 100).clamp(96, 210);
        let bot_y = mid_y + mid_h + 6;
        let bot_h = status_y.saturating_sub(bot_y + 4).max(70);
        let mut d = Draw { sb, pal, x, cw };

        // Card 1: Objective / Process switcher
        d.card(y0, top_h, true);
        let (ml, tgl) = if c.process_mode {
            ("Process", "Objectives")
        } else {
            ("Objective", "Processes")
        };
        let bw = 74u64.min(cw / 5).max(46);
        let h1 = format!("Continuum {ml} ({})", c.space());
        d.hdr(y0 + 9, 12, bw * 2 + 28, &h1);
        let b1 = (NODE_CONT_VIEW_TOGGLE, "view_toggle", tgl, Bs::Secondary);
        let b2 = (NODE_CONT_STOP_OBJ, "stop_obj", "Stop Goal", Bs::Danger);
        d.rbs(y0 + 5, &[(b1, bw * 2 + 16, bw), (b2, bw + 10, bw)]);

        let obj = c.objectives.first();
        let sum = if c.process_mode {
            c.processes
                .first()
                .map_or("[OBSERVED] No active processes", String::as_str)
        } else {
            obj.map_or("[UNAVAILABLE] No objectives in current space", |o| &o.line)
        };
        let tag = obj.map_or("[UNAVAILABLE]", |o| &o.evidence);
        d.sb.badge(tag, ev_tone(tag), x + 10, y0 + 36, 94, 18, d.pal);
        d.mono(110, y0 + 39, 11, WEIGHT_MEDIUM, false, sum);
        d.lbl(NODE_CONT_SUMMARY_LABEL, "summary", sum, y0 + 36);
        if top_h >= 84 {
            let own = obj.map_or("-", |o| &o.owner);
            let h = format!(
                "owner={own} | [m] mode [f] filter [p] preview [d] discard [a] apply [r] resume"
            );
            d.mono(10, y0 + 60, 10, WEIGHT_REGULAR, true, &h);
        }

        // Card 2: Searchable timeline + Rebuild Preview/Compare/Discard/Apply
        d.card(mid_y, mid_h, true);
        let flt = non_empty(c.active_filter(), "all");
        let h2 = format!("Timeline ({}) [{flt}]", c.timeline.len());
        d.hdr(mid_y + 9, 12, 156, &h2);
        let bf = (NODE_CONT_FILTER_CYCLE, "filter", "Filter", Bs::Secondary);
        let bp = (NODE_CONT_TL_PREV, "tl_prev", "<", Bs::Secondary);
        let bn = (NODE_CONT_TL_NEXT, "tl_next", ">", Bs::Secondary);
        d.rbs(mid_y + 5, &[(bf, 142, 52), (bp, 84, 34), (bn, 44, 34)]);

        let btn_y = mid_y + mid_h.saturating_sub(28);
        let max_r = (btn_y.saturating_sub(mid_y + 34) / 20).clamp(1, 5) as usize;
        let start = c.selected_tl_idx.saturating_sub(max_r.saturating_sub(1));
        for (slot, r) in c.timeline.iter().skip(start).take(max_r).enumerate() {
            let ry = mid_y + 34 + (slot as u64) * 20;
            let sel = start + slot == c.selected_tl_idx;
            if sel {
                d.sb.rounded_rect(x + 8, ry, cw.saturating_sub(16), 18, 4, d.pal.accent_soft);
            }
            let wt = if sel { WEIGHT_SEMIBOLD } else { WEIGHT_REGULAR };
            d.mono(12, ry + 3, 10, wt, false, &r.1);
        }
        let pv = c
            .preview
            .as_ref()
            .map_or("Rebuild Preview: idle (0 live writes)", |p| &p.summary);
        d.lbl(NODE_CONT_PREVIEW_LABEL, "preview_summary", pv, mid_y + 32);
        let rbtns = [
            (NODE_CONT_PREVIEW, "preview", "Preview", Bs::Primary),
            (NODE_CONT_COMPARE, "compare", "Compare", Bs::Secondary),
            (NODE_CONT_DISCARD, "discard", "Discard", Bs::Warning),
            (NODE_CONT_APPLY, "apply", "Apply", Bs::Success),
        ];
        d.row(btn_y, 22, &rbtns);

        // Card 3: Offline Task Resume Switcher (#253)
        d.card(bot_y, bot_h, false);
        let ctxt = c.resume_cards.first().map_or(c.rmsg(), |r| &r.1);
        d.hdr(bot_y + 8, 11, 20, &format!("Task Resume: {ctxt}"));
        d.lbl(
            NODE_CONT_RESUME_LABEL,
            "resume_summary",
            c.rmsg(),
            bot_y + 24,
        );
        let tbtns = [
            (NODE_CONT_RESUME_APPLY, "resume", "Resume", Bs::Primary),
            (NODE_CONT_RESUME_REVIEW, "review", "Review", Bs::Secondary),
            (NODE_CONT_RESUME_DISMISS, "dismiss", "Dismiss", Bs::Ghost),
        ];
        d.row(bot_y + bot_h.saturating_sub(26), 20, &tbtns);
    }
}
