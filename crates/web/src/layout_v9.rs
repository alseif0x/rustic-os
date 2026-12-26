// SPDX-License-Identifier: Apache-2.0
//! CSS Layout v9 extensions: `position` (`static|relative|absolute|fixed`),
//! `top`/`left`/`right`/`bottom`, `z-index` paint-order sorting, `overflow`
//! (`visible|hidden|scroll`) clipping, and `%`/`rem`/`em`/`vw`/`vh` length resolution.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::css::{ComputedStyle, Rgba, StyleSheet, compute_style};
use crate::dom::{Dom, NodeId};
use crate::layout::{CHAR_WIDTH, DrawCmd, LINE_HEIGHT, LayoutResult};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PositionMode {
    #[default]
    Static,
    Relative,
    Absolute,
    Fixed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OverflowMode {
    #[default]
    Visible,
    Hidden,
    Scroll,
}

/// CSS length supporting `px`, `%`, `rem`, `em`, `vw`, and `vh` (relative units in hundredths).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CssLength {
    Px(i32),
    Percent(i32),
    Rem(i32),
    Em(i32),
    Vw(i32),
    Vh(i32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NodeSpan {
    pub(crate) node_id: NodeId,
    pub(crate) box_start: usize,
    pub(crate) box_end: usize,
    pub(crate) cmd_start: usize,
    pub(crate) cmd_end: usize,
}

pub fn parse_position_mode(raw: &str) -> Option<PositionMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "static" => Some(PositionMode::Static),
        "relative" => Some(PositionMode::Relative),
        "absolute" => Some(PositionMode::Absolute),
        "fixed" => Some(PositionMode::Fixed),
        _ => None,
    }
}

pub fn parse_overflow_mode(raw: &str) -> Option<OverflowMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "visible" => Some(OverflowMode::Visible),
        "hidden" | "clip" => Some(OverflowMode::Hidden),
        "scroll" | "auto" => Some(OverflowMode::Scroll),
        _ => None,
    }
}

pub fn parse_css_length(raw: &str) -> Option<CssLength> {
    let t = raw.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("auto") {
        return None;
    }
    type UnitSpec = (&'static str, fn(i32) -> CssLength);
    let units: [UnitSpec; 6] = [
        ("px", |h| CssLength::Px(div_round(i64::from(h), 100))),
        ("rem", CssLength::Rem),
        ("em", CssLength::Em),
        ("vw", CssLength::Vw),
        ("vh", CssLength::Vh),
        ("%", CssLength::Percent),
    ];
    for (suf, ctor) in units {
        if let Some(split) = t.len().checked_sub(suf.len())
            && t.is_char_boundary(split)
            && t[split..].eq_ignore_ascii_case(suf)
        {
            return parse_hundredths(&t[..split]).map(ctor);
        }
    }
    parse_hundredths(t).map(|h| CssLength::Px(div_round(i64::from(h), 100)))
}

pub fn resolve_length(len: CssLength, basis: u32, vw: u32, vh: u32, font_px: u32) -> i32 {
    match len {
        CssLength::Px(px) => px,
        CssLength::Percent(h) => div_round(i64::from(basis) * i64::from(h), 10_000),
        CssLength::Rem(h) => div_round(16i64 * i64::from(h), 100),
        CssLength::Em(h) => div_round(i64::from(font_px.max(16)) * i64::from(h), 100),
        CssLength::Vw(h) => div_round(i64::from(vw) * i64::from(h), 10_000),
        CssLength::Vh(h) => div_round(i64::from(vh) * i64::from(h), 10_000),
    }
}

pub(crate) fn shift_draw_cmd(cmd: &mut DrawCmd, dx: i32, dy: i32) {
    match cmd {
        DrawCmd::FillRect { x, y, .. }
        | DrawCmd::DrawBorder { x, y, .. }
        | DrawCmd::DrawText { x, y, .. }
        | DrawCmd::DrawTextScaled { x, y, .. }
        | DrawCmd::DrawTextMono { x, y, .. }
        | DrawCmd::DrawImage { x, y, .. } => {
            *x += dx;
            *y += dy;
        }
    }
}

pub(crate) fn compute_style_v9(
    dom: &Dom,
    node_id: NodeId,
    sheet: &StyleSheet,
    parent_color: Rgba,
    avail_w: u32,
    vw: u32,
    vh: u32,
) -> ComputedStyle {
    let mut style = compute_style(dom, node_id, sheet, parent_color);
    let fpx = style.font_scale.max(1) * LINE_HEIGHT;
    if let Some(wl) = style.width_len {
        style.width = Some(resolve_length(wl, avail_w, vw, vh, fpx).max(0) as u32);
    }
    if let Some(hl) = style.height_len {
        let basis_h = dom
            .get(node_id)
            .and_then(|n| n.parent)
            .and_then(|pid| {
                let ps = compute_style(dom, pid, sheet, Rgba::rgb(0, 0, 0));
                let pf = ps.font_scale.max(1) * LINE_HEIGHT;
                ps.height_len
                    .map(|h| resolve_length(h, vh, vw, vh, pf).max(0) as u32)
                    .or(ps.height)
            })
            .unwrap_or(vh);
        style.height = Some(resolve_length(hl, basis_h, vw, vh, fpx).max(0) as u32);
    }
    style
}

pub(crate) fn finalize_layout_v9(
    dom: &Dom,
    sheet: &StyleSheet,
    spans: &[NodeSpan],
    result: &mut LayoutResult,
    vw: u32,
    vh: u32,
) {
    if spans.is_empty() || result.display_list.is_empty() {
        return;
    }
    let mut styles: BTreeMap<NodeId, ComputedStyle> = BTreeMap::new();
    let mut any_v9 = false;
    for span in spans {
        styles.entry(span.node_id).or_insert_with(|| {
            let st = compute_style(dom, span.node_id, sheet, Rgba::rgb(0, 0, 0));
            if st.position != PositionMode::Static
                || st.z_index != 0
                || st.overflow != OverflowMode::Visible
            {
                any_v9 = true;
            }
            st
        });
    }
    if !any_v9 {
        return;
    }

    let mut owners: Vec<Option<NodeId>> = vec![None; result.display_list.len()];
    for span in spans.iter().rev() {
        let end = span.cmd_end.min(owners.len());
        for slot in &mut owners[span.cmd_start.max(1)..end] {
            *slot = Some(span.node_id);
        }
    }

    for span in spans.iter().rev() {
        let Some(st) = styles.get(&span.node_id) else {
            continue;
        };
        let Some(b) = result.boxes.get(span.box_start) else {
            continue;
        };
        let (cx, cy, cw, ch, fpx) = (b.x, b.y, b.w, b.h, st.font_scale.max(1) * LINE_HEIGHT);
        let (dx, dy) = match st.position {
            PositionMode::Static => continue,
            PositionMode::Relative => {
                let (pw, ph) = dom
                    .get(span.node_id)
                    .and_then(|n| n.parent)
                    .and_then(|p| result.box_for_node(p))
                    .map_or((vw, vh), |pb| (pb.w, pb.h));
                (
                    axis_off(st.left, st.right, pw, vw, vh, fpx, None),
                    axis_off(st.top, st.bottom, ph, vw, vh, fpx, None),
                )
            }
            PositionMode::Absolute | PositionMode::Fixed => {
                let cb = if st.position == PositionMode::Fixed {
                    (0, 0, vw, vh)
                } else {
                    containing_block_abs(dom, span.node_id, &styles, result, vw, vh)
                };
                (
                    axis_off(st.left, st.right, cb.2, vw, vh, fpx, Some((cb.0, cx, cw))),
                    axis_off(st.top, st.bottom, cb.3, vw, vh, fpx, Some((cb.1, cy, ch))),
                )
            }
        };
        if dx != 0 || dy != 0 {
            let b_end = span.box_end.min(result.boxes.len());
            for bx in &mut result.boxes[span.box_start..b_end] {
                bx.x += dx;
                bx.y += dy;
                result.content_height = result
                    .content_height
                    .max((bx.y + bx.h as i32).max(0) as u32);
            }
            let c_end = span.cmd_end.min(result.display_list.len());
            for cmd in &mut result.display_list[span.cmd_start.max(1)..c_end] {
                shift_draw_cmd(cmd, dx, dy);
            }
        }
    }

    let clips: BTreeMap<NodeId, [i32; 4]> = result
        .boxes
        .iter()
        .filter(|b| {
            styles.get(&b.node_id).is_some_and(|st| {
                matches!(st.overflow, OverflowMode::Hidden | OverflowMode::Scroll)
            })
        })
        .map(|b| (b.node_id, [b.x, b.y, b.x + b.w as i32, b.y + b.h as i32]))
        .collect();

    let mut old_cmds = core::mem::take(&mut result.display_list);
    let bg = old_cmds.remove(0);
    let mut keyed: Vec<((i32, i32), DrawCmd)> = Vec::with_capacity(old_cmds.len());
    for (idx_m1, cmd) in old_cmds.into_iter().enumerate() {
        let owner = owners.get(idx_m1 + 1).copied().flatten();
        let kept = match owner.and_then(|oid| effective_clip(dom, oid, &clips)) {
            Some(rect) => clip_draw_cmd(cmd, rect),
            None => Some(cmd),
        };
        if let Some(c) = kept {
            let z = owner.map_or((0, 0), |oid| effective_z_key(dom, oid, &styles));
            keyed.push((z, c));
        }
    }
    keyed.sort_by_key(|(z, _)| *z);
    result.display_list.push(bg);
    result
        .display_list
        .extend(keyed.into_iter().map(|(_, c)| c));
}

fn axis_off(
    start: Option<CssLength>,
    end: Option<CssLength>,
    cb_dim: u32,
    vw: u32,
    vh: u32,
    fpx: u32,
    abs: Option<(i32, i32, u32)>,
) -> i32 {
    match abs {
        None => start
            .map(|s| resolve_length(s, cb_dim, vw, vh, fpx))
            .or_else(|| end.map(|e| -resolve_length(e, cb_dim, vw, vh, fpx)))
            .unwrap_or(0),
        Some((cb_p, cur_p, cur_d)) => {
            let t = if let Some(s) = start {
                cb_p + resolve_length(s, cb_dim, vw, vh, fpx)
            } else if let Some(e) = end {
                cb_p + cb_dim as i32 - cur_d as i32 - resolve_length(e, cb_dim, vw, vh, fpx)
            } else {
                cur_p
            };
            t - cur_p
        }
    }
}

fn containing_block_abs(
    dom: &Dom,
    node_id: NodeId,
    styles: &BTreeMap<NodeId, ComputedStyle>,
    res: &LayoutResult,
    vw: u32,
    vh: u32,
) -> (i32, i32, u32, u32) {
    let mut cur = dom.get(node_id).and_then(|n| n.parent);
    while let Some(pid) = cur {
        if styles
            .get(&pid)
            .is_some_and(|s| s.position != PositionMode::Static)
            && let Some(pb) = res.box_for_node(pid)
        {
            return (pb.x, pb.y, pb.w, pb.h);
        }
        cur = dom.get(pid).and_then(|n| n.parent);
    }
    (0, 0, vw, vh)
}

fn effective_clip(
    dom: &Dom,
    owner: NodeId,
    clips: &BTreeMap<NodeId, [i32; 4]>,
) -> Option<[i32; 4]> {
    let mut acc: Option<[i32; 4]> = None;
    let mut cur = dom.get(owner).and_then(|n| n.parent);
    while let Some(pid) = cur {
        if let Some(&r) = clips.get(&pid) {
            acc = Some(match acc {
                None => r,
                Some(a) => [
                    a[0].max(r[0]),
                    a[1].max(r[1]),
                    a[2].min(r[2]),
                    a[3].min(r[3]),
                ],
            });
        }
        cur = dom.get(pid).and_then(|n| n.parent);
    }
    acc
}

fn clip_draw_cmd(cmd: DrawCmd, r: [i32; 4]) -> Option<DrawCmd> {
    if r[0] >= r[2] || r[1] >= r[3] {
        return None;
    }
    let cr = |x: i32, y: i32, w: u32, h: u32| {
        let (x0, y0) = (x.max(r[0]), y.max(r[1]));
        let (x1, y1) = (
            x.saturating_add(w as i32).min(r[2]),
            y.saturating_add(h as i32).min(r[3]),
        );
        (x0 < x1 && y0 < y1).then(|| (x0, y0, (x1 - x0) as u32, (y1 - y0) as u32))
    };
    let ct = |x: i32, y: i32, sc: u32, text: &str| {
        let (lh, cw) = ((LINE_HEIGHT * sc) as i32, (CHAR_WIDTH * sc) as i32);
        if y + lh <= r[1] || y >= r[3] || x >= r[2] {
            return None;
        }
        let skip = if x < r[0] {
            ((r[0] - x + cw - 1) / cw) as usize
        } else {
            0
        };
        let sx = x + (skip as i32) * cw;
        let out: String = text
            .chars()
            .skip(skip)
            .take(((r[2] - sx).max(0) / cw) as usize)
            .collect();
        (!out.is_empty()).then_some((sx, out))
    };
    match cmd {
        DrawCmd::FillRect { x, y, w, h, color } => {
            cr(x, y, w, h).map(|(x, y, w, h)| DrawCmd::FillRect { x, y, w, h, color })
        }
        DrawCmd::DrawBorder { x, y, w, h, color } => {
            cr(x, y, w, h).map(|(x, y, w, h)| DrawCmd::DrawBorder { x, y, w, h, color })
        }
        DrawCmd::DrawImage { x, y, w, h, src } => {
            cr(x, y, w, h).map(|(x, y, w, h)| DrawCmd::DrawImage { x, y, w, h, src })
        }
        DrawCmd::DrawText { x, y, color, text } => {
            ct(x, y, 1, &text).map(|(x, text)| DrawCmd::DrawText { x, y, color, text })
        }
        DrawCmd::DrawTextMono { x, y, color, text } => {
            ct(x, y, 1, &text).map(|(x, text)| DrawCmd::DrawTextMono { x, y, color, text })
        }
        DrawCmd::DrawTextScaled {
            x,
            y,
            color,
            scale,
            text,
        } => ct(x, y, u32::from(scale.max(1)), &text).map(|(x, text)| DrawCmd::DrawTextScaled {
            x,
            y,
            color,
            scale,
            text,
        }),
    }
}

fn effective_z_key(
    dom: &Dom,
    owner: NodeId,
    styles: &BTreeMap<NodeId, ComputedStyle>,
) -> (i32, i32) {
    let (mut outer, mut inner, mut cur) = (0i32, None, Some(owner));
    while let Some(id) = cur {
        if let Some(st) = styles.get(&id)
            && st.z_index != 0
        {
            inner.get_or_insert(st.z_index);
            outer = st.z_index;
        }
        cur = dom.get(id).and_then(|n| n.parent);
    }
    (outer, inner.unwrap_or(outer))
}

fn parse_hundredths(raw: &str) -> Option<i32> {
    let s = raw.trim();
    let neg = s.starts_with('-');
    let rest = s.trim_start_matches(['-', '+']).trim();
    if rest.is_empty() {
        return None;
    }
    let (w_s, f_s) = rest.split_once('.').unwrap_or((rest, ""));
    let whole: i32 = if w_s.is_empty() { 0 } else { w_s.parse().ok()? };
    let (mut frac, mut wt) = (0i32, 10i32);
    for b in f_s.bytes().take(2) {
        if !b.is_ascii_digit() {
            return None;
        }
        frac += i32::from(b - b'0') * wt;
        wt /= 10;
    }
    let mag = whole.checked_mul(100)?.checked_add(frac)?;
    Some(if neg { -mag } else { mag })
}

const fn div_round(num: i64, den: i64) -> i32 {
    ((num + if num >= 0 { den / 2 } else { -(den / 2) }) / den) as i32
}
