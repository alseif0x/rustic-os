// SPDX-License-Identifier: Apache-2.0
//! High-level `WebPage` document lifecycle, interaction, layout, and semantic-tree facade.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::canvas2d::{
    CANVAS_JS_ATTR, Canvas2d, DEFAULT_CANVAS_HEIGHT, DEFAULT_CANVAS_WIDTH, JS_V9_PRELUDE,
    TIMER_CODE_ATTR_PREFIX, TIMER_JS_ATTR, canvas_node_src, rewrite_canvas_js,
};
use crate::css::StyleSheet;
use crate::dom::{Dom, NodeId, NodeKind};
use crate::dom_bridge::{DomBridgeResult, apply_dom_ops};
use crate::error::WebError;
use crate::forms::{self, FormSubmission};
use crate::html::parse_html;
use crate::image::{DecodedImage, decode_image};
use crate::js::{JsFetchHandler, JsRuntime};
use crate::layout::{LayoutResult, compute_layout};
use crate::svg::{rasterize_svg_node, svg_node_src};
use crate::typography::parse_u32_attr;
use crate::url::resolve_url;

const MAX_PENDING_TIMERS: usize = 128;
const MAX_TIMERS_PER_TICK: usize = 32;
const RAF_FRAME_MS: u64 = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
enum TimerAction {
    JsCallback(usize),
    Code(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScheduledTimer {
    id: u64,
    due_ms: u64,
    action: TimerAction,
}

/// First-class semantic projection of a visible web DOM node for manual & agent control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSemanticNode {
    pub node_id: NodeId,
    pub role: String,
    pub name: String,
    pub text: String,
    pub value: String,
    pub href: String,
    pub focused: bool,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    pub actions: Vec<String>,
}

/// Observable effect produced by [`WebPage::click`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClickOutcome {
    None,
    DomUpdated,
    Navigate(String),
    Download { url: String, suggested_name: String },
    Submit(FormSubmission),
}

/// Complete Stage 1 isolated web page state: DOM, CSS, sandboxed JS, images, layout, and semantics.
#[derive(Clone, Debug)]
pub struct WebPage {
    base_url: String,
    viewport_w: u32,
    viewport_h: u32,
    dom: Dom,
    stylesheet: StyleSheet,
    js: JsRuntime,
    js_prelude_ready: bool,
    js_engine: String,
    js_errors: Vec<String>,
    external_click_listeners: Vec<NodeId>,
    canvases: BTreeMap<NodeId, Canvas2d>,
    timers: Vec<ScheduledTimer>,
    next_timer_id: u64,
    current_time_ms: u64,
    images: BTreeMap<String, DecodedImage>,
    layout: LayoutResult,
    semantic_nodes: Vec<WebSemanticNode>,
    focused: Option<NodeId>,
}

impl WebPage {
    /// Parses `html`, applies `<style>` rules, executes inline `<script>` elements under
    /// the JS step budget, and builds the initial layout and semantic tree.
    pub fn load(base_url: &str, html: &str, viewport_w: u32, viewport_h: u32) -> Self {
        Self::load_with_fetcher(base_url, html, viewport_w, viewport_h, None)
    }

    /// Parses `html` and executes inline `<script>` elements with an optional `fetch()` bridge.
    pub fn load_with_fetcher<'a>(
        base_url: &str,
        html: &str,
        viewport_w: u32,
        viewport_h: u32,
        fetcher: Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Self {
        let mut page = Self::load_deferred_scripts(base_url, html, viewport_w, viewport_h);
        page.exec_inline_scripts(fetcher);
        page
    }

    /// Parses `html` and `<style>` rules without executing `<script>` elements yet,
    /// allowing callers (such as `apps/browser-tab`) to run an isolated Ring-3 QuickJS
    /// worker first and fall back to [`Self::exec_inline_scripts`] when unavailable.
    pub fn load_deferred_scripts(
        base_url: &str,
        html: &str,
        viewport_w: u32,
        viewport_h: u32,
    ) -> Self {
        let dom = parse_html(html);
        let mut combined_css = String::new();
        for style_id in dom.find_by_tag("style") {
            if !combined_css.is_empty() {
                combined_css.push('\n');
            }
            combined_css.push_str(&dom.text_content(style_id));
        }
        let stylesheet = StyleSheet::parse(&combined_css);
        let mut page = Self {
            base_url: base_url.to_string(),
            viewport_w,
            viewport_h,
            dom,
            stylesheet,
            js: JsRuntime::new(),
            js_prelude_ready: false,
            js_engine: String::from("rustic-web-es2023"),
            js_errors: Vec::new(),
            external_click_listeners: Vec::new(),
            canvases: BTreeMap::new(),
            timers: Vec::new(),
            next_timer_id: 1,
            current_time_ms: 0,
            images: BTreeMap::new(),
            layout: LayoutResult::default(),
            semantic_nodes: Vec::new(),
            focused: None,
        };
        page.sync_canvases();
        page.recompute();
        page
    }

    /// Returns inline `<script>` source strings in document order (skipping `<script src="...">`).
    pub fn inline_scripts(&self) -> Vec<String> {
        let mut scripts = Vec::new();
        for sid in self.dom.find_by_tag("script") {
            if self
                .dom
                .attr(sid, "src")
                .is_some_and(|s| !s.trim().is_empty())
            {
                continue;
            }
            let src = self.dom.text_content(sid);
            if !src.trim().is_empty() {
                scripts.push(src);
            }
        }
        scripts
    }

    /// Returns resolved `<script src="...">` URLs in document order (supporting `https://` and `file://`).
    pub fn external_script_srcs(&self) -> Vec<String> {
        let mut urls = Vec::new();
        for sid in self.dom.find_by_tag("script") {
            if let Some(raw_src) = self.dom.attr(sid, "src") {
                let trimmed = raw_src.trim();
                if !trimmed.is_empty() {
                    urls.push(resolve_script_url(&self.base_url, trimmed));
                }
            }
        }
        urls
    }

    /// Executes one external or dynamic JavaScript source string against this page's
    /// DOM, Canvas2D contexts, and timer scheduler, then recomputes layout.
    pub fn exec_script_source<'a>(
        &mut self,
        src: &str,
        fetcher: Option<&mut (dyn JsFetchHandler + 'a)>,
    ) {
        if src.trim().is_empty() {
            return;
        }
        self.exec_js_internal(src, fetcher);
        self.recompute();
    }

    /// Executes inline `<script>` elements using the built-in `rustic-web` JS runtime.
    pub fn exec_inline_scripts<'a>(&mut self, mut fetcher: Option<&mut (dyn JsFetchHandler + 'a)>) {
        let scripts = self.inline_scripts();
        if scripts.is_empty() {
            return;
        }
        for src in scripts {
            self.exec_js_internal(
                &src,
                fetcher
                    .as_deref_mut()
                    .map(|f| f as &mut (dyn JsFetchHandler + 'a)),
            );
        }
        self.recompute();
    }

    /// Schedules a JS code snippet to execute after `delay_ms` milliseconds.
    pub fn set_timeout(&mut self, code: &str, delay_ms: u64) -> u64 {
        let id = self.next_timer_id;
        self.next_timer_id = self.next_timer_id.saturating_add(1);
        if self.timers.len() < MAX_PENDING_TIMERS {
            self.timers.push(ScheduledTimer {
                id,
                due_ms: self.current_time_ms.saturating_add(delay_ms),
                action: TimerAction::Code(code.to_string()),
            });
        }
        id
    }

    /// Schedules a JS code snippet to execute on the next animation frame (`+16ms`).
    pub fn request_animation_frame(&mut self, code: &str) -> u64 {
        self.set_timeout(code, RAF_FRAME_MS)
    }

    /// Returns the number of pending `setTimeout` / `requestAnimationFrame` timers.
    pub fn pending_timer_count(&self) -> usize {
        self.timers.len()
    }

    /// Advances the page timer clock to `now_ms`, executes all due `setTimeout` and
    /// `requestAnimationFrame` callbacks (mutating DOM & Canvas2D), and returns how many fired.
    pub fn tick_timers(&mut self, now_ms: u64) -> usize {
        self.current_time_ms = self.current_time_ms.max(now_ms);
        let mut due = Vec::new();
        let mut remaining = Vec::new();
        for timer in core::mem::take(&mut self.timers) {
            if timer.due_ms <= self.current_time_ms && due.len() < MAX_TIMERS_PER_TICK {
                due.push(timer);
            } else {
                remaining.push(timer);
            }
        }
        self.timers = remaining;
        if due.is_empty() {
            return 0;
        }

        let mut fired = 0usize;
        for timer in due {
            match timer.action {
                TimerAction::JsCallback(cb_id) => {
                    let invoke = format!("__rustic_fire_cb({cb_id}, {});", self.current_time_ms);
                    self.exec_js_internal(&invoke, None);
                }
                TimerAction::Code(code) => {
                    self.exec_js_internal(&code, None);
                }
            }
            fired += 1;
        }
        if fired > 0 {
            self.recompute();
        }
        fired
    }

    /// Looks up the [`Canvas2d`] surface owned by `<canvas>` element `node_id`.
    pub fn canvas(&self, node_id: NodeId) -> Option<&Canvas2d> {
        self.canvases.get(&node_id)
    }

    /// Looks up a [`Canvas2d`] surface by its DOM `id` attribute.
    pub fn canvas_by_id(&self, elem_id: &str) -> Option<&Canvas2d> {
        let nid = self.dom.get_element_by_id(elem_id)?;
        self.canvases.get(&nid)
    }

    /// Mutably borrows the [`Canvas2d`] surface owned by `<canvas>` element `node_id`.
    pub fn canvas_mut(&mut self, node_id: NodeId) -> Option<&mut Canvas2d> {
        self.canvases.get_mut(&node_id)
    }

    fn ensure_js_prelude(&mut self) {
        if !self.js_prelude_ready {
            let _ = self.js.exec_script(&mut self.dom, JS_V9_PRELUDE);
            self.js_prelude_ready = true;
        }
    }

    fn exec_js_internal<'a>(&mut self, src: &str, fetcher: Option<&mut (dyn JsFetchHandler + 'a)>) {
        self.ensure_js_prelude();
        let rewritten = rewrite_canvas_js(src);
        if let Err(err) = self
            .js
            .exec_script_with_fetcher(&mut self.dom, &rewritten, fetcher)
        {
            self.js_errors.push(err.to_string());
        }
        self.sync_canvases();
        self.flush_canvas_ops();
        self.drain_js_timers();
    }

    fn sync_canvases(&mut self) {
        for cid in self.dom.find_by_tag("canvas") {
            let w = parse_u32_attr(&self.dom, cid, "width").unwrap_or(DEFAULT_CANVAS_WIDTH);
            let h = parse_u32_attr(&self.dom, cid, "height").unwrap_or(DEFAULT_CANVAS_HEIGHT);
            self.canvases
                .entry(cid)
                .or_insert_with(|| Canvas2d::new(w, h));
        }
    }

    fn flush_canvas_ops(&mut self) {
        let canvas_ids = self.dom.find_by_tag("canvas");
        for cid in canvas_ids {
            if let Some(log) = self.dom.attr(cid, CANVAS_JS_ATTR).map(ToString::to_string) {
                self.dom.remove_attr(cid, CANVAS_JS_ATTR);
                if let Some(canvas) = self.canvases.get_mut(&cid) {
                    canvas.apply_js_op_log(&log);
                }
            }
        }
    }

    fn drain_js_timers(&mut self) {
        let mut host_ids = Vec::new();
        for node in self.dom.nodes() {
            if self.dom.attr(node.id, TIMER_JS_ATTR).is_some() {
                host_ids.push(node.id);
            }
        }
        for hid in host_ids {
            let Some(log) = self.dom.attr(hid, TIMER_JS_ATTR).map(ToString::to_string) else {
                continue;
            };
            self.dom.remove_attr(hid, TIMER_JS_ATTR);
            for line in log.lines() {
                let mut parts = line.split('|');
                let Some(kind) = parts.next() else { continue };
                let Some(mode) = parts.next() else { continue };
                let Some(cb_idx_s) = parts.next() else {
                    continue;
                };
                let Some(delay_s) = parts.next() else {
                    continue;
                };
                let Ok(cb_idx) = cb_idx_s.parse::<usize>() else {
                    continue;
                };
                let delay_ms = if kind == "R" {
                    RAF_FRAME_MS
                } else {
                    delay_s
                        .trim()
                        .split('.')
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0)
                };
                let action = if mode == "S" {
                    let attr_name = format!("{TIMER_CODE_ATTR_PREFIX}{cb_idx}");
                    let code = self
                        .dom
                        .attr(hid, &attr_name)
                        .map(ToString::to_string)
                        .unwrap_or_default();
                    self.dom.remove_attr(hid, &attr_name);
                    TimerAction::Code(code)
                } else {
                    TimerAction::JsCallback(cb_idx)
                };
                if self.timers.len() < MAX_PENDING_TIMERS {
                    let id = self.next_timer_id;
                    self.next_timer_id = self.next_timer_id.saturating_add(1);
                    self.timers.push(ScheduledTimer {
                        id,
                        due_ms: self.current_time_ms.saturating_add(delay_ms),
                        action,
                    });
                }
            }
        }
    }

    /// Applies typed DOM patches returned by the isolated Ring-3 QuickJS worker.
    pub fn apply_bridge_result(&mut self, res: &DomBridgeResult) -> bool {
        if !res.engine.is_empty() {
            self.js_engine = res.engine.clone();
        }
        if let Some(ref err) = res.error {
            self.js_errors.push(err.clone());
        }
        for &lid in &res.listener_ids {
            if !self.external_click_listeners.contains(&lid) {
                self.external_click_listeners.push(lid);
            }
        }
        let mutated = apply_dom_ops(&mut self.dom, &res.dom_ops);
        self.recompute();
        mutated
    }

    /// Returns the active JavaScript engine identifier (e.g. `"quickjs-2026-06-04"`).
    pub fn js_engine_name(&self) -> &str {
        &self.js_engine
    }

    /// Returns `true` if the external Ring-3 QuickJS worker registered a click listener on `node_id`.
    pub fn has_external_click_listener(&self, node_id: NodeId) -> bool {
        self.external_click_listeners.contains(&node_id)
    }

    /// Returns deduplicated resolved URLs referenced by `<img src="...">` elements in document order.
    pub fn image_sources(&self) -> Vec<String> {
        let mut sources = Vec::new();
        for img_id in self.dom.find_by_tag("img") {
            if let Some(raw_src) = self.dom.attr(img_id, "src") {
                let trimmed = raw_src.trim();
                if !trimmed.is_empty() {
                    let resolved = resolve_url(&self.base_url, trimmed);
                    if !sources.contains(&resolved) {
                        sources.push(resolved);
                    }
                }
            }
        }
        sources
    }

    /// Returns deduplicated resolved URLs referenced by `<link rel="stylesheet" href="...">`.
    pub fn stylesheet_urls(&self) -> Vec<String> {
        let mut urls = Vec::new();
        for link_id in self.dom.find_by_tag("link") {
            let is_sheet = self.dom.attr(link_id, "rel").is_some_and(|rel| {
                rel.split_ascii_whitespace()
                    .any(|tok| tok.eq_ignore_ascii_case("stylesheet"))
            });
            if !is_sheet {
                continue;
            }
            if let Some(raw_href) = self.dom.attr(link_id, "href") {
                let trimmed = raw_href.trim();
                if !trimmed.is_empty() {
                    let resolved = resolve_url(&self.base_url, trimmed);
                    if !urls.contains(&resolved) {
                        urls.push(resolved);
                    }
                }
            }
        }
        urls
    }

    /// Appends rules parsed from an external CSS stylesheet and recomputes layout & semantics.
    pub fn add_stylesheet(&mut self, css: &str) {
        if css.trim().is_empty() {
            return;
        }
        let parsed = StyleSheet::parse(css);
        if parsed.rules.is_empty() {
            return;
        }
        self.stylesheet.rules.extend(parsed.rules);
        self.recompute();
    }

    /// Decodes a BMP/PPM image for `src` (raw or resolved URL), caches it, and recomputes layout.
    pub fn attach_image(&mut self, src: &str, bytes: &[u8]) -> Result<(), WebError> {
        let decoded = decode_image(bytes)?;
        let key = resolve_url(&self.base_url, src.trim());
        self.images.insert(key, decoded);
        self.recompute();
        Ok(())
    }

    /// Looks up a previously attached decoded image by raw or resolved URL.
    pub fn image(&self, src: &str) -> Option<&DecodedImage> {
        let trimmed = src.trim();
        self.images
            .get(trimmed)
            .or_else(|| self.images.get(&resolve_url(&self.base_url, trimmed)))
    }

    /// Returns the document `<title>` text, or an empty string if absent.
    pub fn title(&self) -> String {
        if let Some(title_id) = self.dom.find_by_tag("title").into_iter().next() {
            return collapse_ws(&self.dom.text_content(title_id));
        }
        String::new()
    }

    /// Returns the page's base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns a reference to the underlying DOM tree.
    pub fn dom(&self) -> &Dom {
        &self.dom
    }

    /// Returns the latest computed layout boxes and painter's-order display list.
    pub fn layout(&self) -> &LayoutResult {
        &self.layout
    }

    /// Returns the live semantic nodes derived from the current DOM and layout.
    pub fn semantic_nodes(&self) -> &[WebSemanticNode] {
        &self.semantic_nodes
    }

    /// Extracts visible document text, preserving every UTF-8 codepoint verbatim.
    pub fn extract_text(&self) -> String {
        self.dom.extract_visible_text()
    }

    /// Returns recorded JavaScript errors (including budget violations), if any.
    pub fn js_errors(&self) -> &[String] {
        &self.js_errors
    }

    /// Advances keyboard focus to the next visible focusable control (wrapping around).
    pub fn focus_next(&mut self) -> Option<NodeId> {
        let focusables = self.focusable_nodes();
        if focusables.is_empty() {
            self.focused = None;
            return None;
        }
        let next = match self.focused {
            Some(cur) => match focusables.iter().position(|&id| id == cur) {
                Some(idx) => focusables[(idx + 1) % focusables.len()],
                None => focusables[0],
            },
            None => focusables[0],
        };
        self.focused = Some(next);
        self.recompute();
        Some(next)
    }

    /// Explicitly focuses `node_id` if it is a visible focusable control.
    pub fn focus_node(&mut self, node_id: NodeId) -> bool {
        if self.focusable_nodes().contains(&node_id) {
            self.focused = Some(node_id);
            self.recompute();
            true
        } else {
            false
        }
    }

    /// Returns the currently focused node ID, if any.
    pub fn focused_node(&self) -> Option<NodeId> {
        self.focused
    }

    /// Updates the value of an editable `<input>` or `<textarea>` control and refreshes layout.
    pub fn set_value(&mut self, node_id: NodeId, value: &str) -> Result<(), WebError> {
        if self.dom.get(node_id).is_none() {
            return Err(WebError::NodeNotFound);
        }
        match self.dom.tag_name(node_id) {
            Some("input") => {
                let ty = self.dom.attr(node_id, "type").unwrap_or("text");
                if ty.eq_ignore_ascii_case("submit")
                    || ty.eq_ignore_ascii_case("button")
                    || ty.eq_ignore_ascii_case("reset")
                {
                    return Err(WebError::NotEditable);
                }
                self.dom.set_attr(node_id, "value", value);
            }
            Some("textarea") => {
                self.dom.set_attr(node_id, "value", value);
                self.dom.set_text_content(node_id, value);
            }
            Some("select") => {
                self.dom.set_attr(node_id, "value", value);
            }
            _ => return Err(WebError::NotEditable),
        }
        self.recompute();
        Ok(())
    }

    /// Activates `node_id` identically for human and API/agent clicks:
    /// 1. Dispatches inline `onclick` and registered JS `"click"` listeners (`DomUpdated`).
    /// 2. Submits enclosing `<form>` for submit controls (`Submit`).
    /// 3. Navigates resolved `<a href>` targets (`Navigate`).
    pub fn click(&mut self, node_id: NodeId) -> Result<ClickOutcome, WebError> {
        self.click_with_fetcher(node_id, None)
    }

    /// Activates `node_id` with an optional JS `fetch()` bridge.
    pub fn click_with_fetcher<'a>(
        &mut self,
        node_id: NodeId,
        fetcher: Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Result<ClickOutcome, WebError> {
        if self.dom.get(node_id).is_none() {
            return Err(WebError::NodeNotFound);
        }

        if self.focusable_nodes().contains(&node_id) {
            self.focused = Some(node_id);
        }

        self.ensure_js_prelude();
        if let Some(orig_onclick) = self.dom.attr(node_id, "onclick").map(ToString::to_string) {
            let rewritten = rewrite_canvas_js(&orig_onclick);
            if rewritten != orig_onclick {
                self.dom.set_attr(node_id, "onclick", &rewritten);
            }
        }
        match self
            .js
            .dispatch_click_with_fetcher(&mut self.dom, node_id, fetcher)
        {
            Ok(true) => {
                self.sync_canvases();
                self.flush_canvas_ops();
                self.drain_js_timers();
                self.recompute();
                return Ok(ClickOutcome::DomUpdated);
            }
            Err(err) => {
                let msg = err.to_string();
                self.js_errors.push(msg.clone());
                self.recompute();
                return Err(WebError::Js(msg));
            }
            Ok(false) => {}
        }

        if forms::is_submit_control(&self.dom, node_id) {
            let submission = forms::build_form_submission(&self.dom, &self.base_url, node_id)?;
            self.recompute();
            return Ok(ClickOutcome::Submit(submission));
        }

        // Interactive HTML checkbox, radio, and <select> option cycling on click.
        match self.dom.tag_name(node_id) {
            Some("input") => {
                let ty = self.dom.attr(node_id, "type").unwrap_or("text");
                if ty.eq_ignore_ascii_case("checkbox") {
                    if self.dom.attr(node_id, "checked").is_some() {
                        self.dom.remove_attr(node_id, "checked");
                    } else {
                        self.dom.set_attr(node_id, "checked", "checked");
                    }
                    self.recompute();
                    return Ok(ClickOutcome::DomUpdated);
                } else if ty.eq_ignore_ascii_case("radio") {
                    let group_name = self.dom.attr(node_id, "name").map(ToString::to_string);
                    if let Some(name) = group_name {
                        let scope_root = self
                            .dom
                            .ancestor_by_tag(node_id, "form")
                            .unwrap_or(Dom::ROOT_ID);
                        let mut stack = vec![scope_root];
                        while let Some(cur) = stack.pop() {
                            if let Some(n) = self.dom.get(cur) {
                                let children = n.children.clone();
                                if self.dom.tag_name(cur) == Some("input")
                                    && self
                                        .dom
                                        .attr(cur, "type")
                                        .is_some_and(|t| t.eq_ignore_ascii_case("radio"))
                                    && self.dom.attr(cur, "name") == Some(name.as_str())
                                {
                                    self.dom.remove_attr(cur, "checked");
                                }
                                stack.extend(children);
                            }
                        }
                    }
                    self.dom.set_attr(node_id, "checked", "checked");
                    self.recompute();
                    return Ok(ClickOutcome::DomUpdated);
                }
            }
            Some("select") => {
                let opts = forms::select_options(&self.dom, node_id);
                if !opts.is_empty() {
                    let cur_val = forms::selected_option(&self.dom, node_id)
                        .map(|(v, _)| v)
                        .unwrap_or_default();
                    let cur_idx = opts.iter().position(|(v, _)| v == &cur_val).unwrap_or(0);
                    let next_val = opts[(cur_idx + 1) % opts.len()].0.clone();
                    self.dom.set_attr(node_id, "value", &next_val);
                    self.recompute();
                    return Ok(ClickOutcome::DomUpdated);
                }
            }
            _ => {}
        }

        let anchor_id = if self.dom.tag_name(node_id) == Some("a") {
            Some(node_id)
        } else {
            self.dom.ancestor_by_tag(node_id, "a")
        };
        if let Some(a_id) = anchor_id
            && let Some(href) = self.dom.attr(a_id, "href")
        {
            let trimmed = href.trim();
            if !trimmed.is_empty() {
                let resolved = resolve_url(&self.base_url, trimmed);
                if let Some(dl_attr) = self.dom.attr(a_id, "download").map(str::trim) {
                    let suggested_name = dl_attr.to_string();
                    self.recompute();
                    return Ok(ClickOutcome::Download {
                        url: resolved,
                        suggested_name,
                    });
                }
                self.recompute();
                return Ok(ClickOutcome::Navigate(resolved));
            }
        }

        self.recompute();
        Ok(ClickOutcome::None)
    }

    /// Serializes the enclosing `<form>` of `node_id` into a [`FormSubmission`].
    pub fn submit_form(&self, node_id: NodeId) -> Result<FormSubmission, WebError> {
        if self.dom.get(node_id).is_none() {
            return Err(WebError::NodeNotFound);
        }
        forms::build_form_submission(&self.dom, &self.base_url, node_id)
    }

    fn recompute(&mut self) {
        self.sync_canvases();
        for svg_id in self.dom.find_by_tag("svg") {
            if let Some(img) = rasterize_svg_node(&self.dom, svg_id) {
                self.images.insert(svg_node_src(svg_id), img);
            }
        }
        for (&cid, canvas) in &self.canvases {
            self.images
                .insert(canvas_node_src(cid), canvas.to_decoded_image());
        }
        self.layout = compute_layout(
            &self.dom,
            &self.stylesheet,
            &self.base_url,
            &self.images,
            self.focused,
            self.viewport_w,
            self.viewport_h,
        );
        self.semantic_nodes = self.build_semantic_nodes();
    }

    fn focusable_nodes(&self) -> Vec<NodeId> {
        let mut out = Vec::new();
        for lbox in &self.layout.boxes {
            let id = lbox.node_id;
            if self.dom.attr(id, "disabled").is_some() {
                continue;
            }
            let focusable = match self.dom.tag_name(id) {
                Some("button" | "textarea" | "select") => true,
                Some("input") => !self
                    .dom
                    .attr(id, "type")
                    .is_some_and(|t| t.eq_ignore_ascii_case("hidden")),
                Some("a") => self
                    .dom
                    .attr(id, "href")
                    .is_some_and(|h| !h.trim().is_empty()),
                _ => false,
            };
            if focusable {
                out.push(id);
            }
        }
        out
    }

    fn build_semantic_nodes(&self) -> Vec<WebSemanticNode> {
        let mut nodes = Vec::new();
        for lbox in &self.layout.boxes {
            let id = lbox.node_id;
            let Some(tag) = self.dom.tag_name(id) else {
                continue;
            };
            if matches!(tag, "html" | "body") {
                continue;
            }

            let focused = self.focused == Some(id);
            let has_click = self.js.has_click_handler(&self.dom, id);
            let node = match tag {
                "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                    let text = collapse_ws(&self.dom.text_content(id));
                    Some(WebSemanticNode {
                        node_id: id,
                        role: String::from("heading"),
                        name: text.clone(),
                        text,
                        value: String::new(),
                        href: String::new(),
                        focused,
                        x: lbox.x,
                        y: lbox.y,
                        w: lbox.w,
                        h: lbox.h,
                        actions: Vec::new(),
                    })
                }
                "p" => {
                    let text = collapse_ws(&self.dom.text_content(id));
                    Some(WebSemanticNode {
                        node_id: id,
                        role: String::from("paragraph"),
                        name: self.dom.attr(id, "id").unwrap_or("").to_string(),
                        text,
                        value: String::new(),
                        href: String::new(),
                        focused,
                        x: lbox.x,
                        y: lbox.y,
                        w: lbox.w,
                        h: lbox.h,
                        actions: if has_click {
                            vec![String::from("click")]
                        } else {
                            Vec::new()
                        },
                    })
                }
                "a" => {
                    let text = collapse_ws(&self.dom.text_content(id));
                    let href = self
                        .dom
                        .attr(id, "href")
                        .map(str::trim)
                        .filter(|h| !h.is_empty())
                        .map(|h| resolve_url(&self.base_url, h))
                        .unwrap_or_default();
                    let mut actions = Vec::new();
                    if !href.is_empty() {
                        actions.push(String::from("focus"));
                        actions.push(String::from("click"));
                    } else if has_click {
                        actions.push(String::from("click"));
                    }
                    Some(WebSemanticNode {
                        node_id: id,
                        role: String::from("link"),
                        name: text.clone(),
                        text,
                        value: String::new(),
                        href,
                        focused,
                        x: lbox.x,
                        y: lbox.y,
                        w: lbox.w,
                        h: lbox.h,
                        actions,
                    })
                }
                "ul" | "ol" => Some(WebSemanticNode {
                    node_id: id,
                    role: String::from("list"),
                    name: self.dom.attr(id, "id").unwrap_or("").to_string(),
                    text: String::new(),
                    value: String::new(),
                    href: String::new(),
                    focused,
                    x: lbox.x,
                    y: lbox.y,
                    w: lbox.w,
                    h: lbox.h,
                    actions: Vec::new(),
                }),
                "li" => {
                    let text = collapse_ws(&self.dom.text_content(id));
                    Some(WebSemanticNode {
                        node_id: id,
                        role: String::from("listitem"),
                        name: text.clone(),
                        text,
                        value: String::new(),
                        href: String::new(),
                        focused,
                        x: lbox.x,
                        y: lbox.y,
                        w: lbox.w,
                        h: lbox.h,
                        actions: Vec::new(),
                    })
                }
                "svg" | "canvas" => {
                    let is_canvas = tag == "canvas";
                    let name = self
                        .dom
                        .attr(id, "aria-label")
                        .or_else(|| self.dom.attr(id, "id"))
                        .unwrap_or(if is_canvas { "canvas" } else { "svg" })
                        .to_string();
                    Some(WebSemanticNode {
                        node_id: id,
                        role: String::from("image"),
                        name: name.clone(),
                        text: name,
                        value: String::new(),
                        href: if is_canvas {
                            canvas_node_src(id)
                        } else {
                            svg_node_src(id)
                        },
                        focused,
                        x: lbox.x,
                        y: lbox.y,
                        w: lbox.w,
                        h: lbox.h,
                        actions: Vec::new(),
                    })
                }
                "img" => {
                    let alt = self.dom.attr(id, "alt").unwrap_or("").to_string();
                    let raw_src = self.dom.attr(id, "src").unwrap_or("").trim();
                    let resolved = if raw_src.is_empty() {
                        String::new()
                    } else {
                        resolve_url(&self.base_url, raw_src)
                    };
                    let name = if alt.is_empty() {
                        raw_src.to_string()
                    } else {
                        alt.clone()
                    };
                    Some(WebSemanticNode {
                        node_id: id,
                        role: String::from("image"),
                        name,
                        text: alt,
                        value: String::new(),
                        href: resolved,
                        focused,
                        x: lbox.x,
                        y: lbox.y,
                        w: lbox.w,
                        h: lbox.h,
                        actions: Vec::new(),
                    })
                }
                "button" => {
                    let text = collapse_ws(&self.dom.text_content(id));
                    let mut actions = vec![String::from("focus"), String::from("click")];
                    if forms::is_submit_control(&self.dom, id) {
                        actions.push(String::from("submit"));
                    }
                    Some(WebSemanticNode {
                        node_id: id,
                        role: String::from("button"),
                        name: text.clone(),
                        text,
                        value: self.dom.attr(id, "value").unwrap_or("").to_string(),
                        href: String::new(),
                        focused,
                        x: lbox.x,
                        y: lbox.y,
                        w: lbox.w,
                        h: lbox.h,
                        actions,
                    })
                }
                "form" => Some(WebSemanticNode {
                    node_id: id,
                    role: String::from("form"),
                    name: self
                        .dom
                        .attr(id, "id")
                        .or_else(|| self.dom.attr(id, "action"))
                        .unwrap_or("")
                        .to_string(),
                    text: String::new(),
                    value: String::new(),
                    href: self
                        .dom
                        .attr(id, "action")
                        .map(|a| resolve_url(&self.base_url, a))
                        .unwrap_or_default(),
                    focused,
                    x: lbox.x,
                    y: lbox.y,
                    w: lbox.w,
                    h: lbox.h,
                    actions: vec![String::from("submit")],
                }),
                "label" => {
                    let text = collapse_ws(&self.dom.text_content(id));
                    Some(WebSemanticNode {
                        node_id: id,
                        role: String::from("label"),
                        name: text.clone(),
                        text,
                        value: String::new(),
                        href: String::new(),
                        focused,
                        x: lbox.x,
                        y: lbox.y,
                        w: lbox.w,
                        h: lbox.h,
                        actions: Vec::new(),
                    })
                }
                "input" => {
                    let ty = self.dom.attr(id, "type").unwrap_or("text");
                    let value = self.dom.attr(id, "value").unwrap_or("").to_string();
                    if ty.eq_ignore_ascii_case("submit")
                        || ty.eq_ignore_ascii_case("button")
                        || ty.eq_ignore_ascii_case("reset")
                    {
                        let name = if value.is_empty() {
                            String::from("Submit")
                        } else {
                            value.clone()
                        };
                        let mut actions = vec![String::from("focus"), String::from("click")];
                        if forms::is_submit_control(&self.dom, id) {
                            actions.push(String::from("submit"));
                        }
                        Some(WebSemanticNode {
                            node_id: id,
                            role: String::from("button"),
                            name,
                            text: value.clone(),
                            value,
                            href: String::new(),
                            focused,
                            x: lbox.x,
                            y: lbox.y,
                            w: lbox.w,
                            h: lbox.h,
                            actions,
                        })
                    } else {
                        let role = if ty.eq_ignore_ascii_case("checkbox") {
                            "checkbox"
                        } else if ty.eq_ignore_ascii_case("radio") {
                            "radio"
                        } else {
                            "textbox"
                        };
                        let mut actions = if role == "checkbox" || role == "radio" {
                            vec![String::from("focus"), String::from("click")]
                        } else {
                            vec![String::from("focus"), String::from("set_value")]
                        };
                        if self.dom.ancestor_by_tag(id, "form").is_some() {
                            actions.push(String::from("submit"));
                        }
                        Some(WebSemanticNode {
                            node_id: id,
                            role: String::from(role),
                            name: forms::accessible_label(&self.dom, id),
                            text: value.clone(),
                            value,
                            href: String::new(),
                            focused,
                            x: lbox.x,
                            y: lbox.y,
                            w: lbox.w,
                            h: lbox.h,
                            actions,
                        })
                    }
                }
                "textarea" => {
                    let value = self
                        .dom
                        .attr(id, "value")
                        .map(ToString::to_string)
                        .unwrap_or_else(|| self.dom.text_content(id));
                    let mut actions = vec![String::from("focus"), String::from("set_value")];
                    if self.dom.ancestor_by_tag(id, "form").is_some() {
                        actions.push(String::from("submit"));
                    }
                    Some(WebSemanticNode {
                        node_id: id,
                        role: String::from("textbox"),
                        name: forms::accessible_label(&self.dom, id),
                        text: value.clone(),
                        value,
                        href: String::new(),
                        focused,
                        x: lbox.x,
                        y: lbox.y,
                        w: lbox.w,
                        h: lbox.h,
                        actions,
                    })
                }
                "select" => {
                    let (val, label) = forms::selected_option(&self.dom, id)
                        .unwrap_or_else(|| (String::new(), String::new()));
                    let mut actions = vec![
                        String::from("focus"),
                        String::from("click"),
                        String::from("set_value"),
                    ];
                    if self.dom.ancestor_by_tag(id, "form").is_some() {
                        actions.push(String::from("submit"));
                    }
                    Some(WebSemanticNode {
                        node_id: id,
                        role: String::from("button"),
                        name: forms::accessible_label(&self.dom, id),
                        text: label,
                        value: val,
                        href: String::new(),
                        focused,
                        x: lbox.x,
                        y: lbox.y,
                        w: lbox.w,
                        h: lbox.h,
                        actions,
                    })
                }
                _ => {
                    let id_attr = self.dom.attr(id, "id").unwrap_or("");
                    let has_direct_text = has_direct_non_ws_text(&self.dom, id);
                    if !id_attr.is_empty() || has_click || has_direct_text {
                        let text = collapse_ws(&self.dom.text_content(id));
                        let role = if has_click {
                            "button"
                        } else if tag == "span" {
                            "text"
                        } else {
                            "region"
                        };
                        Some(WebSemanticNode {
                            node_id: id,
                            role: String::from(role),
                            name: id_attr.to_string(),
                            text,
                            value: String::new(),
                            href: String::new(),
                            focused,
                            x: lbox.x,
                            y: lbox.y,
                            w: lbox.w,
                            h: lbox.h,
                            actions: if has_click {
                                vec![String::from("click")]
                            } else {
                                Vec::new()
                            },
                        })
                    } else {
                        None
                    }
                }
            };

            if let Some(sem) = node {
                nodes.push(sem);
            }
        }
        nodes
    }
}

fn has_direct_non_ws_text(dom: &Dom, node_id: NodeId) -> bool {
    let Some(node) = dom.get(node_id) else {
        return false;
    };
    node.children.iter().any(|&child_id| {
        matches!(
            dom.get(child_id).map(|n| &n.kind),
            Some(NodeKind::Text(t)) if !t.trim().is_empty()
        )
    })
}

pub(crate) fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn resolve_script_url(base_url: &str, raw_src: &str) -> String {
    if raw_src.starts_with("https://")
        || raw_src.starts_with("http://")
        || raw_src.starts_with("file://")
    {
        return raw_src.to_string();
    }
    if let Some(base_path) = base_url.strip_prefix("file://") {
        let combined = if raw_src.starts_with('/') {
            raw_src.to_string()
        } else {
            let dir = match base_path.rfind('/') {
                Some(pos) => &base_path[..=pos],
                None => "/",
            };
            format!("{dir}{raw_src}")
        };
        let mut segs: Vec<&str> = Vec::new();
        for seg in combined.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    segs.pop();
                }
                other => segs.push(other),
            }
        }
        let mut norm = String::from("file://");
        for s in segs {
            norm.push('/');
            norm.push_str(s);
        }
        if norm == "file://" {
            norm.push('/');
        }
        return norm;
    }
    resolve_url(base_url, raw_src)
}

#[cfg(test)]
mod v9_tests {
    use super::*;
    use crate::css::Rgba;
    use crate::layout::DrawCmd;

    #[test]
    fn canvas2d_js_fill_stroke_clear_and_path_emit_exact_argb_pixels() {
        let html = r##"<!DOCTYPE html><html><body>
            <canvas id="cv" width="80" height="60"></canvas>
            <script>
                const el = document.getElementById("cv");
                const ctx = el.getContext("2d");
                ctx.fillStyle = "#ff0000";
                ctx.fillRect(10, 10, 20, 15);
                ctx.strokeStyle = "#00ff00";
                ctx.lineWidth = 2;
                ctx.strokeRect(4, 4, 30, 25);
                ctx.clearRect(15, 15, 5, 5);
                ctx.beginPath();
                ctx.moveTo(40, 10);
                ctx.lineTo(60, 10);
                ctx.stroke();
                ctx.fillStyle = "#0000ff";
                ctx.fillCircle(50, 40, 6);
            </script>
        </body></html>"##;
        let page = WebPage::load("https://v9.test/canvas", html, 400, 300);
        assert!(
            page.js_errors().is_empty(),
            "errors: {:?}",
            page.js_errors()
        );
        let cv = page.canvas_by_id("cv").expect("canvas missing");
        assert_eq!(cv.width(), 80);
        assert_eq!(cv.height(), 60);
        assert_eq!(cv.pixel(12, 12), Some(0xFFFF_0000)); // fillRect red
        assert_eq!(cv.pixel(16, 16), Some(0x0000_0000)); // clearRect transparent
        assert_eq!(cv.pixel(4, 4), Some(0xFF00_FF00)); // strokeRect green
        assert_eq!(cv.pixel(50, 10), Some(0xFF00_FF00)); // beginPath/moveTo/lineTo/stroke
        assert_eq!(cv.pixel(50, 40), Some(0xFF00_00FF)); // fillCircle blue

        let cid = page.dom().get_element_by_id("cv").unwrap();
        let src = canvas_node_src(cid);
        assert!(page.image(&src).is_some());
        assert!(page.layout().display_list.iter().any(|c| matches!(
            c,
            DrawCmd::DrawImage { w: 80, h: 60, src: s, .. } if s == &src
        )));
    }

    #[test]
    fn css_v9_position_units_z_index_and_overflow_clipping() {
        let html = r#"<!DOCTYPE html><html><head><style>
            body { margin: 0; padding: 0; }
            #wrap { position: relative; width: 50%; height: 50vh; background-color: #eeeeee; }
            #abs { position: absolute; top: 10px; left: 2rem; width: 25vw; height: 20px; background-color: #112233; z-index: 10; }
            #low { position: absolute; top: 10px; left: 10px; width: 40px; height: 20px; background-color: #445566; z-index: 1; }
            #fix { position: fixed; bottom: 10px; right: 20px; width: 60px; height: 20px; background-color: #778899; }
            #rel { position: relative; top: 5px; left: 15px; width: 40px; height: 10px; background-color: #22aa44; }
            #clip { overflow: hidden; width: 50px; height: 20px; background-color: #abcdef; }
            #overflow_child { width: 200px; height: 80px; background-color: #ff00ff; }
        </style></head><body>
            <div id="wrap">
                <div id="abs"></div>
                <div id="low"></div>
            </div>
            <div id="rel"></div>
            <div id="fix"></div>
            <div id="clip"><div id="overflow_child"></div></div>
        </body></html>"#;
        let page = WebPage::load("https://v9.test/css", html, 400, 200);
        let wrap_id = page.dom().get_element_by_id("wrap").unwrap();
        let abs_id = page.dom().get_element_by_id("abs").unwrap();
        let rel_id = page.dom().get_element_by_id("rel").unwrap();
        let fix_id = page.dom().get_element_by_id("fix").unwrap();

        let wrap = page.layout().box_for_node(wrap_id).unwrap();
        assert_eq!(wrap.w, 200); // 50% of 400
        assert_eq!(wrap.h, 100); // 50vh of 200

        let rel = page.layout().box_for_node(rel_id).unwrap();
        assert_eq!(rel.x, 15); // relative left: 15px
        assert_eq!(rel.y, 105); // after 100px wrap + relative top: 5px

        let abs = page.layout().box_for_node(abs_id).unwrap();
        assert_eq!(abs.x, wrap.x + 32); // 2rem = 32px
        assert_eq!(abs.y, wrap.y + 10); // top: 10px
        assert_eq!(abs.w, 100); // 25vw of 400

        let fix = page.layout().box_for_node(fix_id).unwrap();
        assert_eq!(fix.x, 400 - 60 - 20); // right: 20px
        assert_eq!(fix.y, 200 - 20 - 10); // bottom: 10px

        // Verify z-index paint ordering: #low (z=1, #445566) painted BEFORE #abs (z=10, #112233).
        let pos_low = page.layout().display_list.iter().position(|c| {
            matches!(c, DrawCmd::FillRect { color, .. } if *color == Rgba::rgb(0x44, 0x55, 0x66))
        }).unwrap();
        let pos_abs = page.layout().display_list.iter().position(|c| {
            matches!(c, DrawCmd::FillRect { color, .. } if *color == Rgba::rgb(0x11, 0x22, 0x33))
        }).unwrap();
        assert!(pos_low < pos_abs, "z-index 10 must paint after z-index 1");

        // Verify overflow: hidden clipped #overflow_child (#ff00ff) strictly to 50x20.
        let clipped_child = page
            .layout()
            .display_list
            .iter()
            .find_map(|c| match c {
                DrawCmd::FillRect { w, h, color, .. } if *color == Rgba::rgb(0xFF, 0x00, 0xFF) => {
                    Some((*w, *h))
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(clipped_child, (50, 20));
    }

    #[test]
    fn external_script_srcs_and_set_timeout_raf_timers_mutate_dom_and_canvas() {
        let html = r#"<!DOCTYPE html><html><body>
            <p id="status">init</p>
            <canvas id="cv" width="40" height="40"></canvas>
            <script src="/js/lib.js"></script>
            <script src="app.js"></script>
        </body></html>"#;
        let mut page =
            WebPage::load_deferred_scripts("https://v9.test/dir/index.html", html, 320, 240);
        assert_eq!(
            page.external_script_srcs(),
            vec![
                String::from("https://v9.test/js/lib.js"),
                String::from("https://v9.test/dir/app.js"),
            ]
        );

        // Verify file:// relative script resolution too.
        let file_page = WebPage::load_deferred_scripts(
            "file:///home/joe/demo/index.html",
            r#"<script src="helper.js"></script><script src="/lib/util.js"></script>"#,
            320,
            240,
        );
        assert_eq!(
            file_page.external_script_srcs(),
            vec![
                String::from("file:///home/joe/demo/helper.js"),
                String::from("file:///lib/util.js"),
            ]
        );

        page.exec_script_source(
            r##"
            let step = 0;
            function onRaf() {
                step = step + 1;
                document.getElementById("status").textContent = "raf-" + step;
                const ctx = document.getElementById("cv").getContext("2d");
                ctx.fillStyle = "#123456";
                ctx.fillRect(step, 2, 4, 4);
            }
            requestAnimationFrame(onRaf);
            setTimeout(function() {
                document.getElementById("status").textContent = "timeout-done";
            }, 50);
            setTimeout("document.getElementById('status').textContent = 'str-timer-ok';", 80);
            "##,
            None,
        );
        assert_eq!(page.pending_timer_count(), 3);
        assert_eq!(page.tick_timers(10), 0); // none due yet
        assert_eq!(page.tick_timers(16), 1); // rAF fires at 16ms
        assert_eq!(page.extract_text().trim(), "raf-1");
        assert_eq!(
            page.canvas_by_id("cv").unwrap().pixel(2, 3),
            Some(0xFF12_3456)
        );
        assert_eq!(page.tick_timers(50), 1); // function setTimeout fires at 50ms
        assert_eq!(page.extract_text().trim(), "timeout-done");
        assert_eq!(page.tick_timers(80), 1); // string-code setTimeout fires at 80ms
        assert_eq!(page.extract_text().trim(), "str-timer-ok");
        assert_eq!(page.pending_timer_count(), 0);
    }
}
