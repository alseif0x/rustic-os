// SPDX-License-Identifier: Apache-2.0
//! High-level `WebPage` document lifecycle, interaction, layout, and semantic-tree facade.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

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
use crate::url::resolve_url;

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
    js_engine: String,
    js_errors: Vec<String>,
    external_click_listeners: Vec<NodeId>,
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
        mut fetcher: Option<&mut (dyn JsFetchHandler + 'a)>,
    ) -> Self {
        let mut dom = parse_html(html);

        let mut combined_css = String::new();
        for style_id in dom.find_by_tag("style") {
            if !combined_css.is_empty() {
                combined_css.push('\n');
            }
            combined_css.push_str(&dom.text_content(style_id));
        }
        let stylesheet = StyleSheet::parse(&combined_css);

        let mut js = JsRuntime::new();
        let mut js_errors = Vec::new();
        let script_ids = dom.find_by_tag("script");
        for script_id in script_ids {
            let src = dom.text_content(script_id);
            if !src.trim().is_empty()
                && let Err(err) = js.exec_script_with_fetcher(
                    &mut dom,
                    &src,
                    fetcher
                        .as_deref_mut()
                        .map(|f| f as &mut (dyn JsFetchHandler + 'a)),
                )
            {
                js_errors.push(err.to_string());
            }
        }

        let mut page = Self {
            base_url: base_url.to_string(),
            viewport_w,
            viewport_h,
            dom,
            stylesheet,
            js,
            js_engine: String::from("rustic-web-es2023"),
            js_errors,
            external_click_listeners: Vec::new(),
            images: BTreeMap::new(),
            layout: LayoutResult::default(),
            semantic_nodes: Vec::new(),
            focused: None,
        };
        page.recompute();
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
            js_engine: String::from("rustic-web-es2023"),
            js_errors: Vec::new(),
            external_click_listeners: Vec::new(),
            images: BTreeMap::new(),
            layout: LayoutResult::default(),
            semantic_nodes: Vec::new(),
            focused: None,
        };
        page.recompute();
        page
    }

    /// Returns inline `<script>` source strings in document order.
    pub fn inline_scripts(&self) -> Vec<String> {
        let mut scripts = Vec::new();
        for sid in self.dom.find_by_tag("script") {
            let src = self.dom.text_content(sid);
            if !src.trim().is_empty() {
                scripts.push(src);
            }
        }
        scripts
    }

    /// Executes inline `<script>` elements using the built-in `rustic-web` JS runtime.
    pub fn exec_inline_scripts<'a>(&mut self, mut fetcher: Option<&mut (dyn JsFetchHandler + 'a)>) {
        let scripts = self.inline_scripts();
        for src in scripts {
            if let Err(err) = self.js.exec_script_with_fetcher(
                &mut self.dom,
                &src,
                fetcher
                    .as_deref_mut()
                    .map(|f| f as &mut (dyn JsFetchHandler + 'a)),
            ) {
                self.js_errors.push(err.to_string());
            }
        }
        self.recompute();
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

        match self
            .js
            .dispatch_click_with_fetcher(&mut self.dom, node_id, fetcher)
        {
            Ok(true) => {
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
        for svg_id in self.dom.find_by_tag("svg") {
            if let Some(img) = rasterize_svg_node(&self.dom, svg_id) {
                self.images.insert(svg_node_src(svg_id), img);
            }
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
                "svg" => {
                    let name = self
                        .dom
                        .attr(id, "aria-label")
                        .or_else(|| self.dom.attr(id, "id"))
                        .unwrap_or("svg")
                        .to_string();
                    Some(WebSemanticNode {
                        node_id: id,
                        role: String::from("image"),
                        name: name.clone(),
                        text: name,
                        value: String::new(),
                        href: svg_node_src(id),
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
