// SPDX-License-Identifier: Apache-2.0
//! JSON DOM snapshot, origin-scoped `localStorage`, and typed DOM mutation patch
//! bridge between `rustic-web` (`WebPage`) and the isolated Ring-3 QuickJS ES2023+
//! worker (`/apps/qjs.elf --dom-bridge`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::dom::{Dom, NodeId, NodeKind};
use crate::error::WebError;
use crate::js::JsValue;
use crate::js_json::{parse_json, stringify_json};
use crate::url::parse_url;

/// Extracts the canonical `(scheme://host:port)` origin key from `base_url`
/// to strictly isolate `localStorage` across web origins.
pub fn origin_key(base_url: &str) -> String {
    if let Ok(parsed) = parse_url(base_url) {
        format!("{}://{}:{}", parsed.scheme, parsed.host, parsed.port)
    } else {
        String::from("null")
    }
}

/// Typed DOM mutation emitted by the isolated Ring-3 QuickJS worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomOp {
    SetText {
        id: usize,
        text: String,
    },
    SetValue {
        id: usize,
        value: String,
    },
    SetAttr {
        id: usize,
        name: String,
        value: String,
    },
    RemoveAttr {
        id: usize,
        name: String,
    },
    CreateElement {
        temp_id: usize,
        parent_id: usize,
        tag: String,
        text: String,
        attrs: Vec<(String, String)>,
    },
    RemoveChild {
        parent_id: usize,
        child_id: usize,
    },
}

/// Decoded result returned by the isolated Ring-3 QuickJS DOM worker.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DomBridgeResult {
    pub ok: bool,
    pub engine: String,
    pub dom_ops: Vec<DomOp>,
    pub storage: BTreeMap<String, String>,
    pub need_fetch: Vec<String>,
    pub listener_ids: Vec<NodeId>,
    pub console: Vec<String>,
    pub error: Option<String>,
}

/// Serializes `dom`, inline `scripts`, origin-scoped `storage`, `prefetched` HTTPS
/// responses, and an optional click event into a compact RFC 8259 JSON job payload.
pub fn serialize_dom_job(
    dom: &Dom,
    origin: &str,
    scripts: &[String],
    storage: &BTreeMap<String, String>,
    prefetched: &BTreeMap<String, (u16, String)>,
    click_event: Option<(NodeId, &str)>,
) -> String {
    let mut nodes_arr = Vec::new();
    for node in dom.nodes() {
        match &node.kind {
            NodeKind::Document => {
                let mut m = BTreeMap::new();
                m.insert("id".to_string(), JsValue::Number(node.id as i64));
                m.insert("tag".to_string(), JsValue::Str("#document".to_string()));
                m.insert(
                    "children".to_string(),
                    JsValue::Array(
                        node.children
                            .iter()
                            .map(|&c| JsValue::Number(c as i64))
                            .collect(),
                    ),
                );
                nodes_arr.push(JsValue::Object(m));
            }
            NodeKind::Element(el) => {
                if el.tag == "script" || el.tag == "style" {
                    continue;
                }
                let mut m = BTreeMap::new();
                m.insert("id".to_string(), JsValue::Number(node.id as i64));
                m.insert("tag".to_string(), JsValue::Str(el.tag.clone()));
                if let Some(p) = node.parent {
                    m.insert("parent".to_string(), JsValue::Number(p as i64));
                }
                let mut amap = BTreeMap::new();
                for (k, v) in &el.attrs {
                    amap.insert(k.clone(), JsValue::Str(v.clone()));
                }
                m.insert("attrs".to_string(), JsValue::Object(amap));
                let direct_text = dom.text_content(node.id);
                if !direct_text.is_empty() && direct_text.len() <= 2048 {
                    m.insert("text".to_string(), JsValue::Str(direct_text));
                }
                let elem_children: Vec<JsValue> = node
                    .children
                    .iter()
                    .copied()
                    .filter(|&cid| {
                        dom.get(cid).is_some_and(|n| {
                            matches!(&n.kind, NodeKind::Element(e) if e.tag != "script" && e.tag != "style")
                        })
                    })
                    .map(|cid| JsValue::Number(cid as i64))
                    .collect();
                m.insert("children".to_string(), JsValue::Array(elem_children));
                nodes_arr.push(JsValue::Object(m));
            }
            NodeKind::Text(_) => {}
        }
    }

    let mut root = BTreeMap::new();
    root.insert("origin".to_string(), JsValue::Str(origin.to_string()));
    root.insert("nodes".to_string(), JsValue::Array(nodes_arr));
    root.insert(
        "scripts".to_string(),
        JsValue::Array(scripts.iter().cloned().map(JsValue::Str).collect()),
    );
    let mut smap = BTreeMap::new();
    for (k, v) in storage {
        smap.insert(k.clone(), JsValue::Str(v.clone()));
    }
    root.insert("storage".to_string(), JsValue::Object(smap));

    let mut pmap = BTreeMap::new();
    for (url, (status, body)) in prefetched {
        let mut entry = BTreeMap::new();
        entry.insert("status".to_string(), JsValue::Number(i64::from(*status)));
        entry.insert("body".to_string(), JsValue::Str(body.clone()));
        pmap.insert(url.clone(), JsValue::Object(entry));
    }
    root.insert("prefetched".to_string(), JsValue::Object(pmap));

    if let Some((nid, elem_id)) = click_event {
        let mut ev = BTreeMap::new();
        ev.insert("node_id".to_string(), JsValue::Number(nid as i64));
        ev.insert("elem_id".to_string(), JsValue::Str(elem_id.to_string()));
        root.insert("click".to_string(), JsValue::Object(ev));
    } else {
        root.insert("click".to_string(), JsValue::Null);
    }

    stringify_json(&JsValue::Object(root))
}

/// Parses a JSON [`DomBridgeResult`] returned by the Ring-3 QuickJS DOM worker.
pub fn parse_dom_bridge_result(raw_json: &str) -> Result<DomBridgeResult, WebError> {
    let val = parse_json(raw_json).map_err(|e| WebError::Js(e.to_string()))?;
    let JsValue::Object(obj) = val else {
        return Err(WebError::Js(String::from(
            "quickjs bridge result not object",
        )));
    };

    let ok = matches!(obj.get("ok"), Some(JsValue::Bool(true)));
    let engine = match obj.get("engine") {
        Some(JsValue::Str(s)) => s.clone(),
        _ => String::from("quickjs"),
    };
    let error = match obj.get("error") {
        Some(JsValue::Str(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };

    let mut storage = BTreeMap::new();
    if let Some(JsValue::Object(smap)) = obj.get("storage") {
        for (k, v) in smap {
            if let JsValue::Str(sv) = v {
                storage.insert(k.clone(), sv.clone());
            }
        }
    }

    let mut need_fetch = Vec::new();
    if let Some(JsValue::Array(arr)) = obj.get("need_fetch") {
        for item in arr {
            if let JsValue::Str(url) = item
                && !url.is_empty()
                && !need_fetch.contains(url)
            {
                need_fetch.push(url.clone());
            }
        }
    }

    let mut listener_ids = Vec::new();
    if let Some(JsValue::Array(arr)) = obj.get("listeners") {
        for item in arr {
            if let JsValue::Number(n) = item
                && *n >= 0
            {
                listener_ids.push(*n as NodeId);
            }
        }
    }

    let mut console = Vec::new();
    if let Some(JsValue::Array(arr)) = obj.get("console") {
        for item in arr {
            if let JsValue::Str(line) = item {
                console.push(line.clone());
            }
        }
    }

    let mut dom_ops = Vec::new();
    if let Some(JsValue::Array(ops)) = obj.get("dom_ops") {
        for item in ops {
            let JsValue::Object(m) = item else {
                continue;
            };
            let op_name = match m.get("op") {
                Some(JsValue::Str(s)) => s.as_str(),
                _ => continue,
            };
            let get_usize = |key: &str| -> Option<usize> {
                match m.get(key) {
                    Some(JsValue::Number(n)) if *n >= 0 => Some(*n as usize),
                    _ => None,
                }
            };
            let get_str = |key: &str| -> String {
                match m.get(key) {
                    Some(JsValue::Str(s)) => s.clone(),
                    _ => String::new(),
                }
            };
            match op_name {
                "set_text" => {
                    if let Some(id) = get_usize("id") {
                        dom_ops.push(DomOp::SetText {
                            id,
                            text: get_str("text"),
                        });
                    }
                }
                "set_value" => {
                    if let Some(id) = get_usize("id") {
                        dom_ops.push(DomOp::SetValue {
                            id,
                            value: get_str("value"),
                        });
                    }
                }
                "set_attr" => {
                    if let Some(id) = get_usize("id") {
                        let name = get_str("name");
                        if !name.is_empty() {
                            dom_ops.push(DomOp::SetAttr {
                                id,
                                name,
                                value: get_str("value"),
                            });
                        }
                    }
                }
                "remove_attr" => {
                    if let Some(id) = get_usize("id") {
                        let name = get_str("name");
                        if !name.is_empty() {
                            dom_ops.push(DomOp::RemoveAttr { id, name });
                        }
                    }
                }
                "create_element" => {
                    if let (Some(temp_id), Some(parent_id)) =
                        (get_usize("temp_id"), get_usize("parent_id"))
                    {
                        let tag = get_str("tag");
                        if !tag.is_empty() {
                            let mut attrs = Vec::new();
                            if let Some(JsValue::Object(amap)) = m.get("attrs") {
                                for (k, v) in amap {
                                    if let JsValue::Str(sv) = v {
                                        attrs.push((k.clone(), sv.clone()));
                                    }
                                }
                            }
                            dom_ops.push(DomOp::CreateElement {
                                temp_id,
                                parent_id,
                                tag,
                                text: get_str("text"),
                                attrs,
                            });
                        }
                    }
                }
                "remove_child" => {
                    if let (Some(parent_id), Some(child_id)) =
                        (get_usize("parent_id"), get_usize("child_id"))
                    {
                        dom_ops.push(DomOp::RemoveChild {
                            parent_id,
                            child_id,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    Ok(DomBridgeResult {
        ok,
        engine,
        dom_ops,
        storage,
        need_fetch,
        listener_ids,
        console,
        error,
    })
}

/// Applies typed [`DomOp`] mutations onto `dom`, remapping dynamically created
/// QuickJS `temp_id`s to real arena [`NodeId`]s. Returns `true` if any op mutated `dom`.
pub fn apply_dom_ops(dom: &mut Dom, ops: &[DomOp]) -> bool {
    let mut id_map: BTreeMap<usize, NodeId> = BTreeMap::new();
    let resolve = |map: &BTreeMap<usize, NodeId>, id: usize| -> NodeId {
        map.get(&id).copied().unwrap_or(id)
    };
    let mut mutated = false;
    for op in ops {
        match op {
            DomOp::SetText { id, text } => {
                let real = resolve(&id_map, *id);
                if dom.set_text_content(real, text) {
                    mutated = true;
                }
            }
            DomOp::SetValue { id, value } => {
                let real = resolve(&id_map, *id);
                if dom.set_attr(real, "value", value) {
                    mutated = true;
                }
            }
            DomOp::SetAttr { id, name, value } => {
                let real = resolve(&id_map, *id);
                if dom.set_attr(real, name, value) {
                    mutated = true;
                }
            }
            DomOp::RemoveAttr { id, name } => {
                let real = resolve(&id_map, *id);
                if dom.remove_attr(real, name) {
                    mutated = true;
                }
            }
            DomOp::CreateElement {
                temp_id,
                parent_id,
                tag,
                text,
                attrs,
            } => {
                let real_parent = resolve(&id_map, *parent_id);
                if dom.get(real_parent).is_some() {
                    let new_id = dom.create_element(tag, attrs.clone());
                    if !text.is_empty() {
                        dom.set_text_content(new_id, text);
                    }
                    dom.append_child(real_parent, new_id);
                    id_map.insert(*temp_id, new_id);
                    mutated = true;
                }
            }
            DomOp::RemoveChild {
                parent_id,
                child_id,
            } => {
                let rp = resolve(&id_map, *parent_id);
                let rc = resolve(&id_map, *child_id);
                if dom.remove_child(rp, rc) {
                    mutated = true;
                }
            }
        }
    }
    mutated
}
