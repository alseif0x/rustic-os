/* SPDX-License-Identifier: Apache-2.0 */
/* RusticOS Ring-3 QuickJS ES2023+ DOM/Events/Fetch/LocalStorage/Timer bridge runtime.
 * Executed inside an isolated QuickJS worker with 4 MiB memory cap, 192 KiB stack cap,
 * bounded interrupt step budget, strict W^X zero-JIT, and ZERO VFS/net capabilities. */

#ifndef _RUSTIC_QJS_DOM_H
#define _RUSTIC_QJS_DOM_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "quickjs.h"
#include "rustic_ui.h"

#define RUSTIC_DOM_MAX_JSON 49152u
#define RUSTIC_DOM_MEM_LIMIT (4u * 1024u * 1024u)
#define RUSTIC_DOM_STACK_LIMIT (192u * 1024u)
/* QuickJS invokes the interrupt callback every 10,000 bytecode steps (~2.5M step cap). */
#define RUSTIC_DOM_MAX_INTERRUPTS 250u

struct rustic_dom_budget {
    uint32_t remaining;
    int tripped;
};

static int rustic_dom_interrupt_handler(JSRuntime *rt, void *opaque) {
    (void)rt;
    struct rustic_dom_budget *b = (struct rustic_dom_budget *)opaque;
    if (!b) {
        return 0;
    }
    if (b->remaining == 0u) {
        b->tripped = 1;
        return 1;
    }
    b->remaining -= 1u;
    return 0;
}

/* Split into <2048-byte string literals for strict ISO C11 compliance (-Werror). */
static const char *const RUSTIC_DOM_SHIM_PARTS[] = {
    "(function(){\n"
    "const job = JSON.parse(globalThis.__RUSTIC_JOB_JSON__ || '{}');\n"
    "const ops = [];\n"
    "let recordOps = !job.click;\n"
    "const pushOp = (o) => { if (recordOps) ops.push(o); };\n"
    "const needFetch = [];\n"
    "const consoleLogs = [];\n"
    "const listenerNodes = new Set();\n"
    "const nodeMap = new Map();\n"
    "let nextTempId = 1;\n"
    "const initialStorage = Object.assign(Object.create(null), job.storage || {});\n"
    "const storageData = Object.assign(Object.create(null), initialStorage);\n"
    "const prefetched = job.prefetched || {};\n"
    "const timers = [];\n"
    "let nextTimerId = 1;\n"
    "let perfTick = 1;\n"
    "function camelToKebab(k){ return String(k).replace(/[A-Z]/g, m => '-' + m.toLowerCase()); }\n"
    "function kebabToCamel(k){ return String(k).replace(/-([a-z])/g, (_, c) => c.toUpperCase()); }\n"
    "function parseStyle(s){\n"
    "  const m = Object.create(null);\n"
    "  for (const part of String(s || '').split(';')) {\n"
    "    const idx = part.indexOf(':');\n"
    "    if (idx > 0) m[part.slice(0, idx).trim().toLowerCase()] = part.slice(idx + 1).trim();\n"
    "  }\n"
    "  return m;\n"
    "}\n",

    "function formatStyle(m){\n"
    "  return Object.entries(m).filter(([,v]) => v !== '' && v != null).map(([k,v]) => k + ':' + v).join(';');\n"
    "}\n"
    "function makeElement(rec){\n"
    "  const el = {\n"
    "    __id: rec.id,\n"
    "    __tag: String(rec.tag || 'div').toLowerCase(),\n"
    "    __parent: rec.parent == null ? null : rec.parent,\n"
    "    __children: Array.isArray(rec.children) ? rec.children.slice() : [],\n"
    "    __text: String(rec.text || ''),\n"
    "    __attrs: Object.assign(Object.create(null), rec.attrs || {}),\n"
    "    __value: String(rec.value || ''),\n"
    "    __listeners: Object.create(null),\n"
    "    get tagName(){ return this.__tag.toUpperCase(); },\n"
    "    get nodeName(){ return this.__tag.toUpperCase(); },\n"
    "    get id(){ return this.__attrs.id || ''; },\n"
    "    set id(v){ this.setAttribute('id', String(v)); },\n"
    "    get className(){ return this.__attrs.class || ''; },\n"
    "    set className(v){ this.setAttribute('class', String(v)); },\n"
    "    get textContent(){ return this.__text; },\n"
    "    set textContent(v){\n"
    "      this.__text = String(v == null ? '' : v);\n"
    "      if (!this.__detached) pushOp({op:'set_text', id:this.__id, text:this.__text});\n"
    "    },\n"
    "    get innerText(){ return this.__text; },\n"
    "    set innerText(v){ this.textContent = v; },\n"
    "    get value(){ return this.__value; },\n"
    "    set value(v){\n"
    "      this.__value = String(v == null ? '' : v);\n"
    "      if (!this.__detached) pushOp({op:'set_value', id:this.__id, value:this.__value});\n"
    "    },\n",

    "    get parentNode(){ return this.__parent == null ? null : (nodeMap.get(this.__parent) || null); },\n"
    "    get children(){ return this.__children.map(cid => nodeMap.get(cid)).filter(Boolean); },\n"
    "    getAttribute(k){ const key = String(k).toLowerCase(); return key in this.__attrs ? this.__attrs[key] : null; },\n"
    "    hasAttribute(k){ return String(k).toLowerCase() in this.__attrs; },\n"
    "    setAttribute(k, v){\n"
    "      const key = String(k).toLowerCase();\n"
    "      const val = String(v);\n"
    "      this.__attrs[key] = val;\n"
    "      if (!this.__detached) pushOp({op:'set_attr', id:this.__id, name:key, value:val});\n"
    "    },\n"
    "    removeAttribute(k){\n"
    "      const key = String(k).toLowerCase();\n"
    "      delete this.__attrs[key];\n"
    "      if (!this.__detached) pushOp({op:'remove_attr', id:this.__id, name:key});\n"
    "    },\n"
    "    appendChild(child){\n"
    "      if (!child || typeof child.__id !== 'number') return child;\n"
    "      if (child.__parent != null) {\n"
    "        const prev = nodeMap.get(child.__parent);\n"
    "        if (prev) prev.__children = prev.__children.filter(c => c !== child.__id);\n"
    "      }\n"
    "      child.__parent = this.__id;\n"
    "      this.__children.push(child.__id);\n"
    "      if (child.__detached) {\n"
    "        child.__detached = false;\n"
    "        pushOp({op:'create_element', parent_id:this.__id, temp_id:child.__id, tag:child.__tag, text:child.__text, attrs:Object.assign({}, child.__attrs)});\n"
    "      }\n"
    "      return child;\n"
    "    },\n",

    "    removeChild(child){\n"
    "      if (!child || typeof child.__id !== 'number') return child;\n"
    "      this.__children = this.__children.filter(c => c !== child.__id);\n"
    "      child.__parent = null;\n"
    "      pushOp({op:'remove_child', parent_id:this.__id, child_id:child.__id});\n"
    "      return child;\n"
    "    },\n"
    "    remove(){ if (this.parentNode) this.parentNode.removeChild(this); },\n"
    "    addEventListener(type, fn){\n"
    "      const t = String(type).toLowerCase();\n"
    "      if (typeof fn !== 'function') return;\n"
    "      if (!this.__listeners[t]) this.__listeners[t] = [];\n"
    "      this.__listeners[t].push(fn);\n"
    "      if (t === 'click' && this.__id >= 0) listenerNodes.add(this.__id);\n"
    "    },\n"
    "    dispatchEvent(ev){\n"
    "      const t = String(ev && ev.type || '').toLowerCase();\n"
    "      let cur = this;\n"
    "      while (cur) {\n"
    "        const list = cur.__listeners[t];\n"
    "        if (list) for (const fn of list.slice()) fn.call(cur, ev);\n"
    "        cur = cur.parentNode;\n"
    "      }\n"
    "      return true;\n"
    "    },\n"
    "    querySelector(sel){ return matchAll(this, sel)[0] || null; },\n"
    "    querySelectorAll(sel){ return matchAll(this, sel); },\n"
    "  };\n",

    "  el.classList = {\n"
    "    _list(){ return (el.__attrs.class || '').trim().split(/\\s+/).filter(Boolean); },\n"
    "    contains(c){ return this._list().includes(String(c)); },\n"
    "    add(...cs){\n"
    "      const arr = this._list();\n"
    "      for (const c of cs) { const s = String(c); if (s && !arr.includes(s)) arr.push(s); }\n"
    "      el.setAttribute('class', arr.join(' '));\n"
    "    },\n"
    "    remove(...cs){\n"
    "      const rm = new Set(cs.map(String));\n"
    "      el.setAttribute('class', this._list().filter(x => !rm.has(x)).join(' '));\n"
    "    },\n"
    "    toggle(c, force){\n"
    "      const s = String(c);\n"
    "      const has = this.contains(s);\n"
    "      const want = force === undefined ? !has : Boolean(force);\n"
    "      if (want) this.add(s); else this.remove(s);\n"
    "      return want;\n"
    "    },\n"
    "  };\n"
    "  el.dataset = new Proxy({}, {\n"
    "    get(_, prop){ return typeof prop === 'string' ? el.__attrs['data-' + camelToKebab(prop)] : undefined; },\n"
    "    set(_, prop, val){ if (typeof prop === 'string') el.setAttribute('data-' + camelToKebab(prop), String(val)); return true; },\n"
    "    deleteProperty(_, prop){ if (typeof prop === 'string') el.removeAttribute('data-' + camelToKebab(prop)); return true; },\n"
    "    ownKeys(){ return Object.keys(el.__attrs).filter(k => k.startsWith('data-')).map(k => kebabToCamel(k.slice(5))); },\n"
    "  });\n"
    "  el.style = new Proxy({}, {\n"
    "    get(_, prop){ return typeof prop === 'string' ? (parseStyle(el.__attrs.style)[camelToKebab(prop)] || '') : undefined; },\n"
    "    set(_, prop, val){\n"
    "      if (typeof prop === 'string') {\n"
    "        const m = parseStyle(el.__attrs.style);\n"
    "        m[camelToKebab(prop)] = String(val);\n"
    "        el.setAttribute('style', formatStyle(m));\n"
    "      }\n"
    "      return true;\n"
    "    },\n"
    "  });\n"
    "  return el;\n"
    "}\n",

    "for (const rec of (job.nodes || [])) {\n"
    "  nodeMap.set(rec.id, makeElement(rec));\n"
    "}\n"
    "function matchesSimple(el, part){\n"
    "  if (!part || part === '*') return true;\n"
    "  let rest = part;\n"
    "  const attrRe = /\\[([a-zA-Z0-9_-]+)(?:=[\"']?([^\"'\\]]*)[\"']?)?\\]/g;\n"
    "  let m;\n"
    "  while ((m = attrRe.exec(part)) !== null) {\n"
    "    const k = m[1].toLowerCase();\n"
    "    if (!(k in el.__attrs)) return false;\n"
    "    if (m[2] !== undefined && el.__attrs[k] !== m[2]) return false;\n"
    "  }\n"
    "  rest = rest.replace(attrRe, '');\n"
    "  const tokens = rest.match(/[#.][^#.]+|[^#.]+/g) || [];\n"
    "  const classes = (el.__attrs.class || '').trim().split(/\\s+/).filter(Boolean);\n"
    "  for (const tok of tokens) {\n"
    "    if (tok[0] === '#') { if (el.__attrs.id !== tok.slice(1)) return false; }\n"
    "    else if (tok[0] === '.') { if (!classes.includes(tok.slice(1))) return false; }\n"
    "    else if (el.__tag !== tok.toLowerCase()) return false;\n"
    "  }\n"
    "  return true;\n"
    "}\n"
    "function matchesSelector(el, sel){\n"
    "  const parts = sel.trim().split(/\\s+/).filter(Boolean);\n"
    "  if (parts.length === 0) return false;\n"
    "  if (!matchesSimple(el, parts[parts.length - 1])) return false;\n"
    "  let cur = el.parentNode;\n"
    "  for (let i = parts.length - 2; i >= 0; i--) {\n"
    "    let found = false;\n"
    "    while (cur) {\n"
    "      if (matchesSimple(cur, parts[i])) { found = true; cur = cur.parentNode; break; }\n"
    "      cur = cur.parentNode;\n"
    "    }\n"
    "    if (!found) return false;\n"
    "  }\n"
    "  return true;\n"
    "}\n",

    "function collectDescendants(root, out){\n"
    "  for (const cid of root.__children) {\n"
    "    const ch = nodeMap.get(cid);\n"
    "    if (ch) { out.push(ch); collectDescendants(ch, out); }\n"
    "  }\n"
    "}\n"
    "function matchAll(root, selector){\n"
    "  const groups = String(selector || '').split(',').map(s => s.trim()).filter(Boolean);\n"
    "  const pool = root ? [] : Array.from(nodeMap.values());\n"
    "  if (root) collectDescendants(root, pool);\n"
    "  const res = [];\n"
    "  for (const el of pool) {\n"
    "    if (groups.some(g => matchesSelector(el, g))) res.push(el);\n"
    "  }\n"
    "  return res;\n"
    "}\n"
    "const document = {\n"
    "  get body(){ return matchAll(null, 'body')[0] || nodeMap.values().next().value || null; },\n"
    "  get title(){\n"
    "    const t = matchAll(null, 'title')[0];\n"
    "    return t ? t.__text : '';\n"
    "  },\n"
    "  set title(v){\n"
    "    const t = matchAll(null, 'title')[0];\n"
    "    if (t) t.textContent = String(v);\n"
    "  },\n"
    "  getElementById(id){\n"
    "    const s = String(id);\n"
    "    for (const el of nodeMap.values()) if (el.__attrs.id === s) return el;\n"
    "    return null;\n"
    "  },\n"
    "  querySelector(sel){ return matchAll(null, sel)[0] || null; },\n"
    "  querySelectorAll(sel){ return matchAll(null, sel); },\n"
    "  getElementsByTagName(tag){ return matchAll(null, String(tag)); },\n"
    "  getElementsByClassName(cls){ return matchAll(null, '.' + String(cls).trim().split(/\\s+/).join('.')); },\n"
    "  createElement(tag){\n"
    "    const tid = 1000000 + (nextTempId++);\n"
    "    const el = makeElement({id:tid, tag:String(tag || 'div').toLowerCase(), parent:null, children:[], text:'', attrs:{}, value:''});\n"
    "    el.__detached = true;\n"
    "    nodeMap.set(tid, el);\n"
    "    return el;\n"
    "  },\n"
    "  addEventListener(){},\n"
    "};\n",

    "const localStorage = {\n"
    "  get length(){ return Object.keys(storageData).length; },\n"
    "  key(i){ const ks = Object.keys(storageData); return i >= 0 && i < ks.length ? ks[i] : null; },\n"
    "  getItem(k){ const s = String(k); return s in storageData ? storageData[s] : null; },\n"
    "  setItem(k, v){ if (recordOps) storageData[String(k)] = String(v); },\n"
    "  removeItem(k){ if (recordOps) delete storageData[String(k)]; },\n"
    "  clear(){ if (recordOps) for (const k of Object.keys(storageData)) delete storageData[k]; },\n"
    "};\n"
    "function fetch(url){\n"
    "  if (!recordOps) return new Promise(() => {});\n"
    "  const u = String(url);\n"
    "  if (Object.prototype.hasOwnProperty.call(prefetched, u)) {\n"
    "    const entry = prefetched[u];\n"
    "    const st = Number(entry.status || 200);\n"
    "    const body = String(entry.body || '');\n"
    "    return Promise.resolve({\n"
    "      ok: st >= 200 && st < 300,\n"
    "      status: st,\n"
    "      url: u,\n"
    "      text(){ return Promise.resolve(body); },\n"
    "      json(){ return Promise.resolve(JSON.parse(body)); },\n"
    "    });\n"
    "  }\n"
    "  if (!needFetch.includes(u) && needFetch.length < 8) needFetch.push(u);\n"
    "  return new Promise(() => {});\n"
    "}\n"
    "function setTimeout(fn, delay){\n"
    "  if (typeof fn !== 'function') return 0;\n"
    "  const id = nextTimerId++;\n"
    "  timers.push({id, delay: Math.max(0, Number(delay) || 0), fn, cancelled: false});\n"
    "  return id;\n"
    "}\n"
    "function clearTimeout(id){\n"
    "  for (const t of timers) if (t.id === id) t.cancelled = true;\n"
    "}\n"
    "function queueMicrotask(fn){ Promise.resolve().then(fn); }\n"
    "const console = {\n"
    "  log(...a){ if (consoleLogs.length < 32) consoleLogs.push(a.map(String).join(' ')); },\n"
    "  warn(...a){ if (consoleLogs.length < 32) consoleLogs.push('WARN:' + a.map(String).join(' ')); },\n"
    "  error(...a){ if (consoleLogs.length < 32) consoleLogs.push('ERR:' + a.map(String).join(' ')); },\n"
    "};\n"
    "const performance = { now(){ return perfTick++; } };\n"
    "const location = { href: String(job.origin || ''), origin: String(job.origin || '') };\n",

    "globalThis.window = globalThis;\n"
    "globalThis.self = globalThis;\n"
    "globalThis.document = document;\n"
    "globalThis.localStorage = localStorage;\n"
    "globalThis.fetch = fetch;\n"
    "globalThis.setTimeout = setTimeout;\n"
    "globalThis.clearTimeout = clearTimeout;\n"
    "globalThis.queueMicrotask = queueMicrotask;\n"
    "globalThis.console = console;\n"
    "globalThis.performance = performance;\n"
    "globalThis.location = location;\n"
    "globalThis.__RUSTIC_DRAIN_TIMERS__ = function(){\n"
    "  if (!recordOps) { timers.length = 0; return 0; }\n"
    "  let ran = 0;\n"
    "  timers.sort((a, b) => a.delay - b.delay || a.id - b.id);\n"
    "  while (timers.length > 0 && ran < 32) {\n"
    "    const t = timers.shift();\n"
    "    if (!t.cancelled) { ran++; t.fn(); }\n"
    "  }\n"
    "  return ran;\n"
    "};\n"
    "globalThis.__RUSTIC_DISPATCH_CLICK__ = function(){\n"
    "  const ck = job.click;\n"
    "  if (!ck) return;\n"
    "  recordOps = true;\n"
    "  let target = nodeMap.get(ck.node_id) || (ck.elem_id ? document.getElementById(ck.elem_id) : null);\n"
    "  if (target) target.dispatchEvent({type:'click', target, currentTarget:target, preventDefault(){}});\n"
    "};\n"
    "globalThis.__RUSTIC_FINISH__ = function(errMsg){\n"
    "  return JSON.stringify({\n"
    "    ok: !errMsg,\n"
    "    engine: 'quickjs-' + String(globalThis.__RUSTIC_QJS_VERSION__ || '2026-06-04'),\n"
    "    dom_ops: ops,\n"
    "    storage: storageData,\n"
    "    need_fetch: needFetch,\n"
    "    listeners: Array.from(listenerNodes),\n"
    "    console: consoleLogs,\n"
    "    error: errMsg ? String(errMsg) : null\n"
    "  });\n"
    "};\n"
    "globalThis.__RUSTIC_SCRIPTS__ = Array.isArray(job.scripts) ? job.scripts : [];\n"
    "})();\n"
};

static char *rustic_dom_concat_shim(size_t *out_len) {
    size_t count = sizeof(RUSTIC_DOM_SHIM_PARTS) / sizeof(RUSTIC_DOM_SHIM_PARTS[0]);
    size_t total = 0u;
    for (size_t i = 0u; i < count; ++i) {
        total += strlen(RUSTIC_DOM_SHIM_PARTS[i]);
    }
    char *buf = (char *)malloc(total + 1u);
    if (!buf) {
        return NULL;
    }
    size_t pos = 0u;
    for (size_t i = 0u; i < count; ++i) {
        size_t part_len = strlen(RUSTIC_DOM_SHIM_PARTS[i]);
        memcpy(buf + pos, RUSTIC_DOM_SHIM_PARTS[i], part_len);
        pos += part_len;
    }
    buf[pos] = '\0';
    *out_len = pos;
    return buf;
}

static void rustic_dom_complete_error(uint64_t job_id, const char *err_code) {
    char buf[384];
    int n = snprintf(
        buf,
        sizeof(buf),
        "{\"ok\":false,\"engine\":\"quickjs-%s\",\"dom_ops\":[],\"storage\":{},"
        "\"need_fetch\":[],\"listeners\":[],\"console\":[],\"error\":\"%s\"}",
        CONFIG_VERSION,
        err_code ? err_code : "js_error"
    );
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)rustic_js_complete_job(job_id, buf, (size_t)n);
    }
}

static int rustic_dom_drain_microtasks(JSRuntime *rt, char *err_buf, size_t err_cap) {
    JSContext *ctx1 = NULL;
    for (int iter = 0; iter < 512; ++iter) {
        int rc = JS_ExecutePendingJob(rt, &ctx1);
        if (rc == 0) {
            return 0;
        }
        if (rc < 0) {
            if (ctx1) {
                JSValue exc = JS_GetException(ctx1);
                const char *s = JS_ToCString(ctx1, exc);
                if (s) {
                    snprintf(err_buf, err_cap, "%s", s);
                    JS_FreeCString(ctx1, s);
                } else {
                    snprintf(err_buf, err_cap, "promise_rejection");
                }
                JS_FreeValue(ctx1, exc);
            } else {
                snprintf(err_buf, err_cap, "promise_rejection");
            }
            return -1;
        }
    }
    snprintf(err_buf, err_cap, "microtask_limit");
    return -1;
}

static int run_dom_bridge_job(uint64_t job_id) {
    char *job_json = (char *)malloc(RUSTIC_DOM_MAX_JSON);
    if (!job_json) {
        rustic_dom_complete_error(job_id, "worker_oom");
        return 1;
    }
    ssize_t job_len = rustic_js_claim_job(job_id, job_json, RUSTIC_DOM_MAX_JSON);
    if (job_len <= 0) {
        free(job_json);
        return 1;
    }

    size_t shim_len = 0u;
    char *shim_src = rustic_dom_concat_shim(&shim_len);
    if (!shim_src) {
        free(job_json);
        rustic_dom_complete_error(job_id, "worker_oom");
        return 1;
    }

    JSRuntime *rt = JS_NewRuntime();
    if (!rt) {
        free(shim_src);
        free(job_json);
        rustic_dom_complete_error(job_id, "runtime_init_failed");
        return 1;
    }
    JS_SetMemoryLimit(rt, RUSTIC_DOM_MEM_LIMIT);
    JS_SetMaxStackSize(rt, RUSTIC_DOM_STACK_LIMIT);

    struct rustic_dom_budget budget;
    budget.remaining = RUSTIC_DOM_MAX_INTERRUPTS;
    budget.tripped = 0;
    JS_SetInterruptHandler(rt, rustic_dom_interrupt_handler, &budget);

    JSContext *ctx = JS_NewContext(rt);
    if (!ctx) {
        JS_FreeRuntime(rt);
        free(shim_src);
        free(job_json);
        rustic_dom_complete_error(job_id, "context_init_failed");
        return 1;
    }

    JSValue global = JS_GetGlobalObject(ctx);
    JS_SetPropertyStr(
        ctx, global, "__RUSTIC_JOB_JSON__", JS_NewStringLen(ctx, job_json, (size_t)job_len)
    );
    JS_SetPropertyStr(ctx, global, "__RUSTIC_QJS_VERSION__", JS_NewString(ctx, CONFIG_VERSION));
    free(job_json);
    job_json = NULL;

    JSValue shim_val = JS_Eval(ctx, shim_src, shim_len, "<dom-shim>", JS_EVAL_TYPE_GLOBAL);
    free(shim_src);
    shim_src = NULL;
    if (JS_IsException(shim_val)) {
        JS_FreeValue(ctx, shim_val);
        JS_FreeValue(ctx, global);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        rustic_dom_complete_error(job_id, "shim_init_error");
        return 0;
    }
    JS_FreeValue(ctx, shim_val);

    char err_msg[256];
    err_msg[0] = '\0';

    JSValue scripts = JS_GetPropertyStr(ctx, global, "__RUSTIC_SCRIPTS__");
    JSValue len_val = JS_GetPropertyStr(ctx, scripts, "length");
    uint32_t script_count = 0u;
    (void)JS_ToUint32(ctx, &script_count, len_val);
    JS_FreeValue(ctx, len_val);

    for (uint32_t i = 0u; i < script_count && err_msg[0] == '\0'; ++i) {
        JSValue s_val = JS_GetPropertyUint32(ctx, scripts, i);
        size_t code_len = 0u;
        const char *code = JS_ToCStringLen(ctx, &code_len, s_val);
        if (code) {
            JSValue res = JS_Eval(ctx, code, code_len, "<page-script>", JS_EVAL_TYPE_GLOBAL);
            JS_FreeCString(ctx, code);
            if (JS_IsException(res)) {
                JSValue exc = JS_GetException(ctx);
                const char *es = JS_ToCString(ctx, exc);
                if (budget.tripped) {
                    snprintf(err_msg, sizeof(err_msg), "js_step_limit");
                } else if (es && strstr(es, "out of memory") != NULL) {
                    snprintf(err_msg, sizeof(err_msg), "out_of_memory");
                } else if (es) {
                    snprintf(err_msg, sizeof(err_msg), "%s", es);
                } else {
                    snprintf(err_msg, sizeof(err_msg), "out_of_memory");
                }
                if (es) {
                    JS_FreeCString(ctx, es);
                }
                JS_FreeValue(ctx, exc);
            }
            JS_FreeValue(ctx, res);
            if (err_msg[0] == '\0') {
                (void)rustic_dom_drain_microtasks(rt, err_msg, sizeof(err_msg));
            }
        }
        JS_FreeValue(ctx, s_val);
    }
    JS_FreeValue(ctx, scripts);

    /* Drain cooperative timers and microtasks (up to 4 passes). */
    for (int pass = 0; pass < 4 && err_msg[0] == '\0'; ++pass) {
        JSValue drain_fn = JS_GetPropertyStr(ctx, global, "__RUSTIC_DRAIN_TIMERS__");
        JSValue ran_val = JS_Call(ctx, drain_fn, global, 0, NULL);
        JS_FreeValue(ctx, drain_fn);
        if (JS_IsException(ran_val)) {
            JSValue exc = JS_GetException(ctx);
            const char *es = JS_ToCString(ctx, exc);
            snprintf(
                err_msg,
                sizeof(err_msg),
                "%s",
                budget.tripped ? "js_step_limit" : (es ? es : "timer_error")
            );
            if (es) {
                JS_FreeCString(ctx, es);
            }
            JS_FreeValue(ctx, exc);
            JS_FreeValue(ctx, ran_val);
            break;
        }
        int32_t ran = 0;
        (void)JS_ToInt32(ctx, &ran, ran_val);
        JS_FreeValue(ctx, ran_val);
        (void)rustic_dom_drain_microtasks(rt, err_msg, sizeof(err_msg));
        if (ran == 0) {
            break;
        }
    }

    /* Dispatch optional click event after scripts have attached listeners. */
    if (err_msg[0] == '\0') {
        JSValue click_fn = JS_GetPropertyStr(ctx, global, "__RUSTIC_DISPATCH_CLICK__");
        JSValue ck_res = JS_Call(ctx, click_fn, global, 0, NULL);
        JS_FreeValue(ctx, click_fn);
        if (JS_IsException(ck_res)) {
            JSValue exc = JS_GetException(ctx);
            const char *es = JS_ToCString(ctx, exc);
            snprintf(
                err_msg,
                sizeof(err_msg),
                "%s",
                budget.tripped ? "js_step_limit" : (es ? es : "click_error")
            );
            if (es) {
                JS_FreeCString(ctx, es);
            }
            JS_FreeValue(ctx, exc);
        } else {
            (void)rustic_dom_drain_microtasks(rt, err_msg, sizeof(err_msg));
            JSValue drain_fn = JS_GetPropertyStr(ctx, global, "__RUSTIC_DRAIN_TIMERS__");
            JSValue ran_val = JS_Call(ctx, drain_fn, global, 0, NULL);
            JS_FreeValue(ctx, drain_fn);
            JS_FreeValue(ctx, ran_val);
            (void)rustic_dom_drain_microtasks(rt, err_msg, sizeof(err_msg));
        }
        JS_FreeValue(ctx, ck_res);
    }

    /* Lift interrupt & add a small headroom strictly for serializing the result JSON. */
    JS_SetInterruptHandler(rt, NULL, NULL);
    JS_SetMemoryLimit(rt, RUSTIC_DOM_MEM_LIMIT + 512u * 1024u);

    int sent = 0;
    JSValue finish_fn = JS_GetPropertyStr(ctx, global, "__RUSTIC_FINISH__");
    JSValue arg = err_msg[0] != '\0' ? JS_NewString(ctx, err_msg) : JS_NULL;
    JSValue out_val = JS_Call(ctx, finish_fn, global, 1, &arg);
    JS_FreeValue(ctx, arg);
    JS_FreeValue(ctx, finish_fn);

    if (!JS_IsException(out_val)) {
        size_t out_len = 0u;
        const char *out_str = JS_ToCStringLen(ctx, &out_len, out_val);
        if (out_str && out_len > 0u && out_len <= RUSTIC_DOM_MAX_JSON) {
            if (rustic_js_complete_job(job_id, out_str, out_len) == 0) {
                sent = 1;
            }
        }
        if (out_str) {
            JS_FreeCString(ctx, out_str);
        }
    }
    JS_FreeValue(ctx, out_val);
    JS_FreeValue(ctx, global);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);

    if (!sent) {
        rustic_dom_complete_error(job_id, err_msg[0] != '\0' ? err_msg : "serialize_failed");
    }
    return 0;
}

#endif
