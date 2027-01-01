// SPDX-License-Identifier: Apache-2.0
//! M84 `ui.*` accessibility/HiDPI/multi-monitor and M129 experience/shortcut RBus handlers.

use alloc::{format, string::String, vec, vec::Vec};

use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use crate::keyring::SETTINGS_CFG_PATH;
use crate::ui_client::UiA11yStatus;

use super::ui_ops::require_window_id_arg;
use super::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess, optional_str_arg, require_str_arg};

const LAYOUTS: &str =
    "standard_rustic|traditional_taskbar|dock|workspace_oriented|minimalist|professional";
const PRESETS: &str = "essential|standard|advanced|professional|developer|architect";
const TRUSTED: &str = "ctrl+alt+del|ctrl+alt+delete|ctrl+alt+supr|esc|escape|enter|super+alt+esc";
const A11Y_SC: &str = "super+alt+s|super+plus|super++|super+mas|super+más|super+minus|super+alt+h";

fn kv(k: &str, v: Value) -> (String, Value) {
    (k.into(), v)
}
fn sv(s: &str) -> Value {
    Value::Str(s.into())
}
fn bv(b: bool) -> Value {
    Value::Bool(b)
}
fn uv(v: u64) -> Value {
    Value::U64(v)
}
fn inv(detail: &'static str) -> ExecFailure {
    ExecFailure::with_detail(RBusError::Invalid, detail)
}
fn ui_ok(fields: Vec<(String, Value)>) -> Result<ExecSuccess, ExecFailure> {
    Ok((None, Value::Map(fields), String::from("service:ui")))
}

fn parse_action_table(spec: &str) -> Vec<ActionDesc> {
    spec.lines()
        .filter_map(|line| {
            let mut p = line.splitn(4, '|');
            let (name, mask, desc, params_raw) = (p.next()?, p.next()?, p.next()?, p.next()?);
            let required_action = match mask {
                "R" => ActionMask::READ,
                "W" => ActionMask::WRITE,
                _ => ActionMask::ADMIN,
            };
            let params = params_raw
                .split(';')
                .filter(|s| !s.is_empty())
                .filter_map(|item| {
                    let mut f = item.split(':');
                    let (pn, ty, req, pd) = (f.next()?, f.next()?, f.next()?, f.next()?);
                    let kind = match ty {
                        "B" => ParamType::Bool,
                        "U" => ParamType::U64,
                        _ => ParamType::Str,
                    };
                    Some(ParamDesc {
                        name: pn.into(),
                        kind,
                        required: req == "1",
                        description: pd.into(),
                    })
                })
                .collect();
            Some(ActionDesc {
                name: name.into(),
                description: desc.into(),
                required_action,
                params,
            })
        })
        .collect()
}

/// Registers M84 `ui.*` accessibility, multi-monitor, HiDPI scale, and focus-cycle actions.
pub(super) fn ui_a11y_action_descs() -> Vec<ActionDesc> {
    parse_action_table(
        "\
a11y_status|R|Query accessibility settings, HiDPI scale, screen-reader log, and monitors|\n\
a11y_config|A|Configure WCAG high-contrast, screen reader, magnifier (100..=200%), focus ring|high_contrast:B:0:Toggle WCAG AAA high-contrast;screen_reader:B:0:Toggle screen-reader log;magnifier_pct:U:0:Magnifier zoom (100..=200);focus_ring:B:0:Toggle focused outline ring\n\
a11y_log|A|Read recent screen-reader announcements from compositor ring buffer|limit:U:0:Max entries (1..=64, default 16)\n\
focus_next|W|Cycle keyboard focus forward or backward through a window SemanticTree|window_id:U:1:Target window ID;reverse:B:0:Cycle backward (Shift+Tab)\n\
monitors|R|List active display scanouts or toggle Virtual-1 secondary monitor|secondary:B:0:Toggle Virtual-1 monitor;width:U:0:Secondary width px;height:U:0:Secondary height px;scale_pct:U:0:HiDPI scale (100|150|200)\n\
set_scale|A|Query or set active desktop HiDPI UI scaling percentage (100, 150, or 200)|scale_pct:U:0:Target scale (100|150|200)",
    )
}

/// Registers M129 `ui.experience_profile` and `ui.shortcut_translate` actions on `service:ui`.
pub(super) fn ui_experience_actions() -> Vec<ActionDesc> {
    parse_action_table(
        "\
experience_profile|R|Query, preview, apply, or reset Familiar layout & complexity preset|op:S:0:query|preview|apply|reset;layout:S:0:Familiar layout profile;preset:S:0:Generations complexity preset (zero privilege);preview:B:0:Preview without mutating\n\
shortcut_translate|R|Translate legacy shortcut or natural query under active keymap with a11y|query:S:1:Legacy shortcut or command query;keymap:S:0:Optional keymap us|es|de|fr",
    )
}

fn a11y_status_fields(st: UiA11yStatus) -> Vec<(String, Value)> {
    vec![
        kv("high_contrast", bv(st.high_contrast)),
        kv("screen_reader", bv(st.screen_reader)),
        kv("focus_ring", bv(st.focus_ring)),
        kv("magnifier_pct", uv(u64::from(st.magnifier_pct))),
        kv("scale_pct", uv(u64::from(st.scale_pct))),
        kv("log_count", uv(st.log_count)),
        kv("zero_copy_presents", uv(st.zero_copy_presents)),
        kv("monitor_count", uv(st.monitor_count)),
    ]
}

fn opt_bool_arg(req: &CallRequest, key: &str) -> Result<Option<bool>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        _ => Err(inv("invalid_argument")),
    }
}

fn opt_u32_arg(req: &CallRequest, key: &str) -> Result<Option<u32>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::U64(v)) => u32::try_from(*v)
            .map(Some)
            .map_err(|_| inv("invalid_argument")),
        _ => Err(inv("invalid_argument")),
    }
}

fn parse_scale_opt(req: &CallRequest, key: &str) -> Result<Option<u16>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::U64(v)) if matches!(*v, 100 | 125 | 150 | 200) => Ok(Some(*v as u16)),
        _ => Err(inv("invalid_scale")),
    }
}

fn find_token(pipe_list: &'static str, raw: &str) -> Option<&'static str> {
    let t = raw.trim();
    pipe_list.split('|').find(|&x| x == t)
}

fn opt_token(
    req: &CallRequest,
    key: &str,
    list: &'static str,
    err: &'static str,
) -> Result<Option<&'static str>, ExecFailure> {
    optional_str_arg(req, key)?
        .map(|s| find_token(list, s).ok_or_else(|| inv(err)))
        .transpose()
}

fn classify_shortcut(q: &str) -> (&'static str, bool) {
    if TRUSTED.split('|').any(|t| t == q) {
        ("reserved_trusted_system", false)
    } else if A11Y_SC.split('|').any(|t| t == q) {
        ("assistive_technology", false)
    } else if matches!(q, "ctrl+c" | "ctrl+v" | "ctrl+s") {
        ("app_binding", true)
    } else {
        ("none", true)
    }
}

fn lookup_shortcut(q: &str, es: bool) -> (bool, &'static str, &'static str, &'static str) {
    const TABLE: &str = "\
ctrl+shift+esc,ctrl+mayus+esc,task manager,administrador de tareas,sysmon=sysmon|Super+Escape|Super+Escape|System Monitor|Monitor del sistema\n\
win+e,super+e,files,archivos=files|Super+E|Super+E|Files|Archivos\n\
cmd+space,win+s,super+space,launcher,lanzador=launcher|Super+Space|Super+Espacio|Application Launcher|Lanzador\n\
prtsc,imprpant,cmd+shift+4,screenshot,captura de pantalla=screenshot|PrintScreen|ImprPant|Screenshot|Captura de pantalla\n\
alt+tab,window switch,cambiar ventana=window_switch|Alt+Tab|Alt+Tab|Window Switcher|Cambiar de ventana\n\
recovery,recuperación,super+alt+r=recovery|Super+Alt+R|Super+Alt+R|Safe Recovery|Recuperación segura";
    for row in TABLE.lines() {
        if let Some((aliases, meta)) = row.split_once('=')
            && aliases.split(',').any(|a| a == q)
        {
            let mut it = meta.split('|');
            let c = it.next().unwrap_or("");
            let (se, ss) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
            let (ne, ns) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
            return (true, c, if es { ss } else { se }, if es { ns } else { ne });
        }
    }
    (false, "", "", "")
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn ui_mut(&mut self) -> Result<&mut (dyn crate::ui_client::UiBackend + 'static), ExecFailure> {
        self.ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))
    }

    pub(super) fn exec_ui_a11y_status(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let st = self.ui_mut()?.a11y_status().map_err(ExecFailure::from_ui)?;
        ui_ok(a11y_status_fields(st))
    }

    pub(super) fn exec_ui_a11y_config(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let hc = opt_bool_arg(req, "high_contrast")?;
        let sr = opt_bool_arg(req, "screen_reader")?;
        let fr = opt_bool_arg(req, "focus_ring")?;
        let mag = match req.arg("magnifier_pct") {
            None | Some(Value::Null) => None,
            Some(Value::U64(v)) if (100..=200).contains(v) => Some(*v as u16),
            _ => return Err(inv("invalid_magnifier")),
        };
        let st = self
            .ui_mut()?
            .a11y_config(hc, sr, mag, fr)
            .map_err(ExecFailure::from_ui)?;
        ui_ok(a11y_status_fields(st))
    }

    pub(super) fn exec_ui_a11y_log(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let limit = opt_u32_arg(req, "limit")?.unwrap_or(16).clamp(1, 64);
        let entries = self
            .ui_mut()?
            .a11y_log(limit)
            .map_err(ExecFailure::from_ui)?;
        let count = entries.len() as u64;
        let items = entries
            .into_iter()
            .map(|e| {
                Value::Map(vec![
                    kv("seq", uv(e.seq)),
                    kv("window_id", uv(u64::from(e.window_id))),
                    kv("node_id", uv(u64::from(e.node_id))),
                    kv("role", Value::Str(e.role)),
                    kv("name", Value::Str(e.name)),
                    kv("text", Value::Str(e.text)),
                    kv("value", Value::Str(e.value)),
                    kv("announcement", Value::Str(e.announcement)),
                ])
            })
            .collect();
        ui_ok(vec![
            kv("count", uv(count)),
            kv("entries", Value::List(items)),
        ])
    }

    pub(super) fn exec_ui_focus_next(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let wid = require_window_id_arg(req)?;
        let rev = opt_bool_arg(req, "reverse")?.unwrap_or(false);
        let res = self
            .ui_mut()?
            .focus_cycle(wid, rev)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            kv("window_id", uv(u64::from(wid))),
            kv("has_node", bv(res.has_node)),
            kv("node_id", uv(u64::from(res.node_id))),
            kv("announcement", Value::Str(res.announcement)),
            kv("blits", uv(res.blits)),
        ]);
        Ok((None, payload, format!("ui:window:{wid}")))
    }

    pub(super) fn exec_ui_monitors(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let sec = opt_bool_arg(req, "secondary")?;
        let w = opt_u32_arg(req, "width")?.unwrap_or(0);
        let h = opt_u32_arg(req, "height")?.unwrap_or(0);
        let sc = parse_scale_opt(req, "scale_pct")?.unwrap_or(0);
        let mons = self
            .ui_mut()?
            .monitors(sec, w, h, sc)
            .map_err(ExecFailure::from_ui)?;
        let count = mons.len() as u64;
        let items = mons
            .into_iter()
            .map(|m| {
                Value::Map(vec![
                    kv("id", uv(u64::from(m.id))),
                    kv("name", Value::Str(m.name)),
                    kv("x", uv(m.x.max(0) as u64)),
                    kv("y", uv(m.y.max(0) as u64)),
                    kv("width", uv(u64::from(m.width))),
                    kv("height", uv(u64::from(m.height))),
                    kv("scale_pct", uv(u64::from(m.scale_pct))),
                    kv("primary", bv(m.primary)),
                    kv("active", bv(m.active)),
                ])
            })
            .collect();
        ui_ok(vec![
            kv("count", uv(count)),
            kv("monitors", Value::List(items)),
        ])
    }

    pub(super) fn exec_ui_set_scale(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let scale_pct = parse_scale_opt(req, "scale_pct")?;
        let (active, blits) = self
            .ui_mut()?
            .set_scale(scale_pct)
            .map_err(ExecFailure::from_ui)?;
        ui_ok(vec![
            kv("scale_pct", uv(u64::from(active))),
            kv("blits", uv(blits)),
        ])
    }

    pub(super) fn exec_ui_experience_profile(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let (mut cur_l, mut cur_p) = (String::from("standard_rustic"), String::from("standard"));
        if let Ok(raw) = self.fs.read_file(SETTINGS_CFG_PATH)
            && let Ok(text) = core::str::from_utf8(&raw)
        {
            for (k, v) in text.lines().filter_map(|l| l.trim().split_once('=')) {
                if k == "experience_layout"
                    && let Some(ok) = find_token(LAYOUTS, v)
                {
                    cur_l = ok.into();
                } else if k == "complexity_preset"
                    && let Some(ok) = find_token(PRESETS, v)
                {
                    cur_p = ok.into();
                }
            }
        }
        let req_l = opt_token(req, "layout", LAYOUTS, "invalid_layout")?;
        let req_p = opt_token(req, "preset", PRESETS, "invalid_preset")?;
        let preview = opt_bool_arg(req, "preview")?.unwrap_or(false);
        let op = match optional_str_arg(req, "op")? {
            Some(o) if matches!(o, "query" | "preview" | "apply" | "reset") => o,
            Some(_) => return Err(inv("invalid_op")),
            None if preview => "preview",
            None if req_l.is_some() || req_p.is_some() => "apply",
            None => "query",
        };
        let (applied, pv_l, pv_p) = match op {
            "apply" => {
                if let Some(l) = req_l {
                    cur_l = l.into();
                    self.persist_settings_kv("experience_layout", l);
                }
                if let Some(p) = req_p {
                    cur_p = p.into();
                    self.persist_settings_kv("complexity_preset", p);
                }
                (true, cur_l.clone(), cur_p.clone())
            }
            "reset" => {
                (cur_l, cur_p) = ("standard_rustic".into(), "standard".into());
                self.persist_settings_kv("experience_layout", "standard_rustic");
                self.persist_settings_kv("complexity_preset", "standard");
                (true, cur_l.clone(), cur_p.clone())
            }
            _ => (
                false,
                req_l.map_or_else(|| cur_l.clone(), String::from),
                req_p.map_or_else(|| cur_p.clone(), String::from),
            ),
        };
        ui_ok(vec![
            kv("schema", sv("rustic-experience-v1")),
            kv("op", sv(op)),
            kv("applied", bv(applied)),
            kv("layout", Value::Str(cur_l)),
            kv("preset", Value::Str(cur_p)),
            kv("preview_layout", Value::Str(pv_l)),
            kv("preview_preset", Value::Str(pv_p)),
            kv("preserves_rustic_branding", bv(true)),
            kv("authority_unchanged", bv(true)),
            kv("preset_grants_privilege", bv(false)),
            kv("single_action_implementation", bv(true)),
            kv("active_keymap", Value::Str(self.keymap.clone())),
            kv("preserved_theme", Value::Str(self.theme.clone())),
        ])
    }

    pub(super) fn exec_ui_shortcut_translate(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let query = require_str_arg(req, "query")?.trim();
        let km = match optional_str_arg(req, "keymap")? {
            None => self.keymap.as_str(),
            Some(k) if matches!(k, "us" | "es" | "de" | "fr") => k,
            Some(_) => return Err(inv("invalid_keymap")),
        };
        let (q, es) = (query.to_ascii_lowercase(), km == "es");
        let (conflict, overridable) = classify_shortcut(&q);
        let (matched, cmd, native, name) = lookup_shortcut(&q, es);
        let a11y = if es {
            format!("Teclado {km}: consulta '{query}', comando '{cmd}', conflicto {conflict}")
        } else {
            format!("Keymap {km}: query '{query}', command '{cmd}', conflict {conflict}")
        };
        let alt2 = if es {
            "Super+Mayús+M"
        } else {
            "Super+Shift+M"
        };
        ui_ok(vec![
            kv("schema", sv("rustic-experience-v1")),
            kv("query", sv(query)),
            kv("keymap", sv(km)),
            kv("matched", bv(matched)),
            kv("native_command", sv(cmd)),
            kv("native_shortcut", sv(native)),
            kv("localized_name", sv(name)),
            kv("conflict_kind", sv(conflict)),
            kv("overridable", bv(overridable)),
            kv(
                "safe_alternatives",
                Value::List(vec![sv("Ctrl+Alt+M"), sv(alt2)]),
            ),
            kv("a11y_label", Value::Str(a11y)),
            kv("authority_unchanged", bv(true)),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::super::mock_fs::MockFs;
    use super::super::tests_core::{ADMIN, AGENT, seeded_engine};
    use alloc::format;
    use rustic_rbus::{
        ActionMask, AutonomyMode, CallRequest, CallResponse, ConfirmationPolicy, GrantIssuePayload,
        RBusError, ResourceScope, Value,
    };

    type Eng = super::BrokerEngine<MockFs>;
    fn call(e: &mut Eng, s: &str, a: &str, kv: &[(&str, &str)], t: u64) -> CallResponse {
        let args = kv
            .iter()
            .map(|&(k, v)| (k.into(), Value::Str(v.into())))
            .collect();
        let r = CallRequest {
            service: s.into(),
            action: a.into(),
            resource: format!("service:{s}"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        e.handle_call(AGENT, &r, t)
    }
    fn gs<'a>(r: &'a CallResponse, k: &str) -> Option<&'a str> {
        r.payload.get(k).and_then(Value::as_str)
    }
    fn gb(r: &CallResponse, k: &str) -> Option<bool> {
        r.payload.get(k).and_then(Value::as_bool)
    }

    #[test]
    fn experience_profile_architect_never_escalates_sys_or_pkg_and_translates_shortcuts() {
        let mut e = seeded_engine();
        let g = GrantIssuePayload {
            subject: AGENT.subject,
            scope: ResourceScope::Service("ui".into()),
            actions: ActionMask::READ | ActionMask::WRITE,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: None,
            snapshot_name: None,
        };
        e.handle_grant_issue(ADMIN, g, 1).unwrap();
        let before = e.authority().list_grants().to_vec();

        let pv_k = [
            ("op", "preview"),
            ("layout", "dock"),
            ("preset", "architect"),
        ];
        let pv = call(&mut e, "ui", "experience_profile", &pv_k, 2);
        assert_eq!(pv.status, Ok(()));
        assert_eq!(gb(&pv, "applied"), Some(false));
        assert_eq!(gs(&pv, "layout"), Some("standard_rustic"));
        assert_eq!(gs(&pv, "preview_preset"), Some("architect"));

        let ap_k = [
            ("op", "apply"),
            ("layout", "traditional_taskbar"),
            ("preset", "architect"),
        ];
        let ap = call(&mut e, "ui", "experience_profile", &ap_k, 3);
        assert_eq!(ap.status, Ok(()));
        assert_eq!(gs(&ap, "preset"), Some("architect"));
        assert_eq!(gb(&ap, "authority_unchanged"), Some(true));
        assert_eq!(gb(&ap, "preset_grants_privilege"), Some(false));
        assert_eq!(e.authority().list_grants(), before.as_slice());

        let sr = call(&mut e, "sys", "power", &[("action", "reboot")], 4);
        let pr = call(&mut e, "pkg", "install", &[("path", "/work/a.rpkg")], 5);
        assert_eq!(sr.status, Err(RBusError::Denied));
        assert_eq!(pr.status, Err(RBusError::Denied));

        let rs = call(&mut e, "ui", "experience_profile", &[("op", "reset")], 6);
        assert_eq!(rs.status, Ok(()));
        assert_eq!(gs(&rs, "layout"), Some("standard_rustic"));
        assert_eq!(gs(&rs, "preset"), Some("standard"));
        assert_eq!(gs(&rs, "preserved_theme"), Some("dark"));

        let q1 = [("query", "Ctrl+Shift+Esc"), ("keymap", "es")];
        let tr = call(&mut e, "ui", "shortcut_translate", &q1, 7);
        assert_eq!(tr.status, Ok(()));
        assert_eq!(gs(&tr, "native_command"), Some("sysmon"));
        assert_eq!(gs(&tr, "localized_name"), Some("Monitor del sistema"));

        let q2 = [("query", "Ctrl+Alt+Del"), ("keymap", "us")];
        let ts = call(&mut e, "ui", "shortcut_translate", &q2, 8);
        assert_eq!(gs(&ts, "conflict_kind"), Some("reserved_trusted_system"));
        assert_eq!(gb(&ts, "overridable"), Some(false));

        let a1 = call(
            &mut e,
            "ui",
            "shortcut_translate",
            &[("query", "Super+Alt+S")],
            9,
        );
        assert_eq!(gs(&a1, "conflict_kind"), Some("assistive_technology"));
        assert_eq!(gb(&a1, "overridable"), Some(false));
    }
}
