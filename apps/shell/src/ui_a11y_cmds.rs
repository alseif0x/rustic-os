// SPDX-License-Identifier: Apache-2.0
//! M84 shell commands: `ui a11y`, `ui monitors`, `ui scale`, and `ui focus` over `RBus`.

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m5_cmds::ui_error_detail, rbus_cmds::ShellRBus};

const A11Y_USE: &str = "usage: ui a11y [status|log [limit]|high_contrast=0|1 screen_reader=0|1 focus_ring=0|1 magnifier=100..200]";
const MON_USE: &str =
    "usage: ui monitors [secondary=on|off] [width=<w>] [height=<h>] [scale=100|150|200]";

fn kv(k: &str, v: Value) -> (String, Value) {
    (k.into(), v)
}
fn u(v: &Value, k: &str, d: u64) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(d)
}
fn b(v: &Value, k: &str) -> u8 {
    u8::from(v.get(k).and_then(Value::as_bool).unwrap_or(false))
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn ui_call(
    rbus: &mut impl ShellRBus,
    action: &str,
    label: &str,
    args: Vec<(String, Value)>,
) -> Result<Value, String> {
    let req = CallRequest {
        service: "ui".into(),
        action: action.into(),
        resource: "service:ui".into(),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("{label}: {e}"))?;
    match resp.status {
        Ok(()) => Ok(resp.payload),
        Err(err) => Err(format!("{label}: {}", ui_error_detail(&resp, err))),
    }
}

fn pbool(raw: &str, lbl: &str) -> Result<bool, String> {
    match raw {
        "1" | "on" | "true" => Ok(true),
        "0" | "off" | "false" => Ok(false),
        _ => Err(format!("{lbl}: invalid boolean '{raw}'")),
    }
}

fn pu64(raw: &str, lbl: &str) -> Result<u64, String> {
    raw.trim_end_matches('%')
        .parse::<u64>()
        .map_err(|_| format!("{lbl}: invalid integer '{raw}'"))
}

fn pscale(raw: &str, lbl: &str) -> Result<u64, String> {
    match pu64(raw, lbl)? {
        v @ (100 | 150 | 200) => Ok(v),
        _ => Err(format!("{lbl}: valid scale values are 100, 150, or 200")),
    }
}

fn fmt_status(p: &Value) -> String {
    let (hc, sr) = (b(p, "high_contrast"), b(p, "screen_reader"));
    let (fr, mag, sc) = (
        b(p, "focus_ring"),
        u(p, "magnifier_pct", 100),
        u(p, "scale_pct", 100),
    );
    let (zc, log) = (u(p, "zero_copy_presents", 0), u(p, "log_count", 0));
    format!(
        "a11y high_contrast={hc} screen_reader={sr} focus_ring={fr} magnifier={mag}% scale={sc}% zc_presents={zc} log={log}\n"
    )
}

/// Dispatches `ui <a11y|monitors|scale|focus> ...` subcommands over `RBus`.
pub(crate) fn cmd_ui_a11y(
    sub: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let text = match sub {
        "a11y" => handle_a11y(rest, rbus)?,
        "monitors" => handle_monitors(rest, rbus)?,
        "scale" if rest.len() <= 1 => {
            let mut args = Vec::new();
            if let Some(raw) = rest.first() {
                args.push(kv("scale_pct", Value::U64(pscale(raw, "ui scale")?)));
            }
            let p = ui_call(rbus, "set_scale", "ui scale", args)?;
            let (pct, blits) = (u(&p, "scale_pct", 100), u(&p, "blits", 0));
            format!("ui scale={pct}% blits={blits}\n")
        }
        "scale" => return Err("usage: ui scale [100|150|200]".into()),
        "focus" if matches!(rest.len(), 1 | 2) => {
            let wid = pu64(&rest[0], "ui focus")?;
            let rev = match rest.get(1).map(String::as_str) {
                None | Some("next") => false,
                Some("prev") => true,
                Some(_) => return Err("usage: ui focus <win_id> [next|prev]".into()),
            };
            let args = vec![
                kv("window_id", Value::U64(wid)),
                kv("reverse", Value::Bool(rev)),
            ];
            let p = ui_call(rbus, "focus_next", "ui focus", args)?;
            let (nid, ann) = (u(&p, "node_id", 0), s(&p, "announcement"));
            format!("ui focus win={wid} node={nid} announcement={ann}\n")
        }
        "focus" => return Err("usage: ui focus <win_id> [next|prev]".into()),
        _ => return Err(format!("ui: unknown subcommand '{sub}'")),
    };
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn handle_a11y(rest: &[String], rbus: &mut impl ShellRBus) -> Result<String, String> {
    if rest.is_empty() || (rest.len() == 1 && rest[0] == "status") {
        return Ok(fmt_status(&ui_call(
            rbus,
            "a11y_status",
            "ui a11y",
            Vec::new(),
        )?));
    }
    if rest[0] == "log" {
        if rest.len() > 2 {
            return Err("usage: ui a11y log [limit]".into());
        }
        let mut args = Vec::new();
        if let Some(raw) = rest.get(1) {
            args.push(kv("limit", Value::U64(pu64(raw, "ui a11y log")?)));
        }
        let p = ui_call(rbus, "a11y_log", "ui a11y log", args)?;
        let entries = match p.get("entries") {
            Some(Value::List(v)) if !v.is_empty() => v.as_slice(),
            _ => return Ok("(no announcements)\n".into()),
        };
        let mut buf = String::new();
        for e in entries {
            let (seq, win, node) = (u(e, "seq", 0), u(e, "window_id", 0), u(e, "node_id", 0));
            let (role, ann) = (s(e, "role"), s(e, "announcement"));
            let _ = writeln!(
                buf,
                "sr seq={seq} win={win} node={node} role={role} text={ann}"
            );
        }
        return Ok(buf);
    }
    let mut args = Vec::new();
    for tok in rest {
        let Some((k, v)) = tok.split_once('=') else {
            return Err(A11Y_USE.into());
        };
        args.push(match k {
            "high_contrast" | "hc" => kv("high_contrast", Value::Bool(pbool(v, "ui a11y")?)),
            "screen_reader" | "sr" => kv("screen_reader", Value::Bool(pbool(v, "ui a11y")?)),
            "focus_ring" | "fr" => kv("focus_ring", Value::Bool(pbool(v, "ui a11y")?)),
            "magnifier" | "magnifier_pct" => {
                let pct = pu64(v, "ui a11y")?;
                if !(100..=200).contains(&pct) {
                    return Err("ui a11y: magnifier must be 100..=200".into());
                }
                kv("magnifier_pct", Value::U64(pct))
            }
            _ => return Err(format!("ui a11y: unknown option '{k}'")),
        });
    }
    let p = ui_call(rbus, "a11y_config", "ui a11y", args)?;
    Ok(fmt_status(&p))
}

fn handle_monitors(rest: &[String], rbus: &mut impl ShellRBus) -> Result<String, String> {
    let mut args = Vec::new();
    for tok in rest {
        let Some((k, v)) = tok.split_once('=') else {
            return Err(MON_USE.into());
        };
        args.push(match k {
            "secondary" => kv("secondary", Value::Bool(pbool(v, "ui monitors")?)),
            "width" => kv("width", Value::U64(pu64(v, "ui monitors")?)),
            "height" => kv("height", Value::U64(pu64(v, "ui monitors")?)),
            "scale" | "scale_pct" => kv("scale_pct", Value::U64(pscale(v, "ui monitors")?)),
            _ => return Err(format!("ui monitors: unknown option '{k}'")),
        });
    }
    let p = ui_call(rbus, "monitors", "ui monitors", args)?;
    let Some(Value::List(mons)) = p.get("monitors") else {
        return Ok(String::new());
    };
    let mut buf = String::new();
    for m in mons {
        let (id, x, y) = (u(m, "id", 0), u(m, "x", 0), u(m, "y", 0));
        let (w, h, sc) = (u(m, "width", 0), u(m, "height", 0), u(m, "scale_pct", 100));
        let (pri, act, nm) = (b(m, "primary"), b(m, "active"), s(m, "name"));
        let _ = writeln!(
            buf,
            "monitor id={id} name={nm} pos={x},{y} size={w}x{h} scale={sc}% primary={pri} active={act}"
        );
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_sdk::rbus::*;

    struct MockUi;
    const ST: &str = "high_contrast=?1|screen_reader=?1|focus_ring=?1|magnifier_pct=#150|scale_pct=#150|zero_copy_presents=#3|log_count=#1";
    const LG: &str = "seq=#1|window_id=#2|node_id=#3|role=button|announcement=button: Apply";
    const MN: &str = "id=#0|name=Primary-0|x=#0|y=#0|width=#1280|height=#800|scale_pct=#150|primary=?1|active=?1";
    const ST_OUT: &str = "a11y high_contrast=1 screen_reader=1 focus_ring=1 magnifier=150% scale=150% zc_presents=3 log=1\n";
    const MN_OUT: &str =
        "monitor id=0 name=Primary-0 pos=0,0 size=1280x800 scale=150% primary=1 active=1\n";
    const LG_OUT: &str = "sr seq=1 win=2 node=3 role=button text=button: Apply\n";
    const FC_OUT: &str = "ui focus win=2 node=4 announcement=text_input: Filter = notes\n";

    fn vm(spec: &str) -> Value {
        let mut m = Vec::new();
        for tok in spec.split('|') {
            if let Some((k, v)) = tok.split_once('=') {
                let val = match v.as_bytes() {
                    [b'?', c] => Value::Bool(*c == b'1'),
                    [b'#', ..] => Value::U64(v[1..].parse().unwrap()),
                    _ => Value::Str(v.into()),
                };
                m.push(kv(k, val));
            }
        }
        Value::Map(m)
    }

    macro_rules! rbus_stub {
        ($(fn $n:ident($($a:tt)*) -> $r:ty { $e:expr })*) => {
            $(fn $n($($a)*) -> $r { $e })*
        };
    }

    impl ShellRBus for MockUi {
        rbus_stub! {
            fn available(&self) -> bool { true }
            fn mcp_pid(&self) -> u64 { 1 }
            fn clock_ticks(&self) -> u64 { 10 }
            fn list(&mut self) -> Result<Vec<String>, RBusError> { Ok(Vec::new()) }
            fn describe(&mut self, _: &str) -> Result<ServiceDesc, RBusError> { Err(RBusError::NotFound) }
            fn grant_issue(&mut self, _: &GrantIssuePayload) -> Result<GrantId, RBusError> { Err(RBusError::Unsupported) }
            fn grant_revoke(&mut self, _: GrantId) -> Result<(), RBusError> { Err(RBusError::Unsupported) }
            fn revoke_subject(&mut self, _: SubjectId) -> Result<u64, RBusError> { Err(RBusError::Unsupported) }
            fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> { Ok(Vec::new()) }
            fn audit_tail(&mut self, _: usize) -> Result<Vec<AuditEntry>, RBusError> { Ok(Vec::new()) }
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let payload = match req.action.as_str() {
                "a11y_status" | "a11y_config" => vm(ST),
                "a11y_log" => Value::Map(vec![kv("entries", Value::List(vec![vm(LG)]))]),
                "monitors" => Value::Map(vec![kv("monitors", Value::List(vec![vm(MN)]))]),
                "set_scale" => vm("scale_pct=#150|blits=#9"),
                "focus_next" => vm("node_id=#4|announcement=text_input: Filter = notes"),
                _ => Value::Null,
            };
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }
    }

    #[test]
    fn ui_a11y_monitors_scale_focus_commands_format_cleanly() {
        let mut r = MockUi;
        let run = |rb: &mut MockUi, sub: &str, args: &str| {
            let av: Vec<String> = args.split_whitespace().map(String::from).collect();
            let mut out = Vec::new();
            cmd_ui_a11y(sub, &av, rb, &mut out).map(|()| String::from_utf8(out).unwrap())
        };
        for (sub, args, exp) in [
            ("a11y", "", ST_OUT),
            ("a11y", "high_contrast=1 sr=1 magnifier=150", ST_OUT),
            ("a11y", "log 4", LG_OUT),
            ("monitors", "secondary=on", MN_OUT),
            ("scale", "150", "ui scale=150% blits=9\n"),
            ("focus", "2 prev", FC_OUT),
        ] {
            assert_eq!(run(&mut r, sub, args).as_deref(), Ok(exp));
        }
        assert!(run(&mut r, "scale", "125").is_err() && run(&mut r, "focus", "2 bad").is_err());
    }
}
