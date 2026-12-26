// SPDX-License-Identifier: Apache-2.0
//! M80 shell command: `bt <status|scan|pair|disconnect>` over `RBus` (`net.bt_*`).

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const USAGE: &str = "usage: bt <status|scan|pair <addr> [name]|disconnect [addr]>";

fn call_net(rbus: &mut impl ShellRBus, action: &str, vals: &[String]) -> Result<Value, String> {
    let sub = action.strip_prefix("bt_").unwrap_or(action);
    let mut args = Vec::new();
    for (k, v) in ["addr", "name"].into_iter().zip(vals) {
        args.push((k.into(), Value::Str(v.clone())));
    }
    let resp = rbus
        .call(&CallRequest {
            service: "net".into(),
            action: action.into(),
            resource: "service:net".into(),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        })
        .map_err(|e| format!("bt {sub}: {e}"))?;
    match resp.status {
        Ok(()) => Ok(resp.payload),
        Err(e) => Err(format!("bt {sub}: {}", call_error_detail(&resp, e))),
    }
}

fn s<'a>(p: &'a Value, k: &str, d: &'a str) -> &'a str {
    p.get(k)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .unwrap_or(d)
}

/// Executes `bt <status|scan|pair <addr> [name]|disconnect [addr]>` over `net.bt_*`.
pub(crate) fn cmd_bt(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err("error: rbus service unavailable".into());
    }
    let f = |p: &Value, k| u8::from(p.get(k).and_then(Value::as_bool).unwrap_or(false));
    let u = |p: &Value, k| p.get(k).and_then(Value::as_u64).unwrap_or(0);
    let text = match args.first().map(String::as_str).unwrap_or("status") {
        "status" if args.len() <= 1 => {
            let p = call_net(rbus, "bt_status", &[])?;
            format!(
                "bt={} backend={} addr={} audio={} paired={} name={} devices={} cmds={} events={}\n",
                f(&p, "enabled"),
                s(&p, "backend", "hci-standby"),
                s(&p, "controller_addr", "00:00:00:00:00:00"),
                s(&p, "audio_profile", "standby"),
                s(&p, "paired_addr", "none"),
                s(&p, "paired_name", "none"),
                u(&p, "devices_count"),
                u(&p, "hci_cmds"),
                u(&p, "hci_events"),
            )
        }
        "scan" if args.len() == 1 => {
            let p = call_net(rbus, "bt_scan", &[])?;
            let mut buf = format!(
                "bt scan count={} backend={} enabled={}\n",
                u(&p, "count"),
                s(&p, "backend", "hci-standby"),
                f(&p, "enabled"),
            );
            if let Some(Value::List(items)) = p.get("devices") {
                for d in items {
                    buf.push_str(&format!(
                        "  {} name={} rssi={}dBm class={} paired={}\n",
                        s(d, "addr", "00:00:00:00:00:00"),
                        s(d, "name", "unknown"),
                        s(d, "rssi_dbm", "0"),
                        s(d, "class", "unknown"),
                        f(d, "paired"),
                    ));
                }
            }
            buf
        }
        "pair" if matches!(args.len(), 2 | 3) => {
            let p = call_net(rbus, "bt_pair", &args[1..])?;
            let fb = args.get(2).map(String::as_str).unwrap_or("none");
            format!(
                "bt paired addr={} name={} audio={}\n",
                s(&p, "paired_addr", &args[1]),
                s(&p, "paired_name", fb),
                s(&p, "audio_profile", "standby"),
            )
        }
        "disconnect" if args.len() <= 2 => {
            call_net(rbus, "bt_disconnect", &args[1..])?;
            "bt disconnected\n".into()
        }
        _ => return Err(USAGE.into()),
    };
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use rustic_sdk::rbus::*;

    struct MockBt(bool);
    const ST: &str = "enabled=?1 backend=hci-virtio-bt controller_addr=02:52:55:53:42:54 audio_profile=standby devices_count=#1 hci_cmds=#5 hci_events=#7";
    const PR: &str = "enabled=?1 backend=hci-virtio-bt controller_addr=02:52:55:53:42:54 audio_profile=a2dp-sbc paired_addr=AA:BB:CC:DD:EE:01 paired_name=Pods devices_count=#1 hci_cmds=#6 hci_events=#8";
    const DEV: &str = "addr=AA:BB:CC:DD:EE:01 name=Pods rssi_dbm=-48 class=audio paired=?0";

    fn kv(spec: &str) -> Vec<(String, Value)> {
        let parse = |(k, v): (&str, &str)| match v.as_bytes() {
            [b'?', b] => (k.into(), Value::Bool(*b == b'1')),
            [b'#', ..] => (k.into(), Value::U64(v[1..].parse().unwrap())),
            _ => (k.into(), Value::Str(v.into())),
        };
        spec.split(' ')
            .filter_map(|t| t.split_once('='))
            .map(parse)
            .collect()
    }

    macro_rules! rbus_stub {
        ($(fn $n:ident($($a:tt)*) -> $r:ty { $e:expr })*) => {
            $(fn $n($($a)*) -> $r { $e })*
        };
    }

    impl ShellRBus for MockBt {
        rbus_stub! {
            fn available(&self) -> bool { true }
            fn mcp_pid(&self) -> u64 { 1 }
            fn clock_ticks(&self) -> u64 { 100 }
            fn list(&mut self) -> Result<Vec<String>, RBusError> { Ok(Vec::new()) }
            fn describe(&mut self, _: &str) -> Result<ServiceDesc, RBusError> { Err(RBusError::NotFound) }
            fn grant_issue(&mut self, _: &GrantIssuePayload) -> Result<GrantId, RBusError> { Err(RBusError::Unsupported) }
            fn grant_revoke(&mut self, _: GrantId) -> Result<(), RBusError> { Err(RBusError::Unsupported) }
            fn revoke_subject(&mut self, _: SubjectId) -> Result<u64, RBusError> { Err(RBusError::Unsupported) }
            fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> { Ok(Vec::new()) }
            fn audit_tail(&mut self, _: usize) -> Result<Vec<AuditEntry>, RBusError> { Ok(Vec::new()) }
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let (vm, unsup) = (|s| Value::Map(kv(s)), RBusError::Unsupported);
            let (status, payload) = match req.action.as_str() {
                "bt_status" | "bt_disconnect" => (Ok(()), vm(ST)),
                "bt_scan" => {
                    let mut m = kv("enabled=?1 backend=hci-virtio-bt count=#1");
                    m.push(("devices".into(), Value::List(vec![vm(DEV)])));
                    (Ok(()), Value::Map(m))
                }
                "bt_pair" if !self.0 => (Err(unsup), vm("error=bt_controller_inactive")),
                "bt_pair" => (Ok(()), vm(PR)),
                _ => (Ok(()), Value::Null),
            };
            Ok(CallResponse {
                status,
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }
    }

    #[test]
    fn bt_status_scan_pair_disconnect_and_usage() {
        let mut b = MockBt(true);
        let r = |b: &mut MockBt, l: &str| {
            let a: Vec<String> = l.split_whitespace().map(Into::into).collect();
            let mut o = Vec::new();
            cmd_bt(&a, b, &mut o).map(|()| String::from_utf8(o).unwrap())
        };
        let st = "bt=1 backend=hci-virtio-bt addr=02:52:55:53:42:54 audio=standby paired=none name=none devices=1 cmds=5 events=7\n";
        let sc = "bt scan count=1 backend=hci-virtio-bt enabled=1\n  AA:BB:CC:DD:EE:01 name=Pods rssi=-48dBm class=audio paired=0\n";
        let pr = "bt paired addr=AA:BB:CC:DD:EE:01 name=Pods audio=a2dp-sbc\n";
        assert_eq!(r(&mut b, "").as_deref(), Ok(st));
        assert_eq!(r(&mut b, "status").as_deref(), Ok(st));
        assert_eq!(r(&mut b, "scan").as_deref(), Ok(sc));
        assert_eq!(r(&mut b, "pair AA:BB:CC:DD:EE:01 Pods").as_deref(), Ok(pr));
        assert_eq!(r(&mut b, "disconnect").as_deref(), Ok("bt disconnected\n"));
        assert_eq!(
            r(&mut b, "disconnect AA:BB:CC:DD:EE:01").as_deref(),
            Ok("bt disconnected\n")
        );
        b.0 = false;
        let err = "bt pair: bt_controller_inactive";
        assert_eq!(r(&mut b, "pair AA:BB:CC:DD:EE:01").unwrap_err(), err);
        assert_eq!(r(&mut b, "pair").unwrap_err(), USAGE);
        assert_eq!(r(&mut b, "bad").unwrap_err(), USAGE);
    }
}
