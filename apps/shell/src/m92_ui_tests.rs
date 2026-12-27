// SPDX-License-Identifier: Apache-2.0
//! Unit tests for M92 shell CLI commands (`ui overlay`, `ui tiling`, `ui telemetry`).

use alloc::{string::String, vec, vec::Vec};
use rustic_sdk::rbus::{
    AuditEntry, CallRequest, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError,
    ServiceDesc, SubjectId, Value,
};

use crate::rbus_cmds::ShellRBus;

struct MockM92Bus {
    overlay: String,
    drawer_tab: String,
    tiling: bool,
    perf_hud: bool,
    dnd: bool,
    reduced_motion: bool,
    tel_cpu: u64,
    tel_ram: u64,
    tel_fps: u64,
    tel_ssh: bool,
    tel_profile: String,
    prompt_active: Option<u64>,
    prompt_decision: Option<(u64, &'static str)>,
}

impl MockM92Bus {
    fn new() -> Self {
        Self {
            overlay: String::from("none"),
            drawer_tab: String::from("performance"),
            tiling: false,
            perf_hud: false,
            dnd: false,
            reduced_motion: false,
            tel_cpu: 12,
            tel_ram: 28,
            tel_fps: 60,
            tel_ssh: false,
            tel_profile: String::from("balanced"),
            prompt_active: None,
            prompt_decision: None,
        }
    }
}

impl ShellRBus for MockM92Bus {
    fn available(&self) -> bool {
        true
    }
    fn mcp_pid(&self) -> u64 {
        1
    }
    fn clock_ticks(&self) -> u64 {
        100
    }
    fn list(&mut self) -> Result<Vec<String>, RBusError> {
        Ok(Vec::new())
    }
    fn describe(&mut self, _service: &str) -> Result<ServiceDesc, RBusError> {
        Err(RBusError::NotFound)
    }
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        let payload = match (req.service.as_str(), req.action.as_str()) {
            ("ui", "shell_overlay") => {
                if let Some(v) = req.arg("overlay").and_then(Value::as_str) {
                    self.overlay = String::from(v);
                }
                if let Some(v) = req.arg("tab").and_then(Value::as_str) {
                    self.drawer_tab = String::from(v);
                }
                if let Some(v) = req.arg("perf_hud").and_then(Value::as_bool) {
                    self.perf_hud = v;
                }
                if let Some(v) = req.arg("dnd").and_then(Value::as_bool) {
                    self.dnd = v;
                }
                if let Some(v) = req.arg("reduced_motion").and_then(Value::as_bool) {
                    self.reduced_motion = v;
                }
                Value::Map(vec![
                    (String::from("overlay"), Value::Str(self.overlay.clone())),
                    (String::from("tab"), Value::Str(self.drawer_tab.clone())),
                    (String::from("tiling"), Value::Bool(self.tiling)),
                    (String::from("perf_hud"), Value::Bool(self.perf_hud)),
                    (String::from("dnd"), Value::Bool(self.dnd)),
                    (
                        String::from("reduced_motion"),
                        Value::Bool(self.reduced_motion),
                    ),
                ])
            }
            ("ui", "tiling") => {
                match req.arg("mode").and_then(Value::as_str) {
                    Some("on") => self.tiling = true,
                    Some("off") => self.tiling = false,
                    Some("toggle") => self.tiling = !self.tiling,
                    _ => {}
                }
                Value::Map(vec![(String::from("tiling"), Value::Bool(self.tiling))])
            }
            ("ui", "set_telemetry") => {
                if let Some(v) = req.arg("cpu").and_then(Value::as_u64) {
                    self.tel_cpu = v;
                }
                if let Some(v) = req.arg("ram").and_then(Value::as_u64) {
                    self.tel_ram = v;
                }
                if let Some(v) = req.arg("fps").and_then(Value::as_u64) {
                    self.tel_fps = v;
                }
                if let Some(v) = req.arg("ssh_active").and_then(Value::as_bool) {
                    self.tel_ssh = v;
                }
                if let Some(v) = req.arg("power_profile").and_then(Value::as_str) {
                    self.tel_profile = String::from(v);
                }
                Value::Map(vec![
                    (String::from("cpu"), Value::U64(self.tel_cpu)),
                    (String::from("ram"), Value::U64(self.tel_ram)),
                    (String::from("fps"), Value::U64(self.tel_fps)),
                    (String::from("ssh_active"), Value::Bool(self.tel_ssh)),
                    (
                        String::from("power_profile"),
                        Value::Str(self.tel_profile.clone()),
                    ),
                ])
            }
            ("ui", "trusted_prompt_show") => {
                let id = req.arg("prompt_id").and_then(Value::as_u64).unwrap_or(7);
                self.prompt_active = Some(id);
                self.prompt_decision = None;
                Value::Map(vec![
                    (String::from("prompt_id"), Value::U64(id)),
                    (String::from("created_ms"), Value::U64(1000)),
                    (String::from("arming_delay_ms"), Value::U64(800)),
                    (String::from("blits"), Value::U64(3)),
                ])
            }
            ("ui", "trusted_prompt_poll") => {
                let (active, active_id) = match self.prompt_active {
                    Some(id) => (true, id),
                    None => (false, 0),
                };
                let (has_dec, dec_id, dec_str) = match self.prompt_decision.take() {
                    Some((id, s)) => (true, id, s),
                    None => (false, 0, "none"),
                };
                Value::Map(vec![
                    (String::from("active"), Value::Bool(active)),
                    (String::from("active_prompt_id"), Value::U64(active_id)),
                    (String::from("armed"), Value::Bool(false)),
                    (
                        String::from("remaining_arming_ms"),
                        Value::U64(if active { 800 } else { 0 }),
                    ),
                    (String::from("has_decision"), Value::Bool(has_dec)),
                    (String::from("decision_prompt_id"), Value::U64(dec_id)),
                    (String::from("decision"), Value::Str(String::from(dec_str))),
                ])
            }
            ("ui", "trusted_prompt_dismiss") => {
                let filter = req.arg("prompt_id").and_then(Value::as_u64).unwrap_or(0);
                let dismissed = match self.prompt_active {
                    Some(id) if filter == 0 || filter == id => {
                        self.prompt_active = None;
                        self.prompt_decision = Some((id, "dismissed"));
                        Some(id)
                    }
                    _ => None,
                };
                Value::Map(vec![
                    (String::from("dismissed"), Value::Bool(dismissed.is_some())),
                    (
                        String::from("prompt_id"),
                        Value::U64(dismissed.unwrap_or(0)),
                    ),
                    (String::from("blits"), Value::U64(4)),
                ])
            }
            _ => return Err(RBusError::NotFound),
        };
        Ok(CallResponse {
            status: Ok(()),
            new_version: None,
            payload,
            audit_seq: 1,
        })
    }
    fn grant_issue(&mut self, _payload: &GrantIssuePayload) -> Result<GrantId, RBusError> {
        Err(RBusError::Unsupported)
    }
    fn grant_revoke(&mut self, _id: GrantId) -> Result<(), RBusError> {
        Err(RBusError::Unsupported)
    }
    fn revoke_subject(&mut self, _subject: SubjectId) -> Result<u64, RBusError> {
        Err(RBusError::Unsupported)
    }
    fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
        Ok(Vec::new())
    }
    fn audit_tail(&mut self, _max_entries: usize) -> Result<Vec<AuditEntry>, RBusError> {
        Ok(Vec::new())
    }
}

#[test]
fn ui_m92_overlay_tiling_and_telemetry_commands_parse_format_and_reject_invalid() {
    let mut bus = MockM92Bus::new();
    let mut out = Vec::new();
    let av = |args: &[&str]| args.iter().map(|s| String::from(*s)).collect::<Vec<_>>();

    crate::m5_cmds::cmd_ui(&av(&["overlay"]), &mut bus, &mut out).unwrap();
    assert_eq!(
        core::str::from_utf8(&out).unwrap(),
        "overlay=none tab=performance tiling=0 perf_hud=0 dnd=0 reduced_motion=0\n"
    );

    out.clear();
    crate::m5_cmds::cmd_ui(
        &av(&[
            "overlay",
            "drawer",
            "tab=ai",
            "perf_hud=1",
            "dnd=1",
            "reduced_motion=1",
        ]),
        &mut bus,
        &mut out,
    )
    .unwrap();
    assert_eq!(
        core::str::from_utf8(&out).unwrap(),
        "overlay=drawer tab=ai_cow tiling=0 perf_hud=1 dnd=1 reduced_motion=1\n"
    );

    out.clear();
    crate::m5_cmds::cmd_ui(&av(&["overlay", "tab=inbox"]), &mut bus, &mut out).unwrap();
    assert_eq!(
        core::str::from_utf8(&out).unwrap(),
        "overlay=drawer tab=notifications tiling=0 perf_hud=1 dnd=1 reduced_motion=1\n"
    );

    out.clear();
    crate::m5_cmds::cmd_ui(&av(&["tiling"]), &mut bus, &mut out).unwrap();
    assert_eq!(core::str::from_utf8(&out).unwrap(), "tiling=off\n");

    out.clear();
    crate::m5_cmds::cmd_ui(&av(&["tiling", "on"]), &mut bus, &mut out).unwrap();
    assert_eq!(core::str::from_utf8(&out).unwrap(), "tiling=on\n");

    out.clear();
    crate::m5_cmds::cmd_ui(&av(&["tiling", "toggle"]), &mut bus, &mut out).unwrap();
    assert_eq!(core::str::from_utf8(&out).unwrap(), "tiling=off\n");

    out.clear();
    crate::m5_cmds::cmd_ui(
        &av(&[
            "telemetry",
            "cpu=45",
            "ram=62",
            "fps=120",
            "ssh=1",
            "profile=performance",
        ]),
        &mut bus,
        &mut out,
    )
    .unwrap();
    assert_eq!(
        core::str::from_utf8(&out).unwrap(),
        "telemetry cpu=45 ram=62 fps=120 ssh=1 profile=performance\n"
    );

    for bad in [
        &["overlay", "bogus"][..],
        &["overlay", "drawer", "overview"][..],
        &["overlay", "drawer", "tab=nope"][..],
        &["overlay", "perf_hud=maybe"][..],
        &["overlay", "unknown=1"][..],
        &["tiling", "grid"][..],
        &["tiling", "on", "extra"][..],
        &["telemetry"][..],
        &["telemetry", "cpu=50"][..],
        &["telemetry", "cpu=101", "ram=50"][..],
        &["telemetry", "cpu=50", "ram=101"][..],
        &["telemetry", "cpu=50", "ram=50", "fps=241"][..],
        &["telemetry", "cpu=50", "ram=50", "ssh=maybe"][..],
        &["telemetry", "cpu=50", "ram=50", "profile=turbo"][..],
        &["telemetry", "cpu=50", "ram=50", "extra=1"][..],
    ] {
        assert!(
            crate::m5_cmds::cmd_ui(&av(bad), &mut bus, &mut out).is_err(),
            "expected error for {bad:?}"
        );
    }

    // PR 9 `ui prompt <show|poll|dismiss>` round-trip and validation.
    out.clear();
    crate::m5_cmds::cmd_ui(
        &av(&[
            "prompt",
            "show",
            "kind=pairing",
            "id=42",
            "title=Pair Agent",
            "actor=mcp-bridge",
            "summary=Confirm code",
            "detail=Code: 482-910",
            "reason=Local IDE",
            "digest=deadbeef1234",
            "allow=Pair",
            "deny=Cancel",
        ]),
        &mut bus,
        &mut out,
    )
    .unwrap();
    assert_eq!(
        core::str::from_utf8(&out).unwrap(),
        "prompt shown id=42 created_ms=1000 arming_ms=800 blits=3\n"
    );

    out.clear();
    crate::m5_cmds::cmd_ui(&av(&["prompt", "poll"]), &mut bus, &mut out).unwrap();
    assert_eq!(
        core::str::from_utf8(&out).unwrap(),
        "prompt active=1 id=42 armed=0 remaining_ms=800 has_decision=0 decision_id=0 decision=none\n"
    );

    out.clear();
    crate::m5_cmds::cmd_ui(&av(&["prompt", "dismiss", "42"]), &mut bus, &mut out).unwrap();
    assert_eq!(
        core::str::from_utf8(&out).unwrap(),
        "prompt dismissed=1 id=42 blits=4\n"
    );

    out.clear();
    crate::m5_cmds::cmd_ui(&av(&["prompt", "poll"]), &mut bus, &mut out).unwrap();
    assert_eq!(
        core::str::from_utf8(&out).unwrap(),
        "prompt active=0 id=0 armed=0 remaining_ms=0 has_decision=1 decision_id=42 decision=dismissed\n"
    );

    for bad in [
        &["prompt"][..],
        &["prompt", "bogus"][..],
        &["prompt", "show", "kind=unknown"][..],
        &["prompt", "show", "id=abc"][..],
        &["prompt", "show", "nope=1"][..],
        &["prompt", "poll", "extra"][..],
        &["prompt", "dismiss", "notanid"][..],
        &["prompt", "dismiss", "1", "2"][..],
    ] {
        assert!(
            crate::m5_cmds::cmd_ui(&av(bad), &mut bus, &mut out).is_err(),
            "expected error for {bad:?}"
        );
    }
}
