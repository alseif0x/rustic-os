// SPDX-License-Identifier: Apache-2.0
//! Trust Center state, keyboard shortcuts, and Privacy Radar coverage-gap view (`#321`, `#265`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, Value};

use super::GuardBus;
use super::state::GuardState;

pub(super) const TRUST_ISOLATION_TTL_MS: u64 = 900_000;

/// Live Trust Center & Privacy Radar state mirrored in the Agents UI (zero opaque trust score).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TrustCenterUiState {
    pub(super) net_isolated: bool,
    pub(super) net_scope: String,
    pub(super) net_remaining_ticks: u64,
    pub(super) private_mode: bool,
    pub(super) retain_required_audit: bool,
    pub(super) radar_dropped: u64,
    pub(super) radar_all_clear_allowed: bool,
    pub(super) unavailable_monitors: Vec<String>,
    pub(super) last_stop_all_summary: String,
}

impl Default for TrustCenterUiState {
    fn default() -> Self {
        Self {
            net_isolated: false,
            net_scope: String::new(),
            net_remaining_ticks: 0,
            private_mode: false,
            retain_required_audit: true,
            radar_dropped: 0,
            radar_all_clear_allowed: false,
            unavailable_monitors: vec![
                String::from("camera"),
                String::from("guest_unattributed_traffic"),
                String::from("microphone_hw_bypass"),
            ],
            last_stop_all_summary: String::new(),
        }
    }
}

impl TrustCenterUiState {
    pub(super) fn coverage_gaps_line(&self) -> String {
        let gaps = if self.unavailable_monitors.is_empty() {
            String::from("none")
        } else {
            self.unavailable_monitors.join(", ")
        };
        let clr = if self.radar_all_clear_allowed {
            "all-clear=allowed"
        } else {
            "no all-clear (monitors unavailable)"
        };
        format!(
            "Radar gaps: {gaps} | dropped={} | {clr}",
            self.radar_dropped
        )
    }

    pub(super) fn policy_summary_line(&self) -> String {
        let net = if self.net_isolated {
            let sc = if self.net_scope.is_empty() {
                "all"
            } else {
                &self.net_scope
            };
            format!("Net: ISOLATED ({sc}, {}t left)", self.net_remaining_ticks)
        } else {
            String::from("Net: Normal")
        };
        let pm = if self.private_mode {
            "Private: ON (audit retained)"
        } else {
            "Private: OFF (audit retained)"
        };
        if self.last_stop_all_summary.is_empty() {
            format!("{net}  |  {pm}")
        } else {
            format!("{net}  |  {pm}  |  {}", self.last_stop_all_summary)
        }
    }
}

pub(super) fn trust_call(svc: &str, act: &str, res: &str, args: Vec<(&str, Value)>) -> CallRequest {
    CallRequest {
        service: String::from(svc),
        action: String::from(act),
        resource: String::from(res),
        args: args
            .into_iter()
            .map(|(k, v)| (String::from(k), v))
            .collect(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn vb(v: &Value, k: &str, d: bool) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(d)
}

fn vu(v: &Value, k: &str, d: u64) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(d)
}

impl GuardState {
    pub(super) fn refresh_trust_center(&mut self, bus: &mut impl GuardBus) {
        let mut q = |s, a, r, args| {
            bus.call(&trust_call(s, a, r, args))
                .ok()
                .filter(|x| x.status.is_ok())
        };
        if let Some(r) = q("net", "isolate_status", "service:net", Vec::new()) {
            self.trust_center.net_isolated = vb(&r.payload, "active", false);
            let sc = r.payload.get("scope").and_then(Value::as_str).unwrap_or("");
            self.trust_center.net_scope = String::from(sc);
            self.trust_center.net_remaining_ticks = vu(&r.payload, "remaining_ticks", 0);
        }
        if let Some(r) = q("sys", "private_mode", "service:sys", Vec::new()) {
            self.trust_center.private_mode = vb(&r.payload, "enabled", false);
            self.trust_center.retain_required_audit = vb(&r.payload, "retain_required_audit", true);
        }
        if let Some(r) = q(
            "sys",
            "privacy_radar",
            "service:sys",
            vec![("limit", Value::U64(8))],
        ) {
            self.trust_center.radar_dropped = vu(&r.payload, "dropped_since_last", 0);
            self.trust_center.radar_all_clear_allowed = vb(&r.payload, "all_clear_allowed", false);
            if let Some(l) = r
                .payload
                .get("unavailable_monitors")
                .and_then(Value::as_list)
            {
                self.trust_center.unavailable_monitors = l
                    .iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect();
            }
        }
    }

    pub(super) fn handle_trust_center_key(
        &mut self,
        key: &str,
        allow_decision_click: bool,
        bus: &mut impl GuardBus,
    ) -> bool {
        match key {
            "T" | "t" => {
                self.perm_subview = super::model::PermSubview::TrustCenter;
                self.refresh_trust_center(bus);
                true
            }
            "S" | "Shift+S" | "N" | "Shift+N" | "P" | "Shift+P" => {
                if !allow_decision_click {
                    let msg = "Rejected non-hardware synthetic click on decision control";
                    self.status_line = String::from(msg);
                    return true;
                }
                match key {
                    "S" | "Shift+S" => self.trigger_stop_all_agents(bus),
                    "N" | "Shift+N" => self.trigger_toggle_net_isolation_15m(bus),
                    "P" | "Shift+P" => self.trigger_toggle_private_mode(bus),
                    _ => {}
                }
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::model::AgentsTab;
    use rustic_sdk::rbus::{CallResponse, RBusError};

    fn map(items: &[(&str, Value)]) -> Value {
        Value::Map(
            items
                .iter()
                .map(|(k, v)| (String::from(*k), v.clone()))
                .collect(),
        )
    }

    struct TrustMockBus {
        isolated: bool,
        private_mode: bool,
        calls: Vec<(String, String)>,
    }

    impl GuardBus for TrustMockBus {
        fn clock_ticks(&self) -> u64 {
            500
        }
        fn sleep_briefly(&mut self) {}
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.calls.push((req.service.clone(), req.action.clone()));
            let payload = match (req.service.as_str(), req.action.as_str()) {
                ("agent", "stop_all") => map(&[
                    ("stopped_sessions", Value::U64(2)),
                    ("revoked_grants", Value::U64(6)),
                    (
                        "outstanding_external_effects",
                        Value::List(vec![Value::Null]),
                    ),
                ]),
                ("net", "isolate") => {
                    assert_eq!(req.arg("ttl_ms").and_then(Value::as_u64), Some(900_000));
                    self.isolated = true;
                    map(&[
                        ("active", Value::Bool(true)),
                        ("remaining_ticks", Value::U64(90_000)),
                    ])
                }
                ("net", "isolate_restore") => {
                    self.isolated = false;
                    map(&[("restored", Value::Bool(true))])
                }
                ("net", "isolate_status") => {
                    let rem = if self.isolated { 89_000 } else { 0 };
                    map(&[
                        ("active", Value::Bool(self.isolated)),
                        ("remaining_ticks", Value::U64(rem)),
                    ])
                }
                ("sys", "private_mode") => {
                    if let Some(en) = req.arg("enabled").and_then(Value::as_bool) {
                        self.private_mode = en;
                    }
                    map(&[
                        ("enabled", Value::Bool(self.private_mode)),
                        ("retain_required_audit", Value::Bool(true)),
                    ])
                }
                ("sys", "privacy_radar") => map(&[
                    ("dropped_since_last", Value::U64(2)),
                    ("all_clear_allowed", Value::Bool(false)),
                    (
                        "unavailable_monitors",
                        Value::List(vec![Value::Str(String::from("camera"))]),
                    ),
                ]),
                _ => return Err(RBusError::NotFound),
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
    fn trust_center_ui_handles_stop_all_isolation_private_mode_and_coverage_gaps() {
        let mut bus = TrustMockBus {
            isolated: false,
            private_mode: false,
            calls: Vec::new(),
        };
        let mut st = GuardState::new(860, 540);
        st.tab = AgentsTab::Permissions;
        assert!(st.handle_trust_center_key("S", false, &mut bus) && bus.calls.is_empty());
        assert!(st.handle_trust_center_key("T", true, &mut bus));
        assert!(!st.trust_center.radar_all_clear_allowed && st.trust_center.radar_dropped == 2);
        let gaps = st.trust_center.coverage_gaps_line();
        assert!(gaps.contains("camera") && gaps.contains("no all-clear"));
        assert!(
            st.handle_trust_center_key("S", true, &mut bus)
                && st.status_line.contains("Stopped all agents")
        );
        assert!(st.handle_trust_center_key("N", true, &mut bus) && st.trust_center.net_isolated);
        assert!(st.handle_trust_center_key("N", true, &mut bus) && !st.trust_center.net_isolated);
        assert!(st.handle_trust_center_key("P", true, &mut bus) && st.trust_center.private_mode);
        assert!(st.trust_center.retain_required_audit);
    }
}
