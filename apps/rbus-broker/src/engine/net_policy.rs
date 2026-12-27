// SPDX-License-Identifier: Apache-2.0
//! Per-application, per-session, and per-mission network egress firewall handlers
//! (`net.set_app_policy`, `net.list_app_policies`, and `check_app_egress`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{MAX_AGENT_TTL, MAX_AGENT_TTL_TICKS, ms_to_ticks};
use rustic_rbus::{ActionMask, CallRequest, RBusError, Value};

use crate::app_firewall::AppEgressMode;
use crate::permission_ops::parse_egress_actions;

use super::*;

impl<F: BrokerFs> BrokerEngine<F> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_app_egress(
        &mut self,
        caller: CallerContext,
        proto: &str,
        host: &str,
        port: u16,
        required_action: ActionMask,
        forced_ip: Option<&str>,
        tick: u64,
    ) -> Result<(), ExecFailure> {
        if caller.is_admin {
            return Ok(());
        }
        let agent_sid = self.active_agent_session_id(caller.subject);
        let active_missions: Vec<u64> = if let Some(sid) = agent_sid {
            self.missions
                .all()
                .iter()
                .filter(|m| m.session_id == Some(sid) && m.state.is_active())
                .map(|m| m.id)
                .collect()
        } else {
            Vec::new()
        };
        self.app_firewall
            .check_egress_for_caller(
                caller.subject.pid,
                agent_sid,
                &active_missions,
                proto,
                host,
                port,
                required_action,
                forced_ip,
                tick,
            )
            .map_err(|detail| ExecFailure::with_detail(RBusError::Denied, detail))
    }

    pub(super) fn exec_net_set_app_policy(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let target = require_str_arg(req, "target")?.trim();
        let policy = require_str_arg(req, "policy")?.trim();
        let role_arg = optional_str_arg(req, "role")?.map(str::trim);
        let host_arg = optional_str_arg(req, "host")?.map(str::trim);
        let ip_arg = optional_str_arg(req, "ip")?
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let actions_mask = match optional_str_arg(req, "actions")?
            .or(optional_str_arg(req, "action")?)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => parse_egress_actions(raw)?,
            None => ActionMask::READ | ActionMask::WRITE,
        };
        let explicit_ttl_ticks = match (req.arg("ttl_ms"), req.arg("ttl_ticks")) {
            (Some(Value::U64(ms)), _) if *ms > 0 && *ms <= MAX_AGENT_TTL => Some(ms_to_ticks(*ms)),
            (Some(_), _) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_ttl_ms",
                ));
            }
            (None, Some(Value::U64(t))) if *t > 0 && *t <= MAX_AGENT_TTL_TICKS => Some(*t),
            (None, Some(_)) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_ttl_ticks",
                ));
            }
            (None, None) => None,
        };
        let port_arg = match req.arg("port") {
            None | Some(Value::Null) => 0u16,
            Some(Value::U64(p)) => u16::try_from(*p)
                .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_port"))?,
            _ => return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port")),
        };

        let result = if let Some(raw_sid) = target.strip_prefix("session:") {
            let sid = raw_sid
                .parse::<u64>()
                .ok()
                .filter(|&id| id > 0)
                .ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Invalid, "invalid_session_id")
                })?;
            match policy {
                "clear" | "deny" => {
                    self.app_firewall.clear_session_egress(sid);
                    Ok(())
                }
                "allow_host" => {
                    let host = host_arg.filter(|h| !h.is_empty()).ok_or_else(|| {
                        ExecFailure::with_detail(RBusError::Invalid, "missing_host")
                    })?;
                    let session_cap = self.agent_sessions.get(sid).map(|s| s.expires_tick);
                    let default_exp =
                        session_cap.unwrap_or_else(|| tick.saturating_add(MAX_AGENT_TTL_TICKS));
                    let mut expires =
                        explicit_ttl_ticks.map_or(default_exp, |dt| tick.saturating_add(dt));
                    if let Some(cap) = session_cap {
                        expires = expires.min(cap);
                    }
                    self.app_firewall.allow_session_egress(
                        sid,
                        host,
                        port_arg,
                        actions_mask,
                        Some(expires),
                        ip_arg,
                        tick,
                    )
                }
                "allow_web" | "bind_role" => Err("agent_session_exact_host_only"),
                _ => {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "invalid_app_policy",
                    ));
                }
            }
        } else if let Some(raw_mid) = target.strip_prefix("mission:") {
            let mid = raw_mid
                .parse::<u64>()
                .ok()
                .filter(|&id| id > 0)
                .ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Invalid, "invalid_mission_id")
                })?;
            match policy {
                "clear" | "deny" => {
                    self.app_firewall.clear_mission_egress(mid);
                    Ok(())
                }
                "allow_host" => {
                    let host = host_arg.filter(|h| !h.is_empty()).ok_or_else(|| {
                        ExecFailure::with_detail(RBusError::Invalid, "missing_host")
                    })?;
                    let mission_cap = self.missions.get(mid).and_then(|m| {
                        let s_cap = m
                            .session_id
                            .and_then(|sid| self.agent_sessions.get(sid))
                            .map(|s| s.expires_tick);
                        match (m.expires_tick, s_cap) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (a, b) => a.or(b),
                        }
                    });
                    let default_exp =
                        mission_cap.unwrap_or_else(|| tick.saturating_add(MAX_AGENT_TTL_TICKS));
                    let mut expires =
                        explicit_ttl_ticks.map_or(default_exp, |dt| tick.saturating_add(dt));
                    if let Some(cap) = mission_cap {
                        expires = expires.min(cap);
                    }
                    self.app_firewall.allow_mission_egress(
                        mid,
                        host,
                        port_arg,
                        actions_mask,
                        Some(expires),
                        ip_arg,
                        tick,
                    )
                }
                "allow_web" | "bind_role" => Err("agent_session_exact_host_only"),
                _ => {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "invalid_app_policy",
                    ));
                }
            }
        } else {
            match policy {
                "clear" => self.app_firewall.clear_target(target),
                "bind_role" => {
                    let pid = target
                        .parse::<u64>()
                        .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_pid"))?;
                    let role = role_arg.filter(|r| !r.is_empty()).ok_or_else(|| {
                        ExecFailure::with_detail(RBusError::Invalid, "missing_role")
                    })?;
                    self.app_firewall.bind_pid_role(pid, role)
                }
                "deny" | "allow_web" | "allow_host" => {
                    let mode = match policy {
                        "deny" => AppEgressMode::Deny,
                        "allow_web" => AppEgressMode::AllowWeb,
                        "allow_host" => {
                            let host = host_arg.filter(|h| !h.is_empty()).ok_or_else(|| {
                                ExecFailure::with_detail(RBusError::Invalid, "missing_host")
                            })?;
                            AppEgressMode::AllowHost {
                                host: String::from(host),
                                port: port_arg,
                            }
                        }
                        _ => unreachable!(),
                    };
                    if let Ok(pid) = target.parse::<u64>() {
                        if let Some(r) = role_arg.filter(|s| !s.is_empty()) {
                            let _ = self.app_firewall.bind_pid_role(pid, r);
                        }
                        self.app_firewall.set_pid_policy(pid, mode)
                    } else {
                        self.app_firewall.set_role_policy(target, mode)
                    }
                }
                _ => {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "invalid_app_policy",
                    ));
                }
            }
        };
        result.map_err(|detail| ExecFailure::with_detail(RBusError::Invalid, detail))?;

        let payload = Value::Map(vec![
            (String::from("ok"), Value::Bool(true)),
            (String::from("target"), Value::Str(String::from(target))),
            (String::from("policy"), Value::Str(String::from(policy))),
        ]);
        Ok((None, payload, format!("app_policy:{target}")))
    }

    pub(super) fn exec_net_list_app_policies(&self) -> Result<ExecSuccess, ExecFailure> {
        let items: Vec<Value> = self
            .app_firewall
            .snapshot()
            .into_iter()
            .map(|row| {
                Value::Map(vec![
                    (String::from("target"), Value::Str(row.target)),
                    (String::from("kind"), Value::Str(String::from(row.kind))),
                    (String::from("role"), Value::Str(row.role)),
                    (String::from("policy"), Value::Str(String::from(row.policy))),
                    (String::from("host"), Value::Str(row.host)),
                    (String::from("port"), Value::U64(u64::from(row.port))),
                    (String::from("actions"), Value::Str(row.actions)),
                    (
                        String::from("expires_tick"),
                        row.expires_tick.map_or(Value::Null, Value::U64),
                    ),
                    (
                        String::from("pinned_ip"),
                        row.pinned_ip.map_or(Value::Null, Value::Str),
                    ),
                    (String::from("allowed"), Value::U64(row.allowed)),
                    (String::from("blocked"), Value::U64(row.blocked)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (String::from("count"), Value::U64(items.len() as u64)),
            (
                String::from("total_allowed"),
                Value::U64(self.app_firewall.total_allowed()),
            ),
            (
                String::from("total_blocked"),
                Value::U64(self.app_firewall.total_blocked()),
            ),
            (String::from("policies"), Value::List(items)),
        ]);
        Ok((None, payload, String::from("service:net")))
    }
}
