// SPDX-License-Identifier: Apache-2.0
//! First-party bare-metal diagnostics (`sys.dmesg`, `sys.lspci`, `sys.set_diag`)
//! for `rbus-broker`.
#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use crate::engine::{BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess};

/// Maximum retained byte length of the `dmesg` kernel log tail in RAM (`16 KiB`).
pub const MAX_DMESG_BYTES: usize = 16 * 1024;
/// Maximum retained byte length of the formatted PCIe bus inventory in RAM (`8 KiB`).
pub const MAX_PCI_TEXT_BYTES: usize = 8 * 1024;

fn opt_param(name: &str, kind: ParamType, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required: false,
        description: String::from(description),
    }
}

/// Keeps the trailing `<= max_bytes` slice of `text` aligned to a UTF-8 char boundary.
fn cap_tail_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut start = text.len() - max_bytes;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

/// Keeps the leading `<= max_bytes` slice of `text` aligned to a UTF-8 char boundary.
fn cap_head_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Returns the last `max_lines` lines of `text`, preserving any trailing newline.
fn tail_lines(text: &str, max_lines: usize) -> &str {
    if max_lines == 0 || text.is_empty() {
        return text;
    }
    let body = text.strip_suffix('\n').unwrap_or(text);
    if body.is_empty() {
        return text;
    }
    let mut remaining = max_lines;
    for (idx, b) in body.bytes().enumerate().rev() {
        if b == b'\n' {
            remaining -= 1;
            if remaining == 0 {
                return &text[idx + 1..];
            }
        }
    }
    text
}

/// Live bare-metal kernel log (`dmesg`) and PCIe bus (`lspci`) diagnostics state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DiagState {
    pub dmesg: String,
    pub pci_text: String,
    pub pci_count: u64,
}

impl DiagState {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Appends M87 `dmesg`, `lspci`, and `set_diag` actions to `sys`.
pub(crate) fn register_diag_actions(actions: &mut Vec<ActionDesc>) {
    actions.push(ActionDesc {
        name: String::from("dmesg"),
        description: String::from("Read the Ring-0 kernel diagnostic log (dmesg) buffer"),
        required_action: ActionMask::READ,
        params: vec![opt_param(
            "lines",
            ParamType::U64,
            "Optional trailing line count to return (0 or omitted returns full buffer)",
        )],
    });
    actions.push(ActionDesc {
        name: String::from("lspci"),
        description: String::from("Read the kernel-discovered PCIe bus device inventory"),
        required_action: ActionMask::READ,
        params: Vec::new(),
    });
    actions.push(ActionDesc {
        name: String::from("set_diag"),
        description: String::from(
            "Admin: publish kernel dmesg tail and PCIe bus inventory from supervisor",
        ),
        required_action: ActionMask::ADMIN,
        params: vec![
            opt_param(
                "dmesg",
                ParamType::Str,
                "Ring-0 kernel log text (capped at 16 KiB)",
            ),
            opt_param(
                "pci_text",
                ParamType::Str,
                "Formatted PCIe bus device list (capped at 8 KiB)",
            ),
            opt_param(
                "pci_count",
                ParamType::U64,
                "Total PCIe devices discovered by the kernel",
            ),
        ],
    });
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_sys_dmesg(&self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let requested_lines = match req.arg("lines") {
            None | Some(Value::Null) => 0usize,
            Some(Value::U64(n)) => usize::try_from(*n).unwrap_or(usize::MAX),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_lines",
                ));
            }
        };
        let slice = tail_lines(&self.diag.dmesg, requested_lines);
        let line_count = slice.lines().count() as u64;
        let payload = Value::Map(vec![
            (String::from("text"), Value::Str(String::from(slice))),
            (String::from("bytes"), Value::U64(slice.len() as u64)),
            (String::from("lines"), Value::U64(line_count)),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_lspci(&self) -> Result<ExecSuccess, ExecFailure> {
        let payload = Value::Map(vec![
            (String::from("count"), Value::U64(self.diag.pci_count)),
            (String::from("text"), Value::Str(self.diag.pci_text.clone())),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_set_diag(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }

        let dmesg_arg = match req.arg("dmesg") {
            None | Some(Value::Null) => None,
            Some(Value::Str(s)) => Some(s.as_str()),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_dmesg",
                ));
            }
        };
        let pci_text_arg = match req.arg("pci_text") {
            None | Some(Value::Null) => None,
            Some(Value::Str(s)) => Some(s.as_str()),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_pci_text",
                ));
            }
        };
        let pci_count_arg = match req.arg("pci_count") {
            None | Some(Value::Null) => None,
            Some(Value::U64(n)) => Some(*n),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_pci_count",
                ));
            }
        };

        if let Some(dmesg) = dmesg_arg {
            self.diag.dmesg = String::from(cap_tail_utf8(dmesg, MAX_DMESG_BYTES));
        }
        if let Some(pci_text) = pci_text_arg {
            let capped = cap_head_utf8(pci_text, MAX_PCI_TEXT_BYTES);
            self.diag.pci_text = String::from(capped);
            if pci_count_arg.is_none() {
                self.diag.pci_count =
                    capped.lines().filter(|l| !l.trim().is_empty()).count() as u64;
            }
        }
        if let Some(count) = pci_count_arg {
            self.diag.pci_count = count;
        }

        let payload = Value::Map(vec![
            (String::from("ok"), Value::Bool(true)),
            (
                String::from("dmesg_bytes"),
                Value::U64(self.diag.dmesg.len() as u64),
            ),
            (String::from("pci_count"), Value::U64(self.diag.pci_count)),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    use rustic_rbus::{
        AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(1, BOOT_GEN),
        is_admin: true,
    };
    const READER: CallerContext = CallerContext {
        subject: SubjectId::new(12, BOOT_GEN),
        is_admin: false,
    };
    const UNTRUSTED: CallerContext = CallerContext {
        subject: SubjectId::new(77, BOOT_GEN),
        is_admin: false,
    };

    fn sys_req(action: &str, args: Vec<(String, Value)>) -> CallRequest {
        CallRequest {
            service: String::from("sys"),
            action: String::from(action),
            resource: String::from("service:sys"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    #[test]
    fn registers_diag_schema_actions_with_expected_masks() {
        let mut actions = Vec::new();
        register_diag_actions(&mut actions);
        assert_eq!(actions.len(), 3);
        assert_eq!(actions[0].name, "dmesg");
        assert_eq!(actions[0].required_action, ActionMask::READ);
        assert_eq!(actions[1].name, "lspci");
        assert_eq!(actions[1].required_action, ActionMask::READ);
        assert_eq!(actions[2].name, "set_diag");
        assert_eq!(actions[2].required_action, ActionMask::ADMIN);
    }

    #[test]
    fn diag_enforces_authority_tail_lines_caps_and_partial_updates() {
        let mut engine = BrokerEngine::new(MockFs::default());
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: READER.subject,
                    scope: ResourceScope::Service(String::from("sys")),
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();

        // Untrusted caller without grants cannot read diagnostics or write them.
        assert_eq!(
            engine
                .handle_call(UNTRUSTED, &sys_req("dmesg", Vec::new()), 2)
                .status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            engine
                .handle_call(UNTRUSTED, &sys_req("lspci", Vec::new()), 3)
                .status,
            Err(RBusError::Denied)
        );
        // Non-admin reader cannot call ADMIN-only `sys.set_diag`.
        assert_eq!(
            engine
                .handle_call(
                    READER,
                    &sys_req(
                        "set_diag",
                        vec![(String::from("dmesg"), Value::Str(String::from("spoof")))]
                    ),
                    4
                )
                .status,
            Err(RBusError::Denied)
        );

        // Admin publishes initial boot klog and PCIe inventory.
        let set_resp = engine.handle_call(
            ADMIN,
            &sys_req(
                "set_diag",
                vec![
                    (
                        String::from("dmesg"),
                        Value::Str(String::from("line1\nline2\nline3\nline4\n")),
                    ),
                    (
                        String::from("pci_text"),
                        Value::Str(String::from(
                            "00:00.0 8086:29c0 class=06:00:00 [Host Bridge] bar0=none@0x0(0) free\n\
                             00:04.0 8086:100e class=02:00:00 [Ethernet Controller] bar0=mem32@0xfebc0000(128K) claimed\n",
                        )),
                    ),
                    (String::from("pci_count"), Value::U64(2)),
                ],
            ),
            5,
        );
        assert_eq!(set_resp.status, Ok(()));
        assert_eq!(set_resp.audit_seq, 0);

        // Full `sys.dmesg` read.
        let full = engine.handle_call(READER, &sys_req("dmesg", Vec::new()), 6);
        assert_eq!(full.status, Ok(()));
        assert_eq!(
            full.payload.get("text").and_then(Value::as_str),
            Some("line1\nline2\nline3\nline4\n")
        );
        assert_eq!(full.payload.get("lines").and_then(Value::as_u64), Some(4));
        assert_eq!(full.payload.get("bytes").and_then(Value::as_u64), Some(24));

        // Tail-sliced `sys.dmesg` with `lines=2`.
        let tail = engine.handle_call(
            READER,
            &sys_req("dmesg", vec![(String::from("lines"), Value::U64(2))]),
            7,
        );
        assert_eq!(tail.status, Ok(()));
        assert_eq!(
            tail.payload.get("text").and_then(Value::as_str),
            Some("line3\nline4\n")
        );
        assert_eq!(tail.payload.get("lines").and_then(Value::as_u64), Some(2));
        assert_eq!(tail.payload.get("bytes").and_then(Value::as_u64), Some(12));

        // Partial `set_diag` update of `dmesg` preserves existing `lspci` data.
        let refresh = engine.handle_call(
            ADMIN,
            &sys_req(
                "set_diag",
                vec![(
                    String::from("dmesg"),
                    Value::Str(String::from("line1\nline2\nline5")),
                )],
            ),
            8,
        );
        assert_eq!(refresh.status, Ok(()));
        let lspci = engine.handle_call(READER, &sys_req("lspci", Vec::new()), 9);
        assert_eq!(lspci.status, Ok(()));
        assert_eq!(lspci.payload.get("count").and_then(Value::as_u64), Some(2));
        assert!(
            lspci
                .payload
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .contains("8086:100e")
        );

        // Tail slice without trailing newline.
        let tail_no_nl = engine.handle_call(
            READER,
            &sys_req("dmesg", vec![(String::from("lines"), Value::U64(1))]),
            10,
        );
        assert_eq!(
            tail_no_nl.payload.get("text").and_then(Value::as_str),
            Some("line5")
        );

        // Oversized `dmesg` (>16 KiB) keeps trailing 16 KiB; oversized `pci_text` (>8 KiB) keeps leading 8 KiB.
        let mut big_dmesg = "A".repeat(MAX_DMESG_BYTES + 200);
        big_dmesg.push_str("TAIL_MARKER");
        let mut big_pci = String::from("HEAD_PCI\n");
        big_pci.push_str(&"B".repeat(MAX_PCI_TEXT_BYTES + 200));
        let capped = engine.handle_call(
            ADMIN,
            &sys_req(
                "set_diag",
                vec![
                    (String::from("dmesg"), Value::Str(big_dmesg)),
                    (String::from("pci_text"), Value::Str(big_pci)),
                    (String::from("pci_count"), Value::U64(99)),
                ],
            ),
            11,
        );
        assert_eq!(capped.status, Ok(()));
        assert_eq!(engine.diag.dmesg.len(), MAX_DMESG_BYTES);
        assert!(engine.diag.dmesg.ends_with("TAIL_MARKER"));
        assert_eq!(engine.diag.pci_text.len(), MAX_PCI_TEXT_BYTES);
        assert!(engine.diag.pci_text.starts_with("HEAD_PCI\n"));
        assert_eq!(engine.diag.pci_count, 99);

        // Invalid argument types rejected cleanly.
        assert_eq!(
            engine
                .handle_call(
                    READER,
                    &sys_req("dmesg", vec![(String::from("lines"), Value::Bool(true))]),
                    12
                )
                .status,
            Err(RBusError::Invalid)
        );
        assert_eq!(
            engine
                .handle_call(
                    ADMIN,
                    &sys_req("set_diag", vec![(String::from("dmesg"), Value::U64(1))]),
                    13
                )
                .status,
            Err(RBusError::Invalid)
        );

        // `sys.launch_app` requires EXEC (READ|WRITE alone is denied), and allowlist includes `install-gui` and `demo3d`.
        assert_eq!(
            engine
                .handle_call(
                    READER,
                    &sys_req(
                        "launch_app",
                        vec![(String::from("app"), Value::Str(String::from("demo3d")))],
                    ),
                    14,
                )
                .status,
            Err(RBusError::Denied)
        );
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: READER.subject,
                    scope: ResourceScope::Service(String::from("sys")),
                    actions: ActionMask::EXEC,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                14,
            )
            .unwrap();
        for app in ["install-gui", "demo3d"] {
            let launch = engine.handle_call(
                READER,
                &sys_req(
                    "launch_app",
                    vec![(String::from("app"), Value::Str(String::from(app)))],
                ),
                15,
            );
            assert_eq!(launch.status, Ok(()));
            assert_eq!(launch.payload.get("app").and_then(Value::as_str), Some(app));
        }
    }
}
