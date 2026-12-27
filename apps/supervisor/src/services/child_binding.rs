// SPDX-License-Identifier: Apache-2.0
//! Tells the broker which child process serves a QuickJS job or the slave side of a PTY.

use alloc::{format, string::String, vec};

use rustic_sdk::rbus::{CallRequest, Value};

use super::RBusStack;

/// Broker-side role a child gets for one job or terminal session, fixed before it starts.
#[derive(Clone, Copy)]
pub(super) enum ChildBinding {
    JsWorker { job_id: u64 },
    PtySlave { pty_id: u64 },
    RunWorker { run_id: u64 },
}

impl ChildBinding {
    /// Asks the broker for the role; `false` means the child must not be started.
    pub(super) fn bind(self, rbus: &mut RBusStack, pid: u64) -> bool {
        let (service, action, key, id) = match self {
            Self::JsWorker { job_id } => ("js", "bind_worker", "job_id", job_id),
            Self::PtySlave { pty_id } => ("pty", "bind_slave", "pty_id", pty_id),
            Self::RunWorker { run_id } => ("run", "bind_worker", "run_id", run_id),
        };
        let req = CallRequest {
            service: String::from(service),
            action: String::from(action),
            resource: format!("service:{service}"),
            args: vec![
                (String::from(key), Value::U64(id)),
                (String::from("pid"), Value::U64(pid)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        matches!(rbus.client.call(&req), Ok(resp) if resp.status.is_ok())
    }
}
