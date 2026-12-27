// SPDX-License-Identifier: Apache-2.0
//! `sys.open_file`: one queued request asking `supervisor` to open a path in its default app.
//!
//! The supervisor launches that app with its own rights, so the engine first requires the
//! caller's own READ on the path, and `EXEC` on `service:sys` when opening means running code.

use alloc::string::String;
use alloc::vec;

use rustic_rbus::{CallRequest, RBusError, SubjectId, Value};

use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, require_str_arg,
};
use crate::launch_args::launch_path;

/// Extensions the desktop launches as programs or packages instead of showing as documents.
const LAUNCHABLE_EXTENSIONS: [&str; 3] = [".elf", ".wasm", ".rpkg"];

/// Queued open request, drained by `supervisor` through `sys.poll_control`.
#[derive(Clone, Debug)]
pub(crate) struct PendingOpen {
    pub(crate) owner: SubjectId,
    pub(crate) path: String,
}

/// Validates and canonicalizes the `path` argument of `sys.open_file`.
pub(crate) fn open_path_arg(req: &CallRequest) -> Result<String, ExecFailure> {
    launch_path(require_str_arg(req, "path")?, "invalid_open_path")
}

/// `true` when opening `path` runs or installs its content.
pub(crate) fn is_launchable(path: &str) -> bool {
    LAUNCHABLE_EXTENSIONS.iter().any(|ext| {
        path.len()
            .checked_sub(ext.len())
            .and_then(|start| path.get(start..))
            .is_some_and(|tail| tail.eq_ignore_ascii_case(ext))
    })
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_sys_open_file(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let path = open_path_arg(req)?;
        if let Some(pending) = &self.sys.pending_open
            && pending.owner != caller.subject
        {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "open_already_pending",
            ));
        }
        let label = alloc::format!("sys:open:{path}");
        let payload = Value::Map(vec![
            (String::from("queued"), Value::Bool(true)),
            (String::from("path"), Value::Str(path.clone())),
        ]);
        self.sys.pending_open = Some(PendingOpen {
            owner: caller.subject,
            path,
        });
        Ok((None, payload, label))
    }
}
