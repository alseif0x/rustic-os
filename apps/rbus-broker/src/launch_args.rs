// SPDX-License-Identifier: Apache-2.0
//! Caller text that `supervisor` later writes into a child's argument string.
//!
//! That string is a list of `key=value` words separated by whitespace, and the last value of a
//! repeated key wins. Text with whitespace in it would therefore add arguments of its own.

use alloc::string::String;

use rustic_rbus::{RBusError, normalize_workspace_path};

use crate::engine::ExecFailure;

const MAX_LAUNCH_PATH_BYTES: usize = 256;

/// Canonical file path that stays one word in a launch argument string, or `Invalid`.
pub(crate) fn launch_path(raw: &str, detail: &'static str) -> Result<String, ExecFailure> {
    let one_word = !raw.chars().any(|c| c.is_whitespace() || c.is_control());
    normalize_workspace_path(raw)
        .ok()
        .filter(|path| one_word && (2..=MAX_LAUNCH_PATH_BYTES).contains(&path.len()))
        // Every launched program refuses `..` anywhere in its path argument.
        .filter(|path| !path.contains(".."))
        .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, detail))
}
