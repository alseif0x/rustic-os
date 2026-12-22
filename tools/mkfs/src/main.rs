// SPDX-License-Identifier: Apache-2.0
//! Entry point for the `rustic-mkfs` host CLI.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    rustic_mkfs::cli::run_from_env()
}
