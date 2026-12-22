// SPDX-License-Identifier: Apache-2.0
//! Error types for `rustic-mkfs`.

use std::fmt;
use std::io;

/// Errors returned by `rustic-mkfs` operations and argument parsing.
#[derive(Debug)]
pub enum MkfsError {
    Usage(String),
    Io(io::Error),
    Fs(rustic_rusticfs::Error),
    Message(String),
}

impl fmt::Display for MkfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "usage error: {msg}"),
            Self::Io(err) => write!(f, "host i/o error: {err}"),
            Self::Fs(err) => write!(f, "rusticfs error: {err}"),
            Self::Message(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for MkfsError {}

impl From<io::Error> for MkfsError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<rustic_rusticfs::Error> for MkfsError {
    fn from(err: rustic_rusticfs::Error) -> Self {
        Self::Fs(err)
    }
}
