// SPDX-License-Identifier: Apache-2.0
//! `std::sys::pal::rustic::os` capability-scoped environment, args, and fail-closed entropy.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_libc::EntropyProvider;
use rustic_std::io::{Error, ErrorKind, Result};

/// Explicit, process-scoped environment table (zero ambient host leakage).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessEnv {
    args: Vec<String>,
    vars: BTreeMap<String, String>,
    cwd: String,
}

impl ProcessEnv {
    /// Creates a new scoped process environment anchored at `cwd`.
    pub fn new(cwd: impl Into<String>) -> Self {
        Self {
            args: Vec::new(),
            vars: BTreeMap::new(),
            cwd: cwd.into(),
        }
    }

    pub fn push_arg(&mut self, arg: impl Into<String>) {
        self.args.push(arg.into());
    }

    pub fn args(&self) -> &[String] {
        &self.args
    }

    pub fn set_var(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.vars.insert(key.into(), value.into());
    }

    pub fn var(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str)
    }

    pub fn remove_var(&mut self, key: &str) -> Option<String> {
        self.vars.remove(key)
    }

    pub fn current_dir(&self) -> &str {
        &self.cwd
    }

    pub fn set_current_dir(&mut self, next: impl Into<String>) -> Result<()> {
        let dir = next.into();
        if !dir.starts_with('/') || dir.contains("..") {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "cwd must be a canonical absolute path",
            ));
        }
        self.cwd = dir;
        Ok(())
    }

    /// Returns the scoped temporary directory (`TMPDIR` if canonical, else `/tmp`).
    pub fn temp_dir(&self) -> &str {
        self.var("TMPDIR")
            .filter(|p| p.starts_with('/') && !p.contains(".."))
            .unwrap_or("/tmp")
    }

    /// Returns the scoped home directory (`HOME` if canonical, else `/work`).
    pub fn home_dir(&self) -> &str {
        self.var("HOME")
            .filter(|p| p.starts_with('/') && !p.contains(".."))
            .unwrap_or("/work")
    }
}

/// Joins canonical path entries with `:` (matching POSIX `PATH` convention).
pub fn join_paths<'a, I>(paths: I) -> Result<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut out = String::new();
    for (idx, p) in paths.into_iter().enumerate() {
        if p.contains(':') || p.contains('\0') {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "path entry contains illegal separator",
            ));
        }
        if idx > 0 {
            out.push(':');
        }
        out.push_str(p);
    }
    Ok(out)
}

/// Fills `dst` strictly from a capability-granted [`EntropyProvider`], failing closed on denial.
pub fn fill_random(provider: Option<&mut dyn EntropyProvider>, dst: &mut [u8]) -> Result<()> {
    let Some(src) = provider else {
        return Err(Error::new(
            ErrorKind::WouldBlock,
            "no entropy capability granted",
        ));
    };
    src.fill_random(dst)
        .map_err(|_| Error::new(ErrorKind::WouldBlock, "entropy source denied"))?;
    Ok(())
}

/// Translates a RusticOS POSIX `errno` integer into [`ErrorKind`].
pub const fn errno_to_error_kind(errno: i32) -> ErrorKind {
    match errno {
        rustic_libc::ENOENT => ErrorKind::NotFound,
        rustic_libc::EPERM | rustic_libc::EACCES => ErrorKind::PermissionDenied,
        rustic_libc::EEXIST => ErrorKind::AlreadyExists,
        rustic_libc::EAGAIN => ErrorKind::WouldBlock,
        rustic_libc::EINVAL | rustic_libc::EBADF => ErrorKind::InvalidInput,
        rustic_libc::ETIMEDOUT => ErrorKind::TimedOut,
        rustic_libc::ENOSYS => ErrorKind::Unsupported,
        _ => ErrorKind::Other,
    }
}
