// SPDX-License-Identifier: Apache-2.0
//! `std::sys::pal::rustic::process` capability-scoped child process spawning (`PAL_ABI_VERSION = 2`).
//!
//! Zero ambient authority: spawning requires an explicit [`ProcessSpawner`] capability,
//! validates canonical ELF64 executable paths (no `..` traversal), and passes only
//! explicitly declared arguments and environment pairs.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_std::io::{Error, ErrorKind, Result};

/// Normalized child termination status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitStatus {
    code: i32,
    faulted: bool,
}

impl ExitStatus {
    pub const fn from_code(code: i32) -> Self {
        Self {
            code,
            faulted: false,
        }
    }

    pub const fn faulted(code: i32) -> Self {
        Self {
            code,
            faulted: true,
        }
    }

    pub const fn success(&self) -> bool {
        !self.faulted && self.code == 0
    }

    pub const fn code(&self) -> Option<i32> {
        if self.faulted { None } else { Some(self.code) }
    }

    pub const fn is_faulted(&self) -> bool {
        self.faulted
    }
}

/// Captured result of running a child process to completion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Validated, immutable child launch specification passed to a [`ProcessSpawner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub cwd: Option<String>,
}

/// Capability handle able to spawn, wait on, and terminate isolated Ring-3 children.
pub trait ProcessSpawner {
    fn spawn_elf(&mut self, spec: &SpawnSpec) -> Result<u64>;
    fn wait_pid(&mut self, pid: u64) -> Result<ExitStatus>;
    fn kill_pid(&mut self, pid: u64) -> Result<()>;

    fn run_output(&mut self, spec: &SpawnSpec) -> Result<Output> {
        let pid = self.spawn_elf(spec)?;
        let status = self.wait_pid(pid)?;
        Ok(Output {
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }
}

/// Handle to a spawned Ring-3 child process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Child {
    pid: u64,
}

impl Child {
    pub const fn id(&self) -> u64 {
        self.pid
    }

    pub fn wait(&self, spawner: &mut impl ProcessSpawner) -> Result<ExitStatus> {
        spawner.wait_pid(self.pid)
    }

    pub fn kill(&self, spawner: &mut impl ProcessSpawner) -> Result<()> {
        spawner.kill_pid(self.pid)
    }
}

/// Capability-scoped `std::process::Command` builder for `x86_64-unknown-rustic`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    program: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    cwd: Option<String>,
}

impl Command {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            cwd: None,
        }
    }

    pub fn arg(&mut self, arg: impl Into<String>) -> &mut Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for a in args {
            self.args.push(a.into());
        }
        self
    }

    pub fn env(&mut self, key: impl Into<String>, val: impl Into<String>) -> &mut Self {
        self.env.insert(key.into(), val.into());
        self
    }

    pub fn env_clear(&mut self) -> &mut Self {
        self.env.clear();
        self
    }

    pub fn current_dir(&mut self, dir: impl Into<String>) -> &mut Self {
        self.cwd = Some(dir.into());
        self
    }

    pub fn build_spec(&self) -> Result<SpawnSpec> {
        validate_canonical_path(
            &self.program,
            "program path must be a canonical absolute path",
        )?;
        if let Some(ref cwd) = self.cwd {
            validate_canonical_path(cwd, "cwd must be a canonical absolute path")?;
        }
        Ok(SpawnSpec {
            program: self.program.clone(),
            args: self.args.clone(),
            env: self.env.clone(),
            cwd: self.cwd.clone(),
        })
    }

    pub fn spawn(&self, spawner: &mut impl ProcessSpawner) -> Result<Child> {
        let spec = self.build_spec()?;
        let pid = spawner.spawn_elf(&spec)?;
        Ok(Child { pid })
    }

    pub fn status(&self, spawner: &mut impl ProcessSpawner) -> Result<ExitStatus> {
        let child = self.spawn(spawner)?;
        child.wait(spawner)
    }

    pub fn output(&self, spawner: &mut impl ProcessSpawner) -> Result<Output> {
        let spec = self.build_spec()?;
        spawner.run_output(&spec)
    }
}

fn validate_canonical_path(path: &str, msg: &'static str) -> Result<()> {
    if !path.starts_with('/') || path.contains("..") || path.contains('\0') {
        return Err(Error::new(ErrorKind::InvalidInput, msg));
    }
    Ok(())
}
