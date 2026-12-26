// SPDX-License-Identifier: Apache-2.0
//! Gate G1 contract tests for `rustic-std-pal` v2 (`x86_64-unknown-rustic`).

use rustic_std::io::{Error, ErrorKind, Result};
use rustic_std_pal::{
    PAL_ABI_VERSION, TARGET_TRIPLE,
    os::{ProcessEnv, errno_to_error_kind, fill_random, join_paths},
    process::{Command, ExitStatus, Output, ProcessSpawner, SpawnSpec},
};

struct MockSpawner {
    last_spec: Option<SpawnSpec>,
    next_pid: u64,
    killed: Vec<u64>,
}

impl ProcessSpawner for MockSpawner {
    fn spawn_elf(&mut self, spec: &SpawnSpec) -> Result<u64> {
        self.last_spec = Some(spec.clone());
        let pid = self.next_pid;
        self.next_pid += 1;
        Ok(pid)
    }

    fn wait_pid(&mut self, _pid: u64) -> Result<ExitStatus> {
        Ok(ExitStatus::from_code(0))
    }

    fn kill_pid(&mut self, pid: u64) -> Result<()> {
        if pid == 0 {
            return Err(Error::new(ErrorKind::InvalidInput, "invalid pid"));
        }
        self.killed.push(pid);
        Ok(())
    }

    fn run_output(&mut self, spec: &SpawnSpec) -> Result<Output> {
        let pid = self.spawn_elf(spec)?;
        let status = self.wait_pid(pid)?;
        Ok(Output {
            status,
            stdout: b"rcc ok\n".to_vec(),
            stderr: Vec::new(),
        })
    }
}

#[test]
fn pal_v2_metadata_and_process_command_enforce_capability_boundaries() {
    assert_eq!(PAL_ABI_VERSION, 3);
    assert_eq!(TARGET_TRIPLE, "x86_64-unknown-rustic");

    let mut spawner = MockSpawner {
        last_spec: None,
        next_pid: 41,
        killed: Vec::new(),
    };

    // Reject path traversal and relative binaries fail-closed.
    assert!(Command::new("../bin/rcc.elf").spawn(&mut spawner).is_err());
    assert!(Command::new("rcc.elf").spawn(&mut spawner).is_err());
    assert!(
        Command::new("/bin/rcc.elf")
            .current_dir("/work/../etc")
            .spawn(&mut spawner)
            .is_err()
    );

    // Valid scoped spawn + output capture.
    let mut cmd = Command::new("/bin/rcc.elf");
    cmd.args(["/work/hello.c", "-o", "/work/hello.elf"])
        .env("TMPDIR", "/tmp")
        .current_dir("/work");
    let out = cmd.output(&mut spawner).expect("scoped command output");
    assert!(out.status.success());
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"rcc ok\n");

    let spec = spawner.last_spec.as_ref().expect("recorded spec");
    assert_eq!(spec.program, "/bin/rcc.elf");
    assert_eq!(spec.args, vec!["/work/hello.c", "-o", "/work/hello.elf"]);
    assert_eq!(spec.cwd.as_deref(), Some("/work"));
    assert_eq!(spec.env.get("TMPDIR").map(String::as_str), Some("/tmp"));

    let child = cmd.spawn(&mut spawner).expect("spawn child");
    assert_eq!(child.id(), 42);
    child.kill(&mut spawner).expect("kill child");
    assert_eq!(spawner.killed, vec![42]);

    assert!(!ExitStatus::faulted(11).success());
    assert_eq!(ExitStatus::faulted(11).code(), None);
    assert!(ExitStatus::faulted(11).is_faulted());
}

#[test]
fn pal_v2_os_env_temp_home_join_paths_and_fail_closed_entropy() {
    let mut env = ProcessEnv::new("/work");
    assert_eq!(env.temp_dir(), "/tmp");
    assert_eq!(env.home_dir(), "/work");

    env.set_var("TMPDIR", "/work/tmp");
    env.set_var("HOME", "/work/joe");
    assert_eq!(env.temp_dir(), "/work/tmp");
    assert_eq!(env.home_dir(), "/work/joe");

    // Traversal in env falls back safely to canonical defaults.
    env.set_var("TMPDIR", "/tmp/../etc");
    assert_eq!(env.temp_dir(), "/tmp");

    assert_eq!(join_paths(["/bin", "/work/bin"]).unwrap(), "/bin:/work/bin");
    assert!(join_paths(["/bin:bad"]).is_err());

    // Zero ambient entropy without capability provider.
    let mut buf = [0u8; 16];
    assert!(fill_random(None, &mut buf).is_err());
    assert_eq!(
        errno_to_error_kind(rustic_libc::ENOENT),
        ErrorKind::NotFound
    );
    assert_eq!(
        errno_to_error_kind(rustic_libc::EACCES),
        ErrorKind::PermissionDenied
    );
}
