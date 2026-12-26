// SPDX-License-Identifier: Apache-2.0
//! M83 shell command: `linux-run <elf-path> [--scope <dir>] [args...]`.
//!
//! Launches `/bin/linux-run.elf` with bounded workspace grants (`scope` RWCD plus
//! read-only parent-directory grant when the binary resides outside `scope`).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{ActionMask, ResourceScope};

use crate::{
    commands::{ShellState, SupervisorClient},
    fs_cmds::{ShellVfs, resolve_path},
    m5_cmds::launch_scoped_gui_app,
    parser::Stage,
    rbus_cmds::ShellRBus,
};

const USAGE: &str = "usage: linux-run <elf-path> [--scope <dir>] [args...]";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LinuxLaunchPlan {
    pub bin_path: String,
    pub scope_path: String,
    pub grants: Vec<(ResourceScope, ActionMask)>,
    pub linux_args: Vec<String>,
}

fn parent_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(pos) => &path[..pos],
    }
}

pub(crate) fn build_launch_plan(cwd: &str, args: &[String]) -> Result<LinuxLaunchPlan, String> {
    let mut raw_bin: Option<&str> = None;
    let mut raw_scope: Option<&str> = None;
    let mut guest_args: Vec<String> = Vec::new();
    let mut after_sep = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let tok = args[idx].as_str();
        if after_sep {
            guest_args.push(String::from(tok));
        } else if tok == "--" {
            after_sep = true;
        } else if tok == "--scope" && guest_args.is_empty() {
            idx += 1;
            let Some(next) = args.get(idx) else {
                return Err(String::from(USAGE));
            };
            raw_scope = Some(next.as_str());
        } else if raw_bin.is_none() {
            raw_bin = Some(tok);
        } else {
            guest_args.push(String::from(tok));
        }
        idx += 1;
    }
    let Some(bin_arg) = raw_bin else {
        return Err(String::from(USAGE));
    };
    let bin_path = resolve_path(cwd, bin_arg).map_err(|e| format!("linux-run: {bin_arg}: {e}"))?;
    let scope_arg = raw_scope.unwrap_or("/work");
    let scope_path =
        resolve_path(cwd, scope_arg).map_err(|e| format!("linux-run: {scope_arg}: {e}"))?;
    if scope_path == "/" {
        return Err(String::from(
            "linux-run: scope '/' is forbidden; specify a bounded workspace (e.g. /work)",
        ));
    }
    let scope_res = ResourceScope::workspace(&scope_path)
        .map_err(|_| format!("linux-run: invalid scope '{scope_path}'"))?;
    let mut grants = vec![(
        scope_res.clone(),
        ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
    )];
    let bin_parent = parent_dir(&bin_path);
    let inside_scope = bin_parent == scope_path
        || (bin_parent.starts_with(&scope_path)
            && bin_parent.as_bytes().get(scope_path.len()) == Some(&b'/'));
    if !inside_scope {
        let bin_scope = ResourceScope::workspace(bin_parent)
            .map_err(|_| format!("linux-run: invalid binary scope for {bin_path}"))?;
        grants.push((bin_scope, ActionMask::READ));
    }
    let mut linux_args = vec![format!("bin={bin_path}"), format!("scope={scope_path}")];
    if !guest_args.is_empty() {
        linux_args.push(String::from("--"));
        linux_args.extend(guest_args);
    }
    Ok(LinuxLaunchPlan {
        bin_path,
        scope_path,
        grants,
        linux_args,
    })
}

/// Launches `/bin/linux-run.elf` in a capability-confined Ring-3 workspace sandbox.
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_linux_run(
    stage: &Stage,
    is_single: bool,
    state: &mut ShellState,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !is_single || stage.stdin_file.is_some() || stage.stdout_file.is_some() {
        return Err(String::from(
            "linux-run: pipelines and redirections are not supported",
        ));
    }
    let plan = build_launch_plan(&state.cwd, &stage.argv[1..])?;
    launch_scoped_gui_app(
        "linux-run",
        "/bin/linux-run.elf",
        &state.cwd,
        &plan.linux_args,
        &plan.grants,
        &mut state.jobs,
        sup,
        vfs,
        rbus,
        out,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> String {
        String::from(v)
    }

    #[test]
    fn builds_confined_grants_and_rejects_root_scope() {
        let p1 = build_launch_plan("/work", &[s("hello.elf"), s("arg1")]).unwrap();
        assert_eq!(
            (p1.bin_path.as_str(), p1.scope_path.as_str()),
            ("/work/hello.elf", "/work")
        );
        assert_eq!(p1.grants.len(), 1);
        assert_eq!(
            p1.grants[0].1,
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE
        );
        assert_eq!(
            p1.linux_args,
            vec![
                s("bin=/work/hello.elf"),
                s("scope=/work"),
                s("--"),
                s("arg1")
            ]
        );

        let p2 = build_launch_plan(
            "/",
            &[s("/bin/probe.elf"), s("--scope"), s("/tmp"), s("-v")],
        )
        .unwrap();
        assert_eq!(p2.grants.len(), 2);
        assert_eq!(p2.grants[0].0, ResourceScope::workspace("/tmp").unwrap());
        assert_eq!(
            p2.grants[1],
            (ResourceScope::workspace("/bin").unwrap(), ActionMask::READ)
        );
        assert_eq!(
            p2.linux_args,
            vec![s("bin=/bin/probe.elf"), s("scope=/tmp"), s("--"), s("-v")]
        );

        assert!(build_launch_plan("/", &[s("/work/a.elf"), s("--scope"), s("/")]).is_err());
        assert!(build_launch_plan("/work", &[s("a.elf"), s("--scope"), s("..")]).is_err());
        assert!(build_launch_plan("/", &[]).is_err());

        let mut help = Vec::new();
        crate::m58_cmds::write_help(&mut help);
        assert!(
            core::str::from_utf8(&help)
                .unwrap()
                .contains("linux-run <elf> [--scope /work]")
        );
    }
}
