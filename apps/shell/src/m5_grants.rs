// SPDX-License-Identifier: Apache-2.0
//! Scoped RBus capability grant tables mirroring Supervisor for shell-launched GUI apps.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{
    ActionMask, AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
};

use crate::{commands::SupervisorClient, rbus_cmds::ShellRBus};

pub(crate) fn term_grants() -> Vec<(ResourceScope, ActionMask)> {
    vec![
        (
            ResourceScope::service("ui").expect("ui"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
        ),
        (
            ResourceScope::service("pty").expect("pty"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
        ),
        (
            ResourceScope::service("session").expect("session"),
            ActionMask::READ,
        ),
        (
            ResourceScope::service("net").expect("net"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
        ),
        (
            ResourceScope::service("sys").expect("sys"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC | ActionMask::ADMIN,
        ),
        (
            ResourceScope::service("pkg").expect("pkg"),
            ActionMask::READ,
        ),
        (
            ResourceScope::service("apps").expect("apps"),
            ActionMask::READ,
        ),
        (
            ResourceScope::service("ssh").expect("ssh"),
            ActionMask::READ | ActionMask::WRITE,
        ),
        (
            ResourceScope::service("audio").expect("audio"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC,
        ),
        (
            ResourceScope::workspace("/").expect("root"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
        ),
    ]
}

pub(crate) fn files_grants() -> Vec<(ResourceScope, ActionMask)> {
    vec![
        (
            ResourceScope::service("ui").expect("ui"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
        ),
        (
            ResourceScope::service("sys").expect("sys"),
            ActionMask::WRITE | ActionMask::EXEC | ActionMask::ADMIN,
        ),
        (
            ResourceScope::service("session").expect("session"),
            ActionMask::READ,
        ),
        (
            ResourceScope::workspace("/").expect("root"),
            ActionMask::READ
                | ActionMask::WRITE
                | ActionMask::CREATE
                | ActionMask::DELETE
                | ActionMask::SNAPSHOT
                | ActionMask::ROLLBACK,
        ),
    ]
}

pub(crate) fn settings_grants() -> Vec<(ResourceScope, ActionMask)> {
    vec![
        (
            ResourceScope::service("ui").expect("valid ui scope"),
            ActionMask::READ
                | ActionMask::WRITE
                | ActionMask::CREATE
                | ActionMask::DELETE
                | ActionMask::ADMIN,
        ),
        (
            ResourceScope::service("audio").expect("valid audio scope"),
            ActionMask::READ | ActionMask::WRITE,
        ),
        (
            ResourceScope::service("audio_capture").expect("valid audio_capture scope"),
            ActionMask::READ | ActionMask::WRITE,
        ),
        (
            ResourceScope::workspace("/vault").expect("valid vault scope"),
            ActionMask::READ | ActionMask::WRITE,
        ),
        (
            ResourceScope::service("session").expect("valid session scope"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
        ),
        (
            ResourceScope::service("sys").expect("valid sys scope"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
        ),
        (
            ResourceScope::service("net").expect("valid net scope"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
        ),
        (
            ResourceScope::service("ssh").expect("valid ssh scope"),
            ActionMask::READ | ActionMask::WRITE,
        ),
        (
            ResourceScope::service("apps").expect("valid apps scope"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
        ),
        (
            ResourceScope::service("pkg").expect("valid pkg scope"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN | ActionMask::ROLLBACK,
        ),
        (
            ResourceScope::workspace("/etc").expect("valid etc scope"),
            ActionMask::READ | ActionMask::WRITE,
        ),
    ]
}

pub(crate) fn store_grants() -> Vec<(ResourceScope, ActionMask)> {
    vec![
        (
            ResourceScope::service("ui").expect("valid ui scope"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
        ),
        (
            ResourceScope::service("pkg").expect("valid pkg scope"),
            ActionMask::READ | ActionMask::ADMIN | ActionMask::ROLLBACK,
        ),
        (
            ResourceScope::service("net").expect("valid net scope"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
        ),
        (
            ResourceScope::service("session").expect("valid session scope"),
            ActionMask::READ,
        ),
        (
            ResourceScope::service("sys").expect("valid sys scope"),
            ActionMask::WRITE | ActionMask::EXEC | ActionMask::ADMIN,
        ),
        (
            ResourceScope::workspace("/packages").expect("valid packages scope"),
            ActionMask::READ,
        ),
        (
            ResourceScope::workspace("/apps").expect("valid apps scope"),
            ActionMask::READ,
        ),
        (
            ResourceScope::workspace("/opt").expect("valid opt scope"),
            ActionMask::READ,
        ),
        (
            ResourceScope::workspace("/etc/pkg").expect("valid pkg cfg scope"),
            ActionMask::READ,
        ),
    ]
}

pub(crate) fn issue_child_grants(
    label_name: &str,
    subject: SubjectId,
    child_pid: u64,
    grants: &[(ResourceScope, ActionMask)],
    sup: &mut impl SupervisorClient,
    rbus: &mut impl ShellRBus,
) -> Result<(), String> {
    for (scope, actions) in grants {
        let grant = GrantIssuePayload {
            subject,
            scope: scope.clone(),
            actions: *actions,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: None,
            snapshot_name: None,
        };
        if let Err(err) = rbus.grant_issue(&grant) {
            let _ = rbus.revoke_subject(subject);
            let _ = sup.kill_child(child_pid);
            return Err(format!(
                "{label_name}: failed to issue scoped grants: {err}"
            ));
        }
    }
    Ok(())
}
