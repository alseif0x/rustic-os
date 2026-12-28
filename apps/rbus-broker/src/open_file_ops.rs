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

/// Extensions the desktop launches as programs, installers, bundles, or desktop entries instead of
/// showing as documents. Opening any of these requires `ActionMask::EXEC` on `service:sys`.
const LAUNCHABLE_EXTENSIONS: [&str; 13] = [
    ".elf", ".wasm", ".rpkg", ".exe", ".msi", ".desktop", ".app", ".dmg", ".pkg", ".apk", ".xapk",
    ".aab", ".ipa",
];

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
    let trimmed = path.trim_end_matches('/');
    LAUNCHABLE_EXTENSIONS.iter().any(|ext| {
        trimmed
            .len()
            .checked_sub(ext.len())
            .and_then(|start| trimmed.get(start..))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, CallerContext, mock_fs::MockFs};
    use rustic_rbus::{
        ActionMask, AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope,
    };

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 1),
        is_admin: true,
    };
    const AGENT: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 42),
        is_admin: false,
    };

    fn open_req(path: &str) -> CallRequest {
        CallRequest {
            service: String::from("sys"),
            action: String::from("open_file"),
            resource: String::from("service:sys"),
            args: vec![(String::from("path"), Value::Str(String::from(path)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    fn poll_control_open_path(engine: &mut BrokerEngine<MockFs>) -> String {
        let req = CallRequest {
            service: String::from("sys"),
            action: String::from("poll_control"),
            resource: String::from("service:sys"),
            args: vec![],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = engine.handle_call(ADMIN, &req, 900);
        String::from(
            resp.payload
                .get("open_path")
                .and_then(Value::as_str)
                .unwrap_or(""),
        )
    }

    fn grant_scope(
        engine: &mut BrokerEngine<MockFs>,
        scope: ResourceScope,
        actions: ActionMask,
        tick: u64,
    ) {
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope,
                    actions,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                tick,
            )
            .unwrap();
    }

    #[test]
    fn is_launchable_matches_all_thirteen_extensions_case_insensitively_and_rejects_documents() {
        for launchable in [
            "/work/app.elf",
            "/work/APP.ELF",
            "/work/game.wasm",
            "/work/Game.Wasm",
            "/work/pkg.rpkg",
            "/work/Pkg.RPKG",
            "/home/alice/notepad.exe",
            "/home/alice/SETUP.EXE",
            "/home/alice/installer.msi",
            "/home/alice/Setup.Msi",
            "/home/alice/Desktop/firefox.desktop",
            "/home/alice/Desktop/Gimp.Desktop",
            "/home/alice/Applications/Demo.app",
            "/home/alice/Applications/DEMO.APP/",
            "/home/alice/Downloads/App.dmg",
            "/home/alice/Downloads/DISK.DMG",
            "/home/alice/Downloads/Setup.pkg",
            "/home/alice/Downloads/Installer.Pkg",
            "/home/alice/Downloads/F-Droid.apk",
            "/home/alice/Downloads/APP.APK",
            "/home/alice/Downloads/SplitGame.xapk",
            "/home/alice/Downloads/BUNDLE.XAPK",
            "/home/alice/Downloads/Release.aab",
            "/home/alice/Downloads/APP.AAB",
            "/home/alice/Downloads/SuperMonkeyBall.ipa",
            "/home/alice/Downloads/GAME.IPA",
            "/home/alice/Downloads/RetroApp.Ipa/",
        ] {
            assert!(
                is_launchable(launchable),
                "expected launchable: {launchable}"
            );
        }

        for non_launchable in [
            "",
            "/work/readme.txt",
            "/work/photo.png",
            "/work/manual.pdf",
            "/work/setup.exe.txt",
            "/work/installer.msi.bak",
            "/work/app.desktop.old",
            "/work/foo.app.txt",
            "/work/disk.dmg.bak",
            "/work/setup.pkg.old",
            "/work/app.apk.txt",
            "/work/split.xapk.bak",
            "/work/release.aab.old",
            "/work/game.ipa.txt",
            "/work/app.ipa.bak",
            "/work/Demo.app/Contents/Info.plist",
            "/work/exe",
            "/work/msi",
            "/work/desktop",
            "/work/app",
            "/work/dmg",
            "/work/pkg",
            "/work/apk",
            "/work/xapk",
            "/work/aab",
            "/work/ipa",
        ] {
            assert!(
                !is_launchable(non_launchable),
                "expected non-launchable: {non_launchable}"
            );
        }
    }

    #[test]
    fn sys_open_file_requires_exec_capability_for_exe_msi_and_desktop() {
        let mut engine = BrokerEngine::new(MockFs::new());
        grant_scope(
            &mut engine,
            ResourceScope::Service(String::from("sys")),
            ActionMask::WRITE,
            1,
        );
        grant_scope(
            &mut engine,
            ResourceScope::Workspace(String::from("/work")),
            ActionMask::READ,
            2,
        );

        // Without EXEC on service:sys, all Windows/Linux launchers (including canonicalized tricks)
        // must be denied while plain documents remain allowed.
        for path in [
            "/work/app.exe",
            "/work/SETUP.EXE",
            "/work/installer.Msi",
            "/work/firefox.Desktop",
            "/work/app.exe/.",
            "/work/setup.msi/.",
            "/work/app.desktop/.",
        ] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(path), 10).status,
                Err(RBusError::Denied),
                "expected EXEC denial for {path}"
            );
        }
        assert_eq!(poll_control_open_path(&mut engine), "");

        assert_eq!(
            engine
                .handle_call(AGENT, &open_req("/work/setup.exe.txt"), 11)
                .status,
            Ok(())
        );
        assert_eq!(poll_control_open_path(&mut engine), "/work/setup.exe.txt");

        // Grant EXEC on service:sys: now .exe/.msi/.desktop under granted /work succeed,
        // while paths outside the caller's READ scope remain denied.
        grant_scope(
            &mut engine,
            ResourceScope::Service(String::from("sys")),
            ActionMask::WRITE | ActionMask::EXEC,
            12,
        );
        for path in ["/work/app.exe", "/work/Setup.Msi", "/work/firefox.Desktop"] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(path), 13).status,
                Ok(()),
                "expected allowed launch with EXEC for {path}"
            );
            assert_eq!(poll_control_open_path(&mut engine), path);
        }

        assert_eq!(
            engine
                .handle_call(AGENT, &open_req("/etc/secret.exe"), 14)
                .status,
            Err(RBusError::Denied)
        );
    }

    #[test]
    fn sys_open_file_requires_exec_capability_for_macos_app_dmg_and_pkg() {
        let mut engine = BrokerEngine::new(MockFs::new());
        grant_scope(
            &mut engine,
            ResourceScope::Service(String::from("sys")),
            ActionMask::WRITE,
            1,
        );
        grant_scope(
            &mut engine,
            ResourceScope::Workspace(String::from("/work")),
            ActionMask::READ,
            2,
        );

        // Without EXEC on service:sys, all macOS bundles/images/installers (including
        // canonicalized `/.` and trailing `/` variants) must be denied.
        for path in [
            "/work/Foo.app",
            "/work/FOO.APP",
            "/work/Foo.app/.",
            "/work/Foo.app/",
            "/work/App.dmg",
            "/work/App.DMG/.",
            "/work/Setup.pkg",
            "/work/Setup.Pkg/.",
        ] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(path), 20).status,
                Err(RBusError::Denied),
                "expected EXEC denial for {path}"
            );
        }
        assert_eq!(poll_control_open_path(&mut engine), "");

        // Non-launchable files whose stem merely contains `.app`/`.dmg`/`.pkg` remain allowed.
        for plain in [
            "/work/foo.app.txt",
            "/work/disk.dmg.bak",
            "/work/setup.pkg.old",
        ] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(plain), 21).status,
                Ok(()),
                "expected plain document allowed without EXEC: {plain}"
            );
            assert_eq!(poll_control_open_path(&mut engine), plain);
        }

        // Grant EXEC on service:sys: macOS bundles/images/installers inside /work succeed,
        // canonicalizing `/.` cleanly, while paths outside READ scope stay denied.
        grant_scope(
            &mut engine,
            ResourceScope::Service(String::from("sys")),
            ActionMask::WRITE | ActionMask::EXEC,
            22,
        );
        for (raw, canonical) in [
            ("/work/Foo.app", "/work/Foo.app"),
            ("/work/Foo.app/.", "/work/Foo.app"),
            ("/work/App.DMG/.", "/work/App.DMG"),
            ("/work/Setup.Pkg/.", "/work/Setup.Pkg"),
        ] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(raw), 23).status,
                Ok(()),
                "expected allowed launch with EXEC for {raw}"
            );
            assert_eq!(poll_control_open_path(&mut engine), canonical);
        }

        for outside in ["/etc/secret.app", "/etc/secret.dmg", "/etc/secret.pkg"] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(outside), 24).status,
                Err(RBusError::Denied),
                "expected READ scope denial for {outside}"
            );
        }
    }

    #[test]
    fn sys_open_file_requires_exec_capability_for_android_apk_xapk_and_aab() {
        let mut engine = BrokerEngine::new(MockFs::new());
        grant_scope(
            &mut engine,
            ResourceScope::Service(String::from("sys")),
            ActionMask::WRITE,
            1,
        );
        grant_scope(
            &mut engine,
            ResourceScope::Workspace(String::from("/work")),
            ActionMask::READ,
            2,
        );

        // Without EXEC on service:sys, all Android package/bundle extensions (including
        // canonicalized `/.` and trailing `/` tricks) must be denied.
        for path in [
            "/work/App.apk",
            "/work/APP.APK",
            "/work/App.APK/.",
            "/work/App.apk/",
            "/work/Bundle.xapk",
            "/work/Bundle.xapk/.",
            "/work/BUNDLE.XAPK/",
            "/work/Release.aab",
            "/work/Release.aab/.",
            "/work/RELEASE.AAB/",
        ] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(path), 30).status,
                Err(RBusError::Denied),
                "expected EXEC denial for {path}"
            );
        }
        assert_eq!(poll_control_open_path(&mut engine), "");

        // Non-launchable files whose stem merely contains `.apk`/`.xapk`/`.aab` remain allowed.
        for plain in [
            "/work/app.apk.txt",
            "/work/split.xapk.bak",
            "/work/release.aab.old",
        ] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(plain), 31).status,
                Ok(()),
                "expected plain document allowed without EXEC: {plain}"
            );
            assert_eq!(poll_control_open_path(&mut engine), plain);
        }

        // Grant EXEC on service:sys: Android packages inside /work succeed and canonicalize `/.`
        // cleanly, while paths outside the caller's READ scope remain denied.
        grant_scope(
            &mut engine,
            ResourceScope::Service(String::from("sys")),
            ActionMask::WRITE | ActionMask::EXEC,
            32,
        );
        for (raw, canonical) in [
            ("/work/App.apk", "/work/App.apk"),
            ("/work/App.APK/.", "/work/App.APK"),
            ("/work/Bundle.xapk/.", "/work/Bundle.xapk"),
            ("/work/Release.aab/.", "/work/Release.aab"),
        ] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(raw), 33).status,
                Ok(()),
                "expected allowed launch with EXEC for {raw}"
            );
            assert_eq!(poll_control_open_path(&mut engine), canonical);
        }

        for outside in ["/etc/secret.apk", "/etc/secret.xapk", "/etc/secret.aab"] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(outside), 34).status,
                Err(RBusError::Denied),
                "expected READ scope denial for {outside}"
            );
        }
    }

    #[test]
    fn sys_open_file_requires_exec_capability_for_ios_ipa() {
        let mut engine = BrokerEngine::new(MockFs::new());
        grant_scope(
            &mut engine,
            ResourceScope::Service(String::from("sys")),
            ActionMask::WRITE,
            1,
        );
        grant_scope(
            &mut engine,
            ResourceScope::Workspace(String::from("/work")),
            ActionMask::READ,
            2,
        );

        // Without EXEC on service:sys, all `.ipa` paths (including case variants and
        // canonicalized `/.` or trailing `/` tricks) must be denied.
        for path in [
            "/work/Game.ipa",
            "/work/GAME.IPA",
            "/work/Game.IPA/.",
            "/work/Game.ipa/",
            "/work/Retro.Ipa/.",
        ] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(path), 40).status,
                Err(RBusError::Denied),
                "expected EXEC denial for {path}"
            );
        }
        assert_eq!(poll_control_open_path(&mut engine), "");

        // Non-launchable files whose stem merely contains `.ipa` remain allowed without EXEC.
        for plain in ["/work/game.ipa.txt", "/work/app.ipa.bak", "/work/ipa"] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(plain), 41).status,
                Ok(()),
                "expected plain document allowed without EXEC: {plain}"
            );
            assert_eq!(poll_control_open_path(&mut engine), plain);
        }

        // Grant EXEC on service:sys: `.ipa` paths inside /work succeed and canonicalize `/.`
        // cleanly, while paths outside the caller's READ scope remain denied.
        grant_scope(
            &mut engine,
            ResourceScope::Service(String::from("sys")),
            ActionMask::WRITE | ActionMask::EXEC,
            42,
        );
        for (raw, canonical) in [
            ("/work/Game.ipa", "/work/Game.ipa"),
            ("/work/GAME.IPA/.", "/work/GAME.IPA"),
            ("/work/Retro.Ipa/", "/work/Retro.Ipa"),
        ] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(raw), 43).status,
                Ok(()),
                "expected allowed launch with EXEC for {raw}"
            );
            assert_eq!(poll_control_open_path(&mut engine), canonical);
        }

        for outside in ["/etc/secret.ipa", "/vault/private.IPA"] {
            assert_eq!(
                engine.handle_call(AGENT, &open_req(outside), 44).status,
                Err(RBusError::Denied),
                "expected READ scope denial for {outside}"
            );
        }
    }
}
