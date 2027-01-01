// SPDX-License-Identifier: Apache-2.0
//! First-party `apps` (`service:apps`) RBus domain service RPC handlers for
//! RusticOS Linux/Windows App-Domain VMs (`M101`).
#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{CallRequest, RBusError, Value};
use rustic_sdk::vfs::VfsError;

#[cfg(test)]
use super::app_domain_config::APPS_RESOURCE;
pub use super::app_domain_config::{
    APP_DOMAINS_CONFIG_PATH, AppDomainConfig, DefaultBrowser, MAX_CLIPBOARD_BYTES,
    MAX_PENDING_COMMANDS, MAX_RAM_MIB, MIN_RAM_MIB, PendingAppCommand,
};
pub(crate) use super::app_domain_config::{
    AppDomainState, validate_app_id, validate_launch_args, validate_launch_url,
};
pub(super) use super::app_domain_config::{
    apps_service_desc, full, invalid, kb, ks, ku, kv, ok_apps, opt_bool, opt_str, opt_u64,
    parse_apps_tsv, parse_procs_tsv, sanitize_tsv_cell,
};
use super::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, map_vfs_error, require_str_arg,
};

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_app_domain_action(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        match req.action.as_str() {
            "status" => self.exec_apps_status(),
            "list" => self.exec_apps_list(req),
            "launch" => self.exec_apps_launch(req),
            "stop" => self.exec_apps_stop(req),
            "clipboard" => self.exec_apps_clipboard(req),
            "set_config" => self.exec_apps_set_config(req),
            "set_state" => self.exec_apps_set_state(req),
            _ => Err(ExecFailure::simple(RBusError::NotFound, "unknown_action")),
        }
    }

    fn load_app_domain_config(&mut self) {
        if let Ok(bytes) = self.fs.read_file(APP_DOMAINS_CONFIG_PATH) {
            self.app_domain.config = AppDomainConfig::parse_bytes(&bytes);
            super::app_domain_ios::load_config_ext(&mut self.app_domain, &bytes);
        }
    }

    fn ensure_sys_config_dir(&mut self) -> Result<(), ExecFailure> {
        for dir in ["/etc", "/etc/sys"] {
            match self.fs.mkdir(dir) {
                Ok(_) | Err(VfsError::AlreadyExists) => {}
                Err(err) => {
                    return Err(ExecFailure::with_detail(map_vfs_error(err), "mkdir_failed"));
                }
            }
        }
        Ok(())
    }

    fn exec_apps_status(&mut self) -> Result<ExecSuccess, ExecFailure> {
        self.load_app_domain_config();
        let st = &self.app_domain;
        let mut fields = vec![
            kb("linux_running", st.linux_running),
            kb("windows_running", st.windows_running),
            ku("vm_pid", st.vm_pid),
            ks("distro", &st.distro),
            ks("kernel_ver", &st.kernel_ver),
            kb("wayland_ready", st.wayland_ready),
            kb("firefox_available", st.firefox_available),
            kb("wine_available", st.wine_available),
            kb("home_mounted", st.home_mounted),
            kb("bundle_present", st.bundle_present),
            ks("default_browser", st.config.default_browser.as_str()),
            ks("effective_browser", st.effective_browser()),
            ku("installed_count", st.apps.len() as u64),
            ku("running_count", st.running_proc_count()),
            ks("config_path", APP_DOMAINS_CONFIG_PATH),
            kb("linux_enabled", st.config.linux_enabled),
            kb("windows_enabled", st.config.windows_enabled),
            ku("ram_mib", st.config.ram_mib),
            ku("pending_count", st.pending.len() as u64),
        ];
        super::app_domain_ios::append_all_ext_status(&mut fields, st);
        ok_apps(Value::Map(fields))
    }

    fn exec_apps_list(&self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let domain = super::app_domain_ios::parse_list_domain(opt_str(req, "domain")?)?;

        let mut apps_tsv = String::new();
        let mut app_count = 0u64;
        for a in &self.app_domain.apps {
            if domain == "all" || a.domain == domain {
                apps_tsv.push_str(&format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\n",
                    a.id, a.name, a.exec, a.domain, a.icon, a.categories
                ));
                app_count += 1;
            }
        }

        let mut procs_tsv = String::new();
        let mut proc_count = 0u64;
        for p in &self.app_domain.procs {
            if domain == "all" || p.domain == domain {
                procs_tsv.push_str(&format!(
                    "{}\t{}\t{}\t{}\n",
                    p.pid, p.app_id, p.domain, p.state
                ));
                proc_count += 1;
            }
        }

        ok_apps(Value::Map(vec![
            ks("domain", domain),
            ku("count", app_count),
            ks("apps", &apps_tsv),
            ku("proc_count", proc_count),
            ks("procs", &procs_tsv),
        ]))
    }

    fn exec_apps_launch(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let app_id = require_str_arg(req, "app_id")?;
        if !validate_app_id(app_id) {
            return Err(invalid("invalid_app_id"));
        }
        let domain = super::app_domain_ios::parse_launch_domain(opt_str(req, "domain")?)?;
        let url = opt_str(req, "url")?.unwrap_or("");
        if !validate_launch_url(url) {
            return Err(invalid("invalid_url"));
        }
        let args = opt_str(req, "args")?.unwrap_or("");
        if !validate_launch_args(args) {
            return Err(invalid("invalid_args"));
        }
        let prefix = super::app_domain_ios::parse_opt_launch_prefix(domain, req)?;
        if domain == "linux"
            && !self.app_domain.linux_running
            && self.fs.stat("/var/pkg/app-domain/bzImage").is_err()
        {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "linux_app_domain_not_installed",
            ));
        }
        if self.app_domain.pending.len() >= MAX_PENDING_COMMANDS {
            return Err(full("launch_queue_full"));
        }

        let request_id = self.app_domain.alloc_request_id();
        self.app_domain.pending.push(PendingAppCommand::Launch {
            request_id,
            app_id: String::from(app_id),
            url: String::from(url),
            args: String::from(args),
            domain: String::from(domain),
            prefix: prefix.clone(),
        });
        ok_apps(Value::Map(vec![
            kb("ok", true),
            kb("queued", true),
            ku("request_id", request_id),
            ks("app_id", app_id),
            ks("domain", domain),
            ks("prefix", &prefix),
        ]))
    }

    fn exec_apps_stop(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let pid = match req.arg("pid") {
            Some(Value::U64(p)) if *p >= 2 && *p <= u64::from(u32::MAX) => *p,
            _ => return Err(invalid("invalid_pid")),
        };
        let force = opt_bool(req, "force")?.unwrap_or(false);
        let tracked = self
            .app_domain
            .procs
            .iter()
            .any(|p| p.pid == pid && p.state == "running");
        if !tracked {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "untracked_guest_pid",
            ));
        }
        if self.app_domain.pending.len() >= MAX_PENDING_COMMANDS {
            return Err(full("command_queue_full"));
        }

        let request_id = self.app_domain.alloc_request_id();
        self.app_domain.pending.push(PendingAppCommand::Stop {
            request_id,
            pid,
            force,
        });
        ok_apps(Value::Map(vec![
            kb("ok", true),
            kb("queued", true),
            ku("request_id", request_id),
            ku("pid", pid),
            kb("force", force),
        ]))
    }

    fn exec_apps_clipboard(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let Some(Value::Str(text)) = req.arg("text") else {
            return Err(invalid("missing_clipboard_text"));
        };
        if text.len() > MAX_CLIPBOARD_BYTES {
            return Err(invalid("clipboard_too_large"));
        }
        let direction = match opt_str(req, "direction")? {
            None | Some("") | Some("host_to_guest") => "host_to_guest",
            Some("guest_to_host") => "guest_to_host",
            Some(_) => return Err(invalid("invalid_direction")),
        };

        self.app_domain.clipboard_text = text.clone();
        self.app_domain.clipboard_direction = String::from(direction);
        self.app_domain.clipboard_seq = self.app_domain.clipboard_seq.saturating_add(1);
        let seq = self.app_domain.clipboard_seq;

        if direction == "host_to_guest" {
            let mut coalesced = false;
            for cmd in &mut self.app_domain.pending {
                if let PendingAppCommand::Clipboard {
                    direction: d,
                    text: t,
                    ..
                } = cmd
                {
                    *d = String::from(direction);
                    *t = text.clone();
                    coalesced = true;
                    break;
                }
            }
            if !coalesced {
                if self.app_domain.pending.len() >= MAX_PENDING_COMMANDS {
                    return Err(full("command_queue_full"));
                }
                let request_id = self.app_domain.alloc_request_id();
                self.app_domain.pending.push(PendingAppCommand::Clipboard {
                    request_id,
                    direction: String::from(direction),
                    text: text.clone(),
                });
            }
        }
        ok_apps(Value::Map(vec![
            kb("ok", true),
            ku("bytes", text.len() as u64),
            ks("direction", direction),
            ku("seq", seq),
        ]))
    }

    fn exec_apps_set_config(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        self.load_app_domain_config();
        let mut next = self.app_domain.config.clone();

        if let Some(raw_browser) = opt_str(req, "default_browser")? {
            next.default_browser = DefaultBrowser::parse(raw_browser)
                .ok_or_else(|| invalid("invalid_default_browser"))?;
        }
        if let Some(en) = opt_bool(req, "linux_enabled")? {
            next.linux_enabled = en;
        }
        if let Some(en) = opt_bool(req, "windows_enabled")? {
            next.windows_enabled = en;
        }
        if let Some(ram) = opt_u64(req, "ram_mib")? {
            next.ram_mib = ram.clamp(MIN_RAM_MIB, MAX_RAM_MIB);
        }

        let ext = super::app_domain_ios::next_ext_enabled(&self.app_domain, req)?;

        self.ensure_sys_config_dir()?;
        let serialized = super::app_domain_ios::append_serialized_ext(next.serialize(), ext);
        self.fs
            .write_file(APP_DOMAINS_CONFIG_PATH, serialized.as_bytes(), false)
            .map_err(ExecFailure::from_vfs)?;
        self.app_domain.config = next.clone();
        super::app_domain_ios::apply_ext_enabled(&mut self.app_domain, ext);

        let mut fields = vec![
            kb("ok", true),
            ks("config_path", APP_DOMAINS_CONFIG_PATH),
            ks("default_browser", next.default_browser.as_str()),
            kb("linux_enabled", next.linux_enabled),
            kb("windows_enabled", next.windows_enabled),
            ku("ram_mib", next.ram_mib),
        ];
        super::app_domain_ios::append_ext_config_fields(&mut fields, ext);
        ok_apps(Value::Map(fields))
    }

    fn exec_apps_set_state(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        if let Some(v) = opt_bool(req, "linux_running")? {
            self.app_domain.linux_running = v;
        }
        if let Some(v) = opt_bool(req, "windows_running")? {
            self.app_domain.windows_running = v;
        }
        if let Some(v) = opt_u64(req, "vm_pid")? {
            self.app_domain.vm_pid = v;
        }
        if let Some(v) = opt_str(req, "distro")? {
            self.app_domain.distro = sanitize_tsv_cell(v, 64);
        }
        if let Some(v) = opt_str(req, "kernel_ver")? {
            self.app_domain.kernel_ver = sanitize_tsv_cell(v, 128);
        }
        if let Some(v) = opt_bool(req, "wayland_ready")? {
            self.app_domain.wayland_ready = v;
        }
        if let Some(v) = opt_bool(req, "firefox_available")? {
            self.app_domain.firefox_available = v;
        }
        if let Some(v) = opt_bool(req, "wine_available")? {
            self.app_domain.wine_available = v;
        }
        if let Some(v) = opt_bool(req, "home_mounted")? {
            self.app_domain.home_mounted = v;
        }
        if let Some(v) = opt_bool(req, "bundle_present")? {
            self.app_domain.bundle_present = v;
        }
        if let Some(tsv) = opt_str(req, "apps_tsv")? {
            self.app_domain.apps = parse_apps_tsv(tsv);
        }
        if let Some(tsv) = opt_str(req, "procs_tsv")? {
            self.app_domain.procs = parse_procs_tsv(tsv);
        }
        if let Some(clip) = opt_str(req, "clipboard_text")? {
            if clip.len() > MAX_CLIPBOARD_BYTES {
                return Err(invalid("clipboard_too_large"));
            }
            self.app_domain.clipboard_text = String::from(clip);
            self.app_domain.clipboard_direction = String::from("guest_to_host");
            self.app_domain.clipboard_seq = self.app_domain.clipboard_seq.saturating_add(1);
        }
        super::app_domain_ios::apply_set_state_ext(&mut self.app_domain, req)?;

        let drained: Vec<Value> = self
            .app_domain
            .pending
            .drain(..)
            .map(|cmd| cmd.to_value())
            .collect();
        let pending_count = drained.len() as u64;

        ok_apps(Value::Map(vec![
            kb("ok", true),
            ku("installed_count", self.app_domain.apps.len() as u64),
            ku("running_count", self.app_domain.running_proc_count()),
            ku("pending_count", pending_count),
            kv("pending_commands", Value::List(drained)),
            ks("clipboard_text", &self.app_domain.clipboard_text),
            ku("clipboard_seq", self.app_domain.clipboard_seq),
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    use rustic_rbus::{
        ActionMask, AutonomyMode, CallResponse, ConfirmationPolicy, GrantIssuePayload,
        ResourceScope, SubjectId,
    };

    const fn ctx(pid: u64, is_admin: bool) -> CallerContext {
        CallerContext {
            subject: SubjectId::new(BOOT_GEN, pid),
            is_admin,
        }
    }

    const ADMIN: CallerContext = ctx(1, true);
    const READER: CallerContext = ctx(41, false);
    const WRITER: CallerContext = ctx(42, false);
    const DELEGATED_ADMIN: CallerContext = ctx(43, false);
    const UNGRANTED: CallerContext = ctx(44, false);

    fn call(
        engine: &mut BrokerEngine<MockFs>,
        caller: CallerContext,
        action: &str,
        args: Vec<(String, Value)>,
        tick: u64,
    ) -> CallResponse {
        let req = CallRequest {
            service: String::from("apps"),
            action: String::from(action),
            resource: String::from(APPS_RESOURCE),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        engine.handle_call(caller, &req, tick)
    }

    fn grant_apps(
        engine: &mut BrokerEngine<MockFs>,
        subject: SubjectId,
        actions: ActionMask,
        tick: u64,
    ) {
        let payload = GrantIssuePayload {
            subject,
            scope: ResourceScope::Service(String::from("apps")),
            actions,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(10_000),
            snapshot_name: None,
        };
        engine.handle_grant_issue(ADMIN, payload, tick).unwrap();
    }

    #[test]
    fn apps_status_defaults_and_config_persistence_roundtrip() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let st = call(&mut engine, ADMIN, "status", vec![], 1);
        assert_eq!(st.status, Ok(()));
        assert_eq!(st.payload.get("linux_running"), Some(&Value::Bool(false)));
        assert_eq!(st.payload.get("windows_running"), Some(&Value::Bool(false)));
        assert_eq!(st.payload.get("vm_pid"), Some(&Value::U64(0)));
        assert_eq!(
            st.payload.get("default_browser").and_then(Value::as_str),
            Some("auto")
        );
        assert_eq!(
            st.payload.get("effective_browser").and_then(Value::as_str),
            Some("browser-tab")
        );
        assert_eq!(
            st.payload.get("config_path").and_then(Value::as_str),
            Some(APP_DOMAINS_CONFIG_PATH)
        );
        assert_eq!(st.payload.get("ram_mib"), Some(&Value::U64(1024)));

        // Clamp ram_mib below 256 -> 256, above 4096 -> 4096.
        let low = call(
            &mut engine,
            ADMIN,
            "set_config",
            vec![
                ks("default_browser", "firefox"),
                kb("linux_enabled", true),
                kb("windows_enabled", true),
                ku("ram_mib", 64),
            ],
            2,
        );
        assert_eq!(low.status, Ok(()));
        assert_eq!(low.payload.get("ram_mib"), Some(&Value::U64(256)));

        let high = call(
            &mut engine,
            ADMIN,
            "set_config",
            vec![ku("ram_mib", 16384)],
            3,
        );
        assert_eq!(high.status, Ok(()));
        assert_eq!(high.payload.get("ram_mib"), Some(&Value::U64(4096)));

        let persisted = engine
            .fs()
            .files
            .get(APP_DOMAINS_CONFIG_PATH)
            .unwrap()
            .clone();
        let text = core::str::from_utf8(&persisted).unwrap();
        assert!(text.contains("default_browser=firefox\n"));
        assert!(text.contains("windows_enabled=1\n"));
        assert!(text.contains("ram_mib=4096\n"));

        // Fresh broker reloads persisted config.
        let mut fs2 = MockFs::new();
        fs2.seed_file(APP_DOMAINS_CONFIG_PATH, &persisted);
        let mut engine2 = BrokerEngine::new(fs2);
        let st2 = call(&mut engine2, ADMIN, "status", vec![], 1);
        assert_eq!(
            st2.payload.get("default_browser").and_then(Value::as_str),
            Some("firefox")
        );
        assert_eq!(st2.payload.get("windows_enabled"), Some(&Value::Bool(true)));
        assert_eq!(st2.payload.get("ram_mib"), Some(&Value::U64(4096)));

        let bad = call(
            &mut engine2,
            ADMIN,
            "set_config",
            vec![ks("default_browser", "chrome")],
            2,
        );
        assert_eq!(bad.status, Err(RBusError::Invalid));

        // Corrupt UTF-8 falls back cleanly to defaults.
        let mut fs3 = MockFs::new();
        fs3.seed_file(APP_DOMAINS_CONFIG_PATH, &[0xFF, 0xFE, 0xFD]);
        let mut engine3 = BrokerEngine::new(fs3);
        let st3 = call(&mut engine3, ADMIN, "status", vec![], 1);
        assert_eq!(
            st3.payload.get("default_browser").and_then(Value::as_str),
            Some("auto")
        );
        assert_eq!(st3.payload.get("ram_mib"), Some(&Value::U64(1024)));
    }

    #[test]
    fn apps_launch_returns_not_found_when_linux_app_domain_absent() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let resp = call(
            &mut engine,
            ADMIN,
            "launch",
            vec![
                ks("app_id", "firefox"),
                ks("url", "https://rusticos.dev"),
                ks("domain", "linux"),
            ],
            1,
        );
        assert_eq!(resp.status, Err(RBusError::NotFound));
        assert_eq!(
            resp.payload.get("error").and_then(Value::as_str),
            Some("linux_app_domain_not_installed")
        );
        assert!(engine.app_domain.pending.is_empty());
    }

    #[test]
    fn apps_launch_validation_injection_rejection_and_queue_cap() {
        let mut fs = MockFs::new();
        fs.seed_file("/var/pkg/app-domain/bzImage", b"kernel");
        let mut engine = BrokerEngine::new(fs);
        let long_id = "a".repeat(65);
        for bad_id in ["../etc/passwd", "firefox;id", "app space", "a/b", &long_id] {
            let r = call(&mut engine, ADMIN, "launch", vec![ks("app_id", bad_id)], 1);
            assert_eq!(r.status, Err(RBusError::Invalid), "reject id `{bad_id}`");
        }
        for bad_url in [
            "javascript:alert(1)",
            "file:///etc/shadow",
            "/etc/passwd",
            "/home/joe/../../etc/shadow",
            "https://example.com/\nevil",
        ] {
            let r = call(
                &mut engine,
                ADMIN,
                "launch",
                vec![ks("app_id", "firefox"), ks("url", bad_url)],
                2,
            );
            assert_eq!(r.status, Err(RBusError::Invalid), "reject url `{bad_url}`");
        }
        for bad_args in ["--url foo;rm -rf /", "$(whoami)", "a | b", "a `id`"] {
            let r = call(
                &mut engine,
                ADMIN,
                "launch",
                vec![ks("app_id", "firefox"), ks("args", bad_args)],
                3,
            );
            assert_eq!(
                r.status,
                Err(RBusError::Invalid),
                "reject args `{bad_args}`"
            );
        }
        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "launch",
                vec![ks("app_id", "ff"), ks("domain", "bsd")],
                4
            )
            .status,
            Err(RBusError::Invalid)
        );

        for i in 1..=MAX_PENDING_COMMANDS {
            let url = match i % 4 {
                0 => "https://rusticos.dev/docs?a=1&b=2",
                1 => "http://localhost:8080/",
                2 => "about:blank",
                _ => "/home/joe/notes.html",
            };
            let dom = if i == 16 { "windows" } else { "linux" };
            let r = call(
                &mut engine,
                ADMIN,
                "launch",
                vec![
                    ks("app_id", &format!("app-{i}")),
                    ks("url", url),
                    ks("args", "--new-window"),
                    ks("domain", dom),
                ],
                10 + i as u64,
            );
            assert_eq!(r.status, Ok(()));
            assert_eq!(r.payload.get("queued"), Some(&Value::Bool(true)));
            assert_eq!(r.payload.get("request_id"), Some(&Value::U64(i as u64)));
        }
        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "launch",
                vec![ks("app_id", "overflow")],
                30
            )
            .status,
            Err(RBusError::Full)
        );
    }

    #[test]
    fn apps_set_state_list_stop_and_command_queue_drain() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let apps_tsv = "firefox\tMozilla Firefox\t/usr/bin/firefox\tlinux\tfirefox\tNetwork;\n\
                        notepad\tNotepad\tC:\\notepad.exe\twindows\tnotepad\tUtility;\n";
        let procs_tsv =
            "105\tfirefox\tlinux\trunning\n210\tnotepad\twindows\trunning\n300\told\texited\t0\n";

        let push = call(
            &mut engine,
            ADMIN,
            "set_state",
            vec![
                kb("linux_running", true),
                kb("windows_running", true),
                ku("vm_pid", 77),
                ks("distro", "alpine"),
                ks("kernel_ver", "6.12.24-app"),
                kb("wayland_ready", true),
                kb("firefox_available", true),
                kb("wine_available", true),
                kb("home_mounted", true),
                kb("bundle_present", true),
                ks("apps_tsv", apps_tsv),
                ks("procs_tsv", procs_tsv),
            ],
            1,
        );
        assert_eq!(push.status, Ok(()));
        assert_eq!(push.payload.get("installed_count"), Some(&Value::U64(2)));
        assert_eq!(push.payload.get("running_count"), Some(&Value::U64(2)));

        let st = call(&mut engine, ADMIN, "status", vec![], 2);
        assert_eq!(
            st.payload.get("effective_browser").and_then(Value::as_str),
            Some("firefox")
        );
        assert_eq!(st.payload.get("vm_pid"), Some(&Value::U64(77)));

        let _ = call(
            &mut engine,
            ADMIN,
            "set_config",
            vec![ks("default_browser", "browser-tab")],
            3,
        );
        let st_bt = call(&mut engine, ADMIN, "status", vec![], 4);
        assert_eq!(
            st_bt
                .payload
                .get("effective_browser")
                .and_then(Value::as_str),
            Some("browser-tab")
        );

        let list_all = call(&mut engine, ADMIN, "list", vec![], 5);
        assert_eq!(list_all.payload.get("count"), Some(&Value::U64(2)));
        let list_win = call(&mut engine, ADMIN, "list", vec![ks("domain", "windows")], 6);
        assert_eq!(list_win.payload.get("count"), Some(&Value::U64(1)));
        assert!(
            list_win
                .payload
                .get("apps")
                .and_then(Value::as_str)
                .unwrap()
                .contains("notepad\t")
        );
        assert_eq!(
            list_win.payload.get("procs").and_then(Value::as_str),
            Some("210\tnotepad\twindows\trunning\n")
        );

        // Stop rejects PID 1, untracked PID 999, and exited PID 300.
        assert_eq!(
            call(&mut engine, ADMIN, "stop", vec![ku("pid", 1)], 7).status,
            Err(RBusError::Invalid)
        );
        assert_eq!(
            call(&mut engine, ADMIN, "stop", vec![ku("pid", 999)], 8).status,
            Err(RBusError::NotFound)
        );
        assert_eq!(
            call(&mut engine, ADMIN, "stop", vec![ku("pid", 300)], 9).status,
            Err(RBusError::NotFound)
        );

        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "launch",
                vec![ks("app_id", "firefox"), ks("url", "https://rusticos.dev")],
                10
            )
            .status,
            Ok(())
        );
        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "stop",
                vec![ku("pid", 105), kb("force", true)],
                11
            )
            .status,
            Ok(())
        );
        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "clipboard",
                vec![ks("text", "copied text")],
                12
            )
            .status,
            Ok(())
        );

        let drain1 = call(&mut engine, ADMIN, "set_state", vec![], 13);
        assert_eq!(drain1.payload.get("pending_count"), Some(&Value::U64(3)));
        let Some(Value::List(cmds)) = drain1.payload.get("pending_commands") else {
            panic!("expected pending_commands list");
        };
        assert_eq!(cmds.len(), 3);
        assert_eq!(cmds[0].get("kind").and_then(Value::as_str), Some("launch"));
        assert_eq!(cmds[1].get("kind").and_then(Value::as_str), Some("stop"));
        assert_eq!(cmds[1].get("force"), Some(&Value::Bool(true)));
        assert_eq!(
            cmds[2].get("kind").and_then(Value::as_str),
            Some("clipboard")
        );
        assert_eq!(
            cmds[2].get("text").and_then(Value::as_str),
            Some("copied text")
        );

        let drain2 = call(&mut engine, ADMIN, "set_state", vec![], 14);
        assert_eq!(drain2.payload.get("pending_count"), Some(&Value::U64(0)));
    }

    #[test]
    fn apps_clipboard_bounded_64kib_and_coalescing() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let ok_max = call(
            &mut engine,
            ADMIN,
            "clipboard",
            vec![ks("text", &"x".repeat(MAX_CLIPBOARD_BYTES))],
            1,
        );
        assert_eq!(ok_max.status, Ok(()));
        assert_eq!(
            ok_max.payload.get("bytes"),
            Some(&Value::U64(MAX_CLIPBOARD_BYTES as u64))
        );

        let too_big = call(
            &mut engine,
            ADMIN,
            "clipboard",
            vec![ks("text", &"x".repeat(MAX_CLIPBOARD_BYTES + 1))],
            2,
        );
        assert_eq!(too_big.status, Err(RBusError::Invalid));

        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "clipboard",
                vec![ks("text", "latest")],
                3
            )
            .status,
            Ok(())
        );
        assert_eq!(
            call(
                &mut engine,
                ADMIN,
                "clipboard",
                vec![ks("text", "hi"), ks("direction", "sideways")],
                4
            )
            .status,
            Err(RBusError::Invalid)
        );
        let drained = call(&mut engine, ADMIN, "set_state", vec![], 5);
        assert_eq!(drained.payload.get("pending_count"), Some(&Value::U64(1)));
        assert_eq!(
            drained
                .payload
                .get("clipboard_text")
                .and_then(Value::as_str),
            Some("latest")
        );
    }

    #[test]
    fn apps_rbac_enforces_read_write_and_admin_boundaries() {
        let mut fs = MockFs::new();
        fs.seed_file("/var/pkg/app-domain/bzImage", b"kernel");
        let mut engine = BrokerEngine::new(fs);
        grant_apps(&mut engine, READER.subject, ActionMask::READ, 1);
        grant_apps(
            &mut engine,
            WRITER.subject,
            ActionMask::READ | ActionMask::WRITE,
            2,
        );
        grant_apps(
            &mut engine,
            DELEGATED_ADMIN.subject,
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
            3,
        );

        let st = |eng: &mut BrokerEngine<MockFs>, c, a, args, t| call(eng, c, a, args, t).status;
        let ff = || vec![ks("app_id", "firefox")];
        assert_eq!(
            st(&mut engine, UNGRANTED, "status", vec![], 4),
            Err(RBusError::Denied)
        );
        assert_eq!(st(&mut engine, READER, "status", vec![], 5), Ok(()));
        assert_eq!(st(&mut engine, READER, "list", vec![], 6), Ok(()));
        assert_eq!(
            st(&mut engine, READER, "launch", ff(), 7),
            Err(RBusError::Denied)
        );
        assert_eq!(
            st(&mut engine, READER, "clipboard", vec![ks("text", "hi")], 8),
            Err(RBusError::Denied)
        );
        assert_eq!(
            st(&mut engine, READER, "set_config", vec![], 9),
            Err(RBusError::Denied)
        );
        assert_eq!(
            st(&mut engine, READER, "set_state", vec![], 10),
            Err(RBusError::Denied)
        );
        assert_eq!(st(&mut engine, WRITER, "launch", ff(), 11), Ok(()));
        assert_eq!(
            st(
                &mut engine,
                WRITER,
                "clipboard",
                vec![ks("text", "hello")],
                12
            ),
            Ok(())
        );
        assert_eq!(
            st(&mut engine, WRITER, "set_config", vec![], 13),
            Err(RBusError::Denied)
        );
        assert_eq!(
            st(&mut engine, WRITER, "set_state", vec![], 14),
            Err(RBusError::Denied)
        );
        assert_eq!(
            st(
                &mut engine,
                DELEGATED_ADMIN,
                "set_config",
                vec![ku("ram_mib", 2048)],
                15
            ),
            Ok(())
        );
        assert_eq!(
            st(&mut engine, DELEGATED_ADMIN, "set_state", vec![], 16),
            Ok(())
        );
    }
}
