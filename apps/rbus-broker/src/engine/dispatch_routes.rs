// SPDX-License-Identifier: Apache-2.0
//! First-party `RBus` service call dispatch table, backend attachment helpers,
//! and idle-poll audit suppression rules.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use rustic_net::HttpMethod;
use rustic_rbus::{
    AuditOutcome, CallRequest, CallResponse, RBusError, ResourceScope, SubjectId, Value,
};
use rustic_sdk::vfs::{DiffKind, FileKind};

use crate::audio_client::AudioBackend;
#[cfg(feature = "llm-bridge")]
use crate::llm_client::LlmBackend;
use crate::net_client::NetBackend;
use crate::ui_client::UiBackend;

use super::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, IdempotencyEntry,
    MAX_IDEMPOTENCY_ENTRIES,
};

impl<F: BrokerFs> BrokerEngine<F> {
    /// Attaches (or replaces) the isolated Ring-3 `virtio-vsock` local LLM bridge backend.
    #[cfg(feature = "llm-bridge")]
    pub fn attach_llm(&mut self, backend: Box<dyn LlmBackend>) {
        self.llm = Some(backend);
    }

    /// Records an administrative `broker.attach_llm` attempt in the audit log.
    #[cfg(feature = "llm-bridge")]
    pub fn record_llm_attach(
        &mut self,
        caller: CallerContext,
        outcome: AuditOutcome,
        detail: &str,
        tick: u64,
    ) -> u64 {
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "attach_llm",
            "service:llm",
            outcome,
            detail,
        )
    }

    /// Attaches (or replaces) the isolated Ring-3 `net-srv` backend.
    pub fn attach_net(&mut self, backend: Box<dyn NetBackend>) {
        self.net = Some(backend);
        self.net_info_backoff.record_success();
        self.cached_net_info = None;
    }

    /// Attaches (or replaces) the isolated Ring-3 `compositor` backend.
    pub fn attach_ui(&mut self, backend: Box<dyn UiBackend>) {
        self.ui = Some(backend);
    }

    /// Attaches (or replaces) the isolated Ring-3 `virtio-snd-drv` backend.
    pub fn attach_audio(&mut self, backend: Box<dyn AudioBackend>) {
        self.audio = Some(backend);
    }

    /// Records an administrative `broker.attach_net` attempt in the audit log.
    pub fn record_net_attach(
        &mut self,
        caller: CallerContext,
        outcome: AuditOutcome,
        detail: &str,
        tick: u64,
    ) -> u64 {
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "attach_net",
            "service:net",
            outcome,
            detail,
        )
    }

    /// Records an administrative `broker.attach_ui` attempt in the audit log.
    pub fn record_ui_attach(
        &mut self,
        caller: CallerContext,
        outcome: AuditOutcome,
        detail: &str,
        tick: u64,
    ) -> u64 {
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "attach_ui",
            "service:ui",
            outcome,
            detail,
        )
    }

    /// Records an administrative `broker.attach_audio` attempt in the audit log.
    pub fn record_audio_attach(
        &mut self,
        caller: CallerContext,
        outcome: AuditOutcome,
        detail: &str,
        tick: u64,
    ) -> u64 {
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "attach_audio",
            "service:audio",
            outcome,
            detail,
        )
    }

    /// Dispatches an authorized first-party static service call to its concrete handler.
    pub(crate) fn dispatch_call_action(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        raw_path: &str,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        match (req.service.as_str(), req.action.as_str()) {
            ("vfs", "read") => self.exec_vfs_read(caller, raw_path, req),
            ("vfs", "write") => self.exec_vfs_write(caller, raw_path, req, tick),
            ("vfs", "list") => self.exec_vfs_list(caller, raw_path, req),
            ("vfs", "stat") => self.exec_vfs_stat(caller, raw_path, req),
            ("vfs", "mkdir") => self.exec_vfs_mkdir(caller, raw_path, req, tick),
            ("vfs", "unlink") => self.exec_vfs_unlink(caller, raw_path, req, tick),
            ("vfs", "rmdir") => self.exec_vfs_rmdir(caller, raw_path, req, tick),
            ("vfs", "rename") => self.exec_vfs_rename(caller, raw_path, req, tick),
            ("vfs", "vault_unlock") => self.exec_vfs_vault_unlock(req),
            ("vfs", "vault_lock") => self.exec_vfs_vault_lock(),
            ("vfs", "vault_status") => self.exec_vfs_vault_status(),
            ("vfs", "tar_create") => self.exec_vfs_tar_create(caller, raw_path, req, tick),
            ("vfs", "tar_extract") => self.exec_vfs_tar_extract(caller, raw_path, req, tick),
            ("vfs", "tar_list") => self.exec_vfs_tar_list(caller, raw_path, req),
            ("snap", "create") => self.exec_snap_create(raw_path, req),
            ("snap", "list") => self.exec_snap_list(raw_path),
            ("snap", "diff") => self.exec_snap_diff(raw_path, req),
            ("snap", "rollback") => self.exec_snap_rollback(caller, raw_path, req, tick),
            ("snap", "delete") => self.exec_snap_delete(raw_path, req),
            ("audit", "tail") => self.exec_audit_tail(req),
            ("audit", "grants") => self.exec_audit_grants(caller),
            ("audit", "revoke_pid") => self.exec_audit_revoke_pid(caller, req, tick),
            ("audit", "verify") => self.exec_audit_verify(),
            ("pkg", "install") => self.exec_pkg_install(req, tick),
            ("pkg", "rollback") => self.exec_pkg_rollback(caller, req, tick),
            ("pkg", "list") => self.exec_pkg_list(),
            ("pkg", "repo_list") => self.exec_pkg_repo_list(caller, req, tick),
            ("pkg", "fetch") => self.exec_pkg_fetch(caller, req, tick),
            ("pkg", "slots") => self.exec_pkg_slots(),
            ("pkg", "upgrade") => self.exec_pkg_upgrade(req, tick),
            ("pkg", "health_confirm") => self.exec_pkg_health_confirm(),
            ("pkg", "slot_rollback") => self.exec_pkg_slot_rollback(),
            ("pkg", "check_update") => self.exec_pkg_check_update(caller, req, tick),
            ("pkg", "sys_upgrade") => self.exec_pkg_sys_upgrade(caller, req, tick),
            ("pkg", "ota_start") => self.exec_pkg_ota_start(caller, req, tick),
            ("pkg", "ota_poll") => self.exec_pkg_ota_poll(tick),
            ("pkg", "ota_cancel") => self.exec_pkg_ota_cancel(),
            ("pkg", "remove") => self.exec_pkg_remove(req),
            ("pkg", "inspect") => self.exec_pkg_inspect(req),
            ("pkg", "upgrade_diff") => self.exec_pkg_upgrade_diff(req),
            ("net", "info") => self.exec_net_info(),
            ("net", "load_trust") => self.exec_net_load_trust(req),
            ("net", "allow_egress") => self.exec_net_allow_egress(req),
            ("net", "remove_egress") => self.exec_net_remove_egress(req),
            ("net", "clear_egress") => self.exec_net_clear_egress(),
            ("net", "list_egress") => self.exec_net_list_egress(),
            ("net", "set_profile") => self.exec_net_set_profile(req),
            ("net", "set_static") => self.exec_net_set_static(req),
            ("net", "dhcp") => self.exec_net_dhcp(),
            ("net", "dhcp_start") => self.exec_net_dhcp_start(req),
            ("net", "dhcp_poll") => self.exec_net_dhcp_poll(),
            ("net", "dns") => self.exec_net_dns(caller, req, tick),
            ("net", "https_get") => self.exec_net_https(caller, HttpMethod::Get, req, tick),
            ("net", "https_post") => self.exec_net_https(caller, HttpMethod::Post, req, tick),
            ("net", "ntp") => self.exec_net_ntp(caller, req, tick),
            ("net", "dns_aaaa") => self.exec_net_dns_aaaa(caller, req, tick),
            ("net", "ws_send") => self.exec_net_ws_send(caller, req, tick),
            ("net", "ping") => self.exec_net_ping(caller, req, tick),
            ("net", "ping6") => self.exec_net_ping6(caller, req, tick),
            ("net", "https6") => self.exec_net_https6(caller, req, tick),
            ("net", "set_app_policy") => self.exec_net_set_app_policy(caller, req, tick),
            ("net", "list_app_policies") => self.exec_net_list_app_policies(),
            ("net", "set_doh") => self.exec_net_set_doh(req),
            ("net", "stats") => self.exec_net_stats(),
            ("net", "https_stream_start") => self.exec_net_https_stream_start(caller, req, tick),
            ("net", "https_stream_poll") => self.exec_net_https_stream_poll(caller, req),
            ("net", "wifi_status") => self.exec_net_wifi_status(),
            ("net", "wifi_scan") => self.exec_net_wifi_scan(req),
            ("net", "wifi_scan_start") => self.exec_net_wifi_scan_start(),
            ("net", "wifi_scan_poll") => self.exec_net_wifi_scan_poll(),
            ("net", "wifi_connect") => self.exec_net_wifi_connect(req),
            ("net", "wifi_connect_start") => self.exec_net_wifi_connect_start(req),
            ("net", "wifi_connect_poll") => self.exec_net_wifi_connect_poll(),
            ("net", "wifi_connect_cancel") => self.exec_net_wifi_connect_cancel(),
            ("net", "wifi_disconnect") => self.exec_net_wifi_disconnect(),
            ("net", "wifi_restart") => self.exec_net_wifi_restart(),
            ("net", "set_wifi_domain") => self.exec_net_set_wifi_domain(req),
            ("net", "bt_status") => self.exec_net_bt_status(),
            ("net", "bt_scan") => self.exec_net_bt_scan(req),
            ("net", "bt_scan_start") => self.exec_net_bt_scan_start(),
            ("net", "bt_scan_poll") => self.exec_net_bt_scan_poll(),
            ("net", "bt_pair") => self.exec_net_bt_pair(req),
            ("net", "bt_disconnect") => self.exec_net_bt_disconnect(req),
            ("net", "set_bt_domain") => self.exec_net_set_bt_domain(req),
            ("net", "tcp_listen" | "tcp_unlisten" | "tcp_accept" | "tcp_io" | "tcp_close") => {
                self.exec_net_tcp_server(caller, req)
            }
            ("net", "isolate") => self.exec_net_isolate(caller, req, tick),
            ("net", "isolate_restore") => self.exec_net_isolate_restore(caller, tick),
            ("net", "isolate_status") => self.exec_net_isolate_status(tick),
            ("ssh", _) => self.exec_ssh_action(caller, req),
            ("ui", "info") => self.exec_ui_info(),
            ("ui", "windows") => self.exec_ui_windows(),
            ("ui", "open") => self.exec_ui_open(caller, req),
            ("ui", "activate") => self.exec_ui_activate(req),
            ("ui", "close") => self.exec_ui_close(caller, req),
            ("ui", "set_scene") => self.exec_ui_set_scene(caller, req),
            ("ui", "tree") => self.exec_ui_tree(req),
            ("ui", "action") => self.exec_ui_action(caller, req),
            ("ui", "poll_event") => self.exec_ui_poll_event(caller, req),
            ("ui", "capture") => self.exec_ui_capture(caller, req),
            ("ui", "cursor") => self.exec_ui_cursor(),
            ("ui", "resize") => self.exec_ui_resize(req),
            ("ui", "poll_launch") => self.exec_ui_poll_launch(caller),
            ("ui", "clipboard_set") => self.exec_ui_clipboard_set(req),
            ("ui", "clipboard_get") => self.exec_ui_clipboard_get(),
            ("ui", "present_surface") => self.exec_ui_present_surface(caller, req),
            ("ui", "present_surface_rect") => self.exec_ui_present_surface_rect(caller, req),
            ("ui", "keymap") => self.exec_ui_keymap(req),
            ("ui", "theme") => self.exec_ui_theme(req),
            ("ui", "notify") => self.exec_ui_notify(caller, req),
            ("ui", "status_bar") => self.exec_ui_status_bar(req),
            ("ui", "screenshot") => self.exec_ui_screenshot(req),
            ("ui", "set_display_mode") => self.exec_ui_set_display_mode(req),
            ("ui", "a11y_status") => self.exec_ui_a11y_status(),
            ("ui", "a11y_config") => self.exec_ui_a11y_config(req),
            ("ui", "a11y_log") => self.exec_ui_a11y_log(req),
            ("ui", "focus_next") => self.exec_ui_focus_next(req),
            ("ui", "monitors") => self.exec_ui_monitors(req),
            ("ui", "set_scale") => self.exec_ui_set_scale(req),
            ("ui", "experience_profile") => self.exec_ui_experience_profile(req),
            ("ui", "shortcut_translate") => self.exec_ui_shortcut_translate(req),
            ("ui", "shell_config") => self.exec_ui_shell_config(),
            ("ui", "set_shell_config") => self.exec_ui_set_shell_config(req),
            ("ui", "set_telemetry") => self.exec_ui_set_telemetry(req),
            ("ui", "shell_overlay") => self.exec_ui_shell_overlay(req),
            ("ui", "tiling") => self.exec_ui_tiling(req),
            ("ui", "perf") => self.exec_ui_perf(),
            ("ui", "trusted_prompt_show") => self.exec_ui_trusted_prompt_show(caller, req),
            ("ui", "trusted_prompt_poll") => self.exec_ui_trusted_prompt_poll(caller),
            ("ui", "trusted_prompt_dismiss") => self.exec_ui_trusted_prompt_dismiss(caller, req),
            ("keyring", "set") => self.exec_keyring_set(caller, req),
            ("keyring", "get") => self.exec_keyring_get(caller, req),
            ("keyring", "list") => self.exec_keyring_list(req),
            ("keyring", "delete") => self.exec_keyring_delete(caller, req),
            ("session", "status") => self.exec_session_status(),
            ("session", "lock") => self.exec_session_lock(),
            ("session", "unlock") => self.exec_session_unlock(req),
            ("session", "login") => self.exec_session_login(req),
            ("session", "logout") => self.exec_session_logout(),
            ("session", "set_password") => self.exec_session_set_password(req, tick),
            ("session", "users") => self.exec_session_users(),
            ("session", "create_user") => self.exec_session_create_user(req, tick),
            ("session", "delete_user") => self.exec_session_delete_user(req),
            ("session", "verify_admin") => self.exec_session_verify_admin(req),
            ("session", "verify_user") => self.exec_session_verify_user(req),
            ("session", "get_profile") => self.exec_session_get_profile(),
            ("session", "set_profile") => self.exec_session_set_profile(req),
            ("sys", "hw_info") => self.exec_sys_hw_info(),
            ("sys", "edition") => self.exec_sys_edition(),
            ("sys", "install_start") => self.exec_sys_install_start(req),
            ("sys", "install_status") => self.exec_sys_install_status(),
            ("sys", "power") => self.exec_sys_power(req),
            ("sys", "set_hw") => self.exec_sys_set_hw(caller, req),
            ("sys", "poll_control") => self.exec_sys_poll_control(caller),
            ("sys", "set_progress") => self.exec_sys_set_progress(caller, req),
            ("sys", "open_file") => self.exec_sys_open_file(caller, req),
            ("sys", "launch_app") => self.exec_sys_launch_app(req),
            ("sys", "set_timezone") => self.exec_sys_set_timezone(req),
            ("sys", "eject_usb") => self.exec_sys_eject_usb(),
            ("sys", "set_usb_status") => self.exec_sys_set_usb_status(caller, req),
            ("sys", "telemetry") => self.exec_sys_telemetry(),
            ("sys", "set_telemetry") => self.exec_sys_set_telemetry(caller, req),
            ("sys", "kill_app") => self.exec_sys_kill_app(req),
            ("sys", "restart_driver") => self.exec_sys_restart_driver(req),
            ("sys", "power_info") => self.exec_sys_power_info(),
            ("sys", "set_power_info") => self.exec_sys_set_power_info(caller, req),
            ("sys", "power_mode") => self.exec_sys_power_mode(req),
            ("sys", "power_sleep") => self.exec_sys_power_sleep(req),
            ("sys", "backlight") => self.exec_sys_backlight(req),
            ("sys", "tpm_info") => self.exec_sys_tpm_info(),
            ("sys", "set_tpm_info") => self.exec_sys_set_tpm_info(caller, req),
            ("sys", "tpm_seal_check") => self.exec_sys_tpm_seal_check(req),
            ("sys", "dmesg") => self.exec_sys_dmesg(req),
            ("sys", "lspci") => self.exec_sys_lspci(),
            ("sys", "set_diag") => self.exec_sys_set_diag(caller, req),
            ("sys", "driver_domains") => self.exec_sys_driver_domains(),
            ("sys", "set_driver_domain_policy") => self.exec_sys_set_driver_domain_policy(req),
            ("sys", "private_mode") => self.exec_sys_private_mode(caller, req, tick),
            ("sys", "privacy_radar") => self.exec_sys_privacy_radar(caller, req, tick),
            ("sys", "inspect_target") => self.exec_sys_inspect_target(caller, req, tick),
            ("sys", "supervision_status") => self.exec_sys_supervision_status(req),
            ("sys", "supervision_report_fault") => {
                self.exec_sys_supervision_report_fault(req, tick)
            }
            ("sys", "live_evolution_plan") => self.exec_sys_live_evolution_plan(req, tick),
            ("sys", "repair_diagnose") => self.exec_sys_repair_diagnose(req, tick),
            ("sys", "rescue_inspect") => self.exec_sys_rescue_inspect(req),
            ("sys", "resource_status") => self.exec_sys_resource_status(),
            ("sys", "resource_profile_set") => self.exec_sys_resource_profile_set(req, tick),
            ("sys", "resource_pressure_eval") => self.exec_sys_resource_pressure_eval(req),
            ("sys", "resource_budget_reserve") => self.exec_sys_resource_budget_reserve(req),
            ("sys", "resource_budget_reconcile") => self.exec_sys_resource_budget_reconcile(req),
            ("sys", "fde_inventory") => self.exec_sys_fde_inventory(req),
            ("sys", "cred_vault_op") => self.exec_sys_cred_vault_op(caller, req, tick),
            ("sys", "hw_swap_rehearse") => self.exec_sys_hw_swap_rehearse(caller, req, tick),
            ("sys", "trust_commitments") => self.exec_sys_trust_commitments(req),
            ("sys", "compat_doctor_scan") => self.exec_sys_compat_doctor_scan(req),
            ("sys", "passport_preview") => self.exec_sys_passport_preview(req),
            ("sys", "trial_plan") => self.exec_sys_trial_plan(req),
            ("sys", "recipe_verify") => self.exec_sys_recipe_verify(req),
            ("sys", "exit_export_preview") => self.exec_sys_exit_export_preview(req),
            ("sys", "exit_export_run") => self.exec_sys_exit_export_run(req),
            ("sys", "rcapsule_pack") => self.exec_sys_rcapsule_pack(req),
            ("sys", "rcapsule_inspect") => self.exec_sys_rcapsule_inspect(req),
            ("sys", "record_store_op") => self.exec_sys_record_store_op(req),
            ("sys", "live_component_sync") => self.exec_sys_live_component_sync(req),
            ("sys", "morph_layout_apply") => self.exec_sys_morph_layout_apply(req),
            ("sys", "ambient_panel_status") => self.exec_sys_ambient_panel_status(req),
            ("sys", "intel_pack_inspect") => self.exec_sys_intel_pack_inspect(req),
            ("sys", "resource_exchange_lease") => self.exec_sys_resource_exchange_lease(req),
            ("sys", "translate_text") => self.exec_sys_translate_text(req),
            ("sys", "caption_session_ctrl") => self.exec_sys_caption_session_ctrl(req),
            ("sys", "runtime_resolve") => self.exec_sys_runtime_resolve(req),
            ("sys", "runtime_gc") => self.exec_sys_runtime_gc(req),
            ("sys", "digital_twin_snapshot") => self.exec_sys_digital_twin_snapshot(req),
            ("sys", "digital_twin_repro") => self.exec_sys_digital_twin_repro(req),
            ("sys", "studio_build_pkg") => self.exec_sys_studio_build_pkg(req),
            ("sys", "time_budget_op") => self.exec_sys_time_budget_op(req),
            ("sys", "parallel_eval_run") => self.exec_sys_parallel_eval_run(req),
            ("sys", "self_lab_propose") => self.exec_sys_self_lab_propose(req),
            ("audio", "info") => self.exec_audio_info(),
            ("audio", "volume") => self.exec_audio_volume(req),
            ("audio", "mute") => self.exec_audio_mute(req),
            ("audio", "channel_volume") => self.exec_audio_channel_volume(req),
            ("audio", "mixer_info") => self.exec_audio_mixer_info(),
            ("audio", "pcm_write") => self.exec_audio_pcm_write(req),
            ("audio", "mixer_flush") => self.exec_audio_mixer_flush(),
            ("audio", "tone") => self.exec_audio_tone(req),
            ("audio", "play_wav") => self.exec_audio_play_wav(caller, req, tick),
            ("audio", "mix_wav") => self.exec_audio_mix_wav(caller, req, tick),
            ("audio", "wav_info") => self.exec_audio_wav_info(caller, req, tick),
            ("audio", "capture_info") => self.exec_audio_capture_info(),
            ("audio", "capture_start") => self.exec_audio_capture_start(req),
            ("audio", "capture_read") => self.exec_audio_capture_read(req),
            ("audio", "capture_stop") => self.exec_audio_capture_stop(),
            ("pty", "open") => self.exec_pty_open(caller, req),
            ("pty", "bind_slave") => self.exec_pty_bind_slave(caller, req),
            ("pty", "spawn") => self.exec_pty_spawn(caller, req),
            ("pty", "write") => self.exec_pty_write(caller, req),
            ("pty", "read") => self.exec_pty_read(caller, req),
            ("pty", "resize") => self.exec_pty_resize(caller, req),
            ("pty", "close") => self.exec_pty_close(caller, req),
            ("pty", "info") => self.exec_pty_info(caller, req),
            ("js", "set_worker_available") => self.exec_js_set_worker_available(caller, req),
            ("js", "poll_spawn") => self.exec_js_poll_spawn(caller),
            ("js", "submit_job") => self.exec_js_submit_job(caller, req),
            ("js", "poll_result") => self.exec_js_poll_result(caller, req),
            ("js", "bind_worker") => self.exec_js_bind_worker(caller, req),
            ("js", "claim_job") => self.exec_js_claim_job(caller, req),
            ("js", "complete_job") => self.exec_js_complete_job(caller, req),
            ("approval", "list") => self.exec_approval_list(caller, tick),
            ("approval", "show") => self.exec_approval_show(caller, req, tick),
            ("approval", "approve") => self.exec_approval_approve(caller, req, tick),
            ("approval", "deny") => self.exec_approval_deny(caller, req, tick),
            ("approval", "decide") => self.exec_approval_decide_exact(caller, req, tick),
            ("approval", "execute") => self.exec_approval_execute(caller, req, tick),
            ("approval", "wait") => self.exec_approval_wait(caller, req, tick),
            ("approval", "request") => self.exec_approval_request(caller, req, tick),
            ("index", "rebuild") => self.exec_index_rebuild(raw_path),
            ("index", "search") => self.exec_index_search(raw_path, req),
            ("index", "stats") => self.exec_index_stats(),
            ("context", "snapshot") => self.exec_context_snapshot(caller, raw_path, req),
            ("context", "changes_since") => self.exec_context_changes_since(caller, raw_path, req),
            #[cfg(feature = "llm-bridge")]
            ("llm", "info") => self.exec_llm_info(),
            #[cfg(feature = "llm-bridge")]
            ("llm", "complete") => self.exec_llm_complete(req),
            #[cfg(feature = "ai-local")]
            ("ai", "info") => self.exec_ai_info(),
            #[cfg(feature = "ai-local")]
            ("ai", "infer") => self.exec_ai_infer(req),
            #[cfg(feature = "ai-local")]
            ("ai", "plan_mission") => self.exec_ai_plan_mission(req),
            ("workflow", "add_rule") => self.exec_workflow_add_rule(caller, raw_path, req),
            ("workflow", "del_rule") => self.exec_workflow_del_rule(caller, req),
            ("workflow", "list") => self.exec_workflow_list(caller),
            ("workflow", "events") => self.exec_workflow_events(caller),
            ("workflow", "run_plan") => self.exec_workflow_run_plan(caller, raw_path, req, tick),
            ("workflow", "define") => self.exec_workflow_define(caller, req, tick),
            ("workflow", "defs") => self.exec_workflow_defs(caller),
            ("workflow", "run") => self.exec_workflow_run(caller, req, tick),
            ("workflow", "runs") => self.exec_workflow_runs(caller),
            ("mission", "open" | "create") => self.exec_mission_open(caller, req, tick),
            ("mission", "status") => self.exec_mission_status(caller, req),
            ("mission", "list") => self.exec_mission_list(caller),
            ("mission", "step") => self.exec_mission_step(caller, req, tick),
            ("mission", "diff") => self.exec_mission_diff(caller, req),
            ("mission", "submit") => self.exec_mission_submit(caller, req, tick),
            ("mission", "request_changes") => self.exec_mission_request_changes(caller, req, tick),
            ("mission", "merge") => self.exec_mission_merge(caller, req, tick),
            ("mission", "refresh") => self.exec_mission_refresh(caller, req, tick),
            ("mission", "undo") => self.exec_mission_undo(caller, req, tick, false),
            ("mission", "rollback") => self.exec_mission_undo(caller, req, tick, true),
            ("mission", "discard" | "abandon") => self.exec_mission_discard(caller, req, tick),
            ("mission", "suspend") => self.exec_mission_suspend(caller, req, tick),
            ("mission", "resume") => self.exec_mission_resume(caller, req, tick),
            ("mission", "reconcile") => self.exec_mission_reconcile(caller, tick),
            ("mission", "wait") => self.exec_mission_wait(caller, req),
            ("agent", "session_open") => self.exec_agent_session_open(caller, req, tick),
            ("agent", "session_info") => self.exec_agent_session_info(caller, req, tick),
            ("agent", "session_list") => self.exec_agent_session_list(caller, tick),
            ("agent", "session_stop") => self.exec_agent_session_stop(caller, req, tick),
            ("agent", "session_confirm_run_stopped") => {
                self.exec_agent_confirm_run_stopped(caller, req, tick)
            }
            ("agent", "policy_show") => self.exec_agent_policy_show(caller),
            ("agent", "policy_reload") => self.exec_agent_policy_reload(caller),
            ("agent", "grants") => self.exec_agent_grants(caller, tick),
            ("agent", "pair_request") => self.exec_agent_pair_request(caller, req, tick),
            ("agent", "pair_poll") => self.exec_agent_pair_poll(caller, req, tick),
            ("agent", "pair_cancel") => self.exec_agent_pair_cancel(caller, req),
            ("agent", "stop_all") => self.exec_agent_stop_all(caller, req, tick),
            ("agent", "contract_create") => self.exec_agent_contract_create(caller, req, tick),
            ("agent", "contract_approve") => self.exec_agent_contract_approve(caller, req, tick),
            ("agent", "contract_preview") => self.exec_agent_contract_preview(caller, req),
            ("agent", "contract_check") => self.exec_agent_contract_check(caller, req, tick),
            ("agent", "contract_amend") => self.exec_agent_contract_amend(caller, req, tick),
            ("agent", "contract_cancel") => self.exec_agent_contract_cancel(caller, req, tick),
            ("agent", "receipt_record") => self.exec_agent_receipt_record(caller, req, tick),
            ("agent", "receipt_reconcile") => self.exec_agent_receipt_reconcile(caller, req, tick),
            ("agent", "receipt_export") => self.exec_agent_receipt_export(caller, req),
            ("agent", "preset_list") => self.exec_agent_preset_list(caller),
            ("agent", "preset_preview") => self.exec_agent_preset_preview(caller, req),
            ("agent", "preset_activate") => self.exec_agent_preset_activate(caller, req, tick),
            ("agent", "preset_evaluate") => self.exec_agent_preset_evaluate(caller, req, tick),
            ("agent", "preset_decline") => self.exec_agent_preset_decline(caller, req, tick),
            ("agent", "preset_revoke") => self.exec_agent_preset_revoke(caller, req, tick),
            ("agent", "preset_reset") => self.exec_agent_preset_reset(caller, tick),
            ("agent", "intent_create") => self.exec_agent_intent_create(caller, req, tick),
            ("agent", "intent_inspect") => self.exec_agent_intent_inspect(caller, req),
            ("agent", "intent_pause") => self.exec_agent_intent_pause(caller, req, tick),
            ("agent", "intent_resume") => self.exec_agent_intent_resume(caller, req, tick),
            ("agent", "intent_cancel") => self.exec_agent_intent_cancel(caller, req, tick),
            ("agent", "intent_handoff") => self.exec_agent_intent_handoff(caller, req, tick),
            ("agent", "intent_wait") => self.exec_agent_intent_wait(caller, req, tick),
            ("agent", "intent_event") => self.exec_agent_intent_event(caller, req, tick),
            ("agent", "intent_complete") => self.exec_agent_intent_complete(caller, req, tick),
            ("agent", "object_discover") => self.exec_agent_object_discover(caller, req, tick),
            ("agent", "object_offer_create") => {
                self.exec_agent_object_offer_create(caller, req, tick)
            }
            ("agent", "object_offer_preview") => {
                self.exec_agent_object_offer_preview(caller, req, tick)
            }
            ("agent", "object_offer_apply") => {
                self.exec_agent_object_offer_apply(caller, req, tick)
            }
            ("agent", "object_offer_revoke") => {
                self.exec_agent_object_offer_revoke(caller, req, tick)
            }
            ("agent", "decision_submit") => self.exec_agent_decision_submit(caller, req, tick),
            ("agent", "decision_list") => self.exec_agent_decision_list(caller, req, tick),
            ("agent", "decision_resolve") => self.exec_agent_decision_resolve(caller, req, tick),
            ("agent", "focus_set") => self.exec_agent_focus_set(caller, req, tick),
            ("agent", "focus_summary") => self.exec_agent_focus_summary(caller, req, tick),
            ("agent", "space_list") => self.exec_agent_space_list(caller, req, tick),
            ("agent", "space_create") => self.exec_agent_space_create(caller, req, tick),
            ("agent", "space_switch") => self.exec_agent_space_switch(caller, req, tick),
            ("agent", "space_lock") => self.exec_agent_space_lock(caller, req, tick),
            ("agent", "space_transfer") => self.exec_agent_space_transfer(caller, req, tick),
            ("agent", "space_delete") => self.exec_agent_space_delete(caller, req, tick),
            ("agent", "router_select") => self.exec_agent_router_select(caller, req, tick),
            ("agent", "connector_call") => self.exec_agent_connector_call(caller, req, tick),
            ("agent", "skill_run") => self.exec_agent_skill_run(caller, req, tick),
            ("agent", "guest_action") => self.exec_agent_guest_action(caller, req, tick),
            ("run", _) => self.exec_run_action(caller, req, tick),
            ("apps", "wine_prefixes") => self.exec_apps_wine_prefixes(),
            ("apps", "wine_reset_prefix") => self.exec_apps_wine_reset_prefix(req),
            ("apps", "mac_prefixes") => self.exec_apps_mac_prefixes(),
            ("apps", "mac_reset_prefix") => self.exec_apps_mac_reset_prefix(req),
            ("apps", "android_profiles") => self.exec_apps_android_profiles(),
            ("apps", "android_reset_prefix") => self.exec_apps_android_reset_prefix(req),
            ("apps", "ios_prefixes") => self.exec_apps_ios_prefixes(),
            ("apps", "ios_reset_prefix") => self.exec_apps_ios_reset_prefix(req),
            ("apps", _) => self.exec_app_domain_action(caller, req),
            _ => Err(ExecFailure::simple(RBusError::NotFound, "unknown_action")),
        }
    }

    pub(crate) fn lookup_idempotency(
        &self,
        subject: SubjectId,
        key: u64,
        call_hash: [u8; 32],
    ) -> Option<CallResponse> {
        let session_id = self.active_agent_session_id(subject);
        self.idempotency
            .iter()
            .rev()
            .find(|entry| {
                entry.subject == subject
                    && entry.session_id == session_id
                    && entry.key == key
                    && entry.call_hash == call_hash
            })
            .map(|entry| entry.response.clone())
    }

    pub(crate) fn store_idempotency(
        &mut self,
        subject: SubjectId,
        key: u64,
        call_hash: [u8; 32],
        response: CallResponse,
    ) {
        let session_id = self.active_agent_session_id(subject);
        if let Some(existing) = self.idempotency.iter_mut().find(|entry| {
            entry.subject == subject
                && entry.session_id == session_id
                && entry.key == key
                && entry.call_hash == call_hash
        }) {
            existing.response = response;
            return;
        }
        if self.idempotency.len() >= MAX_IDEMPOTENCY_ENTRIES {
            self.idempotency.remove(0);
        }
        self.idempotency.push(IdempotencyEntry {
            subject,
            session_id,
            key,
            call_hash,
            response,
        });
    }
}

pub(super) const fn file_kind_str(kind: FileKind) -> &'static str {
    match kind {
        FileKind::File => "file",
        FileKind::Directory => "dir",
        FileKind::Symlink => "symlink",
    }
}

pub(super) const fn diff_kind_str(kind: DiffKind) -> &'static str {
    match kind {
        DiffKind::Added => "added",
        DiffKind::Removed => "removed",
        DiffKind::Modified => "modified",
    }
}

pub(super) fn format_scope(scope: &ResourceScope) -> String {
    match scope {
        ResourceScope::Workspace(path) => path.clone(),
        ResourceScope::Service(name) => format!("service:{name}"),
        ResourceScope::Process(pid) => format!("pid:{pid}"),
        ResourceScope::Global => String::from("*"),
    }
}

/// Returns `true` when an approved, non-security high-frequency poll or render call
/// should skip audit persistence to avoid flooding `RusticFS` with CoW commits.
pub(super) fn should_skip_idle_audit(
    consumed_approval_id: Option<u64>,
    req: &CallRequest,
    payload: &Value,
) -> bool {
    consumed_approval_id.is_none()
        && match (req.service.as_str(), req.action.as_str()) {
            ("approval", "wait") | ("mission", "wait") | ("agent", "pair_poll") => {
                payload.get("resolved").and_then(Value::as_bool) != Some(true)
            }
            ("agent", "grants") => true,
            ("ui", "poll_launch") => {
                payload.get("has_launch").and_then(Value::as_bool) == Some(false)
            }
            ("ui", "trusted_prompt_poll") => {
                payload.get("has_decision").and_then(Value::as_bool) != Some(true)
            }
            ("ui", "theme") => matches!(req.arg("mode"), None | Some(Value::Null)),
            ("pty", "read") => match payload.get("data") {
                Some(Value::Bytes(b)) => b.is_empty(),
                _ => true,
            },
            ("js", "poll_spawn") => payload.get("job_id").and_then(Value::as_u64).unwrap_or(0) == 0,
            ("js", "poll_result") => payload.get("ready").and_then(Value::as_bool) != Some(true),
            ("run", "append_output") => true,
            ("run", "poll_spawn") => {
                payload.get("run_id").and_then(Value::as_u64).unwrap_or(0) == 0
            }
            ("run", "poll_kills") => match payload.get("kills") {
                Some(Value::List(items)) => items.is_empty(),
                _ => true,
            },
            ("run", "wait") => payload.get("done").and_then(Value::as_bool) != Some(true),
            ("context", "changes_since") => {
                payload.get("resync_required").and_then(Value::as_bool) == Some(false)
                    && payload.get("count").and_then(Value::as_u64) == Some(0)
            }
            ("net", "https_stream_poll") => {
                payload
                    .get("chunk")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
                    && payload.get("done").and_then(Value::as_bool) != Some(true)
            }
            ("net", "wifi_scan_poll") | ("net", "bt_scan_poll") | ("net", "dhcp_poll") => {
                payload.get("done").and_then(Value::as_bool) != Some(true)
            }
            ("net", "wifi_connect_poll") => !matches!(
                payload.get("stage").and_then(Value::as_str),
                Some("connected" | "failed")
            ),
            ("net", "tcp_accept") => {
                payload.get("conn_id").and_then(Value::as_u64).unwrap_or(0) == 0
            }
            ("ssh", "poll_control") => payload
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty(),
            ("sys", "poll_control") => {
                payload.get("has_install").and_then(Value::as_bool) == Some(false)
                    && payload
                        .get("power_action")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .is_empty()
                    && payload
                        .get("power_mode")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .is_empty()
                    && payload
                        .get("backlight_pct")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        == 0
                    && payload
                        .get("session_event")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .is_empty()
                    && payload
                        .get("open_path")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .is_empty()
                    && payload.get("eject_usb").and_then(Value::as_bool) != Some(true)
                    && payload.get("kill_pid").and_then(Value::as_u64).unwrap_or(0) == 0
                    && payload
                        .get("pty_spawn_id")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        == 0
            }
            ("approval", "list")
            | ("apps", "status" | "set_state" | "list")
            | ("net", "tcp_io")
            | ("net", "info")
            | ("net", "wifi_status")
            | ("net", "bt_status")
            | ("pkg", "ota_poll")
            | ("sys", "install_status")
            | ("sys", "telemetry")
            | ("sys", "set_telemetry")
            | ("sys", "power_info")
            | ("sys", "set_power_info")
            | ("sys", "tpm_info")
            | ("sys", "set_tpm_info")
            | ("sys", "set_diag")
            | ("ssh", "set_runtime")
            | ("ui", "set_scene")
            | ("ui", "present_surface")
            | ("ui", "present_surface_rect")
            | ("ui", "poll_event")
            | ("ui", "set_telemetry")
            | ("ui", "windows")
            | ("ui", "tree")
            | ("ui", "shell_config")
            | ("ui", "cursor")
            | ("ui", "info")
            | ("ui", "perf")
            | ("ui", "a11y_status")
            | ("ui", "status_bar")
            | ("session", "status") => true,
            _ => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::super::mock_fs::MockFs;
    use super::super::tests_core::ADMIN;
    use super::super::{AUDIT_LOG_PATH, AUDIT_LOG_ROTATED_PATH};

    fn req(service: &str, action: &str, resource: &str) -> CallRequest {
        CallRequest {
            service: String::from(service),
            action: String::from(action),
            resource: String::from(resource),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    #[test]
    fn skips_audit_for_approval_list_and_steady_state_tcp_io_but_audits_lifecycle() {
        let approval_list = req("approval", "list", "service:approval");
        let empty_list = Value::Map(vec![(String::from("entries"), Value::List(Vec::new()))]);
        assert!(should_skip_idle_audit(None, &approval_list, &empty_list));
        assert!(!should_skip_idle_audit(
            Some(42),
            &approval_list,
            &empty_list
        ));

        let tcp_io = req("net", "tcp_io", "service:net_listen");
        let active_io_payload = Value::Map(vec![
            (String::from("rx_len"), Value::U64(128)),
            (String::from("tx_accepted"), Value::U64(64)),
            (String::from("state_code"), Value::U64(0)),
        ]);
        assert!(should_skip_idle_audit(None, &tcp_io, &active_io_payload));

        let tcp_accept = req("net", "tcp_accept", "service:net_listen");
        assert!(should_skip_idle_audit(
            None,
            &tcp_accept,
            &Value::Map(vec![(String::from("conn_id"), Value::U64(0))])
        ));
        assert!(!should_skip_idle_audit(
            None,
            &tcp_accept,
            &Value::Map(vec![(String::from("conn_id"), Value::U64(7))])
        ));

        let tcp_listen = req("net", "tcp_listen", "service:net_listen");
        let tcp_close = req("net", "tcp_close", "service:net_listen");
        assert!(!should_skip_idle_audit(None, &tcp_listen, &Value::Null));
        assert!(!should_skip_idle_audit(None, &tcp_close, &Value::Null));

        // End-to-end check: `approval.list` never writes an audit entry.
        let mut engine = BrokerEngine::new(MockFs::new());
        let before = engine.audit_log().entries().len();
        let resp = engine.handle_call(ADMIN, &approval_list, 5);
        assert_eq!(resp.status, Ok(()));
        assert_eq!(resp.audit_seq, 0);
        assert_eq!(engine.audit_log().entries().len(), before);

        // `apps.{status,set_state,list}` skip idle audit persistence, while `apps.launch` is audited.
        for action in ["status", "set_state", "list"] {
            let call = req("apps", action, "service:apps");
            assert!(should_skip_idle_audit(None, &call, &Value::Null));
            assert!(!should_skip_idle_audit(Some(9), &call, &Value::Null));
        }
        assert!(!should_skip_idle_audit(
            None,
            &req("apps", "launch", "service:apps"),
            &Value::Null
        ));

        // Read-only `ui.theme` queries skip idle audit persistence unless an approval was consumed,
        // while mutating `ui.theme(mode=...)` admin calls remain audited.
        let ui_theme_read = req("ui", "theme", "service:ui");
        assert!(should_skip_idle_audit(None, &ui_theme_read, &Value::Null));
        assert!(!should_skip_idle_audit(
            Some(9),
            &ui_theme_read,
            &Value::Null
        ));
        let mut ui_theme_write = req("ui", "theme", "service:ui");
        ui_theme_write
            .args
            .push((String::from("mode"), Value::Str(String::from("light"))));
        assert!(!should_skip_idle_audit(None, &ui_theme_write, &Value::Null));

        let before_theme = engine.audit_log().entries().len();
        let theme_read_resp = engine.handle_call(ADMIN, &ui_theme_read, 6);
        assert_eq!(theme_read_resp.status, Ok(()));
        assert_eq!(theme_read_resp.audit_seq, 0);
        assert_eq!(engine.audit_log().entries().len(), before_theme);

        let theme_write_resp = engine.handle_call(ADMIN, &ui_theme_write, 7);
        assert_eq!(theme_write_resp.status, Ok(()));
        assert!(theme_write_resp.audit_seq > 0);
        assert_eq!(engine.audit_log().entries().len(), before_theme + 1);
    }

    #[test]
    fn audit_log_rotates_to_dot_1_when_exceeding_byte_cap() {
        let mut engine = BrokerEngine::new(MockFs::new());
        engine.set_audit_log_max_bytes(512);
        for tick in 1u64..=12 {
            let _ = engine.record_audit(
                tick,
                ADMIN.subject,
                None,
                "fs",
                "write",
                "/work/test.txt",
                AuditOutcome::Allowed,
                "ok",
            );
        }
        let active = engine
            .fs
            .read_file(AUDIT_LOG_PATH)
            .expect("active /var/audit.log exists");
        let rotated = engine
            .fs
            .read_file(AUDIT_LOG_ROTATED_PATH)
            .expect("rotated /var/audit.log.1 exists");
        assert!(!active.is_empty());
        assert!(!rotated.is_empty());
        assert!(active.len() <= 512);
        assert!(rotated.len() <= 512);
    }

    #[test]
    fn passive_telemetry_backs_off_after_backend_timeout_and_recovers() {
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicUsize, Ordering};

        struct FlakyTelemetryNet {
            calls: Arc<AtomicUsize>,
            fail: Arc<core::sync::atomic::AtomicBool>,
        }

        impl crate::net_client::NetBackend for FlakyTelemetryNet {
            fn info(
                &mut self,
            ) -> Result<crate::net_client::NetInfo, crate::net_client::NetCallError> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                if self.fail.load(Ordering::Relaxed) {
                    return Err(crate::net_client::NetCallError::new(
                        RBusError::Io,
                        "timeout",
                    ));
                }
                Ok(crate::net_client::NetInfo {
                    mac: [0x52, 0x54, 0x00, 0x11, 0x22, 0x33],
                    ip: [192, 168, 1, 50],
                    netmask: [255, 255, 255, 0],
                    gateway: [192, 168, 1, 1],
                    dns_server: [1, 1, 1, 1],
                    rules: 2,
                    anchors: 1,
                    dhcp_acquired: true,
                })
            }
            fn set_trust(
                &mut self,
                _: &[u8],
                _: u64,
            ) -> Result<(u64, u64), crate::net_client::NetCallError> {
                Ok((0, 0))
            }
            fn allow_egress(
                &mut self,
                _: Option<&str>,
                _: rustic_net::Protocol,
                _: u16,
                _: Option<[u8; 4]>,
            ) -> Result<u64, crate::net_client::NetCallError> {
                Ok(0)
            }
            fn clear_egress(&mut self) -> Result<(), crate::net_client::NetCallError> {
                Ok(())
            }
            fn dns_resolve(
                &mut self,
                _: &str,
                _: [u8; 4],
                _: u16,
            ) -> Result<[u8; 4], crate::net_client::NetCallError> {
                Ok([1, 1, 1, 1])
            }
            fn https_request(
                &mut self,
                _: rustic_net::HttpMethod,
                _: &str,
                _: Option<[u8; 4]>,
                _: u16,
                _: &str,
                _: &[u8],
            ) -> Result<crate::net_client::HttpsResult, crate::net_client::NetCallError>
            {
                Err(crate::net_client::NetCallError::new(
                    RBusError::Unsupported,
                    "unused",
                ))
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let fail = Arc::new(core::sync::atomic::AtomicBool::new(false));
        let mut engine = BrokerEngine::new(MockFs::new());
        engine.attach_net(alloc::boxed::Box::new(FlakyTelemetryNet {
            calls: calls.clone(),
            fail: fail.clone(),
        }));

        let net_info = req("net", "info", "service:net");
        let r1 = engine.handle_call(ADMIN, &net_info, 10);
        assert_eq!(r1.status, Ok(()));
        assert_eq!(
            r1.payload.get("ip"),
            Some(&Value::Str(String::from("192.168.1.50")))
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // Backend times out at tick 20 -> returns cached NetInfo and activates backoff until tick 220.
        fail.store(true, Ordering::Relaxed);
        let r2 = engine.handle_call(ADMIN, &net_info, 20);
        assert_eq!(r2.status, Ok(()));
        assert_eq!(
            r2.payload.get("ip"),
            Some(&Value::Str(String::from("192.168.1.50")))
        );
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // Rapid polls during backoff (ticks 25..215) do NOT touch the slow backend at all.
        for t in [25u64, 50, 100, 215] {
            let r = engine.handle_call(ADMIN, &net_info, t);
            assert_eq!(r.status, Ok(()));
        }
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // Once backoff expires at tick 220 and backend recovers, live query runs again.
        fail.store(false, Ordering::Relaxed);
        let r3 = engine.handle_call(ADMIN, &net_info, 220);
        assert_eq!(r3.status, Ok(()));
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }
}
