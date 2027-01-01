// SPDX-License-Identifier: Apache-2.0
//! Non-blocking, pre-login background Wi-Fi auto-connect service for `supervisor`.
//!
//! Runs right alongside `sshd` in `serve()` even while `login-gui` is active,
//! periodically inspecting `net.wifi_status` and driving `net.wifi_connect_start` /
//! `net.wifi_connect_poll` over `rbus-broker` whenever DriverVM is ready, an
//! `auto_connect=true` profile with available credentials exists, the user has not
//! manually disconnected, and no user-initiated connect job is in flight.
#![forbid(unsafe_code)]

use alloc::{string::String, vec, vec::Vec};

use rustic_sdk::rbus::{CallRequest, Value};

/// Status polling interval while waiting for `vm_running == true`, waiting for an
/// `autoconnect_ssid` to appear, or waiting for a user-initiated connect to finish
/// (100 Hz kernel ticks -> 1.5 s).
pub(super) const STATUS_WAIT_INTERVAL_TICKS: u64 = 150;

/// Polling interval for `net.wifi_connect_poll` while an auto-connect attempt is
/// active (100 Hz kernel ticks -> 250 ms).
pub(super) const CONNECT_POLL_INTERVAL_TICKS: u64 = 25;

/// Per-attempt maximum duration while `Connecting` so a stuck connect job never
/// spins forever (100 Hz kernel ticks -> 45 s).
pub(super) const CONNECT_ATTEMPT_TIMEOUT_TICKS: u64 = 4_500;

/// Relaxed status-check interval once `Connected` or `Exhausted` so transient
/// drops, manual connects, or newly unlocked profiles are detected without idle
/// IPC chatter (100 Hz kernel ticks -> 10 s).
pub(super) const CONNECTED_CHECK_INTERVAL_TICKS: u64 = 1_000;

/// Retry delay after a failed post-Wi-Fi NTP sync attempt (100 Hz kernel ticks -> 30 s).
pub(super) const NTP_RETRY_DELAY_TICKS: u64 = 3_000;

/// Maximum automatic NTP sync attempts per supervisor boot so offline LANs are never spammed.
pub(super) const MAX_NTP_ATTEMPTS: u32 = 2;

/// Maximum consecutive failed auto-connect attempts before pausing in `Exhausted`.
pub(super) const MAX_ATTEMPTS: u32 = 5;

/// Exponential backoff delays (in 100 Hz kernel ticks) applied after failed
/// attempts 1..=4 (`5s -> 10s -> 20s -> 40s`) before attempt 5 enters `Exhausted`.
pub(super) const FAILURE_BACKOFF_TICKS: [u64; 4] = [500, 1_000, 2_000, 4_000];

/// Internal lifecycle phase of the background Wi-Fi auto-connect state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WifiAutoconnectPhase {
    Waiting,
    Connecting,
    Connected,
    Backoff,
    Exhausted,
}

/// Next action emitted by [`WifiAutoconnectState`] for the RBus runner to execute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum WifiAutoconnectAction {
    None,
    QueryStatus,
    StartConnect(String),
    PollConnect,
    SyncNtp,
}

/// Parsed subset of the `net.wifi_status` `Value::Map` contract used by auto-connect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct WifiStatusSnapshot {
    pub(super) vm_running: bool,
    pub(super) dd_agent_ready: bool,
    pub(super) connected: bool,
    pub(super) autoconnect_ssid: String,
    pub(super) connect_stage: String,
    pub(super) user_disconnected: bool,
}

impl Default for WifiStatusSnapshot {
    fn default() -> Self {
        Self {
            vm_running: false,
            dd_agent_ready: true,
            connected: false,
            autoconnect_ssid: String::new(),
            connect_stage: String::new(),
            user_disconnected: false,
        }
    }
}

/// Pure, deterministic, host-testable background Wi-Fi auto-connect state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct WifiAutoconnectState {
    phase: WifiAutoconnectPhase,
    attempts: u32,
    next_poll_tick: u64,
    retry_after_tick: u64,
    connect_started_tick: u64,
    target_ssid: String,
    last_seen_ssid: String,
    has_seen_status: bool,
    ntp_synced: bool,
    ntp_attempts: u32,
    ntp_next_tick: u64,
}

impl Default for WifiAutoconnectState {
    fn default() -> Self {
        Self::new()
    }
}

impl WifiAutoconnectState {
    /// Creates a fresh auto-connect state machine ready to check `net.wifi_status`.
    pub(super) const fn new() -> Self {
        Self {
            phase: WifiAutoconnectPhase::Waiting,
            attempts: 0,
            next_poll_tick: 0,
            retry_after_tick: 0,
            connect_started_tick: 0,
            target_ssid: String::new(),
            last_seen_ssid: String::new(),
            has_seen_status: false,
            ntp_synced: false,
            ntp_attempts: 0,
            ntp_next_tick: 0,
        }
    }

    /// Returns `true` while an auto-connect attempt is actively polling `net.wifi_connect_poll`,
    /// allowing `serve()` to use a shorter `wait_ticks = 10` sleep during boot auto-connect.
    pub(super) const fn is_connecting(&self) -> bool {
        matches!(self.phase, WifiAutoconnectPhase::Connecting)
    }

    /// Returns the exponential backoff delay (in ticks) after `attempts` consecutive failures.
    pub(super) const fn backoff_ticks_for_attempts(attempts: u32) -> u64 {
        if attempts == 0 {
            return 0;
        }
        let idx = (attempts - 1) as usize;
        if idx >= FAILURE_BACKOFF_TICKS.len() {
            FAILURE_BACKOFF_TICKS[FAILURE_BACKOFF_TICKS.len() - 1]
        } else {
            FAILURE_BACKOFF_TICKS[idx]
        }
    }

    /// Decides what RBus action (if any) is due at `now_tick`.
    pub(super) fn poll_action(&mut self, now_tick: u64) -> WifiAutoconnectAction {
        match self.phase {
            WifiAutoconnectPhase::Connecting => {
                if now_tick.saturating_sub(self.connect_started_tick)
                    >= CONNECT_ATTEMPT_TIMEOUT_TICKS
                {
                    self.record_failure(now_tick);
                    return WifiAutoconnectAction::None;
                }
                if now_tick < self.next_poll_tick {
                    return WifiAutoconnectAction::None;
                }
                self.next_poll_tick = now_tick.saturating_add(CONNECT_POLL_INTERVAL_TICKS);
                WifiAutoconnectAction::PollConnect
            }
            WifiAutoconnectPhase::Connected => {
                if !self.ntp_synced
                    && self.ntp_attempts < MAX_NTP_ATTEMPTS
                    && now_tick >= self.ntp_next_tick
                {
                    // Provisional advance prevents spin loops if an RPC path skips `on_ntp_result`.
                    self.ntp_next_tick = now_tick.saturating_add(NTP_RETRY_DELAY_TICKS);
                    return WifiAutoconnectAction::SyncNtp;
                }
                if now_tick < self.next_poll_tick {
                    return WifiAutoconnectAction::None;
                }
                self.next_poll_tick = now_tick.saturating_add(STATUS_WAIT_INTERVAL_TICKS);
                WifiAutoconnectAction::QueryStatus
            }
            WifiAutoconnectPhase::Waiting
            | WifiAutoconnectPhase::Backoff
            | WifiAutoconnectPhase::Exhausted => {
                if now_tick < self.next_poll_tick {
                    return WifiAutoconnectAction::None;
                }
                // Provisional advance prevents spin loops if an RPC error path skips updating.
                self.next_poll_tick = now_tick.saturating_add(STATUS_WAIT_INTERVAL_TICKS);
                WifiAutoconnectAction::QueryStatus
            }
        }
    }

    /// Applies a fresh `net.wifi_status` snapshot and optionally emits `StartConnect(ssid)`.
    pub(super) fn on_status(
        &mut self,
        now_tick: u64,
        status: &WifiStatusSnapshot,
    ) -> WifiAutoconnectAction {
        let ssid = status.autoconnect_ssid.trim();
        let empty_to_non_empty =
            self.has_seen_status && self.last_seen_ssid.is_empty() && !ssid.is_empty();
        let different_target_ssid =
            !ssid.is_empty() && !self.target_ssid.is_empty() && self.target_ssid != ssid;

        self.has_seen_status = true;
        self.last_seen_ssid.clear();
        self.last_seen_ssid.push_str(ssid);

        // Already connected (either via auto-connect or manually by the user): clear
        // failure history and relax checks to 10s so transient drops can recover cleanly.
        if status.connected {
            self.enter_connected(now_tick);
            return WifiAutoconnectAction::None;
        }

        // Link drop after being Connected -> re-enter Waiting with fresh attempt budget.
        if self.phase == WifiAutoconnectPhase::Connected {
            self.phase = WifiAutoconnectPhase::Waiting;
            self.attempts = 0;
            self.retry_after_tick = 0;
            self.target_ssid.clear();
        }

        // Newly available credentials (e.g., `/vault` unlock migrating a legacy profile)
        // or a different target SSID immediately resets `Exhausted`/backoff.
        if empty_to_non_empty || different_target_ssid {
            self.attempts = 0;
            self.retry_after_tick = 0;
            self.target_ssid.clear();
            if matches!(
                self.phase,
                WifiAutoconnectPhase::Backoff | WifiAutoconnectPhase::Exhausted
            ) {
                self.phase = WifiAutoconnectPhase::Waiting;
            }
        }

        // Never reconnect when user manually disconnected or no eligible auto-connect SSID exists.
        if status.user_disconnected || ssid.is_empty() {
            self.phase = WifiAutoconnectPhase::Waiting;
            self.attempts = 0;
            self.retry_after_tick = 0;
            self.target_ssid.clear();
            self.next_poll_tick = now_tick.saturating_add(STATUS_WAIT_INTERVAL_TICKS);
            return WifiAutoconnectAction::None;
        }

        // Wait patiently while DriverVM or its Linux Wi-Fi agent is still coming up.
        if !status.vm_running || !status.dd_agent_ready {
            self.next_poll_tick = if self.phase == WifiAutoconnectPhase::Exhausted {
                now_tick.saturating_add(CONNECTED_CHECK_INTERVAL_TICKS)
            } else {
                now_tick.saturating_add(STATUS_WAIT_INTERVAL_TICKS)
            };
            return WifiAutoconnectAction::None;
        }

        // Never collide with an active user-initiated connection.
        if !is_connectable_stage(&status.connect_stage) {
            self.next_poll_tick = match self.phase {
                WifiAutoconnectPhase::Backoff if now_tick < self.retry_after_tick => self
                    .retry_after_tick
                    .min(now_tick.saturating_add(CONNECTED_CHECK_INTERVAL_TICKS)),
                _ => now_tick.saturating_add(STATUS_WAIT_INTERVAL_TICKS),
            };
            return WifiAutoconnectAction::None;
        }

        // Respect Exhausted pause and exponential backoff deadlines for the same SSID.
        match self.phase {
            WifiAutoconnectPhase::Exhausted => {
                self.next_poll_tick = now_tick.saturating_add(CONNECTED_CHECK_INTERVAL_TICKS);
                return WifiAutoconnectAction::None;
            }
            WifiAutoconnectPhase::Backoff if now_tick < self.retry_after_tick => {
                self.next_poll_tick = self
                    .retry_after_tick
                    .min(now_tick.saturating_add(CONNECTED_CHECK_INTERVAL_TICKS));
                return WifiAutoconnectAction::None;
            }
            _ => {}
        }

        self.phase = WifiAutoconnectPhase::Connecting;
        self.target_ssid.clear();
        self.target_ssid.push_str(ssid);
        self.connect_started_tick = now_tick;
        self.next_poll_tick = now_tick.saturating_add(CONNECT_POLL_INTERVAL_TICKS);
        WifiAutoconnectAction::StartConnect(String::from(ssid))
    }

    /// Reschedules the next status poll after a transient `net.wifi_status` RPC failure.
    pub(super) fn on_status_error(&mut self, now_tick: u64) {
        self.next_poll_tick = match self.phase {
            WifiAutoconnectPhase::Connected | WifiAutoconnectPhase::Exhausted => {
                now_tick.saturating_add(CONNECTED_CHECK_INTERVAL_TICKS)
            }
            WifiAutoconnectPhase::Backoff => {
                if now_tick < self.retry_after_tick {
                    self.retry_after_tick
                        .min(now_tick.saturating_add(CONNECTED_CHECK_INTERVAL_TICKS))
                } else {
                    now_tick.saturating_add(STATUS_WAIT_INTERVAL_TICKS)
                }
            }
            WifiAutoconnectPhase::Waiting => now_tick.saturating_add(STATUS_WAIT_INTERVAL_TICKS),
            WifiAutoconnectPhase::Connecting => {
                now_tick.saturating_add(CONNECT_POLL_INTERVAL_TICKS)
            }
        };
    }

    /// Records the immediate result of a `net.wifi_connect_start` RPC.
    pub(super) fn on_connect_start_result(&mut self, now_tick: u64, ok: bool, stage: Option<&str>) {
        if self.phase != WifiAutoconnectPhase::Connecting {
            return;
        }
        if !ok {
            self.record_failure(now_tick);
            return;
        }
        match stage.map(str::trim) {
            Some("connected") => self.enter_connected(now_tick),
            Some("failed") => self.record_failure(now_tick),
            _ => {
                self.connect_started_tick = now_tick;
                self.next_poll_tick = now_tick.saturating_add(CONNECT_POLL_INTERVAL_TICKS);
            }
        }
    }

    /// Records the result of a `net.wifi_connect_poll` RPC while `Connecting`.
    pub(super) fn on_connect_poll_result(&mut self, now_tick: u64, ok: bool, stage: Option<&str>) {
        if self.phase != WifiAutoconnectPhase::Connecting {
            return;
        }
        if !ok {
            self.record_failure(now_tick);
            return;
        }
        match stage.map(str::trim) {
            Some("connected") => self.enter_connected(now_tick),
            Some("idle") => {
                // Job was cancelled or cleared externally (e.g., user disconnect); return to
                // Waiting so the next status poll observes authoritative broker state.
                self.phase = WifiAutoconnectPhase::Waiting;
                self.next_poll_tick = now_tick.saturating_add(STATUS_WAIT_INTERVAL_TICKS);
            }
            Some("authenticating" | "obtaining_ip" | "configuring_firewall" | "loading_trust") => {
                if now_tick.saturating_sub(self.connect_started_tick)
                    >= CONNECT_ATTEMPT_TIMEOUT_TICKS
                {
                    self.record_failure(now_tick);
                } else {
                    self.next_poll_tick = now_tick.saturating_add(CONNECT_POLL_INTERVAL_TICKS);
                }
            }
            _ => self.record_failure(now_tick),
        }
    }

    /// Records the result of a post-Wi-Fi `net.ntp` synchronization attempt.
    ///
    /// On success, marks NTP synced permanently for this boot. On the first failure,
    /// schedules a single retry after [`NTP_RETRY_DELAY_TICKS`] (30 s); after
    /// [`MAX_NTP_ATTEMPTS`] failures, stops trying so offline LANs are never spammed.
    pub(super) fn on_ntp_result(&mut self, now_tick: u64, ok: bool) {
        self.ntp_attempts = self.ntp_attempts.saturating_add(1);
        if ok {
            self.ntp_synced = true;
            self.ntp_next_tick = 0;
        } else if self.ntp_attempts < MAX_NTP_ATTEMPTS {
            self.ntp_next_tick = now_tick.saturating_add(NTP_RETRY_DELAY_TICKS);
        } else {
            self.ntp_next_tick = 0;
        }
    }

    fn enter_connected(&mut self, now_tick: u64) {
        self.phase = WifiAutoconnectPhase::Connected;
        self.attempts = 0;
        self.retry_after_tick = 0;
        self.target_ssid.clear();
        self.next_poll_tick = now_tick.saturating_add(CONNECTED_CHECK_INTERVAL_TICKS);
    }

    fn record_failure(&mut self, now_tick: u64) {
        self.attempts = self.attempts.saturating_add(1);
        if self.attempts >= MAX_ATTEMPTS {
            self.phase = WifiAutoconnectPhase::Exhausted;
            self.retry_after_tick = 0;
            self.next_poll_tick = now_tick.saturating_add(CONNECTED_CHECK_INTERVAL_TICKS);
        } else {
            let delay = Self::backoff_ticks_for_attempts(self.attempts);
            self.phase = WifiAutoconnectPhase::Backoff;
            self.retry_after_tick = now_tick.saturating_add(delay);
            self.next_poll_tick = self
                .retry_after_tick
                .min(now_tick.saturating_add(CONNECTED_CHECK_INTERVAL_TICKS));
        }
    }
}

/// Returns `true` when `connect_stage` indicates no active user-initiated connection
/// is currently in progress.
///
/// `"connected"` is permitted here only because [`WifiAutoconnectState::on_status`]
/// already short-circuits when `status.connected == true`; seeing `connected == false`
/// alongside a stale `"connected"` job stage indicates a post-connection link drop.
fn is_connectable_stage(stage: &str) -> bool {
    matches!(stage.trim(), "" | "idle" | "failed" | "connected")
}

/// Parses the `net.wifi_status` `Value::Map` payload into a [`WifiStatusSnapshot`].
pub(super) fn parse_wifi_status(payload: &Value) -> WifiStatusSnapshot {
    WifiStatusSnapshot {
        vm_running: payload
            .get("vm_running")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        dd_agent_ready: payload
            .get("dd_agent_ready")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        connected: payload
            .get("connected")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        autoconnect_ssid: payload
            .get("autoconnect_ssid")
            .and_then(Value::as_str)
            .map(|s| String::from(s.trim()))
            .unwrap_or_default(),
        connect_stage: payload
            .get("connect_stage")
            .and_then(Value::as_str)
            .map(|s| String::from(s.trim()))
            .unwrap_or_else(|| String::from("idle")),
        user_disconnected: payload
            .get("user_disconnected")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    }
}

/// Builds the RBus `net.wifi_status` request.
pub(super) fn build_wifi_status_request() -> CallRequest {
    CallRequest {
        service: String::from("net"),
        action: String::from("wifi_status"),
        resource: String::from("service:net"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Builds the RBus `net.wifi_connect_start` request for a saved `auto_connect=true` SSID.
pub(super) fn build_wifi_connect_start_request(ssid: &str) -> CallRequest {
    CallRequest {
        service: String::from("net"),
        action: String::from("wifi_connect_start"),
        resource: String::from("service:net"),
        args: vec![
            (String::from("ssid"), Value::Str(String::from(ssid))),
            (String::from("auto_dhcp"), Value::Bool(true)),
            (String::from("auto_public_web"), Value::Bool(true)),
            (String::from("save_profile"), Value::Bool(false)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Builds the RBus `net.wifi_connect_poll` request.
pub(super) fn build_wifi_connect_poll_request() -> CallRequest {
    CallRequest {
        service: String::from("net"),
        action: String::from("wifi_connect_poll"),
        resource: String::from("service:net"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Builds the RBus `net.ntp` request with no explicit server arguments so
/// `rbus-broker` auto-resolves a public NTP server on Wi-Fi/LAN.
pub(super) fn build_net_ntp_request() -> CallRequest {
    CallRequest {
        service: String::from("net"),
        action: String::from("ntp"),
        resource: String::from("service:net"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use rustic_sdk::{rbus::Value, runtime};

    use super::super::RBusStack;
    use super::{
        WifiAutoconnectAction, WifiAutoconnectState, build_net_ntp_request,
        build_wifi_connect_poll_request, build_wifi_connect_start_request,
        build_wifi_status_request, parse_wifi_status,
    };

    /// Advances the background Wi-Fi auto-connect service by at most one non-blocking
    /// step per `serve()` loop iteration. Returns `true` when Wi-Fi connectivity state
    /// changed so `supervisor` can immediately invalidate `NetTelemetryCache`.
    pub fn poll_wifi_autoconnect(rbus: &mut RBusStack, state: &mut WifiAutoconnectState) -> bool {
        let now = runtime::clock();
        let prev_phase = state.phase;
        match state.poll_action(now) {
            WifiAutoconnectAction::None => false,
            WifiAutoconnectAction::QueryStatus => {
                let req = build_wifi_status_request();
                let Ok(resp) = rbus.client.call(&req) else {
                    state.on_status_error(runtime::clock());
                    return false;
                };
                if resp.status.is_err() {
                    state.on_status_error(runtime::clock());
                    return false;
                }
                let snapshot = parse_wifi_status(&resp.payload);
                if let WifiAutoconnectAction::StartConnect(ssid) =
                    state.on_status(runtime::clock(), &snapshot)
                {
                    start_connect(rbus, state, &ssid);
                }
                state.phase != prev_phase
            }
            WifiAutoconnectAction::StartConnect(ssid) => {
                start_connect(rbus, state, &ssid);
                state.phase != prev_phase
            }
            WifiAutoconnectAction::PollConnect => {
                let req = build_wifi_connect_poll_request();
                match rbus.client.call(&req) {
                    Ok(resp) if resp.status.is_ok() => {
                        let stage = resp.payload.get("stage").and_then(Value::as_str);
                        state.on_connect_poll_result(runtime::clock(), true, stage);
                    }
                    _ => {
                        state.on_connect_poll_result(runtime::clock(), false, None);
                    }
                }
                state.phase != prev_phase
            }
            WifiAutoconnectAction::SyncNtp => {
                let req = build_net_ntp_request();
                let ok = matches!(
                    rbus.client.call(&req),
                    Ok(resp)
                        if resp.status.is_ok()
                            && resp
                                .payload
                                .get("synced")
                                .and_then(Value::as_bool)
                                .unwrap_or(true)
                );
                state.on_ntp_result(runtime::clock(), ok);
                false
            }
        }
    }

    fn start_connect(rbus: &mut RBusStack, state: &mut WifiAutoconnectState, ssid: &str) {
        let req = build_wifi_connect_start_request(ssid);
        match rbus.client.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let stage = resp.payload.get("stage").and_then(Value::as_str);
                state.on_connect_start_result(runtime::clock(), true, stage);
            }
            _ => {
                state.on_connect_start_result(runtime::clock(), false, None);
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(super) use guest::poll_wifi_autoconnect;

#[cfg(test)]
mod tests {
    use super::*;

    fn status(
        vm_running: bool,
        connected: bool,
        autoconnect_ssid: &str,
        connect_stage: &str,
        user_disconnected: bool,
    ) -> WifiStatusSnapshot {
        WifiStatusSnapshot {
            vm_running,
            dd_agent_ready: true,
            connected,
            autoconnect_ssid: String::from(autoconnect_ssid),
            connect_stage: String::from(connect_stage),
            user_disconnected,
        }
    }

    #[test]
    fn waits_patiently_until_vm_running_at_150_tick_cadence() {
        let mut state = WifiAutoconnectState::default();
        assert_eq!(state.phase, WifiAutoconnectPhase::Waiting);
        assert!(!state.is_connecting());

        // Initial check runs immediately once supervisor enters serve().
        assert_eq!(state.poll_action(10), WifiAutoconnectAction::QueryStatus);
        let vm_off = status(false, false, "HomeNet", "idle", false);
        assert_eq!(state.on_status(10, &vm_off), WifiAutoconnectAction::None);
        assert_eq!(state.phase, WifiAutoconnectPhase::Waiting);
        assert!(!state.is_connecting());

        // Suppresses queries for the full 150-tick (1.5s) waiting window.
        assert_eq!(state.poll_action(10), WifiAutoconnectAction::None);
        assert_eq!(state.poll_action(159), WifiAutoconnectAction::None);
        assert_eq!(state.poll_action(160), WifiAutoconnectAction::QueryStatus);

        // Still booting DriverVM -> waits another 150 ticks.
        assert_eq!(state.on_status(160, &vm_off), WifiAutoconnectAction::None);
        assert_eq!(state.poll_action(309), WifiAutoconnectAction::None);
        assert_eq!(state.poll_action(310), WifiAutoconnectAction::QueryStatus);

        // DriverVM running before guest agent prints RUSTIC-DD:READY -> still waits calmly.
        let mut vm_booting_agent = status(true, false, "HomeNet", "idle", false);
        vm_booting_agent.dd_agent_ready = false;
        assert_eq!(
            state.on_status(310, &vm_booting_agent),
            WifiAutoconnectAction::None
        );
        assert_eq!(state.phase, WifiAutoconnectPhase::Waiting);
        assert_eq!(state.poll_action(459), WifiAutoconnectAction::None);
        assert_eq!(state.poll_action(460), WifiAutoconnectAction::QueryStatus);

        // DriverVM + Wi-Fi agent come online -> immediately emits StartConnect("HomeNet").
        let vm_on = status(true, false, "HomeNet", "idle", false);
        assert_eq!(
            state.on_status(460, &vm_on),
            WifiAutoconnectAction::StartConnect(String::from("HomeNet"))
        );
        assert_eq!(state.phase, WifiAutoconnectPhase::Connecting);
        assert!(state.is_connecting());
    }

    #[test]
    fn connects_polls_every_25_ticks_and_relaxes_to_1000_ticks_on_connected() {
        let mut state = WifiAutoconnectState::new();
        assert_eq!(state.poll_action(100), WifiAutoconnectAction::QueryStatus);
        let ready = status(true, false, "Studio5G", "idle", false);
        assert_eq!(
            state.on_status(100, &ready),
            WifiAutoconnectAction::StartConnect(String::from("Studio5G"))
        );
        state.on_connect_start_result(100, true, Some("authenticating"));
        assert!(state.is_connecting());

        // Polls strictly every 25 ticks across all intermediate stages.
        let stages = [
            "authenticating",
            "obtaining_ip",
            "configuring_firewall",
            "loading_trust",
        ];
        let mut now = 100u64;
        for stage in stages {
            assert_eq!(
                state.poll_action(now + CONNECT_POLL_INTERVAL_TICKS - 1),
                WifiAutoconnectAction::None
            );
            now += CONNECT_POLL_INTERVAL_TICKS;
            assert_eq!(state.poll_action(now), WifiAutoconnectAction::PollConnect);
            state.on_connect_poll_result(now, true, Some(stage));
            assert!(state.is_connecting());
        }

        // Final poll reports "connected" -> resets attempts, syncs NTP once, and relaxes checks to 1,000 ticks.
        now += CONNECT_POLL_INTERVAL_TICKS;
        assert_eq!(state.poll_action(now), WifiAutoconnectAction::PollConnect);
        state.on_connect_poll_result(now, true, Some("connected"));
        assert_eq!(state.phase, WifiAutoconnectPhase::Connected);
        assert_eq!(state.attempts, 0);
        assert!(!state.is_connecting());

        assert_eq!(state.poll_action(now), WifiAutoconnectAction::SyncNtp);
        state.on_ntp_result(now, true);

        assert_eq!(
            state.poll_action(now + CONNECTED_CHECK_INTERVAL_TICKS - 1),
            WifiAutoconnectAction::None
        );
        assert_eq!(
            state.poll_action(now + CONNECTED_CHECK_INTERVAL_TICKS),
            WifiAutoconnectAction::QueryStatus
        );
    }

    #[test]
    fn respects_user_disconnected_and_empty_autoconnect_ssid() {
        let mut state = WifiAutoconnectState::new();

        // Empty autoconnect_ssid -> never connects.
        assert_eq!(state.poll_action(0), WifiAutoconnectAction::QueryStatus);
        assert_eq!(
            state.on_status(0, &status(true, false, "", "idle", false)),
            WifiAutoconnectAction::None
        );
        assert_eq!(state.phase, WifiAutoconnectPhase::Waiting);
        assert!(!state.is_connecting());

        // user_disconnected == true -> never connects even if SSID were populated.
        assert_eq!(state.poll_action(150), WifiAutoconnectAction::QueryStatus);
        assert_eq!(
            state.on_status(150, &status(true, false, "HomeNet", "idle", true)),
            WifiAutoconnectAction::None
        );
        assert_eq!(state.phase, WifiAutoconnectPhase::Waiting);
        assert!(!state.is_connecting());
        assert_eq!(state.poll_action(299), WifiAutoconnectAction::None);
        assert_eq!(state.poll_action(300), WifiAutoconnectAction::QueryStatus);
    }

    #[test]
    fn never_hijacks_active_user_initiated_connect() {
        let mut state = WifiAutoconnectState::new();
        let active_stages = [
            "authenticating",
            "obtaining_ip",
            "configuring_firewall",
            "loading_trust",
        ];
        let mut now = 0u64;
        for stage in active_stages {
            assert_eq!(state.poll_action(now), WifiAutoconnectAction::QueryStatus);
            assert_eq!(
                state.on_status(now, &status(true, false, "HomeNet", stage, false)),
                WifiAutoconnectAction::None,
                "must not collide while user connect stage is {stage}"
            );
            assert_eq!(state.phase, WifiAutoconnectPhase::Waiting);
            assert_eq!(state.attempts, 0);
            assert!(!state.is_connecting());
            now += STATUS_WAIT_INTERVAL_TICKS;
        }

        // Once the user's connect finishes in "connected", state tracks Connected cleanly.
        assert_eq!(state.poll_action(now), WifiAutoconnectAction::QueryStatus);
        assert_eq!(
            state.on_status(now, &status(true, true, "HomeNet", "connected", false)),
            WifiAutoconnectAction::None
        );
        assert_eq!(state.phase, WifiAutoconnectPhase::Connected);
        assert_eq!(state.attempts, 0);
    }

    #[test]
    fn exponential_backoff_on_failures_and_stops_at_max_attempts() {
        assert_eq!(MAX_ATTEMPTS, 5);
        assert_eq!(FAILURE_BACKOFF_TICKS, [500, 1_000, 2_000, 4_000]);
        assert_eq!(WifiAutoconnectState::backoff_ticks_for_attempts(0), 0);
        assert_eq!(WifiAutoconnectState::backoff_ticks_for_attempts(1), 500);
        assert_eq!(WifiAutoconnectState::backoff_ticks_for_attempts(2), 1_000);
        assert_eq!(WifiAutoconnectState::backoff_ticks_for_attempts(3), 2_000);
        assert_eq!(WifiAutoconnectState::backoff_ticks_for_attempts(4), 4_000);
        assert_eq!(WifiAutoconnectState::backoff_ticks_for_attempts(9), 4_000);

        let mut state = WifiAutoconnectState::new();
        let ready = status(true, false, "FlakyNet", "failed", false);
        let mut now = 100u64;

        // Attempt 1 fails via poll -> 500-tick backoff.
        assert_eq!(state.poll_action(now), WifiAutoconnectAction::QueryStatus);
        assert_eq!(
            state.on_status(now, &ready),
            WifiAutoconnectAction::StartConnect(String::from("FlakyNet"))
        );
        state.on_connect_start_result(now, true, Some("authenticating"));
        now += CONNECT_POLL_INTERVAL_TICKS;
        assert_eq!(state.poll_action(now), WifiAutoconnectAction::PollConnect);
        state.on_connect_poll_result(now, true, Some("failed"));
        assert_eq!(state.phase, WifiAutoconnectPhase::Backoff);
        assert_eq!(state.attempts, 1);
        assert!(!state.is_connecting());

        // Must wait full 500 ticks before attempt 2.
        assert_eq!(state.poll_action(now + 499), WifiAutoconnectAction::None);
        now += 500;
        assert_eq!(state.poll_action(now), WifiAutoconnectAction::QueryStatus);
        assert_eq!(
            state.on_status(now, &ready),
            WifiAutoconnectAction::StartConnect(String::from("FlakyNet"))
        );

        // Attempt 2 fails via StartConnect RPC error -> 1,000-tick backoff.
        state.on_connect_start_result(now, false, None);
        assert_eq!(state.phase, WifiAutoconnectPhase::Backoff);
        assert_eq!(state.attempts, 2);
        assert_eq!(state.poll_action(now + 999), WifiAutoconnectAction::None);
        now += 1_000;
        assert_eq!(state.poll_action(now), WifiAutoconnectAction::QueryStatus);
        assert_eq!(
            state.on_status(now, &ready),
            WifiAutoconnectAction::StartConnect(String::from("FlakyNet"))
        );

        // Attempt 3 fails via immediate "failed" stage on start -> 2,000-tick backoff.
        state.on_connect_start_result(now, true, Some("failed"));
        assert_eq!(state.phase, WifiAutoconnectPhase::Backoff);
        assert_eq!(state.attempts, 3);
        let attempt3_fail = now;
        // Mid-backoff relaxed status probe at +1,000 must NOT restart early for the same SSID.
        assert_eq!(
            state.poll_action(attempt3_fail + 1_000),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            state.on_status(attempt3_fail + 1_000, &ready),
            WifiAutoconnectAction::None
        );
        assert_eq!(
            state.poll_action(attempt3_fail + 1_999),
            WifiAutoconnectAction::None
        );
        now = attempt3_fail + 2_000;
        assert_eq!(state.poll_action(now), WifiAutoconnectAction::QueryStatus);
        assert_eq!(
            state.on_status(now, &ready),
            WifiAutoconnectAction::StartConnect(String::from("FlakyNet"))
        );

        // Attempt 4 fails via poll RPC error -> 4,000-tick backoff.
        state.on_connect_start_result(now, true, Some("authenticating"));
        now += CONNECT_POLL_INTERVAL_TICKS;
        assert_eq!(state.poll_action(now), WifiAutoconnectAction::PollConnect);
        state.on_connect_poll_result(now, false, None);
        assert_eq!(state.phase, WifiAutoconnectPhase::Backoff);
        assert_eq!(state.attempts, 4);
        let attempt4_fail = now;
        for step in [1_000u64, 2_000, 3_000] {
            assert_eq!(
                state.poll_action(attempt4_fail + step),
                WifiAutoconnectAction::QueryStatus
            );
            assert_eq!(
                state.on_status(attempt4_fail + step, &ready),
                WifiAutoconnectAction::None
            );
        }
        assert_eq!(
            state.poll_action(attempt4_fail + 3_999),
            WifiAutoconnectAction::None
        );
        now = attempt4_fail + 4_000;
        assert_eq!(state.poll_action(now), WifiAutoconnectAction::QueryStatus);
        assert_eq!(
            state.on_status(now, &ready),
            WifiAutoconnectAction::StartConnect(String::from("FlakyNet"))
        );

        // Attempt 5 fails -> transitions to Exhausted and refuses further retries.
        state.on_connect_start_result(now, false, None);
        assert_eq!(state.phase, WifiAutoconnectPhase::Exhausted);
        assert_eq!(state.attempts, MAX_ATTEMPTS);
        assert!(!state.is_connecting());

        for check in 1..=3u64 {
            let t = now + check * CONNECTED_CHECK_INTERVAL_TICKS;
            assert_eq!(state.poll_action(t), WifiAutoconnectAction::QueryStatus);
            assert_eq!(state.on_status(t, &ready), WifiAutoconnectAction::None);
            assert_eq!(state.phase, WifiAutoconnectPhase::Exhausted);
        }
    }

    #[test]
    fn per_attempt_timeout_and_external_cancel_bound_connecting_state() {
        let mut state = WifiAutoconnectState::new();
        assert_eq!(state.poll_action(50), WifiAutoconnectAction::QueryStatus);
        assert_eq!(
            state.on_status(50, &status(true, false, "StuckAP", "idle", false)),
            WifiAutoconnectAction::StartConnect(String::from("StuckAP"))
        );
        state.on_connect_start_result(50, true, Some("authenticating"));

        // Still allowed 25 ticks before the 4,500-tick ceiling.
        let before_timeout = 50 + CONNECT_ATTEMPT_TIMEOUT_TICKS - CONNECT_POLL_INTERVAL_TICKS;
        assert_eq!(
            state.poll_action(before_timeout),
            WifiAutoconnectAction::PollConnect
        );
        state.on_connect_poll_result(before_timeout, true, Some("authenticating"));
        assert!(state.is_connecting());

        // At +4,500 ticks, attempt times out cleanly into Backoff.
        let at_timeout = 50 + CONNECT_ATTEMPT_TIMEOUT_TICKS;
        assert_eq!(state.poll_action(at_timeout), WifiAutoconnectAction::None);
        assert_eq!(state.phase, WifiAutoconnectPhase::Backoff);
        assert_eq!(state.attempts, 1);
        assert!(!state.is_connecting());

        // Retry later, then simulate external cancel (`stage == "idle"`) -> returns to Waiting.
        let retry_tick = at_timeout + 500;
        assert_eq!(
            state.poll_action(retry_tick),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            state.on_status(retry_tick, &status(true, false, "StuckAP", "idle", false)),
            WifiAutoconnectAction::StartConnect(String::from("StuckAP"))
        );
        state.on_connect_start_result(retry_tick, true, Some("authenticating"));
        let cancel_tick = retry_tick + CONNECT_POLL_INTERVAL_TICKS;
        assert_eq!(
            state.poll_action(cancel_tick),
            WifiAutoconnectAction::PollConnect
        );
        state.on_connect_poll_result(cancel_tick, true, Some("idle"));
        assert_eq!(state.phase, WifiAutoconnectPhase::Waiting);
        assert!(!state.is_connecting());
    }

    #[test]
    fn wakes_immediately_from_empty_wait_and_exhausted_when_newly_unlocked_ssid_appears() {
        // Case 1: Boot with locked legacy `/vault` (empty autoconnect_ssid) -> login unlocks it.
        let mut vault_state = WifiAutoconnectState::new();
        assert_eq!(
            vault_state.poll_action(0),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            vault_state.on_status(0, &status(true, false, "", "idle", false)),
            WifiAutoconnectAction::None
        );
        assert_eq!(
            vault_state.poll_action(150),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            vault_state.on_status(150, &status(true, false, "LegacyVaultWiFi", "idle", false)),
            WifiAutoconnectAction::StartConnect(String::from("LegacyVaultWiFi"))
        );
        assert!(vault_state.is_connecting());

        // Helper: drive a state machine into Exhausted for "BootWiFi".
        let make_exhausted = || {
            let mut s = WifiAutoconnectState::new();
            let boot = status(true, false, "BootWiFi", "idle", false);
            let mut t = 0u64;
            for _ in 0..MAX_ATTEMPTS {
                assert_eq!(s.poll_action(t), WifiAutoconnectAction::QueryStatus);
                assert_eq!(
                    s.on_status(t, &boot),
                    WifiAutoconnectAction::StartConnect(String::from("BootWiFi"))
                );
                s.on_connect_start_result(t, false, None);
                if s.phase == WifiAutoconnectPhase::Backoff {
                    t = s.retry_after_tick;
                }
            }
            assert_eq!(s.phase, WifiAutoconnectPhase::Exhausted);
            (s, t)
        };

        // Case 2: Different `autoconnect_ssid` appears while Exhausted -> immediate connect.
        let (mut s_diff, t) = make_exhausted();
        let next_t = t + CONNECTED_CHECK_INTERVAL_TICKS;
        assert_eq!(
            s_diff.poll_action(next_t),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            s_diff.on_status(
                next_t,
                &status(true, false, "UnlockedOfficeWiFi", "idle", false)
            ),
            WifiAutoconnectAction::StartConnect(String::from("UnlockedOfficeWiFi"))
        );
        assert_eq!(s_diff.attempts, 0);
        assert!(s_diff.is_connecting());

        // Case 3: SSID transitions empty -> non-empty after Exhausted -> immediate reset & connect.
        let (mut s_reappear, t) = make_exhausted();
        let empty_t = t + CONNECTED_CHECK_INTERVAL_TICKS;
        assert_eq!(
            s_reappear.poll_action(empty_t),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            s_reappear.on_status(empty_t, &status(true, false, "", "idle", false)),
            WifiAutoconnectAction::None
        );
        let unlock_t = empty_t + STATUS_WAIT_INTERVAL_TICKS;
        assert_eq!(
            s_reappear.poll_action(unlock_t),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            s_reappear.on_status(unlock_t, &status(true, false, "BootWiFi", "idle", false)),
            WifiAutoconnectAction::StartConnect(String::from("BootWiFi"))
        );
        assert_eq!(s_reappear.attempts, 0);
        assert!(s_reappear.is_connecting());

        // Case 4: User manually connects while Exhausted -> resets to Connected with attempts = 0.
        let (mut s_manual, t) = make_exhausted();
        let manual_t = t + CONNECTED_CHECK_INTERVAL_TICKS;
        assert_eq!(
            s_manual.poll_action(manual_t),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            s_manual.on_status(
                manual_t,
                &status(true, true, "BootWiFi", "connected", false)
            ),
            WifiAutoconnectAction::None
        );
        assert_eq!(s_manual.phase, WifiAutoconnectPhase::Connected);
        assert_eq!(s_manual.attempts, 0);
    }

    #[test]
    fn recovers_cleanly_on_link_drop_after_connected_unless_user_disconnected() {
        // Subcase A: transient link drop -> auto-reconnects even if stale stage says "connected".
        let mut state = WifiAutoconnectState::new();
        assert_eq!(state.poll_action(0), WifiAutoconnectAction::QueryStatus);
        assert_eq!(
            state.on_status(0, &status(true, false, "HomeNet", "idle", false)),
            WifiAutoconnectAction::StartConnect(String::from("HomeNet"))
        );
        state.on_connect_start_result(0, true, Some("connected"));
        assert_eq!(state.phase, WifiAutoconnectPhase::Connected);
        assert!(!state.is_connecting());
        assert_eq!(state.poll_action(0), WifiAutoconnectAction::SyncNtp);
        state.on_ntp_result(0, true);

        assert_eq!(state.poll_action(999), WifiAutoconnectAction::None);
        assert_eq!(state.poll_action(1_000), WifiAutoconnectAction::QueryStatus);
        assert_eq!(
            state.on_status(1_000, &status(true, false, "HomeNet", "connected", false)),
            WifiAutoconnectAction::StartConnect(String::from("HomeNet"))
        );
        assert_eq!(state.phase, WifiAutoconnectPhase::Connecting);
        assert_eq!(state.attempts, 0);

        // Subcase B: user explicitly disconnected -> does NOT reconnect after Connected.
        let mut manual_disc = WifiAutoconnectState::new();
        assert_eq!(
            manual_disc.poll_action(0),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            manual_disc.on_status(0, &status(true, true, "HomeNet", "connected", false)),
            WifiAutoconnectAction::None
        );
        assert_eq!(manual_disc.phase, WifiAutoconnectPhase::Connected);
        assert_eq!(manual_disc.poll_action(0), WifiAutoconnectAction::SyncNtp);
        manual_disc.on_ntp_result(0, true);

        assert_eq!(
            manual_disc.poll_action(1_000),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            manual_disc.on_status(1_000, &status(true, false, "HomeNet", "idle", true)),
            WifiAutoconnectAction::None
        );
        assert_eq!(manual_disc.phase, WifiAutoconnectPhase::Waiting);
        assert!(!manual_disc.is_connecting());
    }

    #[test]
    fn parses_wifi_status_payload_builds_contract_requests_and_handles_status_errors() {
        let payload = Value::Map(vec![
            (String::from("vm_running"), Value::Bool(true)),
            (String::from("dd_agent_ready"), Value::Bool(false)),
            (String::from("connected"), Value::Bool(false)),
            (
                String::from("autoconnect_ssid"),
                Value::Str(String::from("  RusticLab  ")),
            ),
            (
                String::from("connect_stage"),
                Value::Str(String::from("obtaining_ip")),
            ),
            (String::from("user_disconnected"), Value::Bool(false)),
        ]);
        let parsed = parse_wifi_status(&payload);
        assert_eq!(
            parsed,
            WifiStatusSnapshot {
                vm_running: true,
                dd_agent_ready: false,
                connected: false,
                autoconnect_ssid: String::from("RusticLab"),
                connect_stage: String::from("obtaining_ip"),
                user_disconnected: false,
            }
        );

        let empty_parsed = parse_wifi_status(&Value::Map(Vec::new()));
        assert_eq!(
            empty_parsed,
            WifiStatusSnapshot {
                vm_running: false,
                dd_agent_ready: true,
                connected: false,
                autoconnect_ssid: String::new(),
                connect_stage: String::from("idle"),
                user_disconnected: false,
            }
        );

        let status_req = build_wifi_status_request();
        assert_eq!(status_req.service, "net");
        assert_eq!(status_req.action, "wifi_status");
        assert_eq!(status_req.resource, "service:net");
        assert!(status_req.args.is_empty());

        let start_req = build_wifi_connect_start_request("RusticLab");
        assert_eq!(start_req.service, "net");
        assert_eq!(start_req.action, "wifi_connect_start");
        assert_eq!(start_req.resource, "service:net");
        assert_eq!(
            start_req.args,
            vec![
                (String::from("ssid"), Value::Str(String::from("RusticLab"))),
                (String::from("auto_dhcp"), Value::Bool(true)),
                (String::from("auto_public_web"), Value::Bool(true)),
                (String::from("save_profile"), Value::Bool(false)),
            ]
        );

        let poll_req = build_wifi_connect_poll_request();
        assert_eq!(poll_req.service, "net");
        assert_eq!(poll_req.action, "wifi_connect_poll");
        assert_eq!(poll_req.resource, "service:net");
        assert!(poll_req.args.is_empty());

        let ntp_req = build_net_ntp_request();
        assert_eq!(ntp_req.service, "net");
        assert_eq!(ntp_req.action, "ntp");
        assert_eq!(ntp_req.resource, "service:net");
        assert!(ntp_req.args.is_empty());

        // Transient status RPC failure reschedules cleanly without spinning.
        let mut state = WifiAutoconnectState::new();
        assert_eq!(state.poll_action(20), WifiAutoconnectAction::QueryStatus);
        state.on_status_error(20);
        assert_eq!(state.poll_action(169), WifiAutoconnectAction::None);
        assert_eq!(state.poll_action(170), WifiAutoconnectAction::QueryStatus);
    }

    #[test]
    fn post_wifi_ntp_syncs_once_retries_once_after_30s_and_stops_on_success_or_two_failures() {
        // Case 1: Immediate success after transitioning into Connected -> never fires again.
        let mut ok_state = WifiAutoconnectState::new();
        assert_eq!(
            ok_state.poll_action(100),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            ok_state.on_status(100, &status(true, true, "HomeNet", "connected", false)),
            WifiAutoconnectAction::None
        );
        assert_eq!(ok_state.phase, WifiAutoconnectPhase::Connected);
        assert_eq!(ok_state.poll_action(120), WifiAutoconnectAction::SyncNtp);
        ok_state.on_ntp_result(125, true);
        assert!(ok_state.ntp_synced);
        assert_eq!(ok_state.ntp_attempts, 1);

        // Repeated status polls and even future ticks never trigger SyncNtp again.
        assert_eq!(ok_state.poll_action(1_099), WifiAutoconnectAction::None);
        assert_eq!(
            ok_state.poll_action(1_100),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            ok_state.on_status(1_100, &status(true, true, "HomeNet", "connected", false)),
            WifiAutoconnectAction::None
        );
        assert_eq!(
            ok_state.poll_action(10_000),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            ok_state.on_status(10_000, &status(true, true, "HomeNet", "connected", false)),
            WifiAutoconnectAction::None
        );
        assert_eq!(ok_state.poll_action(10_500), WifiAutoconnectAction::None);

        // Case 2: First attempt fails -> waits 3,000 ticks (30s), retries once, succeeds and stops.
        let mut retry_ok = WifiAutoconnectState::new();
        assert_eq!(
            retry_ok.poll_action(500),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            retry_ok.on_status(500, &status(true, false, "HomeNet", "idle", false)),
            WifiAutoconnectAction::StartConnect(String::from("HomeNet"))
        );
        retry_ok.on_connect_start_result(500, true, Some("connected"));
        assert_eq!(retry_ok.poll_action(510), WifiAutoconnectAction::SyncNtp);
        retry_ok.on_ntp_result(520, false);
        assert!(!retry_ok.ntp_synced);
        assert_eq!(retry_ok.ntp_attempts, 1);

        // Status checks at +1,000 / +2,000 / +3,000 ticks run normally without triggering NTP early.
        for t in [1_500u64, 2_500, 3_500] {
            assert_eq!(retry_ok.poll_action(t), WifiAutoconnectAction::QueryStatus);
            assert_eq!(
                retry_ok.on_status(t, &status(true, true, "HomeNet", "connected", false)),
                WifiAutoconnectAction::None
            );
        }
        assert_eq!(
            retry_ok.poll_action(520 + NTP_RETRY_DELAY_TICKS - 1),
            WifiAutoconnectAction::None
        );
        assert_eq!(
            retry_ok.poll_action(520 + NTP_RETRY_DELAY_TICKS),
            WifiAutoconnectAction::SyncNtp
        );
        retry_ok.on_ntp_result(520 + NTP_RETRY_DELAY_TICKS + 5, true);
        assert!(retry_ok.ntp_synced);
        assert_eq!(retry_ok.ntp_attempts, 2);
        assert_eq!(
            retry_ok.poll_action(520 + NTP_RETRY_DELAY_TICKS + 100),
            WifiAutoconnectAction::None
        );

        // Case 3: Offline LAN -> both attempts fail -> permanently stops without spamming.
        let mut offline = WifiAutoconnectState::new();
        assert_eq!(offline.poll_action(0), WifiAutoconnectAction::QueryStatus);
        assert_eq!(
            offline.on_status(0, &status(true, true, "LanOnly", "connected", false)),
            WifiAutoconnectAction::None
        );
        assert_eq!(offline.poll_action(10), WifiAutoconnectAction::SyncNtp);
        offline.on_ntp_result(10, false);
        assert_eq!(offline.ntp_attempts, 1);

        assert_eq!(
            offline.poll_action(10 + NTP_RETRY_DELAY_TICKS - 1),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            offline.on_status(
                10 + NTP_RETRY_DELAY_TICKS - 1,
                &status(true, true, "LanOnly", "connected", false)
            ),
            WifiAutoconnectAction::None
        );
        assert_eq!(
            offline.poll_action(10 + NTP_RETRY_DELAY_TICKS),
            WifiAutoconnectAction::SyncNtp
        );
        offline.on_ntp_result(10 + NTP_RETRY_DELAY_TICKS, false);
        assert!(!offline.ntp_synced);
        assert_eq!(offline.ntp_attempts, MAX_NTP_ATTEMPTS);

        // Even 100,000 ticks later, only normal status queries occur; SyncNtp never fires again.
        assert_eq!(
            offline.poll_action(100_000),
            WifiAutoconnectAction::QueryStatus
        );
        assert_eq!(
            offline.on_status(100_000, &status(true, true, "LanOnly", "connected", false)),
            WifiAutoconnectAction::None
        );
        assert_eq!(offline.poll_action(100_500), WifiAutoconnectAction::None);
    }
}
