// SPDX-License-Identifier: Apache-2.0
//! Bounded telemetry polling cadence and failure backoff policy for `supervisor`.

use alloc::string::String;

/// Idle polling interval for `net.wifi_status` / `net.bt_status` / `net.info`
/// (100 Hz kernel ticks -> 500 ticks = 5.0 s).
pub const NET_TELEMETRY_IDLE_TICKS: u64 = 500;

/// Backoff interval applied after a `net` telemetry RPC fails or times out
/// (100 Hz kernel ticks -> 1500 ticks = 15.0 s).
pub const NET_TELEMETRY_BACKOFF_TICKS: u64 = 1_500;

/// Idle polling interval for ACPI / EC `POWER_INFO` telemetry
/// (100 Hz kernel ticks -> 1000 ticks = 10.0 s).
pub const POWER_TELEMETRY_IDLE_TICKS: u64 = 1_000;

/// Cached shell-bar network/wireless status snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetTelemetrySnapshot {
    pub net_online: bool,
    pub bt_enabled: bool,
    pub wifi_connected: bool,
    pub wifi_rssi: i8,
    pub wifi_ssid: String,
}

/// Rate limiter and backoff cache preventing `supervisor` from polling `net-srv`
/// and `rbus-broker` on every idle tick.
#[derive(Clone, Debug, Default)]
pub struct NetTelemetryCache {
    last_query_tick: u64,
    initialized: bool,
    backed_off: bool,
    snapshot: NetTelemetrySnapshot,
}

impl NetTelemetryCache {
    /// Returns `true` when the cache should perform a live `net` RPC query.
    pub fn should_query(&self, now_tick: u64, force: bool) -> bool {
        if force || !self.initialized {
            return true;
        }
        let interval = if self.backed_off {
            NET_TELEMETRY_BACKOFF_TICKS
        } else {
            NET_TELEMETRY_IDLE_TICKS
        };
        now_tick.saturating_sub(self.last_query_tick) >= interval
    }

    /// Returns the most recently cached network/wireless snapshot.
    pub fn cached(&self) -> NetTelemetrySnapshot {
        self.snapshot.clone()
    }

    /// Stores a fresh successful snapshot and clears any active timeout backoff.
    pub fn record_success(&mut self, now_tick: u64, snapshot: NetTelemetrySnapshot) {
        self.last_query_tick = now_tick;
        self.initialized = true;
        self.backed_off = false;
        self.snapshot = snapshot;
    }

    /// Marks the query as failed/timed out and engages `NET_TELEMETRY_BACKOFF_TICKS`.
    pub fn record_failure(&mut self, now_tick: u64) {
        self.last_query_tick = now_tick;
        self.initialized = true;
        self.backed_off = true;
    }

    /// Forces the next telemetry publish to refresh network status immediately
    /// (used after user toggles or driver recovery).
    pub fn invalidate(&mut self) {
        self.initialized = false;
        self.backed_off = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_net_telemetry_polls_every_500_ticks_and_force_bypasses() {
        let mut cache = NetTelemetryCache::default();
        assert!(cache.should_query(100, false));

        let snap = NetTelemetrySnapshot {
            net_online: true,
            bt_enabled: true,
            wifi_connected: true,
            wifi_rssi: -52,
            wifi_ssid: String::from("HEMMET_AJ"),
        };
        cache.record_success(100, snap.clone());
        assert_eq!(cache.cached(), snap);

        // Within 500-tick idle window: suppressed unless forced.
        assert!(!cache.should_query(100, false));
        assert!(!cache.should_query(250, false));
        assert!(!cache.should_query(599, false));
        assert!(cache.should_query(250, true));

        // At 500-tick boundary: allowed again.
        assert!(cache.should_query(600, false));

        // Explicit invalidation triggers immediate refresh on next publish.
        cache.record_success(600, snap);
        assert!(!cache.should_query(610, false));
        cache.invalidate();
        assert!(cache.should_query(610, false));
    }

    #[test]
    fn failed_net_telemetry_backs_off_to_1500_ticks_and_recovers_on_success() {
        let mut cache = NetTelemetryCache::default();
        let initial = NetTelemetrySnapshot {
            net_online: true,
            bt_enabled: false,
            wifi_connected: true,
            wifi_rssi: -61,
            wifi_ssid: String::from("LabWiFi"),
        };
        cache.record_success(1_000, initial.clone());
        cache.record_failure(1_500);

        // Retains last known snapshot and stays backed off for 1500 ticks.
        assert_eq!(cache.cached(), initial);
        assert!(!cache.should_query(2_000, false));
        assert!(!cache.should_query(2_999, false));
        assert!(cache.should_query(3_000, false));

        // Recovery returns to the normal 500-tick idle interval.
        cache.record_success(3_000, initial);
        assert!(!cache.should_query(3_499, false));
        assert!(cache.should_query(3_500, false));
    }

    #[test]
    fn power_telemetry_interval_is_ten_seconds() {
        assert_eq!(POWER_TELEMETRY_IDLE_TICKS, 1_000);
        assert_eq!(NET_TELEMETRY_IDLE_TICKS, 500);
        assert_eq!(NET_TELEMETRY_BACKOFF_TICKS, 1_500);
    }
}
