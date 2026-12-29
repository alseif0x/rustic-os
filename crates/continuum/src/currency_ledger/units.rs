// SPDX-License-Identifier: Apache-2.0
//! Resource currency units, accounting windows, timezone offsets, 3-way limit enforcement
//! classification, telemetry capabilities, and threshold alerts (`#301`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;

use super::CurrencyLedgerError;

/// All 11 tracked computational resource currencies (`#301`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResourceKind {
    CpuMillis,
    RamBytes,
    VramBytes,
    NetworkBytes,
    StorageBytes,
    SsdWriteBytes,
    ProcessCount,
    RuntimeSecs,
    PowerWatts,
    EnergyMillijoules,
    ProviderFeeMinor,
}

impl ResourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CpuMillis => "cpu_ms",
            Self::RamBytes => "ram_bytes",
            Self::VramBytes => "vram_bytes",
            Self::NetworkBytes => "network_bytes",
            Self::StorageBytes => "storage_bytes",
            Self::SsdWriteBytes => "ssd_write_bytes",
            Self::ProcessCount => "process_count",
            Self::RuntimeSecs => "runtime_secs",
            Self::PowerWatts => "power_watts",
            Self::EnergyMillijoules => "energy_mj",
            Self::ProviderFeeMinor => "provider_fee_minor",
        }
    }

    pub const fn unit_str(self) -> &'static str {
        match self {
            Self::CpuMillis => "ms",
            Self::RamBytes
            | Self::VramBytes
            | Self::NetworkBytes
            | Self::StorageBytes
            | Self::SsdWriteBytes => "bytes",
            Self::ProcessCount => "procs",
            Self::RuntimeSecs => "s",
            Self::PowerWatts => "W",
            Self::EnergyMillijoules => "mJ",
            Self::ProviderFeeMinor => "minor_units",
        }
    }

    pub const ALL: [Self; 11] = [
        Self::CpuMillis,
        Self::RamBytes,
        Self::VramBytes,
        Self::NetworkBytes,
        Self::StorageBytes,
        Self::SsdWriteBytes,
        Self::ProcessCount,
        Self::RuntimeSecs,
        Self::PowerWatts,
        Self::EnergyMillijoules,
        Self::ProviderFeeMinor,
    ];
}

/// ISO-4217 currency descriptor using integer minor units (e.g. `EUR` with `100` cents/EUR).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrencyCode {
    pub code: String,
    pub minor_units_per_major: u64,
}

impl CurrencyCode {
    pub fn new(code: &str, minor_units_per_major: u64) -> Result<Self, CurrencyLedgerError> {
        let trimmed = code.trim();
        if trimmed.len() != 3 || !trimmed.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(CurrencyLedgerError::InvalidConfiguration(String::from(
                "currency code must be 3 uppercase ASCII letters (e.g. EUR, USD)",
            )));
        }
        if minor_units_per_major == 0 {
            return Err(CurrencyLedgerError::InvalidConfiguration(String::from(
                "minor_units_per_major must be > 0",
            )));
        }
        Ok(Self {
            code: String::from(trimmed),
            minor_units_per_major,
        })
    }

    pub fn eur() -> Self {
        Self {
            code: String::from("EUR"),
            minor_units_per_major: 100,
        }
    }

    pub fn usd() -> Self {
        Self {
            code: String::from("USD"),
            minor_units_per_major: 100,
        }
    }
}

/// Formats integer minor units as human-readable currency (e.g. `200` EUR cents -> `"EUR 2.00"`).
pub fn format_minor_currency(currency: &CurrencyCode, minor_units: u64) -> String {
    let major = minor_units / currency.minor_units_per_major;
    let minor = minor_units % currency.minor_units_per_major;
    if currency.minor_units_per_major == 100 {
        format!("{} {major}.{minor:02}", currency.code)
    } else if currency.minor_units_per_major == 1 {
        format!("{} {major}", currency.code)
    } else {
        format!(
            "{} {major}+{minor}/{}",
            currency.code, currency.minor_units_per_major
        )
    }
}

/// Strict 3-way limit classification (`#301`).
///
/// Only [`Self::Enforceable`] may satisfy a `hard_required == true` constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LimitEnforcement {
    /// Backed by an enforceable OS/broker/hardware control or atomic reservation ledger.
    Enforceable,
    /// Attributed or modeled estimate (e.g. per-workload share of machine-wide power or unverified
    /// page-cache SSD writes); advisory only and MUST NOT satisfy a hard limit.
    Estimated,
    /// Required hardware actuator, telemetry sensor, or provider pricing is absent.
    Unavailable,
}

impl LimitEnforcement {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforceable => "enforceable",
            Self::Estimated => "estimated",
            Self::Unavailable => "unavailable",
        }
    }

    pub const fn satisfies_hard_limit(self) -> bool {
        matches!(self, Self::Enforceable)
    }
}

/// Explicit distinction between machine-wide power readings and per-workload power estimates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PowerMeasurementScope {
    MachineWideActuated,
    MachineWideTelemetryOnly,
    PerWorkloadEstimateOnly,
    Unavailable,
}

impl PowerMeasurementScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MachineWideActuated => "machine_wide_actuated",
            Self::MachineWideTelemetryOnly => "machine_wide_telemetry_only",
            Self::PerWorkloadEstimateOnly => "per_workload_estimate_only",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Known per-provider fee schedule enabling pre-reservation of provider fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderPriceQuote {
    pub provider: String,
    pub model: String,
    pub currency: CurrencyCode,
    pub minor_units_per_1k_input_tokens: u64,
    pub minor_units_per_1k_output_tokens: u64,
}

/// Honest hardware & telemetry capability matrix governing [`LimitEnforcement`] classification.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TelemetryCapabilities {
    /// Hardware power cap actuator (e.g. verified RAPL/ACPI package power limit).
    pub has_hardware_power_cap: bool,
    /// Machine-wide power sensor (e.g. battery discharge / ACPI meter).
    pub has_machine_power_telemetry: bool,
    /// True physical per-workload power isolation & capping (false on commodity x86).
    pub has_per_workload_power_cap: bool,
    /// Physical NVMe/SATA SMART media-write counter telemetry.
    pub has_ssd_smart_write_telemetry: bool,
    /// Explicit GPU VRAM quota accounting.
    pub has_vram_accounting: bool,
    /// Known provider pricing quotes keyed by `"<provider>/<model>"`.
    pub provider_pricing: BTreeMap<String, ProviderPriceQuote>,
}

impl TelemetryCapabilities {
    /// Standard workstation/VM capability profile without hardware power capping or SMART counters.
    pub fn commodity_without_power_cap() -> Self {
        Self {
            has_hardware_power_cap: false,
            has_machine_power_telemetry: false,
            has_per_workload_power_cap: false,
            has_ssd_smart_write_telemetry: false,
            has_vram_accounting: true,
            provider_pricing: BTreeMap::new(),
        }
    }

    pub fn register_provider_price(&mut self, quote: ProviderPriceQuote) {
        let key = format!("{}/{}", quote.provider, quote.model);
        self.provider_pricing.insert(key, quote);
    }

    pub fn lookup_provider_price(
        &self,
        provider: &str,
        model: &str,
    ) -> Option<&ProviderPriceQuote> {
        let key = format!("{provider}/{model}");
        self.provider_pricing.get(&key)
    }

    pub const fn power_scope(&self, per_workload: bool) -> PowerMeasurementScope {
        if per_workload {
            if self.has_per_workload_power_cap {
                PowerMeasurementScope::MachineWideActuated
            } else if self.has_machine_power_telemetry {
                PowerMeasurementScope::PerWorkloadEstimateOnly
            } else {
                PowerMeasurementScope::Unavailable
            }
        } else if self.has_hardware_power_cap {
            PowerMeasurementScope::MachineWideActuated
        } else if self.has_machine_power_telemetry {
            PowerMeasurementScope::MachineWideTelemetryOnly
        } else {
            PowerMeasurementScope::Unavailable
        }
    }

    /// Classifies honest enforcement capability for `resource`.
    pub fn classify_enforcement(
        &self,
        resource: ResourceKind,
        per_workload: bool,
        provider_model_key: Option<&str>,
    ) -> LimitEnforcement {
        match resource {
            ResourceKind::CpuMillis
            | ResourceKind::RamBytes
            | ResourceKind::NetworkBytes
            | ResourceKind::StorageBytes
            | ResourceKind::ProcessCount
            | ResourceKind::RuntimeSecs => LimitEnforcement::Enforceable,
            ResourceKind::VramBytes => {
                if self.has_vram_accounting {
                    LimitEnforcement::Enforceable
                } else {
                    LimitEnforcement::Unavailable
                }
            }
            ResourceKind::SsdWriteBytes => {
                if self.has_ssd_smart_write_telemetry {
                    LimitEnforcement::Enforceable
                } else {
                    LimitEnforcement::Estimated
                }
            }
            ResourceKind::PowerWatts => {
                if per_workload {
                    if self.has_per_workload_power_cap {
                        LimitEnforcement::Enforceable
                    } else if self.has_machine_power_telemetry {
                        LimitEnforcement::Estimated
                    } else {
                        LimitEnforcement::Unavailable
                    }
                } else if self.has_hardware_power_cap {
                    LimitEnforcement::Enforceable
                } else if self.has_machine_power_telemetry {
                    LimitEnforcement::Estimated
                } else {
                    LimitEnforcement::Unavailable
                }
            }
            ResourceKind::EnergyMillijoules => {
                if self.has_hardware_power_cap && self.has_machine_power_telemetry && !per_workload
                {
                    LimitEnforcement::Enforceable
                } else if self.has_machine_power_telemetry {
                    LimitEnforcement::Estimated
                } else {
                    LimitEnforcement::Unavailable
                }
            }
            ResourceKind::ProviderFeeMinor => match provider_model_key {
                Some(key) if self.provider_pricing.contains_key(key) => {
                    LimitEnforcement::Enforceable
                }
                Some(_) => LimitEnforcement::Unavailable,
                None if !self.provider_pricing.is_empty() => LimitEnforcement::Enforceable,
                None => LimitEnforcement::Unavailable,
            },
        }
    }
}

/// Accounting window reset schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowResetRule {
    Hourly,
    Daily,
    Weekly,
    Monthly30d,
    RollingSeconds(u64),
    MissionLifetime,
    OneShotDeadline { deadline_epoch_secs: i64 },
}

/// Local-timezone-aware accounting window for a budget pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountingWindow {
    pub rule: WindowResetRule,
    /// Signed local UTC offset in minutes (`-720..=840`).
    pub tz_offset_minutes: i16,
    pub window_start_epoch_secs: i64,
    pub reset_count: u64,
}

impl AccountingWindow {
    pub fn new(
        rule: WindowResetRule,
        tz_offset_minutes: i16,
        now_epoch_secs: i64,
    ) -> Result<Self, CurrencyLedgerError> {
        if !(-720..=840).contains(&tz_offset_minutes) {
            return Err(CurrencyLedgerError::InvalidConfiguration(String::from(
                "tz_offset_minutes must be in -720..=840",
            )));
        }
        if matches!(rule, WindowResetRule::RollingSeconds(0)) {
            return Err(CurrencyLedgerError::InvalidConfiguration(String::from(
                "RollingSeconds window must be > 0",
            )));
        }
        Ok(Self {
            rule,
            tz_offset_minutes,
            window_start_epoch_secs: now_epoch_secs,
            reset_count: 0,
        })
    }

    /// Computes the local-time bucket index for periodic reset rules (accounting for `tz_offset_minutes`).
    pub fn period_bucket(&self, epoch_secs: i64) -> Option<i64> {
        let local = epoch_secs.saturating_add(i64::from(self.tz_offset_minutes) * 60);
        match self.rule {
            WindowResetRule::Hourly => Some(local.div_euclid(3_600)),
            WindowResetRule::Daily => Some(local.div_euclid(86_400)),
            WindowResetRule::Weekly => Some(local.div_euclid(7 * 86_400)),
            WindowResetRule::Monthly30d => Some(local.div_euclid(30 * 86_400)),
            WindowResetRule::RollingSeconds(secs) => {
                let elapsed = epoch_secs.saturating_sub(self.window_start_epoch_secs);
                Some(elapsed.div_euclid(secs as i64))
            }
            WindowResetRule::MissionLifetime | WindowResetRule::OneShotDeadline { .. } => None,
        }
    }

    /// Returns `true` when `new_epoch_secs` naturally enters a newer accounting window.
    /// Never resets on backward wall-clock jumps (`new_epoch_secs < window_start_epoch_secs`).
    pub fn should_reset(&self, new_epoch_secs: i64) -> bool {
        if new_epoch_secs < self.window_start_epoch_secs {
            return false;
        }
        match (
            self.period_bucket(self.window_start_epoch_secs),
            self.period_bucket(new_epoch_secs),
        ) {
            (Some(old_b), Some(new_b)) => new_b > old_b,
            _ => false,
        }
    }

    pub const fn deadline_epoch_secs(&self) -> Option<i64> {
        match self.rule {
            WindowResetRule::OneShotDeadline {
                deadline_epoch_secs,
            } => Some(deadline_epoch_secs),
            _ => None,
        }
    }
}

/// Entity to which resource consumption and caps are attributed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttributionTarget {
    App(String),
    Mission(String),
    Process { pid: u64, scope: String },
    SharedModel { model_id: String },
    EssentialSystem(String),
}

impl AttributionTarget {
    pub const fn is_essential(&self) -> bool {
        matches!(self, Self::EssentialSystem(_))
    }

    pub fn label(&self) -> String {
        match self {
            Self::App(a) => format!("app:{a}"),
            Self::Mission(m) => format!("mission:{m}"),
            Self::Process { pid, scope } => format!("pid:{pid}@{scope}"),
            Self::SharedModel { model_id } => format!("shared_model:{model_id}"),
            Self::EssentialSystem(s) => format!("essential:{s}"),
        }
    }
}

/// Action taken when a per-app or per-mission budget hits its configured ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverThresholdPolicy {
    AlertOnly,
    Throttle,
    CheckpointAndPause,
    GracefulStop,
}

impl OverThresholdPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlertOnly => "alert_only",
            Self::Throttle => "throttle",
            Self::CheckpointAndPause => "checkpoint_and_pause",
            Self::GracefulStop => "graceful_stop",
        }
    }
}

/// Progressive utilization alert tiers (`75%` / `90%` / `100%`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlertLevel {
    Normal,
    Warn75,
    Warn90,
    Limit100,
}

impl AlertLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Warn75 => "warn_75_pct",
            Self::Warn90 => "warn_90_pct",
            Self::Limit100 => "limit_100_pct",
        }
    }
}

/// Classifies percentage utilization into `Normal`, `Warn75`, `Warn90`, or `Limit100`.
pub const fn classify_alert_level(used_plus_reserved: u64, cap: u64) -> (u8, AlertLevel) {
    if cap == 0 {
        return (100, AlertLevel::Limit100);
    }
    let pct = used_plus_reserved.saturating_mul(100) / cap;
    let clamped = if pct > 100 { 100 } else { pct as u8 };
    let level = if used_plus_reserved >= cap || clamped >= 100 {
        AlertLevel::Limit100
    } else if clamped >= 90 {
        AlertLevel::Warn90
    } else if clamped >= 75 {
        AlertLevel::Warn75
    } else {
        AlertLevel::Normal
    };
    (clamped, level)
}

/// Structured alert emitted when a scope crosses `75%`, `90%`, or `100%` of its budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdAlert {
    pub scope: String,
    pub resource: ResourceKind,
    pub level: AlertLevel,
    pub utilization_pct: u8,
    pub used_plus_reserved: u64,
    pub cap: u64,
    pub on_exceed: OverThresholdPolicy,
    pub message: String,
}

/// Registration specification for a per-app, per-mission, or aggregate budget pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceLimitSpec {
    pub scope: String,
    pub parent_scope: Option<String>,
    pub target: AttributionTarget,
    pub resource: ResourceKind,
    pub cap: u64,
    pub currency: Option<CurrencyCode>,
    pub provider_model_key: Option<String>,
    pub hard_required: bool,
    pub per_workload: bool,
    pub window: AccountingWindow,
    pub on_exceed: OverThresholdPolicy,
}
