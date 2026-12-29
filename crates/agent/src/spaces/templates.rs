// SPDX-License-Identifier: Apache-2.0
//! 7 Editable Space Templates (`Personal`, `Work`, `Development`, `Music`, `Gaming`,
//! `Private`, `Guest`), VPN policies, resource/appearance profiles, and background task rules.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::{SpaceError, bounded_text, validate_ident, validate_space_name};

/// The 7 built-in, user-editable RusticOS Space templates (`#267`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpaceTemplate {
    Personal,
    Work,
    Development,
    Music,
    Gaming,
    Private,
    Guest,
}

impl SpaceTemplate {
    /// Complete ordered list of all 7 editable built-in space templates.
    pub const ALL: [Self; 7] = [
        Self::Personal,
        Self::Work,
        Self::Development,
        Self::Music,
        Self::Gaming,
        Self::Private,
        Self::Guest,
    ];

    /// Canonical lowercase wire identifier for this template.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Work => "work",
            Self::Development => "development",
            Self::Music => "music",
            Self::Gaming => "gaming",
            Self::Private => "private",
            Self::Guest => "guest",
        }
    }

    /// Parses a template identifier case-insensitively.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "personal" => Some(Self::Personal),
            "work" => Some(Self::Work),
            "development" | "dev" => Some(Self::Development),
            "music" | "audio" => Some(Self::Music),
            "gaming" | "game" => Some(Self::Gaming),
            "private" => Some(Self::Private),
            "guest" => Some(Self::Guest),
            _ => None,
        }
    }

    /// Returns `true` when this template is disposable by default (`Guest` & `Private`).
    pub const fn default_disposable(self) -> bool {
        matches!(self, Self::Private | Self::Guest)
    }

    /// Returns the default editable configuration for this template.
    pub fn default_config(self) -> SpaceTemplateConfig {
        match self {
            Self::Personal => SpaceTemplateConfig {
                template: self,
                display_name: String::from("Personal"),
                appearance: AppearanceProfile::new("dark", "#3b82f6", "PERSONAL", "cobalt-grid"),
                resources: ResourceProfile {
                    cpu_weight: 100,
                    memory_quota_mib: 4096,
                    io_priority: IoPriority::Normal,
                    gpu_priority: GpuPriority::Balanced,
                },
                vpn_policy: VpnPolicy::Optional,
                background_tasks: BackgroundTaskPolicy::AllowScoped,
                is_disposable: false,
                allow_agent_memory: true,
            },
            Self::Work => SpaceTemplateConfig {
                template: self,
                display_name: String::from("Work"),
                appearance: AppearanceProfile::new("light", "#0f766e", "WORK", "slate-lines"),
                resources: ResourceProfile {
                    cpu_weight: 110,
                    memory_quota_mib: 6144,
                    io_priority: IoPriority::High,
                    gpu_priority: GpuPriority::Balanced,
                },
                vpn_policy: VpnPolicy::MandatoryFailClosed {
                    profile_id: String::from("work-vpn"),
                },
                background_tasks: BackgroundTaskPolicy::SuspendOnSwitch,
                is_disposable: false,
                allow_agent_memory: true,
            },
            Self::Development => SpaceTemplateConfig {
                template: self,
                display_name: String::from("Development"),
                appearance: AppearanceProfile::new("dark", "#8b5cf6", "DEV", "terminal-mesh"),
                resources: ResourceProfile {
                    cpu_weight: 150,
                    memory_quota_mib: 8192,
                    io_priority: IoPriority::High,
                    gpu_priority: GpuPriority::Balanced,
                },
                vpn_policy: VpnPolicy::Optional,
                background_tasks: BackgroundTaskPolicy::AllowScoped,
                is_disposable: false,
                allow_agent_memory: true,
            },
            Self::Music => SpaceTemplateConfig {
                template: self,
                display_name: String::from("Music"),
                appearance: AppearanceProfile::new("dark", "#f59e0b", "STUDIO", "acoustic-wave"),
                resources: ResourceProfile {
                    cpu_weight: 140,
                    memory_quota_mib: 6144,
                    io_priority: IoPriority::RealtimeAudio,
                    gpu_priority: GpuPriority::Balanced,
                },
                vpn_policy: VpnPolicy::Optional,
                background_tasks: BackgroundTaskPolicy::DenyAll,
                is_disposable: false,
                allow_agent_memory: false,
            },
            Self::Gaming => SpaceTemplateConfig {
                template: self,
                display_name: String::from("Gaming"),
                appearance: AppearanceProfile::new("dark", "#ef4444", "GAME", "obsidian-frame"),
                resources: ResourceProfile {
                    cpu_weight: 160,
                    memory_quota_mib: 8192,
                    io_priority: IoPriority::High,
                    gpu_priority: GpuPriority::LowLatency,
                },
                vpn_policy: VpnPolicy::Optional,
                background_tasks: BackgroundTaskPolicy::SuspendOnSwitch,
                is_disposable: false,
                allow_agent_memory: false,
            },
            Self::Private => SpaceTemplateConfig {
                template: self,
                display_name: String::from("Private"),
                appearance: AppearanceProfile::new("dark", "#6366f1", "PRIVATE", "matte-shield"),
                resources: ResourceProfile {
                    cpu_weight: 90,
                    memory_quota_mib: 2048,
                    io_priority: IoPriority::Normal,
                    gpu_priority: GpuPriority::Background,
                },
                vpn_policy: VpnPolicy::MandatoryFailClosed {
                    profile_id: String::from("private-vpn"),
                },
                background_tasks: BackgroundTaskPolicy::DenyAll,
                is_disposable: true,
                allow_agent_memory: false,
            },
            Self::Guest => SpaceTemplateConfig {
                template: self,
                display_name: String::from("Guest"),
                appearance: AppearanceProfile::new("light", "#64748b", "GUEST", "neutral-sand"),
                resources: ResourceProfile {
                    cpu_weight: 60,
                    memory_quota_mib: 1024,
                    io_priority: IoPriority::Low,
                    gpu_priority: GpuPriority::Background,
                },
                vpn_policy: VpnPolicy::Optional,
                background_tasks: BackgroundTaskPolicy::DenyAll,
                is_disposable: true,
                allow_agent_memory: false,
            },
        }
    }
}

/// Visual presentation profile for a space (explicitly NOT an OS security boundary).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppearanceProfile {
    pub theme: String,
    pub accent_color: String,
    pub badge_label: String,
    pub wallpaper_id: String,
}

impl AppearanceProfile {
    pub fn new(theme: &str, accent_color: &str, badge_label: &str, wallpaper_id: &str) -> Self {
        Self {
            theme: String::from(theme),
            accent_color: String::from(accent_color),
            badge_label: String::from(badge_label),
            wallpaper_id: String::from(wallpaper_id),
        }
    }
}

/// Storage/audio I/O scheduling class for a space's resource profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IoPriority {
    Low,
    Normal,
    High,
    RealtimeAudio,
}

impl IoPriority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
            Self::RealtimeAudio => "realtime_audio",
        }
    }
}

/// GPU frame scheduling priority for a space's resource profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GpuPriority {
    Background,
    Balanced,
    LowLatency,
}

impl GpuPriority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Background => "background",
            Self::Balanced => "balanced",
            Self::LowLatency => "low_latency",
        }
    }
}

/// Resource scheduling profile configurable per space template or live space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceProfile {
    pub cpu_weight: u16,
    pub memory_quota_mib: u32,
    pub io_priority: IoPriority,
    pub gpu_priority: GpuPriority,
}

/// Per-space VPN enforcement policy (`#267`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VpnPolicy {
    /// Outbound traffic does not require an active VPN tunnel.
    Optional,
    /// Outbound traffic MUST traverse `profile_id`; any non-`Connected` VPN state fails closed
    /// with [`SpaceError::VpnRequiredTrafficBlocked`] and zero unencrypted fallback.
    MandatoryFailClosed { profile_id: String },
}

impl VpnPolicy {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Optional => "optional",
            Self::MandatoryFailClosed { .. } => "mandatory_fail_closed",
        }
    }

    pub const fn requires_vpn(&self) -> bool {
        matches!(self, Self::MandatoryFailClosed { .. })
    }

    pub fn profile_id(&self) -> Option<&str> {
        match self {
            Self::MandatoryFailClosed { profile_id } => Some(profile_id.as_str()),
            Self::Optional => None,
        }
    }

    pub fn validate(&self) -> Result<(), SpaceError> {
        if let Self::MandatoryFailClosed { profile_id } = self {
            if profile_id.trim().is_empty() {
                return Err(SpaceError::VpnProfileRequired);
            }
            let _ = validate_ident(profile_id)?;
        }
        Ok(())
    }
}

/// Live VPN tunnel state observed for a space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VpnState {
    Connected,
    Disconnected,
    Degraded,
}

impl VpnState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Disconnected => "disconnected",
            Self::Degraded => "degraded",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "connected" => Some(Self::Connected),
            "disconnected" => Some(Self::Disconnected),
            "degraded" => Some(Self::Degraded),
            _ => None,
        }
    }
}

/// Controls how background tasks behave when the human switches away from a space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BackgroundTaskPolicy {
    AllowScoped,
    ThrottleOnSwitch,
    SuspendOnSwitch,
    DenyAll,
}

impl BackgroundTaskPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowScoped => "allow_scoped",
            Self::ThrottleOnSwitch => "throttle_on_switch",
            Self::SuspendOnSwitch => "suspend_on_switch",
            Self::DenyAll => "deny_all",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow_scoped" => Some(Self::AllowScoped),
            "throttle_on_switch" => Some(Self::ThrottleOnSwitch),
            "suspend_on_switch" => Some(Self::SuspendOnSwitch),
            "deny_all" => Some(Self::DenyAll),
            _ => None,
        }
    }
}

/// Full editable configuration for a space template or instantiated space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceTemplateConfig {
    pub template: SpaceTemplate,
    pub display_name: String,
    pub appearance: AppearanceProfile,
    pub resources: ResourceProfile,
    pub vpn_policy: VpnPolicy,
    pub background_tasks: BackgroundTaskPolicy,
    pub is_disposable: bool,
    pub allow_agent_memory: bool,
}

impl SpaceTemplateConfig {
    /// Applies a validated [`SpaceTemplatePatch`] in place.
    pub fn apply_patch(&mut self, patch: SpaceTemplatePatch) -> Result<(), SpaceError> {
        if let Some(ref vpn) = patch.vpn_policy {
            vpn.validate()?;
        }
        if let Some(ref name) = patch.display_name {
            self.display_name = validate_space_name(name)?;
        }
        if let Some(appearance) = patch.appearance {
            self.appearance = AppearanceProfile {
                theme: bounded_text(&appearance.theme),
                accent_color: bounded_text(&appearance.accent_color),
                badge_label: bounded_text(&appearance.badge_label),
                wallpaper_id: bounded_text(&appearance.wallpaper_id),
            };
        }
        if let Some(resources) = patch.resources {
            if resources.cpu_weight == 0 || resources.memory_quota_mib == 0 {
                return Err(SpaceError::InvalidIdentifier);
            }
            self.resources = resources;
        }
        if let Some(vpn_policy) = patch.vpn_policy {
            self.vpn_policy = vpn_policy;
        }
        if let Some(background_tasks) = patch.background_tasks {
            self.background_tasks = background_tasks;
        }
        if let Some(is_disposable) = patch.is_disposable {
            self.is_disposable = is_disposable;
        }
        if let Some(allow_agent_memory) = patch.allow_agent_memory {
            self.allow_agent_memory = allow_agent_memory;
        }
        Ok(())
    }
}

/// Partial update patch for editing any of the 7 built-in templates or an existing space.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpaceTemplatePatch {
    pub display_name: Option<String>,
    pub appearance: Option<AppearanceProfile>,
    pub resources: Option<ResourceProfile>,
    pub vpn_policy: Option<VpnPolicy>,
    pub background_tasks: Option<BackgroundTaskPolicy>,
    pub is_disposable: Option<bool>,
    pub allow_agent_memory: Option<bool>,
}

/// Builds the initial 7 editable default template configurations.
pub(crate) fn default_template_configs() -> Vec<SpaceTemplateConfig> {
    let mut out = vec![];
    for tmpl in SpaceTemplate::ALL {
        out.push(tmpl.default_config());
    }
    out
}
