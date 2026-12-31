// SPDX-License-Identifier: Apache-2.0
//! First-party ACPI power/battery/thermal & NIC driver telemetry (`sys.power_info`,
//! `sys.set_power_info`) and extended `ui.status_bar` handler for `rbus-broker`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use crate::engine::{BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess};

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// Live ACPI AC/battery/thermal telemetry and active NIC driver identity stored in `rbus-broker`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PowerTelemetry {
    pub fadt_present: bool,
    pub ac_online: bool,
    pub battery_present: bool,
    pub battery_pct: u64,
    pub charging: bool,
    pub discharging: bool,
    pub ec_live: bool,
    pub has_backlight: bool,
    pub backlight_pct: u64,
    pub temp_deci_c: u64,
    pub temp_source: String,
    pub pm_profile: String,
    pub has_s5: bool,
    pub has_reset: bool,
    pub has_ec: bool,
    pub pm1a_port: u64,
    pub ac_adapters: u64,
    pub batteries: u64,
    pub thermal_zones: u64,
    pub nic_driver: String,
    pub has_s3: bool,
    pub s3_slp_typa: u64,
    pub hwp_supported: bool,
    pub aml_parsed: bool,
    pub aml_objects: u64,
    pub power_mode: String,
    pub pending_power_mode: Option<String>,
    pub pending_backlight_pct: Option<u64>,
}

impl Default for PowerTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl PowerTelemetry {
    pub fn new() -> Self {
        Self {
            fadt_present: false,
            ac_online: true,
            battery_present: false,
            battery_pct: 100,
            charging: false,
            discharging: false,
            ec_live: false,
            has_backlight: false,
            backlight_pct: 100,
            temp_deci_c: 380,
            temp_source: String::from("acpi-nominal"),
            pm_profile: String::from("Unspecified"),
            has_s5: false,
            has_reset: false,
            has_ec: false,
            pm1a_port: 0,
            ac_adapters: 0,
            batteries: 0,
            thermal_zones: 0,
            nic_driver: String::from("none"),
            has_s3: false,
            s3_slp_typa: 0,
            hwp_supported: false,
            aml_parsed: false,
            aml_objects: 0,
            power_mode: String::from("balanced"),
            pending_power_mode: None,
            pending_backlight_pct: None,
        }
    }

    #[allow(dead_code)] // Drained by `sys.poll_control` in `sys_ops.rs`.
    pub(crate) fn take_pending_power_mode(&mut self) -> Option<String> {
        self.pending_power_mode.take()
    }

    #[allow(dead_code)] // Drained by `sys.poll_control` in `sys_ops.rs`.
    pub(crate) fn take_pending_backlight_pct(&mut self) -> Option<u64> {
        self.pending_backlight_pct.take()
    }
}

/// Appends M60 `power_info` and `set_power_info` actions to the `sys` service schema.
pub(crate) fn register_power_actions(actions: &mut Vec<ActionDesc>) {
    actions.push(ActionDesc {
        name: String::from("power_info"),
        description: String::from(
            "Query live ACPI AC/battery/thermal/EC telemetry and active NIC driver identity",
        ),
        required_action: ActionMask::READ,
        params: Vec::new(),
    });
    actions.push(ActionDesc {
        name: String::from("set_power_info"),
        description: String::from(
            "Admin: publish live ACPI AC/battery/thermal telemetry and active NIC driver",
        ),
        required_action: ActionMask::ADMIN,
        params: vec![
            p(
                "fadt_present",
                ParamType::Bool,
                false,
                "ACPI FADT table parsed",
            ),
            p(
                "ac_online",
                ParamType::Bool,
                true,
                "True when on AC mains power",
            ),
            p(
                "battery_present",
                ParamType::Bool,
                true,
                "True when ACPI battery detected",
            ),
            p("battery_pct", ParamType::U64, true, "Charge level 0..100"),
            p(
                "charging",
                ParamType::Bool,
                false,
                "Battery actively charging",
            ),
            p(
                "discharging",
                ParamType::Bool,
                false,
                "Battery actively discharging",
            ),
            p(
                "ec_live",
                ParamType::Bool,
                false,
                "Telemetry read live from ACPI Embedded Controller",
            ),
            p(
                "has_backlight",
                ParamType::Bool,
                false,
                "ACPI panel backlight control available",
            ),
            p(
                "backlight_pct",
                ParamType::U64,
                false,
                "Panel backlight brightness 0..100",
            ),
            p(
                "temp_deci_c",
                ParamType::U64,
                true,
                "Temperature in tenths of degrees C",
            ),
            p(
                "temp_source",
                ParamType::Str,
                false,
                "cpu-dts or acpi-nominal",
            ),
            p(
                "pm_profile",
                ParamType::Str,
                false,
                "ACPI FADT PM profile name",
            ),
            p(
                "has_s5",
                ParamType::Bool,
                false,
                "DSDT _S5 sleep package valid",
            ),
            p(
                "has_reset",
                ParamType::Bool,
                false,
                "FADT RESET_REG supported",
            ),
            p(
                "has_ec",
                ParamType::Bool,
                false,
                "ACPI Embedded Controller present",
            ),
            p("pm1a_port", ParamType::U64, false, "FADT PM1a_CNT I/O port"),
            p(
                "ac_adapters",
                ParamType::U64,
                false,
                "ACPI0003 AC adapter count",
            ),
            p("batteries", ParamType::U64, false, "PNP0C0A battery count"),
            p(
                "thermal_zones",
                ParamType::U64,
                false,
                "ACPI ThermalZone object count",
            ),
            p(
                "nic_driver",
                ParamType::Str,
                false,
                "Active Ring-3 NIC driver label",
            ),
            p(
                "has_s3",
                ParamType::Bool,
                false,
                "DSDT _S3 sleep state valid",
            ),
            p(
                "s3_slp_typa",
                ParamType::U64,
                false,
                "DSDT _S3 SLP_TYPa value (0..7)",
            ),
            p(
                "hwp_supported",
                ParamType::Bool,
                false,
                "Intel HWP (CPUID.06H.EAX[7]) supported",
            ),
            p(
                "aml_parsed",
                ParamType::Bool,
                false,
                "ACPI DSDT/SSDT AML namespace parsed",
            ),
            p(
                "aml_objects",
                ParamType::U64,
                false,
                "Parsed ACPI AML namespace object count",
            ),
            p(
                "power_mode",
                ParamType::Str,
                false,
                "Active power profile: balanced, powersave, or performance",
            ),
        ],
    });
    actions.push(ActionDesc {
        name: String::from("power_mode"),
        description: String::from(
            "Query or set active CPU power scaling mode (balanced, powersave, performance)",
        ),
        required_action: ActionMask::WRITE,
        params: vec![p(
            "mode",
            ParamType::Str,
            false,
            "Target power mode: 'balanced', 'powersave', or 'performance'",
        )],
    });
    actions.push(ActionDesc {
        name: String::from("power_sleep"),
        description: String::from(
            "Honest ACPI S3 sleep readiness probe (dry-run verifying _S3_ and PM1a_CNT)",
        ),
        required_action: ActionMask::WRITE,
        params: vec![
            p("mode", ParamType::Str, false, "Sleep mode (default 's3')"),
            p(
                "dry_run",
                ParamType::Bool,
                false,
                "Readiness probe without cutting power (default true)",
            ),
        ],
    });
    actions.push(ActionDesc {
        name: String::from("backlight"),
        description: String::from(
            "Query or set display brightness (15..=100%) via ACPI EC and compositor OLED luminance scaling",
        ),
        required_action: ActionMask::WRITE,
        params: vec![p(
            "level",
            ParamType::U64,
            false,
            "Target brightness percentage (15..=100; omit to query)",
        )],
    });
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_sys_power_info(&self) -> Result<ExecSuccess, ExecFailure> {
        let t = &self.power;
        let payload = Value::Map(vec![
            (String::from("fadt_present"), Value::Bool(t.fadt_present)),
            (String::from("ac_online"), Value::Bool(t.ac_online)),
            (
                String::from("battery_present"),
                Value::Bool(t.battery_present),
            ),
            (String::from("battery_pct"), Value::U64(t.battery_pct)),
            (String::from("charging"), Value::Bool(t.charging)),
            (String::from("discharging"), Value::Bool(t.discharging)),
            (String::from("ec_live"), Value::Bool(t.ec_live)),
            (String::from("has_backlight"), Value::Bool(t.has_backlight)),
            (String::from("backlight_pct"), Value::U64(t.backlight_pct)),
            (String::from("temp_deci_c"), Value::U64(t.temp_deci_c)),
            (
                String::from("temp_source"),
                Value::Str(t.temp_source.clone()),
            ),
            (String::from("pm_profile"), Value::Str(t.pm_profile.clone())),
            (String::from("has_s5"), Value::Bool(t.has_s5)),
            (String::from("has_reset"), Value::Bool(t.has_reset)),
            (String::from("has_ec"), Value::Bool(t.has_ec)),
            (String::from("pm1a_port"), Value::U64(t.pm1a_port)),
            (String::from("ac_adapters"), Value::U64(t.ac_adapters)),
            (String::from("batteries"), Value::U64(t.batteries)),
            (String::from("thermal_zones"), Value::U64(t.thermal_zones)),
            (String::from("nic_driver"), Value::Str(t.nic_driver.clone())),
            (String::from("has_s3"), Value::Bool(t.has_s3)),
            (String::from("s3_slp_typa"), Value::U64(t.s3_slp_typa)),
            (String::from("hwp_supported"), Value::Bool(t.hwp_supported)),
            (String::from("aml_parsed"), Value::Bool(t.aml_parsed)),
            (String::from("aml_objects"), Value::U64(t.aml_objects)),
            (String::from("power_mode"), Value::Str(t.power_mode.clone())),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_set_power_info(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        if let Some(v) = req.arg("fadt_present").and_then(Value::as_bool) {
            self.power.fadt_present = v;
        }
        if let Some(v) = req.arg("ac_online").and_then(Value::as_bool) {
            self.power.ac_online = v;
        }
        if let Some(v) = req.arg("battery_present").and_then(Value::as_bool) {
            self.power.battery_present = v;
        }
        if let Some(v) = req.arg("battery_pct").and_then(Value::as_u64) {
            self.power.battery_pct = v.min(100);
        }
        if let Some(v) = req.arg("charging").and_then(Value::as_bool) {
            self.power.charging = v;
        }
        if let Some(v) = req.arg("discharging").and_then(Value::as_bool) {
            self.power.discharging = v;
        }
        if let Some(v) = req.arg("ec_live").and_then(Value::as_bool) {
            self.power.ec_live = v;
        }
        if let Some(v) = req.arg("has_backlight").and_then(Value::as_bool) {
            self.power.has_backlight = v;
        }
        if let Some(v) = req.arg("backlight_pct").and_then(Value::as_u64) {
            self.power.backlight_pct = v.min(100);
        }
        if let Some(v) = req.arg("temp_deci_c").and_then(Value::as_u64) {
            self.power.temp_deci_c = v.min(2000);
        }
        if let Some(s) = req.arg("temp_source").and_then(Value::as_str) {
            self.power.temp_source = s.chars().take(32).collect();
        }
        if let Some(s) = req.arg("pm_profile").and_then(Value::as_str) {
            self.power.pm_profile = s.chars().take(32).collect();
        }
        if let Some(v) = req.arg("has_s5").and_then(Value::as_bool) {
            self.power.has_s5 = v;
        }
        if let Some(v) = req.arg("has_reset").and_then(Value::as_bool) {
            self.power.has_reset = v;
        }
        if let Some(v) = req.arg("has_ec").and_then(Value::as_bool) {
            self.power.has_ec = v;
        }
        if let Some(v) = req.arg("pm1a_port").and_then(Value::as_u64) {
            self.power.pm1a_port = v & 0xFFFF;
        }
        if let Some(v) = req.arg("ac_adapters").and_then(Value::as_u64) {
            self.power.ac_adapters = v.min(255);
        }
        if let Some(v) = req.arg("batteries").and_then(Value::as_u64) {
            self.power.batteries = v.min(255);
        }
        if let Some(v) = req.arg("thermal_zones").and_then(Value::as_u64) {
            self.power.thermal_zones = v.min(255);
        }
        if let Some(s) = req.arg("nic_driver").and_then(Value::as_str) {
            self.power.nic_driver = s.chars().take(32).collect();
        }
        if let Some(v) = req.arg("has_s3").and_then(Value::as_bool) {
            self.power.has_s3 = v;
        }
        if let Some(v) = req.arg("s3_slp_typa").and_then(Value::as_u64) {
            self.power.s3_slp_typa = v & 0x07;
        }
        if let Some(v) = req.arg("hwp_supported").and_then(Value::as_bool) {
            self.power.hwp_supported = v;
        }
        if let Some(v) = req.arg("aml_parsed").and_then(Value::as_bool) {
            self.power.aml_parsed = v;
        }
        if let Some(v) = req.arg("aml_objects").and_then(Value::as_u64) {
            self.power.aml_objects = v.min(u16::MAX as u64);
        }
        if let Some(s) = req.arg("power_mode").and_then(Value::as_str)
            && matches!(s, "balanced" | "powersave" | "performance")
        {
            self.power.power_mode = String::from(s);
        }
        let payload = Value::Map(vec![(String::from("ok"), Value::Bool(true))]);
        Ok((None, payload, String::from("service:sys")))
    }

    #[allow(dead_code)] // Dispatched by `engine/mod.rs` for `("sys", "power_mode")`.
    pub(crate) fn exec_sys_power_mode(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if let Some(raw) = req.arg("mode") {
            let mode = raw.as_str().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "invalid_power_mode")
            })?;
            if !matches!(mode, "balanced" | "powersave" | "performance") {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_power_mode",
                ));
            }
            self.power.power_mode = String::from(mode);
            self.power.pending_power_mode = Some(String::from(mode));
            let payload = Value::Map(vec![
                (String::from("mode"), Value::Str(String::from(mode))),
                (String::from("accepted"), Value::Bool(true)),
                (
                    String::from("hwp_supported"),
                    Value::Bool(self.power.hwp_supported),
                ),
            ]);
            return Ok((None, payload, String::from("service:sys")));
        }
        let payload = Value::Map(vec![
            (
                String::from("mode"),
                Value::Str(self.power.power_mode.clone()),
            ),
            (
                String::from("hwp_supported"),
                Value::Bool(self.power.hwp_supported),
            ),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    #[allow(dead_code)] // Dispatched by `engine/mod.rs` for `("sys", "power_sleep")`.
    pub(crate) fn exec_sys_power_sleep(
        &self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mode = req.arg("mode").and_then(Value::as_str).unwrap_or("s3");
        if mode != "s3" {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "unsupported_sleep_mode",
            ));
        }
        let _dry_run = req.arg("dry_run").and_then(Value::as_bool).unwrap_or(true);
        let ready = self.power.has_s3 && self.power.pm1a_port != 0;
        let status = if ready {
            "ready_dry_run"
        } else {
            "unsupported_no_s3"
        };
        let payload = Value::Map(vec![
            (String::from("mode"), Value::Str(String::from("s3"))),
            (String::from("has_s3"), Value::Bool(self.power.has_s3)),
            (String::from("pm1a_port"), Value::U64(self.power.pm1a_port)),
            (
                String::from("s3_slp_typa"),
                Value::U64(self.power.s3_slp_typa),
            ),
            (String::from("dry_run"), Value::Bool(true)),
            (String::from("status"), Value::Str(String::from(status))),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_backlight(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if let Some(raw) = req.arg("level") {
            let level = raw
                .as_u64()
                .filter(|v| (15..=100).contains(v))
                .ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Invalid, "invalid_backlight_level")
                })?;
            self.power.backlight_pct = level;
            self.power.pending_backlight_pct = Some(level);
            let mut compositor_applied = false;
            if let Some(ui) = self.ui.as_deref_mut() {
                compositor_applied = ui
                    .shell_control(crate::ui_client::SHELL_CTRL_SET_BRIGHTNESS, level, 0)
                    .is_ok();
            }
            let payload = Value::Map(vec![
                (String::from("backlight_pct"), Value::U64(level)),
                (String::from("accepted"), Value::Bool(true)),
                (
                    String::from("has_backlight"),
                    Value::Bool(self.power.has_backlight),
                ),
                (
                    String::from("compositor_dimming"),
                    Value::Bool(compositor_applied),
                ),
            ]);
            return Ok((None, payload, String::from("service:sys")));
        }
        let payload = Value::Map(vec![
            (
                String::from("backlight_pct"),
                Value::U64(self.power.backlight_pct),
            ),
            (
                String::from("has_backlight"),
                Value::Bool(self.power.has_backlight),
            ),
            (
                String::from("compositor_dimming"),
                Value::Bool(self.ui.is_some()),
            ),
        ]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_ui_status_bar(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let text = req.arg("text").and_then(Value::as_str).unwrap_or("");
        let volume = req
            .arg("volume")
            .and_then(Value::as_u64)
            .map(|v| v.min(100) as u8);
        let ymd = match (
            req.arg("year").and_then(Value::as_u64),
            req.arg("month").and_then(Value::as_u64),
            req.arg("day").and_then(Value::as_u64),
        ) {
            (Some(y), Some(m), Some(d))
                if (1970..=2999).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) =>
            {
                Some((y as u16, m as u8, d as u8))
            }
            _ => None,
        };
        let power = match (
            req.arg("ac_online").and_then(Value::as_bool),
            req.arg("battery_pct").and_then(Value::as_u64),
            req.arg("temp_deci_c").and_then(Value::as_u64),
        ) {
            (Some(ac), Some(pct), Some(temp)) => {
                let bat_present = req
                    .arg("battery_present")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Some((ac, bat_present, pct.min(100) as u8, temp.min(2000) as u16))
            }
            _ => None,
        };
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let blits = ui
            .set_status_text_full(text, volume, ymd, power)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("text"), Value::Str(String::from(text))),
            (String::from("blits"), Value::U64(blits)),
        ]);
        Ok((None, payload, String::from("service:ui")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, BrokerEngine, CallerContext, mock_fs::MockFs};
    use rustic_rbus::{
        AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    #[test]
    fn sys_power_info_enforces_admin_write_and_scoped_read() {
        let mut engine = BrokerEngine::new(MockFs::default());
        let admin = CallerContext {
            subject: SubjectId::new(1, BOOT_GEN),
            is_admin: true,
        };
        let app = CallerContext {
            subject: SubjectId::new(42, BOOT_GEN),
            is_admin: false,
        };

        // Unprivileged caller cannot mutate power telemetry.
        let set_req = CallRequest {
            service: String::from("sys"),
            action: String::from("set_power_info"),
            resource: String::from("service:sys"),
            args: vec![
                (String::from("fadt_present"), Value::Bool(true)),
                (String::from("ac_online"), Value::Bool(true)),
                (String::from("battery_present"), Value::Bool(true)),
                (String::from("battery_pct"), Value::U64(87)),
                (String::from("charging"), Value::Bool(true)),
                (String::from("discharging"), Value::Bool(false)),
                (String::from("ec_live"), Value::Bool(true)),
                (String::from("has_backlight"), Value::Bool(true)),
                (String::from("backlight_pct"), Value::U64(80)),
                (String::from("temp_deci_c"), Value::U64(425)),
                (
                    String::from("temp_source"),
                    Value::Str(String::from("cpu-dts")),
                ),
                (
                    String::from("pm_profile"),
                    Value::Str(String::from("Mobile")),
                ),
                (String::from("has_s5"), Value::Bool(true)),
                (String::from("has_reset"), Value::Bool(true)),
                (String::from("has_ec"), Value::Bool(true)),
                (String::from("pm1a_port"), Value::U64(0x604)),
                (
                    String::from("nic_driver"),
                    Value::Str(String::from("usb-cdc-ecm")),
                ),
                (String::from("has_s3"), Value::Bool(true)),
                (String::from("s3_slp_typa"), Value::U64(1)),
                (String::from("hwp_supported"), Value::Bool(true)),
                (String::from("aml_parsed"), Value::Bool(true)),
                (String::from("aml_objects"), Value::U64(37)),
                (
                    String::from("power_mode"),
                    Value::Str(String::from("powersave")),
                ),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(app, &set_req, 1).status,
            Err(RBusError::Denied)
        );
        assert!(engine.handle_call(admin, &set_req, 2).status.is_ok());

        // Grant READ on service:sys to app and verify telemetry readout.
        let grant = GrantIssuePayload {
            subject: app.subject,
            scope: ResourceScope::Service(String::from("sys")),
            actions: ActionMask::READ,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: None,
            snapshot_name: None,
        };
        engine.handle_grant_issue(admin, grant, 3).unwrap();

        let read_req = CallRequest {
            service: String::from("sys"),
            action: String::from("power_info"),
            resource: String::from("service:sys"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = engine.handle_call(app, &read_req, 4);
        assert!(resp.status.is_ok());
        assert_eq!(resp.payload.get("battery_pct"), Some(&Value::U64(87)));
        assert_eq!(resp.payload.get("charging"), Some(&Value::Bool(true)));
        assert_eq!(resp.payload.get("discharging"), Some(&Value::Bool(false)));
        assert_eq!(resp.payload.get("ec_live"), Some(&Value::Bool(true)));
        assert_eq!(resp.payload.get("has_backlight"), Some(&Value::Bool(true)));
        assert_eq!(resp.payload.get("backlight_pct"), Some(&Value::U64(80)));
        assert_eq!(resp.payload.get("temp_deci_c"), Some(&Value::U64(425)));
        assert_eq!(
            resp.payload.get("pm_profile"),
            Some(&Value::Str(String::from("Mobile")))
        );
        assert_eq!(
            resp.payload.get("nic_driver"),
            Some(&Value::Str(String::from("usb-cdc-ecm")))
        );
        assert_eq!(resp.payload.get("has_s3"), Some(&Value::Bool(true)));
        assert_eq!(resp.payload.get("s3_slp_typa"), Some(&Value::U64(1)));
        assert_eq!(resp.payload.get("hwp_supported"), Some(&Value::Bool(true)));
        assert_eq!(resp.payload.get("aml_parsed"), Some(&Value::Bool(true)));
        assert_eq!(resp.payload.get("aml_objects"), Some(&Value::U64(37)));
        assert_eq!(
            resp.payload.get("power_mode"),
            Some(&Value::Str(String::from("powersave")))
        );
    }

    #[test]
    fn sys_power_mode_and_sleep_dry_run_validate_and_queue_control() {
        let mut engine = BrokerEngine::new(MockFs::default());
        let query_req = CallRequest {
            service: String::from("sys"),
            action: String::from("power_mode"),
            resource: String::from("service:sys"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let (_, payload, _) = engine.exec_sys_power_mode(&query_req).ok().expect("query");
        assert_eq!(
            payload.get("mode"),
            Some(&Value::Str(String::from("balanced")))
        );
        assert_eq!(payload.get("hwp_supported"), Some(&Value::Bool(false)));
        assert_eq!(engine.power.take_pending_power_mode(), None);

        let set_mode = CallRequest {
            args: vec![(
                String::from("mode"),
                Value::Str(String::from("performance")),
            )],
            ..query_req.clone()
        };
        let (_, payload, _) = engine.exec_sys_power_mode(&set_mode).ok().expect("set");
        assert_eq!(
            payload.get("mode"),
            Some(&Value::Str(String::from("performance")))
        );
        assert_eq!(payload.get("accepted"), Some(&Value::Bool(true)));
        assert_eq!(
            engine.power.take_pending_power_mode(),
            Some(String::from("performance"))
        );
        assert_eq!(engine.power.take_pending_power_mode(), None);

        let bad_mode = CallRequest {
            args: vec![(String::from("mode"), Value::Str(String::from("turbo")))],
            ..query_req
        };
        assert!(engine.exec_sys_power_mode(&bad_mode).is_err());

        // S3 dry-run before S3 telemetry is populated -> unsupported_no_s3
        let sleep_req = CallRequest {
            service: String::from("sys"),
            action: String::from("power_sleep"),
            resource: String::from("service:sys"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let (_, payload, _) = engine
            .exec_sys_power_sleep(&sleep_req)
            .ok()
            .expect("sleep1");
        assert_eq!(
            payload.get("status"),
            Some(&Value::Str(String::from("unsupported_no_s3")))
        );
        assert_eq!(payload.get("dry_run"), Some(&Value::Bool(true)));

        // Enable S3 + PM1a port -> ready_dry_run
        engine.power.has_s3 = true;
        engine.power.pm1a_port = 0x604;
        engine.power.s3_slp_typa = 1;
        let (_, payload, _) = engine
            .exec_sys_power_sleep(&sleep_req)
            .ok()
            .expect("sleep2");
        assert_eq!(payload.get("has_s3"), Some(&Value::Bool(true)));
        assert_eq!(payload.get("pm1a_port"), Some(&Value::U64(0x604)));
        assert_eq!(payload.get("s3_slp_typa"), Some(&Value::U64(1)));
        assert_eq!(payload.get("dry_run"), Some(&Value::Bool(true)));
        assert_eq!(
            payload.get("status"),
            Some(&Value::Str(String::from("ready_dry_run")))
        );

        // `sys.backlight` validates 15..=100, updates telemetry, and queues supervisor control.
        let bl_req = CallRequest {
            service: String::from("sys"),
            action: String::from("backlight"),
            resource: String::from("service:sys"),
            args: vec![(String::from("level"), Value::U64(60))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let (_, bl_p, _) = engine.exec_sys_backlight(&bl_req).ok().expect("backlight");
        assert_eq!(bl_p.get("backlight_pct"), Some(&Value::U64(60)));
        assert_eq!(engine.power.take_pending_backlight_pct(), Some(60));
        assert_eq!(engine.power.take_pending_backlight_pct(), None);

        let bl_bad = CallRequest {
            args: vec![(String::from("level"), Value::U64(10))],
            ..bl_req
        };
        assert!(engine.exec_sys_backlight(&bl_bad).is_err());
    }
}
