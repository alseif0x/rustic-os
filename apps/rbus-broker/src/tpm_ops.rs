// SPDX-License-Identifier: Apache-2.0
//! First-party TPM 2.0 telemetry (`sys.tpm_info`, `sys.set_tpm_info`) and
//! live PCR0-bound vault sealing self-test (`sys.tpm_seal_check`) for `rbus-broker`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::tpm2::{seal_vault_blob, unseal_vault_blob};
use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use crate::engine::{BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess};

const DEFAULT_SEAL_PASSPHRASE: &str = "rustic-tpm-selftest";
const SEAL_CHECK_SALT: [u8; 16] = *b"rustic-tpm-salt1";
const SEAL_CHECK_NONCE: [u8; 12] = *b"rustic-nonce";
const SEAL_CHECK_KEY_MATERIAL: [u8; 32] = *b"rustic-os-vault-pcr0-selftest-32";

fn p(name: &str, kind: ParamType, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required: false,
        description: String::from(description),
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn parse_pcr0_hex(hex: &str) -> Option<[u8; 32]> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in raw.as_chunks::<2>().0.iter().enumerate() {
        out[idx] = (hex_nibble(chunk[0])? << 4) | hex_nibble(chunk[1])?;
    }
    Some(out)
}

/// Live TPM 2.0 hardware probe and PCR0 boot-measurement telemetry stored in `rbus-broker`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TpmTelemetry {
    pub acpi_present: bool,
    pub hw_present: bool,
    pub interface: String,
    pub start_method: u64,
    pub vendor_id: u64,
    pub device_id: u64,
    pub control_area_addr: u64,
    pub startup_ok: bool,
    pub pcr0_hw: bool,
    pub rng_ok: bool,
    pub pcr0_hex: String,
}

impl Default for TpmTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl TpmTelemetry {
    pub fn new() -> Self {
        Self {
            acpi_present: false,
            hw_present: false,
            interface: String::from("none"),
            start_method: 0,
            vendor_id: 0,
            device_id: 0,
            control_area_addr: 0,
            startup_ok: false,
            pcr0_hw: false,
            rng_ok: false,
            pcr0_hex: "0".repeat(64),
        }
    }

    /// Serializes live TPM 2.0 telemetry as a `Value::Map` for `sys.tpm_info`.
    pub(crate) fn to_value_map(&self) -> Value {
        Value::Map(vec![
            (String::from("acpi_present"), Value::Bool(self.acpi_present)),
            (String::from("hw_present"), Value::Bool(self.hw_present)),
            (
                String::from("interface"),
                Value::Str(self.interface.clone()),
            ),
            (String::from("start_method"), Value::U64(self.start_method)),
            (String::from("vendor_id"), Value::U64(self.vendor_id)),
            (String::from("device_id"), Value::U64(self.device_id)),
            (
                String::from("control_area_addr"),
                Value::U64(self.control_area_addr),
            ),
            (String::from("startup_ok"), Value::Bool(self.startup_ok)),
            (String::from("pcr0_hw"), Value::Bool(self.pcr0_hw)),
            (String::from("rng_ok"), Value::Bool(self.rng_ok)),
            (String::from("pcr0_hex"), Value::Str(self.pcr0_hex.clone())),
        ])
    }

    /// Applies validated admin fields from a `sys.set_tpm_info` request.
    pub(crate) fn apply_update(&mut self, req: &CallRequest) {
        let bool_arg = |k| req.arg(k).and_then(Value::as_bool);
        let u64_arg = |k| req.arg(k).and_then(Value::as_u64);
        if let Some(v) = bool_arg("acpi_present") {
            self.acpi_present = v;
        }
        if let Some(v) = bool_arg("hw_present") {
            self.hw_present = v;
        }
        if let Some(s) = req.arg("interface").and_then(Value::as_str) {
            self.interface = s.chars().take(32).collect();
        }
        if let Some(v) = u64_arg("start_method") {
            self.start_method = v & 0xFFFF;
        }
        if let Some(v) = u64_arg("vendor_id") {
            self.vendor_id = v & 0xFFFF;
        }
        if let Some(v) = u64_arg("device_id") {
            self.device_id = v & 0xFFFF;
        }
        if let Some(v) = u64_arg("control_area_addr") {
            self.control_area_addr = v;
        }
        if let Some(v) = bool_arg("startup_ok") {
            self.startup_ok = v;
        }
        if let Some(v) = bool_arg("pcr0_hw") {
            self.pcr0_hw = v;
        }
        if let Some(v) = bool_arg("rng_ok") {
            self.rng_ok = v;
        }
        if let Some(s) = req.arg("pcr0_hex").and_then(Value::as_str) {
            let trimmed = s.trim();
            if parse_pcr0_hex(trimmed).is_some() {
                self.pcr0_hex = trimmed.to_ascii_lowercase();
            }
        }
    }

    /// Exercises `rustic_crypto::tpm2::{seal_vault_blob, unseal_vault_blob}` against
    /// the live PCR0 digest and verifies 1-bit PCR0 tamper rejection.
    pub(crate) fn run_seal_check(&self, passphrase: &str) -> Value {
        let pass = if passphrase.is_empty() {
            DEFAULT_SEAL_PASSPHRASE
        } else {
            passphrase
        };
        let pcr0 = parse_pcr0_hex(&self.pcr0_hex).unwrap_or([0u8; 32]);
        let sealed = seal_vault_blob(
            &SEAL_CHECK_KEY_MATERIAL,
            pass.as_bytes(),
            &SEAL_CHECK_SALT,
            &SEAL_CHECK_NONCE,
            &pcr0,
        );
        let unseal_ok = unseal_vault_blob(
            &sealed,
            pass.as_bytes(),
            &SEAL_CHECK_SALT,
            &SEAL_CHECK_NONCE,
            &pcr0,
        )
        .is_ok_and(|out| out == SEAL_CHECK_KEY_MATERIAL);

        let mut tampered_pcr0 = pcr0;
        tampered_pcr0[0] ^= 0x01;
        let tamper_rejected = unseal_vault_blob(
            &sealed,
            pass.as_bytes(),
            &SEAL_CHECK_SALT,
            &SEAL_CHECK_NONCE,
            &tampered_pcr0,
        )
        .is_err();

        Value::Map(vec![
            (
                String::from("sealed_bytes"),
                Value::U64(sealed.len() as u64),
            ),
            (String::from("unseal_ok"), Value::Bool(unseal_ok)),
            (
                String::from("tamper_rejected"),
                Value::Bool(tamper_rejected),
            ),
            (String::from("pcr0_hw"), Value::Bool(self.pcr0_hw)),
            (String::from("pcr0_hex"), Value::Str(self.pcr0_hex.clone())),
        ])
    }
}

/// Appends M77 `tpm_info`, `set_tpm_info`, and `tpm_seal_check` actions to `sys`.
pub(crate) fn register_tpm_actions(actions: &mut Vec<ActionDesc>) {
    actions.push(ActionDesc {
        name: String::from("tpm_info"),
        description: String::from("Query live TPM 2.0 CRB/TIS probe state and PCR0 boot digest"),
        required_action: ActionMask::READ,
        params: Vec::new(),
    });
    let set_params = [
        ("acpi_present", ParamType::Bool, "ACPI TPM2 table present"),
        ("hw_present", ParamType::Bool, "TPM 2.0 hw/swtpm detected"),
        ("interface", ParamType::Str, "crb, tis, or none"),
        ("start_method", ParamType::U64, "ACPI TPM2 start method"),
        ("vendor_id", ParamType::U64, "TPM 16-bit vendor ID"),
        ("device_id", ParamType::U64, "TPM 16-bit device ID"),
        ("control_area_addr", ParamType::U64, "CRB control area addr"),
        ("startup_ok", ParamType::Bool, "TPM2_Startup(CLEAR) ok"),
        ("pcr0_hw", ParamType::Bool, "PCR0 read from TPM hardware"),
        ("rng_ok", ParamType::Bool, "TPM2_GetRandom succeeded"),
        ("pcr0_hex", ParamType::Str, "64-char hex SHA-256 PCR0"),
    ];
    actions.push(ActionDesc {
        name: String::from("set_tpm_info"),
        description: String::from("Admin: publish kernel-probed TPM 2.0 status and PCR0 digest"),
        required_action: ActionMask::ADMIN,
        params: set_params.into_iter().map(|(n, k, d)| p(n, k, d)).collect(),
    });
    actions.push(ActionDesc {
        name: String::from("tpm_seal_check"),
        description: String::from(
            "Verify PCR0-bound vault sealing round-trip and tamper rejection",
        ),
        required_action: ActionMask::READ,
        params: vec![p(
            "passphrase",
            ParamType::Str,
            "Optional passphrase (defaults to 'rustic-tpm-selftest')",
        )],
    });
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_sys_tpm_info(&self) -> Result<ExecSuccess, ExecFailure> {
        Ok((None, self.tpm.to_value_map(), String::from("service:sys")))
    }

    pub(crate) fn exec_sys_set_tpm_info(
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
        self.tpm.apply_update(req);
        let payload = Value::Map(vec![(String::from("ok"), Value::Bool(true))]);
        Ok((None, payload, String::from("service:sys")))
    }

    pub(crate) fn exec_sys_tpm_seal_check(
        &self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let pass = req.arg("passphrase").and_then(Value::as_str).unwrap_or("");
        Ok((
            None,
            self.tpm.run_seal_check(pass),
            String::from("service:sys"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_tpm_schema_actions_with_expected_masks() {
        let mut actions = Vec::new();
        register_tpm_actions(&mut actions);
        assert_eq!(actions.len(), 3);
        assert_eq!(actions[0].name, "tpm_info");
        assert_eq!(actions[0].required_action, ActionMask::READ);
        assert_eq!(actions[1].name, "set_tpm_info");
        assert_eq!(actions[1].required_action, ActionMask::ADMIN);
        assert_eq!(actions[2].name, "tpm_seal_check");
        assert_eq!(actions[2].required_action, ActionMask::READ);
    }

    #[test]
    fn telemetry_update_serialization_and_seal_check_roundtrip() {
        let mut tpm = TpmTelemetry::default();
        assert_eq!(tpm.interface, "none");
        assert_eq!(tpm.pcr0_hex.len(), 64);

        let pcr0 = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
        let req = CallRequest {
            service: String::from("sys"),
            action: String::from("set_tpm_info"),
            resource: String::from("service:sys"),
            args: vec![
                (String::from("acpi_present"), Value::Bool(true)),
                (String::from("hw_present"), Value::Bool(true)),
                (String::from("interface"), Value::Str(String::from("crb"))),
                (String::from("start_method"), Value::U64(7)),
                (String::from("vendor_id"), Value::U64(0x1014)),
                (String::from("device_id"), Value::U64(0x0001)),
                (String::from("control_area_addr"), Value::U64(0xFED4_0040)),
                (String::from("startup_ok"), Value::Bool(true)),
                (String::from("pcr0_hw"), Value::Bool(true)),
                (String::from("rng_ok"), Value::Bool(true)),
                (String::from("pcr0_hex"), Value::Str(String::from(pcr0))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        tpm.apply_update(&req);

        let map = tpm.to_value_map();
        assert_eq!(map.get("hw_present"), Some(&Value::Bool(true)));
        assert_eq!(map.get("vendor_id"), Some(&Value::U64(0x1014)));
        assert_eq!(
            map.get("pcr0_hex"),
            Some(&Value::Str(pcr0.to_ascii_lowercase()))
        );

        let seal = tpm.run_seal_check("");
        assert_eq!(seal.get("sealed_bytes"), Some(&Value::U64(48)));
        assert_eq!(seal.get("unseal_ok"), Some(&Value::Bool(true)));
        assert_eq!(seal.get("tamper_rejected"), Some(&Value::Bool(true)));
        assert_eq!(seal.get("pcr0_hw"), Some(&Value::Bool(true)));
    }
}
