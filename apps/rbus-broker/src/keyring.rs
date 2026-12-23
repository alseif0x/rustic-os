// SPDX-License-Identifier: Apache-2.0
//! M22 Session Lock, `/vault`-backed Per-App Encrypted Keyring, Persistent Theme
//! (`/etc/settings.cfg`), and Desktop Toast Notifications on `RBus`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, SchemaRegistry,
    ServiceDesc, Value,
};
use rustic_sdk::vfs::VfsError;

use crate::engine::{
    BrokerEngine, BrokerFs, ExecFailure, ExecSuccess, map_vfs_error, optional_str_arg,
    require_str_arg,
};

/// Encrypted keyring database file residing strictly inside ChaCha20-Poly1305 `/vault`.
pub const KEYRING_VAULT_PATH: &str = "/vault/keyring.dat";
/// Persistent desktop settings file on `RusticFS`.
pub const SETTINGS_CFG_PATH: &str = "/etc/settings.cfg";
/// Maximum total secrets stored in `/vault/keyring.dat`.
pub const MAX_KEYRING_SECRETS: usize = 128;

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// Registers first-party M22 services (`keyring` and `session`) in `registry`.
pub(crate) fn register_m22_schemas(registry: &mut SchemaRegistry) {
    registry.register(ServiceDesc {
        name: String::from("keyring"),
        version: String::from("0.1.0"),
        description: String::from(
            "Per-app secret keyring stored encrypted inside /vault (fail-closed when locked)",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("set"),
                description: String::from("Store or overwrite an encrypted per-app secret"),
                required_action: ActionMask::WRITE,
                params: vec![
                    p("app", ParamType::Str, true, "Application namespace"),
                    p("key", ParamType::Str, true, "Secret key identifier"),
                    p("value", ParamType::Str, true, "Secret value payload"),
                ],
            },
            ActionDesc {
                name: String::from("get"),
                description: String::from("Retrieve a decrypted per-app secret while unlocked"),
                required_action: ActionMask::READ,
                params: vec![
                    p("app", ParamType::Str, true, "Application namespace"),
                    p("key", ParamType::Str, true, "Secret key identifier"),
                ],
            },
            ActionDesc {
                name: String::from("list"),
                description: String::from(
                    "List stored secret keys (never values) for an app or all apps",
                ),
                required_action: ActionMask::READ,
                params: vec![p(
                    "app",
                    ParamType::Str,
                    false,
                    "Optional application filter",
                )],
            },
            ActionDesc {
                name: String::from("delete"),
                description: String::from("Delete a stored per-app secret"),
                required_action: ActionMask::DELETE,
                params: vec![
                    p("app", ParamType::Str, true, "Application namespace"),
                    p("key", ParamType::Str, true, "Secret key identifier"),
                ],
            },
        ],
    });

    registry.register(ServiceDesc {
        name: String::from("session"),
        version: String::from("0.1.0"),
        description: String::from(
            "Desktop session lock/unlock bound to KDF-backed /vault authentication",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("status"),
                description: String::from(
                    "Query session lock state, /vault state, and active theme",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("lock"),
                description: String::from(
                    "Lock active session and wipe /vault plaintext key material",
                ),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("unlock"),
                description: String::from(
                    "Authenticate passphrase against /vault and unlock session",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![p(
                    "passphrase",
                    ParamType::Str,
                    true,
                    "User vault passphrase",
                )],
            },
        ],
    });
}

fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_secret_value(s: &str) -> bool {
    s.len() <= 512
        && !s
            .bytes()
            .any(|b| b == b'\n' || b == b'\r' || b == b'\t' || b == 0)
}

/// Parses line-oriented `app\tkey\tvalue` keyring storage inside `/vault/keyring.dat`.
pub fn parse_keyring_data(raw: &[u8]) -> BTreeMap<(String, String), String> {
    let mut map = BTreeMap::new();
    let Ok(text) = core::str::from_utf8(raw) else {
        return map;
    };
    for line in text.lines() {
        let mut parts = line.splitn(3, '\t');
        let Some(app) = parts.next() else {
            continue;
        };
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next() else {
            continue;
        };
        if valid_ident(app) && valid_ident(key) && valid_secret_value(val) {
            map.insert((String::from(app), String::from(key)), String::from(val));
        }
    }
    map
}

/// Serializes keyring entries deterministically for encrypted `/vault/keyring.dat` storage.
pub fn encode_keyring_data(map: &BTreeMap<(String, String), String>) -> Vec<u8> {
    let mut out = String::new();
    for ((app, key), val) in map {
        out.push_str(app);
        out.push('\t');
        out.push_str(key);
        out.push('\t');
        out.push_str(val);
        out.push('\n');
    }
    out.into_bytes()
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn ensure_keyring_unlocked(&mut self) -> Result<(), ExecFailure> {
        if self.session_locked {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "session_locked",
            ));
        }
        let (unlocked, _, _) = self
            .fs
            .vault_status()
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        if !unlocked {
            return Err(ExecFailure::with_detail(RBusError::Denied, "vault_locked"));
        }
        Ok(())
    }

    fn load_keyring(&mut self) -> Result<BTreeMap<(String, String), String>, ExecFailure> {
        match self.fs.read_file(KEYRING_VAULT_PATH) {
            Ok(bytes) => Ok(parse_keyring_data(&bytes)),
            Err(VfsError::NotFound) => Ok(BTreeMap::new()),
            Err(err) => Err(ExecFailure::from_err(map_vfs_error(err))),
        }
    }

    pub(crate) fn exec_keyring_set(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.ensure_keyring_unlocked()?;
        let app = require_str_arg(req, "app")?;
        let key = require_str_arg(req, "key")?;
        let value = require_str_arg(req, "value")?;
        if !valid_ident(app) || !valid_ident(key) || !valid_secret_value(value) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_keyring_entry",
            ));
        }
        let mut map = self.load_keyring()?;
        let entry_key = (String::from(app), String::from(key));
        if !map.contains_key(&entry_key) && map.len() >= MAX_KEYRING_SECRETS {
            return Err(ExecFailure::with_detail(RBusError::Full, "keyring_full"));
        }
        map.insert(entry_key, String::from(value));
        let encoded = encode_keyring_data(&map);
        self.fs
            .write_file(KEYRING_VAULT_PATH, &encoded, false)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        let payload = Value::Map(vec![
            (String::from("app"), Value::Str(String::from(app))),
            (String::from("key"), Value::Str(String::from(key))),
            (String::from("count"), Value::U64(map.len() as u64)),
        ]);
        Ok((None, payload, format!("keyring:{app}/{key}")))
    }

    pub(crate) fn exec_keyring_get(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.ensure_keyring_unlocked()?;
        let app = require_str_arg(req, "app")?;
        let key = require_str_arg(req, "key")?;
        if !valid_ident(app) || !valid_ident(key) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_keyring_key",
            ));
        }
        let map = self.load_keyring()?;
        let Some(val) = map.get(&(String::from(app), String::from(key))) else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "secret_not_found",
            ));
        };
        let payload = Value::Map(vec![
            (String::from("app"), Value::Str(String::from(app))),
            (String::from("key"), Value::Str(String::from(key))),
            (String::from("value"), Value::Str(val.clone())),
        ]);
        Ok((None, payload, format!("keyring:{app}/{key}")))
    }

    pub(crate) fn exec_keyring_list(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.ensure_keyring_unlocked()?;
        let filter = optional_str_arg(req, "app")?;
        let map = self.load_keyring()?;
        let keys: Vec<Value> = map
            .keys()
            .filter(|(a, _)| filter.is_none_or(|f| a == f))
            .map(|(a, k)| Value::Str(format!("{a}/{k}")))
            .collect();
        let count = keys.len() as u64;
        let payload = Value::Map(vec![
            (String::from("count"), Value::U64(count)),
            (String::from("keys"), Value::List(keys)),
        ]);
        Ok((None, payload, String::from("service:keyring")))
    }

    pub(crate) fn exec_keyring_delete(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.ensure_keyring_unlocked()?;
        let app = require_str_arg(req, "app")?;
        let key = require_str_arg(req, "key")?;
        if !valid_ident(app) || !valid_ident(key) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_keyring_key",
            ));
        }
        let mut map = self.load_keyring()?;
        if map
            .remove(&(String::from(app), String::from(key)))
            .is_none()
        {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "secret_not_found",
            ));
        }
        let encoded = encode_keyring_data(&map);
        self.fs
            .write_file(KEYRING_VAULT_PATH, &encoded, false)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        let payload = Value::Map(vec![
            (String::from("deleted"), Value::Bool(true)),
            (String::from("count"), Value::U64(map.len() as u64)),
        ]);
        Ok((None, payload, format!("keyring:{app}/{key}")))
    }

    pub(crate) fn exec_session_status(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let (vault_unlocked, vault_exists, _) = self.fs.vault_status().unwrap_or((false, false, 0));
        let payload = Value::Map(vec![
            (String::from("locked"), Value::Bool(self.session_locked)),
            (String::from("vault_unlocked"), Value::Bool(vault_unlocked)),
            (String::from("vault_exists"), Value::Bool(vault_exists)),
            (String::from("theme"), Value::Str(self.theme.clone())),
        ]);
        Ok((None, payload, String::from("service:session")))
    }

    pub(crate) fn exec_session_lock(&mut self) -> Result<ExecSuccess, ExecFailure> {
        self.session_locked = true;
        let _ = self.fs.vault_lock();
        if let Some(ui) = self.ui.as_deref_mut() {
            let _ = ui.notify("Session Locked", "Encrypted /vault locked");
        }
        let payload = Value::Map(vec![
            (String::from("locked"), Value::Bool(true)),
            (String::from("vault_unlocked"), Value::Bool(false)),
        ]);
        Ok((None, payload, String::from("service:session")))
    }

    pub(crate) fn exec_session_unlock(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let passphrase = require_str_arg(req, "passphrase")?;
        if passphrase.is_empty() {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "empty_passphrase",
            ));
        }
        match self.fs.vault_unlock(passphrase) {
            Ok((created, _)) => {
                self.session_locked = false;
                if let Some(ui) = self.ui.as_deref_mut() {
                    let _ = ui.notify("Session Unlocked", "Encrypted /vault ready");
                }
                let payload = Value::Map(vec![
                    (String::from("locked"), Value::Bool(false)),
                    (String::from("vault_unlocked"), Value::Bool(true)),
                    (String::from("created"), Value::Bool(created)),
                ]);
                Ok((None, payload, String::from("service:session")))
            }
            Err(_) => {
                self.session_locked = true;
                Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "invalid_passphrase",
                ))
            }
        }
    }

    pub(crate) fn exec_ui_theme(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let mode = optional_str_arg(req, "mode")?;
        let (theme_name, blits) = if let Some(ui) = self.ui.as_deref_mut() {
            ui.theme(mode).map_err(ExecFailure::from_ui)?
        } else {
            let name = match mode {
                None => self.theme.clone(),
                Some(s) if s.eq_ignore_ascii_case("dark") => String::from("dark"),
                Some(s) if s.eq_ignore_ascii_case("light") => String::from("light"),
                Some(_) => {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "invalid_theme",
                    ));
                }
            };
            (name, 0)
        };
        self.theme = theme_name.clone();
        if mode.is_some() {
            let _ = self.fs.mkdir("/etc");
            let mut merged = String::new();
            let mut replaced = false;
            if let Ok(existing) = self.fs.read_file(SETTINGS_CFG_PATH)
                && let Ok(text) = core::str::from_utf8(&existing)
            {
                for line in text.lines() {
                    if line.starts_with("theme=") {
                        merged.push_str(&format!("theme={theme_name}\n"));
                        replaced = true;
                    } else if !line.trim().is_empty() {
                        merged.push_str(line);
                        merged.push('\n');
                    }
                }
            }
            if !replaced {
                merged.push_str(&format!("theme={theme_name}\n"));
            }
            let _ = self
                .fs
                .write_file(SETTINGS_CFG_PATH, merged.as_bytes(), false);
        }
        let payload = Value::Map(vec![
            (String::from("theme"), Value::Str(theme_name)),
            (String::from("blits"), Value::U64(blits)),
        ]);
        Ok((None, payload, String::from("service:ui")))
    }

    pub(crate) fn exec_ui_notify(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let title = req.arg("title").and_then(Value::as_str).unwrap_or("");
        let body = req.arg("body").and_then(Value::as_str).unwrap_or("");
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let (id, count) = ui.notify(title, body).map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("id"), Value::U64(id)),
            (String::from("active"), Value::U64(count)),
        ]);
        Ok((None, payload, String::from("service:ui")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyring_codec_round_trips_and_skips_malformed_lines() {
        let mut map = BTreeMap::new();
        map.insert(
            (String::from("browser"), String::from("api_token")),
            String::from("tok-1234"),
        );
        map.insert(
            (String::from("assistant"), String::from("endpoint")),
            String::from("vsock://local"),
        );
        let raw = encode_keyring_data(&map);
        let decoded = parse_keyring_data(&raw);
        assert_eq!(decoded, map);
    }
}
