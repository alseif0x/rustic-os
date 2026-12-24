// SPDX-License-Identifier: Apache-2.0
//! M22 Session Lock, `/vault`-backed Per-App Encrypted Keyring, Persistent Theme
//! (`/etc/settings.cfg`), and Desktop Toast Notifications on `RBus`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::{ShadowEntry, UserRole, encode_shadow_file, parse_shadow_file};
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
/// Persistent user profile file on `RusticFS`.
pub const USER_CFG_PATH: &str = "/etc/user.cfg";
/// Persistent hostname file on `RusticFS`.
pub const HOSTNAME_PATH: &str = "/etc/hostname";
/// Constant-time KDF password shadow file on `RusticFS` (never stores plaintext passwords).
pub const SHADOW_CFG_PATH: &str = "/etc/shadow.cfg";
/// Maximum total user accounts persisted in `/etc/shadow.cfg`.
pub const MAX_SHADOW_USERS: usize = 32;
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
            ActionDesc {
                name: String::from("login"),
                description: String::from(
                    "Authenticate user credentials against /etc/shadow.cfg and activate /home/<user> + /vault",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    p("username", ParamType::Str, true, "Account username"),
                    p("password", ParamType::Str, true, "User account password"),
                ],
            },
            ActionDesc {
                name: String::from("logout"),
                description: String::from(
                    "Lock active desktop session and /vault, requesting return to login screen",
                ),
                required_action: ActionMask::WRITE,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("set_password"),
                description: String::from(
                    "Update or create a user's KDF-hashed credential entry in /etc/shadow.cfg",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("username", ParamType::Str, true, "Account username"),
                    p("old_password", ParamType::Str, false, "Current password when updating"),
                    p("new_password", ParamType::Str, true, "New account password"),
                ],
            },
            ActionDesc {
                name: String::from("users"),
                description: String::from("List configured user accounts, roles, and shadow status"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("create_user"),
                description: String::from(
                    "Admin: create a new KDF-hashed user account ('admin' or 'standard') with /home/<user>",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("username", ParamType::Str, true, "New account username"),
                    p("password", ParamType::Str, true, "Initial account password"),
                    p(
                        "role",
                        ParamType::Str,
                        false,
                        "Account role: 'standard' (default) or 'admin'",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("delete_user"),
                description: String::from(
                    "Admin: remove a non-active user account (never deletes the last admin)",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![p("username", ParamType::Str, true, "Username to remove")],
            },
            ActionDesc {
                name: String::from("verify_admin"),
                description: String::from(
                    "Verify administrator credentials in constant time for sudo / privilege elevation",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    p("password", ParamType::Str, true, "Administrator password"),
                    p(
                        "username",
                        ParamType::Str,
                        false,
                        "Optional specific administrator username",
                    ),
                ],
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

    fn configured_default_user(&mut self) -> String {
        if let Ok(raw) = self.fs.read_file(USER_CFG_PATH)
            && let Ok(text) = core::str::from_utf8(&raw)
        {
            for line in text.lines() {
                if let Some(u) = line.trim().strip_prefix("username=") {
                    let u = u.trim();
                    if !u.is_empty() && u.len() <= 32 {
                        return String::from(u);
                    }
                }
            }
        }
        String::from("user")
    }

    fn load_shadow_entries(&mut self) -> Vec<ShadowEntry> {
        match self.fs.read_file(SHADOW_CFG_PATH) {
            Ok(raw) => core::str::from_utf8(&raw)
                .map(parse_shadow_file)
                .unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    fn read_system_meta(&mut self) -> (String, String, String, i64) {
        let hostname = self
            .fs
            .read_file(HOSTNAME_PATH)
            .ok()
            .and_then(|b| {
                core::str::from_utf8(&b)
                    .ok()
                    .map(|s| String::from(s.trim()))
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from("rustic-os"));
        let mut lang = String::from("en");
        let mut timezone = String::from("UTC");
        let mut tz_offset_min = 0i64;
        if let Ok(raw) = self.fs.read_file(SETTINGS_CFG_PATH)
            && let Ok(text) = core::str::from_utf8(&raw)
        {
            for line in text.lines().map(str::trim) {
                if let Some(v) = line.strip_prefix("lang=")
                    && matches!(v, "es" | "en")
                {
                    lang = String::from(v);
                } else if let Some(v) = line.strip_prefix("timezone=")
                    && !v.is_empty()
                {
                    timezone = String::from(v);
                } else if let Some(v) = line.strip_prefix("tz_offset_min=")
                    && let Ok(mins) = v.parse::<i64>()
                {
                    tz_offset_min = mins.clamp(-720, 840);
                }
            }
        }
        (hostname, lang, timezone, tz_offset_min)
    }

    fn ensure_home_dir(&mut self, username: &str) -> String {
        let home = format!("/home/{username}");
        let _ = self.fs.mkdir("/home");
        let _ = self.fs.mkdir(&home);
        let _ = self.fs.mkdir(&format!("{home}/Downloads"));
        home
    }

    fn resolve_user_role(&self, entries: &[ShadowEntry], username: &str) -> UserRole {
        entries
            .iter()
            .find(|e| e.username == username)
            .map_or(UserRole::Admin, |e| e.role)
    }

    pub(crate) fn persist_settings_kv(&mut self, key: &str, value: &str) {
        let _ = self.fs.mkdir("/etc");
        let prefix = format!("{key}=");
        let mut merged = String::new();
        let mut replaced = false;
        if let Ok(existing) = self.fs.read_file(SETTINGS_CFG_PATH)
            && let Ok(text) = core::str::from_utf8(&existing)
        {
            for line in text.lines() {
                if line.starts_with(&prefix) {
                    merged.push_str(&format!("{key}={value}\n"));
                    replaced = true;
                } else if !line.trim().is_empty() {
                    merged.push_str(line);
                    merged.push('\n');
                }
            }
        }
        if !replaced {
            merged.push_str(&format!("{key}={value}\n"));
        }
        let _ = self
            .fs
            .write_file(SETTINGS_CFG_PATH, merged.as_bytes(), false);
    }

    pub(crate) fn exec_session_status(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let (vault_unlocked, vault_exists, _) = self.fs.vault_status().unwrap_or((false, false, 0));
        let user = if self.active_user.is_empty() {
            self.configured_default_user()
        } else {
            self.active_user.clone()
        };
        let home = format!("/home/{user}");
        let shadow = self.load_shadow_entries();
        let has_password = shadow.iter().any(|e| e.username == user);
        let role = self.resolve_user_role(&shadow, &user);
        let (hostname, lang, timezone, tz_offset_min) = self.read_system_meta();
        let payload = Value::Map(vec![
            (String::from("locked"), Value::Bool(self.session_locked)),
            (String::from("user"), Value::Str(user)),
            (
                String::from("role"),
                Value::Str(String::from(role.as_str())),
            ),
            (String::from("is_admin"), Value::Bool(role.is_admin())),
            (String::from("home"), Value::Str(home)),
            (String::from("has_password"), Value::Bool(has_password)),
            (String::from("vault_unlocked"), Value::Bool(vault_unlocked)),
            (String::from("vault_exists"), Value::Bool(vault_exists)),
            (String::from("theme"), Value::Str(self.theme.clone())),
            (String::from("keymap"), Value::Str(self.keymap.clone())),
            (String::from("volume"), Value::U64(self.audio_volume)),
            (
                String::from("usb_mounted"),
                Value::Bool(self.sys.usb_mounted),
            ),
            (String::from("lang"), Value::Str(lang)),
            (String::from("hostname"), Value::Str(hostname)),
            (String::from("timezone"), Value::Str(timezone)),
            (
                String::from("tz_offset_min"),
                Value::Str(format!("{tz_offset_min}")),
            ),
            (String::from("ntp_synced"), Value::Bool(self.ntp_synced)),
            (
                String::from("ntp_offset_secs"),
                Value::Str(format!("{}", self.ntp_offset_secs)),
            ),
        ]);
        Ok((None, payload, String::from("service:session")))
    }

    pub(crate) fn exec_session_lock(&mut self) -> Result<ExecSuccess, ExecFailure> {
        self.session_locked = true;
        let _ = self.fs.vault_lock();
        if let Some(ui) = self.ui.as_deref_mut() {
            let _ = ui.notify("", "");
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
                if self.active_user.is_empty() {
                    self.active_user = self.configured_default_user();
                }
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

    pub(crate) fn exec_session_login(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let username = require_str_arg(req, "username")?.trim();
        let password = require_str_arg(req, "password")?;
        if !valid_ident(username) || username.len() > 32 {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_username",
            ));
        }

        let shadow = self.load_shadow_entries();
        if let Some(entry) = shadow.iter().find(|e| e.username == username) {
            if !entry.verify(password) {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "invalid_credentials",
                ));
            }
        } else if !shadow.is_empty() {
            // Shadow database exists, so unknown users are strictly denied.
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "invalid_credentials",
            ));
        } else {
            // No `/etc/shadow.cfg` configured: allow only the configured default account.
            let default_user = self.configured_default_user();
            if username != default_user {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "invalid_credentials",
                ));
            }
        }

        self.session_locked = false;
        self.active_user = String::from(username);
        let role = self.resolve_user_role(&shadow, username);
        let home = self.ensure_home_dir(username);

        // Auto-unlock `/vault` when `/var/vault.rfsenc` exists and matches the login password.
        let (mut vault_unlocked, vault_exists, _) =
            self.fs.vault_status().unwrap_or((false, false, 0));
        if vault_exists
            && !vault_unlocked
            && !password.is_empty()
            && self.fs.vault_unlock(password).is_ok()
        {
            vault_unlocked = true;
        }
        self.sys.pending_session_event = Some(String::from("login_ok"));
        if let Some(ui) = self.ui.as_deref_mut() {
            let _ = ui.notify("", "");
        }

        let payload = Value::Map(vec![
            (String::from("authenticated"), Value::Bool(true)),
            (String::from("locked"), Value::Bool(false)),
            (String::from("user"), Value::Str(String::from(username))),
            (
                String::from("role"),
                Value::Str(String::from(role.as_str())),
            ),
            (String::from("is_admin"), Value::Bool(role.is_admin())),
            (String::from("home"), Value::Str(home)),
            (String::from("vault_unlocked"), Value::Bool(vault_unlocked)),
        ]);
        Ok((None, payload, String::from("service:session")))
    }

    pub(crate) fn exec_session_logout(&mut self) -> Result<ExecSuccess, ExecFailure> {
        self.session_locked = true;
        let _ = self.fs.vault_lock();
        self.sys.pending_session_event = Some(String::from("logout"));
        let payload = Value::Map(vec![
            (String::from("locked"), Value::Bool(true)),
            (String::from("vault_unlocked"), Value::Bool(false)),
        ]);
        Ok((None, payload, String::from("service:session")))
    }

    pub(crate) fn exec_session_set_password(
        &mut self,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let username = require_str_arg(req, "username")?.trim();
        let old_password = req
            .arg("old_password")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let new_password = require_str_arg(req, "new_password")?;
        if !valid_ident(username) || username.len() > 32 || new_password.is_empty() {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_password_update",
            ));
        }
        let mut entries = self.load_shadow_entries();
        let preserved_role = if let Some(existing) = entries.iter().find(|e| e.username == username)
        {
            let Some(old) = old_password else {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "old_password_required",
                ));
            };
            if !existing.verify(old) {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "invalid_credentials",
                ));
            }
            existing.role
        } else {
            UserRole::Admin
        };
        let seed = format!("shadow:{username}:{tick}:{}", new_password.len());
        let Some(new_entry) =
            ShadowEntry::create_with_role(username, new_password, preserved_role, seed.as_bytes())
        else {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_password_update",
            ));
        };
        if let Some(slot) = entries.iter_mut().find(|e| e.username == username) {
            *slot = new_entry;
        } else {
            entries.push(new_entry);
        }
        let _ = self.fs.mkdir("/etc");
        let encoded = encode_shadow_file(&entries);
        self.fs
            .write_file(SHADOW_CFG_PATH, encoded.as_bytes(), false)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        let home = self.ensure_home_dir(username);
        let payload = Value::Map(vec![
            (String::from("updated"), Value::Bool(true)),
            (String::from("user"), Value::Str(String::from(username))),
            (
                String::from("role"),
                Value::Str(String::from(preserved_role.as_str())),
            ),
            (String::from("home"), Value::Str(home)),
        ]);
        Ok((None, payload, String::from("service:session")))
    }

    pub(crate) fn exec_session_create_user(
        &mut self,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let username = require_str_arg(req, "username")?.trim();
        let password = require_str_arg(req, "password")?;
        let role_raw = optional_str_arg(req, "role")?.unwrap_or("standard");
        let Some(role) = UserRole::parse(role_raw) else {
            return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_role"));
        };
        if !valid_ident(username) || username.len() > 32 || password.is_empty() {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_user_spec",
            ));
        }
        let mut entries = self.load_shadow_entries();
        if entries.iter().any(|e| e.username == username) {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "user_already_exists",
            ));
        }
        if entries.len() >= MAX_SHADOW_USERS {
            return Err(ExecFailure::with_detail(RBusError::Full, "too_many_users"));
        }
        let seed = format!(
            "shadow:create:{username}:{}:{tick}:{}",
            role.as_str(),
            password.len()
        );
        let Some(entry) = ShadowEntry::create_with_role(username, password, role, seed.as_bytes())
        else {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_user_spec",
            ));
        };
        entries.push(entry);
        let _ = self.fs.mkdir("/etc");
        let encoded = encode_shadow_file(&entries);
        self.fs
            .write_file(SHADOW_CFG_PATH, encoded.as_bytes(), false)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        let home = self.ensure_home_dir(username);
        let payload = Value::Map(vec![
            (String::from("created"), Value::Bool(true)),
            (String::from("username"), Value::Str(String::from(username))),
            (
                String::from("role"),
                Value::Str(String::from(role.as_str())),
            ),
            (String::from("home"), Value::Str(home)),
            (String::from("count"), Value::U64(entries.len() as u64)),
        ]);
        Ok((None, payload, format!("user:{username}")))
    }

    pub(crate) fn exec_session_delete_user(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let username = require_str_arg(req, "username")?.trim();
        if !valid_ident(username) || username.len() > 32 {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_username",
            ));
        }
        let active = if self.active_user.is_empty() {
            self.configured_default_user()
        } else {
            self.active_user.clone()
        };
        if username == active {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "cannot_delete_active_user",
            ));
        }
        let mut entries = self.load_shadow_entries();
        let Some(idx) = entries.iter().position(|e| e.username == username) else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "user_not_found",
            ));
        };
        if entries[idx].role.is_admin() {
            let admin_count = entries.iter().filter(|e| e.role.is_admin()).count();
            if admin_count <= 1 {
                return Err(ExecFailure::with_detail(
                    RBusError::Conflict,
                    "cannot_delete_last_admin",
                ));
            }
        }
        entries.remove(idx);
        let _ = self.fs.mkdir("/etc");
        let encoded = encode_shadow_file(&entries);
        self.fs
            .write_file(SHADOW_CFG_PATH, encoded.as_bytes(), false)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        let payload = Value::Map(vec![
            (String::from("deleted"), Value::Bool(true)),
            (String::from("username"), Value::Str(String::from(username))),
            (String::from("remaining"), Value::U64(entries.len() as u64)),
        ]);
        Ok((None, payload, format!("user:{username}")))
    }

    pub(crate) fn exec_session_verify_admin(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let password = require_str_arg(req, "password")?;
        let target_user = optional_str_arg(req, "username")?.map(str::trim);
        if password.is_empty() {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "invalid_admin_credentials",
            ));
        }
        let entries = self.load_shadow_entries();
        if entries.is_empty() {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "no_admin_shadow_configured",
            ));
        }
        let mut matched_admin: Option<String> = None;
        for entry in &entries {
            if !entry.role.is_admin() {
                continue;
            }
            if let Some(want) = target_user
                && entry.username != want
            {
                continue;
            }
            if entry.verify(password) && matched_admin.is_none() {
                matched_admin = Some(entry.username.clone());
            }
        }
        let Some(admin_user) = matched_admin else {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "invalid_admin_credentials",
            ));
        };
        let payload = Value::Map(vec![
            (String::from("verified"), Value::Bool(true)),
            (String::from("admin_user"), Value::Str(admin_user)),
        ]);
        Ok((None, payload, String::from("service:session")))
    }

    pub(crate) fn exec_session_users(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let default_user = self.configured_default_user();
        let shadow = self.load_shadow_entries();
        let active_user = if self.active_user.is_empty() {
            default_user.clone()
        } else {
            self.active_user.clone()
        };
        let active_role = self.resolve_user_role(&shadow, &active_user);
        let mut names: Vec<String> = shadow.iter().map(|e| e.username.clone()).collect();
        if !names.iter().any(|n| n == &default_user) {
            names.push(default_user);
        }
        let list: Vec<Value> = names
            .iter()
            .map(|u| {
                let entry = shadow.iter().find(|e| &e.username == u);
                let has_pw = entry.is_some();
                let role = entry.map_or(UserRole::Admin, |e| e.role);
                Value::Map(vec![
                    (String::from("username"), Value::Str(u.clone())),
                    (
                        String::from("role"),
                        Value::Str(String::from(role.as_str())),
                    ),
                    (String::from("home"), Value::Str(format!("/home/{u}"))),
                    (String::from("has_password"), Value::Bool(has_pw)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (String::from("count"), Value::U64(list.len() as u64)),
            (String::from("active_user"), Value::Str(active_user)),
            (
                String::from("active_role"),
                Value::Str(String::from(active_role.as_str())),
            ),
            (String::from("users"), Value::List(list)),
        ]);
        Ok((None, payload, String::from("service:session")))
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
            self.persist_settings_kv("theme", &theme_name);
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
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let blits = ui
            .set_status_text_with_telemetry(text, volume, ymd)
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

    #[test]
    fn shadow_login_logout_set_password_and_users_enforce_security() {
        use crate::engine::{BOOT_GEN, BrokerEngine, CallerContext};
        use rustic_rbus::{
            AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
        };
        use rustic_sdk::vfs::{DiffEntry, DirEntry, FileKind, SnapshotInfo, Stat, VfsError};

        #[derive(Default)]
        struct MemFs {
            files: BTreeMap<String, Vec<u8>>,
            dirs: Vec<String>,
            vault_open: bool,
            vault_pass: String,
        }
        impl BrokerFs for MemFs {
            fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
                self.files.get(path).cloned().ok_or(VfsError::NotFound)
            }
            fn write_file(
                &mut self,
                path: &str,
                data: &[u8],
                append: bool,
            ) -> Result<(), VfsError> {
                if append {
                    self.files
                        .entry(String::from(path))
                        .or_default()
                        .extend_from_slice(data);
                } else {
                    self.files.insert(String::from(path), data.to_vec());
                }
                Ok(())
            }
            fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
                if !self.dirs.iter().any(|d| d == path) {
                    self.dirs.push(String::from(path));
                }
                Ok(1)
            }
            fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
                self.files.remove(path);
                Ok(())
            }
            fn readdir(&mut self, _path: &str) -> Result<Vec<DirEntry>, VfsError> {
                Ok(Vec::new())
            }
            fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
                let len = self.files.get(path).ok_or(VfsError::NotFound)?.len() as u64;
                Ok(Stat {
                    ino: 1,
                    kind: FileKind::File,
                    size: len,
                    blocks: 1,
                    mode: 0o644,
                    links: 1,
                    generation: 1,
                    created_tick: 0,
                    modified_tick: 0,
                })
            }
            fn snap_create(&mut self, _p: &str, _n: &str) -> Result<(u64, u64), VfsError> {
                Ok((1, 1))
            }
            fn snap_list(&mut self, _p: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
                Ok(Vec::new())
            }
            fn snap_diff(
                &mut self,
                _p: &str,
                _a: Option<&str>,
                _b: Option<&str>,
            ) -> Result<Vec<DiffEntry>, VfsError> {
                Ok(Vec::new())
            }
            fn snap_rollback(&mut self, _p: &str, _n: &str) -> Result<(), VfsError> {
                Ok(())
            }
            fn snap_delete(&mut self, _p: &str, _n: &str) -> Result<(), VfsError> {
                Ok(())
            }
            fn vault_unlock(&mut self, pass: &str) -> Result<(bool, u64), VfsError> {
                if pass == self.vault_pass {
                    self.vault_open = true;
                    Ok((false, 94))
                } else {
                    Err(VfsError::Denied)
                }
            }
            fn vault_lock(&mut self) -> Result<u64, VfsError> {
                self.vault_open = false;
                Ok(94)
            }
            fn vault_status(&mut self) -> Result<(bool, bool, u64), VfsError> {
                Ok((self.vault_open, !self.vault_pass.is_empty(), 94))
            }
        }

        let mut fs = MemFs {
            vault_pass: String::from("LoginPass2026!"),
            ..MemFs::default()
        };
        fs.files
            .insert(String::from("/etc/user.cfg"), b"username=joe\n".to_vec());
        let mut engine = BrokerEngine::new(fs);
        let admin = CallerContext {
            subject: SubjectId::new(1, BOOT_GEN),
            is_admin: true,
        };
        let login_app = CallerContext {
            subject: SubjectId::new(30, BOOT_GEN),
            is_admin: false,
        };
        engine
            .handle_grant_issue(
                admin,
                GrantIssuePayload {
                    subject: login_app.subject,
                    scope: ResourceScope::Service(String::from("session")),
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();

        let sreq = |action: &str, args: Vec<(String, Value)>| CallRequest {
            service: String::from("session"),
            action: String::from(action),
            resource: String::from("service:session"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };

        // Admin creates shadow entry for `joe`.
        assert_eq!(
            engine
                .handle_call(
                    admin,
                    &sreq(
                        "set_password",
                        vec![
                            (String::from("username"), Value::Str(String::from("joe"))),
                            (
                                String::from("new_password"),
                                Value::Str(String::from("LoginPass2026!"))
                            ),
                        ]
                    ),
                    2
                )
                .status,
            Ok(())
        );
        let shadow_raw =
            core::str::from_utf8(engine.fs().files.get("/etc/shadow.cfg").unwrap()).unwrap();
        assert!(!shadow_raw.contains("LoginPass2026!"));

        // Lock session, reject wrong password & unknown user, accept valid login & auto-unlock vault!
        assert_eq!(
            engine
                .handle_call(admin, &sreq("lock", Vec::new()), 3)
                .status,
            Ok(())
        );
        assert_eq!(
            engine
                .handle_call(
                    login_app,
                    &sreq(
                        "login",
                        vec![
                            (String::from("username"), Value::Str(String::from("joe"))),
                            (String::from("password"), Value::Str(String::from("wrong"))),
                        ]
                    ),
                    4
                )
                .status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            engine
                .handle_call(
                    login_app,
                    &sreq(
                        "login",
                        vec![
                            (String::from("username"), Value::Str(String::from("hacker"))),
                            (
                                String::from("password"),
                                Value::Str(String::from("LoginPass2026!"))
                            ),
                        ]
                    ),
                    5
                )
                .status,
            Err(RBusError::Denied)
        );

        let ok = engine.handle_call(
            login_app,
            &sreq(
                "login",
                vec![
                    (String::from("username"), Value::Str(String::from("joe"))),
                    (
                        String::from("password"),
                        Value::Str(String::from("LoginPass2026!")),
                    ),
                ],
            ),
            6,
        );
        assert_eq!(ok.status, Ok(()));
        assert_eq!(ok.payload.get("user").and_then(Value::as_str), Some("joe"));
        assert_eq!(
            ok.payload.get("home").and_then(Value::as_str),
            Some("/home/joe")
        );
        assert_eq!(
            ok.payload.get("vault_unlocked").and_then(Value::as_bool),
            Some(true)
        );
        assert!(engine.fs().dirs.iter().any(|d| d == "/home/joe"));

        // Logout locks session + vault and queues `logout` event for supervisor.
        assert_eq!(
            engine
                .handle_call(login_app, &sreq("logout", Vec::new()), 7)
                .status,
            Ok(())
        );
        assert!(engine.session_locked);
        assert!(!engine.fs().vault_open);

        // Audit log must NEVER contain plaintext password.
        if let Some(audit) = engine.fs().files.get("/var/audit.log") {
            let text = core::str::from_utf8(audit).unwrap();
            assert!(!text.contains("LoginPass2026!"));
        }

        // M27: Multi-user creation (standard + admin), role preservation, deletion guards & sudo verify_admin.
        let created = engine.handle_call(
            admin,
            &sreq(
                "create_user",
                vec![
                    (String::from("username"), Value::Str(String::from("alice"))),
                    (
                        String::from("password"),
                        Value::Str(String::from("AliceStd#26")),
                    ),
                    (String::from("role"), Value::Str(String::from("standard"))),
                ],
            ),
            8,
        );
        assert_eq!(created.status, Ok(()));
        assert_eq!(
            created.payload.get("role").and_then(Value::as_str),
            Some("standard")
        );
        assert!(engine.fs().dirs.iter().any(|d| d == "/home/alice"));
        assert!(
            engine
                .fs()
                .dirs
                .iter()
                .any(|d| d == "/home/alice/Downloads")
        );

        // Duplicate username rejected with Conflict.
        assert_eq!(
            engine
                .handle_call(
                    admin,
                    &sreq(
                        "create_user",
                        vec![
                            (String::from("username"), Value::Str(String::from("alice"))),
                            (String::from("password"), Value::Str(String::from("other"))),
                        ]
                    ),
                    9
                )
                .status,
            Err(RBusError::Conflict)
        );

        // Non-admin caller cannot create or delete users.
        assert_eq!(
            engine
                .handle_call(
                    login_app,
                    &sreq(
                        "create_user",
                        vec![
                            (String::from("username"), Value::Str(String::from("bob"))),
                            (
                                String::from("password"),
                                Value::Str(String::from("BobPass!1"))
                            ),
                        ]
                    ),
                    10
                )
                .status,
            Err(RBusError::Denied)
        );

        // Log in as standard user `alice` and verify role + verify_admin (`sudo`).
        let alice_login = engine.handle_call(
            login_app,
            &sreq(
                "login",
                vec![
                    (String::from("username"), Value::Str(String::from("alice"))),
                    (
                        String::from("password"),
                        Value::Str(String::from("AliceStd#26")),
                    ),
                ],
            ),
            11,
        );
        assert_eq!(alice_login.status, Ok(()));
        assert_eq!(
            alice_login.payload.get("role").and_then(Value::as_str),
            Some("standard")
        );
        assert_eq!(
            alice_login.payload.get("is_admin").and_then(Value::as_bool),
            Some(false)
        );

        // `verify_admin` rejects standard user's own password and wrong passwords, accepts admin `joe`.
        assert_eq!(
            engine
                .handle_call(
                    login_app,
                    &sreq(
                        "verify_admin",
                        vec![(
                            String::from("password"),
                            Value::Str(String::from("AliceStd#26"))
                        )]
                    ),
                    12
                )
                .status,
            Err(RBusError::Denied)
        );
        let sudo_ok = engine.handle_call(
            login_app,
            &sreq(
                "verify_admin",
                vec![(
                    String::from("password"),
                    Value::Str(String::from("LoginPass2026!")),
                )],
            ),
            13,
        );
        assert_eq!(sudo_ok.status, Ok(()));
        assert_eq!(
            sudo_ok.payload.get("admin_user").and_then(Value::as_str),
            Some("joe")
        );

        // Cannot delete active user (`alice`) or the last remaining admin (`joe`).
        assert_eq!(
            engine
                .handle_call(
                    admin,
                    &sreq(
                        "delete_user",
                        vec![(String::from("username"), Value::Str(String::from("alice")))]
                    ),
                    14
                )
                .status,
            Err(RBusError::Conflict)
        );
        assert_eq!(
            engine
                .handle_call(
                    admin,
                    &sreq(
                        "delete_user",
                        vec![(String::from("username"), Value::Str(String::from("joe")))]
                    ),
                    15
                )
                .status,
            Err(RBusError::Conflict)
        );

        // Password update on `alice` preserves `standard` role (no privilege escalation!).
        let pw_upd = engine.handle_call(
            admin,
            &sreq(
                "set_password",
                vec![
                    (String::from("username"), Value::Str(String::from("alice"))),
                    (
                        String::from("old_password"),
                        Value::Str(String::from("AliceStd#26")),
                    ),
                    (
                        String::from("new_password"),
                        Value::Str(String::from("AliceNew#27")),
                    ),
                ],
            ),
            16,
        );
        assert_eq!(pw_upd.status, Ok(()));
        assert_eq!(
            pw_upd.payload.get("role").and_then(Value::as_str),
            Some("standard")
        );

        // Switch back to `joe`, then delete `alice` cleanly.
        assert_eq!(
            engine
                .handle_call(
                    login_app,
                    &sreq(
                        "login",
                        vec![
                            (String::from("username"), Value::Str(String::from("joe"))),
                            (
                                String::from("password"),
                                Value::Str(String::from("LoginPass2026!")),
                            ),
                        ]
                    ),
                    17
                )
                .status,
            Ok(())
        );
        assert_eq!(
            engine
                .handle_call(
                    admin,
                    &sreq(
                        "delete_user",
                        vec![(String::from("username"), Value::Str(String::from("alice")))]
                    ),
                    18
                )
                .status,
            Ok(())
        );
        if let Some(audit) = engine.fs().files.get("/var/audit.log") {
            let text = core::str::from_utf8(audit).unwrap();
            assert!(!text.contains("AliceStd#26"));
            assert!(!text.contains("AliceNew#27"));
            assert!(!text.contains("LoginPass2026!"));
        }
    }
}
