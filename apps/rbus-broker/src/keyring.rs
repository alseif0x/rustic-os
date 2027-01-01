// SPDX-License-Identifier: Apache-2.0
//! M22 Session Lock, `/vault`-backed Per-App Encrypted Keyring, Persistent Theme
//! (`/etc/settings.cfg`), and Desktop Toast Notifications on `RBus`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rustic_crypto::{ShadowEntry, UserRole, encode_shadow_file, parse_shadow_file};
use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, SchemaRegistry,
    ServiceDesc, Value,
};
use rustic_sdk::vfs::VfsError;

enum ShadowLoad {
    Missing,
    Loaded(Vec<ShadowEntry>),
    Corrupt,
}

use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, map_vfs_error,
    optional_str_arg, require_str_arg,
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
/// Marker persisted by the installer on permanently installed root filesystems.
pub const INSTALLED_MARKER_PATH: &str = "/etc/sys/installed.txt";
/// Maximum total user accounts persisted in `/etc/shadow.cfg`.
pub const MAX_SHADOW_USERS: usize = 32;
/// Maximum total secrets stored in `/vault/keyring.dat`.
pub const MAX_KEYRING_SECRETS: usize = 128;

static SHADOW_SALT_COUNTER: AtomicU64 = AtomicU64::new(1);

fn generate_shadow_salt_seed(username: &str, domain: &str, tick: u64) -> [u8; 32] {
    let mut hw = [0u8; 32];
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    rustic_sdk::runtime::getrandom(&mut hw);
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    rustic_sdk::entropy::getrandom(&mut hw);

    let seq = SHADOW_SALT_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut material = Vec::with_capacity(72 + domain.len() + username.len());
    material.extend_from_slice(b"rusticos-shadow-salt-csprng-v2:");
    material.extend_from_slice(&hw);
    material.extend_from_slice(&tick.to_le_bytes());
    material.extend_from_slice(&seq.to_le_bytes());
    material.extend_from_slice(domain.as_bytes());
    material.push(0);
    material.extend_from_slice(username.as_bytes());
    rustic_crypto::sha256(&material)
}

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
                    p(
                        "scope",
                        ParamType::Str,
                        false,
                        "Optional 'user' (default) or 'system'",
                    ),
                    p(
                        "allowed_hosts",
                        ParamType::Str,
                        false,
                        "Optional host list/CSV binding this credential for broker-only header injection",
                    ),
                    p(
                        "header_format",
                        ParamType::Str,
                        false,
                        "Optional auth header format (e.g. 'Authorization: Bearer <secret>' or 'x-api-key: <secret>')",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("get"),
                description: String::from("Retrieve a decrypted per-app secret while unlocked"),
                required_action: ActionMask::READ,
                params: vec![
                    p("app", ParamType::Str, true, "Application namespace"),
                    p("key", ParamType::Str, true, "Secret key identifier"),
                    p(
                        "scope",
                        ParamType::Str,
                        false,
                        "Optional 'user' (default) or 'system'",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("list"),
                description: String::from(
                    "List stored secret keys (never values) for an app or all apps",
                ),
                required_action: ActionMask::READ,
                params: vec![
                    p("app", ParamType::Str, false, "Optional application filter"),
                    p(
                        "scope",
                        ParamType::Str,
                        false,
                        "Optional 'user' (default) or 'system'",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("delete"),
                description: String::from("Delete a stored per-app secret"),
                required_action: ActionMask::DELETE,
                params: vec![
                    p("app", ParamType::Str, true, "Application namespace"),
                    p("key", ParamType::Str, true, "Secret key identifier"),
                    p(
                        "scope",
                        ParamType::Str,
                        false,
                        "Optional 'user' (default) or 'system'",
                    ),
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
            ActionDesc {
                name: String::from("verify_user"),
                description: String::from(
                    "Verify user credentials against /etc/shadow.cfg in constant time without modifying session lock or /vault state",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    p("username", ParamType::Str, true, "Account username"),
                    p("password", ParamType::Str, true, "User account password"),
                ],
            },
            ActionDesc {
                name: String::from("get_profile"),
                description: String::from("Read the active user's persistent desktop profile & vault stats"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("set_profile"),
                description: String::from("Update and persist the active user's theme, keymap, or volume"),
                required_action: ActionMask::WRITE,
                params: vec![
                    p("theme", ParamType::Str, false, "Profile theme: 'dark' or 'light'"),
                    p("keymap", ParamType::Str, false, "Profile keymap: 'us' or 'es'"),
                    p("volume", ParamType::U64, false, "Profile master audio volume (0..=100)"),
                ],
            },
        ],
    });
}

pub(crate) fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(crate) fn valid_secret_value(s: &str) -> bool {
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
    pub(crate) fn configured_default_user(&mut self) -> String {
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

    fn load_shadow_state(&mut self) -> ShadowLoad {
        match self.fs.read_file(SHADOW_CFG_PATH) {
            Err(VfsError::NotFound) => {
                if self.fs.stat(INSTALLED_MARKER_PATH).is_ok() {
                    ShadowLoad::Corrupt
                } else {
                    ShadowLoad::Missing
                }
            }
            Err(_) => ShadowLoad::Corrupt,
            Ok(raw) => {
                let Ok(text) = core::str::from_utf8(&raw) else {
                    return ShadowLoad::Corrupt;
                };
                let non_comment = text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .count();
                let parsed = parse_shadow_file(text);
                if parsed.is_empty() || parsed.len() != non_comment {
                    ShadowLoad::Corrupt
                } else {
                    ShadowLoad::Loaded(parsed)
                }
            }
        }
    }

    pub(crate) fn is_shadow_uninitialized(&mut self) -> bool {
        matches!(self.load_shadow_state(), ShadowLoad::Missing)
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

    pub(crate) fn ensure_home_dir(&mut self, username: &str) -> String {
        let home = format!("/home/{username}");
        let _ = self.fs.mkdir("/home");
        let _ = self.fs.mkdir(&home);
        let _ = self.fs.mkdir(&format!("{home}/Downloads"));
        home
    }

    fn resolve_user_role(
        &self,
        entries: &[ShadowEntry],
        shadow_missing: bool,
        username: &str,
    ) -> UserRole {
        if let Some(entry) = entries.iter().find(|e| e.username == username) {
            entry.role
        } else if shadow_missing && !self.session_locked {
            UserRole::Admin
        } else {
            UserRole::Standard
        }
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
        self.persist_user_profile_kv(key, value);
    }

    pub(crate) fn exec_session_status(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let (vault_unlocked, vault_exists, _) = self.fs.vault_status().unwrap_or((false, false, 0));
        let user = if self.active_user.is_empty() {
            self.configured_default_user()
        } else {
            self.active_user.clone()
        };
        let home = format!("/home/{user}");
        let (shadow, shadow_configured, shadow_corrupt) = match self.load_shadow_state() {
            ShadowLoad::Missing => (Vec::new(), false, false),
            ShadowLoad::Loaded(entries) => (entries, true, false),
            ShadowLoad::Corrupt => (Vec::new(), true, true),
        };
        let has_password = shadow.iter().any(|e| e.username == user);
        let role = self.resolve_user_role(&shadow, !shadow_configured, &user);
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
            (
                String::from("shadow_configured"),
                Value::Bool(shadow_configured),
            ),
            (String::from("shadow_corrupt"), Value::Bool(shadow_corrupt)),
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
        self.on_session_lock_trust_center();
        let _ = self.sys.identity.vault.password_manager.on_session_lock();
        let _ = self.fs.vault_lock();
        if let Some(ui) = self.ui.as_deref_mut() {
            let _ = ui.shell_control(crate::ui_client::SHELL_CTRL_WIPE_SESSION, 0, 0);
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
                let _ = self.migrate_saved_wifi_passphrases_to_system_store();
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
        let password = match req.arg("password") {
            Some(Value::Str(s)) => s.as_str(),
            None | Some(Value::Null) => "",
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_password",
                ));
            }
        };
        if !valid_ident(username) || username.len() > 32 {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_username",
            ));
        }
        if password.trim().is_empty() {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "empty_password_denied",
            ));
        }

        let shadow = match self.load_shadow_state() {
            ShadowLoad::Loaded(entries) => entries,
            ShadowLoad::Missing => {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "shadow_not_configured",
                ));
            }
            ShadowLoad::Corrupt => {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "shadow_corrupt",
                ));
            }
        };
        let Some(entry) = shadow.iter().find(|e| e.username == username) else {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "invalid_credentials",
            ));
        };
        if !entry.verify(password) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "invalid_credentials",
            ));
        }

        self.session_locked = false;
        self.active_user = String::from(username);
        let role = self.resolve_user_role(&shadow, false, username);
        let home = self.ensure_home_dir(username);
        self.init_user_profile_defaults(username);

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
        if vault_unlocked {
            let _ = self.migrate_saved_wifi_passphrases_to_system_store();
        }
        let profile_loaded = self.apply_user_profile(username);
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
            (String::from("profile_loaded"), Value::Bool(profile_loaded)),
            (String::from("theme"), Value::Str(self.theme.clone())),
            (String::from("keymap"), Value::Str(self.keymap.clone())),
        ]);
        Ok((None, payload, String::from("service:session")))
    }

    pub(crate) fn exec_session_logout(&mut self) -> Result<ExecSuccess, ExecFailure> {
        self.session_locked = true;
        self.on_session_lock_trust_center();
        let _ = self.sys.identity.vault.password_manager.on_session_lock();
        let _ = self.fs.vault_lock();
        if let Some(ui) = self.ui.as_deref_mut() {
            let _ = ui.shell_control(crate::ui_client::SHELL_CTRL_WIPE_SESSION, 0, 0);
        }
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
        let new_password = match req.arg("new_password") {
            Some(Value::Str(s)) => s.as_str(),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_password_update",
                ));
            }
        };
        if !valid_ident(username) || username.len() > 32 || new_password.trim().is_empty() {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_password_update",
            ));
        }
        let mut entries = match self.load_shadow_state() {
            ShadowLoad::Missing => Vec::new(),
            ShadowLoad::Loaded(entries) => entries,
            ShadowLoad::Corrupt => {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "shadow_corrupt",
                ));
            }
        };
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
        } else if entries.is_empty() {
            UserRole::Admin
        } else {
            UserRole::Standard
        };
        let seed = generate_shadow_salt_seed(username, "set_password", tick);
        let Some(new_entry) =
            ShadowEntry::create_with_role(username, new_password, preserved_role, &seed)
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
        self.init_user_profile_defaults(username);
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
        let password = match req.arg("password") {
            Some(Value::Str(s)) => s.as_str(),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_user_spec",
                ));
            }
        };
        let role_raw = optional_str_arg(req, "role")?.unwrap_or("standard");
        let Some(role) = UserRole::parse(role_raw) else {
            return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_role"));
        };
        if !valid_ident(username) || username.len() > 32 || password.trim().is_empty() {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_user_spec",
            ));
        }
        let mut entries = match self.load_shadow_state() {
            ShadowLoad::Missing => Vec::new(),
            ShadowLoad::Loaded(entries) => entries,
            ShadowLoad::Corrupt => {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "shadow_corrupt",
                ));
            }
        };
        if entries.iter().any(|e| e.username == username) {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "user_already_exists",
            ));
        }
        if entries.len() >= MAX_SHADOW_USERS {
            return Err(ExecFailure::with_detail(RBusError::Full, "too_many_users"));
        }
        let seed = generate_shadow_salt_seed(username, role.as_str(), tick);
        let Some(entry) = ShadowEntry::create_with_role(username, password, role, &seed) else {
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
        self.init_user_profile_defaults(username);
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
        let mut entries = match self.load_shadow_state() {
            ShadowLoad::Loaded(entries) => entries,
            ShadowLoad::Missing => {
                return Err(ExecFailure::with_detail(
                    RBusError::NotFound,
                    "user_not_found",
                ));
            }
            ShadowLoad::Corrupt => {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "shadow_corrupt",
                ));
            }
        };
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
        let entries = match self.load_shadow_state() {
            ShadowLoad::Loaded(entries) => entries,
            ShadowLoad::Missing => {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "no_admin_shadow_configured",
                ));
            }
            ShadowLoad::Corrupt => {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "shadow_corrupt",
                ));
            }
        };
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

    pub(crate) fn exec_session_verify_user(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let username = match req.arg("username") {
            Some(Value::Str(s)) => s.trim(),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_username",
                ));
            }
        };
        let password = match req.arg("password") {
            Some(Value::Str(s)) => s.as_str(),
            None | Some(Value::Null) => "",
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_password",
                ));
            }
        };
        if !valid_ident(username) || username.len() > 32 {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_username",
            ));
        }
        if password.trim().is_empty() {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "empty_password_denied",
            ));
        }

        let shadow = match self.load_shadow_state() {
            ShadowLoad::Loaded(entries) => entries,
            ShadowLoad::Missing => {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "shadow_not_configured",
                ));
            }
            ShadowLoad::Corrupt => {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "shadow_corrupt",
                ));
            }
        };
        let Some(entry) = shadow.iter().find(|e| e.username == username) else {
            if let Some(dummy) = shadow.first() {
                let _ = dummy.verify(password);
            }
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "invalid_credentials",
            ));
        };
        if !entry.verify(password) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "invalid_credentials",
            ));
        }

        let payload = Value::Map(vec![
            (String::from("verified"), Value::Bool(true)),
            (String::from("user"), Value::Str(String::from(username))),
            (
                String::from("role"),
                Value::Str(String::from(entry.role.as_str())),
            ),
            (String::from("is_admin"), Value::Bool(entry.role.is_admin())),
        ]);
        Ok((None, payload, String::from("service:session")))
    }

    pub(crate) fn exec_session_users(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let default_user = self.configured_default_user();
        let (shadow, shadow_missing, shadow_corrupt) = match self.load_shadow_state() {
            ShadowLoad::Loaded(entries) => (entries, false, false),
            ShadowLoad::Missing => (Vec::new(), true, false),
            ShadowLoad::Corrupt => (Vec::new(), false, true),
        };
        let active_user = if self.active_user.is_empty() {
            default_user.clone()
        } else {
            self.active_user.clone()
        };
        let active_role = self.resolve_user_role(&shadow, shadow_missing, &active_user);
        let mut names: Vec<String> = shadow.iter().map(|e| e.username.clone()).collect();
        if !names.iter().any(|n| n == &default_user) {
            names.push(default_user);
        }
        let list: Vec<Value> = names
            .iter()
            .map(|u| {
                let entry = shadow.iter().find(|e| &e.username == u);
                let has_pw = entry.is_some();
                let role = self.resolve_user_role(&shadow, shadow_missing, u);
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
            (String::from("shadow_corrupt"), Value::Bool(shadow_corrupt)),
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

    pub(crate) fn exec_ui_notify(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let title = req.arg("title").and_then(Value::as_str).unwrap_or("");
        let body = req.arg("body").and_then(Value::as_str).unwrap_or("");
        if !caller.is_admin && title.trim().is_empty() && body.trim().is_empty() {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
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
#[path = "keyring_tests.rs"]
mod tests;
