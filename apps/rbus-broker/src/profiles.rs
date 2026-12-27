// SPDX-License-Identifier: Apache-2.0
//! M64 Persistent Encrypted Per-User Profiles & Per-User Credential Vault Isolation.
//!
//! Each RusticOS account receives:
//! - Persistent desktop preferences (`/home/<user>/profile.cfg`), mirrored inside
//!   ChaCha20-Poly1305 encrypted `/vault/profiles/<user>.cfg` whenever `/vault` is unlocked.
//! - Isolated encrypted credential vault namespace (`/vault/users/<user>/keyring.dat`),
//!   preventing cross-user secret reads across accounts (`alice` vs `bob` vs `admin`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{CallRequest, RBusError, Value};

use crate::credential_inject::{
    KeyringEntry, parse_optional_binding_args, raw_read_denied_for_entry,
};
use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, map_vfs_error,
    optional_str_arg, require_str_arg,
};
use crate::keyring::{MAX_KEYRING_SECRETS, valid_ident, valid_secret_value};

/// Profile keys mirrored per user into `/home/<user>/profile.cfg` and `/vault/profiles/<user>.cfg`.
const USER_PROFILE_KEYS: &[&str] = &["theme", "keymap", "timezone", "volume"];

/// Parsed persistent preferences for a single user profile.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserProfile {
    pub theme: Option<String>,
    pub keymap: Option<String>,
    pub timezone: Option<String>,
    pub volume: Option<u64>,
}

/// Returns `/home/<user>/profile.cfg`.
pub fn user_profile_path(username: &str) -> String {
    format!("/home/{username}/profile.cfg")
}

/// Returns the encrypted vault mirror `/vault/profiles/<user>.cfg`.
pub fn vault_profile_path(username: &str) -> String {
    format!("/vault/profiles/{username}.cfg")
}

/// Returns the per-user encrypted keyring path `/vault/users/<user>/keyring.dat`.
pub fn user_keyring_path(username: &str) -> String {
    format!("/vault/users/{username}/keyring.dat")
}

/// Parses a `key=value` profile configuration payload.
pub fn parse_user_profile(raw: &[u8]) -> UserProfile {
    let mut prof = UserProfile::default();
    let Ok(text) = core::str::from_utf8(raw) else {
        return prof;
    };
    for line in text.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "theme" if matches!(v, "dark" | "light") => prof.theme = Some(String::from(v)),
            "keymap" if matches!(v, "us" | "es") => prof.keymap = Some(String::from(v)),
            "timezone" if !v.is_empty() && v.len() <= 48 => prof.timezone = Some(String::from(v)),
            "volume" => {
                if let Ok(vol) = v.parse::<u64>() {
                    prof.volume = Some(vol.min(100));
                }
            }
            _ => {}
        }
    }
    prof
}

fn merge_kv_text(existing: Option<&[u8]>, key: &str, value: &str) -> String {
    let prefix = format!("{key}=");
    let mut merged = String::new();
    let mut replaced = false;
    if let Some(bytes) = existing
        && let Ok(text) = core::str::from_utf8(bytes)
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
    merged
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Returns the currently active account name (falling back to the default configured account).
    pub(crate) fn active_user_name(&mut self) -> String {
        if self.active_user.is_empty() {
            self.configured_default_user()
        } else {
            self.active_user.clone()
        }
    }

    /// Initializes `/home/<user>/profile.cfg` on account creation if absent.
    pub(crate) fn init_user_profile_defaults(&mut self, username: &str) {
        let path = user_profile_path(username);
        if self.fs.read_file(&path).is_err() {
            let defaults = b"theme=dark\nkeymap=us\nvolume=80\n";
            let _ = self.fs.write_file(&path, defaults, false);
        }
    }

    /// Persists a user-scoped preference (`theme`, `keymap`, `timezone`, `volume`) into
    /// `/home/<user>/profile.cfg` and, when `/vault` is unlocked, its encrypted mirror
    /// `/vault/profiles/<user>.cfg`.
    pub(crate) fn persist_user_profile_kv(&mut self, key: &str, value: &str) {
        if !USER_PROFILE_KEYS.contains(&key) {
            return;
        }
        let user = self.active_user_name();
        let _ = self.ensure_home_dir(&user);
        let home_path = user_profile_path(&user);
        let existing = self.fs.read_file(&home_path).ok();
        let merged = merge_kv_text(existing.as_deref(), key, value);
        let _ = self.fs.write_file(&home_path, merged.as_bytes(), false);

        if self.fs.vault_status().map(|(u, _, _)| u).unwrap_or(false) {
            let _ = self.fs.mkdir("/vault/profiles");
            let vpath = vault_profile_path(&user);
            let _ = self.fs.write_file(&vpath, merged.as_bytes(), false);
        }
    }

    /// Loads `username`'s saved profile (preferring the encrypted `/vault/profiles/<user>.cfg`
    /// mirror when `/vault` is unlocked, else `/home/<user>/profile.cfg`) and applies it to the
    /// live session + compositor.
    pub(crate) fn apply_user_profile(&mut self, username: &str) -> bool {
        let vault_unlocked = self.fs.vault_status().map(|(u, _, _)| u).unwrap_or(false);
        let raw = if vault_unlocked {
            self.fs
                .read_file(&vault_profile_path(username))
                .or_else(|_| self.fs.read_file(&user_profile_path(username)))
        } else {
            self.fs.read_file(&user_profile_path(username))
        };
        let Ok(bytes) = raw else {
            return false;
        };
        let prof = parse_user_profile(&bytes);
        if let Some(theme) = prof.theme {
            self.theme = theme.clone();
            if let Some(ui) = self.ui.as_deref_mut() {
                let _ = ui.theme(Some(&theme));
            }
        }
        if let Some(keymap) = prof.keymap {
            self.keymap = keymap.clone();
            if let Some(ui) = self.ui.as_deref_mut() {
                let _ = ui.keymap(Some(&keymap));
            }
        }
        if let Some(vol) = prof.volume {
            self.audio_volume = vol;
        }
        true
    }

    pub(crate) fn ensure_keyring_unlocked(&mut self) -> Result<(), ExecFailure> {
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

    pub(crate) fn exec_keyring_set(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.ensure_keyring_unlocked()?;
        let app = require_str_arg(req, "app")?;
        let key = require_str_arg(req, "key")?;
        let value = require_str_arg(req, "value")?;
        let scope = optional_str_arg(req, "scope")?;
        if !valid_ident(app) || !valid_ident(key) || !valid_secret_value(value) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_keyring_entry",
            ));
        }
        let binding = parse_optional_binding_args(req)?;
        let is_agent = self.active_agent_session_id(caller.subject).is_some();
        let mut map = self.load_scoped_keyring_entries(scope)?;
        let entry_key = (String::from(app), String::from(key));
        let existing_bound = map.get(&entry_key).is_some_and(|e| e.binding.is_some());
        if (binding.is_some() || existing_bound) && (!caller.is_admin || is_agent) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        if !map.contains_key(&entry_key) && map.len() >= MAX_KEYRING_SECRETS {
            return Err(ExecFailure::with_detail(RBusError::Full, "keyring_full"));
        }
        let is_host_bound = binding.is_some();
        let bound_hosts = binding
            .as_ref()
            .map(|b| {
                b.allowed_hosts
                    .iter()
                    .cloned()
                    .map(Value::Str)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let header_fmt = binding
            .as_ref()
            .map(|b| b.format_template())
            .unwrap_or_default();
        let entry = match binding {
            Some(b) => KeyringEntry::host_bound(String::from(value), b),
            None => KeyringEntry::plain(String::from(value)),
        };
        map.insert(entry_key, entry);
        let owner = self.save_scoped_keyring_entries(scope, &map)?;
        let mut fields = vec![
            (String::from("app"), Value::Str(String::from(app))),
            (String::from("key"), Value::Str(String::from(key))),
            (String::from("owner"), Value::Str(owner)),
            (String::from("count"), Value::U64(map.len() as u64)),
            (String::from("host_bound"), Value::Bool(is_host_bound)),
        ];
        if is_host_bound {
            fields.push((String::from("allowed_hosts"), Value::List(bound_hosts)));
            fields.push((String::from("header_format"), Value::Str(header_fmt)));
        }
        Ok((None, Value::Map(fields), format!("keyring:{app}/{key}")))
    }

    pub(crate) fn exec_keyring_get(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.ensure_keyring_unlocked()?;
        let app = require_str_arg(req, "app")?;
        let key = require_str_arg(req, "key")?;
        let scope = optional_str_arg(req, "scope")?;
        if !valid_ident(app) || !valid_ident(key) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_keyring_key",
            ));
        }
        let map = self.load_scoped_keyring_entries(scope)?;
        let Some(entry) = map.get(&(String::from(app), String::from(key))) else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "secret_not_found",
            ));
        };
        let is_agent = self.active_agent_session_id(caller.subject).is_some();
        if raw_read_denied_for_entry(caller, is_agent, entry) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "credential_raw_read_denied",
            ));
        }
        let payload = Value::Map(vec![
            (String::from("app"), Value::Str(String::from(app))),
            (String::from("key"), Value::Str(String::from(key))),
            (String::from("value"), Value::Str(entry.value.clone())),
        ]);
        Ok((None, payload, format!("keyring:{app}/{key}")))
    }

    pub(crate) fn exec_keyring_list(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.ensure_keyring_unlocked()?;
        let filter = optional_str_arg(req, "app")?;
        let scope = optional_str_arg(req, "scope")?;
        let map = self.load_scoped_keyring_entries(scope)?;
        let keys: Vec<Value> = map
            .keys()
            .filter(|(a, _)| filter.is_none_or(|f| a == f))
            .map(|(a, k)| Value::Str(format!("{a}/{k}")))
            .collect();
        let bindings: Vec<Value> = map
            .iter()
            .filter(|((a, _), e)| e.binding.is_some() && filter.is_none_or(|f| a == f))
            .filter_map(|((a, k), e)| {
                let b = e.binding.as_ref()?;
                Some(Value::Map(vec![
                    (String::from("name"), Value::Str(format!("{a}/{k}"))),
                    (
                        String::from("allowed_hosts"),
                        Value::List(b.allowed_hosts.iter().cloned().map(Value::Str).collect()),
                    ),
                    (
                        String::from("header_format"),
                        Value::Str(b.format_template()),
                    ),
                ]))
            })
            .collect();
        let count = keys.len() as u64;
        let payload = Value::Map(vec![
            (String::from("count"), Value::U64(count)),
            (String::from("keys"), Value::List(keys)),
            (String::from("credentials"), Value::List(bindings)),
        ]);
        Ok((None, payload, String::from("service:keyring")))
    }

    pub(crate) fn exec_keyring_delete(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.ensure_keyring_unlocked()?;
        let app = require_str_arg(req, "app")?;
        let key = require_str_arg(req, "key")?;
        let scope = optional_str_arg(req, "scope")?;
        if !valid_ident(app) || !valid_ident(key) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_keyring_key",
            ));
        }
        let mut map = self.load_scoped_keyring_entries(scope)?;
        let entry_key = (String::from(app), String::from(key));
        let Some(existing) = map.get(&entry_key) else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "secret_not_found",
            ));
        };
        let is_agent = self.active_agent_session_id(caller.subject).is_some();
        if existing.binding.is_some() && (!caller.is_admin || is_agent) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        map.remove(&entry_key);
        let _ = self.save_scoped_keyring_entries(scope, &map)?;
        let payload = Value::Map(vec![
            (String::from("deleted"), Value::Bool(true)),
            (String::from("count"), Value::U64(map.len() as u64)),
        ]);
        Ok((None, payload, format!("keyring:{app}/{key}")))
    }

    pub(crate) fn exec_session_get_profile(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let user = self.active_user_name();
        let home = format!("/home/{user}");
        let profile_path = user_profile_path(&user);
        let vault_unlocked = self.fs.vault_status().map(|(u, _, _)| u).unwrap_or(false);
        let encrypted_mirror =
            vault_unlocked && self.fs.read_file(&vault_profile_path(&user)).is_ok();
        let keyring_entries = if vault_unlocked {
            self.load_scoped_keyring_entries(Some("user"))
                .map(|m| m.len() as u64)
                .unwrap_or(0)
        } else {
            0
        };
        let payload = Value::Map(vec![
            (String::from("user"), Value::Str(user)),
            (String::from("home"), Value::Str(home)),
            (String::from("profile_path"), Value::Str(profile_path)),
            (
                String::from("encrypted_mirror"),
                Value::Bool(encrypted_mirror),
            ),
            (String::from("theme"), Value::Str(self.theme.clone())),
            (String::from("keymap"), Value::Str(self.keymap.clone())),
            (String::from("volume"), Value::U64(self.audio_volume)),
            (String::from("keyring_entries"), Value::U64(keyring_entries)),
        ]);
        Ok((None, payload, String::from("service:session")))
    }

    pub(crate) fn exec_session_set_profile(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if let Some(theme) = optional_str_arg(req, "theme")? {
            if !matches!(theme, "dark" | "light") {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_theme",
                ));
            }
            self.theme = String::from(theme);
            if let Some(ui) = self.ui.as_deref_mut() {
                let _ = ui.theme(Some(theme));
            }
            self.persist_user_profile_kv("theme", theme);
        }
        if let Some(keymap) = optional_str_arg(req, "keymap")? {
            if !matches!(keymap, "us" | "es") {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_keymap",
                ));
            }
            self.keymap = String::from(keymap);
            if let Some(ui) = self.ui.as_deref_mut() {
                let _ = ui.keymap(Some(keymap));
            }
            self.persist_user_profile_kv("keymap", keymap);
        }
        if let Some(Value::U64(vol)) = req.arg("volume") {
            let clamped = (*vol).min(100);
            self.audio_volume = clamped;
            self.persist_user_profile_kv("volume", &format!("{clamped}"));
        }
        self.exec_session_get_profile()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, BrokerEngine, CallerContext, mock_fs::MockFs};
    use rustic_rbus::SubjectId;

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 2),
        is_admin: true,
    };

    fn req(service: &str, action: &str, args: Vec<(&str, Value)>) -> CallRequest {
        CallRequest {
            service: String::from(service),
            action: String::from(action),
            resource: format!("service:{service}"),
            args: args
                .into_iter()
                .map(|(k, v)| (String::from(k), v))
                .collect(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    #[test]
    fn per_user_profiles_and_encrypted_keyring_isolate_accounts_and_persist() {
        let mut engine = BrokerEngine::new(MockFs::new());
        // Unlock encrypted /vault and create two distinct accounts (alice & bob).
        assert_eq!(
            engine
                .handle_call(
                    ADMIN,
                    &req(
                        "session",
                        "unlock",
                        vec![("passphrase", Value::Str(String::from("masterpass")))]
                    ),
                    1,
                )
                .status,
            Ok(())
        );
        assert_eq!(
            engine
                .handle_call(
                    ADMIN,
                    &req(
                        "session",
                        "create_user",
                        vec![
                            ("username", Value::Str(String::from("alice"))),
                            ("password", Value::Str(String::from("alicepw"))),
                            ("role", Value::Str(String::from("standard"))),
                        ]
                    ),
                    2,
                )
                .status,
            Ok(())
        );
        assert_eq!(
            engine
                .handle_call(
                    ADMIN,
                    &req(
                        "session",
                        "create_user",
                        vec![
                            ("username", Value::Str(String::from("bob"))),
                            ("password", Value::Str(String::from("bobpw"))),
                            ("role", Value::Str(String::from("standard"))),
                        ]
                    ),
                    3,
                )
                .status,
            Ok(())
        );

        // Log in as alice, set light/es profile + private keyring token.
        assert_eq!(
            engine
                .handle_call(
                    ADMIN,
                    &req(
                        "session",
                        "login",
                        vec![
                            ("username", Value::Str(String::from("alice"))),
                            ("password", Value::Str(String::from("alicepw"))),
                        ]
                    ),
                    4,
                )
                .status,
            Ok(())
        );
        let prof_alice = engine.handle_call(
            ADMIN,
            &req(
                "session",
                "set_profile",
                vec![
                    ("theme", Value::Str(String::from("light"))),
                    ("keymap", Value::Str(String::from("es"))),
                    ("volume", Value::U64(65)),
                ],
            ),
            5,
        );
        assert_eq!(prof_alice.status, Ok(()));
        assert_eq!(
            prof_alice
                .payload
                .get("encrypted_mirror")
                .and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            engine
                .handle_call(
                    ADMIN,
                    &req(
                        "keyring",
                        "set",
                        vec![
                            ("app", Value::Str(String::from("notes"))),
                            ("key", Value::Str(String::from("api_key"))),
                            ("value", Value::Str(String::from("alice-secret-v2"))),
                        ]
                    ),
                    6,
                )
                .status,
            Ok(())
        );

        // Switch to bob: bob sees default dark/us profile and CANNOT read alice's secret!
        let login_bob = engine.handle_call(
            ADMIN,
            &req(
                "session",
                "login",
                vec![
                    ("username", Value::Str(String::from("bob"))),
                    ("password", Value::Str(String::from("bobpw"))),
                ],
            ),
            7,
        );
        assert_eq!(login_bob.status, Ok(()));
        assert_eq!(
            login_bob.payload.get("theme").and_then(Value::as_str),
            Some("dark")
        );
        assert_eq!(
            login_bob.payload.get("keymap").and_then(Value::as_str),
            Some("us")
        );
        let bob_steal = engine.handle_call(
            ADMIN,
            &req(
                "keyring",
                "get",
                vec![
                    ("app", Value::Str(String::from("notes"))),
                    ("key", Value::Str(String::from("api_key"))),
                ],
            ),
            8,
        );
        assert_eq!(bob_steal.status, Err(RBusError::NotFound));

        // Switch back to alice: light/es/65 profile AND alice's private secret restore!
        let login_alice2 = engine.handle_call(
            ADMIN,
            &req(
                "session",
                "login",
                vec![
                    ("username", Value::Str(String::from("alice"))),
                    ("password", Value::Str(String::from("alicepw"))),
                ],
            ),
            9,
        );
        assert_eq!(login_alice2.status, Ok(()));
        assert_eq!(
            login_alice2.payload.get("theme").and_then(Value::as_str),
            Some("light")
        );
        assert_eq!(
            login_alice2.payload.get("keymap").and_then(Value::as_str),
            Some("es")
        );
        let alice_secret = engine.handle_call(
            ADMIN,
            &req(
                "keyring",
                "get",
                vec![
                    ("app", Value::Str(String::from("notes"))),
                    ("key", Value::Str(String::from("api_key"))),
                ],
            ),
            10,
        );
        assert_eq!(alice_secret.status, Ok(()));
        assert_eq!(
            alice_secret.payload.get("value").and_then(Value::as_str),
            Some("alice-secret-v2")
        );
    }
}
