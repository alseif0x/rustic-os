// SPDX-License-Identifier: Apache-2.0
//! Host-bound credential storage, strict host-matching verification, and
//! broker-side HTTP auth header injection (`Phase F2b`).
//!
//! Host-bound credentials live inside the existing ChaCha20-Poly1305 `/vault`
//! keyring files using a backward-compatible 5-column TSV extension:
//! - Legacy plain entry (3 columns): `app\tkey\tvalue`
//! - Host-bound credential (5 columns):
//!   `app\tkey\tvalue\thost1,host2\tHeader-Name:Value-Prefix`
//!
//! Security invariants:
//! - Wildcards (`*`) are strictly forbidden in `allowed_hosts`.
//! - Non-admin callers and active `AgentSession` callers can NEVER read raw
//!   secret values of host-bound credentials via `keyring.get` (nor rebind or
//!   delete them via `keyring.set` / `keyring.delete`).
//! - On `net.https_*` / `net.https_stream_start`, the broker verifies that the
//!   destination `host` strictly matches `allowed_hosts`, strips any caller
//!   header colliding with `header_name`, and injects the auth header inside
//!   the broker without ever logging the secret value in audit or errors.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::{CallRequest, RBusError, Value};
use rustic_sdk::vfs::VfsError;

use crate::app_firewall::strip_host_brackets;
use crate::engine::{BrokerEngine, BrokerFs, CallerContext, ExecFailure, map_vfs_error};
use crate::keyring::{KEYRING_VAULT_PATH, valid_ident, valid_secret_value};
use crate::profiles::user_keyring_path;

/// Maximum explicit destination hosts bound to a single credential.
pub const MAX_CREDENTIAL_HOSTS: usize = 16;
/// Maximum HTTP header name length for a host-bound credential.
pub const MAX_HEADER_NAME_LEN: usize = 64;
/// Maximum value prefix length (e.g. `"Bearer "`) for a host-bound credential.
pub const MAX_HEADER_PREFIX_LEN: usize = 64;
/// Maximum serialized HTTP header block passed from broker to `net-srv`.
pub const MAX_INJECTED_HEADERS_BYTES: usize = 4096;
/// Default app namespace used when a caller passes a bare credential name (no `'/'`).
pub const DEFAULT_CREDENTIAL_APP: &str = "credentials";

const FORBIDDEN_CREDENTIAL_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "keep-alive",
    "proxy-connection",
];

/// Host binding and auth header format attached to a secret in `/vault`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostCredentialBinding {
    pub allowed_hosts: Vec<String>,
    pub header_name: String,
    pub value_prefix: String,
}

impl HostCredentialBinding {
    /// Returns `true` iff `target_host` strictly matches one of `allowed_hosts`.
    pub fn permits_host(&self, target_host: &str) -> bool {
        let Ok(canonical) = normalize_credential_host(target_host) else {
            return false;
        };
        self.allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&canonical))
    }

    /// Formats the canonical auth header format template (never includes any secret).
    pub fn format_template(&self) -> String {
        format!("{}: {}<secret>", self.header_name, self.value_prefix)
    }

    /// Formats the concrete injected HTTP header line `Name: PrefixSecret`.
    pub fn format_header_line(&self, secret: &str) -> String {
        format!("{}: {}{}", self.header_name, self.value_prefix, secret)
    }

    fn encode_header_spec(&self) -> String {
        format!("{}:{}", self.header_name, self.value_prefix)
    }
}

/// Keyring record supporting both legacy plain secrets and host-bound credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyringEntry {
    pub value: String,
    pub binding: Option<HostCredentialBinding>,
}

impl KeyringEntry {
    pub fn plain(value: String) -> Self {
        Self {
            value,
            binding: None,
        }
    }

    pub fn host_bound(value: String, binding: HostCredentialBinding) -> Self {
        Self {
            value,
            binding: Some(binding),
        }
    }
}

/// Validates and canonicalizes an explicit destination host (no wildcards, no ports, no schemes).
pub fn normalize_credential_host(raw: &str) -> Result<String, &'static str> {
    let bare = strip_host_brackets(raw);
    if bare.is_empty()
        || bare.len() > 255
        || bare.contains('*')
        || bare.contains('/')
        || bare.contains('\\')
        || bare.contains(',')
        || bare.contains('\t')
        || bare.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err("invalid_allowed_host");
    }
    if bare.contains(':') {
        // Colons are valid ONLY for canonical IPv6 literals (not `host:port` or `https://`).
        if rustic_net::parse_ipv6_literal(bare).is_none() {
            return Err("invalid_allowed_host");
        }
        return Ok(bare.to_ascii_lowercase());
    }
    if !bare
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err("invalid_allowed_host");
    }
    Ok(bare.to_ascii_lowercase())
}

fn is_valid_header_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_LEN {
        return false;
    }
    if !name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    }) {
        return false;
    }
    !FORBIDDEN_CREDENTIAL_HEADERS
        .iter()
        .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
}

fn is_valid_header_prefix(prefix: &str) -> bool {
    prefix.len() <= MAX_HEADER_PREFIX_LEN
        && !prefix
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == b'\t' || b == 0 || b < 0x20 || b == 0x7f)
}

/// Parses a user/API header format specification into `(header_name, value_prefix)`.
///
/// Accepts shorthands (`"bearer"`, `"x-api-key"`) or explicit templates such as
/// `"Authorization: Bearer <secret>"` / `"x-api-key: <secret>"`.
pub fn parse_header_format(raw: &str) -> Result<(String, String), &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("bearer") {
        return Ok((String::from("Authorization"), String::from("Bearer ")));
    }
    if trimmed.eq_ignore_ascii_case("x-api-key") {
        return Ok((String::from("x-api-key"), String::new()));
    }
    let Some((raw_name, raw_val)) = trimmed.split_once(':') else {
        return Err("invalid_header_format");
    };
    let name = raw_name.trim();
    if !is_valid_header_name(name) {
        return Err("invalid_header_format");
    }
    let template = raw_val.trim_start();
    let prefix = template
        .strip_suffix("<secret>")
        .or_else(|| template.strip_suffix("{secret}"))
        .ok_or("invalid_header_format")?;
    if !is_valid_header_prefix(prefix) {
        return Err("invalid_header_format");
    }
    Ok((String::from(name), String::from(prefix)))
}

fn parse_stored_header_spec(raw: &str) -> Result<(String, String), &'static str> {
    let Some((name, prefix)) = raw.split_once(':') else {
        return Err("invalid_header_format");
    };
    if !is_valid_header_name(name) || !is_valid_header_prefix(prefix) {
        return Err("invalid_header_format");
    }
    Ok((String::from(name), String::from(prefix)))
}

/// Parses `allowed_hosts` from either `Value::List` of strings or comma-separated `Value::Str`.
pub fn parse_allowed_hosts_value(val: &Value) -> Result<Vec<String>, &'static str> {
    let raw_hosts: Vec<&str> = match val {
        Value::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err("invalid_allowed_host");
                };
                out.push(s);
            }
            out
        }
        Value::Str(csv) => csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect(),
        _ => return Err("invalid_allowed_host"),
    };
    if raw_hosts.is_empty() || raw_hosts.len() > MAX_CREDENTIAL_HOSTS {
        return Err("invalid_allowed_host");
    }
    let mut hosts = Vec::with_capacity(raw_hosts.len());
    for raw in raw_hosts {
        let host = normalize_credential_host(raw)?;
        if !hosts.iter().any(|existing: &String| existing == &host) {
            hosts.push(host);
        }
    }
    if hosts.is_empty() {
        return Err("invalid_allowed_host");
    }
    Ok(hosts)
}

/// Parses optional `allowed_hosts` and `header_format` arguments on `keyring.set`.
pub(crate) fn parse_optional_binding_args(
    req: &CallRequest,
) -> Result<Option<HostCredentialBinding>, ExecFailure> {
    let hosts_arg = req
        .arg("allowed_hosts")
        .filter(|v| !matches!(v, Value::Null));
    let fmt_arg = match req.arg("header_format") {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) => Some(s.as_str()),
        Some(_) => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_header_format",
            ));
        }
    };

    let Some(hosts_val) = hosts_arg else {
        if fmt_arg.is_some() {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "allowed_hosts_required",
            ));
        }
        return Ok(None);
    };

    let allowed_hosts = parse_allowed_hosts_value(hosts_val)
        .map_err(|detail| ExecFailure::with_detail(RBusError::Invalid, detail))?;
    let (header_name, value_prefix) = parse_header_format(fmt_arg.unwrap_or("bearer"))
        .map_err(|detail| ExecFailure::with_detail(RBusError::Invalid, detail))?;
    Ok(Some(HostCredentialBinding {
        allowed_hosts,
        header_name,
        value_prefix,
    }))
}

/// Parses both legacy 3-column and host-bound 5-column keyring TSV records.
pub fn parse_keyring_entries(raw: &[u8]) -> BTreeMap<(String, String), KeyringEntry> {
    let mut map = BTreeMap::new();
    let Ok(text) = core::str::from_utf8(raw) else {
        return map;
    };
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        match cols.as_slice() {
            [app, key, val] => {
                if valid_ident(app) && valid_ident(key) && valid_secret_value(val) {
                    map.insert(
                        (String::from(*app), String::from(*key)),
                        KeyringEntry::plain(String::from(*val)),
                    );
                }
            }
            [app, key, val, hosts_csv, header_spec] => {
                if !valid_ident(app) || !valid_ident(key) || !valid_secret_value(val) {
                    continue;
                }
                let Ok(allowed_hosts) =
                    parse_allowed_hosts_value(&Value::Str(String::from(*hosts_csv)))
                else {
                    continue;
                };
                let Ok((header_name, value_prefix)) = parse_stored_header_spec(header_spec) else {
                    continue;
                };
                map.insert(
                    (String::from(*app), String::from(*key)),
                    KeyringEntry::host_bound(
                        String::from(*val),
                        HostCredentialBinding {
                            allowed_hosts,
                            header_name,
                            value_prefix,
                        },
                    ),
                );
            }
            _ => {}
        }
    }
    map
}

/// Serializes keyring records deterministically (plain entries stay exact 3-column TSV).
pub fn encode_keyring_entries(map: &BTreeMap<(String, String), KeyringEntry>) -> Vec<u8> {
    let mut out = String::new();
    for ((app, key), entry) in map {
        out.push_str(app);
        out.push('\t');
        out.push_str(key);
        out.push('\t');
        out.push_str(&entry.value);
        if let Some(ref binding) = entry.binding {
            out.push('\t');
            for (idx, host) in binding.allowed_hosts.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(host);
            }
            out.push('\t');
            out.push_str(&binding.encode_header_spec());
        }
        out.push('\n');
    }
    out.into_bytes()
}

/// Returns `true` when raw secret reads via `keyring.get` MUST be blocked.
pub const fn raw_read_denied_for_entry(
    caller: CallerContext,
    has_active_agent_session: bool,
    entry: &KeyringEntry,
) -> bool {
    entry.binding.is_some() && (!caller.is_admin || has_active_agent_session)
}

/// Validates caller-supplied HTTP header lines, strips any header colliding with
/// `binding.header_name`, and appends the broker-injected auth header.
pub fn merge_injected_header(
    existing_headers: &str,
    binding: &HostCredentialBinding,
    secret_value: &str,
) -> Result<String, &'static str> {
    if !valid_secret_value(secret_value) || secret_value.is_empty() {
        return Err("invalid_credential_secret");
    }
    if existing_headers
        .bytes()
        .any(|b| b == 0 || (b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t'))
    {
        return Err("invalid_headers");
    }
    let mut merged = String::new();
    for raw_line in existing_headers.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_name, raw_val)) = trimmed.split_once(':') else {
            return Err("invalid_headers");
        };
        let name = raw_name.trim();
        let val = raw_val.trim();
        if name.is_empty()
            || name.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            || val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err("invalid_headers");
        }
        // Strip any caller-supplied auth header with the same name to prevent shadowing/duplicates.
        if name.eq_ignore_ascii_case(&binding.header_name) {
            continue;
        }
        merged.push_str(name);
        merged.push_str(": ");
        merged.push_str(val);
        merged.push('\n');
    }
    merged.push_str(&binding.format_header_line(secret_value));
    merged.push('\n');
    if merged.len() > MAX_INJECTED_HEADERS_BYTES {
        return Err("headers_too_large");
    }
    Ok(merged)
}

enum CredentialLookup {
    Explicit(String, String),
    Bare(String),
}

fn parse_credential_ref(raw: &str) -> Result<CredentialLookup, ExecFailure> {
    let trimmed = raw.trim();
    if let Some((app, key)) = trimmed.split_once('/') {
        if !valid_ident(app) || !valid_ident(key) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_credential_name",
            ));
        }
        Ok(CredentialLookup::Explicit(
            String::from(app),
            String::from(key),
        ))
    } else {
        if !valid_ident(trimmed) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_credential_name",
            ));
        }
        Ok(CredentialLookup::Bare(String::from(trimmed)))
    }
}

fn find_credential_in_map<'a>(
    map: &'a BTreeMap<(String, String), KeyringEntry>,
    lookup: &CredentialLookup,
) -> Result<Option<&'a KeyringEntry>, ExecFailure> {
    match lookup {
        CredentialLookup::Explicit(app, key) => Ok(map.get(&(app.clone(), key.clone()))),
        CredentialLookup::Bare(key) => {
            if let Some(entry) = map.get(&(String::from(DEFAULT_CREDENTIAL_APP), key.clone())) {
                return Ok(Some(entry));
            }
            if let Some(entry) = map.get(&(String::from("net"), key.clone())) {
                return Ok(Some(entry));
            }
            let mut found: Option<&KeyringEntry> = None;
            for ((_, k), entry) in map {
                if k == key && entry.binding.is_some() {
                    if found.is_some() {
                        return Err(ExecFailure::with_detail(
                            RBusError::Invalid,
                            "ambiguous_credential",
                        ));
                    }
                    found = Some(entry);
                }
            }
            if found.is_some() {
                return Ok(found);
            }
            // Fall back to any plain entry with that key so callers get `credential_not_host_bound`.
            for ((_, k), entry) in map {
                if k == key {
                    return Ok(Some(entry));
                }
            }
            Ok(None)
        }
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Loads the active user's or system keyring with host-bound credential metadata intact.
    pub(crate) fn load_scoped_keyring_entries(
        &mut self,
        scope: Option<&str>,
    ) -> Result<BTreeMap<(String, String), KeyringEntry>, ExecFailure> {
        if scope == Some("system") {
            return match self.fs.read_file(KEYRING_VAULT_PATH) {
                Ok(bytes) => Ok(parse_keyring_entries(&bytes)),
                Err(VfsError::NotFound) => Ok(BTreeMap::new()),
                Err(err) => Err(ExecFailure::from_err(map_vfs_error(err))),
            };
        }
        let user = self.active_user_name();
        let path = user_keyring_path(&user);
        match self.fs.read_file(&path) {
            Ok(bytes) => Ok(parse_keyring_entries(&bytes)),
            Err(VfsError::NotFound) => {
                if scope != Some("user") && user == self.configured_default_user() {
                    match self.fs.read_file(KEYRING_VAULT_PATH) {
                        Ok(bytes) => Ok(parse_keyring_entries(&bytes)),
                        Err(VfsError::NotFound) => Ok(BTreeMap::new()),
                        Err(err) => Err(ExecFailure::from_err(map_vfs_error(err))),
                    }
                } else {
                    Ok(BTreeMap::new())
                }
            }
            Err(err) => Err(ExecFailure::from_err(map_vfs_error(err))),
        }
    }

    /// Persists the active user's or system keyring with host-bound credential metadata.
    pub(crate) fn save_scoped_keyring_entries(
        &mut self,
        scope: Option<&str>,
        map: &BTreeMap<(String, String), KeyringEntry>,
    ) -> Result<String, ExecFailure> {
        let encoded = encode_keyring_entries(map);
        if scope == Some("system") {
            self.fs
                .write_file(KEYRING_VAULT_PATH, &encoded, false)
                .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
            return Ok(String::from("system"));
        }
        let user = self.active_user_name();
        let _ = self.fs.mkdir("/vault/users");
        let _ = self.fs.mkdir(&format!("/vault/users/{user}"));
        let path = user_keyring_path(&user);
        self.fs
            .write_file(&path, &encoded, false)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        Ok(user)
    }

    /// Resolves an optional `credential` name against `/vault`, verifies `target_host`
    /// strictly matches `allowed_hosts`, and injects the auth header inside the broker.
    ///
    /// Never leaks secret material into errors or audit records.
    pub(crate) fn resolve_credential_headers(
        &mut self,
        target_host: &str,
        existing_headers: &str,
        credential_opt: Option<&str>,
    ) -> Result<String, ExecFailure> {
        let Some(cred_raw) = credential_opt else {
            return Ok(String::from(existing_headers));
        };
        self.ensure_keyring_unlocked()?;
        let lookup = parse_credential_ref(cred_raw)?;

        let user_map = self.load_scoped_keyring_entries(None)?;
        let entry = match find_credential_in_map(&user_map, &lookup)? {
            Some(found) => found.clone(),
            None => {
                let sys_map = self.load_scoped_keyring_entries(Some("system"))?;
                find_credential_in_map(&sys_map, &lookup)?
                    .cloned()
                    .ok_or_else(|| {
                        ExecFailure::with_detail(RBusError::NotFound, "credential_not_found")
                    })?
            }
        };

        let Some(ref binding) = entry.binding else {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "credential_not_host_bound",
            ));
        };
        if !binding.permits_host(target_host) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "credential_host_mismatch",
            ));
        }
        merge_injected_header(existing_headers, binding, &entry.value)
            .map_err(|detail| ExecFailure::with_detail(RBusError::Invalid, detail))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyring_entries_codec_is_backward_compatible_and_preserves_host_bindings() {
        let legacy = b"browser\tapi_token\ttok-1234\n";
        let mut decoded = parse_keyring_entries(legacy);
        assert_eq!(
            decoded.get(&(String::from("browser"), String::from("api_token"))),
            Some(&KeyringEntry::plain(String::from("tok-1234")))
        );

        decoded.insert(
            (String::from("credentials"), String::from("openai")),
            KeyringEntry::host_bound(
                String::from("sk-live-secret-999"),
                HostCredentialBinding {
                    allowed_hosts: alloc::vec![
                        String::from("api.openai.com"),
                        String::from("api.openai.org"),
                    ],
                    header_name: String::from("Authorization"),
                    value_prefix: String::from("Bearer "),
                },
            ),
        );
        let encoded = encode_keyring_entries(&decoded);
        let text = core::str::from_utf8(&encoded).unwrap();
        assert!(text.contains("browser\tapi_token\ttok-1234\n"));
        let reparsed = parse_keyring_entries(&encoded);
        assert_eq!(reparsed, decoded);
    }

    #[test]
    fn host_validation_forbids_wildcards_and_header_merge_strips_collisions() {
        assert!(normalize_credential_host("*").is_err());
        assert!(normalize_credential_host("*.openai.com").is_err());
        assert!(normalize_credential_host("api.openai.com:443").is_err());
        assert!(normalize_credential_host("https://api.openai.com").is_err());
        assert_eq!(
            normalize_credential_host("API.OpenAI.COM"),
            Ok(String::from("api.openai.com"))
        );

        let (hdr, prefix) = parse_header_format("x-api-key: <secret>").unwrap();
        assert_eq!(hdr, "x-api-key");
        assert_eq!(prefix, "");
        assert!(parse_header_format("Host: <secret>").is_err());

        let binding = HostCredentialBinding {
            allowed_hosts: alloc::vec![String::from("api.anthropic.com")],
            header_name: String::from("x-api-key"),
            value_prefix: String::new(),
        };
        let merged = merge_injected_header(
            "Content-Type: application/json\nX-Api-Key: spoofed\n",
            &binding,
            "ant-real-secret",
        )
        .unwrap();
        assert!(merged.contains("Content-Type: application/json\n"));
        assert!(!merged.contains("spoofed"));
        assert!(merged.contains("x-api-key: ant-real-secret\n"));
    }
}
