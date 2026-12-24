// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `RBus` broker engine: first-party service schemas, `ADR-0002`
//! capability enforcement, optimistic file versioning, bounded idempotency cache,
//! and append-only audit logging persisted to `/var/audit.log`.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_net::{HttpMethod, Protocol};
use rustic_pkg::{
    InstallReceipt, Package, PkgError, PkgFs, PkgManager, RECEIPT_DIR, RepoIndex, SLOTS_META_PATH,
    SystemSlots,
};
use rustic_rbus::{
    ActionDesc, ActionMask, AuditLog, AuditOutcome, AuthorityTable, CallRequest, CallResponse,
    GrantId, GrantIssuePayload, ParamDesc, ParamType, RBusError, ResourceScope, SchemaRegistry,
    ServiceDesc, SubjectId, Value, encode_grant_records, encode_service_list,
    normalize_workspace_path,
};
use rustic_sdk::vfs::{DiffEntry, DiffKind, DirEntry, FileKind, SnapshotInfo, Stat, VfsError};

use crate::ai_ops::register_m19_schemas;
use crate::app_firewall::{AppEgressMode, AppFirewall};
use crate::audio_client::{AudioBackend, AudioCallError};
use crate::branch::BranchManager;
use crate::index::WorkspaceIndex;
use crate::keyring::register_m22_schemas;
use crate::llm_client::LlmBackend;
use crate::net_client::{HttpsResult, NetBackend, NetCallError};
use crate::sys_ops::{SysState, register_sys_schema};
use crate::ui_client::{UiBackend, UiCallError, UiNode, UiSceneCmd};
use crate::workflow::WorkflowManager;

/// Monotonic kernel boot generation assigned to all live subjects in this boot.
pub const BOOT_GEN: u64 = 1;
/// Directory created on `RusticFS` to hold the append-only JSONL audit log.
pub const AUDIT_LOG_DIR: &str = "/var";
/// On-disk JSONL audit trail path persisted on `RusticFS`.
pub const AUDIT_LOG_PATH: &str = "/var/audit.log";
/// Maximum cached `(SubjectId, idempotency_key)` responses retained in memory.
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 256;
/// Maximum pending/recent human-in-the-loop approval tickets retained in memory.
pub const MAX_APPROVAL_ENTRIES: usize = 64;
/// Default monotonic tick lifetime of a queued pending approval ticket.
pub const DEFAULT_APPROVAL_TTL_TICKS: u64 = 30_000;
/// Default entry count returned by `audit.tail` when `limit` is omitted.
pub const DEFAULT_AUDIT_TAIL_LIMIT: usize = 20;
/// Upper bound on entries returned by a single `audit.tail` or `AuditTail` call.
pub const MAX_AUDIT_TAIL_LIMIT: usize = 256;
/// Default path to the trusted Ed25519 package-signing public key(s) on `RusticFS`.
pub const DEFAULT_PKG_PUBKEY_PATH: &str = "/etc/pkg/trusted.pub";
/// Default path to the DER-encoded TLS root CA trust anchor on `RusticFS`.
pub const DEFAULT_SSL_CA_PATH: &str = "/etc/ssl/ca.der";
/// Default path to the UTC Unix epoch timestamp file used for X.509 validity checks.
pub const DEFAULT_SSL_EPOCH_PATH: &str = "/etc/ssl/epoch.txt";
/// Default host DNS resolver IPv4 address under QEMU user-mode networking.
pub const DEFAULT_DNS_SERVER_IP: [u8; 4] = [10, 0, 2, 2];

/// Kernel-authenticated caller identity bound to an IPC client slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallerContext {
    pub subject: SubjectId,
    pub is_admin: bool,
}

/// Abstract VFS/snapshot backend used by [`BrokerEngine`] (backed by `VfsClient` in
/// Ring-3 and mocked in host unit tests).
pub trait BrokerFs {
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError>;
    fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError>;
    fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError>;
    fn stat(&mut self, path: &str) -> Result<Stat, VfsError>;
    fn mkdir(&mut self, path: &str) -> Result<u64, VfsError>;
    fn unlink(&mut self, path: &str) -> Result<(), VfsError>;
    fn snap_create(&mut self, path: &str, name: &str) -> Result<(u64, u64), VfsError>;
    fn snap_list(&mut self, path: &str) -> Result<Vec<SnapshotInfo>, VfsError>;
    fn snap_diff(
        &mut self,
        path: &str,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<DiffEntry>, VfsError>;
    fn snap_rollback(&mut self, path: &str, name: &str) -> Result<(), VfsError>;
    fn snap_delete(&mut self, path: &str, name: &str) -> Result<(), VfsError>;
    fn vault_unlock(&mut self, passphrase: &str) -> Result<(bool, u64), VfsError>;
    fn vault_lock(&mut self) -> Result<u64, VfsError>;
    fn vault_status(&mut self) -> Result<(bool, bool, u64), VfsError>;
}

/// Maps a [`VfsError`] returned by `vfs-srv` into a stable [`RBusError`].
pub const fn map_vfs_error(err: VfsError) -> RBusError {
    match err {
        VfsError::NotFound | VfsError::SnapshotNotFound => RBusError::NotFound,
        VfsError::Denied | VfsError::ReadOnly => RBusError::Denied,
        VfsError::InvalidPath
        | VfsError::InvalidName
        | VfsError::InvalidArg
        | VfsError::NotDirectory
        | VfsError::IsDirectory
        | VfsError::NotEmpty
        | VfsError::CrossMount
        | VfsError::AlreadyExists
        | VfsError::SnapshotExists => RBusError::Invalid,
        VfsError::NoSpace | VfsError::QuotaExceeded | VfsError::Busy => RBusError::Full,
        VfsError::Unsupported => RBusError::Unsupported,
        VfsError::Io | VfsError::Corrupt | VfsError::Checksum | VfsError::BadHandle => {
            RBusError::Io
        }
    }
}

/// Builds the default first-party [`SchemaRegistry`] (`vfs`, `snap`, `audit`, `pkg`, `net`, `ui`).
pub fn default_schema_registry() -> SchemaRegistry {
    let mut registry = SchemaRegistry::new();

    registry.register(ServiceDesc {
        name: String::from("vfs"),
        version: String::from("0.1.0"),
        description: String::from("Capability-scoped RusticFS and VFS file operations"),
        actions: vec![
            ActionDesc {
                name: String::from("read"),
                description: String::from("Read UTF-8 file contents and optimistic version"),
                required_action: ActionMask::READ,
                params: vec![param("path", ParamType::Str, true, "Absolute file path")],
            },
            ActionDesc {
                name: String::from("write"),
                description: String::from(
                    "Write file contents with optional expected_version and idempotency_key",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param("path", ParamType::Str, true, "Absolute file path"),
                    param("content", ParamType::Str, true, "File content to write"),
                    param(
                        "expected_version",
                        ParamType::U64,
                        false,
                        "Optimistic concurrency version precondition",
                    ),
                    param(
                        "idempotency_key",
                        ParamType::U64,
                        false,
                        "Client-supplied idempotency key for safe retries",
                    ),
                    param(
                        "append",
                        ParamType::Bool,
                        false,
                        "Append to existing file instead of truncating",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("list"),
                description: String::from("List entries in a directory"),
                required_action: ActionMask::READ,
                params: vec![param(
                    "path",
                    ParamType::Str,
                    true,
                    "Absolute directory path",
                )],
            },
            ActionDesc {
                name: String::from("stat"),
                description: String::from("Query file or directory metadata"),
                required_action: ActionMask::READ,
                params: vec![param("path", ParamType::Str, true, "Absolute path")],
            },
            ActionDesc {
                name: String::from("mkdir"),
                description: String::from("Create a directory"),
                required_action: ActionMask::CREATE,
                params: vec![param(
                    "path",
                    ParamType::Str,
                    true,
                    "Absolute directory path",
                )],
            },
            ActionDesc {
                name: String::from("unlink"),
                description: String::from("Delete a regular file"),
                required_action: ActionMask::DELETE,
                params: vec![param("path", ParamType::Str, true, "Absolute file path")],
            },
            ActionDesc {
                name: String::from("vault_unlock"),
                description: String::from(
                    "Unlock (or initialize) the ChaCha20-Poly1305 encrypted /vault container",
                ),
                required_action: ActionMask::WRITE,
                params: vec![param(
                    "passphrase",
                    ParamType::Str,
                    true,
                    "UTF-8 passphrase used to derive the volume master key via HKDF-SHA256",
                )],
            },
            ActionDesc {
                name: String::from("vault_lock"),
                description: String::from(
                    "Persist encrypted ciphertext to /var/vault.rfsenc and unmount /vault",
                ),
                required_action: ActionMask::WRITE,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("vault_status"),
                description: String::from("Query whether the encrypted /vault volume is unlocked"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("tar_create"),
                description: String::from(
                    "Compress a file or directory into a POSIX USTAR .tar.gz archive",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param(
                        "path",
                        ParamType::Str,
                        true,
                        "Destination .tar.gz archive path",
                    ),
                    param(
                        "source",
                        ParamType::Str,
                        true,
                        "Source file or directory path to archive",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("tar_extract"),
                description: String::from(
                    "Extract a POSIX USTAR .tar.gz archive safely into a destination directory",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param(
                        "path",
                        ParamType::Str,
                        true,
                        "Destination extraction directory path",
                    ),
                    param(
                        "archive",
                        ParamType::Str,
                        true,
                        "Source .tar.gz archive path",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("tar_list"),
                description: String::from("List entries inside a POSIX USTAR .tar.gz archive"),
                required_action: ActionMask::READ,
                params: vec![param("path", ParamType::Str, true, "Archive .tar.gz path")],
            },
        ],
    });

    registry.register(ServiceDesc {
        name: String::from("snap"),
        version: String::from("0.1.0"),
        description: String::from("RusticFS copy-on-write snapshot management"),
        actions: vec![
            ActionDesc {
                name: String::from("create"),
                description: String::from("Create an O(1) copy-on-write snapshot"),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    param("name", ParamType::Str, true, "Snapshot name"),
                    param(
                        "path",
                        ParamType::Str,
                        false,
                        "Mount or workspace path (defaults to '/')",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("list"),
                description: String::from("List snapshots on a filesystem mount"),
                required_action: ActionMask::READ,
                params: vec![param(
                    "path",
                    ParamType::Str,
                    false,
                    "Mount or workspace path (defaults to '/')",
                )],
            },
            ActionDesc {
                name: String::from("diff"),
                description: String::from("Compute structural diff between two snapshots or live"),
                required_action: ActionMask::READ,
                params: vec![
                    param(
                        "from",
                        ParamType::Str,
                        false,
                        "Base snapshot name (omit for live tree)",
                    ),
                    param(
                        "to",
                        ParamType::Str,
                        false,
                        "Target snapshot name (omit for live tree)",
                    ),
                    param(
                        "path",
                        ParamType::Str,
                        false,
                        "Mount or workspace path (defaults to '/')",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("rollback"),
                description: String::from("Roll back the filesystem mount to a named snapshot"),
                required_action: ActionMask::ROLLBACK,
                params: vec![
                    param("name", ParamType::Str, true, "Snapshot name to restore"),
                    param(
                        "path",
                        ParamType::Str,
                        false,
                        "Mount or workspace path (defaults to '/')",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("delete"),
                description: String::from("Delete a named snapshot"),
                required_action: ActionMask::DELETE,
                params: vec![
                    param("name", ParamType::Str, true, "Snapshot name to delete"),
                    param(
                        "path",
                        ParamType::Str,
                        false,
                        "Mount or workspace path (defaults to '/')",
                    ),
                ],
            },
        ],
    });

    registry.register(ServiceDesc {
        name: String::from("audit"),
        version: String::from("0.1.0"),
        description: String::from(
            "Append-only structured RBus audit log and live capability inspection",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("tail"),
                description: String::from("Read recent structured audit log entries"),
                required_action: ActionMask::AUDIT_READ,
                params: vec![param(
                    "limit",
                    ParamType::U64,
                    false,
                    "Maximum number of recent entries to return",
                )],
            },
            ActionDesc {
                name: String::from("grants"),
                description: String::from(
                    "Admin: list active Ring-3 RBus capability grants for live auditing",
                ),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("revoke_pid"),
                description: String::from(
                    "Admin: immediately revoke all RBus capability grants for a target PID",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![param(
                    "pid",
                    ParamType::U64,
                    true,
                    "Target Ring-3 subject PID whose capabilities will be stripped",
                )],
            },
        ],
    });

    registry.register(ServiceDesc {
        name: String::from("pkg"),
        version: String::from("0.1.0"),
        description: String::from("Ed25519-signed atomic package installation and rollback"),
        actions: vec![
            ActionDesc {
                name: String::from("install"),
                description: String::from(
                    "Verify and atomically install a signed .rpkg archive with CoW pre-snapshot",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    param("path", ParamType::Str, true, "Absolute path to .rpkg file"),
                    param(
                        "pubkey_path",
                        ParamType::Str,
                        false,
                        "Trusted Ed25519 public key file (defaults to /etc/pkg/trusted.pub)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("rollback"),
                description: String::from("Roll back RusticFS to a pre-install package snapshot"),
                required_action: ActionMask::ROLLBACK,
                params: vec![param(
                    "snapshot",
                    ParamType::Str,
                    true,
                    "Pre-install snapshot name to restore",
                )],
            },
            ActionDesc {
                name: String::from("list"),
                description: String::from("List installed package receipts under /var/pkg"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("repo_list"),
                description: String::from(
                    "Fetch and verify an Ed25519-signed HTTPS package repository index",
                ),
                required_action: ActionMask::READ,
                params: vec![
                    param("host", ParamType::Str, true, "Repository HTTPS hostname"),
                    param("port", ParamType::U64, true, "Repository HTTPS port"),
                    param("path", ParamType::Str, true, "Signed index URL path"),
                    param("ip", ParamType::Str, false, "Optional IPv4 address override"),
                    param(
                        "pubkey_path",
                        ParamType::Str,
                        false,
                        "Trusted Ed25519 pubkey file (defaults to /etc/pkg/trusted.pub)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("fetch"),
                description: String::from(
                    "Fetch, verify SHA-256 and Ed25519 signature of a package from a signed HTTPS repo",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    param("host", ParamType::Str, true, "Repository HTTPS hostname"),
                    param("port", ParamType::U64, true, "Repository HTTPS port"),
                    param("index_path", ParamType::Str, true, "Signed index URL path"),
                    param("name", ParamType::Str, true, "Package name to fetch"),
                    param("ip", ParamType::Str, false, "Optional IPv4 address override"),
                    param(
                        "pubkey_path",
                        ParamType::Str,
                        false,
                        "Trusted Ed25519 pubkey file",
                    ),
                    param("dest", ParamType::Str, false, "Destination .rpkg path"),
                ],
            },
            ActionDesc {
                name: String::from("slots"),
                description: String::from("Inspect atomic A/B system update slot metadata"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("upgrade"),
                description: String::from(
                    "Atomically apply a signed update package to the inactive A/B slot with CoW snapshot",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    param("path", ParamType::Str, true, "Absolute path to signed .rpkg"),
                    param(
                        "pubkey_path",
                        ParamType::Str,
                        false,
                        "Trusted Ed25519 pubkey file",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("health_confirm"),
                description: String::from("Confirm active A/B system slot as healthy"),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("slot_rollback"),
                description: String::from(
                    "Roll back an unconfirmed/unhealthy A/B slot atomically to the previous healthy slot",
                ),
                required_action: ActionMask::ROLLBACK,
                params: Vec::new(),
            },
        ],
    });

    registry.register(ServiceDesc {
        name: String::from("net"),
        version: String::from("0.1.0"),
        description: String::from("Capability-scoped DNS, TLS 1.3, and HTTPS client service"),
        actions: vec![
            ActionDesc {
                name: String::from("info"),
                description: String::from(
                    "Query active IPv4 lease (DHCP or static), gateway, DNS, MAC, rules, and CA anchors",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("load_trust"),
                description: String::from(
                    "Load X.509 CA DER/PEM trust bundle and optional UTC epoch (or hardware CMOS RTC) into net-srv",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    param(
                        "ca_path",
                        ParamType::Str,
                        false,
                        "DER/PEM CA bundle path (defaults to /etc/ssl/ca.der)",
                    ),
                    param(
                        "epoch_path",
                        ParamType::Str,
                        false,
                        "UTC Unix epoch file path or 'rtc' for live hardware CMOS RTC",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("allow_egress"),
                description: String::from("Install one explicit ADR-0002 egress allowlist rule"),
                required_action: ActionMask::ADMIN,
                params: vec![
                    param(
                        "host",
                        ParamType::Str,
                        false,
                        "Destination hostname or IPv4",
                    ),
                    param(
                        "protocol",
                        ParamType::Str,
                        true,
                        "Protocol: udp, tcp, or https",
                    ),
                    param("port", ParamType::U64, true, "Destination port (1..=65535)"),
                    param("ip", ParamType::Str, false, "Optional pinned IPv4 address"),
                ],
            },
            ActionDesc {
                name: String::from("clear_egress"),
                description: String::from("Remove all egress rules, restoring total default-deny"),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("list_egress"),
                description: String::from(
                    "List active EgressPolicy firewall rules, profile, and TTL DNS cache stats",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("set_profile"),
                description: String::from(
                    "Admin: apply a firewall profile ('offline', 'strict', or 'public_web') and persist /etc/net/config.cfg",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![param(
                    "profile",
                    ParamType::Str,
                    true,
                    "Firewall profile: 'offline', 'strict', or 'public_web'",
                )],
            },
            ActionDesc {
                name: String::from("set_static"),
                description: String::from(
                    "Admin: configure static IPv4, netmask, gateway, and custom DNS and persist /etc/net/config.cfg",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    param("ip", ParamType::Str, true, "Static IPv4 address"),
                    param("netmask", ParamType::Str, true, "Subnet netmask"),
                    param("gateway", ParamType::Str, true, "Default gateway IPv4"),
                    param("dns", ParamType::Str, true, "Custom DNS resolver IPv4"),
                    param(
                        "ntp_server",
                        ParamType::Str,
                        false,
                        "Optional SNTP server IPv4 for boot clock sync",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("dhcp"),
                description: String::from(
                    "Admin: switch network interface to DHCPv4 and trigger lease acquisition",
                ),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("dns"),
                description: String::from("Resolve a hostname A record via UDP DNS"),
                required_action: ActionMask::READ,
                params: vec![
                    param("host", ParamType::Str, true, "Hostname to resolve"),
                    param(
                        "server_port",
                        ParamType::U64,
                        false,
                        "UDP DNS server port (defaults to 53)",
                    ),
                    param(
                        "server_ip",
                        ParamType::Str,
                        false,
                        "UDP DNS server IPv4 (defaults to 10.0.2.2)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("https_get"),
                description: String::from("Perform an HTTPS/1.1 GET request over TLS 1.3"),
                required_action: ActionMask::READ,
                params: vec![
                    param("host", ParamType::Str, true, "Target TLS SNI/Host hostname"),
                    param("port", ParamType::U64, true, "Target TCP port"),
                    param("path", ParamType::Str, true, "Request path (e.g. /hello)"),
                    param("ip", ParamType::Str, false, "Optional target IPv4 address"),
                ],
            },
            ActionDesc {
                name: String::from("https_post"),
                description: String::from("Perform an HTTPS/1.1 POST request over TLS 1.3"),
                required_action: ActionMask::WRITE,
                params: vec![
                    param("host", ParamType::Str, true, "Target TLS SNI/Host hostname"),
                    param("port", ParamType::U64, true, "Target TCP port"),
                    param("path", ParamType::Str, true, "Request path (e.g. /v1/plan)"),
                    param("body", ParamType::Str, true, "Request body payload"),
                    param("ip", ParamType::Str, false, "Optional target IPv4 address"),
                ],
            },
            ActionDesc {
                name: String::from("ntp"),
                description: String::from("Query UTC wall-clock time via RFC 4330 SNTPv4 UDP and synchronize clock offset"),
                required_action: ActionMask::READ,
                params: vec![
                    param(
                        "server_ip",
                        ParamType::Str,
                        false,
                        "Optional NTP server IPv4 address (defaults to configured ntp_server or gateway)",
                    ),
                    param(
                        "server_port",
                        ParamType::U64,
                        false,
                        "NTP UDP port (defaults to 123)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("dns_aaaa"),
                description: String::from("Resolve a hostname IPv6 AAAA record via RFC 3596 UDP DNS"),
                required_action: ActionMask::READ,
                params: vec![
                    param("host", ParamType::Str, true, "Hostname to resolve"),
                    param(
                        "server_port",
                        ParamType::U64,
                        false,
                        "UDP DNS server port (defaults to 53)",
                    ),
                    param(
                        "server_ip",
                        ParamType::Str,
                        false,
                        "UDP DNS server IPv4 (defaults to active DNS server)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("ws_send"),
                description: String::from(
                    "Perform an RFC 6455 WebSocket (wss://) text message exchange over TLS 1.3",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param("host", ParamType::Str, true, "Target TLS SNI/Host hostname"),
                    param("port", ParamType::U64, true, "Target TCP port"),
                    param("path", ParamType::Str, true, "WebSocket endpoint path (e.g. /ws)"),
                    param("message", ParamType::Str, true, "UTF-8 WebSocket text message"),
                    param("ip", ParamType::Str, false, "Optional target IPv4 address"),
                ],
            },
            ActionDesc {
                name: String::from("ping6"),
                description: String::from(
                    "Send an ICMPv6 Echo Request (RFC 4443) over NDP to an IPv6 target",
                ),
                required_action: ActionMask::READ,
                params: vec![param("ip", ParamType::Str, true, "Target IPv6 address")],
            },
            ActionDesc {
                name: String::from("https6"),
                description: String::from(
                    "Perform an HTTP/1.1 GET/POST request over native TCPv6 + TLS 1.3",
                ),
                required_action: ActionMask::READ,
                params: vec![
                    param("host", ParamType::Str, true, "TLS SNI and HTTP Host name"),
                    param("port", ParamType::U64, true, "Target TCPv6 port"),
                    param("path", ParamType::Str, true, "HTTP request path (e.g. /)"),
                    param("ip6", ParamType::Str, true, "Target IPv6 address"),
                    param(
                        "method",
                        ParamType::Str,
                        false,
                        "HTTP method: 'GET' (default) or 'POST'",
                    ),
                    param("body", ParamType::Str, false, "Optional request body"),
                ],
            },
            ActionDesc {
                name: String::from("set_app_policy"),
                description: String::from(
                    "Admin: configure per-app or per-PID network egress firewall profile (deny|allow_web|allow_host|bind_role|clear)",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    param(
                        "target",
                        ParamType::Str,
                        true,
                        "Numeric PID or named app role (e.g. 'browser', 'store', 'mcp')",
                    ),
                    param(
                        "policy",
                        ParamType::Str,
                        true,
                        "Policy mode: 'deny', 'allow_web', 'allow_host', 'bind_role', or 'clear'",
                    ),
                    param(
                        "role",
                        ParamType::Str,
                        false,
                        "Role name when binding a PID via 'bind_role'",
                    ),
                    param(
                        "host",
                        ParamType::Str,
                        false,
                        "Allowed hostname or '*' for 'allow_host'",
                    ),
                    param(
                        "port",
                        ParamType::U64,
                        false,
                        "Optional allowed destination port for 'allow_host' (0 = any)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("list_app_policies"),
                description: String::from(
                    "List registered per-app network egress firewall profiles and live allowed/blocked counters",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
        ],
    });

    registry.register(ServiceDesc {
        name: String::from("ui"),
        version: String::from("0.1.0"),
        description: String::from(
            "Semantic-first desktop compositor, window scenes, actions, and bounded visual capture",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("info"),
                description: String::from("Query compositor resolution, GOP status, window count, and blits"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("windows"),
                description: String::from("List open compositor windows in z-order"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("open"),
                description: String::from("Open a new top-most window owned by the caller PID"),
                required_action: ActionMask::CREATE,
                params: vec![
                    param("title", ParamType::Str, true, "Window title"),
                    param("x", ParamType::U64, true, "Desktop X origin in pixels"),
                    param("y", ParamType::U64, true, "Desktop Y origin in pixels"),
                    param("w", ParamType::U64, true, "Window width in pixels"),
                    param("h", ParamType::U64, true, "Window height in pixels"),
                ],
            },
            ActionDesc {
                name: String::from("activate"),
                description: String::from("Bring an open window to the front and mark it active"),
                required_action: ActionMask::WRITE,
                params: vec![param("window_id", ParamType::U64, true, "Target window ID")],
            },
            ActionDesc {
                name: String::from("close"),
                description: String::from("Close an open window (owner PID or admin only)"),
                required_action: ActionMask::DELETE,
                params: vec![param("window_id", ParamType::U64, true, "Target window ID")],
            },
            ActionDesc {
                name: String::from("set_scene"),
                description: String::from(
                    "Replace a window's semantic tree and optional draw command scene (owner PID or admin only)",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param("window_id", ParamType::U64, true, "Target window ID"),
                    param("nodes", ParamType::Str, true, "List of semantic node maps"),
                    param(
                        "cmds",
                        ParamType::Str,
                        false,
                        "Optional list of draw command maps",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("tree"),
                description: String::from("Inspect a window's semantic UI tree in deterministic order"),
                required_action: ActionMask::READ,
                params: vec![param("window_id", ParamType::U64, true, "Target window ID")],
            },
            ActionDesc {
                name: String::from("action"),
                description: String::from("Dispatch a semantic action to a window node"),
                required_action: ActionMask::WRITE,
                params: vec![
                    param("window_id", ParamType::U64, true, "Target window ID"),
                    param("node_id", ParamType::U64, true, "Target semantic node ID (0 for close)"),
                    param("action", ParamType::Str, true, "Action name (click, set_value, submit, focus, close)"),
                    param("arg", ParamType::Str, false, "Optional action argument"),
                ],
            },
            ActionDesc {
                name: String::from("poll_event"),
                description: String::from("Pop the oldest queued action event for a window (owner PID or admin only)"),
                required_action: ActionMask::READ,
                params: vec![param("window_id", ParamType::U64, true, "Target window ID")],
            },
            ActionDesc {
                name: String::from("capture"),
                description: String::from("Perform strictly bounded authorized visual capture for a window"),
                required_action: ActionMask::READ,
                params: vec![
                    param("window_id", ParamType::U64, true, "Target window ID"),
                    param("auth_x", ParamType::U64, true, "Authorized rectangle X"),
                    param("auth_y", ParamType::U64, true, "Authorized rectangle Y"),
                    param("auth_w", ParamType::U64, true, "Authorized rectangle width"),
                    param("auth_h", ParamType::U64, true, "Authorized rectangle height"),
                    param("x", ParamType::U64, true, "Requested capture X"),
                    param("y", ParamType::U64, true, "Requested capture Y"),
                    param("w", ParamType::U64, true, "Requested capture width"),
                    param("h", ParamType::U64, true, "Requested capture height"),
                ],
            },
            ActionDesc {
                name: String::from("cursor"),
                description: String::from(
                    "Query live pointer coordinates, button/visibility state, and VirtIO input counters",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("resize"),
                description: String::from(
                    "Resize an open window and queue a resize event for its owner",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param("window_id", ParamType::U64, true, "Target window ID"),
                    param("w", ParamType::U64, true, "Requested window width in pixels"),
                    param(
                        "h",
                        ParamType::U64,
                        true,
                        "Requested window height in pixels",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("poll_launch"),
                description: String::from(
                    "Pop the oldest queued taskbar launcher app request (admin only)",
                ),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("clipboard_set"),
                description: String::from("Store UTF-8 text in the desktop clipboard"),
                required_action: ActionMask::WRITE,
                params: vec![param("text", ParamType::Str, true, "Clipboard UTF-8 text")],
            },
            ActionDesc {
                name: String::from("clipboard_get"),
                description: String::from("Read current UTF-8 text from the desktop clipboard"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("present_surface"),
                description: String::from(
                    "Present a VMO-backed offscreen little-endian 0xAARRGGBB pixel surface onto an owned window without replacing its semantic tree",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param("window_id", ParamType::U64, true, "Target window ID"),
                    param("width", ParamType::U64, true, "Surface width in pixels"),
                    param("height", ParamType::U64, true, "Surface height in pixels"),
                    param(
                        "stride",
                        ParamType::U64,
                        false,
                        "Optional row stride in pixels (defaults to width)",
                    ),
                    param(
                        "scale",
                        ParamType::U64,
                        false,
                        "Optional integer pixel scale factor 1..=4 (defaults to 1)",
                    ),
                    param(
                        "argb",
                        ParamType::Bytes,
                        true,
                        "Little-endian 0xAARRGGBB pixel buffer bytes",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("keymap"),
                description: String::from(
                    "Query or switch active desktop keyboard layout ('us' or 'es')",
                ),
                required_action: ActionMask::WRITE,
                params: vec![param(
                    "layout",
                    ParamType::Str,
                    false,
                    "Optional layout name: 'us' or 'es' (omit to query active layout)",
                )],
            },
            ActionDesc {
                name: String::from("theme"),
                description: String::from(
                    "Switch or query desktop visual theme ('dark' or 'light'), persisted to /etc/settings.cfg",
                ),
                required_action: ActionMask::WRITE,
                params: vec![param(
                    "mode",
                    ParamType::Str,
                    false,
                    "Optional theme: 'dark' or 'light' (omit to query)",
                )],
            },
            ActionDesc {
                name: String::from("notify"),
                description: String::from(
                    "Push an on-screen desktop toast notification (empty clears all)",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param("title", ParamType::Str, false, "Notification title"),
                    param("body", ParamType::Str, false, "Notification body"),
                ],
            },
            ActionDesc {
                name: String::from("status_bar"),
                description: String::from(
                    "Admin: update right-side taskbar clock/user/vault status text",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    param("text", ParamType::Str, true, "Status bar text"),
                    param("volume", ParamType::U64, false, "Optional live volume 0..100"),
                    param("year", ParamType::U64, false, "Optional local calendar year"),
                    param("month", ParamType::U64, false, "Optional local calendar month"),
                    param("day", ParamType::U64, false, "Optional local calendar day"),
                ],
            },
            ActionDesc {
                name: String::from("screenshot"),
                description: String::from(
                    "Capture the live desktop framebuffer to a standard PNG file in VFS",
                ),
                required_action: ActionMask::WRITE,
                params: vec![param(
                    "path",
                    ParamType::Str,
                    false,
                    "Optional destination PNG path (defaults to /home/<user>/Pictures/screenshot-N.png)",
                )],
            },
        ],
    });

    registry.register(ServiceDesc {
        name: String::from("approval"),
        version: String::from("0.1.0"),
        description: String::from(
            "Human-in-the-loop ADR-0002 confirmation queue for ConfirmationPolicy::Required grants",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("list"),
                description: String::from(
                    "List pending and decided human approval tickets (admin only)",
                ),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("approve"),
                description: String::from(
                    "Approve one pending ticket for single-use execution (admin only)",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![param("id", ParamType::U64, true, "Approval ticket ID")],
            },
            ActionDesc {
                name: String::from("deny"),
                description: String::from(
                    "Deny one pending or approved ticket permanently (admin only)",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![param("id", ParamType::U64, true, "Approval ticket ID")],
            },
        ],
    });

    registry.register(ServiceDesc {
        name: String::from("audio"),
        version: String::from("0.1.0"),
        description: String::from(
            "Isolated Ring-3 VirtIO 1.0 Sound PCM playback and mixer service",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("info"),
                description: String::from(
                    "Query active PCM output stream, volume, and playback counters",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("volume"),
                description: String::from("Set or query master output volume percentage (0..=100)"),
                required_action: ActionMask::WRITE,
                params: vec![param(
                    "level",
                    ParamType::U64,
                    false,
                    "Volume level 0..=100 (omit to query current volume)",
                )],
            },
            ActionDesc {
                name: String::from("tone"),
                description: String::from(
                    "Play a synthesized S16_LE PCM test tone on the output stream",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param(
                        "freq_hz",
                        ParamType::U64,
                        false,
                        "Tone frequency in Hz (60..=8000, defaults to 440)",
                    ),
                    param(
                        "duration_ms",
                        ParamType::U64,
                        false,
                        "Tone duration in milliseconds (10..=2000, defaults to 120)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("play_wav"),
                description: String::from(
                    "Decode a RIFF/WAVE PCM file from VFS and stream 48 kHz S16_LE audio over shared VMO",
                ),
                required_action: ActionMask::WRITE,
                params: vec![param(
                    "path",
                    ParamType::Str,
                    true,
                    "Absolute VFS path to an uncompressed PCM .wav file (caller requires VFS READ grant)",
                )],
            },
            ActionDesc {
                name: String::from("wav_info"),
                description: String::from(
                    "Inspect RIFF/WAVE PCM metadata (sample rate, channels, bit depth, duration) from VFS",
                ),
                required_action: ActionMask::READ,
                params: vec![param(
                    "path",
                    ParamType::Str,
                    true,
                    "Absolute VFS path to a .wav file (caller requires VFS READ grant)",
                )],
            },
        ],
    });

    register_m19_schemas(&mut registry);
    register_m22_schemas(&mut registry);
    register_sys_schema(&mut registry);

    registry
}

fn param(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

struct IdempotencyEntry {
    subject: SubjectId,
    key: u64,
    response: CallResponse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Consumed,
}

impl ApprovalState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Consumed => "consumed",
        }
    }
}

struct ApprovalRecord {
    id: u64,
    subject: SubjectId,
    service: String,
    action: String,
    resource: String,
    state: ApprovalState,
    created_tick: u64,
    expires_tick: u64,
}

/// Core `RBus` broker state machine owning schemas, authority grants, optimistic
/// file versions, bounded idempotency cache, human approval queue, and append-only audit persistence.
pub struct BrokerEngine<F: BrokerFs> {
    pub(crate) fs: F,
    schema: SchemaRegistry,
    pub(crate) authority: AuthorityTable,
    audit: AuditLog,
    pub(crate) versions: BTreeMap<String, u64>,
    idempotency: Vec<IdempotencyEntry>,
    approvals: Vec<ApprovalRecord>,
    next_approval_id: u64,
    audit_dir_ready: bool,
    pkg_manager: PkgManager,
    net: Option<Box<dyn NetBackend>>,
    pub(crate) ui: Option<Box<dyn UiBackend>>,
    audio: Option<Box<dyn AudioBackend>>,
    pub(crate) llm: Option<Box<dyn LlmBackend>>,
    pub(crate) branches: BranchManager,
    pub(crate) index: WorkspaceIndex,
    pub(crate) workflows: WorkflowManager,
    pub(crate) session_locked: bool,
    pub(crate) active_user: String,
    pub(crate) theme: String,
    pub(crate) keymap: String,
    pub(crate) audio_volume: u64,
    pub(crate) net_profile: String,
    pub(crate) ntp_synced: bool,
    pub(crate) ntp_offset_secs: i64,
    pub(crate) ntp_unix_secs: u64,
    pub(crate) app_firewall: AppFirewall,
    pub(crate) sys: SysState,
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Creates a new broker engine over `fs`, publishing first-party schemas and
    /// best-effort ensuring `/var` exists for `/var/audit.log` persistence.
    pub fn new(mut fs: F) -> Self {
        let audit_dir_ready = matches!(
            fs.mkdir(AUDIT_LOG_DIR),
            Ok(_) | Err(VfsError::AlreadyExists)
        );
        Self {
            fs,
            schema: default_schema_registry(),
            authority: AuthorityTable::new(),
            audit: AuditLog::new(),
            versions: BTreeMap::new(),
            idempotency: Vec::new(),
            approvals: Vec::new(),
            next_approval_id: 1,
            audit_dir_ready,
            pkg_manager: PkgManager::new(),
            net: None,
            ui: None,
            audio: None,
            llm: None,
            branches: BranchManager::new(),
            index: WorkspaceIndex::new(),
            workflows: WorkflowManager::new(),
            session_locked: false,
            active_user: String::new(),
            theme: String::from("dark"),
            keymap: String::from("us"),
            audio_volume: 80,
            net_profile: String::from("offline"),
            ntp_synced: false,
            ntp_offset_secs: 0,
            ntp_unix_secs: 0,
            app_firewall: AppFirewall::new(),
            sys: SysState::new(),
        }
    }

    /// Attaches (or replaces) the isolated Ring-3 `virtio-vsock` local LLM bridge backend.
    pub fn attach_llm(&mut self, backend: Box<dyn LlmBackend>) {
        self.llm = Some(backend);
    }

    /// Records an administrative `broker.attach_llm` attempt in the audit log.
    pub fn record_llm_attach(
        &mut self,
        caller: CallerContext,
        outcome: AuditOutcome,
        detail: &str,
        tick: u64,
    ) -> u64 {
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "attach_llm",
            "service:llm",
            outcome,
            detail,
        )
    }

    /// Attaches (or replaces) the isolated Ring-3 `net-srv` backend.
    pub fn attach_net(&mut self, backend: Box<dyn NetBackend>) {
        self.net = Some(backend);
    }

    /// Attaches (or replaces) the isolated Ring-3 `compositor` backend.
    pub fn attach_ui(&mut self, backend: Box<dyn UiBackend>) {
        self.ui = Some(backend);
    }

    /// Attaches (or replaces) the isolated Ring-3 `virtio-snd-drv` backend.
    pub fn attach_audio(&mut self, backend: Box<dyn AudioBackend>) {
        self.audio = Some(backend);
    }

    /// Records an administrative `broker.attach_net` attempt in the audit log.
    pub fn record_net_attach(
        &mut self,
        caller: CallerContext,
        outcome: AuditOutcome,
        detail: &str,
        tick: u64,
    ) -> u64 {
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "attach_net",
            "service:net",
            outcome,
            detail,
        )
    }

    /// Records an administrative `broker.attach_ui` attempt in the audit log.
    pub fn record_ui_attach(
        &mut self,
        caller: CallerContext,
        outcome: AuditOutcome,
        detail: &str,
        tick: u64,
    ) -> u64 {
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "attach_ui",
            "service:ui",
            outcome,
            detail,
        )
    }

    /// Records an administrative `broker.attach_audio` attempt in the audit log.
    pub fn record_audio_attach(
        &mut self,
        caller: CallerContext,
        outcome: AuditOutcome,
        detail: &str,
        tick: u64,
    ) -> u64 {
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "attach_audio",
            "service:audio",
            outcome,
            detail,
        )
    }

    /// Borrows the underlying filesystem backend (primarily for host tests).
    pub fn fs(&self) -> &F {
        &self.fs
    }

    /// Borrows the in-memory append-only [`AuditLog`].
    pub fn audit_log(&self) -> &AuditLog {
        &self.audit
    }

    /// Borrows the live [`AuthorityTable`].
    pub fn authority(&self) -> &AuthorityTable {
        &self.authority
    }

    /// Encodes the list of registered service names for `RBusOp::List`.
    pub fn handle_list(&self) -> Result<(Vec<u8>, u64), RBusError> {
        let services = self.schema.list_services();
        let count = services.len() as u64;
        let encoded = encode_service_list(&services)?;
        Ok((encoded, count))
    }

    /// Encodes the full [`ServiceDesc`] for `service` (`RBusOp::Describe`).
    pub fn handle_describe(&self, service: &str) -> Result<Vec<u8>, RBusError> {
        let desc = self.schema.describe(service).ok_or(RBusError::NotFound)?;
        desc.encode()
    }

    /// Issues a new scoped grant (`RBusOp::GrantIssue`), automatically taking a
    /// `RusticFS` snapshot on `"/"` when `payload.snapshot_name` is set.
    pub fn handle_grant_issue(
        &mut self,
        caller: CallerContext,
        payload: GrantIssuePayload,
        tick: u64,
    ) -> Result<(GrantId, u64), (RBusError, u64)> {
        let scope_label = format_scope(&payload.scope);
        if !caller.is_admin {
            let seq = self.record_audit(
                tick,
                caller.subject,
                None,
                "authority",
                "grant_issue",
                &scope_label,
                AuditOutcome::Denied,
                "admin_required",
            );
            return Err((RBusError::Denied, seq));
        }
        if payload.subject.pid == 0 || payload.actions.is_empty() || !payload.scope.is_valid() {
            let seq = self.record_audit(
                tick,
                caller.subject,
                None,
                "authority",
                "grant_issue",
                &scope_label,
                AuditOutcome::Error,
                "invalid_grant_payload",
            );
            return Err((RBusError::Invalid, seq));
        }

        if let Some(ref snap_name) = payload.snapshot_name
            && let Err(vfs_err) = self.fs.snap_create("/", snap_name)
        {
            let err = map_vfs_error(vfs_err);
            let seq = self.record_audit(
                tick,
                caller.subject,
                None,
                "authority",
                "grant_issue",
                &scope_label,
                AuditOutcome::Error,
                "snapshot_create_failed",
            );
            return Err((err, seq));
        }

        let grant_id = self.authority.issue_grant(
            payload.subject,
            payload.scope,
            payload.actions,
            payload.autonomy,
            payload.confirmation,
            tick,
            payload.expires_tick,
            payload.snapshot_name,
        );
        let detail = format!("subject_pid={}", payload.subject.pid);
        let seq = self.record_audit(
            tick,
            caller.subject,
            Some(grant_id),
            "authority",
            "grant_issue",
            &scope_label,
            AuditOutcome::Allowed,
            &detail,
        );
        Ok((grant_id, seq))
    }

    /// Revokes a single grant by [`GrantId`] (`RBusOp::GrantRevoke`, admin only).
    pub fn handle_grant_revoke(
        &mut self,
        caller: CallerContext,
        id: GrantId,
        tick: u64,
    ) -> Result<u64, (RBusError, u64)> {
        let resource = format!("grant:{}", id.raw());
        if !caller.is_admin {
            let seq = self.record_audit(
                tick,
                caller.subject,
                Some(id),
                "authority",
                "grant_revoke",
                &resource,
                AuditOutcome::Denied,
                "admin_required",
            );
            return Err((RBusError::Denied, seq));
        }
        match self.authority.revoke_grant(id, tick) {
            Ok(()) => {
                let seq = self.record_audit(
                    tick,
                    caller.subject,
                    Some(id),
                    "authority",
                    "grant_revoke",
                    &resource,
                    AuditOutcome::Allowed,
                    "revoked",
                );
                Ok(seq)
            }
            Err(err) => {
                let seq = self.record_audit(
                    tick,
                    caller.subject,
                    Some(id),
                    "authority",
                    "grant_revoke",
                    &resource,
                    AuditOutcome::from_error(err),
                    err.as_str(),
                );
                Err((err, seq))
            }
        }
    }

    /// Revokes all live grants for `subject` (`RBusOp::RevokeSubject`, admin only).
    pub fn handle_revoke_subject(
        &mut self,
        caller: CallerContext,
        subject: SubjectId,
        tick: u64,
    ) -> Result<(u64, u64), (RBusError, u64)> {
        let resource = format!("pid:{}", subject.pid);
        if !caller.is_admin {
            let seq = self.record_audit(
                tick,
                caller.subject,
                None,
                "authority",
                "revoke_subject",
                &resource,
                AuditOutcome::Denied,
                "admin_required",
            );
            return Err((RBusError::Denied, seq));
        }
        let revoked_count = self.authority.revoke_subject(subject, tick) as u64;
        let detail = format!("revoked={revoked_count}");
        let seq = self.record_audit(
            tick,
            caller.subject,
            None,
            "authority",
            "revoke_subject",
            &resource,
            AuditOutcome::Allowed,
            &detail,
        );
        Ok((revoked_count, seq))
    }

    /// Encodes all recorded grants for `RBusOp::GrantList` (admin only).
    pub fn handle_grant_list(&self, caller: CallerContext) -> Result<(Vec<u8>, u64), RBusError> {
        if !caller.is_admin {
            return Err(RBusError::Denied);
        }
        let grants = self.authority.list_grants();
        let encoded = encode_grant_records(grants)?;
        Ok((encoded, grants.len() as u64))
    }

    /// Encodes up to `max_entries` recent audit records for `RBusOp::AuditTail` (admin only).
    pub fn handle_audit_tail(
        &self,
        caller: CallerContext,
        max_entries: usize,
    ) -> Result<(Vec<u8>, u64), RBusError> {
        if !caller.is_admin {
            return Err(RBusError::Denied);
        }
        let limit = max_entries.min(MAX_AUDIT_TAIL_LIMIT);
        let tail = self.audit.tail(limit);
        let encoded = self.audit.encode_tail(limit)?;
        Ok((encoded, tail.len() as u64))
    }

    /// Records a `RegisterClient` attempt in the structured audit log.
    pub fn record_client_registration(
        &mut self,
        caller: CallerContext,
        target_pid: u64,
        target_is_admin: bool,
        allowed: bool,
        tick: u64,
    ) -> u64 {
        let resource = format!("pid:{target_pid}");
        let (outcome, detail) = if allowed {
            (
                AuditOutcome::Allowed,
                if target_is_admin {
                    "registered_admin"
                } else {
                    "registered_client"
                },
            )
        } else {
            (AuditOutcome::Denied, "admin_required")
        };
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "register_client",
            &resource,
            outcome,
            detail,
        )
    }

    /// Evaluates a typed `RBus` service call with full `ADR-0002` authority checks,
    /// idempotency replay, optimistic concurrency validation, and audit recording.
    pub fn handle_call(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> CallResponse {
        let Some(action_desc) = self.schema.find_action(&req.service, &req.action) else {
            let audit_seq = self.record_audit(
                tick,
                caller.subject,
                None,
                &req.service,
                &req.action,
                &req.resource,
                AuditOutcome::Error,
                "unknown_service_or_action",
            );
            return CallResponse {
                status: Err(RBusError::NotFound),
                new_version: None,
                payload: Value::Null,
                audit_seq,
            };
        };
        let required_action = action_desc.required_action;

        let (scope, resource_label, raw_path) = match resolve_scope(caller, req) {
            Ok(resolved) => resolved,
            Err(err) => {
                let audit_seq = self.record_audit(
                    tick,
                    caller.subject,
                    None,
                    &req.service,
                    &req.action,
                    &req.resource,
                    AuditOutcome::from_error(err),
                    err.as_str(),
                );
                return CallResponse {
                    status: Err(err),
                    new_version: None,
                    payload: Value::Null,
                    audit_seq,
                };
            }
        };

        // Enforce ADR-0002 authority BEFORE idempotency replay or filesystem access.
        // If a human operator previously approved a single-use ticket for this exact
        // `(subject, service, action, resource)` tuple, authorize with `confirmed = true`
        // (still enforcing live non-revoked, non-expired grant validity) and consume it.
        let mut consumed_approval_id: Option<u64> = None;
        let grant_id = if caller.is_admin {
            None
        } else {
            let preapproved_idx = self.find_approved_ticket(
                caller.subject,
                &req.service,
                &req.action,
                &resource_label,
                tick,
            );
            let effective_confirmed = req.confirmed || preapproved_idx.is_some();
            match self.authority.authorize(
                caller.subject,
                &scope,
                required_action,
                tick,
                effective_confirmed,
            ) {
                Ok(gid) => {
                    if let Some(idx) = preapproved_idx {
                        self.approvals[idx].state = ApprovalState::Consumed;
                        consumed_approval_id = Some(self.approvals[idx].id);
                    }
                    Some(gid)
                }
                Err(RBusError::ConfirmationRequired) => {
                    let approval_id = self.enqueue_pending_approval(
                        caller.subject,
                        &req.service,
                        &req.action,
                        &resource_label,
                        tick,
                    );
                    let detail = format!("approval_id={approval_id}");
                    let audit_seq = self.record_audit(
                        tick,
                        caller.subject,
                        None,
                        &req.service,
                        &req.action,
                        &resource_label,
                        AuditOutcome::from_error(RBusError::ConfirmationRequired),
                        &detail,
                    );
                    return CallResponse {
                        status: Err(RBusError::ConfirmationRequired),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("approval_id"), Value::U64(approval_id)),
                            (String::from("state"), Value::Str(String::from("pending"))),
                        ]),
                        audit_seq,
                    };
                }
                Err(err) => {
                    let audit_seq = self.record_audit(
                        tick,
                        caller.subject,
                        None,
                        &req.service,
                        &req.action,
                        &resource_label,
                        AuditOutcome::from_error(err),
                        err.as_str(),
                    );
                    return CallResponse {
                        status: Err(err),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq,
                    };
                }
            }
        };

        if let Some(key) = req.idempotency_key
            && let Some(cached) = self.lookup_idempotency(caller.subject, key)
        {
            let _ = self.record_audit(
                tick,
                caller.subject,
                grant_id,
                &req.service,
                &req.action,
                &resource_label,
                AuditOutcome::Allowed,
                "idempotent_replay",
            );
            return cached;
        }

        let outcome = match (req.service.as_str(), req.action.as_str()) {
            ("vfs", "read") => self.exec_vfs_read(&raw_path),
            ("vfs", "write") => self.exec_vfs_write(&raw_path, req, tick),
            ("vfs", "list") => self.exec_vfs_list(&raw_path),
            ("vfs", "stat") => self.exec_vfs_stat(&raw_path),
            ("vfs", "mkdir") => self.exec_vfs_mkdir(&raw_path),
            ("vfs", "unlink") => self.exec_vfs_unlink(&raw_path),
            ("vfs", "vault_unlock") => self.exec_vfs_vault_unlock(req),
            ("vfs", "vault_lock") => self.exec_vfs_vault_lock(),
            ("vfs", "vault_status") => self.exec_vfs_vault_status(),
            ("vfs", "tar_create") => self.exec_vfs_tar_create(caller, &raw_path, req, tick),
            ("vfs", "tar_extract") => self.exec_vfs_tar_extract(caller, &raw_path, req, tick),
            ("vfs", "tar_list") => self.exec_vfs_tar_list(&raw_path),
            ("snap", "create") => self.exec_snap_create(&raw_path, req),
            ("snap", "list") => self.exec_snap_list(&raw_path),
            ("snap", "diff") => self.exec_snap_diff(&raw_path, req),
            ("snap", "rollback") => self.exec_snap_rollback(&raw_path, req),
            ("snap", "delete") => self.exec_snap_delete(&raw_path, req),
            ("audit", "tail") => self.exec_audit_tail(req),
            ("audit", "grants") => self.exec_audit_grants(caller),
            ("audit", "revoke_pid") => self.exec_audit_revoke_pid(caller, req, tick),
            ("pkg", "install") => self.exec_pkg_install(req, tick),
            ("pkg", "rollback") => self.exec_pkg_rollback(req),
            ("pkg", "list") => self.exec_pkg_list(),
            ("pkg", "repo_list") => self.exec_pkg_repo_list(req),
            ("pkg", "fetch") => self.exec_pkg_fetch(req),
            ("pkg", "slots") => self.exec_pkg_slots(),
            ("pkg", "upgrade") => self.exec_pkg_upgrade(req, tick),
            ("pkg", "health_confirm") => self.exec_pkg_health_confirm(),
            ("pkg", "slot_rollback") => self.exec_pkg_slot_rollback(),
            ("net", "info") => self.exec_net_info(),
            ("net", "load_trust") => self.exec_net_load_trust(req),
            ("net", "allow_egress") => self.exec_net_allow_egress(req),
            ("net", "clear_egress") => self.exec_net_clear_egress(),
            ("net", "list_egress") => self.exec_net_list_egress(),
            ("net", "set_profile") => self.exec_net_set_profile(req),
            ("net", "set_static") => self.exec_net_set_static(req),
            ("net", "dhcp") => self.exec_net_dhcp(),
            ("net", "dns") => self.exec_net_dns(caller, req),
            ("net", "https_get") => self.exec_net_https(caller, HttpMethod::Get, req),
            ("net", "https_post") => self.exec_net_https(caller, HttpMethod::Post, req),
            ("net", "ntp") => self.exec_net_ntp(req),
            ("net", "dns_aaaa") => self.exec_net_dns_aaaa(caller, req),
            ("net", "ws_send") => self.exec_net_ws_send(caller, req),
            ("net", "ping6") => self.exec_net_ping6(caller, req),
            ("net", "https6") => self.exec_net_https6(caller, req),
            ("net", "set_app_policy") => self.exec_net_set_app_policy(caller, req),
            ("net", "list_app_policies") => self.exec_net_list_app_policies(),
            ("ui", "info") => self.exec_ui_info(),
            ("ui", "windows") => self.exec_ui_windows(),
            ("ui", "open") => self.exec_ui_open(caller, req),
            ("ui", "activate") => self.exec_ui_activate(req),
            ("ui", "close") => self.exec_ui_close(caller, req),
            ("ui", "set_scene") => self.exec_ui_set_scene(caller, req),
            ("ui", "tree") => self.exec_ui_tree(req),
            ("ui", "action") => self.exec_ui_action(req),
            ("ui", "poll_event") => self.exec_ui_poll_event(caller, req),
            ("ui", "capture") => self.exec_ui_capture(req),
            ("ui", "cursor") => self.exec_ui_cursor(),
            ("ui", "resize") => self.exec_ui_resize(req),
            ("ui", "poll_launch") => self.exec_ui_poll_launch(caller),
            ("ui", "clipboard_set") => self.exec_ui_clipboard_set(req),
            ("ui", "clipboard_get") => self.exec_ui_clipboard_get(),
            ("ui", "present_surface") => self.exec_ui_present_surface(caller, req),
            ("ui", "keymap") => self.exec_ui_keymap(req),
            ("ui", "theme") => self.exec_ui_theme(req),
            ("ui", "notify") => self.exec_ui_notify(req),
            ("ui", "status_bar") => self.exec_ui_status_bar(req),
            ("ui", "screenshot") => self.exec_ui_screenshot(caller, req, tick),
            ("keyring", "set") => self.exec_keyring_set(req),
            ("keyring", "get") => self.exec_keyring_get(req),
            ("keyring", "list") => self.exec_keyring_list(req),
            ("keyring", "delete") => self.exec_keyring_delete(req),
            ("session", "status") => self.exec_session_status(),
            ("session", "lock") => self.exec_session_lock(),
            ("session", "unlock") => self.exec_session_unlock(req),
            ("session", "login") => self.exec_session_login(req),
            ("session", "logout") => self.exec_session_logout(),
            ("session", "set_password") => self.exec_session_set_password(req, tick),
            ("session", "users") => self.exec_session_users(),
            ("session", "create_user") => self.exec_session_create_user(req, tick),
            ("session", "delete_user") => self.exec_session_delete_user(req),
            ("session", "verify_admin") => self.exec_session_verify_admin(req),
            ("sys", "hw_info") => self.exec_sys_hw_info(),
            ("sys", "install_start") => self.exec_sys_install_start(req),
            ("sys", "install_status") => self.exec_sys_install_status(),
            ("sys", "power") => self.exec_sys_power(req),
            ("sys", "set_hw") => self.exec_sys_set_hw(caller, req),
            ("sys", "poll_control") => self.exec_sys_poll_control(caller),
            ("sys", "set_progress") => self.exec_sys_set_progress(caller, req),
            ("sys", "open_file") => self.exec_sys_open_file(req),
            ("sys", "launch_app") => self.exec_sys_launch_app(req),
            ("sys", "set_timezone") => self.exec_sys_set_timezone(req),
            ("sys", "eject_usb") => self.exec_sys_eject_usb(),
            ("sys", "set_usb_status") => self.exec_sys_set_usb_status(caller, req),
            ("sys", "telemetry") => self.exec_sys_telemetry(),
            ("sys", "set_telemetry") => self.exec_sys_set_telemetry(caller, req),
            ("sys", "kill_app") => self.exec_sys_kill_app(req),
            ("sys", "restart_driver") => self.exec_sys_restart_driver(req),
            ("audio", "info") => self.exec_audio_info(),
            ("audio", "volume") => self.exec_audio_volume(req),
            ("audio", "tone") => self.exec_audio_tone(req),
            ("audio", "play_wav") => self.exec_audio_play_wav(caller, req, tick),
            ("audio", "wav_info") => self.exec_audio_wav_info(caller, req, tick),
            ("approval", "list") => self.exec_approval_list(caller, tick),
            ("approval", "approve") => self.exec_approval_decide(caller, req, true, tick),
            ("approval", "deny") => self.exec_approval_decide(caller, req, false, tick),
            ("branch", "create") => self.exec_branch_create(caller, &raw_path, req, tick),
            ("branch", "list") => self.exec_branch_list(),
            ("branch", "read") => self.exec_branch_read(caller, &raw_path, req),
            ("branch", "write") => self.exec_branch_write(caller, &raw_path, req),
            ("branch", "delete") => self.exec_branch_delete(caller, &raw_path, req),
            ("branch", "diff") => self.exec_branch_diff(req),
            ("branch", "merge") => self.exec_branch_merge(caller, req, tick),
            ("branch", "discard") => self.exec_branch_discard(caller, req),
            ("index", "rebuild") => self.exec_index_rebuild(&raw_path),
            ("index", "search") => self.exec_index_search(&raw_path, req),
            ("index", "stats") => self.exec_index_stats(),
            ("llm", "info") => self.exec_llm_info(),
            ("llm", "complete") => self.exec_llm_complete(req),
            ("workflow", "add_rule") => self.exec_workflow_add_rule(caller, &raw_path, req),
            ("workflow", "del_rule") => self.exec_workflow_del_rule(caller, req),
            ("workflow", "list") => self.exec_workflow_list(),
            ("workflow", "events") => self.exec_workflow_events(),
            ("workflow", "run_plan") => self.exec_workflow_run_plan(caller, &raw_path, req, tick),
            _ => Err(ExecFailure::simple(RBusError::NotFound, "unknown_action")),
        };

        match outcome {
            Ok((new_version, payload, canonical_resource)) => {
                // Skip audit persistence on empty idle high-frequency polls (`ui.poll_launch`,
                // `ui.poll_event`, `sys.poll_control`, `sys.install_status`) so interactive GUI
                // apps and supervisor never flood `/var/audit.log` with CoW commits while idle.
                let skip_idle_audit = match (req.service.as_str(), req.action.as_str()) {
                    ("ui", "poll_launch") => {
                        payload.get("has_launch").and_then(Value::as_bool) == Some(false)
                    }
                    ("ui", "poll_event") => {
                        payload.get("has_event").and_then(Value::as_bool) == Some(false)
                    }
                    ("sys", "poll_control") => {
                        payload.get("has_install").and_then(Value::as_bool) == Some(false)
                            && payload
                                .get("power_action")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .is_empty()
                            && payload
                                .get("session_event")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .is_empty()
                            && payload
                                .get("open_path")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .is_empty()
                            && payload.get("eject_usb").and_then(Value::as_bool) != Some(true)
                            && payload.get("kill_pid").and_then(Value::as_u64).unwrap_or(0) == 0
                    }
                    ("sys", "install_status")
                    | ("sys", "telemetry")
                    | ("sys", "set_telemetry")
                    | ("ui", "status_bar")
                    | ("session", "status") => true,
                    _ => false,
                };
                let audit_detail = match consumed_approval_id {
                    Some(id) => format!("approved_id={id}"),
                    None => String::from("ok"),
                };
                let audit_seq = if skip_idle_audit {
                    0
                } else {
                    self.record_audit(
                        tick,
                        caller.subject,
                        grant_id,
                        &req.service,
                        &req.action,
                        &canonical_resource,
                        AuditOutcome::Allowed,
                        &audit_detail,
                    )
                };
                let resp = CallResponse {
                    status: Ok(()),
                    new_version,
                    payload,
                    audit_seq,
                };
                if let Some(key) = req.idempotency_key {
                    self.store_idempotency(caller.subject, key, resp.clone());
                }
                resp
            }
            Err(failure) => {
                let audit_seq = self.record_audit(
                    tick,
                    caller.subject,
                    grant_id,
                    &req.service,
                    &req.action,
                    &resource_label,
                    AuditOutcome::from_error(failure.error),
                    failure.detail,
                );
                CallResponse {
                    status: Err(failure.error),
                    new_version: failure.new_version,
                    payload: failure.payload,
                    audit_seq,
                }
            }
        }
    }

    fn exec_vfs_read(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let bytes = self
            .fs
            .read_file(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let version = *self.versions.entry(norm.clone()).or_insert(1);
        let size = bytes.len() as u64;
        let content = match String::from_utf8(bytes) {
            Ok(text) => Value::Str(text),
            Err(err) => Value::Bytes(err.into_bytes()),
        };
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("content"), content),
            (String::from("size"), Value::U64(size)),
            (String::from("version"), Value::U64(version)),
        ]);
        Ok((Some(version), payload, norm))
    }

    fn exec_vfs_write(
        &mut self,
        raw_path: &str,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let data = match req.arg("content") {
            Some(Value::Str(s)) => s.as_bytes(),
            Some(Value::Bytes(b)) => b.as_slice(),
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "missing_content")),
        };
        let append = match req.arg("append") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "invalid_append")),
        };

        let current_version = if let Some(&ver) = self.versions.get(&norm) {
            ver
        } else {
            match self.fs.stat(&norm) {
                Ok(st) if st.kind == FileKind::File => {
                    self.versions.insert(norm.clone(), 1);
                    1
                }
                Ok(_) => return Err(ExecFailure::simple(RBusError::Invalid, "is_directory")),
                Err(VfsError::NotFound) => 0,
                Err(err) => return Err(ExecFailure::from_err(map_vfs_error(err))),
            }
        };

        if let Some(expected) = req.expected_version
            && expected != current_version
        {
            return Err(ExecFailure {
                error: RBusError::Conflict,
                detail: "expected_version_mismatch",
                new_version: Some(current_version),
                payload: Value::Map(vec![
                    (String::from("current_version"), Value::U64(current_version)),
                    (String::from("expected_version"), Value::U64(expected)),
                ]),
            });
        }

        self.fs
            .write_file(&norm, data, append)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let new_version = current_version.saturating_add(1);
        self.versions.insert(norm.clone(), new_version);
        let written_len = data.len() as u64;
        let written_copy = data.to_vec();
        self.on_live_file_written(&norm, &written_copy, append, tick);

        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("bytes_written"), Value::U64(written_len)),
            (String::from("version"), Value::U64(new_version)),
        ]);
        Ok((Some(new_version), payload, norm))
    }

    fn exec_vfs_list(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let entries = self
            .fs
            .readdir(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let items = entries
            .into_iter()
            .map(|entry| {
                Value::Map(vec![
                    (String::from("name"), Value::Str(entry.name)),
                    (String::from("ino"), Value::U64(entry.ino)),
                    (
                        String::from("kind"),
                        Value::Str(String::from(file_kind_str(entry.kind))),
                    ),
                    (String::from("size"), Value::U64(entry.size)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("entries"), Value::List(items)),
        ]);
        Ok((None, payload, norm))
    }

    fn exec_vfs_stat(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let st = self
            .fs
            .stat(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let file_version = if st.kind == FileKind::File {
            Some(*self.versions.entry(norm.clone()).or_insert(1))
        } else {
            None
        };
        let mut fields = vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("ino"), Value::U64(st.ino)),
            (
                String::from("kind"),
                Value::Str(String::from(file_kind_str(st.kind))),
            ),
            (String::from("size"), Value::U64(st.size)),
            (String::from("blocks"), Value::U64(st.blocks)),
            (String::from("mode"), Value::U64(u64::from(st.mode))),
            (String::from("links"), Value::U64(u64::from(st.links))),
            (String::from("generation"), Value::U64(st.generation)),
        ];
        if let Some(ver) = file_version {
            fields.push((String::from("version"), Value::U64(ver)));
        }
        Ok((file_version, Value::Map(fields), norm))
    }

    fn exec_vfs_mkdir(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let ino = self
            .fs
            .mkdir(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("ino"), Value::U64(ino)),
        ]);
        Ok((None, payload, norm))
    }

    fn exec_vfs_unlink(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        self.fs
            .unlink(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        self.versions.remove(&norm);
        self.index.remove(&norm);
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("unlinked"), Value::Bool(true)),
        ]);
        Ok((None, payload, norm))
    }

    fn exec_snap_create(
        &mut self,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let name = require_str_arg(req, "name")?;
        let (id, generation) = self
            .fs
            .snap_create(&norm, name)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(String::from(name))),
            (String::from("id"), Value::U64(id)),
            (String::from("generation"), Value::U64(generation)),
        ]);
        Ok((None, payload, norm))
    }

    fn exec_snap_list(&mut self, raw_path: &str) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let snaps = self
            .fs
            .snap_list(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let items = snaps
            .into_iter()
            .map(|snap| {
                Value::Map(vec![
                    (String::from("id"), Value::U64(snap.id)),
                    (String::from("name"), Value::Str(snap.name)),
                    (String::from("generation"), Value::U64(snap.generation)),
                    (String::from("created_tick"), Value::U64(snap.created_tick)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("snapshots"), Value::List(items))]);
        Ok((None, payload, norm))
    }

    fn exec_snap_diff(
        &mut self,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let from = optional_str_arg(req, "from")?;
        let to = optional_str_arg(req, "to")?;
        let diffs = self
            .fs
            .snap_diff(&norm, from, to)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let items = diffs
            .into_iter()
            .map(|entry| {
                Value::Map(vec![
                    (String::from("path"), Value::Str(entry.path)),
                    (String::from("ino"), Value::U64(entry.ino)),
                    (
                        String::from("kind"),
                        Value::Str(String::from(diff_kind_str(entry.kind))),
                    ),
                    (
                        String::from("file_kind"),
                        Value::Str(String::from(file_kind_str(entry.file_kind))),
                    ),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("entries"), Value::List(items))]);
        Ok((None, payload, norm))
    }

    fn exec_snap_rollback(
        &mut self,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let name = require_str_arg(req, "name")?;
        self.fs
            .snap_rollback(&norm, name)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        self.versions.clear();
        self.idempotency.clear();
        self.index.clear();
        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(String::from(name))),
            (String::from("rolled_back"), Value::Bool(true)),
        ]);
        Ok((None, payload, norm))
    }

    fn exec_snap_delete(
        &mut self,
        raw_path: &str,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let name = require_str_arg(req, "name")?;
        self.fs
            .snap_delete(&norm, name)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(String::from(name))),
            (String::from("deleted"), Value::Bool(true)),
        ]);
        Ok((None, payload, norm))
    }

    fn exec_audit_tail(&self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let limit = match req.arg("limit") {
            None | Some(Value::Null) => DEFAULT_AUDIT_TAIL_LIMIT,
            Some(Value::U64(n)) => usize::try_from(*n)
                .unwrap_or(MAX_AUDIT_TAIL_LIMIT)
                .min(MAX_AUDIT_TAIL_LIMIT),
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "invalid_limit")),
        };
        let items = self
            .audit
            .tail(limit)
            .iter()
            .map(|entry| {
                Value::Map(vec![
                    (String::from("seq"), Value::U64(entry.seq)),
                    (String::from("tick"), Value::U64(entry.tick)),
                    (String::from("boot_gen"), Value::U64(entry.subject.boot_gen)),
                    (String::from("pid"), Value::U64(entry.subject.pid)),
                    (
                        String::from("grant_id"),
                        match entry.grant_id {
                            Some(id) => Value::U64(id.raw()),
                            None => Value::Null,
                        },
                    ),
                    (String::from("service"), Value::Str(entry.service.clone())),
                    (String::from("action"), Value::Str(entry.action.clone())),
                    (String::from("resource"), Value::Str(entry.resource.clone())),
                    (
                        String::from("outcome"),
                        Value::Str(String::from(entry.outcome.as_str())),
                    ),
                    (String::from("detail"), Value::Str(entry.detail.clone())),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("entries"), Value::List(items))]);
        Ok((None, payload, String::from("audit")))
    }

    fn exec_audit_grants(&self, caller: CallerContext) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let items = self
            .authority
            .list_grants()
            .iter()
            .map(|g| {
                let scope_str = match &g.scope {
                    ResourceScope::Workspace(p) => p.clone(),
                    ResourceScope::Service(s) => format!("service:{s}"),
                    ResourceScope::Process(p) => format!("pid:{p}"),
                    ResourceScope::Global => String::from("global"),
                };
                Value::Map(vec![
                    (String::from("id"), Value::U64(g.id.raw())),
                    (String::from("pid"), Value::U64(g.subject.pid)),
                    (String::from("boot_gen"), Value::U64(g.subject.boot_gen)),
                    (String::from("scope"), Value::Str(scope_str)),
                    (
                        String::from("actions"),
                        Value::U64(u64::from(g.actions.bits())),
                    ),
                    (String::from("revoked"), Value::Bool(g.revoked)),
                    (
                        String::from("expires_tick"),
                        g.expires_tick.map_or(Value::Null, Value::U64),
                    ),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("grants"), Value::List(items))]);
        Ok((None, payload, String::from("audit")))
    }

    fn exec_audit_revoke_pid(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let pid = req
            .arg("pid")
            .and_then(Value::as_u64)
            .filter(|&p| p > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_pid"))?;
        let subject = SubjectId::new(BOOT_GEN, pid);
        let revoked_count = self.authority.revoke_subject(subject, tick);
        let _ = self.record_audit(
            tick,
            caller.subject,
            None,
            "audit",
            "revoke_pid",
            &format!("pid:{pid}"),
            AuditOutcome::Allowed,
            &format!("revoked={revoked_count}"),
        );
        let payload = Value::Map(vec![
            (String::from("pid"), Value::U64(pid)),
            (
                String::from("revoked_count"),
                Value::U64(revoked_count as u64),
            ),
        ]);
        Ok((None, payload, format!("pid:{pid}")))
    }

    fn exec_pkg_install(
        &mut self,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let raw_pkg_path = require_str_arg(req, "path")?;
        let pkg_path = normalize_workspace_path(raw_pkg_path)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;
        let pubkey_raw = optional_str_arg(req, "pubkey_path")?.unwrap_or(DEFAULT_PKG_PUBKEY_PATH);
        let pubkey_path = normalize_workspace_path(pubkey_raw)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;

        let pubkey_bytes = self.fs.read_file(&pubkey_path).map_err(|err| {
            ExecFailure::with_detail(map_vfs_error(err), "missing_trusted_pubkey")
        })?;
        if pubkey_bytes.is_empty() || !pubkey_bytes.len().is_multiple_of(32) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_trusted_pubkey",
            ));
        }
        let mut trusted_pubkeys = Vec::with_capacity(pubkey_bytes.len() / 32);
        for chunk in pubkey_bytes.as_chunks::<32>().0 {
            trusted_pubkeys.push(*chunk);
        }

        let pkg_bytes = self
            .fs
            .read_file(&pkg_path)
            .map_err(|err| ExecFailure::with_detail(map_vfs_error(err), "package_not_found"))?;

        let mut pkg_fs = BrokerPkgFs(&mut self.fs);
        let receipt = self
            .pkg_manager
            .install_and_activate(&mut pkg_fs, &pkg_bytes, &trusted_pubkeys, tick)
            .map_err(map_pkg_error)?;

        self.versions.clear();

        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(receipt.name)),
            (String::from("version"), Value::Str(receipt.version)),
            (String::from("snapshot"), Value::Str(receipt.snapshot_name)),
            (
                String::from("files_installed"),
                Value::U64(receipt.files.len() as u64),
            ),
        ]);
        Ok((None, payload, pkg_path))
    }

    fn exec_pkg_rollback(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let snapshot = match req.arg("snapshot").or_else(|| req.arg("name")) {
            Some(Value::Str(s)) if !s.is_empty() => s.as_str(),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_snapshot",
                ));
            }
        };
        let mut pkg_fs = BrokerPkgFs(&mut self.fs);
        self.pkg_manager
            .rollback_package(&mut pkg_fs, snapshot)
            .map_err(map_pkg_error)?;
        self.versions.clear();
        self.idempotency.clear();
        self.index.clear();

        let payload = Value::Map(vec![
            (String::from("snapshot"), Value::Str(String::from(snapshot))),
            (String::from("rolled_back"), Value::Bool(true)),
        ]);
        Ok((None, payload, String::from(snapshot)))
    }

    fn exec_pkg_list(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let mut entries = match self.fs.readdir(RECEIPT_DIR) {
            Ok(list) => list,
            Err(VfsError::NotFound) => Vec::new(),
            Err(err) => {
                return Err(ExecFailure::with_detail(
                    map_vfs_error(err),
                    "receipt_dir_error",
                ));
            }
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));

        let mut packages = Vec::new();
        for entry in entries {
            if entry.kind != FileKind::File || !entry.name.ends_with(".meta") {
                continue;
            }
            let receipt_path = format!("{RECEIPT_DIR}/{}", entry.name);
            let Ok(bytes) = self.fs.read_file(&receipt_path) else {
                continue;
            };
            let Ok(receipt) = InstallReceipt::decode_meta(&bytes) else {
                continue;
            };
            let file_count = receipt.files.len() as u64;
            let file_vals: Vec<Value> = receipt.files.into_iter().map(Value::Str).collect();
            packages.push(Value::Map(vec![
                (String::from("name"), Value::Str(receipt.name)),
                (String::from("version"), Value::Str(receipt.version)),
                (String::from("snapshot"), Value::Str(receipt.snapshot_name)),
                (String::from("files"), Value::List(file_vals)),
                (String::from("files_installed"), Value::U64(file_count)),
            ]));
        }

        let payload = Value::Map(vec![(String::from("packages"), Value::List(packages))]);
        Ok((None, payload, String::from(RECEIPT_DIR)))
    }

    fn load_pkg_trusted_pubkeys(
        &mut self,
        req: &CallRequest,
    ) -> Result<Vec<[u8; 32]>, ExecFailure> {
        let pubkey_raw = optional_str_arg(req, "pubkey_path")?.unwrap_or(DEFAULT_PKG_PUBKEY_PATH);
        let pubkey_path = normalize_workspace_path(pubkey_raw)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;
        let pubkey_bytes = self.fs.read_file(&pubkey_path).map_err(|err| {
            ExecFailure::with_detail(map_vfs_error(err), "missing_trusted_pubkey")
        })?;
        if pubkey_bytes.is_empty() || !pubkey_bytes.len().is_multiple_of(32) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_trusted_pubkey",
            ));
        }
        Ok(pubkey_bytes.as_chunks::<32>().0.to_vec())
    }

    fn fetch_signed_repo_index(
        &mut self,
        host: &str,
        port: u16,
        path: &str,
        ip: Option<TargetIp>,
        trusted: &[[u8; 32]],
    ) -> Result<RepoIndex, ExecFailure> {
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let (resp, _) = perform_dual_stack_https(net, HttpMethod::Get, host, ip, port, path, &[])
            .map_err(ExecFailure::from_net)?;
        if !(200..300).contains(&resp.status) {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "repo_http_error",
            ));
        }
        RepoIndex::decode_and_verify(&resp.body, trusted).map_err(map_pkg_error)
    }

    fn exec_pkg_repo_list(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let port = require_port_arg(req, "port")?;
        let path = require_str_arg(req, "path")?;
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) => Some(
                parse_target_ip(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        let trusted = self.load_pkg_trusted_pubkeys(req)?;
        let index = self.fetch_signed_repo_index(host, port, path, ip, &trusted)?;
        let entries: Vec<Value> = index
            .entries
            .iter()
            .map(|e| {
                Value::Map(vec![
                    (String::from("name"), Value::Str(e.name.clone())),
                    (String::from("version"), Value::Str(e.version.clone())),
                    (String::from("path"), Value::Str(e.path.clone())),
                    (String::from("size"), Value::U64(e.size_bytes)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (String::from("channel"), Value::Str(index.channel)),
            (String::from("entries"), Value::List(entries)),
        ]);
        Ok((None, payload, format!("https://{host}:{port}{path}")))
    }

    fn exec_pkg_fetch(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let port = require_port_arg(req, "port")?;
        let index_path = require_str_arg(req, "index_path")?;
        let pkg_name = require_str_arg(req, "name")?;
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) => Some(
                parse_target_ip(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        let default_dest = format!("/packages/{pkg_name}.rpkg");
        let dest_raw = optional_str_arg(req, "dest")?.unwrap_or(&default_dest);
        let dest_path = normalize_workspace_path(dest_raw)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;

        let trusted = self.load_pkg_trusted_pubkeys(req)?;
        let index = self.fetch_signed_repo_index(host, port, index_path, ip, &trusted)?;
        let entry = index
            .find(pkg_name)
            .cloned()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::NotFound, "pkg_not_in_repo"))?;

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let (resp, _) =
            perform_dual_stack_https(net, HttpMethod::Get, host, ip, port, &entry.path, &[])
                .map_err(ExecFailure::from_net)?;
        if !(200..300).contains(&resp.status) {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "pkg_http_error",
            ));
        }
        entry.verify_bytes(&resp.body).map_err(map_pkg_error)?;
        let verified = Package::decode_and_verify(&resp.body, &trusted).map_err(map_pkg_error)?;
        if verified.name != entry.name || verified.version != entry.version {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "pkg_manifest_mismatch",
            ));
        }

        let mut pkg_fs = BrokerPkgFs(&mut self.fs);
        let _ = pkg_fs.mkdir("/packages");
        pkg_fs
            .write_file(&dest_path, &resp.body, false)
            .map_err(map_pkg_error)?;
        self.versions.clear();

        let payload = Value::Map(vec![
            (String::from("name"), Value::Str(verified.name)),
            (String::from("version"), Value::Str(verified.version)),
            (String::from("dest"), Value::Str(dest_path.clone())),
            (String::from("bytes"), Value::U64(resp.body.len() as u64)),
        ]);
        Ok((None, payload, dest_path))
    }

    fn format_slots_payload(slots: &SystemSlots) -> Value {
        Value::Map(vec![
            (
                String::from("active_slot"),
                Value::Str(String::from(slots.active_slot.as_str())),
            ),
            (
                String::from("active_version"),
                Value::Str(slots.active_version.clone()),
            ),
            (
                String::from("pending_slot"),
                Value::Str(
                    slots
                        .pending_slot
                        .map(|s| String::from(s.as_str()))
                        .unwrap_or_else(|| String::from("-")),
                ),
            ),
            (
                String::from("rollback_snapshot"),
                Value::Str(
                    slots
                        .rollback_snapshot
                        .clone()
                        .unwrap_or_else(|| String::from("-")),
                ),
            ),
            (
                String::from("health_confirmed"),
                Value::Bool(slots.health_confirmed),
            ),
            (String::from("upgrade_seq"), Value::U64(slots.upgrade_seq)),
        ])
    }

    fn load_system_slots(&mut self) -> Result<SystemSlots, ExecFailure> {
        match self.fs.read_file(SLOTS_META_PATH) {
            Ok(bytes) => SystemSlots::decode(&bytes).map_err(map_pkg_error),
            Err(VfsError::NotFound) => Ok(SystemSlots::default()),
            Err(err) => Err(ExecFailure::with_detail(
                map_vfs_error(err),
                "slots_read_failed",
            )),
        }
    }

    fn exec_pkg_slots(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let slots = self.load_system_slots()?;
        Ok((
            None,
            Self::format_slots_payload(&slots),
            String::from("service:pkg"),
        ))
    }

    fn exec_pkg_upgrade(
        &mut self,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let raw_pkg_path = require_str_arg(req, "path")?;
        let pkg_path = normalize_workspace_path(raw_pkg_path)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;
        let trusted = self.load_pkg_trusted_pubkeys(req)?;
        let pkg_bytes = self
            .fs
            .read_file(&pkg_path)
            .map_err(|err| ExecFailure::with_detail(map_vfs_error(err), "package_not_found"))?;

        let mut slots = self.load_system_slots()?;
        let mut pkg_fs = BrokerPkgFs(&mut self.fs);
        let _receipt = slots
            .stage_and_activate_upgrade(
                &mut pkg_fs,
                &mut self.pkg_manager,
                &pkg_bytes,
                &trusted,
                tick,
            )
            .map_err(map_pkg_error)?;
        self.versions.clear();
        Ok((None, Self::format_slots_payload(&slots), pkg_path))
    }

    fn exec_pkg_health_confirm(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let mut slots = self.load_system_slots()?;
        let mut pkg_fs = BrokerPkgFs(&mut self.fs);
        slots.confirm_health(&mut pkg_fs).map_err(map_pkg_error)?;
        self.versions.clear();
        Ok((
            None,
            Self::format_slots_payload(&slots),
            String::from("service:pkg"),
        ))
    }

    fn exec_pkg_slot_rollback(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let mut slots = self.load_system_slots()?;
        let rolled = {
            let mut pkg_fs = BrokerPkgFs(&mut self.fs);
            slots
                .rollback_slot(&mut pkg_fs, &self.pkg_manager)
                .map_err(map_pkg_error)?
        };
        let restored = self.load_system_slots()?;
        self.versions.clear();
        self.idempotency.clear();
        self.index.clear();
        let payload = Value::Map(vec![
            (String::from("rolled_snapshot"), Value::Str(rolled.clone())),
            (
                String::from("active_slot"),
                Value::Str(String::from(restored.active_slot.as_str())),
            ),
            (
                String::from("active_version"),
                Value::Str(restored.active_version.clone()),
            ),
            (
                String::from("health_confirmed"),
                Value::Bool(restored.health_confirmed),
            ),
        ]);
        Ok((None, payload, rolled))
    }

    fn exec_net_info(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let info = net.info().map_err(ExecFailure::from_net)?;
        let v6_info = net.ipv6_info().unwrap_or_default();
        let (v6_global, v6_gw) = (v6_info.global, v6_info.gateway);
        let mac_str = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            info.mac[0], info.mac[1], info.mac[2], info.mac[3], info.mac[4], info.mac[5]
        );
        let fmt_ip = |ip: [u8; 4]| format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
        let ipv6_ll =
            rustic_net::ipv6::format_ipv6(rustic_net::ipv6::link_local_from_mac(info.mac));
        let ipv6_global_str = v6_global
            .map(rustic_net::ipv6::format_ipv6)
            .unwrap_or_default();
        let ipv6_gw_str = v6_gw.map(rustic_net::ipv6::format_ipv6).unwrap_or_default();
        let payload = Value::Map(vec![
            (String::from("mac"), Value::Str(mac_str)),
            (String::from("ip"), Value::Str(fmt_ip(info.ip))),
            (String::from("netmask"), Value::Str(fmt_ip(info.netmask))),
            (String::from("gateway"), Value::Str(fmt_ip(info.gateway))),
            (String::from("dns"), Value::Str(fmt_ip(info.dns_server))),
            (String::from("ipv6"), Value::Str(ipv6_ll)),
            (String::from("ipv6_global"), Value::Str(ipv6_global_str)),
            (String::from("ipv6_gateway"), Value::Str(ipv6_gw_str)),
            (String::from("rules"), Value::U64(info.rules)),
            (String::from("anchors"), Value::U64(info.anchors)),
            (String::from("dhcp"), Value::Bool(info.dhcp_acquired)),
            (
                String::from("profile"),
                Value::Str(self.net_profile.clone()),
            ),
            (String::from("ntp_synced"), Value::Bool(self.ntp_synced)),
            (
                String::from("ntp_offset_secs"),
                Value::Str(format!("{}", self.ntp_offset_secs)),
            ),
            (
                String::from("ntp_unix_secs"),
                Value::U64(self.ntp_unix_secs),
            ),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    fn exec_net_load_trust(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let ca_raw = optional_str_arg(req, "ca_path")?.unwrap_or(DEFAULT_SSL_CA_PATH);
        let epoch_opt = optional_str_arg(req, "epoch_path")?;
        let ca_path = normalize_workspace_path(ca_raw)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;

        let ca_der = self
            .fs
            .read_file(&ca_path)
            .map_err(|err| ExecFailure::with_detail(map_vfs_error(err), "missing_ca_der"))?;

        // When `epoch_path == "rtc"`, pass `epoch = 0` so `net-srv` validates X.509
        // timestamps directly against the live hardware CMOS/RTC wall-clock (`WALL_NS`).
        // When `epoch_path` is omitted, read `/etc/ssl/epoch.txt` if present, or fall back
        // to live hardware CMOS/RTC (`0`) if no static epoch file exists.
        let epoch = match epoch_opt {
            Some("rtc") => 0u64,
            Some(explicit) => {
                let epoch_path = normalize_workspace_path(explicit)
                    .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;
                let epoch_bytes = self
                    .fs
                    .read_file(&epoch_path)
                    .map_err(|err| ExecFailure::with_detail(map_vfs_error(err), "missing_epoch"))?;
                let epoch_str = core::str::from_utf8(&epoch_bytes)
                    .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_epoch"))?
                    .trim();
                epoch_str
                    .parse::<u64>()
                    .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_epoch"))?
            }
            None => match self.fs.read_file(DEFAULT_SSL_EPOCH_PATH) {
                Ok(epoch_bytes) => {
                    let epoch_str = core::str::from_utf8(&epoch_bytes)
                        .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_epoch"))?
                        .trim();
                    epoch_str.parse::<u64>().map_err(|_| {
                        ExecFailure::with_detail(RBusError::Invalid, "invalid_epoch")
                    })?
                }
                Err(VfsError::NotFound) => 0u64,
                Err(err) => {
                    return Err(ExecFailure::with_detail(
                        map_vfs_error(err),
                        "missing_epoch",
                    ));
                }
            },
        };

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let (ca_bytes, installed_epoch) = net
            .set_trust(&ca_der, epoch)
            .map_err(ExecFailure::from_net)?;

        let payload = Value::Map(vec![
            (String::from("epoch"), Value::U64(installed_epoch)),
            (String::from("ca_bytes"), Value::U64(ca_bytes)),
            (String::from("rtc"), Value::Bool(epoch == 0)),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    fn find_approved_ticket(
        &self,
        subject: SubjectId,
        service: &str,
        action: &str,
        resource: &str,
        tick: u64,
    ) -> Option<usize> {
        self.approvals.iter().position(|rec| {
            rec.state == ApprovalState::Approved
                && rec.subject == subject
                && rec.service == service
                && rec.action == action
                && rec.resource == resource
                && tick < rec.expires_tick
        })
    }

    fn enqueue_pending_approval(
        &mut self,
        subject: SubjectId,
        service: &str,
        action: &str,
        resource: &str,
        tick: u64,
    ) -> u64 {
        if let Some(existing) = self.approvals.iter().find(|rec| {
            rec.state == ApprovalState::Pending
                && rec.subject == subject
                && rec.service == service
                && rec.action == action
                && rec.resource == resource
                && tick < rec.expires_tick
        }) {
            return existing.id;
        }
        if self.approvals.len() >= MAX_APPROVAL_ENTRIES {
            self.approvals.remove(0);
        }
        let id = self.next_approval_id;
        self.next_approval_id = self.next_approval_id.saturating_add(1);
        self.approvals.push(ApprovalRecord {
            id,
            subject,
            service: String::from(service),
            action: String::from(action),
            resource: String::from(resource),
            state: ApprovalState::Pending,
            created_tick: tick,
            expires_tick: tick.saturating_add(DEFAULT_APPROVAL_TTL_TICKS),
        });
        id
    }

    fn exec_approval_list(
        &self,
        caller: CallerContext,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::simple(RBusError::Denied, "admin_required"));
        }
        let entries = self
            .approvals
            .iter()
            .map(|rec| {
                let state_str = if rec.state == ApprovalState::Pending && tick >= rec.expires_tick {
                    "expired"
                } else {
                    rec.state.as_str()
                };
                Value::Map(vec![
                    (String::from("id"), Value::U64(rec.id)),
                    (String::from("pid"), Value::U64(rec.subject.pid)),
                    (String::from("service"), Value::Str(rec.service.clone())),
                    (String::from("action"), Value::Str(rec.action.clone())),
                    (String::from("resource"), Value::Str(rec.resource.clone())),
                    (String::from("state"), Value::Str(String::from(state_str))),
                    (String::from("created_tick"), Value::U64(rec.created_tick)),
                    (String::from("expires_tick"), Value::U64(rec.expires_tick)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("entries"), Value::List(entries))]);
        Ok((None, payload, String::from("service:approval")))
    }

    fn exec_approval_decide(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        approve: bool,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::simple(RBusError::Denied, "admin_required"));
        }
        let id = match req.arg("id") {
            Some(Value::U64(v)) if *v > 0 => *v,
            _ => return Err(ExecFailure::simple(RBusError::Invalid, "missing_id")),
        };
        let Some(rec) = self.approvals.iter_mut().find(|r| r.id == id) else {
            return Err(ExecFailure::simple(
                RBusError::NotFound,
                "approval_not_found",
            ));
        };
        if approve {
            if rec.state != ApprovalState::Pending {
                return Err(ExecFailure::simple(
                    RBusError::Invalid,
                    "approval_not_pending",
                ));
            }
            if tick >= rec.expires_tick {
                return Err(ExecFailure::simple(RBusError::Expired, "approval_expired"));
            }
            rec.state = ApprovalState::Approved;
        } else {
            if matches!(rec.state, ApprovalState::Consumed | ApprovalState::Denied) {
                return Err(ExecFailure::simple(
                    RBusError::Invalid,
                    "approval_already_final",
                ));
            }
            rec.state = ApprovalState::Denied;
        }
        let payload = Value::Map(vec![
            (String::from("id"), Value::U64(rec.id)),
            (String::from("pid"), Value::U64(rec.subject.pid)),
            (String::from("service"), Value::Str(rec.service.clone())),
            (String::from("action"), Value::Str(rec.action.clone())),
            (String::from("resource"), Value::Str(rec.resource.clone())),
            (
                String::from("state"),
                Value::Str(String::from(rec.state.as_str())),
            ),
        ]);
        let res = format!("approval:{id}");
        Ok((None, payload, res))
    }

    fn exec_net_allow_egress(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let host = optional_str_arg(req, "host")?.map(|h| {
            h.strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(h)
        });
        let proto_str = require_str_arg(req, "protocol")?;
        let protocol = parse_protocol(proto_str)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_protocol"))?;
        let port = require_port_arg(req, "port")?;
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) => Some(
                parse_ipv4_literal(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        if host.is_none() && ip.is_none() {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "missing_target",
            ));
        }

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let rules = net
            .allow_egress(host, protocol, port, ip)
            .map_err(ExecFailure::from_net)?;
        if self.net_profile == "offline" {
            self.net_profile = String::from("custom");
        }

        let payload = Value::Map(vec![
            (String::from("allowed"), Value::Bool(true)),
            (String::from("rules"), Value::U64(rules)),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    fn exec_net_clear_egress(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        net.clear_egress().map_err(ExecFailure::from_net)?;
        self.net_profile = String::from("offline");
        let payload = Value::Map(vec![(String::from("cleared"), Value::Bool(true))]);
        Ok((None, payload, String::from("service:net")))
    }

    fn exec_net_list_egress(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let listed = net.list_egress().map_err(ExecFailure::from_net)?;
        let count = listed.rules.len() as u64;
        let rules_val = Value::List(listed.rules.into_iter().map(Value::Str).collect());
        let payload = Value::Map(vec![
            (
                String::from("profile"),
                Value::Str(self.net_profile.clone()),
            ),
            (String::from("count"), Value::U64(count)),
            (String::from("rules"), rules_val),
            (
                String::from("dns_cache_entries"),
                Value::U64(listed.dns_cache_entries),
            ),
            (
                String::from("dns_cache_hits"),
                Value::U64(listed.dns_cache_hits),
            ),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    fn update_net_config_file(&mut self, updates: &[(&str, &str)]) {
        let _ = self.fs.mkdir("/etc");
        let _ = self.fs.mkdir("/etc/net");
        let existing = self
            .fs
            .read_file("/etc/net/config.cfg")
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        let mut entries: Vec<(String, String)> = Vec::new();
        for line in existing.lines().map(str::trim) {
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                if !key.is_empty() {
                    entries.push((String::from(key), String::from(v.trim())));
                }
            }
        }
        for &(k, v) in updates {
            if let Some(slot) = entries.iter_mut().find(|(ek, _)| ek == k) {
                slot.1 = String::from(v);
            } else {
                entries.push((String::from(k), String::from(v)));
            }
        }
        let mut out = String::new();
        for (k, v) in entries {
            out.push_str(&format!("{k}={v}\n"));
        }
        let _ = self
            .fs
            .write_file("/etc/net/config.cfg", out.as_bytes(), false);
    }

    fn exec_net_set_profile(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let profile = require_str_arg(req, "profile")?.trim();
        if !matches!(profile, "offline" | "strict" | "public_web") {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_net_profile",
            ));
        }
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let dns_ip = net
            .info()
            .map(|i| i.dns_server)
            .unwrap_or(DEFAULT_DNS_SERVER_IP);
        net.clear_egress().map_err(ExecFailure::from_net)?;
        let mut rule_count = 0u64;
        if matches!(profile, "strict" | "public_web") {
            if dns_ip != [0, 0, 0, 0] {
                rule_count = net
                    .allow_egress(None, Protocol::Udp, 53, Some(dns_ip))
                    .map_err(ExecFailure::from_net)?;
            }
            if dns_ip != DEFAULT_DNS_SERVER_IP {
                rule_count = net
                    .allow_egress(None, Protocol::Udp, 53, Some(DEFAULT_DNS_SERVER_IP))
                    .map_err(ExecFailure::from_net)?;
            }
        }
        if profile == "public_web" {
            let _ = net
                .allow_egress(Some("*"), Protocol::Https, 443, None)
                .map_err(ExecFailure::from_net)?;
            rule_count = net
                .allow_egress(Some("*"), Protocol::Udp, 123, None)
                .map_err(ExecFailure::from_net)?;
        }
        self.net_profile = String::from(profile);
        let persisted_profile = if profile == "public_web" {
            "public_dhcp"
        } else {
            profile
        };
        self.update_net_config_file(&[("profile", persisted_profile)]);
        let payload = Value::Map(vec![
            (String::from("profile"), Value::Str(String::from(profile))),
            (String::from("rules"), Value::U64(rule_count)),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    fn exec_net_set_static(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let ip_raw = require_str_arg(req, "ip")?.trim();
        let mask_raw = require_str_arg(req, "netmask")?.trim();
        let gw_raw = require_str_arg(req, "gateway")?.trim();
        let dns_raw = require_str_arg(req, "dns")?.trim();
        let ntp_opt = optional_str_arg(req, "ntp_server")?.map(str::trim);

        let ip = parse_ipv4_literal(ip_raw)
            .filter(|&a| a != [0, 0, 0, 0])
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?;
        let netmask = parse_ipv4_literal(mask_raw)
            .filter(|&a| a != [0, 0, 0, 0])
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_netmask"))?;
        let gateway = parse_ipv4_literal(gw_raw)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_gateway"))?;
        let dns = parse_ipv4_literal(dns_raw)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_dns"))?;
        if let Some(ntp_s) = ntp_opt
            && !ntp_s.is_empty()
            && parse_ipv4_literal(ntp_s).is_none()
        {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_ntp_server",
            ));
        }

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let info = net
            .set_static(ip, netmask, gateway, dns)
            .map_err(ExecFailure::from_net)?;
        if matches!(self.net_profile.as_str(), "strict" | "public_web") && dns != [0, 0, 0, 0] {
            let _ = net.allow_egress(None, Protocol::Udp, 53, Some(dns));
        }

        let fmt_ip = |a: [u8; 4]| format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]);
        let ip_s = fmt_ip(info.ip);
        let mask_s = fmt_ip(info.netmask);
        let gw_s = fmt_ip(info.gateway);
        let dns_s = fmt_ip(info.dns_server);
        let mut updates: Vec<(&str, &str)> = vec![
            ("mode", "static"),
            ("ip", ip_s.as_str()),
            ("netmask", mask_s.as_str()),
            ("gateway", gw_s.as_str()),
            ("dns", dns_s.as_str()),
        ];
        if let Some(ntp_s) = ntp_opt
            && !ntp_s.is_empty()
        {
            updates.push(("ntp_server", ntp_s));
        }
        self.update_net_config_file(&updates);

        let payload = Value::Map(vec![
            (String::from("mode"), Value::Str(String::from("static"))),
            (String::from("ip"), Value::Str(ip_s)),
            (String::from("netmask"), Value::Str(mask_s)),
            (String::from("gateway"), Value::Str(gw_s)),
            (String::from("dns"), Value::Str(dns_s)),
            (String::from("dhcp"), Value::Bool(info.dhcp_acquired)),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    fn exec_net_dhcp(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let info = net.dhcp_renew().map_err(ExecFailure::from_net)?;
        self.update_net_config_file(&[("mode", "dhcp")]);
        let fmt_ip = |a: [u8; 4]| format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]);
        let payload = Value::Map(vec![
            (String::from("mode"), Value::Str(String::from("dhcp"))),
            (String::from("ip"), Value::Str(fmt_ip(info.ip))),
            (String::from("netmask"), Value::Str(fmt_ip(info.netmask))),
            (String::from("gateway"), Value::Str(fmt_ip(info.gateway))),
            (String::from("dns"), Value::Str(fmt_ip(info.dns_server))),
            (String::from("dhcp"), Value::Bool(info.dhcp_acquired)),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    fn check_app_egress(
        &mut self,
        caller: CallerContext,
        proto: &str,
        host: &str,
        port: u16,
    ) -> Result<(), ExecFailure> {
        if caller.is_admin {
            return Ok(());
        }
        self.app_firewall
            .check_egress(caller.subject.pid, proto, host, port)
            .map_err(|detail| ExecFailure::with_detail(RBusError::Denied, detail))
    }

    fn exec_net_set_app_policy(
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
        let target = require_str_arg(req, "target")?.trim();
        let policy = require_str_arg(req, "policy")?.trim();
        let role_arg = optional_str_arg(req, "role")?.map(str::trim);
        let host_arg = optional_str_arg(req, "host")?.map(str::trim);
        let port_arg = match req.arg("port") {
            None | Some(Value::Null) => 0u16,
            Some(Value::U64(p)) => u16::try_from(*p)
                .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_port"))?,
            _ => return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port")),
        };

        let result = match policy {
            "clear" => self.app_firewall.clear_target(target),
            "bind_role" => {
                let pid = target
                    .parse::<u64>()
                    .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_pid"))?;
                let role = role_arg
                    .filter(|r| !r.is_empty())
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_role"))?;
                self.app_firewall.bind_pid_role(pid, role)
            }
            "deny" | "allow_web" | "allow_host" => {
                let mode = match policy {
                    "deny" => AppEgressMode::Deny,
                    "allow_web" => AppEgressMode::AllowWeb,
                    "allow_host" => {
                        let host = host_arg.filter(|h| !h.is_empty()).ok_or_else(|| {
                            ExecFailure::with_detail(RBusError::Invalid, "missing_host")
                        })?;
                        AppEgressMode::AllowHost {
                            host: String::from(host),
                            port: port_arg,
                        }
                    }
                    _ => unreachable!(),
                };
                if let Ok(pid) = target.parse::<u64>() {
                    if let Some(r) = role_arg.filter(|s| !s.is_empty()) {
                        let _ = self.app_firewall.bind_pid_role(pid, r);
                    }
                    self.app_firewall.set_pid_policy(pid, mode)
                } else {
                    self.app_firewall.set_role_policy(target, mode)
                }
            }
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_app_policy",
                ));
            }
        };
        result.map_err(|detail| ExecFailure::with_detail(RBusError::Invalid, detail))?;

        let payload = Value::Map(vec![
            (String::from("ok"), Value::Bool(true)),
            (String::from("target"), Value::Str(String::from(target))),
            (String::from("policy"), Value::Str(String::from(policy))),
        ]);
        Ok((None, payload, format!("app_policy:{target}")))
    }

    fn exec_net_list_app_policies(&self) -> Result<ExecSuccess, ExecFailure> {
        let items: Vec<Value> = self
            .app_firewall
            .snapshot()
            .into_iter()
            .map(|row| {
                Value::Map(vec![
                    (String::from("target"), Value::Str(row.target)),
                    (String::from("kind"), Value::Str(String::from(row.kind))),
                    (String::from("role"), Value::Str(row.role)),
                    (String::from("policy"), Value::Str(String::from(row.policy))),
                    (String::from("host"), Value::Str(row.host)),
                    (String::from("port"), Value::U64(u64::from(row.port))),
                    (String::from("allowed"), Value::U64(row.allowed)),
                    (String::from("blocked"), Value::U64(row.blocked)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (String::from("count"), Value::U64(items.len() as u64)),
            (
                String::from("total_allowed"),
                Value::U64(self.app_firewall.total_allowed()),
            ),
            (
                String::from("total_blocked"),
                Value::U64(self.app_firewall.total_blocked()),
            ),
            (String::from("policies"), Value::List(items)),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    fn exec_net_dns(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let server_port = match req.arg("server_port") {
            None | Some(Value::Null) => 53u16,
            Some(Value::U64(p)) => u16::try_from(*p)
                .ok()
                .filter(|&v| v != 0)
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_port"))?,
            _ => {
                return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port"));
            }
        };
        let explicit_ip = match optional_str_arg(req, "server_ip")? {
            Some(raw) => Some(
                parse_ipv4_literal(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        self.check_app_egress(caller, "dns", host, server_port)?;

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let server_ip = match explicit_ip {
            Some(ip) => ip,
            None if server_port != 53 => DEFAULT_DNS_SERVER_IP,
            None => net
                .info()
                .ok()
                .map(|i| i.dns_server)
                .filter(|&ip| ip != [0, 0, 0, 0])
                .unwrap_or(DEFAULT_DNS_SERVER_IP),
        };
        let ip = net
            .dns_resolve(host, server_ip, server_port)
            .map_err(ExecFailure::from_net)?;
        let ip_str = format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
        let payload = Value::Map(vec![
            (String::from("host"), Value::Str(String::from(host))),
            (String::from("ip"), Value::Str(ip_str)),
        ]);
        Ok((None, payload, String::from(host)))
    }

    fn exec_net_dns_aaaa(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let server_port = match req.arg("server_port") {
            None | Some(Value::Null) => 53u16,
            Some(Value::U64(p)) => u16::try_from(*p)
                .ok()
                .filter(|&v| v != 0)
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_port"))?,
            _ => {
                return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port"));
            }
        };
        let explicit_ip = match optional_str_arg(req, "server_ip")? {
            Some(raw) => Some(
                parse_ipv4_literal(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        self.check_app_egress(caller, "dns", host, server_port)?;
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let server_ip = match explicit_ip {
            Some(ip) => ip,
            None if server_port != 53 => DEFAULT_DNS_SERVER_IP,
            None => net
                .info()
                .ok()
                .map(|i| i.dns_server)
                .filter(|&ip| ip != [0, 0, 0, 0])
                .unwrap_or(DEFAULT_DNS_SERVER_IP),
        };
        let ip6 = net
            .dns_aaaa(host, server_ip, server_port)
            .map_err(ExecFailure::from_net)?;
        let ipv6_str = rustic_net::ipv6::format_ipv6(ip6);
        let payload = Value::Map(vec![
            (String::from("host"), Value::Str(String::from(host))),
            (String::from("ipv6"), Value::Str(ipv6_str)),
        ]);
        Ok((None, payload, String::from(host)))
    }

    fn exec_net_ws_send(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let port = require_port_arg(req, "port")?;
        let path = require_str_arg(req, "path")?;
        let message = require_str_arg(req, "message")?;
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) => Some(
                parse_ipv4_literal(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        self.check_app_egress(caller, "https", host, port)?;
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let res = net
            .ws_exchange(host, ip, port, path, message.as_bytes())
            .map_err(ExecFailure::from_net)?;
        let reply_val = match String::from_utf8(res.payload) {
            Ok(text) => Value::Str(text),
            Err(err) => Value::Bytes(err.into_bytes()),
        };
        let payload = Value::Map(vec![
            (String::from("opcode"), Value::U64(u64::from(res.opcode))),
            (String::from("message"), reply_val),
        ]);
        Ok((None, payload, format!("wss://{host}:{port}{path}")))
    }

    fn exec_net_ping6(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let ip_raw = require_str_arg(req, "ip")?;
        let dst_ip = rustic_net::parse_ipv6_literal(ip_raw)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ipv6"))?;
        self.check_app_egress(caller, "icmp6", ip_raw, 0)?;
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let (rtt_ticks, bytes) = net.ping6(dst_ip).map_err(ExecFailure::from_net)?;
        let canonical = rustic_net::format_ipv6(dst_ip);
        let payload = Value::Map(vec![
            (String::from("ip"), Value::Str(canonical.clone())),
            (String::from("rtt_ticks"), Value::U64(rtt_ticks)),
            (String::from("bytes"), Value::U64(bytes)),
        ]);
        Ok((None, payload, canonical))
    }

    fn exec_net_https6(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let port = require_port_arg(req, "port")?;
        let path = require_str_arg(req, "path")?;
        let ip6_raw = require_str_arg(req, "ip6")?;
        let ip6 = rustic_net::parse_ipv6_literal(ip6_raw)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ipv6"))?;
        let method = match optional_str_arg(req, "method")? {
            None | Some("GET") | Some("get") => HttpMethod::Get,
            Some("POST") | Some("post") => HttpMethod::Post,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_method",
                ));
            }
        };
        let body = optional_str_arg(req, "body")?.unwrap_or("");
        self.check_app_egress(caller, "https", host, port)?;
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let res = net
            .https_v6_request(method, host, ip6, port, path, body.as_bytes())
            .map_err(ExecFailure::from_net)?;
        let body_val = match String::from_utf8(res.body) {
            Ok(text) => Value::Str(text),
            Err(err) => Value::Bytes(err.into_bytes()),
        };
        let payload = Value::Map(vec![
            (String::from("status"), Value::U64(u64::from(res.status))),
            (String::from("body"), body_val),
        ]);
        Ok((None, payload, format!("https://[{ip6_raw}]:{port}{path}")))
    }

    fn exec_net_https(
        &mut self,
        caller: CallerContext,
        method: HttpMethod,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let port = require_port_arg(req, "port")?;
        let path = require_str_arg(req, "path")?;
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) => Some(
                parse_target_ip(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        let body: &[u8] = match method {
            HttpMethod::Get => b"",
            HttpMethod::Post => match req.arg("body") {
                Some(Value::Str(s)) => s.as_bytes(),
                Some(Value::Bytes(b)) => b.as_slice(),
                _ => {
                    return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_body"));
                }
            },
        };
        self.check_app_egress(caller, "https", host, port)?;

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let (resp, transport) = perform_dual_stack_https(net, method, host, ip, port, path, body)
            .map_err(ExecFailure::from_net)?;

        let body_val = match String::from_utf8(resp.body) {
            Ok(text) => Value::Str(text),
            Err(err) => Value::Bytes(err.into_bytes()),
        };
        let payload = Value::Map(vec![
            (String::from("status"), Value::U64(u64::from(resp.status))),
            (String::from("body"), body_val),
            (
                String::from("transport"),
                Value::Str(String::from(transport)),
            ),
        ]);
        let display_host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            String::from(host)
        };
        Ok((
            None,
            payload,
            format!("https://{display_host}:{port}{path}"),
        ))
    }

    fn configured_ntp_server(&mut self) -> Option<[u8; 4]> {
        let raw = self.fs.read_file("/etc/net/config.cfg").ok()?;
        let text = core::str::from_utf8(&raw).ok()?;
        for line in text.lines().map(str::trim) {
            if let Some(val) = line.strip_prefix("ntp_server=")
                && let Some(ip) = parse_ipv4_literal(val.trim())
                && ip != [0, 0, 0, 0]
            {
                return Some(ip);
            }
        }
        None
    }

    fn exec_net_ntp(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let configured_ntp = self.configured_ntp_server();
        let explicit_ip = match optional_str_arg(req, "server_ip")? {
            Some(raw) if !raw.trim().is_empty() => Some(
                parse_ipv4_literal(raw.trim())
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            _ => None,
        };
        let server_port = match req.arg("server_port") {
            None | Some(Value::Null) => rustic_net::NTP_PORT,
            Some(Value::U64(p)) => u16::try_from(*p)
                .ok()
                .filter(|&v| v != 0)
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_port"))?,
            _ => {
                return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port"));
            }
        };

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let server_ip = explicit_ip
            .or(configured_ntp)
            .or_else(|| {
                net.info()
                    .ok()
                    .map(|i| i.gateway)
                    .filter(|&g| g != [0, 0, 0, 0])
            })
            .unwrap_or(DEFAULT_DNS_SERVER_IP);
        let sample = net
            .ntp_query(server_ip, server_port)
            .map_err(ExecFailure::from_net)?;

        let rtc_secs = current_rtc_unix_secs();
        let offset_secs = if rtc_secs > 0 {
            (sample.unix_secs as i64).saturating_sub(rtc_secs as i64)
        } else {
            0
        };
        self.ntp_synced = true;
        self.ntp_offset_secs = offset_secs;
        self.ntp_unix_secs = sample.unix_secs;

        let server_str = format!(
            "{}.{}.{}.{}",
            server_ip[0], server_ip[1], server_ip[2], server_ip[3]
        );
        let payload = Value::Map(vec![
            (String::from("unix_secs"), Value::U64(sample.unix_secs)),
            (
                String::from("unix_nanos"),
                Value::U64(u64::from(sample.unix_nanos)),
            ),
            (
                String::from("stratum"),
                Value::U64(u64::from(sample.stratum)),
            ),
            (
                String::from("ntp_offset_secs"),
                Value::Str(format!("{offset_secs}")),
            ),
            (String::from("synced"), Value::Bool(true)),
        ]);
        Ok((None, payload, format!("ntp://{server_str}:{server_port}")))
    }

    fn exec_ui_info(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let info = ui.info().map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("width"), Value::U64(u64::from(info.width))),
            (String::from("height"), Value::U64(u64::from(info.height))),
            (String::from("bpp"), Value::U64(u64::from(info.bpp))),
            (String::from("gop"), Value::Bool(info.gop)),
            (String::from("gpu_accel"), Value::Bool(info.gpu_accel)),
            (
                String::from("backend"),
                Value::Str(String::from(if info.gpu_accel {
                    "virtio-gpu"
                } else if info.gop {
                    "gop"
                } else {
                    "headless"
                })),
            ),
            (String::from("windows"), Value::U64(info.windows)),
            (String::from("blits"), Value::U64(info.blits)),
        ]);
        Ok((None, payload, String::from("service:ui")))
    }

    fn exec_ui_cursor(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let cursor = ui.cursor().map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("x"), Value::U64(cursor.x.max(0) as u64)),
            (String::from("y"), Value::U64(cursor.y.max(0) as u64)),
            (String::from("left_down"), Value::Bool(cursor.left_down)),
            (String::from("visible"), Value::Bool(cursor.visible)),
            (
                String::from("input_devices"),
                Value::U64(cursor.input_devices),
            ),
            (
                String::from("events_received"),
                Value::U64(cursor.events_received),
            ),
        ]);
        Ok((None, payload, String::from("service:ui")))
    }

    fn exec_ui_resize(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let w = require_u32_arg(req, "w")?;
        let h = require_u32_arg(req, "h")?;
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let (actual_w, actual_h) = ui
            .resize_window(window_id, w, h)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("w"), Value::U64(u64::from(actual_w))),
            (String::from("h"), Value::U64(u64::from(actual_h))),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    fn exec_ui_poll_launch(&mut self, caller: CallerContext) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let app = ui.poll_launch().map_err(ExecFailure::from_ui)?;
        let (has_launch, app_name) = match app {
            Some(name) => (true, name),
            None => (false, String::new()),
        };
        let payload = Value::Map(vec![
            (String::from("has_launch"), Value::Bool(has_launch)),
            (String::from("app"), Value::Str(app_name)),
        ]);
        Ok((None, payload, String::from("service:ui")))
    }

    fn exec_ui_clipboard_set(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let text = match req.arg("text") {
            Some(Value::Str(s)) => s.as_str(),
            _ => {
                return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_text"));
            }
        };
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let bytes = ui.clipboard_set(text).map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![(String::from("bytes"), Value::U64(bytes))]);
        Ok((None, payload, String::from("service:ui")))
    }

    fn exec_ui_clipboard_get(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let text = ui.clipboard_get().map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![(String::from("text"), Value::Str(text))]);
        Ok((None, payload, String::from("service:ui")))
    }

    fn exec_ui_windows(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let windows = ui.list_windows().map_err(ExecFailure::from_ui)?;
        let items = windows
            .into_iter()
            .map(|w| {
                Value::Map(vec![
                    (String::from("id"), Value::U64(u64::from(w.id))),
                    (String::from("owner_pid"), Value::U64(w.owner_pid)),
                    (String::from("title"), Value::Str(w.title)),
                    (String::from("x"), Value::U64(w.x.max(0) as u64)),
                    (String::from("y"), Value::U64(w.y.max(0) as u64)),
                    (String::from("w"), Value::U64(u64::from(w.w))),
                    (String::from("h"), Value::U64(u64::from(w.h))),
                    (String::from("active"), Value::Bool(w.active)),
                    (String::from("visible"), Value::Bool(w.visible)),
                ])
            })
            .collect();
        let payload = Value::Map(vec![(String::from("windows"), Value::List(items))]);
        Ok((None, payload, String::from("service:ui")))
    }

    fn exec_ui_open(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let title = match req.arg("title") {
            Some(Value::Str(s)) => s.as_str(),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_title",
                ));
            }
        };
        let x = require_i32_arg(req, "x")?;
        let y = require_i32_arg(req, "y")?;
        let w = require_u32_arg(req, "w")?;
        let h = require_u32_arg(req, "h")?;

        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let window_id = ui
            .open_window(caller.subject.pid, title, x, y, w, h)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![(
            String::from("window_id"),
            Value::U64(u64::from(window_id)),
        )]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    fn exec_ui_activate(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        ui.activate_window(window_id)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![(String::from("activated"), Value::Bool(true))]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    fn exec_ui_close(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        ui.close_window(window_id, caller.subject.pid, caller.is_admin)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![(String::from("closed"), Value::Bool(true))]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    fn exec_ui_set_scene(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let raw_nodes = match req.arg("nodes") {
            Some(Value::List(list)) => list.as_slice(),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_nodes",
                ));
            }
        };
        let mut nodes = Vec::with_capacity(raw_nodes.len());
        for item in raw_nodes {
            nodes.push(parse_ui_node(item)?);
        }

        let raw_cmds = match req.arg("cmds") {
            None | Some(Value::Null) => &[][..],
            Some(Value::List(list)) => list.as_slice(),
            _ => return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_cmds")),
        };
        let mut cmds = Vec::with_capacity(raw_cmds.len());
        for item in raw_cmds {
            cmds.push(parse_ui_cmd(item)?);
        }

        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let res = ui
            .set_scene(
                window_id,
                caller.subject.pid,
                caller.is_admin,
                &nodes,
                &cmds,
            )
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("ok"), Value::Bool(true)),
            (
                String::from("replaced_chars"),
                Value::U64(res.replaced_chars),
            ),
            (String::from("blits"), Value::U64(res.blits)),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    fn exec_ui_present_surface(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let width = require_u32_arg(req, "width")?;
        let height = require_u32_arg(req, "height")?;
        let stride = match req.arg("stride") {
            None | Some(Value::Null) => width,
            Some(Value::U64(v)) => u32::try_from(*v)
                .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_stride"))?,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_stride",
                ));
            }
        };
        let scale = match req.arg("scale") {
            None | Some(Value::Null) => 1u32,
            Some(Value::U64(v)) if (1..=4).contains(v) => *v as u32,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_scale",
                ));
            }
        };
        let argb = match req.arg("argb") {
            Some(Value::Bytes(bytes)) if !bytes.is_empty() => bytes.as_slice(),
            _ => {
                return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_argb"));
            }
        };
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let blits = ui
            .present_surface(
                window_id,
                caller.subject.pid,
                caller.is_admin,
                width,
                height,
                stride,
                scale,
                argb,
            )
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("ok"), Value::Bool(true)),
            (String::from("width"), Value::U64(u64::from(width))),
            (String::from("height"), Value::U64(u64::from(height))),
            (String::from("blits"), Value::U64(blits)),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    fn exec_ui_keymap(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let layout = match optional_str_arg(req, "layout")? {
            None => None,
            Some("us") => Some("us"),
            Some("es") => Some("es"),
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_keymap",
                ));
            }
        };
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let active = ui.keymap(layout).map_err(ExecFailure::from_ui)?;
        self.keymap = active.clone();
        if layout.is_some() {
            self.persist_settings_kv("keymap", &active);
        }
        let payload = Value::Map(vec![(String::from("keymap"), Value::Str(active))]);
        Ok((None, payload, String::from("service:ui")))
    }

    fn exec_audio_info(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let audio = self
            .audio
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "audio_unavailable"))?;
        let info = audio.info().map_err(ExecFailure::from_audio)?;
        self.audio_volume = u64::from(info.volume_pct);
        let payload = Value::Map(vec![
            (String::from("streams"), Value::U64(u64::from(info.streams))),
            (
                String::from("output_stream"),
                Value::U64(u64::from(info.output_stream_id)),
            ),
            (
                String::from("volume"),
                Value::U64(u64::from(info.volume_pct)),
            ),
            (
                String::from("sample_rate"),
                Value::U64(u64::from(info.sample_rate)),
            ),
            (
                String::from("channels"),
                Value::U64(u64::from(info.channels)),
            ),
            (String::from("tones"), Value::U64(info.tones_played)),
            (String::from("frames"), Value::U64(info.frames_sent)),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }

    fn exec_audio_volume(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let audio = self
            .audio
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "audio_unavailable"))?;
        let volume = match req.arg("level") {
            None | Some(Value::Null) => audio.info().map_err(ExecFailure::from_audio)?.volume_pct,
            Some(Value::U64(v)) if *v <= 100 => audio
                .set_volume(*v as u8)
                .map_err(ExecFailure::from_audio)?,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_volume",
                ));
            }
        };
        self.audio_volume = u64::from(volume);
        let payload = Value::Map(vec![(
            String::from("volume"),
            Value::U64(u64::from(volume)),
        )]);
        Ok((None, payload, String::from("service:audio")))
    }

    fn exec_audio_tone(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let freq_hz = match req.arg("freq_hz") {
            None | Some(Value::Null) => 440u32,
            Some(Value::U64(v)) if (60..=8000).contains(v) => *v as u32,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_freq_hz",
                ));
            }
        };
        let duration_ms = match req.arg("duration_ms") {
            None | Some(Value::Null) => 120u32,
            Some(Value::U64(v)) if (10..=2000).contains(v) => *v as u32,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_duration_ms",
                ));
            }
        };
        let audio = self
            .audio
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "audio_unavailable"))?;
        let (frames, tones) = audio
            .play_tone(freq_hz, duration_ms)
            .map_err(ExecFailure::from_audio)?;
        let payload = Value::Map(vec![
            (String::from("freq_hz"), Value::U64(u64::from(freq_hz))),
            (
                String::from("duration_ms"),
                Value::U64(u64::from(duration_ms)),
            ),
            (String::from("frames"), Value::U64(frames)),
            (String::from("tones"), Value::U64(tones)),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }

    fn read_authorized_wav_bytes(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<(String, Vec<u8>), ExecFailure> {
        let raw_path = require_str_arg(req, "path")?;
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        if !caller.is_admin {
            self.authority
                .authorize(
                    caller.subject,
                    &ResourceScope::Workspace(norm.clone()),
                    ActionMask::READ,
                    tick,
                    false,
                )
                .map_err(|_| ExecFailure::with_detail(RBusError::Denied, "vfs_read_denied"))?;
        }
        let bytes = self
            .fs
            .read_file(&norm)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        Ok((norm, bytes))
    }

    fn exec_audio_wav_info(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let (norm, bytes) = self.read_authorized_wav_bytes(caller, req, tick)?;
        let wav = crate::wav::parse_wav(&bytes)
            .map_err(|e| ExecFailure::with_detail(RBusError::Invalid, e.as_str()))?;
        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm)),
            (
                String::from("sample_rate"),
                Value::U64(u64::from(wav.sample_rate)),
            ),
            (
                String::from("channels"),
                Value::U64(u64::from(wav.channels)),
            ),
            (
                String::from("bits_per_sample"),
                Value::U64(u64::from(wav.bits_per_sample)),
            ),
            (
                String::from("source_frames"),
                Value::U64(wav.source_frames as u64),
            ),
            (String::from("duration_ms"), Value::U64(wav.duration_ms)),
            (String::from("bytes"), Value::U64(bytes.len() as u64)),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }

    fn exec_audio_play_wav(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if self.audio.is_none() {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "audio_unavailable",
            ));
        }
        let (norm, bytes) = self.read_authorized_wav_bytes(caller, req, tick)?;
        let wav = crate::wav::parse_wav(&bytes)
            .map_err(|e| ExecFailure::with_detail(RBusError::Invalid, e.as_str()))?;
        let total_out_frames = crate::wav::output_frame_count(&wav);
        let sample_rate = wav.sample_rate;
        let channels = wav.channels;
        let bits_per_sample = wav.bits_per_sample;
        let duration_ms = wav.duration_ms;

        let audio = self
            .audio
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "audio_unavailable"))?;

        let mut chunk_buf = vec![0u8; crate::audio_client::PCM_VMO_BYTES];
        let mut out_cursor = 0usize;
        let mut frames_sent = 0u64;
        let mut tones = 0u64;
        while out_cursor < total_out_frames {
            let (written_frames, written_bytes) = crate::wav::resample_chunk_to_48k_s16_stereo(
                &wav,
                out_cursor,
                total_out_frames,
                &mut chunk_buf,
            );
            if written_frames == 0 || written_bytes == 0 {
                break;
            }
            let (sent, t) = audio
                .play_pcm(&chunk_buf[..written_bytes])
                .map_err(ExecFailure::from_audio)?;
            frames_sent = frames_sent.saturating_add(sent);
            tones = t;
            out_cursor += written_frames;
        }

        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(norm)),
            (
                String::from("sample_rate"),
                Value::U64(u64::from(sample_rate)),
            ),
            (String::from("channels"), Value::U64(u64::from(channels))),
            (
                String::from("bits_per_sample"),
                Value::U64(u64::from(bits_per_sample)),
            ),
            (String::from("duration_ms"), Value::U64(duration_ms)),
            (String::from("frames"), Value::U64(frames_sent)),
            (String::from("tones"), Value::U64(tones)),
        ]);
        Ok((None, payload, String::from("service:audio")))
    }

    fn exec_vfs_vault_unlock(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let passphrase = require_str_arg(req, "passphrase")?;
        let (created, blocks) = self
            .fs
            .vault_unlock(passphrase)
            .map_err(ExecFailure::from_vfs)?;
        let payload = Value::Map(vec![
            (String::from("unlocked"), Value::Bool(true)),
            (String::from("created"), Value::Bool(created)),
            (String::from("blocks"), Value::U64(blocks)),
            (String::from("mount"), Value::Str(String::from("/vault"))),
        ]);
        Ok((None, payload, String::from("/vault")))
    }

    fn exec_vfs_vault_lock(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let bytes = self.fs.vault_lock().map_err(ExecFailure::from_vfs)?;
        let payload = Value::Map(vec![
            (String::from("unlocked"), Value::Bool(false)),
            (String::from("persisted_bytes"), Value::U64(bytes)),
            (String::from("mount"), Value::Str(String::from("/vault"))),
        ]);
        Ok((None, payload, String::from("/vault")))
    }

    fn exec_vfs_vault_status(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let (unlocked, exists, blocks) = self.fs.vault_status().map_err(ExecFailure::from_vfs)?;
        let payload = Value::Map(vec![
            (String::from("unlocked"), Value::Bool(unlocked)),
            (String::from("exists"), Value::Bool(exists)),
            (String::from("blocks"), Value::U64(blocks)),
            (String::from("mount"), Value::Str(String::from("/vault"))),
        ]);
        Ok((None, payload, String::from("/vault")))
    }

    fn exec_ui_tree(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let nodes = ui.get_tree(window_id).map_err(ExecFailure::from_ui)?;
        let items = nodes
            .into_iter()
            .map(|n| {
                Value::Map(vec![
                    (String::from("id"), Value::U64(u64::from(n.id))),
                    (String::from("role"), Value::Str(n.role)),
                    (String::from("name"), Value::Str(n.name)),
                    (String::from("text"), Value::Str(n.text)),
                    (String::from("value"), Value::Str(n.value)),
                    (String::from("href"), Value::Str(n.href)),
                    (String::from("focused"), Value::Bool(n.focused)),
                    (String::from("x"), Value::U64(n.x.max(0) as u64)),
                    (String::from("y"), Value::U64(n.y.max(0) as u64)),
                    (String::from("w"), Value::U64(u64::from(n.w))),
                    (String::from("h"), Value::U64(u64::from(n.h))),
                    (
                        String::from("actions"),
                        Value::List(n.actions.into_iter().map(Value::Str).collect()),
                    ),
                    (
                        String::from("children"),
                        Value::List(
                            n.children
                                .into_iter()
                                .map(|c| Value::U64(u64::from(c)))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (String::from("window_id"), Value::U64(u64::from(window_id))),
            (String::from("nodes"), Value::List(items)),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    fn exec_ui_action(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let node_id = require_u32_arg(req, "node_id")?;
        let action = require_str_arg(req, "action")?;
        let arg = match req.arg("arg") {
            None | Some(Value::Null) => "",
            Some(Value::Str(s)) => s.as_str(),
            _ => return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_arg")),
        };

        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let queued = ui
            .dispatch_action(window_id, node_id, action, arg)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("ok"), Value::Bool(true)),
            (String::from("queued"), Value::U64(queued)),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    fn exec_ui_poll_event(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let ev = ui
            .poll_event(window_id, caller.subject.pid, caller.is_admin)
            .map_err(ExecFailure::from_ui)?;
        let payload = Value::Map(vec![
            (String::from("has_event"), Value::Bool(ev.has_event)),
            (String::from("node_id"), Value::U64(u64::from(ev.node_id))),
            (String::from("action"), Value::Str(ev.action)),
            (String::from("arg"), Value::Str(ev.arg)),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    fn exec_ui_capture(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let auth_x = require_i32_arg(req, "auth_x")?;
        let auth_y = require_i32_arg(req, "auth_y")?;
        let auth_w = require_u32_arg(req, "auth_w")?;
        let auth_h = require_u32_arg(req, "auth_h")?;
        let x = require_i32_arg(req, "x")?;
        let y = require_i32_arg(req, "y")?;
        let w = require_u32_arg(req, "w")?;
        let h = require_u32_arg(req, "h")?;

        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let cap = ui
            .capture(window_id, auth_x, auth_y, auth_w, auth_h, x, y, w, h)
            .map_err(|err| {
                if err.rbus_error == RBusError::Denied
                    && matches!(err.detail, "capture_unauthorized" | "capture_out_of_bounds")
                {
                    ExecFailure {
                        error: RBusError::Denied,
                        detail: err.detail,
                        new_version: None,
                        payload: Value::Str(String::from(err.detail)),
                    }
                } else {
                    ExecFailure::from_ui(err)
                }
            })?;
        let payload = Value::Map(vec![
            (String::from("width"), Value::U64(u64::from(cap.width))),
            (String::from("height"), Value::U64(u64::from(cap.height))),
            (String::from("hash"), Value::U64(cap.hash)),
            (
                String::from("non_bg_pixels"),
                Value::U64(u64::from(cap.non_bg_pixels)),
            ),
            (
                String::from("distinct_colors"),
                Value::U64(u64::from(cap.distinct_colors)),
            ),
        ]);
        Ok((None, payload, format!("ui:window:{window_id}")))
    }

    fn lookup_idempotency(&self, subject: SubjectId, key: u64) -> Option<CallResponse> {
        self.idempotency
            .iter()
            .rev()
            .find(|entry| entry.subject == subject && entry.key == key)
            .map(|entry| entry.response.clone())
    }

    fn store_idempotency(&mut self, subject: SubjectId, key: u64, response: CallResponse) {
        if let Some(existing) = self
            .idempotency
            .iter_mut()
            .find(|entry| entry.subject == subject && entry.key == key)
        {
            existing.response = response;
            return;
        }
        if self.idempotency.len() >= MAX_IDEMPOTENCY_ENTRIES {
            self.idempotency.remove(0);
        }
        self.idempotency.push(IdempotencyEntry {
            subject,
            key,
            response,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &mut self,
        tick: u64,
        subject: SubjectId,
        grant_id: Option<GrantId>,
        service: &str,
        action: &str,
        resource: &str,
        outcome: AuditOutcome,
        detail: &str,
    ) -> u64 {
        let seq = self.audit.record(
            tick, subject, grant_id, service, action, resource, outcome, detail,
        );
        if let Some(entry) = self.audit.entries().last() {
            let mut line = entry.to_json_line();
            line.push('\n');
            self.persist_audit_line(line.as_bytes());
        }
        seq
    }

    fn persist_audit_line(&mut self, line: &[u8]) {
        if !self.audit_dir_ready {
            self.audit_dir_ready = matches!(
                self.fs.mkdir(AUDIT_LOG_DIR),
                Ok(_) | Err(VfsError::AlreadyExists)
            );
        }
        if self.fs.write_file(AUDIT_LOG_PATH, line, true).is_err()
            && matches!(
                self.fs.mkdir(AUDIT_LOG_DIR),
                Ok(_) | Err(VfsError::AlreadyExists)
            )
        {
            self.audit_dir_ready = true;
            let _ = self.fs.write_file(AUDIT_LOG_PATH, line, true);
        }
    }
}

pub(crate) type ExecSuccess = (Option<u64>, Value, String);

pub(crate) struct ExecFailure {
    pub(crate) error: RBusError,
    pub(crate) detail: &'static str,
    pub(crate) new_version: Option<u64>,
    pub(crate) payload: Value,
}

impl ExecFailure {
    pub(crate) fn simple(error: RBusError, detail: &'static str) -> Self {
        Self {
            error,
            detail,
            new_version: None,
            payload: Value::Null,
        }
    }

    pub(crate) fn with_detail(error: RBusError, detail: &'static str) -> Self {
        Self {
            error,
            detail,
            new_version: None,
            payload: Value::Map(vec![(
                String::from("error"),
                Value::Str(String::from(detail)),
            )]),
        }
    }

    fn from_net(err: NetCallError) -> Self {
        Self::with_detail(err.rbus_error, err.detail)
    }

    pub(crate) fn from_ui(err: UiCallError) -> Self {
        Self::with_detail(err.rbus_error, err.detail)
    }

    fn from_audio(err: AudioCallError) -> Self {
        Self::with_detail(err.rbus_error, err.detail)
    }

    fn from_vfs(err: VfsError) -> Self {
        Self::from_err(map_vfs_error(err))
    }

    pub(crate) fn from_err(error: RBusError) -> Self {
        Self::simple(error, error.as_str())
    }
}

struct BrokerPkgFs<'a, F: BrokerFs>(&'a mut F);

impl<F: BrokerFs> PkgFs for BrokerPkgFs<'_, F> {
    fn mkdir(&mut self, path: &str) -> Result<(), PkgError> {
        match self.0.mkdir(path) {
            Ok(_) | Err(VfsError::AlreadyExists) => Ok(()),
            Err(_) => Err(PkgError::FsError),
        }
    }

    fn write_file(&mut self, path: &str, data: &[u8], _executable: bool) -> Result<(), PkgError> {
        self.0
            .write_file(path, data, false)
            .map_err(|_| PkgError::FsError)
    }

    fn read_file(&self, _path: &str) -> Result<Vec<u8>, PkgError> {
        Err(PkgError::FsError)
    }

    fn unlink(&mut self, path: &str) -> Result<(), PkgError> {
        self.0.unlink(path).map_err(|_| PkgError::FsError)
    }

    fn snap_create(&mut self, name: &str) -> Result<(), PkgError> {
        self.0
            .snap_create("/", name)
            .map(|_| ())
            .map_err(|_| PkgError::FsError)
    }

    fn snap_rollback(&mut self, name: &str) -> Result<(), PkgError> {
        self.0
            .snap_rollback("/", name)
            .map_err(|_| PkgError::FsError)
    }

    fn snap_delete(&mut self, name: &str) -> Result<(), PkgError> {
        self.0.snap_delete("/", name).map_err(|_| PkgError::FsError)
    }
}

fn map_pkg_error(err: PkgError) -> ExecFailure {
    match err {
        PkgError::InvalidSignature => {
            ExecFailure::with_detail(RBusError::Denied, "invalid_signature")
        }
        PkgError::UntrustedSigner => {
            ExecFailure::with_detail(RBusError::Denied, "untrusted_signer")
        }
        PkgError::DigestMismatch => ExecFailure::with_detail(RBusError::Denied, "digest_mismatch"),
        PkgError::InvalidPath => ExecFailure::with_detail(RBusError::Invalid, "invalid_path"),
        PkgError::InvalidName => ExecFailure::with_detail(RBusError::Invalid, "invalid_name"),
        PkgError::InvalidFormat | PkgError::UnsupportedVersion => {
            ExecFailure::with_detail(RBusError::Invalid, "invalid_format")
        }
        PkgError::TooLarge => ExecFailure::with_detail(RBusError::TooLarge, "too_large"),
        PkgError::FsError | PkgError::RollbackFailed | PkgError::Crypto(_) => {
            ExecFailure::with_detail(RBusError::Io, "install_failed")
        }
    }
}

fn parse_protocol(raw: &str) -> Option<Protocol> {
    if raw.eq_ignore_ascii_case("udp") {
        Some(Protocol::Udp)
    } else if raw.eq_ignore_ascii_case("tcp") {
        Some(Protocol::Tcp)
    } else if raw.eq_ignore_ascii_case("https") {
        Some(Protocol::Https)
    } else {
        None
    }
}

fn current_rtc_unix_secs() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        rustic_sdk::runtime::time_wall_ns() / rustic_sdk::time::NANOS_PER_SEC
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetIp {
    V4([u8; 4]),
    V6([u8; 16]),
}

fn parse_target_ip(s: &str) -> Option<TargetIp> {
    let bare = s
        .trim()
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(s.trim());
    if let Some(v4) = parse_ipv4_literal(bare) {
        return Some(TargetIp::V4(v4));
    }
    rustic_net::parse_ipv6_literal(bare).map(TargetIp::V6)
}

#[allow(clippy::too_many_arguments)]
fn perform_dual_stack_https(
    net: &mut dyn NetBackend,
    method: HttpMethod,
    host: &str,
    explicit_ip: Option<TargetIp>,
    port: u16,
    path: &str,
    body: &[u8],
) -> Result<(HttpsResult, &'static str), NetCallError> {
    let bare_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Some(TargetIp::V6(ip6)) = explicit_ip {
        let resp = net.https_v6_request(method, bare_host, ip6, port, path, body)?;
        return Ok((resp, "ipv6"));
    }
    if let Some(TargetIp::V4(ip4)) = explicit_ip {
        let resp = net.https_request(method, bare_host, Some(ip4), port, path, body)?;
        return Ok((resp, "ipv4"));
    }
    if let Some(ip6) = rustic_net::parse_ipv6_literal(bare_host) {
        let resp = net.https_v6_request(method, bare_host, ip6, port, path, body)?;
        return Ok((resp, "ipv6"));
    }
    // Domain name without pinned IP: try IPv4 (A record), and if DNS returns NXDOMAIN
    // fall back transparently to RFC 3596 AAAA + native TCPv6 TLS 1.3!
    match net.https_request(method, bare_host, None, port, path, body) {
        Ok(resp) => Ok((resp, "ipv4")),
        Err(v4_err) if v4_err.detail == "dns_nxdomain" => {
            let dns_ip = net
                .info()
                .ok()
                .map(|i| i.dns_server)
                .filter(|&ip| ip != [0, 0, 0, 0])
                .unwrap_or(DEFAULT_DNS_SERVER_IP);
            if let Ok(ip6) = net.dns_aaaa(bare_host, dns_ip, 53) {
                let resp = net.https_v6_request(method, bare_host, ip6, port, path, body)?;
                return Ok((resp, "ipv6"));
            }
            Err(v4_err)
        }
        Err(err) => Err(err),
    }
}

fn parse_ipv4_literal(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = part.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn require_port_arg(req: &CallRequest, key: &str) -> Result<u16, ExecFailure> {
    match req.arg(key) {
        Some(Value::U64(n)) => u16::try_from(*n)
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_port")),
        _ => Err(ExecFailure::with_detail(RBusError::Invalid, "missing_port")),
    }
}

fn require_window_id_arg(req: &CallRequest) -> Result<u32, ExecFailure> {
    match req.arg("window_id") {
        Some(Value::U64(n)) => u32::try_from(*n)
            .ok()
            .filter(|&id| id != 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_window_id")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "missing_window_id",
        )),
    }
}

fn require_u32_arg(req: &CallRequest, key: &str) -> Result<u32, ExecFailure> {
    match req.arg(key) {
        Some(Value::U64(n)) => u32::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_argument")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "missing_argument",
        )),
    }
}

fn require_i32_arg(req: &CallRequest, key: &str) -> Result<i32, ExecFailure> {
    match req.arg(key) {
        Some(Value::U64(n)) => i32::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_argument")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "missing_argument",
        )),
    }
}

fn map_opt_str(map: &Value, key: &str) -> Result<String, ExecFailure> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::Str(s)) => Ok(s.clone()),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_field",
        )),
    }
}

fn map_opt_i32(map: &Value, key: &str) -> Result<i32, ExecFailure> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::U64(n)) => i32::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_field")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_field",
        )),
    }
}

fn map_opt_u32(map: &Value, key: &str) -> Result<u32, ExecFailure> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::U64(n)) => u32::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_field")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_field",
        )),
    }
}

fn map_req_i32(map: &Value, key: &str) -> Result<i32, ExecFailure> {
    match map.get(key) {
        Some(Value::U64(n)) => i32::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_field")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "missing_field",
        )),
    }
}

fn map_req_u32(map: &Value, key: &str) -> Result<u32, ExecFailure> {
    match map.get(key) {
        Some(Value::U64(n)) => u32::try_from(*n)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_field")),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "missing_field",
        )),
    }
}

fn parse_ui_node(val: &Value) -> Result<UiNode, ExecFailure> {
    if val.as_map().is_none() {
        return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_node"));
    }
    let id = map_req_u32(val, "id")?;
    let role = match val.get("role") {
        Some(Value::Str(s)) if !s.is_empty() => s.clone(),
        _ => return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_role")),
    };
    let name = map_opt_str(val, "name")?;
    let text = map_opt_str(val, "text")?;
    let value = map_opt_str(val, "value")?;
    let href = map_opt_str(val, "href")?;
    let focused = match val.get("focused") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_field",
            ));
        }
    };
    let x = map_opt_i32(val, "x")?;
    let y = map_opt_i32(val, "y")?;
    let w = map_opt_u32(val, "w")?;
    let h = map_opt_u32(val, "h")?;

    let mut actions = Vec::new();
    match val.get("actions") {
        None | Some(Value::Null) => {}
        Some(Value::List(items)) => {
            actions.reserve(items.len());
            for item in items {
                match item {
                    Value::Str(s) => actions.push(s.clone()),
                    _ => {
                        return Err(ExecFailure::with_detail(
                            RBusError::Invalid,
                            "invalid_actions",
                        ));
                    }
                }
            }
        }
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_actions",
            ));
        }
    }

    let mut children = Vec::new();
    match val.get("children") {
        None | Some(Value::Null) => {}
        Some(Value::List(items)) => {
            children.reserve(items.len());
            for item in items {
                match item {
                    Value::U64(n) => {
                        let cid = u32::try_from(*n).map_err(|_| {
                            ExecFailure::with_detail(RBusError::Invalid, "invalid_children")
                        })?;
                        children.push(cid);
                    }
                    _ => {
                        return Err(ExecFailure::with_detail(
                            RBusError::Invalid,
                            "invalid_children",
                        ));
                    }
                }
            }
        }
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_children",
            ));
        }
    }

    Ok(UiNode {
        id,
        role,
        name,
        text,
        value,
        href,
        focused,
        x,
        y,
        w,
        h,
        actions,
        children,
    })
}

fn parse_ui_cmd(val: &Value) -> Result<UiSceneCmd, ExecFailure> {
    if val.as_map().is_none() {
        return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_cmd"));
    }
    let kind = match val.get("kind") {
        Some(Value::Str(s)) => s.as_str(),
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "missing_cmd_kind",
            ));
        }
    };
    match kind {
        "fill_rect" => Ok(UiSceneCmd::FillRect {
            x: map_req_i32(val, "x")?,
            y: map_req_i32(val, "y")?,
            w: map_req_u32(val, "w")?,
            h: map_req_u32(val, "h")?,
            color: map_req_u32(val, "color")?,
        }),
        "border" => Ok(UiSceneCmd::Border {
            x: map_req_i32(val, "x")?,
            y: map_req_i32(val, "y")?,
            w: map_req_u32(val, "w")?,
            h: map_req_u32(val, "h")?,
            color: map_req_u32(val, "color")?,
        }),
        "text" | "text_scaled" => {
            let text = match val.get("text") {
                Some(Value::Str(s)) => s.clone(),
                _ => {
                    return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_text"));
                }
            };
            let scale = val
                .get("scale")
                .and_then(Value::as_u64)
                .map(|s| s.clamp(1, 3) as u8)
                .unwrap_or(if kind == "text_scaled" { 2 } else { 1 });
            if scale > 1 {
                Ok(UiSceneCmd::TextScaled {
                    x: map_req_i32(val, "x")?,
                    y: map_req_i32(val, "y")?,
                    color: map_req_u32(val, "color")?,
                    scale,
                    text,
                })
            } else {
                Ok(UiSceneCmd::Text {
                    x: map_req_i32(val, "x")?,
                    y: map_req_i32(val, "y")?,
                    color: map_req_u32(val, "color")?,
                    text,
                })
            }
        }
        "image" => {
            let x = map_req_i32(val, "x")?;
            let y = map_req_i32(val, "y")?;
            let w = map_req_u32(val, "w")?;
            let h = map_req_u32(val, "h")?;
            let argb_bytes = match val.get("argb") {
                Some(Value::Bytes(b)) => b.clone(),
                _ => {
                    return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_argb"));
                }
            };
            Ok(UiSceneCmd::Image {
                x,
                y,
                w,
                h,
                argb_bytes,
            })
        }
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "unknown_cmd_kind",
        )),
    }
}

fn resolve_scope(
    caller: CallerContext,
    req: &CallRequest,
) -> Result<(ResourceScope, String, String), RBusError> {
    match req.service.as_str() {
        "vfs" => {
            if matches!(
                req.action.as_str(),
                "vault_unlock" | "vault_lock" | "vault_status"
            ) {
                return Ok((
                    ResourceScope::Workspace(String::from("/vault")),
                    String::from("/vault"),
                    String::from("/vault"),
                ));
            }
            let raw = extract_path(req, false, caller.is_admin)?;
            Ok((ResourceScope::Workspace(raw.clone()), raw.clone(), raw))
        }
        "snap" => {
            let raw = extract_path(req, true, caller.is_admin)?;
            Ok((ResourceScope::Workspace(raw.clone()), raw.clone(), raw))
        }
        "audit" => Ok((
            ResourceScope::Service(String::from("audit")),
            String::from("audit"),
            String::new(),
        )),
        "pkg" => Ok((
            ResourceScope::Service(String::from("pkg")),
            String::from("service:pkg"),
            String::new(),
        )),
        "net" => Ok((
            ResourceScope::Service(String::from("net")),
            String::from("service:net"),
            String::new(),
        )),
        "ui" => Ok((
            ResourceScope::Service(String::from("ui")),
            String::from("service:ui"),
            String::new(),
        )),
        "approval" => Ok((
            ResourceScope::Service(String::from("approval")),
            String::from("service:approval"),
            String::new(),
        )),
        "audio" => Ok((
            ResourceScope::Service(String::from("audio")),
            String::from("service:audio"),
            String::new(),
        )),
        "branch" => match req.action.as_str() {
            "merge" => Ok((
                ResourceScope::Service(String::from("branch")),
                String::from("service:branch"),
                String::new(),
            )),
            "read" | "write" | "delete" => {
                let raw = extract_path(req, false, caller.is_admin)?;
                Ok((ResourceScope::Workspace(raw.clone()), raw.clone(), raw))
            }
            "create" => {
                let scope = match req.arg("scope") {
                    Some(Value::Str(s)) if !s.is_empty() => String::from(s.as_str()),
                    _ if !req.resource.is_empty() && req.resource.starts_with('/') => {
                        req.resource.clone()
                    }
                    _ => String::from("/work"),
                };
                Ok((
                    ResourceScope::Workspace(scope.clone()),
                    scope.clone(),
                    scope,
                ))
            }
            _ => {
                let scope = if !req.resource.is_empty() && req.resource.starts_with('/') {
                    req.resource.clone()
                } else {
                    String::from("/work")
                };
                Ok((
                    ResourceScope::Workspace(scope.clone()),
                    scope.clone(),
                    scope,
                ))
            }
        },
        "index" => {
            let scope = match req.arg("path") {
                Some(Value::Str(s)) if !s.is_empty() => String::from(s.as_str()),
                _ if !req.resource.is_empty() && req.resource.starts_with('/') => {
                    req.resource.clone()
                }
                _ => String::from("/work"),
            };
            Ok((
                ResourceScope::Workspace(scope.clone()),
                scope.clone(),
                scope,
            ))
        }
        "llm" => Ok((
            ResourceScope::Service(String::from("llm")),
            String::from("service:llm"),
            String::new(),
        )),
        "workflow" => match req.action.as_str() {
            "add_rule" => {
                let raw = extract_path(req, false, caller.is_admin)?;
                Ok((ResourceScope::Workspace(raw.clone()), raw.clone(), raw))
            }
            _ => {
                let scope = match req.arg("path") {
                    Some(Value::Str(s)) if !s.is_empty() => String::from(s.as_str()),
                    _ if !req.resource.is_empty() && req.resource.starts_with('/') => {
                        req.resource.clone()
                    }
                    _ => String::from("/work"),
                };
                Ok((
                    ResourceScope::Workspace(scope.clone()),
                    scope.clone(),
                    scope,
                ))
            }
        },
        "keyring" => Ok((
            ResourceScope::Service(String::from("keyring")),
            String::from("service:keyring"),
            String::new(),
        )),
        "session" => Ok((
            ResourceScope::Service(String::from("session")),
            String::from("service:session"),
            String::new(),
        )),
        "sys" => Ok((
            ResourceScope::Service(String::from("sys")),
            String::from("service:sys"),
            String::new(),
        )),
        _ => Err(RBusError::NotFound),
    }
}

fn extract_path(
    req: &CallRequest,
    default_root: bool,
    is_admin: bool,
) -> Result<String, RBusError> {
    let path_arg = match req.arg("path") {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) => Some(s.as_str()),
        _ => return Err(RBusError::Invalid),
    };
    if let Some(p) = path_arg {
        if !req.resource.is_empty() && req.resource != p {
            return Err(if is_admin {
                RBusError::Invalid
            } else {
                RBusError::Denied
            });
        }
        if p.is_empty() {
            return Err(RBusError::Invalid);
        }
        return Ok(String::from(p));
    }
    if !req.resource.is_empty() {
        return Ok(req.resource.clone());
    }
    if default_root {
        Ok(String::from("/"))
    } else {
        Err(RBusError::Invalid)
    }
}

pub(crate) fn require_str_arg<'a>(req: &'a CallRequest, key: &str) -> Result<&'a str, ExecFailure> {
    match req.arg(key) {
        Some(Value::Str(s)) if !s.is_empty() => Ok(s.as_str()),
        _ => Err(ExecFailure::simple(RBusError::Invalid, "missing_argument")),
    }
}

pub(crate) fn optional_str_arg<'a>(
    req: &'a CallRequest,
    key: &str,
) -> Result<Option<&'a str>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(s)) if !s.is_empty() => Ok(Some(s.as_str())),
        _ => Err(ExecFailure::simple(RBusError::Invalid, "invalid_argument")),
    }
}

const fn file_kind_str(kind: FileKind) -> &'static str {
    match kind {
        FileKind::File => "file",
        FileKind::Directory => "dir",
    }
}

const fn diff_kind_str(kind: DiffKind) -> &'static str {
    match kind {
        DiffKind::Added => "added",
        DiffKind::Removed => "removed",
        DiffKind::Modified => "modified",
    }
}

fn format_scope(scope: &ResourceScope) -> String {
    match scope {
        ResourceScope::Workspace(path) => path.clone(),
        ResourceScope::Service(name) => format!("service:{name}"),
        ResourceScope::Process(pid) => format!("pid:{pid}"),
        ResourceScope::Global => String::from("*"),
    }
}

#[cfg(test)]
pub(crate) mod mock_fs {
    use super::*;
    use alloc::collections::BTreeSet;

    #[derive(Clone)]
    pub(crate) struct MockSnapshot {
        pub(crate) info: SnapshotInfo,
        pub(crate) files: BTreeMap<String, Vec<u8>>,
        pub(crate) dirs: BTreeSet<String>,
    }

    #[derive(Clone, Default)]
    pub(crate) struct MockFs {
        pub(crate) files: BTreeMap<String, Vec<u8>>,
        pub(crate) dirs: BTreeSet<String>,
        pub(crate) snapshots: BTreeMap<String, MockSnapshot>,
        pub(crate) vault_passphrase: Option<String>,
        pub(crate) vault_unlocked: bool,
        next_ino: u64,
        next_snap_id: u64,
    }

    impl MockFs {
        pub(crate) fn new() -> Self {
            let mut dirs = BTreeSet::new();
            dirs.insert(String::from("/"));
            Self {
                files: BTreeMap::new(),
                dirs,
                snapshots: BTreeMap::new(),
                vault_passphrase: None,
                vault_unlocked: false,
                next_ino: 2,
                next_snap_id: 1,
            }
        }

        pub(crate) fn seed_file(&mut self, path: &str, data: &[u8]) {
            let norm = normalize_workspace_path(path).unwrap();
            let mut cur = String::new();
            let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
            for part in &parts[..parts.len().saturating_sub(1)] {
                cur.push('/');
                cur.push_str(part);
                self.dirs.insert(cur.clone());
            }
            self.files.insert(norm, data.to_vec());
        }
    }

    impl BrokerFs for MockFs {
        fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
            if self.dirs.contains(path) {
                return Err(VfsError::IsDirectory);
            }
            self.files.get(path).cloned().ok_or(VfsError::NotFound)
        }

        fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError> {
            if self.dirs.contains(path) {
                return Err(VfsError::IsDirectory);
            }
            let parent = match path.rfind('/') {
                Some(0) | None => "/",
                Some(idx) => &path[..idx],
            };
            if !self.dirs.contains(parent) {
                return Err(VfsError::NotFound);
            }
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

        fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
            if !self.dirs.contains(path) {
                return Err(if self.files.contains_key(path) {
                    VfsError::NotDirectory
                } else {
                    VfsError::NotFound
                });
            }
            let prefix = if path == "/" {
                String::from("/")
            } else {
                format!("{path}/")
            };
            let mut out = Vec::new();
            for dir in &self.dirs {
                if let Some(rest) = dir.strip_prefix(&prefix)
                    && !rest.is_empty()
                    && !rest.contains('/')
                {
                    out.push(DirEntry {
                        name: String::from(rest),
                        ino: 10,
                        kind: FileKind::Directory,
                        size: 0,
                    });
                }
            }
            for (file, bytes) in &self.files {
                if let Some(rest) = file.strip_prefix(&prefix)
                    && !rest.is_empty()
                    && !rest.contains('/')
                {
                    out.push(DirEntry {
                        name: String::from(rest),
                        ino: 20,
                        kind: FileKind::File,
                        size: bytes.len() as u64,
                    });
                }
            }
            Ok(out)
        }

        fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
            if self.dirs.contains(path) {
                return Ok(Stat {
                    ino: 1,
                    kind: FileKind::Directory,
                    size: 0,
                    blocks: 0,
                    mode: 0o755,
                    links: 2,
                    generation: 1,
                    created_tick: 1,
                    modified_tick: 1,
                });
            }
            let data = self.files.get(path).ok_or(VfsError::NotFound)?;
            Ok(Stat {
                ino: 2,
                kind: FileKind::File,
                size: data.len() as u64,
                blocks: (data.len() as u64).div_ceil(4096),
                mode: 0o644,
                links: 1,
                generation: 1,
                created_tick: 1,
                modified_tick: 1,
            })
        }

        fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
            if self.dirs.contains(path) || self.files.contains_key(path) {
                return Err(VfsError::AlreadyExists);
            }
            let parent = match path.rfind('/') {
                Some(0) | None => "/",
                Some(idx) => &path[..idx],
            };
            if !self.dirs.contains(parent) {
                return Err(VfsError::NotFound);
            }
            self.dirs.insert(String::from(path));
            let ino = self.next_ino;
            self.next_ino += 1;
            Ok(ino)
        }

        fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
            if self.dirs.contains(path) {
                return Err(VfsError::IsDirectory);
            }
            self.files.remove(path).ok_or(VfsError::NotFound)?;
            Ok(())
        }

        fn snap_create(&mut self, _path: &str, name: &str) -> Result<(u64, u64), VfsError> {
            if name.is_empty() || name.contains('/') {
                return Err(VfsError::InvalidName);
            }
            if self.snapshots.contains_key(name) {
                return Err(VfsError::SnapshotExists);
            }
            let id = self.next_snap_id;
            self.next_snap_id += 1;
            let info = SnapshotInfo {
                id,
                name: String::from(name),
                root_tree_block: id,
                generation: id,
                created_tick: id * 10,
            };
            self.snapshots.insert(
                String::from(name),
                MockSnapshot {
                    info,
                    files: self.files.clone(),
                    dirs: self.dirs.clone(),
                },
            );
            Ok((id, id))
        }

        fn snap_list(&mut self, _path: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
            Ok(self
                .snapshots
                .values()
                .map(|snap| snap.info.clone())
                .collect())
        }

        fn snap_diff(
            &mut self,
            _path: &str,
            from: Option<&str>,
            to: Option<&str>,
        ) -> Result<Vec<DiffEntry>, VfsError> {
            let left = match from {
                Some(name) => {
                    &self
                        .snapshots
                        .get(name)
                        .ok_or(VfsError::SnapshotNotFound)?
                        .files
                }
                None => &self.files,
            };
            let right = match to {
                Some(name) => {
                    &self
                        .snapshots
                        .get(name)
                        .ok_or(VfsError::SnapshotNotFound)?
                        .files
                }
                None => &self.files,
            };
            let mut diffs = Vec::new();
            for (path, data) in right {
                match left.get(path) {
                    None => diffs.push(DiffEntry {
                        path: path.clone(),
                        ino: 2,
                        kind: DiffKind::Added,
                        file_kind: FileKind::File,
                    }),
                    Some(prev) if prev != data => diffs.push(DiffEntry {
                        path: path.clone(),
                        ino: 2,
                        kind: DiffKind::Modified,
                        file_kind: FileKind::File,
                    }),
                    Some(_) => {}
                }
            }
            for path in left.keys() {
                if !right.contains_key(path) {
                    diffs.push(DiffEntry {
                        path: path.clone(),
                        ino: 2,
                        kind: DiffKind::Removed,
                        file_kind: FileKind::File,
                    });
                }
            }
            Ok(diffs)
        }

        fn snap_rollback(&mut self, _path: &str, name: &str) -> Result<(), VfsError> {
            let snap = self
                .snapshots
                .get(name)
                .ok_or(VfsError::SnapshotNotFound)?
                .clone();
            self.files = snap.files;
            self.dirs = snap.dirs;
            Ok(())
        }

        fn snap_delete(&mut self, _path: &str, name: &str) -> Result<(), VfsError> {
            self.snapshots
                .remove(name)
                .ok_or(VfsError::SnapshotNotFound)?;
            Ok(())
        }

        fn vault_unlock(&mut self, passphrase: &str) -> Result<(bool, u64), VfsError> {
            if passphrase.is_empty() {
                return Err(VfsError::InvalidArg);
            }
            if self.vault_unlocked {
                return Err(VfsError::AlreadyExists);
            }
            match self.vault_passphrase.as_deref() {
                None => {
                    self.vault_passphrase = Some(String::from(passphrase));
                    self.vault_unlocked = true;
                    self.dirs.insert(String::from("/vault"));
                    Ok((true, 94))
                }
                Some(expected) if expected == passphrase => {
                    self.vault_unlocked = true;
                    self.dirs.insert(String::from("/vault"));
                    Ok((false, 94))
                }
                Some(_) => Err(VfsError::Denied),
            }
        }

        fn vault_lock(&mut self) -> Result<u64, VfsError> {
            if !self.vault_unlocked {
                return Err(VfsError::NotFound);
            }
            self.vault_unlocked = false;
            self.dirs.remove("/vault");
            Ok(96 * 4096)
        }

        fn vault_status(&mut self) -> Result<(bool, bool, u64), VfsError> {
            Ok((
                self.vault_unlocked,
                self.vault_passphrase.is_some(),
                if self.vault_unlocked { 94 } else { 0 },
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock_fs::MockFs;
    use super::*;
    use rustic_rbus::{AutonomyMode, ConfirmationPolicy};

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 2),
        is_admin: true,
    };
    const AGENT: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 7),
        is_admin: false,
    };

    fn seeded_engine() -> BrokerEngine<MockFs> {
        let mut fs = MockFs::new();
        fs.seed_file("/work/alpha/doc.txt", b"initial alpha content\n");
        fs.seed_file("/work/beta/secret.txt", b"top secret beta\n");
        BrokerEngine::new(fs)
    }

    fn vfs_read_req(path: &str) -> CallRequest {
        CallRequest {
            service: String::from("vfs"),
            action: String::from("read"),
            resource: String::from(path),
            args: vec![(String::from("path"), Value::Str(String::from(path)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    fn vfs_write_req(
        path: &str,
        content: &str,
        expected_version: Option<u64>,
        idempotency_key: Option<u64>,
    ) -> CallRequest {
        CallRequest {
            service: String::from("vfs"),
            action: String::from("write"),
            resource: String::from(path),
            args: vec![
                (String::from("path"), Value::Str(String::from(path))),
                (String::from("content"), Value::Str(String::from(content))),
            ],
            expected_version,
            idempotency_key,
            confirmed: false,
        }
    }

    #[test]
    fn default_schema_exposes_all_first_party_services_and_actions() {
        let reg = default_schema_registry();
        assert_eq!(
            reg.list_services(),
            vec![
                "vfs", "snap", "audit", "pkg", "net", "ui", "approval", "audio", "branch", "index",
                "llm", "workflow", "keyring", "session", "sys"
            ]
        );

        let vfs = reg.describe("vfs").unwrap();
        let vfs_actions: Vec<&str> = vfs.actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            vfs_actions,
            vec![
                "read",
                "write",
                "list",
                "stat",
                "mkdir",
                "unlink",
                "vault_unlock",
                "vault_lock",
                "vault_status",
                "tar_create",
                "tar_extract",
                "tar_list",
            ]
        );

        let snap = reg.describe("snap").unwrap();
        let snap_actions: Vec<&str> = snap.actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            snap_actions,
            vec!["create", "list", "diff", "rollback", "delete"]
        );

        let audit = reg.describe("audit").unwrap();
        let audit_actions: Vec<&str> = audit.actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(audit_actions, vec!["tail", "grants", "revoke_pid"]);
        assert_eq!(audit.actions[0].required_action, ActionMask::AUDIT_READ);
        assert_eq!(audit.actions[1].required_action, ActionMask::ADMIN);
        assert_eq!(audit.actions[2].required_action, ActionMask::ADMIN);

        let pkg = reg.describe("pkg").unwrap();
        let pkg_actions: Vec<&str> = pkg.actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            pkg_actions,
            vec![
                "install",
                "rollback",
                "list",
                "repo_list",
                "fetch",
                "slots",
                "upgrade",
                "health_confirm",
                "slot_rollback"
            ]
        );

        let net = reg.describe("net").unwrap();
        let net_actions: Vec<&str> = net.actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            net_actions,
            vec![
                "info",
                "load_trust",
                "allow_egress",
                "clear_egress",
                "list_egress",
                "set_profile",
                "set_static",
                "dhcp",
                "dns",
                "https_get",
                "https_post",
                "ntp",
                "dns_aaaa",
                "ws_send",
                "ping6",
                "https6",
                "set_app_policy",
                "list_app_policies",
            ]
        );

        let approval = reg.describe("approval").unwrap();
        let approval_actions: Vec<&str> =
            approval.actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(approval_actions, vec!["list", "approve", "deny"]);

        let ui = reg.describe("ui").unwrap();
        let ui_actions: Vec<&str> = ui.actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            ui_actions,
            vec![
                "info",
                "windows",
                "open",
                "activate",
                "close",
                "set_scene",
                "tree",
                "action",
                "poll_event",
                "capture",
                "cursor",
                "resize",
                "poll_launch",
                "clipboard_set",
                "clipboard_get",
                "present_surface",
                "keymap",
                "theme",
                "notify",
                "status_bar",
                "screenshot",
            ]
        );

        let audio = reg.describe("audio").unwrap();
        let audio_actions: Vec<&str> = audio.actions.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            audio_actions,
            vec!["info", "volume", "tone", "play_wav", "wav_info"]
        );
    }

    #[test]
    fn enforces_scoped_grants_path_traversal_denial_and_admin_isolation() {
        let mut engine = seeded_engine();

        // Non-admin cannot issue/revoke/list grants or tail raw audit control op.
        let grant_payload = GrantIssuePayload {
            subject: AGENT.subject,
            scope: ResourceScope::workspace("/work/alpha").unwrap(),
            actions: ActionMask::READ | ActionMask::WRITE | ActionMask::SNAPSHOT,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(60_000),
            snapshot_name: Some(String::from("agent-base")),
        };
        assert_eq!(
            engine
                .handle_grant_issue(AGENT, grant_payload.clone(), 10)
                .unwrap_err()
                .0,
            RBusError::Denied
        );
        assert_eq!(
            engine
                .handle_grant_revoke(AGENT, GrantId(1), 11)
                .unwrap_err()
                .0,
            RBusError::Denied
        );
        assert_eq!(
            engine
                .handle_revoke_subject(AGENT, AGENT.subject, 12)
                .unwrap_err()
                .0,
            RBusError::Denied
        );
        assert_eq!(engine.handle_grant_list(AGENT), Err(RBusError::Denied));
        assert_eq!(engine.handle_audit_tail(AGENT, 10), Err(RBusError::Denied));

        // Admin issues grant with automatic pre-grant snapshot `agent-base`.
        let (gid, _) = engine
            .handle_grant_issue(ADMIN, grant_payload, 20)
            .expect("admin grant issue");
        assert_eq!(gid, GrantId(1));
        assert!(engine.fs().snapshots.contains_key("agent-base"));

        // Agent reads authorized file -> version 1.
        let read_ok = engine.handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 21);
        assert_eq!(read_ok.status, Ok(()));
        assert_eq!(read_ok.new_version, Some(1));
        assert_eq!(
            read_ok.payload.get("content").and_then(Value::as_str),
            Some("initial alpha content\n")
        );
        assert_eq!(
            read_ok.payload.get("version").and_then(Value::as_u64),
            Some(1)
        );

        // Agent denied outside grant scope AND on path traversal.
        let denied_beta = engine.handle_call(AGENT, &vfs_read_req("/work/beta/secret.txt"), 22);
        assert_eq!(denied_beta.status, Err(RBusError::Denied));
        assert!(denied_beta.audit_seq > read_ok.audit_seq);

        let denied_traversal =
            engine.handle_call(AGENT, &vfs_read_req("/work/alpha/../beta/secret.txt"), 23);
        assert_eq!(denied_traversal.status, Err(RBusError::Denied));

        // Agent denied for ungranted actions (`DELETE`, `ROLLBACK`).
        let unlink_req = CallRequest {
            service: String::from("vfs"),
            action: String::from("unlink"),
            resource: String::from("/work/alpha/doc.txt"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/work/alpha/doc.txt")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &unlink_req, 24).status,
            Err(RBusError::Denied)
        );

        let rollback_req = CallRequest {
            service: String::from("snap"),
            action: String::from("rollback"),
            resource: String::from("/work/alpha"),
            args: vec![(String::from("name"), Value::Str(String::from("agent-base")))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &rollback_req, 25).status,
            Err(RBusError::Denied)
        );
    }

    #[test]
    fn optimistic_concurrency_idempotency_and_human_override_work_together() {
        let mut engine = seeded_engine();
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::workspace("/work/alpha").unwrap(),
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(60_000),
                    snapshot_name: None,
                },
                10,
            )
            .unwrap();

        let r1 = engine.handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 11);
        assert_eq!(r1.new_version, Some(1));

        // Agent write v1 -> v2 with idempotency key 42.
        let w_req = vfs_write_req("/work/alpha/doc.txt", "agent edit 1\n", Some(1), Some(42));
        let w1 = engine.handle_call(AGENT, &w_req, 12);
        assert_eq!(w1.status, Ok(()));
        assert_eq!(w1.new_version, Some(2));
        assert_eq!(
            engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
            b"agent edit 1\n"
        );

        // Idempotent retry of the exact same write returns prior CallResponse with no conflict.
        let w1_retry = engine.handle_call(AGENT, &w_req, 13);
        assert_eq!(w1_retry, w1);

        // Human concurrent edit bumps v2 -> v3.
        let human_write = vfs_write_req("/work/alpha/doc.txt", "human override", None, None);
        let h1 = engine.handle_call(ADMIN, &human_write, 14);
        assert_eq!(h1.status, Ok(()));
        assert_eq!(h1.new_version, Some(3));

        // Stale agent write expecting v2 fails with Conflict and preserves human content!
        let stale_req = vfs_write_req(
            "/work/alpha/doc.txt",
            "stale overwrite\n",
            Some(2),
            Some(99),
        );
        let conflict = engine.handle_call(AGENT, &stale_req, 15);
        assert_eq!(conflict.status, Err(RBusError::Conflict));
        assert_eq!(conflict.new_version, Some(3));
        assert_eq!(
            conflict
                .payload
                .get("current_version")
                .and_then(Value::as_u64),
            Some(3)
        );
        assert_eq!(
            conflict
                .payload
                .get("expected_version")
                .and_then(Value::as_u64),
            Some(2)
        );
        assert_eq!(
            engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
            b"human override"
        );

        // Verify persisted JSONL audit log recorded conflict and allowed events.
        let persisted = engine.fs().files.get(AUDIT_LOG_PATH).unwrap();
        let persisted_text = core::str::from_utf8(persisted).unwrap();
        assert!(persisted_text.contains("\"outcome\":\"conflict\""));
        assert!(persisted_text.contains("\"outcome\":\"allowed\""));
    }

    #[test]
    fn instant_revocation_expiry_and_confirmation_enforcement() {
        let mut engine = seeded_engine();
        let (gid, _) = engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::workspace("/work/alpha").unwrap(),
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::Required,
                    expires_tick: Some(100),
                    snapshot_name: None,
                },
                10,
            )
            .unwrap();

        // Confirmation required blocks unconfirmed calls, permits confirmed calls.
        let mut req = vfs_write_req("/work/alpha/doc.txt", "confirmed\n", Some(1), Some(7));
        assert_eq!(
            engine.handle_call(AGENT, &req, 20).status,
            Err(RBusError::ConfirmationRequired)
        );
        req.confirmed = true;
        assert_eq!(engine.handle_call(AGENT, &req, 21).status, Ok(()));

        // Expiry at tick >= 100 blocks call.
        assert_eq!(
            engine.handle_call(AGENT, &req, 100).status,
            Err(RBusError::Expired)
        );

        // Revocation blocks even earlier ticks and blocks idempotency replay!
        let (count, _) = engine
            .handle_revoke_subject(ADMIN, AGENT.subject, 30)
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            engine.handle_call(AGENT, &req, 31).status,
            Err(RBusError::Revoked)
        );

        // Single-grant revocation also works cleanly.
        let (gid2, _) = engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::workspace("/work/alpha").unwrap(),
                    actions: ActionMask::READ,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                32,
            )
            .unwrap();
        assert_ne!(gid, gid2);
        assert_eq!(
            engine
                .handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 33)
                .status,
            Ok(())
        );
        engine.handle_grant_revoke(ADMIN, gid2, 34).unwrap();
        assert_eq!(
            engine
                .handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 35)
                .status,
            Err(RBusError::Revoked)
        );
    }

    #[test]
    fn vfs_snap_and_audit_actions_execute_and_rollback_resets_versions() {
        let mut engine = seeded_engine();

        // Admin mkdir, list, stat, snap.create, write, diff, rollback, unlink, audit.tail.
        let mkdir_resp = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("vfs"),
                action: String::from("mkdir"),
                resource: String::from("/work/alpha/sub"),
                args: vec![(
                    String::from("path"),
                    Value::Str(String::from("/work/alpha/sub")),
                )],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            10,
        );
        assert_eq!(mkdir_resp.status, Ok(()));

        let snap_create = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("snap"),
                action: String::from("create"),
                resource: String::from("/"),
                args: vec![(String::from("name"), Value::Str(String::from("base")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            11,
        );
        assert_eq!(snap_create.status, Ok(()));

        let w = engine.handle_call(
            ADMIN,
            &vfs_write_req("/work/alpha/doc.txt", "changed\n", None, None),
            12,
        );
        assert_eq!(w.new_version, Some(2));

        let diff = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("snap"),
                action: String::from("diff"),
                resource: String::new(),
                args: vec![(String::from("from"), Value::Str(String::from("base")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            13,
        );
        assert_eq!(diff.status, Ok(()));
        let entries = diff
            .payload
            .get("entries")
            .and_then(Value::as_list)
            .unwrap();
        assert!(
            entries
                .iter()
                .any(|e| e.get("path").and_then(Value::as_str) == Some("/work/alpha/doc.txt"))
        );

        let rb = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("snap"),
                action: String::from("rollback"),
                resource: String::new(),
                args: vec![(String::from("name"), Value::Str(String::from("base")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            14,
        );
        assert_eq!(rb.status, Ok(()));

        // After rollback, doc.txt content is restored and version resets to 1.
        let after_rb = engine.handle_call(ADMIN, &vfs_read_req("/work/alpha/doc.txt"), 15);
        assert_eq!(after_rb.new_version, Some(1));
        assert_eq!(
            after_rb.payload.get("content").and_then(Value::as_str),
            Some("initial alpha content\n")
        );

        let audit = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("audit"),
                action: String::from("tail"),
                resource: String::new(),
                args: vec![(String::from("limit"), Value::U64(5))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            16,
        );
        assert_eq!(audit.status, Ok(()));
        assert_eq!(
            audit
                .payload
                .get("entries")
                .and_then(Value::as_list)
                .unwrap()
                .len(),
            5
        );
    }

    #[test]
    fn pkg_service_verifies_ed25519_signatures_installs_lists_and_rolls_back() {
        use rustic_pkg::{Package, PkgFile};

        let mut fs = MockFs::new();
        let trusted_seed = [0x42u8; 32];
        let rogue_seed = [0x99u8; 32];

        let valid_pkg = Package::create_signed(
            &trusted_seed,
            "demo",
            "2.0.0",
            vec![PkgFile {
                path: String::from("/opt/demo/version.txt"),
                executable: false,
                bytes: b"v2.0\n".to_vec(),
            }],
        )
        .unwrap();
        let valid_bytes = valid_pkg.encode();

        let mut tampered_bytes = valid_bytes.clone();
        // Flip one bit in the signed header payload hash / signature region.
        let flip_idx = valid_bytes.len() - 1;
        tampered_bytes[flip_idx] ^= 0x01;

        let rogue_pkg = Package::create_signed(
            &rogue_seed,
            "rogue",
            "1.0.0",
            vec![PkgFile {
                path: String::from("/opt/rogue/evil.txt"),
                executable: false,
                bytes: b"nope\n".to_vec(),
            }],
        )
        .unwrap();

        fs.seed_file(DEFAULT_PKG_PUBKEY_PATH, &valid_pkg.signer_pubkey);
        fs.seed_file("/packages/demo.rpkg", &valid_bytes);
        fs.seed_file("/packages/tampered.rpkg", &tampered_bytes);
        fs.seed_file("/packages/rogue.rpkg", &rogue_pkg.encode());

        let mut engine = BrokerEngine::new(fs);

        // Non-admin agent cannot call pkg.install without ADMIN grant.
        let install_demo = CallRequest {
            service: String::from("pkg"),
            action: String::from("install"),
            resource: String::from("service:pkg"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/packages/demo.rpkg")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &install_demo, 10).status,
            Err(RBusError::Denied)
        );

        // Tampered package rejected before touching filesystem (digest or signature).
        let install_tampered = CallRequest {
            service: String::from("pkg"),
            action: String::from("install"),
            resource: String::from("service:pkg"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/packages/tampered.rpkg")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let tampered_resp = engine.handle_call(ADMIN, &install_tampered, 11);
        assert_eq!(tampered_resp.status, Err(RBusError::Denied));
        assert!(matches!(
            tampered_resp.payload.get("error").and_then(Value::as_str),
            Some("digest_mismatch" | "invalid_signature")
        ));
        assert!(!engine.fs().files.contains_key("/opt/demo/version.txt"));

        // Corrupt the Ed25519 signature bytes directly -> exact "invalid_signature".
        let mut bad_sig = valid_bytes.clone();
        let sig_idx = bad_sig.len() - 40;
        bad_sig[sig_idx] ^= 0x80;
        let _ = engine
            .fs
            .write_file("/packages/badsig.rpkg", &bad_sig, false);
        let install_badsig = CallRequest {
            service: String::from("pkg"),
            action: String::from("install"),
            resource: String::from("service:pkg"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/packages/badsig.rpkg")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let badsig_resp = engine.handle_call(ADMIN, &install_badsig, 12);
        assert_eq!(badsig_resp.status, Err(RBusError::Denied));
        assert_eq!(
            badsig_resp.payload.get("error").and_then(Value::as_str),
            Some("invalid_signature")
        );

        // Untrusted signer rejected with exact "untrusted_signer".
        let install_rogue = CallRequest {
            service: String::from("pkg"),
            action: String::from("install"),
            resource: String::from("service:pkg"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/packages/rogue.rpkg")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let rogue_resp = engine.handle_call(ADMIN, &install_rogue, 13);
        assert_eq!(rogue_resp.status, Err(RBusError::Denied));
        assert_eq!(
            rogue_resp.payload.get("error").and_then(Value::as_str),
            Some("untrusted_signer")
        );

        // Valid signed package installs atomically with CoW pre-snapshot!
        let ok_resp = engine.handle_call(ADMIN, &install_demo, 14);
        assert_eq!(ok_resp.status, Ok(()));
        assert_eq!(
            ok_resp.payload.get("name").and_then(Value::as_str),
            Some("demo")
        );
        assert_eq!(
            ok_resp.payload.get("version").and_then(Value::as_str),
            Some("2.0.0")
        );
        assert_eq!(
            ok_resp
                .payload
                .get("files_installed")
                .and_then(Value::as_u64),
            Some(1)
        );
        let snap = String::from(
            ok_resp
                .payload
                .get("snapshot")
                .and_then(Value::as_str)
                .unwrap(),
        );
        assert_eq!(
            engine.fs().files.get("/opt/demo/version.txt").unwrap(),
            b"v2.0\n"
        );

        // pkg.list reports the installed package receipt.
        let list_resp = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("pkg"),
                action: String::from("list"),
                resource: String::from("service:pkg"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            15,
        );
        assert_eq!(list_resp.status, Ok(()));
        let pkgs = list_resp
            .payload
            .get("packages")
            .and_then(Value::as_list)
            .unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].get("name").and_then(Value::as_str), Some("demo"));

        // pkg.rollback restores pre-install state cleanly without AI.
        let rb_resp = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("pkg"),
                action: String::from("rollback"),
                resource: String::from("service:pkg"),
                args: vec![(String::from("snapshot"), Value::Str(snap))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            16,
        );
        assert_eq!(rb_resp.status, Ok(()));
        assert!(!engine.fs().files.contains_key("/opt/demo/version.txt"));
    }

    #[test]
    fn net_service_enforces_authority_and_propagates_exact_error_details() {
        use crate::net_client::HttpsResult;

        struct MockNet {
            trust_loaded: bool,
            allowed_https: bool,
        }

        impl NetBackend for MockNet {
            fn set_trust(
                &mut self,
                ca_der: &[u8],
                now_unix_secs: u64,
            ) -> Result<(u64, u64), NetCallError> {
                self.trust_loaded = true;
                Ok((ca_der.len() as u64, now_unix_secs))
            }

            fn allow_egress(
                &mut self,
                _host: Option<&str>,
                protocol: Protocol,
                _port: u16,
                _ip: Option<[u8; 4]>,
            ) -> Result<u64, NetCallError> {
                if protocol == Protocol::Https {
                    self.allowed_https = true;
                }
                Ok(1)
            }

            fn clear_egress(&mut self) -> Result<(), NetCallError> {
                self.allowed_https = false;
                Ok(())
            }

            fn dns_resolve(
                &mut self,
                host: &str,
                _dns_ip: [u8; 4],
                _dns_port: u16,
            ) -> Result<[u8; 4], NetCallError> {
                if host == "fixture.rustic.test" {
                    Ok([10, 0, 2, 2])
                } else {
                    Err(NetCallError::new(RBusError::NotFound, "dns_nxdomain"))
                }
            }

            fn https_request(
                &mut self,
                method: HttpMethod,
                host: &str,
                _ip: Option<[u8; 4]>,
                _port: u16,
                path: &str,
                body: &[u8],
            ) -> Result<HttpsResult, NetCallError> {
                if !self.allowed_https {
                    return Err(NetCallError::new(RBusError::Denied, "egress_denied"));
                }
                if host == "expired.rustic.test" {
                    return Err(NetCallError::new(RBusError::Denied, "cert_expired"));
                }
                if path == "/redirect-evil" {
                    return Err(NetCallError::new(RBusError::Denied, "redirect_blocked"));
                }
                let out = match method {
                    HttpMethod::Get => b"hello-tls13".to_vec(),
                    HttpMethod::Post => body.to_vec(),
                };
                Ok(HttpsResult {
                    status: 200,
                    body: out,
                })
            }
        }

        let mut fs = MockFs::new();
        fs.seed_file(DEFAULT_SSL_CA_PATH, b"FAKE-CA-DER");
        fs.seed_file(DEFAULT_SSL_EPOCH_PATH, b"1780272000\n");
        let mut engine = BrokerEngine::new(fs);

        // Unattached net backend returns Unsupported + net_unavailable.
        let load_trust_req = CallRequest {
            service: String::from("net"),
            action: String::from("load_trust"),
            resource: String::from("service:net"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let unattached = engine.handle_call(ADMIN, &load_trust_req, 10);
        assert_eq!(unattached.status, Err(RBusError::Unsupported));
        assert_eq!(
            unattached.payload.get("error").and_then(Value::as_str),
            Some("net_unavailable")
        );

        engine.attach_net(Box::new(MockNet {
            trust_loaded: false,
            allowed_https: false,
        }));

        // load_trust reads /etc/ssl/ca.der and /etc/ssl/epoch.txt.
        let loaded = engine.handle_call(ADMIN, &load_trust_req, 11);
        assert_eq!(loaded.status, Ok(()));
        assert_eq!(
            loaded.payload.get("epoch").and_then(Value::as_u64),
            Some(1_780_272_000)
        );
        assert_eq!(
            loaded.payload.get("ca_bytes").and_then(Value::as_u64),
            Some(11)
        );

        // Default-deny egress surfaces exact "egress_denied".
        let get_req = CallRequest {
            service: String::from("net"),
            action: String::from("https_get"),
            resource: String::from("service:net"),
            args: vec![
                (
                    String::from("host"),
                    Value::Str(String::from("fixture.rustic.test")),
                ),
                (String::from("port"), Value::U64(8443)),
                (String::from("path"), Value::Str(String::from("/hello"))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let denied = engine.handle_call(ADMIN, &get_req, 12);
        assert_eq!(denied.status, Err(RBusError::Denied));
        assert_eq!(
            denied.payload.get("error").and_then(Value::as_str),
            Some("egress_denied")
        );

        // Allow HTTPS and verify GET succeeds, expired cert & redirect return exact errors.
        let allow_req = CallRequest {
            service: String::from("net"),
            action: String::from("allow_egress"),
            resource: String::from("service:net"),
            args: vec![
                (
                    String::from("host"),
                    Value::Str(String::from("fixture.rustic.test")),
                ),
                (String::from("protocol"), Value::Str(String::from("https"))),
                (String::from("port"), Value::U64(8443)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(engine.handle_call(ADMIN, &allow_req, 13).status, Ok(()));
        let ok_get = engine.handle_call(ADMIN, &get_req, 14);
        assert_eq!(ok_get.status, Ok(()));
        assert_eq!(
            ok_get.payload.get("status").and_then(Value::as_u64),
            Some(200)
        );
        assert_eq!(
            ok_get.payload.get("body").and_then(Value::as_str),
            Some("hello-tls13")
        );

        // Non-admin agent needs explicit service:net WRITE grant to call net.https_post.
        let post_req = CallRequest {
            service: String::from("net"),
            action: String::from("https_post"),
            resource: String::from("service:net"),
            args: vec![
                (
                    String::from("host"),
                    Value::Str(String::from("model.rustic.test")),
                ),
                (String::from("port"), Value::U64(8443)),
                (String::from("path"), Value::Str(String::from("/v1/plan"))),
                (String::from("body"), Value::Str(String::from("{}"))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &post_req, 15).status,
            Err(RBusError::Denied)
        );
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::service("net").unwrap(),
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(5000),
                    snapshot_name: None,
                },
                16,
            )
            .unwrap();
        let post_ok = engine.handle_call(AGENT, &post_req, 17);
        assert_eq!(post_ok.status, Ok(()));
        assert_eq!(
            post_ok.payload.get("status").and_then(Value::as_u64),
            Some(200)
        );

        // M45: Per-app network egress firewall isolates browser (`allow_web`) from denied app.
        let browser = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 31),
            is_admin: false,
        };
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: browser.subject,
                    scope: ResourceScope::service("net").unwrap(),
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(5000),
                    snapshot_name: None,
                },
                18,
            )
            .unwrap();
        let bind_browser = CallRequest {
            service: String::from("net"),
            action: String::from("set_app_policy"),
            resource: String::from("service:net"),
            args: vec![
                (String::from("target"), Value::Str(String::from("31"))),
                (
                    String::from("policy"),
                    Value::Str(String::from("bind_role")),
                ),
                (String::from("role"), Value::Str(String::from("browser"))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(engine.handle_call(ADMIN, &bind_browser, 19).status, Ok(()));

        // Deny AGENT (PID 7) at the per-app firewall even though it holds a service:net grant
        // and global egress is enabled.
        let deny_agent = CallRequest {
            service: String::from("net"),
            action: String::from("set_app_policy"),
            resource: String::from("service:net"),
            args: vec![
                (String::from("target"), Value::Str(String::from("7"))),
                (String::from("policy"), Value::Str(String::from("deny"))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(engine.handle_call(ADMIN, &deny_agent, 20).status, Ok(()));

        let blocked = engine.handle_call(AGENT, &post_req, 21);
        assert_eq!(blocked.status, Err(RBusError::Denied));
        assert_eq!(
            blocked.payload.get("error").and_then(Value::as_str),
            Some("app_egress_denied")
        );

        // Browser (PID 31, role `browser` = `allow_web`) succeeds on the exact same endpoint!
        let browser_ok = engine.handle_call(browser, &get_req, 22);
        assert_eq!(browser_ok.status, Ok(()));
        assert_eq!(
            browser_ok.payload.get("status").and_then(Value::as_u64),
            Some(200)
        );

        let listed = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("list_app_policies"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            23,
        );
        assert_eq!(listed.status, Ok(()));
        assert_eq!(
            listed.payload.get("total_allowed").and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(
            listed.payload.get("total_blocked").and_then(Value::as_u64),
            Some(1)
        );
    }

    struct MockUi {
        windows: Vec<crate::ui_client::UiWindowSummary>,
        trees: BTreeMap<u32, Vec<UiNode>>,
        events: BTreeMap<u32, Vec<(u32, String, String)>>,
        launches: Vec<String>,
        clipboard: String,
        keymap_mode: u8,
        next_id: u32,
        blits: u64,
    }

    impl MockUi {
        fn new() -> Self {
            Self {
                windows: Vec::new(),
                trees: BTreeMap::new(),
                events: BTreeMap::new(),
                launches: Vec::new(),
                clipboard: String::new(),
                keymap_mode: 0,
                next_id: 1,
                blits: 1,
            }
        }
    }

    impl UiBackend for MockUi {
        fn info(&mut self) -> Result<crate::ui_client::UiInfo, UiCallError> {
            Ok(crate::ui_client::UiInfo {
                width: 1024,
                height: 768,
                bpp: 32,
                gop: true,
                gpu_accel: false,
                windows: self.windows.len() as u64,
                blits: self.blits,
            })
        }

        fn list_windows(&mut self) -> Result<Vec<crate::ui_client::UiWindowSummary>, UiCallError> {
            Ok(self.windows.clone())
        }

        fn open_window(
            &mut self,
            owner_pid: u64,
            title: &str,
            x: i32,
            y: i32,
            w: u32,
            h: u32,
        ) -> Result<u32, UiCallError> {
            let id = self.next_id;
            self.next_id += 1;
            for win in &mut self.windows {
                win.active = false;
            }
            self.windows.push(crate::ui_client::UiWindowSummary {
                id,
                owner_pid,
                title: String::from(title),
                x,
                y,
                w,
                h,
                active: true,
                visible: true,
            });
            self.blits += 1;
            Ok(id)
        }

        fn activate_window(&mut self, window_id: u32) -> Result<(), UiCallError> {
            if !self.windows.iter().any(|w| w.id == window_id) {
                return Err(UiCallError::new(RBusError::NotFound, "not_found"));
            }
            for win in &mut self.windows {
                win.active = win.id == window_id;
            }
            Ok(())
        }

        fn close_window(
            &mut self,
            window_id: u32,
            caller_pid: u64,
            is_admin: bool,
        ) -> Result<(), UiCallError> {
            let pos = self
                .windows
                .iter()
                .position(|w| w.id == window_id)
                .ok_or(UiCallError::new(RBusError::NotFound, "not_found"))?;
            if !is_admin && self.windows[pos].owner_pid != caller_pid {
                return Err(UiCallError::new(RBusError::Denied, "unauthorized"));
            }
            self.windows.remove(pos);
            self.trees.remove(&window_id);
            self.events.remove(&window_id);
            Ok(())
        }

        fn set_scene(
            &mut self,
            window_id: u32,
            caller_pid: u64,
            is_admin: bool,
            nodes: &[UiNode],
            _cmds: &[UiSceneCmd],
        ) -> Result<crate::ui_client::UiSceneResult, UiCallError> {
            let win = self
                .windows
                .iter()
                .find(|w| w.id == window_id)
                .ok_or(UiCallError::new(RBusError::NotFound, "not_found"))?;
            if !is_admin && win.owner_pid != caller_pid {
                return Err(UiCallError::new(RBusError::Denied, "unauthorized"));
            }
            self.trees.insert(window_id, nodes.to_vec());
            self.blits += 1;
            Ok(crate::ui_client::UiSceneResult {
                replaced_chars: 0,
                blits: self.blits,
            })
        }

        fn get_tree(&mut self, window_id: u32) -> Result<Vec<UiNode>, UiCallError> {
            if !self.windows.iter().any(|w| w.id == window_id) {
                return Err(UiCallError::new(RBusError::NotFound, "not_found"));
            }
            Ok(self.trees.get(&window_id).cloned().unwrap_or_default())
        }

        fn dispatch_action(
            &mut self,
            window_id: u32,
            node_id: u32,
            action: &str,
            arg: &str,
        ) -> Result<u64, UiCallError> {
            if !self.windows.iter().any(|w| w.id == window_id) {
                return Err(UiCallError::new(RBusError::NotFound, "not_found"));
            }
            let q = self.events.entry(window_id).or_default();
            q.push((node_id, String::from(action), String::from(arg)));
            Ok(q.len() as u64)
        }

        fn poll_event(
            &mut self,
            window_id: u32,
            caller_pid: u64,
            is_admin: bool,
        ) -> Result<crate::ui_client::UiEvent, UiCallError> {
            let win = self
                .windows
                .iter()
                .find(|w| w.id == window_id)
                .ok_or(UiCallError::new(RBusError::NotFound, "not_found"))?;
            if !is_admin && win.owner_pid != caller_pid {
                return Err(UiCallError::new(RBusError::Denied, "unauthorized"));
            }
            if let Some(q) = self.events.get_mut(&window_id)
                && !q.is_empty()
            {
                let (node_id, action, arg) = q.remove(0);
                return Ok(crate::ui_client::UiEvent {
                    has_event: true,
                    node_id,
                    action,
                    arg,
                });
            }
            Ok(crate::ui_client::UiEvent {
                has_event: false,
                node_id: 0,
                action: String::new(),
                arg: String::new(),
            })
        }

        fn capture(
            &mut self,
            window_id: u32,
            auth_x: i32,
            auth_y: i32,
            auth_w: u32,
            auth_h: u32,
            x: i32,
            y: i32,
            w: u32,
            h: u32,
        ) -> Result<crate::ui_client::UiCapture, UiCallError> {
            let win = self
                .windows
                .iter()
                .find(|win| win.id == window_id)
                .ok_or(UiCallError::new(RBusError::NotFound, "window_not_found"))?;
            if w == 0 || h == 0 {
                return Err(UiCallError::new(RBusError::Denied, "capture_out_of_bounds"));
            }
            let inside_win = auth_x >= win.x
                && auth_y >= win.y
                && auth_x + auth_w as i32 <= win.x + win.w as i32
                && auth_y + auth_h as i32 <= win.y + win.h as i32;
            let inside_auth = x >= auth_x
                && y >= auth_y
                && x + w as i32 <= auth_x + auth_w as i32
                && y + h as i32 <= auth_y + auth_h as i32;
            if !inside_win || !inside_auth {
                return Err(UiCallError::new(RBusError::Denied, "capture_unauthorized"));
            }
            Ok(crate::ui_client::UiCapture {
                width: w,
                height: h,
                hash: 0xABCD_1234,
                non_bg_pixels: 256,
                distinct_colors: 4,
            })
        }

        fn cursor(&mut self) -> Result<crate::ui_client::CursorInfo, UiCallError> {
            Ok(crate::ui_client::CursorInfo {
                x: 320,
                y: 240,
                left_down: true,
                visible: true,
                input_devices: 2,
                events_received: 17,
            })
        }

        fn resize_window(
            &mut self,
            window_id: u32,
            w: u32,
            h: u32,
        ) -> Result<(u32, u32), UiCallError> {
            let win = self
                .windows
                .iter_mut()
                .find(|win| win.id == window_id)
                .ok_or(UiCallError::new(RBusError::NotFound, "not_found"))?;
            win.w = w.clamp(160, 1024);
            win.h = h.clamp(100, 744);
            self.blits += 1;
            Ok((win.w, win.h))
        }

        fn poll_launch(&mut self) -> Result<Option<String>, UiCallError> {
            if self.launches.is_empty() {
                Ok(None)
            } else {
                Ok(Some(self.launches.remove(0)))
            }
        }

        fn clipboard_set(&mut self, text: &str) -> Result<u64, UiCallError> {
            self.clipboard = String::from(text);
            Ok(self.clipboard.len() as u64)
        }

        fn clipboard_get(&mut self) -> Result<String, UiCallError> {
            Ok(self.clipboard.clone())
        }

        fn present_surface(
            &mut self,
            window_id: u32,
            caller_pid: u64,
            is_admin: bool,
            width: u32,
            height: u32,
            stride_pixels: u32,
            _scale: u32,
            argb_bytes: &[u8],
        ) -> Result<u64, UiCallError> {
            let win = self
                .windows
                .iter()
                .find(|w| w.id == window_id)
                .ok_or(UiCallError::new(RBusError::NotFound, "not_found"))?;
            if !is_admin && win.owner_pid != caller_pid {
                return Err(UiCallError::new(RBusError::Denied, "unauthorized"));
            }
            let stride = if stride_pixels == 0 {
                width
            } else {
                stride_pixels
            };
            let needed = (stride as usize)
                .checked_mul(height as usize)
                .and_then(|n| n.checked_mul(4))
                .ok_or(UiCallError::new(RBusError::TooLarge, "bounds"))?;
            if width == 0 || height == 0 || stride < width || argb_bytes.len() < needed {
                return Err(UiCallError::new(RBusError::Invalid, "invalid"));
            }
            self.blits += 1;
            Ok(self.blits)
        }

        fn screenshot(&mut self) -> Result<(u32, u32, Vec<u8>), UiCallError> {
            Ok((640, 400, b"\x89PNG\r\n\x1a\nmock-png".to_vec()))
        }

        fn keymap(&mut self, layout: Option<&str>) -> Result<String, UiCallError> {
            match layout {
                Some("us") => {
                    self.keymap_mode = 0;
                    Ok(String::from("us"))
                }
                Some("es") => {
                    self.keymap_mode = 1;
                    Ok(String::from("es"))
                }
                None => Ok(String::from(if self.keymap_mode == 1 {
                    "es"
                } else {
                    "us"
                })),
                Some(_) => Err(UiCallError::new(RBusError::Invalid, "invalid_keymap")),
            }
        }
    }

    #[test]
    fn ui_service_enforces_authority_owner_isolation_and_capture_denials() {
        const OTHER_TAB: CallerContext = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 19),
            is_admin: false,
        };

        let mut engine = seeded_engine();

        // Unattached UI backend returns Unsupported + ui_unavailable.
        let info_req = CallRequest {
            service: String::from("ui"),
            action: String::from("info"),
            resource: String::from("service:ui"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let unattached = engine.handle_call(ADMIN, &info_req, 10);
        assert_eq!(unattached.status, Err(RBusError::Unsupported));
        assert_eq!(
            unattached.payload.get("error").and_then(Value::as_str),
            Some("ui_unavailable")
        );

        engine.attach_ui(Box::new(MockUi::new()));

        // Non-admin without service:ui grant is denied.
        assert_eq!(
            engine.handle_call(AGENT, &info_req, 11).status,
            Err(RBusError::Denied)
        );

        // Grant AGENT and OTHER_TAB scoped service:ui authority.
        for subj in [AGENT.subject, OTHER_TAB.subject] {
            engine
                .handle_grant_issue(
                    ADMIN,
                    GrantIssuePayload {
                        subject: subj,
                        scope: ResourceScope::service("ui").unwrap(),
                        actions: ActionMask::READ
                            | ActionMask::CREATE
                            | ActionMask::WRITE
                            | ActionMask::DELETE,
                        autonomy: AutonomyMode::Delegated,
                        confirmation: ConfirmationPolicy::None,
                        expires_tick: Some(5000),
                        snapshot_name: None,
                    },
                    12,
                )
                .unwrap();
        }

        let info_ok = engine.handle_call(AGENT, &info_req, 13);
        assert_eq!(info_ok.status, Ok(()));
        assert_eq!(
            info_ok.payload.get("gop").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            info_ok.payload.get("width").and_then(Value::as_u64),
            Some(1024)
        );

        let cursor_req = CallRequest {
            service: String::from("ui"),
            action: String::from("cursor"),
            resource: String::from("service:ui"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let cursor_ok = engine.handle_call(AGENT, &cursor_req, 13);
        assert_eq!(cursor_ok.status, Ok(()));
        assert_eq!(
            cursor_ok.payload.get("x").and_then(Value::as_u64),
            Some(320)
        );
        assert_eq!(
            cursor_ok.payload.get("y").and_then(Value::as_u64),
            Some(240)
        );
        assert_eq!(
            cursor_ok.payload.get("left_down").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            cursor_ok.payload.get("visible").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            cursor_ok
                .payload
                .get("input_devices")
                .and_then(Value::as_u64),
            Some(2)
        );
        assert_eq!(
            cursor_ok
                .payload
                .get("events_received")
                .and_then(Value::as_u64),
            Some(17)
        );

        // AGENT opens window 1 -> owner_pid bound to AGENT.subject.pid.
        let open_req = CallRequest {
            service: String::from("ui"),
            action: String::from("open"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("title"), Value::Str(String::from("Tab 1"))),
                (String::from("x"), Value::U64(20)),
                (String::from("y"), Value::U64(20)),
                (String::from("w"), Value::U64(300)),
                (String::from("h"), Value::U64(200)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let open_resp = engine.handle_call(AGENT, &open_req, 14);
        assert_eq!(open_resp.status, Ok(()));
        assert_eq!(
            open_resp.payload.get("window_id").and_then(Value::as_u64),
            Some(1)
        );

        // Cross-owner tab cannot set_scene, poll_event, or close AGENT's window.
        let scene_req = CallRequest {
            service: String::from("ui"),
            action: String::from("set_scene"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("window_id"), Value::U64(1)),
                (
                    String::from("nodes"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("id"), Value::U64(1)),
                        (String::from("role"), Value::Str(String::from("button"))),
                        (String::from("name"), Value::Str(String::from("Go"))),
                        (String::from("x"), Value::U64(8)),
                        (String::from("y"), Value::U64(8)),
                        (String::from("w"), Value::U64(60)),
                        (String::from("h"), Value::U64(24)),
                    ])]),
                ),
                (
                    String::from("cmds"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("kind"), Value::Str(String::from("text"))),
                        (String::from("x"), Value::U64(10)),
                        (String::from("y"), Value::U64(10)),
                        (String::from("color"), Value::U64(0xFF00_0000)),
                        (String::from("text"), Value::Str(String::from("Hola"))),
                    ])]),
                ),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(OTHER_TAB, &scene_req, 15).status,
            Err(RBusError::Denied)
        );
        let poll_req = CallRequest {
            service: String::from("ui"),
            action: String::from("poll_event"),
            resource: String::from("service:ui"),
            args: vec![(String::from("window_id"), Value::U64(1))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(OTHER_TAB, &poll_req, 16).status,
            Err(RBusError::Denied)
        );

        // Gate G4: ui.present_surface enforces owner isolation and advances compositor blits.
        let present_req = CallRequest {
            service: String::from("ui"),
            action: String::from("present_surface"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("window_id"), Value::U64(1)),
                (String::from("width"), Value::U64(2)),
                (String::from("height"), Value::U64(2)),
                (String::from("argb"), Value::Bytes(vec![0xFF; 16])),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(OTHER_TAB, &present_req, 16).status,
            Err(RBusError::Denied)
        );
        let present_ok = engine.handle_call(AGENT, &present_req, 16);
        assert_eq!(present_ok.status, Ok(()));
        assert_eq!(present_ok.payload.get("width"), Some(&Value::U64(2)));
        assert_eq!(present_ok.payload.get("height"), Some(&Value::U64(2)));
        assert!(
            present_ok
                .payload
                .get("blits")
                .and_then(Value::as_u64)
                .is_some_and(|b| b >= 1)
        );
        let close_req = CallRequest {
            service: String::from("ui"),
            action: String::from("close"),
            resource: String::from("service:ui"),
            args: vec![(String::from("window_id"), Value::U64(1))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(OTHER_TAB, &close_req, 17).status,
            Err(RBusError::Denied)
        );

        // Owner sets scene, dispatches action, polls event cleanly.
        let scene_ok = engine.handle_call(AGENT, &scene_req, 18);
        assert_eq!(scene_ok.status, Ok(()));
        assert_eq!(
            scene_ok
                .payload
                .get("replaced_chars")
                .and_then(Value::as_u64),
            Some(0)
        );

        let action_req = CallRequest {
            service: String::from("ui"),
            action: String::from("action"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("window_id"), Value::U64(1)),
                (String::from("node_id"), Value::U64(1)),
                (String::from("action"), Value::Str(String::from("click"))),
                (String::from("arg"), Value::Str(String::new())),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(engine.handle_call(ADMIN, &action_req, 19).status, Ok(()));

        let polled = engine.handle_call(AGENT, &poll_req, 20);
        assert_eq!(polled.status, Ok(()));
        assert_eq!(
            polled.payload.get("has_event").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            polled.payload.get("node_id").and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(
            polled.payload.get("action").and_then(Value::as_str),
            Some("click")
        );

        // Authorized capture succeeds; unauthorized & OOB captures return exact Str payload!
        let cap_ok_req = CallRequest {
            service: String::from("ui"),
            action: String::from("capture"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("window_id"), Value::U64(1)),
                (String::from("auth_x"), Value::U64(20)),
                (String::from("auth_y"), Value::U64(20)),
                (String::from("auth_w"), Value::U64(300)),
                (String::from("auth_h"), Value::U64(200)),
                (String::from("x"), Value::U64(24)),
                (String::from("y"), Value::U64(24)),
                (String::from("w"), Value::U64(100)),
                (String::from("h"), Value::U64(80)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let cap_ok = engine.handle_call(ADMIN, &cap_ok_req, 21);
        assert_eq!(cap_ok.status, Ok(()));
        assert_eq!(
            cap_ok.payload.get("non_bg_pixels").and_then(Value::as_u64),
            Some(256)
        );

        let cap_unauth_req = CallRequest {
            service: String::from("ui"),
            action: String::from("capture"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("window_id"), Value::U64(1)),
                (String::from("auth_x"), Value::U64(20)),
                (String::from("auth_y"), Value::U64(20)),
                (String::from("auth_w"), Value::U64(100)),
                (String::from("auth_h"), Value::U64(100)),
                (String::from("x"), Value::U64(20)),
                (String::from("y"), Value::U64(20)),
                (String::from("w"), Value::U64(200)),
                (String::from("h"), Value::U64(100)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let cap_unauth = engine.handle_call(ADMIN, &cap_unauth_req, 22);
        assert_eq!(cap_unauth.status, Err(RBusError::Denied));
        assert_eq!(
            cap_unauth.payload,
            Value::Str(String::from("capture_unauthorized"))
        );

        let cap_oob_req = CallRequest {
            service: String::from("ui"),
            action: String::from("capture"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("window_id"), Value::U64(1)),
                (String::from("auth_x"), Value::U64(20)),
                (String::from("auth_y"), Value::U64(20)),
                (String::from("auth_w"), Value::U64(300)),
                (String::from("auth_h"), Value::U64(200)),
                (String::from("x"), Value::U64(20)),
                (String::from("y"), Value::U64(20)),
                (String::from("w"), Value::U64(0)),
                (String::from("h"), Value::U64(80)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let cap_oob = engine.handle_call(ADMIN, &cap_oob_req, 23);
        assert_eq!(cap_oob.status, Err(RBusError::Denied));
        assert_eq!(
            cap_oob.payload,
            Value::Str(String::from("capture_out_of_bounds"))
        );

        // Owner closes window cleanly.
        assert_eq!(engine.handle_call(AGENT, &close_req, 24).status, Ok(()));
    }

    #[test]
    fn ui_resize_and_admin_only_poll_launch() {
        let mut engine = seeded_engine();
        let mut mock_ui = MockUi::new();
        mock_ui.launches.push(String::from("files"));
        mock_ui.launches.push(String::from("browser"));
        engine.attach_ui(Box::new(mock_ui));

        // Grant AGENT R|W|C|D on service:ui (no ADMIN).
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::service("ui").unwrap(),
                    actions: ActionMask::READ
                        | ActionMask::WRITE
                        | ActionMask::CREATE
                        | ActionMask::DELETE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(5000),
                    snapshot_name: None,
                },
                10,
            )
            .unwrap();

        // Open a window and resize it via ui.resize (ActionMask::WRITE).
        let open_req = CallRequest {
            service: String::from("ui"),
            action: String::from("open"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("title"), Value::Str(String::from("ResizeMe"))),
                (String::from("x"), Value::U64(40)),
                (String::from("y"), Value::U64(40)),
                (String::from("w"), Value::U64(300)),
                (String::from("h"), Value::U64(200)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let open_resp = engine.handle_call(AGENT, &open_req, 11);
        assert_eq!(open_resp.status, Ok(()));
        let wid = open_resp
            .payload
            .get("window_id")
            .and_then(Value::as_u64)
            .unwrap();

        let resize_req = CallRequest {
            service: String::from("ui"),
            action: String::from("resize"),
            resource: String::from("service:ui"),
            args: vec![
                (String::from("window_id"), Value::U64(wid)),
                (String::from("w"), Value::U64(480)),
                (String::from("h"), Value::U64(320)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resize_resp = engine.handle_call(AGENT, &resize_req, 12);
        assert_eq!(resize_resp.status, Ok(()));
        assert_eq!(
            resize_resp.payload.get("w").and_then(Value::as_u64),
            Some(480)
        );
        assert_eq!(
            resize_resp.payload.get("h").and_then(Value::as_u64),
            Some(320)
        );

        // Non-admin caller without ADMIN is denied ui.poll_launch!
        let poll_launch_req = CallRequest {
            service: String::from("ui"),
            action: String::from("poll_launch"),
            resource: String::from("service:ui"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &poll_launch_req, 13).status,
            Err(RBusError::Denied)
        );

        // Even if a non-admin subject holds an ADMIN bit grant, poll_launch stays admin-only.
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::service("ui").unwrap(),
                    actions: ActionMask::ADMIN,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(5000),
                    snapshot_name: None,
                },
                14,
            )
            .unwrap();
        assert_eq!(
            engine.handle_call(AGENT, &poll_launch_req, 15).status,
            Err(RBusError::Denied)
        );

        // Admin caller drains launch queue in FIFO order, then sees has_launch=false.
        let p1 = engine.handle_call(ADMIN, &poll_launch_req, 16);
        assert_eq!(p1.status, Ok(()));
        assert_eq!(
            p1.payload.get("has_launch").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(p1.payload.get("app").and_then(Value::as_str), Some("files"));

        let p2 = engine.handle_call(ADMIN, &poll_launch_req, 17);
        assert_eq!(p2.status, Ok(()));
        assert_eq!(
            p2.payload.get("has_launch").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            p2.payload.get("app").and_then(Value::as_str),
            Some("browser")
        );

        let p3 = engine.handle_call(ADMIN, &poll_launch_req, 18);
        assert_eq!(p3.status, Ok(()));
        assert_eq!(
            p3.payload.get("has_launch").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(p3.payload.get("app").and_then(Value::as_str), Some(""));
    }

    #[test]
    fn live_confirmation_required_approval_queue_enforces_single_use_admin_only_and_deny() {
        let mut fs = MockFs::new();
        fs.seed_file("/work/alpha/doc.txt", b"initial\n");
        let mut engine = BrokerEngine::new(fs);

        // Issue grant with `ConfirmationPolicy::Required`.
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::workspace("/work/alpha").unwrap(),
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::Required,
                    expires_tick: Some(5000),
                    snapshot_name: None,
                },
                10,
            )
            .unwrap();

        let write_req = CallRequest {
            service: String::from("vfs"),
            action: String::from("write"),
            resource: String::from("/work/alpha/doc.txt"),
            args: vec![
                (
                    String::from("path"),
                    Value::Str(String::from("/work/alpha/doc.txt")),
                ),
                (
                    String::from("content"),
                    Value::Str(String::from("approved-write\n")),
                ),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };

        // 1. First unconfirmed call queues pending approval_id=1 and returns ConfirmationRequired.
        let r1 = engine.handle_call(AGENT, &write_req, 11);
        assert_eq!(r1.status, Err(RBusError::ConfirmationRequired));
        let approval_id = r1
            .payload
            .get("approval_id")
            .and_then(Value::as_u64)
            .unwrap();
        assert_eq!(approval_id, 1);

        // Retrying before approval deduplicates to the exact same pending ticket id=1.
        let r1_dup = engine.handle_call(AGENT, &write_req, 12);
        assert_eq!(r1_dup.status, Err(RBusError::ConfirmationRequired));
        assert_eq!(
            r1_dup.payload.get("approval_id").and_then(Value::as_u64),
            Some(1)
        );

        // 2. Non-admin agent CANNOT self-approve!
        let self_approve = CallRequest {
            service: String::from("approval"),
            action: String::from("approve"),
            resource: String::from("service:approval"),
            args: vec![(String::from("id"), Value::U64(approval_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &self_approve, 13).status,
            Err(RBusError::Denied)
        );

        // 3. Human admin inspects `approval.list` and approves ticket #1.
        let list_req = CallRequest {
            service: String::from("approval"),
            action: String::from("list"),
            resource: String::from("service:approval"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let listed = engine.handle_call(ADMIN, &list_req, 14);
        assert_eq!(listed.status, Ok(()));
        let entries = listed
            .payload
            .get("entries")
            .and_then(Value::as_list)
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].get("state").and_then(Value::as_str),
            Some("pending")
        );

        let approve_resp = engine.handle_call(ADMIN, &self_approve, 15);
        assert_eq!(approve_resp.status, Ok(()));
        assert_eq!(
            approve_resp.payload.get("state").and_then(Value::as_str),
            Some("approved")
        );

        // 4. Agent retry now succeeds ONCE and consumes ticket #1!
        let r2 = engine.handle_call(AGENT, &write_req, 16);
        assert_eq!(r2.status, Ok(()));
        assert_eq!(
            engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
            b"approved-write\n"
        );

        // 5. Replay is blocked again (single-use ticket consumed) -> queues ticket #2!
        let r3 = engine.handle_call(AGENT, &write_req, 17);
        assert_eq!(r3.status, Err(RBusError::ConfirmationRequired));
        let id2 = r3
            .payload
            .get("approval_id")
            .and_then(Value::as_u64)
            .unwrap();
        assert_eq!(id2, 2);

        // 6. Admin denies ticket #2 -> stays denied and retry never runs.
        let deny_req = CallRequest {
            service: String::from("approval"),
            action: String::from("deny"),
            resource: String::from("service:approval"),
            args: vec![(String::from("id"), Value::U64(id2))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let denied = engine.handle_call(ADMIN, &deny_req, 18);
        assert_eq!(denied.status, Ok(()));
        assert_eq!(
            denied.payload.get("state").and_then(Value::as_str),
            Some("denied")
        );
        assert_eq!(
            engine.handle_call(AGENT, &write_req, 19).status,
            Err(RBusError::ConfirmationRequired)
        );
    }

    struct MockAudio {
        volume: u8,
        tones: u64,
        frames: u64,
    }

    impl AudioBackend for MockAudio {
        fn info(&mut self) -> Result<crate::audio_client::AudioStatus, AudioCallError> {
            Ok(crate::audio_client::AudioStatus {
                streams: 2,
                output_stream_id: 0,
                volume_pct: self.volume,
                sample_rate: 48_000,
                channels: 2,
                tones_played: self.tones,
                frames_sent: self.frames,
            })
        }

        fn set_volume(&mut self, level: u8) -> Result<u8, AudioCallError> {
            self.volume = level.min(100);
            Ok(self.volume)
        }

        fn play_tone(
            &mut self,
            _freq_hz: u32,
            duration_ms: u32,
        ) -> Result<(u64, u64), AudioCallError> {
            let frames = (48_000 * u64::from(duration_ms)) / 1000;
            self.tones += 1;
            self.frames += frames;
            Ok((frames, self.tones))
        }

        fn play_pcm(&mut self, pcm_s16le_48k_stereo: &[u8]) -> Result<(u64, u64), AudioCallError> {
            let frames = (pcm_s16le_48k_stereo.len() / 4) as u64;
            self.tones += 1;
            self.frames += frames;
            Ok((frames, self.tones))
        }
    }

    #[test]
    fn audio_keymap_and_vault_services_enforce_authority_and_roundtrip() {
        let mut engine = seeded_engine();
        engine.attach_ui(Box::new(MockUi::new()));
        engine.attach_audio(Box::new(MockAudio {
            volume: 80,
            tones: 0,
            frames: 0,
        }));

        // ui.keymap switch US -> ES -> query
        let es_req = CallRequest {
            service: String::from("ui"),
            action: String::from("keymap"),
            resource: String::from("service:ui"),
            args: vec![(String::from("layout"), Value::Str(String::from("es")))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let es_resp = engine.handle_call(ADMIN, &es_req, 10);
        assert_eq!(es_resp.status, Ok(()));
        assert_eq!(
            es_resp.payload.get("keymap").and_then(Value::as_str),
            Some("es")
        );

        // audio.* denied to ungranted AGENT, allowed to ADMIN.
        let audio_info = CallRequest {
            service: String::from("audio"),
            action: String::from("info"),
            resource: String::from("service:audio"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &audio_info, 11).status,
            Err(RBusError::Denied)
        );
        let a_info = engine.handle_call(ADMIN, &audio_info, 12);
        assert_eq!(a_info.status, Ok(()));
        assert_eq!(
            a_info.payload.get("streams").and_then(Value::as_u64),
            Some(2)
        );
        let tone_req = CallRequest {
            service: String::from("audio"),
            action: String::from("tone"),
            resource: String::from("service:audio"),
            args: vec![
                (String::from("freq_hz"), Value::U64(440)),
                (String::from("duration_ms"), Value::U64(50)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let tone_resp = engine.handle_call(ADMIN, &tone_req, 13);
        assert_eq!(tone_resp.status, Ok(()));
        assert_eq!(
            tone_resp.payload.get("tones").and_then(Value::as_u64),
            Some(1)
        );

        // vfs.vault_unlock / status / lock / wrong passphrase rejection.
        let unlock = CallRequest {
            service: String::from("vfs"),
            action: String::from("vault_unlock"),
            resource: String::from("/vault"),
            args: vec![(
                String::from("passphrase"),
                Value::Str(String::from("open-sesame")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &unlock, 14).status,
            Err(RBusError::Denied)
        );
        let u1 = engine.handle_call(ADMIN, &unlock, 15);
        assert_eq!(u1.status, Ok(()));
        assert_eq!(
            u1.payload.get("created").and_then(Value::as_bool),
            Some(true)
        );

        let lock = CallRequest {
            service: String::from("vfs"),
            action: String::from("vault_lock"),
            resource: String::from("/vault"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(engine.handle_call(ADMIN, &lock, 16).status, Ok(()));

        let bad_unlock = CallRequest {
            service: String::from("vfs"),
            action: String::from("vault_unlock"),
            resource: String::from("/vault"),
            args: vec![(
                String::from("passphrase"),
                Value::Str(String::from("wrong")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(ADMIN, &bad_unlock, 17).status,
            Err(RBusError::Denied)
        );
    }

    #[test]
    fn net_firewall_profiles_and_list_egress_enforce_admin_authority() {
        use crate::net_client::{EgressListResult, HttpsResult, NetInfo};

        struct StatefulNet {
            rules: Vec<String>,
        }

        impl NetBackend for StatefulNet {
            fn info(&mut self) -> Result<NetInfo, NetCallError> {
                Ok(NetInfo {
                    ip: [10, 0, 2, 15],
                    netmask: [255, 255, 255, 0],
                    gateway: [10, 0, 2, 2],
                    dns_server: [10, 0, 2, 3],
                    mac: [0x52, 0x54, 0x00, 0xaa, 0xbb, 0x28],
                    dhcp_acquired: true,
                    rules: self.rules.len() as u64,
                    anchors: 1,
                })
            }

            fn set_trust(
                &mut self,
                ca_der: &[u8],
                now_unix_secs: u64,
            ) -> Result<(u64, u64), NetCallError> {
                Ok((ca_der.len() as u64, now_unix_secs))
            }

            fn allow_egress(
                &mut self,
                host: Option<&str>,
                protocol: Protocol,
                port: u16,
                ip: Option<[u8; 4]>,
            ) -> Result<u64, NetCallError> {
                let target = match (host, ip) {
                    (Some(h), _) => String::from(h),
                    (None, Some(a)) => format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
                    (None, None) => String::from("*"),
                };
                let proto = match protocol {
                    Protocol::Udp => "udp",
                    Protocol::Tcp => "tcp",
                    Protocol::Https => "https",
                };
                self.rules.push(format!("{proto} {target}:{port}"));
                Ok(self.rules.len() as u64)
            }

            fn clear_egress(&mut self) -> Result<(), NetCallError> {
                self.rules.clear();
                Ok(())
            }

            fn list_egress(&mut self) -> Result<EgressListResult, NetCallError> {
                Ok(EgressListResult {
                    rules: self.rules.clone(),
                    dns_cache_entries: 1,
                    dns_cache_hits: 3,
                })
            }

            fn dns_resolve(
                &mut self,
                _host: &str,
                _dns_ip: [u8; 4],
                _dns_port: u16,
            ) -> Result<[u8; 4], NetCallError> {
                Ok([10, 0, 2, 2])
            }

            fn https_request(
                &mut self,
                _method: HttpMethod,
                _host: &str,
                _ip: Option<[u8; 4]>,
                _port: u16,
                _path: &str,
                _body: &[u8],
            ) -> Result<HttpsResult, NetCallError> {
                Ok(HttpsResult {
                    status: 200,
                    body: Vec::new(),
                })
            }
        }

        let mut engine = seeded_engine();
        engine.attach_net(Box::new(StatefulNet { rules: Vec::new() }));

        // Non-admin with READ-only grant can inspect rules, but cannot change profile.
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::service("net").unwrap(),
                    actions: ActionMask::READ,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(1_000),
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();
        let list_req = CallRequest {
            service: String::from("net"),
            action: String::from("list_egress"),
            resource: String::from("service:net"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(engine.handle_call(AGENT, &list_req, 2).status, Ok(()));

        let set_pub = CallRequest {
            service: String::from("net"),
            action: String::from("set_profile"),
            resource: String::from("service:net"),
            args: vec![(
                String::from("profile"),
                Value::Str(String::from("public_web")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &set_pub, 3).status,
            Err(RBusError::Denied)
        );

        // Admin applies public_web -> DNS + HTTPS *:443 + NTP *:123 installed and persisted.
        let applied = engine.handle_call(ADMIN, &set_pub, 4);
        assert_eq!(applied.status, Ok(()));
        assert_eq!(
            applied.payload.get("rules").and_then(Value::as_u64),
            Some(4)
        );
        let listed = engine.handle_call(ADMIN, &list_req, 5);
        assert_eq!(listed.status, Ok(()));
        assert_eq!(
            listed.payload.get("profile").and_then(Value::as_str),
            Some("public_web")
        );
        assert_eq!(
            listed.payload.get("dns_cache_hits").and_then(Value::as_u64),
            Some(3)
        );
        let persisted = engine.fs.read_file("/etc/net/config.cfg").unwrap();
        assert_eq!(persisted, b"profile=public_dhcp\n");
    }

    #[test]
    fn audio_play_wav_enforces_vfs_read_grant_and_streams_pcm() {
        let mut engine = seeded_engine();
        engine.attach_audio(Box::new(MockAudio {
            volume: 80,
            tones: 0,
            frames: 0,
        }));

        // Build a valid 24 kHz 16-bit mono 10 ms WAV (240 source frames -> 480 output frames @ 48 kHz).
        let mut pcm = Vec::new();
        for i in 0..240i16 {
            pcm.extend_from_slice(&(i * 40).to_le_bytes());
        }
        let mut wav = Vec::new();
        let body_len = 4 + 24 + 8 + pcm.len();
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&(body_len as u32).to_le_bytes());
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
        wav.extend_from_slice(&1u16.to_le_bytes()); // mono
        wav.extend_from_slice(&24_000u32.to_le_bytes());
        wav.extend_from_slice(&48_000u32.to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
        wav.extend_from_slice(&pcm);
        engine
            .fs
            .write_file("/work/alpha/beep.wav", &wav, false)
            .unwrap();
        let _ = engine.fs.mkdir("/etc");
        engine
            .fs
            .write_file("/etc/secret.wav", &wav, false)
            .unwrap();

        // Grant AGENT audio READ|WRITE and VFS READ strictly on /work/alpha.
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::service("audio").unwrap(),
                    actions: ActionMask::READ | ActionMask::WRITE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(1_000),
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::workspace("/work/alpha").unwrap(),
                    actions: ActionMask::READ,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(1_000),
                    snapshot_name: None,
                },
                2,
            )
            .unwrap();

        // Attempting to inspect/play outside granted VFS scope is strictly DENIED.
        let denied_req = CallRequest {
            service: String::from("audio"),
            action: String::from("play_wav"),
            resource: String::from("service:audio"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/etc/secret.wav")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &denied_req, 3).status,
            Err(RBusError::Denied)
        );

        // Authorized wav_info + play_wav succeeds and resamples 24k mono -> 48k stereo (480 frames).
        let info_req = CallRequest {
            service: String::from("audio"),
            action: String::from("wav_info"),
            resource: String::from("service:audio"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/work/alpha/beep.wav")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let info_resp = engine.handle_call(AGENT, &info_req, 4);
        assert_eq!(info_resp.status, Ok(()));
        assert_eq!(
            info_resp.payload.get("sample_rate").and_then(Value::as_u64),
            Some(24_000)
        );
        assert_eq!(
            info_resp.payload.get("duration_ms").and_then(Value::as_u64),
            Some(10)
        );

        let play_req = CallRequest {
            service: String::from("audio"),
            action: String::from("play_wav"),
            resource: String::from("service:audio"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/work/alpha/beep.wav")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let play_resp = engine.handle_call(AGENT, &play_req, 5);
        assert_eq!(play_resp.status, Ok(()));
        assert_eq!(
            play_resp.payload.get("frames").and_then(Value::as_u64),
            Some(480)
        );
        assert_eq!(
            play_resp.payload.get("tones").and_then(Value::as_u64),
            Some(1)
        );
    }

    #[test]
    fn audit_grants_and_revoke_pid_enforce_admin_and_strip_subject() {
        let mut engine = seeded_engine();
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::workspace("/work/alpha").unwrap(),
                    actions: ActionMask::READ,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(500),
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();

        let grants_req = CallRequest {
            service: String::from("audit"),
            action: String::from("grants"),
            resource: String::from("audit"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &grants_req, 2).status,
            Err(RBusError::Denied)
        );
        let listed = engine.handle_call(ADMIN, &grants_req, 3);
        assert_eq!(listed.status, Ok(()));
        let grants = listed
            .payload
            .get("grants")
            .and_then(Value::as_list)
            .unwrap();
        assert_eq!(grants.len(), 1);
        assert_eq!(
            grants[0].get("pid").and_then(Value::as_u64),
            Some(AGENT.subject.pid)
        );

        assert_eq!(
            engine
                .handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 4)
                .status,
            Ok(())
        );

        let revoke_req = CallRequest {
            service: String::from("audit"),
            action: String::from("revoke_pid"),
            resource: String::from("audit"),
            args: vec![(String::from("pid"), Value::U64(AGENT.subject.pid))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let rev = engine.handle_call(ADMIN, &revoke_req, 5);
        assert_eq!(rev.status, Ok(()));
        assert_eq!(
            rev.payload.get("revoked_count").and_then(Value::as_u64),
            Some(1)
        );
        assert!(
            engine
                .handle_call(AGENT, &vfs_read_req("/work/alpha/doc.txt"), 6)
                .status
                .is_err()
        );
    }

    #[test]
    fn net_set_static_dhcp_and_sntp_persist_config_without_clobbering_profile() {
        use crate::net_client::{HttpsResult, NetInfo, NtpTime};

        struct StaticMockNet {
            info: NetInfo,
        }

        impl NetBackend for StaticMockNet {
            fn info(&mut self) -> Result<NetInfo, NetCallError> {
                Ok(self.info)
            }

            fn set_static(
                &mut self,
                ip: [u8; 4],
                netmask: [u8; 4],
                gateway: [u8; 4],
                dns_server: [u8; 4],
            ) -> Result<NetInfo, NetCallError> {
                self.info.ip = ip;
                self.info.netmask = netmask;
                self.info.gateway = gateway;
                self.info.dns_server = dns_server;
                self.info.dhcp_acquired = false;
                Ok(self.info)
            }

            fn dhcp_renew(&mut self) -> Result<NetInfo, NetCallError> {
                self.info.ip = [10, 0, 2, 15];
                self.info.netmask = [255, 255, 255, 0];
                self.info.gateway = [10, 0, 2, 2];
                self.info.dns_server = [10, 0, 2, 3];
                self.info.dhcp_acquired = true;
                Ok(self.info)
            }

            fn set_trust(
                &mut self,
                ca_der: &[u8],
                now_unix_secs: u64,
            ) -> Result<(u64, u64), NetCallError> {
                Ok((ca_der.len() as u64, now_unix_secs))
            }

            fn allow_egress(
                &mut self,
                _host: Option<&str>,
                _protocol: Protocol,
                _port: u16,
                _ip: Option<[u8; 4]>,
            ) -> Result<u64, NetCallError> {
                self.info.rules += 1;
                Ok(self.info.rules)
            }

            fn clear_egress(&mut self) -> Result<(), NetCallError> {
                self.info.rules = 0;
                Ok(())
            }

            fn dns_resolve(
                &mut self,
                _host: &str,
                _dns_ip: [u8; 4],
                _dns_port: u16,
            ) -> Result<[u8; 4], NetCallError> {
                Ok([93, 184, 216, 34])
            }

            fn https_request(
                &mut self,
                _method: HttpMethod,
                _host: &str,
                _ip: Option<[u8; 4]>,
                _port: u16,
                _path: &str,
                _body: &[u8],
            ) -> Result<HttpsResult, NetCallError> {
                Ok(HttpsResult {
                    status: 200,
                    body: Vec::new(),
                })
            }

            fn ntp_query(
                &mut self,
                _server_ip: [u8; 4],
                _server_port: u16,
            ) -> Result<NtpTime, NetCallError> {
                Ok(NtpTime {
                    unix_secs: 1_780_272_000,
                    unix_nanos: 123_000_000,
                    stratum: 2,
                })
            }
        }

        let mut engine = seeded_engine();
        engine.attach_net(Box::new(StaticMockNet {
            info: NetInfo {
                mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
                ip: [10, 0, 2, 15],
                netmask: [255, 255, 255, 0],
                gateway: [10, 0, 2, 2],
                dns_server: [10, 0, 2, 3],
                rules: 0,
                anchors: 0,
                dhcp_acquired: true,
            },
        }));

        // Apply profile first, then configure static IPv4 + custom DNS.
        let prof = CallRequest {
            service: String::from("net"),
            action: String::from("set_profile"),
            resource: String::from("service:net"),
            args: vec![(String::from("profile"), Value::Str(String::from("strict")))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(engine.handle_call(ADMIN, &prof, 1).status, Ok(()));

        let stat = CallRequest {
            service: String::from("net"),
            action: String::from("set_static"),
            resource: String::from("service:net"),
            args: vec![
                (
                    String::from("ip"),
                    Value::Str(String::from("192.168.10.42")),
                ),
                (
                    String::from("netmask"),
                    Value::Str(String::from("255.255.255.0")),
                ),
                (
                    String::from("gateway"),
                    Value::Str(String::from("192.168.10.1")),
                ),
                (String::from("dns"), Value::Str(String::from("1.1.1.1"))),
                (
                    String::from("ntp_server"),
                    Value::Str(String::from("192.168.10.1")),
                ),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        // Non-admin caller is denied.
        assert_eq!(
            engine.handle_call(AGENT, &stat, 2).status,
            Err(RBusError::Denied)
        );
        let resp = engine.handle_call(ADMIN, &stat, 3);
        assert_eq!(resp.status, Ok(()));
        assert_eq!(
            resp.payload.get("ip").and_then(Value::as_str),
            Some("192.168.10.42")
        );
        assert_eq!(
            resp.payload.get("dns").and_then(Value::as_str),
            Some("1.1.1.1")
        );

        let cfg = String::from_utf8(engine.fs.read_file("/etc/net/config.cfg").unwrap()).unwrap();
        assert!(cfg.contains("profile=strict"), "{cfg}");
        assert!(cfg.contains("mode=static"), "{cfg}");
        assert!(cfg.contains("ip=192.168.10.42"), "{cfg}");
        assert!(cfg.contains("netmask=255.255.255.0"), "{cfg}");
        assert!(cfg.contains("gateway=192.168.10.1"), "{cfg}");
        assert!(cfg.contains("dns=1.1.1.1"), "{cfg}");
        assert!(cfg.contains("ntp_server=192.168.10.1"), "{cfg}");

        // Optional-server SNTP query defaults to configured ntp_server & updates ntp_synced.
        let ntp = CallRequest {
            service: String::from("net"),
            action: String::from("ntp"),
            resource: String::from("service:net"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let ntp_resp = engine.handle_call(ADMIN, &ntp, 4);
        assert_eq!(ntp_resp.status, Ok(()));
        assert_eq!(
            ntp_resp.payload.get("synced").and_then(Value::as_bool),
            Some(true)
        );
        assert!(engine.ntp_synced);
        assert_eq!(engine.ntp_unix_secs, 1_780_272_000);

        // Switching back to DHCP preserves profile and updates mode=dhcp.
        let dhcp = CallRequest {
            service: String::from("net"),
            action: String::from("dhcp"),
            resource: String::from("service:net"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(engine.handle_call(ADMIN, &dhcp, 5).status, Ok(()));
        let cfg2 = String::from_utf8(engine.fs.read_file("/etc/net/config.cfg").unwrap()).unwrap();
        assert!(cfg2.contains("profile=strict"), "{cfg2}");
        assert!(cfg2.contains("mode=dhcp"), "{cfg2}");
    }

    #[test]
    fn m36_ipv6_dns_aaaa_and_ws_send_work_over_net_backend() {
        struct M36MockNet;
        impl NetBackend for M36MockNet {
            fn set_trust(&mut self, _: &[u8], _: u64) -> Result<(u64, u64), NetCallError> {
                Ok((1, 1))
            }
            fn allow_egress(
                &mut self,
                _: Option<&str>,
                _: Protocol,
                _: u16,
                _: Option<[u8; 4]>,
            ) -> Result<u64, NetCallError> {
                Ok(1)
            }
            fn clear_egress(&mut self) -> Result<(), NetCallError> {
                Ok(())
            }
            fn dns_resolve(
                &mut self,
                _: &str,
                _: [u8; 4],
                _: u16,
            ) -> Result<[u8; 4], NetCallError> {
                Ok([10, 0, 2, 2])
            }
            fn https_request(
                &mut self,
                _: HttpMethod,
                _: &str,
                _: Option<[u8; 4]>,
                _: u16,
                _: &str,
                _: &[u8],
            ) -> Result<crate::net_client::HttpsResult, NetCallError> {
                Ok(crate::net_client::HttpsResult {
                    status: 200,
                    body: Vec::new(),
                })
            }
            fn dns_aaaa(&mut self, _: &str, _: [u8; 4], _: u16) -> Result<[u8; 16], NetCallError> {
                Ok([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
                ])
            }
            fn ws_exchange(
                &mut self,
                _: &str,
                _: Option<[u8; 4]>,
                _: u16,
                _: &str,
                msg: &[u8],
            ) -> Result<crate::net_client::WsResult, NetCallError> {
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(msg);
                Ok(crate::net_client::WsResult {
                    opcode: 1,
                    payload: reply,
                })
            }
        }
        let mut engine = seeded_engine();
        engine.attach_net(Box::new(M36MockNet));
        let info_resp = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("info"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            1,
        );
        assert_eq!(info_resp.status, Ok(()));
        assert_eq!(
            info_resp.payload.get("ipv6").and_then(Value::as_str),
            Some("fe80::5054:ff:fe12:3456")
        );

        let aaaa_resp = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("dns_aaaa"),
                resource: String::from("service:net"),
                args: vec![(
                    String::from("host"),
                    Value::Str(String::from("v6.rustic.test")),
                )],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            2,
        );
        assert_eq!(aaaa_resp.status, Ok(()));
        assert_eq!(
            aaaa_resp.payload.get("ipv6").and_then(Value::as_str),
            Some("2001:db8::42")
        );

        let ws_resp = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("ws_send"),
                resource: String::from("service:net"),
                args: vec![
                    (
                        String::from("host"),
                        Value::Str(String::from("ws.rustic.test")),
                    ),
                    (String::from("port"), Value::U64(8443)),
                    (String::from("path"), Value::Str(String::from("/echo"))),
                    (String::from("message"), Value::Str(String::from("ping"))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            3,
        );
        assert_eq!(ws_resp.status, Ok(()));
        assert_eq!(
            ws_resp.payload.get("message").and_then(Value::as_str),
            Some("echo:ping")
        );
    }

    #[test]
    fn m43_dual_stack_https_supports_ipv6_literals_and_aaaa_fallback() {
        struct DualStackMockNet {
            v6_calls: Vec<(String, [u8; 16], u16, String)>,
        }
        impl NetBackend for DualStackMockNet {
            fn set_trust(&mut self, _: &[u8], _: u64) -> Result<(u64, u64), NetCallError> {
                Ok((1, 0))
            }
            fn allow_egress(
                &mut self,
                _: Option<&str>,
                _: Protocol,
                _: u16,
                _: Option<[u8; 4]>,
            ) -> Result<u64, NetCallError> {
                Ok(1)
            }
            fn clear_egress(&mut self) -> Result<(), NetCallError> {
                Ok(())
            }
            fn dns_resolve(
                &mut self,
                _: &str,
                _: [u8; 4],
                _: u16,
            ) -> Result<[u8; 4], NetCallError> {
                Err(NetCallError::new(RBusError::NotFound, "dns_nxdomain"))
            }
            fn dns_aaaa(
                &mut self,
                host: &str,
                _: [u8; 4],
                _: u16,
            ) -> Result<[u8; 16], NetCallError> {
                if host == "v6only.rustic.test" {
                    Ok([0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
                } else {
                    Err(NetCallError::new(RBusError::NotFound, "dns_nxdomain"))
                }
            }
            fn https_request(
                &mut self,
                _: HttpMethod,
                _: &str,
                _: Option<[u8; 4]>,
                _: u16,
                _: &str,
                _: &[u8],
            ) -> Result<HttpsResult, NetCallError> {
                Err(NetCallError::new(RBusError::NotFound, "dns_nxdomain"))
            }
            fn https_v6_request(
                &mut self,
                _: HttpMethod,
                host: &str,
                ip6: [u8; 16],
                port: u16,
                path: &str,
                _: &[u8],
            ) -> Result<HttpsResult, NetCallError> {
                self.v6_calls
                    .push((String::from(host), ip6, port, String::from(path)));
                Ok(HttpsResult {
                    status: 200,
                    body: alloc::format!("ok-v6:{host}:{path}").into_bytes(),
                })
            }
        }

        let mut net = DualStackMockNet {
            v6_calls: Vec::new(),
        };
        // 1. Direct bracketed IPv6 literal host.
        let (r1, t1) = perform_dual_stack_https(
            &mut net,
            HttpMethod::Get,
            "[fec0::2]",
            None,
            8443,
            "/v6",
            &[],
        )
        .unwrap();
        assert_eq!(t1, "ipv6");
        assert_eq!(r1.status, 200);
        assert_eq!(r1.body, b"ok-v6:fec0::2:/v6");

        // 2. Domain with DNS A NXDOMAIN -> automatic AAAA fallback over TCPv6!
        let (r2, t2) = perform_dual_stack_https(
            &mut net,
            HttpMethod::Get,
            "v6only.rustic.test",
            None,
            8443,
            "/dual",
            &[],
        )
        .unwrap();
        assert_eq!(t2, "ipv6");
        assert_eq!(r2.status, 200);
        assert_eq!(r2.body, b"ok-v6:v6only.rustic.test:/dual");
        assert_eq!(net.v6_calls.len(), 2);
    }

    #[test]
    fn m44_tar_gz_roundtrip_scope_denial_and_screenshot_save() {
        let mut engine = seeded_engine();
        engine.attach_ui(Box::new(MockUi::new()));
        engine.fs.mkdir("/work/pkgdir").unwrap();
        engine
            .fs
            .write_file("/work/pkgdir/hello.txt", b"Hello M44 tar.gz!\n", false)
            .unwrap();

        // 1. Admin creates /work/bundle.tar.gz from /work/pkgdir.
        let cr = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("vfs"),
                action: String::from("tar_create"),
                resource: String::from("/work/bundle.tar.gz"),
                args: vec![(
                    String::from("source"),
                    Value::Str(String::from("/work/pkgdir")),
                )],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            10,
        );
        assert_eq!(cr.status, Ok(()));
        assert_eq!(cr.payload.get("entries").and_then(Value::as_u64), Some(2));

        // 2. List archive entries.
        let ls = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("vfs"),
                action: String::from("tar_list"),
                resource: String::from("/work/bundle.tar.gz"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            11,
        );
        assert_eq!(ls.status, Ok(()));
        assert_eq!(ls.payload.get("count").and_then(Value::as_u64), Some(2));

        // 3. Extract into /work/out and verify content matches verbatim.
        let ex = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("vfs"),
                action: String::from("tar_extract"),
                resource: String::from("/work/out"),
                args: vec![(
                    String::from("archive"),
                    Value::Str(String::from("/work/bundle.tar.gz")),
                )],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            12,
        );
        assert_eq!(ex.status, Ok(()));
        assert_eq!(ex.payload.get("files").and_then(Value::as_u64), Some(1));
        assert_eq!(
            engine.fs.read_file("/work/out/pkgdir/hello.txt").unwrap(),
            b"Hello M44 tar.gz!\n"
        );

        // 4. Non-admin with grant ONLY on /work/out cannot archive unauthorized /work/pkgdir.
        let _ = engine.handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::workspace("/work/out").unwrap(),
                actions: ActionMask::READ | ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(50_000),
                snapshot_name: None,
            },
            13,
        );
        let denied = engine.handle_call(
            AGENT,
            &CallRequest {
                service: String::from("vfs"),
                action: String::from("tar_create"),
                resource: String::from("/work/out/stolen.tar.gz"),
                args: vec![(
                    String::from("source"),
                    Value::Str(String::from("/work/pkgdir")),
                )],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            14,
        );
        assert_eq!(denied.status, Err(RBusError::Denied));

        // 5. ui.screenshot saves auto-numbered PNGs under /home/user/Pictures/screenshot-1.png.
        let shot = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("ui"),
                action: String::from("screenshot"),
                resource: String::from("service:ui"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            15,
        );
        assert_eq!(shot.status, Ok(()));
        assert_eq!(
            shot.payload.get("path").and_then(Value::as_str),
            Some("/home/user/Pictures/screenshot-1.png")
        );
        assert_eq!(
            engine
                .fs
                .read_file("/home/user/Pictures/screenshot-1.png")
                .unwrap(),
            b"\x89PNG\r\n\x1a\nmock-png"
        );
    }
}
