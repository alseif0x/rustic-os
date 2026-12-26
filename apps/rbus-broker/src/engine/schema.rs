// SPDX-License-Identifier: Apache-2.0
//! First-party `RBus` service schema registry definitions.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustic_rbus::{ActionDesc, ActionMask, ParamDesc, ParamType, SchemaRegistry, ServiceDesc};

use crate::ai_ops::register_m19_schemas;
use crate::js_ops::register_js_schema;
use crate::keyring::register_m22_schemas;
use crate::mission_ops::register_mission_schema;
use crate::pty::register_pty_schema;
use crate::sys_ops::register_sys_schema;
use crate::workflow_ops::register_workflow_schema;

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
                name: String::from("rmdir"),
                description: String::from("Remove an empty directory"),
                required_action: ActionMask::DELETE,
                params: vec![param(
                    "path",
                    ParamType::Str,
                    true,
                    "Absolute directory path",
                )],
            },
            ActionDesc {
                name: String::from("rename"),
                description: String::from(
                    "Rename or move a file or directory within authorized scope",
                ),
                required_action: ActionMask::WRITE | ActionMask::DELETE,
                params: vec![
                    param("path", ParamType::Str, true, "Absolute source path"),
                    param("dest", ParamType::Str, true, "Absolute destination path"),
                ],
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

    let mut net_actions = vec![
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
            description: String::from(
                "Query UTC wall-clock time via RFC 4330 SNTPv4 UDP and synchronize clock offset",
            ),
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
                param(
                    "path",
                    ParamType::Str,
                    true,
                    "WebSocket endpoint path (e.g. /ws)",
                ),
                param(
                    "message",
                    ParamType::Str,
                    true,
                    "UTF-8 WebSocket text message",
                ),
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
        ActionDesc {
            name: String::from("set_doh"),
            description: String::from(
                "Admin: configure or disable optional RFC 8484 DNS-over-HTTPS (DoH) resolver governed by EgressPolicy",
            ),
            required_action: ActionMask::ADMIN,
            params: vec![
                param(
                    "enabled",
                    ParamType::Bool,
                    true,
                    "Enable or disable DNS-over-HTTPS resolution",
                ),
                param("host", ParamType::Str, false, "DoH server hostname"),
                param(
                    "port",
                    ParamType::U64,
                    false,
                    "DoH HTTPS TCP port (defaults to 443)",
                ),
                param(
                    "path",
                    ParamType::Str,
                    false,
                    "DoH endpoint path (defaults to /dns-query)",
                ),
                param(
                    "ip",
                    ParamType::Str,
                    false,
                    "Optional explicit DoH IPv4 address",
                ),
            ],
        },
        ActionDesc {
            name: String::from("stats"),
            description: String::from(
                "Query HTTP/2, HTTP/1.1, TLS connection pool, DNS cache, and DoH telemetry counters",
            ),
            required_action: ActionMask::READ,
            params: Vec::new(),
        },
        ActionDesc {
            name: String::from("https_stream_start"),
            description: String::from(
                "Open a capability-scoped incremental TLS 1.3 HTTP/2 or chunked HTTP/1.1 streaming HTTPS POST",
            ),
            required_action: ActionMask::WRITE,
            params: vec![
                param("host", ParamType::Str, true, "Destination HTTPS hostname"),
                param("port", ParamType::U64, true, "Destination HTTPS TCP port"),
                param(
                    "path",
                    ParamType::Str,
                    true,
                    "Request path (e.g. /v1/chat/completions)",
                ),
                param(
                    "body",
                    ParamType::Str,
                    false,
                    "Optional UTF-8 JSON request body",
                ),
                param(
                    "headers",
                    ParamType::Str,
                    false,
                    "Optional newline-separated HTTP headers",
                ),
                param(
                    "ip",
                    ParamType::Str,
                    false,
                    "Optional explicit IPv4 destination",
                ),
            ],
        },
        ActionDesc {
            name: String::from("https_stream_poll"),
            description: String::from(
                "Poll newly arrived raw SSE/NDJSON bytes from an owned streaming HTTPS session",
            ),
            required_action: ActionMask::READ,
            params: vec![param(
                "stream_id",
                ParamType::U64,
                true,
                "Active stream identifier returned by net.https_stream_start",
            )],
        },
        ActionDesc {
            name: String::from("wifi_status"),
            description: String::from(
                "Query VT-d Driver Domain VM Wi-Fi/Bluetooth bridge hardware and link status",
            ),
            required_action: ActionMask::READ,
            params: Vec::new(),
        },
        ActionDesc {
            name: String::from("wifi_scan"),
            description: String::from(
                "List Wi-Fi access points scanned by the isolated VT-d Driver Domain VM",
            ),
            required_action: ActionMask::READ,
            params: Vec::new(),
        },
        ActionDesc {
            name: String::from("wifi_connect"),
            description: String::from(
                "Connect to a Wi-Fi SSID (Open or WPA2/WPA3-PSK) via the Driver Domain VM",
            ),
            required_action: ActionMask::WRITE,
            params: vec![
                param(
                    "ssid",
                    ParamType::Str,
                    true,
                    "Target Wi-Fi SSID (1..=32 bytes)",
                ),
                param(
                    "passphrase",
                    ParamType::Str,
                    false,
                    "WPA2/WPA3 passphrase (8..=63 chars, empty for Open)",
                ),
            ],
        },
        ActionDesc {
            name: String::from("wifi_disconnect"),
            description: String::from("Disconnect active Wi-Fi link in Driver Domain VM"),
            required_action: ActionMask::WRITE,
            params: Vec::new(),
        },
        ActionDesc {
            name: String::from("set_wifi_domain"),
            description: String::from(
                "Update VT-d Driver Domain VM telemetry and scanned Wi-Fi AP list (admin)",
            ),
            required_action: ActionMask::ADMIN,
            params: vec![
                param(
                    "vtx_supported",
                    ParamType::Bool,
                    false,
                    "Intel VT-x CPU support",
                ),
                param(
                    "ept_supported",
                    ParamType::Bool,
                    false,
                    "Intel EPT 4-level support",
                ),
                param(
                    "vtd_enabled",
                    ParamType::Bool,
                    false,
                    "Intel VT-d IOMMU active",
                ),
                param(
                    "vm_running",
                    ParamType::Bool,
                    false,
                    "Driver Domain VM verified active",
                ),
                param(
                    "driver_domain_pkg",
                    ParamType::Bool,
                    false,
                    "driver-domain.rpkg present",
                ),
                param(
                    "bt_enabled",
                    ParamType::Bool,
                    false,
                    "Bluetooth HCI bridge active",
                ),
                param(
                    "guest_exits",
                    ParamType::U64,
                    false,
                    "Executed VT-x guest VM-Exits",
                ),
                param(
                    "backend",
                    ParamType::Str,
                    false,
                    "Active Driver Domain backend name",
                ),
                param(
                    "pci_device",
                    ParamType::Str,
                    false,
                    "Detected PCIe Wi-Fi device",
                ),
                param(
                    "guest_log",
                    ParamType::Str,
                    false,
                    "Guest serial handshake banner",
                ),
                param(
                    "networks",
                    ParamType::Str,
                    false,
                    "Line-delimited AP scan table",
                ),
                param(
                    "guest_kind",
                    ParamType::Str,
                    false,
                    "Driver VM guest kind (linux-bzimage, rustic-bzimage-microguest, or none)",
                ),
                param(
                    "virtio_mmio_exits",
                    ParamType::U64,
                    false,
                    "VirtIO-MMIO EPT violation accesses serviced",
                ),
                param(
                    "tx_frames",
                    ParamType::U64,
                    false,
                    "Ethernet frames transmitted from guest VirtIO-MMIO Net",
                ),
                param(
                    "rx_frames",
                    ParamType::U64,
                    false,
                    "Ethernet frames delivered to guest VirtIO-MMIO Net",
                ),
                param(
                    "vmresume_count",
                    ParamType::U64,
                    false,
                    "Hardware VMRESUME entries executed by Driver Domain VM",
                ),
                param(
                    "virtio_mac",
                    ParamType::Str,
                    false,
                    "VirtIO-MMIO Net guest MAC address",
                ),
            ],
        },
    ];
    net_actions.extend(super::bt_ops::bt_action_descs());
    registry.register(ServiceDesc {
        name: String::from("net"),
        version: String::from("0.1.0"),
        description: String::from("Capability-scoped DNS, TLS 1.3, and HTTPS client service"),
        actions: net_actions,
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
                name: String::from("set_display_mode"),
                description: String::from(
                    "Dynamically switch VirtIO-GPU desktop display resolution (e.g. 1280x800 or 1920x1080)",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param("width", ParamType::U64, true, "Display width in pixels (640..=1920)"),
                    param("height", ParamType::U64, true, "Display height in pixels (480..=1200)"),
                ],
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
                    param("ac_online", ParamType::Bool, false, "Optional AC mains online flag"),
                    param(
                        "battery_present",
                        ParamType::Bool,
                        false,
                        "Optional ACPI battery presence flag",
                    ),
                    param("battery_pct", ParamType::U64, false, "Optional charge level 0..100"),
                    param(
                        "temp_deci_c",
                        ParamType::U64,
                        false,
                        "Optional thermal sensor reading in tenths of degrees C",
                    ),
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
                name: String::from("mute"),
                description: String::from(
                    "Mute, unmute, or toggle master output or one of the 4 mixer channels",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param(
                        "muted",
                        ParamType::Bool,
                        false,
                        "Explicit mute state (omit to toggle)",
                    ),
                    param(
                        "channel",
                        ParamType::U64,
                        false,
                        "Optional mixer channel index 0..=3 (omit for master mute)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("channel_volume"),
                description: String::from(
                    "Set or query per-channel mixer gain (0..=100) and optional label",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param("channel", ParamType::U64, true, "Mixer channel index 0..=3"),
                    param(
                        "level",
                        ParamType::U64,
                        false,
                        "Channel volume 0..=100 (omit to query)",
                    ),
                    param(
                        "label",
                        ParamType::Str,
                        false,
                        "Optional stream display label",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("mixer_info"),
                description: String::from(
                    "Inspect the 4-channel 48 kHz stereo PCM mixer state and counters",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("pcm_write"),
                description: String::from(
                    "Write 48 kHz 16-bit stereo S16_LE PCM bytes to a mixer channel and optionally mix/flush over shared VMO",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    param(
                        "pcm",
                        ParamType::Bytes,
                        true,
                        "Raw 48 kHz stereo S16_LE PCM bytes (4-byte aligned, <=16 KiB)",
                    ),
                    param(
                        "channel",
                        ParamType::U64,
                        false,
                        "Mixer channel index 0..=3 (defaults to 0)",
                    ),
                    param(
                        "flush",
                        ParamType::Bool,
                        false,
                        "Mix and stream all queued channels immediately (defaults to true)",
                    ),
                    param(
                        "label",
                        ParamType::Str,
                        false,
                        "Optional stream label for mixer telemetry",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("mixer_flush"),
                description: String::from(
                    "Mix all queued mixer channels additively with saturating i16 clamping and stream over shared VMO",
                ),
                required_action: ActionMask::WRITE,
                params: Vec::new(),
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
                name: String::from("mix_wav"),
                description: String::from(
                    "Decode 1..=4 RIFF/WAVE PCM files from VFS, mix them simultaneously in 48 kHz stereo, and stream over shared VMO",
                ),
                required_action: ActionMask::WRITE,
                params: vec![param(
                    "paths",
                    ParamType::Str,
                    true,
                    "List (or comma-separated paths) of 1..=4 absolute VFS paths to uncompressed PCM .wav files",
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
    register_workflow_schema(&mut registry);
    register_m22_schemas(&mut registry);
    register_sys_schema(&mut registry);
    register_pty_schema(&mut registry);
    register_js_schema(&mut registry);
    register_mission_schema(&mut registry);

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
