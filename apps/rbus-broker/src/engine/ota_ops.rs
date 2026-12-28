// SPDX-License-Identifier: Apache-2.0
//! Streaming HTTPS A/B OTA downloads and real UEFI FAT32 ESP kernel flashing (`M89`).

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_net::HttpMethod;
use rustic_pkg::boot_ab::extract_limine_cmdline;
use rustic_pkg::{
    BOOT_AB_META_PATH, BootSlotMeta, DEFAULT_MAX_BOOT_ATTEMPTS, Package, PkgFs, SlotId,
    SystemSlots, validate_pkg_name,
};
use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};
use rustic_sdk::vfs::VfsError;

use crate::net_client::NetBackend;

use super::net_ops::{TargetIp, parse_target_ip, perform_dual_stack_https};
use super::pkg_ops::{BrokerPkgFs, map_pkg_error};
use super::*;

pub(super) const ESP_MOUNT_PATH: &str = "/boot/esp";
const ESP_BOOT_DIR: &str = "/boot/esp/boot";
const ESP_SLOT_A_DIR: &str = "/boot/esp/boot/slot-a";
const ESP_SLOT_B_DIR: &str = "/boot/esp/boot/slot-b";
const ESP_SLOT_A_KERNEL: &str = "/boot/esp/boot/slot-a/kernel.elf";
const ESP_SLOT_B_KERNEL: &str = "/boot/esp/boot/slot-b/kernel.elf";
const ESP_LIMINE_ROOT: &str = "/boot/esp/limine.conf";
const ESP_LIMINE_SUB: &str = "/boot/esp/boot/limine/limine.conf";
const ESP_BOOT_AB_META_PATH: &str = "/boot/esp/boot/ab-boot.meta";
const OS_VERSION_PATH: &str = "/etc/rustic-version";
const KERNEL_PKG_PATH: &str = "/boot/kernel.elf";
const DEFAULT_OTA_INDEX_PATH: &str = "/repo/index.sig";
const DEFAULT_OTA_PKG_NAME: &str = "sys-update";
const DEFAULT_OTA_PORT: u16 = 443;

/// Maximum `.rpkg` payload streamed over HTTPS (16 MiB, covering 12 MiB+ OTA bundles).
pub(super) const MAX_OTA_DOWNLOAD_BYTES: usize = 16 * 1024 * 1024;
const MAX_EMPTY_STREAM_POLLS: usize = 2000;

/// Result of attempting real ESP A/B kernel slot flashing for a verified package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct EspUpgradeOutcome {
    pub(super) esp_flashed: bool,
    pub(super) kernel_sha256: String,
    pub(super) reboot_required: bool,
}

fn kv(k: &str, v: Value) -> (String, Value) {
    (String::from(k), v)
}

fn kvs(k: &str, v: &str) -> (String, Value) {
    kv(k, Value::Str(String::from(v)))
}

fn ota_param(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// Appends the M89 OTA actions (`check_update`, `sys_upgrade`) to the `pkg` service schema.
pub(super) fn register_ota_actions(actions: &mut Vec<ActionDesc>) {
    actions.push(ActionDesc {
        name: String::from("check_update"),
        description: String::from(
            "Fetch and verify a signed OTA repository index and check whether a newer OS update is available",
        ),
        required_action: ActionMask::READ,
        params: vec![
            ota_param("host", ParamType::Str, true, "OTA repository HTTPS hostname"),
            ota_param("port", ParamType::U64, false, "OTA repository HTTPS port (default 443)"),
            ota_param(
                "index_path",
                ParamType::Str,
                false,
                "Signed index URL path (default /repo/index.sig)",
            ),
            ota_param("ip", ParamType::Str, false, "Optional IPv4/IPv6 override"),
            ota_param(
                "pubkey_path",
                ParamType::Str,
                false,
                "Trusted Ed25519 pubkey file (default /etc/pkg/trusted.pub)",
            ),
            ota_param(
                "pkg_name",
                ParamType::Str,
                false,
                "Target system package name (default sys-update)",
            ),
        ],
    });
    actions.push(ActionDesc {
        name: String::from("sys_upgrade"),
        description: String::from(
            "Stream-download or read a signed .rpkg, apply CoW A/B slot upgrade, and flash /boot/esp kernel slot + limine.conf",
        ),
        required_action: ActionMask::ADMIN,
        params: vec![
            ota_param(
                "path",
                ParamType::Str,
                false,
                "Optional local .rpkg path (omit to stream from HTTPS repository)",
            ),
            ota_param(
                "host",
                ParamType::Str,
                false,
                "OTA repository HTTPS hostname (when path is omitted)",
            ),
            ota_param("port", ParamType::U64, false, "OTA repository HTTPS port (default 443)"),
            ota_param(
                "index_path",
                ParamType::Str,
                false,
                "Signed index URL path (default /repo/index.sig)",
            ),
            ota_param("ip", ParamType::Str, false, "Optional IPv4/IPv6 override"),
            ota_param(
                "pubkey_path",
                ParamType::Str,
                false,
                "Trusted Ed25519 pubkey file (default /etc/pkg/trusted.pub)",
            ),
            ota_param(
                "pkg_name",
                ParamType::Str,
                false,
                "Target system package name (default sys-update)",
            ),
        ],
    });
}

/// Streams an arbitrary-size HTTPS GET response body up to [`MAX_OTA_DOWNLOAD_BYTES`] via
/// `NetBackend::https_stream_start` + `https_stream_poll`, gracefully falling back to
/// `perform_dual_stack_https` when streaming is unsupported (e.g. mock backends or IPv6).
pub(super) fn fetch_https_bytes_streaming(
    net: &mut dyn NetBackend,
    host: &str,
    explicit_ip: Option<TargetIp>,
    port: u16,
    path: &str,
    expected_size: Option<u64>,
) -> Result<Vec<u8>, ExecFailure> {
    if let Some(sz) = expected_size
        && sz > MAX_OTA_DOWNLOAD_BYTES as u64
    {
        return Err(ExecFailure::with_detail(
            RBusError::TooLarge,
            "pkg_too_large",
        ));
    }

    let bare_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let is_ipv6_target = matches!(explicit_ip, Some(TargetIp::V6(_)))
        || (explicit_ip.is_none() && rustic_net::parse_ipv6_literal(bare_host).is_some());

    if !is_ipv6_target {
        let v4_ip = match explicit_ip {
            Some(TargetIp::V4(ip4)) => Some(ip4),
            _ => None,
        };
        match net.https_stream_start(
            HttpMethod::Get,
            bare_host,
            v4_ip,
            port,
            path,
            "Accept: application/octet-stream\r\n",
            &[],
        ) {
            Ok(started) => {
                let mut http_status = started.status;
                let mut headers_ready = started.headers_ready || started.status != 0;
                if headers_ready && !(200..300).contains(&http_status) {
                    return Err(ExecFailure::with_detail(
                        RBusError::NotFound,
                        "pkg_http_error",
                    ));
                }
                let reserve = expected_size
                    .and_then(|s| usize::try_from(s).ok())
                    .map_or(0, |s| s.min(MAX_OTA_DOWNLOAD_BYTES));
                let mut body = Vec::with_capacity(reserve);
                let mut empty_polls = 0usize;
                loop {
                    let chunk = net
                        .https_stream_poll(started.stream_id)
                        .map_err(ExecFailure::from_net)?;
                    if !headers_ready && (chunk.headers_ready || chunk.status != 0) {
                        headers_ready = true;
                        http_status = chunk.status;
                        if !(200..300).contains(&http_status) {
                            return Err(ExecFailure::with_detail(
                                RBusError::NotFound,
                                "pkg_http_error",
                            ));
                        }
                    }
                    if !chunk.data.is_empty() {
                        empty_polls = 0;
                        let new_len =
                            body.len().checked_add(chunk.data.len()).ok_or_else(|| {
                                ExecFailure::with_detail(RBusError::TooLarge, "pkg_too_large")
                            })?;
                        if new_len > MAX_OTA_DOWNLOAD_BYTES {
                            return Err(ExecFailure::with_detail(
                                RBusError::TooLarge,
                                "pkg_too_large",
                            ));
                        }
                        body.extend_from_slice(&chunk.data);
                    } else if !chunk.done {
                        empty_polls += 1;
                        if empty_polls >= MAX_EMPTY_STREAM_POLLS {
                            return Err(ExecFailure::with_detail(RBusError::Io, "stream_timeout"));
                        }
                    }
                    if chunk.done {
                        if !headers_ready || !(200..300).contains(&http_status) {
                            return Err(ExecFailure::with_detail(
                                RBusError::NotFound,
                                "pkg_http_error",
                            ));
                        }
                        return Ok(body);
                    }
                }
            }
            Err(err)
                if err.detail == "https_stream_unsupported"
                    || err.rbus_error == RBusError::Unsupported
                    || (err.detail == "dns_nxdomain" && explicit_ip.is_none()) => {}
            Err(err) => return Err(ExecFailure::from_net(err)),
        }
    }

    let (resp, _) =
        perform_dual_stack_https(net, HttpMethod::Get, host, explicit_ip, port, path, &[])
            .map_err(ExecFailure::from_net)?;
    if !(200..300).contains(&resp.status) {
        return Err(ExecFailure::with_detail(
            RBusError::NotFound,
            "pkg_http_error",
        ));
    }
    if resp.body.len() > MAX_OTA_DOWNLOAD_BYTES {
        return Err(ExecFailure::with_detail(
            RBusError::TooLarge,
            "pkg_too_large",
        ));
    }
    Ok(resp.body)
}

fn optional_port_arg(req: &CallRequest, key: &str, default_port: u16) -> Result<u16, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(default_port),
        Some(Value::U64(n)) => u16::try_from(*n)
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_port")),
        _ => Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port")),
    }
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn validate_package_kernel(verified: &Package) -> Result<Option<&[u8]>, ExecFailure> {
    let Some(file) = verified.files.iter().find(|f| f.path == KERNEL_PKG_PATH) else {
        return Ok(None);
    };
    if file.bytes.len() < 64 || &file.bytes[0..4] != b"\x7fELF" {
        return Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_kernel_elf",
        ));
    }
    Ok(Some(&file.bytes))
}

fn ensure_dir_ignore_exists<F: BrokerFs>(fs: &mut F, path: &str) -> Result<(), ExecFailure> {
    match fs.mkdir(path) {
        Ok(_) | Err(VfsError::AlreadyExists) => Ok(()),
        Err(err) => Err(ExecFailure::with_detail(
            map_vfs_error(err),
            "esp_mkdir_failed",
        )),
    }
}

fn write_esp_limine_configs<F: BrokerFs>(
    fs: &mut F,
    boot_meta: &BootSlotMeta,
) -> Result<(), ExecFailure> {
    let root_exists = fs.stat(ESP_LIMINE_ROOT).is_ok();
    let sub_exists = fs.stat(ESP_LIMINE_SUB).is_ok();

    let existing_raw = fs
        .read_file(ESP_LIMINE_ROOT)
        .or_else(|_| fs.read_file(ESP_LIMINE_SUB))
        .unwrap_or_default();
    let existing_text = core::str::from_utf8(&existing_raw).unwrap_or("");
    let cmdline = extract_limine_cmdline(existing_text);
    let rendered = boot_meta.render_limine_conf_with_cmdline(&cmdline);

    if root_exists || !sub_exists {
        fs.write_file(ESP_LIMINE_ROOT, rendered.as_bytes(), false)
            .map_err(|err| {
                ExecFailure::with_detail(map_vfs_error(err), "esp_limine_write_failed")
            })?;
    }
    if sub_exists {
        fs.write_file(ESP_LIMINE_SUB, rendered.as_bytes(), false)
            .map_err(|err| {
                ExecFailure::with_detail(map_vfs_error(err), "esp_limine_write_failed")
            })?;
    }
    Ok(())
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn esp_is_mounted(&mut self) -> bool {
        self.fs.stat(ESP_MOUNT_PATH).is_ok()
    }

    pub(super) fn read_os_version(&mut self, slots: &SystemSlots) -> String {
        if let Ok(raw) = self.fs.read_file(OS_VERSION_PATH)
            && let Ok(text) = core::str::from_utf8(&raw)
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return String::from(trimmed);
            }
        }
        slots.active_version.clone()
    }

    pub(super) fn load_boot_slot_meta(&mut self) -> BootSlotMeta {
        if let Ok(raw) = self.fs.read_file(BOOT_AB_META_PATH)
            && let Ok(meta) = BootSlotMeta::decode(&raw)
        {
            return meta;
        }
        if let Ok(raw) = self.fs.read_file(ESP_BOOT_AB_META_PATH)
            && let Ok(meta) = BootSlotMeta::decode(&raw)
        {
            return meta;
        }
        BootSlotMeta::default()
    }

    fn persist_boot_slot_meta(&mut self, boot_meta: &BootSlotMeta) -> Result<(), ExecFailure> {
        let encoded = boot_meta.encode();
        ensure_dir_ignore_exists(&mut self.fs, "/etc")?;
        ensure_dir_ignore_exists(&mut self.fs, "/etc/sys")?;
        self.fs
            .write_file(BOOT_AB_META_PATH, &encoded, false)
            .map_err(|err| {
                ExecFailure::with_detail(map_vfs_error(err), "boot_meta_write_failed")
            })?;

        if self.esp_is_mounted() {
            ensure_dir_ignore_exists(&mut self.fs, ESP_BOOT_DIR)?;
            self.fs
                .write_file(ESP_BOOT_AB_META_PATH, &encoded, false)
                .map_err(|err| {
                    ExecFailure::with_detail(map_vfs_error(err), "esp_meta_write_failed")
                })?;
            let _ = self.fs.sync_path(ESP_MOUNT_PATH);
        }
        Ok(())
    }

    /// Formats the enriched A/B system + UEFI ESP boot slot status fields shared by
    /// `pkg.slots`, `pkg.upgrade`, `pkg.sys_upgrade`, `pkg.health_confirm`, and `pkg.slot_rollback`.
    pub(super) fn format_slots_entries(&mut self, slots: &SystemSlots) -> Vec<(String, Value)> {
        let esp_mounted = self.esp_is_mounted();
        let boot_meta = self.load_boot_slot_meta();
        let os_version = self.read_os_version(slots);
        let pending = slots.pending_slot.map_or("-", SlotId::as_str);
        let rollback = slots.rollback_snapshot.as_deref().unwrap_or("-");
        let boot_pending = boot_meta.pending_slot.map_or("-", SlotId::as_str);
        vec![
            kvs("active_slot", slots.active_slot.as_str()),
            kvs("active_version", &slots.active_version),
            kvs("pending_slot", pending),
            kvs("rollback_snapshot", rollback),
            kv("health_confirmed", Value::Bool(slots.health_confirmed)),
            kv("upgrade_seq", Value::U64(slots.upgrade_seq)),
            kv("esp_mounted", Value::Bool(esp_mounted)),
            kvs("boot_active_slot", boot_meta.active_slot.as_str()),
            kvs("boot_healthy_slot", boot_meta.healthy_slot.as_str()),
            kvs("boot_pending_slot", boot_pending),
            kv(
                "boot_attempts",
                Value::U64(u64::from(boot_meta.attempts_remaining)),
            ),
            kv("boot_rollbacks", Value::U64(boot_meta.watchdog_rollbacks)),
            kv("slot_a_sha256", Value::Str(boot_meta.slot_a_sha256)),
            kv("slot_b_sha256", Value::Str(boot_meta.slot_b_sha256)),
            kv("os_version", Value::Str(os_version)),
        ]
    }

    pub(super) fn format_slots_payload_enriched(&mut self, slots: &SystemSlots) -> Value {
        Value::Map(self.format_slots_entries(slots))
    }

    fn flash_esp_kernel_bytes(
        &mut self,
        kernel_bytes: &[u8],
    ) -> Result<EspUpgradeOutcome, ExecFailure> {
        let sha_hex = hex_encode_32(&rustic_crypto::sha256(kernel_bytes));
        let mut boot_meta = self.load_boot_slot_meta();
        let target_slot = boot_meta
            .stage_kernel_upgrade(&sha_hex, DEFAULT_MAX_BOOT_ATTEMPTS)
            .map_err(map_pkg_error)?;

        let esp_flashed = if self.esp_is_mounted() {
            ensure_dir_ignore_exists(&mut self.fs, ESP_BOOT_DIR)?;
            ensure_dir_ignore_exists(&mut self.fs, ESP_SLOT_A_DIR)?;
            ensure_dir_ignore_exists(&mut self.fs, ESP_SLOT_B_DIR)?;
            let target_kernel = match target_slot {
                SlotId::A => ESP_SLOT_A_KERNEL,
                SlotId::B => ESP_SLOT_B_KERNEL,
            };
            self.fs
                .write_file(target_kernel, kernel_bytes, false)
                .map_err(|err| {
                    ExecFailure::with_detail(map_vfs_error(err), "esp_kernel_write_failed")
                })?;
            write_esp_limine_configs(&mut self.fs, &boot_meta)?;
            true
        } else {
            false
        };

        self.persist_boot_slot_meta(&boot_meta)?;

        Ok(EspUpgradeOutcome {
            esp_flashed,
            kernel_sha256: sha_hex,
            reboot_required: esp_flashed,
        })
    }

    /// Confirms the active kernel boot slot in `BootSlotMeta` and persists to both
    /// `/etc/sys/boot-ab.meta` and `/boot/esp/boot/ab-boot.meta`.
    pub(super) fn confirm_esp_health(&mut self) -> Result<(), ExecFailure> {
        let mut boot_meta = self.load_boot_slot_meta();
        boot_meta.confirm_boot_health();
        self.persist_boot_slot_meta(&boot_meta)
    }

    /// Reverts `BootSlotMeta` back to the healthy/restored slot, rewrites ESP `limine.conf`,
    /// persists metadata to both `/etc/sys/boot-ab.meta` and `/boot/esp/boot/ab-boot.meta`,
    /// and syncs `/boot/esp`.
    pub(super) fn rollback_esp_slot(
        &mut self,
        mut boot_meta: BootSlotMeta,
        restored_slot: SlotId,
    ) -> Result<(), ExecFailure> {
        if boot_meta.pending_slot.is_some() {
            boot_meta.rollback_to_healthy();
        }
        if boot_meta.active_slot != restored_slot {
            boot_meta.healthy_slot = restored_slot;
        }
        boot_meta.rollback_to_healthy();
        if self.esp_is_mounted() {
            write_esp_limine_configs(&mut self.fs, &boot_meta)?;
        }
        self.persist_boot_slot_meta(&boot_meta)
    }

    /// Shared atomic A/B userland CoW + UEFI ESP kernel upgrade pipeline used by both
    /// `pkg.upgrade` and `pkg.sys_upgrade`.
    pub(super) fn apply_verified_system_upgrade(
        &mut self,
        pkg_bytes: Vec<u8>,
        trusted: &[[u8; 32]],
        allow_ai: bool,
        tick: u64,
        canonical_resource: String,
    ) -> Result<ExecSuccess, ExecFailure> {
        let has_kernel = {
            let verified =
                Package::decode_and_verify(&pkg_bytes, trusted).map_err(map_pkg_error)?;
            crate::edition::check_pkg_allowed_by_edition(&mut self.fs, &verified, allow_ai)?;
            // Validate ELF64 header strictly BEFORE mutating CoW snapshots or filesystem state.
            validate_package_kernel(&verified)?.is_some()
        };

        let mut slots = self.load_system_slots()?;
        {
            let mut pkg_fs = BrokerPkgFs(&mut self.fs);
            let _receipt = slots
                .stage_and_activate_upgrade(
                    &mut pkg_fs,
                    &mut self.pkg_manager,
                    &pkg_bytes,
                    trusted,
                    tick,
                )
                .map_err(map_pkg_error)?;
        }
        // Release the full archive buffer before reading/flashing the kernel ELF onto `/boot/esp`
        // so peak memory stays bounded even for multi-megabyte kernel OTA images on 512 MiB hosts.
        drop(pkg_bytes);

        let esp_outcome = if has_kernel {
            let kernel_bytes = self.fs.read_file(KERNEL_PKG_PATH).map_err(|err| {
                ExecFailure::with_detail(map_vfs_error(err), "esp_kernel_read_failed")
            })?;
            self.flash_esp_kernel_bytes(&kernel_bytes)?
        } else {
            EspUpgradeOutcome {
                esp_flashed: false,
                kernel_sha256: String::new(),
                reboot_required: false,
            }
        };

        let mut entries = self.format_slots_entries(&slots);
        entries.push(kv("esp_flashed", Value::Bool(esp_outcome.esp_flashed)));
        entries.push(kv("kernel_sha256", Value::Str(esp_outcome.kernel_sha256)));
        entries.push(kv(
            "reboot_required",
            Value::Bool(esp_outcome.reboot_required),
        ));
        Ok((None, Value::Map(entries), canonical_resource))
    }

    pub(super) fn exec_pkg_check_update(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let port = optional_port_arg(req, "port", DEFAULT_OTA_PORT)?;
        let index_path = optional_str_arg(req, "index_path")?.unwrap_or(DEFAULT_OTA_INDEX_PATH);
        let pkg_name = optional_str_arg(req, "pkg_name")?.unwrap_or(DEFAULT_OTA_PKG_NAME);
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) => Some(
                parse_target_ip(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };

        let trusted = self.load_pkg_trusted_pubkeys(req)?;
        let index =
            self.fetch_signed_repo_index(caller, host, port, index_path, ip, &trusted, tick)?;
        let entry = index
            .find(pkg_name)
            .cloned()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::NotFound, "pkg_not_in_repo"))?;

        let slots = self.load_system_slots()?;
        let current_version = self.read_os_version(&slots);
        let update_available = entry.version != current_version;
        let sha_hex = hex_encode_32(&entry.sha256);

        let payload = Value::Map(vec![
            kv("update_available", Value::Bool(update_available)),
            kv("current_version", Value::Str(current_version)),
            kv("available_version", Value::Str(entry.version)),
            kv("pkg_name", Value::Str(entry.name)),
            kv("path", Value::Str(entry.path)),
            kv("size_bytes", Value::U64(entry.size_bytes)),
            kv("sha256", Value::Str(sha_hex)),
        ]);
        Ok((None, payload, format!("https://{host}:{port}{index_path}")))
    }

    pub(super) fn exec_pkg_sys_upgrade(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let trusted = self.load_pkg_trusted_pubkeys(req)?;

        let (pkg_bytes, canonical_resource) =
            if let Some(raw_path) = optional_str_arg(req, "path")? {
                let pkg_path = normalize_workspace_path(raw_path)
                    .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;
                let bytes = self.fs.read_file(&pkg_path).map_err(|err| {
                    ExecFailure::with_detail(map_vfs_error(err), "package_not_found")
                })?;
                (bytes, pkg_path)
            } else if let Some(host) = optional_str_arg(req, "host")? {
                let port = optional_port_arg(req, "port", DEFAULT_OTA_PORT)?;
                let index_path =
                    optional_str_arg(req, "index_path")?.unwrap_or(DEFAULT_OTA_INDEX_PATH);
                let pkg_name = optional_str_arg(req, "pkg_name")?.unwrap_or(DEFAULT_OTA_PKG_NAME);
                validate_pkg_name(pkg_name).map_err(map_pkg_error)?;
                let ip = match optional_str_arg(req, "ip")? {
                    Some(raw) => Some(parse_target_ip(raw).ok_or_else(|| {
                        ExecFailure::with_detail(RBusError::Invalid, "invalid_ip")
                    })?),
                    None => None,
                };

                let index = self
                    .fetch_signed_repo_index(caller, host, port, index_path, ip, &trusted, tick)?;
                let entry = index.find(pkg_name).cloned().ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::NotFound, "pkg_not_in_repo")
                })?;

                let forced_ip = ip.map(TargetIp::to_canonical_string);
                self.check_app_egress(
                    caller,
                    "https",
                    host,
                    port,
                    ActionMask::READ,
                    forced_ip.as_deref(),
                    tick,
                )?;
                let net = self.net.as_deref_mut().ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable")
                })?;
                let bytes = fetch_https_bytes_streaming(
                    net,
                    host,
                    ip,
                    port,
                    &entry.path,
                    Some(entry.size_bytes),
                )?;
                entry.verify_bytes(&bytes).map_err(map_pkg_error)?;
                let (verified_name, verified_version) = {
                    let verified_dl =
                        Package::decode_and_verify(&bytes, &trusted).map_err(map_pkg_error)?;
                    (verified_dl.name, verified_dl.version)
                };
                if verified_name != entry.name || verified_version != entry.version {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "pkg_manifest_mismatch",
                    ));
                }

                let dest_path = format!("/packages/{pkg_name}.rpkg");
                if bytes.len() <= 1024 * 1024 {
                    let mut pkg_fs = BrokerPkgFs(&mut self.fs);
                    let _ = pkg_fs.mkdir("/packages");
                    pkg_fs
                        .write_file(&dest_path, &bytes, false)
                        .map_err(map_pkg_error)?;
                }
                (bytes, dest_path)
            } else {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_path_or_host",
                ));
            };

        let allow_ai = match req.arg("allow_ai") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(v)) => *v,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_allow_ai",
                ));
            }
        };
        self.apply_verified_system_upgrade(pkg_bytes, &trusted, allow_ai, tick, canonical_resource)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::mock_fs::MockFs;
    use crate::engine::tests_core::{ADMIN, AGENT};
    use crate::net_client::{HttpsResult, HttpsStreamChunkResult, HttpsStreamStartResult};
    use alloc::collections::BTreeMap;
    use rustic_net::Protocol;
    use rustic_pkg::{PkgFile, RepoEntry, RepoIndex};
    use rustic_rbus::{AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope};

    /// Wraps [`MockFs`] while keeping `/boot/esp` isolated from `/` CoW snapshots,
    /// mirroring Ring-3 `vfs-srv` where `/boot/esp` is a separate FAT32 mount.
    struct EspSplitMockFs {
        inner: MockFs,
        esp_syncs: u64,
    }

    impl EspSplitMockFs {
        fn new(inner: MockFs) -> Self {
            Self {
                inner,
                esp_syncs: 0,
            }
        }
    }

    impl BrokerFs for EspSplitMockFs {
        fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
            self.inner.read_file(path)
        }
        fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError> {
            self.inner.write_file(path, data, append)
        }
        fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
            self.inner.readdir(path)
        }
        fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
            self.inner.stat(path)
        }
        fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
            self.inner.mkdir(path)
        }
        fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
            self.inner.unlink(path)
        }
        fn rmdir(&mut self, path: &str) -> Result<(), VfsError> {
            self.inner.rmdir(path)
        }
        fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
            self.inner.rename(old, new)
        }
        fn sync_path(&mut self, path: &str) -> Result<(), VfsError> {
            if path == ESP_MOUNT_PATH {
                self.esp_syncs += 1;
            }
            Ok(())
        }
        fn snap_create(&mut self, path: &str, name: &str) -> Result<(u64, u64), VfsError> {
            self.inner.snap_create(path, name)
        }
        fn snap_list(&mut self, path: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
            self.inner.snap_list(path)
        }
        fn snap_diff(
            &mut self,
            path: &str,
            from: Option<&str>,
            to: Option<&str>,
        ) -> Result<Vec<DiffEntry>, VfsError> {
            self.inner.snap_diff(path, from, to)
        }
        fn snap_rollback(&mut self, path: &str, name: &str) -> Result<(), VfsError> {
            let esp_files: Vec<(String, Vec<u8>)> = self
                .inner
                .files
                .iter()
                .filter(|(k, _)| k.starts_with(ESP_MOUNT_PATH))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let esp_dirs: Vec<String> = self
                .inner
                .dirs
                .iter()
                .filter(|d| d.starts_with(ESP_MOUNT_PATH))
                .cloned()
                .collect();
            self.inner.snap_rollback(path, name)?;
            self.inner
                .files
                .retain(|k, _| !k.starts_with(ESP_MOUNT_PATH));
            self.inner.dirs.retain(|d| !d.starts_with(ESP_MOUNT_PATH));
            for d in esp_dirs {
                self.inner.dirs.insert(d);
            }
            for (k, v) in esp_files {
                self.inner.files.insert(k, v);
            }
            Ok(())
        }
        fn snap_delete(&mut self, path: &str, name: &str) -> Result<(), VfsError> {
            self.inner.snap_delete(path, name)
        }
        fn vault_unlock(&mut self, passphrase: &str) -> Result<(bool, u64), VfsError> {
            self.inner.vault_unlock(passphrase)
        }
        fn vault_lock(&mut self) -> Result<u64, VfsError> {
            self.inner.vault_lock()
        }
        fn vault_status(&mut self) -> Result<(bool, bool, u64), VfsError> {
            self.inner.vault_status()
        }
    }

    struct StreamingOtaNet {
        files: BTreeMap<String, Vec<u8>>,
        chunk_size: usize,
        support_streaming: bool,
        active_streams: BTreeMap<u64, (Vec<u8>, usize)>,
        next_stream_id: u64,
    }

    impl StreamingOtaNet {
        fn new(chunk_size: usize, support_streaming: bool) -> Self {
            Self {
                files: BTreeMap::new(),
                chunk_size,
                support_streaming,
                active_streams: BTreeMap::new(),
                next_stream_id: 1,
            }
        }
    }

    impl NetBackend for StreamingOtaNet {
        fn set_trust(&mut self, ca_der: &[u8], now: u64) -> Result<(u64, u64), NetCallError> {
            Ok((ca_der.len() as u64, now))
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
        fn dns_resolve(&mut self, _: &str, _: [u8; 4], _: u16) -> Result<[u8; 4], NetCallError> {
            Ok([10, 0, 2, 2])
        }
        fn https_request(
            &mut self,
            _: HttpMethod,
            _: &str,
            _: Option<[u8; 4]>,
            _: u16,
            path: &str,
            _: &[u8],
        ) -> Result<HttpsResult, NetCallError> {
            if let Some(bytes) = self.files.get(path) {
                if self.support_streaming && bytes.len() > 224 * 1024 {
                    return Err(NetCallError::new(RBusError::TooLarge, "bounds"));
                }
                Ok(HttpsResult {
                    status: 200,
                    body: bytes.clone(),
                    is_h2: false,
                    reused: false,
                })
            } else {
                Ok(HttpsResult {
                    status: 404,
                    body: Vec::new(),
                    is_h2: false,
                    reused: false,
                })
            }
        }
        fn https_stream_start(
            &mut self,
            _: HttpMethod,
            _: &str,
            _: Option<[u8; 4]>,
            _: u16,
            path: &str,
            _: &str,
            _: &[u8],
        ) -> Result<HttpsStreamStartResult, NetCallError> {
            if !self.support_streaming {
                return Err(NetCallError::new(
                    RBusError::Unsupported,
                    "https_stream_unsupported",
                ));
            }
            let Some(bytes) = self.files.get(path).cloned() else {
                return Ok(HttpsStreamStartResult {
                    status: 404,
                    stream_id: 0,
                    is_h2: false,
                    headers_ready: true,
                });
            };
            let id = self.next_stream_id;
            self.next_stream_id += 1;
            self.active_streams.insert(id, (bytes, 0));
            Ok(HttpsStreamStartResult {
                status: 200,
                stream_id: id,
                is_h2: false,
                headers_ready: true,
            })
        }
        fn https_stream_poll(
            &mut self,
            stream_id: u64,
        ) -> Result<HttpsStreamChunkResult, NetCallError> {
            let Some((buf, pos)) = self.active_streams.get_mut(&stream_id) else {
                return Err(NetCallError::new(RBusError::Invalid, "unknown_stream"));
            };
            let end = (*pos + self.chunk_size).min(buf.len());
            let data = buf[*pos..end].to_vec();
            *pos = end;
            let done = *pos >= buf.len();
            if done {
                self.active_streams.remove(&stream_id);
            }
            Ok(HttpsStreamChunkResult {
                status: 200,
                headers_ready: true,
                is_h2: false,
                data,
                done,
            })
        }
    }

    fn make_synthetic_elf64(size: usize, fill: u8) -> Vec<u8> {
        let mut elf = vec![fill; size.max(64)];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf
    }

    fn pkg_call(action: &str, args: Vec<(String, Value)>) -> CallRequest {
        CallRequest {
            service: String::from("pkg"),
            action: String::from(action),
            resource: String::from("service:pkg"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    #[test]
    fn pkg_check_update_verifies_signed_repo_and_compares_os_version() {
        let seed = [0x31u8; 32];
        let pkg = Package::create_signed(
            &seed,
            "sys-update",
            "4.2.0",
            vec![
                PkgFile {
                    path: String::from("/etc/rustic-version"),
                    executable: false,
                    bytes: b"4.2.0\n".to_vec(),
                },
                PkgFile {
                    path: String::from("/boot/kernel.elf"),
                    executable: false,
                    bytes: make_synthetic_elf64(128, 0xAA),
                },
            ],
        )
        .unwrap();
        let pkg_bytes = pkg.encode();
        let pkg_sha = rustic_crypto::sha256(&pkg_bytes);
        let repo = RepoIndex::create_signed(
            &seed,
            "stable",
            vec![RepoEntry {
                name: String::from("sys-update"),
                version: String::from("4.2.0"),
                path: String::from("/repo/sys-update.rpkg"),
                sha256: pkg_sha,
                size_bytes: pkg_bytes.len() as u64,
            }],
        )
        .unwrap();

        let mut fs = MockFs::new();
        fs.seed_file(DEFAULT_PKG_PUBKEY_PATH, &pkg.signer_pubkey);
        fs.seed_file("/etc/rustic-version", b"4.1.0\n");
        let mut net = StreamingOtaNet::new(65_536, false);
        net.files
            .insert(String::from("/repo/index.sig"), repo.encode());
        net.files
            .insert(String::from("/repo/sys-update.rpkg"), pkg_bytes.clone());

        let mut engine = BrokerEngine::new(fs);
        engine.attach_net(Box::new(net));

        // Grant AGENT READ on service:pkg alone -> check_update is denied without net:READ or pkg:ADMIN.
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::service("pkg").unwrap(),
                    actions: ActionMask::READ,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(5000),
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();

        let check_req = pkg_call(
            "check_update",
            vec![
                kvs("host", "ota.rustic.local"),
                kv("port", Value::U64(8443)),
            ],
        );
        assert_eq!(
            engine.handle_call(AGENT, &check_req, 9).status,
            Err(RBusError::Denied)
        );
        // Grant AGENT READ on service:net as well -> check_update succeeds.
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::service("net").unwrap(),
                    actions: ActionMask::READ,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(5000),
                    snapshot_name: None,
                },
                9,
            )
            .unwrap();
        let resp = engine.handle_call(AGENT, &check_req, 10);
        assert_eq!(resp.status, Ok(()));
        assert_eq!(
            resp.payload
                .get("update_available")
                .and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            resp.payload.get("current_version").and_then(Value::as_str),
            Some("4.1.0")
        );
        assert_eq!(
            resp.payload
                .get("available_version")
                .and_then(Value::as_str),
            Some("4.2.0")
        );
        assert_eq!(
            resp.payload.get("pkg_name").and_then(Value::as_str),
            Some("sys-update")
        );
        assert_eq!(
            resp.payload.get("size_bytes").and_then(Value::as_u64),
            Some(pkg_bytes.len() as u64)
        );
        assert_eq!(
            resp.payload.get("sha256").and_then(Value::as_str),
            Some(hex_encode_32(&pkg_sha).as_str())
        );

        // Graceful fallback when `https_stream_start` returns `https_stream_unsupported`.
        let fetched = engine.handle_call(
            ADMIN,
            &pkg_call(
                "fetch",
                vec![
                    kvs("host", "ota.rustic.local"),
                    kv("port", Value::U64(8443)),
                    kvs("index_path", "/repo/index.sig"),
                    kvs("name", "sys-update"),
                ],
            ),
            11,
        );
        assert_eq!(fetched.status, Ok(()));

        // When /etc/rustic-version matches available_version -> update_available == false.
        engine
            .fs
            .write_file("/etc/rustic-version", b"4.2.0\n", false)
            .unwrap();
        let up_to_date = engine.handle_call(AGENT, &check_req, 12);
        assert_eq!(up_to_date.status, Ok(()));
        assert_eq!(
            up_to_date
                .payload
                .get("update_available")
                .and_then(Value::as_bool),
            Some(false)
        );
    }

    #[test]
    fn pkg_sys_upgrade_streams_large_rpkg_flashes_esp_confirms_and_rolls_back() {
        let seed = [0x44u8; 32];
        // > 256 KiB kernel so streaming exercises multiple 64 KiB chunks beyond 224 KiB cap.
        let new_kernel = make_synthetic_elf64(300 * 1024, 0x5B);
        let expected_kernel_sha = hex_encode_32(&rustic_crypto::sha256(&new_kernel));
        let pkg = Package::create_signed(
            &seed,
            "sys-update",
            "4.2.0",
            vec![
                PkgFile {
                    path: String::from("/etc/rustic-version"),
                    executable: false,
                    bytes: b"4.2.0\n".to_vec(),
                },
                PkgFile {
                    path: String::from("/boot/kernel.elf"),
                    executable: false,
                    bytes: new_kernel.clone(),
                },
            ],
        )
        .unwrap();
        let pkg_bytes = pkg.encode();
        let pkg_sha = rustic_crypto::sha256(&pkg_bytes);
        let repo = RepoIndex::create_signed(
            &seed,
            "stable",
            vec![RepoEntry {
                name: String::from("sys-update"),
                version: String::from("4.2.0"),
                path: String::from("/repo/sys-update.rpkg"),
                sha256: pkg_sha,
                size_bytes: pkg_bytes.len() as u64,
            }],
        )
        .unwrap();

        let initial_limine = "\
timeout: 2
serial: yes
default_entry: 1

/RusticOS Slot A
    protocol: limine
    path: boot():/boot/slot-a/kernel.elf
    cmdline: mode=desktop

/RusticOS Slot B
    protocol: limine
    path: boot():/boot/slot-b/kernel.elf
    cmdline: mode=desktop
";

        let mut fs = MockFs::new();
        fs.seed_file(DEFAULT_PKG_PUBKEY_PATH, &pkg.signer_pubkey);
        fs.seed_file("/etc/rustic-version", b"4.1.0\n");
        fs.seed_file(ESP_LIMINE_ROOT, initial_limine.as_bytes());
        fs.seed_file(ESP_LIMINE_SUB, initial_limine.as_bytes());

        let mut net = StreamingOtaNet::new(65_536, true);
        net.files
            .insert(String::from("/repo/index.sig"), repo.encode());
        net.files
            .insert(String::from("/repo/sys-update.rpkg"), pkg_bytes.clone());

        let mut engine = BrokerEngine::new(EspSplitMockFs::new(fs));
        engine.attach_net(Box::new(net));

        // 0. pkg.fetch streams large (>224 KiB) `.rpkg` cleanly beyond single-shot cap.
        let fetched = engine.handle_call(
            ADMIN,
            &pkg_call(
                "fetch",
                vec![
                    kvs("host", "ota.rustic.local"),
                    kv("port", Value::U64(8443)),
                    kvs("index_path", "/repo/index.sig"),
                    kvs("name", "sys-update"),
                    kvs("dest", "/packages/fetched.rpkg"),
                ],
            ),
            4,
        );
        assert_eq!(fetched.status, Ok(()));
        assert_eq!(
            engine.fs.read_file("/packages/fetched.rpkg").unwrap().len(),
            pkg_bytes.len()
        );

        // Non-admin without ADMIN grant cannot execute sys_upgrade.
        let upgrade_req = pkg_call(
            "sys_upgrade",
            vec![
                kvs("host", "ota.rustic.local"),
                kv("port", Value::U64(8443)),
                kvs("ip", "10.0.2.2"),
            ],
        );
        assert_eq!(
            engine.handle_call(AGENT, &upgrade_req, 5).status,
            Err(RBusError::Denied)
        );

        // 1. Streaming HTTPS sys_upgrade flashes Slot B on /boot/esp and updates limine.conf.
        let up = engine.handle_call(ADMIN, &upgrade_req, 10);
        assert_eq!(up.status, Ok(()));
        assert_eq!(
            up.payload.get("active_slot").and_then(Value::as_str),
            Some("B")
        );
        assert_eq!(
            up.payload.get("active_version").and_then(Value::as_str),
            Some("4.2.0")
        );
        assert_eq!(
            up.payload.get("os_version").and_then(Value::as_str),
            Some("4.2.0")
        );
        assert_eq!(
            up.payload.get("esp_mounted").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            up.payload.get("esp_flashed").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            up.payload.get("reboot_required").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            up.payload.get("boot_active_slot").and_then(Value::as_str),
            Some("B")
        );
        assert_eq!(
            up.payload.get("boot_healthy_slot").and_then(Value::as_str),
            Some("A")
        );
        assert_eq!(
            up.payload.get("boot_pending_slot").and_then(Value::as_str),
            Some("B")
        );
        assert_eq!(
            up.payload.get("kernel_sha256").and_then(Value::as_str),
            Some(expected_kernel_sha.as_str())
        );

        assert_eq!(engine.fs.read_file(ESP_SLOT_B_KERNEL).unwrap(), new_kernel);
        assert_eq!(
            engine.fs.read_file("/packages/sys-update.rpkg").unwrap(),
            pkg_bytes
        );
        let limine_root = String::from_utf8(engine.fs.read_file(ESP_LIMINE_ROOT).unwrap()).unwrap();
        assert!(limine_root.contains("default_entry: 2"), "{limine_root}");
        assert!(
            limine_root.contains("cmdline: mode=desktop"),
            "{limine_root}"
        );
        let limine_sub = String::from_utf8(engine.fs.read_file(ESP_LIMINE_SUB).unwrap()).unwrap();
        assert!(limine_sub.contains("default_entry: 2"), "{limine_sub}");

        let meta_root =
            BootSlotMeta::decode(&engine.fs.read_file(BOOT_AB_META_PATH).unwrap()).unwrap();
        let meta_esp =
            BootSlotMeta::decode(&engine.fs.read_file(ESP_BOOT_AB_META_PATH).unwrap()).unwrap();
        assert_eq!(meta_root, meta_esp);
        assert_eq!(meta_root.active_slot, SlotId::B);
        assert_eq!(meta_root.slot_b_sha256, expected_kernel_sha);

        // 2. pkg.slots reports all enriched ESP + boot_ab fields.
        let slots_resp = engine.handle_call(ADMIN, &pkg_call("slots", Vec::new()), 11);
        assert_eq!(slots_resp.status, Ok(()));
        assert_eq!(
            slots_resp
                .payload
                .get("esp_mounted")
                .and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            slots_resp
                .payload
                .get("boot_active_slot")
                .and_then(Value::as_str),
            Some("B")
        );
        assert_eq!(
            slots_resp
                .payload
                .get("slot_b_sha256")
                .and_then(Value::as_str),
            Some(expected_kernel_sha.as_str())
        );

        // 3. pkg.health_confirm promotes Slot B to healthy in both SystemSlots and BootSlotMeta.
        let hc = engine.handle_call(ADMIN, &pkg_call("health_confirm", Vec::new()), 12);
        assert_eq!(hc.status, Ok(()));
        assert_eq!(
            hc.payload.get("health_confirmed").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            hc.payload.get("boot_healthy_slot").and_then(Value::as_str),
            Some("B")
        );
        assert_eq!(
            hc.payload.get("boot_pending_slot").and_then(Value::as_str),
            Some("-")
        );
        let confirmed_esp =
            BootSlotMeta::decode(&engine.fs.read_file(ESP_BOOT_AB_META_PATH).unwrap()).unwrap();
        assert_eq!(confirmed_esp.healthy_slot, SlotId::B);
        assert_eq!(confirmed_esp.pending_slot, None);

        // 4. pkg.slot_rollback actively rewrites ESP limine.conf to default_entry: 1
        //    (even though EspSplitMockFs does NOT roll back /boot/esp on CoW snap_rollback)
        //    and restores `/` CoW snapshot (/etc/rustic-version back to 4.1.0)!
        let rb = engine.handle_call(ADMIN, &pkg_call("slot_rollback", Vec::new()), 13);
        assert_eq!(rb.status, Ok(()));
        assert_eq!(
            rb.payload.get("active_slot").and_then(Value::as_str),
            Some("A")
        );
        assert_eq!(
            rb.payload.get("boot_active_slot").and_then(Value::as_str),
            Some("A")
        );
        assert_eq!(
            rb.payload.get("boot_healthy_slot").and_then(Value::as_str),
            Some("A")
        );
        assert_eq!(
            rb.payload.get("os_version").and_then(Value::as_str),
            Some("4.1.0")
        );
        assert_eq!(
            engine.fs.read_file("/etc/rustic-version").unwrap(),
            b"4.1.0\n"
        );
        let reverted_root =
            String::from_utf8(engine.fs.read_file(ESP_LIMINE_ROOT).unwrap()).unwrap();
        assert!(
            reverted_root.contains("default_entry: 1"),
            "{reverted_root}"
        );
        assert!(
            reverted_root.contains("cmdline: mode=desktop"),
            "{reverted_root}"
        );
        let reverted_sub = String::from_utf8(engine.fs.read_file(ESP_LIMINE_SUB).unwrap()).unwrap();
        assert!(reverted_sub.contains("default_entry: 1"), "{reverted_sub}");
        assert!(engine.fs.esp_syncs >= 3);
    }

    #[test]
    fn pkg_sys_upgrade_without_esp_sets_esp_flashed_false_and_rejects_bad_elf() {
        let seed = [0x66u8; 32];
        let good_pkg = Package::create_signed(
            &seed,
            "sys-update",
            "4.3.0",
            vec![
                PkgFile {
                    path: String::from("/etc/rustic-version"),
                    executable: false,
                    bytes: b"4.3.0\n".to_vec(),
                },
                PkgFile {
                    path: String::from("/boot/kernel.elf"),
                    executable: false,
                    bytes: make_synthetic_elf64(128, 0xCC),
                },
            ],
        )
        .unwrap();
        let bad_elf_pkg = Package::create_signed(
            &seed,
            "sys-update",
            "4.3.1",
            vec![PkgFile {
                path: String::from("/boot/kernel.elf"),
                executable: false,
                bytes: b"NOT_AN_ELF_KERNEL_PAYLOAD".to_vec(),
            }],
        )
        .unwrap();

        let mut fs = MockFs::new();
        fs.seed_file(DEFAULT_PKG_PUBKEY_PATH, &good_pkg.signer_pubkey);
        fs.seed_file("/packages/good.rpkg", &good_pkg.encode());
        fs.seed_file("/packages/bad.rpkg", &bad_elf_pkg.encode());
        let mut engine = BrokerEngine::new(fs);

        // Corrupt/non-ELF kernel rejected BEFORE touching slots!
        let bad_resp = engine.handle_call(
            ADMIN,
            &pkg_call("sys_upgrade", vec![kvs("path", "/packages/bad.rpkg")]),
            1,
        );
        assert_eq!(bad_resp.status, Err(RBusError::Invalid));
        assert_eq!(
            bad_resp.payload.get("error").and_then(Value::as_str),
            Some("invalid_kernel_elf")
        );
        assert_eq!(
            engine.load_system_slots().ok().map(|s| s.active_slot),
            Some(SlotId::A)
        );

        // Without /boot/esp (Live RAMDisk), local sys_upgrade succeeds with esp_flashed=false
        // and still persists /etc/sys/boot-ab.meta honestly.
        let ok = engine.handle_call(
            ADMIN,
            &pkg_call("sys_upgrade", vec![kvs("path", "/packages/good.rpkg")]),
            2,
        );
        assert_eq!(ok.status, Ok(()));
        assert_eq!(
            ok.payload.get("esp_mounted").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            ok.payload.get("esp_flashed").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            ok.payload.get("reboot_required").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            ok.payload.get("boot_active_slot").and_then(Value::as_str),
            Some("B")
        );
        assert!(engine.fs.read_file(BOOT_AB_META_PATH).is_ok());
    }
}
