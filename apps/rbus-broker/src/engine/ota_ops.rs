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
pub(super) const DEFAULT_OTA_INDEX_PATH: &str = "/repo/index.sig";
pub(super) const DEFAULT_OTA_PKG_NAME: &str = "sys-update";
pub(super) const DEFAULT_OTA_PORT: u16 = 443;

/// Maximum `.rpkg` payload streamed over HTTPS (64 MiB, covering full driver-domain + kernel OTA bundles).
pub(super) const MAX_OTA_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;
pub(super) const MAX_EMPTY_STREAM_POLLS: usize = 2000;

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

pub(super) fn optional_port_arg(
    req: &CallRequest,
    key: &str,
    default_port: u16,
) -> Result<u16, ExecFailure> {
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

pub(super) fn validate_package_kernel(verified: &Package) -> Result<Option<&[u8]>, ExecFailure> {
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
#[path = "ota_ops_tests.rs"]
mod tests;
