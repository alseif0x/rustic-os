// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` `APP-CTRL v1` Android/Waydroid (`0x0050..=0x0053`)
//! and iOS compatibility (`0x0060..=0x0063`) capability constants, opcodes, `ReadyInfo` additive
//! fields, and isolated profile/prefix inventory & reset codecs (`M108`, `M110`).
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec::Vec};

use crate::app_ctrl::{
    AppCtrlError, AppCtrlMsg, MAX_WINE_PREFIX_NAME_LEN, MAX_WINE_PREFIXES, ReadyInfo,
    is_valid_wine_prefix_name, parse_kv,
};

/// `APP-CTRL v1` guest capability flag advertising Waydroid/Android domain support.
pub const APP_CAP_WAYDROID_ANDROID: u32 = 1 << 6;
/// Maximum byte length of an isolated Android profile name (`[a-zA-Z0-9._-]{1,48}`).
pub const MAX_ANDROID_PROFILE_NAME_LEN: usize = MAX_WINE_PREFIX_NAME_LEN;
/// Maximum number of tracked Android profiles returned in one TSV response.
pub const MAX_ANDROID_PROFILES: usize = MAX_WINE_PREFIXES;

pub const APP_OP_ANDROID_PROFILE_LIST_REQ: u16 = 0x0050;
pub const APP_OP_ANDROID_PROFILE_LIST_RESP: u16 = 0x0051;
pub const APP_OP_ANDROID_PROFILE_RESET_REQ: u16 = 0x0052;
pub const APP_OP_ANDROID_PROFILE_RESET_RESP: u16 = 0x0053;

/// `APP-CTRL v1` guest capability flag advertising iOS compatibility domain support.
pub const APP_CAP_IOS_COMPAT: u32 = 1 << 7;
/// Maximum byte length of an isolated iOS prefix name (`[a-zA-Z0-9._-]{1,48}`).
pub const MAX_IOS_PREFIX_NAME_LEN: usize = MAX_WINE_PREFIX_NAME_LEN;
/// Maximum number of tracked iOS prefixes returned in one TSV response.
pub const MAX_IOS_PREFIXES: usize = MAX_WINE_PREFIXES;

pub const APP_OP_IOS_PREFIX_LIST_REQ: u16 = 0x0060;
pub const APP_OP_IOS_PREFIX_LIST_RESP: u16 = 0x0061;
pub const APP_OP_IOS_PREFIX_RESET_REQ: u16 = 0x0062;
pub const APP_OP_IOS_PREFIX_RESET_RESP: u16 = 0x0063;

/// Isolated Android/Waydroid profile inventory entry (`profile\truntime\tabi\tapp_count\tstatus\n`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AndroidProfileEntry {
    pub profile: String,
    pub runtime: String,
    pub abi: String,
    pub app_count: u32,
    pub status: String,
}

/// Guest-to-host Android/Waydroid profile reset outcome (`APP_OP_ANDROID_PROFILE_RESET_RESP`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AndroidProfileResetResult {
    pub ok: bool,
    pub profile: String,
    pub error: String,
}

impl AndroidProfileResetResult {
    /// Formats `ok=<0|1>\nprofile=<name>\n[error=<reason>\n]` matching C `rustic-app-agent`.
    pub fn to_payload(&self) -> String {
        let mut out = format!("ok={}\nprofile={}\n", u8::from(self.ok), self.profile);
        if !self.error.is_empty() {
            out.push_str(&format!("error={}\n", self.error));
        }
        out
    }
}

/// Validates an isolated Android profile name: 1..=48 ASCII `[a-zA-Z0-9._-]`,
/// not starting with `.`, and containing neither `..` nor `/`.
pub fn is_valid_android_profile_name(name: &str) -> bool {
    name.len() <= MAX_ANDROID_PROFILE_NAME_LEN && is_valid_wine_prefix_name(name)
}

/// Appends additive Android/Waydroid readiness keys to an `APP_OP_READY` payload when set.
pub(crate) fn append_ready_android_fields(info: &ReadyInfo, out: &mut String) {
    if info.android
        || !info.android_runtime.is_empty()
        || !info.android_abi.is_empty()
        || info.android_binder
        || info.android_profiles > 0
    {
        let b = u8::from;
        out.push_str(&format!(
            "android={}\nandroid_runtime={}\nandroid_abi={}\nandroid_binder={}\nandroid_profiles={}\n",
            b(info.android),
            info.android_runtime,
            info.android_abi,
            b(info.android_binder),
            info.android_profiles
        ));
    }
}

/// Applies additive Android/Waydroid `key=value` fields into [`ReadyInfo`].
pub(crate) fn apply_ready_android_kv(info: &mut ReadyInfo, k: &str, v: &str) {
    let on = |s: &str| s == "1" || s == "true";
    match k {
        "android" => info.android = on(v),
        "android_runtime" => info.android_runtime = String::from(v),
        "android_abi" => info.android_abi = String::from(v),
        "android_binder" => info.android_binder = on(v),
        "android_profiles" => info.android_profiles = v.parse().unwrap_or(0),
        _ => {}
    }
}

/// Parses UTF-8 TSV `APP_OP_ANDROID_PROFILE_LIST_RESP` lines
/// (`profile\truntime\tabi\tapp_count\tstatus\n`).
pub fn parse_android_profile_list(payload: &str) -> Vec<AndroidProfileEntry> {
    let mut out = Vec::new();
    for raw in payload.lines() {
        if out.len() >= MAX_ANDROID_PROFILES {
            break;
        }
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let (Some(profile), Some(runtime)) = (cols.next(), cols.next()) else {
            continue;
        };
        let profile = profile.trim();
        if !is_valid_android_profile_name(profile) {
            continue;
        }
        let abi = cols.next().map_or("", str::trim);
        let app_count = cols
            .next()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let status = match cols.next().map(str::trim) {
            Some(s) if !s.is_empty() => s,
            _ => "ready",
        };
        out.push(AndroidProfileEntry {
            profile: String::from(profile),
            runtime: String::from(runtime.trim()),
            abi: String::from(abi),
            app_count,
            status: String::from(status),
        });
    }
    out
}

/// Encodes isolated Android profile entries as UTF-8 TSV
/// (`profile\truntime\tabi\tapp_count\tstatus\n`).
pub fn encode_android_profile_list(entries: &[AndroidProfileEntry]) -> String {
    let mut out = String::new();
    for e in entries.iter().take(MAX_ANDROID_PROFILES) {
        if !is_valid_android_profile_name(&e.profile) {
            continue;
        }
        let status = if e.status.is_empty() {
            "ready"
        } else {
            e.status.as_str()
        };
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            e.profile, e.runtime, e.abi, e.app_count, status
        ));
    }
    out
}

/// Encodes a validated `APP_OP_ANDROID_PROFILE_RESET_REQ` payload (`profile=<name>\n`).
pub fn encode_android_profile_reset_req(profile: &str) -> Result<String, AppCtrlError> {
    if !is_valid_android_profile_name(profile) {
        return Err(AppCtrlError::InvalidPayload);
    }
    Ok(format!("profile={profile}\n"))
}

/// Parses and validates an `APP_OP_ANDROID_PROFILE_RESET_REQ` payload
/// accepting `profile=<name>\n` or `prefix=<name>\n`.
pub fn parse_android_profile_reset_req(payload: &str) -> Result<String, AppCtrlError> {
    let mut profile = String::new();
    let mut prefix_fallback = String::new();
    parse_kv(payload, |k, v| match k {
        "profile" => profile = String::from(v),
        "prefix" => prefix_fallback = String::from(v),
        _ => {}
    });
    let chosen = if !profile.is_empty() {
        profile
    } else {
        prefix_fallback
    };
    if !is_valid_android_profile_name(&chosen) {
        return Err(AppCtrlError::InvalidPayload);
    }
    Ok(chosen)
}

/// Parses an `APP_OP_ANDROID_PROFILE_RESET_RESP` payload
/// (`ok=<0|1>\nprofile=<name>\n[error=<reason>\n]`).
pub fn parse_android_profile_reset_result(payload: &str) -> AndroidProfileResetResult {
    let mut res = AndroidProfileResetResult::default();
    parse_kv(payload, |k, v| match k {
        "ok" => res.ok = matches!(v, "1" | "true" | "ok"),
        "status" => res.ok = matches!(v, "ok" | "1" | "true"),
        "profile" | "prefix" => res.profile = String::from(v),
        "error" => res.error = String::from(v),
        _ => {}
    });
    res
}

/// Isolated iOS prefix inventory entry (`prefix\truntime\tarch\tapp_count\tstatus\n`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosPrefixEntry {
    pub prefix: String,
    pub runtime: String,
    pub arch: String,
    pub app_count: u32,
    pub status: String,
}

/// Guest-to-host iOS prefix reset outcome (`APP_OP_IOS_PREFIX_RESET_RESP`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosPrefixResetResult {
    pub ok: bool,
    pub prefix: String,
    pub error: String,
}

impl IosPrefixResetResult {
    /// Formats `ok=<0|1>\nprefix=<name>\n[error=<reason>\n]` matching C `rustic-app-agent`.
    pub fn to_payload(&self) -> String {
        let mut out = format!("ok={}\nprefix={}\n", u8::from(self.ok), self.prefix);
        if !self.error.is_empty() {
            out.push_str(&format!("error={}\n", self.error));
        }
        out
    }
}

/// Validates an isolated iOS prefix name: 1..=48 ASCII `[a-zA-Z0-9._-]`,
/// not starting with `.`, and containing neither `..` nor `/`.
pub fn is_valid_ios_prefix_name(name: &str) -> bool {
    name.len() <= MAX_IOS_PREFIX_NAME_LEN && is_valid_wine_prefix_name(name)
}

/// Appends additive iOS compatibility readiness keys to an `APP_OP_READY` payload when set.
pub(crate) fn append_ready_ios_fields(info: &ReadyInfo, out: &mut String) {
    if info.ios
        || !info.ios_runtime.is_empty()
        || info.ios_touchhle
        || info.ios_sim_darling
        || info.ios_prefixes > 0
    {
        let b = u8::from;
        out.push_str(&format!(
            "ios={}\nios_runtime={}\nios_touchhle={}\nios_sim_darling={}\nios_prefixes={}\n",
            b(info.ios),
            info.ios_runtime,
            b(info.ios_touchhle),
            b(info.ios_sim_darling),
            info.ios_prefixes
        ));
    }
}

/// Applies additive iOS compatibility `key=value` fields into [`ReadyInfo`].
pub(crate) fn apply_ready_ios_kv(info: &mut ReadyInfo, k: &str, v: &str) {
    let on = |s: &str| s == "1" || s == "true";
    match k {
        "ios" => info.ios = on(v),
        "ios_runtime" => info.ios_runtime = String::from(v),
        "ios_touchhle" => info.ios_touchhle = on(v),
        "ios_sim_darling" => info.ios_sim_darling = on(v),
        "ios_prefixes" => info.ios_prefixes = v.parse().unwrap_or(0),
        _ => {}
    }
}

/// Appends additive Android and iOS readiness keys to an `APP_OP_READY` payload when set.
pub(crate) fn append_ready_mobile_fields(info: &ReadyInfo, out: &mut String) {
    append_ready_android_fields(info, out);
    append_ready_ios_fields(info, out);
}

/// Applies additive Android and iOS `key=value` fields into [`ReadyInfo`].
pub(crate) fn apply_ready_mobile_kv(info: &mut ReadyInfo, k: &str, v: &str) {
    apply_ready_android_kv(info, k, v);
    apply_ready_ios_kv(info, k, v);
}

/// Parses UTF-8 TSV `APP_OP_IOS_PREFIX_LIST_RESP` lines
/// (`prefix\truntime\tarch\tapp_count\tstatus\n`).
pub fn parse_ios_prefix_list(payload: &str) -> Vec<IosPrefixEntry> {
    let mut out = Vec::new();
    for raw in payload.lines() {
        if out.len() >= MAX_IOS_PREFIXES {
            break;
        }
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let (Some(prefix), Some(runtime)) = (cols.next(), cols.next()) else {
            continue;
        };
        let prefix = prefix.trim();
        if !is_valid_ios_prefix_name(prefix) {
            continue;
        }
        let arch = cols.next().map_or("", str::trim);
        let app_count = cols
            .next()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let status = match cols.next().map(str::trim) {
            Some(s) if !s.is_empty() => s,
            _ => "ready",
        };
        out.push(IosPrefixEntry {
            prefix: String::from(prefix),
            runtime: String::from(runtime.trim()),
            arch: String::from(arch),
            app_count,
            status: String::from(status),
        });
    }
    out
}

/// Encodes isolated iOS prefix entries as UTF-8 TSV
/// (`prefix\truntime\tarch\tapp_count\tstatus\n`).
pub fn encode_ios_prefix_list(entries: &[IosPrefixEntry]) -> String {
    let mut out = String::new();
    for e in entries.iter().take(MAX_IOS_PREFIXES) {
        if !is_valid_ios_prefix_name(&e.prefix) {
            continue;
        }
        let status = if e.status.is_empty() {
            "ready"
        } else {
            e.status.as_str()
        };
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            e.prefix, e.runtime, e.arch, e.app_count, status
        ));
    }
    out
}

/// Encodes a validated `APP_OP_IOS_PREFIX_RESET_REQ` payload (`prefix=<name>\n`).
pub fn encode_ios_prefix_reset_req(prefix: &str) -> Result<String, AppCtrlError> {
    if !is_valid_ios_prefix_name(prefix) {
        return Err(AppCtrlError::InvalidPayload);
    }
    Ok(format!("prefix={prefix}\n"))
}

/// Parses and validates an `APP_OP_IOS_PREFIX_RESET_REQ` payload (`prefix=<name>\n`).
pub fn parse_ios_prefix_reset_req(payload: &str) -> Result<String, AppCtrlError> {
    let mut prefix = String::new();
    parse_kv(payload, |k, v| {
        if k == "prefix" {
            prefix = String::from(v);
        }
    });
    if !is_valid_ios_prefix_name(&prefix) {
        return Err(AppCtrlError::InvalidPayload);
    }
    Ok(prefix)
}

/// Parses an `APP_OP_IOS_PREFIX_RESET_RESP` payload
/// (`ok=<0|1>\nprefix=<name>\n[error=<reason>\n]`).
pub fn parse_ios_prefix_reset_result(payload: &str) -> IosPrefixResetResult {
    let mut res = IosPrefixResetResult::default();
    parse_kv(payload, |k, v| match k {
        "ok" => res.ok = matches!(v, "1" | "true" | "ok"),
        "status" => res.ok = matches!(v, "ok" | "1" | "true"),
        "prefix" => res.prefix = String::from(v),
        "error" => res.error = String::from(v),
        _ => {}
    });
    res
}

/// Decodes Android (`0x0050..=0x0053`) and iOS (`0x0060..=0x0063`) `APP-CTRL v1` opcodes.
pub(crate) fn decode_mobile_msg(opcode: u16, p: &[u8]) -> Result<AppCtrlMsg, AppCtrlError> {
    use AppCtrlMsg as M;
    let text = || core::str::from_utf8(p).map_err(|_| AppCtrlError::InvalidPayload);
    match opcode {
        APP_OP_ANDROID_PROFILE_LIST_REQ => p
            .is_empty()
            .then_some(M::AndroidProfileListReq)
            .ok_or(AppCtrlError::InvalidPayload),
        APP_OP_ANDROID_PROFILE_LIST_RESP => Ok(M::AndroidProfileListResp(
            parse_android_profile_list(text()?),
        )),
        APP_OP_ANDROID_PROFILE_RESET_REQ => Ok(M::AndroidProfileResetReq(
            parse_android_profile_reset_req(text()?)?,
        )),
        APP_OP_ANDROID_PROFILE_RESET_RESP => Ok(M::AndroidProfileResetResp(
            parse_android_profile_reset_result(text()?),
        )),
        APP_OP_IOS_PREFIX_LIST_REQ => p
            .is_empty()
            .then_some(M::IosPrefixListReq)
            .ok_or(AppCtrlError::InvalidPayload),
        APP_OP_IOS_PREFIX_LIST_RESP => Ok(M::IosPrefixListResp(parse_ios_prefix_list(text()?))),
        APP_OP_IOS_PREFIX_RESET_REQ => {
            Ok(M::IosPrefixResetReq(parse_ios_prefix_reset_req(text()?)?))
        }
        APP_OP_IOS_PREFIX_RESET_RESP => Ok(M::IosPrefixResetResp(parse_ios_prefix_reset_result(
            text()?,
        ))),
        other => Err(AppCtrlError::UnknownOpcode(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_ctrl::{
        AppCtrlFrame, AppCtrlStream, decode_frame, decode_raw_frame, encode_frame,
        encode_raw_frame, parse_ready_info,
    };
    use alloc::vec;

    #[test]
    fn android_capability_and_opcode_constants_match_c_wire_contract() {
        assert_eq!(APP_CAP_WAYDROID_ANDROID, 0x40);
        assert_eq!(APP_OP_ANDROID_PROFILE_LIST_REQ, 0x0050);
        assert_eq!(APP_OP_ANDROID_PROFILE_LIST_RESP, 0x0051);
        assert_eq!(APP_OP_ANDROID_PROFILE_RESET_REQ, 0x0052);
        assert_eq!(APP_OP_ANDROID_PROFILE_RESET_RESP, 0x0053);
    }

    #[test]
    fn android_profile_name_validation_rejects_traversal_and_invalid_chars() {
        let max_valid = "a".repeat(MAX_ANDROID_PROFILE_NAME_LEN);
        let too_long = "a".repeat(MAX_ANDROID_PROFILE_NAME_LEN + 1);
        for ok in [
            "default",
            "org.fdroid.fdroid",
            "App_v2.3-beta",
            "0",
            max_valid.as_str(),
        ] {
            assert!(is_valid_android_profile_name(ok), "expected valid `{ok}`");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "../home",
            "a..b",
            "foo/bar",
            "foo\\bar",
            "with space",
            "bad;cmd",
            "café",
            too_long.as_str(),
        ] {
            assert!(
                !is_valid_android_profile_name(bad),
                "expected invalid `{bad}`"
            );
        }
    }

    #[test]
    fn ready_info_android_fields_preserve_legacy_compat_and_roundtrip() {
        let legacy_payload = "kernel=6.12.10\ndistro=alpine-3.21\nwayland=1\nfirefox=1\nwine=0\nhome_mounted=1\napp_count=3\n";
        let legacy = parse_ready_info(legacy_payload);
        assert!(!legacy.android);
        assert_eq!(legacy.android_runtime, "");
        assert_eq!(legacy.android_abi, "");
        assert!(!legacy.android_binder);
        assert_eq!(legacy.android_profiles, 0);
        assert!(!legacy.to_payload().contains("android="));

        let android_ready = ReadyInfo {
            kernel: String::from("6.12.24-android"),
            distro: String::from("debian-12"),
            wayland: true,
            firefox: false,
            wine: false,
            home_mounted: true,
            app_count: 5,
            android: true,
            android_runtime: String::from("waydroid"),
            android_abi: String::from("x86_64+arm64"),
            android_binder: true,
            android_profiles: 3,
            ..ReadyInfo::default()
        };
        let payload = android_ready.to_payload();
        assert!(payload.contains("android=1\n"));
        assert!(payload.contains("android_runtime=waydroid\n"));
        assert!(payload.contains("android_abi=x86_64+arm64\n"));
        assert!(payload.contains("android_binder=1\n"));
        assert!(payload.contains("android_profiles=3\n"));

        let wire = encode_frame(41, &AppCtrlMsg::Ready(android_ready.clone()));
        assert_eq!(
            decode_frame(&wire),
            Ok(AppCtrlFrame {
                seq: 41,
                msg: AppCtrlMsg::Ready(android_ready),
            })
        );
    }

    #[test]
    fn android_profile_list_and_reset_opcodes_roundtrip_and_reject_bad_payloads() {
        let profiles = vec![
            AndroidProfileEntry {
                profile: String::from("default"),
                runtime: String::from("waydroid"),
                abi: String::from("x86_64"),
                app_count: 2,
                status: String::from("ready"),
            },
            AndroidProfileEntry {
                profile: String::from("org.fdroid.fdroid"),
                runtime: String::from("waydroid"),
                abi: String::from("x86_64+arm64"),
                app_count: 4,
                status: String::from("ready"),
            },
        ];
        assert_eq!(
            encode_android_profile_list(&profiles),
            "default\twaydroid\tx86_64\t2\tready\norg.fdroid.fdroid\twaydroid\tx86_64+arm64\t4\tready\n"
        );

        // Traversal and invalid profile rows are skipped cleanly.
        let parsed = parse_android_profile_list(
            "../evil\twaydroid\tx86_64\t9\tready\n.dot\twaydroid\tx86_64\t0\tready\ndefault\twaydroid\tx86_64\t2\tready\n",
        );
        assert_eq!(parsed, vec![profiles[0].clone()]);

        // List parsing caps at MAX_ANDROID_PROFILES.
        let mut oversized = String::new();
        for i in 0..(MAX_ANDROID_PROFILES + 10) {
            oversized.push_str(&format!("prof-{i}\twaydroid\tx86_64\t1\tready\n"));
        }
        assert_eq!(
            parse_android_profile_list(&oversized).len(),
            MAX_ANDROID_PROFILES
        );

        // Reset request encodes `profile=<name>\n` and parses both `profile=` and `prefix=`.
        assert_eq!(
            encode_android_profile_reset_req("default"),
            Ok(String::from("profile=default\n"))
        );
        assert_eq!(
            encode_android_profile_reset_req("../home"),
            Err(AppCtrlError::InvalidPayload)
        );
        assert_eq!(
            parse_android_profile_reset_req("profile=org.fdroid.fdroid\n"),
            Ok(String::from("org.fdroid.fdroid"))
        );
        assert_eq!(
            parse_android_profile_reset_req("prefix=work-android\n"),
            Ok(String::from("work-android"))
        );
        assert_eq!(
            parse_android_profile_reset_req("profile=.hidden\n"),
            Err(AppCtrlError::InvalidPayload)
        );
        assert_eq!(
            parse_android_profile_reset_req("prefix=../etc\n"),
            Err(AppCtrlError::InvalidPayload)
        );

        // Reset response wire format matches `ok=<0|1>\nprofile=<name>\n[error=<reason>\n]`.
        let reset_ok = AndroidProfileResetResult {
            ok: true,
            profile: String::from("default"),
            error: String::new(),
        };
        assert_eq!(reset_ok.to_payload(), "ok=1\nprofile=default\n");
        let reset_err = AndroidProfileResetResult {
            ok: false,
            profile: String::from("missing"),
            error: String::from("not_found"),
        };
        assert_eq!(
            reset_err.to_payload(),
            "ok=0\nprofile=missing\nerror=not_found\n"
        );

        let cases = [
            (
                APP_OP_ANDROID_PROFILE_LIST_REQ,
                AppCtrlMsg::AndroidProfileListReq,
            ),
            (
                APP_OP_ANDROID_PROFILE_LIST_RESP,
                AppCtrlMsg::AndroidProfileListResp(profiles),
            ),
            (
                APP_OP_ANDROID_PROFILE_RESET_REQ,
                AppCtrlMsg::AndroidProfileResetReq(String::from("default")),
            ),
            (
                APP_OP_ANDROID_PROFILE_RESET_RESP,
                AppCtrlMsg::AndroidProfileResetResp(reset_ok),
            ),
            (
                APP_OP_ANDROID_PROFILE_RESET_RESP,
                AppCtrlMsg::AndroidProfileResetResp(reset_err),
            ),
        ];

        let mut stream = AppCtrlStream::new();
        for (idx, (expected_op, msg)) in cases.into_iter().enumerate() {
            let seq = 80 + idx as u32;
            let wire = encode_frame(seq, &msg);
            let raw = decode_raw_frame(&wire).unwrap();
            assert_eq!(raw.opcode, expected_op);
            assert_eq!(
                decode_frame(&wire),
                Ok(AppCtrlFrame {
                    seq,
                    msg: msg.clone()
                })
            );

            for chunk in wire.chunks(5) {
                stream.push_bytes(chunk);
            }
            assert_eq!(stream.pop_frame(), Some(AppCtrlFrame { seq, msg }));
        }
        assert_eq!(stream.buffered_len(), 0);

        // Reject malformed Android reset request & non-empty list request.
        let bad_reset = encode_frame(
            120,
            &AppCtrlMsg::AndroidProfileResetReq(String::from("../home")),
        );
        assert_eq!(decode_frame(&bad_reset), Err(AppCtrlError::InvalidPayload));
        let nonempty_list_req =
            encode_raw_frame(APP_OP_ANDROID_PROFILE_LIST_REQ, 121, b"unexpected").unwrap();
        assert_eq!(
            decode_frame(&nonempty_list_req),
            Err(AppCtrlError::InvalidPayload)
        );
        let prefix_compat = encode_raw_frame(
            APP_OP_ANDROID_PROFILE_RESET_REQ,
            122,
            b"prefix=legacy-alias\n",
        )
        .unwrap();
        assert_eq!(
            decode_frame(&prefix_compat),
            Ok(AppCtrlFrame {
                seq: 122,
                msg: AppCtrlMsg::AndroidProfileResetReq(String::from("legacy-alias")),
            })
        );
    }

    #[test]
    fn ios_capability_and_opcode_constants_match_c_wire_contract() {
        assert_eq!(APP_CAP_IOS_COMPAT, 0x80);
        assert_eq!(APP_OP_IOS_PREFIX_LIST_REQ, 0x0060);
        assert_eq!(APP_OP_IOS_PREFIX_LIST_RESP, 0x0061);
        assert_eq!(APP_OP_IOS_PREFIX_RESET_REQ, 0x0062);
        assert_eq!(APP_OP_IOS_PREFIX_RESET_RESP, 0x0063);
    }

    #[test]
    fn ios_prefix_name_validation_rejects_traversal_and_invalid_chars() {
        let max_valid = "i".repeat(MAX_IOS_PREFIX_NAME_LEN);
        let too_long = "i".repeat(MAX_IOS_PREFIX_NAME_LEN + 1);
        for ok in [
            "ios-app",
            "com.example.retro",
            "TouchHLE_v0.2-demo",
            "0",
            max_valid.as_str(),
        ] {
            assert!(is_valid_ios_prefix_name(ok), "expected valid `{ok}`");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "../home",
            "a..b",
            "foo/bar",
            "foo\\bar",
            "with space",
            "bad;cmd",
            "café",
            too_long.as_str(),
        ] {
            assert!(!is_valid_ios_prefix_name(bad), "expected invalid `{bad}`");
        }
    }

    #[test]
    fn ready_info_ios_fields_preserve_legacy_compat_and_roundtrip() {
        let legacy_payload = "kernel=6.12.10\ndistro=alpine-3.21\nwayland=1\nfirefox=1\nwine=0\nhome_mounted=1\napp_count=3\n";
        let legacy = parse_ready_info(legacy_payload);
        assert!(!legacy.ios);
        assert_eq!(legacy.ios_runtime, "");
        assert!(!legacy.ios_touchhle);
        assert!(!legacy.ios_sim_darling);
        assert_eq!(legacy.ios_prefixes, 0);
        assert!(!legacy.to_payload().contains("ios="));

        let ios_ready = ReadyInfo {
            kernel: String::from("6.12.24-ios"),
            distro: String::from("debian-12"),
            wayland: true,
            firefox: false,
            wine: false,
            home_mounted: true,
            app_count: 4,
            ios: true,
            ios_runtime: String::from("touchhle+darling"),
            ios_touchhle: true,
            ios_sim_darling: true,
            ios_prefixes: 2,
            ..ReadyInfo::default()
        };
        let payload = ios_ready.to_payload();
        assert!(payload.contains("ios=1\n"));
        assert!(payload.contains("ios_runtime=touchhle+darling\n"));
        assert!(payload.contains("ios_touchhle=1\n"));
        assert!(payload.contains("ios_sim_darling=1\n"));
        assert!(payload.contains("ios_prefixes=2\n"));

        let wire = encode_frame(51, &AppCtrlMsg::Ready(ios_ready.clone()));
        assert_eq!(
            decode_frame(&wire),
            Ok(AppCtrlFrame {
                seq: 51,
                msg: AppCtrlMsg::Ready(ios_ready),
            })
        );
    }

    #[test]
    fn ios_prefix_list_and_reset_opcodes_roundtrip_and_reject_bad_payloads() {
        let prefixes = vec![
            IosPrefixEntry {
                prefix: String::from("monkeyball"),
                runtime: String::from("touchhle"),
                arch: String::from("armv7"),
                app_count: 1,
                status: String::from("ready"),
            },
            IosPrefixEntry {
                prefix: String::from("sim-demo"),
                runtime: String::from("darling"),
                arch: String::from("x86_64-sim"),
                app_count: 2,
                status: String::from("ready"),
            },
        ];
        assert_eq!(
            encode_ios_prefix_list(&prefixes),
            "monkeyball\ttouchhle\tarmv7\t1\tready\nsim-demo\tdarling\tx86_64-sim\t2\tready\n"
        );

        let parsed = parse_ios_prefix_list(
            "../evil\ttouchhle\tarmv7\t9\tready\n.dot\tdarling\tx86_64-sim\t0\tready\nmonkeyball\ttouchhle\tarmv7\t1\tready\n",
        );
        assert_eq!(parsed, vec![prefixes[0].clone()]);

        let mut oversized = String::new();
        for i in 0..(MAX_IOS_PREFIXES + 10) {
            oversized.push_str(&format!("ios-{i}\ttouchhle\tarmv7\t1\tready\n"));
        }
        assert_eq!(parse_ios_prefix_list(&oversized).len(), MAX_IOS_PREFIXES);

        assert_eq!(
            encode_ios_prefix_reset_req("monkeyball"),
            Ok(String::from("prefix=monkeyball\n"))
        );
        assert_eq!(
            encode_ios_prefix_reset_req("../home"),
            Err(AppCtrlError::InvalidPayload)
        );
        assert_eq!(
            parse_ios_prefix_reset_req("prefix=sim-demo\n"),
            Ok(String::from("sim-demo"))
        );
        assert_eq!(
            parse_ios_prefix_reset_req("prefix=.hidden\n"),
            Err(AppCtrlError::InvalidPayload)
        );
        assert_eq!(
            parse_ios_prefix_reset_req("prefix=../etc\n"),
            Err(AppCtrlError::InvalidPayload)
        );

        let reset_ok = IosPrefixResetResult {
            ok: true,
            prefix: String::from("monkeyball"),
            error: String::new(),
        };
        assert_eq!(reset_ok.to_payload(), "ok=1\nprefix=monkeyball\n");
        let reset_err = IosPrefixResetResult {
            ok: false,
            prefix: String::from("missing"),
            error: String::from("not_found"),
        };
        assert_eq!(
            reset_err.to_payload(),
            "ok=0\nprefix=missing\nerror=not_found\n"
        );

        let cases = [
            (APP_OP_IOS_PREFIX_LIST_REQ, AppCtrlMsg::IosPrefixListReq),
            (
                APP_OP_IOS_PREFIX_LIST_RESP,
                AppCtrlMsg::IosPrefixListResp(prefixes),
            ),
            (
                APP_OP_IOS_PREFIX_RESET_REQ,
                AppCtrlMsg::IosPrefixResetReq(String::from("monkeyball")),
            ),
            (
                APP_OP_IOS_PREFIX_RESET_RESP,
                AppCtrlMsg::IosPrefixResetResp(reset_ok),
            ),
            (
                APP_OP_IOS_PREFIX_RESET_RESP,
                AppCtrlMsg::IosPrefixResetResp(reset_err),
            ),
        ];

        let mut stream = AppCtrlStream::new();
        for (idx, (expected_op, msg)) in cases.into_iter().enumerate() {
            let seq = 140 + idx as u32;
            let wire = encode_frame(seq, &msg);
            let raw = decode_raw_frame(&wire).unwrap();
            assert_eq!(raw.opcode, expected_op);
            assert_eq!(
                decode_frame(&wire),
                Ok(AppCtrlFrame {
                    seq,
                    msg: msg.clone()
                })
            );

            for chunk in wire.chunks(5) {
                stream.push_bytes(chunk);
            }
            assert_eq!(stream.pop_frame(), Some(AppCtrlFrame { seq, msg }));
        }
        assert_eq!(stream.buffered_len(), 0);

        let bad_reset = encode_frame(180, &AppCtrlMsg::IosPrefixResetReq(String::from("../home")));
        assert_eq!(decode_frame(&bad_reset), Err(AppCtrlError::InvalidPayload));
        let nonempty_list_req =
            encode_raw_frame(APP_OP_IOS_PREFIX_LIST_REQ, 181, b"unexpected").unwrap();
        assert_eq!(
            decode_frame(&nonempty_list_req),
            Err(AppCtrlError::InvalidPayload)
        );
    }
}
