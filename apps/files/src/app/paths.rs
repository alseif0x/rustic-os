// SPDX-License-Identifier: Apache-2.0
//! Path normalization, file badge colors, and text formatting helpers for RusticOS Files.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::ui_kit::icon;

use super::{
    BADGE_AUDIO_COLOR, BADGE_BIN_COLOR, BADGE_CODE_COLOR, BADGE_DIR_COLOR, BADGE_IMG_COLOR,
    BADGE_PKG_COLOR, DirRow,
};

pub(super) fn tokenize_kv_args(raw: &str) -> Result<Vec<String>, &'static str> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut started = false;

    for ch in raw.chars() {
        if in_quotes {
            if ch == '"' {
                in_quotes = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
            started = true;
        } else if ch.is_ascii_whitespace() {
            if started {
                tokens.push(core::mem::take(&mut current));
                started = false;
            }
        } else {
            current.push(ch);
            started = true;
        }
    }

    if in_quotes {
        return Err("unterminated_quote");
    }
    if started {
        tokens.push(current);
    }
    Ok(tokens)
}

pub(super) fn is_tar_gz_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".tar.gz") || lower.ends_with(".tgz")
}

pub(super) fn file_badge_color(entry: &DirRow) -> u32 {
    if entry.is_dir {
        return if is_macos_app_bundle(&entry.name) {
            BADGE_PKG_COLOR
        } else {
            BADGE_DIR_COLOR
        };
    }
    let ext = entry.name.rsplit('.').next().unwrap_or("");
    if ext.eq_ignore_ascii_case("png")
        || ext.eq_ignore_ascii_case("jpg")
        || ext.eq_ignore_ascii_case("jpeg")
        || ext.eq_ignore_ascii_case("ppm")
        || ext.eq_ignore_ascii_case("svg")
    {
        BADGE_IMG_COLOR
    } else if ext.eq_ignore_ascii_case("wav") {
        BADGE_AUDIO_COLOR
    } else if is_tar_gz_path(&entry.name)
        || compat_file_badge(&entry.name).is_some()
        || ext.eq_ignore_ascii_case("wasm")
        || ext.eq_ignore_ascii_case("rpkg")
    {
        BADGE_PKG_COLOR
    } else if ext.eq_ignore_ascii_case("txt")
        || ext.eq_ignore_ascii_case("md")
        || ext.eq_ignore_ascii_case("rs")
        || ext.eq_ignore_ascii_case("c")
        || ext.eq_ignore_ascii_case("cfg")
        || ext.eq_ignore_ascii_case("json")
        || ext.eq_ignore_ascii_case("html")
    {
        BADGE_CODE_COLOR
    } else {
        BADGE_BIN_COLOR
    }
}

pub(super) fn file_icon_id(entry: &DirRow) -> u16 {
    if entry.is_dir {
        return if is_macos_app_bundle(&entry.name) {
            icon::PACKAGE
        } else {
            icon::FOLDER
        };
    }
    let ext = entry.name.rsplit('.').next().unwrap_or("");
    if is_tar_gz_path(&entry.name)
        || compat_file_badge(&entry.name).is_some()
        || ext.eq_ignore_ascii_case("wasm")
        || ext.eq_ignore_ascii_case("rpkg")
    {
        icon::PACKAGE
    } else if ext.eq_ignore_ascii_case("png")
        || ext.eq_ignore_ascii_case("jpg")
        || ext.eq_ignore_ascii_case("jpeg")
        || ext.eq_ignore_ascii_case("ppm")
        || ext.eq_ignore_ascii_case("svg")
        || ext.eq_ignore_ascii_case("wav")
    {
        icon::VIEWER
    } else if ext.eq_ignore_ascii_case("rs")
        || ext.eq_ignore_ascii_case("c")
        || ext.eq_ignore_ascii_case("h")
        || ext.eq_ignore_ascii_case("py")
        || ext.eq_ignore_ascii_case("js")
        || ext.eq_ignore_ascii_case("json")
        || ext.eq_ignore_ascii_case("toml")
        || ext.eq_ignore_ascii_case("html")
        || ext.eq_ignore_ascii_case("css")
        || ext.eq_ignore_ascii_case("md")
        || ext.eq_ignore_ascii_case("cfg")
    {
        icon::CODE
    } else {
        icon::FILE
    }
}

/// Returns a human-readable media format label for paths handled by `/bin/viewer.elf`.
pub fn media_file_label(path: &str) -> Option<&'static str> {
    let ext = path.rsplit('.').next()?;
    if ext.eq_ignore_ascii_case("wav") {
        Some("WAV Audio")
    } else if ext.eq_ignore_ascii_case("png") {
        Some("PNG Image")
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        Some("JPEG Image")
    } else if ext.eq_ignore_ascii_case("ppm") {
        Some("PPM Image")
    } else if ext.eq_ignore_ascii_case("svg") {
        Some("SVG Vector")
    } else {
        None
    }
}

fn has_nonempty_stem_ext(name: &str, ext: &str) -> bool {
    let base = name.trim().rsplit(['/', '\\']).next().unwrap_or("");
    base.len() > ext.len()
        && base
            .get(base.len() - ext.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(ext))
}

/// Returns `true` when `name` refers to a macOS `.app` application bundle
/// (case-insensitive, non-empty stem, optional trailing `/`).
pub(super) fn is_macos_app_bundle(name: &str) -> bool {
    let trimmed = name.trim().trim_end_matches('/');
    has_nonempty_stem_ext(trimmed, ".app")
}

/// Returns `(compact_badge, human_label)` for Windows/Linux/macOS/Android/iOS App-Domain files.
pub(super) fn compat_file_badge(name: &str) -> Option<(&'static str, &'static str)> {
    if has_nonempty_stem_ext(name, ".exe") {
        Some(("[Win]", "Windows App (Wine/Proton)"))
    } else if has_nonempty_stem_ext(name, ".msi") {
        Some(("[MSI]", "Windows Installer (Wine)"))
    } else if has_nonempty_stem_ext(name, ".desktop") {
        Some(("[Linux]", "Linux Desktop App"))
    } else if is_macos_app_bundle(name) {
        Some(("[macOS]", "macOS App Bundle (Darling)"))
    } else if has_nonempty_stem_ext(name, ".dmg") {
        Some(("[DMG]", "macOS Disk Image (Darling)"))
    } else if has_nonempty_stem_ext(name, ".pkg") {
        Some(("[PKG]", "macOS Installer Package (Darling)"))
    } else if has_nonempty_stem_ext(name, ".apk") {
        Some(("[APK]", "Android App Package (Waydroid)"))
    } else if has_nonempty_stem_ext(name, ".xapk") {
        Some(("[XAPK]", "Android Split Package (Waydroid)"))
    } else if has_nonempty_stem_ext(name, ".aab") {
        Some(("[AAB]", "Android App Bundle (Requires bundletool)"))
    } else if has_nonempty_stem_ext(name, ".ipa") {
        Some(("[IPA]", "iOS App Archive (Experimental)"))
    } else {
        None
    }
}

/// Returns the launch hint displayed in the preview pane for App-Domain compatibility files.
pub(super) fn compat_launch_hint(name: &str) -> Option<&'static str> {
    if has_nonempty_stem_ext(name, ".exe") || has_nonempty_stem_ext(name, ".msi") {
        Some("Launch in isolated Wine/Proton prefix")
    } else if has_nonempty_stem_ext(name, ".desktop") {
        Some("Launch in Linux App-Domain")
    } else if is_macos_app_bundle(name) {
        Some("Launch in isolated Darling prefix")
    } else if has_nonempty_stem_ext(name, ".dmg") {
        Some("Mount & run in isolated Darling prefix")
    } else if has_nonempty_stem_ext(name, ".pkg") {
        Some("Install in isolated Darling prefix")
    } else if has_nonempty_stem_ext(name, ".apk") {
        Some("Install & run in isolated Waydroid profile")
    } else if has_nonempty_stem_ext(name, ".xapk") {
        Some("Install split APK in Waydroid profile")
    } else if has_nonempty_stem_ext(name, ".aab") {
        Some("Convert .aab to .apk with bundletool first")
    } else if has_nonempty_stem_ext(name, ".ipa") {
        Some("Run unencrypted armv7 (touchHLE) or x86-64 sim (Darling)")
    } else {
        None
    }
}

/// Returns `true` for binary App-Domain packages/bundles whose preview renders metadata via
/// `vfs.stat` without issuing `vfs.read` on binary archive/image bytes.
pub(super) fn uses_metadata_compat_preview(badge: &str) -> bool {
    matches!(
        badge,
        "[macOS]" | "[DMG]" | "[PKG]" | "[APK]" | "[XAPK]" | "[AAB]" | "[IPA]"
    )
}

/// Formats the second preview metadata line for a compatibility package/bundle.
pub(super) fn compat_preview_action_line(badge: &str, hint: &str) -> String {
    if badge == "[AAB]" {
        String::from(hint)
    } else {
        format!("Click [Open] to {hint}")
    }
}

/// Normalizes a guest directory path into a clean canonical absolute path.
pub fn normalize_dir_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        String::from("/")
    } else {
        let mut out = String::new();
        for part in parts {
            out.push('/');
            out.push_str(part);
        }
        out
    }
}

/// Joins a canonical directory path `dir` and single child entry `name`.
pub fn join_path(dir: &str, name: &str) -> String {
    let base = normalize_dir_path(dir);
    let clean = name.trim_matches('/');
    if clean.is_empty() {
        base
    } else if base == "/" {
        format!("/{clean}")
    } else {
        format!("{base}/{clean}")
    }
}

/// Returns the parent directory of `dir` (with `"/"` mapping cleanly to `"/"`).
pub fn parent_path(dir: &str) -> String {
    let norm = normalize_dir_path(dir);
    if norm == "/" {
        return norm;
    }
    match norm.rfind('/') {
        Some(0) | None => String::from("/"),
        Some(idx) => String::from(&norm[..idx]),
    }
}

/// Parses a compositor `"resize"` event payload of the form `"<client_w>x<client_h>"`.
pub fn parse_size_arg(arg: &str) -> Option<(u32, u32)> {
    let (w_str, h_str) = arg.trim().split_once('x')?;
    let w = w_str.parse::<u32>().ok()?;
    let h = h_str.parse::<u32>().ok()?;
    if w < 32 || h < 32 {
        return None;
    }
    Some((w, h))
}

pub(super) fn sanitize_display_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' => {}
            '\t' => out.push_str("  "),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

pub(super) fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max_chars {
        return String::from(text);
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}
