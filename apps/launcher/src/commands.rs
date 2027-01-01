// SPDX-License-Identifier: Apache-2.0
//! Fuzzy subsequence/prefix/word-boundary scoring and Quick System Commands for RusticOS Launcher.

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{ThemePack, set_shell_config_request},
};

use crate::app::{LauncherBus, LauncherState, ResultTarget, SearchResult, rbus_req};

/// Actionable quick system command surfaced directly in Spotlight search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SystemCommand {
    Lock,
    Reboot,
    PowerOff,
    SetTheme(ThemePack),
    SetBrightness(u64),
    OpenWifi,
    OpenBluetooth,
    OpenUpdates,
    Screenshot,
}

/// Outcome returned when executing a [`SystemCommand`] or calculator clipboard copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutcome {
    pub ok: bool,
    pub keep_open: bool,
    pub status: String,
}

/// Returns `true` if `ch` starts a new word boundary after `prev`.
#[inline]
const fn is_word_boundary(prev: Option<u8>, cur: u8) -> bool {
    match prev {
        None => true,
        Some(p) => {
            matches!(p, b' ' | b'-' | b'_' | b'/' | b'.' | b'(' | b':')
                || (p.is_ascii_lowercase() && cur.is_ascii_uppercase())
        }
    }
}

/// Case-insensitive ASCII substring index search.
pub(crate) fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return None;
    }
    h.windows(n.len()).position(|w| {
        w.iter()
            .zip(n.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

/// Case-insensitive ASCII substring check.
pub(crate) fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    find_ascii_ci(haystack, needle).is_some()
}

/// Scores a primary display field (`title`, `id`, `filename`, or command name) using:
/// exact match > prefix > word-boundary prefix > contiguous substring > fuzzy subsequence.
pub fn fuzzy_score_primary(haystack: &str, query: &str) -> Option<i32> {
    let q = query.trim();
    if q.is_empty() || haystack.is_empty() {
        return None;
    }
    let h_bytes = haystack.as_bytes();
    let q_bytes = q.as_bytes();
    let len_diff = h_bytes.len().saturating_sub(q_bytes.len()).min(80) as i32;

    if haystack.eq_ignore_ascii_case(q) {
        return Some(1000);
    }
    if h_bytes.len() >= q_bytes.len()
        && h_bytes[..q_bytes.len()]
            .iter()
            .zip(q_bytes.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    {
        return Some(860 - len_diff);
    }
    if let Some(pos) = find_ascii_ci(haystack, q) {
        let prev = pos.checked_sub(1).map(|i| h_bytes[i]);
        let boundary = is_word_boundary(prev, h_bytes[pos]);
        if boundary {
            return Some(740 - (pos.min(40) as i32) - len_diff / 2);
        }
        return Some(620 - (pos.min(50) as i32) - len_diff / 2);
    }

    // Fuzzy subsequence matching for multi-character queries (e.g. "trm" -> Terminal,
    // "brw" -> RusticBrowser, "fls" -> Files).
    if q_bytes.len() < 2 || q_bytes.len() > h_bytes.len() {
        return None;
    }
    fuzzy_subsequence_score(h_bytes, q_bytes)
}

/// Scores secondary metadata (`keywords`, `subtitle`, `categories`, `exec`, full path) using
/// word-exact / word-prefix / substring matching without loose cross-word subsequence noise.
pub fn score_secondary(haystack: &str, query: &str) -> Option<i32> {
    let q = query.trim();
    if q.is_empty() || haystack.is_empty() {
        return None;
    }
    let mut best: Option<i32> = None;
    for tok in haystack.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_') {
        if tok.is_empty() {
            continue;
        }
        let s = if tok.eq_ignore_ascii_case(q) {
            540
        } else if tok.len() >= q.len()
            && tok.as_bytes()[..q.len()]
                .iter()
                .zip(q.as_bytes().iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            490 - tok.len().saturating_sub(q.len()).min(30) as i32
        } else {
            continue;
        };
        best = Some(best.map_or(s, |cur| cur.max(s)));
    }
    if best.is_some() {
        return best;
    }
    find_ascii_ci(haystack, q).map(|pos| 430 - (pos.min(60) as i32))
}

fn fuzzy_subsequence_score(h: &[u8], q: &[u8]) -> Option<i32> {
    // Try starting from every occurrence of `q[0]` in `h` (preferring word boundaries) and keep
    // the highest-scoring tight subsequence match.
    let mut best: Option<i32> = None;
    for start in 0..h.len() {
        if !h[start].eq_ignore_ascii_case(&q[0]) {
            continue;
        }
        let start_prev = start.checked_sub(1).map(|i| h[i]);
        let start_boundary = is_word_boundary(start_prev, h[start]);
        let mut score: i32 = 260;
        if start == 0 {
            score += 48;
        } else if start_boundary {
            score += 36;
        } else {
            score -= 18;
        }

        let mut hi = start + 1;
        let mut prev_match = start;
        let mut matched_all = true;
        let mut boundary_hits = usize::from(start_boundary);

        for &qb in &q[1..] {
            // Prefer a word-boundary hit within a small window if one exists.
            let mut chosen: Option<usize> = None;
            let mut fallback: Option<usize> = None;
            for (idx, &hb) in h.iter().enumerate().skip(hi) {
                if hb.eq_ignore_ascii_case(&qb) {
                    if fallback.is_none() {
                        fallback = Some(idx);
                    }
                    let prev = idx.checked_sub(1).map(|i| h[i]);
                    if is_word_boundary(prev, hb) {
                        chosen = Some(idx);
                        break;
                    }
                }
            }
            let Some(m) = chosen.or(fallback) else {
                matched_all = false;
                break;
            };
            let gap = m.saturating_sub(prev_match + 1);
            let prev = m.checked_sub(1).map(|i| h[i]);
            let is_bnd = is_word_boundary(prev, h[m]);
            if is_bnd {
                boundary_hits += 1;
                score += 24;
            }
            if gap == 0 {
                score += 22;
            } else {
                score -= (gap.min(12) as i32) * 5;
            }
            prev_match = m;
            hi = m + 1;
        }

        if !matched_all {
            continue;
        }
        let span = prev_match - start + 1;
        // Reject sprawling non-acronym matches across unrelated words (e.g. "ios" in "Install RusticOS").
        let max_span = q.len() * 3 + 3;
        if span > max_span && boundary_hits < q.len() {
            continue;
        }
        score -= h.len().saturating_sub(q.len()).min(40) as i32;
        best = Some(best.map_or(score, |cur| cur.max(score)));
    }
    best
}

/// Surfaces matching Quick System Commands with ranking scores.
pub fn match_system_commands(query: &str) -> Vec<(i32, SearchResult)> {
    let q = query.trim();
    if q.is_empty() {
        return Vec::new();
    }
    let lower = q.to_ascii_lowercase();
    let mut out: Vec<(i32, SearchResult)> = Vec::new();

    // 1. Dynamic `theme <pack>` command.
    if lower == "theme" || lower.starts_with("theme ") {
        let arg = lower.strip_prefix("theme").unwrap_or("").trim();
        for pack in ThemePack::ALL {
            let slug = pack.as_str();
            let label = pack.label();
            let score = if arg.is_empty() {
                Some(880)
            } else if slug.eq_ignore_ascii_case(arg) || label.eq_ignore_ascii_case(arg) {
                Some(1020)
            } else {
                fuzzy_score_primary(slug, arg)
                    .or_else(|| fuzzy_score_primary(label, arg))
                    .map(|s| s + 120)
            };
            if let Some(s) = score {
                out.push((
                    s,
                    SearchResult {
                        badge: "CMD",
                        label: format!("Theme: {label}"),
                        detail: format!("Switch desktop theme to {slug} (ui.shell_config)"),
                        target: ResultTarget::Command(SystemCommand::SetTheme(pack)),
                    },
                ));
            }
        }
    } else if lower.len() >= 4 {
        // Direct exact/prefix pack match (e.g. "obsidian", "alabaster", "tokyo-night", "catppuccin", "nord").
        for pack in ThemePack::ALL {
            if let Some(s) = fuzzy_score_primary(pack.as_str(), &lower)
                && s >= 740
            {
                out.push((
                    s - 40,
                    SearchResult {
                        badge: "CMD",
                        label: format!("Theme: {}", pack.label()),
                        detail: format!("Switch desktop theme to {}", pack.as_str()),
                        target: ResultTarget::Command(SystemCommand::SetTheme(pack)),
                    },
                ));
            }
        }
    }

    // 2. Dynamic `brightness <10..100>` command.
    if lower == "brightness" || lower.starts_with("brightness ") {
        let arg = lower.strip_prefix("brightness").unwrap_or("").trim();
        if let Ok(pct) = arg.parse::<u64>()
            && (10..=100).contains(&pct)
        {
            let detail = if pct < 15 {
                format!("Set panel backlight to {pct}% (clamped to 15% hardware floor)")
            } else {
                format!("Set panel backlight to {pct}% (sys.backlight)")
            };
            out.push((
                1040,
                SearchResult {
                    badge: "CMD",
                    label: format!("Brightness {pct}%"),
                    detail,
                    target: ResultTarget::Command(SystemCommand::SetBrightness(pct)),
                },
            ));
        } else if arg.is_empty() {
            for (rank, pct) in [(890, 70u64), (875, 100u64), (860, 40u64)] {
                out.push((
                    rank,
                    SearchResult {
                        badge: "CMD",
                        label: format!("Brightness {pct}%"),
                        detail: String::from("Type `brightness <10..100>` or press Enter"),
                        target: ResultTarget::Command(SystemCommand::SetBrightness(pct)),
                    },
                ));
            }
        }
    } else if lower.len() >= 4
        && "brightness".starts_with(&lower)
        && let Some(s) = fuzzy_score_primary("brightness", &lower)
    {
        out.push((
            s,
            SearchResult {
                badge: "CMD",
                label: String::from("Brightness 70%"),
                detail: String::from("Type `brightness <10..100>` to set display backlight"),
                target: ResultTarget::Command(SystemCommand::SetBrightness(70)),
            },
        ));
    }

    // 3. Static quick system commands.
    struct StaticCmd {
        triggers: &'static [&'static str],
        label: &'static str,
        detail: &'static str,
        cmd: SystemCommand,
    }

    const STATIC_CMDS: &[StaticCmd] = &[
        StaticCmd {
            triggers: &["lock", "lockscreen"],
            label: "Lock Screen",
            detail: "Lock session and seal /vault (session.lock)",
            cmd: SystemCommand::Lock,
        },
        StaticCmd {
            triggers: &["reboot", "restart"],
            label: "Reboot System",
            detail: "Restart RusticOS cleanly (sys.power)",
            cmd: SystemCommand::Reboot,
        },
        StaticCmd {
            triggers: &["poweroff", "shutdown"],
            label: "Power Off",
            detail: "Shut down RusticOS safely (sys.power)",
            cmd: SystemCommand::PowerOff,
        },
        StaticCmd {
            triggers: &["wifi", "wi-fi", "wireless"],
            label: "Wi-Fi Settings",
            detail: "Open Settings -> Wi-Fi & networks",
            cmd: SystemCommand::OpenWifi,
        },
        StaticCmd {
            triggers: &["bluetooth"],
            label: "Bluetooth Settings",
            detail: "Open Settings -> Bluetooth devices",
            cmd: SystemCommand::OpenBluetooth,
        },
        StaticCmd {
            triggers: &["updates", "update"],
            label: "System Updates",
            detail: "Check RusticOS OTA & package updates",
            cmd: SystemCommand::OpenUpdates,
        },
        StaticCmd {
            triggers: &["screenshot", "capture"],
            label: "Take Screenshot",
            detail: "Save full-desktop PNG to ~/Pictures (ui.screenshot)",
            cmd: SystemCommand::Screenshot,
        },
    ];

    for entry in STATIC_CMDS {
        let mut best_trigger: Option<i32> = None;
        for &trig in entry.triggers {
            if trig.eq_ignore_ascii_case(&lower) {
                best_trigger = Some(1020);
                break;
            }
            if lower.len() >= 3
                && trig.len() >= lower.len()
                && trig[..lower.len()].eq_ignore_ascii_case(&lower)
            {
                let s = 880 - trig.len().saturating_sub(lower.len()).min(30) as i32;
                best_trigger = Some(best_trigger.map_or(s, |c| c.max(s)));
            }
        }
        if let Some(s) = best_trigger {
            out.push((
                s,
                SearchResult {
                    badge: "CMD",
                    label: String::from(entry.label),
                    detail: String::from(entry.detail),
                    target: ResultTarget::Command(entry.cmd.clone()),
                },
            ));
        }
    }

    out
}

/// Executes a quick system command over `RBus` and updates `state` where appropriate.
pub fn execute_system_command(
    bus: &mut impl LauncherBus,
    state: &mut LauncherState,
    cmd: &SystemCommand,
) -> CommandOutcome {
    match cmd {
        SystemCommand::Lock => {
            let ok = matches!(
                bus.call(&rbus_req("session", "lock", "service:session", Vec::new())),
                Ok(resp) if resp.status.is_ok()
            );
            CommandOutcome {
                ok,
                keep_open: !ok,
                status: if ok {
                    String::from("Session locked")
                } else {
                    String::from("Lock session unavailable")
                },
            }
        }
        SystemCommand::Reboot => {
            let ok = matches!(
                bus.call(&rbus_req(
                    "sys",
                    "power",
                    "service:sys",
                    vec![(String::from("action"), Value::Str(String::from("reboot")))],
                )),
                Ok(resp) if resp.status.is_ok()
            );
            CommandOutcome {
                ok,
                keep_open: !ok,
                status: if ok {
                    String::from("Rebooting system...")
                } else {
                    String::from("Reboot denied or unavailable")
                },
            }
        }
        SystemCommand::PowerOff => {
            let ok = matches!(
                bus.call(&rbus_req(
                    "sys",
                    "power",
                    "service:sys",
                    vec![(String::from("action"), Value::Str(String::from("poweroff")))],
                )),
                Ok(resp) if resp.status.is_ok()
            );
            CommandOutcome {
                ok,
                keep_open: !ok,
                status: if ok {
                    String::from("Powering off...")
                } else {
                    String::from("Power off denied or unavailable")
                },
            }
        }
        SystemCommand::SetTheme(pack) => {
            let req = set_shell_config_request(vec![(
                String::from("theme_pack"),
                Value::Str(String::from(pack.as_str())),
            )]);
            let ok = matches!(bus.call(&req), Ok(resp) if resp.status.is_ok());
            if ok {
                state.shell_theme.theme_pack = *pack;
                state.shell_theme.dark = pack.is_dark();
                state.theme = String::from(if pack.is_dark() { "dark" } else { "light" });
            }
            CommandOutcome {
                ok,
                keep_open: !ok,
                status: if ok {
                    format!("Theme switched to {}", pack.label())
                } else {
                    String::from("Theme switch unavailable")
                },
            }
        }
        SystemCommand::SetBrightness(pct) => {
            let level = (*pct).clamp(15, 100);
            let ok = matches!(
                bus.call(&rbus_req(
                    "sys",
                    "backlight",
                    "service:sys",
                    vec![(String::from("level"), Value::U64(level))],
                )),
                Ok(resp) if resp.status.is_ok()
            );
            CommandOutcome {
                ok,
                keep_open: !ok,
                status: if ok {
                    format!("Brightness set to {level}%")
                } else {
                    String::from("Backlight control unavailable")
                },
            }
        }
        SystemCommand::OpenWifi => launch_settings_deeplink(bus, "wifi", "settings"),
        SystemCommand::OpenBluetooth => launch_settings_deeplink(bus, "bluetooth", "settings"),
        SystemCommand::OpenUpdates => launch_settings_deeplink(bus, "updates", "store"),
        SystemCommand::Screenshot => {
            let ok = matches!(
                bus.call(&rbus_req("ui", "screenshot", "service:ui", Vec::new())),
                Ok(resp) if resp.status.is_ok()
            );
            CommandOutcome {
                ok,
                keep_open: !ok,
                status: if ok {
                    String::from("Screenshot saved")
                } else {
                    String::from("Screenshot unavailable")
                },
            }
        }
    }
}

fn launch_settings_deeplink(
    bus: &mut impl LauncherBus,
    tab: &str,
    fallback_app: &str,
) -> CommandOutcome {
    let deep = format!("settings:{tab}");
    let first_ok = matches!(
        bus.call(&rbus_req(
            "sys",
            "launch_app",
            "service:sys",
            vec![(String::from("app"), Value::Str(deep))],
        )),
        Ok(resp) if resp.status.is_ok()
    );
    let ok = if first_ok {
        true
    } else {
        matches!(
            bus.call(&rbus_req(
                "sys",
                "launch_app",
                "service:sys",
                vec![(String::from("app"), Value::Str(String::from(fallback_app)))],
            )),
            Ok(resp) if resp.status.is_ok()
        )
    };
    CommandOutcome {
        ok,
        keep_open: !ok,
        status: if ok {
            format!("Opening {tab}...")
        } else {
            String::from("Launch denied or unavailable")
        },
    }
}
