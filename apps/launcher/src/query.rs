// SPDX-License-Identifier: Apache-2.0
//! Spotlight discovery, `.app`/TSV manifest parsing, query matching, and result ranking.

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use crate::app::{
    InstalledApp, LauncherBus, LauncherState, LinuxDesktopApp, MAX_VISIBLE_RESULTS, ResultTarget,
    SearchResult, rbus_req,
};

#[derive(Clone, Copy, Debug)]
struct BuiltinApp {
    id: &'static str,
    title: &'static str,
    keywords: &'static str,
}

const BUILTIN_APPS: &[BuiltinApp] = &[
    BuiltinApp {
        id: "terminal",
        title: "Terminal",
        keywords: "terminal shell console cli bash",
    },
    BuiltinApp {
        id: "browser",
        title: "Firefox",
        keywords: "firefox mozilla browser web internet https html",
    },
    BuiltinApp {
        id: "browser-fallback",
        title: "Lite Browser (Offline)",
        keywords: "lite browser fallback offline builtin",
    },
    BuiltinApp {
        id: "files",
        title: "Files",
        keywords: "files manager explorer snapshots folders",
    },
    BuiltinApp {
        id: "editor",
        title: "Editor",
        keywords: "editor notes text code notepad",
    },
    BuiltinApp {
        id: "sysmon",
        title: "System Monitor",
        keywords: "sysmon system monitor cpu ram memory processes",
    },
    BuiltinApp {
        id: "settings",
        title: "Settings",
        keywords: "settings config theme keymap audio network users",
    },
    BuiltinApp {
        id: "store",
        title: "App Store",
        keywords: "store packages apps update install",
    },
    #[cfg(feature = "ai-ui")]
    BuiltinApp {
        id: "ai",
        title: "AI Assistant",
        keywords: "ai assistant llm chat agent",
    },
    BuiltinApp {
        id: "guard",
        title: "Agents",
        keywords: "agents guard security approvals audit permissions missions runs",
    },
    BuiltinApp {
        id: "hwdiag",
        title: "Hardware Diagnostics",
        keywords: "hwdiag hardware cpu cpuid diagnostics selftest usb",
    },
    BuiltinApp {
        id: "inspector",
        title: "RBus Inspector",
        keywords: "inspector rbus grants audit events tree workflows",
    },
    BuiltinApp {
        id: "install-gui",
        title: "Install RusticOS",
        keywords: "install installer setup dualboot disk live",
    },
    BuiltinApp {
        id: "demo3d",
        title: "3D Demo",
        keywords: "demo3d 3d gpu virgl cube graphics",
    },
];

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| {
        w.iter()
            .zip(n.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

pub(crate) fn collect_dir_files(bus: &mut impl LauncherBus, dir: &str, out: &mut Vec<String>) {
    let Ok(resp) = bus.call(&rbus_req(
        "vfs",
        "list",
        dir,
        vec![(String::from("path"), Value::Str(String::from(dir)))],
    )) else {
        return;
    };
    if resp.status.is_err() {
        return;
    }
    let Some(Value::List(entries)) = resp.payload.get("entries") else {
        return;
    };
    for item in entries {
        let kind = item.get("kind").and_then(Value::as_str).unwrap_or("");
        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
        if kind != "file" || name.is_empty() || name.starts_with('.') {
            continue;
        }
        let full = if dir == "/" {
            format!("/{name}")
        } else {
            format!("{}/{name}", dir.trim_end_matches('/'))
        };
        if !out.iter().any(|p| p == &full) {
            out.push(full);
        }
    }
}

fn pretty_app_name(stem: &str) -> String {
    let mut out = String::new();
    for word in stem.split(['-', '_']) {
        if word.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        let mut chars = word.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for ch in chars {
                out.push(ch);
            }
        }
    }
    if out.is_empty() {
        String::from(stem)
    } else {
        out
    }
}

/// Parses a key=value `.app` desktop entry installed under `/apps` or `/opt`.
pub fn parse_app_manifest(raw: &str, fallback_stem: &str) -> Option<InstalledApp> {
    let mut name = String::new();
    let mut exec = String::new();
    let mut desc = String::new();
    let mut keywords = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v.trim();
            match k.trim() {
                "name" if !val.is_empty() => name = String::from(val),
                "exec" if !val.is_empty() => exec = String::from(val),
                "desc" | "description" if !val.is_empty() => desc = String::from(val),
                "keywords" if !val.is_empty() => keywords = String::from(val),
                _ => {}
            }
        }
    }
    let allowed_exec = (exec.starts_with("/apps/") || exec.starts_with("/opt/"))
        && !exec.contains("..")
        && (exec.ends_with(".elf") || exec.ends_with(".wasm"));
    if !allowed_exec {
        return None;
    }
    if name.is_empty() {
        name = pretty_app_name(fallback_stem);
    }
    if desc.is_empty() {
        desc = exec.clone();
    }
    if !keywords.is_empty() {
        keywords.push(' ');
    }
    keywords.push_str(fallback_stem);
    keywords.push(' ');
    keywords.push_str(&exec);
    Some(InstalledApp {
        name,
        exec,
        desc,
        keywords,
    })
}

pub(crate) fn discover_installed_apps(bus: &mut impl LauncherBus, state: &mut LauncherState) {
    let mut app_files = Vec::new();
    collect_dir_files(bus, "/apps", &mut app_files);
    collect_dir_files(bus, "/opt", &mut app_files);
    app_files.sort();

    let mut discovered: Vec<InstalledApp> = Vec::new();
    // 1. Parse explicit `.app` metadata manifests first.
    for path in &app_files {
        let Some(stem) = path.rsplit('/').next().and_then(|f| f.strip_suffix(".app")) else {
            continue;
        };
        let Ok(resp) = bus.call(&rbus_req(
            "vfs",
            "read",
            path,
            vec![(String::from("path"), Value::Str(path.clone()))],
        )) else {
            continue;
        };
        if resp.status.is_err() {
            continue;
        }
        let Some(content) = resp.payload.get("content").and_then(Value::as_str) else {
            continue;
        };
        if let Some(app) = parse_app_manifest(content, stem)
            && !discovered.iter().any(|existing| existing.exec == app.exec)
        {
            discovered.push(app);
        }
    }

    // 2. Auto-discover standalone `.elf` and `.wasm` binaries installed in `/apps` or `/opt`.
    for path in &app_files {
        let fname = path.rsplit('/').next().unwrap_or("");
        let (stem, kind_lbl) = if let Some(s) = fname.strip_suffix(".elf") {
            (s, "Native ELF App")
        } else if let Some(s) = fname.strip_suffix(".wasm") {
            (s, "WASM Sandbox App")
        } else {
            continue;
        };
        if discovered.iter().any(|existing| existing.exec == *path) {
            continue;
        }
        discovered.push(InstalledApp {
            name: pretty_app_name(stem),
            exec: path.clone(),
            desc: format!("{kind_lbl} ({path})"),
            keywords: format!("{stem} {fname} {path} package rpkg installed"),
        });
    }

    discovered.sort_by(|a, b| a.name.cmp(&b.name));
    state.installed_apps = discovered;
}

/// Parses `apps.list` TSV (`id\tname\texec\tdomain\ticon\tcategories`) into discovered Linux,
/// Windows, macOS, Android, and iOS App-Domain applications, skipping unsupported domains and
/// duplicate Linux `"firefox"`.
pub fn parse_guest_apps_tsv(tsv: &str) -> Vec<LinuxDesktopApp> {
    let mut apps: Vec<LinuxDesktopApp> = Vec::new();
    for line in tsv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 4 {
            continue;
        }
        let id = cols[0].trim();
        let name = cols[1].trim();
        let exec = cols[2].trim();
        let raw_domain = cols[3].trim();
        let domain = if raw_domain.eq_ignore_ascii_case("linux") {
            "linux"
        } else if raw_domain.eq_ignore_ascii_case("windows") {
            "windows"
        } else if raw_domain.eq_ignore_ascii_case("macos") {
            "macos"
        } else if raw_domain.eq_ignore_ascii_case("android") {
            "android"
        } else if raw_domain.eq_ignore_ascii_case("ios") {
            "ios"
        } else {
            continue;
        };
        if id.is_empty()
            || name.is_empty()
            || (domain == "linux" && id.eq_ignore_ascii_case("firefox"))
            || apps
                .iter()
                .any(|a| a.domain == domain && a.id.eq_ignore_ascii_case(id))
        {
            continue;
        }
        let icon = cols.get(4).map_or("", |s| s.trim());
        let categories = cols.get(5).map_or("", |s| s.trim());
        apps.push(LinuxDesktopApp {
            id: String::from(id),
            name: String::from(name),
            exec: String::from(exec),
            domain: String::from(domain),
            icon: String::from(icon),
            categories: String::from(categories),
        });
    }
    apps.sort_by(|a, b| a.name.cmp(&b.name));
    apps
}

/// Parses `apps.list` TSV returning only discovered Linux `.desktop` applications.
pub fn parse_linux_apps_tsv(tsv: &str) -> Vec<LinuxDesktopApp> {
    parse_guest_apps_tsv(tsv)
        .into_iter()
        .filter(|a| a.domain == "linux")
        .collect()
}

pub(crate) fn discover_linux_apps(bus: &mut impl LauncherBus, state: &mut LauncherState) {
    let Ok(resp) = bus.call(&rbus_req(
        "apps",
        "list",
        "service:apps",
        vec![(String::from("domain"), Value::Str(String::from("all")))],
    )) else {
        return;
    };
    if resp.status.is_err() {
        return;
    }
    if let Some(tsv) = resp.payload.get("apps").and_then(Value::as_str) {
        state.linux_apps = parse_guest_apps_tsv(tsv);
    }
}

fn is_launchable_url(q: &str) -> bool {
    let has_scheme = (q.len() > 7 && q[..7].eq_ignore_ascii_case("http://"))
        || (q.len() > 8 && q[..8].eq_ignore_ascii_case("https://"));
    has_scheme && q.len() <= 512 && !q.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(crate) fn rebuild_results(bus: &mut impl LauncherBus, state: &mut LauncherState) {
    let q = state.query.trim();
    let mut results = Vec::new();

    if is_launchable_url(q) {
        results.push(SearchResult {
            badge: "URL",
            label: String::from("Open URL in Firefox"),
            detail: String::from(q),
            target: ResultTarget::OpenUrl(String::from(q)),
        });
    }

    let mut primary = Vec::new();
    let mut secondary = Vec::new();

    // 1. Installed `.rpkg` applications discovered under `/apps` and `/opt` (high visibility).
    for app in &state.installed_apps {
        let primary_match = q.is_empty() || contains_ascii_ci(&app.name, q);
        let secondary_match = !primary_match
            && (contains_ascii_ci(&app.desc, q) || contains_ascii_ci(&app.keywords, q));
        if primary_match || secondary_match {
            let item = SearchResult {
                badge: "PKG",
                label: app.name.clone(),
                detail: app.desc.clone(),
                target: ResultTarget::File(app.exec.clone()),
            };
            if primary_match {
                primary.push(item);
            } else {
                secondary.push(item);
            }
        }
    }

    // 2. Built-in first-party desktop applications.
    for app in BUILTIN_APPS {
        let primary_match =
            q.is_empty() || contains_ascii_ci(app.title, q) || contains_ascii_ci(app.id, q);
        let secondary_match = !primary_match && contains_ascii_ci(app.keywords, q);
        if primary_match || secondary_match {
            let item = SearchResult {
                badge: "APP",
                label: String::from(app.title),
                detail: format!("Launch {}", app.title),
                target: ResultTarget::App(String::from(app.id)),
            };
            if primary_match {
                primary.push(item);
            } else {
                secondary.push(item);
            }
        }
    }

    // 3. Discovered Linux, Windows, macOS, Android & iOS App-Domain applications (`apps.list`).
    for app in &state.linux_apps {
        let dom = app.domain.as_str();
        let primary_match =
            q.is_empty() || contains_ascii_ci(&app.name, q) || contains_ascii_ci(&app.id, q);
        let domain_kw_match = if dom.eq_ignore_ascii_case("windows") {
            contains_ascii_ci("windows", q) || contains_ascii_ci("wine", q)
        } else if dom.eq_ignore_ascii_case("macos") {
            contains_ascii_ci("macos", q)
                || contains_ascii_ci("mac", q)
                || contains_ascii_ci("darling", q)
                || contains_ascii_ci("darwin", q)
        } else if dom.eq_ignore_ascii_case("android") {
            contains_ascii_ci("android", q)
                || contains_ascii_ci("waydroid", q)
                || contains_ascii_ci("apk", q)
                || contains_ascii_ci("xapk", q)
        } else if dom.eq_ignore_ascii_case("ios") {
            contains_ascii_ci("ios", q)
                || contains_ascii_ci("ipa", q)
                || contains_ascii_ci("touchhle", q)
        } else {
            contains_ascii_ci("linux", q)
        };
        let secondary_match = !primary_match
            && (contains_ascii_ci(&app.categories, q)
                || contains_ascii_ci(&app.exec, q)
                || domain_kw_match);
        if primary_match || secondary_match {
            let (lbl, badge, target) = if dom.eq_ignore_ascii_case("windows") {
                (
                    "Windows App",
                    "WIN",
                    ResultTarget::WindowsApp(app.id.clone()),
                )
            } else if dom.eq_ignore_ascii_case("macos") {
                ("macOS App", "MAC", ResultTarget::MacOsApp(app.id.clone()))
            } else if dom.eq_ignore_ascii_case("android") {
                (
                    "Android App",
                    "AND",
                    ResultTarget::AndroidApp(app.id.clone()),
                )
            } else if dom.eq_ignore_ascii_case("ios") {
                ("iOS App", "IOS", ResultTarget::IosApp(app.id.clone()))
            } else {
                ("Linux App", "LINUX", ResultTarget::LinuxApp(app.id.clone()))
            };
            let detail = if app.categories.is_empty() {
                format!("{lbl} ({})", app.id)
            } else {
                format!("{} ({})", app.categories, app.id)
            };
            let item = SearchResult {
                badge,
                label: app.name.clone(),
                detail,
                target,
            };
            if primary_match {
                primary.push(item);
            } else {
                secondary.push(item);
            }
        }
    }

    results.extend(primary);
    results.extend(secondary);

    // Match cached filenames in user home, Downloads, and active scope.
    for path in &state.cached_files {
        if results.len() >= MAX_VISIBLE_RESULTS {
            break;
        }
        if q.is_empty() || contains_ascii_ci(path, q) {
            let name = path.rsplit('/').next().unwrap_or(path);
            results.push(SearchResult {
                badge: "FILE",
                label: String::from(name),
                detail: path.clone(),
                target: ResultTarget::File(path.clone()),
            });
        }
    }

    // Query semantic content index when a search term is typed.
    if q.len() >= 2 && results.len() < MAX_VISIBLE_RESULTS {
        let req = rbus_req(
            "index",
            "search",
            &state.scope,
            vec![
                (String::from("path"), Value::Str(state.scope.clone())),
                (String::from("query"), Value::Str(String::from(q))),
                (String::from("limit"), Value::U64(4)),
            ],
        );
        if let Ok(resp) = bus.call(&req)
            && resp.status.is_ok()
            && let Some(Value::List(hits)) = resp.payload.get("hits")
        {
            for hit in hits {
                if results.len() >= MAX_VISIBLE_RESULTS {
                    break;
                }
                let Some(path) = hit.get("path").and_then(Value::as_str) else {
                    continue;
                };
                if results
                    .iter()
                    .any(|r| matches!(&r.target, ResultTarget::File(p) if p == path))
                {
                    continue;
                }
                let name = path.rsplit('/').next().unwrap_or(path);
                results.push(SearchResult {
                    badge: "IDX",
                    label: String::from(name),
                    detail: String::from(path),
                    target: ResultTarget::File(String::from(path)),
                });
            }
        }
    }

    results.truncate(MAX_VISIBLE_RESULTS);
    state.results = results;
    if state.selected >= state.results.len() {
        state.selected = 0;
    }
    state.status_line = if state.results.is_empty() {
        format!("No matches for '{q}' · Esc to close")
    } else {
        format!(
            "{} result(s) · Enter or click to launch",
            state.results.len()
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_ai_entry_respects_ai_ui_feature() {
        let has_ai = BUILTIN_APPS.iter().any(|app| app.id == "ai");
        assert_eq!(has_ai, cfg!(feature = "ai-ui"));
    }
}
