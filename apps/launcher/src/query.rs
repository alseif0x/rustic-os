// SPDX-License-Identifier: Apache-2.0
//! Spotlight discovery, `.app`/TSV manifest parsing, fuzzy matching, calculator/command routing,
//! and result ranking.

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use crate::{
    app::{
        AppCategory, InstalledApp, LauncherBus, LauncherState, LinuxDesktopApp, ResultTarget,
        SearchResult, rbus_req,
    },
    calc,
    commands::{contains_ascii_ci, fuzzy_score_primary, match_system_commands, score_secondary},
};

/// Maximum ranked search results retained in list mode (scrollable via `ScrollState`).
pub(crate) const MAX_SEARCH_RESULTS: usize = 24;

#[derive(Clone, Copy, Debug)]
struct BuiltinApp {
    id: &'static str,
    title: &'static str,
    subtitle: &'static str,
    keywords: &'static str,
    category: AppCategory,
}

const BUILTIN_APPS: &[BuiltinApp] = &[
    BuiltinApp {
        id: "terminal",
        title: "Terminal",
        subtitle: "Shell & PTY",
        keywords: "terminal shell console cli bash",
        category: AppCategory::Tools,
    },
    BuiltinApp {
        id: "browser",
        title: "RusticBrowser",
        subtitle: "Built-in Web Browser",
        keywords: "rusticbrowser browser firefox mozilla web internet https html",
        category: AppCategory::Tools,
    },
    BuiltinApp {
        id: "browser-fallback",
        title: "RusticBrowser (Lite)",
        subtitle: "Offline Web Browser",
        keywords: "lite browser fallback offline builtin rusticbrowser",
        category: AppCategory::Tools,
    },
    BuiltinApp {
        id: "files",
        title: "Files",
        subtitle: "File Manager",
        keywords: "files manager explorer snapshots folders",
        category: AppCategory::System,
    },
    BuiltinApp {
        id: "editor",
        title: "Editor",
        subtitle: "Code & Notes",
        keywords: "editor notes text code notepad",
        category: AppCategory::Tools,
    },
    BuiltinApp {
        id: "store",
        title: "App Store",
        subtitle: "Packages & Updates",
        keywords: "store packages apps update install",
        category: AppCategory::System,
    },
    BuiltinApp {
        id: "settings",
        title: "Settings",
        subtitle: "System Config",
        keywords: "settings config theme keymap audio network users",
        category: AppCategory::System,
    },
    BuiltinApp {
        id: "sysmon",
        title: "System Monitor",
        subtitle: "CPU & Memory",
        keywords: "sysmon system monitor cpu ram memory processes",
        category: AppCategory::System,
    },
    #[cfg(feature = "ai-ui")]
    BuiltinApp {
        id: "ai",
        title: "AI Assistant",
        subtitle: "Copilot Chat",
        keywords: "ai assistant llm chat agent",
        category: AppCategory::Tools,
    },
    BuiltinApp {
        id: "guard",
        title: "Agents",
        subtitle: "Security & Runs",
        keywords: "agents guard security approvals audit permissions missions runs",
        category: AppCategory::System,
    },
    BuiltinApp {
        id: "hwdiag",
        title: "Hardware Diag",
        subtitle: "Devices & Drivers",
        keywords: "hwdiag hardware cpu cpuid diagnostics selftest usb",
        category: AppCategory::System,
    },
    BuiltinApp {
        id: "inspector",
        title: "RBus Inspector",
        subtitle: "IPC & Grants",
        keywords: "inspector rbus grants audit events tree workflows",
        category: AppCategory::System,
    },
    BuiltinApp {
        id: "install-gui",
        title: "Install RusticOS",
        subtitle: "Disk Installer",
        keywords: "install installer setup dualboot disk live",
        category: AppCategory::System,
    },
    BuiltinApp {
        id: "demo3d",
        title: "3D Demo",
        subtitle: "GPU Renderer",
        keywords: "demo3d 3d gpu virgl cube graphics",
        category: AppCategory::Tools,
    },
];

fn builtin_display(app: &BuiltinApp, firefox_available: bool) -> (&'static str, &'static str) {
    if app.id == "browser" && firefox_available {
        ("Firefox", "App-Domain Browser")
    } else {
        (app.title, app.subtitle)
    }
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

fn tsv_has_linux_firefox(tsv: &str) -> bool {
    tsv.lines().any(|line| {
        let mut cols = line.split('\t');
        let id = cols.next().map_or("", str::trim);
        let _name = cols.next();
        let _exec = cols.next();
        let domain = cols.next().map_or("", str::trim);
        id.eq_ignore_ascii_case("firefox") && domain.eq_ignore_ascii_case("linux")
    })
}

pub(crate) fn discover_linux_apps(bus: &mut impl LauncherBus, state: &mut LauncherState) {
    state.firefox_available = false;
    if let Ok(resp) = bus.call(&rbus_req(
        "apps",
        "list",
        "service:apps",
        vec![(String::from("domain"), Value::Str(String::from("all")))],
    )) && resp.status.is_ok()
        && let Some(tsv) = resp.payload.get("apps").and_then(Value::as_str)
    {
        if tsv_has_linux_firefox(tsv) {
            state.firefox_available = true;
        }
        state.linux_apps = parse_guest_apps_tsv(tsv);
    }

    if let Ok(resp) = bus.call(&rbus_req("apps", "status", "service:apps", Vec::new()))
        && resp.status.is_ok()
    {
        let default_browser = resp
            .payload
            .get("default_browser")
            .and_then(Value::as_str)
            .unwrap_or("auto");
        let linux_running = resp
            .payload
            .get("linux_running")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ff_avail = resp
            .payload
            .get("firefox_available")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let bundle_present = resp
            .payload
            .get("bundle_present")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !default_browser.eq_ignore_ascii_case("browser-tab")
            && ((linux_running && ff_avail) || bundle_present)
        {
            state.firefox_available = true;
        }
    }
}

fn guest_app_result(app: &LinuxDesktopApp) -> SearchResult {
    let dom = app.domain.as_str();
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
    SearchResult {
        badge,
        label: app.name.clone(),
        detail,
        target,
    }
}

fn domain_keywords(domain: &str) -> &'static str {
    if domain.eq_ignore_ascii_case("windows") {
        "windows wine"
    } else if domain.eq_ignore_ascii_case("macos") {
        "macos mac darling darwin"
    } else if domain.eq_ignore_ascii_case("android") {
        "android waydroid apk xapk"
    } else if domain.eq_ignore_ascii_case("ios") {
        "ios ipa touchhle"
    } else {
        "linux"
    }
}

fn rebuild_grid_results(state: &mut LauncherState) {
    let mut results = Vec::new();
    let cat = state.category;

    if matches!(
        cat,
        AppCategory::All | AppCategory::System | AppCategory::Tools
    ) {
        for app in BUILTIN_APPS {
            if app.id == "browser-fallback" && !state.firefox_available {
                continue;
            }
            if cat != AppCategory::All && app.category != cat {
                continue;
            }
            let (title, subtitle) = builtin_display(app, state.firefox_available);
            results.push(SearchResult {
                badge: "APP",
                label: String::from(title),
                detail: String::from(subtitle),
                target: ResultTarget::App(String::from(app.id)),
            });
        }
    }

    if matches!(cat, AppCategory::All | AppCategory::External) {
        for app in &state.installed_apps {
            results.push(SearchResult {
                badge: "PKG",
                label: app.name.clone(),
                detail: app.desc.clone(),
                target: ResultTarget::File(app.exec.clone()),
            });
        }
        for app in &state.linux_apps {
            results.push(guest_app_result(app));
        }
    }

    state.results = results;
    state.clamp_selection_and_page();
    state.status_line = if state.results.is_empty() {
        format!("No {} apps installed · Type to search files", cat.label())
    } else {
        format!(
            "{} apps · Enter to launch · Type = to calculate",
            state.results.len()
        )
    };
}

fn is_launchable_url(q: &str) -> bool {
    let has_scheme = (q.len() > 7 && q[..7].eq_ignore_ascii_case("http://"))
        || (q.len() > 8 && q[..8].eq_ignore_ascii_case("https://"));
    has_scheme && q.len() <= 512 && !q.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn best_opt(a: Option<i32>, b: Option<i32>) -> Option<i32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

pub(crate) fn rebuild_results(bus: &mut impl LauncherBus, state: &mut LauncherState) {
    let q = state.query.trim();
    if q.is_empty() {
        state.list_scroll.offset_y = 0;
        rebuild_grid_results(state);
        return;
    }

    let mut ranked: Vec<(i32, usize, SearchResult)> = Vec::new();
    let mut seq = 0usize;
    let mut push_ranked = |score: i32, item: SearchResult| {
        ranked.push((score, seq, item));
        seq += 1;
    };

    // 0. Instant inline calculator (`= 1280 * 2`, `1280*2`, `= 2^10`, `= 0xff + 1`).
    if let Some(res) = calc::eval_query(q) {
        push_ranked(
            2000,
            SearchResult {
                badge: "CALC",
                label: format!("= {}", res.formatted),
                detail: format!("{} · Press Enter to copy", res.expression),
                target: ResultTarget::CalcCopy(res.formatted),
            },
        );
    }

    // 1. Direct URL launch (`http://` / `https://`).
    if is_launchable_url(q) {
        let url_lbl = if state.firefox_available {
            "Open URL in Firefox"
        } else {
            "Open URL in Browser"
        };
        push_ranked(
            1800,
            SearchResult {
                badge: "URL",
                label: String::from(url_lbl),
                detail: String::from(q),
                target: ResultTarget::OpenUrl(String::from(q)),
            },
        );
    }

    // 2. Quick System Commands (`lock`, `reboot`, `poweroff`, `theme ...`, `brightness ...`, ...).
    for (score, item) in match_system_commands(q) {
        push_ranked(score, item);
    }

    // 3. Installed `.rpkg` applications discovered under `/apps` and `/opt`.
    for app in &state.installed_apps {
        let primary = fuzzy_score_primary(&app.name, q);
        let secondary = best_opt(
            score_secondary(&app.desc, q),
            score_secondary(&app.keywords, q),
        );
        if let Some(score) = best_opt(primary.map(|s| s + 15), secondary) {
            push_ranked(
                score,
                SearchResult {
                    badge: "PKG",
                    label: app.name.clone(),
                    detail: app.desc.clone(),
                    target: ResultTarget::File(app.exec.clone()),
                },
            );
        }
    }

    // 4. Built-in first-party desktop applications.
    for app in BUILTIN_APPS {
        if app.id == "browser-fallback" && !state.firefox_available {
            continue;
        }
        let (title, subtitle) = builtin_display(app, state.firefox_available);
        let primary = best_opt(
            fuzzy_score_primary(title, q),
            fuzzy_score_primary(app.id, q),
        );
        let secondary = best_opt(
            score_secondary(app.keywords, q),
            score_secondary(subtitle, q).map(|s| s - 20),
        );
        // Slightly prefer primary `browser` over `browser-fallback` on equal keyword matches.
        let bonus = if app.id == "browser" { 8 } else { 0 };
        if let Some(score) = best_opt(primary, secondary).map(|s| s + bonus) {
            push_ranked(
                score,
                SearchResult {
                    badge: "APP",
                    label: String::from(title),
                    detail: String::from(subtitle),
                    target: ResultTarget::App(String::from(app.id)),
                },
            );
        }
    }

    // 5. Discovered Linux, Windows, macOS, Android & iOS App-Domain applications (`apps.list`).
    for app in &state.linux_apps {
        let primary = best_opt(
            fuzzy_score_primary(&app.name, q),
            fuzzy_score_primary(&app.id, q),
        );
        let dom_score = score_secondary(domain_keywords(&app.domain), q).map(|s| s + 10);
        let meta_score = best_opt(
            score_secondary(&app.categories, q),
            score_secondary(&app.exec, q),
        );
        let secondary = best_opt(dom_score, meta_score);
        if let Some(score) = best_opt(primary, secondary) {
            push_ranked(score, guest_app_result(app));
        }
    }

    // 6. Recent files in user home, Downloads, and active scope (`/work`) with fuzzy filename scoring.
    for path in &state.cached_files {
        let name = path.rsplit('/').next().unwrap_or(path);
        let fname_score = fuzzy_score_primary(name, q).map(|s| s - 30);
        let path_score = if contains_ascii_ci(path, q) {
            Some(360)
        } else {
            None
        };
        if let Some(score) = best_opt(fname_score, path_score) {
            push_ranked(
                score,
                SearchResult {
                    badge: "FILE",
                    label: String::from(name),
                    detail: path.clone(),
                    target: ResultTarget::File(path.clone()),
                },
            );
        }
    }

    // Sort highest score first; break ties deterministically by discovery order.
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut results: Vec<SearchResult> = ranked
        .into_iter()
        .take(MAX_SEARCH_RESULTS)
        .map(|(_, _, item)| item)
        .collect();

    // 7. Query semantic content index when a search term is typed and slots remain.
    if q.len() >= 2 && !q.starts_with('=') && results.len() < MAX_SEARCH_RESULTS {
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
                if results.len() >= MAX_SEARCH_RESULTS {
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

    results.truncate(MAX_SEARCH_RESULTS);
    state.results = results;
    if state.selected >= state.results.len() {
        state.selected = 0;
    }
    state.list_scroll.offset_y = 0;
    state.status_line = if state.results.is_empty() {
        format!("No matches for '{q}' · Esc to close")
    } else if matches!(
        state.results.first().map(|r| &r.target),
        Some(ResultTarget::CalcCopy(_))
    ) {
        format!(
            "{} result(s) · Enter to copy calculation · Esc to close",
            state.results.len()
        )
    } else {
        format!(
            "{} result(s) · Enter to launch · ↑↓ navigate · Esc to close",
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
