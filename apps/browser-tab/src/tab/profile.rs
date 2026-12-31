// SPDX-License-Identifier: Apache-2.0
//! Browser profile persistence (bookmarks, history, downloads) and `about:` pages.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, Value};

use super::network::{DownloadEntry, call_error_detail, fetch_https_raw};
use super::*;

pub(super) fn is_about_url(url: &str) -> bool {
    matches!(
        url.trim(),
        "about:home" | "about:bookmarks" | "about:history" | "about:downloads"
    )
}

pub(super) fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(super) fn render_about_page(
    about_url: &str,
    bookmarks: &[String],
    recent_history: &[String],
    downloads: &[DownloadEntry],
    home_dir: Option<&str>,
) -> String {
    let dl_path = match home_dir {
        Some(h) => format!("{}/Downloads", h.trim_end_matches('/')),
        None => String::from("/home/rustic/Downloads"),
    };
    let page_title = if about_url == "about:downloads" {
        "RusticBrowser Downloads"
    } else {
        "RusticBrowser Library"
    };
    let mut html = format!(
        "<!DOCTYPE html><html><head><title>{page_title}</title></head><body>\
         <h1>RusticBrowser v7</h1>\
         <p>Isolated Ring-3 Web Engine (Dual-Stack IPv4/IPv6 TLS 1.3, Gzip, External CSS, Forms, Tables, Find &amp; Downloads)</p>\
         <p>Built-in native browser (install Linux App-Domain under /var/pkg/app-domain for full Firefox).</p>\
         <p><a id=\"nav_home\" href=\"about:home\">Library</a> | \
         <a id=\"nav_downloads\" href=\"about:downloads\">Downloads ({})</a></p>",
        downloads.len()
    );
    if about_url == "about:downloads" {
        html.push_str(&format!(
            "<h2>Download Manager ({})</h2>\
             <table><thead><tr><th>File</th><th>Size</th><th>Status</th><th>Path</th></tr></thead><tbody>",
            downloads.len()
        ));
        if downloads.is_empty() {
            html.push_str(
                "<tr><td>(none)</td><td>0 B</td><td>Idle</td><td>Click [DL] on any HTTPS page</td></tr>",
            );
        } else {
            for dl in downloads.iter().take(16) {
                html.push_str(&format!(
                    "<tr><td>{}</td><td>{} B</td><td>{}</td><td>{}</td></tr>",
                    html_escape(&dl.filename),
                    dl.bytes,
                    html_escape(&dl.status),
                    html_escape(&dl.saved_path)
                ));
            }
        }
        html.push_str("</tbody></table>");
    } else {
        if about_url != "about:history" {
            html.push_str(&format!("<h2>Bookmarks ({})</h2><ul>", bookmarks.len()));
            if bookmarks.is_empty() {
                html.push_str("<li>No saved bookmarks yet. Click [*] on any HTTPS page.</li>");
            } else {
                for (idx, bm) in bookmarks.iter().enumerate() {
                    let esc = html_escape(bm);
                    html.push_str(&format!(
                        "<li><a id=\"bm_{idx}\" aria-label=\"bm_{idx}\" href=\"{esc}\">{esc}</a></li>"
                    ));
                }
            }
            html.push_str("</ul>");
        }
        if about_url != "about:bookmarks" {
            html.push_str(&format!(
                "<h2>Recent History ({})</h2><ul>",
                recent_history.len()
            ));
            if recent_history.is_empty() {
                html.push_str("<li>No recent HTTPS visits yet.</li>");
            } else {
                for (idx, hist) in recent_history.iter().take(12).enumerate() {
                    let esc = html_escape(hist);
                    html.push_str(&format!(
                        "<li><a id=\"hist_{idx}\" aria-label=\"hist_{idx}\" href=\"{esc}\">{esc}</a></li>"
                    ));
                }
            }
            html.push_str("</ul>");
        }
    }
    html.push_str(&format!(
        "<p>Downloads folder: {}</p></body></html>",
        html_escape(&dl_path)
    ));
    html
}

pub(super) fn load_downloads_log(home: &str, bus: &mut impl TabBus) -> Vec<DownloadEntry> {
    let path = format!("{home}/.browser/downloads.txt");
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: path.clone(),
        args: vec![(String::from("path"), Value::Str(path))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(resp) = bus.call(&req) else {
        return Vec::new();
    };
    if resp.status.is_err() {
        return Vec::new();
    }
    let text = match resp.payload.get("content") {
        Some(Value::Str(s)) => s.clone(),
        Some(Value::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in text.lines().take(32) {
        let mut parts = line.splitn(5, '|');
        let (Some(filename), Some(bytes_s), Some(status), Some(saved_path), Some(url)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        if let Ok(bytes) = bytes_s.parse::<usize>() {
            out.push(DownloadEntry {
                filename: String::from(filename),
                url: String::from(url),
                saved_path: String::from(saved_path),
                bytes,
                status: String::from(status),
            });
        }
    }
    out
}

pub(super) fn save_downloads_log(home: &str, items: &[DownloadEntry], bus: &mut impl TabBus) {
    let dir = format!("{home}/.browser");
    let _ = bus.call(&CallRequest {
        service: String::from("vfs"),
        action: String::from("mkdir"),
        resource: dir.clone(),
        args: vec![(String::from("path"), Value::Str(dir.clone()))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
    let path = format!("{dir}/downloads.txt");
    let mut body = String::new();
    for dl in items.iter().take(32) {
        body.push_str(&format!(
            "{}|{}|{}|{}|{}\n",
            dl.filename, dl.bytes, dl.status, dl.saved_path, dl.url
        ));
    }
    let _ = bus.call(&CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: path.clone(),
        args: vec![
            (String::from("path"), Value::Str(path)),
            (String::from("content"), Value::Str(body)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

pub(super) fn record_download_entry(
    downloads: &mut Vec<DownloadEntry>,
    url: &str,
    dest: &str,
    bytes: usize,
    status: &str,
    home_dir: Option<&str>,
    bus: &mut impl TabBus,
) {
    let filename = dest
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("download");
    downloads.insert(
        0,
        DownloadEntry {
            filename: String::from(filename),
            url: String::from(url),
            saved_path: String::from(dest),
            bytes,
            status: String::from(status),
        },
    );
    downloads.truncate(32);
    if let Some(home) = home_dir {
        save_downloads_log(home, downloads, bus);
    }
}

pub(super) fn resolve_user_home(bus: &mut impl TabBus) -> Option<String> {
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("status"),
        resource: String::from("service:session"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    if let Ok(resp) = bus.call(&req)
        && resp.status.is_ok()
        && let Some(home) = resp.payload.get("home").and_then(Value::as_str)
        && home.starts_with("/home/")
    {
        return Some(String::from(home.trim_end_matches('/')));
    }
    None
}

pub(super) fn load_profile_list(home: &str, filename: &str, bus: &mut impl TabBus) -> Vec<String> {
    let path = format!("{home}/.browser/{filename}");
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: path.clone(),
        args: vec![(String::from("path"), Value::Str(path))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let Ok(resp) = bus.call(&req) else {
        return Vec::new();
    };
    if resp.status.is_err() {
        return Vec::new();
    }
    let text = match resp.payload.get("content") {
        Some(Value::Str(s)) => s.clone(),
        Some(Value::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
        _ => return Vec::new(),
    };
    text.lines()
        .map(str::trim)
        .filter(|line| line.starts_with("https://"))
        .take(32)
        .map(String::from)
        .collect()
}

pub(super) fn save_profile_list(
    home: &str,
    filename: &str,
    items: &[String],
    bus: &mut impl TabBus,
) {
    let dir = format!("{home}/.browser");
    let _ = bus.call(&CallRequest {
        service: String::from("vfs"),
        action: String::from("mkdir"),
        resource: dir.clone(),
        args: vec![(String::from("path"), Value::Str(dir.clone()))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
    let path = format!("{dir}/{filename}");
    let mut body = String::new();
    for item in items.iter().take(32) {
        body.push_str(item);
        body.push('\n');
    }
    let _ = bus.call(&CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: path.clone(),
        args: vec![
            (String::from("path"), Value::Str(path)),
            (String::from("content"), Value::Str(body)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    });
}

pub(super) fn sanitize_download_filename(url: &str, suggested: &str) -> String {
    let raw_candidate = if !suggested.trim().is_empty() {
        suggested.trim()
    } else {
        let without_frag = url.split('#').next().unwrap_or(url);
        let without_query = without_frag.split('?').next().unwrap_or(without_frag);
        let after_scheme = without_query
            .split_once("://")
            .map_or(without_query, |(_, rest)| rest);
        match after_scheme.find('/') {
            Some(slash) => after_scheme[slash..].rsplit('/').next().unwrap_or(""),
            None => "",
        }
    };
    let leaf = raw_candidate.rsplit(['/', '\\']).next().unwrap_or("");
    let clean: String = leaf
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    let trimmed = clean.trim_start_matches('.');
    if trimmed.is_empty() {
        String::from("download.html")
    } else {
        String::from(trimmed)
    }
}

pub(super) fn is_downloadable_url(url: &str) -> bool {
    let without_frag = url.split('#').next().unwrap_or(url);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let last = without_query.rsplit('/').next().unwrap_or("");
    let Some((_, ext)) = last.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "rpkg"
            | "txt"
            | "json"
            | "bin"
            | "wasm"
            | "csv"
            | "md"
            | "tar"
            | "gz"
            | "zip"
            | "pdf"
            | "cfg"
            | "log"
            | "wav"
    )
}

pub(super) fn notify_toast(title: &str, body: &str, bus: &mut impl TabBus) {
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from("notify"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("title"), Value::Str(String::from(title))),
            (String::from("body"), Value::Str(String::from(body))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = bus.call(&req);
}

pub(super) fn resolve_downloads_dir(bus: &mut impl TabBus) -> String {
    let req = CallRequest {
        service: String::from("session"),
        action: String::from("status"),
        resource: String::from("service:session"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    if let Ok(resp) = bus.call(&req)
        && resp.status.is_ok()
        && let Some(home) = resp.payload.get("home").and_then(Value::as_str)
        && home.starts_with("/home/")
    {
        return format!("{}/Downloads", home.trim_end_matches('/'));
    }
    String::from("/home/rustic/Downloads")
}

pub(super) fn download_url_to_home(
    url: &str,
    suggested_name: &str,
    ip: Option<&str>,
    bus: &mut impl TabBus,
) -> Result<(String, usize), String> {
    let (status, bytes) =
        fetch_https_raw(url, ip, HttpMethod::Get, None, bus).map_err(|(_, r)| r)?;
    if !(200..300).contains(&status) {
        let msg = format!("http_{status}");
        notify_toast("Download Failed", &msg, bus);
        return Err(msg);
    }

    let dl_dir = resolve_downloads_dir(bus);
    let filename = sanitize_download_filename(url, suggested_name);
    let dest = format!("{dl_dir}/{filename}");

    let mkdir_req = CallRequest {
        service: String::from("vfs"),
        action: String::from("mkdir"),
        resource: dl_dir.clone(),
        args: vec![(String::from("path"), Value::Str(dl_dir.clone()))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let _ = bus.call(&mkdir_req);

    let len = bytes.len();
    let content_val = match String::from_utf8(bytes) {
        Ok(s) => Value::Str(s),
        Err(err) => Value::Bytes(err.into_bytes()),
    };
    let write_req = CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: dest.clone(),
        args: vec![
            (String::from("path"), Value::Str(dest.clone())),
            (String::from("content"), content_val),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&write_req).map_err(|e| String::from(e.as_str()))?;
    if let Err(err) = resp.status {
        let reason = String::from(call_error_detail(&resp, err));
        notify_toast("Download Failed", &reason, bus);
        return Err(reason);
    }

    let summary = format!("{dest} ({len} B)");
    notify_toast("Download Complete", &summary, bus);
    Ok((dest, len))
}
