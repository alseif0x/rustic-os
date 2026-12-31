// SPDX-License-Identifier: Apache-2.0
//! Filesystem and text processing terminal commands (`pwd`, `cd`, `ls`, `cat`, `head`,
//! `tail`, `grep`, `wc`, `stat`, `find`, `mkdir`, `touch`, `write`, `rm`, `rmdir`, `cp`, `mv`).

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, Value};

use super::{MAX_CAT_LINES, MAX_LS_ENTRIES, TermBus, TermState, call_error_detail};

pub(super) fn vfs_req(action: &str, resource: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("vfs"),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Resolves relative, `~`, `.`, and `..` paths into a canonical absolute VFS path.
pub(super) fn resolve_path(cwd: &str, raw: &str, home: &str) -> String {
    let expanded = if raw == "~" {
        String::from(home)
    } else if let Some(rest) = raw.strip_prefix("~/") {
        let base = home.trim_end_matches('/');
        if base.is_empty() {
            format!("/{rest}")
        } else {
            format!("{base}/{rest}")
        }
    } else if raw.starts_with('/') {
        String::from(raw)
    } else if cwd == "/" {
        format!("/{raw}")
    } else {
        format!("{}/{raw}", cwd.trim_end_matches('/'))
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in expanded.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        String::from("/")
    } else {
        let mut out = String::new();
        for seg in stack {
            out.push('/');
            out.push_str(seg);
        }
        out
    }
}

pub(super) fn read_vfs_text(
    path: &str,
    bus: &mut impl TermBus,
    state: &mut TermState,
    cmd_name: &str,
) -> Option<String> {
    let req = vfs_req(
        "read",
        path,
        vec![(String::from("path"), Value::Str(String::from(path)))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => match resp.payload.get("content") {
            Some(Value::Str(s)) => Some(s.clone()),
            Some(Value::Bytes(b)) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => Some(String::new()),
        },
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!(
                "{cmd_name}: {path}: {}",
                call_error_detail(&resp, err)
            ));
            None
        }
        Err(err) => {
            state.push_line(&format!("{cmd_name}: {path}: {err}"));
            None
        }
    }
}

pub(super) fn write_vfs_file(
    path: &str,
    content: &str,
    bus: &mut impl TermBus,
    state: &mut TermState,
) -> bool {
    let req = vfs_req(
        "write",
        path,
        vec![
            (String::from("path"), Value::Str(String::from(path))),
            (String::from("content"), Value::Str(String::from(content))),
        ],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => true,
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("write: {path}: {}", call_error_detail(&resp, err)));
            false
        }
        Err(err) => {
            state.push_line(&format!("write: {path}: {err}"));
            false
        }
    }
}

pub(super) fn exec_pwd(state: &mut TermState) {
    let cwd = state.cwd.clone();
    state.push_line(&cwd);
}

pub(super) fn exec_cd(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let raw = args.first().map(String::as_str).unwrap_or("~");
    let target = resolve_path(&state.cwd, raw, &state.user_home);
    let req = vfs_req(
        "list",
        &target,
        vec![(String::from("path"), Value::Str(target.clone()))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            state.cwd = target;
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("cd: {target}: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("cd: {target}: {err}")),
    }
}

pub(super) fn exec_ls(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let mut long = false;
    let mut show_all = false;
    let mut target_arg: Option<&str> = None;
    for arg in args {
        if let Some(flags) = arg.strip_prefix('-') {
            if flags.contains('l') {
                long = true;
            }
            if flags.contains('a') {
                show_all = true;
            }
        } else if target_arg.is_none() {
            target_arg = Some(arg.as_str());
        }
    }
    let path = match target_arg {
        Some(p) => resolve_path(&state.cwd, p, &state.user_home),
        None => state.cwd.clone(),
    };
    let req = vfs_req(
        "list",
        &path,
        vec![(String::from("path"), Value::Str(path.clone()))],
    );
    let resp = match bus.call(&req) {
        Ok(r) => r,
        Err(err) => {
            state.push_line(&format!("ls: {path}: {err}"));
            return;
        }
    };
    if let Err(err) = resp.status {
        state.push_line(&format!("ls: {path}: {}", call_error_detail(&resp, err)));
        return;
    }
    let entries = match resp.payload.get("entries") {
        Some(Value::List(items)) => items.as_slice(),
        _ => &[],
    };
    let mut shown = 0usize;
    for item in entries {
        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
        if !show_all && name.starts_with('.') {
            continue;
        }
        if shown >= MAX_LS_ENTRIES {
            let rem = entries.len().saturating_sub(shown);
            state.push_line(&format!("... (+{rem} more)"));
            break;
        }
        let kind = item.get("kind").and_then(Value::as_str).unwrap_or("file");
        let size = item.get("size").and_then(Value::as_u64).unwrap_or(0);
        if long {
            if kind == "dir" {
                state.push_ansi_line(format!("drwxr-xr-x {:>8}  \x1b[1;94m{name}/\x1b[0m", "-"));
            } else {
                state.push_ansi_line(format!("-rw-r--r-- {:>8}  \x1b[96m{name}\x1b[0m", size));
            }
        } else if kind == "dir" {
            state.push_ansi_line(format!("\x1b[1;94m{name}/\x1b[0m"));
        } else {
            state.push_ansi_line(format!("\x1b[96m{name}\x1b[0m ({size}B)"));
        }
        shown += 1;
    }
    if shown == 0 {
        state.push_line("(empty)");
    }
}

pub(super) fn exec_cat(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    if args.is_empty() {
        state.push_line("usage: cat <path> [path2 ...]");
        return;
    }
    for raw in args {
        let path = resolve_path(&state.cwd, raw, &state.user_home);
        let req = vfs_req(
            "read",
            &path,
            vec![(String::from("path"), Value::Str(path.clone()))],
        );
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => match resp.payload.get("content") {
                Some(Value::Str(text)) => {
                    let mut shown = 0usize;
                    for line in text.lines() {
                        if shown >= MAX_CAT_LINES {
                            state.push_line("... (truncated)");
                            break;
                        }
                        state.push_line(line);
                        shown += 1;
                    }
                    if shown == 0 {
                        state.push_line("(empty file)");
                    }
                }
                Some(Value::Bytes(bytes)) => {
                    state.push_line(&format!("<binary {} bytes>", bytes.len()));
                }
                _ => state.push_line("(empty file)"),
            },
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("cat: {path}: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("cat: {path}: {err}")),
        }
    }
}

pub(super) fn exec_head(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let mut n = 10usize;
    let mut file: Option<&str> = None;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "-n" && i + 1 < args.len() {
            if let Ok(parsed) = args[i + 1].parse::<usize>() {
                n = parsed.clamp(1, 200);
            }
            i += 2;
        } else if file.is_none() && !args[i].starts_with('-') {
            file = Some(args[i].as_str());
            i += 1;
        } else {
            i += 1;
        }
    }
    let Some(raw) = file else {
        state.push_line("usage: head [-n lines] <path>");
        return;
    };
    let path = resolve_path(&state.cwd, raw, &state.user_home);
    if let Some(text) = read_vfs_text(&path, bus, state, "head") {
        for line in text.lines().take(n) {
            state.push_line(line);
        }
    }
}

pub(super) fn exec_tail(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let mut n = 10usize;
    let mut file: Option<&str> = None;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "-n" && i + 1 < args.len() {
            if let Ok(parsed) = args[i + 1].parse::<usize>() {
                n = parsed.clamp(1, 200);
            }
            i += 2;
        } else if file.is_none() && !args[i].starts_with('-') {
            file = Some(args[i].as_str());
            i += 1;
        } else {
            i += 1;
        }
    }
    let Some(raw) = file else {
        state.push_line("usage: tail [-n lines] <path>");
        return;
    };
    let path = resolve_path(&state.cwd, raw, &state.user_home);
    if let Some(text) = read_vfs_text(&path, bus, state, "tail") {
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(n);
        for line in &lines[start..] {
            state.push_line(line);
        }
    }
}

pub(super) fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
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

pub(super) fn exec_grep(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let mut ignore_case = false;
    let mut positional: Vec<&str> = Vec::new();
    for a in args {
        if a == "-i" {
            ignore_case = true;
        } else if !a.starts_with('-') {
            positional.push(a.as_str());
        }
    }
    if positional.len() < 2 {
        state.push_line("usage: grep [-i] <pattern> <path>");
        return;
    }
    let pat = positional[0];
    let path = resolve_path(&state.cwd, positional[1], &state.user_home);
    let Some(text) = read_vfs_text(&path, bus, state, "grep") else {
        return;
    };
    let mut hits = 0usize;
    for (idx, line) in text.lines().enumerate() {
        let matched = if ignore_case {
            contains_ascii_ci(line, pat)
        } else {
            line.contains(pat)
        };
        if matched {
            state.push_ansi_line(format!("\x1b[93m{}\x1b[0m:{line}", idx + 1));
            hits += 1;
            if hits >= 64 {
                state.push_line("... (truncated)");
                break;
            }
        }
    }
    if hits == 0 {
        state.push_line("(no matches)");
    }
}

pub(super) fn exec_wc(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let Some(raw) = args.first() else {
        state.push_line("usage: wc <path>");
        return;
    };
    let path = resolve_path(&state.cwd, raw, &state.user_home);
    if let Some(text) = read_vfs_text(&path, bus, state, "wc") {
        let lines = text.lines().count();
        let words = text.split_whitespace().count();
        let bytes = text.len();
        state.push_line(&format!("{lines:>6} {words:>6} {bytes:>7} {path}"));
    }
}

pub(super) fn exec_stat(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let Some(raw) = args.first() else {
        state.push_line("usage: stat <path>");
        return;
    };
    let path = resolve_path(&state.cwd, raw, &state.user_home);
    let req = vfs_req(
        "stat",
        &path,
        vec![(String::from("path"), Value::Str(path.clone()))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            let kind = resp
                .payload
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("file");
            let size = resp
                .payload
                .get("size")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let gen_v = resp
                .payload
                .get("generation")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            state.push_line(&format!("path={path} kind={kind} size={size}B gen={gen_v}"));
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("stat: {path}: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("stat: {path}: {err}")),
    }
}

pub(super) fn exec_find(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let (root_raw, needle) = match args.len() {
        0 => (state.cwd.as_str(), ""),
        1 => (args[0].as_str(), ""),
        _ => (args[0].as_str(), args[1].as_str()),
    };
    let root = resolve_path(&state.cwd, root_raw, &state.user_home);
    let mut queue = vec![(root, 0usize)];
    let mut hits = 0usize;

    while let Some((dir, depth)) = queue.pop() {
        if depth > 3 || hits >= 48 {
            continue;
        }
        let req = vfs_req(
            "list",
            &dir,
            vec![(String::from("path"), Value::Str(dir.clone()))],
        );
        let Ok(resp) = bus.call(&req) else {
            continue;
        };
        if resp.status.is_err() {
            continue;
        }
        let Some(Value::List(entries)) = resp.payload.get("entries") else {
            continue;
        };
        for item in entries {
            if hits >= 48 {
                break;
            }
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            let kind = item.get("kind").and_then(Value::as_str).unwrap_or("file");
            if name.is_empty() {
                continue;
            }
            let full = if dir == "/" {
                format!("/{name}")
            } else {
                format!("{dir}/{name}")
            };
            if needle.is_empty() || contains_ascii_ci(&full, needle) {
                if kind == "dir" {
                    state.push_ansi_line(format!("\x1b[1;94m{full}/\x1b[0m"));
                } else {
                    state.push_line(&full);
                }
                hits += 1;
            }
            if kind == "dir" && depth < 3 {
                queue.push((full, depth + 1));
            }
        }
    }
    if hits == 0 {
        state.push_line("(no files found)");
    }
}

pub(super) fn exec_mkdir(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let Some(raw) = args.iter().find(|a| !a.starts_with('-')) else {
        state.push_line("usage: mkdir <path>");
        return;
    };
    let path = resolve_path(&state.cwd, raw, &state.user_home);
    let req = vfs_req(
        "mkdir",
        &path,
        vec![(String::from("path"), Value::Str(path.clone()))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => state.push_line(&format!("mkdir: created {path}")),
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("mkdir: {path}: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("mkdir: {path}: {err}")),
    }
}

pub(super) fn exec_touch(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let Some(raw) = args.first() else {
        state.push_line("usage: touch <path>");
        return;
    };
    let path = resolve_path(&state.cwd, raw, &state.user_home);
    let stat_req = vfs_req(
        "stat",
        &path,
        vec![(String::from("path"), Value::Str(path.clone()))],
    );
    if matches!(bus.call(&stat_req), Ok(r) if r.status.is_ok()) {
        return;
    }
    let _ = write_vfs_file(&path, "", bus, state);
}

pub(super) fn exec_write(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    if args.len() < 2 {
        state.push_line("usage: write <path> <text...>");
        return;
    }
    let path = resolve_path(&state.cwd, &args[0], &state.user_home);
    let content = args[1..].join(" ");
    if write_vfs_file(&path, &content, bus, state) {
        state.push_line(&format!("wrote {} bytes to {path}", content.len()));
    }
}

pub(super) fn exec_rm(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let Some(raw) = args.iter().find(|a| !a.starts_with('-')) else {
        state.push_line("usage: rm <path>");
        return;
    };
    let path = resolve_path(&state.cwd, raw, &state.user_home);
    let req = vfs_req(
        "unlink",
        &path,
        vec![(String::from("path"), Value::Str(path.clone()))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => state.push_line(&format!("removed {path}")),
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("rm: {path}: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("rm: {path}: {err}")),
    }
}

pub(super) fn exec_rmdir(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let Some(raw) = args.first() else {
        state.push_line("usage: rmdir <path>");
        return;
    };
    let path = resolve_path(&state.cwd, raw, &state.user_home);
    let req = vfs_req(
        "rmdir",
        &path,
        vec![(String::from("path"), Value::Str(path.clone()))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => state.push_line(&format!("removed dir {path}")),
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("rmdir: {path}: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("rmdir: {path}: {err}")),
    }
}

pub(super) fn exec_cp(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    if args.len() < 2 {
        state.push_line("usage: cp <src> <dst>");
        return;
    }
    let src = resolve_path(&state.cwd, &args[0], &state.user_home);
    let dst = resolve_path(&state.cwd, &args[1], &state.user_home);
    if let Some(content) = read_vfs_text(&src, bus, state, "cp")
        && write_vfs_file(&dst, &content, bus, state)
    {
        state.push_line(&format!("copied {src} -> {dst} ({} bytes)", content.len()));
    }
}

pub(super) fn exec_mv(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    if args.len() < 2 {
        state.push_line("usage: mv <src> <dst>");
        return;
    }
    let src = resolve_path(&state.cwd, &args[0], &state.user_home);
    let dst = resolve_path(&state.cwd, &args[1], &state.user_home);
    let req = vfs_req(
        "rename",
        &src,
        vec![
            (String::from("path"), Value::Str(src.clone())),
            (String::from("dest"), Value::Str(dst.clone())),
        ],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => state.push_line(&format!("moved {src} -> {dst}")),
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("mv: {src}: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("mv: {src}: {err}")),
    }
}
