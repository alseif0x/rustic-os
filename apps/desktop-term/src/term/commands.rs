// SPDX-License-Identifier: Apache-2.0
//! Command line tokenizer, `;` chaining, `|` pipeline filters, `>` / `>>` redirection,
//! `Tab` completion, and unified command dispatcher for `/bin/desktop-term.elf`.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;

use super::{MAX_INPUT_CHARS, TermBus, TermState, fs_cmds, net_cmds, posix_cmds, sys_cmds};

pub(super) const BUILTIN_COMMAND_NAMES: &[&str] = &[
    "ansi", "apps", "audio", "bt", "cat", "cd", "clear", "cp", "curl", "cursor", "date", "df",
    "dhcp", "dig", "dmesg", "drivers", "echo", "edit", "eject", "env", "exit", "find", "free",
    "grep", "head", "help", "history", "host", "hostname", "https", "id", "ifconfig", "ip", "ls",
    "lspci", "mkdir", "mv", "net", "nslookup", "ntp", "open", "ota", "ping", "ping6", "pkg",
    "power", "ps", "pwd", "rm", "rmdir", "sort", "sshd", "stat", "tail", "top", "touch", "ui",
    "uname", "uniq", "uptime", "wc", "wget", "which", "whoami", "wifi", "windows", "write",
];

/// Splits a shell line on unquoted `sep` characters.
fn split_unquoted(input: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    for ch in input.chars() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
        } else if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
        } else if ch == sep && !in_single && !in_double {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                parts.push(String::from(trimmed));
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        parts.push(String::from(trimmed));
    }
    parts
}

/// Tokenizes one command segment respecting `'...'` and `"..."` quoting.
pub(super) fn tokenize_args(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut started = false;
    for ch in input.chars() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
        } else if in_double {
            if ch == '"' {
                in_double = false;
            } else {
                cur.push(ch);
            }
        } else if ch == '\'' {
            in_single = true;
            started = true;
        } else if ch == '"' {
            in_double = true;
            started = true;
        } else if ch.is_ascii_whitespace() {
            if started {
                tokens.push(core::mem::take(&mut cur));
                started = false;
            }
        } else {
            cur.push(ch);
            started = true;
        }
    }
    if started {
        tokens.push(cur);
    }
    tokens
}

enum RedirMode {
    Overwrite(String),
    Append(String),
}

fn extract_redirection(tokens: &mut Vec<String>) -> Option<RedirMode> {
    if let Some(idx) = tokens.iter().position(|t| t == ">" || t == ">>") {
        if idx + 1 >= tokens.len() {
            return None;
        }
        let op = tokens.remove(idx);
        let target = tokens.remove(idx);
        return if op == ">>" {
            Some(RedirMode::Append(target))
        } else {
            Some(RedirMode::Overwrite(target))
        };
    }
    // Also support attached forms like `>>out.txt`, `>out.txt`, or `foo>out.txt`.
    for idx in 0..tokens.len() {
        if let Some(rest) = tokens[idx].strip_prefix(">>")
            && !rest.is_empty()
        {
            let target = String::from(rest);
            tokens.remove(idx);
            return Some(RedirMode::Append(target));
        }
        if let Some(rest) = tokens[idx].strip_prefix('>')
            && !rest.is_empty()
        {
            let target = String::from(rest);
            tokens.remove(idx);
            return Some(RedirMode::Overwrite(target));
        }
        if let Some((before, after)) = tokens[idx].split_once(">>")
            && !after.is_empty()
        {
            let target = String::from(after);
            tokens[idx] = String::from(before);
            return Some(RedirMode::Append(target));
        }
        if let Some((before, after)) = tokens[idx].split_once('>')
            && !after.is_empty()
        {
            let target = String::from(after);
            tokens[idx] = String::from(before);
            return Some(RedirMode::Overwrite(target));
        }
    }
    None
}

/// Executes a full input line supporting `;` chaining, `|` filters, and `>` / `>>` redirection.
/// Returns `true` when the terminal should exit (`exit`).
pub(super) fn run_line(state: &mut TermState, line: &str, bus: &mut impl TermBus) -> bool {
    for stmt in split_unquoted(line, ';') {
        if run_pipeline(state, &stmt, bus) {
            return true;
        }
    }
    false
}

fn run_pipeline(state: &mut TermState, stmt: &str, bus: &mut impl TermBus) -> bool {
    let stages = split_unquoted(stmt, '|');
    if stages.is_empty() {
        return false;
    }
    let mut first_tokens = tokenize_args(&stages[0]);
    if first_tokens.is_empty() {
        return false;
    }

    let mut redir: Option<RedirMode> = None;
    let mut filter_stages: Vec<Vec<String>> = Vec::new();
    if stages.len() == 1 {
        redir = extract_redirection(&mut first_tokens);
    } else {
        for (i, raw_stage) in stages[1..].iter().enumerate() {
            let mut toks = tokenize_args(raw_stage);
            if i + 2 == stages.len() {
                redir = extract_redirection(&mut toks);
            }
            if !toks.is_empty() {
                filter_stages.push(toks);
            }
        }
    }

    let needs_capture = !filter_stages.is_empty() || redir.is_some();
    let capture_start = state.output_lines.len();
    let logical_start = state.logical_lines.len();
    let should_exit = dispatch_single(state, &first_tokens, bus);
    if should_exit || !needs_capture {
        return should_exit;
    }

    // Drain newly emitted lines for pipeline filtering and/or file redirection.
    let mut captured: Vec<String> = if capture_start <= state.output_lines.len() {
        let plain: Vec<String> = state.output_lines.drain(capture_start..).collect();
        state.raw_ansi_lines.drain(capture_start..);
        if logical_start <= state.logical_lines.len() {
            state.logical_lines.drain(logical_start..);
        }
        plain
    } else {
        Vec::new()
    };

    for ftoks in filter_stages {
        captured = apply_pipe_filter(&ftoks, captured);
    }

    if let Some(mode) = redir {
        let (raw_path, append) = match mode {
            RedirMode::Overwrite(p) => (p, false),
            RedirMode::Append(p) => (p, true),
        };
        let path = fs_cmds::resolve_path(&state.cwd, &raw_path, &state.user_home);
        let mut body = String::new();
        if append
            && let Some(existing) = fs_cmds::read_vfs_text(&path, bus, state, "redir")
            && !existing.is_empty()
        {
            body.push_str(&existing);
            if !body.ends_with('\n') {
                body.push('\n');
            }
        }
        for line in &captured {
            body.push_str(line);
            body.push('\n');
        }
        let _ = fs_cmds::write_vfs_file(&path, &body, bus, state);
    } else {
        for line in captured {
            state.push_line(&line);
        }
    }
    false
}

fn apply_pipe_filter(tokens: &[String], lines: Vec<String>) -> Vec<String> {
    let cmd = tokens.first().map(String::as_str).unwrap_or("");
    let args = if tokens.len() > 1 { &tokens[1..] } else { &[] };
    if let Some(filtered) = posix_cmds::apply_extra_pipe_filter(cmd, args, lines.clone()) {
        return filtered;
    }
    match cmd {
        "head" => {
            let n = parse_count_flag(args, 10);
            lines.into_iter().take(n).collect()
        }
        "tail" => {
            let n = parse_count_flag(args, 10);
            let start = lines.len().saturating_sub(n);
            lines.into_iter().skip(start).collect()
        }
        "wc" => {
            let l = lines.len();
            let w: usize = lines.iter().map(|s| s.split_whitespace().count()).sum();
            let b: usize = lines.iter().map(|s| s.len() + 1).sum();
            vec![format!("{l:>6} {w:>6} {b:>7}")]
        }
        "cat" => lines,
        _ => vec![format!(
            "pipe: unsupported filter '{cmd}' (use grep/head/tail/wc/sort/uniq)"
        )],
    }
}

fn parse_count_flag(args: &[String], default_n: usize) -> usize {
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "-n" && i + 1 < args.len() {
            if let Ok(n) = args[i + 1].parse::<usize>() {
                return n.clamp(1, 200);
            }
            i += 2;
        } else if let Some(rest) = args[i].strip_prefix('-')
            && let Ok(n) = rest.parse::<usize>()
        {
            return n.clamp(1, 200);
        } else if let Ok(n) = args[i].parse::<usize>() {
            return n.clamp(1, 200);
        } else {
            i += 1;
        }
    }
    default_n
}

fn dispatch_single(state: &mut TermState, tokens: &[String], bus: &mut impl TermBus) -> bool {
    let Some(cmd) = tokens.first().map(String::as_str) else {
        return false;
    };
    let args = &tokens[1..];
    match cmd {
        "help" => {
            sys_cmds::exec_help(state, args);
            false
        }
        "echo" => {
            let joined = args.join(" ");
            state.push_line(&joined);
            false
        }
        "clear" => {
            state.clear_scrollback();
            false
        }
        "exit" => true,
        // Network commands
        "ping" => {
            net_cmds::exec_ping(state, args, bus);
            false
        }
        "ping6" => {
            net_cmds::exec_ping6(state, args, bus);
            false
        }
        "ip" | "ifconfig" | "net" => {
            net_cmds::exec_ip_info(state, args, bus);
            false
        }
        "nslookup" | "dig" | "host" => {
            net_cmds::exec_nslookup(state, args, bus);
            false
        }
        "curl" | "wget" => {
            net_cmds::exec_curl(state, args, bus);
            false
        }
        "https" => {
            posix_cmds::exec_https(state, args, bus);
            false
        }
        "wifi" => {
            net_cmds::exec_wifi(state, args, bus);
            false
        }
        "bt" => {
            posix_cmds::exec_bt(state, args, bus);
            false
        }
        "audio" => {
            posix_cmds::exec_audio(state, args, bus);
            false
        }
        "ota" => {
            posix_cmds::exec_ota(state, args, bus);
            false
        }
        "df" => {
            posix_cmds::exec_df(state, args, bus);
            false
        }
        "eject" => {
            posix_cmds::exec_eject(state, bus);
            false
        }
        "dhcp" => {
            net_cmds::exec_dhcp(state, bus);
            false
        }
        "ntp" => {
            net_cmds::exec_ntp(state, bus);
            false
        }
        // Filesystem & text commands
        "pwd" => {
            fs_cmds::exec_pwd(state);
            false
        }
        "cd" => {
            fs_cmds::exec_cd(state, args, bus);
            false
        }
        "ls" => {
            fs_cmds::exec_ls(state, args, bus);
            false
        }
        "cat" => {
            fs_cmds::exec_cat(state, args, bus);
            false
        }
        "head" => {
            fs_cmds::exec_head(state, args, bus);
            false
        }
        "tail" => {
            fs_cmds::exec_tail(state, args, bus);
            false
        }
        "grep" => {
            fs_cmds::exec_grep(state, args, bus);
            false
        }
        "wc" => {
            fs_cmds::exec_wc(state, args, bus);
            false
        }
        "stat" => {
            fs_cmds::exec_stat(state, args, bus);
            false
        }
        "find" => {
            fs_cmds::exec_find(state, args, bus);
            false
        }
        "mkdir" => {
            fs_cmds::exec_mkdir(state, args, bus);
            false
        }
        "touch" => {
            fs_cmds::exec_touch(state, args, bus);
            false
        }
        "write" => {
            fs_cmds::exec_write(state, args, bus);
            false
        }
        "rm" => {
            fs_cmds::exec_rm(state, args, bus);
            false
        }
        "rmdir" => {
            fs_cmds::exec_rmdir(state, args, bus);
            false
        }
        "cp" => {
            fs_cmds::exec_cp(state, args, bus);
            false
        }
        "mv" => {
            fs_cmds::exec_mv(state, args, bus);
            false
        }
        // System, diagnostics & desktop commands
        "uname" => {
            sys_cmds::exec_uname(state, args, bus);
            false
        }
        "whoami" => {
            sys_cmds::exec_whoami(state, bus);
            false
        }
        "id" => {
            sys_cmds::exec_id(state, bus);
            false
        }
        "hostname" => {
            state.push_line("rustic-os");
            false
        }
        "uptime" => {
            sys_cmds::exec_uptime(state, bus);
            false
        }
        "date" => {
            sys_cmds::exec_date(state, bus);
            false
        }
        "ps" | "top" => {
            sys_cmds::exec_ps(state, bus);
            false
        }
        "free" => {
            sys_cmds::exec_free(state, bus);
            false
        }
        "dmesg" => {
            sys_cmds::exec_dmesg(state, args, bus);
            false
        }
        "lspci" => {
            sys_cmds::exec_lspci(state, bus);
            false
        }
        "drivers" => {
            sys_cmds::exec_drivers(state, bus);
            false
        }
        "power" => {
            sys_cmds::exec_power(state, bus);
            false
        }
        "pkg" => {
            sys_cmds::exec_pkg(state, args, bus);
            false
        }
        "apps" => {
            sys_cmds::exec_apps(state, args, bus);
            false
        }
        "sshd" => {
            sys_cmds::exec_sshd(state, args, bus);
            false
        }
        "open" => {
            sys_cmds::exec_open(state, args, bus);
            false
        }
        "env" => {
            sys_cmds::exec_env(state);
            false
        }
        "history" => {
            sys_cmds::exec_history(state);
            false
        }
        "which" => {
            sys_cmds::exec_which(state, args);
            false
        }
        "ansi" => {
            sys_cmds::exec_ansi_demo(state);
            false
        }
        "edit" => {
            let arg = args.first().map(String::as_str).unwrap_or("");
            state.exec_pty_edit(arg, bus);
            false
        }
        "ui" => {
            sys_cmds::exec_ui_info(state, bus);
            false
        }
        "windows" => {
            sys_cmds::exec_ui_windows(state, bus);
            false
        }
        "cursor" => {
            sys_cmds::exec_ui_cursor(state, bus);
            false
        }
        _ => {
            state.push_ansi_line(format!(
                "\x1b[91munknown command:\x1b[0m {cmd} (type 'help')"
            ));
            false
        }
    }
}

/// Tab-completes either the leading command name or a VFS filename in the active directory.
pub(super) fn tab_complete(state: &mut TermState, bus: &mut impl TermBus) -> bool {
    let prefix = state.input_buf.clone();
    let trimmed = prefix.trim_start();
    if trimmed.is_empty() {
        return false;
    }

    if !trimmed.contains(' ') {
        let matches: Vec<&str> = BUILTIN_COMMAND_NAMES
            .iter()
            .copied()
            .filter(|c| c.starts_with(trimmed))
            .collect();
        if matches.len() == 1 {
            let mut completed = String::from(matches[0]);
            completed.push(' ');
            state.set_input_buf(completed);
            return true;
        }
        if matches.len() > 1 {
            let lcp = posix_cmds::longest_common_prefix(&matches);
            if lcp.len() > trimmed.len() {
                state.set_input_buf(String::from(lcp));
            } else {
                state.push_line(&matches.join("  "));
            }
            return true;
        }
        return false;
    }

    let last_sp = prefix.rfind(' ').unwrap_or(0);
    let head = &prefix[..=last_sp];
    let frag = &prefix[last_sp + 1..];
    let (dir_prefix, base_frag) = match frag.rfind('/') {
        Some(idx) => (&frag[..=idx], &frag[idx + 1..]),
        None => ("", frag),
    };
    let search_dir = if dir_prefix.is_empty() {
        state.cwd.clone()
    } else {
        fs_cmds::resolve_path(&state.cwd, dir_prefix, &state.user_home)
    };
    let req = fs_cmds::vfs_req(
        "list",
        &search_dir,
        vec![(String::from("path"), Value::Str(search_dir.clone()))],
    );
    let Ok(resp) = bus.call(&req) else {
        return false;
    };
    if resp.status.is_err() {
        return false;
    }
    let Some(Value::List(entries)) = resp.payload.get("entries") else {
        return false;
    };
    let mut matches: Vec<(String, bool)> = Vec::new();
    for item in entries {
        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
        let is_dir = item.get("kind").and_then(Value::as_str) == Some("dir");
        if !name.is_empty() && name.starts_with(base_frag) {
            matches.push((String::from(name), is_dir));
        }
    }
    if matches.len() == 1 {
        let (name, is_dir) = &matches[0];
        let mut next = format!("{head}{dir_prefix}{name}");
        if *is_dir {
            next.push('/');
        }
        if next.chars().count() <= MAX_INPUT_CHARS {
            state.set_input_buf(next);
            return true;
        }
    } else if matches.len() > 1 {
        let name_refs: Vec<&str> = matches.iter().map(|(n, _)| n.as_str()).collect();
        let lcp = posix_cmds::longest_common_prefix(&name_refs);
        if lcp.len() > base_frag.len() {
            let next = format!("{head}{dir_prefix}{lcp}");
            if next.chars().count() <= MAX_INPUT_CHARS {
                state.set_input_buf(next);
                return true;
            }
        }
        let list: Vec<String> = matches
            .iter()
            .map(|(n, d)| if *d { format!("{n}/") } else { n.clone() })
            .collect();
        state.push_line(&list.join("  "));
        return true;
    }
    false
}
