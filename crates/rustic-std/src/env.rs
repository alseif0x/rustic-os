// SPDX-License-Identifier: Apache-2.0
//! Process-local capability-scoped environment key-value store, working
//! directory, and command-line splitter with zero ambient host leakage.
#![forbid(unsafe_code)]

use crate::io::{self, Error, ErrorKind};
use crate::sync::Mutex;
use alloc::{collections::BTreeMap, string::String, vec::Vec};

static ENV_VARS: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
static CURRENT_DIR: Mutex<String> = Mutex::new(String::new());

pub fn var(key: &str) -> Option<String> {
    ENV_VARS.lock().get(key).cloned()
}

pub fn set_var(key: impl Into<String>, value: impl Into<String>) {
    let (key, value) = (key.into(), value.into());
    if !key.is_empty() && !key.contains(['=', '\0']) && !value.contains('\0') {
        ENV_VARS.lock().insert(key, value);
    }
}

pub fn remove_var(key: &str) -> Option<String> {
    ENV_VARS.lock().remove(key)
}

pub fn vars() -> Vec<(String, String)> {
    let map = ENV_VARS.lock();
    map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

pub fn current_dir() -> String {
    let cwd = CURRENT_DIR.lock();
    if cwd.is_empty() {
        String::from("/")
    } else {
        cwd.clone()
    }
}

pub fn set_current_dir(path: impl Into<String>) -> io::Result<()> {
    let dir = path.into();
    if !dir.starts_with('/') || dir.contains("..") || dir.contains('\0') {
        return Err(Error::new(ErrorKind::InvalidInput, "invalid cwd"));
    }
    *CURRENT_DIR.lock() = dir;
    Ok(())
}

pub fn split_args(cmdline: &str) -> Vec<String> {
    let (mut args, mut cur, mut active, mut quote) = (Vec::new(), String::new(), false, None);
    let mut chars = cmdline.chars();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some('"') if ch == '\\' => {
                if let Some(esc) = chars.next() {
                    cur.push(esc);
                }
            }
            Some(_) => cur.push(ch),
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
                active = true;
            }
            None if ch.is_ascii_whitespace() => {
                if active {
                    args.push(core::mem::take(&mut cur));
                    active = false;
                }
            }
            None => {
                cur.push(ch);
                active = true;
            }
        }
    }
    if active {
        args.push(cur);
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn scoped_env_vars_cwd_and_split_args() {
        assert_eq!(var("RUSTIC_NONEXISTENT_HOST_LEAK"), None);
        set_var("RUSTIC_TEST_KEY", "hello");
        assert_eq!(var("RUSTIC_TEST_KEY").as_deref(), Some("hello"));
        assert!(
            vars()
                .iter()
                .any(|(k, v)| k == "RUSTIC_TEST_KEY" && v == "hello")
        );
        assert_eq!(remove_var("RUSTIC_TEST_KEY").as_deref(), Some("hello"));
        assert_eq!(var("RUSTIC_TEST_KEY"), None);
        set_var("BAD=KEY", "ignored");
        assert_eq!(var("BAD=KEY"), None);
        assert!(set_current_dir("../escape").is_err() && set_current_dir("rel").is_err());
        set_current_dir("/work").unwrap();
        assert_eq!(current_dir(), "/work");
        assert_eq!(
            split_args("std-smoke \"hello world\" 'a b' \"x\\\"y\""),
            vec!["std-smoke", "hello world", "a b", "x\"y"]
        );
    }
}
