// SPDX-License-Identifier: Apache-2.0
//! Capability-confined Ring-3 Linux `x86_64` static-PIE compatibility sandbox (`M83`).
//!
//! All ELF64 static-PIE parsing ([`elf_loader`]), Linux ABI definitions ([`linux_abi`]),
//! confined syscall emulation ([`sandbox`]), bootstrap CLI parsing, and `RBus` VFS
//! bridging live in pure `#![no_std]` `#![forbid(unsafe_code)]` Rust for full host testing.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod elf_loader;
pub mod linux_abi;
pub mod sandbox;

use alloc::{string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use crate::sandbox::{LinuxVfs, VfsDirEntry, VfsError, VfsStat};

/// Parsed bootstrap invocation passed in `arg_vmo` (`bin=<path> scope=<dir> [-- <args...>]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxRunArgs {
    pub bin_path: String,
    pub scope_root: String,
    pub guest_args: Vec<String>,
}

impl LinuxRunArgs {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut bin_path: Option<String> = None;
        let mut scope_root = String::from("/work");
        let mut guest_args: Vec<String> = Vec::new();
        let mut after_sep = false;

        for tok in raw.split_whitespace() {
            if after_sep {
                guest_args.push(String::from(tok));
                continue;
            }
            if tok == "--" {
                after_sep = true;
            } else if let Some(v) = tok.strip_prefix("bin=") {
                bin_path = Some(String::from(v));
            } else if let Some(v) = tok.strip_prefix("scope=") {
                scope_root = String::from(v);
            } else if bin_path.is_none() {
                bin_path = Some(String::from(tok));
            } else {
                guest_args.push(String::from(tok));
            }
        }

        let bin = bin_path.ok_or("usage: linux-run <elf-path> [--scope <dir>] [args...]")?;
        if !is_canonical_abs(&bin) {
            return Err("binary path must be canonical absolute path");
        }
        if !is_canonical_abs(&scope_root) || scope_root == "/" {
            return Err("scope must be a canonical non-root directory (e.g. /work)");
        }
        Ok(Self {
            bin_path: bin,
            scope_root,
            guest_args,
        })
    }

    /// Returns `argv` vector (`[bin_path, guest_args...]`) for the guest Linux stack.
    pub fn argv_slices(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(1 + self.guest_args.len());
        out.push(self.bin_path.as_str());
        for a in &self.guest_args {
            out.push(a.as_str());
        }
        out
    }
}

fn is_canonical_abs(path: &str) -> bool {
    path.starts_with('/')
        && !path.is_empty()
        && !path.contains("..")
        && !path.contains("//")
        && (path == "/" || !path.ends_with('/'))
}

/// Abstract `RBus` call transport so [`RBusLinuxVfs`] is host-testable.
pub trait RBusTransport {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
}

/// [`LinuxVfs`] implementation backed strictly by scoped `RBus` `vfs.*` calls.
pub struct RBusLinuxVfs<T: RBusTransport> {
    bus: T,
}

impl<T: RBusTransport> RBusLinuxVfs<T> {
    pub fn new(bus: T) -> Self {
        Self { bus }
    }

    pub fn into_inner(self) -> T {
        self.bus
    }

    fn vfs_call(
        &mut self,
        action: &str,
        path: &str,
        extra_args: Vec<(String, Value)>,
    ) -> Result<CallResponse, VfsError> {
        let mut args = vec![(String::from("path"), Value::Str(String::from(path)))];
        args.extend(extra_args);
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from(action),
            resource: String::from(path),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = self.bus.call(&req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        Ok(resp)
    }
}

fn map_rbus_err(err: RBusError) -> VfsError {
    match err {
        RBusError::NotFound => VfsError::NotFound,
        RBusError::Denied
        | RBusError::Revoked
        | RBusError::Expired
        | RBusError::ConfirmationRequired => VfsError::Denied,
        RBusError::Conflict => VfsError::AlreadyExists,
        RBusError::Full | RBusError::TooLarge => VfsError::NoSpace,
        _ => VfsError::Io,
    }
}

impl<T: RBusTransport> LinuxVfs for RBusLinuxVfs<T> {
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
        let resp = self.vfs_call("read", path, Vec::new())?;
        match resp.payload.get("content") {
            Some(Value::Bytes(b)) => Ok(b.clone()),
            Some(Value::Str(s)) => Ok(s.as_bytes().to_vec()),
            _ => Err(VfsError::Io),
        }
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), VfsError> {
        let _ = self.vfs_call(
            "write",
            path,
            vec![(String::from("content"), Value::Bytes(data.to_vec()))],
        )?;
        Ok(())
    }

    fn list_dir(&mut self, path: &str) -> Result<Vec<VfsDirEntry>, VfsError> {
        let resp = self.vfs_call("list", path, Vec::new())?;
        let Some(Value::List(items)) = resp.payload.get("entries") else {
            return Err(VfsError::Io);
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let name = item.get("name").and_then(Value::as_str).unwrap_or_default();
            let ino = item.get("ino").and_then(Value::as_u64).unwrap_or(1);
            let is_dir = item.get("kind").and_then(Value::as_str) == Some("dir");
            let size = item.get("size").and_then(Value::as_u64).unwrap_or(0);
            if !name.is_empty() {
                out.push(VfsDirEntry {
                    name: String::from(name),
                    ino,
                    is_dir,
                    size,
                });
            }
        }
        Ok(out)
    }

    fn stat_file(&mut self, path: &str) -> Result<VfsStat, VfsError> {
        let resp = self.vfs_call("stat", path, Vec::new())?;
        let ino = resp.payload.get("ino").and_then(Value::as_u64).unwrap_or(1);
        let size = resp
            .payload
            .get("size")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let is_dir = resp.payload.get("kind").and_then(Value::as_str) == Some("dir");
        let mode = resp
            .payload
            .get("mode")
            .and_then(Value::as_u64)
            .map(|m| m as u32)
            .unwrap_or(0);
        Ok(VfsStat {
            ino,
            size,
            is_dir,
            mode,
        })
    }

    fn mkdir(&mut self, path: &str) -> Result<(), VfsError> {
        let _ = self.vfs_call("mkdir", path, Vec::new())?;
        Ok(())
    }

    fn delete_file(&mut self, path: &str) -> Result<(), VfsError> {
        let _ = self.vfs_call("unlink", path, Vec::new())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_run_bootstrap_args_and_rejects_root_or_traversal() {
        let a = LinuxRunArgs::parse("bin=/work/demo.elf scope=/work -- -n 5").unwrap();
        assert_eq!(a.bin_path, "/work/demo.elf");
        assert_eq!(a.scope_root, "/work");
        assert_eq!(a.argv_slices(), vec!["/work/demo.elf", "-n", "5"]);

        assert!(LinuxRunArgs::parse("bin=/work/demo.elf scope=/").is_err());
        assert!(LinuxRunArgs::parse("bin=/work/../etc/x scope=/work").is_err());
        assert!(LinuxRunArgs::parse("bin=/work/demo.elf scope=/work/..").is_err());
        assert!(LinuxRunArgs::parse("").is_err());
    }

    #[test]
    fn rbus_linux_vfs_bridges_all_vfs_actions_and_maps_denials() {
        struct MockBus;
        impl RBusTransport for MockBus {
            fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
                if req.resource.starts_with("/etc") {
                    return Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 1,
                    });
                }
                let payload = match (req.service.as_str(), req.action.as_str()) {
                    ("vfs", "read") => Value::Map(vec![(
                        String::from("content"),
                        Value::Bytes(b"abc".to_vec()),
                    )]),
                    ("vfs", "stat") => Value::Map(vec![
                        (String::from("ino"), Value::U64(9)),
                        (String::from("size"), Value::U64(3)),
                        (String::from("kind"), Value::Str(String::from("file"))),
                    ]),
                    ("vfs", "list") => Value::Map(vec![(
                        String::from("entries"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("name"), Value::Str(String::from("a.txt"))),
                            (String::from("ino"), Value::U64(9)),
                            (String::from("kind"), Value::Str(String::from("file"))),
                            (String::from("size"), Value::U64(3)),
                        ])]),
                    )]),
                    ("vfs", "write" | "mkdir" | "unlink") => Value::Null,
                    _ => return Err(RBusError::Unsupported),
                };
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 2,
                })
            }
        }
        let mut vfs = RBusLinuxVfs::new(MockBus);
        assert_eq!(vfs.read_file("/work/a.txt").unwrap(), b"abc");
        assert_eq!(vfs.read_file("/etc/shadow.cfg"), Err(VfsError::Denied));
        vfs.write_file("/work/b.txt", b"ok").unwrap();
        assert_eq!(vfs.stat_file("/work/a.txt").unwrap().size, 3);
        assert_eq!(vfs.list_dir("/work").unwrap()[0].name, "a.txt");
        vfs.mkdir("/work/sub").unwrap();
        vfs.delete_file("/work/a.txt").unwrap();
    }
}
