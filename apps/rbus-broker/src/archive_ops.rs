// SPDX-License-Identifier: Apache-2.0
//! M44 Native PNG Desktop Screenshot (`ui.screenshot`) and POSIX USTAR `.tar.gz`
//! Archive/Extract/List (`vfs.tar_create`, `vfs.tar_extract`, `vfs.tar_list`) actions.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_net::{TarEntry, TarError, decode_tar_gz, encode_tar_gz};
use rustic_rbus::{
    ActionMask, CallRequest, RBusError, ResourceScope, Value, normalize_workspace_path,
};
use rustic_sdk::vfs::{FileKind, VfsError};

use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, map_vfs_error,
    optional_str_arg, require_str_arg,
};

const MAX_TAR_DEPTH: usize = 16;
const MAX_TAR_MEMBERS: usize = 128;
const MAX_TAR_TOTAL_BYTES: usize = 2 * 1024 * 1024;

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_ui_screenshot(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let dest_path = match optional_str_arg(req, "path")? {
            Some(raw) if !raw.is_empty() => {
                normalize_workspace_path(raw).map_err(ExecFailure::from_err)?
            }
            _ => self.allocate_screenshot_path(),
        };

        if !caller.is_admin {
            self.authority
                .authorize(
                    caller.subject,
                    &ResourceScope::Workspace(dest_path.clone()),
                    ActionMask::WRITE,
                    tick,
                    false,
                )
                .map_err(ExecFailure::from_err)?;
        }

        let (width, height, png) = {
            let ui = self.ui.as_deref_mut().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable")
            })?;
            ui.screenshot().map_err(ExecFailure::from_ui)?
        };

        ensure_parent_dirs(&mut self.fs, &dest_path)?;
        self.fs
            .write_file(&dest_path, &png, false)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let next_ver = self
            .versions
            .get(&dest_path)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.versions.insert(dest_path.clone(), next_ver);

        if let Some(ui) = self.ui.as_deref_mut() {
            let short = dest_path.rsplit('/').next().unwrap_or(&dest_path);
            let kib = png.len().div_ceil(1024);
            let body = format!("{short} ({width}x{height}, {kib} KiB)");
            let _ = ui.notify("Screenshot Saved", &body);
        }

        let payload = Value::Map(vec![
            (String::from("path"), Value::Str(dest_path.clone())),
            (String::from("width"), Value::U64(u64::from(width))),
            (String::from("height"), Value::U64(u64::from(height))),
            (String::from("bytes"), Value::U64(png.len() as u64)),
        ]);
        Ok((Some(next_ver), payload, dest_path))
    }

    pub(crate) fn exec_vfs_tar_create(
        &mut self,
        caller: CallerContext,
        raw_archive_path: &str,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let archive_path =
            normalize_workspace_path(raw_archive_path).map_err(ExecFailure::from_err)?;
        let source_raw = require_str_arg(req, "source")?;
        let source_path = normalize_workspace_path(source_raw).map_err(ExecFailure::from_err)?;
        if source_path == "/" {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "cannot_archive_root",
            ));
        }

        if !caller.is_admin {
            self.authority
                .authorize(
                    caller.subject,
                    &ResourceScope::Workspace(source_path.clone()),
                    ActionMask::READ,
                    tick,
                    false,
                )
                .map_err(ExecFailure::from_err)?;
        }

        let base_name = source_path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_source"))?;

        let mut entries = Vec::new();
        let mut total_bytes = 0usize;
        collect_tar_entries(
            &mut self.fs,
            &source_path,
            base_name,
            &archive_path,
            0,
            &mut total_bytes,
            &mut entries,
        )?;
        if entries.is_empty() {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "empty_archive",
            ));
        }

        let tgz = encode_tar_gz(&entries).map_err(map_tar_err)?;
        ensure_parent_dirs(&mut self.fs, &archive_path)?;
        self.fs
            .write_file(&archive_path, &tgz, false)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let next_ver = self
            .versions
            .get(&archive_path)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.versions.insert(archive_path.clone(), next_ver);

        let payload = Value::Map(vec![
            (String::from("archive"), Value::Str(archive_path.clone())),
            (String::from("source"), Value::Str(source_path)),
            (String::from("entries"), Value::U64(entries.len() as u64)),
            (String::from("bytes"), Value::U64(tgz.len() as u64)),
        ]);
        Ok((Some(next_ver), payload, archive_path))
    }

    pub(crate) fn exec_vfs_tar_extract(
        &mut self,
        caller: CallerContext,
        raw_dest_path: &str,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let dest_dir = normalize_workspace_path(raw_dest_path).map_err(ExecFailure::from_err)?;
        let archive_raw = require_str_arg(req, "archive")?;
        let archive_path = normalize_workspace_path(archive_raw).map_err(ExecFailure::from_err)?;

        if !caller.is_admin {
            self.authority
                .authorize(
                    caller.subject,
                    &ResourceScope::Workspace(archive_path.clone()),
                    ActionMask::READ,
                    tick,
                    false,
                )
                .map_err(ExecFailure::from_err)?;
        }

        let raw = self
            .fs
            .read_file(&archive_path)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let entries = decode_tar_gz(&raw, MAX_TAR_TOTAL_BYTES).map_err(map_tar_err)?;

        ensure_dir_exists(&mut self.fs, &dest_dir)?;
        let mut files = 0u64;
        let mut dirs = 0u64;
        let mut total_bytes = 0u64;

        for entry in entries {
            let joined = if dest_dir == "/" {
                format!("/{}", entry.path)
            } else {
                format!("{dest_dir}/{}", entry.path)
            };
            let target = normalize_workspace_path(&joined).map_err(ExecFailure::from_err)?;
            let within = dest_dir == "/"
                || target == dest_dir
                || (target.starts_with(&dest_dir)
                    && target.as_bytes().get(dest_dir.len()) == Some(&b'/'));
            if !within {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "tar_path_escape",
                ));
            }

            if entry.is_dir {
                ensure_dir_exists(&mut self.fs, &target)?;
                dirs = dirs.saturating_add(1);
            } else {
                ensure_parent_dirs(&mut self.fs, &target)?;
                self.fs
                    .write_file(&target, &entry.data, false)
                    .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
                let next_ver = self
                    .versions
                    .get(&target)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(1);
                self.versions.insert(target, next_ver);
                files = files.saturating_add(1);
                total_bytes = total_bytes.saturating_add(entry.data.len() as u64);
            }
        }

        let payload = Value::Map(vec![
            (String::from("archive"), Value::Str(archive_path)),
            (String::from("dest"), Value::Str(dest_dir.clone())),
            (String::from("files"), Value::U64(files)),
            (String::from("dirs"), Value::U64(dirs)),
            (String::from("bytes"), Value::U64(total_bytes)),
        ]);
        Ok((None, payload, dest_dir))
    }

    pub(crate) fn exec_vfs_tar_list(
        &mut self,
        raw_archive_path: &str,
    ) -> Result<ExecSuccess, ExecFailure> {
        let archive_path =
            normalize_workspace_path(raw_archive_path).map_err(ExecFailure::from_err)?;
        let raw = self
            .fs
            .read_file(&archive_path)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let entries = decode_tar_gz(&raw, MAX_TAR_TOTAL_BYTES).map_err(map_tar_err)?;

        let items: Vec<Value> = entries
            .iter()
            .map(|e| {
                Value::Map(vec![
                    (String::from("path"), Value::Str(e.path.clone())),
                    (
                        String::from("kind"),
                        Value::Str(String::from(if e.is_dir { "dir" } else { "file" })),
                    ),
                    (String::from("size"), Value::U64(e.data.len() as u64)),
                ])
            })
            .collect();
        let count = items.len() as u64;
        let payload = Value::Map(vec![
            (String::from("archive"), Value::Str(archive_path.clone())),
            (String::from("count"), Value::U64(count)),
            (String::from("entries"), Value::List(items)),
        ]);
        Ok((None, payload, archive_path))
    }

    fn allocate_screenshot_path(&mut self) -> String {
        let user = if self.active_user.is_empty() {
            "user"
        } else {
            self.active_user.as_str()
        };
        let dir = format!("/home/{user}/Pictures");
        for n in 1u32..=999 {
            let candidate = format!("{dir}/screenshot-{n}.png");
            if matches!(self.fs.stat(&candidate), Err(VfsError::NotFound)) {
                return candidate;
            }
        }
        format!("{dir}/screenshot-latest.png")
    }
}

fn collect_tar_entries<F: BrokerFs>(
    fs: &mut F,
    fs_path: &str,
    rel_name: &str,
    skip_archive: &str,
    depth: usize,
    total_bytes: &mut usize,
    out: &mut Vec<TarEntry>,
) -> Result<(), ExecFailure> {
    if depth > MAX_TAR_DEPTH || out.len() >= MAX_TAR_MEMBERS {
        return Err(ExecFailure::with_detail(
            RBusError::TooLarge,
            "tar_limit_exceeded",
        ));
    }
    if fs_path == skip_archive {
        return Ok(());
    }
    let st = fs
        .stat(fs_path)
        .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
    if st.kind == FileKind::Directory {
        out.push(TarEntry {
            path: String::from(rel_name),
            is_dir: true,
            mode: 0o755,
            data: Vec::new(),
        });
        let mut children = fs
            .readdir(fs_path)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        children.sort_by(|a, b| a.name.cmp(&b.name));
        for child in children {
            if child.name == "." || child.name == ".." {
                continue;
            }
            let child_fs = if fs_path == "/" {
                format!("/{}", child.name)
            } else {
                format!("{fs_path}/{}", child.name)
            };
            let child_rel = format!("{rel_name}/{}", child.name);
            collect_tar_entries(
                fs,
                &child_fs,
                &child_rel,
                skip_archive,
                depth + 1,
                total_bytes,
                out,
            )?;
        }
    } else {
        let data = fs
            .read_file(fs_path)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        *total_bytes = total_bytes.saturating_add(data.len());
        if *total_bytes > MAX_TAR_TOTAL_BYTES {
            return Err(ExecFailure::with_detail(
                RBusError::TooLarge,
                "tar_too_large",
            ));
        }
        out.push(TarEntry {
            path: String::from(rel_name),
            is_dir: false,
            mode: 0o644,
            data,
        });
    }
    Ok(())
}

fn ensure_parent_dirs<F: BrokerFs>(fs: &mut F, file_path: &str) -> Result<(), ExecFailure> {
    let Some((parent, _)) = file_path.rsplit_once('/') else {
        return Ok(());
    };
    if parent.is_empty() {
        return Ok(());
    }
    ensure_dir_exists(fs, parent)
}

fn ensure_dir_exists<F: BrokerFs>(fs: &mut F, dir_path: &str) -> Result<(), ExecFailure> {
    if dir_path == "/" || dir_path.is_empty() {
        return Ok(());
    }
    let mut cur = String::new();
    for seg in dir_path.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        match fs.stat(&cur) {
            Ok(st) if st.kind == FileKind::Directory => {}
            Ok(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "parent_not_directory",
                ));
            }
            Err(VfsError::NotFound) => {
                fs.mkdir(&cur)
                    .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
            }
            Err(err) => return Err(ExecFailure::from_err(map_vfs_error(err))),
        }
    }
    Ok(())
}

fn map_tar_err(err: TarError) -> ExecFailure {
    match err {
        TarError::InvalidPath => ExecFailure::with_detail(RBusError::Denied, "tar_invalid_path"),
        TarError::PathTooLong => ExecFailure::with_detail(RBusError::Invalid, "tar_path_too_long"),
        TarError::Truncated => ExecFailure::with_detail(RBusError::Invalid, "tar_truncated"),
        TarError::InvalidHeader => {
            ExecFailure::with_detail(RBusError::Invalid, "tar_invalid_header")
        }
        TarError::ChecksumMismatch => {
            ExecFailure::with_detail(RBusError::Invalid, "tar_checksum_mismatch")
        }
        TarError::TooManyEntries => {
            ExecFailure::with_detail(RBusError::TooLarge, "tar_too_many_entries")
        }
        TarError::Decompress(_) => {
            ExecFailure::with_detail(RBusError::Invalid, "tar_decompress_failed")
        }
    }
}
