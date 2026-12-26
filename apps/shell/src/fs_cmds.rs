// SPDX-License-Identifier: Apache-2.0
//! Shell VFS path resolution, filesystem commands, and Copy-on-Write snapshot commands.

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
use rustic_sdk::vfs::{
    DiffEntry, DiffKind, DirEntry, FileKind, FsStats, SnapshotInfo, Stat, VfsError, normalize_path,
};

/// Transferable VMO handles prepared for `supervisor::EXEC_VMO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecVmoBundle {
    pub elf_vmo: u64,
    pub elf_len: usize,
    pub arg_vmo: u64,
    pub arg_len: usize,
}

/// Abstract VFS backend consumed by shell commands (implemented by `VfsClient` on guest
/// and by in-memory mocks in host unit tests).
pub trait ShellVfs {
    fn available(&self) -> bool;
    fn read_to_vec(&mut self, path: &str) -> Result<Vec<u8>, VfsError>;
    fn write_all(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError>;
    fn stat(&mut self, path: &str) -> Result<Stat, VfsError>;
    fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError>;
    fn mkdir(&mut self, path: &str) -> Result<u64, VfsError>;
    fn unlink(&mut self, path: &str) -> Result<(), VfsError>;
    fn rmdir(&mut self, path: &str) -> Result<(), VfsError>;
    fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError>;
    fn sync_path(&mut self, path: &str) -> Result<(), VfsError>;
    fn statfs(&mut self, path: &str) -> Result<FsStats, VfsError>;
    fn snap_create(&mut self, path: &str, name: &str) -> Result<(u64, u64), VfsError>;
    fn snap_list(&mut self, path: &str) -> Result<Vec<SnapshotInfo>, VfsError>;
    fn snap_rollback(&mut self, path: &str, name: &str) -> Result<(), VfsError>;
    fn snap_delete(&mut self, path: &str, name: &str) -> Result<(), VfsError>;
    fn snap_diff(
        &mut self,
        path: &str,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<DiffEntry>, VfsError>;
    fn prepare_exec_vmos(
        &mut self,
        elf_path: &str,
        arg: Option<&[u8]>,
    ) -> Result<ExecVmoBundle, VfsError>;
    fn lstat(&mut self, path: &str) -> Result<Stat, VfsError> {
        self.stat(path)
    }
    fn symlink(&mut self, _link_path: &str, _target: &str) -> Result<u64, VfsError> {
        Err(VfsError::Unsupported)
    }
    fn readlink(&mut self, _path: &str) -> Result<String, VfsError> {
        Err(VfsError::Unsupported)
    }
    fn hardlink(&mut self, _existing_path: &str, _new_path: &str) -> Result<(u64, u32), VfsError> {
        Err(VfsError::Unsupported)
    }
    fn trim(&mut self, _path: &str) -> Result<u64, VfsError> {
        Err(VfsError::Unsupported)
    }
}

/// Resolves an absolute or relative path against `cwd` and normalizes `.`, `..`, and `//`.
pub fn resolve_path(cwd: &str, raw: &str) -> Result<String, VfsError> {
    if raw.is_empty() {
        return Err(VfsError::InvalidPath);
    }
    if raw.starts_with('/') {
        normalize_path(raw)
    } else if cwd == "/" {
        normalize_path(&format!("/{raw}"))
    } else {
        normalize_path(&format!("{cwd}/{raw}"))
    }
}

fn require_vfs(vfs: &impl ShellVfs) -> Result<(), String> {
    if vfs.available() {
        Ok(())
    } else {
        Err(String::from("error: filesystem unavailable"))
    }
}

pub fn cmd_pwd(cwd: &str, args: &[String], out: &mut Vec<u8>) -> Result<(), String> {
    if !args.is_empty() {
        return Err(String::from("usage: pwd"));
    }
    out.extend_from_slice(cwd.as_bytes());
    out.push(b'\n');
    Ok(())
}

pub fn cmd_cd(
    cwd: &mut String,
    args: &[String],
    vfs: &mut impl ShellVfs,
    allow_mutate: bool,
) -> Result<(), String> {
    if args.len() > 1 {
        return Err(String::from("usage: cd [path]"));
    }
    require_vfs(vfs)?;
    let target = if let Some(raw) = args.first() {
        resolve_path(cwd, raw).map_err(|e| format!("cd: {raw}: {e}"))?
    } else {
        String::from("/")
    };
    let stat = vfs
        .stat(&target)
        .map_err(|e| format!("cd: {target}: {e}"))?;
    if stat.kind != FileKind::Directory {
        return Err(format!("cd: {target}: not a directory"));
    }
    if allow_mutate {
        *cwd = target;
    }
    Ok(())
}

pub fn cmd_ls(
    cwd: &str,
    args: &[String],
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.len() > 1 {
        return Err(String::from("usage: ls [path]"));
    }
    require_vfs(vfs)?;
    let target = match args.first() {
        Some(raw) => resolve_path(cwd, raw).map_err(|e| format!("ls: {raw}: {e}"))?,
        None => String::from(cwd),
    };
    let mut text = String::new();
    match vfs.readdir(&target) {
        Ok(mut entries) => {
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            for entry in entries {
                match entry.kind {
                    FileKind::Directory => {
                        let name = format!("{}/", entry.name);
                        let _ = writeln!(text, "{name:<24} <dir>");
                    }
                    FileKind::File => {
                        let _ = writeln!(text, "{:<24} {}", entry.name, entry.size);
                    }
                    FileKind::Symlink => {
                        let name = format!("{}@", entry.name);
                        let _ = writeln!(text, "{name:<24} <symlink>");
                    }
                }
            }
        }
        Err(VfsError::NotDirectory) => {
            let stat = vfs
                .stat(&target)
                .map_err(|e| format!("ls: {target}: {e}"))?;
            let _ = writeln!(text, "{target:<24} {}", stat.size);
        }
        Err(err) => return Err(format!("ls: {target}: {err}")),
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

pub fn cmd_cat(
    cwd: &str,
    args: &[String],
    stdin: &[u8],
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.is_empty() {
        out.extend_from_slice(stdin);
        return Ok(());
    }
    require_vfs(vfs)?;
    for raw in args {
        let target = resolve_path(cwd, raw).map_err(|e| format!("cat: {raw}: {e}"))?;
        let data = vfs
            .read_to_vec(&target)
            .map_err(|e| format!("cat: {target}: {e}"))?;
        out.extend_from_slice(&data);
    }
    Ok(())
}

pub fn cmd_mkdir(cwd: &str, args: &[String], vfs: &mut impl ShellVfs) -> Result<(), String> {
    if args.len() != 1 {
        return Err(String::from("usage: mkdir <path>"));
    }
    require_vfs(vfs)?;
    let target = resolve_path(cwd, &args[0]).map_err(|e| format!("mkdir: {}: {e}", args[0]))?;
    vfs.mkdir(&target)
        .map_err(|e| format!("mkdir: {target}: {e}"))?;
    Ok(())
}

pub fn cmd_rm(cwd: &str, args: &[String], vfs: &mut impl ShellVfs) -> Result<(), String> {
    if args.len() != 1 {
        return Err(String::from("usage: rm <path>"));
    }
    require_vfs(vfs)?;
    let target = resolve_path(cwd, &args[0]).map_err(|e| format!("rm: {}: {e}", args[0]))?;
    vfs.unlink(&target)
        .map_err(|e| format!("rm: {target}: {e}"))?;
    Ok(())
}

pub fn cmd_rmdir(cwd: &str, args: &[String], vfs: &mut impl ShellVfs) -> Result<(), String> {
    if args.len() != 1 {
        return Err(String::from("usage: rmdir <path>"));
    }
    require_vfs(vfs)?;
    let target = resolve_path(cwd, &args[0]).map_err(|e| format!("rmdir: {}: {e}", args[0]))?;
    vfs.rmdir(&target)
        .map_err(|e| format!("rmdir: {target}: {e}"))?;
    Ok(())
}

pub fn cmd_mv(cwd: &str, args: &[String], vfs: &mut impl ShellVfs) -> Result<(), String> {
    if args.len() != 2 {
        return Err(String::from("usage: mv <old> <new>"));
    }
    require_vfs(vfs)?;
    let old_path = resolve_path(cwd, &args[0]).map_err(|e| format!("mv: {}: {e}", args[0]))?;
    let new_path = resolve_path(cwd, &args[1]).map_err(|e| format!("mv: {}: {e}", args[1]))?;
    vfs.rename(&old_path, &new_path)
        .map_err(|e| format!("mv: {old_path} -> {new_path}: {e}"))?;
    Ok(())
}

pub fn cmd_stat(
    cwd: &str,
    args: &[String],
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.len() != 1 {
        return Err(String::from("usage: stat <path>"));
    }
    require_vfs(vfs)?;
    let target = resolve_path(cwd, &args[0]).map_err(|e| format!("stat: {}: {e}", args[0]))?;
    let st = vfs
        .stat(&target)
        .map_err(|e| format!("stat: {target}: {e}"))?;
    let kind = match st.kind {
        FileKind::File => "file",
        FileKind::Directory => "dir",
        FileKind::Symlink => "symlink",
    };
    let mut text = String::new();
    let _ = writeln!(text, "path: {target}");
    let _ = writeln!(
        text,
        "ino={} kind={kind} size={} blocks={} links={} generation={}",
        st.ino, st.size, st.blocks, st.links, st.generation
    );
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

pub fn cmd_df(
    cwd: &str,
    args: &[String],
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.len() > 1 {
        return Err(String::from("usage: df [path]"));
    }
    require_vfs(vfs)?;
    let target = match args.first() {
        Some(raw) => resolve_path(cwd, raw).map_err(|e| format!("df: {raw}: {e}"))?,
        None => String::from("/"),
    };
    let stats = vfs
        .statfs(&target)
        .map_err(|e| format!("df: {target}: {e}"))?;
    let mut text = String::new();
    let _ = writeln!(
        text,
        "mount={target} block_size={} total_blocks={} used_blocks={} free_blocks={} snapshots={} generation={}",
        stats.block_size,
        stats.total_blocks,
        stats.used_blocks,
        stats.free_blocks,
        stats.snapshot_count,
        stats.generation
    );
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

pub fn cmd_sync(
    cwd: &str,
    args: &[String],
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.len() > 1 {
        return Err(String::from("usage: sync [path]"));
    }
    require_vfs(vfs)?;
    let target = match args.first() {
        Some(raw) => resolve_path(cwd, raw).map_err(|e| format!("sync: {raw}: {e}"))?,
        None => String::from("/"),
    };
    vfs.sync_path(&target)
        .map_err(|e| format!("sync: {target}: {e}"))?;
    let text = format!("synced {target}\n");
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

pub fn cmd_snap(args: &[String], vfs: &mut impl ShellVfs, out: &mut Vec<u8>) -> Result<(), String> {
    require_vfs(vfs)?;
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: snap <create|list|rollback|delete|diff> ...",
        ));
    };
    let rest = &args[1..];
    let mut text = String::new();
    match sub {
        "create" => {
            if rest.len() != 1 {
                return Err(String::from("usage: snap create <name>"));
            }
            let (id, generation) = vfs
                .snap_create("/", &rest[0])
                .map_err(|e| format!("snap create: {e}"))?;
            let _ = writeln!(
                text,
                "snapshot '{}' created (id={id} generation={generation})",
                rest[0]
            );
        }
        "list" => {
            if !rest.is_empty() {
                return Err(String::from("usage: snap list"));
            }
            let snaps = vfs.snap_list("/").map_err(|e| format!("snap list: {e}"))?;
            if snaps.is_empty() {
                let _ = writeln!(text, "(no snapshots)");
            } else {
                let _ = writeln!(text, "ID   GEN   NAME");
                for snap in snaps {
                    let _ = writeln!(text, "{:<4} {:<5} {}", snap.id, snap.generation, snap.name);
                }
            }
        }
        "rollback" => {
            if rest.len() != 1 {
                return Err(String::from("usage: snap rollback <name>"));
            }
            vfs.snap_rollback("/", &rest[0])
                .map_err(|e| format!("snap rollback: {e}"))?;
            let _ = writeln!(text, "rolled back to snapshot '{}'", rest[0]);
        }
        "delete" => {
            if rest.len() != 1 {
                return Err(String::from("usage: snap delete <name>"));
            }
            vfs.snap_delete("/", &rest[0])
                .map_err(|e| format!("snap delete: {e}"))?;
            let _ = writeln!(text, "deleted snapshot '{}'", rest[0]);
        }
        "diff" => {
            if rest.len() > 2 {
                return Err(String::from("usage: snap diff [from] [to]"));
            }
            let from = rest.first().map(String::as_str);
            let to = rest.get(1).map(String::as_str);
            let entries = vfs
                .snap_diff("/", from, to)
                .map_err(|e| format!("snap diff: {e}"))?;
            if entries.is_empty() {
                let _ = writeln!(text, "(no differences)");
            } else {
                for entry in entries {
                    let tag = match entry.kind {
                        DiffKind::Added => 'A',
                        DiffKind::Removed => 'D',
                        DiffKind::Modified => 'M',
                    };
                    let kind = match entry.file_kind {
                        FileKind::File => "file",
                        FileKind::Directory => "dir",
                        FileKind::Symlink => "link",
                    };
                    let _ = writeln!(text, "{tag} {kind:<4} {}", entry.path);
                }
            }
        }
        _ => {
            return Err(format!(
                "snap: unknown subcommand '{sub}' (use create|list|rollback|delete|diff)"
            ));
        }
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

pub fn cmd_ln(
    cwd: &str,
    args: &[String],
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let usage = "usage: ln [-s] <target> <link>";
    require_vfs(vfs)?;
    if args.len() == 3 && args[0] == "-s" {
        let target = args[1].as_str();
        let link = resolve_path(cwd, &args[2]).map_err(|e| format!("ln: {}: {e}", args[2]))?;
        vfs.symlink(&link, target)
            .map_err(|e| format!("ln: {link} -> {target}: {e}"))?;
        let line = format!("symlink {link} -> {target}\n");
        out.extend_from_slice(line.as_bytes());
        return Ok(());
    }
    if args.len() == 2 && !args[0].starts_with('-') {
        let existing = resolve_path(cwd, &args[0]).map_err(|e| format!("ln: {}: {e}", args[0]))?;
        let link = resolve_path(cwd, &args[1]).map_err(|e| format!("ln: {}: {e}", args[1]))?;
        let (ino, links) = vfs
            .hardlink(&existing, &link)
            .map_err(|e| format!("ln: {existing} -> {link}: {e}"))?;
        let line = format!("hardlink {link} -> {existing} (ino={ino} links={links})\n");
        out.extend_from_slice(line.as_bytes());
        return Ok(());
    }
    Err(String::from(usage))
}

pub fn cmd_readlink(
    cwd: &str,
    args: &[String],
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.len() != 1 {
        return Err(String::from("usage: readlink <path>"));
    }
    require_vfs(vfs)?;
    let target = resolve_path(cwd, &args[0]).map_err(|e| format!("readlink: {}: {e}", args[0]))?;
    let dest = vfs
        .readlink(&target)
        .map_err(|e| format!("readlink: {target}: {e}"))?;
    let line = format!("{dest}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

pub fn cmd_fstrim(
    cwd: &str,
    args: &[String],
    vfs: &mut impl ShellVfs,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if args.len() > 1 {
        return Err(String::from("usage: fstrim [path]"));
    }
    require_vfs(vfs)?;
    let target = match args.first() {
        Some(raw) => resolve_path(cwd, raw).map_err(|e| format!("fstrim: {raw}: {e}"))?,
        None => String::from("/"),
    };
    let trimmed = vfs
        .trim(&target)
        .map_err(|e| format!("fstrim: {target}: {e}"))?;
    let line = format!("trimmed_blocks={trimmed}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::vec;

    struct LinkTrimMock {
        symlinks: BTreeMap<String, String>,
        hardlinks: Vec<(String, String)>,
        trimmed_blocks: u64,
    }

    impl LinkTrimMock {
        fn new(trimmed_blocks: u64) -> Self {
            Self {
                symlinks: BTreeMap::new(),
                hardlinks: Vec::new(),
                trimmed_blocks,
            }
        }
    }

    impl ShellVfs for LinkTrimMock {
        fn available(&self) -> bool {
            true
        }
        fn read_to_vec(&mut self, _path: &str) -> Result<Vec<u8>, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn write_all(&mut self, _path: &str, _data: &[u8], _append: bool) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn stat(&mut self, _path: &str) -> Result<Stat, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn readdir(&mut self, _path: &str) -> Result<Vec<DirEntry>, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn mkdir(&mut self, _path: &str) -> Result<u64, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn unlink(&mut self, _path: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn rmdir(&mut self, _path: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn rename(&mut self, _old: &str, _new: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn sync_path(&mut self, _path: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn statfs(&mut self, _path: &str) -> Result<FsStats, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_create(&mut self, _path: &str, _name: &str) -> Result<(u64, u64), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_list(&mut self, _path: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_rollback(&mut self, _path: &str, _name: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_delete(&mut self, _path: &str, _name: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_diff(
            &mut self,
            _path: &str,
            _from: Option<&str>,
            _to: Option<&str>,
        ) -> Result<Vec<DiffEntry>, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn prepare_exec_vmos(
            &mut self,
            _elf_path: &str,
            _arg: Option<&[u8]>,
        ) -> Result<ExecVmoBundle, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn symlink(&mut self, link_path: &str, target: &str) -> Result<u64, VfsError> {
            self.symlinks
                .insert(String::from(link_path), String::from(target));
            Ok(42)
        }
        fn readlink(&mut self, path: &str) -> Result<String, VfsError> {
            self.symlinks.get(path).cloned().ok_or(VfsError::InvalidArg)
        }
        fn hardlink(&mut self, existing: &str, new_path: &str) -> Result<(u64, u32), VfsError> {
            self.hardlinks
                .push((String::from(existing), String::from(new_path)));
            Ok((7, 2))
        }
        fn trim(&mut self, _path: &str) -> Result<u64, VfsError> {
            Ok(self.trimmed_blocks)
        }
    }

    #[test]
    fn ln_readlink_and_fstrim_commands_format_output_cleanly() {
        let mut vfs = LinkTrimMock::new(1234);
        let mut out = Vec::new();

        // Hardlink
        let args = vec![String::from("a.txt"), String::from("b.txt")];
        cmd_ln("/work", &args, &mut vfs, &mut out).unwrap();
        assert_eq!(
            vfs.hardlinks,
            vec![(String::from("/work/a.txt"), String::from("/work/b.txt"))]
        );
        assert!(String::from_utf8_lossy(&out).contains("hardlink /work/b.txt -> /work/a.txt"));

        // Symlink preserves relative target string verbatim
        out.clear();
        let sym_args = vec![
            String::from("-s"),
            String::from("../etc/cfg"),
            String::from("cfg.link"),
        ];
        cmd_ln("/work", &sym_args, &mut vfs, &mut out).unwrap();
        assert_eq!(
            vfs.symlinks.get("/work/cfg.link").map(String::as_str),
            Some("../etc/cfg")
        );

        // readlink
        out.clear();
        cmd_readlink("/work", &[String::from("cfg.link")], &mut vfs, &mut out).unwrap();
        assert_eq!(out, b"../etc/cfg\n");

        // fstrim
        out.clear();
        cmd_fstrim("/", &[], &mut vfs, &mut out).unwrap();
        assert_eq!(out, b"trimmed_blocks=1234\n");
    }
}
