// SPDX-License-Identifier: Apache-2.0
//! High-level `RusticFS` image operations (`format`, `fsck`, `inspect`, `populate`, `cat`, `snap-create`).

use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rustic_crypto::ed25519_public_from_seed;
use rustic_pkg::{Package, PkgFile};
use rustic_rusticfs::{BlockDevice, FileKind, FsStats, FsckReport, RusticFs, SnapshotInfo};

use crate::device::FileBlockDevice;
use crate::error::MkfsError;

const IO_CHUNK_BYTES: usize = 64 * 1024;

/// Host-to-guest file mapping passed to [`sign_package`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkgFileSpec {
    pub guest_path: String,
    pub host_path: std::path::PathBuf,
    pub executable: bool,
}

/// Summary returned by [`sign_package`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkgSignReport {
    pub name: String,
    pub version: String,
    pub file_count: usize,
    pub archive_bytes: usize,
    pub signer_pubkey: [u8; 32],
    pub payload_sha256: [u8; 32],
}

/// Summary returned by [`populate_image`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PopulateReport {
    pub dirs_created: u64,
    pub files_written: u64,
    pub bytes_written: u64,
    pub fsck: FsckReport,
}

#[derive(Default)]
struct PopulateCounts {
    dirs_created: u64,
    files_written: u64,
    bytes_written: u64,
}

fn current_tick() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_secs().max(1))
}

fn normalize_dest_path(dest: &str) -> Result<String, MkfsError> {
    if !dest.starts_with('/') {
        return Err(MkfsError::Usage(format!(
            "destination path must start with '/': {dest}"
        )));
    }
    let mut parts = Vec::new();
    for seg in dest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(MkfsError::Usage(format!(
                "destination path may not contain '..': {dest}"
            )));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        Ok(String::from("/"))
    } else {
        let mut out = String::new();
        for part in parts {
            out.push('/');
            out.push_str(part);
        }
        Ok(out)
    }
}

fn join_fs_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

/// Creates/truncates `image` to `size_mib` MiB and formats it with `RusticFS`.
pub fn format_image(image: &Path, size_mib: u64) -> Result<FsStats, MkfsError> {
    let dev = FileBlockDevice::create(image, size_mib)?;
    let total_blocks = dev.block_count();
    let mut fs = RusticFs::format(dev, total_blocks)?;
    fs.sync()?;
    Ok(fs.stats())
}

/// Mounts `image` read-only and executes full `RusticFS` `fsck` verification.
pub fn fsck_image(image: &Path) -> Result<FsckReport, MkfsError> {
    let dev = FileBlockDevice::open(image, false)?;
    let fs = RusticFs::mount(dev)?;
    Ok(fs.fsck()?)
}

/// Prints volume statistics, recursive directory tree, and snapshots for `image`.
pub fn inspect_image(image: &Path, out: &mut dyn Write) -> Result<(), MkfsError> {
    let dev = FileBlockDevice::open(image, false)?;
    let fs = RusticFs::mount(dev)?;
    let stats = fs.stats();
    writeln!(
        out,
        "RusticFS: block_size={} total_blocks={} used_blocks={} free_blocks={} generation={} snapshots={}",
        stats.block_size,
        stats.total_blocks,
        stats.used_blocks,
        stats.free_blocks,
        stats.generation,
        stats.snapshot_count
    )?;

    writeln!(out, "Entries:")?;
    print_tree(&fs, "/", out)?;

    let snapshots = fs.snapshot_list();
    writeln!(out, "Snapshots ({}):", snapshots.len())?;
    for snap in snapshots {
        writeln!(
            out,
            "  id={} name={} gen={} root_block={} created_tick={}",
            snap.id, snap.name, snap.generation, snap.root_tree_block, snap.created_tick
        )?;
    }
    Ok(())
}

fn print_tree<D: BlockDevice>(
    fs: &RusticFs<D>,
    dir_path: &str,
    out: &mut dyn Write,
) -> Result<(), MkfsError> {
    let mut entries = fs.readdir(dir_path)?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    for entry in entries {
        let full = join_fs_path(dir_path, &entry.name);
        let kind_ch = match entry.kind {
            FileKind::Directory => 'd',
            FileKind::File => 'f',
        };
        writeln!(
            out,
            "  {kind_ch} {:>10} ino={:<6} {full}",
            entry.size, entry.ino
        )?;
        if entry.kind == FileKind::Directory {
            print_tree(fs, &full, out)?;
        }
    }
    Ok(())
}

/// Recursively copies `src_dir` into `dest` inside `image` and verifies the result with `fsck`.
pub fn populate_image(
    image: &Path,
    src_dir: &Path,
    dest: &str,
) -> Result<PopulateReport, MkfsError> {
    let meta = fs::metadata(src_dir)?;
    if !meta.is_dir() {
        return Err(MkfsError::Usage(format!(
            "source path is not a directory: {}",
            src_dir.display()
        )));
    }
    let dest_norm = normalize_dest_path(dest)?;
    let tick = current_tick();

    let dev = FileBlockDevice::open(image, true)?;
    let mut fs = RusticFs::mount(dev)?;
    let mut counts = PopulateCounts {
        dirs_created: ensure_dir_chain(&mut fs, &dest_norm, tick)?,
        ..PopulateCounts::default()
    };

    copy_dir_recursive(&mut fs, src_dir, &dest_norm, tick, &mut counts)?;

    fs.sync()?;
    let fsck = fs.fsck()?;
    Ok(PopulateReport {
        dirs_created: counts.dirs_created,
        files_written: counts.files_written,
        bytes_written: counts.bytes_written,
        fsck,
    })
}

fn ensure_dir_chain<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    dest_norm: &str,
    tick: u64,
) -> Result<u64, MkfsError> {
    if dest_norm == "/" {
        return Ok(0);
    }
    let mut created = 0u64;
    let mut current = String::new();
    for seg in dest_norm[1..].split('/') {
        current.push('/');
        current.push_str(seg);
        match fs.stat(&current) {
            Ok(s) if s.kind == FileKind::Directory => {}
            Ok(_) => {
                return Err(MkfsError::Message(format!(
                    "destination component is not a directory: {current}"
                )));
            }
            Err(rustic_rusticfs::Error::NotFound) => {
                fs.mkdir(&current, tick)?;
                created += 1;
            }
            Err(err) => return Err(MkfsError::Fs(err)),
        }
    }
    Ok(created)
}

fn copy_dir_recursive<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    host_dir: &Path,
    fs_dir: &str,
    tick: u64,
    counts: &mut PopulateCounts,
) -> Result<(), MkfsError> {
    let mut entries: Vec<_> = fs::read_dir(host_dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name_os = entry.file_name();
        let name = name_os.to_str().ok_or_else(|| {
            MkfsError::Message(format!(
                "non-UTF-8 filename in source tree: {}",
                entry.path().display()
            ))
        })?;
        let target_path = join_fs_path(fs_dir, name);
        let file_type = entry.file_type()?;

        if file_type.is_symlink() {
            return Err(MkfsError::Message(format!(
                "symlinks are not supported during populate: {}",
                entry.path().display()
            )));
        }

        if file_type.is_dir() {
            match fs.stat(&target_path) {
                Ok(s) if s.kind == FileKind::Directory => {}
                Ok(_) => {
                    return Err(MkfsError::Message(format!(
                        "existing file conflicts with directory: {target_path}"
                    )));
                }
                Err(rustic_rusticfs::Error::NotFound) => {
                    fs.mkdir(&target_path, tick)?;
                    counts.dirs_created += 1;
                }
                Err(err) => return Err(MkfsError::Fs(err)),
            }
            copy_dir_recursive(fs, &entry.path(), &target_path, tick, counts)?;
        } else if file_type.is_file() {
            let contents = fs::read(entry.path())?;
            match fs.stat(&target_path) {
                Ok(s) if s.kind == FileKind::File => {
                    fs.truncate(&target_path, 0, tick)?;
                }
                Ok(_) => {
                    return Err(MkfsError::Message(format!(
                        "existing directory conflicts with file: {target_path}"
                    )));
                }
                Err(rustic_rusticfs::Error::NotFound) => {
                    fs.create_file(&target_path, tick)?;
                }
                Err(err) => return Err(MkfsError::Fs(err)),
            }
            if !contents.is_empty() {
                fs.write_at(&target_path, 0, &contents, tick)?;
            }
            counts.files_written += 1;
            counts.bytes_written += contents.len() as u64;
        }
    }
    Ok(())
}

/// Reads the regular file at `path` inside `image` and writes its exact contents to `out`.
pub fn cat_file(image: &Path, path: &str, out: &mut dyn Write) -> Result<u64, MkfsError> {
    let dev = FileBlockDevice::open(image, false)?;
    let fs = RusticFs::mount(dev)?;
    let stat = fs.stat(path)?;
    if stat.kind != FileKind::File {
        return Err(MkfsError::Fs(rustic_rusticfs::Error::IsDirectory));
    }

    let mut buf = vec![0u8; IO_CHUNK_BYTES];
    let mut offset = 0u64;
    while offset < stat.size {
        let read = fs.read_at(path, offset, &mut buf)?;
        if read == 0 {
            break;
        }
        out.write_all(&buf[..read])?;
        offset += read as u64;
    }
    Ok(offset)
}

/// Creates an O(1) CoW snapshot named `name` inside `image`.
pub fn create_snapshot(image: &Path, name: &str) -> Result<SnapshotInfo, MkfsError> {
    let dev = FileBlockDevice::open(image, true)?;
    let mut fs = RusticFs::mount(dev)?;
    let info = fs.snapshot_create(name, current_tick())?;
    fs.sync()?;
    Ok(info)
}

/// Parses a 64-character hexadecimal Ed25519 seed string into 32 raw bytes.
pub fn parse_seed_hex(seed_hex: &str) -> Result<[u8; 32], MkfsError> {
    let raw = seed_hex.trim().as_bytes();
    if raw.len() != 64 {
        return Err(MkfsError::Usage(String::from(
            "--seed-hex must be exactly 64 hexadecimal characters",
        )));
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(raw.as_chunks::<2>().0) {
        let hi = decode_hex_nibble(pair[0])?;
        let lo = decode_hex_nibble(pair[1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Result<u8, MkfsError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(MkfsError::Usage(String::from(
            "--seed-hex contains non-hexadecimal character",
        ))),
    }
}

/// Formats bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Derives the 32-byte Ed25519 public key from `seed_hex` and writes the raw bytes to `out_path`.
pub fn write_pubkey(seed_hex: &str, out_path: &Path) -> Result<[u8; 32], MkfsError> {
    let seed = parse_seed_hex(seed_hex)?;
    let pubkey = ed25519_public_from_seed(&seed);
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, pubkey)?;
    Ok(pubkey)
}

/// Builds and signs a canonical `RUSTPKG1` Ed25519 package archive and writes it to `out_path`.
pub fn sign_package(
    out_path: &Path,
    seed_hex: &str,
    name: &str,
    version: &str,
    file_specs: &[PkgFileSpec],
) -> Result<PkgSignReport, MkfsError> {
    let seed = parse_seed_hex(seed_hex)?;
    let mut pkg_files = Vec::with_capacity(file_specs.len());
    for spec in file_specs {
        let bytes = fs::read(&spec.host_path)?;
        pkg_files.push(PkgFile {
            path: spec.guest_path.clone(),
            executable: spec.executable,
            bytes,
        });
    }

    let pkg = Package::create_signed(&seed, name, version, pkg_files)
        .map_err(|err| MkfsError::Message(format!("package signing failed: {err}")))?;
    let archive = pkg.encode();
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, &archive)?;

    Ok(PkgSignReport {
        name: pkg.name,
        version: pkg.version,
        file_count: pkg.files.len(),
        archive_bytes: archive.len(),
        signer_pubkey: pkg.signer_pubkey,
        payload_sha256: pkg.payload_sha256,
    })
}
