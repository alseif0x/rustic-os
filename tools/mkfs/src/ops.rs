// SPDX-License-Identifier: Apache-2.0
//! High-level `RusticFS` image operations (`format`, `fsck`, `inspect`, `populate`, `cat`, `snap-create`).

use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rustic_crypto::{ed25519_public_from_seed, sha256};
use rustic_pkg::{Package, PkgFile, RepoEntry, RepoIndex};
use rustic_rusticfs::{
    BLOCK_SIZE, BlockDevice, BranchId, BranchInfo, BranchState, BranchUsage, EncryptedBlockDevice,
    FileKind, FsStats, FsckReport, RusticFs, SnapshotInfo, TreePath, TreeRef,
};

use crate::device::FileBlockDevice;
use crate::error::MkfsError;

const IO_CHUNK_BYTES: usize = 64 * 1024;

/// Block device adapter supporting either plain or ChaCha20-Poly1305 encrypted `RusticFS` images.
enum VolumeDevice {
    Plain(FileBlockDevice),
    Encrypted(EncryptedBlockDevice<FileBlockDevice>),
}

impl BlockDevice for VolumeDevice {
    fn block_count(&self) -> u64 {
        match self {
            Self::Plain(d) => d.block_count(),
            Self::Encrypted(d) => d.block_count(),
        }
    }

    fn read_block(
        &self,
        block: u64,
        out: &mut [u8; BLOCK_SIZE],
    ) -> Result<(), rustic_rusticfs::Error> {
        match self {
            Self::Plain(d) => d.read_block(block, out),
            Self::Encrypted(d) => d.read_block(block, out),
        }
    }

    fn write_block(
        &mut self,
        block: u64,
        data: &[u8; BLOCK_SIZE],
    ) -> Result<(), rustic_rusticfs::Error> {
        match self {
            Self::Plain(d) => d.write_block(block, data),
            Self::Encrypted(d) => d.write_block(block, data),
        }
    }

    fn flush(&mut self) -> Result<(), rustic_rusticfs::Error> {
        match self {
            Self::Plain(d) => d.flush(),
            Self::Encrypted(d) => d.flush(),
        }
    }
}

fn open_volume(
    image: &Path,
    writable: bool,
    encrypt_key_hex: Option<&str>,
) -> Result<VolumeDevice, MkfsError> {
    let dev = FileBlockDevice::open(image, writable)?;
    match encrypt_key_hex {
        Some(hex) => {
            let key = parse_hex_32("--encrypt-key-hex", hex)?;
            Ok(VolumeDevice::Encrypted(EncryptedBlockDevice::open(
                dev, &key,
            )?))
        }
        None => {
            let mut blk0 = [0u8; BLOCK_SIZE];
            if dev.block_count() > 0
                && dev.read_block(0, &mut blk0).is_ok()
                && EncryptedBlockDevice::<FileBlockDevice>::is_encrypted_header(&blk0)
            {
                return Err(MkfsError::Usage(String::from(
                    "image is encrypted (RFSENC01); supply --encrypt-key-hex <64hex>",
                )));
            }
            Ok(VolumeDevice::Plain(dev))
        }
    }
}

fn derive_default_salt(image: &Path, size_mib: u64) -> [u8; 32] {
    if let Ok(mut file) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        let mut salt = [0u8; 32];
        if file.read_exact(&mut salt).is_ok() {
            return salt;
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1u128, |d| d.as_nanos());
    let mut seed_input = Vec::new();
    seed_input.extend_from_slice(b"rusticfs-enc-salt:");
    seed_input.extend_from_slice(&nanos.to_le_bytes());
    seed_input.extend_from_slice(&size_mib.to_le_bytes());
    seed_input.extend_from_slice(image.to_string_lossy().as_bytes());
    sha256(&seed_input)
}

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

/// Creates/truncates `image` to `size_mib` MiB and formats it with `RusticFS`
/// (optionally wrapped in a ChaCha20-Poly1305 authenticated encrypted volume).
pub fn format_image(
    image: &Path,
    size_mib: u64,
    encrypt_key_hex: Option<&str>,
    encrypt_salt_hex: Option<&str>,
) -> Result<FsStats, MkfsError> {
    let raw = FileBlockDevice::create(image, size_mib)?;
    let dev = match encrypt_key_hex {
        Some(hex) => {
            let key = parse_hex_32("--encrypt-key-hex", hex)?;
            let salt = match encrypt_salt_hex {
                Some(salt_hex) => parse_hex_32("--encrypt-salt-hex", salt_hex)?,
                None => derive_default_salt(image, size_mib),
            };
            VolumeDevice::Encrypted(EncryptedBlockDevice::format(raw, &key, salt)?)
        }
        None => VolumeDevice::Plain(raw),
    };
    let total_blocks = dev.block_count();
    let mut fs = RusticFs::format(dev, total_blocks)?;
    fs.sync()?;
    Ok(fs.stats())
}

/// Mounts `image` read-only and executes full `RusticFS` `fsck` verification.
pub fn fsck_image(image: &Path, encrypt_key_hex: Option<&str>) -> Result<FsckReport, MkfsError> {
    let dev = open_volume(image, false, encrypt_key_hex)?;
    let fs = RusticFs::mount(dev)?;
    Ok(fs.fsck()?)
}

/// Prints volume statistics, recursive directory tree, and snapshots for `image`.
pub fn inspect_image(
    image: &Path,
    encrypt_key_hex: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), MkfsError> {
    let dev = open_volume(image, false, encrypt_key_hex)?;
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
            FileKind::Symlink => 'l',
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
    encrypt_key_hex: Option<&str>,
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

    let dev = open_volume(image, true, encrypt_key_hex)?;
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

/// Lists all writable/sealed/merged branches recorded in `image` (id, state, scope, inode,
/// generation, and CoW block usage) and prints a summary to `out`.
pub fn list_branches(
    image: &Path,
    encrypt_key_hex: Option<&str>,
    out: &mut dyn Write,
) -> Result<Vec<(BranchInfo, BranchUsage)>, MkfsError> {
    let dev = open_volume(image, false, encrypt_key_hex)?;
    let fs = RusticFs::mount(dev)?;
    let ids = fs.branch_ids();
    writeln!(out, "Branches ({}):", ids.len())?;
    let mut rows = Vec::with_capacity(ids.len());
    for id in ids {
        let info = fs.branch_info(id)?;
        let usage = fs.branch_usage(id)?;
        let scope_ino = fs
            .stat(TreePath::new(TreeRef::Branch(id), &info.scope))
            .map_or(0, |s| s.ino);
        let state_str = match info.state {
            BranchState::Open => "open",
            BranchState::Sealed => "sealed",
            BranchState::Merged => "merged",
        };
        writeln!(
            out,
            "  id={} state={} scope={} scope_ino={} gen={} started_tick={} own_blocks={} reclaimable_blocks={}",
            info.id,
            state_str,
            info.scope,
            scope_ino,
            info.generation,
            info.started_tick,
            usage.own_blocks,
            usage.reclaimable_blocks
        )?;
        rows.push((info, usage));
    }
    Ok(rows)
}

/// Reads the regular file at `path` inside `image` and writes its exact contents to `out`.
pub fn cat_file(
    image: &Path,
    path: &str,
    encrypt_key_hex: Option<&str>,
    out: &mut dyn Write,
) -> Result<u64, MkfsError> {
    cat_file_in_branch(image, path, None, encrypt_key_hex, out)
}

/// Reads the regular file at `path` from either the live tree (`branch == None`) or branch
/// `id` (`branch == Some(id)`, strictly scoped to that branch) and writes its bytes to `out`.
pub fn cat_file_in_branch(
    image: &Path,
    path: &str,
    branch: Option<BranchId>,
    encrypt_key_hex: Option<&str>,
    out: &mut dyn Write,
) -> Result<u64, MkfsError> {
    let dev = open_volume(image, false, encrypt_key_hex)?;
    let fs = RusticFs::mount(dev)?;
    let tree = match branch {
        Some(id) => TreeRef::Branch(id),
        None => TreeRef::Live,
    };
    let target = TreePath::new(tree, path);
    let stat = fs.stat(target)?;
    if stat.kind != FileKind::File {
        return Err(MkfsError::Fs(rustic_rusticfs::Error::IsDirectory));
    }

    let mut buf = vec![0u8; IO_CHUNK_BYTES];
    let mut offset = 0u64;
    while offset < stat.size {
        let read = fs.read_at(target, offset, &mut buf)?;
        if read == 0 {
            break;
        }
        out.write_all(&buf[..read])?;
        offset += read as u64;
    }
    Ok(offset)
}

/// Creates an O(1) CoW snapshot named `name` inside `image`.
pub fn create_snapshot(
    image: &Path,
    name: &str,
    encrypt_key_hex: Option<&str>,
) -> Result<SnapshotInfo, MkfsError> {
    let dev = open_volume(image, true, encrypt_key_hex)?;
    let mut fs = RusticFs::mount(dev)?;
    let info = fs.snapshot_create(name, current_tick())?;
    fs.sync()?;
    Ok(info)
}

/// Parses a 64-character hexadecimal string into 32 raw bytes.
pub fn parse_hex_32(flag: &str, hex: &str) -> Result<[u8; 32], MkfsError> {
    let raw = hex.trim().as_bytes();
    if raw.len() != 64 {
        return Err(MkfsError::Usage(format!(
            "{flag} must be exactly 64 hexadecimal characters"
        )));
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(raw.as_chunks::<2>().0) {
        let hi = decode_hex_nibble(flag, pair[0])?;
        let lo = decode_hex_nibble(flag, pair[1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

/// Parses a 64-character hexadecimal Ed25519 seed string into 32 raw bytes.
pub fn parse_seed_hex(seed_hex: &str) -> Result<[u8; 32], MkfsError> {
    parse_hex_32("--seed-hex", seed_hex)
}

fn decode_hex_nibble(flag: &str, b: u8) -> Result<u8, MkfsError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(MkfsError::Usage(format!(
            "{flag} contains non-hexadecimal character"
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

/// Summary returned by [`generate_pkg_keypair`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PkgKeygenReport {
    pub pubkey: [u8; 32],
}

fn read_os_csprng_32() -> Result<[u8; 32], MkfsError> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut file = fs::File::open("/dev/urandom")?;
        let mut seed = [0u8; 32];
        file.read_exact(&mut seed)?;
        if seed.iter().all(|&b| b == 0) {
            return Err(MkfsError::Message(String::from(
                "OS CSPRNG returned all-zero Ed25519 seed",
            )));
        }
        Ok(seed)
    }
    #[cfg(not(unix))]
    {
        Err(MkfsError::Message(String::from(
            "OS CSPRNG pkg-keygen requires a Unix /dev/urandom source",
        )))
    }
}

fn write_private_seed_file(path: &Path, seed_hex: &str) -> Result<(), MkfsError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let content = format!("{seed_hex}\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content.as_bytes())?;
    }
    Ok(())
}

/// Generates a fresh 32-byte OS-CSPRNG Ed25519 package-signing keypair, writing the
/// 64-hex private seed to `seed_out` (mode `0600` on Unix) and the raw 32-byte public
/// key to `pubkey_out`.
pub fn generate_pkg_keypair(
    seed_out: &Path,
    pubkey_out: &Path,
) -> Result<PkgKeygenReport, MkfsError> {
    if seed_out == pubkey_out {
        return Err(MkfsError::Usage(String::from(
            "pkg-keygen --seed-out and --pubkey-out must be distinct paths",
        )));
    }
    let seed = read_os_csprng_32()?;
    let pubkey = ed25519_public_from_seed(&seed);
    let seed_hex = encode_hex(&seed);
    write_private_seed_file(seed_out, &seed_hex)?;
    if let Some(parent) = pubkey_out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(pubkey_out, pubkey)?;
    Ok(PkgKeygenReport { pubkey })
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

/// Entry specification passed to `rustic-mkfs repo-sign`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoEntrySpec {
    pub name: String,
    pub version: String,
    pub url_path: String,
    pub host_rpkg: std::path::PathBuf,
}

/// Summary returned by [`sign_repo_index`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoSignReport {
    pub channel: String,
    pub entry_count: usize,
    pub index_bytes: usize,
    pub signer_pubkey: [u8; 32],
}

/// Summary returned by [`verify_package`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkgVerifyReport {
    pub name: String,
    pub version: String,
    pub file_count: usize,
    pub payload_sha256: [u8; 32],
}

/// Builds and signs a canonical `RUSTREPO1` Ed25519 repository index and writes it to `out_path`.
pub fn sign_repo_index(
    out_path: &Path,
    seed_hex: &str,
    channel: &str,
    specs: &[RepoEntrySpec],
) -> Result<RepoSignReport, MkfsError> {
    let seed = parse_seed_hex(seed_hex)?;
    let mut entries = Vec::with_capacity(specs.len());
    for spec in specs {
        let bytes = fs::read(&spec.host_rpkg)?;
        let digest = sha256(&bytes);
        entries.push(RepoEntry {
            name: spec.name.clone(),
            version: spec.version.clone(),
            path: spec.url_path.clone(),
            sha256: digest,
            size_bytes: bytes.len() as u64,
        });
    }
    let idx = RepoIndex::create_signed(&seed, channel, entries)
        .map_err(|err| MkfsError::Message(format!("repo signing failed: {err}")))?;
    let encoded = idx.encode();
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, &encoded)?;
    Ok(RepoSignReport {
        channel: idx.channel,
        entry_count: idx.entries.len(),
        index_bytes: encoded.len(),
        signer_pubkey: idx.signer_pubkey,
    })
}

/// Verifies a signed `RUSTPKG1` archive against a trusted 32-byte Ed25519 public key file.
pub fn verify_package(pkg_path: &Path, pubkey_path: &Path) -> Result<PkgVerifyReport, MkfsError> {
    let pk_bytes = fs::read(pubkey_path)?;
    if pk_bytes.is_empty() || !pk_bytes.len().is_multiple_of(32) {
        return Err(MkfsError::Message(String::from(
            "trusted pubkey file must be a positive multiple of 32 bytes",
        )));
    }
    let trusted: Vec<[u8; 32]> = pk_bytes.as_chunks::<32>().0.to_vec();
    let pkg_bytes = fs::read(pkg_path)?;
    let pkg = Package::decode_and_verify(&pkg_bytes, &trusted)
        .map_err(|err| MkfsError::Message(format!("package verification failed: {err}")))?;
    Ok(PkgVerifyReport {
        name: pkg.name,
        version: pkg.version,
        file_count: pkg.files.len(),
        payload_sha256: pkg.payload_sha256,
    })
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

/// Summary returned by [`install_gpt_disk`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallDiskReport {
    pub total_bytes: u64,
    pub entries_crc32: u32,
}

/// Installs a complete UEFI GPT RusticOS disk image (`Protective MBR + Primary/Backup GPT +
/// Partition 1 FAT32 ESP + Partition 2 RusticFS Root`) using pure Rust `rustic_rusticfs::gpt`.
pub fn install_gpt_disk(
    out_path: &Path,
    esp_path: &Path,
    rootfs_path: &Path,
) -> Result<InstallDiskReport, MkfsError> {
    use rustic_rusticfs::gpt::{
        DEFAULT_DISK_GUID, DEFAULT_ESP_PART_GUID, DEFAULT_ROOT_PART_GUID, EFI_SYSTEM_TYPE_GUID,
        GPT_ARRAY_SECTORS, GptPartitionSpec, RUSTICFS_TYPE_GUID, SECTOR_BYTES, build_gpt_metadata,
        verify_gpt_sectors,
    };
    use std::io::{Seek, SeekFrom, Write};

    let esp_bytes = fs::read(esp_path)?;
    let rootfs_bytes = fs::read(rootfs_path)?;
    if esp_bytes.is_empty() || !esp_bytes.len().is_multiple_of(SECTOR_BYTES) {
        return Err(MkfsError::Message(String::from(
            "ESP image size must be a positive multiple of 512 bytes",
        )));
    }
    if rootfs_bytes.is_empty() || !rootfs_bytes.len().is_multiple_of(SECTOR_BYTES) {
        return Err(MkfsError::Message(String::from(
            "Rootfs image size must be a positive multiple of 512 bytes",
        )));
    }

    let esp_start = 2048u64;
    let esp_sectors = (esp_bytes.len() / SECTOR_BYTES) as u64;
    let esp_end = esp_start + esp_sectors - 1;
    let root_start = esp_end + 1;
    let root_sectors = (rootfs_bytes.len() / SECTOR_BYTES) as u64;
    let root_end = root_start + root_sectors - 1;
    let total_sectors = root_end + 1 + GPT_ARRAY_SECTORS + 1 + 2015;

    let parts = [
        GptPartitionSpec {
            type_guid: EFI_SYSTEM_TYPE_GUID,
            unique_guid: DEFAULT_ESP_PART_GUID,
            first_lba: esp_start,
            last_lba: esp_end,
            name: "RusticOS EFI",
        },
        GptPartitionSpec {
            type_guid: RUSTICFS_TYPE_GUID,
            unique_guid: DEFAULT_ROOT_PART_GUID,
            first_lba: root_start,
            last_lba: root_end,
            name: "RusticOS Root",
        },
    ];
    let meta = build_gpt_metadata(total_sectors, DEFAULT_DISK_GUID, &parts)
        .map_err(|err| MkfsError::Message(format!("GPT build failed: {err:?}")))?;
    verify_gpt_sectors(
        &meta.protective_mbr,
        &meta.primary_header,
        &meta.backup_header,
        &meta.entries,
        total_sectors,
    )
    .map_err(|err| MkfsError::Message(format!("GPT self-verify failed: {err:?}")))?;

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let total_bytes = total_sectors * (SECTOR_BYTES as u64);
    let mut file = fs::File::create(out_path)?;
    file.set_len(total_bytes)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&meta.protective_mbr)?;
    file.seek(SeekFrom::Start(SECTOR_BYTES as u64))?;
    file.write_all(&meta.primary_header)?;
    file.seek(SeekFrom::Start(2 * SECTOR_BYTES as u64))?;
    file.write_all(&meta.entries)?;
    file.seek(SeekFrom::Start(esp_start * SECTOR_BYTES as u64))?;
    file.write_all(&esp_bytes)?;
    file.seek(SeekFrom::Start(root_start * SECTOR_BYTES as u64))?;
    file.write_all(&rootfs_bytes)?;
    file.seek(SeekFrom::Start(
        meta.backup_entries_lba * SECTOR_BYTES as u64,
    ))?;
    file.write_all(&meta.entries)?;
    file.seek(SeekFrom::Start(
        meta.backup_header_lba * SECTOR_BYTES as u64,
    ))?;
    file.write_all(&meta.backup_header)?;
    file.sync_all()?;

    Ok(InstallDiskReport {
        total_bytes,
        entries_crc32: meta.entries_crc32,
    })
}
