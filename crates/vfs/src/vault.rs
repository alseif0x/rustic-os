// SPDX-License-Identifier: Apache-2.0
//! Runtime ChaCha20-Poly1305 encrypted `RusticFS` vault backend (`/vault` backed by `/var/vault.rfsenc`).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rusticfs::{
    BLOCK_SIZE, BlockDevice, DEFAULT_PASSPHRASE_ROUNDS, DiffEntry, DirEntry, EncryptedBlockDevice,
    FsStats, MemoryBlockDevice, RusticFs, SnapshotInfo, Stat, derive_passphrase_key,
    derive_vault_salt,
};

use crate::backend::{RusticFsBackend, VfsBackend};
use crate::cap::VfsRights;
use crate::error::VfsError;
use crate::mount::{ClientId, Vfs};

/// Canonical VFS mount point for the unlocked encrypted vault.
pub const VAULT_MOUNT_PATH: &str = "/vault";
/// Root-filesystem ciphertext container path storing the encrypted volume image.
pub const VAULT_IMAGE_PATH: &str = "/var/vault.rfsenc";
/// Parent directory for [`VAULT_IMAGE_PATH`].
pub const VAULT_DIR_PATH: &str = "/var";
/// Default physical 4 KiB block count of a freshly formatted encrypted vault container (384 KiB).
pub const VAULT_PHYS_BLOCKS: usize = 96;
/// Maximum passphrase length in UTF-8 bytes.
pub const MAX_VAULT_PASSPHRASE_BYTES: usize = 256;

/// `VfsBackend` over an authenticated ChaCha20-Poly1305 [`EncryptedBlockDevice`] hosting `RusticFS`.
pub struct EncryptedVaultBackend {
    inner: RusticFsBackend<EncryptedBlockDevice<MemoryBlockDevice>>,
}

impl EncryptedVaultBackend {
    /// Wraps a mounted encrypted `RusticFS` volume.
    pub const fn new(fs: RusticFs<EncryptedBlockDevice<MemoryBlockDevice>>) -> Self {
        Self {
            inner: RusticFsBackend::new(fs),
        }
    }
}

impl VfsBackend for EncryptedVaultBackend {
    fn stat(&self, path: &str) -> Result<Stat, VfsError> {
        self.inner.stat(path)
    }

    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        self.inner.readdir(path)
    }

    fn mkdir(&mut self, path: &str, tick: u64) -> Result<Stat, VfsError> {
        self.inner.mkdir(path, tick)
    }

    fn create_file(&mut self, path: &str, tick: u64) -> Result<Stat, VfsError> {
        self.inner.create_file(path, tick)
    }

    fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, VfsError> {
        self.inner.read_at(path, offset, out)
    }

    fn write_at(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        tick: u64,
    ) -> Result<usize, VfsError> {
        self.inner.write_at(path, offset, data, tick)
    }

    fn truncate(&mut self, path: &str, new_size: u64, tick: u64) -> Result<(), VfsError> {
        self.inner.truncate(path, new_size, tick)
    }

    fn unlink(&mut self, path: &str, tick: u64) -> Result<(), VfsError> {
        self.inner.unlink(path, tick)
    }

    fn rmdir(&mut self, path: &str, tick: u64) -> Result<(), VfsError> {
        self.inner.rmdir(path, tick)
    }

    fn rename(&mut self, old_path: &str, new_path: &str, tick: u64) -> Result<(), VfsError> {
        self.inner.rename(old_path, new_path, tick)
    }

    fn sync(&mut self) -> Result<(), VfsError> {
        self.inner.sync()
    }

    fn stats(&self) -> FsStats {
        self.inner.stats()
    }

    fn snapshot_create(&mut self, name: &str, tick: u64) -> Result<SnapshotInfo, VfsError> {
        self.inner.snapshot_create(name, tick)
    }

    fn snapshot_list(&self) -> Result<Vec<SnapshotInfo>, VfsError> {
        self.inner.snapshot_list()
    }

    fn snapshot_rollback(&mut self, name: &str, tick: u64) -> Result<(), VfsError> {
        self.inner.snapshot_rollback(name, tick)
    }

    fn snapshot_delete(&mut self, name: &str) -> Result<(), VfsError> {
        self.inner.snapshot_delete(name)
    }

    fn snapshot_diff(
        &self,
        from_snap: Option<&str>,
        to_snap: Option<&str>,
    ) -> Result<Vec<DiffEntry>, VfsError> {
        self.inner.snapshot_diff(from_snap, to_snap)
    }

    fn export_encrypted_image(&mut self) -> Result<Option<Vec<u8>>, VfsError> {
        self.inner.sync()?;
        Ok(Some(self.inner.inner().device().inner().to_bytes()))
    }

    fn lstat(&self, path: &str) -> Result<Stat, VfsError> {
        self.inner.lstat(path)
    }

    fn symlink(&mut self, link_path: &str, target: &str, tick: u64) -> Result<Stat, VfsError> {
        self.inner.symlink(link_path, target, tick)
    }

    fn readlink(&self, path: &str) -> Result<String, VfsError> {
        self.inner.readlink(path)
    }

    fn hardlink(
        &mut self,
        existing_path: &str,
        new_path: &str,
        tick: u64,
    ) -> Result<Stat, VfsError> {
        self.inner.hardlink(existing_path, new_path, tick)
    }

    fn trim(&mut self) -> Result<u64, VfsError> {
        self.inner.trim()
    }
}

/// Persists `ciphertext` into [`VAULT_IMAGE_PATH`] on `root` and flushes `root`.
fn persist_ciphertext(
    root: &mut dyn VfsBackend,
    ciphertext: &[u8],
    tick: u64,
) -> Result<(), VfsError> {
    match root.mkdir(VAULT_DIR_PATH, tick) {
        Ok(_) | Err(VfsError::AlreadyExists) => {}
        Err(err) => return Err(err),
    }
    match root.create_file(VAULT_IMAGE_PATH, tick) {
        Ok(_) | Err(VfsError::AlreadyExists) => {}
        Err(err) => return Err(err),
    }
    root.truncate(VAULT_IMAGE_PATH, 0, tick)?;
    let mut off = 0usize;
    while off < ciphertext.len() {
        let written = root.write_at(VAULT_IMAGE_PATH, off as u64, &ciphertext[off..], tick)?;
        if written == 0 {
            return Err(VfsError::NoSpace);
        }
        off += written;
    }
    root.sync()
}

/// Reads the entire encrypted container image from [`VAULT_IMAGE_PATH`] on `root`.
fn read_ciphertext(root: &dyn VfsBackend) -> Result<Option<Vec<u8>>, VfsError> {
    let stat = match root.stat(VAULT_IMAGE_PATH) {
        Ok(s) => s,
        Err(VfsError::NotFound) => return Ok(None),
        Err(err) => return Err(err),
    };
    let total = usize::try_from(stat.size).map_err(|_| VfsError::Corrupt)?;
    if total < BLOCK_SIZE || !total.is_multiple_of(BLOCK_SIZE) {
        return Err(VfsError::Corrupt);
    }
    let mut out = vec![0u8; total];
    let mut off = 0usize;
    while off < total {
        let n = root.read_at(VAULT_IMAGE_PATH, off as u64, &mut out[off..])?;
        if n == 0 {
            return Err(VfsError::Corrupt);
        }
        off += n;
    }
    Ok(Some(out))
}

impl Vfs {
    /// Unlocks (or formats on first use) the ChaCha20-Poly1305 encrypted `RusticFS` vault at
    /// [`VAULT_MOUNT_PATH`], persisting ciphertext to [`VAULT_IMAGE_PATH`] on `"/"`.
    ///
    /// Returns `(created_new, logical_blocks)`. Fails closed with [`VfsError::Denied`] on
    /// an incorrect passphrase or unauthorized caller.
    pub fn vault_unlock(
        &mut self,
        client: ClientId,
        passphrase: &str,
        tick: u64,
    ) -> Result<(bool, u64), VfsError> {
        self.require_root_write_client(client)?;
        if passphrase.is_empty() || passphrase.len() > MAX_VAULT_PASSPHRASE_BYTES {
            return Err(VfsError::InvalidArg);
        }
        if self.is_mounted(VAULT_MOUNT_PATH) {
            return Err(VfsError::AlreadyExists);
        }

        let existing = {
            let root = self.root_backend().ok_or(VfsError::NotFound)?;
            read_ciphertext(root)?
        };

        let (backend, created, logical_blocks) = match existing {
            Some(raw) => {
                let mem = MemoryBlockDevice::from_bytes(&raw).map_err(|_| VfsError::Corrupt)?;
                let block0 = mem.block_bytes(0).ok_or(VfsError::Corrupt)?;
                let salt = EncryptedBlockDevice::<MemoryBlockDevice>::read_header_salt(block0)
                    .map_err(|_| VfsError::Corrupt)?;
                let master_key =
                    derive_passphrase_key(passphrase, &salt, DEFAULT_PASSPHRASE_ROUNDS);
                let enc =
                    EncryptedBlockDevice::open(mem, &master_key).map_err(|_| VfsError::Denied)?;
                let logical_blocks = enc.block_count();
                let fs = RusticFs::mount(enc)?;
                (EncryptedVaultBackend::new(fs), false, logical_blocks)
            }
            None => {
                let mem = MemoryBlockDevice::new(VAULT_PHYS_BLOCKS);
                let mut seed = [0u8; 24];
                seed[0..8].copy_from_slice(&tick.to_le_bytes());
                seed[8..16].copy_from_slice(&(passphrase.len() as u64).to_le_bytes());
                seed[16..24].copy_from_slice(b"RVLT0001");
                let salt = derive_vault_salt(&seed);
                let master_key =
                    derive_passphrase_key(passphrase, &salt, DEFAULT_PASSPHRASE_ROUNDS);
                let enc = EncryptedBlockDevice::format(mem, &master_key, salt)?;
                let logical_blocks = enc.block_count();
                let mut fs = RusticFs::format(enc, logical_blocks)?;
                fs.sync()?;
                let raw = fs.device().inner().to_bytes();
                {
                    let root = self.root_backend_mut().ok_or(VfsError::NotFound)?;
                    persist_ciphertext(root, &raw, tick)?;
                }
                (EncryptedVaultBackend::new(fs), true, logical_blocks)
            }
        };

        self.mount(VAULT_MOUNT_PATH, Box::new(backend))?;
        Ok((created, logical_blocks))
    }

    /// Flushes ciphertext back to [`VAULT_IMAGE_PATH`] and unmounts [`VAULT_MOUNT_PATH`].
    ///
    /// Returns the persisted encrypted container byte length.
    pub fn vault_lock(&mut self, client: ClientId, tick: u64) -> Result<u64, VfsError> {
        self.require_root_write_client(client)?;
        self.persist_and_unmount_vault(tick)
    }

    /// Persists the unlocked vault (if mounted) to [`VAULT_IMAGE_PATH`] and unmounts it.
    pub fn persist_and_unmount_vault(&mut self, tick: u64) -> Result<u64, VfsError> {
        let mut backend = self.unmount(VAULT_MOUNT_PATH)?;
        let Some(ciphertext) = backend.export_encrypted_image()? else {
            return Err(VfsError::Unsupported);
        };
        let len = ciphertext.len() as u64;
        let root = self.root_backend_mut().ok_or(VfsError::NotFound)?;
        persist_ciphertext(root, &ciphertext, tick)?;
        Ok(len)
    }

    /// Returns `(unlocked, exists_on_disk, logical_blocks)` for the encrypted vault.
    pub fn vault_status(&self, client: ClientId) -> Result<(bool, bool, u64), VfsError> {
        self.require_read_client(client)?;
        let unlocked = self.is_mounted(VAULT_MOUNT_PATH);
        let exists = self
            .root_backend()
            .and_then(|r| r.stat(VAULT_IMAGE_PATH).ok())
            .is_some();
        let blocks = self
            .backend_at(VAULT_MOUNT_PATH)
            .map_or(0, |b| b.stats().total_blocks);
        Ok((unlocked, exists, blocks))
    }

    /// Persists ciphertext when syncing `/vault` so live changes survive crashes or power-off.
    pub(crate) fn persist_vault_if_mounted(&mut self, tick: u64) -> Result<(), VfsError> {
        let Some(ciphertext) = self
            .backend_at_mut(VAULT_MOUNT_PATH)
            .map(|b| b.export_encrypted_image())
            .transpose()?
            .flatten()
        else {
            return Ok(());
        };
        if let Some(root) = self.root_backend_mut() {
            persist_ciphertext(root, &ciphertext, tick)?;
        }
        Ok(())
    }

    fn require_root_write_client(&self, client: ClientId) -> Result<(), VfsError> {
        let root = self.client_root(client).ok_or(VfsError::Denied)?;
        if root.prefix != "/" || !root.rights.contains(VfsRights::WRITE) {
            return Err(VfsError::Denied);
        }
        Ok(())
    }

    fn require_read_client(&self, client: ClientId) -> Result<(), VfsError> {
        let root = self.client_root(client).ok_or(VfsError::Denied)?;
        if !root.rights.contains(VfsRights::READ) {
            return Err(VfsError::Denied);
        }
        Ok(())
    }
}
