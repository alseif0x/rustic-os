// SPDX-License-Identifier: Apache-2.0
//! Host integration tests for `rustic-fat32`.

use rustic_fat32::{
    BLOCK_4K_SIZE, Block4kDevice, Block4kToSector, Bpb, Error, Fat32, FileKind, FsInfo,
    MemorySectorDevice, SECTOR_SIZE, SectorDevice,
};

struct Memory4kDevice {
    blocks: Vec<[u8; BLOCK_4K_SIZE]>,
}

impl Memory4kDevice {
    fn new(block_count: usize) -> Self {
        Self {
            blocks: vec![[0u8; BLOCK_4K_SIZE]; block_count],
        }
    }
}

impl Block4kDevice for Memory4kDevice {
    fn block_count(&self) -> u64 {
        self.blocks.len() as u64
    }

    fn read_block(&self, block: u64, out: &mut [u8; BLOCK_4K_SIZE]) -> Result<(), Error> {
        let idx = usize::try_from(block).map_err(|_| Error::OutOfBounds)?;
        let src = self.blocks.get(idx).ok_or(Error::OutOfBounds)?;
        out.copy_from_slice(src);
        Ok(())
    }

    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_4K_SIZE]) -> Result<(), Error> {
        let idx = usize::try_from(block).map_err(|_| Error::OutOfBounds)?;
        let dst = self.blocks.get_mut(idx).ok_or(Error::OutOfBounds)?;
        dst.copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

#[test]
fn format_produces_valid_bpb_fsinfo_and_remounts() {
    let dev = MemorySectorDevice::new(4096);
    let mut fs = Fat32::format(dev, "rustic-efi").expect("format should succeed");
    fs.sync().expect("sync should succeed");

    let dev = fs.into_device();
    let mut boot = [0u8; SECTOR_SIZE];
    dev.read_sector(0, &mut boot).unwrap();
    assert_eq!(&boot[0..3], &[0xEB, 0x58, 0x90]);
    assert_eq!(&boot[3..11], b"RUSTICOS");
    assert_eq!(&boot[71..82], b"RUSTIC-EFI ");
    assert_eq!(&boot[82..90], b"FAT32   ");
    assert_eq!(&boot[510..512], &[0x55, 0xAA]);

    let bpb = Bpb::parse(&boot, dev.sector_count()).expect("BPB must parse");
    assert_eq!(bpb.num_fats, 2);
    assert_eq!(bpb.root_cluster, 2);

    let mut fsi = [0u8; SECTOR_SIZE];
    dev.read_sector(u64::from(bpb.fs_info_sector), &mut fsi)
        .unwrap();
    let parsed_fsi = FsInfo::parse(&fsi).expect("FSInfo must parse");
    assert_eq!(parsed_fsi.free_count, bpb.cluster_count() - 1);
    assert_eq!(parsed_fsi.next_free, 3);

    let mounted = Fat32::mount(dev).expect("mount should succeed");
    assert_eq!(mounted.readdir("/").unwrap(), Vec::new());
    let stats = mounted.stats();
    assert_eq!(stats.used_clusters, 1);
    assert_eq!(stats.free_clusters, bpb.cluster_count() - 1);
}

#[test]
fn lfn_mixed_case_long_names_and_nested_directories() {
    let dev = MemorySectorDevice::new(4096);
    let mut fs = Fat32::format(dev, "TESTVOL").unwrap();

    fs.mkdir("/Projects").unwrap();
    fs.mkdir("/Projects/RusticOS Architecture v2").unwrap();

    let long_name = "MyVeryLongMixedCaseDocument.v2.report.txt";
    let full_path = format!("/Projects/RusticOS Architecture v2/{long_name}");
    fs.create_file(&full_path).unwrap();
    let payload = b"Hello from VFAT LFN on RusticOS!";
    assert_eq!(fs.write_at(&full_path, 0, payload).unwrap(), payload.len());

    // Also test a 200+ character filename spanning multiple clusters on 512B clusters.
    let huge_name = format!("{}.bin", "LongSegment_".repeat(17));
    let huge_path = format!("/Projects/{huge_name}");
    fs.create_file(&huge_path).unwrap();
    fs.write_at(&huge_path, 0, b"huge-lfn-ok").unwrap();

    // Case-insensitive duplicate rejection in the same directory.
    assert_eq!(
        fs.create_file(
            "/Projects/RusticOS Architecture v2/myverylongmixedcasedocument.v2.report.txt"
        ),
        Err(Error::AlreadyExists)
    );

    fs.sync().unwrap();
    let dev = fs.into_device();
    let fs = Fat32::mount(dev).unwrap();

    let root_entries = fs.readdir("/").unwrap();
    assert_eq!(root_entries.len(), 1);
    assert_eq!(root_entries[0].name, "Projects");
    assert_eq!(root_entries[0].kind, FileKind::Directory);

    let nested = fs.readdir("/Projects/RusticOS Architecture v2").unwrap();
    assert_eq!(nested.len(), 1);
    assert_eq!(nested[0].name, long_name);
    assert_eq!(nested[0].size, payload.len() as u64);

    // Case-insensitive lookup reads the exact LFN file.
    let mut buf = vec![0u8; payload.len()];
    let n = fs
        .read_at(
            "/projects/rusticos architecture v2/MYVERYLONGMIXEDCASEDOCUMENT.V2.REPORT.TXT",
            0,
            &mut buf,
        )
        .unwrap();
    assert_eq!(n, payload.len());
    assert_eq!(&buf, payload);

    let mut huge_buf = [0u8; 11];
    assert_eq!(fs.read_at(&huge_path, 0, &mut huge_buf).unwrap(), 11);
    assert_eq!(&huge_buf, b"huge-lfn-ok");
}

#[test]
fn multi_cluster_read_write_truncate_unlink_rmdir_and_rename() {
    let dev = MemorySectorDevice::new(4096);
    let mut fs = Fat32::format(dev, "MULTI").unwrap();
    let initial_free = fs.stats().free_clusters;

    fs.mkdir("/dir_a").unwrap();
    fs.mkdir("/dir_b").unwrap();
    fs.create_file("/dir_a/data.bin").unwrap();

    // Write > 10 clusters (512B/cluster -> 12_345 bytes spans 25 clusters).
    let mut pattern = Vec::with_capacity(12_345);
    for i in 0..12_345usize {
        pattern.push(((i * 31 + 7) & 0xFF) as u8);
    }
    assert_eq!(
        fs.write_at("/dir_a/data.bin", 0, &pattern).unwrap(),
        pattern.len()
    );
    assert_eq!(fs.stat("/dir_a/data.bin").unwrap().size, 12_345);

    let mut readback = vec![0u8; 12_345];
    assert_eq!(
        fs.read_at("/dir_a/data.bin", 0, &mut readback).unwrap(),
        12_345
    );
    assert_eq!(readback, pattern);

    // Partial overwrite in the middle.
    fs.write_at("/dir_a/data.bin", 4096, b"PATCHED!").unwrap();
    let mut patch_check = [0u8; 8];
    fs.read_at("/dir_a/data.bin", 4096, &mut patch_check)
        .unwrap();
    assert_eq!(&patch_check, b"PATCHED!");

    // Truncate shrink -> then extend (must zero-fill extended gap!).
    fs.truncate("/dir_a/data.bin", 1000).unwrap();
    assert_eq!(fs.stat("/dir_a/data.bin").unwrap().size, 1000);
    fs.truncate("/dir_a/data.bin", 2500).unwrap();
    assert_eq!(fs.stat("/dir_a/data.bin").unwrap().size, 2500);
    let mut tail = vec![0xAAu8; 1500];
    assert_eq!(
        fs.read_at("/dir_a/data.bin", 1000, &mut tail).unwrap(),
        1500
    );
    assert!(tail.iter().all(|&b| b == 0));

    // Rename across directories + case-only rename.
    fs.rename("/dir_a/data.bin", "/dir_b/RenamedData.bin")
        .unwrap();
    assert_eq!(fs.stat("/dir_a/data.bin"), Err(Error::NotFound));
    assert_eq!(fs.stat("/dir_b/RenamedData.bin").unwrap().size, 2500);

    fs.rename("/dir_b/RenamedData.bin", "/dir_b/renameddata.bin")
        .unwrap();
    let entries_b = fs.readdir("/dir_b").unwrap();
    assert_eq!(entries_b.len(), 1);
    assert_eq!(entries_b[0].name, "renameddata.bin");

    // Non-empty rmdir fails, unlink + rmdir succeeds and reclaims all clusters.
    assert_eq!(fs.rmdir("/dir_b"), Err(Error::NotEmpty));
    fs.unlink("/dir_b/renameddata.bin").unwrap();
    fs.rmdir("/dir_b").unwrap();
    fs.rmdir("/dir_a").unwrap();

    // Verify both FAT copies match identically and all allocated clusters returned to free!
    assert_eq!(fs.stats().free_clusters, initial_free);
    let bpb = *fs.bpb();
    let dev = fs.into_device();
    for rel in 0..u64::from(bpb.fat_size_sectors) {
        let mut fat0 = [0u8; SECTOR_SIZE];
        let mut fat1 = [0u8; SECTOR_SIZE];
        dev.read_sector(bpb.fat_start_sector(0) + rel, &mut fat0)
            .unwrap();
        dev.read_sector(bpb.fat_start_sector(1) + rel, &mut fat1)
            .unwrap();
        assert_eq!(
            fat0, fat1,
            "FAT copy 0 and FAT copy 1 diverged at sector {rel}"
        );
    }
}

#[test]
fn corrupt_bpb_is_rejected() {
    let dev = MemorySectorDevice::new(4096);
    let fs = Fat32::format(dev, "GOOD").unwrap();
    let clean = fs.into_device();

    // Bad boot signature.
    let mut bad_sig = clean.clone();
    bad_sig.sector_bytes_mut(0).unwrap()[510] = 0x00;
    assert_eq!(Fat32::mount(bad_sig).unwrap_err(), Error::Corrupt);

    // Non-zero FAT16 field (BPB_FATSz16 != 0).
    let mut fat16_like = clean.clone();
    fat16_like.sector_bytes_mut(0).unwrap()[22] = 1;
    assert_eq!(Fat32::mount(fat16_like).unwrap_err(), Error::Corrupt);

    // Invalid sectors_per_cluster (not power of 2).
    let mut bad_spc = clean.clone();
    bad_spc.sector_bytes_mut(0).unwrap()[13] = 3;
    assert_eq!(Fat32::mount(bad_spc).unwrap_err(), Error::Corrupt);

    // Total sectors exceeding device length.
    let mut over_size = clean.clone();
    over_size.sector_bytes_mut(0).unwrap()[32..36].copy_from_slice(&999_999u32.to_le_bytes());
    assert_eq!(Fat32::mount(over_size).unwrap_err(), Error::Corrupt);
}

#[test]
fn block_4k_to_sector_adapter_supports_full_fat32_lifecycle() {
    let blk4k = Memory4kDevice::new(512); // 512 * 4 KiB = 2 MiB = 4096 sectors
    let adapter = Block4kToSector::new(blk4k);
    let mut fs = Fat32::format(adapter, "BLK4K").unwrap();
    fs.create_file("/hello.txt").unwrap();
    fs.write_at("/hello.txt", 0, b"via-4k-block-adapter")
        .unwrap();
    fs.sync().unwrap();

    let adapter = fs.into_device();
    let fs = Fat32::mount(adapter).unwrap();
    let mut out = [0u8; 20];
    assert_eq!(fs.read_at("/hello.txt", 0, &mut out).unwrap(), 20);
    assert_eq!(&out, b"via-4k-block-adapter");
}

#[test]
fn multi_sector_batched_large_write_sparse_hole_and_free_chain_preserve_both_fats() {
    let dev = MemorySectorDevice::new(8192); // 4 MiB FAT32 volume
    let mut fs = Fat32::format(dev, "OTABATCH").unwrap();
    let initial_free = fs.stats().free_clusters;

    fs.mkdir("/boot").unwrap();
    fs.mkdir("/boot/slot-b").unwrap();
    fs.create_file("/boot/slot-b/kernel.elf").unwrap();

    // Write 192 KiB across 3 x 64 KiB chunks (spanning multiple 8-sector runs and FAT sectors).
    let payload_len = 192 * 1024 + 333;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| ((i * 17 + (i >> 8) * 5 + 3) & 0xFF) as u8)
        .collect();
    let mut off = 0usize;
    while off < payload.len() {
        let end = (off + 65_536).min(payload.len());
        let written = fs
            .write_at("/boot/slot-b/kernel.elf", off as u64, &payload[off..end])
            .unwrap();
        assert_eq!(written, end - off);
        off = end;
    }
    assert_eq!(
        fs.stat("/boot/slot-b/kernel.elf").unwrap().size,
        payload_len as u64
    );

    let mut readback = vec![0u8; payload_len];
    assert_eq!(
        fs.read_at("/boot/slot-b/kernel.elf", 0, &mut readback)
            .unwrap(),
        payload_len
    );
    assert_eq!(readback, payload);

    // Sparse write past current EOF must zero-fill the gap across newly allocated clusters.
    let sparse_off = (payload_len as u64) + 5000;
    fs.write_at("/boot/slot-b/kernel.elf", sparse_off, b"SPARSE-TAIL")
        .unwrap();
    let mut gap = vec![0xFFu8; 5000];
    assert_eq!(
        fs.read_at("/boot/slot-b/kernel.elf", payload_len as u64, &mut gap)
            .unwrap(),
        5000
    );
    assert!(gap.iter().all(|&b| b == 0));
    let mut tail = [0u8; 11];
    assert_eq!(
        fs.read_at("/boot/slot-b/kernel.elf", sparse_off, &mut tail)
            .unwrap(),
        11
    );
    assert_eq!(&tail, b"SPARSE-TAIL");

    // Batched free_chain on unlink must reclaim every cluster cleanly and keep FAT0 == FAT1.
    fs.unlink("/boot/slot-b/kernel.elf").unwrap();
    fs.rmdir("/boot/slot-b").unwrap();
    fs.rmdir("/boot").unwrap();
    assert_eq!(fs.stats().free_clusters, initial_free);

    let bpb = *fs.bpb();
    let dev = fs.into_device();
    for rel in 0..u64::from(bpb.fat_size_sectors) {
        let mut fat0 = [0u8; SECTOR_SIZE];
        let mut fat1 = [0u8; SECTOR_SIZE];
        dev.read_sector(bpb.fat_start_sector(0) + rel, &mut fat0)
            .unwrap();
        dev.read_sector(bpb.fat_start_sector(1) + rel, &mut fat1)
            .unwrap();
        assert_eq!(fat0, fat1, "FAT copies diverged at sector {rel}");
    }
}
