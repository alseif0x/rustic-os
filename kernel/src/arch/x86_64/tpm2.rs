// SPDX-License-Identifier: Apache-2.0
//! Narrow Ring-0 x86-64 TPM 2.0 CRB/TIS MMIO probe, startup, PCR0 boot measurement,
//! and hardware entropy sampling (`0xFED4_0000`).

use core::sync::atomic::{AtomicU64, Ordering, fence};

use rustic_kernel::{acpi::Tpm2Table, memory::PAGE_SIZE};
use sha2::{Digest, Sha256};

use super::memory::Memory;

pub(crate) const TPM_MMIO_BASE: u64 = 0xFED4_0000;
const TPM_INTERFACE_ID_OFF: usize = 0x30;
const TPM_DID_VID_OFF: usize = 0xF00;
const TIS_ACCESS_0: usize = 0x00;
const TIS_STS_0: usize = 0x18;
const TIS_DATA_FIFO_0: usize = 0x24;
const CRB_LOC_STATE: usize = 0x00;
const CRB_LOC_CTRL: usize = 0x08;
const CRB_CTRL_REQ: usize = 0x40;
const CRB_CTRL_STS: usize = 0x44;
const CRB_CTRL_START: usize = 0x4C;
const CRB_CMD_SIZE: usize = 0x58;
const CRB_CMD_LADDR: usize = 0x5C;
const CRB_RSP_SIZE: usize = 0x64;
const CRB_RSP_ADDR: usize = 0x68;

const START_METHOD_TIS: u32 = 6;
const START_METHOD_CRB: u32 = 7;
const START_METHOD_CRB_ACPI: u32 = 8;

const TIS_ACCESS_READY: u8 = 0xA0; // tpmRegValidSts | activeLocality
const TIS_ACCESS_REQ_USE: u8 = 0x02;
const TIS_STS_CMD_READY: u32 = 0x40;
const TIS_STS_GO: u8 = 0x20;
const TIS_STS_DATA_AVAIL: u32 = 0x90; // stsValid | dataAvail

const TPM_RC_SUCCESS: u32 = 0;
const TPM_RC_INITIALIZE: u32 = 0x0100;
const POLL_BUDGET: usize = 250_000;

const FLAG_ACPI: u64 = 1 << 0;
const FLAG_HW_PRESENT: u64 = 1 << 1;
const FLAG_CRB: u64 = 1 << 2;
const FLAG_TIS: u64 = 1 << 3;
const FLAG_STARTUP_OK: u64 = 1 << 4;
const FLAG_PCR0_HW: u64 = 1 << 5;
const FLAG_RNG_OK: u64 = 1 << 6;

static FLAGS: AtomicU64 = AtomicU64::new(0);
static IDS: AtomicU64 = AtomicU64::new(0);
static CONTROL_AREA_ADDR: AtomicU64 = AtomicU64::new(0);
static PCR0_WORDS: [AtomicU64; 4] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static RNG_SAMPLE: AtomicU64 = AtomicU64::new(0);

/// Boot and runtime TPM 2.0 status summary for serial telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TpmStatus {
    pub acpi_present: bool,
    pub hw_present: bool,
    pub is_crb: bool,
    pub is_tis: bool,
    pub startup_ok: bool,
    pub pcr0_hw: bool,
}

fn read8(va: u64, off: usize) -> u8 {
    debug_assert!(va != 0 && off < PAGE_SIZE as usize);
    // SAFETY: `va` is a permanently mapped uncached 4 KiB TPM MMIO page; `off < 4096`.
    unsafe { ((va as usize + off) as *const u8).read_volatile() }
}

fn write8(va: u64, off: usize, val: u8) {
    debug_assert!(va != 0 && off < PAGE_SIZE as usize);
    // SAFETY: `va` is a mapped uncached 4 KiB TPM MMIO page, accessed only during single-CPU boot.
    unsafe { ((va as usize + off) as *mut u8).write_volatile(val) }
}

fn read32(va: u64, off: usize) -> u32 {
    debug_assert!(va != 0 && off + 4 <= PAGE_SIZE as usize && off.is_multiple_of(4));
    // SAFETY: `va` is a permanently mapped uncached 4 KiB TPM MMIO page; `off` is 4-byte aligned.
    unsafe { ((va as usize + off) as *const u32).read_volatile() }
}

fn write32(va: u64, off: usize, val: u32) {
    debug_assert!(va != 0 && off + 4 <= PAGE_SIZE as usize && off.is_multiple_of(4));
    // SAFETY: `va` is a mapped uncached 4 KiB TPM MMIO page, written only during single-CPU boot.
    unsafe { ((va as usize + off) as *mut u32).write_volatile(val) }
}

fn read64_pair(va: u64, off: usize) -> u64 {
    u64::from(read32(va, off)) | (u64::from(read32(va, off + 4)) << 32)
}

fn poll_until(mut pred: impl FnMut() -> bool) -> Option<()> {
    for _ in 0..POLL_BUDGET {
        if pred() {
            return Some(());
        }
        core::hint::spin_loop();
    }
    None
}

fn be32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn store_pcr0(digest: &[u8; 32]) {
    for (idx, chunk) in digest.as_chunks::<8>().0.iter().enumerate() {
        PCR0_WORDS[idx].store(u64::from_le_bytes(*chunk), Ordering::Release);
    }
}

fn crb_submit(va: u64, cmd: &[u8], resp: &mut [u8]) -> Option<usize> {
    if (read32(va, CRB_LOC_STATE) & 0x9E) != 0x82 {
        write32(va, CRB_LOC_CTRL, 0x01);
        poll_until(|| (read32(va, CRB_LOC_STATE) & 0x9E) == 0x82)?;
    }
    ((read32(va, CRB_CTRL_STS) & 0x01) == 0).then_some(())?;
    write32(va, CRB_CTRL_REQ, 0x01);
    poll_until(|| (read32(va, CRB_CTRL_REQ) & 0x01) == 0)?;

    let cmd_cap = read32(va, CRB_CMD_SIZE) as usize;
    let rsp_cap = read32(va, CRB_RSP_SIZE) as usize;
    let cmd_off =
        usize::try_from(read64_pair(va, CRB_CMD_LADDR).checked_sub(TPM_MMIO_BASE)?).ok()?;
    let rsp_off =
        usize::try_from(read64_pair(va, CRB_RSP_ADDR).checked_sub(TPM_MMIO_BASE)?).ok()?;
    let page = PAGE_SIZE as usize;
    if cmd_off < 0x80
        || rsp_off < 0x80
        || cmd.len() > cmd_cap
        || cmd_off.checked_add(cmd.len())? > page
        || rsp_off.checked_add(10)? > page
    {
        return None;
    }
    for (i, &b) in cmd.iter().enumerate() {
        write8(va, cmd_off + i, b);
    }
    fence(Ordering::SeqCst);
    write32(va, CRB_CTRL_START, 0x01);
    poll_until(|| (read32(va, CRB_CTRL_START) & 0x01) == 0)?;
    fence(Ordering::SeqCst);

    for (i, slot) in resp.iter_mut().take(10).enumerate() {
        *slot = read8(va, rsp_off + i);
    }
    let rsp_len = be32(resp, 2) as usize;
    if rsp_len < 10
        || rsp_len > resp.len()
        || rsp_len > rsp_cap
        || rsp_off.checked_add(rsp_len)? > page
    {
        return None;
    }
    for (i, slot) in resp[10..rsp_len].iter_mut().enumerate() {
        *slot = read8(va, rsp_off + 10 + i);
    }
    Some(rsp_len)
}

fn tis_burst(va: u64) -> Option<usize> {
    let mut burst = 0usize;
    poll_until(|| {
        burst = ((read32(va, TIS_STS_0) >> 8) & 0xFFFF) as usize;
        burst > 0
    })?;
    Some(burst)
}

fn tis_read(va: u64, dst: &mut [u8]) -> Option<()> {
    let mut got = 0usize;
    while got < dst.len() {
        let step = tis_burst(va)?.min(dst.len() - got);
        for slot in &mut dst[got..got + step] {
            *slot = read8(va, TIS_DATA_FIFO_0);
        }
        got += step;
    }
    Some(())
}

fn tis_submit(va: u64, cmd: &[u8], resp: &mut [u8]) -> Option<usize> {
    if (read8(va, TIS_ACCESS_0) & TIS_ACCESS_READY) != TIS_ACCESS_READY {
        write8(va, TIS_ACCESS_0, TIS_ACCESS_REQ_USE);
        poll_until(|| (read8(va, TIS_ACCESS_0) & TIS_ACCESS_READY) == TIS_ACCESS_READY)?;
    }
    write8(va, TIS_STS_0, TIS_STS_CMD_READY as u8);
    poll_until(|| (read32(va, TIS_STS_0) & TIS_STS_CMD_READY) != 0)?;

    let mut sent = 0usize;
    while sent < cmd.len() {
        let step = tis_burst(va)?.min(cmd.len() - sent);
        for &b in &cmd[sent..sent + step] {
            write8(va, TIS_DATA_FIFO_0, b);
        }
        sent += step;
    }
    write8(va, TIS_STS_0, TIS_STS_GO);
    poll_until(|| (read32(va, TIS_STS_0) & TIS_STS_DATA_AVAIL) == TIS_STS_DATA_AVAIL)?;
    tis_read(va, &mut resp[..10])?;
    let rsp_len = be32(resp, 2) as usize;
    (rsp_len >= 10 && rsp_len <= resp.len()).then_some(())?;
    tis_read(va, &mut resp[10..rsp_len])?;
    write8(va, TIS_STS_0, TIS_STS_CMD_READY as u8);
    Some(rsp_len)
}

fn submit_cmd(va: u64, crb: bool, cmd: &[u8], resp: &mut [u8]) -> Option<usize> {
    if crb {
        crb_submit(va, cmd, resp)
    } else {
        tis_submit(va, cmd, resp)
    }
}

fn resp_code(resp: &[u8], len: usize) -> Option<u32> {
    (len >= 10).then(|| be32(resp, 6))
}

fn parse_pcr0_digest(resp: &[u8], len: usize) -> Option<[u8; 32]> {
    (resp_code(resp, len)? == TPM_RC_SUCCESS && len >= 18).then_some(())?;
    let mut pos = 14usize; // header(10) + pcrUpdateCounter(4)
    let sel_count = be32(resp, pos);
    (sel_count <= 16).then_some(())?;
    pos += 4;
    for _ in 0..sel_count {
        (pos + 3 <= len).then_some(())?;
        pos = pos.checked_add(3 + usize::from(resp[pos + 2]))?;
    }
    (pos + 6 <= len).then_some(())?;
    let dig_count = be32(resp, pos);
    let dig_len = usize::from(u16::from_be_bytes([resp[pos + 4], resp[pos + 5]]));
    pos += 6;
    (dig_count > 0 && dig_len == 32 && pos.checked_add(32)? <= len).then_some(())?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&resp[pos..pos + 32]);
    Some(out)
}

/// Probes the TPM 2.0 MMIO window (`0xFED4_0000`), runs hardware startup/self-test/PCR0
/// measurement/RNG when a real CRB or TIS device is present, or stores a deterministic
/// software boot-integrity measurement when no TPM is attached.
pub(crate) fn initialize(
    memory: &mut Memory,
    acpi_table: Option<Tpm2Table>,
    boot_entropy_seed: u64,
) {
    let mut hasher = Sha256::new();
    hasher.update(b"rustic-os-boot-pcr0-v1");
    hasher.update(boot_entropy_seed.to_le_bytes());
    let boot_hash: [u8; 32] = hasher.finalize().into();
    store_pcr0(&boot_hash);

    let mut flags = 0u64;
    let start_method = match acpi_table {
        Some(t) => {
            flags |= FLAG_ACPI;
            CONTROL_AREA_ADDR.store(t.control_area_addr, Ordering::Release);
            t.start_method
        }
        None => 0,
    };
    IDS.store(u64::from(start_method) & 0xFFFF, Ordering::Release);
    FLAGS.store(flags, Ordering::Release);

    let Ok(va) = memory.map_mmio(TPM_MMIO_BASE, 1) else {
        return;
    };
    let iface_id = read32(va, TPM_INTERFACE_ID_OFF);
    let raw_did_vid = read32(va, TPM_DID_VID_OFF);
    let crb_iface = iface_id != u32::MAX && (iface_id & 0xF) == 1;
    let did_vid = if crb_iface && (raw_did_vid == 0 || raw_did_vid == u32::MAX) {
        read32(va, TPM_INTERFACE_ID_OFF + 4)
    } else {
        raw_did_vid
    };
    let crb_loc_valid =
        crb_iface && matches!(start_method, START_METHOD_CRB | START_METHOD_CRB_ACPI) && {
            let loc = read32(va, CRB_LOC_STATE);
            loc != u32::MAX && (loc & 0x80) != 0
        };
    if (did_vid == u32::MAX || did_vid == 0) && !crb_loc_valid {
        return;
    }

    let vendor_id = (did_vid & 0xFFFF) as u16;
    let device_id = (did_vid >> 16) as u16;
    IDS.store(
        (u64::from(start_method) & 0xFFFF)
            | (u64::from(vendor_id) << 16)
            | (u64::from(device_id) << 32),
        Ordering::Release,
    );
    let is_crb = crb_iface || matches!(start_method, START_METHOD_CRB | START_METHOD_CRB_ACPI);
    let is_tis = !is_crb && ((iface_id & 0xF) == 0 || start_method == START_METHOD_TIS);
    flags |=
        FLAG_HW_PRESENT | if is_crb { FLAG_CRB } else { 0 } | if is_tis { FLAG_TIS } else { 0 };
    FLAGS.store(flags, Ordering::Release);

    let mut resp = [0u8; 256];
    let startup: [u8; 12] = [0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x44, 0, 0];
    if !submit_cmd(va, is_crb, &startup, &mut resp)
        .and_then(|n| resp_code(&resp, n))
        .is_some_and(|rc| rc == TPM_RC_SUCCESS || rc == TPM_RC_INITIALIZE)
    {
        return;
    }
    flags |= FLAG_STARTUP_OK;

    let selftest: [u8; 11] = [0x80, 0x01, 0, 0, 0, 11, 0, 0, 0x01, 0x43, 0x01];
    let _ = submit_cmd(va, is_crb, &selftest, &mut resp);

    let mut extend = [0u8; 65];
    extend[0..10].copy_from_slice(&[0x80, 0x02, 0, 0, 0, 65, 0, 0, 0x01, 0x82]);
    extend[14..22].copy_from_slice(&[0, 0, 0, 9, 0x40, 0x00, 0x00, 0x09]);
    extend[27..33].copy_from_slice(&[0, 0, 0, 1, 0x00, 0x0B]);
    extend[33..65].copy_from_slice(&boot_hash);
    let _ = submit_cmd(va, is_crb, &extend, &mut resp);

    let read_pcr0: [u8; 20] = [
        0x80, 0x01, 0, 0, 0, 20, 0, 0, 0x01, 0x7E, 0, 0, 0, 1, 0x00, 0x0B, 3, 0x01, 0, 0,
    ];
    if let Some(n) = submit_cmd(va, is_crb, &read_pcr0, &mut resp)
        && let Some(hw_pcr0) = parse_pcr0_digest(&resp, n)
    {
        store_pcr0(&hw_pcr0);
        flags |= FLAG_PCR0_HW;
    }

    let rng_cmd: [u8; 12] = [0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x7B, 0, 8];
    if let Some(n) = submit_cmd(va, is_crb, &rng_cmd, &mut resp)
        && resp_code(&resp, n) == Some(TPM_RC_SUCCESS)
        && n >= 20
        && u16::from_be_bytes([resp[10], resp[11]]) >= 8
    {
        let mut s = [0u8; 8];
        s.copy_from_slice(&resp[12..20]);
        RNG_SAMPLE.store(u64::from_le_bytes(s), Ordering::Release);
        flags |= FLAG_RNG_OK;
    }
    FLAGS.store(flags, Ordering::Release);
}

/// Returns the live TPM 2.0 discovery & initialization flags for boot serial logging.
pub(crate) fn status() -> TpmStatus {
    let f = FLAGS.load(Ordering::Acquire);
    TpmStatus {
        acpi_present: (f & FLAG_ACPI) != 0,
        hw_present: (f & FLAG_HW_PRESENT) != 0,
        is_crb: (f & FLAG_CRB) != 0,
        is_tis: (f & FLAG_TIS) != 0,
        startup_ok: (f & FLAG_STARTUP_OK) != 0,
        pcr0_hw: (f & FLAG_PCR0_HW) != 0,
    }
}

/// Returns the 8-word `runtime::TPM_INFO` control snapshot for `supervisor`.
pub(crate) fn tpm_info_words() -> [u64; 8] {
    [
        FLAGS.load(Ordering::Acquire),
        IDS.load(Ordering::Acquire),
        CONTROL_AREA_ADDR.load(Ordering::Acquire),
        PCR0_WORDS[0].load(Ordering::Acquire),
        PCR0_WORDS[1].load(Ordering::Acquire),
        PCR0_WORDS[2].load(Ordering::Acquire),
        PCR0_WORDS[3].load(Ordering::Acquire),
        RNG_SAMPLE.load(Ordering::Acquire),
    ]
}
