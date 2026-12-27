// SPDX-License-Identifier: Apache-2.0
//! Trusted-loader boundary. Limine owns pointer validity/lifetime until entry;
//! semantic map validation below does not sandbox a malicious bootloader.
use limine::{
    BaseRevision,
    memory_map::EntryType,
    request::{
        ExecutableAddressRequest, ExecutableCmdlineRequest, FramebufferRequest, HhdmRequest,
        MemoryMapRequest, ModuleRequest, MpRequest, RequestsEndMarker, RequestsStartMarker,
        RsdpRequest, StackSizeRequest,
    },
};
use rustic_kernel::boot::{BootMode, MapSummary, validate_map};

#[used]
// SAFETY: Linker retains this marker before all request records.
#[unsafe(link_section = ".limine_requests_start")]
static START: RequestsStartMarker = RequestsStartMarker::new();
#[used]
// SAFETY: Loader-visible request section, writable before kernel entry.
#[unsafe(link_section = ".limine_requests")]
static REVISION: BaseRevision = BaseRevision::with_revision(3);
#[used]
// SAFETY: Static typed protocol request retained by the linker.
#[unsafe(link_section = ".limine_requests")]
static MAP: MemoryMapRequest = MemoryMapRequest::new();
#[used]
// SAFETY: Static typed protocol request retained by the linker.
#[unsafe(link_section = ".limine_requests")]
static CMDLINE: ExecutableCmdlineRequest = ExecutableCmdlineRequest::new();
#[used]
// SAFETY: Loader supplies a 64-KiB boot stack before calling the entry point.
#[unsafe(link_section = ".limine_requests")]
static STACK: StackSizeRequest = StackSizeRequest::new().with_size(64 * 1024);
#[used]
// SAFETY: Resident protocol request; only the trusted loader writes its response.
#[unsafe(link_section = ".limine_requests")]
static HHDM: HhdmRequest = HhdmRequest::new();
#[used]
// SAFETY: Resident protocol request supplies the loaded ELF's physical base.
#[unsafe(link_section = ".limine_requests")]
static ADDRESS: ExecutableAddressRequest = ExecutableAddressRequest::new();
#[used]
// SAFETY: Resident protocol request supplies the firmware RSDP address.
#[unsafe(link_section = ".limine_requests")]
static RSDP: RsdpRequest = RsdpRequest::new();
#[used]
// SAFETY: Resident protocol request boots secondary processors in xAPIC mode.
#[unsafe(link_section = ".limine_requests")]
static MP: MpRequest = MpRequest::new();
#[used]
// SAFETY: Resident protocol request supplies UEFI GOP framebuffer metadata.
#[unsafe(link_section = ".limine_requests")]
static FRAMEBUFFER: FramebufferRequest = FramebufferRequest::new();
#[used]
// SAFETY: Resident protocol request supplies optional Live ISO rootfs module.
#[unsafe(link_section = ".limine_requests")]
static MODULE: ModuleRequest = ModuleRequest::new();
#[used]
// SAFETY: Linker retains this marker after all request records.
#[unsafe(link_section = ".limine_requests_end")]
static END: RequestsEndMarker = RequestsEndMarker::new();

pub(super) fn inspect() -> Result<(MapSummary, BootMode), &'static str> {
    if !REVISION.is_supported() {
        return Err("unsupported_base_revision");
    }
    if STACK.get_response().is_none() {
        return Err("missing_stack_response");
    }
    let map = MAP.get_response().ok_or("missing_memory_map")?;
    let summary = validate_map(map.entries().iter().map(|entry| {
        (
            entry.base,
            entry.length,
            entry.entry_type == EntryType::USABLE,
        )
    }))
    .map_err(|_| "invalid_memory_map")?;
    let cmdline = CMDLINE.get_response().ok_or("missing_command_line")?;
    let mode = BootMode::parse(cmdline.cmdline().to_bytes()).ok_or("invalid_boot_mode")?;
    Ok((summary, mode))
}

pub(super) fn memory_layout() -> Result<crate::arch::memory::BootMemory, &'static str> {
    let hhdm = HHDM.get_response().ok_or("missing_hhdm")?;
    let address = ADDRESS.get_response().ok_or("missing_executable_address")?;
    Ok(crate::arch::memory::BootMemory {
        hhdm: hhdm.offset(),
        physical_base: address.physical_base(),
        virtual_base: address.virtual_base(),
    })
}

pub(super) fn memory_regions() -> impl Iterator<Item = (u64, u64, bool)> + Clone {
    MAP.get_response()
        .expect("map already validated")
        .entries()
        .iter()
        .map(|entry| {
            (
                entry.base,
                entry.length,
                entry.entry_type == EntryType::USABLE,
            )
        })
}

pub(super) fn rsdp_address() -> Option<u64> {
    let addr = RSDP.get_response()?.address() as u64;
    (addr != 0).then_some(addr)
}

pub(super) fn mp_response() -> Option<&'static limine::response::MpResponse> {
    MP.get_response()
}

#[derive(Clone, Copy, Debug)]
pub(super) struct EarlyFramebuffer {
    pub(super) virt_base: usize,
    pub(super) desc: rustic_kernel::hw::FramebufferDesc,
}

fn parse_framebuffer(
    fb: &limine::framebuffer::Framebuffer<'_>,
    hhdm: Option<u64>,
) -> Option<(usize, rustic_kernel::hw::FramebufferDesc)> {
    let bpp = u8::try_from(fb.bpp()).ok()?;
    if bpp != 32 && bpp != 24 {
        return None;
    }
    let width = u32::try_from(fb.width()).ok()?;
    let height = u32::try_from(fb.height()).ok()?;
    if !(320..=4096).contains(&width) || !(200..=2160).contains(&height) {
        return None;
    }
    let pitch = u32::try_from(fb.pitch()).ok()?;
    let min_pitch = u64::from(width).checked_mul(u64::from(bpp / 8))?;
    if u64::from(pitch) < min_pitch {
        return None;
    }
    let size_bytes = u64::from(pitch).checked_mul(u64::from(height))?;
    if size_bytes == 0 || size_bytes > 64 * 1024 * 1024 {
        return None;
    }
    let virt_base = fb.addr() as usize;
    let size_usize = usize::try_from(size_bytes).ok()?;
    if virt_base == 0 || virt_base.checked_add(size_usize).is_none() {
        return None;
    }
    let raw = virt_base as u64;
    let phys_base = match hhdm {
        Some(offset) => {
            let phys = if raw >= offset { raw - offset } else { raw };
            if phys == 0 || !phys.is_multiple_of(4096) {
                return None;
            }
            phys
        }
        None => HHDM
            .get_response()
            .map(|h| {
                let offset = h.offset();
                if raw >= offset { raw - offset } else { raw }
            })
            .unwrap_or(0),
    };
    let red_shift = fb.red_mask_shift();
    let green_shift = fb.green_mask_shift();
    let blue_shift = fb.blue_mask_shift();
    if red_shift >= 32 || green_shift >= 32 || blue_shift >= 32 {
        return None;
    }
    Some((
        virt_base,
        rustic_kernel::hw::FramebufferDesc {
            phys_base,
            width,
            height,
            pitch,
            bpp,
            red_shift,
            green_shift,
            blue_shift,
            size_bytes,
        },
    ))
}

/// Returns the Limine-mapped HHDM UEFI GOP framebuffer metadata before
/// `Memory::initialize()` runs so line-1 boot and exception diagnostics work.
pub(super) fn framebuffer_early() -> Option<EarlyFramebuffer> {
    let fb = FRAMEBUFFER.get_response()?.framebuffers().next()?;
    let (virt_base, desc) = parse_framebuffer(&fb, None)?;
    Some(EarlyFramebuffer { virt_base, desc })
}

pub(super) fn framebuffer(hhdm: u64) -> Option<rustic_kernel::hw::FramebufferDesc> {
    let fb = FRAMEBUFFER.get_response()?.framebuffers().next()?;
    parse_framebuffer(&fb, Some(hhdm)).map(|(_, desc)| desc)
}

/// Returns `(phys_base, sectors)` of an optional Limine-loaded Live `rootfs.rfs`
/// module (`BOOTLOADER_RECLAIMABLE` RAM, disjoint from the kernel frame pool).
pub(super) fn live_rootfs(hhdm: u64) -> Option<(u64, u64)> {
    const MIN_BYTES: u64 = 4096;
    const MAX_BYTES: u64 = 128 * 1024 * 1024;
    let modules = MODULE.get_response()?.modules();
    let chosen = modules
        .iter()
        .find(|file| file.path().to_bytes().ends_with(b"rootfs.rfs"))
        .or_else(|| (modules.len() == 1).then(|| &modules[0]))?;
    let size = chosen.size();
    if !(MIN_BYTES..=MAX_BYTES).contains(&size) || !size.is_multiple_of(512) {
        return None;
    }
    let raw = chosen.addr() as u64;
    let phys_base = if raw >= hhdm { raw - hhdm } else { raw };
    if phys_base == 0 || !phys_base.is_multiple_of(4096) {
        return None;
    }
    Some((phys_base, size / 512))
}
