// SPDX-License-Identifier: Apache-2.0
//! ELF64 process image loader with shared read-only `.text` caching, `ET_DYN`
//! PIE `R_X86_64_RELATIVE` relocation patching, and x86_64 Variant-II `PT_TLS`.
use super::{Error, text_cache::SharedTextCache};
use crate::arch::memory::{Error as MemoryError, Memory, UserSpace};
use alloc::vec::Vec;
use rustic_kernel::{
    memory::{PAGE_SIZE, PagePermissions},
    process::elf::{Image, STACK_PAGES, STACK_TOP},
};

/// Immutable per-process `PT_TLS` template retained for spawning worker threads.
#[derive(Clone)]
pub(super) struct TlsTemplate {
    pub(super) data: Vec<u8>,
    pub(super) memory_size: usize,
    pub(super) align: usize,
}

impl TlsTemplate {
    /// Byte span reserved below the Variant-II TCB self-pointer (`fs:[0]`).
    pub(super) fn aligned_size(&self) -> usize {
        let a = self.align.max(16);
        (self.memory_size + a - 1) & !(a - 1)
    }
}

/// Initialize an x86_64 SysV ABI Variant-II TLS block at the top of a newly mapped
/// thread stack `[stack_top - stack_bytes, stack_top)`.
///
/// Layout:
/// - `tp = (stack_top - 16) & !(align - 1)` (TCB self-pointer `fs:[0] == tp`)
/// - TLS `.tdata` copied to `[tp - aligned_size .. tp - aligned_size + data.len()]`
/// - TLS `.tbss` remains zeroed in `[tp - aligned_size + data.len() .. tp]`
/// - Returned `(initial_rsp, fs_base)` has `initial_rsp = (tp - aligned_size) & !15`
///   and `fs_base = tp`.
pub(super) fn init_tls_on_stack(
    memory: &mut Memory,
    space: &UserSpace,
    stack_top: u64,
    tpl: &TlsTemplate,
) -> Result<(u64, u64), MemoryError> {
    let align = tpl.align.max(16) as u64;
    let tls_size = tpl.aligned_size() as u64;
    let tp = (stack_top - 16) & !(align - 1);
    let data_base = tp - tls_size;
    // Write Variant-II TCB self-pointer at `fs:[0]`.
    memory.copy_to_user(space, tp, &tp.to_le_bytes())?;
    if !tpl.data.is_empty() {
        memory.copy_to_user(space, data_base, &tpl.data)?;
    }
    let initial_rsp = data_base & !15;
    Ok((initial_rsp, tp))
}

pub(super) struct Loaded {
    pub(super) space: UserSpace,
    pub(super) entry: u64,
    pub(super) initial_rsp: u64,
    pub(super) initial_fs_base: u64,
    pub(super) tls_template: Option<TlsTemplate>,
    pub(super) text_digest: Option<[u8; 32]>,
    pub(super) shared_ro_ranges: Vec<(u64, u64)>,
    pub(super) shared_text_reused: usize,
    pub(super) relocations_applied: usize,
}

pub(super) fn load(
    memory: &mut Memory,
    text_cache: &mut SharedTextCache,
    bytes: &[u8],
) -> Result<Loaded, Error> {
    // Validate every segment, relocation, and TLS header before acquiring frames.
    let image = Image::parse(bytes).map_err(Error::Elf)?;
    let mut space = memory.create_user().map_err(Error::Memory)?;
    let acquired_text = match text_cache.acquire(memory, &mut space, bytes, &image) {
        Ok(acquired) => acquired,
        Err(error) => {
            memory
                .destroy_user(&mut space)
                .expect("rollback empty user space after shared-text OOM");
            return Err(Error::Memory(error));
        }
    };
    let (text_digest, shared_ro_ranges, shared_text_reused) = match acquired_text {
        Some(acq) => (Some(acq.digest), acq.ranges, acq.reused_frames),
        None => (None, Vec::new(), 0),
    };

    let tls_template = image.tls().map(|tls| TlsTemplate {
        data: image.tls_data().to_vec(),
        memory_size: tls.memory_size,
        align: tls.align,
    });

    let result = (|| -> Result<(u64, u64), MemoryError> {
        // Map private writable segments (`.data` / `.bss` / `.got`).
        for segment in image.segments() {
            if !segment.writable {
                continue;
            }
            for page in (segment.start_page()..segment.end_page()).step_by(PAGE_SIZE as usize) {
                let start = page.max(segment.address);
                let end = (page + PAGE_SIZE).min(segment.address + segment.file_size as u64);
                let (offset, data) = if start < end {
                    (
                        (start - page) as usize,
                        &image.data(segment)
                            [(start - segment.address) as usize..(end - segment.address) as usize],
                    )
                } else {
                    (0, &[][..])
                };
                memory.load_page(
                    &mut space,
                    page,
                    PagePermissions {
                        writable: true,
                        executable: false,
                        user: true,
                    },
                    offset,
                    data,
                )?;
            }
        }
        // Apply validated `ET_DYN` PIE `R_X86_64_RELATIVE` relocations to RW pages.
        for reloc in image.relocations() {
            memory.copy_to_user(&space, reloc.target_vaddr, &reloc.value.to_le_bytes())?;
        }
        // Map main thread's stack pages.
        for page in (STACK_TOP - STACK_PAGES * PAGE_SIZE..STACK_TOP).step_by(PAGE_SIZE as usize) {
            memory.load_page(
                &mut space,
                page,
                PagePermissions {
                    user: true,
                    ..PagePermissions::READ_WRITE
                },
                0,
                &[],
            )?;
        }
        // Initialize Variant-II `PT_TLS` on main stack if present.
        if let Some(ref tpl) = tls_template {
            init_tls_on_stack(memory, &space, STACK_TOP, tpl)
        } else {
            Ok((STACK_TOP, 0))
        }
    })();

    let (initial_rsp, initial_fs_base) = match result {
        Ok(pair) => pair,
        Err(error) => {
            for &(base, pages) in &shared_ro_ranges {
                memory
                    .unmap_vmo_pages(&mut space, base, pages)
                    .expect("rollback shared RO pages on load failure");
            }
            if let Some(digest) = text_digest {
                text_cache.release(digest, memory);
            }
            memory
                .destroy_user(&mut space)
                .expect("rollback owned inactive image");
            return Err(Error::Memory(error));
        }
    };

    Ok(Loaded {
        space,
        entry: image.entry(),
        initial_rsp,
        initial_fs_base,
        tls_template,
        text_digest,
        shared_ro_ranges,
        shared_text_reused,
        relocations_applied: image.relocations().len(),
    })
}
