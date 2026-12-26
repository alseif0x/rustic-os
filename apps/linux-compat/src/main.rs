// SPDX-License-Identifier: Apache-2.0
//! Ring-3 Linux static-PIE sandbox executable (`/bin/linux-run.elf`).
//!
//! Loads an unmodified Linux `x86_64` `ET_DYN` static-PIE binary over scoped `RBus` VFS,
//! maps its `PT_LOAD` segments under strict hardware `W^X` + `PT_GNU_RELRO`, builds a
//! 16-byte-aligned Linux SysV stack + `AT_*` auxv, arms the kernel's one-shot
//! `SET_SYSCALL_TRAP` redirector, and emulates Linux syscalls strictly inside `scope_root`.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::{string::String, vec::Vec};
use core::{cell::UnsafeCell, mem::offset_of, ptr};
use rustic_linux_compat::{
    LinuxRunArgs, RBusLinuxVfs, RBusTransport,
    elf_loader::{
        AuxvConfig, PAGE_SIZE, PHDR_SIZE, Relocation, build_sysv_stack, parse_linux_static_pie,
    },
    sandbox::{DispatchResult, LinuxMem, LinuxSandbox, LinuxVfs},
};
use rustic_sdk::{
    abi::process::SyscallTrapFrame,
    ipc::Endpoint,
    memory::raw,
    process,
    rbus::{CallRequest, CallResponse, RBusClient, RBusError},
    runtime, thread, time,
    vmo::Vmo,
};

rustic_sdk::entry!(run);

const GUEST_STACK_PAGES: u64 = 16; // 64 KiB
const TRAP_STACK_PAGES: u64 = 8; // 32 KiB

// Compile-time verification of SyscallTrapFrame field offsets used in `linux_trap_trampoline`.
const _: () = {
    assert!(offset_of!(SyscallTrapFrame, r15) == 0);
    assert!(offset_of!(SyscallTrapFrame, r14) == 8);
    assert!(offset_of!(SyscallTrapFrame, r13) == 16);
    assert!(offset_of!(SyscallTrapFrame, r12) == 24);
    assert!(offset_of!(SyscallTrapFrame, r11) == 32);
    assert!(offset_of!(SyscallTrapFrame, r10) == 40);
    assert!(offset_of!(SyscallTrapFrame, r9) == 48);
    assert!(offset_of!(SyscallTrapFrame, r8) == 56);
    assert!(offset_of!(SyscallTrapFrame, rdi) == 64);
    assert!(offset_of!(SyscallTrapFrame, rsi) == 72);
    assert!(offset_of!(SyscallTrapFrame, rbp) == 80);
    assert!(offset_of!(SyscallTrapFrame, rdx) == 88);
    assert!(offset_of!(SyscallTrapFrame, rcx) == 96);
    assert!(offset_of!(SyscallTrapFrame, rbx) == 104);
    assert!(offset_of!(SyscallTrapFrame, rax) == 112);
    assert!(offset_of!(SyscallTrapFrame, rip) == 120);
    assert!(offset_of!(SyscallTrapFrame, rsp) == 128);
    assert!(offset_of!(SyscallTrapFrame, rflags) == 136);
};

struct SyncCell<T>(UnsafeCell<T>);
// SAFETY: `/bin/linux-run.elf` is strictly single-threaded; `TRAP_CTX` and `RUNTIME`
// are initialized once before guest entry and accessed exclusively inside the
// non-reentrant one-shot syscall trap handler while guest execution is suspended.
unsafe impl<T> Sync for SyncCell<T> {}

static TRAP_CTX: SyncCell<SyscallTrapFrame> = SyncCell(UnsafeCell::new(SyscallTrapFrame {
    r15: 0,
    r14: 0,
    r13: 0,
    r12: 0,
    r11: 0,
    r10: 0,
    r9: 0,
    r8: 0,
    rdi: 0,
    rsi: 0,
    rbp: 0,
    rdx: 0,
    rcx: 0,
    rbx: 0,
    rax: 0,
    rip: 0,
    rsp: 0,
    rflags: 0,
}));

struct GuestRBus {
    client: RBusClient,
}

impl RBusTransport for GuestRBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        self.client.call(req)
    }
}

struct GuestMem {
    image_span: (u64, u64),
    guest_stack_span: (u64, u64),
    owned_mmaps: Vec<(u64, u64)>,
    rng_state: u64,
}

impl GuestMem {
    fn contains_range(&self, addr: u64, len: usize) -> bool {
        if len == 0 {
            return addr >= PAGE_SIZE;
        }
        let Some(end) = addr.checked_add(len as u64) else {
            return false;
        };
        let in_span = |(base, pages): (u64, u64)| {
            let span_end = base.saturating_add(pages.saturating_mul(PAGE_SIZE));
            addr >= base && end <= span_end
        };
        in_span(self.image_span)
            || in_span(self.guest_stack_span)
            || self.owned_mmaps.iter().copied().any(in_span)
    }

    fn splitmix64(&mut self) -> u64 {
        self.rng_state = self.rng_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl LinuxMem for GuestMem {
    fn read(&self, addr: u64, out: &mut [u8]) -> bool {
        if !self.contains_range(addr, out.len()) {
            return false;
        }
        if out.is_empty() {
            return true;
        }
        let src = ptr::with_exposed_provenance::<u8>(addr as usize);
        // SAFETY: `contains_range` verified `[addr .. addr + out.len())` lies strictly
        // inside a mapped guest-owned region disjoint from sandbox stack/heap `out`.
        unsafe {
            ptr::copy_nonoverlapping(src, out.as_mut_ptr(), out.len());
        }
        true
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> bool {
        if !self.contains_range(addr, data.len()) {
            return false;
        }
        if data.is_empty() {
            return true;
        }
        let dst = ptr::with_exposed_provenance_mut::<u8>(addr as usize);
        // SAFETY: `contains_range` verified `[addr .. addr + data.len())` lies strictly
        // inside a mapped guest-owned region disjoint from sandbox buffer `data`.
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
        }
        true
    }

    fn mmap_anon(&mut self, hint: u64, pages: u64, writable: bool) -> Option<u64> {
        let req = (hint != 0).then_some(hint);
        let base = raw::map(req, pages, writable).ok()?;
        self.owned_mmaps.push((base, pages));
        Some(base)
    }

    fn munmap(&mut self, addr: u64, pages: u64) -> bool {
        let Some(pos) = self
            .owned_mmaps
            .iter()
            .position(|&(b, p)| b == addr && p == pages)
        else {
            return false;
        };
        if raw::unmap(addr, pages).is_err() {
            return false;
        }
        self.owned_mmaps.swap_remove(pos);
        true
    }

    fn mprotect(&mut self, addr: u64, pages: u64, writable: bool, exec: bool) -> bool {
        if writable && exec {
            return false;
        }
        let Some(bytes) = pages.checked_mul(PAGE_SIZE) else {
            return false;
        };
        let Ok(len) = usize::try_from(bytes) else {
            return false;
        };
        if !self.contains_range(addr, len) {
            return false;
        }
        if exec {
            raw::protect_exec(addr, pages).is_ok()
        } else {
            raw::protect(addr, pages, writable).is_ok()
        }
    }

    fn set_fs_base(&mut self, addr: u64) -> bool {
        thread::set_fs_base(addr).is_ok()
    }

    fn console_write(&mut self, data: &[u8]) -> bool {
        runtime::console_write(data).is_ok()
    }

    fn clock_monotonic_ns(&self) -> u64 {
        time::monotonic_ns()
    }

    fn clock_realtime_ns(&self) -> u64 {
        time::wall_ns()
    }

    fn fill_random(&mut self, out: &mut [u8]) {
        self.rng_state ^= time::monotonic_ns().wrapping_mul(0x517c_c1b7_2722_0a95);
        for chunk in out.chunks_mut(8) {
            let word = self.splitmix64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

struct RuntimeState {
    sandbox: LinuxSandbox<RBusLinuxVfs<GuestRBus>>,
    mem: GuestMem,
    trap_stack_top: u64,
    ctx_va: u64,
}

static RUNTIME: SyncCell<Option<RuntimeState>> = SyncCell(UnsafeCell::new(None));

core::arch::global_asm!(
    ".section .text",
    ".global linux_trap_trampoline",
    "linux_trap_trampoline:",
    "cld",
    "push rdi",
    "sub rsp, 8",
    "call linux_trap_handler",
    "call linux_rearm_trap",
    "add rsp, 8",
    "pop rdi",
    "push qword ptr [rdi + 136]",
    "popfq",
    "mov r15, qword ptr [rdi + 0]",
    "mov r14, qword ptr [rdi + 8]",
    "mov r13, qword ptr [rdi + 16]",
    "mov r12, qword ptr [rdi + 24]",
    "mov r11, qword ptr [rdi + 32]",
    "mov r10, qword ptr [rdi + 40]",
    "mov r9,  qword ptr [rdi + 48]",
    "mov r8,  qword ptr [rdi + 56]",
    "mov rsi, qword ptr [rdi + 72]",
    "mov rbp, qword ptr [rdi + 80]",
    "mov rdx, qword ptr [rdi + 88]",
    "mov rbx, qword ptr [rdi + 104]",
    "mov rax, qword ptr [rdi + 112]",
    "mov rcx, qword ptr [rdi + 120]",
    "mov rsp, qword ptr [rdi + 128]",
    "mov rdi, qword ptr [rdi + 64]",
    "jmp rcx",
    ".global enter_linux_guest",
    "enter_linux_guest:",
    "mov rsp, rsi",
    "mov rax, rdi",
    "xor rbx, rbx",
    "xor rcx, rcx",
    "xor rdx, rdx",
    "xor rdi, rdi",
    "xor rsi, rsi",
    "xor rbp, rbp",
    "xor r8, r8",
    "xor r9, r9",
    "xor r10, r10",
    "xor r11, r11",
    "xor r12, r12",
    "xor r13, r13",
    "xor r14, r14",
    "xor r15, r15",
    "jmp rax",
);

unsafe extern "C" {
    fn linux_trap_trampoline();
    fn enter_linux_guest(entry: u64, guest_rsp: u64) -> !;
}

#[unsafe(no_mangle)]
extern "C" fn linux_trap_handler(ctx: *mut SyscallTrapFrame) {
    // SAFETY: `ctx` is `TRAP_CTX` populated by the kernel on syscall trap delivery,
    // and `RUNTIME` is exclusively owned by this single-threaded trap handler.
    let (frame, state_slot) = unsafe { (&mut *ctx, &mut *RUNTIME.0.get()) };
    let Some(state) = state_slot.as_mut() else {
        process::exit(126);
    };
    if let DispatchResult::Exit(code) = state.sandbox.dispatch_syscall(frame, &mut state.mem) {
        let _ = process::set_syscall_trap(0, 0, 0);
        let spans = state.mem.owned_mmaps.clone();
        let img = state.mem.image_span;
        let gst = state.mem.guest_stack_span;
        *state_slot = None;
        for (base, pages) in spans {
            let _ = raw::unmap(base, pages);
        }
        let _ = raw::unmap(img.0, img.1);
        let _ = raw::unmap(gst.0, gst.1);
        process::exit((code as u32 & 0xff) as u64);
    }
}

/// Re-arms the kernel's one-shot `SET_SYSCALL_TRAP` after all Rust drops inside
/// `linux_trap_handler` have completed, ensuring zero `syscall` instructions execute
/// between re-arming and jumping back into guest code.
#[unsafe(no_mangle)]
#[inline(never)]
extern "C" fn linux_rearm_trap() {
    // SAFETY: Single-threaded trap handler; `RUNTIME` is live and non-aliased here.
    let state = unsafe { (*RUNTIME.0.get()).as_ref() };
    let Some(state) = state else {
        process::exit(125);
    };
    let handler_rip = linux_trap_trampoline as *const () as usize as u64;
    if process::set_syscall_trap(handler_rip, state.ctx_va, state.trap_stack_top).is_err() {
        process::exit(125);
    }
}

fn write_console(msg: &str) {
    let _ = runtime::console_write(msg.as_bytes());
}

fn fail(msg: &str, code: u64) -> u64 {
    write_console("linux-run: ");
    write_console(msg);
    write_console("\n");
    code
}

fn read_arg_vmo(arg_vmo_handle: u64, arg_len: u64) -> Result<String, &'static str> {
    if arg_vmo_handle == 0 || arg_len == 0 {
        return Err("missing bootstrap arguments");
    }
    let vmo = Vmo::from_handle(arg_vmo_handle);
    let res = match vmo.map(false) {
        Ok(mapping) => {
            let slice = mapping.as_slice();
            let len = (arg_len as usize).min(slice.len());
            let decoded = core::str::from_utf8(&slice[..len])
                .map(String::from)
                .map_err(|_| "invalid UTF-8 bootstrap arguments");
            let _ = mapping.unmap();
            decoded
        }
        Err(_) => Err("failed to map bootstrap arg VMO"),
    };
    let _ = vmo.close();
    res
}

fn write_raw_bytes(dst_va: u64, src: &[u8]) {
    let dst = ptr::with_exposed_provenance_mut::<u8>(dst_va as usize);
    // SAFETY: Caller verified `dst_va..dst_va+src.len()` lies inside freshly mapped
    // writable guest image or stack pages disjoint from `src`.
    unsafe {
        ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
    }
}

fn prepare_guest(
    rbus_ep: u64,
    arg_vmo_handle: u64,
    arg_len: u64,
) -> Result<(u64, u64, u64, u64), (&'static str, u64)> {
    let raw_args = read_arg_vmo(arg_vmo_handle, arg_len).map_err(|m| (m, 2))?;
    let cli = LinuxRunArgs::parse(&raw_args).map_err(|m| (m, 2))?;
    let client = RBusClient::connect(rbus_ep).map_err(|_| ("RBus connect failed", 3))?;
    let mut vfs = RBusLinuxVfs::new(GuestRBus { client });
    let elf_bytes = vfs
        .read_file(&cli.bin_path)
        .map_err(|_| ("failed to read target Linux ELF binary", 4))?;
    let parsed = parse_linux_static_pie(&elf_bytes).map_err(|_| {
        (
            "target ELF rejected (requires static-PIE ET_DYN x86_64 W^X)",
            5,
        )
    })?;
    let image_base = raw::map(None, parsed.total_pages, true)
        .map_err(|_| ("failed to map guest image span", 6))?;
    let load_bias = image_base.wrapping_sub(parsed.min_page);

    for seg in &parsed.segments {
        if seg.filesz > 0 {
            let start = seg.offset as usize;
            let end = start + seg.filesz as usize;
            write_raw_bytes(load_bias.wrapping_add(seg.vaddr), &elf_bytes[start..end]);
        }
    }
    for rel in &parsed.relocations {
        if let Relocation::Relative { r_offset, r_addend } = *rel {
            let val = load_bias.wrapping_add(r_addend).to_le_bytes();
            write_raw_bytes(load_bias.wrapping_add(r_offset), &val);
        }
    }
    for seg in parsed.segments.iter().filter(|s| s.executable) {
        let Some(span) = seg.page_span(load_bias) else {
            let _ = raw::unmap(image_base, parsed.total_pages);
            return Err(("invalid RX segment span", 7));
        };
        if raw::protect_exec(span.base, span.pages).is_err() {
            let _ = raw::unmap(image_base, parsed.total_pages);
            return Err(("protect_exec failed on guest RX segment", 7));
        }
    }
    for rel in &parsed.relocations {
        if let Relocation::IRelative {
            r_offset,
            resolver_vaddr,
        } = *rel
        {
            let resolver_va = load_bias.wrapping_add(resolver_vaddr);
            // SAFETY: `parse_linux_static_pie` verified `resolver_vaddr` lies inside an
            // executable `PT_LOAD` segment now mapped hardware RX; `r_offset` lies in RW.
            let resolver: extern "C" fn() -> u64 =
                unsafe { core::mem::transmute(resolver_va as usize) };
            let resolved = resolver();
            write_raw_bytes(load_bias.wrapping_add(r_offset), &resolved.to_le_bytes());
        }
    }
    for seg in parsed
        .segments
        .iter()
        .filter(|s| !s.writable && !s.executable)
    {
        let Some(span) = seg.page_span(load_bias) else {
            continue;
        };
        for p in 0..span.pages {
            let page = span.base + p * PAGE_SIZE;
            let shared = parsed.segments.iter().any(|other| {
                (other.writable || other.executable)
                    && other
                        .page_span(load_bias)
                        .is_some_and(|os| page >= os.base && page < os.base + os.pages * PAGE_SIZE)
            });
            if !shared && raw::protect(page, 1, false).is_err() {
                let _ = raw::unmap(image_base, parsed.total_pages);
                return Err(("protect RO failed on guest RO segment", 7));
            }
        }
    }
    if let Some(relro) = parsed.relro_page_span(load_bias)
        && raw::protect(relro.base, relro.pages, false).is_err()
    {
        let _ = raw::unmap(image_base, parsed.total_pages);
        return Err(("protect RO failed on guest PT_GNU_RELRO", 7));
    }

    let Ok(guest_stack_base) = raw::map(None, GUEST_STACK_PAGES, true) else {
        let _ = raw::unmap(image_base, parsed.total_pages);
        return Err(("failed to map guest stack", 8));
    };
    let Ok(trap_stack_base) = raw::map(None, TRAP_STACK_PAGES, true) else {
        let _ = raw::unmap(guest_stack_base, GUEST_STACK_PAGES);
        let _ = raw::unmap(image_base, parsed.total_pages);
        return Err(("failed to map trap stack", 8));
    };

    let pid = process::id().unwrap_or(100);
    let mut mem = GuestMem {
        image_span: (image_base, parsed.total_pages),
        guest_stack_span: (guest_stack_base, GUEST_STACK_PAGES),
        owned_mmaps: Vec::new(),
        rng_state: time::monotonic_ns()
            ^ runtime::clock().wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ pid,
    };
    let mut random = [0u8; 16];
    mem.fill_random(&mut random);

    let entry_va = load_bias.wrapping_add(parsed.entry_vaddr);
    let aux = AuxvConfig {
        phdr: parsed.runtime_phdr(load_bias),
        phent: PHDR_SIZE as u64,
        phnum: u64::from(parsed.phnum),
        base: 0,
        entry: entry_va,
        random,
    };
    let guest_stack_top = guest_stack_base + GUEST_STACK_PAGES * PAGE_SIZE;
    let argv = cli.argv_slices();
    let home_env = alloc::format!("HOME={}", cli.scope_root);
    let envp = ["PATH=/bin", home_env.as_str()];
    let Ok(built_stack) = build_sysv_stack(
        guest_stack_top,
        (GUEST_STACK_PAGES * PAGE_SIZE) as usize,
        &argv,
        &envp,
        &aux,
    ) else {
        let _ = raw::unmap(trap_stack_base, TRAP_STACK_PAGES);
        let _ = raw::unmap(guest_stack_base, GUEST_STACK_PAGES);
        let _ = raw::unmap(image_base, parsed.total_pages);
        return Err(("failed to construct Linux SysV stack", 9));
    };
    write_raw_bytes(built_stack.initial_rsp, &built_stack.bytes);

    let trap_stack_top = trap_stack_base + TRAP_STACK_PAGES * PAGE_SIZE;
    let ctx_va = TRAP_CTX.0.get() as usize as u64;
    let sandbox = LinuxSandbox::new(vfs, &cli.scope_root, pid);
    // SAFETY: Single-threaded initialization prior to transferring control to guest.
    unsafe {
        *RUNTIME.0.get() = Some(RuntimeState {
            sandbox,
            mem,
            trap_stack_top,
            ctx_va,
        });
    }
    Ok((entry_va, built_stack.initial_rsp, ctx_va, trap_stack_top))
}

fn run(rbus_ep: u64, arg_vmo_handle: u64, arg_len: u64) -> u64 {
    if rbus_ep == 0 {
        return fail("missing RBus endpoint", 1);
    }
    let (entry_va, initial_rsp, ctx_va, trap_stack_top) =
        match prepare_guest(rbus_ep, arg_vmo_handle, arg_len) {
            Ok(v) => v,
            Err((msg, code)) => {
                if code == 2 {
                    let _ = Endpoint::from_bootstrap(rbus_ep).close();
                }
                return fail(msg, code);
            }
        };
    let handler_rip = linux_trap_trampoline as *const () as usize as u64;
    if process::set_syscall_trap(handler_rip, ctx_va, trap_stack_top).is_err() {
        return fail("SET_SYSCALL_TRAP registration failed", 10);
    }
    // SAFETY: `entry_va` is validated hardware RX inside the guest ELF, `initial_rsp`
    // is a 16-byte-aligned SysV stack inside the mapped guest stack, all temporary heap
    // buffers from `prepare_guest` are already dropped, and `SET_SYSCALL_TRAP` is armed.
    unsafe {
        enter_linux_guest(entry_va, initial_rsp);
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    let _ = process::set_syscall_trap(0, 0, 0);
    process::exit(127)
}
