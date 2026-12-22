// SPDX-License-Identifier: Apache-2.0
//! Per-CPU ring-0 GDT/TSS, emergency double-fault stacks, and kernel entry stacks.
use super::super::percpu::{self, MAX_CPUS};
use core::mem::size_of;

const AP_SLOTS: usize = MAX_CPUS - 1;
const GDT_TEMPLATE: [u64; 8] = [
    0,
    0x00af_9a00_0000_ffff,
    0x00cf_9200_0000_ffff,
    0,
    0x00cf_f200_0000_ffff,
    0x00af_fa00_0000_ffff,
    0,
    0,
];

#[repr(C, packed)]
struct Tss {
    reserved0: u32,
    rsp: [u64; 3],
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    iomap: u16,
}

const _: () = assert!(size_of::<Tss>() == 104);

impl Tss {
    const EMPTY: Self = Self {
        reserved0: 0,
        rsp: [0; 3],
        reserved1: 0,
        ist: [0; 7],
        reserved2: 0,
        reserved3: 0,
        iomap: size_of::<Self>() as u16,
    };
}

#[repr(C, align(4096))]
struct Stack {
    guard: [u8; 4096],
    usable: [u8; 16 * 1024],
}

impl Stack {
    const EMPTY: Self = Self {
        guard: [0; 4096],
        usable: [0; 16 * 1024],
    };
}

// BSP stacks remain dedicated static symbols so `bootstrap::build` guard unmapping
// and the `MemoryGuard` fault fixture keep their exact addresses.
static mut STACK: Stack = Stack::EMPTY;
static mut USER_STACK: Stack = Stack::EMPTY;
static mut TSS: Tss = Tss::EMPTY;
static mut GDT: [u64; 8] = GDT_TEMPLATE;

static mut AP_STACKS: [Stack; AP_SLOTS] = [Stack::EMPTY; AP_SLOTS];
static mut AP_USER_STACKS: [Stack; AP_SLOTS] = [Stack::EMPTY; AP_SLOTS];
static mut AP_TSS: [Tss; AP_SLOTS] = [Tss::EMPTY; AP_SLOTS];
static mut AP_GDT: [[u64; 8]; AP_SLOTS] = [GDT_TEMPLATE; AP_SLOTS];

#[repr(C, packed)]
pub(super) struct Descriptor {
    pub(super) limit: u16,
    pub(super) base: u64,
}

pub(super) fn emergency_contains(address: usize) -> bool {
    let start = core::ptr::addr_of!(STACK) as usize;
    if (start + 4096..start + size_of::<Stack>()).contains(&address) {
        return true;
    }
    let ap_base = core::ptr::addr_of!(AP_STACKS) as usize;
    let stride = size_of::<Stack>();
    for slot in 0..AP_SLOTS {
        let base = ap_base + slot * stride;
        if (base + 4096..base + stride).contains(&address) {
            return true;
        }
    }
    false
}

pub(super) fn emergency_guard() -> u64 {
    core::ptr::addr_of!(STACK) as u64
}

/// Populate one CPU's TSS + GDT TSS descriptor and load CS/DS/ES/SS/FS/GS/TR.
///
/// # Safety
/// Caller executes at ring 0 with IF=0 and exclusively owns `tss` and `gdt`,
/// which must be valid `'static` pointers alongside 16-byte aligned mapped stacks.
unsafe fn install_gdt_and_tss(tss: *mut Tss, gdt: *mut [u64; 8], ist_top: u64, user_top: u64) {
    let base = tss as u64;
    let limit = (size_of::<Tss>() - 1) as u64;
    // SAFETY: Caller guarantees exclusive per-CPU ownership with IF=0, valid
    // `'static` storage, and no aliasing references to packed/static fields.
    unsafe {
        core::ptr::addr_of_mut!((*tss).rsp).write_unaligned([user_top, 0, 0]);
        core::ptr::addr_of_mut!((*tss).ist).write_unaligned([ist_top, 0, 0, 0, 0, 0, 0]);
        core::ptr::addr_of_mut!((*tss).iomap).write_unaligned(size_of::<Tss>() as u16);
        let entries = gdt.cast::<u64>();
        entries.add(6).write(
            limit | ((base & 0xff_ffff) << 16) | (0x89 << 40) | ((base & 0xff00_0000) << 32),
        );
        entries.add(7).write(base >> 32);
        let descriptor = Descriptor {
            limit: (size_of::<[u64; 8]>() - 1) as u16,
            base: gdt as u64,
        };
        core::arch::asm!(
            "lgdt [{table}]",
            "push 0x08",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            "2:",
            "mov ax, 0x10",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "xor eax, eax",
            "mov fs, ax",
            "mov gs, ax",
            "mov ax, 0x30",
            "ltr ax",
            table = in(reg) &descriptor,
            out("rax") _,
        );
    }
}

/// Called exactly once, by BSP initialization with IF=0, before any IDT uses this TSS.
pub(super) unsafe fn initialize() {
    let stack_top = core::ptr::addr_of!(STACK) as u64 + size_of::<Stack>() as u64;
    // SAFETY: Unique bootstrap owner with IF=0; BSP tables and emergency/entry
    // stacks are resident `'static` storage that remain mapped forever.
    unsafe {
        install_gdt_and_tss(
            core::ptr::addr_of_mut!(TSS),
            core::ptr::addr_of_mut!(GDT),
            stack_top,
            user_stack_top(),
        );
    }
}

/// Load the dedicated GDT/TSS for application processor `cpu_index` and record
/// its kernel entry stack top in `CpuLocal.kernel_rsp`.
///
/// # Safety
/// Called once per unique AP `cpu_index` (`1..MAX_CPUS`) at ring 0 with IF=0
/// before loading IDT, enabling SYSCALL, or unmasking interrupts on that AP.
pub(crate) unsafe fn initialize_ap(cpu_index: usize) {
    assert!(
        (1..MAX_CPUS).contains(&cpu_index),
        "AP cpu_index out of range"
    );
    let slot = cpu_index - 1;
    let stride = size_of::<Stack>() as u64;
    let ist_top = core::ptr::addr_of!(AP_STACKS) as u64 + (slot as u64 + 1) * stride;
    let user_top = core::ptr::addr_of!(AP_USER_STACKS) as u64 + (slot as u64 + 1) * stride;
    // SAFETY: Each `slot` belongs exclusively to its AP with IF=0; `AP_TSS[slot]`,
    // `AP_GDT[slot]`, and both AP stacks are disjoint `'static` kernel storage.
    unsafe {
        let tss = core::ptr::addr_of_mut!(AP_TSS).cast::<Tss>().add(slot);
        let gdt = core::ptr::addr_of_mut!(AP_GDT).cast::<[u64; 8]>().add(slot);
        install_gdt_and_tss(tss, gdt, ist_top, user_top);
    }
    percpu::set_kernel_rsp(cpu_index, user_top);
}

pub(super) fn user_stack_top() -> u64 {
    core::ptr::addr_of!(USER_STACK) as u64 + size_of::<Stack>() as u64
}

pub(super) fn user_guard() -> u64 {
    core::ptr::addr_of!(USER_STACK) as u64
}
