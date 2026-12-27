// SPDX-License-Identifier: Apache-2.0
use super::segments::Descriptor;
use core::mem::size_of;

#[derive(Clone, Copy)]
#[repr(C)]
struct Gate {
    low: u16,
    selector: u16,
    ist: u8,
    flags: u8,
    middle: u16,
    high: u32,
    reserved: u32,
}

const _: () = assert!(size_of::<Gate>() == 16);

impl Gate {
    const EMPTY: Self = Self {
        low: 0,
        selector: 0,
        ist: 0,
        flags: 0,
        middle: 0,
        high: 0,
        reserved: 0,
    };

    fn new(address: u64, ist: u8) -> Self {
        Self {
            low: address as u16,
            selector: 8,
            ist,
            flags: 0x8e,
            middle: (address >> 16) as u16,
            high: (address >> 32) as u32,
            reserved: 0,
        }
    }
}

static mut IDT: [Gate; 256] = [Gate::EMPTY; 256];

unsafe extern "C" {
    static rustic_isr_table: [u64; 48];
    static rustic_msix_table: [u64; 32];
    fn rustic_isr_default();
    fn rustic_isr_128();
    fn rustic_isr_129();
    fn rustic_isr_250();
    fn rustic_isr_251();
    fn rustic_isr_252();
    fn rustic_isr_253();
    fn rustic_isr_254();
    fn rustic_isr_255();
}

/// Unique bootstrap caller, IF=0, owned GDT/TSS already loaded.
pub(super) unsafe fn initialize() {
    // SAFETY: No live references or interrupt readers while initializing. Assembly
    // provides exactly 48 addresses; all 256 gates target resident ring-0 code.
    unsafe {
        for vector in 0..256 {
            let address = if vector < 48 {
                rustic_isr_table[vector]
            } else {
                rustic_isr_default as *const () as u64
            };
            core::ptr::addr_of_mut!(IDT[vector]).write(Gate::new(address, u8::from(vector == 8)));
        }
        for (offset, &stub) in rustic_msix_table.iter().enumerate() {
            core::ptr::addr_of_mut!(IDT[64 + offset]).write(Gate::new(stub, 0));
        }
        let mut syscall = Gate::new(rustic_isr_128 as *const () as u64, 0);
        syscall.flags = 0xee; // Interrupt gate DPL=3, the only user-callable gate.
        core::ptr::addr_of_mut!(IDT[128]).write(syscall);
        core::ptr::addr_of_mut!(IDT[129]).write(Gate::new(rustic_isr_129 as *const () as u64, 0));
        core::ptr::addr_of_mut!(IDT[250]).write(Gate::new(rustic_isr_250 as *const () as u64, 0));
        core::ptr::addr_of_mut!(IDT[251]).write(Gate::new(rustic_isr_251 as *const () as u64, 0));
        core::ptr::addr_of_mut!(IDT[252]).write(Gate::new(rustic_isr_252 as *const () as u64, 0));
        core::ptr::addr_of_mut!(IDT[253]).write(Gate::new(rustic_isr_253 as *const () as u64, 0));
        core::ptr::addr_of_mut!(IDT[254]).write(Gate::new(rustic_isr_254 as *const () as u64, 0));
        core::ptr::addr_of_mut!(IDT[255]).write(Gate::new(rustic_isr_255 as *const () as u64, 0));
        load_idt();
    }
}

/// Load the shared resident IDT into the calling CPU's IDTR.
///
/// # Safety
/// Caller executes at ring 0 with IF=0 after BSP `initialize()` populated `IDT`
/// and after this CPU's owned GDT/TSS are installed.
pub(crate) unsafe fn load_idt() {
    let descriptor = Descriptor {
        limit: (size_of::<[Gate; 256]>() - 1) as u16,
        base: core::ptr::addr_of!(IDT) as u64,
    };
    // SAFETY: `IDT` is resident for the kernel lifetime, read-only after BSP
    // initialization, and every gate points to valid ring-0 stub code.
    unsafe {
        core::arch::asm!("lidt [{}]", in(reg) &descriptor, options(readonly, nostack));
    }
}

/// Deliberate terminal fixture: a fault during #GP delivery escalates to #DF.
pub(super) unsafe fn invalidate_gp() {
    // SAFETY: Fixture has IF=0 and never resumes normal execution; no references alias.
    unsafe { core::ptr::addr_of_mut!(IDT[13].flags).write(0) };
}
