// SPDX-License-Identifier: Apache-2.0
//! Scoped per-CPU Ring-0 <-> Ring-3 transition bridge.
//!
//! Each logical CPU stores its active stack-pinned `Exchange` pointer in its own
//! `CpuLocal::active_exchange` slot, allowing all online CPUs to execute Ring-3
//! threads concurrently without shared mutable statics or locks in the IRQ path.
use super::{super::percpu, frame::Frame};
use core::sync::atomic::Ordering;

pub(crate) struct Event {
    pub(crate) vector: u64,
    pub(crate) error: u64,
    pub(crate) address: u64,
}
struct Exchange {
    user: Frame,
    kernel: Frame,
    entered: bool,
    address: u64,
}

unsafe extern "C" {
    fn rustic_user_roundtrip();
}

/// Caller keeps IF=0 and a live user root active, with common upper kernel/stack
/// mappings. It must restore its kernel root after this synchronous return.
pub(crate) unsafe fn run(frame: &mut Frame) -> Event {
    assert!(frame.valid_user());
    frame.sanitize();
    let local = percpu::current().expect("per-CPU state initialized before user entry");
    let mut exchange = Exchange {
        user: *frame,
        kernel: Frame::default(),
        entered: false,
        address: 0,
    };
    // SAFETY: Per-CPU slot accessed only by the owning CPU while IF=0 or inside
    // its own synchronous trap/IRQ frame. `exchange` remains pinned on this CPU's
    // common kernel stack until `rustic_user_roundtrip()` returns, and no alias
    // outlives this call.
    unsafe {
        assert_eq!(
            local.active_exchange.load(Ordering::Relaxed),
            0,
            "nested user::run on same CPU"
        );
        local
            .active_exchange
            .store((&raw mut exchange) as u64, Ordering::Release);
        rustic_user_roundtrip();
        local.active_exchange.store(0, Ordering::Release);
    }
    local.user_slices.fetch_add(1, Ordering::Relaxed);
    *frame = exchange.user;
    Event {
        vector: frame.vector,
        error: frame.error,
        address: exchange.address,
    }
}

pub(super) fn dispatch(frame: &mut Frame) -> bool {
    // NMI/#DF/machine check remain kernel-terminal, including during user entry.
    if matches!(frame.vector, 2 | 8 | 18) {
        return false;
    }
    let Some(local) = percpu::current() else {
        return false;
    };
    let ptr = local.active_exchange.load(Ordering::Acquire) as *mut Exchange;
    if ptr.is_null() {
        return false;
    }
    // SAFETY: Interrupt gates enter with IF=0. Only this CPU's suspended `run()`
    // frame installed `ptr`, and no other CPU accesses this CPU's `active_exchange`.
    // NMI/#DF/#MC already returned `false` above.
    unsafe {
        let exchange = &mut *ptr;
        if frame.vector == 129 && frame.cs == 8 && !exchange.entered {
            exchange.kernel = *frame;
            exchange.entered = true;
            *frame = exchange.user;
            return true;
        }
        if frame.cs & 3 != 3 || !exchange.entered {
            return false;
        }
        exchange.user = *frame;
        core::arch::asm!("mov {}, cr2", out(reg) exchange.address, options(nomem, nostack, preserves_flags));
        *frame = exchange.kernel;
        true
    }
}
