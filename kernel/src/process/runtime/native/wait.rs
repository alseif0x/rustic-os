// SPDX-License-Identifier: Apache-2.0
use super::super::{
    record::{Pending, Process},
    syscall::Action,
};
use crate::arch::{
    interrupts::{self, dispatch as irq_dispatch},
    memory::Memory,
};
use rustic_abi::runtime::{Error, MAX_WAIT_HANDLES};
use rustic_kernel::{hw::HwTable, ipc::Broker};
pub(in super::super) fn readiness(
    broker: &Broker,
    hw: &HwTable,
    owner: u64,
    handles: &[u64],
    deadline: u64,
) -> Option<u64> {
    // Validate every token even when an earlier handle is already ready.
    let mut ready = false;
    for &h in handles {
        if HwTable::is_irq_handle(h) {
            match hw.resolve_irq(owner, h) {
                Ok((slot, acked)) => {
                    if irq_dispatch::msix_count(slot) > acked {
                        ready = true;
                    }
                }
                Err(_) => return Some(Error::Invalid.code()),
            }
            continue;
        }
        match broker.peek(owner, h) {
            Ok(_) => ready = true,
            Err(rustic_abi::ipc::Error::WouldBlock) => {}
            Err(rustic_abi::ipc::Error::Closed) => return Some(Error::Closed.code()),
            Err(_) => return Some(Error::Invalid.code()),
        }
    }
    (ready || interrupts::ticks() >= deadline).then_some(0)
}
pub(in super::super) fn dispatch(
    p: &Process,
    broker: &Broker,
    hw: &HwTable,
    owner: u64,
    memory: &Memory,
) -> Action {
    let [address, count, timeout] = p.frame.arguments();
    if count == 0 || count > MAX_WAIT_HANDLES as u64 || timeout > 1000 {
        return Action::Return(Error::Size.code());
    }
    let mut bytes = [0; MAX_WAIT_HANDLES * 8];
    if memory
        .copy_from_user(&p.space, address, &mut bytes[..count as usize * 8])
        .is_err()
    {
        return Action::Return(Error::Address.code());
    }
    let mut handles = [0; MAX_WAIT_HANDLES];
    for (h, b) in handles.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *h = u64::from_le_bytes(*b);
    }
    let deadline = interrupts::ticks().saturating_add(timeout);
    match readiness(broker, hw, owner, &handles[..count as usize], deadline) {
        Some(n) => Action::Return(n),
        None => Action::Block(Pending::Any {
            handles,
            count: count as usize,
            deadline,
        }),
    }
}
