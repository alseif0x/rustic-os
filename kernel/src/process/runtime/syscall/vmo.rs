// SPDX-License-Identifier: Apache-2.0
//! VMO capability syscalls (`24..=29`).
//!
//! Pure capability/refcount/window policy lives in `rustic_kernel::memory::vmo`;
//! this layer validates register arguments, resolves IPC channel peers for
//! `VMO_SHARE`, and coordinates atomic arch frame/page-table operations.

use crate::arch::memory::{Error as MemoryError, Memory, UserSpace};
use rustic_abi::ipc;
use rustic_abi::runtime::Error;
use rustic_abi::vmo as abi;
use rustic_kernel::{
    ipc::Broker,
    memory::vmo::{MemoryQuotas, VmoTable},
};

#[allow(clippy::too_many_arguments)]
pub(in super::super) fn dispatch(
    number: u64,
    args: [u64; 3],
    owner: u64,
    heap_pages: u64,
    space: &mut UserSpace,
    broker: &Broker,
    vmos: &mut VmoTable,
    memory: &mut Memory,
) -> u64 {
    let result = match number {
        abi::CREATE => create(args, owner, heap_pages, vmos, memory),
        abi::MAP => map(args, owner, space, vmos, memory),
        abi::UNMAP => unmap(args, owner, space, vmos, memory),
        abi::SHARE => share(args, owner, broker, vmos),
        abi::CLOSE => close(args, owner, vmos, memory),
        abi::INFO => info(args, owner, vmos),
        _ => Err(Error::Invalid),
    };
    result.unwrap_or_else(Error::code)
}

fn create(
    args: [u64; 3],
    owner: u64,
    heap_pages: u64,
    vmos: &mut VmoTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [pages, reserved1, reserved2] = args;
    if reserved1 != 0 || reserved2 != 0 {
        return Err(Error::Invalid);
    }
    let quotas = MemoryQuotas::for_ram_bytes(memory.usable_bytes());
    vmos.can_create_with_quotas(owner, pages, heap_pages, quotas)
        .map_err(Error::from)?;
    let frames = memory.alloc_vmo_frames(pages).map_err(|_| Error::Full)?;
    match vmos.create_or_return_with_quotas(owner, frames, heap_pages, quotas) {
        Ok(handle) => Ok(handle),
        Err((error, frames)) => {
            memory.release_vmo_frames(&frames);
            Err(error.into())
        }
    }
}

fn map(
    args: [u64; 3],
    owner: u64,
    space: &mut UserSpace,
    vmos: &mut VmoTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [handle, hint_raw, flags] = args;
    if !abi::map_flags_valid(flags) {
        return Err(Error::Invalid);
    }
    let hint = (hint_raw != 0).then_some(hint_raw);
    let writable = flags == abi::MAP_WRITE;
    let (base, frames) = vmos
        .prepare_map(owner, handle, hint, writable)
        .map_err(Error::from)?;
    let mapped = memory.map_vmo_pages(space, base, frames, writable);
    match mapped {
        Ok(()) => Ok(base),
        Err(error) => {
            vmos.rollback_map(owner, base);
            Err(match error {
                MemoryError::InvalidAddress | MemoryError::AlreadyMapped => Error::Address,
                _ => Error::Full,
            })
        }
    }
}

fn unmap(
    args: [u64; 3],
    owner: u64,
    space: &mut UserSpace,
    vmos: &mut VmoTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [base_addr, reserved1, reserved2] = args;
    if reserved1 != 0 || reserved2 != 0 {
        return Err(Error::Invalid);
    }
    let (base, pages, freed_frames) = vmos.unmap(owner, base_addr).map_err(Error::from)?;
    memory
        .unmap_vmo_pages(space, base, pages)
        .expect("VmoTable tracks exact mapped VMO pages");
    if let Some(frames) = freed_frames {
        memory.release_vmo_frames(&frames);
    }
    Ok(0)
}

fn share(args: [u64; 3], owner: u64, broker: &Broker, vmos: &mut VmoTable) -> Result<u64, Error> {
    let [vmo_handle, channel_handle, rights_raw] = args;
    if !abi::rights_valid(rights_raw) {
        return Err(Error::Denied);
    }
    match broker.check(owner, channel_handle, ipc::WRITE) {
        Ok(()) => {}
        Err(ipc::Error::Handle) => return Err(Error::NotFound),
        Err(ipc::Error::Denied) => return Err(Error::Denied),
        Err(_) => return Err(Error::Invalid),
    }
    let peer = broker.peer_of(owner, channel_handle).ok_or(Error::Closed)?;
    vmos.share(owner, vmo_handle, peer, rights_raw as u8)
        .map_err(Error::from)
}

fn close(
    args: [u64; 3],
    owner: u64,
    vmos: &mut VmoTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [handle, reserved1, reserved2] = args;
    if reserved1 != 0 || reserved2 != 0 {
        return Err(Error::Invalid);
    }
    if let Some(frames) = vmos.close(owner, handle).map_err(Error::from)? {
        memory.release_vmo_frames(&frames);
    }
    Ok(0)
}

fn info(args: [u64; 3], owner: u64, vmos: &VmoTable) -> Result<u64, Error> {
    let [handle, reserved1, reserved2] = args;
    if reserved1 != 0 || reserved2 != 0 {
        return Err(Error::Invalid);
    }
    vmos.info(owner, handle).map_err(Error::from)
}
