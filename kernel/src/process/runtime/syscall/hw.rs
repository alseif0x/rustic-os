// SPDX-License-Identifier: Apache-2.0
//! Ring-3 hardware-capability syscalls (`36..=43`, `48..=51`, `61..=62`, `64`).
//!
//! Pure PCIe claim and MMIO/DMA window policy lives in `rustic_kernel::hw`;
//! this layer enforces the process's `allow_device` capability gate (and permits
//! read-only diagnostics `KLOG_READ`/`PCI_LIST` for the authenticated bootstrap
//! supervisor without granting device-mutation capabilities), validates
//! register arguments and user buffers, and coordinates atomic arch ECAM/MMIO/DMA
//! operations with full rollback on error.

use super::super::record::Process;
use crate::arch::{
    apic,
    interrupts::dispatch as irq_dispatch,
    iommu,
    memory::{Error as MemoryError, Memory, UserSpace},
    pcie,
};
use alloc::{vec, vec::Vec};
use rustic_abi::hw as abi;
use rustic_abi::runtime::Error;
use rustic_kernel::{
    acpi::McfgEntry,
    hw::{HwTable, IrqMode},
    klog::KLOG_CAPACITY,
};

const PCI_CMD_MEMORY_SPACE: u16 = 0x0002;
const PCI_CMD_BUS_MASTER: u16 = 0x0004;
const PCI_CMD_INTX_DISABLE: u16 = 0x0400;
const COPY_CHUNK: usize = 4096;
const MAX_PCI_LIST_ENTRIES_PER_CALL: usize = 128;

pub(in super::super) fn dispatch(
    number: u64,
    process: &mut Process,
    owner: u64,
    is_supervisor: bool,
    hw: &mut HwTable,
    mcfg: &[McfgEntry],
    memory: &mut Memory,
) -> u64 {
    let is_read_only_diag = matches!(number, abi::KLOG_READ | abi::PCI_LIST);
    if !process.allow_device && !(is_read_only_diag && is_supervisor) {
        return Error::Denied.code();
    }
    let args = process.frame.arguments();
    let space = &mut process.space;
    let result = match number {
        abi::PCI_FIND => pci_find(args, owner, hw, memory),
        abi::PCI_INFO => pci_info(args, owner, space, hw, memory),
        abi::PCI_ENABLE => pci_enable(args, owner, hw, mcfg, memory),
        abi::MMIO_MAP => mmio_map(args, owner, space, hw, memory),
        abi::DMA_ALLOC => dma_alloc(args, owner, space, hw, memory),
        abi::DEVICE_RELEASE => device_release(args, owner, space, hw, mcfg, memory),
        abi::FB_INFO => fb_info(args, space, hw, memory),
        abi::FB_MAP => fb_map(args, owner, space, hw, memory),
        abi::IRQ_BIND => irq_bind(args, owner, hw, mcfg, memory),
        abi::IRQ_ACK => irq_ack(args, owner, hw),
        abi::PORT_IN8 => port_in8(args),
        abi::PORT_OUT8 => port_out8(args),
        abi::KLOG_READ => klog_read(args, space, memory),
        abi::PCI_LIST => pci_list(args, space, hw, memory),
        abi::PCI_RESET => pci_reset(args, owner, hw, mcfg, memory),
        _ => Err(Error::Invalid),
    };
    result.unwrap_or_else(Error::code)
}

fn pci_find(
    args: [u64; 3],
    owner: u64,
    hw: &mut HwTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [packed_id, index_raw, reserved] = args;
    if reserved != 0 {
        return Err(Error::Invalid);
    }
    let (vendor_id, device_id) = abi::unpack_vendor_device(packed_id).ok_or(Error::Invalid)?;
    let index = usize::try_from(index_raw).map_err(|_| Error::NotFound)?;
    let handle = hw
        .find_and_claim(owner, vendor_id, device_id, index)
        .map_err(Error::from)?;
    let bdf = hw.resolve_bdf(owner, handle).map_err(Error::from)?;
    if iommu::bind_owner_device(memory, owner, bdf.bus, bdf.device, bdf.function).is_err() {
        let _ = hw.release_device(owner, handle);
        return Err(Error::Full);
    }
    Ok(handle)
}

fn pci_info(
    args: [u64; 3],
    owner: u64,
    space: &UserSpace,
    hw: &HwTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [handle, out_buf_va, out_len] = args;
    if out_len < abi::PciDeviceInfo::ENCODED_LEN as u64 {
        return Err(Error::Size);
    }
    let info = hw.device_info(owner, handle).map_err(Error::from)?;
    let bytes = info.encode();
    memory
        .copy_to_user(space, out_buf_va, &bytes)
        .map_err(|_| Error::Address)?;
    Ok(bytes.len() as u64)
}

fn pci_enable(
    args: [u64; 3],
    owner: u64,
    hw: &HwTable,
    mcfg: &[McfgEntry],
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [handle, flags, reserved] = args;
    if reserved != 0 || !abi::enable_flags_valid(flags) {
        return Err(Error::Invalid);
    }
    let bdf = hw.resolve_bdf(owner, handle).map_err(Error::from)?;
    let mut set_bits = 0u16;
    if flags & abi::ENABLE_MEM != 0 {
        set_bits |= PCI_CMD_MEMORY_SPACE;
    }
    if flags & abi::ENABLE_BUS_MASTER != 0 {
        set_bits |= PCI_CMD_BUS_MASTER;
    }
    if flags & abi::DISABLE_INTX != 0 {
        set_bits |= PCI_CMD_INTX_DISABLE;
    }
    if flags & abi::ENABLE_MEM != 0 {
        pcie::power_up(bdf);
    }
    if set_bits != 0 {
        pcie::set_command_bits(memory, mcfg, bdf, set_bits, 0);
    }
    Ok(0)
}

fn mmio_map(
    args: [u64; 3],
    owner: u64,
    space: &mut UserSpace,
    hw: &mut HwTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [handle, bar_raw, reserved] = args;
    if reserved != 0 {
        return Err(Error::Invalid);
    }
    let bar_index = u8::try_from(bar_raw).map_err(|_| Error::Invalid)?;
    let (va_base, phys_base, pages) = hw
        .prepare_mmio_map(owner, handle, bar_index)
        .map_err(Error::from)?;
    match memory.map_user_mmio(space, va_base, phys_base, pages) {
        Ok(()) => Ok(va_base),
        Err(error) => {
            hw.rollback_mmio_map(owner, va_base);
            Err(match error {
                MemoryError::InvalidAddress | MemoryError::AlreadyMapped => Error::Address,
                _ => Error::Full,
            })
        }
    }
}

fn dma_alloc(
    args: [u64; 3],
    owner: u64,
    space: &mut UserSpace,
    hw: &mut HwTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [pages, out_phys_va, reserved] = args;
    if reserved != 0 {
        return Err(Error::Invalid);
    }
    if !abi::dma_pages_valid(pages) {
        return Err(Error::Size);
    }
    memory
        .validate_buffer(space, out_phys_va, 8, true)
        .map_err(|_| Error::Address)?;
    let va_base = hw.reserve_dma(owner, pages).map_err(Error::from)?;
    let phys_base = memory
        .alloc_user_dma_for_owner(owner, space, va_base, pages)
        .map_err(|error| match error {
            MemoryError::InvalidAddress | MemoryError::AlreadyMapped => Error::Address,
            _ => Error::Full,
        })?;
    let copied = memory.copy_to_user(space, out_phys_va, &phys_base.to_le_bytes());
    if copied.is_err() {
        memory
            .free_user_dma_for_owner(owner, space, va_base, phys_base, pages)
            .expect("rollback user DMA after failed physical address copy");
        return Err(Error::Address);
    }
    if let Err(error) = hw.commit_dma(owner, va_base, phys_base, pages) {
        memory
            .free_user_dma_for_owner(owner, space, va_base, phys_base, pages)
            .expect("rollback user DMA after failed table commit");
        return Err(error.into());
    }
    Ok(va_base)
}

fn device_release(
    args: [u64; 3],
    owner: u64,
    space: &mut UserSpace,
    hw: &mut HwTable,
    mcfg: &[McfgEntry],
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [handle, reserved1, reserved2] = args;
    if reserved1 != 0 || reserved2 != 0 {
        return Err(Error::Invalid);
    }
    let (bdf, irq_teardowns, mmio_ranges) =
        hw.release_device(owner, handle).map_err(Error::from)?;
    for td in irq_teardowns {
        if td.is_msi {
            pcie::disable_msi(memory, mcfg, td.bdf, td.cap_offset);
        } else {
            pcie::disable_msix(memory, mcfg, td.bdf, td.cap_offset);
        }
        irq_dispatch::reset_msix_slot(td.vector_slot);
    }
    pcie::set_command_bits(memory, mcfg, bdf, 0, PCI_CMD_BUS_MASTER);
    iommu::unbind_owner_device(memory, owner, bdf.bus, bdf.device, bdf.function);
    for (va_base, pages) in mmio_ranges {
        memory
            .unmap_user_mmio(space, va_base, pages)
            .expect("HwTable tracks exact mapped user MMIO pages");
    }
    Ok(0)
}

fn fb_info(
    args: [u64; 3],
    space: &UserSpace,
    hw: &HwTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [out_buf_va, out_len, reserved] = args;
    if reserved != 0 {
        return Err(Error::Invalid);
    }
    if out_len < abi::FramebufferInfo::ENCODED_LEN as u64 {
        return Err(Error::Size);
    }
    let info = hw.framebuffer_info().ok_or(Error::NotFound)?;
    let bytes = info.encode();
    memory
        .copy_to_user(space, out_buf_va, &bytes)
        .map_err(|_| Error::Address)?;
    Ok(bytes.len() as u64)
}

fn fb_map(
    args: [u64; 3],
    owner: u64,
    space: &mut UserSpace,
    hw: &mut HwTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    if args != [0; 3] {
        return Err(Error::Invalid);
    }
    let (va_base, phys_base, pages) = hw.prepare_fb_map(owner).map_err(Error::from)?;
    match memory.map_user_framebuffer(space, va_base, phys_base, pages) {
        Ok(()) => {
            crate::drivers::fb_console::release_to_userspace();
            Ok(va_base)
        }
        Err(error) => {
            hw.rollback_fb_map(owner, va_base);
            Err(match error {
                MemoryError::InvalidAddress | MemoryError::AlreadyMapped => Error::Address,
                _ => Error::Full,
            })
        }
    }
}

fn irq_bind(
    args: [u64; 3],
    owner: u64,
    hw: &mut HwTable,
    mcfg: &[McfgEntry],
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [dev_handle, entry_raw, flags] = args;
    if !abi::irq_bind_flags_valid(flags) {
        return Err(Error::Invalid);
    }
    let entry_index = u16::try_from(entry_raw).map_err(|_| Error::Invalid)?;
    let prefer_msi = (flags & abi::IRQ_BIND_PREFER_MSI) != 0;
    let plan = hw
        .prepare_irq_bind_with_flags(owner, dev_handle, entry_index, prefer_msi)
        .map_err(Error::from)?;
    irq_dispatch::reset_msix_slot(plan.vector_slot);
    let dest_apic = apic::lapic_id();
    let programmed = match plan.mode {
        IrqMode::Msix {
            cap_offset,
            entry_phys,
        } => pcie::program_msix_entry(
            memory,
            mcfg,
            plan.bdf,
            cap_offset,
            entry_phys,
            dest_apic,
            plan.vector,
        ),
        IrqMode::Msi {
            cap_offset,
            is_64bit,
            msix_cap_offset,
        } => {
            if let Some(msix_off) = msix_cap_offset {
                pcie::disable_msix(memory, mcfg, plan.bdf, msix_off);
            }
            pcie::program_msi(
                memory,
                mcfg,
                plan.bdf,
                cap_offset,
                is_64bit,
                dest_apic,
                plan.vector,
            )
        }
    };
    if programmed.is_err() {
        hw.rollback_irq_bind(owner, plan.irq_handle);
        return Err(Error::Address);
    }
    Ok(plan.irq_handle)
}

fn irq_ack(args: [u64; 3], owner: u64, hw: &mut HwTable) -> Result<u64, Error> {
    let [irq_handle, reserved1, reserved2] = args;
    if reserved1 != 0 || reserved2 != 0 {
        return Err(Error::Invalid);
    }
    let (vector_slot, _) = hw.resolve_irq(owner, irq_handle).map_err(Error::from)?;
    let observed = irq_dispatch::msix_count(vector_slot);
    hw.ack_irq(owner, irq_handle, observed).map_err(Error::from)
}

fn port_in8(args: [u64; 3]) -> Result<u64, Error> {
    let [port_raw, reserved1, reserved2] = args;
    if reserved1 != 0 || reserved2 != 0 {
        return Err(Error::Invalid);
    }
    let port = u16::try_from(port_raw).map_err(|_| Error::Denied)?;
    crate::arch::ps2_read_u8(port)
        .map(u64::from)
        .ok_or(Error::Denied)
}

fn port_out8(args: [u64; 3]) -> Result<u64, Error> {
    let [port_raw, value_raw, reserved] = args;
    if reserved != 0 {
        return Err(Error::Invalid);
    }
    let port = u16::try_from(port_raw).map_err(|_| Error::Denied)?;
    let value = u8::try_from(value_raw).map_err(|_| Error::Invalid)?;
    if crate::arch::ps2_write_u8(port, value) {
        Ok(0)
    } else {
        Err(Error::Denied)
    }
}

fn validate_user_writable(
    memory: &Memory,
    space: &UserSpace,
    base: u64,
    len: usize,
) -> Result<(), Error> {
    let mut offset = 0usize;
    while offset < len {
        let chunk = (len - offset).min(COPY_CHUNK);
        let addr = base.checked_add(offset as u64).ok_or(Error::Address)?;
        memory
            .validate_buffer(space, addr, chunk, true)
            .map_err(|_| Error::Address)?;
        offset += chunk;
    }
    Ok(())
}

fn copy_to_user_chunked(
    memory: &mut Memory,
    space: &UserSpace,
    base: u64,
    bytes: &[u8],
) -> Result<(), Error> {
    validate_user_writable(memory, space, base, bytes.len())?;
    let mut offset = 0usize;
    while offset < bytes.len() {
        let chunk = (bytes.len() - offset).min(COPY_CHUNK);
        let addr = base.checked_add(offset as u64).ok_or(Error::Address)?;
        memory
            .copy_to_user(space, addr, &bytes[offset..offset + chunk])
            .map_err(|_| Error::Address)?;
        offset += chunk;
    }
    Ok(())
}

fn klog_read(args: [u64; 3], space: &UserSpace, memory: &mut Memory) -> Result<u64, Error> {
    let [out_buf_va, out_len_raw, flags] = args;
    if flags != 0 {
        return Err(Error::Invalid);
    }
    if out_len_raw == 0 {
        return Ok(0);
    }
    let cap = usize::try_from(out_len_raw)
        .unwrap_or(KLOG_CAPACITY)
        .min(KLOG_CAPACITY);
    validate_user_writable(memory, space, out_buf_va, cap)?;
    let mut scratch = vec![0u8; cap];
    let copied = crate::drivers::klog::read_tail(&mut scratch);
    if copied > 0 {
        copy_to_user_chunked(memory, space, out_buf_va, &scratch[..copied])?;
    }
    Ok(copied as u64)
}

fn pci_list(
    args: [u64; 3],
    space: &UserSpace,
    hw: &HwTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [out_buf_va, out_len_raw, start_index_raw] = args;
    let entry_len = abi::PciListEntry::ENCODED_LEN;
    if out_len_raw < entry_len as u64 {
        return Err(Error::Size);
    }
    let max_entries = usize::try_from(out_len_raw / entry_len as u64)
        .unwrap_or(MAX_PCI_LIST_ENTRIES_PER_CALL)
        .min(MAX_PCI_LIST_ENTRIES_PER_CALL);
    let validated_bytes = max_entries * entry_len;
    validate_user_writable(memory, space, out_buf_va, validated_bytes)?;

    let start = usize::try_from(start_index_raw).unwrap_or(usize::MAX);
    let entries = hw.pci_list_entries();
    if start >= entries.len() {
        return Ok(0);
    }
    let end = entries.len().min(start.saturating_add(max_entries));
    let slice = &entries[start..end];
    let mut encoded = Vec::with_capacity(slice.len() * entry_len);
    for entry in slice {
        encoded.extend_from_slice(&entry.encode());
    }
    copy_to_user_chunked(memory, space, out_buf_va, &encoded)?;
    Ok(encoded.len() as u64)
}

fn pci_reset(
    args: [u64; 3],
    owner: u64,
    hw: &HwTable,
    mcfg: &[McfgEntry],
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [handle, reserved1, reserved2] = args;
    if reserved1 != 0 || reserved2 != 0 {
        return Err(Error::Invalid);
    }
    let bdf = hw.resolve_bdf(owner, handle).map_err(Error::from)?;
    let ran = pcie::function_level_reset(memory, mcfg, bdf);
    Ok(u64::from(ran))
}
