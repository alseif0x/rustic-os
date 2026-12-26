// SPDX-License-Identifier: Apache-2.0
//! Ring-3 Intel VT-x hypervisor capability syscalls (`52..=56`, `M71`).
//!
//! Enforces the calling process's `allow_device` capability gate, pins VMO guest RAM
//! frames in `VmoTable`, populates 4-level EPT entries in `arch::vmx::ept`, and runs
//! bounded vCPU slices via `arch::vmx::run_vcpu` with zero frame leaks.

use super::super::record::Process;
use crate::arch::{
    iommu,
    memory::{Memory, UserSpace},
    vmx,
};
use rustic_abi::runtime::Error;
use rustic_abi::vm as abi;
use rustic_kernel::{hw::HwTable, memory::vmo::VmoTable, vm::VmTable};

pub(in super::super) fn dispatch(
    number: u64,
    process: &mut Process,
    owner: u64,
    vmos: &mut VmoTable,
    hw: &HwTable,
    vms: &mut VmTable,
    memory: &mut Memory,
) -> u64 {
    if !process.allow_device {
        return Error::Denied.code();
    }
    let args = process.frame.arguments();
    let space = &process.space;
    let result = match number {
        abi::VM_CAPS => vm_caps(args),
        abi::VM_CREATE => vm_create(args, owner, vms, memory),
        abi::VM_MAP_EPT => vm_map_ept(args, owner, vmos, vms, memory),
        abi::VM_RUN => vm_run(args, owner, space, vms, memory),
        abi::VM_DESTROY => vm_destroy(args, owner, vmos, vms, memory),
        abi::VM_ATTACH_PCI => vm_attach_pci(args, owner, hw, vms, memory),
        _ => Err(Error::Invalid),
    };
    result.unwrap_or_else(Error::code)
}

fn vm_caps(args: [u64; 3]) -> Result<u64, Error> {
    if args != [0, 0, 0] {
        return Err(Error::Invalid);
    }
    Ok(vmx::caps_bitmask())
}

fn vm_create(
    args: [u64; 3],
    owner: u64,
    vms: &mut VmTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    if args != [0, 0, 0] {
        return Err(Error::Invalid);
    }
    if !vmx::is_supported() {
        return Err(Error::NotFound);
    }
    vms.can_create().map_err(Error::from)?;

    let vmxon_phys = memory.alloc_zeroed_frame().map_err(|_| Error::Full)?;
    let vmcs_phys = match memory.alloc_zeroed_frame() {
        Ok(f) => f,
        Err(_) => {
            memory.free_frame(vmxon_phys);
            return Err(Error::Full);
        }
    };
    let ept_root_phys = match memory.alloc_zeroed_frame() {
        Ok(f) => f,
        Err(_) => {
            memory.free_frame(vmcs_phys);
            memory.free_frame(vmxon_phys);
            return Err(Error::Full);
        }
    };

    match vms.register(owner, vmxon_phys, vmcs_phys, ept_root_phys) {
        Ok(handle) => Ok(handle),
        Err(err) => {
            memory.free_frame(ept_root_phys);
            memory.free_frame(vmcs_phys);
            memory.free_frame(vmxon_phys);
            Err(err.into())
        }
    }
}

fn vm_map_ept(
    args: [u64; 3],
    owner: u64,
    vmos: &mut VmoTable,
    vms: &mut VmTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [vm_handle, packed_gpa, vmo_handle] = args;
    let (gpa_base, rights) = abi::unpack_ept_gpa(packed_gpa).ok_or(Error::Invalid)?;
    let require_write = (rights & abi::EPT_WRITE) != 0;

    // Verify VM ownership before pinning VMO frames.
    let _ = vms.get_mut(owner, vm_handle).map_err(Error::from)?;

    let (vmo_id, host_frames) = vmos
        .pin_frames_for_ept(owner, vmo_handle, require_write)
        .map_err(Error::from)?;
    if let Err(err) = VmTable::validate_guest_range(gpa_base, host_frames.len() as u64) {
        if let Some(freed) = vmos.unpin_frames_for_ept(vmo_id) {
            memory.release_vmo_frames(&freed);
        }
        return Err(err.into());
    }

    let caps = vmx::regs::probe_caps();
    let vm = vms.get_mut(owner, vm_handle).map_err(Error::from)?;
    if vmx::ept::map_ept_pages(
        memory,
        vm.ept_root_phys,
        &mut vm.ept_table_frames,
        gpa_base,
        &host_frames,
        rights,
        caps.ept_wb,
    )
    .is_err()
    {
        if let Some(freed) = vmos.unpin_frames_for_ept(vmo_id) {
            memory.release_vmo_frames(&freed);
        }
        return Err(Error::Full);
    }

    vm.pinned_vmos.push(vmo_id);
    vm.mapped_guest_pages = vm
        .mapped_guest_pages
        .saturating_add(host_frames.len() as u64);
    Ok(0)
}

fn vm_run(
    args: [u64; 3],
    owner: u64,
    space: &UserSpace,
    vms: &mut VmTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [vm_handle, state_va, state_len] = args;
    if state_len != abi::VmVcpuState::ENCODED_LEN as u64 {
        return Err(Error::Size);
    }
    let vm = vms.get_mut(owner, vm_handle).map_err(Error::from)?;
    let (vmxon_phys, vmcs_phys, ept_root_phys) = (vm.vmxon_phys, vm.vmcs_phys, vm.ept_root_phys);

    let mut wire = [0u8; abi::VmVcpuState::ENCODED_LEN];
    memory
        .copy_from_user(space, state_va, &mut wire)
        .map_err(|_| Error::Address)?;
    let mut state = abi::VmVcpuState::decode(&wire)?;

    let exit_reason = vmx::run_vcpu(
        memory.hhdm(),
        vmxon_phys,
        vmcs_phys,
        ept_root_phys,
        &mut state,
    );
    let updated = state.encode();
    memory
        .copy_to_user(space, state_va, &updated)
        .map_err(|_| Error::Address)?;
    Ok(u64::from(exit_reason))
}

fn vm_destroy(
    args: [u64; 3],
    owner: u64,
    vmos: &mut VmoTable,
    vms: &mut VmTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [vm_handle, reserved1, reserved2] = args;
    if reserved1 != 0 || reserved2 != 0 {
        return Err(Error::Invalid);
    }
    let teardown = vms.destroy(owner, vm_handle).map_err(Error::from)?;
    reclaim_vm_teardown(teardown, vmos, memory);
    Ok(0)
}

fn vm_attach_pci(
    args: [u64; 3],
    owner: u64,
    hw: &HwTable,
    vms: &mut VmTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [vm_handle, pci_dev_handle, reserved] = args;
    if reserved != 0 {
        return Err(Error::Invalid);
    }
    let bdf = hw.resolve_bdf(owner, pci_dev_handle).map_err(Error::from)?;
    let vm = vms.get_mut(owner, vm_handle).map_err(Error::from)?;
    let tuple = (bdf.bus, bdf.device, bdf.function);
    if vm.attached_pci_bdfs.contains(&tuple) {
        return Ok(0);
    }
    if iommu::assign_device_to_vm_domain(
        memory,
        bdf.bus,
        bdf.device,
        bdf.function,
        vm.iommu_domain_id(),
        vm.ept_root_phys,
    )
    .is_err()
    {
        return Err(Error::NotFound);
    }
    vm.attached_pci_bdfs.push(tuple);
    Ok(0)
}

pub(in super::super) fn reclaim_vm_teardown(
    teardown: rustic_kernel::vm::VmTeardown,
    vmos: &mut VmoTable,
    memory: &mut Memory,
) {
    // Detach passthrough PCIe devices back to host default-deny VT-d domain FIRST
    // so hardware DMA stops before EPT page tables or guest VMO frames are released.
    for (bus, device, function) in teardown.detached_pci_bdfs {
        iommu::detach_device_to_host_domain(memory, bus, device, function);
    }
    for frame in teardown.frames {
        memory.free_frame(frame);
    }
    for vmo_id in teardown.pinned_vmos {
        if let Some(frames) = vmos.unpin_frames_for_ept(vmo_id) {
            memory.release_vmo_frames(&frames);
        }
    }
}
