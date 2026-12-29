// SPDX-License-Identifier: Apache-2.0
//! Ring-3 Intel VT-x / AMD-V hypervisor capability syscalls (`52..=57`, `59`, `63`, `M71`/`M78`/`M95`).
//!
//! Enforces the calling process's `allow_device` / `allow_vm` capability gates (pure VM
//! syscalls accept `allow_device || allow_vm`, whereas PCI passthrough syscalls strictly
//! require `allow_device`), pins VMO guest RAM frames in `VmoTable`, populates 4-level
//! EPT/NPT entries (including UC/WC PCIe MMIO BARs), forwards bound host PCI MSI/MSI-X
//! interrupts into guest vectors, and runs persistent `VMRESUME` / `VMRUN` vCPU slices
//! with zero frame leaks.

use super::super::record::Process;
use crate::arch::{
    interrupts::dispatch as irq_dispatch,
    iommu,
    memory::{Memory, UserSpace},
    svm, vmx,
};
use rustic_abi::runtime::Error;
use rustic_abi::vm as abi;
use rustic_kernel::{hw::HwTable, memory::vmo::VmoTable, vm::VmTable};

/// Maximum contiguous MMIO pages mapped per `VM_MAP_PCI_BAR` call (64 MiB).
const MAX_PCI_BAR_EPT_PAGES: u64 = 16_384;

pub(in super::super) fn dispatch(
    number: u64,
    process: &mut Process,
    owner: u64,
    vmos: &mut VmoTable,
    hw: &HwTable,
    vms: &mut VmTable,
    memory: &mut Memory,
) -> u64 {
    let allowed = match number {
        abi::VM_CAPS | abi::VM_CREATE | abi::VM_MAP_EPT | abi::VM_RUN | abi::VM_DESTROY => {
            process.allow_device || process.allow_vm
        }
        abi::VM_ATTACH_PCI | abi::VM_MAP_PCI_BAR | abi::VM_BIND_PCI_IRQ => process.allow_device,
        _ => process.allow_device || process.allow_vm,
    };
    if !allowed {
        return Error::Denied.code();
    }
    let args = process.frame.arguments();
    let space = &process.space;
    let result = match number {
        abi::VM_CAPS => vm_caps(args),
        abi::VM_CREATE => vm_create(args, owner, vms, memory),
        abi::VM_MAP_EPT => vm_map_ept(args, owner, vmos, vms, memory),
        abi::VM_RUN => vm_run(args, owner, space, hw, vms, memory),
        abi::VM_DESTROY => vm_destroy(args, owner, vmos, vms, memory),
        abi::VM_ATTACH_PCI => vm_attach_pci(args, owner, hw, vms, memory),
        abi::VM_MAP_PCI_BAR => vm_map_pci_bar(args, owner, hw, vms, memory),
        abi::VM_BIND_PCI_IRQ => vm_bind_pci_irq(args, owner, hw, vms),
        _ => Err(Error::Invalid),
    };
    result.unwrap_or_else(Error::code)
}

fn vm_caps(args: [u64; 3]) -> Result<u64, Error> {
    if args != [0, 0, 0] {
        return Err(Error::Invalid);
    }
    Ok(vmx::caps_bitmask() | svm::caps_bitmask())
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
    let is_svm = if vmx::is_supported() {
        false
    } else if svm::is_supported() {
        true
    } else {
        return Err(Error::NotFound);
    };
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

    if !is_svm {
        vmx::ept::flush_ept_frame(memory.hhdm(), ept_root_phys);
    }

    match vms.register_with_backend(owner, vmxon_phys, vmcs_phys, ept_root_phys, is_svm) {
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

    // Verify VM ownership and idle status before pinning VMO frames.
    if vms
        .get_mut(owner, vm_handle)
        .map_err(Error::from)?
        .in_flight
    {
        return Err(Error::Denied);
    }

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
    if vm.in_flight {
        return Err(Error::Denied);
    }
    let map_res = if vm.is_svm {
        svm::npt::map_npt_pages(
            memory,
            vm.ept_root_phys,
            &mut vm.ept_table_frames,
            gpa_base,
            &host_frames,
            rights,
        )
    } else {
        vmx::ept::map_ept_pages(
            memory,
            vm.ept_root_phys,
            &mut vm.ept_table_frames,
            gpa_base,
            &host_frames,
            rights,
            caps.ept_wb,
        )
    };
    if map_res.is_err() {
        if let Some(freed) = vmos.unpin_frames_for_ept(vmo_id) {
            memory.release_vmo_frames(&freed);
        }
        return Err(Error::Full);
    }

    vm.pinned_vmos.push(vmo_id);
    vm.ept_dirty = true;
    vm.mapped_guest_pages = vm
        .mapped_guest_pages
        .saturating_add(host_frames.len() as u64);
    if !vm.attached_pci_bdfs.is_empty() {
        iommu::sync_vm_domain(memory, vm.iommu_domain_id(), vm.ept_root_phys)
            .map_err(|_| Error::Full)?;
    }
    Ok(0)
}

fn vm_map_pci_bar(
    args: [u64; 3],
    owner: u64,
    hw: &HwTable,
    vms: &mut VmTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [vm_handle, packed_gpa_bar, pci_dev_handle] = args;
    let (gpa_base, bar_index) = abi::unpack_pci_bar_gpa(packed_gpa_bar).ok_or(Error::Invalid)?;
    let dev_info = hw.device_info(owner, pci_dev_handle).map_err(Error::from)?;
    let bar = dev_info.bars[usize::from(bar_index)];
    if !bar.is_mmio() || bar.address == 0 || (bar.address & 0xFFF) != 0 {
        return Err(Error::Invalid);
    }
    let pages = bar.size.div_ceil(4096);
    if pages == 0 || pages > MAX_PCI_BAR_EPT_PAGES {
        return Err(Error::Size);
    }
    VmTable::validate_guest_range(gpa_base, pages).map_err(Error::from)?;

    let vm = vms.get_mut(owner, vm_handle).map_err(Error::from)?;
    if vm.in_flight {
        return Err(Error::Denied);
    }
    let map_res = if vm.is_svm {
        svm::npt::map_npt_mmio_pages(
            memory,
            vm.ept_root_phys,
            &mut vm.ept_table_frames,
            gpa_base,
            bar.address,
            pages,
            bar.prefetchable,
        )
    } else {
        vmx::ept::map_ept_mmio_pages(
            memory,
            vm.ept_root_phys,
            &mut vm.ept_table_frames,
            gpa_base,
            bar.address,
            pages,
            bar.prefetchable,
        )
    };
    if map_res.is_err() {
        return Err(Error::Full);
    }
    vm.ept_dirty = true;
    vm.mapped_guest_pages = vm.mapped_guest_pages.saturating_add(pages);
    Ok(pages * 4096)
}

/// Snapshot of one hardware VM vCPU execution checked out from `VmTable` so `smp_sched`
/// can execute `VMLAUNCH`/`VMRESUME` (`VMRUN`) with zero kernel spinlocks held (`IF = 1`).
pub(in super::super) struct CheckedOutVmRun {
    vm_handle: u64,
    state_va: u64,
    hhdm: u64,
    is_svm: bool,
    ctx: vmx::VmxRunState,
    state: abi::VmVcpuState,
}

/// Validates and checks out one `VM_RUN` slice under `SCHED_LOCK + HW_LOCK + MEM_LOCK`,
/// marking `vm.in_flight = true` so sibling threads cannot mutate or destroy the VM
/// while guest execution runs lock-free on this CPU.
pub(in super::super) fn begin_vm_run(
    process: &Process,
    owner: u64,
    hw: &HwTable,
    vms: &mut VmTable,
    memory: &Memory,
) -> Result<CheckedOutVmRun, u64> {
    if !(process.allow_device || process.allow_vm) {
        return Err(Error::Denied.code());
    }
    let [vm_handle, state_va, state_len] = process.frame.arguments();
    if state_len != abi::VmVcpuState::ENCODED_LEN as u64 {
        return Err(Error::Size.code());
    }
    let mut wire = [0u8; abi::VmVcpuState::ENCODED_LEN];
    memory
        .copy_from_user(&process.space, state_va, &mut wire)
        .map_err(|_| Error::Address.code())?;
    let mut state = abi::VmVcpuState::decode(&wire).map_err(Error::code)?;

    let vm = vms
        .get_mut(owner, vm_handle)
        .map_err(|e| Error::from(e).code())?;
    if vm.in_flight {
        return Err(Error::Denied.code());
    }
    vm.retain_valid_irqs(|entry| {
        hw.resolve_irq(owner, entry.irq_handle)
            .is_ok_and(|(slot, _)| slot == entry.vector_slot)
    });
    if state.inject_irq_pending == 0
        && let Some(vec) = vm.take_pending_irq(irq_dispatch::msix_count)
    {
        state.inject_irq_pending = 1;
        state.inject_irq_vector = vec;
    }
    vm.in_flight = true;

    Ok(CheckedOutVmRun {
        vm_handle,
        state_va,
        hhdm: memory.hhdm(),
        is_svm: vm.is_svm,
        ctx: vmx::VmxRunState {
            vmxon_phys: vm.vmxon_phys,
            vmcs_phys: vm.vmcs_phys,
            ept_root_phys: vm.ept_root_phys,
            initialized: vm.vmcs_initialized,
            launched: vm.vmcs_launched,
            cpu: vm.vmcs_cpu,
            ept_dirty: vm.ept_dirty,
            vmresume_count: vm.vmresume_count,
            guest_msrs: vm.guest_msrs,
        },
        state,
    })
}

/// Runs the checked-out hardware VM slice with zero kernel spinlocks held (`IF = 1`).
pub(in super::super) fn execute_vm_run(run: &mut CheckedOutVmRun) -> u32 {
    if run.is_svm {
        svm::run_vcpu(
            run.hhdm,
            run.ctx.vmxon_phys,
            run.ctx.vmcs_phys,
            run.ctx.ept_root_phys,
            &mut run.ctx.ept_dirty,
            &mut run.state,
        )
    } else {
        vmx::run_vcpu_state(run.hhdm, &mut run.ctx, &mut run.state)
    }
}

/// Commits the completed `VM_RUN` slice back into `VmTable` and copies updated vCPU state
/// to Ring 3 under `SCHED_LOCK + HW_LOCK + MEM_LOCK`.
pub(in super::super) fn finish_vm_run(
    run: CheckedOutVmRun,
    exit_reason: u32,
    process: &Process,
    owner: u64,
    vms: &mut VmTable,
    memory: &mut Memory,
) -> u64 {
    if let Ok(vm) = vms.get_mut(owner, run.vm_handle) {
        vm.in_flight = false;
        vm.vmcs_initialized = run.ctx.initialized;
        vm.vmcs_launched = run.ctx.launched;
        vm.vmcs_cpu = run.ctx.cpu;
        vm.ept_dirty = run.ctx.ept_dirty;
        vm.vmresume_count = run.ctx.vmresume_count;
        vm.guest_msrs = run.ctx.guest_msrs;
    }
    let updated = run.state.encode();
    if memory
        .copy_to_user(&process.space, run.state_va, &updated)
        .is_err()
    {
        return Error::Address.code();
    }
    u64::from(exit_reason)
}

fn vm_run(
    args: [u64; 3],
    owner: u64,
    space: &UserSpace,
    hw: &HwTable,
    vms: &mut VmTable,
    memory: &mut Memory,
) -> Result<u64, Error> {
    let [vm_handle, state_va, state_len] = args;
    if state_len != abi::VmVcpuState::ENCODED_LEN as u64 {
        return Err(Error::Size);
    }
    let mut wire = [0u8; abi::VmVcpuState::ENCODED_LEN];
    memory
        .copy_from_user(space, state_va, &mut wire)
        .map_err(|_| Error::Address)?;
    let mut state = abi::VmVcpuState::decode(&wire)?;

    let hhdm = memory.hhdm();
    let vm = vms.get_mut(owner, vm_handle).map_err(Error::from)?;
    if vm.in_flight {
        return Err(Error::Denied);
    }
    vm.retain_valid_irqs(|entry| {
        hw.resolve_irq(owner, entry.irq_handle)
            .is_ok_and(|(slot, _)| slot == entry.vector_slot)
    });
    if state.inject_irq_pending == 0
        && let Some(vec) = vm.take_pending_irq(irq_dispatch::msix_count)
    {
        state.inject_irq_pending = 1;
        state.inject_irq_vector = vec;
    }
    let exit_reason = if vm.is_svm {
        svm::run_vcpu(
            hhdm,
            vm.vmxon_phys,
            vm.vmcs_phys,
            vm.ept_root_phys,
            &mut vm.ept_dirty,
            &mut state,
        )
    } else {
        let mut ctx = vmx::VmxRunState {
            vmxon_phys: vm.vmxon_phys,
            vmcs_phys: vm.vmcs_phys,
            ept_root_phys: vm.ept_root_phys,
            initialized: vm.vmcs_initialized,
            launched: vm.vmcs_launched,
            cpu: vm.vmcs_cpu,
            ept_dirty: vm.ept_dirty,
            vmresume_count: vm.vmresume_count,
            guest_msrs: vm.guest_msrs,
        };
        let reason = vmx::run_vcpu_state(hhdm, &mut ctx, &mut state);
        vm.vmcs_initialized = ctx.initialized;
        vm.vmcs_launched = ctx.launched;
        vm.vmcs_cpu = ctx.cpu;
        vm.ept_dirty = ctx.ept_dirty;
        vm.vmresume_count = ctx.vmresume_count;
        vm.guest_msrs = ctx.guest_msrs;
        reason
    };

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
    if vm.in_flight {
        return Err(Error::Denied);
    }
    let tuple = (bdf.bus, bdf.device, bdf.function);
    if vm.attached_pci_bdfs.contains(&tuple) {
        return Ok(0);
    }
    if !vm.is_svm {
        vmx::ept::ensure_pdpt0(memory, vm.ept_root_phys, &mut vm.ept_table_frames)
            .map_err(|_| Error::Full)?;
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

fn vm_bind_pci_irq(
    args: [u64; 3],
    owner: u64,
    hw: &HwTable,
    vms: &mut VmTable,
) -> Result<u64, Error> {
    let [vm_handle, irq_handle, guest_vector_raw] = args;
    let guest_vector = abi::validate_guest_irq_vector(guest_vector_raw).ok_or(Error::Invalid)?;
    let vm = vms.get_mut(owner, vm_handle).map_err(Error::from)?;
    if vm.in_flight {
        return Err(Error::Denied);
    }
    if guest_vector == 0 {
        vm.unbind_irq(irq_handle).map_err(Error::from)?;
        return Ok(0);
    }
    let (vector_slot, _) = hw.resolve_irq(owner, irq_handle).map_err(Error::from)?;
    let initial_count = irq_dispatch::msix_count(vector_slot);
    vm.bind_irq(irq_handle, vector_slot, guest_vector, initial_count)
        .map_err(Error::from)?;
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
    // Clear any persistent hardware VMCS state on owning/remote CPUs BEFORE freeing frames.
    for (vmcs_phys, launched_cpu) in teardown.launched_vmcs {
        vmx::teardown_vmcs(vmcs_phys, launched_cpu);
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
