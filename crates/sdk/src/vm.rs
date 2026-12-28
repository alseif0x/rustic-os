// SPDX-License-Identifier: Apache-2.0
//! Safe Ring-3 Intel VT-x hypervisor capability client (`M71`).
//!
//! Wraps syscalls `52..=57`, `59`, and `63` (`VM_CAPS`, `VM_CREATE`, `VM_MAP_EPT`, `VM_RUN`,
//! `VM_DESTROY`, `VM_ATTACH_PCI`, `VM_MAP_PCI_BAR`, `VM_BIND_PCI_IRQ`) in an RAII [`Vm`] handle
//! backed by zero-copy VMO guest memory and provides a pure 4-level 64-bit identity page-table
//! builder for Ring-3 VMMs.

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use crate::vmo::Vmo;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use rustic_abi::runtime::Error;
pub use rustic_abi::vm::{
    CAP_EPT, CAP_IOMMU, CAP_IRQ_INJECT, CAP_NPT, CAP_PCI_IRQ_FORWARD, CAP_SVM,
    CAP_UNRESTRICTED_GUEST, CAP_VMRESUME, CAP_VMX, CAP_VPID, EPT_EXEC, EPT_READ, EPT_RWX,
    EPT_WRITE, EXIT_CPUID, EXIT_CR_ACCESS, EXIT_ENTRY_FAILED, EXIT_EPT_MISCONFIG,
    EXIT_EPT_VIOLATION, EXIT_EXCEPTION_OR_NMI, EXIT_EXTERNAL_INTERRUPT, EXIT_HLT,
    EXIT_INTERRUPT_WINDOW, EXIT_IO, EXIT_MSR_READ, EXIT_MSR_WRITE, EXIT_NMI_WINDOW,
    EXIT_PREEMPTION_TIMER, EXIT_TRIPLE_FAULT, EXIT_VMCALL, EXIT_XSETBV, MAX_VM_BOUND_IRQS,
    VCPU_FLAG_IRQ_WINDOW, VCPU_FLAG_RESUMED, VCPU_FLAG_SYNC_SREGS, VCPU_FLAG_UNRESTRICTED_GUEST,
    VmVcpuState, pack_ept_gpa, pack_pci_bar_gpa, validate_guest_irq_vector,
};

const PAGE_SIZE: usize = 4096;

/// Builds minimal 4-level 64-bit identity page tables (`PML4`, `PDPT`, `PD` with 2 MiB
/// huge pages covering `0..num_2mib_pages * 2 MiB`) at byte offset `0` inside `guest_ram`,
/// which must be mapped at guest physical address `base_gpa` (`base_gpa` 4 KiB-aligned) and
/// be at least `3 * 4096` bytes long. Returns the guest `CR3` physical address (`base_gpa`).
pub fn write_identity_long_mode_tables(
    guest_ram: &mut [u8],
    base_gpa: u64,
    num_2mib_pages: usize,
) -> Option<u64> {
    if !base_gpa.is_multiple_of(PAGE_SIZE as u64)
        || guest_ram.len() < 3 * PAGE_SIZE
        || num_2mib_pages == 0
        || num_2mib_pages > 512
    {
        return None;
    }
    guest_ram[..3 * PAGE_SIZE].fill(0);

    let pml4_gpa = base_gpa;
    let pdpt_gpa = base_gpa + PAGE_SIZE as u64;
    let pd_gpa = base_gpa + 2 * PAGE_SIZE as u64;

    // Present (0) | Writable (1)
    let table_flags = 0x3u64;
    // Present (0) | Writable (1) | PageSize 2 MiB (7)
    let huge_flags = 0x83u64;

    guest_ram[0..8].copy_from_slice(&(pdpt_gpa | table_flags).to_le_bytes());
    guest_ram[PAGE_SIZE..PAGE_SIZE + 8].copy_from_slice(&(pd_gpa | table_flags).to_le_bytes());

    let pd_base = 2 * PAGE_SIZE;
    for i in 0..num_2mib_pages {
        let phys = (i as u64) * (2 * 1024 * 1024);
        let off = pd_base + i * 8;
        guest_ram[off..off + 8].copy_from_slice(&(phys | huge_flags).to_le_bytes());
    }
    Some(pml4_gpa)
}

/// Owned Ring-3 handle to a hardware Intel VT-x virtual machine.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub struct Vm {
    handle: u64,
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl Vm {
    /// Queries CPU virtualization capabilities (`CAP_VMX | CAP_EPT | ...`).
    pub fn caps() -> Result<u64, Error> {
        // SAFETY: `VM_CAPS` reads architectural capability bits with zero pointer args.
        Error::decode(unsafe { crate::arch::call(rustic_abi::vm::VM_CAPS, 0, 0, 0) })
    }

    /// Creates a new hardware VT-x VM (requires `allow_device` capability and VT-x + EPT).
    pub fn create() -> Result<Self, Error> {
        // SAFETY: `VM_CREATE` passes integer flags only; kernel validates capability & quota.
        let handle =
            Error::decode(unsafe { crate::arch::call(rustic_abi::vm::VM_CREATE, 0, 0, 0) })?;
        Ok(Self { handle })
    }

    pub const fn handle(&self) -> u64 {
        self.handle
    }

    /// Maps all pages of `vmo` into this VM's 4-level EPT at 4 KiB-aligned `guest_phys_addr`.
    pub fn map_ept(&self, guest_phys_addr: u64, vmo: &Vmo, rights: u64) -> Result<(), Error> {
        let packed_gpa = pack_ept_gpa(guest_phys_addr, rights).ok_or(Error::Invalid)?;
        // SAFETY: `VM_MAP_EPT` passes integer handles & packed GPA only; kernel pins VMO frames.
        Error::decode(unsafe {
            crate::arch::call(
                rustic_abi::vm::VM_MAP_EPT,
                self.handle,
                packed_gpa,
                vmo.handle(),
            )
        })?;
        Ok(())
    }

    /// Attaches a previously claimed PCIe device handle (`PCI_FIND`) strictly to this VM's
    /// Intel VT-d IOMMU domain (`VM_ATTACH_PCI = 57`) so its DMA is hardware-confined to EPT RAM.
    pub fn attach_pci(&self, pci_dev_handle: u64) -> Result<(), Error> {
        // SAFETY: `VM_ATTACH_PCI` passes integer capability handles only; kernel verifies
        // ownership and enforces VT-d IOMMU availability before binding the device.
        Error::decode(unsafe {
            crate::arch::call(
                rustic_abi::vm::VM_ATTACH_PCI,
                self.handle,
                pci_dev_handle,
                0,
            )
        })?;
        Ok(())
    }

    /// Maps all 4 KiB pages of `pci_dev_handle`'s memory BAR `bar_index` (`0..6`) into this VM's
    /// EPT/NPT at `guest_phys_addr` as Uncacheable (or Write-Combining for prefetchable BARs) MMIO
    /// (`VM_MAP_PCI_BAR = 59`). Returns mapped bytes.
    pub fn map_pci_bar(
        &self,
        guest_phys_addr: u64,
        bar_index: u8,
        pci_dev_handle: u64,
    ) -> Result<u64, Error> {
        let packed = pack_pci_bar_gpa(guest_phys_addr, bar_index).ok_or(Error::Invalid)?;
        // SAFETY: `VM_MAP_PCI_BAR` passes integer handles & packed GPA/BAR only; kernel verifies
        // caller owns both `vm_handle` and `pci_dev_handle` and enforces MMIO BAR bounds.
        Error::decode(unsafe {
            crate::arch::call(
                rustic_abi::vm::VM_MAP_PCI_BAR,
                self.handle,
                packed,
                pci_dev_handle,
            )
        })
    }

    /// Binds a host PCI MSI/MSI-X `irq_handle` (domain 4, from `IRQ_BIND`) to automatically
    /// inject external interrupt `guest_vector` (`32..=255`) into this VM on `VM_RUN`
    /// (`VM_BIND_PCI_IRQ = 63`).
    pub fn bind_pci_irq(&self, irq_handle: u64, guest_vector: u8) -> Result<(), Error> {
        let vector = validate_guest_irq_vector(u64::from(guest_vector))
            .filter(|&v| v != 0)
            .ok_or(Error::Invalid)?;
        // SAFETY: `VM_BIND_PCI_IRQ` passes integer capability handles and a validated x86 vector.
        Error::decode(unsafe {
            crate::arch::call(
                rustic_abi::vm::VM_BIND_PCI_IRQ,
                self.handle,
                irq_handle,
                u64::from(vector),
            )
        })?;
        Ok(())
    }

    /// Unbinds a previously bound host PCI `irq_handle` from this VM (`VM_BIND_PCI_IRQ = 63`
    /// with `guest_vector = 0`).
    pub fn unbind_pci_irq(&self, irq_handle: u64) -> Result<(), Error> {
        // SAFETY: `VM_BIND_PCI_IRQ` with vector `0` unbinds `irq_handle` using integer args only.
        Error::decode(unsafe {
            crate::arch::call(rustic_abi::vm::VM_BIND_PCI_IRQ, self.handle, irq_handle, 0)
        })?;
        Ok(())
    }

    /// Runs the vCPU until its next hardware VM-Exit, updating `state` in place and returning
    /// the basic exit reason code (`EXIT_IO`, `EXIT_VMCALL`, `EXIT_HLT`, `EXIT_CPUID`, etc.).
    pub fn run(&self, state: &mut VmVcpuState) -> Result<u32, Error> {
        let mut wire = state.encode();
        // SAFETY: `wire` is an owned 216-byte stack buffer valid for the synchronous
        // `VM_RUN` syscall; kernel validates user pointer bounds and never retains it.
        let exit_reason = Error::decode(unsafe {
            crate::arch::call(
                rustic_abi::vm::VM_RUN,
                self.handle,
                wire.as_mut_ptr() as u64,
                wire.len() as u64,
            )
        })?;
        *state = VmVcpuState::decode(&wire)?;
        Ok(exit_reason as u32)
    }

    /// Explicitly destroys this VM and releases all VMXON/VMCS/EPT frames & VMO pins.
    pub fn destroy(mut self) -> Result<(), Error> {
        let h = self.handle;
        self.handle = 0;
        destroy_raw(h)
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn destroy_raw(handle: u64) -> Result<(), Error> {
    if handle == 0 {
        return Ok(());
    }
    // SAFETY: `VM_DESTROY` passes an owned integer VM handle only.
    Error::decode(unsafe { crate::arch::call(rustic_abi::vm::VM_DESTROY, handle, 0, 0) })?;
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl Drop for Vm {
    fn drop(&mut self) {
        if self.handle != 0 {
            let _ = destroy_raw(self.handle);
            self.handle = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn identity_long_mode_tables_encode_valid_2mib_mappings() {
        let mut ram = vec![0u8; 4 * PAGE_SIZE];
        let cr3 = write_identity_long_mode_tables(&mut ram, 0x1000, 4).unwrap();
        assert_eq!(cr3, 0x1000);
        let pml4e = u64::from_le_bytes(ram[0..8].try_into().unwrap());
        let pdpte = u64::from_le_bytes(ram[PAGE_SIZE..PAGE_SIZE + 8].try_into().unwrap());
        let pde0 = u64::from_le_bytes(ram[2 * PAGE_SIZE..2 * PAGE_SIZE + 8].try_into().unwrap());
        let pde3 = u64::from_le_bytes(
            ram[2 * PAGE_SIZE + 24..2 * PAGE_SIZE + 32]
                .try_into()
                .unwrap(),
        );
        assert_eq!(pml4e, 0x2000 | 0x3);
        assert_eq!(pdpte, 0x3000 | 0x3);
        assert_eq!(pde0, 0x83);
        assert_eq!(pde3, 0x0060_0000 | 0x83);
    }
}
