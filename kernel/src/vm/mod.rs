// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` Intel VT-x / EPT policy and capability
//! table (`M71`).
//!
//! Tracks per-process `VmHandle` ownership (handle domain `5`), EPT 4-level entry
//! encoding, VMCS control bit clamping, and every allocated physical frame (`vmxon`,
//! `vmcs`, EPT page-table pages, and pinned VMO IDs) so `VM_DESTROY` and process
//! teardown reclaim 100% of frames with zero leaks.

use alloc::vec::Vec;

pub mod svm;
use rustic_abi::vm::{
    EPT_EXEC, EPT_READ, EPT_RWX, EPT_WRITE, MAX_GUEST_PHYS_ADDR, MAX_VM_BOUND_IRQS, MAX_VMS,
    VM_HANDLE_DOMAIN,
};

/// 4 KiB page size in bytes.
pub const EPT_PAGE_SIZE: u64 = 4096;
/// Write-Back memory type (`6`) for 4 KiB EPT leaf entries (Intel SDM Table 28-6).
pub const EPT_MEMTYPE_WB: u64 = 6;
/// Write-Combining memory type (`1`) for prefetchable PCIe MMIO BAR EPT leaf entries.
pub const EPT_MEMTYPE_WC: u64 = 1;
/// Uncacheable memory type (`0`) for non-prefetchable MMIO or WB-unavailable fallback.
pub const EPT_MEMTYPE_UC: u64 = 0;
/// 48-bit physical address mask for EPT entries (bits `51:12`).
pub const EPT_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Single right bit gating `VmHandle` operations inside `handles::Table`.
const RIGHT_VM: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmError {
    Handle,
    Denied,
    Invalid,
    Full,
    Address,
}

impl From<crate::handles::Error> for VmError {
    fn from(error: crate::handles::Error) -> Self {
        match error {
            crate::handles::Error::Handle => Self::Handle,
            crate::handles::Error::Denied => Self::Denied,
            crate::handles::Error::Quota => Self::Full,
        }
    }
}

impl From<VmError> for rustic_abi::runtime::Error {
    fn from(error: VmError) -> Self {
        match error {
            VmError::Handle => Self::NotFound,
            VmError::Denied => Self::Denied,
            VmError::Invalid => Self::Invalid,
            VmError::Full => Self::Full,
            VmError::Address => Self::Address,
        }
    }
}

/// Decomposes a 48-bit guest physical address into 4-level EPT table indices `[pml4, pdpt, pd, pt]`.
pub const fn ept_indices(gpa: u64) -> [usize; 4] {
    [
        ((gpa >> 39) & 0x1FF) as usize,
        ((gpa >> 30) & 0x1FF) as usize,
        ((gpa >> 21) & 0x1FF) as usize,
        ((gpa >> 12) & 0x1FF) as usize,
    ]
}

/// Encodes the 64-bit VMCS EPT Pointer (`EPTP`) for a 4-level EPT rooted at `pml4_phys`.
pub const fn encode_eptp(pml4_phys: u64, use_wb: bool) -> u64 {
    let memtype = if use_wb {
        EPT_MEMTYPE_WB
    } else {
        EPT_MEMTYPE_UC
    };
    // Bits 2:0 = memory type (6 = WB, 0 = UC); bits 5:3 = walk length - 1 (3 => 4 levels).
    (pml4_phys & EPT_ADDR_MASK) | (3 << 3) | memtype
}

/// Encodes a non-leaf 4-level EPT table pointer entry (PML4E / PDPTE / PDE).
///
/// Intel SDM requires memory-type bits `5:3` to be `0` on non-leaf entries.
pub const fn encode_ept_table_entry(child_phys: u64) -> u64 {
    (child_phys & EPT_ADDR_MASK) | EPT_RWX
}

/// Encodes a 4 KiB leaf EPT PTE mapping one guest page to `host_phys` with `rights` (`R|W|X`)
/// and explicit Intel EPT memory type `memtype` (`0` = UC, `1` = WC, `6` = WB).
pub const fn encode_ept_leaf_memtype(host_phys: u64, rights: u64, memtype: u64) -> u64 {
    let perms = rights & (EPT_READ | EPT_WRITE | EPT_EXEC);
    (host_phys & EPT_ADDR_MASK) | ((memtype & 0x7) << 3) | perms
}

/// Encodes a 4 KiB leaf EPT PTE mapping one guest page to `host_phys` with `rights` (`R|W|X`).
pub const fn encode_ept_leaf_entry(host_phys: u64, rights: u64, use_wb: bool) -> u64 {
    let memtype = if use_wb {
        EPT_MEMTYPE_WB
    } else {
        EPT_MEMTYPE_UC
    };
    encode_ept_leaf_memtype(host_phys, rights, memtype)
}

/// Clamps a desired 32-bit VMCS execution/entry/exit control mask against an Intel
/// `IA32_VMX_*_CTLS` MSR (`low32 = allowed0`, `high32 = allowed1`).
pub const fn adjust_vmx_ctrl(desired: u32, capability_msr: u64) -> u32 {
    let allowed0 = capability_msr as u32;
    let allowed1 = (capability_msr >> 32) as u32;
    (desired | allowed0) & allowed1
}

/// Adjusts a CR0 or CR4 value against Intel `IA32_VMX_CR*_FIXED0` / `FIXED1` MSRs.
pub const fn adjust_vmx_cr(value: u64, fixed0: u64, fixed1: u64) -> u64 {
    (value | fixed0) & fixed1
}

/// Decodes a VMX I/O exit qualification (`EXIT_IO = 30`) into `(port, size_bytes, is_in)`.
pub const fn decode_io_qualification(qual: u64) -> (u16, u8, bool) {
    let size = match qual & 0x7 {
        0 => 1,
        1 => 2,
        3 => 4,
        _ => 1,
    };
    let is_in = ((qual >> 3) & 1) != 0;
    let port = ((qual >> 16) & 0xFFFF) as u16;
    (port, size, is_in)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VmId(u64);

/// Host PCI MSI/MSI-X IRQ handle bound for automatic virtual IRQ forwarding into a VM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmBoundIrq {
    pub irq_handle: u64,
    pub vector_slot: u8,
    pub guest_vector: u8,
    pub last_count: u64,
}

/// Per-VM architectural x86-64 SYSCALL / `SWAPGS` / `RDTSCP` MSR context switched
/// around hardware VM-entry/exit (`M95`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuestSyscallMsrs {
    pub star: u64,
    pub lstar: u64,
    pub cstar: u64,
    pub fmask: u64,
    pub kernel_gs_base: u64,
    pub tsc_aux: u64,
}

/// Physical frames, pinned VMO IDs, VMCS execution state, forwarded PCIe IRQs, and VT-d
/// passthrough PCIe BDFs owned by one hardware VM.
#[derive(Clone, Debug)]
pub struct VmRecord {
    id: VmId,
    pub vmxon_phys: u64,
    pub vmcs_phys: u64,
    pub ept_root_phys: u64,
    pub ept_table_frames: Vec<u64>,
    pub pinned_vmos: Vec<u64>,
    pub attached_pci_bdfs: Vec<(u8, u8, u8)>,
    pub bound_irqs: Vec<VmBoundIrq>,
    irq_rr_cursor: usize,
    pub mapped_guest_pages: u64,
    pub vmcs_initialized: bool,
    pub vmcs_launched: bool,
    pub vmcs_cpu: Option<usize>,
    pub ept_dirty: bool,
    pub in_flight: bool,
    pub vmresume_count: u32,
    pub guest_msrs: GuestSyscallMsrs,
    pub is_svm: bool,
}

impl VmRecord {
    /// Returns a distinct Intel VT-d IOMMU domain ID (`>= 2`, disjoint from host `DOMAIN_ID = 1`).
    pub const fn iommu_domain_id(&self) -> u64 {
        2 + (self.id.0 % 60)
    }

    /// Binds (or updates) a host PCI MSI/MSI-X IRQ forwarding entry targeting external x86
    /// `guest_vector` (`32..=255`), enforcing [`MAX_VM_BOUND_IRQS`] capacity.
    pub fn bind_irq(
        &mut self,
        irq_handle: u64,
        vector_slot: u8,
        guest_vector: u8,
        initial_count: u64,
    ) -> Result<(), VmError> {
        if guest_vector < 32 {
            return Err(VmError::Invalid);
        }
        if let Some(existing) = self
            .bound_irqs
            .iter_mut()
            .find(|entry| entry.irq_handle == irq_handle)
        {
            existing.vector_slot = vector_slot;
            existing.guest_vector = guest_vector;
            existing.last_count = initial_count;
            return Ok(());
        }
        if self.bound_irqs.len() >= MAX_VM_BOUND_IRQS {
            return Err(VmError::Full);
        }
        self.bound_irqs.push(VmBoundIrq {
            irq_handle,
            vector_slot,
            guest_vector,
            last_count: initial_count,
        });
        Ok(())
    }

    /// Removes the bound IRQ rule matching `irq_handle`, returning `VmError::Handle` if absent.
    pub fn unbind_irq(&mut self, irq_handle: u64) -> Result<(), VmError> {
        let pos = self
            .bound_irqs
            .iter()
            .position(|entry| entry.irq_handle == irq_handle)
            .ok_or(VmError::Handle)?;
        self.bound_irqs.remove(pos);
        if self.bound_irqs.is_empty() {
            self.irq_rr_cursor = 0;
        } else {
            if pos < self.irq_rr_cursor {
                self.irq_rr_cursor -= 1;
            }
            self.irq_rr_cursor %= self.bound_irqs.len();
        }
        Ok(())
    }

    /// Clears all bound IRQ forwarding entries and resets the round-robin cursor.
    pub fn unbind_all_irqs(&mut self) {
        self.bound_irqs.clear();
        self.irq_rr_cursor = 0;
    }

    /// Retains only bound IRQ entries whose underlying host capability handle is still live.
    pub fn retain_valid_irqs(&mut self, mut is_valid: impl FnMut(&VmBoundIrq) -> bool) {
        self.bound_irqs.retain(|entry| is_valid(entry));
        if self.bound_irqs.is_empty() {
            self.irq_rr_cursor = 0;
        } else {
            self.irq_rr_cursor %= self.bound_irqs.len();
        }
    }

    /// Checks bound host IRQ counters in fair round-robin order starting at `irq_rr_cursor`.
    ///
    /// When an entry's counter advanced past `last_count`, updates `last_count` to the observed
    /// count, advances `irq_rr_cursor` past that entry so one noisy IRQ cannot starve another,
    /// and returns its `guest_vector`. If a counter dropped (e.g. slot reset), resynchronizes
    /// `last_count` without injecting a spurious interrupt.
    pub fn take_pending_irq(&mut self, read_count: impl Fn(u8) -> u64) -> Option<u8> {
        let len = self.bound_irqs.len();
        if len == 0 {
            return None;
        }
        let start = self.irq_rr_cursor % len;
        for offset in 0..len {
            let idx = (start + offset) % len;
            let entry = &mut self.bound_irqs[idx];
            let current = read_count(entry.vector_slot);
            if current > entry.last_count {
                entry.last_count = current;
                let vector = entry.guest_vector;
                self.irq_rr_cursor = (idx + 1) % len;
                return Some(vector);
            } else if current < entry.last_count {
                entry.last_count = current;
            }
        }
        None
    }
}

/// Reclaimed kernel resources returned when a VM is destroyed or its owner exits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VmTeardown {
    pub frames: Vec<u64>,
    pub pinned_vmos: Vec<u64>,
    pub detached_pci_bdfs: Vec<(u8, u8, u8)>,
    pub launched_vmcs: Vec<(u64, Option<usize>)>,
}

/// Pure owner-scoped capability and resource table for hardware VT-x VMs (`domain = 5`).
pub struct VmTable {
    vms: Vec<Option<VmRecord>>,
    handles: crate::handles::Table<VmId, MAX_VMS, MAX_VMS>,
    next_id: u64,
}

impl Default for VmTable {
    fn default() -> Self {
        Self::new()
    }
}

impl VmTable {
    pub const fn new() -> Self {
        Self {
            vms: Vec::new(),
            handles: crate::handles::Table::new(VM_HANDLE_DOMAIN, RIGHT_VM, 0),
            next_id: 1,
        }
    }

    pub fn live_count(&self) -> usize {
        self.vms.iter().flatten().count()
    }

    /// Pre-checks capacity before allocating physical VMXON/VMCS/EPT root frames.
    pub fn can_create(&self) -> Result<(), VmError> {
        if self.live_count() >= MAX_VMS
            || self.handles.count() >= MAX_VMS
            || self.next_id == u64::MAX
        {
            return Err(VmError::Full);
        }
        Ok(())
    }

    /// Registers a newly allocated Intel VT-x VM and grants its domain-5 capability handle to `owner`.
    pub fn register(
        &mut self,
        owner: u64,
        vmxon_phys: u64,
        vmcs_phys: u64,
        ept_root_phys: u64,
    ) -> Result<u64, VmError> {
        self.register_with_backend(owner, vmxon_phys, vmcs_phys, ept_root_phys, false)
    }

    /// Registers a newly allocated VM (`is_svm == false` for Intel VT-x, `true` for AMD-V SVM)
    /// and grants its domain-5 capability handle to `owner`.
    pub fn register_with_backend(
        &mut self,
        owner: u64,
        vmxon_phys: u64,
        vmcs_phys: u64,
        ept_root_phys: u64,
        is_svm: bool,
    ) -> Result<u64, VmError> {
        self.can_create()?;
        let id = VmId(self.next_id);
        let handle = self.handles.grant(owner, id, RIGHT_VM)?;
        self.next_id += 1;
        let record = VmRecord {
            id,
            vmxon_phys,
            vmcs_phys,
            ept_root_phys,
            ept_table_frames: Vec::new(),
            pinned_vmos: Vec::new(),
            attached_pci_bdfs: Vec::new(),
            bound_irqs: Vec::new(),
            irq_rr_cursor: 0,
            mapped_guest_pages: 0,
            vmcs_initialized: false,
            vmcs_launched: false,
            vmcs_cpu: None,
            ept_dirty: true,
            in_flight: false,
            vmresume_count: 0,
            guest_msrs: GuestSyscallMsrs::default(),
            is_svm,
        };
        if let Some(slot) = self.vms.iter_mut().find(|s| s.is_none()) {
            *slot = Some(record);
        } else {
            self.vms.push(Some(record));
        }
        Ok(handle)
    }

    pub fn get_mut(&mut self, owner: u64, handle: u64) -> Result<&mut VmRecord, VmError> {
        let id = self.handles.resolve(owner, handle, RIGHT_VM)?;
        self.vms
            .iter_mut()
            .flatten()
            .find(|v| v.id == id)
            .ok_or(VmError::Handle)
    }

    /// Validates that `[gpa, gpa + pages * 4096)` fits within [`MAX_GUEST_PHYS_ADDR`].
    pub fn validate_guest_range(gpa: u64, pages: u64) -> Result<(), VmError> {
        if (gpa & 0xFFF) != 0 || pages == 0 {
            return Err(VmError::Address);
        }
        let len = pages.checked_mul(EPT_PAGE_SIZE).ok_or(VmError::Address)?;
        let end = gpa.checked_add(len).ok_or(VmError::Address)?;
        if end > MAX_GUEST_PHYS_ADDR {
            return Err(VmError::Address);
        }
        Ok(())
    }

    /// Destroys a single VM owned by `owner`, returning all physical frames and pinned VMO IDs.
    pub fn destroy(&mut self, owner: u64, handle: u64) -> Result<VmTeardown, VmError> {
        let id = self.handles.resolve(owner, handle, RIGHT_VM)?;
        if self.vms.iter().flatten().any(|v| v.id == id && v.in_flight) {
            return Err(VmError::Denied);
        }
        let id = self.handles.remove(owner, handle)?;
        let mut teardown = VmTeardown::default();
        if let Some(slot) = self
            .vms
            .iter_mut()
            .find(|s| s.as_ref().is_some_and(|v| v.id == id))
            && let Some(vm) = slot.take()
        {
            Self::collect_teardown(vm, &mut teardown);
        }
        Ok(teardown)
    }

    /// Reclaims every VM owned by `owner` on process exit/kill.
    pub fn close_owner(&mut self, owner: u64) -> VmTeardown {
        let mut teardown = VmTeardown::default();
        while let Some(handle) = self.handles.first(owner) {
            if let Ok(id) = self.handles.remove(owner, handle)
                && let Some(slot) = self
                    .vms
                    .iter_mut()
                    .find(|s| s.as_ref().is_some_and(|v| v.id == id))
                && let Some(vm) = slot.take()
            {
                Self::collect_teardown(vm, &mut teardown);
            }
        }
        teardown
    }

    fn collect_teardown(vm: VmRecord, out: &mut VmTeardown) {
        if !vm.is_svm && (vm.vmcs_launched || vm.vmcs_initialized) {
            out.launched_vmcs.push((vm.vmcs_phys, vm.vmcs_cpu));
        }
        out.detached_pci_bdfs.extend(vm.attached_pci_bdfs);
        out.frames.push(vm.vmxon_phys);
        out.frames.push(vm.vmcs_phys);
        out.frames.push(vm.ept_root_phys);
        out.frames.extend(vm.ept_table_frames);
        out.pinned_vmos.extend(vm.pinned_vmos);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ept_encoding_and_indices_match_intel_sdm() {
        // GPA = 0x0000_0080_4020_3000 -> PML4=1, PDPT=1, PD=1, PT=3
        let gpa = (1u64 << 39) | (1u64 << 30) | (1u64 << 21) | (3u64 << 12);
        assert_eq!(ept_indices(gpa), [1, 1, 1, 3]);

        let eptp = encode_eptp(0x0012_3000, true);
        assert_eq!(eptp, 0x0012_3000 | (3 << 3) | 6);
        let eptp_uc = encode_eptp(0x0012_3000, false);
        assert_eq!(eptp_uc, 0x0012_3000 | (3 << 3));

        // Non-leaf entries must have bits 5:3 = 0 and bits 2:0 = 7 (RWX).
        let pde = encode_ept_table_entry(0x0045_6000);
        assert_eq!(pde & 0x38, 0);
        assert_eq!(pde & 0x7, 0x7);

        // Leaf entries encode WB memory type in bits 5:3 and requested R/W/X in bits 2:0.
        let pte = encode_ept_leaf_entry(0x0078_9000, EPT_READ | EPT_EXEC, true);
        assert_eq!(pte, 0x0078_9000 | (6 << 3) | 0x5);

        // Explicit memory type encoding distinguishes UC (0), WC (1), and WB (6).
        let uc = encode_ept_leaf_memtype(0xFE00_0000, EPT_READ | EPT_WRITE, EPT_MEMTYPE_UC);
        assert_eq!(uc, 0xFE00_0000 | 0x3);
        let wc = encode_ept_leaf_memtype(0xFE00_0000, EPT_READ | EPT_WRITE, EPT_MEMTYPE_WC);
        assert_eq!(wc, 0xFE00_0000 | (1 << 3) | 0x3);
        assert_ne!(uc, wc);
        let wb = encode_ept_leaf_memtype(0x0020_0000, EPT_RWX, EPT_MEMTYPE_WB);
        assert_eq!(wb, 0x0020_0000 | (6 << 3) | 0x7);
    }

    #[test]
    fn vm_bound_irqs_enforce_validation_capacity_unbind_and_round_robin_fairness() {
        let mut table = VmTable::new();
        let h = table.register(1, 0x1000, 0x2000, 0x3000).unwrap();
        let vm = table.get_mut(1, h).unwrap();

        // Reserved exception vectors (0..32) are rejected.
        assert_eq!(vm.bind_irq(100, 0, 0, 0), Err(VmError::Invalid));
        assert_eq!(vm.bind_irq(100, 0, 31, 0), Err(VmError::Invalid));
        assert_eq!(vm.unbind_irq(100), Err(VmError::Handle));

        // Fill up to MAX_VM_BOUND_IRQS and reject overflow.
        for i in 0..MAX_VM_BOUND_IRQS {
            vm.bind_irq(100 + i as u64, i as u8, 0x40 + i as u8, 10)
                .unwrap();
        }
        assert_eq!(vm.bound_irqs.len(), MAX_VM_BOUND_IRQS);
        assert_eq!(vm.bind_irq(999, 10, 0x60, 0), Err(VmError::Full));

        // Re-binding an existing handle updates its vector & baseline in place even at capacity.
        vm.bind_irq(100, 0, 0x55, 20).unwrap();
        assert_eq!(vm.bound_irqs[0].guest_vector, 0x55);
        assert_eq!(vm.bound_irqs[0].last_count, 20);

        // Unbind frees capacity and unbind_all resets cleanly.
        vm.unbind_irq(103).unwrap();
        assert_eq!(vm.unbind_irq(103), Err(VmError::Handle));
        assert_eq!(vm.bound_irqs.len(), MAX_VM_BOUND_IRQS - 1);
        vm.unbind_all_irqs();
        assert!(vm.bound_irqs.is_empty());

        // Round-robin fairness: three simultaneously firing IRQs take turns without starvation.
        vm.bind_irq(1, 0, 0x40, 0).unwrap();
        vm.bind_irq(2, 1, 0x41, 0).unwrap();
        vm.bind_irq(3, 2, 0x42, 0).unwrap();

        let mut counts = [0u64; 3];
        assert_eq!(vm.take_pending_irq(|slot| counts[usize::from(slot)]), None);

        // All three fire simultaneously on every round: must deliver 0x40, 0x41, 0x42 in turn.
        counts = [5, 5, 5];
        assert_eq!(
            vm.take_pending_irq(|slot| counts[usize::from(slot)]),
            Some(0x40)
        );
        // Even if slot 0 fires again immediately (noisy IRQ!), slot 1 goes next!
        counts[0] = 6;
        assert_eq!(
            vm.take_pending_irq(|slot| counts[usize::from(slot)]),
            Some(0x41)
        );
        counts[0] = 7;
        assert_eq!(
            vm.take_pending_irq(|slot| counts[usize::from(slot)]),
            Some(0x42)
        );
        // Now round wraps back to noisy slot 0.
        assert_eq!(
            vm.take_pending_irq(|slot| counts[usize::from(slot)]),
            Some(0x40)
        );
        assert_eq!(vm.take_pending_irq(|slot| counts[usize::from(slot)]), None);

        // Counter reset below last_count resyncs without spurious delivery.
        counts[1] = 0;
        assert_eq!(vm.take_pending_irq(|slot| counts[usize::from(slot)]), None);
        counts[1] = 1;
        assert_eq!(
            vm.take_pending_irq(|slot| counts[usize::from(slot)]),
            Some(0x41)
        );

        // retain_valid_irqs prunes released handles cleanly.
        vm.retain_valid_irqs(|entry| entry.irq_handle != 2);
        assert_eq!(vm.bound_irqs.len(), 2);
        assert!(vm.bound_irqs.iter().all(|e| e.irq_handle != 2));
    }

    #[test]
    fn vmx_control_and_io_qualification_helpers_are_exact() {
        // allowed0 = 0x0000_0016 (bits 1,2,4 must be 1), allowed1 = 0x8000_00FF
        let msr = (0x8000_00FFu64 << 32) | 0x0000_0016u64;
        assert_eq!(adjust_vmx_ctrl(0x8000_0080, msr), 0x8000_0096);
        // Desired unsupported bit 20 gets cleared by allowed1.
        assert_eq!(adjust_vmx_ctrl(0x0010_0000, msr), 0x0000_0016);

        assert_eq!(adjust_vmx_cr(0x1, 0x21, 0xFFFF_FFFF), 0x21);
        // Port 0x3F8, 1-byte OUT (size=0, dir=0)
        assert_eq!(decode_io_qualification(0x03F8 << 16), (0x3F8, 1, false));
        // Port 0x64, 4-byte IN (size=3, dir=1)
        assert_eq!(
            decode_io_qualification((0x0064 << 16) | (1 << 3) | 3),
            (0x64, 4, true)
        );
    }

    #[test]
    fn vm_table_enforces_owner_isolation_quota_and_full_teardown() {
        let mut table = VmTable::new();
        let h1 = table.register(10, 0x1000, 0x2000, 0x3000).unwrap();
        assert_eq!((h1 >> 56) as u8, VM_HANDLE_DOMAIN);

        // Cross-owner access is strictly rejected.
        assert_eq!(table.get_mut(20, h1).err(), Some(VmError::Handle));
        assert_eq!(table.destroy(20, h1).err(), Some(VmError::Handle));

        {
            let vm = table.get_mut(10, h1).unwrap();
            vm.ept_table_frames.push(0x4000);
            vm.ept_table_frames.push(0x5000);
            vm.pinned_vmos.push(77);
        }

        // Fill remaining quota.
        for i in 1..MAX_VMS {
            let base = (i as u64 + 1) * 0x1_0000;
            table
                .register(10, base, base + 0x1000, base + 0x2000)
                .unwrap();
        }
        assert_eq!(
            table.register(10, 0x9_0000, 0x9_1000, 0x9_2000),
            Err(VmError::Full)
        );

        let td = table.destroy(10, h1).unwrap();
        assert_eq!(
            td.frames,
            alloc::vec![0x1000, 0x2000, 0x3000, 0x4000, 0x5000]
        );
        assert_eq!(td.pinned_vmos, alloc::vec![77]);
        assert_eq!(table.live_count(), MAX_VMS - 1);

        let all = table.close_owner(10);
        assert_eq!(all.frames.len(), (MAX_VMS - 1) * 3);
        assert_eq!(table.live_count(), 0);
    }

    #[test]
    fn vm_teardown_records_launched_vmcs_only_for_launched_vmx() {
        let mut table = VmTable::new();
        let h_vmx_launched = table.register(1, 0x1000, 0x2000, 0x3000).unwrap();
        let h_vmx_cold = table.register(1, 0x4000, 0x5000, 0x6000).unwrap();
        let h_svm_launched = table
            .register_with_backend(1, 0x7000, 0x8000, 0x9000, true)
            .unwrap();

        {
            let vm = table.get_mut(1, h_vmx_launched).unwrap();
            assert!(!vm.vmcs_launched);
            assert_eq!(vm.vmcs_cpu, None);
            assert!(vm.ept_dirty);
            assert_eq!(vm.vmresume_count, 0);
            assert!(!vm.is_svm);
            vm.vmcs_launched = true;
            vm.vmcs_cpu = Some(2);
            vm.vmresume_count = 42;
        }
        {
            let vm = table.get_mut(1, h_svm_launched).unwrap();
            assert!(vm.is_svm);
            vm.vmcs_launched = true;
            vm.vmcs_cpu = Some(1);
        }

        let td_launched = table.destroy(1, h_vmx_launched).unwrap();
        assert_eq!(td_launched.launched_vmcs, alloc::vec![(0x2000, Some(2))]);
        assert_eq!(td_launched.frames, alloc::vec![0x1000, 0x2000, 0x3000]);

        let td_cold = table.destroy(1, h_vmx_cold).unwrap();
        assert!(td_cold.launched_vmcs.is_empty());

        // Re-create one launched VMX VM alongside the launched SVM VM and verify close_owner.
        let h_vmx_owner = table.register(1, 0xA000, 0xB000, 0xC000).unwrap();
        {
            let vm = table.get_mut(1, h_vmx_owner).unwrap();
            vm.vmcs_launched = true;
            vm.vmcs_cpu = Some(0);
        }
        let td_owner = table.close_owner(1);
        assert_eq!(td_owner.launched_vmcs, alloc::vec![(0xB000, Some(0))]);
        assert_eq!(table.live_count(), 0);
    }

    #[test]
    fn vm_in_flight_blocks_destroy_and_initialized_vmcs_is_torn_down() {
        let mut table = VmTable::new();
        let h = table.register(5, 0x1000, 0x2000, 0x3000).unwrap();
        {
            let vm = table.get_mut(5, h).unwrap();
            vm.vmcs_initialized = true;
            vm.vmcs_cpu = Some(1);
            vm.in_flight = true;
        }
        assert_eq!(table.destroy(5, h), Err(VmError::Denied));
        assert_eq!(table.live_count(), 1);

        table.get_mut(5, h).unwrap().in_flight = false;
        let td = table.destroy(5, h).unwrap();
        assert_eq!(td.launched_vmcs, alloc::vec![(0x2000, Some(1))]);
        assert_eq!(table.live_count(), 0);
    }
}
