// SPDX-License-Identifier: Apache-2.0
use super::{
    Error, cpu,
    physical::Physical,
    tables::{
        self, ADDRESS, DeviceCaching, HUGE, NX, PAGE_SIZE_2M, PAGES_PER_2M, PRESENT, USER, WRITE,
    },
};
use core::marker::PhantomData;
use rustic_kernel::memory::{PAGE_SIZE, PagePermissions, VirtualPage, canonical};

/// Owns its root and lower-half tables/data. Higher-half kernel tables are shared
/// and must outlive every child. No borrowed data references escape this interface.
pub(super) struct AddressSpace {
    root: u64,
    kernel: bool,
    _local: PhantomData<*mut ()>,
}

impl AddressSpace {
    pub(super) fn root(&self) -> u64 {
        self.root
    }

    pub(super) fn is_active(&self) -> bool {
        self.root == cpu::root()
    }
    pub(super) fn from_kernel(root: u64) -> Self {
        Self {
            root,
            kernel: true,
            _local: PhantomData,
        }
    }

    pub(super) fn child(&self, memory: &mut Physical) -> Result<Self, Error> {
        if !self.kernel {
            return Err(Error::InvalidAddress);
        }
        let root = memory.allocate_zeroed()?;
        for index in 256..512 {
            memory.write(root, index, memory.read(self.root, index));
        }
        Ok(Self {
            root,
            kernel: false,
            _local: PhantomData,
        })
    }

    /// Caller retains only common kernel/stack references across the switch.
    pub(super) unsafe fn activate(&self) -> Result<(), Error> {
        if self.root == 0 {
            return Err(Error::InvalidAddress);
        }
        // SAFETY: Caller guarantees address-space lifetime and compatible stack/code.
        unsafe {
            cpu::activate(self.root);
        }
        Ok(())
    }

    pub(super) fn lookup(&self, memory: &Physical, address: u64) -> Option<tables::Mapping> {
        tables::lookup(memory, self.root, address)
    }

    pub(super) fn map_zeroed(
        &mut self,
        memory: &mut Physical,
        page: VirtualPage,
        permissions: PagePermissions,
    ) -> Result<(), Error> {
        if self.root == 0 {
            return Err(Error::InvalidAddress);
        }
        if !permissions.valid() {
            return Err(Error::WritableExecutable);
        }
        let address = page.address();
        if self.lookup(memory, address).is_some() {
            return Err(Error::AlreadyMapped);
        }
        let frame = memory.allocate_zeroed()?;
        let result = self.insert_frame(memory, address, frame, permissions);
        if result.is_err() {
            memory.release(frame)?;
        }
        result
    }

    /// Maps an already-allocated physical frame (e.g. a shared VMO page) at
    /// `page` without taking ownership of `physical_frame`: rollback on error
    /// releases only newly created page-table levels, never `physical_frame`.
    pub(super) fn map_existing_frame(
        &mut self,
        memory: &mut Physical,
        page: VirtualPage,
        physical_frame: u64,
        permissions: PagePermissions,
    ) -> Result<(), Error> {
        if self.root == 0 || !memory.frames.is_allocated(physical_frame) {
            return Err(Error::InvalidAddress);
        }
        if !permissions.valid() {
            return Err(Error::WritableExecutable);
        }
        let address = page.address();
        if self.lookup(memory, address).is_some() {
            return Err(Error::AlreadyMapped);
        }
        self.insert_frame(memory, address, physical_frame, permissions)
    }

    fn insert_frame(
        &mut self,
        memory: &mut Physical,
        address: u64,
        frame: u64,
        permissions: PagePermissions,
    ) -> Result<(), Error> {
        let mut created = [(0, 0, 0); 3];
        let mut count = 0;
        let result = (|| {
            let mut table = self.root;
            for level in (2..=4).rev() {
                let slot = tables::index(address, level);
                let entry = memory.read(table, slot);
                if entry & PRESENT == 0 {
                    let child = memory.allocate_zeroed()?;
                    memory.write(table, slot, child | PRESENT | WRITE | USER);
                    created[count] = (table, slot, child);
                    count += 1;
                    table = child;
                } else {
                    if entry & HUGE != 0 {
                        return Err(Error::CorruptTable);
                    }
                    table = entry & ADDRESS;
                }
            }
            memory.write(
                table,
                tables::index(address, 1),
                frame | tables::flags(permissions),
            );
            Ok(())
        })();
        if result.is_err() {
            for &(parent, slot, child) in created[..count].iter().rev() {
                memory.write(parent, slot, 0);
                memory.release(child)?;
            }
        }
        if cpu::root() == self.root {
            cpu::invalidate(address);
        }
        result
    }

    /// Maps one writable, non-executable device page with `caching` at `address`
    /// backed by `physical` without allocating or owning `physical`.
    /// On error, rolls back only newly allocated page-table levels.
    pub(super) fn map_mmio_page(
        &mut self,
        memory: &mut Physical,
        address: u64,
        physical: u64,
        user: bool,
        caching: DeviceCaching,
    ) -> Result<(), Error> {
        if self.root == 0
            || !canonical(address)
            || !address.is_multiple_of(PAGE_SIZE)
            || !physical.is_multiple_of(PAGE_SIZE)
            || (physical & !ADDRESS) != 0
        {
            return Err(Error::InvalidAddress);
        }
        let valid_domain = if user {
            !self.kernel && VirtualPage::new(address).is_some()
        } else {
            self.kernel && address >= 0xffff_8000_0000_0000
        };
        if !valid_domain {
            return Err(Error::InvalidAddress);
        }
        if self.lookup(memory, address).is_some() {
            return Err(Error::AlreadyMapped);
        }
        let branch_flags = PRESENT | WRITE | if user { USER } else { NX };
        let leaf_flags = PRESENT | WRITE | caching.leaf_bits() | NX | if user { USER } else { 0 };
        let mut created = [(0, 0, 0); 3];
        let mut count = 0;
        let result = (|| {
            let mut table = self.root;
            for level in (2..=4).rev() {
                let slot = tables::index(address, level);
                let entry = memory.read(table, slot);
                if entry & PRESENT == 0 {
                    let child = memory.allocate_zeroed()?;
                    memory.write(table, slot, child | branch_flags);
                    created[count] = (table, slot, child);
                    count += 1;
                    table = child;
                } else {
                    if entry & HUGE != 0 {
                        return Err(Error::CorruptTable);
                    }
                    table = entry & ADDRESS;
                }
            }
            memory.write(table, tables::index(address, 1), physical | leaf_flags);
            Ok(())
        })();
        if result.is_err() {
            for &(parent, slot, child) in created[..count].iter().rev() {
                memory.write(parent, slot, 0);
                memory.release(child)?;
            }
        } else if cpu::root() == self.root {
            cpu::invalidate(address);
        }
        result
    }

    /// Maps one 2 MiB-aligned writable, non-executable device huge page with `caching` at
    /// `address` backed by `physical` without allocating or owning `physical`.
    /// On error, rolls back only newly allocated PML4/PDPT/PD page-table frames.
    pub(super) fn map_mmio_page_2m(
        &mut self,
        memory: &mut Physical,
        address: u64,
        physical: u64,
        user: bool,
        caching: DeviceCaching,
    ) -> Result<(), Error> {
        if self.root == 0
            || !canonical(address)
            || !address.is_multiple_of(PAGE_SIZE_2M)
            || !physical.is_multiple_of(PAGE_SIZE_2M)
            || (physical & !ADDRESS) != 0
        {
            return Err(Error::InvalidAddress);
        }
        let valid_domain = if user {
            !self.kernel
                && VirtualPage::new(address).is_some()
                && VirtualPage::new(address + PAGE_SIZE_2M - PAGE_SIZE).is_some()
        } else {
            self.kernel && address >= 0xffff_8000_0000_0000
        };
        if !valid_domain {
            return Err(Error::InvalidAddress);
        }
        let branch_flags = PRESENT | WRITE | if user { USER } else { NX };
        let leaf_flags =
            PRESENT | WRITE | caching.leaf_bits_2m() | NX | if user { USER } else { 0 };
        let mut created = [(0, 0, 0); 2];
        let mut count = 0;
        let result = (|| {
            let mut table = self.root;
            for level in (3..=4).rev() {
                let slot = tables::index(address, level);
                let entry = memory.read(table, slot);
                if entry & PRESENT == 0 {
                    let child = memory.allocate_zeroed()?;
                    memory.write(table, slot, child | branch_flags);
                    created[count] = (table, slot, child);
                    count += 1;
                    table = child;
                } else {
                    if entry & HUGE != 0 {
                        return Err(Error::CorruptTable);
                    }
                    table = entry & ADDRESS;
                }
            }
            let pd_slot = tables::index(address, 2);
            if memory.read(table, pd_slot) & PRESENT != 0 {
                return Err(Error::AlreadyMapped);
            }
            memory.write(table, pd_slot, physical | leaf_flags);
            Ok(())
        })();
        if result.is_err() {
            for &(parent, slot, child) in created[..count].iter().rev() {
                memory.write(parent, slot, 0);
                memory.release(child)?;
            }
        } else if cpu::root() == self.root {
            cpu::invalidate(address);
        }
        result
    }

    /// Unmaps one MMIO/framebuffer entry at `address` (either a 2 MiB PD huge leaf covering
    /// 512 4 KiB pages, or a 4 KiB PT leaf covering 1 page) WITHOUT releasing the underlying
    /// physical device address, freeing empty intermediate tables and returning the number of
    /// 4 KiB pages unmapped (`512` or `1`).
    pub(super) fn unmap_mmio_step_keep_frame(
        &mut self,
        memory: &mut Physical,
        address: u64,
        max_pages: u64,
    ) -> Result<u64, Error> {
        if self.root == 0 || !canonical(address) || !address.is_multiple_of(PAGE_SIZE) {
            return Err(Error::InvalidAddress);
        }
        let mut path = [(0, 0, 0); 2];
        let mut table = self.root;
        for (depth, level) in (3..=4).rev().enumerate() {
            let slot = tables::index(address, level);
            let entry = memory.read(table, slot);
            if entry & PRESENT == 0 {
                return Err(Error::NotMapped);
            }
            if entry & HUGE != 0 {
                return Err(Error::CorruptTable);
            }
            let child = entry & ADDRESS;
            path[depth] = (table, slot, child);
            table = child;
        }
        let pd_slot = tables::index(address, 2);
        let pd_entry = memory.read(table, pd_slot);
        if pd_entry & PRESENT == 0 {
            return Err(Error::NotMapped);
        }
        if pd_entry & HUGE != 0 {
            if !address.is_multiple_of(PAGE_SIZE_2M) || max_pages < PAGES_PER_2M {
                return Err(Error::InvalidAddress);
            }
            memory.write(table, pd_slot, 0);
            if cpu::root() == self.root {
                cpu::invalidate(address);
            }
            for &(parent, slot, child) in path.iter().rev() {
                if !memory.empty(child) {
                    break;
                }
                memory.write(parent, slot, 0);
                memory.release(child)?;
            }
            if cpu::root() == self.root {
                // SAFETY: Same live root and upper mappings; only unused lower tables removed.
                unsafe {
                    cpu::activate(self.root);
                }
            }
            return Ok(PAGES_PER_2M);
        }
        self.unmap_address_keep_frame(memory, address)?;
        Ok(1)
    }

    /// Removes the leaf PTE for `page` and frees empty lower page-table levels
    /// WITHOUT releasing the underlying physical data frame. Returns that frame.
    pub(super) fn unmap_keep_frame(
        &mut self,
        memory: &mut Physical,
        page: VirtualPage,
    ) -> Result<u64, Error> {
        self.unmap_address_keep_frame(memory, page.address())
    }

    /// Removes the leaf PTE at a canonical page-aligned `address` and frees
    /// empty lower page-table levels WITHOUT releasing the mapped physical frame.
    pub(super) fn unmap_address_keep_frame(
        &mut self,
        memory: &mut Physical,
        address: u64,
    ) -> Result<u64, Error> {
        if self.root == 0 || !canonical(address) || !address.is_multiple_of(PAGE_SIZE) {
            return Err(Error::InvalidAddress);
        }
        let mut path = [(0, 0, 0); 3];
        let mut table = self.root;
        for (depth, level) in (2..=4).rev().enumerate() {
            let slot = tables::index(address, level);
            let entry = memory.read(table, slot);
            if entry & PRESENT == 0 {
                return Err(Error::NotMapped);
            }
            if entry & HUGE != 0 {
                return Err(Error::CorruptTable);
            }
            let child = entry & ADDRESS;
            path[depth] = (table, slot, child);
            table = child;
        }
        let slot = tables::index(address, 1);
        let entry = memory.read(table, slot);
        if entry & PRESENT == 0 {
            return Err(Error::NotMapped);
        }
        let physical = entry & ADDRESS;
        memory.write(table, slot, 0);
        if cpu::root() == self.root {
            cpu::invalidate(address);
        }
        for &(parent, slot, child) in path.iter().rev() {
            if !memory.empty(child) {
                break;
            }
            memory.write(parent, slot, 0);
            memory.release(child)?;
        }
        // Reload also flushes paging-structure caches after freeing empty tables.
        if cpu::root() == self.root {
            // SAFETY: Same live root and upper mappings; only unused lower tables removed.
            unsafe {
                cpu::activate(self.root);
            }
        }
        Ok(physical)
    }

    pub(super) fn unmap(&mut self, memory: &mut Physical, page: VirtualPage) -> Result<(), Error> {
        let frame = self.unmap_keep_frame(memory, page)?;
        memory.release(frame)
    }

    pub(super) fn destroy(&mut self, memory: &mut Physical) -> Result<(), Error> {
        if self.kernel || self.root == cpu::root() {
            return Err(Error::ActiveSpace);
        }
        if self.root == 0 {
            return Err(Error::InvalidAddress);
        }
        for slot in 0..256 {
            let entry = memory.read(self.root, slot);
            if entry & PRESENT != 0 {
                release_tree(memory, entry & ADDRESS, 3)?;
            }
        }
        memory.release(self.root)?;
        self.root = 0;
        Ok(())
    }
}

fn release_tree(memory: &mut Physical, table: u64, level: usize) -> Result<(), Error> {
    for slot in 0..512 {
        let entry = memory.read(table, slot);
        if entry & PRESENT == 0 {
            continue;
        }
        if level == 1 {
            memory.release(entry & ADDRESS)?;
        } else if entry & HUGE != 0 {
            // User spaces only install 2 MiB leaves for non-owned WC device framebuffers;
            // skip descending into a nonexistent PT and never free the device physical range.
            if level != 2 {
                return Err(Error::CorruptTable);
            }
        } else {
            release_tree(memory, entry & ADDRESS, level - 1)?;
        }
    }
    memory.release(table)
}
