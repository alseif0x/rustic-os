// SPDX-License-Identifier: Apache-2.0
use super::loader::TlsTemplate;
use crate::arch::{
    interrupts::{FpuState, Frame},
    memory::UserSpace,
};
use alloc::vec::Vec;
use rustic_kernel::process::{
    heap::Region,
    threads::{StackPool, StackSlot},
};

// Keep `Pending::Any` inline and `Copy` so `WAIT_SET` never heap-allocates on the hot syscall path.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy)]
pub(super) enum Pending {
    Ipc(u64),
    Console,
    Any {
        handles: [u64; rustic_abi::runtime::MAX_WAIT_HANDLES],
        count: usize,
        deadline: u64,
    },
    Block {
        handle: u64,
        id: u64,
    },
    Futex {
        addr: u64,
        deadline_ns: Option<u64>,
    },
}

/// Per-thread scheduling state.
///
/// Kernel wait blocking (`Pending`) is stored in `pending` rather than as a
/// duplicate enum variant so unowned readiness wakeups (`waiters.rs`,
/// `ipc_control.rs`) clearing `process.pending = None` immediately restore
/// readiness without drifting out of sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ThreadState {
    /// Runnable when this thread's `pending` is `None`; otherwise waiting on `pending`.
    Active,
    /// Blocked waiting for sibling thread `tid` to exit (`pending` is always `None`).
    Joining(u64),
    /// Worker thread exited with `code`; stack and TCB remain until joined or reaped.
    Exited(u64),
}

pub(super) struct Thread {
    pub(super) tid: u64,
    /// Saved register frame when this thread is not `Process::active_thread`.
    pub(super) frame: Frame,
    /// Per-thread 16-byte aligned FXSAVE64/FXRSTOR64 area.
    pub(super) fpu: FpuState,
    /// Per-thread x86_64 `IA32_FS_BASE` TLS pointer (zero or canonical user address).
    pub(super) fs_base: u64,
    /// Saved wait state when this thread is not `Process::active_thread`.
    pub(super) pending: Option<Pending>,
    pub(super) state: ThreadState,
    /// `None` for the main thread (index 0); `Some(slot)` for worker threads.
    pub(super) stack_slot: Option<StackSlot>,
    /// Logical CPU currently executing this thread in Ring 3, or `None` when parked.
    pub(super) running_on: Option<usize>,
    /// Last logical CPU that executed this thread (soft cache-affinity hint for SMP v2).
    pub(super) last_cpu: Option<usize>,
}

/// Registered one-shot Ring-3 redirector for hardware `0x0F 0x05` (`syscall`) traps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SyscallTrap {
    pub(super) handler_rip: u64,
    pub(super) ctx_va: u64,
    pub(super) trap_stack_top: u64,
}

pub(super) struct Process {
    pub(super) parent: u64,
    pub(super) program: u64,
    /// Explicit hardware-capability grant permitting PCI/MMIO/DMA syscalls (`36..=41`).
    pub(super) allow_device: bool,
    /// Explicit least-privilege hypervisor grant permitting pure `VM_*` syscalls without PCI/DMA/MMIO access.
    pub(super) allow_vm: bool,
    /// Scheduling class (`0=Interactive`, `1=Normal`, `2=Background`), defaulting to `SCHED_CLASS_NORMAL`.
    pub(super) sched_class: u8,
    pub(super) space: UserSpace,
    /// ASLR load bias applied to `ET_DYN` PIE binaries (`0` for fixed `ET_EXEC`).
    pub(super) load_bias: u64,
    /// ASLR-randomized main user stack top virtual address.
    pub(super) stack_top: u64,
    /// Whether this process was loaded as an `ET_DYN` PIE binary.
    pub(super) is_pie: bool,
    /// SHA-256 digest of this process's shared read-only `.text`/`.rodata` cache entry.
    pub(super) text_digest: Option<[u8; 32]>,
    /// Shared read-only `(base_va, pages)` ranges to unmap before `destroy_user`.
    pub(super) shared_ro_ranges: Vec<(u64, u64)>,
    /// Count of read-only frames reused from `SharedTextCache` (eager or demand-paged).
    pub(super) shared_text_reused: usize,
    /// Count of Ring-3 `#PF` demand-paged read-only `.text`/`.rodata` pages satisfied.
    pub(super) demand_faults: usize,
    /// Number of `R_X86_64_RELATIVE` PIE relocations applied on load.
    pub(super) relocations_applied: usize,
    /// Optional `PT_TLS` template cloned onto newly spawned worker thread stacks.
    pub(super) tls_template: Option<TlsTemplate>,
    /// Optional page-aligned `(start_page, pages)` span from `PT_GNU_RELRO` eligible for
    /// one-way read-only locking (`PROTECT(..., READ)`).
    pub(super) relro_range: Option<(u64, u64)>,
    /// Heap window pages this process owns; dropped with the record on reap.
    pub(super) heap: Region,
    /// Live register frame of `threads[active_thread]`.
    pub(super) frame: Frame,
    /// Live pending wait of `threads[active_thread]`.
    pub(super) pending: Option<Pending>,
    /// Live and unjoined-exited threads; index 0 is always the main thread.
    pub(super) threads: Vec<Thread>,
    /// Index in `threads` whose live `frame` and `pending` currently reside in `Process`.
    pub(super) active_thread: usize,
    /// Round-robin cursor of the last thread executed in this process.
    pub(super) thread_cursor: usize,
    /// Worker stack slot allocator inside `0x7000_0000..0x7F00_0000`.
    pub(super) thread_stacks: StackPool,
    /// Next monotonic thread identifier to assign on `THREAD_SPAWN`.
    pub(super) next_tid: u64,
    /// Number of threads of this process currently executing on CPUs outside `KERNEL_LOCK`.
    pub(super) running_threads: usize,
    /// Set while a CPU is draining sibling threads out of Ring 3 before mutating `space`.
    pub(super) quiescing: bool,
    pub(super) preemptions: u64,
    pub(super) cpu_ticks: u64,
    pub(super) reports: u64,
    pub(super) last_report: u64,
    pub(super) calls: u64,
    /// Optional one-shot Ring-3 trap redirector for `0x0F 0x05` (`syscall`) entries.
    pub(super) syscall_trap: Option<SyscallTrap>,
}

impl Process {
    pub(super) fn fixture_progress(&self) -> u64 {
        self.frame.registers[3]
    }

    /// Swap `Process::frame` and `Process::pending` so `next` becomes `active_thread`.
    pub(super) fn switch_thread(&mut self, next: usize) {
        debug_assert!(next < self.threads.len());
        if next == self.active_thread {
            return;
        }
        core::mem::swap(&mut self.frame, &mut self.threads[self.active_thread].frame);
        core::mem::swap(
            &mut self.pending,
            &mut self.threads[self.active_thread].pending,
        );
        core::mem::swap(&mut self.frame, &mut self.threads[next].frame);
        core::mem::swap(&mut self.pending, &mut self.threads[next].pending);
        self.active_thread = next;
    }

    /// Remove a non-main, non-active worker thread while keeping `active_thread`
    /// and `thread_cursor` aligned with the shifted vector.
    pub(super) fn remove_thread(&mut self, index: usize) -> Thread {
        assert!(index != 0 && index != self.active_thread);
        let removed = self.threads.remove(index);
        if index < self.active_thread {
            self.active_thread -= 1;
        }
        if index < self.thread_cursor {
            self.thread_cursor -= 1;
        } else if self.thread_cursor >= self.threads.len() {
            self.thread_cursor = self.threads.len() - 1;
        }
        removed
    }

    pub(super) fn thread_pending(&self, index: usize) -> Option<Pending> {
        if index == self.active_thread {
            self.pending
        } else {
            self.threads[index].pending
        }
    }

    pub(super) fn is_thread_ready(&self, index: usize) -> bool {
        self.threads[index].state == ThreadState::Active
            && self.threads[index].running_on.is_none()
            && self.thread_pending(index).is_none()
    }

    pub(super) fn has_ready_thread_on_cpu(&self, cpu_id: usize) -> bool {
        (0..self.threads.len())
            .any(|i| self.is_thread_ready(i) && self.threads[i].last_cpu == Some(cpu_id))
    }

    pub(super) fn has_ready_thread(&self) -> bool {
        (0..self.threads.len()).any(|index| self.is_thread_ready(index))
    }

    pub(super) fn find_thread_by_tid(&self, tid: u64) -> Option<usize> {
        self.threads.iter().position(|thread| thread.tid == tid)
    }

    /// Pick the next ready thread in round-robin order starting strictly after
    /// `thread_cursor` (wrapping to `thread_cursor` itself last).
    pub(super) fn pick_next_ready_thread(&self) -> Option<usize> {
        let len = self.threads.len();
        if len == 0 {
            return None;
        }
        let start = self.thread_cursor % len;
        for distance in 1..=len {
            let index = (start + distance) % len;
            if self.is_thread_ready(index) {
                return Some(index);
            }
        }
        None
    }

    /// Find an active parked thread that currently owns a kernel `Pending` wait.
    pub(super) fn first_pending_thread(&self) -> Option<usize> {
        (0..self.threads.len()).find(|&index| {
            self.threads[index].state == ThreadState::Active
                && self.threads[index].running_on.is_none()
                && self.thread_pending(index).is_some()
        })
    }

    pub(super) fn clear_all_pending(&mut self) {
        self.pending = None;
        for thread in &mut self.threads {
            thread.pending = None;
        }
    }
}
