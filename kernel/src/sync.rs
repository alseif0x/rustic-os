// SPDX-License-Identifier: Apache-2.0
//! Ordered fine-grained SMP locking hierarchy and per-CPU lock-order verification.
//!
//! Pure `#![no_std]` + `#![forbid(unsafe_code)]` kernel mechanism enforcing a strict
//! ascending lock acquisition order across all five kernel subsystems so AB-BA
//! deadlocks are impossible by construction:
//!
//! ```text
//! Level 1: Sched (process lifecycle table, thread frames, session)
//! Level 2: Ipc   (IPC channel/handle broker)
//! Level 3: Vmo   (VMO table and shared read-only `.text` cache)
//! Level 4: Hw    (PCIe/MSI-X/DMA/GOP hardware table, block service, MCFG)
//! Level 5: Mem   (physical frame allocator and page-table mutations)
//! ```
//!
//! Any CPU may hold multiple locks concurrently ONLY in strictly increasing
//! [`LockLevel`] order (`1 < 2 < 3 < 4 < 5`), and disjoint subsystem locks
//! (e.g., `Ipc` on CPU 0 and `Mem` or `Hw` on CPU 1) never serialize one another.
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Total number of ordered fine-grained kernel subsystem lock levels.
pub const LOCK_LEVEL_COUNT: usize = 5;

/// Bounded spin-loop iteration cap while waiting for remote TLB/`VMCLEAR` shootdown ACKs.
///
/// Prevents a permanent multi-core freeze if CPU 0 has interrupts masked (`IF=0`), which
/// stalls `VECTOR_BSP_TICK` and stops tick-based deadlines from advancing.
pub const MAX_SHOOTDOWN_SPINS: u32 = 4_000_000;

const SHOOTDOWN_MASK_BITS: u64 = 0xFFFF;
const SHOOTDOWN_GEN_SHIFT: u32 = 16;
const SHOOTDOWN_GEN_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Lock-free generation-tagged per-CPU pending ACK bitmask for up to 16 CPUs.
///
/// State layout: `(generation: u48) << 16 | (pending_mask: u16)`.
/// Advancing the 48-bit generation on every shootdown ensures a late hardware IPI or
/// inline poll from a timed-out shootdown can never clear a pending bit belonging to
/// a newer shootdown or double-count acknowledgments.
pub struct ShootdownBarrier {
    state: AtomicU64,
}

impl ShootdownBarrier {
    /// Creates an idle shootdown barrier with no pending CPUs.
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Computes the bitmask of all online remote CPUs (`0..online_cpus.min(16)`)
    /// excluding `sender_cpu`.
    pub const fn target_mask(online_cpus: usize, sender_cpu: usize) -> u16 {
        let online = if online_cpus > 16 { 16 } else { online_cpus };
        if online <= 1 {
            return 0;
        }
        let all = if online == 16 {
            u16::MAX
        } else {
            (1u16 << online) - 1
        };
        let self_bit = if sender_cpu < 16 {
            1u16 << sender_cpu
        } else {
            0
        };
        all & !self_bit
    }

    /// Publishes a new shootdown generation targeting `target_mask`, returning the
    /// assigned non-zero generation tag. Caller must hold the shootdown serializer.
    pub fn arm(&self, target_mask: u16) -> u64 {
        let prev_gen =
            (self.state.load(Ordering::Relaxed) >> SHOOTDOWN_GEN_SHIFT) & SHOOTDOWN_GEN_MASK;
        let mut next_gen = (prev_gen + 1) & SHOOTDOWN_GEN_MASK;
        if next_gen == 0 {
            next_gen = 1;
        }
        self.state.store(
            (next_gen << SHOOTDOWN_GEN_SHIFT) | u64::from(target_mask),
            Ordering::Release,
        );
        next_gen
    }

    /// Returns `true` when zero CPUs still have a pending shootdown bit set.
    pub fn is_complete(&self) -> bool {
        (self.state.load(Ordering::Acquire) & SHOOTDOWN_MASK_BITS) == 0
    }

    /// Returns `Some(generation)` if `cpu_index` (`0..16`) currently has a pending
    /// shootdown bit set.
    pub fn pending_for(&self, cpu_index: usize) -> Option<u64> {
        if cpu_index >= 16 {
            return None;
        }
        let raw = self.state.load(Ordering::Acquire);
        if (raw & (1u64 << cpu_index)) != 0 {
            Some(raw >> SHOOTDOWN_GEN_SHIFT)
        } else {
            None
        }
    }

    /// Atomically clears `cpu_index`'s pending bit strictly if the barrier is still
    /// on `expected_gen`. Returns `true` iff this call transitioned the bit `1 -> 0`.
    pub fn acknowledge(&self, cpu_index: usize, expected_gen: u64) -> bool {
        if cpu_index >= 16 {
            return false;
        }
        let bit = 1u64 << cpu_index;
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur >> SHOOTDOWN_GEN_SHIFT) != expected_gen || (cur & bit) == 0 {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur & !bit,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically clears any remaining pending bits for `expected_gen` at shootdown
    /// completion or timeout. Returns `(acked_count, timed_out_with_missing_acks)`.
    pub fn finish(&self, expected_gen: u64, target_mask: u16) -> (u64, bool) {
        let prev = self
            .state
            .swap(expected_gen << SHOOTDOWN_GEN_SHIFT, Ordering::AcqRel);
        let remaining = (prev & SHOOTDOWN_MASK_BITS) as u16 & target_mask;
        let acked = u64::from(
            target_mask
                .count_ones()
                .saturating_sub(remaining.count_ones()),
        );
        (acked, remaining != 0)
    }
}

impl Default for ShootdownBarrier {
    fn default() -> Self {
        Self::new()
    }
}

/// Strict ascending lock-ordering hierarchy across kernel subsystems.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LockLevel {
    /// Process lifecycle `Table`, per-process thread frames, and session state.
    Sched = 1,
    /// IPC channel and handle `Broker`.
    Ipc = 2,
    /// `VmoTable` and demand-paged `SharedTextCache`.
    Vmo = 3,
    /// `HwTable`, `block::Service`, and PCIe `MCFG` descriptors.
    Hw = 4,
    /// Physical frame allocator and 4-level page-table `Memory`.
    Mem = 5,
}

impl LockLevel {
    /// Converts a raw level discriminant (`1..=5`) into a typed [`LockLevel`].
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Sched),
            2 => Some(Self::Ipc),
            3 => Some(Self::Vmo),
            4 => Some(Self::Hw),
            5 => Some(Self::Mem),
            _ => None,
        }
    }

    /// Zero-based telemetry array index (`0..5`).
    pub const fn index(self) -> usize {
        (self as usize) - 1
    }

    /// Bitmask bit representing this lock level (`1 << level`).
    pub const fn bit(self) -> u32 {
        1u32 << (self as u8)
    }

    /// Bitmask of all lock levels at or above `self` (invalid to hold when acquiring `self`).
    pub const fn forbidden_held_mask(self) -> u32 {
        !((1u32 << (self as u8)) - 1)
    }
}

/// Diagnostic payload returned when a lock acquisition violates ascending order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockOrderViolation {
    pub requested: LockLevel,
    pub held_mask: u32,
}

/// Per-CPU atomic bitmask tracking currently held [`LockLevel`]s.
///
/// Accessed exclusively by its owning CPU with interrupts masked (`IF=0`), while
/// remaining safe for cross-CPU diagnostic inspection.
#[derive(Debug)]
pub struct LockOrderState {
    held_mask: AtomicU32,
}

impl LockOrderState {
    /// Creates an empty per-CPU lock state (zero locks held).
    pub const fn new() -> Self {
        Self {
            held_mask: AtomicU32::new(0),
        }
    }

    /// Returns the raw bitmask of currently held [`LockLevel`]s on this CPU.
    pub fn held_mask(&self) -> u32 {
        self.held_mask.load(Ordering::Relaxed)
    }

    /// Validates that `level` is strictly greater than every currently held lock
    /// on this CPU and records `level` as held.
    pub fn try_push(&self, level: LockLevel) -> Result<(), LockOrderViolation> {
        let held = self.held_mask.load(Ordering::Relaxed);
        if (held & level.forbidden_held_mask()) != 0 {
            return Err(LockOrderViolation {
                requested: level,
                held_mask: held,
            });
        }
        self.held_mask.store(held | level.bit(), Ordering::Relaxed);
        Ok(())
    }

    /// Clears `level` from this CPU's held lock mask upon guard drop.
    pub fn pop(&self, level: LockLevel) {
        let held = self.held_mask.load(Ordering::Relaxed);
        debug_assert!((held & level.bit()) != 0, "popping unheld lock level");
        self.held_mask.store(held & !level.bit(), Ordering::Relaxed);
    }
}

impl Default for LockOrderState {
    fn default() -> Self {
        Self::new()
    }
}

/// Lock-free atomic contention and order-check telemetry across the 5 subsystem locks.
pub struct LockTelemetry {
    acquisitions: [AtomicU64; LOCK_LEVEL_COUNT],
    contentions: [AtomicU64; LOCK_LEVEL_COUNT],
    order_checks: AtomicU64,
    violations: AtomicU64,
}

/// Point-in-time snapshot of [`LockTelemetry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockTelemetrySnapshot {
    pub acquisitions: [u64; LOCK_LEVEL_COUNT],
    pub contentions: [u64; LOCK_LEVEL_COUNT],
    pub order_checks: u64,
    pub violations: u64,
}

impl LockTelemetry {
    pub const fn new() -> Self {
        Self {
            acquisitions: [const { AtomicU64::new(0) }; LOCK_LEVEL_COUNT],
            contentions: [const { AtomicU64::new(0) }; LOCK_LEVEL_COUNT],
            order_checks: AtomicU64::new(0),
            violations: AtomicU64::new(0),
        }
    }

    pub fn record_acquire(&self, level: LockLevel, contended: bool) {
        let idx = level.index();
        self.acquisitions[idx].fetch_add(1, Ordering::Relaxed);
        self.order_checks.fetch_add(1, Ordering::Relaxed);
        if contended {
            self.contentions[idx].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_violation(&self) {
        self.violations.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> LockTelemetrySnapshot {
        let mut acquisitions = [0u64; LOCK_LEVEL_COUNT];
        let mut contentions = [0u64; LOCK_LEVEL_COUNT];
        for i in 0..LOCK_LEVEL_COUNT {
            acquisitions[i] = self.acquisitions[i].load(Ordering::Relaxed);
            contentions[i] = self.contentions[i].load(Ordering::Relaxed);
        }
        LockTelemetrySnapshot {
            acquisitions,
            contentions,
            order_checks: self.order_checks.load(Ordering::Relaxed),
            violations: self.violations.load(Ordering::Relaxed),
        }
    }
}

impl Default for LockTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_strict_ascending_lock_order_and_rejects_inversions_and_reentry() {
        let state = LockOrderState::new();
        assert_eq!(state.held_mask(), 0);

        // Valid ascending chain: Sched (1) -> Ipc (2) -> Vmo (3) -> Hw (4) -> Mem (5).
        assert_eq!(state.try_push(LockLevel::Sched), Ok(()));
        assert_eq!(state.try_push(LockLevel::Ipc), Ok(()));
        assert_eq!(state.try_push(LockLevel::Mem), Ok(()));

        // Attempting to acquire a lower or equal level while holding Mem (5) MUST fail.
        assert_eq!(
            state.try_push(LockLevel::Hw),
            Err(LockOrderViolation {
                requested: LockLevel::Hw,
                held_mask: LockLevel::Sched.bit() | LockLevel::Ipc.bit() | LockLevel::Mem.bit(),
            })
        );
        assert_eq!(
            state.try_push(LockLevel::Mem),
            Err(LockOrderViolation {
                requested: LockLevel::Mem,
                held_mask: LockLevel::Sched.bit() | LockLevel::Ipc.bit() | LockLevel::Mem.bit(),
            })
        );
        assert_eq!(
            state.try_push(LockLevel::Sched),
            Err(LockOrderViolation {
                requested: LockLevel::Sched,
                held_mask: LockLevel::Sched.bit() | LockLevel::Ipc.bit() | LockLevel::Mem.bit(),
            })
        );

        // Unwind in reverse order and re-verify fresh valid disjoint path: Vmo (3) -> Mem (5).
        state.pop(LockLevel::Mem);
        state.pop(LockLevel::Ipc);
        state.pop(LockLevel::Sched);
        assert_eq!(state.held_mask(), 0);

        assert_eq!(state.try_push(LockLevel::Vmo), Ok(()));
        assert_eq!(state.try_push(LockLevel::Mem), Ok(()));
        assert!(state.try_push(LockLevel::Ipc).is_err());
        state.pop(LockLevel::Mem);
        state.pop(LockLevel::Vmo);
        assert_eq!(state.held_mask(), 0);
    }

    #[test]
    fn tracks_independent_per_cpu_lock_masks_and_telemetry() {
        let cpu0 = LockOrderState::new();
        let cpu1 = LockOrderState::new();
        let tel = LockTelemetry::new();

        // CPU 0 holds Sched -> Ipc while CPU 1 concurrently holds Vmo -> Mem.
        assert_eq!(cpu0.try_push(LockLevel::Sched), Ok(()));
        tel.record_acquire(LockLevel::Sched, false);
        assert_eq!(cpu0.try_push(LockLevel::Ipc), Ok(()));
        tel.record_acquire(LockLevel::Ipc, true);

        assert_eq!(cpu1.try_push(LockLevel::Vmo), Ok(()));
        tel.record_acquire(LockLevel::Vmo, false);
        assert_eq!(cpu1.try_push(LockLevel::Mem), Ok(()));
        tel.record_acquire(LockLevel::Mem, false);

        assert_eq!(
            cpu0.held_mask() & cpu1.held_mask(),
            0,
            "disjoint subsystem locks must have disjoint bitmasks"
        );
        let snap = tel.snapshot();
        assert_eq!(snap.acquisitions, [1, 1, 1, 0, 1]);
        assert_eq!(snap.contentions, [0, 1, 0, 0, 0]);
        assert_eq!(snap.order_checks, 4);
        assert_eq!(snap.violations, 0);

        cpu0.pop(LockLevel::Ipc);
        cpu0.pop(LockLevel::Sched);
        cpu1.pop(LockLevel::Mem);
        cpu1.pop(LockLevel::Vmo);
        assert_eq!(cpu0.held_mask(), 0);
        assert_eq!(cpu1.held_mask(), 0);
    }

    #[test]
    fn shootdown_barrier_tracks_16_cpus_fences_stale_generations_and_reports_timeouts() {
        assert_eq!(ShootdownBarrier::target_mask(1, 0), 0);
        assert_eq!(ShootdownBarrier::target_mask(2, 0), 0b10);
        assert_eq!(ShootdownBarrier::target_mask(2, 1), 0b01);
        assert_eq!(ShootdownBarrier::target_mask(16, 0), 0xFFFE);
        assert_eq!(ShootdownBarrier::target_mask(16, 5), 0xFFFF ^ (1 << 5));
        const { assert!(MAX_SHOOTDOWN_SPINS > 0 && MAX_SHOOTDOWN_SPINS <= 10_000_000) };

        let barrier = ShootdownBarrier::new();
        assert!(barrier.is_complete());

        // Normal full-ack cycle across 4 CPUs initiated by CPU 0.
        let mask4 = ShootdownBarrier::target_mask(4, 0);
        assert_eq!(mask4, 0b1110);
        let gen1 = barrier.arm(mask4);
        assert!(gen1 >= 1);
        assert!(!barrier.is_complete());
        assert_eq!(barrier.pending_for(0), None);
        for cpu in 1..4 {
            assert_eq!(barrier.pending_for(cpu), Some(gen1));
            assert!(barrier.acknowledge(cpu, gen1));
            // Duplicate acknowledgment (e.g., latched IPI after inline service) is ignored.
            assert!(!barrier.acknowledge(cpu, gen1));
        }
        assert!(barrier.is_complete());
        assert_eq!(barrier.finish(gen1, mask4), (3, false));

        // Partial timeout cycle: only CPU 1 acks gen2; finish clears CPUs 2 & 3.
        let gen2 = barrier.arm(mask4);
        assert!(gen2 > gen1);
        assert!(barrier.acknowledge(1, gen2));
        assert!(!barrier.is_complete());
        assert_eq!(barrier.finish(gen2, mask4), (1, true));
        assert!(barrier.is_complete());

        // Late ack from timed-out gen2 must NEVER clear a pending bit belonging to gen3!
        let gen3 = barrier.arm(mask4);
        assert!(gen3 > gen2);
        assert!(!barrier.acknowledge(2, gen2));
        assert_eq!(barrier.pending_for(2), Some(gen3));
        assert!(barrier.acknowledge(2, gen3));
        assert!(barrier.acknowledge(1, gen3));
        assert!(barrier.acknowledge(3, gen3));
        assert_eq!(barrier.finish(gen3, mask4), (3, false));
    }
}
