// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]`, zero-unsafe 3-class weighted scheduling policy with a strict
//! `>= 5%` anti-starvation floor for background workloads (`#280` / `#268`).
//!
//! Mechanism only: the kernel exposes three explicit classes (`Interactive`, `Normal`,
//! `Background`) and enforces deterministic weighted round-robin across a 20-slot cycle
//! (`13 Interactive / 6 Normal / 1 Background = 65% / 30% / 5%`), redistributing any
//! unused slot to the highest-priority runnable class so no CPU quantum is wasted.
#![forbid(unsafe_code)]

use rustic_abi::runtime::{SCHED_CLASS_BACKGROUND, SCHED_CLASS_INTERACTIVE, SCHED_CLASS_NORMAL};

/// Minimum guaranteed CPU quantum share (`5%`) reserved for runnable `Background`
/// workloads under sustained `Interactive` + `Normal` contention.
pub const ANTI_STARVATION_FLOOR_PCT: u64 = 5;

/// Number of quanta in one deterministic weighted scheduling cycle.
pub const WEIGHTED_CYCLE_LEN: usize = 20;

/// Weighted 20-slot dispatch table: 13 `Interactive` (65%), 6 `Normal` (30%),
/// 1 `Background` (5%). Interleaved so `Interactive` waits at most 1 quantum and
/// `Background` is guaranteed at least 1 quantum every 20 runnable quanta.
const WEIGHTED_CYCLE: [SchedClass; WEIGHTED_CYCLE_LEN] = [
    SchedClass::Interactive,
    SchedClass::Interactive,
    SchedClass::Normal,
    SchedClass::Interactive,
    SchedClass::Interactive,
    SchedClass::Normal,
    SchedClass::Interactive,
    SchedClass::Interactive,
    SchedClass::Normal,
    SchedClass::Interactive,
    SchedClass::Interactive,
    SchedClass::Normal,
    SchedClass::Interactive,
    SchedClass::Interactive,
    SchedClass::Normal,
    SchedClass::Interactive,
    SchedClass::Interactive,
    SchedClass::Normal,
    SchedClass::Interactive,
    SchedClass::Background,
];

/// Kernel scheduling class assigned via `CONTROL::SCHED_SET_CLASS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SchedClass {
    /// Latency-sensitive input, audio, compositor, and active call workloads.
    Interactive = 0,
    /// Standard foreground/user workloads (default for all processes).
    Normal = 1,
    /// Compilers, indexing, maintenance, and bulk inference with `>= 5%` progress floor.
    Background = 2,
}

impl SchedClass {
    /// Decodes a wire ABI class integer (`0..=2`).
    pub const fn from_raw(raw: u64) -> Option<Self> {
        match raw {
            SCHED_CLASS_INTERACTIVE => Some(Self::Interactive),
            SCHED_CLASS_NORMAL => Some(Self::Normal),
            SCHED_CLASS_BACKGROUND => Some(Self::Background),
            _ => None,
        }
    }

    /// Encodes as compact `u8` for per-process storage.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Encodes as ABI register word (`u64`).
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    /// Array index (`0..3`) matching priority order (`Interactive < Normal < Background`).
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Number of dedicated slots owned by this class inside [`WEIGHTED_CYCLE_LEN`].
    pub const fn cycle_slots(self) -> usize {
        match self {
            Self::Interactive => 13,
            Self::Normal => 6,
            Self::Background => 1,
        }
    }

    /// Guaranteed minimum percentage share when all three classes are runnable.
    pub const fn guaranteed_floor_pct(self) -> u64 {
        match self {
            Self::Interactive => 65,
            Self::Normal => 30,
            Self::Background => ANTI_STARVATION_FLOOR_PCT,
        }
    }
}

/// Cumulative dispatch counters recorded by [`SchedClassPolicy`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchedClassStats {
    pub interactive_quanta: u64,
    pub normal_quanta: u64,
    pub background_quanta: u64,
    pub total_quanta: u64,
}

impl SchedClassStats {
    /// Returns dispatched quanta for `class`.
    pub const fn quanta_for(self, class: SchedClass) -> u64 {
        match class {
            SchedClass::Interactive => self.interactive_quanta,
            SchedClass::Normal => self.normal_quanta,
            SchedClass::Background => self.background_quanta,
        }
    }

    /// Integer percentage (`0..=100`, truncated) of total dispatched quanta won by `class`.
    pub const fn share_pct(self, class: SchedClass) -> u64 {
        if self.total_quanta == 0 {
            return 0;
        }
        self.quanta_for(class).saturating_mul(100) / self.total_quanta
    }
}

/// Deterministic 3-class weighted scheduler policy with strict anti-starvation floor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchedClassPolicy {
    cursor: usize,
    stats: SchedClassStats,
}

impl SchedClassPolicy {
    /// Creates a new policy starting at cycle slot `0`.
    pub const fn new() -> Self {
        Self {
            cursor: 0,
            stats: SchedClassStats {
                interactive_quanta: 0,
                normal_quanta: 0,
                background_quanta: 0,
                total_quanta: 0,
            },
        }
    }

    /// Selects the next [`SchedClass`] to dispatch given which classes currently have
    /// at least one runnable thread. Returns `None` without advancing when idle.
    pub fn select_next(
        &mut self,
        interactive_ready: bool,
        normal_ready: bool,
        background_ready: bool,
    ) -> Option<SchedClass> {
        self.select_from_mask([interactive_ready, normal_ready, background_ready])
    }

    /// Selects the next [`SchedClass`] from `[interactive, normal, background]` readiness.
    ///
    /// When the class scheduled for the current weighted cycle slot is runnable, it wins
    /// the quantum; otherwise the unused slot is redistributed to the highest-priority
    /// runnable class (`Interactive` > `Normal` > `Background`).
    pub fn select_from_mask(&mut self, runnable: [bool; 3]) -> Option<SchedClass> {
        if !runnable[0] && !runnable[1] && !runnable[2] {
            return None;
        }
        let preferred = WEIGHTED_CYCLE[self.cursor];
        self.cursor = (self.cursor + 1) % WEIGHTED_CYCLE_LEN;

        let chosen = if runnable[preferred.index()] {
            preferred
        } else if runnable[SchedClass::Interactive.index()] {
            SchedClass::Interactive
        } else if runnable[SchedClass::Normal.index()] {
            SchedClass::Normal
        } else {
            SchedClass::Background
        };

        self.stats.total_quanta = self.stats.total_quanta.saturating_add(1);
        match chosen {
            SchedClass::Interactive => {
                self.stats.interactive_quanta = self.stats.interactive_quanta.saturating_add(1);
            }
            SchedClass::Normal => {
                self.stats.normal_quanta = self.stats.normal_quanta.saturating_add(1);
            }
            SchedClass::Background => {
                self.stats.background_quanta = self.stats.background_quanta.saturating_add(1);
            }
        }
        Some(chosen)
    }

    /// Current cycle slot cursor (`0..WEIGHTED_CYCLE_LEN`).
    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    /// Snapshot of dispatched quanta per class.
    pub const fn stats(&self) -> SchedClassStats {
        self.stats
    }

    /// Resets cycle cursor and statistics.
    pub fn reset(&mut self) {
        self.cursor = 0;
        self.stats = SchedClassStats::default();
    }
}
