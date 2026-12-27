// SPDX-License-Identifier: Apache-2.0
//! Explicit, visible turn/time/token execution budget for the RusticOS internal assistant.

use alloc::format;
use alloc::string::String;

/// Kernel clock tick frequency (100 Hz).
pub const TICKS_PER_SEC: u64 = 100;
/// Default maximum model turns per prompt session.
pub const DEFAULT_MAX_TURNS: usize = 8;
/// Default wall-clock budget in seconds per prompt session.
pub const DEFAULT_MAX_SECONDS: u64 = 120;
/// Default estimated token budget per prompt session (matching the 128 KiB request budget).
pub const DEFAULT_MAX_TOKENS: usize = 32_000;

/// Specific budget limit reached by an active assistant run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetExceeded {
    MaxTurns { used: usize, max: usize },
    MaxSeconds { elapsed_s: u64, max_s: u64 },
    MaxTokens { used: usize, max: usize },
}

impl BudgetExceeded {
    pub fn describe(self) -> String {
        match self {
            Self::MaxTurns { used, max } => {
                format!("Turn budget reached ({used}/{max} turns)")
            }
            Self::MaxSeconds { elapsed_s, max_s } => {
                format!("Time budget reached ({elapsed_s}s/{max_s}s)")
            }
            Self::MaxTokens { used, max } => {
                format!("Token budget reached (~{used}/{max} tok)")
            }
        }
    }
}

/// Live turn, wall-time, and estimated token budget tracked by [`crate::engine::AssistantEngine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TurnBudget {
    pub turns_used: usize,
    pub max_turns: usize,
    pub elapsed_ticks: u64,
    pub max_seconds: u64,
    pub est_tokens: usize,
    pub max_tokens: usize,
    active_since_tick: Option<u64>,
}

impl Default for TurnBudget {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_TURNS, DEFAULT_MAX_SECONDS, DEFAULT_MAX_TOKENS)
    }
}

impl TurnBudget {
    pub const fn new(max_turns: usize, max_seconds: u64, max_tokens: usize) -> Self {
        Self {
            turns_used: 0,
            max_turns,
            elapsed_ticks: 0,
            max_seconds,
            est_tokens: 0,
            max_tokens,
            active_since_tick: None,
        }
    }

    /// Resets usage counters and starts timing from `now_tick`.
    pub fn reset_and_start(&mut self, now_tick: u64) {
        self.turns_used = 0;
        self.elapsed_ticks = 0;
        self.est_tokens = 0;
        self.active_since_tick = Some(now_tick);
    }

    /// Updates accumulated active ticks against `now_tick`.
    pub fn update_clock(&mut self, now_tick: u64) {
        if let Some(prev) = self.active_since_tick {
            let delta = now_tick.saturating_sub(prev);
            self.elapsed_ticks = self.elapsed_ticks.saturating_add(delta);
            self.active_since_tick = Some(now_tick);
        }
    }

    /// Pauses active elapsed time accumulation (e.g. when user clicks Cancel).
    pub fn pause(&mut self, now_tick: u64) {
        self.update_clock(now_tick);
        self.active_since_tick = None;
    }

    /// Resumes timing from `now_tick`. If any limit was previously hit, extends that
    /// ceiling by one fresh slice so clicking `[Resume]` can make forward progress.
    pub fn resume(&mut self, now_tick: u64) {
        if self.turns_used >= self.max_turns {
            self.max_turns = self.max_turns.saturating_add(4);
        }
        if self.elapsed_seconds() >= self.max_seconds {
            self.max_seconds = self.max_seconds.saturating_add(60);
        }
        if self.est_tokens >= self.max_tokens {
            self.max_tokens = self.max_tokens.saturating_add(16_000);
        }
        self.active_since_tick = Some(now_tick);
    }

    /// Records the start of one model turn.
    pub fn record_turn(&mut self) {
        self.turns_used = self.turns_used.saturating_add(1);
    }

    /// Adds estimated tokens (`bytes / 4`, rounded up) for prompt, stream, or tool output text.
    pub fn record_text_bytes(&mut self, bytes: usize) {
        if bytes > 0 {
            self.est_tokens = self.est_tokens.saturating_add(bytes.div_ceil(4));
        }
    }

    /// Active elapsed wall time in whole seconds.
    pub const fn elapsed_seconds(&self) -> u64 {
        self.elapsed_ticks / TICKS_PER_SEC
    }

    /// Checks whether elapsed time or token consumption has exceeded the configured budget.
    pub fn check_running(&self) -> Result<(), BudgetExceeded> {
        let elapsed_s = self.elapsed_seconds();
        if self.max_seconds > 0 && elapsed_s >= self.max_seconds {
            return Err(BudgetExceeded::MaxSeconds {
                elapsed_s,
                max_s: self.max_seconds,
            });
        }
        if self.max_tokens > 0 && self.est_tokens >= self.max_tokens {
            return Err(BudgetExceeded::MaxTokens {
                used: self.est_tokens,
                max: self.max_tokens,
            });
        }
        Ok(())
    }

    /// Checks whether a new model turn may begin within the turn, time, and token limits.
    pub fn check_next_turn(&self) -> Result<(), BudgetExceeded> {
        if self.max_turns > 0 && self.turns_used >= self.max_turns {
            return Err(BudgetExceeded::MaxTurns {
                used: self.turns_used,
                max: self.max_turns,
            });
        }
        self.check_running()
    }

    /// Compact single-line budget summary rendered in the Copilot UI header/budget bar.
    pub fn format_summary(&self) -> String {
        format!(
            "Turns {}/{} | {}s/{}s | ~{}/{} tok",
            self.turns_used,
            self.max_turns,
            self.elapsed_seconds(),
            self.max_seconds,
            self.est_tokens,
            self.max_tokens,
        )
    }
}
