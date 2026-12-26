// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` fixed-point `Q16` easing curves, tweens, and critically damped
//! 1D springs for deterministic, frame-paced UI motion (`M90`).

/// Fixed-point `1.0` in `Q16` representation (`1 << 16 = 65_536`).
pub const Q16_ONE: i32 = 1 << 16;

const Q16_HALF: i32 = Q16_ONE / 2;

/// Default natural frequency (`0.25 rad/tick` in `Q16`) for [`Spring1D`].
pub const DEFAULT_SPRING_OMEGA_Q16: i32 = Q16_ONE / 4;

const SPRING_SETTLE_POS_Q16: i64 = (Q16_ONE as i64) / 4;
const SPRING_SETTLE_VEL_Q16: i64 = (Q16_ONE as i64) / 8;
const SPRING_MAX_SUBSTEPS: u64 = 1024;

/// Clamps `t_q16` into `[0, Q16_ONE]`.
#[inline]
pub const fn clamp_q16(t_q16: i32) -> i32 {
    if t_q16 < 0 {
        0
    } else if t_q16 > Q16_ONE {
        Q16_ONE
    } else {
        t_q16
    }
}

#[inline]
const fn mul_q16(a: i64, b: i64) -> i64 {
    (a * b + (Q16_HALF as i64)) >> 16
}

/// Cubic ease-out curve (`1 - (1 - t)^3`) in `Q16` fixed-point.
pub const fn ease_out_cubic(t_q16: i32) -> i32 {
    let u = (Q16_ONE - clamp_q16(t_q16)) as i64;
    let u3 = mul_q16(mul_q16(u, u), u);
    Q16_ONE - (u3 as i32)
}

/// Symmetric cubic ease-in-out curve (`4t^3` for `t < 0.5`, else `1 - 4(1 - t)^3`) in `Q16`.
pub const fn ease_in_out_cubic(t_q16: i32) -> i32 {
    let t = clamp_q16(t_q16);
    if t < Q16_HALF {
        let x = t as i64;
        let res = (mul_q16(mul_q16(x, x), x) * 4) as i32;
        if res > Q16_ONE { Q16_ONE } else { res }
    } else {
        let u = (Q16_ONE - t) as i64;
        let res = Q16_ONE - ((mul_q16(mul_q16(u, u), u) * 4) as i32);
        if res < 0 { 0 } else { res }
    }
}

/// Quadratic ease-out curve (`1 - (1 - t)^2`) in `Q16` fixed-point.
pub const fn ease_out_quad(t_q16: i32) -> i32 {
    let u = (Q16_ONE - clamp_q16(t_q16)) as i64;
    Q16_ONE - (mul_q16(u, u) as i32)
}

/// Linearly interpolates between `a` and `b` at fixed-point factor `t_q16` (`0..=Q16_ONE`).
pub const fn lerp_q16(a: i32, b: i32, t_q16: i32) -> i32 {
    let prod = ((b as i64) - (a as i64)) * (t_q16 as i64);
    let delta = if prod >= 0 {
        (prod + (Q16_HALF as i64)) >> 16
    } else {
        -((-prod + (Q16_HALF as i64)) >> 16)
    };
    let out = (a as i64) + delta;
    if out > i32::MAX as i64 {
        i32::MAX
    } else if out < i32::MIN as i64 {
        i32::MIN
    } else {
        out as i32
    }
}

/// Time-bounded fixed-point integer tween driven by monotonic compositor ticks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tween {
    pub start_val: i32,
    pub end_val: i32,
    pub start_tick: u64,
    pub duration_ticks: u64,
    pub current_val: i32,
    pub active: bool,
}

impl Tween {
    /// Creates an idle (settled) tween parked at `initial`.
    pub const fn new(initial: i32) -> Self {
        Self {
            start_val: initial,
            end_val: initial,
            start_tick: 0,
            duration_ticks: 0,
            current_val: initial,
            active: false,
        }
    }

    /// Starts a tween from `from` to `to` over `duration_ticks`.
    /// Settles instantaneously at `to` when `reduced_motion` is `true`.
    pub fn start(
        &mut self,
        from: i32,
        to: i32,
        now_tick: u64,
        duration_ticks: u64,
        reduced_motion: bool,
    ) {
        self.start_val = from;
        self.end_val = to;
        self.start_tick = now_tick;
        self.duration_ticks = duration_ticks;
        if reduced_motion || duration_ticks == 0 || from == to {
            self.current_val = to;
            self.active = false;
        } else {
            self.current_val = from;
            self.active = true;
        }
    }

    /// Advances the tween to `now_tick` using [`ease_out_cubic`].
    /// Returns `true` while progressing (including the final settle tick), `false` once idle.
    pub fn step(&mut self, now_tick: u64) -> bool {
        self.step_with(now_tick, ease_out_cubic)
    }

    /// Advances the tween to `now_tick` using a custom `Q16` easing function.
    pub fn step_with(&mut self, now_tick: u64, curve: fn(i32) -> i32) -> bool {
        if !self.active {
            return false;
        }
        let elapsed = now_tick.saturating_sub(self.start_tick);
        if self.duration_ticks == 0 || elapsed >= self.duration_ticks {
            self.current_val = self.end_val;
            self.active = false;
            return true;
        }
        let t_q16 = ((u128::from(elapsed) * (Q16_ONE as u128)) / u128::from(self.duration_ticks))
            .min(Q16_ONE as u128) as i32;
        self.current_val = lerp_q16(self.start_val, self.end_val, curve(t_q16));
        true
    }

    /// Returns `true` while actively interpolating.
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns the current integer value.
    pub const fn value(&self) -> i32 {
        self.current_val
    }
}

/// Critically damped fixed-point 1D spring using unconditionally stable implicit Euler
/// (double real eigenvalue `1 / (1 + h)`, zero overshoot from rest, guaranteed convergence).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spring1D {
    pos_q16: i64,
    vel_q16: i64,
    target_q16: i64,
    omega_q16: i32,
    active: bool,
}

impl Default for Spring1D {
    fn default() -> Self {
        Self::new(0)
    }
}

impl Spring1D {
    /// Creates a settled spring at `initial` with [`DEFAULT_SPRING_OMEGA_Q16`].
    pub const fn new(initial: i32) -> Self {
        Self::with_omega(initial, DEFAULT_SPRING_OMEGA_Q16)
    }

    /// Creates a settled spring at `initial` with custom frequency `omega_q16` (`[1024, 4*Q16_ONE]`).
    pub const fn with_omega(initial: i32, omega_q16: i32) -> Self {
        let clamped_omega = if omega_q16 < 1_024 {
            1_024
        } else if omega_q16 > Q16_ONE * 4 {
            Q16_ONE * 4
        } else {
            omega_q16
        };
        let p = (initial as i64) << 16;
        Self {
            pos_q16: p,
            vel_q16: 0,
            target_q16: p,
            omega_q16: clamped_omega,
            active: false,
        }
    }

    /// Sets a new target value, snapping immediately when `reduced_motion` is `true`.
    pub fn set_target(&mut self, target: i32, reduced_motion: bool) {
        let target_q16 = (target as i64) << 16;
        self.target_q16 = target_q16;
        if reduced_motion {
            self.pos_q16 = target_q16;
            self.vel_q16 = 0;
            self.active = false;
        } else if self.pos_q16 != target_q16 || self.vel_q16 != 0 {
            self.active = true;
        }
    }

    /// Advances the spring by `dt_ticks` ticks; returns `true` when state changed.
    pub fn step(&mut self, dt_ticks: u64) -> bool {
        if !self.active || dt_ticks == 0 {
            return false;
        }
        const SCALE: i64 = 1 << 10;
        const SCALE_SQ: i64 = SCALE * SCALE;
        let h = ((self.omega_q16 as i64) >> 6).max(16);
        let d = SCALE + h;
        let denom = d * d;
        let h_sq = h * h;

        for _ in 0..dt_ticks.min(SPRING_MAX_SUBSTEPS) {
            let (prev_pos, prev_vel) = (self.pos_q16, self.vel_q16);
            let err = self.pos_q16 - self.target_q16;
            let num = self.vel_q16.saturating_mul(SCALE_SQ) - err.saturating_mul(h_sq);
            self.vel_q16 = num / denom;
            self.pos_q16 = self.pos_q16.saturating_add(self.vel_q16);

            let rem_err = (self.pos_q16 - self.target_q16).abs();
            let stalled = self.pos_q16 == prev_pos && self.vel_q16 == prev_vel;
            if (rem_err <= SPRING_SETTLE_POS_Q16 && self.vel_q16.abs() <= SPRING_SETTLE_VEL_Q16)
                || stalled
            {
                self.pos_q16 = self.target_q16;
                self.vel_q16 = 0;
                self.active = false;
                break;
            }
        }
        if dt_ticks >= SPRING_MAX_SUBSTEPS && self.active {
            self.pos_q16 = self.target_q16;
            self.vel_q16 = 0;
            self.active = false;
        }
        true
    }

    /// Returns `true` while the spring is still converging.
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns the current integer value rounded to nearest.
    pub const fn value(&self) -> i32 {
        let v = if self.pos_q16 >= 0 {
            (self.pos_q16 + (Q16_HALF as i64)) >> 16
        } else {
            -((-self.pos_q16 + (Q16_HALF as i64)) >> 16)
        };
        if v > i32::MAX as i64 {
            i32::MAX
        } else if v < i32::MIN as i64 {
            i32::MIN
        } else {
            v as i32
        }
    }

    /// Returns the raw `Q16` position.
    pub const fn value_q16(&self) -> i64 {
        self.pos_q16
    }

    /// Returns the configured integer target.
    pub const fn target(&self) -> i32 {
        (self.target_q16 >> 16) as i32
    }
}
