// SPDX-License-Identifier: Apache-2.0
//! `std::sys::pal::rustic::sync` futex-backed synchronization primitives.

pub use rustic_std::sync::{
    Arc, Barrier, Condvar, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard,
    Weak,
};
