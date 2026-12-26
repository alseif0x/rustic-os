// SPDX-License-Identifier: Apache-2.0
//! Standalone `x86_64-unknown-rustic` Rust `std`-style smoke app (`/bin/std-smoke.elf`).
//!
//! Exercises `rustic_std::{collections, env, sync, thread, time}` and `rustic_std_pal` v3
//! under `#![no_std]` + `#![forbid(unsafe_code)]`, with optional scoped VFS roundtrip.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::{format, string::String};
use rustic_std::{
    collections::HashMap,
    env,
    sync::{Arc, Mutex},
    time::Instant,
};
use rustic_std_pal::PAL_ABI_VERSION;

/// Verified metrics collected by [`run_std_workload`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkloadReport {
    pub pal_abi: u32,
    pub hashmap_len: usize,
    pub hashmap_sum: u64,
    pub threads: usize,
    pub sum: u64,
    pub env_app: String,
    pub elapsed_ns: u128,
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn run_parallel_sum(shared: &Arc<Mutex<u64>>) -> Result<usize, &'static str> {
    let s1 = Arc::clone(shared);
    let h1 = rustic_std::thread::spawn(move || {
        let partial: u64 = (0..50).sum();
        *s1.lock() += partial;
    })
    .map_err(|_| "spawn worker 1 failed")?;
    let s2 = Arc::clone(shared);
    let h2 = rustic_std::thread::spawn(move || {
        let partial: u64 = (50..100).sum();
        *s2.lock() += partial;
    })
    .map_err(|_| "spawn worker 2 failed")?;
    h1.join().map_err(|_| "join worker 1 failed")?;
    h2.join().map_err(|_| "join worker 2 failed")?;
    Ok(2)
}

#[cfg(all(not(all(target_arch = "x86_64", target_os = "none")), test))]
fn run_parallel_sum(shared: &Arc<Mutex<u64>>) -> Result<usize, &'static str> {
    extern crate std;
    let s1 = Arc::clone(shared);
    let h1 = std::thread::spawn(move || {
        let partial: u64 = (0..50).sum();
        *s1.lock() += partial;
    });
    let s2 = Arc::clone(shared);
    let h2 = std::thread::spawn(move || {
        let partial: u64 = (50..100).sum();
        *s2.lock() += partial;
    });
    h1.join().map_err(|_| "join worker 1 failed")?;
    h2.join().map_err(|_| "join worker 2 failed")?;
    Ok(2)
}

#[cfg(all(not(all(target_arch = "x86_64", target_os = "none")), not(test)))]
fn run_parallel_sum(shared: &Arc<Mutex<u64>>) -> Result<usize, &'static str> {
    for range in [0..50u64, 50..100u64] {
        let partial: u64 = range.sum();
        *shared.lock() += partial;
    }
    Ok(2)
}

/// Runs the core `rustic-std` + PAL v3 workload (HashMap, env, threads+Mutex, Instant).
pub fn run_std_workload() -> Result<WorkloadReport, &'static str> {
    let started = Instant::now();

    // 1. Pure `#![no_std]` HashMap insert/update/query verification.
    let mut map: HashMap<String, u64> = HashMap::new();
    map.insert(String::from("alpha"), 10);
    map.insert(String::from("beta"), 20);
    map.insert(String::from("gamma"), 30);
    map.insert(String::from("delta"), 40);
    if map.insert(String::from("alpha"), 15) != Some(10) {
        return Err("hashmap overwrite mismatch");
    }
    let hashmap_sum = ["alpha", "beta", "gamma", "delta"]
        .into_iter()
        .try_fold(0u64, |acc, k| map.get(k).map(|&v| acc + v))
        .ok_or("hashmap lookup failed")?;
    if map.len() != 4 || hashmap_sum != 105 {
        return Err("hashmap count or sum mismatch");
    }

    // 2. Process-local scoped environment store.
    env::set_var("RUSTIC_APP", "std-smoke");
    let env_app = env::var("RUSTIC_APP").ok_or("missing RUSTIC_APP env var")?;
    if env_app != "std-smoke" {
        return Err("RUSTIC_APP mismatch");
    }

    // 3. Multi-threaded Arc<Mutex<u64>> sum of 0..100 == 4950.
    let shared = Arc::new(Mutex::new(0u64));
    let threads = run_parallel_sum(&shared)?;
    let sum = *shared.lock();
    if threads != 2 || sum != 4950 {
        return Err("thread sum mismatch");
    }

    // 4. Monotonic elapsed timing + PAL ABI v3 contract check.
    let elapsed_ns = started.elapsed().as_nanos();
    if PAL_ABI_VERSION != 3 {
        return Err("unexpected PAL ABI version");
    }

    Ok(WorkloadReport {
        pal_abi: PAL_ABI_VERSION,
        hashmap_len: map.len(),
        hashmap_sum,
        threads,
        sum,
        env_app,
        elapsed_ns,
    })
}

/// Formats the canonical M82 verification line printed by `std-smoke`.
pub fn format_summary(report: &WorkloadReport, vfs_ok: bool) -> String {
    format!(
        "M82-STD-APP:OK pal={} hashmap={} threads={} sum={} env={} vfs_ok={}\n",
        report.pal_abi,
        report.hashmap_len,
        report.threads,
        report.sum,
        report.env_app,
        u8::from(vfs_ok),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workload_passes_all_m82_std_assertions() {
        let report = run_std_workload().expect("std workload should succeed");
        assert_eq!(report.pal_abi, 3);
        assert_eq!(report.hashmap_len, 4);
        assert_eq!(report.hashmap_sum, 105);
        assert_eq!(report.threads, 2);
        assert_eq!(report.sum, 4950);
        assert_eq!(report.env_app, "std-smoke");
        assert!(report.elapsed_ns > 0);
        assert_eq!(
            format_summary(&report, true),
            "M82-STD-APP:OK pal=3 hashmap=4 threads=2 sum=4950 env=std-smoke vfs_ok=1\n"
        );
        assert_eq!(
            format_summary(&report, false),
            "M82-STD-APP:OK pal=3 hashmap=4 threads=2 sum=4950 env=std-smoke vfs_ok=0\n"
        );
    }
}
