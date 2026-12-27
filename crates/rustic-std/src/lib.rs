// SPDX-License-Identifier: Apache-2.0
//! `std`-compatible Platform Abstraction Layer (PAL) for `x86_64-unknown-rustic`
//! Ring-3 applications (Servo Readiness Gate G1 foundation).
//!
//! Layers idiomatic `time`, `sync`, `thread`, `io`, `fs`, and `net` APIs strictly
//! over RusticOS M7/M8 kernel capabilities (TSC/RTC clocks, futexes, SMP threads,
//! `PT_TLS`, and capability-scoped `VfsClient`/`RBus` handles) with zero ambient
//! root authority.
#![no_std]

extern crate alloc;

pub mod collections;
pub mod env;
pub mod fs;
pub mod io;
pub mod net;
pub mod poll;
pub mod sync;
pub mod thread;
pub mod time;

pub use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

/// Maximum raw bytes sent per `RBus` `run.append_output` fallback chunk (`16 KiB`).
pub const MAX_RUN_OUTPUT_CHUNK: usize = 16_384;

/// Records the process's bootstrap `RBus` endpoint so [`console_print`] can fall back to
/// `run.append_output` when running headless inside an isolated mission run without console rights.
pub fn init_bootstrap_rbus_ep(ep: u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        guest_console::BOOTSTRAP_RBUS_EP.store(ep, core::sync::atomic::Ordering::Release);
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let _ = ep;
    }
}

/// Sends `data` to `run.append_output` in chunks `<= 16 KiB`, latching `closed` on `Full`,
/// `Denied`, `NotFound`, `Revoked`, or `Expired` so output floods never stall the broker.
pub fn send_run_output_chunks<F>(
    data: &[u8],
    closed: &core::sync::atomic::AtomicBool,
    mut send: F,
) -> bool
where
    F: FnMut(
        &rustic_sdk::rbus::CallRequest,
    ) -> Result<rustic_sdk::rbus::CallResponse, rustic_sdk::rbus::RBusError>,
{
    use core::sync::atomic::Ordering;
    use rustic_sdk::rbus::{CallRequest, RBusError, Value};

    if data.is_empty() {
        return true;
    }
    if closed.load(Ordering::Acquire) {
        return false;
    }
    let mut offset = 0usize;
    while offset < data.len() {
        let end = (offset + MAX_RUN_OUTPUT_CHUNK).min(data.len());
        let req = CallRequest {
            service: String::from("run"),
            action: String::from("append_output"),
            resource: String::from("service:run"),
            args: vec![(
                String::from("data"),
                Value::Bytes(data[offset..end].to_vec()),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let status = match send(&req) {
            Ok(resp) => resp.status,
            Err(err) => Err(err),
        };
        if let Err(err) = status {
            if matches!(
                err,
                RBusError::Full
                    | RBusError::Denied
                    | RBusError::NotFound
                    | RBusError::Revoked
                    | RBusError::Expired
            ) {
                closed.store(true, Ordering::Release);
            }
            return false;
        }
        offset = end;
    }
    true
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest_console {
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use rustic_sdk::rbus::RBusClient;

    struct SyncClientCell(UnsafeCell<Option<RBusClient>>);
    // SAFETY: Access to the inner `Option<RBusClient>` is serialized exclusively by `RUN_OUTPUT_LOCK`.
    unsafe impl Sync for SyncClientCell {}

    pub(super) static BOOTSTRAP_RBUS_EP: AtomicU64 = AtomicU64::new(0);
    static RUN_OUTPUT_CLOSED: AtomicBool = AtomicBool::new(false);
    static RUN_OUTPUT_LOCK: AtomicBool = AtomicBool::new(false);
    static RUN_OUTPUT_CLIENT: SyncClientCell = SyncClientCell(UnsafeCell::new(None));

    pub(super) fn write_bytes(bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if rustic_sdk::runtime::console_write(bytes).is_ok() {
            return;
        }
        if RUN_OUTPUT_CLOSED.load(Ordering::Acquire) {
            return;
        }
        let ep = BOOTSTRAP_RBUS_EP.load(Ordering::Acquire);
        if ep == 0 {
            return;
        }
        if RUN_OUTPUT_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        // SAFETY: `RUN_OUTPUT_LOCK` guarantees exclusive mutable access to `RUN_OUTPUT_CLIENT`.
        let slot = unsafe { &mut *RUN_OUTPUT_CLIENT.0.get() };
        if slot.is_none()
            && let Ok(client) = RBusClient::connect(ep)
        {
            *slot = Some(client);
        }
        if let Some(client) = slot.as_mut() {
            let _ =
                super::send_run_output_chunks(bytes, &RUN_OUTPUT_CLOSED, |req| client.call(req));
        }
        RUN_OUTPUT_LOCK.store(false, Ordering::Release);
    }
}

/// Writes `s` to the RusticOS Ring-3 console, falling back to `RBus` `run.append_output`
/// when running headless inside an isolated mission run (no-op on host unit tests).
pub fn console_print(s: &str) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        guest_console::write_bytes(s.as_bytes());
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let _ = s;
    }
}

/// Writes `s` followed by a newline to the RusticOS Ring-3 console (no-op on host unit tests).
pub fn console_println(s: &str) {
    console_print(s);
    console_print("\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, Ordering};
    use rustic_sdk::rbus::{CallResponse, RBusError, Value};

    #[test]
    fn send_run_output_chunks_bounds_chunk_size_and_latches_on_full() {
        let closed = AtomicBool::new(false);
        let mut sizes = Vec::new();
        let data = vec![b'z'; 35_000];
        assert!(send_run_output_chunks(&data, &closed, |req| {
            let len = match req.arg("data") {
                Some(Value::Bytes(b)) => b.len(),
                _ => 0,
            };
            sizes.push(len);
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Null,
                audit_seq: 0,
            })
        }));
        assert_eq!(sizes, vec![16_384, 16_384, 2_232]);
        assert!(!closed.load(Ordering::Acquire));

        let mut calls = 0usize;
        assert!(!send_run_output_chunks(b"overflow", &closed, |_| {
            calls += 1;
            Ok(CallResponse {
                status: Err(RBusError::Full),
                new_version: None,
                payload: Value::Null,
                audit_seq: 0,
            })
        }));
        assert!(closed.load(Ordering::Acquire));
        assert!(!send_run_output_chunks(b"ignored", &closed, |_| {
            calls += 1;
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Null,
                audit_seq: 0,
            })
        }));
        assert_eq!(calls, 1);
    }
}
