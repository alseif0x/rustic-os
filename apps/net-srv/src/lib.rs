// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 network, RFC 1035 DNS, RFC 8446 TLS 1.3, and HTTP/1.1 service.
//!
//! Holds only `ipc` and `diagnostic` capabilities (ZERO `device` capability).
//! Consumes raw Ethernet II frames from `virtio-net-drv` and hardware entropy
//! from `virtio-rng-drv`, enforcing `ADR-0002` default-deny [`rustic_net::EgressPolicy`]
//! before any UDP DNS, TCP, TLS 1.3, or HTTP redirect traffic leaves the guest.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod dhcp_async;
pub mod drivers;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest_loop;
pub mod https_transport;
mod ping;
pub mod pool;
pub mod service;
pub mod sse_stream;
pub mod tcp_server;
pub mod wifi_bridge;
pub mod wire;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use service::run;
