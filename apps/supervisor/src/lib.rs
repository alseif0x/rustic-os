// SPDX-License-Identifier: Apache-2.0
//! Lean v2 bootstrap supervisor: launches core services (`virtio-blk-drv`,
//! `vfs-srv`, `rbus-broker`, optional `virtio-vsock-drv` + `mcp-adapter`,
//! `shell`), serves bounded IPC control requests, manages disk-loaded child
//! processes, and coordinates clean reverse-order shutdown.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(test)]
#[path = "services/android_app_domain.rs"]
mod android_app_domain;
#[cfg(test)]
#[path = "services/app_domain.rs"]
mod app_domain;
#[cfg(test)]
#[path = "services/app_lifecycle.rs"]
mod app_lifecycle;
#[cfg(all(test, feature = "assistant"))]
#[path = "services/assistant_policy.rs"]
mod assistant_policy;
pub mod control;
#[cfg(test)]
#[path = "services/desktop_actions.rs"]
mod desktop_actions;
#[cfg(test)]
#[path = "services/driver_vm.rs"]
mod driver_vm;
#[cfg(test)]
#[path = "services/dyn_elf.rs"]
mod dyn_elf;
#[cfg(test)]
#[path = "services/ios_app_domain.rs"]
mod ios_app_domain;
#[cfg(test)]
#[path = "services/mac_app_domain.rs"]
mod mac_app_domain;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod services;
#[cfg(test)]
#[path = "services/ssh_ctl.rs"]
mod ssh_ctl;
#[cfg(test)]
#[path = "services/watchdog.rs"]
mod watchdog;
#[cfg(test)]
#[path = "services/wifi_autoconnect.rs"]
mod wifi_autoconnect;
