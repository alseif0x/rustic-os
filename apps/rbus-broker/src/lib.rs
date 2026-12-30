// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 `RBus` broker enforcing `ADR-0002` authority, optimistic concurrency,
//! idempotent mutations, first-party service dispatch, and append-only audit logging.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod agent_pairing_ops;
pub mod agent_schema;
pub mod agent_session_ops;
pub mod ai_ops;
pub mod app_firewall;
pub mod approval_exec;
pub mod approval_preview;
pub mod approval_schema;
pub mod archive_ops;
pub mod audio_client;
pub mod audit_chain;
pub mod autonomy_ops;
pub mod composable_ops;
pub mod context_ops;
mod context_schema;
pub mod contract_ops;
mod contract_schema;
pub mod credential_inject;
pub mod decision_ops;
pub mod driver_vm_client;
pub mod dynamic_services;
pub mod ecosystem_ops;
pub mod edition;
pub mod engine;
pub mod identity_ops;
pub mod index;
pub mod intent_ops;
mod intent_schema;
pub mod js_ops;
pub mod keyring;
mod launch_args;
pub mod living_object_ops;
#[cfg(feature = "llm-bridge")]
pub mod llm_client;
pub mod local_intel_ops;
pub mod migration_ops;
pub mod mission;
pub mod mission_diff;
pub mod mission_ops;
mod mission_schema;
pub mod mixer;
pub mod net_client;
pub mod net_client_async;
pub mod open_file_ops;
pub mod permission_ops;
pub mod portability_ops;
pub mod power_ops;
pub mod profiles;
pub mod pty;
pub mod receipt_ops;
pub mod resource_policy_ops;
pub mod run_ops;
mod run_schema;
pub mod runtime_twin_ops;
pub mod server;
pub mod spaces_ops;
pub mod studio_ops;
pub mod supervision_ops;
pub mod sys_diag_ops;
pub mod sys_ops;
pub mod tpm_ops;
pub mod trust_center_ops;
mod trust_center_schema;
pub mod trust_inspector;
pub mod ui_client;
pub mod wav;
pub mod workflow;
pub mod workflow_ops;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use server::run;
