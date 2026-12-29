/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file rustic_personal_api.h
 * @brief RusticOS Typed Personal API v1 (`rustic-personal-api-v1`) C11 ABI Header.
 *
 * Layout-compatible C11 mirror of the pure `#[repr(C)]` descriptor types in
 * `crates/sdk/src/personal_api/types.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`).
 *
 * Execution-domain boundary (ADR-0002 / ADR-0006 / ADR-0007):
 * - Native guest runtimes (`RUSTIC_BINDING_RUST_NATIVE`, `RUSTIC_BINDING_SHELL_CLI`,
 *   `RUSTIC_BINDING_C_API`) execute directly in Ring-3 over native IPC/VMO `RBus`.
 * - Host-side and staged adapters (`RUSTIC_BINDING_HOST_PYTHON_ADAPTER`,
 *   `RUSTIC_BINDING_HOST_JS_ADAPTER`, `RUSTIC_BINDING_HOST_WASM_ADAPTER`,
 *   `RUSTIC_BINDING_HOST_MCP_ADAPTER`) are explicitly separated as `HOST_ADAPTER`
 *   and never carry ambient authority or bypass kernel/broker grant checks.
 *
 * Administrative privacy:
 * - Raw administrative actions (`sys.power_off`, `pkg.install`, `pkg.remove`,
 *   `snap.rollback`, `audit.clear`, `agent.session_open`, `policy.reload`, etc.)
 *   are private and always fail with `RUSTIC_PERSONAL_ERR_ADMIN_SURFACE_PRIVATE`.
 * - Protected human approvals (`ADR-0007`) cannot be self-confirmed programmatically
 *   and return `RUSTIC_PERSONAL_ERR_APPROVAL_REQUIRED`.
 */

#ifndef RUSTIC_PERSONAL_API_H
#define RUSTIC_PERSONAL_API_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Canonical Personal API v1 schema identifier. */
#define RUSTIC_PERSONAL_API_SCHEMA "rustic-personal-api-v1"
/** Stable C ABI major version. */
#define RUSTIC_PERSONAL_API_ABI_MAJOR 1u
/** Stable C ABI minor version. */
#define RUSTIC_PERSONAL_API_ABI_MINOR 0u

/** Strict maximum serialized payload size (16 KiB) per Personal API call. */
#define RUSTIC_PERSONAL_MAX_PAYLOAD_BYTES 16384u
/** Maximum number of typed parameters in one call. */
#define RUSTIC_PERSONAL_MAX_PARAMS 32u
/** Fixed UTF-8 byte capacity of `rustic_personal_progress_t::phase`. */
#define RUSTIC_PERSONAL_MAX_PHASE_BYTES 32u
/** Fixed UTF-8 byte capacity of `rustic_personal_progress_t::message`. */
#define RUSTIC_PERSONAL_MAX_MESSAGE_BYTES 128u

/** Exact major.minor protocol match. */
#define RUSTIC_PERSONAL_VER_EXACT 0u
/** Same major version; server advertises a compatible newer minor version. */
#define RUSTIC_PERSONAL_VER_SERVER_MINOR_NEWER (1u << 0)

/** Execution domain tags distinguishing native guest runtimes from host adapters. */
typedef enum rustic_personal_execution_domain {
    RUSTIC_EXEC_DOMAIN_NATIVE_GUEST = 1,
    RUSTIC_EXEC_DOMAIN_HOST_ADAPTER = 2,
} rustic_personal_execution_domain_t;

/** Client binding attribution tags matching `BindingKind` in Rust. */
typedef enum rustic_personal_binding_kind {
    RUSTIC_BINDING_RUST_NATIVE = 1,
    RUSTIC_BINDING_SHELL_CLI = 2,
    RUSTIC_BINDING_C_API = 3,
    RUSTIC_BINDING_HOST_PYTHON_ADAPTER = 4,
    RUSTIC_BINDING_HOST_JS_ADAPTER = 5,
    RUSTIC_BINDING_HOST_WASM_ADAPTER = 6,
    RUSTIC_BINDING_HOST_MCP_ADAPTER = 7,
} rustic_personal_binding_kind_t;

/**
 * Pure C ABI version descriptor matching `RusticPersonalVersion` (`8` bytes).
 */
typedef struct rustic_personal_version {
    uint16_t major;
    uint16_t minor;
    uint32_t flags;
} rustic_personal_version_t;

/**
 * Stable structured error codes matching `RusticPersonalErrorCode` (`0..=15`).
 */
typedef enum rustic_personal_error_code {
    RUSTIC_PERSONAL_ERR_OK = 0,
    RUSTIC_PERSONAL_ERR_INVALID_PARAMETER = 1,
    RUSTIC_PERSONAL_ERR_ACCESS_DENIED = 2,
    RUSTIC_PERSONAL_ERR_ACCESS_EXPIRED = 3,
    RUSTIC_PERSONAL_ERR_ACCESS_REVOKED = 4,
    RUSTIC_PERSONAL_ERR_ADMIN_SURFACE_PRIVATE = 5,
    RUSTIC_PERSONAL_ERR_APPROVAL_REQUIRED = 6,
    RUSTIC_PERSONAL_ERR_VERSION_INCOMPATIBLE = 7,
    RUSTIC_PERSONAL_ERR_SCHEMA_UNSUPPORTED = 8,
    RUSTIC_PERSONAL_ERR_PAYLOAD_TOO_LARGE = 9,
    RUSTIC_PERSONAL_ERR_SCOPE_VIOLATION = 10,
    RUSTIC_PERSONAL_ERR_DEADLINE_EXCEEDED = 11,
    RUSTIC_PERSONAL_ERR_CANCELLED = 12,
    RUSTIC_PERSONAL_ERR_NOT_FOUND = 13,
    RUSTIC_PERSONAL_ERR_CONFLICT = 14,
    RUSTIC_PERSONAL_ERR_TRANSPORT_ERROR = 15,
} rustic_personal_error_code_t;

/**
 * Asynchronous job lifecycle states matching `RusticPersonalJobState` (`0..=5`).
 */
typedef enum rustic_personal_job_state {
    RUSTIC_PERSONAL_JOB_PENDING = 0,
    RUSTIC_PERSONAL_JOB_RUNNING = 1,
    RUSTIC_PERSONAL_JOB_COMPLETED = 2,
    RUSTIC_PERSONAL_JOB_CANCELLED = 3,
    RUSTIC_PERSONAL_JOB_FAILED = 4,
    RUSTIC_PERSONAL_JOB_DEADLINE_EXCEEDED = 5,
} rustic_personal_job_state_t;

/**
 * Fixed-layout asynchronous job progress snapshot matching `RusticPersonalProgress`
 * (`192` bytes, zero pointers, safe for flat copy across FFI boundaries).
 */
typedef struct rustic_personal_progress {
    uint64_t job_id;
    uint64_t audit_seq;
    rustic_personal_job_state_t state;
    uint8_t percent;
    uint8_t _reserved[3];
    uint16_t phase_len;
    uint16_t message_len;
    uint8_t _pad[4];
    uint8_t phase[RUSTIC_PERSONAL_MAX_PHASE_BYTES];
    uint8_t message[RUSTIC_PERSONAL_MAX_MESSAGE_BYTES];
} rustic_personal_progress_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(rustic_personal_version_t) == 8,
               "rustic_personal_version_t must match Rust RusticPersonalVersion (8 bytes)");
_Static_assert(sizeof(rustic_personal_progress_t) == 192,
               "rustic_personal_progress_t must match Rust RusticPersonalProgress (192 bytes)");
#endif

/** Opaque handles for staged C ABI v1 client sessions, scoped handles, and jobs. */
typedef struct rustic_personal_client rustic_personal_client_t;
typedef struct rustic_personal_scope rustic_personal_scope_t;

/**
 * Staged C ABI v1 surface (`rustic_personal_api_v1`).
 *
 * Note: The Rust guest implementation lives in `crates/sdk/src/personal_api/`
 * (`#![no_std]`, `#![forbid(unsafe_code)]`). Linking these symbols requires a
 * guest or host C ABI shim compiled against `rustic-sdk` (`x86_64-unknown-none`
 * `rustic-libc` or a host-adapter bridge).
 */

/** Negotiates `(client_major, client_minor)` against the live `RBus` broker. */
rustic_personal_error_code_t rustic_personal_v1_negotiate(
    rustic_personal_client_t *client,
    uint16_t client_major,
    uint16_t client_minor,
    rustic_personal_version_t *out_version);

/** Opens a workspace/mission-branch scoped handle without conferring ambient authority. */
rustic_personal_error_code_t rustic_personal_v1_open_scope(
    rustic_personal_client_t *client,
    const char *scope_root,
    uint32_t action_mask,
    uint64_t mission_id,
    rustic_personal_scope_t **out_scope);

/** Releases a previously opened scoped handle. */
void rustic_personal_v1_close_scope(rustic_personal_scope_t *scope);

/**
 * Invokes a public Personal API action confined to `scope` with live broker grant
 * evaluation and strict 16 KiB payload bounds.
 */
rustic_personal_error_code_t rustic_personal_v1_invoke_scoped(
    rustic_personal_client_t *client,
    const rustic_personal_scope_t *scope,
    const char *service,
    const char *action,
    const char *target_path,
    const uint8_t *payload_bytes,
    size_t payload_len,
    uint64_t deadline_tick,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len,
    uint64_t *out_audit_seq);

/** Starts an asynchronous Personal API job with an optional monotonic deadline (`0` = none). */
rustic_personal_error_code_t rustic_personal_v1_start_job(
    rustic_personal_client_t *client,
    const char *service,
    const char *action,
    const char *resource,
    uint64_t deadline_tick,
    uint64_t *out_job_id);

/** Polls progress for `job_id`, filling `out_progress` or returning `CANCELLED`/`DEADLINE_EXCEEDED`. */
rustic_personal_error_code_t rustic_personal_v1_poll_progress(
    rustic_personal_client_t *client,
    uint64_t job_id,
    rustic_personal_progress_t *out_progress);

/** Explicitly cancels `job_id` and records the final cancellation snapshot in `out_progress`. */
rustic_personal_error_code_t rustic_personal_v1_cancel_job(
    rustic_personal_client_t *client,
    uint64_t job_id,
    rustic_personal_progress_t *out_progress);

/** Returns a static snake_case string name for `code` (never NULL). */
const char *rustic_personal_v1_error_name(rustic_personal_error_code_t code);

#ifdef __cplusplus
}
#endif

#endif /* RUSTIC_PERSONAL_API_H */
