// SPDX-License-Identifier: Apache-2.0
//! Integration test suite for Wave 4 / M134 Part 1:
//! - Issue `#274` Compatibility Doctor offline inventory, PII stripping, exact hardware &
//!   application path matrix matching, stale/near-model/VM non-certification, accessible
//!   report, prioritized live-boot checklist, optional redacted export, and live-boot diff.
//! - Issue `#275` Community Intelligence signed declarative hardware-fix recipes, zero
//!   executable scripts, Ed25519 verification via `rustic_crypto`, sanitized preview with
//!   deliberate per-submission consent & offline bundles, lifecycle governance, publisher vs.
//!   independent verifier separation, eligibility checks, and isolated reproduction with
//!   health-check failure rollback and strict environment attribution.

#![forbid(unsafe_code)]

mod migration_doctor_and_recipes {
    mod doctor_tests;
    mod fixtures;
    mod recipe_tests;
}
