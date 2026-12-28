// SPDX-License-Identifier: Apache-2.0
//! Integration test suite for `#354` (Conservative Impact Graph & bounded `RecoveryPlan`)
//! and `#355` (Allowlisted Zero-Egress CoW What-If Replay over real `RusticFS` branches).

extern crate alloc;

mod impact_and_whatif {
    mod impact_tests;
    mod whatif_tests;
}
