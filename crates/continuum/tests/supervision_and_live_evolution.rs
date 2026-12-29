// SPDX-License-Identifier: Apache-2.0
//! Integration test harness for Wave 4 / M130 Part 1:
//! `#279` Declarative Supervision DAG and `#340` Live Evolution Planned Handover.

#![forbid(unsafe_code)]

#[path = "supervision_and_live_evolution/live_evolution_tests.rs"]
mod live_evolution_tests;
#[path = "supervision_and_live_evolution/supervision_tests.rs"]
mod supervision_tests;
