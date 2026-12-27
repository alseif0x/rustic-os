// SPDX-License-Identifier: Apache-2.0
//! Writable branches: isolation, space limits, merging, undoing and power loss.
#![forbid(unsafe_code)]

mod confinement;
#[path = "../support/crash.rs"]
mod crash;
mod lifecycle;
mod merge;
mod model;
mod power_loss;
mod view;
