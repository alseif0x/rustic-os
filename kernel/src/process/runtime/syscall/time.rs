// SPDX-License-Identifier: Apache-2.0
//! High-resolution monotonic and UTC wall-clock time syscalls (`44..=45`).
use super::{super::record::Process, Action};
use crate::arch::{apic, rtc};
use rustic_abi::time::{self as abi, Error};

pub(in super::super) fn dispatch(number: u64, process: &Process) -> Action {
    if process.frame.arguments() != [0; 3] {
        return Action::Return(Error::Invalid.code());
    }
    match number {
        abi::MONOTONIC_NS => Action::Return(apic::monotonic_ns()),
        abi::WALL_NS => Action::Return(rtc::wall_ns()),
        _ => Action::Return(Error::Invalid.code()),
    }
}
