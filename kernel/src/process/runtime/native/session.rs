// SPDX-License-Identifier: Apache-2.0
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum ShutdownMode {
    TestExit,
    PowerOff,
    Reboot,
}

#[derive(Default)]
pub(in super::super) struct Session {
    pub supervisor: u64,
    pub console: u64,
    pub shutdown: Option<ShutdownMode>,
}
