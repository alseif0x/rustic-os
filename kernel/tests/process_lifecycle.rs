// SPDX-License-Identifier: Apache-2.0
use rustic_kernel::process::lifecycle::{CAPACITY, Error, Exit, State, Table};

#[test]
fn blocked_tasks_are_skipped_and_woken_exactly_once() {
    let mut table = Table::new();
    let (_, pid) = table.create().unwrap();
    assert_eq!(table.block(pid), Err(Error::NotRunning));
    table.schedule().unwrap();
    table.block(pid).unwrap();
    assert_eq!(table.schedule(), Ok(None));
    table.wake(pid).unwrap();
    assert_eq!(table.wake(pid), Err(Error::NotBlocked));
    table.schedule().unwrap();
    table.block(pid).unwrap();
    table.finish(pid, Exit::Killed).unwrap();
    assert_eq!(table.reap(pid), Ok(Exit::Killed));
}

#[test]
fn round_robin_requires_suspend_and_skips_exited_slots() {
    let mut table = Table::new();
    let (_, a) = table.create().unwrap();
    let (_, b) = table.create().unwrap();
    assert_eq!(table.schedule().unwrap().unwrap().1, a);
    assert_eq!(table.schedule(), Err(Error::Running));
    table.suspend(a).unwrap();
    assert_eq!(table.schedule().unwrap().unwrap().1, b);
    table.finish(b, Exit::Code(7)).unwrap();
    assert_eq!(table.schedule().unwrap().unwrap().1, a);
    table.finish(a, Exit::Killed).unwrap();
    assert_eq!(table.schedule(), Ok(None));
    assert_eq!(table.reap(b), Ok(Exit::Code(7)));
    assert_eq!(table.reap(b), Err(Error::Unknown));
}

#[test]
fn capacity_and_repeated_reaping_do_not_reuse_identity() {
    assert_eq!(CAPACITY, 256);
    let mut table = Table::new();
    assert_eq!(table.schedule(), Ok(None));
    assert_eq!(table.pid_at(0), None);
    let mut ids = Vec::new();
    for _ in 0..CAPACITY {
        ids.push(table.create().unwrap().1);
    }
    assert_eq!(table.create(), Err(Error::Full));
    let old = ids[0];
    assert_eq!(table.reap(old), Err(Error::NotExited));
    for _ in 0..1000 {
        let pid = ids[0];
        table.finish(pid, Exit::Killed).unwrap();
        assert_eq!(table.state(pid), Ok(State::Exited(Exit::Killed)));
        assert!(table.finish(pid, Exit::Killed).is_err());
        table.reap(pid).unwrap();
        let next = table.create().unwrap().1;
        assert!(next.0 > pid.0);
        assert_eq!(table.state(pid), Err(Error::Unknown));
        ids[0] = next;
    }
}

#[test]
fn smp_schedule_allows_concurrent_processes_and_multithreaded_release() {
    let mut table = Table::new();
    let (sa, a) = table.create().unwrap();
    let (sb, b) = table.create().unwrap();

    // CPU 0 checks out process `a`; CPU 1 can concurrently check out `b` (or a sibling thread of `a`).
    assert_eq!(table.schedule_smp(|_, _, _| true), Some((sa, a)));
    assert_eq!(table.state(a), Ok(State::Running));
    assert_eq!(table.schedule_smp(|_, _, _| true), Some((sb, b)));
    assert_eq!(table.state(b), Ok(State::Running));

    // A multi-threaded process already `Running` can be selected again when it has another ready thread.
    assert_eq!(table.schedule_smp(|slot, _, _| slot == sa), Some((sa, a)));
    // Releasing one CPU while another sibling thread is still running keeps `a` in `State::Running`.
    table.release_smp(a, true, false).unwrap();
    assert_eq!(table.state(a), Ok(State::Running));
    // Releasing the last CPU with no ready threads transitions `a` to `State::Blocked`.
    table.release_smp(a, false, false).unwrap();
    assert_eq!(table.state(a), Ok(State::Blocked));
    // Releasing `b` with a ready thread transitions `b` back to `State::Ready`.
    table.release_smp(b, false, true).unwrap();
    assert_eq!(table.state(b), Ok(State::Ready));
}
