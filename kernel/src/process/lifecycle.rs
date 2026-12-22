// SPDX-License-Identifier: Apache-2.0
//! Quota-bounded round robin; PID allocation is monotonic and fails on overflow.
use alloc::vec::Vec;

pub const CAPACITY: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pid(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    Code(u64),
    Fault {
        vector: u64,
        error: u64,
        address: u64,
    },
    Killed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Dormant,
    Ready,
    Running,
    Blocked,
    Exited(Exit),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Full,
    Unknown,
    Running,
    NotExited,
    AlreadyExited,
    NotRunning,
    NotBlocked,
    Exhausted,
}

#[derive(Debug, Clone, Copy)]
struct Record {
    pid: Pid,
    state: State,
}

pub struct Table {
    slots: Vec<Option<Record>>,
    next: u64,
    cursor: usize,
}

impl Default for Table {
    fn default() -> Self {
        Self::new()
    }
}

impl Table {
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            next: 1,
            cursor: CAPACITY - 1,
        }
    }
    pub fn create(&mut self) -> Result<(usize, Pid), Error> {
        let existing = self.slots.iter().position(Option::is_none);
        if existing.is_none() && self.slots.len() >= CAPACITY {
            return Err(Error::Full);
        }
        let next = self.next.checked_add(1).ok_or(Error::Exhausted)?;
        let pid = Pid(self.next);
        self.next = next;
        let record = Some(Record {
            pid,
            state: State::Ready,
        });
        let slot = match existing {
            Some(slot) => {
                self.slots[slot] = record;
                slot
            }
            None => {
                let slot = self.slots.len();
                self.slots.push(record);
                slot
            }
        };
        Ok((slot, pid))
    }
    /// Hold a newly created child until its owner finishes provisioning.
    pub fn hold(&mut self, pid: Pid) -> Result<(), Error> {
        let slot = self.slot(pid)?;
        let record = self.slots[slot].as_mut().unwrap();
        if record.state != State::Ready {
            return Err(Error::NotRunning);
        }
        record.state = State::Dormant;
        Ok(())
    }
    pub fn start(&mut self, pid: Pid) -> Result<(), Error> {
        let slot = self.slot(pid)?;
        let record = self.slots[slot].as_mut().unwrap();
        if record.state != State::Dormant {
            return Err(Error::NotRunning);
        }
        record.state = State::Ready;
        Ok(())
    }
    pub fn slot(&self, pid: Pid) -> Result<usize, Error> {
        self.slots
            .iter()
            .position(|r| r.is_some_and(|r| r.pid == pid))
            .ok_or(Error::Unknown)
    }
    pub fn state(&self, pid: Pid) -> Result<State, Error> {
        Ok(self.slots[self.slot(pid)?].unwrap().state)
    }
    pub fn schedule(&mut self) -> Result<Option<(usize, Pid)>, Error> {
        if self
            .slots
            .iter()
            .flatten()
            .any(|r| r.state == State::Running)
        {
            return Err(Error::Running);
        }
        for distance in 1..=CAPACITY {
            let slot = (self.cursor + distance) % CAPACITY;
            if let Some(Some(record)) = self.slots.get_mut(slot)
                && record.state == State::Ready
            {
                record.state = State::Running;
                self.cursor = slot;
                return Ok(Some((slot, record.pid)));
            }
        }
        Ok(None)
    }

    /// Multi-CPU round-robin selection allowing multiple processes (or multiple
    /// threads of the same process) to be `State::Running` concurrently across CPUs.
    ///
    /// `can_run(slot, pid, state)` filters processes that currently have an
    /// un-dispatched ready thread and are not quiescing.
    pub fn schedule_smp<F>(&mut self, can_run: F) -> Option<(usize, Pid)>
    where
        F: Fn(usize, Pid, State) -> bool,
    {
        for distance in 1..=CAPACITY {
            let slot = (self.cursor + distance) % CAPACITY;
            if let Some(Some(record)) = self.slots.get_mut(slot)
                && matches!(record.state, State::Ready | State::Running)
                && can_run(slot, record.pid, record.state)
            {
                record.state = State::Running;
                self.cursor = slot;
                return Some((slot, record.pid));
            }
        }
        None
    }

    /// Update a `State::Running` process after one of its CPU slices finishes.
    ///
    /// Keeps `State::Running` if another CPU is still executing a sibling thread,
    /// otherwise transitions to `State::Ready` if any thread is runnable or
    /// `State::Blocked` if all active threads are waiting.
    pub fn release_smp(
        &mut self,
        pid: Pid,
        still_running: bool,
        has_ready: bool,
    ) -> Result<(), Error> {
        let slot = self.slot(pid)?;
        let record = self.slots[slot].as_mut().unwrap();
        if record.state != State::Running {
            return Ok(());
        }
        if still_running {
            return Ok(());
        }
        record.state = if has_ready {
            State::Ready
        } else {
            State::Blocked
        };
        Ok(())
    }
    pub fn suspend(&mut self, pid: Pid) -> Result<(), Error> {
        let slot = self.slot(pid)?;
        let record = self.slots[slot].as_mut().unwrap();
        if record.state != State::Running {
            return Err(Error::NotRunning);
        }
        record.state = State::Ready;
        Ok(())
    }
    pub fn finish(&mut self, pid: Pid, exit: Exit) -> Result<(), Error> {
        let slot = self.slot(pid)?;
        let record = self.slots[slot].as_mut().unwrap();
        if matches!(record.state, State::Exited(_)) {
            return Err(Error::AlreadyExited);
        }
        record.state = State::Exited(exit);
        Ok(())
    }
    pub fn block(&mut self, pid: Pid) -> Result<(), Error> {
        let slot = self.slot(pid)?;
        let record = self.slots[slot].as_mut().unwrap();
        if record.state != State::Running {
            return Err(Error::NotRunning);
        }
        record.state = State::Blocked;
        Ok(())
    }
    pub fn wake(&mut self, pid: Pid) -> Result<(), Error> {
        let slot = self.slot(pid)?;
        let record = self.slots[slot].as_mut().unwrap();
        if record.state != State::Blocked {
            return Err(Error::NotBlocked);
        }
        record.state = State::Ready;
        Ok(())
    }
    pub fn pid_at(&self, slot: usize) -> Option<Pid> {
        self.slots.get(slot)?.map(|r| r.pid)
    }
    pub fn reap(&mut self, pid: Pid) -> Result<Exit, Error> {
        let slot = self.slot(pid)?;
        let State::Exited(exit) = self.slots[slot].unwrap().state else {
            return Err(Error::NotExited);
        };
        self.slots[slot] = None;
        Ok(exit)
    }
}
