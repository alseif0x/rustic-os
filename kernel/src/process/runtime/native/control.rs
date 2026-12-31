// SPDX-License-Identifier: Apache-2.0
//! Authenticated bootstrap control. Validate complete output memory before any effect.
use super::{
    super::{manager::Manager, syscall::Action},
    catalog,
    session::ShutdownMode,
};
use crate::arch::{interrupts, memory::Memory};
use alloc::vec::Vec;
use rustic_abi::runtime::*;
use rustic_kernel::{
    memory::PAGE_SIZE,
    process::{
        elf,
        lifecycle::{CAPACITY, Exit, Pid, State},
    },
};

impl Manager {
    fn owned(&self, pid: u64) -> Result<Pid, Error> {
        let p = Pid(pid);
        let record = self.process(p).map_err(|_| Error::NotFound)?;
        if pid != self.session.supervisor && record.parent != self.session.supervisor {
            return Err(Error::Denied);
        }
        Ok(p)
    }

    pub(in super::super) fn control(&mut self, pid: Pid, memory: &mut Memory) -> Action {
        let result = (|| {
            if pid.0 != self.session.supervisor || pid.0 == 0 {
                return Err(Error::Denied);
            }
            let process = self.process(pid).map_err(|_| Error::NotFound)?;
            let [address, length, reserved] = process.frame.arguments();
            if length != 64 || reserved != 0 {
                return Err(Error::Size);
            }
            memory
                .validate_buffer(&process.space, address, 64, true)
                .map_err(|_| Error::Address)?;
            let mut bytes = [0; 64];
            memory
                .copy_from_user(&process.space, address, &mut bytes)
                .map_err(|_| Error::Address)?;
            let words = decode(&bytes)?;
            let output = self.operation(words, memory)?;
            let process = self.process(pid).map_err(|_| Error::NotFound)?;
            memory
                .copy_to_user(&process.space, address, &encode(output))
                .map_err(|_| Error::Address)?;
            Ok(64)
        })();
        Action::Return(result.unwrap_or_else(Error::code))
    }

    fn read_vmo_elf_bytes(
        &self,
        memory: &Memory,
        owner: u64,
        vmo_handle: u64,
        byte_len: usize,
    ) -> Result<Vec<u8>, Error> {
        if byte_len == 0 || byte_len > elf::MAX_BYTES {
            return Err(Error::Size);
        }
        let frames = self.vmos.read_frames(owner, vmo_handle)?;
        let page_bytes = PAGE_SIZE as usize;
        let vmo_bytes = frames.len().checked_mul(page_bytes).ok_or(Error::Size)?;
        if byte_len > vmo_bytes {
            return Err(Error::Size);
        }
        let mut elf_bytes = Vec::new();
        if elf_bytes.try_reserve_exact(byte_len).is_err() {
            return Err(Error::Full);
        }
        elf_bytes.resize(byte_len, 0);
        let hhdm = memory.hhdm();
        let mut copied = 0usize;
        for &frame in frames {
            if copied >= byte_len {
                break;
            }
            let chunk = page_bytes.min(byte_len - copied);
            let src = (hhdm + frame) as *const u8;
            // SAFETY: `frame` is a live 4 KiB physical RAM frame owned by `self.vmos`,
            // wholly mapped RW/NX in HHDM. No Ring-3 process executes during synchronous
            // kernel control dispatch, `elf_bytes` is disjoint kernel heap storage, and
            // `chunk <= PAGE_SIZE` stays strictly within this single frame.
            unsafe {
                core::ptr::copy_nonoverlapping(src, elf_bytes.as_mut_ptr().add(copied), chunk);
            }
            copied += chunk;
        }
        Ok(elf_bytes)
    }

    fn spawn_elf_from_vmo(
        &mut self,
        memory: &mut Memory,
        owner: u64,
        vmo_handle: u64,
        byte_len: usize,
    ) -> Result<Pid, Error> {
        let elf_bytes = self.read_vmo_elf_bytes(memory, owner, vmo_handle, byte_len)?;
        let parsed = elf::Image::parse(&elf_bytes).map_err(|_| Error::Invalid)?;
        if parsed.interp().is_some() {
            return Err(Error::Invalid);
        }
        let child = self
            .create(memory, &elf_bytes, [0; 3])
            .map_err(|error| match error {
                super::super::Error::Elf(_) => Error::Invalid,
                _ => Error::Full,
            })?;
        self.table.hold(child).map_err(|_| Error::Busy)?;
        let slot = self.table.slot(child).unwrap();
        let process = self.processes[slot].as_mut().unwrap();
        process.parent = owner;
        process.program = u64::MAX;
        Ok(child)
    }

    fn spawn_dyn_elf_from_vmo(
        &mut self,
        memory: &mut Memory,
        owner: u64,
        app_vmo: u64,
        app_len: usize,
        interp_vmo: u64,
        interp_len: usize,
    ) -> Result<Pid, Error> {
        let app_bytes = self.read_vmo_elf_bytes(memory, owner, app_vmo, app_len)?;
        let interp_bytes = self.read_vmo_elf_bytes(memory, owner, interp_vmo, interp_len)?;
        let parsed_app = elf::Image::parse(&app_bytes).map_err(|_| Error::Invalid)?;
        if parsed_app.interp().is_none() {
            return Err(Error::Invalid);
        }
        elf::Image::parse_interpreter_with_bias(
            &interp_bytes,
            elf::MAX_BYTES,
            elf::MAX_PAGES,
            elf::INTERP_LOAD_BASE,
        )
        .map_err(|_| Error::Invalid)?;
        let child = self
            .create_dynamic(memory, &app_bytes, &interp_bytes, [0; 3])
            .map_err(|error| match error {
                super::super::Error::Elf(_) => Error::Invalid,
                _ => Error::Full,
            })?;
        self.table.hold(child).map_err(|_| Error::Busy)?;
        let slot = self.table.slot(child).unwrap();
        let process = self.processes[slot].as_mut().unwrap();
        process.parent = owner;
        process.program = u64::MAX;
        Ok(child)
    }

    pub(in super::super) fn operation(
        &mut self,
        w: [u64; 8],
        memory: &mut Memory,
    ) -> Result<[u64; 8], Error> {
        validate_control(w)?;
        let mut r = [0; 8];
        match w[0] {
            INFO => {
                r = [
                    VERSION,
                    interrupts::ticks(),
                    memory.free_frames() as u64,
                    CAPACITY as u64,
                    self.processes.iter().flatten().count() as u64,
                    self.broker.counts().0 as u64,
                    self.block.broker.counts().1 as u64,
                    // Heap pages currently mapped by every process that has not
                    // been reaped: an exited one keeps its pages until then.
                    self.processes
                        .iter()
                        .flatten()
                        .map(|process| process.heap.used())
                        .sum(),
                ]
            }
            IPC_INFO => {
                let (channels, handles) = self.broker.counts();
                r = [
                    rustic_kernel::ipc::CHANNELS as u64,
                    channels as u64,
                    rustic_kernel::ipc::ENDPOINT_HANDLES as u64,
                    handles as u64,
                    rustic_kernel::ipc::HANDLES_PER_OWNER as u64,
                    self.broker.max_owner_handles() as u64,
                    crate::arch::smp::online_cpus().max(1) as u64,
                    super::super::smp_sched::cpu_busy_total(),
                ];
            }
            SPAWN => {
                if !matches!(
                    w[1],
                    SHELL
                        | VIRTIO_BLK_DRV
                        | VFS_SRV
                        | VIRTIO_VSOCK_DRV
                        | RBUS_BROKER
                        | MCP_ADAPTER
                        | VIRTIO_RNG_DRV
                        | VIRTIO_NET_DRV
                        | NET_SRV
                        | NVME_DRV
                        | COMPOSITOR
                        | VIRTIO_INPUT_DRV
                        | AHCI_DRV
                        | E1000E_DRV
                        | XHCI_DRV
                        | VIRTIO_GPU_DRV
                        | VIRTIO_SND_DRV
                        | RTL8169_DRV
                        | HDA_DRV
                        | RAMDISK_DRV
                        | PS2_DRV
                        | I2C_HID_DRV
                        | DRIVER_VM_SRV
                ) {
                    return Err(Error::Invalid);
                }
                let child = catalog::launch(self, memory, w[1])?;
                self.table.hold(child).map_err(|_| Error::Busy)?;
                let slot = self.table.slot(child).unwrap();
                let process = self.processes[slot].as_mut().unwrap();
                process.parent = self.session.supervisor;
                process.program = w[1];
                r[0] = child.0;
            }
            SPAWN_ELF_VMO => {
                let byte_len = usize::try_from(w[2]).map_err(|_| Error::Size)?;
                let child =
                    self.spawn_elf_from_vmo(memory, self.session.supervisor, w[1], byte_len)?;
                r[0] = child.0;
            }
            SPAWN_DYN_ELF_VMO => {
                let app_len = usize::try_from(w[2]).map_err(|_| Error::Size)?;
                let interp_len = usize::try_from(w[4]).map_err(|_| Error::Size)?;
                let child = self.spawn_dyn_elf_from_vmo(
                    memory,
                    self.session.supervisor,
                    w[1],
                    app_len,
                    w[3],
                    interp_len,
                )?;
                r[0] = child.0;
            }
            START => {
                let child = self.owned(w[1])?;
                if self.state(child).map_err(|_| Error::NotFound)? != State::Dormant {
                    return Err(Error::Busy);
                }
                self.bootstrap(child, [w[2], w[3], w[4]]);
                self.table.start(child).map_err(|_| Error::Busy)?;
            }
            CONNECT => {
                let a = self.owned(w[1])?;
                let b = self.owned(w[2])?;
                let (x, y) = self.connect(a, b).map_err(|_| Error::Full)?;
                r[0] = x;
                r[1] = y;
            }
            BLOCK_GRANT => {
                let p = self.owned(w[1])?;
                let rights = u8::try_from(w[2]).map_err(|_| Error::Invalid)?;
                r[0] = self
                    .grant_block(
                        p,
                        rustic_kernel::block::access::Grant {
                            rights,
                            first: w[3],
                            sectors: w[4],
                        },
                    )
                    .map_err(|_| Error::Denied)?;
            }
            MOVE_ENDPOINT => {
                let owner = self.owned(w[1])?;
                let target = self.owned(w[3])?;
                let rights = u8::try_from(w[4]).map_err(|_| Error::Invalid)?;
                r[0] = self
                    .transfer(owner, w[2], target, rights)
                    .map_err(|_| Error::Denied)?;
            }
            CLOSE_ENDPOINT => {
                let p = self.owned(w[1])?;
                self.broker.close(p.0, w[2]).map_err(|_| Error::Invalid)?;
                self.refresh_waiters();
            }
            CONSOLE_GRANT => {
                if w[1] != 0 {
                    self.live(self.owned(w[1])?).map_err(|_| Error::NotFound)?;
                }
                self.session.console = w[1];
                self.refresh_waiters();
            }
            PROCESS => {
                if w[1] >= CAPACITY as u64 {
                    return Err(Error::Invalid);
                }
                if let Some(p) = self.table.pid_at(w[1] as usize) {
                    let process = self.process(p).map_err(|_| Error::NotFound)?;
                    r[0] = p.0;
                    r[4] = process.preemptions;
                    r[5] = process.parent;
                    r[6] = process.program;
                    r[7] = process.cpu_ticks;
                    match self.state(p).map_err(|_| Error::NotFound)? {
                        State::Dormant => r[1] = 1,
                        State::Ready => r[1] = 2,
                        State::Running => r[1] = 3,
                        State::Blocked => r[1] = 4,
                        State::Exited(exit) => {
                            r[1] = 5;
                            let (kind, code) = exit_words(exit);
                            r[2] = kind;
                            r[3] = code;
                        }
                    }
                }
            }
            KILL | REAP => {
                let p = self.owned(w[1])?;
                if p.0 == self.session.supervisor {
                    return Err(Error::Denied);
                }
                if w[0] == KILL {
                    self.kill(p).map_err(|_| Error::Busy)?;
                } else {
                    let e = self
                        .wait(memory, p)
                        .map_err(|_| Error::NotFound)?
                        .ok_or(Error::Busy)?;
                    let (kind, code) = exit_words(e);
                    r[0] = kind;
                    r[1] = code;
                }
            }
            SHUTDOWN => {
                self.session.shutdown = Some(ShutdownMode::TestExit);
            }
            POWER_OFF => {
                self.session.shutdown = Some(ShutdownMode::PowerOff);
            }
            REBOOT => {
                self.session.shutdown = Some(ShutdownMode::Reboot);
            }
            DEVICE => {
                let g = self.block.geometry().map_err(|_| Error::NotFound)?;
                r[0] = g.sectors;
                r[1] = g.read_only as u64;
            }
            CPU_INFO => {
                r = cpu_info_words();
            }
            PROC_MEM => {
                if w[1] >= CAPACITY as u64 {
                    return Err(Error::Invalid);
                }
                if let Some(p) = self.table.pid_at(w[1] as usize) {
                    let process = self.process(p).map_err(|_| Error::NotFound)?;
                    r = [
                        p.0,
                        process.load_bias,
                        process.stack_top,
                        process.heap.aslr_base(),
                        process.heap.used(),
                        process.demand_faults as u64,
                        process.shared_text_reused as u64,
                        u64::from(process.is_pie),
                    ];
                }
            }
            POWER_INFO => {
                r = crate::arch::power::power_info_words();
            }
            POWER_CONTROL => {
                r = crate::arch::power::power_control_words(w[1], w[2]).ok_or(Error::Invalid)?;
            }
            TPM_INFO => {
                r = crate::arch::tpm2::tpm_info_words();
            }
            VM_GRANT => {
                let child = self.owned(w[1])?;
                if child.0 == self.session.supervisor {
                    return Err(Error::Denied);
                }
                if self.state(child).map_err(|_| Error::NotFound)? != State::Dormant {
                    return Err(Error::Busy);
                }
                let slot = self.table.slot(child).map_err(|_| Error::NotFound)?;
                let process = self.processes[slot].as_mut().ok_or(Error::NotFound)?;
                process.allow_vm = true;
            }
            MEM_STATS => {
                r = [
                    memory.total_frames() as u64,
                    memory.free_frames() as u64,
                    memory.emergency_reserve_frames() as u64,
                    memory.pressure_level(),
                    u64::from(memory.reserve_replenished()),
                    0,
                    0,
                    0,
                ];
            }
            PRESSURE_WAIT => {
                if w[1] > PRESSURE_EMERGENCY {
                    return Err(Error::Invalid);
                }
                let level = memory.pressure_level();
                r = [
                    level,
                    memory.free_frames() as u64,
                    memory.emergency_reserve_frames() as u64,
                    memory.total_frames() as u64,
                    u64::from(level >= w[1]),
                    0,
                    0,
                    0,
                ];
            }
            SCHED_SET_CLASS => {
                let child = self.owned(w[1])?;
                let class = rustic_kernel::process::sched_policy::SchedClass::from_raw(w[2])
                    .ok_or(Error::Invalid)?;
                if matches!(
                    self.state(child).map_err(|_| Error::NotFound)?,
                    State::Exited(_)
                ) {
                    return Err(Error::Busy);
                }
                let slot = self.table.slot(child).map_err(|_| Error::NotFound)?;
                let process = self.processes[slot].as_mut().ok_or(Error::NotFound)?;
                process.sched_class = class.as_u8();
                r = [
                    child.0,
                    class.as_u64(),
                    rustic_kernel::process::sched_policy::ANTI_STARVATION_FLOOR_PCT,
                    0,
                    0,
                    0,
                    0,
                    0,
                ];
            }
            _ => return Err(Error::Invalid),
        }
        Ok(r)
    }
}

/// Returns `true` for read-only / hardware-only `CONTROL` ops that never touch
/// `SCHED`, `IPC`, `VMO`, `HW`, or `MEM` state and can execute with `IF=1` outside
/// the 5 global kernel locks.
pub(in super::super) const fn is_lockfree_hw_op(op: u64) -> bool {
    matches!(op, CPU_INFO | POWER_INFO | POWER_CONTROL | TPM_INFO)
}

/// Executes a validated hardware-only `CONTROL` op outside the 5 global locks (`IF=1`).
pub(in super::super) fn execute_lockfree_hw_op(w: [u64; 8]) -> Result<[u64; 8], Error> {
    match w[0] {
        CPU_INFO => Ok(cpu_info_words()),
        POWER_INFO => Ok(crate::arch::power::power_info_words()),
        POWER_CONTROL => crate::arch::power::power_control_words(w[1], w[2]).ok_or(Error::Invalid),
        TPM_INFO => Ok(crate::arch::tpm2::tpm_info_words()),
        _ => Err(Error::Invalid),
    }
}

pub(in super::super) fn cpu_info_words() -> [u64; 8] {
    let online = crate::arch::smp::online_cpus().max(1) as u64;
    let entropy_src = crate::arch::entropy::source_code();
    let migrations = super::super::smp_sched::load_balance_migrations();
    [
        online,
        (entropy_src & 0xFF) | (migrations << 8),
        super::super::smp_sched::cpu_busy_for(0),
        super::super::smp_sched::cpu_busy_for(1),
        super::super::smp_sched::cpu_busy_for(2),
        super::super::smp_sched::cpu_busy_for(3),
        super::super::smp_sched::cpu_busy_for(4),
        super::super::smp_sched::cpu_busy_for(5),
    ]
}

fn exit_words(exit: Exit) -> (u64, u64) {
    match exit {
        Exit::Code(code) => (1, code),
        Exit::Fault { vector, .. } => (2, vector),
        Exit::Killed => (3, 0),
    }
}
