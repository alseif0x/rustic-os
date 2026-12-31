// SPDX-License-Identifier: Apache-2.0
//! NVMe 1.4 Submission/Completion Queue pair state machine with post-timeout
//! stale-CQE draining and phase-bit wraparound recovery (`#![forbid(unsafe_code)]`).

use core::sync::atomic::{Ordering, fence};

use crate::protocol::{CQE_BYTES, Cqe, QUEUE_ENTRIES, SQE_BYTES, STATUS_IO, STATUS_TIMEOUT, Sqe};

/// Minimal transport interface isolating NVMe queue-pair logic for host tests.
pub trait QueueIo {
    fn dma_read32(&self, offset: usize) -> Result<u32, u64>;
    fn dma_write32(&mut self, offset: usize, value: u32) -> Result<(), u64>;
    fn bar_write32(&mut self, offset: usize, value: u32) -> Result<(), u64>;
    fn start_deadline(&self) -> Option<u64>;
    fn wait_for_cqe(
        &mut self,
        cqe_dw3_offset: usize,
        expected_phase: u32,
        deadline: Option<u64>,
    ) -> Result<u32, u64>;
    fn on_cqe_drained(&mut self) {}
}

#[derive(Clone, Copy, Debug)]
pub struct QueuePair {
    sq_offset: usize,
    cq_offset: usize,
    sq_doorbell: usize,
    cq_doorbell: usize,
    sq_tail: u16,
    cq_head: u16,
    cq_phase: bool,
    next_cid: u16,
}

impl QueuePair {
    pub const fn new(
        sq_offset: usize,
        cq_offset: usize,
        sq_doorbell: usize,
        cq_doorbell: usize,
    ) -> Self {
        Self {
            sq_offset,
            cq_offset,
            sq_doorbell,
            cq_doorbell,
            sq_tail: 0,
            cq_head: 0,
            cq_phase: true,
            next_cid: 1,
        }
    }

    pub fn alloc_cid(&mut self) -> u16 {
        let cid = self.next_cid;
        self.next_cid = self.next_cid.wrapping_add(1).max(1);
        cid
    }

    fn advance_cq_head(&mut self, io: &mut impl QueueIo) -> Result<(), u64> {
        self.cq_head = (self.cq_head + 1) % QUEUE_ENTRIES;
        if self.cq_head == 0 {
            self.cq_phase = !self.cq_phase;
        }
        io.bar_write32(self.cq_doorbell, u32::from(self.cq_head))
    }

    /// Consumes any already-posted stale CQEs (e.g. late completions from an
    /// earlier timed-out command), advancing `cq_head`, toggling `cq_phase` on
    /// wraparound, and ringing the CQ head doorbell.
    pub fn drain_stale_cqes(&mut self, io: &mut impl QueueIo) -> Result<u16, u64> {
        let mut drained = 0u16;
        while drained < QUEUE_ENTRIES {
            let cqe_off = self.cq_offset + usize::from(self.cq_head) * CQE_BYTES;
            let expected_phase = u32::from(self.cq_phase);
            let dw3 = io.dma_read32(cqe_off + 12)?;
            if ((dw3 >> 16) & 1) != expected_phase {
                break;
            }
            fence(Ordering::SeqCst);
            self.advance_cq_head(io)?;
            drained += 1;
        }
        if drained > 0 {
            io.on_cqe_drained();
        }
        Ok(drained)
    }

    fn consume_cqe(&mut self, io: &mut impl QueueIo, cqe_off: usize, dw3: u32) -> Result<Cqe, u64> {
        fence(Ordering::SeqCst);
        let dw0 = io.dma_read32(cqe_off)?;
        let dw1 = io.dma_read32(cqe_off + 4)?;
        let dw2 = io.dma_read32(cqe_off + 8)?;
        let cqe = Cqe::from_dwords([dw0, dw1, dw2, dw3]);
        self.advance_cq_head(io)?;
        Ok(cqe)
    }

    /// Drains any pending stale CQEs, submits `sqe`, and waits for the CQE
    /// carrying `expected_cid` while consuming any late stale CQEs that arrive
    /// ahead of it before the deadline.
    pub fn submit_and_wait_io(
        &mut self,
        io: &mut impl QueueIo,
        sqe: Sqe,
        expected_cid: u16,
    ) -> Result<Cqe, u64> {
        let _ = self.drain_stale_cqes(io)?;

        let sqe_off = self.sq_offset + usize::from(self.sq_tail) * SQE_BYTES;
        for (idx, &dword) in sqe.dwords.iter().enumerate() {
            io.dma_write32(sqe_off + idx * 4, dword)?;
        }

        self.sq_tail = (self.sq_tail + 1) % QUEUE_ENTRIES;
        fence(Ordering::SeqCst);
        io.bar_write32(self.sq_doorbell, u32::from(self.sq_tail))?;

        let deadline = io.start_deadline();
        let mut stale_seen = 0u16;
        loop {
            let cqe_off = self.cq_offset + usize::from(self.cq_head) * CQE_BYTES;
            let expected_phase = u32::from(self.cq_phase);
            let dw3 = io.wait_for_cqe(cqe_off + 12, expected_phase, deadline)?;
            let cqe = self.consume_cqe(io, cqe_off, dw3)?;

            if cqe.cid != expected_cid {
                stale_seen += 1;
                if stale_seen >= QUEUE_ENTRIES {
                    return Err(STATUS_TIMEOUT);
                }
                continue;
            }
            if !cqe.is_success() {
                return Err(STATUS_IO);
            }
            return Ok(cqe);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{DMA_BYTES, IO_CQ_OFFSET, IO_SQ_OFFSET};
    use alloc::{collections::VecDeque, vec, vec::Vec};

    const SQ_DB: usize = 0x1008;
    const CQ_DB: usize = 0x100c;

    struct ScriptedCqe {
        slot: u16,
        cid: u16,
        phase: bool,
        status: u16,
    }

    struct MockQueueIo {
        dma: Vec<u8>,
        doorbells: Vec<(usize, u32)>,
        /// CQEs posted lazily during `wait_for_cqe` (one `None` simulates timeout).
        pending_waits: VecDeque<Option<ScriptedCqe>>,
        drained_acks: u32,
    }

    impl MockQueueIo {
        fn new() -> Self {
            Self {
                dma: vec![0u8; DMA_BYTES],
                doorbells: Vec::new(),
                pending_waits: VecDeque::new(),
                drained_acks: 0,
            }
        }

        fn post_cqe(&mut self, slot: u16, cid: u16, phase: bool, status: u16) {
            let off = IO_CQ_OFFSET + usize::from(slot) * CQE_BYTES;
            let dw3 = (u32::from(status) << 17) | (u32::from(phase) << 16) | u32::from(cid);
            self.write_u32(off, 0);
            self.write_u32(off + 4, 0);
            self.write_u32(off + 8, 0);
            self.write_u32(off + 12, dw3);
        }

        fn write_u32(&mut self, offset: usize, value: u32) {
            self.dma[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }

        fn read_u32(&self, offset: usize) -> u32 {
            u32::from_le_bytes([
                self.dma[offset],
                self.dma[offset + 1],
                self.dma[offset + 2],
                self.dma[offset + 3],
            ])
        }
    }

    impl QueueIo for MockQueueIo {
        fn dma_read32(&self, offset: usize) -> Result<u32, u64> {
            Ok(self.read_u32(offset))
        }

        fn dma_write32(&mut self, offset: usize, value: u32) -> Result<(), u64> {
            self.write_u32(offset, value);
            Ok(())
        }

        fn bar_write32(&mut self, offset: usize, value: u32) -> Result<(), u64> {
            self.doorbells.push((offset, value));
            Ok(())
        }

        fn start_deadline(&self) -> Option<u64> {
            Some(500)
        }

        fn wait_for_cqe(
            &mut self,
            cqe_dw3_offset: usize,
            expected_phase: u32,
            _deadline: Option<u64>,
        ) -> Result<u32, u64> {
            let cur = self.read_u32(cqe_dw3_offset);
            if ((cur >> 16) & 1) == expected_phase {
                return Ok(cur);
            }
            match self.pending_waits.pop_front() {
                Some(Some(cqe)) => {
                    self.post_cqe(cqe.slot, cqe.cid, cqe.phase, cqe.status);
                    let dw3 = self.read_u32(cqe_dw3_offset);
                    if ((dw3 >> 16) & 1) == expected_phase {
                        Ok(dw3)
                    } else {
                        Err(STATUS_TIMEOUT)
                    }
                }
                _ => Err(STATUS_TIMEOUT),
            }
        }

        fn on_cqe_drained(&mut self) {
            self.drained_acks += 1;
        }
    }

    #[test]
    fn post_timeout_late_cqe_is_drained_and_subsequent_io_succeeds() {
        let mut q = QueuePair::new(IO_SQ_OFFSET, IO_CQ_OFFSET, SQ_DB, CQ_DB);
        let mut io = MockQueueIo::new();

        // 1. First command times out before SSD writes CQE[0].
        let cid1 = q.alloc_cid();
        io.pending_waits.push_back(None);
        assert_eq!(
            q.submit_and_wait_io(&mut io, Sqe::nvm_flush(cid1, 1), cid1),
            Err(STATUS_TIMEOUT)
        );
        assert_eq!(q.sq_tail, 1);
        assert_eq!(q.cq_head, 0);

        // 2. Late CQE for cid1 arrives in CQ[0] BEFORE the next command is submitted;
        //    next command (cid2) drains CQ[0] up front and matches CQ[1].
        io.post_cqe(0, cid1, true, 0);
        let cid2 = q.alloc_cid();
        io.pending_waits.push_back(Some(ScriptedCqe {
            slot: 1,
            cid: cid2,
            phase: true,
            status: 0,
        }));
        let cqe2 = q
            .submit_and_wait_io(&mut io, Sqe::nvm_flush(cid2, 1), cid2)
            .expect("pre-submit stale CQE drain must recover IO");
        assert_eq!(cqe2.cid, cid2);
        assert_eq!(q.cq_head, 2);
        assert_eq!(io.drained_acks, 1);
        assert!(io.doorbells.contains(&(CQ_DB, 1)));
        assert!(io.doorbells.contains(&(CQ_DB, 2)));

        // 3. Second timeout (cid3), followed by cid4 where late cid3 arrives DURING wait_for_cqe,
        //    followed immediately by cid4 -> must consume cid3, ring CQ doorbell, and return cid4!
        let cid3 = q.alloc_cid();
        io.pending_waits.push_back(None);
        assert_eq!(
            q.submit_and_wait_io(&mut io, Sqe::nvm_flush(cid3, 1), cid3),
            Err(STATUS_TIMEOUT)
        );

        let cid4 = q.alloc_cid();
        io.pending_waits.push_back(Some(ScriptedCqe {
            slot: 2,
            cid: cid3,
            phase: true,
            status: 0,
        }));
        io.pending_waits.push_back(Some(ScriptedCqe {
            slot: 3,
            cid: cid4,
            phase: true,
            status: 0,
        }));
        let cqe4 = q
            .submit_and_wait_io(&mut io, Sqe::nvm_flush(cid4, 1), cid4)
            .expect("in-wait stale CQE must be consumed and matching CQE returned");
        assert_eq!(cqe4.cid, cid4);
        assert_eq!(q.cq_head, 4);
    }

    #[test]
    fn stale_cqe_drain_toggles_phase_across_ring_wraparound_and_reports_matching_io_error() {
        let mut q = QueuePair::new(IO_SQ_OFFSET, IO_CQ_OFFSET, SQ_DB, CQ_DB);
        q.sq_tail = QUEUE_ENTRIES - 1;
        q.cq_head = QUEUE_ENTRIES - 1;
        q.cq_phase = true;
        let mut io = MockQueueIo::new();
        // Prior pass populated slots 0..QUEUE_ENTRIES-1 with phase=true (1), so after
        // wrapping to slot 0 the ring waits for the controller to flip phase to false (0).
        for slot in 0..(QUEUE_ENTRIES - 1) {
            io.post_cqe(slot, 0xFFFF, true, 0);
        }

        // Stale CQE at the last slot (QUEUE_ENTRIES - 1, phase=true) arrives during wait,
        // wrapping cq_head to 0 and flipping expected cq_phase to false; matching CQE arrives
        // at slot 0 with phase=false.
        let stale_cid = q.alloc_cid();
        let live_cid = q.alloc_cid();
        io.pending_waits.push_back(Some(ScriptedCqe {
            slot: QUEUE_ENTRIES - 1,
            cid: stale_cid,
            phase: true,
            status: 0,
        }));
        io.pending_waits.push_back(Some(ScriptedCqe {
            slot: 0,
            cid: live_cid,
            phase: false,
            status: 0,
        }));
        let cqe = q
            .submit_and_wait_io(&mut io, Sqe::nvm_flush(live_cid, 1), live_cid)
            .expect("phase must toggle cleanly on CQ wraparound");
        assert_eq!(cqe.cid, live_cid);
        assert_eq!(q.cq_head, 1);
        assert!(!q.cq_phase);
        assert!(io.doorbells.contains(&(CQ_DB, 0)));
        assert!(io.doorbells.contains(&(CQ_DB, 1)));

        // A matching CQE with a non-zero NVMe error status still fails with STATUS_IO.
        let err_cid = q.alloc_cid();
        io.pending_waits.push_back(Some(ScriptedCqe {
            slot: 1,
            cid: err_cid,
            phase: false,
            status: 0x0002,
        }));
        assert_eq!(
            q.submit_and_wait_io(&mut io, Sqe::nvm_flush(err_cid, 1), err_cid),
            Err(STATUS_IO)
        );
        assert_eq!(q.cq_head, 2);
    }
}
