// SPDX-License-Identifier: Apache-2.0
//! Reclaimable xHCI DMA device-slot pool and transfer error classification
//! (`#![forbid(unsafe_code)]`).

use crate::protocol::{CC_SHORT_PACKET, CC_SUCCESS, MAX_HID_DEVICES};

/// xHCI Transfer Event completion codes that leave an endpoint Halted.
pub const CC_DATA_BUFFER_ERROR: u8 = 2;
pub const CC_BABBLE_DETECTED: u8 = 3;
pub const CC_USB_TRANSACTION_ERROR: u8 = 4;
pub const CC_TRB_ERROR: u8 = 5;
pub const CC_STALL_ERROR: u8 = 6;
pub const CC_STOPPED: u8 = 26;
pub const CC_STOPPED_LENGTH_INVALID: u8 = 27;
pub const CC_STOPPED_SHORT_PACKET: u8 = 28;
pub const CC_SPLIT_TRANSACTION_ERROR: u8 = 36;

/// xHCI Port Status Change Event TRB type (`34`).
pub const TRB_TYPE_PORT_STATUS_CHANGE: u8 = 34;

/// Returns `true` when a Transfer Event completion code transitions an Interrupt/Bulk
/// endpoint to the xHCI Halted state and requires `RESET_ENDPOINT` + `SET_TR_DEQUEUE`.
pub const fn is_halted_transfer_error(cc: u8) -> bool {
    !matches!(
        cc,
        CC_SUCCESS
            | CC_SHORT_PACKET
            | CC_STOPPED
            | CC_STOPPED_LENGTH_INVALID
            | CC_STOPPED_SHORT_PACKET
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotBinding {
    /// Root-hub port ID (`1..=max_ports`), or `0` when leaked after a failed `DISABLE_SLOT`.
    pub port_id: u8,
    pub slot_id: u8,
}

/// Fixed-capacity pool mapping the [`MAX_HID_DEVICES`] 2-page DMA device slots
/// to active `(port_id, slot_id)` bindings so unplug/replug cycles cleanly reclaim slots.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotPool {
    entries: [Option<SlotBinding>; MAX_HID_DEVICES],
}

impl SlotPool {
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_HID_DEVICES],
        }
    }

    pub fn has_free(&self) -> bool {
        self.entries.iter().any(Option::is_none)
    }

    pub fn alloc_index(&self) -> Option<usize> {
        self.entries.iter().position(Option::is_none)
    }

    pub fn occupy(&mut self, dma_idx: usize, port_id: u8, slot_id: u8) {
        if let Some(slot) = self.entries.get_mut(dma_idx) {
            *slot = Some(SlotBinding { port_id, slot_id });
        }
    }

    /// Reserves `dma_idx` without a port owner when `DISABLE_SLOT` fails so controller
    /// DMA memory is never overwritten while the slot might still be referenced by hardware.
    pub fn mark_leaked(&mut self, dma_idx: usize, slot_id: u8) {
        if let Some(slot) = self.entries.get_mut(dma_idx) {
            *slot = Some(SlotBinding {
                port_id: 0,
                slot_id,
            });
        }
    }

    /// Returns all `(dma_idx, slot_id)` pairs currently bound to `port_id`.
    pub fn slots_for_port(&self, port_id: u8) -> [Option<(usize, u8)>; MAX_HID_DEVICES] {
        let mut out = [None; MAX_HID_DEVICES];
        if port_id == 0 {
            return out;
        }
        let mut n = 0usize;
        for (idx, entry) in self.entries.iter().enumerate() {
            if let Some(binding) = entry
                && binding.port_id == port_id
            {
                out[n] = Some((idx, binding.slot_id));
                n += 1;
            }
        }
        out
    }

    pub fn release_index(&mut self, dma_idx: usize) {
        if let Some(slot) = self.entries.get_mut(dma_idx) {
            *slot = None;
        }
    }

    pub fn used_count(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn halted_transfer_error_classifier_matches_xhci_halt_codes() {
        assert!(!is_halted_transfer_error(CC_SUCCESS));
        assert!(!is_halted_transfer_error(CC_SHORT_PACKET));
        assert!(!is_halted_transfer_error(CC_STOPPED));
        assert!(!is_halted_transfer_error(CC_STOPPED_LENGTH_INVALID));
        assert!(!is_halted_transfer_error(CC_STOPPED_SHORT_PACKET));

        for halt_cc in [
            CC_DATA_BUFFER_ERROR,
            CC_BABBLE_DETECTED,
            CC_USB_TRANSACTION_ERROR,
            CC_TRB_ERROR,
            CC_STALL_ERROR,
            CC_SPLIT_TRANSACTION_ERROR,
        ] {
            assert!(is_halted_transfer_error(halt_cc), "cc={halt_cc}");
        }
    }

    #[test]
    fn repeated_hotplug_disconnect_reclaims_slots_without_exhausting_pool() {
        let mut pool = SlotPool::new();
        assert!(pool.has_free());
        assert_eq!(pool.used_count(), 0);

        // Fill all MAX_HID_DEVICES slots.
        for i in 0..MAX_HID_DEVICES {
            let idx = pool.alloc_index().expect("slot available");
            assert_eq!(idx, i);
            pool.occupy(idx, (i + 1) as u8, (i + 1) as u8);
        }
        assert!(!pool.has_free());
        assert_eq!(pool.alloc_index(), None);

        // Unplug and replug port 2 twenty times: slot index 1 is cleanly reclaimed each cycle.
        for cycle in 0u8..20 {
            let detached: alloc::vec::Vec<_> =
                pool.slots_for_port(2).into_iter().flatten().collect();
            assert_eq!(detached.len(), 1);
            let (dma_idx, _old_slot) = detached[0];
            assert_eq!(dma_idx, 1);
            pool.release_index(dma_idx);
            assert!(pool.has_free());

            let next_idx = pool.alloc_index().expect("reclaimed slot");
            assert_eq!(next_idx, 1);
            pool.occupy(next_idx, 2, 10 + cycle);
        }
        assert_eq!(pool.used_count(), MAX_HID_DEVICES);
    }

    #[test]
    fn leaked_slot_stays_reserved_and_is_not_matched_by_port_zero() {
        let mut pool = SlotPool::new();
        let idx = pool.alloc_index().unwrap();
        pool.mark_leaked(idx, 9);
        assert_eq!(pool.alloc_index(), Some(1));
        assert!(pool.slots_for_port(0).iter().all(Option::is_none));
    }
}
