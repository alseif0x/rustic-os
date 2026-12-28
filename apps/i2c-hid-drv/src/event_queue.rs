// SPDX-License-Identifier: Apache-2.0
//! Bounded evdev queue between hardware polling and the Input IPC client.

use alloc::{collections::VecDeque, vec::Vec};
use rustic_ui::{EV_REL, hid_report::HidEvdevEvent};

/// Drops pointer motion before anything else when the client falls behind: a lost delta is
/// invisible, while a lost release would leave a button or key stuck.
pub struct EventQueue {
    events: VecDeque<HidEvdevEvent>,
    capacity: usize,
}

impl EventQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            events: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    pub fn push(&mut self, event: HidEvdevEvent) {
        if self.events.len() >= self.capacity {
            let oldest_motion = self.events.iter().position(|e| e.ev_type == EV_REL);
            self.events.remove(oldest_motion.unwrap_or(0));
        }
        self.events.push_back(event);
    }

    /// Removes up to `limit` events in order.
    pub fn take(&mut self, limit: usize) -> Vec<HidEvdevEvent> {
        let count = limit.min(self.events.len());
        self.events.drain(..count).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_ui::{BTN_LEFT, EV_KEY, REL_X};

    #[test]
    fn overflow_drops_motion_and_keeps_button_transitions() {
        let mut queue = EventQueue::new(4);
        queue.push(HidEvdevEvent::new(EV_KEY, BTN_LEFT, 1));
        for step in 0..10 {
            queue.push(HidEvdevEvent::new(EV_REL, REL_X, step));
        }
        queue.push(HidEvdevEvent::new(EV_KEY, BTN_LEFT, 0));
        let events = queue.take(6);
        assert_eq!(events.len(), 4);
        assert_eq!(events[0], HidEvdevEvent::new(EV_KEY, BTN_LEFT, 1));
        assert_eq!(events[2], HidEvdevEvent::new(EV_REL, REL_X, 9));
        assert_eq!(events[3], HidEvdevEvent::new(EV_KEY, BTN_LEFT, 0));
        assert!(queue.take(6).is_empty());
    }
}
