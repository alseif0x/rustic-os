// SPDX-License-Identifier: Apache-2.0
//! Pure policy for choosing a controller and retrying misbehaving root ports.

/// Root ports tracked by the driver's per-port state.
pub const TRACKED_PORTS: usize = 32;
/// Failed probes tolerated before a port is left alone until its device is unplugged.
const MAX_PORT_FAILURES: u8 = 3;

/// How useful a controller without supported devices is for later hotplug.
///
/// Ordered by connected ports, then by port count: the PCH controller that owns the USB-A
/// ports has many more root ports than a Thunderbolt one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ControllerRank {
    pub connected_ports: u8,
    pub total_ports: u8,
}

/// Consecutive probe failures of each root port.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortFailures([u8; TRACKED_PORTS]);

impl PortFailures {
    fn slot(&mut self, port_id: u8) -> Option<&mut u8> {
        self.0.get_mut(usize::from(port_id).checked_sub(1)?)
    }

    /// Records a failed probe; `unsupported` devices are not worth another attempt.
    pub fn record(&mut self, port_id: u8, unsupported: bool) {
        if let Some(count) = self.slot(port_id) {
            *count = if unsupported {
                MAX_PORT_FAILURES
            } else {
                count.saturating_add(1)
            };
        }
    }

    /// Forgets failures once the device is unplugged.
    pub fn clear(&mut self, port_id: u8) {
        if let Some(count) = self.slot(port_id) {
            *count = 0;
        }
    }

    pub fn may_probe(&mut self, port_id: u8) -> bool {
        self.slot(port_id)
            .is_some_and(|count| *count < MAX_PORT_FAILURES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hotplug_controller_prefers_connections_then_port_count() {
        let rank = |connected_ports, total_ports| ControllerRank {
            connected_ports,
            total_ports,
        };
        let thunderbolt = rank(0, 5);
        let pch = rank(0, 16);
        assert!(pch > thunderbolt);
        assert!(rank(1, 5) > pch);
    }

    #[test]
    fn unsupported_and_repeatedly_failing_ports_wait_for_unplug() {
        let mut failures = PortFailures::default();
        failures.record(4, true);
        assert!(!failures.may_probe(4));
        failures.clear(4);
        assert!(failures.may_probe(4));

        for _ in 0..MAX_PORT_FAILURES {
            assert!(failures.may_probe(1));
            failures.record(1, false);
        }
        assert!(!failures.may_probe(1));
        assert!(failures.may_probe(2));
        // Out-of-range ports are never tracked or probed from hotplug.
        failures.record(0, false);
        assert!(!failures.may_probe(0) && !failures.may_probe(33));
    }
}
