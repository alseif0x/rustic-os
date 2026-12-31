// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` ACPI 6.5 Embedded Controller (`EC`, §12.2) byte protocol,
//! AML `OperationRegion(EmbeddedControl)` / `Field` battery/AC/backlight map scanner,
//! and `_BIF`/`_BST` battery charge evaluator (`#![forbid(unsafe_code)]`).

/// Standard ACPI Embedded Controller status/command bits (ACPI 6.5 §12.2.1).
pub const EC_SC_OBF: u8 = 1 << 0; // Output Buffer Full (data ready to read)
pub const EC_SC_IBF: u8 = 1 << 1; // Input Buffer Full (controller busy)

/// Standard ACPI Embedded Controller commands (ACPI 6.5 §12.3).
pub const EC_CMD_READ: u8 = 0x80;
pub const EC_CMD_WRITE: u8 = 0x81;

/// ACPI `_BST` battery state bit flags (ACPI 6.5 §10.2.2.6).
pub const BST_STATE_DISCHARGING: u32 = 1 << 0;
pub const BST_STATE_CHARGING: u32 = 1 << 1;
pub const BST_STATE_CRITICAL: u32 = 1 << 2;

const EC_POLL_BUDGET: usize = 32_768;

/// Abstract 8-bit x86 I/O port accessor for deterministic host tests & Ring-0 EC access.
pub trait EcPortIo {
    fn in8(&mut self, port: u16) -> u8;
    fn out8(&mut self, port: u16, val: u8);
}

fn wait_ibf_clear(io: &mut impl EcPortIo, cmd_port: u16) -> bool {
    for _ in 0..EC_POLL_BUDGET {
        let st = io.in8(cmd_port);
        if st == 0xFF {
            return false;
        }
        if (st & EC_SC_IBF) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn wait_obf_set(io: &mut impl EcPortIo, cmd_port: u16) -> bool {
    for _ in 0..EC_POLL_BUDGET {
        let st = io.in8(cmd_port);
        if st == 0xFF {
            return false;
        }
        if (st & EC_SC_OBF) != 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Reads one byte from ACPI Embedded Controller RAM at `ec_offset` (`0x00..=0xFF`).
pub fn ec_read_byte(
    io: &mut impl EcPortIo,
    cmd_port: u16,
    data_port: u16,
    ec_offset: u8,
) -> Option<u8> {
    if cmd_port == 0 || data_port == 0 {
        return None;
    }
    // Drain any stale pending byte from OBF.
    for _ in 0..16 {
        let st = io.in8(cmd_port);
        if st == 0xFF {
            return None;
        }
        if (st & EC_SC_OBF) != 0 {
            let _ = io.in8(data_port);
        } else {
            break;
        }
    }
    if !wait_ibf_clear(io, cmd_port) {
        return None;
    }
    io.out8(cmd_port, EC_CMD_READ);
    if !wait_ibf_clear(io, cmd_port) {
        return None;
    }
    io.out8(data_port, ec_offset);
    if !wait_obf_set(io, cmd_port) {
        return None;
    }
    Some(io.in8(data_port))
}

/// Reads a little-endian 16-bit word from two adjacent ACPI EC RAM bytes.
pub fn ec_read_u16(
    io: &mut impl EcPortIo,
    cmd_port: u16,
    data_port: u16,
    ec_offset: u8,
) -> Option<u16> {
    let lo = ec_read_byte(io, cmd_port, data_port, ec_offset)?;
    let hi = ec_read_byte(io, cmd_port, data_port, ec_offset.checked_add(1)?)?;
    Some(u16::from_le_bytes([lo, hi]))
}

/// Writes one byte into ACPI Embedded Controller RAM at `ec_offset`.
pub fn ec_write_byte(
    io: &mut impl EcPortIo,
    cmd_port: u16,
    data_port: u16,
    ec_offset: u8,
    value: u8,
) -> bool {
    if cmd_port == 0 || data_port == 0 || !wait_ibf_clear(io, cmd_port) {
        return false;
    }
    io.out8(cmd_port, EC_CMD_WRITE);
    if !wait_ibf_clear(io, cmd_port) {
        return false;
    }
    io.out8(data_port, ec_offset);
    if !wait_ibf_clear(io, cmd_port) {
        return false;
    }
    io.out8(data_port, value);
    wait_ibf_clear(io, cmd_port)
}

/// Discovered EC RAM field byte offsets extracted from DSDT/SSDT `Field` declarations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EcBatteryMap {
    /// Byte offset of 16-bit Remaining Capacity (`B1RC` / `B0RC` / `BRMC`).
    pub rem_cap_off: Option<u8>,
    /// Byte offset of 16-bit Last Full Charge Capacity (`B1FC` / `B0FC` / `BFCC`).
    pub full_cap_off: Option<u8>,
    /// Byte offset of 8-bit Battery State (`B1ST` / `B0ST` / `BSTS`: bit0=discharging, bit1=charging).
    pub state_off: Option<u8>,
    /// Byte offset + bit mask of AC online flag (`ACST` / `ACAD` / `ADP1`).
    pub ac_off: Option<u8>,
    /// Byte offset of backlight brightness level (`BRTN` / `BCTL`, 0..=100 or 0..=255).
    pub backlight_off: Option<u8>,
    /// True when DSDT/SSDT exposes standard ACPI Video Backlight methods (`_BCL` / `_BCM`).
    pub has_acpi_backlight: bool,
}

impl EcBatteryMap {
    pub fn merge(&mut self, other: Self) {
        if self.rem_cap_off.is_none() {
            self.rem_cap_off = other.rem_cap_off;
        }
        if self.full_cap_off.is_none() {
            self.full_cap_off = other.full_cap_off;
        }
        if self.state_off.is_none() {
            self.state_off = other.state_off;
        }
        if self.ac_off.is_none() {
            self.ac_off = other.ac_off;
        }
        if self.backlight_off.is_none() {
            self.backlight_off = other.backlight_off;
        }
        self.has_acpi_backlight |= other.has_acpi_backlight;
    }

    pub const fn has_battery_fields(self) -> bool {
        self.rem_cap_off.is_some() && self.full_cap_off.is_some()
    }
}

/// Live evaluated battery / AC / backlight telemetry snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcLiveSnapshot {
    pub ac_online: bool,
    pub charging: bool,
    pub discharging: bool,
    pub battery_pct: u8,
    pub backlight_pct: u8,
    pub from_ec: bool,
}

/// Computes battery percentage and charge direction from standard ACPI `_BIF` + `_BST` values.
pub const fn evaluate_bif_bst(
    last_full_cap: u32,
    bst_state: u32,
    bst_remaining_cap: u32,
) -> (u8, bool, bool) {
    let discharging = (bst_state & BST_STATE_DISCHARGING) != 0;
    let charging = (bst_state & BST_STATE_CHARGING) != 0;
    let pct = if last_full_cap == 0 || last_full_cap == u32::MAX || bst_remaining_cap == u32::MAX {
        100
    } else {
        let num = (bst_remaining_cap as u64).saturating_mul(100);
        let raw = num / (last_full_cap as u64);
        if raw > 100 { 100 } else { raw as u8 }
    };
    (pct, charging, discharging)
}

/// Backoff durations (in 100 Hz ticks) applied after consecutive ACPI EC poll timeouts.
pub const EC_BACKOFF_TICKS_STEP1: u64 = 200; // 2 s
pub const EC_BACKOFF_TICKS_STEP2: u64 = 500; // 5 s
pub const EC_BACKOFF_TICKS_MAX: u64 = 1_500; // 15 s
/// Number of consecutive EC timeouts before dropping any stale cached snapshot.
pub const EC_CACHE_DROP_TIMEOUTS: u32 = 3;

/// Computes the cooldown period (in 100 Hz ticks) after `consecutive_timeouts` EC failures.
pub const fn ec_backoff_ticks(consecutive_timeouts: u32) -> u64 {
    match consecutive_timeouts {
        0 => 0,
        1 => EC_BACKOFF_TICKS_STEP1,
        2 => EC_BACKOFF_TICKS_STEP2,
        _ => EC_BACKOFF_TICKS_MAX,
    }
}

/// Pure backoff & last-good-snapshot tracker for ACPI EC port polling.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EcBackoffState {
    consecutive_timeouts: u32,
    backoff_until_tick: u64,
    cached: Option<EcLiveSnapshot>,
}

impl EcBackoffState {
    pub const fn new() -> Self {
        Self {
            consecutive_timeouts: 0,
            backoff_until_tick: 0,
            cached: None,
        }
    }

    pub const fn consecutive_timeouts(&self) -> u32 {
        self.consecutive_timeouts
    }

    pub const fn backoff_until_tick(&self) -> u64 {
        self.backoff_until_tick
    }

    pub const fn should_skip_poll(&self, now_tick: u64) -> bool {
        now_tick < self.backoff_until_tick
    }

    pub const fn cached(&self) -> Option<EcLiveSnapshot> {
        self.cached
    }

    pub fn record_success(&mut self, snapshot: EcLiveSnapshot) {
        self.consecutive_timeouts = 0;
        self.backoff_until_tick = 0;
        self.cached = Some(snapshot);
    }

    pub fn record_timeout(&mut self, now_tick: u64) -> Option<EcLiveSnapshot> {
        self.consecutive_timeouts = self.consecutive_timeouts.saturating_add(1);
        self.backoff_until_tick =
            now_tick.saturating_add(ec_backoff_ticks(self.consecutive_timeouts));
        if self.consecutive_timeouts >= EC_CACHE_DROP_TIMEOUTS {
            self.cached = None;
        }
        self.cached
    }

    /// Polls the EC unless currently inside a timeout cooldown window, updating backoff
    /// and cached state cleanly.
    pub fn poll(
        &mut self,
        io: &mut impl EcPortIo,
        cmd_port: u16,
        data_port: u16,
        map: EcBatteryMap,
        default_ac: bool,
        now_tick: u64,
    ) -> Option<EcLiveSnapshot> {
        if self.should_skip_poll(now_tick) {
            return self.cached;
        }
        let (snap, timed_out) =
            read_ec_live_snapshot_checked(io, cmd_port, data_port, map, default_ac);
        if let Some(live) = snap
            && !timed_out
        {
            self.record_success(live);
            Some(live)
        } else if timed_out {
            self.record_timeout(now_tick)
        } else {
            None
        }
    }
}

/// Evaluates live battery, AC adapter, and backlight state from an ACPI Embedded Controller,
/// bailing out immediately on the first EC read timeout so an unresponsive EC never stalls
/// for multiple full poll budgets. Returns `(snapshot, timed_out)`.
pub fn read_ec_live_snapshot_checked(
    io: &mut impl EcPortIo,
    cmd_port: u16,
    data_port: u16,
    map: EcBatteryMap,
    default_ac: bool,
) -> (Option<EcLiveSnapshot>, bool) {
    if cmd_port == 0 || data_port == 0 {
        return (None, false);
    }
    let mut from_ec = false;
    let mut ac_online = default_ac;
    if let Some(off) = map.ac_off {
        let Some(v) = ec_read_byte(io, cmd_port, data_port, off) else {
            return (None, true);
        };
        ac_online = (v & 1) != 0;
        from_ec = true;
    }

    let mut battery_pct = 100u8;
    let mut charging = false;
    let mut discharging = false;
    if let (Some(rem_off), Some(full_off)) = (map.rem_cap_off, map.full_cap_off) {
        let Some(rem) = ec_read_u16(io, cmd_port, data_port, rem_off) else {
            return (None, true);
        };
        let Some(full) = ec_read_u16(io, cmd_port, data_port, full_off) else {
            return (None, true);
        };
        let st = if let Some(off) = map.state_off {
            let Some(raw_st) = ec_read_byte(io, cmd_port, data_port, off) else {
                return (None, true);
            };
            u32::from(raw_st)
        } else {
            0u32
        };
        let (pct, chg, dis) = evaluate_bif_bst(u32::from(full), st, u32::from(rem));
        battery_pct = pct;
        charging = chg;
        discharging = dis;
        from_ec = true;
    }

    let mut backlight_pct = 100u8;
    if let Some(off) = map.backlight_off {
        let Some(raw) = ec_read_byte(io, cmd_port, data_port, off) else {
            return (None, true);
        };
        backlight_pct = if raw <= 100 {
            raw
        } else {
            ((u16::from(raw) * 100) / 255) as u8
        };
        from_ec = true;
    }

    if !from_ec {
        return (None, false);
    }
    (
        Some(EcLiveSnapshot {
            ac_online,
            charging,
            discharging,
            battery_pct,
            backlight_pct,
            from_ec: true,
        }),
        false,
    )
}

/// Evaluates live battery, AC adapter, and backlight state from an ACPI Embedded Controller.
pub fn read_ec_live_snapshot(
    io: &mut impl EcPortIo,
    cmd_port: u16,
    data_port: u16,
    map: EcBatteryMap,
    default_ac: bool,
) -> Option<EcLiveSnapshot> {
    read_ec_live_snapshot_checked(io, cmd_port, data_port, map, default_ac).0
}

fn decode_pkg_len(bytes: &[u8]) -> Option<(usize, usize)> {
    let lead = *bytes.first()?;
    let extra = usize::from((lead >> 6) & 0x03);
    let hdr = 1 + extra;
    if bytes.len() < hdr {
        return None;
    }
    let total = if extra == 0 {
        usize::from(lead & 0x3F)
    } else {
        let mut len = usize::from(lead & 0x0F);
        for idx in 0..extra {
            len |= usize::from(bytes[1 + idx]) << (4 + idx * 8);
        }
        len
    };
    if total < hdr || total > bytes.len() {
        return None;
    }
    Some((hdr, total))
}

fn is_valid_nameseg(seg: &[u8]) -> bool {
    seg.len() == 4
        && (seg[0].is_ascii_uppercase() || seg[0] == b'_')
        && seg[1..]
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Scans an ACPI DSDT/SSDT AML stream for `_BCL`/`_BCM` backlight methods and
/// `Field(...)` declarations mapping standard EC battery/AC/backlight registers.
pub fn scan_aml_ec_battery_map(aml: &[u8]) -> EcBatteryMap {
    let mut map = EcBatteryMap::default();
    let mut i = 0usize;
    while i + 4 <= aml.len() {
        // Detect ACPI Video Backlight methods `Method(_BCL, ...)` or `Method(_BCM, ...)`.
        if aml[i] == 0x14
            && let Some((hdr, total)) = decode_pkg_len(&aml[i + 1..])
            && total >= hdr + 4
        {
            let name = &aml[i + 1 + hdr..i + 1 + hdr + 4];
            if name == b"_BCL" || name == b"_BCM" {
                map.has_acpi_backlight = true;
            }
        }
        // Detect AML FieldOp (`0x5B 0x81`) and walk its FieldElement list to extract byte offsets.
        if aml[i] == 0x5B && i + 2 < aml.len() && aml[i + 1] == 0x81 {
            if let Some((hdr, total)) = decode_pkg_len(&aml[i + 2..]) {
                let body = &aml[i + 2 + hdr..i + 2 + total];
                // Field body starts with RegionName (4-byte NameSeg, optional prefix) + FieldFlags (1B).
                if body.len() >= 6 && is_valid_nameseg(&body[0..4]) {
                    parse_field_elements(&body[5..], &mut map);
                }
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    map
}

fn parse_field_elements(mut rest: &[u8], map: &mut EcBatteryMap) {
    let mut bit_off = 0usize;
    while !rest.is_empty() {
        match rest[0] {
            // ReservedField: 0x00 + PkgLength (bit count)
            0x00 => {
                let Some((hdr, bits)) = decode_bit_len(&rest[1..]) else {
                    break;
                };
                bit_off = bit_off.saturating_add(bits);
                rest = &rest[1 + hdr..];
            }
            // AccessField: 0x01 + AccessType + AccessAttrib
            0x01 => {
                if rest.len() < 3 {
                    break;
                }
                rest = &rest[3..];
            }
            // ExtendedAccessField: 0x03 + AccessType + AccessAttrib + AccessLength
            0x03 => {
                if rest.len() < 4 {
                    break;
                }
                rest = &rest[4..];
            }
            // NamedField: NameSeg (4 bytes) + PkgLength (bit count)
            _ if rest.len() >= 5 && is_valid_nameseg(&rest[0..4]) => {
                let name = &rest[0..4];
                let Some((hdr, bits)) = decode_bit_len(&rest[4..]) else {
                    break;
                };
                if bit_off.is_multiple_of(8) && (bit_off / 8) <= 254 {
                    let byte_off = (bit_off / 8) as u8;
                    match name {
                        b"B1RC" | b"B0RC" | b"BRMC" if bits == 16 => {
                            map.rem_cap_off.get_or_insert(byte_off);
                        }
                        b"B1FC" | b"B0FC" | b"BFCC" if bits == 16 => {
                            map.full_cap_off.get_or_insert(byte_off);
                        }
                        b"B1ST" | b"B0ST" | b"BSTS" if bits == 8 => {
                            map.state_off.get_or_insert(byte_off);
                        }
                        b"ACST" | b"ACAD" | b"ADP1" if bits == 8 => {
                            map.ac_off.get_or_insert(byte_off);
                        }
                        b"BRTN" | b"BCTL" if bits == 8 => {
                            map.backlight_off.get_or_insert(byte_off);
                        }
                        _ => {}
                    }
                }
                bit_off = bit_off.saturating_add(bits);
                rest = &rest[4 + hdr..];
            }
            _ => break,
        }
    }
}

fn decode_bit_len(bytes: &[u8]) -> Option<(usize, usize)> {
    let lead = *bytes.first()?;
    let extra = usize::from((lead >> 6) & 0x03);
    let hdr = 1 + extra;
    if bytes.len() < hdr {
        return None;
    }
    let val = if extra == 0 {
        usize::from(lead & 0x3F)
    } else {
        let mut len = usize::from(lead & 0x0F);
        for idx in 0..extra {
            len |= usize::from(bytes[1 + idx]) << (4 + idx * 8);
        }
        len
    };
    Some((hdr, val))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    struct MockEc {
        ram: [u8; 256],
        pending_cmd: Option<u8>,
        pending_addr: Option<u8>,
        out_byte: Option<u8>,
    }

    impl MockEc {
        fn new() -> Self {
            Self {
                ram: [0; 256],
                pending_cmd: None,
                pending_addr: None,
                out_byte: None,
            }
        }
    }

    impl EcPortIo for MockEc {
        fn in8(&mut self, port: u16) -> u8 {
            match port {
                0x66 => u8::from(self.out_byte.is_some()),
                0x62 => self.out_byte.take().unwrap_or(0),
                _ => 0xFF,
            }
        }

        fn out8(&mut self, port: u16, val: u8) {
            match port {
                0x66 => {
                    self.pending_cmd = Some(val);
                    self.pending_addr = None;
                }
                0x62 => match self.pending_cmd {
                    Some(EC_CMD_READ) => {
                        self.out_byte = Some(self.ram[usize::from(val)]);
                        self.pending_cmd = None;
                    }
                    Some(EC_CMD_WRITE) => {
                        if let Some(addr) = self.pending_addr.take() {
                            self.ram[usize::from(addr)] = val;
                            self.pending_cmd = None;
                        } else {
                            self.pending_addr = Some(val);
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }

    #[test]
    fn scans_ec_field_aml_and_reads_live_battery_ac_and_backlight() {
        // Build AML: Method(_BCL) + Field(ECOR, ByteAcc) { Offset(0x10), ACST(8), B1ST(8), B1RC(16), B1FC(16), BRTN(8) }
        let mut field_body = Vec::new();
        field_body.extend_from_slice(b"ECOR");
        field_body.push(0x01); // ByteAcc
        // Offset(0x10) = 128 bits -> PkgLength 2-byte encoding: lead = 0x40 | (128 & 0xF) = 0x40, byte1 = 128 >> 4 = 8
        field_body.extend_from_slice(&[0x00, 0x40, 0x08]);
        field_body.extend_from_slice(b"ACST\x08"); // byte 0x10
        field_body.extend_from_slice(b"B1ST\x08"); // byte 0x11
        field_body.extend_from_slice(b"B1RC\x10"); // bytes 0x12..0x13 (16 bits)
        field_body.extend_from_slice(b"B1FC\x10"); // bytes 0x14..0x15 (16 bits)
        field_body.extend_from_slice(b"BRTN\x08"); // byte 0x16

        let mut aml = Vec::new();
        aml.extend_from_slice(&[0x14, 0x06, b'_', b'B', b'C', b'L', 0x00]);
        aml.extend_from_slice(&[0x5B, 0x81, (field_body.len() + 1) as u8]);
        aml.extend_from_slice(&field_body);

        let map = scan_aml_ec_battery_map(&aml);
        assert!(map.has_acpi_backlight);
        assert_eq!(map.ac_off, Some(0x10));
        assert_eq!(map.state_off, Some(0x11));
        assert_eq!(map.rem_cap_off, Some(0x12));
        assert_eq!(map.full_cap_off, Some(0x14));
        assert_eq!(map.backlight_off, Some(0x16));

        let mut ec = MockEc::new();
        ec.ram[0x10] = 0; // On battery (AC offline)
        ec.ram[0x11] = BST_STATE_DISCHARGING as u8;
        ec.ram[0x12..0x14].copy_from_slice(&3500u16.to_le_bytes()); // 3500 mWh remaining
        ec.ram[0x14..0x16].copy_from_slice(&5000u16.to_le_bytes()); // 5000 mWh full -> 70%
        ec.ram[0x16] = 80; // 80% backlight

        let snap = read_ec_live_snapshot(&mut ec, 0x66, 0x62, map, true).unwrap();
        assert!(!snap.ac_online);
        assert!(snap.discharging);
        assert!(!snap.charging);
        assert_eq!(snap.battery_pct, 70);
        assert_eq!(snap.backlight_pct, 80);
        assert!(snap.from_ec);

        // Write updated brightness through EC write helper and verify readback.
        assert!(ec_write_byte(&mut ec, 0x66, 0x62, 0x16, 45));
        assert_eq!(ec_read_byte(&mut ec, 0x66, 0x62, 0x16), Some(45));
    }

    struct CountingBusyEc {
        busy: bool,
        in8_calls: usize,
        inner: MockEc,
    }

    impl EcPortIo for CountingBusyEc {
        fn in8(&mut self, port: u16) -> u8 {
            self.in8_calls += 1;
            if self.busy && port == 0x66 {
                EC_SC_IBF
            } else {
                self.inner.in8(port)
            }
        }

        fn out8(&mut self, port: u16, val: u8) {
            if !self.busy {
                self.inner.out8(port, val);
            }
        }
    }

    #[test]
    fn ec_timeout_bails_out_early_and_backoff_skips_redundant_port_polls() {
        let map = EcBatteryMap {
            ac_off: Some(0x10),
            state_off: Some(0x11),
            rem_cap_off: Some(0x12),
            full_cap_off: Some(0x14),
            backlight_off: Some(0x16),
            has_acpi_backlight: true,
        };
        let mut inner = MockEc::new();
        inner.ram[0x10] = 1;
        inner.ram[0x11] = BST_STATE_CHARGING as u8;
        inner.ram[0x12..0x14].copy_from_slice(&4000u16.to_le_bytes());
        inner.ram[0x14..0x16].copy_from_slice(&5000u16.to_le_bytes());
        inner.ram[0x16] = 60;

        let mut ec = CountingBusyEc {
            busy: false,
            in8_calls: 0,
            inner,
        };
        let mut backoff = EcBackoffState::new();

        // Initial healthy poll succeeds and populates cache.
        let good = backoff.poll(&mut ec, 0x66, 0x62, map, false, 100).unwrap();
        assert_eq!(good.battery_pct, 80);
        assert!(good.ac_online);
        assert_eq!(backoff.consecutive_timeouts(), 0);

        // Simulate busy EC: poll must bail out after 1 EC_POLL_BUDGET (not 7x!).
        ec.busy = true;
        ec.in8_calls = 0;
        let cached1 = backoff.poll(&mut ec, 0x66, 0x62, map, false, 200);
        assert_eq!(cached1, Some(good));
        assert!(
            ec.in8_calls <= EC_POLL_BUDGET + 32,
            "expected early bailout after single timeout, saw {} port reads",
            ec.in8_calls
        );
        assert_eq!(backoff.consecutive_timeouts(), 1);
        assert_eq!(backoff.backoff_until_tick(), 200 + EC_BACKOFF_TICKS_STEP1);

        // Polls during cooldown window must execute ZERO port I/O reads.
        ec.in8_calls = 0;
        assert_eq!(
            backoff.poll(&mut ec, 0x66, 0x62, map, false, 250),
            Some(good)
        );
        assert_eq!(
            backoff.poll(&mut ec, 0x66, 0x62, map, false, 399),
            Some(good)
        );
        assert_eq!(ec.in8_calls, 0);

        // Timeout #2 at tick 400 escalates cooldown to STEP2 while retaining cache briefly.
        assert_eq!(
            backoff.poll(&mut ec, 0x66, 0x62, map, false, 400),
            Some(good)
        );
        assert_eq!(backoff.consecutive_timeouts(), 2);
        assert_eq!(backoff.backoff_until_tick(), 400 + EC_BACKOFF_TICKS_STEP2);

        // Timeout #3 at tick 900 drops stale cache and backs off to MAX.
        assert_eq!(backoff.poll(&mut ec, 0x66, 0x62, map, false, 900), None);
        assert_eq!(backoff.consecutive_timeouts(), 3);
        assert_eq!(backoff.backoff_until_tick(), 900 + EC_BACKOFF_TICKS_MAX);
        assert_eq!(backoff.cached(), None);

        // Once EC recovers after cooldown, poll succeeds and clears backoff completely.
        ec.busy = false;
        ec.inner.ram[0x12..0x14].copy_from_slice(&4500u16.to_le_bytes());
        let recovered = backoff
            .poll(&mut ec, 0x66, 0x62, map, false, 900 + EC_BACKOFF_TICKS_MAX)
            .unwrap();
        assert_eq!(recovered.battery_pct, 90);
        assert_eq!(backoff.consecutive_timeouts(), 0);
        assert_eq!(backoff.backoff_until_tick(), 0);
    }
}
