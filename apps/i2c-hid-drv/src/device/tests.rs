// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::fake_bus::{FakeBus, FakeDevice, TOUCHPAD_DESC, touch_packet};
use rustic_ui::{BTN_LEFT, EV_KEY, EV_REL, REL_X};

const ADDR: u8 = 0x15;

fn start(bus: &FakeBus) -> Result<I2cHidDevice<FakeBus>, I2cError> {
    let ctrl = bus.controller();
    let desc = read_descriptor(&ctrl, ADDR, 0x0001)?.ok_or(I2cError::NotFound)?;
    let probed = ProbedDevice::start(&ctrl, ADDR, desc)?;
    Ok(I2cHidDevice::new(ctrl, probed))
}

fn poll(bus: &FakeBus, device: &mut I2cHidDevice<FakeBus>) -> Vec<HidEvdevEvent> {
    bus.advance(10_000);
    let mut out = Vec::new();
    device.poll_events(&mut out);
    out
}

#[test]
fn sleeping_and_resetting_device_is_retried_until_it_answers() {
    let mut pad = FakeDevice::new(ADDR, TOUCHPAD_DESC);
    pad.sleepy_nacks = 2;
    pad.reset_nack_us = 120_000;
    let bus = FakeBus::new(vec![pad]);
    let device = start(&bus).unwrap();
    assert_eq!(device.kind(), HidReportKind::Touchpad);
    assert!(device.native_mode());
    let devices = bus.devices.borrow();
    // SET_POWER, RESET, then SET_REPORT(Feature 3, Input Mode = 3).
    assert_eq!(devices[0].opcodes(), [0x08, 0x01, 0x03]);
    assert_eq!(
        devices[0].commands[2],
        [0x05, 0x00, 0x33, 0x03, 0x06, 0x00, 0x04, 0x00, 0x03, 0x03]
    );
}

#[test]
fn device_that_never_returns_from_reset_fails_within_bounds() {
    let mut pad = FakeDevice::new(ADDR, TOUCHPAD_DESC);
    pad.reset_nack_us = u64::MAX / 2;
    let bus = FakeBus::new(vec![pad]);
    let before = bus.now_us();
    assert!(start(&bus).err().unwrap().is_address_nack());
    assert!(bus.now_us() - before < 600_000);
}

#[test]
fn refused_native_mode_falls_back_to_mouse_reports() {
    let mut pad = FakeDevice::new(ADDR, TOUCHPAD_DESC);
    pad.refuse_set_report = true;
    let bus = FakeBus::new(vec![pad]);
    let mut device = start(&bus).unwrap();
    assert!(!device.native_mode());
    bus.devices.borrow_mut()[0]
        .input
        .push_back(vec![6, 0, 1, 0b01, 12, 0]);
    let out = poll(&bus, &mut device);
    assert_eq!(out[0], HidEvdevEvent::new(EV_REL, REL_X, 12));
    assert_eq!(out[1], HidEvdevEvent::new(EV_KEY, BTN_LEFT, 1));
}

#[test]
fn buffered_reports_are_drained_in_bounded_batches() {
    let bus = FakeBus::new(vec![FakeDevice::new(ADDR, TOUCHPAD_DESC)]);
    let mut device = start(&bus).unwrap();
    for step in 0..6 {
        let packet = touch_packet(1000 + step * 100, 1000, true, false);
        bus.devices.borrow_mut()[0].input.push_back(packet);
    }
    let out = poll(&bus, &mut device);
    let moves = out
        .iter()
        .filter(|e| e.code == REL_X && e.ev_type == EV_REL);
    assert_eq!(moves.count(), 3);
    assert_eq!(bus.devices.borrow()[0].input.len(), 2);
    assert!(device.is_engaged());

    // A second poll within the interval must not touch the bus.
    let transfers = bus.transfers();
    device.poll_events(&mut Vec::new());
    assert_eq!(bus.transfers(), transfers);
}

#[test]
fn hung_bus_releases_the_button_and_backs_off() {
    let bus = FakeBus::new(vec![FakeDevice::new(ADDR, TOUCHPAD_DESC)]);
    let mut device = start(&bus).unwrap();
    let press = touch_packet(1000, 1000, true, true);
    bus.devices.borrow_mut()[0].input.push_back(press);
    assert!(poll(&bus, &mut device).contains(&HidEvdevEvent::new(EV_KEY, BTN_LEFT, 1)));

    *bus.hung.borrow_mut() = true;
    assert!(poll(&bus, &mut device).contains(&HidEvdevEvent::new(EV_KEY, BTN_LEFT, 0)));
    let transfers = bus.transfers();
    for _ in 0..100 {
        assert!(poll(&bus, &mut device).is_empty());
    }
    assert!(
        bus.transfers() - transfers <= 20,
        "a dead bus is not hammered"
    );

    *bus.hung.borrow_mut() = false;
    bus.advance(1_000_000);
    for x in [1000, 1200] {
        let packet = touch_packet(x, 1000, true, false);
        bus.devices.borrow_mut()[0].input.push_back(packet);
    }
    let out = poll(&bus, &mut device);
    assert!(out.iter().any(|e| e.ev_type == EV_REL && e.code == REL_X));
}

#[test]
fn garbage_lengths_and_short_devices_produce_no_events() {
    let bus = FakeBus::new(vec![FakeDevice::new(ADDR, TOUCHPAD_DESC)]);
    let mut device = start(&bus).unwrap();
    for packet in [vec![0xFF; 10], vec![0, 0], vec![2, 0, 9]] {
        bus.devices.borrow_mut()[0].input.push_back(packet);
        assert!(poll(&bus, &mut device).is_empty());
    }
}

#[test]
fn descriptor_over_512_bytes_and_packet_over_64_bytes_are_read_whole() {
    // A vendor collection in front pushes the touchpad past byte 900, as on real pads.
    let mut desc = vec![0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01];
    for _ in 0..70 {
        desc.extend_from_slice(&[
            0x09, 0x02, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x10, 0xB1, 0x02,
        ]);
    }
    desc.push(0xC0);
    desc.extend_from_slice(TOUCHPAD_DESC);
    let mut pad = FakeDevice::new(ADDR, &desc);
    pad.max_input = 200;
    let bus = FakeBus::new(vec![pad]);
    let mut device = start(&bus).unwrap();
    for x in [1000, 1200] {
        let mut packet = touch_packet(x, 1000, true, false);
        packet.resize(200, 0);
        packet[0] = 200;
        bus.devices.borrow_mut()[0].input.push_back(packet);
    }
    assert!(device.descriptor().report_desc_length > 900);
    let out = poll(&bus, &mut device);
    assert!(out.iter().any(|e| e.ev_type == EV_REL && e.code == REL_X));
}

#[test]
fn consecutive_nacks_recover_sleeping_touchpad_with_exponential_cooldown() {
    let bus = FakeBus::new(vec![FakeDevice::new(ADDR, TOUCHPAD_DESC)]);
    let mut device = start(&bus).unwrap();
    assert!(device.native_mode());
    let init_resets = bus.resets();
    let init_cmds = bus.devices.borrow()[0].commands.len();

    // Touchpad enters idle sleep (ASUS ASUE140D behavior): pure reads NACK until SET_POWER(ON).
    bus.devices.borrow_mut()[0].asleep_until_power_on = true;

    // First 4 consecutive NACKs do not trigger a reset yet.
    for expected in 1..RECOVERY_ERROR_THRESHOLD {
        assert!(poll(&bus, &mut device).is_empty());
        assert_eq!(device.consecutive_errors, expected);
        assert_eq!(bus.resets(), init_resets);
    }

    // 5th consecutive NACK triggers full recovery: DW I2C reset + SET_POWER(ON) + RESET + native mode.
    assert!(poll(&bus, &mut device).is_empty());
    assert_eq!(bus.resets(), init_resets + 1);
    assert_eq!(device.consecutive_errors, 0);
    assert_eq!(device.recovery_attempts, 1);
    assert!(device.native_mode());
    assert!(!bus.devices.borrow()[0].asleep_until_power_on);
    let new_opcodes: Vec<u8> = bus.devices.borrow()[0].commands[init_cmds..]
        .iter()
        .map(|c| c[3])
        .collect();
    assert_eq!(new_opcodes, [0x08, 0x01, 0x03]);

    // While inside the 500 ms cooldown, another burst of NACKs does NOT storm recovery.
    bus.devices.borrow_mut()[0].asleep_until_power_on = true;
    for _ in 0..10 {
        assert!(poll(&bus, &mut device).is_empty());
    }
    assert_eq!(bus.resets(), init_resets + 1);

    // Once cooldown expires, recovery runs again and doubles the cooldown.
    bus.advance(RECOVERY_BASE_COOLDOWN_US);
    assert!(poll(&bus, &mut device).is_empty());
    assert_eq!(bus.resets(), init_resets + 2);
    assert_eq!(device.recovery_attempts, 2);

    // First valid report resets error and recovery backoff counters cleanly.
    for x in [1000, 1180] {
        bus.devices.borrow_mut()[0]
            .input
            .push_back(touch_packet(x, 1000, true, false));
    }
    let out = poll(&bus, &mut device);
    assert!(out.iter().any(|e| e.ev_type == EV_REL && e.code == REL_X));
    assert_eq!(device.consecutive_errors, 0);
    assert_eq!(device.recovery_attempts, 0);
}
