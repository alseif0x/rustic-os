// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::fake_bus::{FakeBus, FakeDevice, TOUCHPAD_DESC, touchscreen_desc};
use alloc::{rc::Rc, vec};
use core::cell::RefCell;
use rustic_ui::hid_report::HidReportKind;

fn machine(devices: Vec<Vec<FakeDevice>>) -> Vec<FakeBus> {
    let clock: Rc<RefCell<u64>> = Rc::default();
    devices
        .into_iter()
        .map(|d| FakeBus::with_clock(d, clock.clone()))
        .collect()
}

fn search(buses: &[FakeBus]) -> Result<(usize, I2cHidDevice<FakeBus>), DiscoveryError> {
    discover(buses.iter().map(FakeBus::controller).collect())
}

#[test]
fn touchpad_on_a_later_bus_wins_over_a_touchscreen() {
    // Both at addresses that are searched before the pad's own, on an earlier bus.
    let screen = |addr| FakeDevice::new(addr, &touchscreen_desc());
    let buses = machine(vec![
        vec![screen(0x15), screen(0x10)],
        vec![],
        vec![FakeDevice::new(0x2C, TOUCHPAD_DESC)],
    ]);
    let (index, device) = search(&buses).unwrap();
    assert_eq!(index, 2);
    assert!(device.native_mode());
    // The touchscreen is put back to sleep: SET_POWER ends its command sequence.
    let screens = buses[0].devices.borrow();
    assert_eq!(screens[0].commands.last().unwrap()[2..], [0x01, 0x08]);
    assert!(screens[1].commands.is_empty(), "never disturbed");
}

#[test]
fn other_hid_device_is_used_when_there_is_no_touchpad() {
    let screen = FakeDevice::new(0x10, &touchscreen_desc());
    let buses = machine(vec![vec![], vec![screen]]);
    let (index, device) = search(&buses).unwrap();
    assert_eq!((index, device.kind()), (1, HidReportKind::Mouse));
}

#[test]
fn descriptor_register_other_than_the_common_one_is_found() {
    let mut pad = FakeDevice::new(0x2C, TOUCHPAD_DESC);
    pad.desc_register = 0x0020;
    assert!(search(&machine(vec![vec![pad]])).is_ok());
}

#[test]
fn empty_and_hung_buses_fail_fast_and_do_not_hide_the_touchpad() {
    let empty = machine((0..6).map(|_| vec![]).collect());
    assert_eq!(search(&empty).err(), Some(DiscoveryError::NoAnswer));
    assert!(empty[0].now_us() < 200_000, "took {} us", empty[0].now_us());

    let hung = machine(vec![vec![], vec![]]);
    for bus in &hung {
        *bus.hung.borrow_mut() = true;
    }
    assert_eq!(search(&hung).err(), Some(DiscoveryError::BusHung));
    assert!(hung[0].now_us() < 250_000, "took {} us", hung[0].now_us());

    let mixed = machine(vec![vec![], vec![FakeDevice::new(0x15, TOUCHPAD_DESC)]]);
    *mixed[0].hung.borrow_mut() = true;
    assert_eq!(search(&mixed).unwrap().0, 1);
    assert!(mixed[0].now_us() < 400_000, "took {} us", mixed[0].now_us());
}

#[test]
fn search_stays_within_its_budget_when_every_device_misbehaves() {
    let broken = |addr| {
        let mut device = FakeDevice::new(addr, TOUCHPAD_DESC);
        device.reset_nack_us = u64::MAX / 2;
        device
    };
    let devices = || COMMON_TOUCHPAD_ADDRS.iter().map(|&a| broken(a)).collect();
    let buses = machine((0..6).map(|_| devices()).collect());
    assert!(search(&buses).is_err());
    // The device being started when the budget ends may still finish.
    assert!(buses[0].now_us() < DISCOVERY_BUDGET_US + 600_000);
}
