// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 i8042 PS/2 keyboard + auxiliary mouse controller driver and
//! 64-byte IPC service loop.
//!
//! Hardware register access is abstracted behind [`PortIo`] so the entire i8042
//! initialization, Set-1 scancode decoding, 3-byte mouse packet decoding, and
//! bounded ring-buffer logic can be unit-tested deterministically on the host,
//! while guest builds bind [`GuestPortIo`] to the kernel-allowlisted
//! `PORT_IN8` / `PORT_OUT8` syscalls (`0x60` and `0x64` only).

use alloc::collections::VecDeque;
use rustic_sdk::hw::{PS2_DATA_PORT, PS2_STATUS_PORT};
use rustic_ui::{
    BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, EV_KEY, EV_REL, EV_SYN, InputEvent, Ps2Decoder,
    Ps2MouseDecoder, REL_WHEEL, REL_X, REL_Y,
};

use crate::protocol::{
    CFG_IRQ1_ENABLE, CFG_IRQ12_ENABLE, CFG_PORT1_CLOCK_DISABLE, CFG_PORT1_TRANSLATION,
    CFG_PORT2_CLOCK_DISABLE, CMD_DISABLE_PORT1, CMD_DISABLE_PORT2, CMD_ENABLE_PORT1,
    CMD_ENABLE_PORT2, CMD_READ_CONFIG, CMD_TEST_PORT1, CMD_TEST_PORT2, CMD_WRITE_AUX,
    CMD_WRITE_CONFIG, DEV_CMD_DISABLE_SCANNING, DEV_CMD_ENABLE_SCANNING, DEV_CMD_GET_DEVICE_ID,
    DEV_CMD_SET_DEFAULTS, DEV_CMD_SET_SAMPLE_RATE, DEV_ID_INTELLIMOUSE, DEV_REPLY_ACK,
    InputWireEvent, MAX_EVENT_QUEUE, MAX_POLL_EVENTS, STATUS_AUXB, STATUS_IBF, STATUS_OBF,
};

const IO_POLL_BUDGET: usize = 8_192;
const DRAIN_BUDGET: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverError {
    NotFound,
    Hardware,
}

/// Abstract 8-bit legacy I/O port accessor (`0x60` / `0x64` only).
pub trait PortIo {
    fn in8(&mut self, port: u16) -> Result<u8, DriverError>;
    fn out8(&mut self, port: u16, value: u8) -> Result<(), DriverError>;
}

/// Stateful i8042 PS/2 keyboard + auxiliary mouse driver.
pub struct Ps2Driver<IO: PortIo> {
    io: IO,
    has_keyboard: bool,
    has_mouse: bool,
    kbd: Ps2Decoder,
    mouse: Ps2MouseDecoder,
    prev_left: bool,
    prev_right: bool,
    prev_middle: bool,
    queue: VecDeque<InputWireEvent>,
}

impl<IO: PortIo> Ps2Driver<IO> {
    /// Probes and initializes the i8042 PS/2 controller (Port 1 keyboard + Port 2 mouse).
    pub fn open(mut io: IO) -> Result<Self, DriverError> {
        let initial_status = io.in8(PS2_STATUS_PORT)?;
        // Floating LPC/ISA bus with no i8042 controller reads 0xFF.
        if initial_status == 0xFF {
            return Err(DriverError::NotFound);
        }

        // Disable both ports while reconfiguring the controller.
        let _ = write_cmd(&mut io, CMD_DISABLE_PORT1);
        let _ = write_cmd(&mut io, CMD_DISABLE_PORT2);
        drain_output(&mut io, DRAIN_BUDGET);

        // Read controller configuration byte (fails cleanly if hardware does not answer).
        write_cmd(&mut io, CMD_READ_CONFIG)?;
        let mut cfg = read_data_wait(&mut io).ok_or(DriverError::NotFound)?;

        // Polled Ring-3 mode: mask legacy IRQ1/IRQ12, ungate clocks, keep Set-2 -> Set-1 translation.
        cfg &= !(CFG_IRQ1_ENABLE
            | CFG_IRQ12_ENABLE
            | CFG_PORT1_CLOCK_DISABLE
            | CFG_PORT2_CLOCK_DISABLE);
        cfg |= CFG_PORT1_TRANSLATION;
        write_cmd(&mut io, CMD_WRITE_CONFIG)?;
        write_data(&mut io, cfg)?;

        // Probe & enable Port 1 (PS/2 Keyboard).
        let has_keyboard = if write_cmd(&mut io, CMD_TEST_PORT1).is_ok()
            && read_data_wait(&mut io) == Some(0x00)
        {
            let _ = write_cmd(&mut io, CMD_ENABLE_PORT1);
            if write_data(&mut io, DEV_CMD_ENABLE_SCANNING).is_ok() {
                let _ = read_data_wait(&mut io);
            }
            true
        } else {
            false
        };

        // Probe & enable Port 2 (PS/2 Auxiliary Mouse / Touchpad), attempting the
        // Microsoft IntelliMouse magic-rate sequence (`200, 100, 80` -> `0xF2 == 0x03`)
        // to activate 4-byte scroll-wheel packets while preserving 3-byte fallback.
        let mut mouse = Ps2MouseDecoder::new();
        let has_mouse = if write_cmd(&mut io, CMD_TEST_PORT2).is_ok()
            && read_data_wait(&mut io) == Some(0x00)
        {
            let _ = write_cmd(&mut io, CMD_ENABLE_PORT2);
            let defaults_ok = send_aux_cmd(&mut io, DEV_CMD_SET_DEFAULTS) == Some(DEV_REPLY_ACK);
            if probe_intellimouse(&mut io) {
                mouse.set_intellimouse(true);
                let _ = send_aux_cmd_arg(&mut io, DEV_CMD_SET_SAMPLE_RATE, 100);
            }
            let enable_ok = send_aux_cmd(&mut io, DEV_CMD_ENABLE_SCANNING) == Some(DEV_REPLY_ACK);
            defaults_ok || enable_ok
        } else {
            false
        };

        drain_output(&mut io, 16);

        if !has_keyboard && !has_mouse {
            return Err(DriverError::NotFound);
        }

        Ok(Self {
            io,
            has_keyboard,
            has_mouse,
            kbd: Ps2Decoder::new(),
            mouse,
            prev_left: false,
            prev_right: false,
            prev_middle: false,
            queue: VecDeque::with_capacity(MAX_EVENT_QUEUE),
        })
    }

    pub fn device_count(&self) -> u64 {
        u64::from(self.has_keyboard) + u64::from(self.has_mouse)
    }

    pub fn keyboard_count(&self) -> u64 {
        u64::from(self.has_keyboard)
    }

    pub fn pointer_count(&self) -> u64 {
        u64::from(self.has_mouse)
    }

    fn push_event(&mut self, event: InputWireEvent) {
        if self.queue.len() >= MAX_EVENT_QUEUE {
            let _ = self.queue.pop_front();
        }
        self.queue.push_back(event);
    }

    /// Drains all pending bytes from i8042 port `0x60` into normalized evdev events.
    pub fn poll(&mut self) {
        for _ in 0..DRAIN_BUDGET {
            let Ok(status) = self.io.in8(PS2_STATUS_PORT) else {
                break;
            };
            if status == 0xFF || (status & STATUS_OBF) == 0 {
                break;
            }
            let Ok(data) = self.io.in8(PS2_DATA_PORT) else {
                break;
            };
            if (status & STATUS_AUXB) != 0 {
                if !self.has_mouse {
                    continue;
                }
                if let Some(pkt) = self.mouse.feed(data) {
                    let mut emitted = false;
                    if pkt.dx != 0 {
                        self.push_event(InputWireEvent::new(EV_REL, REL_X, pkt.dx as u32));
                        emitted = true;
                    }
                    if pkt.dy != 0 {
                        self.push_event(InputWireEvent::new(EV_REL, REL_Y, pkt.dy as u32));
                        emitted = true;
                    }
                    if pkt.dz != 0 {
                        self.push_event(InputWireEvent::new(EV_REL, REL_WHEEL, pkt.dz as u32));
                        emitted = true;
                    }
                    if pkt.left != self.prev_left {
                        self.prev_left = pkt.left;
                        self.push_event(InputWireEvent::new(EV_KEY, BTN_LEFT, u32::from(pkt.left)));
                        emitted = true;
                    }
                    if pkt.right != self.prev_right {
                        self.prev_right = pkt.right;
                        self.push_event(InputWireEvent::new(
                            EV_KEY,
                            BTN_RIGHT,
                            u32::from(pkt.right),
                        ));
                        emitted = true;
                    }
                    if pkt.middle != self.prev_middle {
                        self.prev_middle = pkt.middle;
                        self.push_event(InputWireEvent::new(
                            EV_KEY,
                            BTN_MIDDLE,
                            u32::from(pkt.middle),
                        ));
                        emitted = true;
                    }
                    if emitted {
                        self.push_event(InputWireEvent::new(EV_SYN, 0, 0));
                    }
                }
            } else if self.has_keyboard
                && let Some(InputEvent::Key { code, pressed }) = self.kbd.feed(data)
            {
                self.push_event(InputWireEvent::new(EV_KEY, code, u32::from(pressed)));
                self.push_event(InputWireEvent::new(EV_SYN, 0, 0));
            }
        }
    }

    /// Polls hardware and drains up to `MAX_POLL_EVENTS` (6) evdev events.
    pub fn drain_events(&mut self) -> ([InputWireEvent; MAX_POLL_EVENTS], usize) {
        self.poll();
        let mut out = [InputWireEvent::default(); MAX_POLL_EVENTS];
        let mut count = 0usize;
        while count < MAX_POLL_EVENTS {
            let Some(ev) = self.queue.pop_front() else {
                break;
            };
            out[count] = ev;
            count += 1;
        }
        (out, count)
    }

    /// Quiesces PS/2 auxiliary data reporting on clean driver exit.
    pub fn shutdown(mut self) {
        if self.has_mouse {
            let _ = send_aux_cmd(&mut self.io, DEV_CMD_DISABLE_SCANNING);
            drain_output(&mut self.io, 8);
        }
    }
}

fn wait_ibf_clear<IO: PortIo>(io: &mut IO) -> Result<(), DriverError> {
    for _ in 0..IO_POLL_BUDGET {
        let status = io.in8(PS2_STATUS_PORT)?;
        if status == 0xFF {
            return Err(DriverError::NotFound);
        }
        if (status & STATUS_IBF) == 0 {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(DriverError::Hardware)
}

fn write_cmd<IO: PortIo>(io: &mut IO, cmd: u8) -> Result<(), DriverError> {
    wait_ibf_clear(io)?;
    io.out8(PS2_STATUS_PORT, cmd)
}

fn write_data<IO: PortIo>(io: &mut IO, data: u8) -> Result<(), DriverError> {
    wait_ibf_clear(io)?;
    io.out8(PS2_DATA_PORT, data)
}

fn read_data_wait<IO: PortIo>(io: &mut IO) -> Option<u8> {
    for _ in 0..IO_POLL_BUDGET {
        let Ok(status) = io.in8(PS2_STATUS_PORT) else {
            return None;
        };
        if status == 0xFF {
            return None;
        }
        if (status & STATUS_OBF) != 0 {
            return io.in8(PS2_DATA_PORT).ok();
        }
        core::hint::spin_loop();
    }
    None
}

fn drain_output<IO: PortIo>(io: &mut IO, limit: usize) {
    for _ in 0..limit {
        let Ok(status) = io.in8(PS2_STATUS_PORT) else {
            break;
        };
        if status == 0xFF || (status & STATUS_OBF) == 0 {
            break;
        }
        if io.in8(PS2_DATA_PORT).is_err() {
            break;
        }
    }
}

fn send_aux_cmd<IO: PortIo>(io: &mut IO, cmd: u8) -> Option<u8> {
    write_cmd(io, CMD_WRITE_AUX).ok()?;
    write_data(io, cmd).ok()?;
    read_data_wait(io)
}

fn send_aux_cmd_arg<IO: PortIo>(io: &mut IO, cmd: u8, arg: u8) -> bool {
    send_aux_cmd(io, cmd) == Some(DEV_REPLY_ACK) && send_aux_cmd(io, arg) == Some(DEV_REPLY_ACK)
}

fn probe_intellimouse<IO: PortIo>(io: &mut IO) -> bool {
    if !send_aux_cmd_arg(io, DEV_CMD_SET_SAMPLE_RATE, 200)
        || !send_aux_cmd_arg(io, DEV_CMD_SET_SAMPLE_RATE, 100)
        || !send_aux_cmd_arg(io, DEV_CMD_SET_SAMPLE_RATE, 80)
    {
        return false;
    }
    if send_aux_cmd(io, DEV_CMD_GET_DEVICE_ID) != Some(DEV_REPLY_ACK) {
        return false;
    }
    read_data_wait(io) == Some(DEV_ID_INTELLIMOUSE)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::protocol::{Reply, Request, STATUS_INVALID};
    use rustic_sdk::{
        abi::ipc as ipc_abi,
        hw,
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
    };

    const IDLE_WAIT_TICKS: u64 = 1;

    struct GuestPortIo;

    impl PortIo for GuestPortIo {
        fn in8(&mut self, port: u16) -> Result<u8, DriverError> {
            hw::port_in8(port).map_err(|_| DriverError::Hardware)
        }

        fn out8(&mut self, port: u16, value: u8) -> Result<(), DriverError> {
            hw::port_out8(port, value).map_err(|_| DriverError::Hardware)
        }
    }

    fn send_reply(
        endpoint: &Endpoint,
        correlation: u64,
        reply: Reply,
    ) -> Result<(), rustic_sdk::Error> {
        let message = Message::new(correlation, &reply.encode())?;
        loop {
            match endpoint.send(&message) {
                Ok(()) => return Ok(()),
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    sdk_runtime::wait_set(&[endpoint.token()], 1)
                        .map_err(|_| rustic_sdk::Error::Protocol)?;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Ring-3 entry point for `ps2-drv`.
    ///
    /// Bootstrap arguments:
    /// - `client_channel`: IPC endpoint handle connected to supervisor / `compositor`
    /// - `client_pid`: expected peer PID (`0` allows supervisor `INPUT_OP_INFO` probe then `MOVE_ENDPOINT`)
    pub fn run(client_channel: u64, client_pid: u64, _reserved: u64) -> u64 {
        if client_channel == 0 {
            return 1;
        }
        let endpoint = Endpoint::from_bootstrap(client_channel);

        let Ok(mut driver) = Ps2Driver::open(GuestPortIo) else {
            let _ = endpoint.close();
            return 1;
        };

        let wait_token = endpoint.token();
        loop {
            driver.poll();

            let msg = match endpoint.receive() {
                Ok(message) => message,
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if sdk_runtime::wait_set(&[wait_token], IDLE_WAIT_TICKS).is_ok() {
                        continue;
                    }
                    break;
                }
                Err(_) => break,
            };

            let correlation = msg.correlation();
            if client_pid != 0 && msg.sender() != client_pid {
                if send_reply(&endpoint, correlation, Reply::error(STATUS_INVALID)).is_err() {
                    break;
                }
                continue;
            }

            let request = match Request::decode(msg.payload()) {
                Ok(req) => req,
                Err(_) => {
                    if send_reply(&endpoint, correlation, Reply::error(STATUS_INVALID)).is_err() {
                        break;
                    }
                    continue;
                }
            };

            match request {
                Request::Info => {
                    driver.poll();
                    let reply = Reply::info(
                        driver.device_count(),
                        driver.keyboard_count(),
                        driver.pointer_count(),
                    );
                    if send_reply(&endpoint, correlation, reply).is_err() {
                        break;
                    }
                }
                Request::Poll => {
                    driver.poll();
                    let (events, count) = driver.drain_events();
                    if send_reply(&endpoint, correlation, Reply::events(&events[..count])).is_err()
                    {
                        break;
                    }
                }
                Request::Exit => {
                    driver.shutdown();
                    let _ = send_reply(&endpoint, correlation, Reply::ok());
                    let _ = endpoint.close();
                    return 0;
                }
            }
        }

        driver.shutdown();
        let _ = endpoint.close();
        0
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    struct MockI8042 {
        floating: bool,
        supports_intellimouse: bool,
        intellimouse_active: bool,
        expect_sample_rate: bool,
        rate_history: [u8; 3],
        cfg: u8,
        expect_cfg_write: bool,
        expect_aux_write: bool,
        out_fifo: VecDeque<(u8, bool)>, // (byte, is_aux)
    }

    impl MockI8042 {
        fn new() -> Self {
            Self {
                floating: false,
                supports_intellimouse: false,
                intellimouse_active: false,
                expect_sample_rate: false,
                rate_history: [0; 3],
                cfg: 0x47,
                expect_cfg_write: false,
                expect_aux_write: false,
                out_fifo: VecDeque::new(),
            }
        }

        fn with_intellimouse() -> Self {
            let mut m = Self::new();
            m.supports_intellimouse = true;
            m
        }

        fn push_kbd(&mut self, byte: u8) {
            self.out_fifo.push_back((byte, false));
        }

        fn push_mouse(&mut self, byte: u8) {
            self.out_fifo.push_back((byte, true));
        }
    }

    impl PortIo for MockI8042 {
        fn in8(&mut self, port: u16) -> Result<u8, DriverError> {
            if self.floating {
                return Ok(0xFF);
            }
            match port {
                PS2_STATUS_PORT => {
                    if let Some(&(_, is_aux)) = self.out_fifo.front() {
                        Ok(STATUS_OBF | if is_aux { STATUS_AUXB } else { 0 })
                    } else {
                        Ok(0)
                    }
                }
                PS2_DATA_PORT => Ok(self.out_fifo.pop_front().map_or(0, |(b, _)| b)),
                _ => Err(DriverError::Hardware),
            }
        }

        fn out8(&mut self, port: u16, value: u8) -> Result<(), DriverError> {
            if self.floating {
                return Err(DriverError::Hardware);
            }
            match port {
                PS2_STATUS_PORT => match value {
                    CMD_READ_CONFIG => self.out_fifo.push_back((self.cfg, false)),
                    CMD_WRITE_CONFIG => self.expect_cfg_write = true,
                    CMD_TEST_PORT1 | CMD_TEST_PORT2 => self.out_fifo.push_back((0x00, false)),
                    CMD_WRITE_AUX => self.expect_aux_write = true,
                    CMD_DISABLE_PORT1 | CMD_DISABLE_PORT2 | CMD_ENABLE_PORT1 | CMD_ENABLE_PORT2 => {
                    }
                    _ => {}
                },
                PS2_DATA_PORT => {
                    if self.expect_cfg_write {
                        self.cfg = value;
                        self.expect_cfg_write = false;
                    } else if self.expect_aux_write {
                        self.expect_aux_write = false;
                        self.out_fifo.push_back((DEV_REPLY_ACK, true));
                        if self.expect_sample_rate {
                            self.expect_sample_rate = false;
                            self.rate_history = [self.rate_history[1], self.rate_history[2], value];
                            if self.supports_intellimouse && self.rate_history == [200, 100, 80] {
                                self.intellimouse_active = true;
                            }
                        } else if value == DEV_CMD_SET_SAMPLE_RATE {
                            self.expect_sample_rate = true;
                        } else if value == DEV_CMD_GET_DEVICE_ID {
                            let id = if self.intellimouse_active {
                                DEV_ID_INTELLIMOUSE
                            } else {
                                0x00
                            };
                            self.out_fifo.push_back((id, true));
                        }
                    } else if value == DEV_CMD_ENABLE_SCANNING {
                        self.out_fifo.push_back((DEV_REPLY_ACK, false));
                    }
                }
                _ => return Err(DriverError::Hardware),
            }
            Ok(())
        }
    }

    #[test]
    fn floating_bus_returns_not_found() {
        let mut mock = MockI8042::new();
        mock.floating = true;
        assert!(matches!(Ps2Driver::open(mock), Err(DriverError::NotFound)));
    }

    #[test]
    fn initializes_controller_and_decodes_keyboard_and_mouse_events() {
        let mut drv = Ps2Driver::open(MockI8042::new()).expect("open i8042");
        assert_eq!(drv.device_count(), 2);
        assert_eq!(drv.keyboard_count(), 1);
        assert_eq!(drv.pointer_count(), 1);
        // Verify IRQs masked and Set-1 translation enabled in i8042 config byte.
        assert_eq!(drv.io.cfg & (CFG_IRQ1_ENABLE | CFG_IRQ12_ENABLE), 0);
        assert_ne!(drv.io.cfg & CFG_PORT1_TRANSLATION, 0);

        // Inject keyboard press/release ('a' = 0x1E / 0x9E) + extended Right Arrow (0xE0 0x4D).
        drv.io.push_kbd(0x1E);
        drv.io.push_kbd(0x9E);
        drv.io.push_kbd(0xE0);
        drv.io.push_kbd(0x4D);
        let (evs, count) = drv.drain_events();
        assert_eq!(count, 6);
        assert_eq!(evs[0], InputWireEvent::new(EV_KEY, 30, 1));
        assert_eq!(evs[1], InputWireEvent::new(EV_SYN, 0, 0));
        assert_eq!(evs[2], InputWireEvent::new(EV_KEY, 30, 0));
        assert_eq!(evs[3], InputWireEvent::new(EV_SYN, 0, 0));
        assert_eq!(evs[4], InputWireEvent::new(EV_KEY, 106, 1));
        assert_eq!(evs[5], InputWireEvent::new(EV_SYN, 0, 0));

        // Inject PS/2 mouse packet: dx=+8, raw_y=+6 (screen dy=-6), left button pressed.
        drv.io.push_mouse(0x08 | 0x01);
        drv.io.push_mouse(8);
        drv.io.push_mouse(6);
        let (evs, count) = drv.drain_events();
        assert_eq!(count, 4);
        assert_eq!(evs[0], InputWireEvent::new(EV_REL, REL_X, 8));
        assert_eq!(evs[1], InputWireEvent::new(EV_REL, REL_Y, (-6i32) as u32));
        assert_eq!(evs[2], InputWireEvent::new(EV_KEY, BTN_LEFT, 1));
        assert_eq!(evs[3], InputWireEvent::new(EV_SYN, 0, 0));

        // Release left button without movement.
        drv.io.push_mouse(0x08);
        drv.io.push_mouse(0);
        drv.io.push_mouse(0);
        let (evs, count) = drv.drain_events();
        assert_eq!(count, 2);
        assert_eq!(evs[0], InputWireEvent::new(EV_KEY, BTN_LEFT, 0));
        assert_eq!(evs[1], InputWireEvent::new(EV_SYN, 0, 0));

        drv.shutdown();
    }

    #[test]
    fn enables_intellimouse_4byte_packets_and_emits_rel_wheel() {
        let mut drv = Ps2Driver::open(MockI8042::with_intellimouse()).expect("open intellimouse");
        assert!(drv.mouse.is_intellimouse());

        // Scroll down (PS/2 z = +1 -> evdev REL_WHEEL = -1) + horizontal move dx = +4.
        drv.io.push_mouse(0x08);
        drv.io.push_mouse(4);
        drv.io.push_mouse(0);
        drv.io.push_mouse(1);
        let (evs, count) = drv.drain_events();
        assert_eq!(count, 3);
        assert_eq!(evs[0], InputWireEvent::new(EV_REL, REL_X, 4));
        assert_eq!(
            evs[1],
            InputWireEvent::new(EV_REL, REL_WHEEL, (-1i32) as u32)
        );
        assert_eq!(evs[2], InputWireEvent::new(EV_SYN, 0, 0));

        // Scroll up (PS/2 z = -3 = 0xFD -> evdev REL_WHEEL = +3).
        drv.io.push_mouse(0x08);
        drv.io.push_mouse(0);
        drv.io.push_mouse(0);
        drv.io.push_mouse((-3i8) as u8);
        let (evs, count) = drv.drain_events();
        assert_eq!(count, 2);
        assert_eq!(evs[0], InputWireEvent::new(EV_REL, REL_WHEEL, 3));
        assert_eq!(evs[1], InputWireEvent::new(EV_SYN, 0, 0));

        drv.shutdown();
    }
}
