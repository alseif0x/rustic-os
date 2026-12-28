// SPDX-License-Identifier: Apache-2.0
//! Pure Synopsys DesignWare APB I2C (`dw-apb-i2c`) controller driver and
//! Intel LPSS / AMD FCH PCIe I2C match table (`#![forbid(unsafe_code)]`).
//!
//! Hardware MMIO access is abstracted behind [`I2cMmio`] so controller initialization,
//! 400 kHz Fast-Mode timing setup, repeated-start write-then-read transactions, and
//! abort/timeout recovery are deterministically unit-tested on the host. Every wait is
//! bounded by the time base of that trait, never by an iteration count.

/// Synopsys DesignWare APB I2C register offsets.
pub const IC_CON: usize = 0x00;
pub const IC_TAR: usize = 0x04;
pub const IC_DATA_CMD: usize = 0x10;
pub const IC_SS_SCL_HCNT: usize = 0x14;
pub const IC_SS_SCL_LCNT: usize = 0x18;
pub const IC_FS_SCL_HCNT: usize = 0x1C;
pub const IC_FS_SCL_LCNT: usize = 0x20;
pub const IC_INTR_MASK: usize = 0x30;
pub const IC_RAW_INTR_STAT: usize = 0x34;
pub const IC_CLR_INTR: usize = 0x40;
pub const IC_CLR_TX_ABRT: usize = 0x54;
pub const IC_ENABLE: usize = 0x6C;
pub const IC_STATUS: usize = 0x70;
pub const IC_TXFLR: usize = 0x74;
pub const IC_RXFLR: usize = 0x78;
pub const IC_SDA_HOLD: usize = 0x7C;
pub const IC_TX_ABRT_SOURCE: usize = 0x80;
pub const IC_ENABLE_STATUS: usize = 0x9C;
pub const IC_COMP_PARAM_1: usize = 0xF4;
pub const IC_COMP_TYPE: usize = 0xFC;

/// Intel LPSS PCIe private register offsets inside BAR0 (above 0x200).
pub const LPSS_PRIV_CLOCK_PARAMS: usize = 0x200;
pub const LPSS_CLOCK_EN: u32 = 1 << 0;
pub const LPSS_PRIV_RESETS: usize = 0x204;
pub const LPSS_RESETS_FUNC: u32 = 0x0000_0003;
pub const LPSS_RESETS_IDMA: u32 = 0x0000_0004;

/// `IC_COMP_TYPE` expected constant (`"DW"` = `0x4457_0140`).
pub const DW_IC_COMP_TYPE_VALUE: u32 = 0x4457_0140;

/// `IC_CON` bits: Master mode + Fast speed (400 kHz) + Restart enable + Slave disable.
pub const IC_CON_MASTER: u32 = 1 << 0;
pub const IC_CON_SPEED_STD: u32 = 1 << 1;
pub const IC_CON_SPEED_FAST: u32 = 2 << 1;
pub const IC_CON_RESTART_EN: u32 = 1 << 5;
pub const IC_CON_SLAVE_DISABLE: u32 = 1 << 6;

/// `IC_ENABLE` bits: controller enable and user-initiated transfer abort.
pub const IC_ENABLE_ON: u32 = 1 << 0;
pub const IC_ENABLE_ABORT: u32 = 1 << 1;

/// `IC_DATA_CMD` command bits.
pub const IC_DATA_CMD_READ: u32 = 1 << 8;
pub const IC_DATA_CMD_STOP: u32 = 1 << 9;
pub const IC_DATA_CMD_RESTART: u32 = 1 << 10;

/// `IC_STATUS` bits.
pub const IC_STATUS_ACTIVITY: u32 = 1 << 0;
pub const IC_STATUS_TFNF: u32 = 1 << 1;
pub const IC_STATUS_TFE: u32 = 1 << 2;
pub const IC_STATUS_RFNE: u32 = 1 << 3;

/// `IC_RAW_INTR_STAT` TX abort bit.
pub const IC_INTR_TX_ABRT: u32 = 1 << 6;

/// `IC_TX_ABRT_SOURCE` bit: no device acknowledged the 7-bit address.
pub const ABRT_7B_ADDR_NOACK: u32 = 1 << 0;

/// SCL and SDA timing in cycles of the 133 MHz LPSS I2C functional clock used since
/// Broxton, including Alder Lake. The slower 120 MHz Skylake clock only stretches them.
const SS_SCL_HCNT: u32 = 553;
const SS_SCL_LCNT: u32 = 653;
const FS_SCL_HCNT: u32 = 100;
const FS_SCL_LCNT: u32 = 200;
const SDA_HOLD: u32 = 6;

/// Depth assumed when `IC_COMP_PARAM_1` is not implemented.
const FALLBACK_FIFO_DEPTH: usize = 8;

const RESET_SETTLE_US: u64 = 100;
const ENABLE_TIMEOUT_US: u64 = 5_000;
/// Clock stretching tolerated per transfer, plus about twice the wire time of each byte.
const TRANSFER_BASE_TIMEOUT_US: u64 = 25_000;
const TRANSFER_BYTE_TIMEOUT_US: u64 = 50;

/// PCI `(class, subclass)` pairs Intel firmware assigns to LPSS I2C functions: Serial Bus
/// "Other" (Comet Lake onwards) and Signal Processing "Other" (Skylake, Kaby Lake).
pub const LPSS_I2C_PCI_CLASSES: [(u8, u8); 2] = [(0x0C, 0x80), (0x11, 0x80)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum I2cError {
    NotFound,
    /// Registers read as all-ones: the function is in D3 or does not decode its BAR.
    Unreachable,
    Hardware,
    TxAbort(u32),
    Timeout,
    InvalidArg,
}

impl I2cError {
    /// Returns `true` when nothing answered at the target address.
    pub const fn is_address_nack(self) -> bool {
        matches!(self, Self::TxAbort(source) if source & ABRT_7B_ADDR_NOACK != 0)
    }
}

/// Abstract 32-bit MMIO accessor and monotonic time base for a DesignWare APB I2C BAR0.
pub trait I2cMmio {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read32(&self, offset: usize) -> Result<u32, I2cError>;
    fn write32(&self, offset: usize, value: u32) -> Result<(), I2cError>;
    /// Monotonic microseconds.
    fn now_us(&self) -> u64;
    /// Pauses for at least `us` microseconds, sleeping when that is worthwhile.
    fn delay_us(&self, us: u64);
}

/// Matches known Intel LPSS (Skylake through Meteor Lake) and AMD FCH PCIe DesignWare I2C IDs.
pub const fn is_supported_i2c_pci(vendor_id: u16, device_id: u16) -> bool {
    match vendor_id {
        // Intel LPSS Serial IO I2C controllers (Skylake, Kaby/Coffee/Comet/Ice/Tiger/Alder/Raptor/Meteor Lake)
        0x8086 => matches!(
            device_id,
            0x9D60..=0x9D65
                | 0xA160..=0xA163
                | 0xA368..=0xA36B
                | 0x9DE8..=0x9DEB
                | 0x9DC5..=0x9DC6
                | 0x02E8..=0x02EB
                | 0x02C5..=0x02C6
                | 0x06E8..=0x06EB
                | 0x34E8..=0x34EB
                | 0x34C5..=0x34C6
                | 0xA0E8..=0xA0EB
                | 0xA0C5..=0xA0C6
                | 0x43E8..=0x43EB
                | 0x51E8..=0x51EB
                | 0x51C5..=0x51C6
                | 0x51D8..=0x51D9
                | 0x54E8..=0x54EB
                | 0x54C5..=0x54C6
                | 0x7AE8..=0x7AEB
                | 0x7A4C..=0x7A4F
                | 0x7A7C..=0x7A7D
                | 0x7E78..=0x7E7B
                | 0x7E50..=0x7E51
        ),
        // AMD FCH / Ryzen DesignWare I2C PCIe devices
        0x1022 => matches!(device_id, 0x790B | 0x15E6 | 0x164B),
        _ => false,
    }
}

/// Synopsys DesignWare APB I2C master driver over an MMIO BAR.
pub struct DwI2cController<M: I2cMmio> {
    mmio: M,
    is_intel_lpss: bool,
    tx_depth: usize,
    rx_depth: usize,
}

impl<M: I2cMmio> DwI2cController<M> {
    /// Initializes a DesignWare APB I2C controller in 400 kHz Fast Master Mode.
    pub fn init(mmio: M, is_intel_lpss: bool) -> Result<Self, I2cError> {
        if mmio.len() < 0x100 {
            return Err(I2cError::NotFound);
        }
        let mut ctrl = Self {
            mmio,
            is_intel_lpss,
            tx_depth: FALLBACK_FIFO_DEPTH,
            rx_depth: FALLBACK_FIFO_DEPTH,
        };
        ctrl.reset()?;
        let params = ctrl.mmio.read32(IC_COMP_PARAM_1)?;
        if params != 0 {
            ctrl.rx_depth = ((params >> 8) & 0xFF) as usize + 1;
            ctrl.tx_depth = ((params >> 16) & 0xFF) as usize + 1;
        }
        Ok(ctrl)
    }

    pub fn is_intel_lpss(&self) -> bool {
        self.is_intel_lpss
    }

    pub fn now_us(&self) -> u64 {
        self.mmio.now_us()
    }

    pub fn delay_us(&self, us: u64) {
        self.mmio.delay_us(us);
    }

    /// Returns the controller to its idle programmed state, whatever firmware or a failed
    /// transfer left behind.
    pub fn reset(&self) -> Result<(), I2cError> {
        if self.is_intel_lpss && self.mmio.len() >= LPSS_PRIV_RESETS + 4 {
            // Pulse the private function reset, then ungate the functional clock. Before the
            // reset is released the DesignWare registers do not respond.
            self.mmio.write32(LPSS_PRIV_RESETS, 0)?;
            self.mmio
                .write32(LPSS_PRIV_RESETS, LPSS_RESETS_FUNC | LPSS_RESETS_IDMA)?;
            let clk = self.mmio.read32(LPSS_PRIV_CLOCK_PARAMS)?;
            if (clk & LPSS_CLOCK_EN) == 0 {
                self.mmio
                    .write32(LPSS_PRIV_CLOCK_PARAMS, clk | LPSS_CLOCK_EN)?;
            }
            self.mmio.delay_us(RESET_SETTLE_US);
        }
        match self.mmio.read32(IC_COMP_TYPE)? {
            DW_IC_COMP_TYPE_VALUE => {}
            u32::MAX => return Err(I2cError::Unreachable),
            _ => return Err(I2cError::NotFound),
        }
        self.disable()?;

        // Configure Master + 400 kHz Fast Mode + Repeated Start + Slave Disabled.
        for (register, value) in [
            (
                IC_CON,
                IC_CON_MASTER | IC_CON_SPEED_FAST | IC_CON_RESTART_EN | IC_CON_SLAVE_DISABLE,
            ),
            (IC_SS_SCL_HCNT, SS_SCL_HCNT),
            (IC_SS_SCL_LCNT, SS_SCL_LCNT),
            (IC_FS_SCL_HCNT, FS_SCL_HCNT),
            (IC_FS_SCL_LCNT, FS_SCL_LCNT),
            (IC_SDA_HOLD, SDA_HOLD),
            // This driver polls the raw status, so no interrupt may ever be signalled.
            (IC_INTR_MASK, 0),
        ] {
            self.mmio.write32(register, value)?;
        }
        self.mmio.read32(IC_CLR_INTR)?;
        Ok(())
    }

    /// Polls `register` until `(value & mask) == expected` or `timeout_us` passes.
    fn wait_for(
        &self,
        register: usize,
        mask: u32,
        expected: u32,
        timeout_us: u64,
    ) -> Result<(), I2cError> {
        let deadline = self.mmio.now_us().saturating_add(timeout_us);
        loop {
            // Sample the clock first so preemption cannot fail a condition that already holds.
            let expired = self.mmio.now_us() >= deadline;
            if (self.mmio.read32(register)? & mask) == expected {
                return Ok(());
            }
            if expired {
                return Err(I2cError::Timeout);
            }
            core::hint::spin_loop();
        }
    }

    fn enable(&self) -> Result<(), I2cError> {
        self.mmio.write32(IC_ENABLE, IC_ENABLE_ON)?;
        self.wait_for(IC_ENABLE_STATUS, 1, 1, ENABLE_TIMEOUT_US)
    }

    /// Disables the controller, which also flushes both FIFOs.
    fn disable(&self) -> Result<(), I2cError> {
        self.mmio.write32(IC_ENABLE, 0)?;
        self.wait_for(IC_ENABLE_STATUS, 1, 0, ENABLE_TIMEOUT_US)
    }

    /// Ends an unfinished transfer. A controller that still holds the bus ignores a plain
    /// disable, so request an abort first and fall back to a full reset.
    fn recover(&self) -> Result<(), I2cError> {
        self.mmio
            .write32(IC_ENABLE, IC_ENABLE_ON | IC_ENABLE_ABORT)?;
        let _ = self.wait_for(IC_ENABLE, IC_ENABLE_ABORT, 0, ENABLE_TIMEOUT_US);
        self.mmio.read32(IC_CLR_TX_ABRT)?;
        self.disable().or_else(|_| self.reset())
    }

    fn check_abort(&self) -> Result<(), I2cError> {
        if (self.mmio.read32(IC_RAW_INTR_STAT)? & IC_INTR_TX_ABRT) != 0 {
            let src = self.mmio.read32(IC_TX_ABRT_SOURCE)?;
            let _ = self.mmio.read32(IC_CLR_TX_ABRT)?;
            return Err(I2cError::TxAbort(src));
        }
        Ok(())
    }

    /// Executes a 7-bit I2C write, read, or combined write-then-repeated-start-read transaction.
    ///
    /// The controller is idle again when this returns, also after an error.
    pub fn transfer(
        &self,
        addr7: u8,
        write_buf: &[u8],
        read_buf: &mut [u8],
    ) -> Result<(), I2cError> {
        if addr7 == 0 || addr7 >= 0x80 || (write_buf.is_empty() && read_buf.is_empty()) {
            return Err(I2cError::InvalidArg);
        }
        let result = self.run_transfer(addr7, write_buf, read_buf);
        let idle = if result == Err(I2cError::Timeout) {
            self.recover()
        } else {
            self.disable().or_else(|_| self.recover())
        };
        result.and(idle)
    }

    fn run_transfer(
        &self,
        addr7: u8,
        write_buf: &[u8],
        read_buf: &mut [u8],
    ) -> Result<(), I2cError> {
        self.disable()?;
        self.mmio.write32(IC_TAR, u32::from(addr7))?;
        self.mmio.read32(IC_CLR_INTR)?;
        self.enable()?;

        let total = write_buf.len() + read_buf.len();
        let deadline = self
            .mmio
            .now_us()
            .saturating_add(TRANSFER_BASE_TIMEOUT_US + total as u64 * TRANSFER_BYTE_TIMEOUT_US);
        let mut issued = 0usize;
        let mut received = 0usize;
        loop {
            let expired = self.mmio.now_us() >= deadline;
            self.check_abort()?;
            // Keep the command FIFO filled: some DesignWare builds end the transfer with a
            // STOP as soon as it runs empty. Outstanding reads never exceed the RX FIFO.
            let queued = self.mmio.read32(IC_TXFLR)? as usize;
            let mut room = self.tx_depth.saturating_sub(queued);
            while issued < total && room > 0 {
                let reads_issued = issued.saturating_sub(write_buf.len());
                if reads_issued - received >= self.rx_depth {
                    break;
                }
                self.mmio
                    .write32(IC_DATA_CMD, command(write_buf, total, issued))?;
                issued += 1;
                room -= 1;
            }
            let expected = issued.saturating_sub(write_buf.len());
            while received < expected && (self.mmio.read32(IC_STATUS)? & IC_STATUS_RFNE) != 0 {
                read_buf[received] = (self.mmio.read32(IC_DATA_CMD)? & 0xFF) as u8;
                received += 1;
            }
            if issued == total && received == read_buf.len() {
                let status = self.mmio.read32(IC_STATUS)?;
                if (status & (IC_STATUS_TFE | IC_STATUS_ACTIVITY)) == IC_STATUS_TFE {
                    // The last byte may have been refused after the check above.
                    return self.check_abort();
                }
            }
            if expired {
                return Err(I2cError::Timeout);
            }
            core::hint::spin_loop();
        }
    }
}

/// Encodes the `index`-th of `total` bus bytes: writes first, then reads after a restart.
fn command(write_buf: &[u8], total: usize, index: usize) -> u32 {
    let mut cmd = match write_buf.get(index) {
        Some(&byte) => u32::from(byte),
        None if index == write_buf.len() && index > 0 => IC_DATA_CMD_READ | IC_DATA_CMD_RESTART,
        None => IC_DATA_CMD_READ,
    };
    if index + 1 == total {
        cmd |= IC_DATA_CMD_STOP;
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{collections::VecDeque, vec::Vec};
    use core::cell::RefCell;

    struct MockDwMmio {
        len: usize,
        enabled: RefCell<u32>,
        tar: RefCell<u32>,
        clock_params: RefCell<u32>,
        resets: RefCell<u32>,
        writes: RefCell<Vec<u32>>,
        rx_fifo: RefCell<VecDeque<u8>>,
        abort_on_addr: Option<u8>,
        raw_intr: RefCell<u32>,
        now: core::cell::Cell<u64>,
        /// Holds the bus forever, like a device stretching SCL without end.
        stuck: bool,
        aborts: core::cell::Cell<u32>,
        unpowered: bool,
    }

    impl MockDwMmio {
        fn new(rx_bytes: &[u8]) -> Self {
            Self {
                len: 0x300,
                enabled: RefCell::new(0),
                tar: RefCell::new(0),
                clock_params: RefCell::new(0),
                resets: RefCell::new(0),
                writes: RefCell::new(Vec::new()),
                rx_fifo: RefCell::new(rx_bytes.iter().copied().collect()),
                abort_on_addr: None,
                raw_intr: RefCell::new(0),
                now: core::cell::Cell::new(0),
                stuck: false,
                aborts: core::cell::Cell::new(0),
                unpowered: false,
            }
        }
    }

    impl I2cMmio for MockDwMmio {
        fn len(&self) -> usize {
            self.len
        }

        fn now_us(&self) -> u64 {
            self.now.set(self.now.get() + 1);
            self.now.get()
        }

        fn delay_us(&self, us: u64) {
            self.now.set(self.now.get() + us);
        }

        fn read32(&self, offset: usize) -> Result<u32, I2cError> {
            if self.unpowered {
                return Ok(u32::MAX);
            }
            match offset {
                IC_COMP_TYPE => Ok(DW_IC_COMP_TYPE_VALUE),
                IC_COMP_PARAM_1 => Ok(3 << 16 | 3 << 8), // 4-entry FIFOs
                IC_STATUS if self.stuck => Ok(IC_STATUS_ACTIVITY | IC_STATUS_TFNF),
                IC_ENABLE => Ok(*self.enabled.borrow()),
                LPSS_PRIV_CLOCK_PARAMS => Ok(*self.clock_params.borrow()),
                LPSS_PRIV_RESETS => Ok(*self.resets.borrow()),
                IC_ENABLE_STATUS => Ok(*self.enabled.borrow()),
                IC_RAW_INTR_STAT => Ok(*self.raw_intr.borrow()),
                IC_TX_ABRT_SOURCE => Ok(0x01), // 7-bit address NACK
                IC_CLR_INTR | IC_CLR_TX_ABRT => {
                    *self.raw_intr.borrow_mut() = 0;
                    Ok(0)
                }
                IC_STATUS => {
                    let mut st = IC_STATUS_TFNF | IC_STATUS_TFE;
                    if !self.rx_fifo.borrow().is_empty() {
                        st |= IC_STATUS_RFNE;
                    }
                    Ok(st)
                }
                IC_DATA_CMD => Ok(u32::from(
                    self.rx_fifo.borrow_mut().pop_front().unwrap_or(0),
                )),
                _ => Ok(0),
            }
        }

        fn write32(&self, offset: usize, value: u32) -> Result<(), I2cError> {
            match offset {
                LPSS_PRIV_CLOCK_PARAMS => *self.clock_params.borrow_mut() = value,
                LPSS_PRIV_RESETS => *self.resets.borrow_mut() = value,
                IC_ENABLE => {
                    self.aborts
                        .set(self.aborts.get() + u32::from(value & IC_ENABLE_ABORT != 0));
                    *self.enabled.borrow_mut() = value & 1;
                }
                IC_TAR => *self.tar.borrow_mut() = value,
                IC_DATA_CMD => {
                    if self.abort_on_addr == Some(*self.tar.borrow() as u8) {
                        *self.raw_intr.borrow_mut() = IC_INTR_TX_ABRT;
                    }
                    self.writes.borrow_mut().push(value);
                }
                _ => {}
            }
            Ok(())
        }
    }

    #[test]
    fn dw_i2c_releases_lpss_reset_and_executes_write_restart_read() {
        assert!(is_supported_i2c_pci(0x8086, 0xA0E8)); // Intel Tiger Lake LPSS I2C0
        assert!(is_supported_i2c_pci(0x1022, 0x790B)); // AMD FCH
        assert!(!is_supported_i2c_pci(0x1AF4, 0x1000));

        let mock = MockDwMmio::new(&[0x1E, 0x00, 0x00, 0x01]);
        let ctrl = DwI2cController::init(mock, true).unwrap();
        assert_eq!(
            *ctrl.mmio.resets.borrow(),
            LPSS_RESETS_FUNC | LPSS_RESETS_IDMA
        );
        assert_eq!(*ctrl.mmio.clock_params.borrow(), LPSS_CLOCK_EN);

        let mut rx = [0u8; 4];
        ctrl.transfer(0x2C, &[0x01, 0x00], &mut rx).unwrap();
        assert_eq!(rx, [0x1E, 0x00, 0x00, 0x01]);
        let cmds = ctrl.mmio.writes.borrow();
        assert_eq!(cmds[0], 0x01);
        assert_eq!(cmds[1], 0x00);
        assert_eq!(cmds[2], IC_DATA_CMD_READ | IC_DATA_CMD_RESTART);
        assert_eq!(cmds[5], IC_DATA_CMD_READ | IC_DATA_CMD_STOP);
    }

    #[test]
    fn dw_i2c_matches_alder_raptor_meteor_lake_ids_and_enables_lpss_clock_gate() {
        // Intel Alder Lake-P I2C6/7 (e.g. ASUS Zenbook UX3402Z), Alder Lake-N, Raptor Lake-S/HX, Meteor Lake.
        for dev_id in [
            0x51D8, 0x51D9, 0x54C5, 0x54C6, 0x7A4C, 0x7A4D, 0x7A4E, 0x7A4F, 0x7A7C, 0x7A7D, 0x7E50,
            0x7E51,
        ] {
            assert!(
                is_supported_i2c_pci(0x8086, dev_id),
                "expected Intel I2C device {dev_id:#06x} to match"
            );
        }
        for dev_id in [0x51D7, 0x51DA, 0x54C4, 0x54C7, 0x7A4B, 0x7A7E, 0x7E52] {
            assert!(
                !is_supported_i2c_pci(0x8086, dev_id),
                "unexpected match for {dev_id:#06x}"
            );
        }

        // Firmware left M/N clock dividers programmed but bit 0 clock gate disabled.
        let mock = MockDwMmio::new(&[]);
        *mock.clock_params.borrow_mut() = 0x0002_0004;
        let ctrl = DwI2cController::init(mock, true).unwrap();
        assert_eq!(*ctrl.mmio.clock_params.borrow(), 0x0002_0005);
    }

    #[test]
    fn dw_i2c_reports_tx_abort_on_nack() {
        let mut mock = MockDwMmio::new(&[]);
        mock.abort_on_addr = Some(0x15);
        let ctrl = DwI2cController::init(mock, false).unwrap();
        let mut rx = [0u8; 2];
        assert_eq!(
            ctrl.transfer(0x15, &[0x01, 0x00], &mut rx),
            Err(I2cError::TxAbort(1))
        );
    }

    #[test]
    fn long_reads_are_pipelined_without_losing_bytes_or_the_final_stop() {
        let data: Vec<u8> = (0..=255).collect();
        let ctrl = DwI2cController::init(MockDwMmio::new(&data), true).unwrap();
        assert_eq!((ctrl.tx_depth, ctrl.rx_depth), (4, 4));
        let mut rx = [0u8; 256];
        ctrl.transfer(0x15, &[0x02, 0x00], &mut rx).unwrap();
        assert_eq!(rx[..], data[..]);
        let cmds = ctrl.mmio.writes.borrow();
        assert_eq!(cmds.len(), 258);
        let stops: Vec<_> = (0..258)
            .filter(|&i| cmds[i] & IC_DATA_CMD_STOP != 0)
            .collect();
        assert_eq!(stops, [257]);
    }

    #[test]
    fn hung_bus_times_out_quickly_and_is_aborted() {
        let mut mock = MockDwMmio::new(&[]);
        mock.stuck = true;
        let ctrl = DwI2cController::init(mock, true).unwrap();
        let start = ctrl.now_us();
        let mut rx = [0u8; 30];
        assert_eq!(
            ctrl.transfer(0x15, &[0x01, 0x00], &mut rx),
            Err(I2cError::Timeout)
        );
        assert!(ctrl.now_us() - start < 40_000);
        assert_eq!(ctrl.mmio.aborts.get(), 1);
        assert_eq!(*ctrl.mmio.enabled.borrow(), 0);
    }

    #[test]
    fn unpowered_function_is_reported_as_unreachable() {
        let mut mock = MockDwMmio::new(&[]);
        mock.unpowered = true;
        assert_eq!(
            DwI2cController::init(mock, true).err(),
            Some(I2cError::Unreachable)
        );
    }
}
