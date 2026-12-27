// SPDX-License-Identifier: Apache-2.0
//! Pure Synopsys DesignWare APB I2C (`dw-apb-i2c`) controller driver and
//! Intel LPSS / AMD FCH PCIe I2C match table (`#![forbid(unsafe_code)]`).
//!
//! Hardware MMIO access is abstracted behind [`I2cMmio`] so controller initialization,
//! 400 kHz Fast-Mode timing setup, repeated-start write-then-read transactions, and
//! TX_ABRT error handling are deterministically unit-tested on the host.

/// Synopsys DesignWare APB I2C register offsets.
pub const IC_CON: usize = 0x00;
pub const IC_TAR: usize = 0x04;
pub const IC_DATA_CMD: usize = 0x10;
pub const IC_SS_SCL_HCNT: usize = 0x14;
pub const IC_SS_SCL_LCNT: usize = 0x18;
pub const IC_FS_SCL_HCNT: usize = 0x1C;
pub const IC_FS_SCL_LCNT: usize = 0x20;
pub const IC_RAW_INTR_STAT: usize = 0x34;
pub const IC_CLR_INTR: usize = 0x40;
pub const IC_CLR_TX_ABRT: usize = 0x54;
pub const IC_ENABLE: usize = 0x6C;
pub const IC_STATUS: usize = 0x70;
pub const IC_TXFLR: usize = 0x74;
pub const IC_RXFLR: usize = 0x78;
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

/// PCIe Serial Bus Controller / Other (`0x0C:0x80`) used by Intel LPSS & AMD I2C controllers.
pub const PCI_CLASS_SERIAL_OTHER: u16 = 0x0C80;

const POLL_BUDGET: usize = 50_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum I2cError {
    NotFound,
    Hardware,
    TxAbort(u32),
    Timeout,
    InvalidArg,
}

/// Abstract 32-bit MMIO accessor for DesignWare APB I2C BAR0.
pub trait I2cMmio {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read32(&self, offset: usize) -> Result<u32, I2cError>;
    fn write32(&self, offset: usize, value: u32) -> Result<(), I2cError>;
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
}

impl<M: I2cMmio> DwI2cController<M> {
    /// Initializes a DesignWare APB I2C controller in 400 kHz Fast Master Mode.
    pub fn init(mmio: M, is_intel_lpss: bool) -> Result<Self, I2cError> {
        if mmio.len() < 0x100 {
            return Err(I2cError::NotFound);
        }
        // Release Intel LPSS private function reset and ungate LPSS clock before touching DW registers.
        if is_intel_lpss && mmio.len() >= LPSS_PRIV_RESETS + 4 {
            let cur_rst = mmio.read32(LPSS_PRIV_RESETS)?;
            if (cur_rst & LPSS_RESETS_FUNC) != LPSS_RESETS_FUNC {
                mmio.write32(
                    LPSS_PRIV_RESETS,
                    cur_rst | LPSS_RESETS_FUNC | LPSS_RESETS_IDMA,
                )?;
            }
            let clk = mmio.read32(LPSS_PRIV_CLOCK_PARAMS)?;
            if (clk & LPSS_CLOCK_EN) == 0 {
                mmio.write32(LPSS_PRIV_CLOCK_PARAMS, clk | LPSS_CLOCK_EN)?;
            }
        }

        let comp = mmio.read32(IC_COMP_TYPE)?;
        if comp != DW_IC_COMP_TYPE_VALUE {
            return Err(I2cError::NotFound);
        }

        let ctrl = Self {
            mmio,
            is_intel_lpss,
        };
        ctrl.set_enabled(false)?;

        // Configure Master + 400 kHz Fast Mode + Repeated Start + Slave Disabled.
        ctrl.mmio.write32(
            IC_CON,
            IC_CON_MASTER | IC_CON_SPEED_FAST | IC_CON_RESTART_EN | IC_CON_SLAVE_DISABLE,
        )?;
        // Conservative 100-133 MHz LPSS clock counts for 100 kHz Standard & 400 kHz Fast Mode.
        ctrl.mmio.write32(IC_SS_SCL_HCNT, 500)?;
        ctrl.mmio.write32(IC_SS_SCL_LCNT, 570)?;
        ctrl.mmio.write32(IC_FS_SCL_HCNT, 90)?;
        ctrl.mmio.write32(IC_FS_SCL_LCNT, 175)?;
        let _ = ctrl.mmio.read32(IC_CLR_INTR)?;

        Ok(ctrl)
    }

    pub fn is_intel_lpss(&self) -> bool {
        self.is_intel_lpss
    }

    fn set_enabled(&self, enable: bool) -> Result<(), I2cError> {
        let bit = u32::from(enable);
        self.mmio.write32(IC_ENABLE, bit)?;
        for _ in 0..POLL_BUDGET {
            if (self.mmio.read32(IC_ENABLE_STATUS)? & 1) == bit {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(I2cError::Timeout)
    }

    fn check_abort(&self) -> Result<(), I2cError> {
        if (self.mmio.read32(IC_RAW_INTR_STAT)? & IC_INTR_TX_ABRT) != 0 {
            let src = self.mmio.read32(IC_TX_ABRT_SOURCE)?;
            let _ = self.mmio.read32(IC_CLR_TX_ABRT)?;
            return Err(I2cError::TxAbort(src));
        }
        Ok(())
    }

    fn wait_tx_not_full(&self) -> Result<(), I2cError> {
        for _ in 0..POLL_BUDGET {
            self.check_abort()?;
            if (self.mmio.read32(IC_STATUS)? & IC_STATUS_TFNF) != 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(I2cError::Timeout)
    }

    fn wait_rx_not_empty(&self) -> Result<(), I2cError> {
        for _ in 0..POLL_BUDGET {
            self.check_abort()?;
            if (self.mmio.read32(IC_STATUS)? & IC_STATUS_RFNE) != 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(I2cError::Timeout)
    }

    fn wait_idle(&self) -> Result<(), I2cError> {
        for _ in 0..POLL_BUDGET {
            self.check_abort()?;
            let st = self.mmio.read32(IC_STATUS)?;
            if (st & IC_STATUS_TFE) != 0 && (st & IC_STATUS_ACTIVITY) == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(I2cError::Timeout)
    }

    /// Executes a 7-bit I2C write, read, or combined write-then-repeated-start-read transaction.
    pub fn transfer(
        &self,
        addr7: u8,
        write_buf: &[u8],
        read_buf: &mut [u8],
    ) -> Result<(), I2cError> {
        if addr7 == 0 || addr7 >= 0x80 || (write_buf.is_empty() && read_buf.is_empty()) {
            return Err(I2cError::InvalidArg);
        }

        self.set_enabled(false)?;
        self.mmio.write32(IC_TAR, u32::from(addr7))?;
        let _ = self.mmio.read32(IC_CLR_INTR)?;
        self.set_enabled(true)?;

        let res = (|| -> Result<(), I2cError> {
            for (idx, &byte) in write_buf.iter().enumerate() {
                self.wait_tx_not_full()?;
                let mut cmd = u32::from(byte);
                if idx + 1 == write_buf.len() && read_buf.is_empty() {
                    cmd |= IC_DATA_CMD_STOP;
                }
                self.mmio.write32(IC_DATA_CMD, cmd)?;
            }

            let read_len = read_buf.len();
            for (idx, dst) in read_buf.iter_mut().enumerate() {
                self.wait_tx_not_full()?;
                let mut cmd = IC_DATA_CMD_READ;
                if idx == 0 && !write_buf.is_empty() {
                    cmd |= IC_DATA_CMD_RESTART;
                }
                if idx + 1 == read_len {
                    cmd |= IC_DATA_CMD_STOP;
                }
                self.mmio.write32(IC_DATA_CMD, cmd)?;
                self.wait_rx_not_empty()?;
                *dst = (self.mmio.read32(IC_DATA_CMD)? & 0xFF) as u8;
            }

            self.wait_idle()
        })();

        let _ = self.set_enabled(false);
        res
    }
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
            }
        }
    }

    impl I2cMmio for MockDwMmio {
        fn len(&self) -> usize {
            self.len
        }

        fn read32(&self, offset: usize) -> Result<u32, I2cError> {
            match offset {
                IC_COMP_TYPE => Ok(DW_IC_COMP_TYPE_VALUE),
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
                IC_ENABLE => *self.enabled.borrow_mut() = value & 1,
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
}
