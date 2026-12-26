// SPDX-License-Identifier: Apache-2.0
//! Runtime xHCI USB-Ethernet (`CDC-ECM`, `CDC-NCM`, `RNDIS`, `RTL8152/8153/8156`,
//! `AX88179/178A`) initialization, EP0 control handshake, and Bulk IN/OUT Ethernet
//! frame transport (`#![forbid(unsafe_code)]`).

use alloc::{collections::VecDeque, vec::Vec};
use core::sync::atomic::{Ordering, fence};
use rustic_sdk::{hw::DmaBuffer, runtime as sdk_runtime};

use crate::{
    driver::{DriverError, ProducerRing, XhciDriver},
    net_proto::{
        MAX_ETH_FRAME_BYTES, MIN_ETH_FRAME_BYTES, NET_STATUS_BOUNDS, NET_STATUS_IO,
        USB_NET_PROTO_UNKNOWN,
    },
    protocol::{
        CC_SHORT_PACKET, CC_SUCCESS, CTRL_DATA_OFFSET, EP_TYPE_BULK_IN, EP_TYPE_BULK_OUT,
        INPUT_CTX_OFFSET, PAGE_BYTES, TRB_TYPE_TRANSFER_EVENT, Trb, dci_in, dci_out,
    },
    usb_net::{
        OID_802_3_CURRENT_ADDRESS, OID_802_3_PERMANENT_ADDRESS, OID_GEN_CURRENT_PACKET_FILTER,
        RNDIS_PACKET_FILTER_DEFAULT, USB_CDC_GET_ENCAPSULATED_RESPONSE,
        USB_CDC_SEND_ENCAPSULATED_COMMAND, UsbNetConfig, UsbNetProtocol,
        rndis_decode_init_complete, rndis_decode_query_mac, rndis_decode_set_complete,
        rndis_encode_init, rndis_encode_query, rndis_encode_set_u32, rndis_unwrap_packets,
        rndis_wrap_packet,
    },
    usb_net_ext::{
        AX88179_MAC_NODE_ID, AX88179_MAC_RX_CTL, AX88179_RX_CTL_DEFAULT, RTL8152_CR_RE_TE,
        RTL8152_MCU_TYPE_PLA, RTL8152_PLA_CR, RTL8152_PLA_IDR, RTL8152_PLA_RCR,
        RTL8152_RCR_DEFAULT, USB_CDC_NCM_GET_NTB_PARAMETERS, USB_CDC_NCM_SET_NTB_FORMAT,
        USB_CDC_NCM_SET_NTB_INPUT_SIZE, ax88179_mac_read_setup, ax88179_mac_write_setup,
        ax88179_unwrap_rx, ax88179_wrap_tx, ncm_decode_ntb_parameters, ncm_unwrap_ntb,
        ncm_wrap_ntb16, rtl8152_ocp_read_setup, rtl8152_ocp_write_setup, rtl8152_unwrap_rx,
        rtl8152_wrap_tx,
    },
};

pub(crate) const USB_NET_DMA_PAGES: u64 = 6;
pub(crate) const USB_NET_OUT_RING_OFF: usize = 0x0000;
pub(crate) const USB_NET_IN_RING_OFF: usize = 0x0400;
pub(crate) const USB_NET_TX_BUF_OFF: usize = PAGE_BYTES;
pub(crate) const USB_NET_RX_BASE_OFF: usize = 2 * PAGE_BYTES;
pub(crate) const USB_NET_RX_SLOTS: usize = 8;
pub(crate) const USB_NET_RX_SLOT_BYTES: usize = 2048;
pub(crate) const MAX_NET_RX_QUEUE: usize = 64;
const MAX_CFG_DESC_BYTES: usize = 512;
const RNDIS_CTRL_RESP_BYTES: usize = 128;

pub(crate) struct UsbNetDevice {
    pub(crate) dma: DmaBuffer,
    pub(crate) slot_id: u8,
    pub(crate) port_id: u8,
    pub(crate) protocol: UsbNetProtocol,
    pub(crate) dci_o: u8,
    pub(crate) dci_i: u8,
    pub(crate) bulk_out_mps: u16,
    pub(crate) mac: [u8; 6],
    pub(crate) out_ring: ProducerRing,
    pub(crate) in_ring: ProducerRing,
    pub(crate) rx_trb_phys: [u64; USB_NET_RX_SLOTS],
    pub(crate) rx_queue: VecDeque<Vec<u8>>,
    pub(crate) ncm_seq: u16,
}

impl XhciDriver {
    /// Reads a complete USB Configuration Descriptor bundle (up to 512 bytes) by first
    /// querying the 9-byte header for `wTotalLength` and then fetching exact length.
    pub(crate) fn read_config_descriptor(
        &mut self,
        slot_id: u8,
        ep0_ring: &mut ProducerRing,
        cfg_idx: u8,
    ) -> Result<Vec<u8>, DriverError> {
        for off in (0..MAX_CFG_DESC_BYTES).step_by(8) {
            let _ = self.dma.write64(CTRL_DATA_OFFSET + off, 0);
        }
        let get_hdr = [0x80, 0x06, cfg_idx, 0x02, 0x00, 0x00, 9, 0x00];
        self.control_transfer(slot_id, ep0_ring, get_hdr, Some(9))
            .map_err(|_| DriverError::Hardware(20))?;
        let mut hdr = [0u8; 9];
        for (i, b) in hdr.iter_mut().enumerate() {
            *b = self
                .dma
                .read8(CTRL_DATA_OFFSET + i)
                .map_err(|_| DriverError::Hardware(21))?;
        }
        let total = usize::from(u16::from_le_bytes([hdr[2], hdr[3]])).clamp(9, MAX_CFG_DESC_BYTES);
        let len_le = (total as u16).to_le_bytes();
        let get_full = [0x80, 0x06, cfg_idx, 0x02, 0x00, 0x00, len_le[0], len_le[1]];
        self.control_transfer(slot_id, ep0_ring, get_full, Some(total as u32))
            .map_err(|_| DriverError::Hardware(20))?;
        let mut cfg = Vec::with_capacity(total);
        for i in 0..total {
            cfg.push(
                self.dma
                    .read8(CTRL_DATA_OFFSET + i)
                    .map_err(|_| DriverError::Hardware(21))?,
            );
        }
        Ok(cfg)
    }

    /// Issues an EP0 USB Control Transfer with a host-to-device Data OUT stage (`TRT = 2`).
    pub(crate) fn control_transfer_out(
        &mut self,
        slot_id: u8,
        ep0_ring: &mut ProducerRing,
        setup: [u8; 8],
        out_data: &[u8],
    ) -> Result<(), DriverError> {
        if out_data.len() > MAX_CFG_DESC_BYTES {
            return Err(DriverError::Protocol(8));
        }
        for (i, &b) in out_data.iter().enumerate() {
            self.dma
                .write8(CTRL_DATA_OFFSET + i, b)
                .map_err(|_| DriverError::Hardware(28))?;
        }
        let _ = ep0_ring.push(&self.dma, Trb::setup_stage(setup, 2, ep0_ring.cycle))?;
        let data_phys = self.dma.phys() + CTRL_DATA_OFFSET as u64;
        let _ = ep0_ring.push(
            &self.dma,
            Trb::data_stage(data_phys, out_data.len() as u32, false, ep0_ring.cycle),
        )?;
        // Status stage is IN (true) after an OUT Data stage.
        let status_phys = ep0_ring.push(&self.dma, Trb::status_stage(true, ep0_ring.cycle))?;
        fence(Ordering::SeqCst);

        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(28))?;
        bar0.write32(self.db_base + usize::from(slot_id) * 4, 1)
            .map_err(|_| DriverError::Hardware(28))?;

        let _ = self.wait_for_event(|ev| {
            let cc = ev.completion_code();
            ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                && ev.slot_id() == slot_id
                && ev.endpoint_id() == 1
                && (ev.param == status_phys || (cc != CC_SUCCESS && cc != CC_SHORT_PACKET))
        })?;
        Ok(())
    }

    fn rndis_control_exchange(
        &mut self,
        slot_id: u8,
        ep0_ring: &mut ProducerRing,
        comm_iface: u8,
        cmd: &[u8],
        resp_out: &mut [u8],
    ) -> Result<(), DriverError> {
        let len_le = (cmd.len() as u16).to_le_bytes();
        let send_setup = [
            0x21,
            USB_CDC_SEND_ENCAPSULATED_COMMAND,
            0x00,
            0x00,
            comm_iface,
            0x00,
            len_le[0],
            len_le[1],
        ];
        self.control_transfer_out(slot_id, ep0_ring, send_setup, cmd)?;

        for off in (0..resp_out.len().min(MAX_CFG_DESC_BYTES)).step_by(8) {
            let _ = self.dma.write64(CTRL_DATA_OFFSET + off, 0);
        }
        let rlen_le = (resp_out.len() as u16).to_le_bytes();
        let get_setup = [
            0xA1,
            USB_CDC_GET_ENCAPSULATED_RESPONSE,
            0x00,
            0x00,
            comm_iface,
            0x00,
            rlen_le[0],
            rlen_le[1],
        ];
        // Some RNDIS adapters briefly NAK/stall while preparing the encapsulated reply.
        let mut ok = false;
        for _ in 0..4 {
            if self
                .control_transfer(slot_id, ep0_ring, get_setup, Some(resp_out.len() as u32))
                .is_ok()
            {
                ok = true;
                break;
            }
            let _ = sdk_runtime::clock();
        }
        if !ok {
            return Err(DriverError::Hardware(35));
        }
        for (i, dst) in resp_out.iter_mut().enumerate() {
            *dst = self.dma.read8(CTRL_DATA_OFFSET + i).unwrap_or(0);
        }
        Ok(())
    }

    /// Executes the MS-RNDIS 1.0 control-plane handshake (`INIT` -> `QUERY MAC` -> `SET FILTER`).
    fn rndis_handshake(
        &mut self,
        slot_id: u8,
        ep0_ring: &mut ProducerRing,
        comm_iface: u8,
    ) -> Result<Option<[u8; 6]>, DriverError> {
        let mut resp = [0u8; RNDIS_CTRL_RESP_BYTES];

        // 1. REMOTE_NDIS_INITIALIZE_MSG
        let init_cmd = rndis_encode_init(1, USB_NET_RX_SLOT_BYTES as u32);
        self.rndis_control_exchange(slot_id, ep0_ring, comm_iface, &init_cmd, &mut resp)?;
        if rndis_decode_init_complete(&resp, 1).is_none() {
            return Err(DriverError::Protocol(9));
        }

        // 2. Query hardware Ethernet MAC (`OID_802_3_CURRENT_ADDRESS`, fallback permanent).
        let mut mac = None;
        for (req_id, oid) in [
            (2u32, OID_802_3_CURRENT_ADDRESS),
            (3u32, OID_802_3_PERMANENT_ADDRESS),
        ] {
            resp.fill(0);
            let q = rndis_encode_query(req_id, oid);
            if self
                .rndis_control_exchange(slot_id, ep0_ring, comm_iface, &q, &mut resp)
                .is_ok()
                && let Some(parsed) = rndis_decode_query_mac(&resp, req_id)
                && parsed != [0u8; 6]
            {
                mac = Some(parsed);
                break;
            }
        }

        // 3. Enable Ethernet RX packet reception (`OID_GEN_CURRENT_PACKET_FILTER`).
        resp.fill(0);
        let set_filter = rndis_encode_set_u32(
            4,
            OID_GEN_CURRENT_PACKET_FILTER,
            RNDIS_PACKET_FILTER_DEFAULT,
        );
        self.rndis_control_exchange(slot_id, ep0_ring, comm_iface, &set_filter, &mut resp)?;
        if !rndis_decode_set_complete(&resp, 4) {
            return Err(DriverError::Protocol(10));
        }
        Ok(mac)
    }

    pub(crate) fn init_usb_net(
        &mut self,
        slot_id: u8,
        port_id: u8,
        out_ctx_off: usize,
        ep0_ring: &mut ProducerRing,
        usb_net: UsbNetConfig,
        mut mac: [u8; 6],
    ) -> Result<(), DriverError> {
        // 1. Activate USB-Ethernet configuration and Bulk-capable Data alternate setting.
        let set_cfg = [
            0x00,
            0x09,
            usb_net.config_value,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        self.control_transfer(slot_id, ep0_ring, set_cfg, None)
            .map_err(|_| DriverError::Hardware(34))?;

        if usb_net.data_alt != 0 {
            let set_iface = [
                0x01,
                0x0b,
                usb_net.data_alt,
                0x00,
                usb_net.data_iface,
                0x00,
                0x00,
                0x00,
            ];
            self.control_transfer(slot_id, ep0_ring, set_iface, None)
                .map_err(|_| DriverError::Hardware(35))?;
        }

        match usb_net.protocol {
            UsbNetProtocol::CdcEcm => {
                // Best-effort CDC-ECM SET_ETHERNET_PACKET_FILTER (Directed + Broadcast + Multicast + Promiscuous).
                let set_filter = [0x21, 0x43, 0x0f, 0x00, usb_net.comm_iface, 0x00, 0x00, 0x00];
                let _ = self.control_transfer(slot_id, ep0_ring, set_filter, None);
            }
            UsbNetProtocol::CdcNcm => {
                // Best-effort CDC-NCM 1.0 setup: inspect NTB parameters, select NTB-16, set 2 KiB
                // NTB input size matching our RX slots, and enable Ethernet packet reception.
                let get_params = [
                    0xA1,
                    USB_CDC_NCM_GET_NTB_PARAMETERS,
                    0x00,
                    0x00,
                    usb_net.comm_iface,
                    0x00,
                    28,
                    0x00,
                ];
                if self
                    .control_transfer(slot_id, ep0_ring, get_params, Some(28))
                    .is_ok()
                {
                    let mut pbuf = [0u8; 28];
                    for (i, dst) in pbuf.iter_mut().enumerate() {
                        *dst = self.dma.read8(CTRL_DATA_OFFSET + i).unwrap_or(0);
                    }
                    let _ = ncm_decode_ntb_parameters(&pbuf);
                }
                let set_fmt = [
                    0x21,
                    USB_CDC_NCM_SET_NTB_FORMAT,
                    0x00,
                    0x00, // NTB-16
                    usb_net.comm_iface,
                    0x00,
                    0x00,
                    0x00,
                ];
                let _ = self.control_transfer(slot_id, ep0_ring, set_fmt, None);
                let set_in_sz = [
                    0x21,
                    USB_CDC_NCM_SET_NTB_INPUT_SIZE,
                    0x00,
                    0x00,
                    usb_net.comm_iface,
                    0x00,
                    0x04,
                    0x00,
                ];
                let _ = self.control_transfer_out(
                    slot_id,
                    ep0_ring,
                    set_in_sz,
                    &(USB_NET_RX_SLOT_BYTES as u32).to_le_bytes(),
                );
                let set_filter = [0x21, 0x43, 0x0f, 0x00, usb_net.comm_iface, 0x00, 0x00, 0x00];
                let _ = self.control_transfer(slot_id, ep0_ring, set_filter, None);
            }
            UsbNetProtocol::Rndis => {
                if let Some(rndis_mac) =
                    self.rndis_handshake(slot_id, ep0_ring, usb_net.comm_iface)?
                {
                    mac = rndis_mac;
                    self.usb_net_mac = rndis_mac;
                }
            }
            UsbNetProtocol::Rtl8152 => {
                // Read 6-byte hardware MAC from PLA_IDR (`0xC000`), configure RCR, enable RX/TX.
                let mac_setup = rtl8152_ocp_read_setup(RTL8152_PLA_IDR, RTL8152_MCU_TYPE_PLA, 6);
                if self
                    .control_transfer(slot_id, ep0_ring, mac_setup, Some(6))
                    .is_ok()
                {
                    let mut rtl_mac = [0u8; 6];
                    for (i, dst) in rtl_mac.iter_mut().enumerate() {
                        *dst = self.dma.read8(CTRL_DATA_OFFSET + i).unwrap_or(0);
                    }
                    if rtl_mac != [0u8; 6] {
                        mac = rtl_mac;
                        self.usb_net_mac = rtl_mac;
                    }
                }
                let rcr_setup =
                    rtl8152_ocp_write_setup(RTL8152_PLA_RCR, RTL8152_MCU_TYPE_PLA, 0x0F, 4);
                let _ = self.control_transfer_out(
                    slot_id,
                    ep0_ring,
                    rcr_setup,
                    &RTL8152_RCR_DEFAULT.to_le_bytes(),
                );
                let cr_setup =
                    rtl8152_ocp_write_setup(RTL8152_PLA_CR, RTL8152_MCU_TYPE_PLA, 0x01, 1);
                let _ = self.control_transfer_out(slot_id, ep0_ring, cr_setup, &[RTL8152_CR_RE_TE]);
            }
            UsbNetProtocol::Ax88179 => {
                // Read 6-byte hardware MAC from AX_NODE_ID (`0x10`) and enable RX in AX_RX_CTL.
                let mac_setup = ax88179_mac_read_setup(AX88179_MAC_NODE_ID, 6);
                if self
                    .control_transfer(slot_id, ep0_ring, mac_setup, Some(6))
                    .is_ok()
                {
                    let mut ax_mac = [0u8; 6];
                    for (i, dst) in ax_mac.iter_mut().enumerate() {
                        *dst = self.dma.read8(CTRL_DATA_OFFSET + i).unwrap_or(0);
                    }
                    if ax_mac != [0u8; 6] {
                        mac = ax_mac;
                        self.usb_net_mac = ax_mac;
                    }
                }
                let rx_ctl_setup = ax88179_mac_write_setup(AX88179_MAC_RX_CTL, 2);
                let _ = self.control_transfer_out(
                    slot_id,
                    ep0_ring,
                    rx_ctl_setup,
                    &AX88179_RX_CTL_DEFAULT.to_le_bytes(),
                );
            }
        }

        // 2. Allocate dedicated 6-page (24 KiB) DMA pool for Bulk rings + TX + 8x2KiB RX slots.
        let net_dma = DmaBuffer::alloc(USB_NET_DMA_PAGES).map_err(|_| DriverError::Hardware(36))?;
        for off in (0..(USB_NET_DMA_PAGES as usize) * PAGE_BYTES).step_by(8) {
            let _ = net_dma.write64(off, 0);
        }
        let net_phys = net_dma.phys();

        let dci_o = dci_out(usb_net.bulk_out_ep);
        let dci_i = dci_in(usb_net.bulk_in_ep);
        let max_dci = dci_o.max(dci_i);

        for off in (0..PAGE_BYTES).step_by(8) {
            let _ = self.dma.write64(INPUT_CTX_OFFSET + off, 0);
        }
        let add_flags = 1u32 | (1u32 << dci_o) | (1u32 << dci_i);
        self.dma
            .write32(INPUT_CTX_OFFSET + 4, add_flags)
            .map_err(|_| DriverError::Hardware(36))?;

        let slot_ctx_off = INPUT_CTX_OFFSET + self.ctx_size;
        let out_dw0 = self
            .dma
            .read32(out_ctx_off)
            .map_err(|_| DriverError::Hardware(36))?;
        let out_dw1 = self
            .dma
            .read32(out_ctx_off + 4)
            .map_err(|_| DriverError::Hardware(36))?;
        let updated_dw0 = (out_dw0 & !(0x1f << 27)) | (u32::from(max_dci) << 27);
        self.dma
            .write32(slot_ctx_off, updated_dw0)
            .map_err(|_| DriverError::Hardware(36))?;
        self.dma
            .write32(slot_ctx_off + 4, out_dw1)
            .map_err(|_| DriverError::Hardware(36))?;

        let out_mps = usb_net.bulk_out_mps.clamp(8, 1024);
        let out_ep_off = INPUT_CTX_OFFSET + (usize::from(dci_o) + 1) * self.ctx_size;
        self.dma
            .write32(
                out_ep_off + 4,
                (u32::from(out_mps) << 16) | (EP_TYPE_BULK_OUT << 3) | (3 << 1),
            )
            .map_err(|_| DriverError::Hardware(36))?;
        self.dma
            .write64(out_ep_off + 8, (net_phys + USB_NET_OUT_RING_OFF as u64) | 1)
            .map_err(|_| DriverError::Hardware(36))?;
        self.dma
            .write32(out_ep_off + 16, 1560)
            .map_err(|_| DriverError::Hardware(36))?;

        let in_mps = usb_net.bulk_in_mps.clamp(8, 1024);
        let in_ep_off = INPUT_CTX_OFFSET + (usize::from(dci_i) + 1) * self.ctx_size;
        self.dma
            .write32(
                in_ep_off + 4,
                (u32::from(in_mps) << 16) | (EP_TYPE_BULK_IN << 3) | (3 << 1),
            )
            .map_err(|_| DriverError::Hardware(36))?;
        self.dma
            .write64(in_ep_off + 8, (net_phys + USB_NET_IN_RING_OFF as u64) | 1)
            .map_err(|_| DriverError::Hardware(36))?;
        self.dma
            .write32(in_ep_off + 16, 1560)
            .map_err(|_| DriverError::Hardware(36))?;

        let _ = self
            .run_command(Trb::configure_endpoint(
                self.dma.phys() + INPUT_CTX_OFFSET as u64,
                slot_id,
                self.cmd_ring.cycle,
            ))
            .map_err(|_| DriverError::Hardware(37))?;

        let out_ring = ProducerRing::new(USB_NET_OUT_RING_OFF);
        let mut in_ring = ProducerRing::new(USB_NET_IN_RING_OFF);
        let mut rx_trb_phys = [0u64; USB_NET_RX_SLOTS];

        // 3. Pre-post 8 pipelined 2048-byte Bulk IN TRBs for incoming CDC-ECM / RNDIS frames.
        for (slot, phys_slot) in rx_trb_phys.iter_mut().enumerate() {
            let buf_phys = net_phys + (USB_NET_RX_BASE_OFF + slot * USB_NET_RX_SLOT_BYTES) as u64;
            let trb = Trb::normal_in(buf_phys, USB_NET_RX_SLOT_BYTES as u32, in_ring.cycle);
            *phys_slot = in_ring.push(&net_dma, trb)?;
        }
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(DriverError::Hardware(37))?;
        bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_i))
            .map_err(|_| DriverError::Hardware(37))?;

        self.usb_net_dev = Some(UsbNetDevice {
            dma: net_dma,
            slot_id,
            port_id,
            protocol: usb_net.protocol,
            dci_o,
            dci_i,
            bulk_out_mps: out_mps,
            mac,
            out_ring,
            in_ring,
            rx_trb_phys,
            rx_queue: VecDeque::with_capacity(MAX_NET_RX_QUEUE),
            ncm_seq: 0,
        });
        Ok(())
    }

    pub fn usb_net_mac_active(&self) -> Option<[u8; 6]> {
        self.usb_net_dev.as_ref().map(|d| d.mac)
    }

    pub fn usb_net_protocol_wire(&self) -> u64 {
        self.usb_net_dev
            .as_ref()
            .map_or(USB_NET_PROTO_UNKNOWN, |d| d.protocol.wire_code())
    }

    pub fn usb_net_send_frame(&mut self, frame: &[u8]) -> Result<(), u64> {
        if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&frame.len()) {
            return Err(NET_STATUS_BOUNDS);
        }
        let (protocol, ncm_seq) = {
            let net = self.usb_net_dev.as_mut().ok_or(NET_STATUS_IO)?;
            let seq = net.ncm_seq;
            if net.protocol == UsbNetProtocol::CdcNcm {
                net.ncm_seq = net.ncm_seq.wrapping_add(1);
            }
            (net.protocol, seq)
        };
        let wrapped;
        let wire_bytes: &[u8] = match protocol {
            UsbNetProtocol::CdcEcm => frame,
            UsbNetProtocol::Rndis => {
                wrapped = rndis_wrap_packet(frame).ok_or(NET_STATUS_BOUNDS)?;
                &wrapped
            }
            UsbNetProtocol::CdcNcm => {
                wrapped = ncm_wrap_ntb16(frame, ncm_seq).ok_or(NET_STATUS_BOUNDS)?;
                &wrapped
            }
            UsbNetProtocol::Rtl8152 => {
                wrapped = rtl8152_wrap_tx(frame).ok_or(NET_STATUS_BOUNDS)?;
                &wrapped
            }
            UsbNetProtocol::Ax88179 => {
                wrapped = ax88179_wrap_tx(frame).ok_or(NET_STATUS_BOUNDS)?;
                &wrapped
            }
        };
        if wire_bytes.len() > PAGE_BYTES {
            return Err(NET_STATUS_BOUNDS);
        }

        let (slot_id, dci_o, needs_zlp, tx_phys_addr, trb_phys) = {
            let net = self.usb_net_dev.as_mut().ok_or(NET_STATUS_IO)?;
            for (i, &b) in wire_bytes.iter().enumerate() {
                net.dma
                    .write8(USB_NET_TX_BUF_OFF + i, b)
                    .map_err(|_| NET_STATUS_IO)?;
            }
            let tx_phys_addr = net.dma.phys() + USB_NET_TX_BUF_OFF as u64;
            let tx_trb = Trb::normal_out(tx_phys_addr, wire_bytes.len() as u32, net.out_ring.cycle);
            let trb_phys = net
                .out_ring
                .push(&net.dma, tx_trb)
                .map_err(|_| NET_STATUS_IO)?;
            let needs_zlp = net.bulk_out_mps > 0
                && wire_bytes
                    .len()
                    .is_multiple_of(usize::from(net.bulk_out_mps));
            (net.slot_id, net.dci_o, needs_zlp, tx_phys_addr, trb_phys)
        };
        fence(Ordering::SeqCst);
        let bar0 = self.bar0.as_ref().ok_or(NET_STATUS_IO)?;
        bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_o))
            .map_err(|_| NET_STATUS_IO)?;
        let _ = self
            .wait_for_event(|ev| {
                ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                    && ev.slot_id() == slot_id
                    && ev.endpoint_id() == dci_o
                    && ev.param == trb_phys
            })
            .map_err(|_| NET_STATUS_IO)?;

        // USB CDC-ECM / RNDIS framing: append a Zero-Length Packet when exact multiple of MPS.
        if needs_zlp {
            let zlp_phys = {
                let net = self.usb_net_dev.as_mut().ok_or(NET_STATUS_IO)?;
                let zlp = Trb::normal_out(tx_phys_addr, 0, net.out_ring.cycle);
                net.out_ring
                    .push(&net.dma, zlp)
                    .map_err(|_| NET_STATUS_IO)?
            };
            fence(Ordering::SeqCst);
            let bar0 = self.bar0.as_ref().ok_or(NET_STATUS_IO)?;
            bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci_o))
                .map_err(|_| NET_STATUS_IO)?;
            let _ = self
                .wait_for_event(|ev| {
                    ev.trb_type() == TRB_TYPE_TRANSFER_EVENT
                        && ev.slot_id() == slot_id
                        && ev.endpoint_id() == dci_o
                        && ev.param == zlp_phys
                })
                .map_err(|_| NET_STATUS_IO)?;
        }
        Ok(())
    }

    pub fn usb_net_recv_frame(&mut self, timeout_ticks: u64) -> Option<Vec<u8>> {
        self.poll_all();
        if let Some(frame) = self
            .usb_net_dev
            .as_mut()
            .and_then(|d| d.rx_queue.pop_front())
        {
            return Some(frame);
        }
        if timeout_ticks == 0 {
            return None;
        }
        let deadline = sdk_runtime::clock().saturating_add(timeout_ticks);
        while sdk_runtime::clock() < deadline {
            self.poll_all();
            if let Some(frame) = self
                .usb_net_dev
                .as_mut()
                .and_then(|d| d.rx_queue.pop_front())
            {
                return Some(frame);
            }
            core::hint::spin_loop();
        }
        None
    }

    /// Consumes a Bulk IN Transfer Event belonging to the active USB-Ethernet device,
    /// decoding either a raw CDC-ECM Ethernet frame or coalesced RNDIS packets and
    /// immediately re-arming the Bulk IN TRB.
    pub(crate) fn handle_usb_net_rx_event(
        &mut self,
        slot_id: u8,
        dci: u8,
        cc: u8,
        trb_phys: u64,
        status: u32,
    ) -> bool {
        let Some(net) = self.usb_net_dev.as_mut() else {
            return false;
        };
        if net.slot_id != slot_id || net.dci_i != dci {
            return false;
        }
        if let Some(slot_idx) = net.rx_trb_phys.iter().position(|&p| p == trb_phys) {
            if cc == CC_SUCCESS || cc == CC_SHORT_PACKET {
                let residual = (status & 0x00FF_FFFF) as usize;
                let actual = USB_NET_RX_SLOT_BYTES.saturating_sub(residual);
                let base = USB_NET_RX_BASE_OFF + slot_idx * USB_NET_RX_SLOT_BYTES;
                if (MIN_ETH_FRAME_BYTES..=USB_NET_RX_SLOT_BYTES).contains(&actual) {
                    let mut raw = Vec::with_capacity(actual);
                    let mut ok = true;
                    for i in 0..actual {
                        match net.dma.read8(base + i) {
                            Ok(b) => raw.push(b),
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        match net.protocol {
                            UsbNetProtocol::CdcEcm => {
                                if (MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&raw.len())
                                {
                                    if net.rx_queue.len() >= MAX_NET_RX_QUEUE {
                                        let _ = net.rx_queue.pop_front();
                                    }
                                    net.rx_queue.push_back(raw);
                                }
                            }
                            UsbNetProtocol::Rndis
                            | UsbNetProtocol::CdcNcm
                            | UsbNetProtocol::Rtl8152
                            | UsbNetProtocol::Ax88179 => {
                                let mut frames = Vec::new();
                                match net.protocol {
                                    UsbNetProtocol::Rndis => {
                                        rndis_unwrap_packets(&raw, &mut frames);
                                    }
                                    UsbNetProtocol::CdcNcm => {
                                        ncm_unwrap_ntb(&raw, &mut frames);
                                    }
                                    UsbNetProtocol::Rtl8152 => {
                                        rtl8152_unwrap_rx(&raw, &mut frames);
                                    }
                                    UsbNetProtocol::Ax88179 => {
                                        ax88179_unwrap_rx(&raw, false, &mut frames);
                                    }
                                    UsbNetProtocol::CdcEcm => {}
                                }
                                for frame in frames {
                                    if net.rx_queue.len() >= MAX_NET_RX_QUEUE {
                                        let _ = net.rx_queue.pop_front();
                                    }
                                    net.rx_queue.push_back(frame);
                                }
                            }
                        }
                    }
                }
            }
            let buf_phys =
                net.dma.phys() + (USB_NET_RX_BASE_OFF + slot_idx * USB_NET_RX_SLOT_BYTES) as u64;
            let trb = Trb::normal_in(buf_phys, USB_NET_RX_SLOT_BYTES as u32, net.in_ring.cycle);
            if let Ok(phys) = net.in_ring.push(&net.dma, trb) {
                net.rx_trb_phys[slot_idx] = phys;
                fence(Ordering::SeqCst);
                if let Some(bar0) = self.bar0.as_ref() {
                    let _ = bar0.write32(self.db_base + usize::from(slot_id) * 4, u32::from(dci));
                }
            }
        }
        true
    }
}
