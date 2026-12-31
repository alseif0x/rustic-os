// SPDX-License-Identifier: Apache-2.0
//! Ring-3 multi-endpoint IPC server loop for `apps/xhci-drv` (`#![forbid(unsafe_code)]`).
//!
//! Multiplexes the Input (`HID`), Block (`MSC BOT`), and Network (`USB-Ethernet`) IPC
//! endpoints over a single `XhciDriver` instance with bounded idle waits.

use rustic_sdk::{
    abi::ipc as ipc_abi,
    ipc::{Endpoint, Message},
    runtime as sdk_runtime,
    vmo::{Vmo, VmoMapping},
};

use crate::{
    block_proto::{
        BLK_STATUS_INVALID, BLK_STATUS_IO, BLK_STATUS_NO_VMO, BlockReply, BlockRequest,
        validate_io_range,
    },
    driver::XhciDriver,
    net_proto::{
        ETH_MTU, NET_STATUS_BOUNDS, NET_STATUS_INVALID, NET_STATUS_IO, NET_STATUS_NO_VMO, NetReply,
        NetRequest, validate_net_vmo_range,
    },
    protocol::{Reply, Request, STATUS_INVALID},
    uac::{AudioReply, AudioRequest, SND_STATUS_INVALID, SND_STATUS_IO},
    usb_net::pack_usb_net_word,
};

const IDLE_WAIT_TICKS: u64 = 10;
const SEND_REPLY_TIMEOUT_TICKS: u64 = 200;

struct AttachedVmo {
    vmo: Vmo,
    mapping: VmoMapping,
}

impl AttachedVmo {
    fn detach(self) {
        let _ = self.mapping.unmap();
        let _ = self.vmo.close();
    }
}

fn send_encoded_reply(
    endpoint: &Endpoint,
    correlation: u64,
    payload: &[u8],
) -> Result<(), rustic_sdk::Error> {
    let message = Message::new(correlation, payload)?;
    let deadline = sdk_runtime::clock().saturating_add(SEND_REPLY_TIMEOUT_TICKS);
    loop {
        match endpoint.send(&message) {
            Ok(()) => return Ok(()),
            Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                let now = sdk_runtime::clock();
                if now >= deadline {
                    return Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock));
                }
                sdk_runtime::wait_set(&[endpoint.token()], 2)
                    .map_err(|_| rustic_sdk::Error::Ipc(ipc_abi::Error::Closed))?;
                if sdk_runtime::clock() == now {
                    core::hint::spin_loop();
                }
            }
            Err(err) => return Err(err),
        }
    }
}

fn is_fatal_send_err(res: Result<(), rustic_sdk::Error>) -> bool {
    matches!(res, Err(err) if !matches!(err, rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)))
}

fn send_reply(
    endpoint: &Endpoint,
    correlation: u64,
    reply: Reply,
) -> Result<(), rustic_sdk::Error> {
    send_encoded_reply(endpoint, correlation, &reply.encode())
}

fn send_block_reply(
    endpoint: &Endpoint,
    correlation: u64,
    reply: BlockReply,
) -> Result<(), rustic_sdk::Error> {
    send_encoded_reply(endpoint, correlation, &reply.encode())
}

fn send_net_reply(
    endpoint: &Endpoint,
    correlation: u64,
    reply: NetReply,
) -> Result<(), rustic_sdk::Error> {
    send_encoded_reply(endpoint, correlation, &reply.encode())
}

fn send_audio_reply(
    endpoint: &Endpoint,
    correlation: u64,
    reply: AudioReply,
) -> Result<(), rustic_sdk::Error> {
    send_encoded_reply(endpoint, correlation, &reply.encode())
}

pub fn run(client_channel: u64, client_pid: u64, aux_channels: u64) -> u64 {
    let block_channel = aux_channels & 0xFFFF_FFFF;
    let net_channel = (aux_channels >> 32) & 0xFFFF;
    let audio_channel = aux_channels >> 48;
    if client_channel == 0 {
        if block_channel != 0 {
            let _ = Endpoint::from_bootstrap(block_channel).close();
        }
        if net_channel != 0 {
            let _ = Endpoint::from_bootstrap(net_channel).close();
        }
        if audio_channel != 0 {
            let _ = Endpoint::from_bootstrap(audio_channel).close();
        }
        return 1;
    }
    let mut input_ep = Some(Endpoint::from_bootstrap(client_channel));
    let mut block_ep = (block_channel != 0).then(|| Endpoint::from_bootstrap(block_channel));
    let mut net_ep = (net_channel != 0).then(|| Endpoint::from_bootstrap(net_channel));
    let mut audio_ep = (audio_channel != 0).then(|| Endpoint::from_bootstrap(audio_channel));

    let allow_empty = block_ep.is_some() || net_ep.is_some() || audio_ep.is_some();
    let mut driver = match XhciDriver::open(allow_empty) {
        Ok(d) => d,
        Err(err) => {
            if let Some(ep) = input_ep.take() {
                let _ = ep.close();
            }
            if let Some(ep) = block_ep.take() {
                let _ = ep.close();
            }
            if let Some(ep) = net_ep.take() {
                let _ = ep.close();
            }
            if let Some(ep) = audio_ep.take() {
                let _ = ep.close();
            }
            return err.exit_code();
        }
    };

    let mut block_vmo: Option<AttachedVmo> = None;
    let mut net_vmo: Option<AttachedVmo> = None;
    let mut audio_vmo: Option<AttachedVmo> = None;

    loop {
        driver.poll_all();

        let mut progressed = false;

        if let Some(ep) = input_ep.as_ref() {
            match ep.receive() {
                Ok(msg) => {
                    progressed = true;
                    let correlation = msg.correlation();
                    let close_input = if client_pid != 0 && msg.sender() != client_pid {
                        is_fatal_send_err(send_reply(ep, correlation, Reply::error(STATUS_INVALID)))
                    } else {
                        match Request::decode(msg.payload()) {
                            Err(_) => is_fatal_send_err(send_reply(
                                ep,
                                correlation,
                                Reply::error(STATUS_INVALID),
                            )),
                            Ok(Request::Info) => {
                                driver.poll_all();
                                driver.poll_hotplug();
                                let reply = Reply::info_full(
                                    driver.device_count(),
                                    driver.keyboard_count(),
                                    driver.pointer_count(),
                                    driver.msc_count,
                                    driver.msc_sectors,
                                    driver.msc_lba0_hash,
                                    pack_usb_net_word(driver.usb_net_count, driver.usb_net_mac),
                                );
                                is_fatal_send_err(send_reply(ep, correlation, reply))
                            }
                            Ok(Request::Poll) => {
                                let (events, count) = driver.drain_events();
                                is_fatal_send_err(send_reply(
                                    ep,
                                    correlation,
                                    Reply::events(&events[..count]),
                                ))
                            }
                            Ok(Request::Exit) => {
                                let _ = send_reply(ep, correlation, Reply::ok());
                                true
                            }
                        }
                    };
                    if close_input {
                        if let Some(done) = input_ep.take() {
                            let _ = done.close();
                        }
                        if block_vmo.is_none() && net_vmo.is_none() && audio_vmo.is_none() {
                            break;
                        }
                    }
                }
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {}
                Err(_) => {
                    if let Some(dead) = input_ep.take() {
                        let _ = dead.close();
                    }
                    if block_vmo.is_none() && net_vmo.is_none() && audio_vmo.is_none() {
                        break;
                    }
                }
            }
        }

        if let Some(ep) = block_ep.as_ref() {
            match ep.receive() {
                Ok(msg) => {
                    progressed = true;
                    let correlation = msg.correlation();
                    let req = match BlockRequest::decode(msg.payload()) {
                        Ok(r) => r,
                        Err(_) => {
                            if is_fatal_send_err(send_block_reply(
                                ep,
                                correlation,
                                BlockReply::error(BLK_STATUS_INVALID),
                            )) {
                                if let Some(dead) = block_ep.take() {
                                    let _ = dead.close();
                                }
                                if let Some(v) = block_vmo.take() {
                                    v.detach();
                                }
                            }
                            continue;
                        }
                    };
                    let mut close_block = false;
                    let reply = match req {
                        BlockRequest::AttachVmo { handle } => {
                            if let Some(prev) = block_vmo.take() {
                                prev.detach();
                            }
                            let vmo = Vmo::from_handle(handle);
                            match vmo.map(true) {
                                Ok(mapping) => {
                                    block_vmo = Some(AttachedVmo { vmo, mapping });
                                    BlockReply::ok()
                                }
                                Err(_) => {
                                    let _ = vmo.close();
                                    BlockReply::error(BLK_STATUS_INVALID)
                                }
                            }
                        }
                        BlockRequest::Geometry => {
                            driver.poll_hotplug();
                            let sectors = driver.msc_sectors_live();
                            if sectors > 0 {
                                BlockReply::geometry(sectors, false)
                            } else {
                                BlockReply::error(BLK_STATUS_IO)
                            }
                        }
                        BlockRequest::Read {
                            sector,
                            count,
                            vmo_offset,
                        } => {
                            let sectors = driver.msc_sectors_live();
                            if sectors == 0 {
                                BlockReply::error(BLK_STATUS_IO)
                            } else if let Some(ref mut attached) = block_vmo {
                                if let Some(slice) = attached.mapping.as_mut_slice() {
                                    match validate_io_range(
                                        sector,
                                        count,
                                        vmo_offset,
                                        sectors,
                                        slice.len(),
                                    ) {
                                        Ok((start, len)) => match driver.msc_read_sectors(
                                            sector,
                                            count,
                                            &mut slice[start..start + len],
                                        ) {
                                            Ok(()) => BlockReply::ok(),
                                            Err(st) => BlockReply::error(st),
                                        },
                                        Err(st) => BlockReply::error(st),
                                    }
                                } else {
                                    BlockReply::error(BLK_STATUS_NO_VMO)
                                }
                            } else {
                                BlockReply::error(BLK_STATUS_NO_VMO)
                            }
                        }
                        BlockRequest::Write {
                            sector,
                            count,
                            vmo_offset,
                        } => {
                            let sectors = driver.msc_sectors_live();
                            if sectors == 0 {
                                BlockReply::error(BLK_STATUS_IO)
                            } else if let Some(ref attached) = block_vmo {
                                let slice = attached.mapping.as_slice();
                                match validate_io_range(
                                    sector,
                                    count,
                                    vmo_offset,
                                    sectors,
                                    slice.len(),
                                ) {
                                    Ok((start, len)) => match driver.msc_write_sectors(
                                        sector,
                                        count,
                                        &slice[start..start + len],
                                    ) {
                                        Ok(()) => BlockReply::ok(),
                                        Err(st) => BlockReply::error(st),
                                    },
                                    Err(st) => BlockReply::error(st),
                                }
                            } else {
                                BlockReply::error(BLK_STATUS_NO_VMO)
                            }
                        }
                        BlockRequest::Flush => {
                            if driver.msc_sectors_live() > 0 {
                                BlockReply::ok()
                            } else {
                                BlockReply::error(BLK_STATUS_IO)
                            }
                        }
                        BlockRequest::Exit => {
                            close_block = true;
                            BlockReply::ok()
                        }
                    };
                    if is_fatal_send_err(send_block_reply(ep, correlation, reply)) || close_block {
                        if let Some(done) = block_ep.take() {
                            let _ = done.close();
                        }
                        if let Some(v) = block_vmo.take() {
                            v.detach();
                        }
                    }
                }
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {}
                Err(_) => {
                    if let Some(dead) = block_ep.take() {
                        let _ = dead.close();
                    }
                    if let Some(v) = block_vmo.take() {
                        v.detach();
                    }
                }
            }
        }

        if let Some(ep) = net_ep.as_ref() {
            match ep.receive() {
                Ok(msg) => {
                    progressed = true;
                    let correlation = msg.correlation();
                    let req = match NetRequest::decode(msg.payload()) {
                        Ok(r) => r,
                        Err(st) => {
                            if is_fatal_send_err(send_net_reply(
                                ep,
                                correlation,
                                NetReply::error(st),
                            )) {
                                if let Some(dead) = net_ep.take() {
                                    let _ = dead.close();
                                }
                                if let Some(v) = net_vmo.take() {
                                    v.detach();
                                }
                            }
                            continue;
                        }
                    };
                    let mut close_net = false;
                    let reply = match req {
                        NetRequest::AttachVmo { handle, bytes } => {
                            if let Some(prev) = net_vmo.take() {
                                prev.detach();
                            }
                            let vmo = Vmo::from_handle(handle);
                            match vmo.map(true) {
                                Ok(mapping) => {
                                    let mapped = mapping.len() as u64;
                                    if bytes != 0 && bytes > mapped {
                                        let _ = mapping.unmap();
                                        let _ = vmo.close();
                                        NetReply::error(NET_STATUS_BOUNDS)
                                    } else {
                                        let active = if bytes == 0 { mapped } else { bytes };
                                        net_vmo = Some(AttachedVmo { vmo, mapping });
                                        NetReply::with_w1(active)
                                    }
                                }
                                Err(_) => {
                                    let _ = vmo.close();
                                    NetReply::error(NET_STATUS_INVALID)
                                }
                            }
                        }
                        NetRequest::Info => match driver.usb_net_mac_active() {
                            Some(mac) => NetReply::info_with_proto(
                                mac,
                                ETH_MTU,
                                driver.usb_net_protocol_wire(),
                            ),
                            None => NetReply::error(NET_STATUS_IO),
                        },
                        NetRequest::SendFrame { vmo_offset, len } => {
                            if let Some(ref attached) = net_vmo {
                                let slice = attached.mapping.as_slice();
                                match validate_net_vmo_range(vmo_offset, len, slice.len()) {
                                    Ok((start, count)) => {
                                        match driver
                                            .usb_net_send_frame(&slice[start..start + count])
                                        {
                                            Ok(()) => NetReply::with_w1(count as u64),
                                            Err(st) => NetReply::error(st),
                                        }
                                    }
                                    Err(st) => NetReply::error(st),
                                }
                            } else {
                                NetReply::error(NET_STATUS_NO_VMO)
                            }
                        }
                        NetRequest::RecvFrame {
                            vmo_offset,
                            max_len,
                            timeout_ticks,
                        } => {
                            if let Some(ref mut attached) = net_vmo {
                                if let Some(slice) = attached.mapping.as_mut_slice() {
                                    match validate_net_vmo_range(vmo_offset, max_len, slice.len()) {
                                        Ok((start, cap)) => {
                                            match driver.usb_net_recv_frame(timeout_ticks) {
                                                Some(frame) => {
                                                    if frame.len() > cap {
                                                        NetReply::error(NET_STATUS_BOUNDS)
                                                    } else {
                                                        slice[start..start + frame.len()]
                                                            .copy_from_slice(&frame);
                                                        NetReply::with_w1(frame.len() as u64)
                                                    }
                                                }
                                                None => NetReply::with_w1(0),
                                            }
                                        }
                                        Err(st) => NetReply::error(st),
                                    }
                                } else {
                                    NetReply::error(NET_STATUS_NO_VMO)
                                }
                            } else {
                                NetReply::error(NET_STATUS_NO_VMO)
                            }
                        }
                        NetRequest::Exit => {
                            close_net = true;
                            NetReply::ok()
                        }
                    };
                    if is_fatal_send_err(send_net_reply(ep, correlation, reply)) || close_net {
                        if let Some(done) = net_ep.take() {
                            let _ = done.close();
                        }
                        if let Some(v) = net_vmo.take() {
                            v.detach();
                        }
                    }
                }
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {}
                Err(_) => {
                    if let Some(dead) = net_ep.take() {
                        let _ = dead.close();
                    }
                    if let Some(v) = net_vmo.take() {
                        v.detach();
                    }
                }
            }
        }

        if let Some(ep) = audio_ep.as_ref() {
            match ep.receive() {
                Ok(msg) => {
                    progressed = true;
                    let correlation = msg.correlation();
                    let req = match AudioRequest::decode(msg.payload()) {
                        Ok(r) => r,
                        Err(st) => {
                            if is_fatal_send_err(send_audio_reply(
                                ep,
                                correlation,
                                AudioReply::error(st),
                            )) {
                                if let Some(dead) = audio_ep.take() {
                                    let _ = dead.close();
                                }
                                if let Some(v) = audio_vmo.take() {
                                    v.detach();
                                }
                            }
                            continue;
                        }
                    };
                    let mut close_audio = false;
                    let reply = match req {
                        AudioRequest::Info => match driver.uac_info() {
                            Some(info) => AudioReply::info(info),
                            None => AudioReply::error(SND_STATUS_IO),
                        },
                        AudioRequest::SetVolume { level } => match driver.uac_set_volume(level) {
                            Ok(v) => AudioReply::volume(v),
                            Err(st) => AudioReply::error(st),
                        },
                        AudioRequest::PlayTone {
                            freq_hz,
                            duration_ms,
                        } => match driver.uac_play_tone(freq_hz, duration_ms) {
                            Ok((frames, tones)) => AudioReply::tone(frames, tones),
                            Err(st) => AudioReply::error(st),
                        },
                        AudioRequest::AttachVmo { handle, bytes } => {
                            if let Some(prev) = audio_vmo.take() {
                                prev.detach();
                            }
                            let vmo = Vmo::from_handle(handle);
                            match vmo.map(false) {
                                Ok(mapping) if (mapping.len() as u64) >= bytes => {
                                    audio_vmo = Some(AttachedVmo { vmo, mapping });
                                    AudioReply::ok()
                                }
                                Ok(mapping) => {
                                    let _ = mapping.unmap();
                                    let _ = vmo.close();
                                    AudioReply::error(SND_STATUS_INVALID)
                                }
                                Err(_) => {
                                    let _ = vmo.close();
                                    AudioReply::error(SND_STATUS_INVALID)
                                }
                            }
                        }
                        AudioRequest::PlayPcm { offset, byte_len } => {
                            if let Some(ref attached) = audio_vmo {
                                let slice = attached.mapping.as_slice();
                                let start = offset as usize;
                                let len = byte_len as usize;
                                match start.checked_add(len) {
                                    Some(end) if end <= slice.len() => {
                                        match driver.uac_play_pcm(&slice[start..end]) {
                                            Ok((frames, tones)) => AudioReply::tone(frames, tones),
                                            Err(st) => AudioReply::error(st),
                                        }
                                    }
                                    _ => AudioReply::error(SND_STATUS_INVALID),
                                }
                            } else {
                                AudioReply::error(SND_STATUS_INVALID)
                            }
                        }
                        AudioRequest::Exit => {
                            close_audio = true;
                            AudioReply::ok()
                        }
                    };
                    if is_fatal_send_err(send_audio_reply(ep, correlation, reply)) || close_audio {
                        if let Some(done) = audio_ep.take() {
                            let _ = done.close();
                        }
                        if let Some(v) = audio_vmo.take() {
                            v.detach();
                        }
                    }
                }
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {}
                Err(_) => {
                    if let Some(dead) = audio_ep.take() {
                        let _ = dead.close();
                    }
                    if let Some(v) = audio_vmo.take() {
                        v.detach();
                    }
                }
            }
        }

        if input_ep.is_none()
            && (block_ep.is_none() || block_vmo.is_none())
            && (net_ep.is_none() || net_vmo.is_none())
            && audio_ep.is_none()
        {
            break;
        }

        if !progressed {
            let mut wait_tokens = [0u64; 4];
            let mut n = 0usize;
            if let Some(ep) = input_ep.as_ref() {
                wait_tokens[n] = ep.token();
                n += 1;
            }
            if let Some(ep) = block_ep.as_ref() {
                wait_tokens[n] = ep.token();
                n += 1;
            }
            if let Some(ep) = net_ep.as_ref() {
                wait_tokens[n] = ep.token();
                n += 1;
            }
            if let Some(ep) = audio_ep.as_ref() {
                wait_tokens[n] = ep.token();
                n += 1;
            }
            if n == 0 {
                break;
            }
            if sdk_runtime::wait_set(&wait_tokens[..n], IDLE_WAIT_TICKS).is_err() {
                if n == 1 {
                    break;
                }
                // When waiting on multiple endpoints, re-poll receive() so only the closed
                // endpoint is retired without terminating surviving channels.
                continue;
            }
        }
    }

    if let Some(v) = audio_vmo.take() {
        v.detach();
    }
    if let Some(ep) = audio_ep.take() {
        let _ = ep.close();
    }
    if let Some(v) = net_vmo.take() {
        v.detach();
    }
    if let Some(ep) = net_ep.take() {
        let _ = ep.close();
    }
    if let Some(v) = block_vmo.take() {
        v.detach();
    }
    if let Some(ep) = block_ep.take() {
        let _ = ep.close();
    }
    if let Some(ep) = input_ep.take() {
        let _ = ep.close();
    }
    driver.shutdown();
    0
}
