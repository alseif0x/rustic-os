// SPDX-License-Identifier: Apache-2.0
//! RFC 4254 SSH Connection Protocol channel state, flow-control windowing,
//! PTY metadata, and high-level session events.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::SshError;
use crate::wire::{SshReader, SshWriter};

pub(crate) const SSH_MSG_GLOBAL_REQUEST: u8 = 80;
pub(crate) const SSH_MSG_REQUEST_SUCCESS: u8 = 81;
pub(crate) const SSH_MSG_REQUEST_FAILURE: u8 = 82;
pub(crate) const SSH_MSG_CHANNEL_OPEN: u8 = 90;
pub(crate) const SSH_MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
pub(crate) const SSH_MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
pub(crate) const SSH_MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
pub(crate) const SSH_MSG_CHANNEL_DATA: u8 = 94;
pub(crate) const SSH_MSG_CHANNEL_EXTENDED_DATA: u8 = 95;
pub(crate) const SSH_MSG_CHANNEL_EOF: u8 = 96;
pub(crate) const SSH_MSG_CHANNEL_CLOSE: u8 = 97;
pub(crate) const SSH_MSG_CHANNEL_REQUEST: u8 = 98;
pub(crate) const SSH_MSG_CHANNEL_SUCCESS: u8 = 99;
pub(crate) const SSH_MSG_CHANNEL_FAILURE: u8 = 100;

const MAX_OPEN_CHANNELS: usize = 8;
const LOCAL_INITIAL_WINDOW: u32 = 256 * 1024;
const LOCAL_MAX_PACKET: u32 = 32 * 1024;
const MIN_PEER_MAX_PACKET: u32 = 1024;
const MAX_CHANNEL_CHUNK: u32 = 32 * 1024;

const SSH_OPEN_UNKNOWN_CHANNEL_TYPE: u32 = 3;
const SSH_OPEN_RESOURCE_SHORTAGE: u32 = 4;

/// PTY parameters negotiated by a client `pty-req` channel request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PtyInfo {
    /// `TERM` environment variable value (e.g., `"xterm-256color"`).
    pub term: String,
    /// Terminal width in character columns.
    pub cols: u32,
    /// Terminal height in character rows.
    pub rows: u32,
    /// Terminal width in pixels (0 if unspecified).
    pub width_px: u32,
    /// Terminal height in pixels (0 if unspecified).
    pub height_px: u32,
}

/// High-level events emitted by [`crate::SshServerSession::feed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshEvent {
    /// Remote user successfully completed SSH authentication.
    Authenticated {
        /// Authenticated username.
        user: String,
    },
    /// Remote client requested one-shot command execution (`"exec"`).
    Exec {
        /// Local server channel ID.
        channel_id: u32,
        /// Authenticated username.
        user: String,
        /// Command line string requested by the client.
        command: String,
    },
    /// Remote client requested an interactive login shell (`"shell"`).
    ShellOpen {
        /// Local server channel ID.
        channel_id: u32,
        /// Authenticated username.
        user: String,
        /// PTY settings if `"pty-req"` preceded `"shell"`.
        pty: Option<PtyInfo>,
    },
    /// Remote client resized an active PTY (`"window-change"`).
    WindowChange {
        /// Local server channel ID.
        channel_id: u32,
        /// New width in character columns.
        cols: u32,
        /// New height in character rows.
        rows: u32,
    },
    /// Incoming stdin/payload data on an open SSH channel.
    ChannelData {
        /// Local server channel ID.
        channel_id: u32,
        /// Raw bytes received from the peer.
        data: Vec<u8>,
    },
    /// Peer signalled EOF on an open SSH channel.
    ChannelEof {
        /// Local server channel ID.
        channel_id: u32,
    },
    /// Peer closed an SSH channel (server has already echoed `CHANNEL_CLOSE`).
    ChannelClose {
        /// Local server channel ID.
        channel_id: u32,
    },
    /// Peer sent `SSH_MSG_DISCONNECT` and the session is now closed.
    Disconnected,
}

#[derive(Clone, Debug)]
struct ChannelState {
    local_id: u32,
    peer_id: u32,
    peer_window: u32,
    peer_max_packet: u32,
    local_window: u32,
    pty: Option<PtyInfo>,
    pending_tx: Vec<u8>,
    eof_sent: bool,
    close_sent: bool,
    eof_received: bool,
    close_received: bool,
}

/// Manages active RFC 4254 session channels and per-channel flow-control state.
#[derive(Clone, Debug, Default)]
pub(crate) struct ChannelTable {
    next_channel_id: u32,
    channels: Vec<ChannelState>,
}

impl ChannelTable {
    pub(crate) const fn new() -> Self {
        Self {
            next_channel_id: 0,
            channels: Vec::new(),
        }
    }

    pub(crate) fn handle_global_request(
        body: &[u8],
        out_packets: &mut Vec<Vec<u8>>,
    ) -> Result<(), SshError> {
        let mut r = SshReader::new(body);
        let req_name = r.read_str()?;
        let want_reply = r.read_bool()?;
        if want_reply {
            let reply = if req_name == "keepalive@openssh.com" {
                SSH_MSG_REQUEST_SUCCESS
            } else {
                SSH_MSG_REQUEST_FAILURE
            };
            out_packets.push(alloc::vec![reply]);
        }
        Ok(())
    }

    pub(crate) fn handle_open(
        &mut self,
        body: &[u8],
        out_packets: &mut Vec<Vec<u8>>,
    ) -> Result<(), SshError> {
        let mut r = SshReader::new(body);
        let chan_type = r.read_str()?;
        let peer_channel = r.read_u32()?;
        let peer_window = r.read_u32()?;
        let peer_max_packet = r.read_u32()?;

        if chan_type != "session" {
            out_packets.push(build_channel_open_failure(
                peer_channel,
                SSH_OPEN_UNKNOWN_CHANNEL_TYPE,
                "only session channels are supported",
            ));
            return Ok(());
        }
        if self.channels.len() >= MAX_OPEN_CHANNELS {
            out_packets.push(build_channel_open_failure(
                peer_channel,
                SSH_OPEN_RESOURCE_SHORTAGE,
                "channel limit reached",
            ));
            return Ok(());
        }

        let local_id = self.next_channel_id;
        self.next_channel_id = self.next_channel_id.wrapping_add(1);
        let clamped_max_packet = peer_max_packet.clamp(MIN_PEER_MAX_PACKET, MAX_CHANNEL_CHUNK);

        self.channels.push(ChannelState {
            local_id,
            peer_id: peer_channel,
            peer_window,
            peer_max_packet: clamped_max_packet,
            local_window: LOCAL_INITIAL_WINDOW,
            pty: None,
            pending_tx: Vec::new(),
            eof_sent: false,
            close_sent: false,
            eof_received: false,
            close_received: false,
        });

        let mut w = SshWriter::with_capacity(17);
        w.write_u8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION);
        w.write_u32(peer_channel);
        w.write_u32(local_id);
        w.write_u32(LOCAL_INITIAL_WINDOW);
        w.write_u32(LOCAL_MAX_PACKET);
        out_packets.push(w.into_bytes());
        Ok(())
    }

    pub(crate) fn handle_window_adjust(
        &mut self,
        body: &[u8],
        out_packets: &mut Vec<Vec<u8>>,
    ) -> Result<(), SshError> {
        let mut r = SshReader::new(body);
        let local_id = r.read_u32()?;
        let bytes_to_add = r.read_u32()?;
        r.expect_eof()?;

        if let Some(idx) = self.find_idx(local_id) {
            self.channels[idx].peer_window =
                self.channels[idx].peer_window.saturating_add(bytes_to_add);
            self.flush_tx(idx, out_packets);
        }
        Ok(())
    }

    pub(crate) fn handle_data(
        &mut self,
        body: &[u8],
        out_packets: &mut Vec<Vec<u8>>,
        events: &mut Vec<SshEvent>,
    ) -> Result<(), SshError> {
        let mut r = SshReader::new(body);
        let local_id = r.read_u32()?;
        let data = r.read_string()?;
        r.expect_eof()?;

        if let Some(idx) = self.find_idx(local_id) {
            self.consume_local_window(idx, data.len() as u32, out_packets);
            events.push(SshEvent::ChannelData {
                channel_id: local_id,
                data: data.to_vec(),
            });
        }
        Ok(())
    }

    pub(crate) fn handle_extended_data(
        &mut self,
        body: &[u8],
        out_packets: &mut Vec<Vec<u8>>,
    ) -> Result<(), SshError> {
        let mut r = SshReader::new(body);
        let local_id = r.read_u32()?;
        let _data_type = r.read_u32()?;
        let data = r.read_string()?;
        r.expect_eof()?;

        if let Some(idx) = self.find_idx(local_id) {
            self.consume_local_window(idx, data.len() as u32, out_packets);
        }
        Ok(())
    }

    pub(crate) fn handle_eof(
        &mut self,
        body: &[u8],
        events: &mut Vec<SshEvent>,
    ) -> Result<(), SshError> {
        let mut r = SshReader::new(body);
        let local_id = r.read_u32()?;
        r.expect_eof()?;

        if let Some(idx) = self.find_idx(local_id) {
            self.channels[idx].eof_received = true;
            events.push(SshEvent::ChannelEof {
                channel_id: local_id,
            });
        }
        Ok(())
    }

    pub(crate) fn handle_close(
        &mut self,
        body: &[u8],
        out_packets: &mut Vec<Vec<u8>>,
        events: &mut Vec<SshEvent>,
    ) -> Result<(), SshError> {
        let mut r = SshReader::new(body);
        let local_id = r.read_u32()?;
        r.expect_eof()?;

        if let Some(idx) = self.find_idx(local_id) {
            self.channels[idx].close_received = true;
            if !self.channels[idx].close_sent {
                self.channels[idx].close_sent = true;
                let peer_id = self.channels[idx].peer_id;
                let mut w = SshWriter::with_capacity(5);
                w.write_u8(SSH_MSG_CHANNEL_CLOSE);
                w.write_u32(peer_id);
                out_packets.push(w.into_bytes());
            }
            self.channels.remove(idx);
            events.push(SshEvent::ChannelClose {
                channel_id: local_id,
            });
        }
        Ok(())
    }

    pub(crate) fn handle_request(
        &mut self,
        body: &[u8],
        user: &str,
        out_packets: &mut Vec<Vec<u8>>,
        events: &mut Vec<SshEvent>,
    ) -> Result<(), SshError> {
        let mut r = SshReader::new(body);
        let local_id = r.read_u32()?;
        let req_type = r.read_str()?;
        let want_reply = r.read_bool()?;

        let Some(idx) = self.find_idx(local_id) else {
            return Ok(());
        };
        let peer_id = self.channels[idx].peer_id;

        match req_type {
            "pty-req" => {
                let term = r.read_str()?.to_string();
                let cols = r.read_u32()?;
                let rows = r.read_u32()?;
                let width_px = r.read_u32()?;
                let height_px = r.read_u32()?;
                let _modes = r.read_string()?;
                self.channels[idx].pty = Some(PtyInfo {
                    term,
                    cols,
                    rows,
                    width_px,
                    height_px,
                });
                push_channel_reply(peer_id, want_reply, true, out_packets);
                Ok(())
            }
            "window-change" => {
                let cols = r.read_u32()?;
                let rows = r.read_u32()?;
                let width_px = r.read_u32()?;
                let height_px = r.read_u32()?;
                if let Some(pty) = &mut self.channels[idx].pty {
                    pty.cols = cols;
                    pty.rows = rows;
                    pty.width_px = width_px;
                    pty.height_px = height_px;
                }
                events.push(SshEvent::WindowChange {
                    channel_id: local_id,
                    cols,
                    rows,
                });
                push_channel_reply(peer_id, want_reply, true, out_packets);
                Ok(())
            }
            "env" => {
                let _name = r.read_str()?;
                let _value = r.read_str()?;
                push_channel_reply(peer_id, want_reply, true, out_packets);
                Ok(())
            }
            "exec" => {
                let command = r.read_str()?.to_string();
                push_channel_reply(peer_id, want_reply, true, out_packets);
                events.push(SshEvent::Exec {
                    channel_id: local_id,
                    user: user.to_string(),
                    command,
                });
                Ok(())
            }
            "shell" => {
                let pty = self.channels[idx].pty.clone();
                push_channel_reply(peer_id, want_reply, true, out_packets);
                events.push(SshEvent::ShellOpen {
                    channel_id: local_id,
                    user: user.to_string(),
                    pty,
                });
                Ok(())
            }
            _ => {
                push_channel_reply(peer_id, want_reply, false, out_packets);
                Ok(())
            }
        }
    }

    pub(crate) fn queue_data(
        &mut self,
        channel_id: u32,
        data: &[u8],
        out_packets: &mut Vec<Vec<u8>>,
    ) {
        if data.is_empty() {
            return;
        }
        let Some(idx) = self.find_idx(channel_id) else {
            return;
        };
        if self.channels[idx].eof_sent || self.channels[idx].close_sent {
            return;
        }
        self.channels[idx].pending_tx.extend_from_slice(data);
        self.flush_tx(idx, out_packets);
    }

    pub(crate) fn queue_exit_status(
        &mut self,
        channel_id: u32,
        code: u32,
        out_packets: &mut Vec<Vec<u8>>,
    ) {
        let Some(idx) = self.find_idx(channel_id) else {
            return;
        };
        if self.channels[idx].close_sent {
            return;
        }
        self.flush_tx(idx, out_packets);
        let peer_id = self.channels[idx].peer_id;
        let mut w = SshWriter::with_capacity(32);
        w.write_u8(SSH_MSG_CHANNEL_REQUEST);
        w.write_u32(peer_id);
        w.write_str("exit-status");
        w.write_bool(false);
        w.write_u32(code);
        out_packets.push(w.into_bytes());
    }

    pub(crate) fn queue_eof(&mut self, channel_id: u32, out_packets: &mut Vec<Vec<u8>>) {
        let Some(idx) = self.find_idx(channel_id) else {
            return;
        };
        if self.channels[idx].eof_sent || self.channels[idx].close_sent {
            return;
        }
        self.flush_tx(idx, out_packets);
        self.channels[idx].eof_sent = true;
        let peer_id = self.channels[idx].peer_id;
        let mut w = SshWriter::with_capacity(5);
        w.write_u8(SSH_MSG_CHANNEL_EOF);
        w.write_u32(peer_id);
        out_packets.push(w.into_bytes());
    }

    pub(crate) fn queue_close(&mut self, channel_id: u32, out_packets: &mut Vec<Vec<u8>>) {
        let Some(idx) = self.find_idx(channel_id) else {
            return;
        };
        if !self.channels[idx].close_sent {
            self.channels[idx].close_sent = true;
            let peer_id = self.channels[idx].peer_id;
            let mut w = SshWriter::with_capacity(5);
            w.write_u8(SSH_MSG_CHANNEL_CLOSE);
            w.write_u32(peer_id);
            out_packets.push(w.into_bytes());
        }
        if self.channels[idx].close_received {
            self.channels.remove(idx);
        }
    }

    fn consume_local_window(&mut self, idx: usize, consumed: u32, out_packets: &mut Vec<Vec<u8>>) {
        self.channels[idx].local_window = self.channels[idx].local_window.saturating_sub(consumed);
        if self.channels[idx].local_window < LOCAL_INITIAL_WINDOW / 2 {
            let add = LOCAL_INITIAL_WINDOW - self.channels[idx].local_window;
            self.channels[idx].local_window = LOCAL_INITIAL_WINDOW;
            let peer_id = self.channels[idx].peer_id;
            let mut w = SshWriter::with_capacity(9);
            w.write_u8(SSH_MSG_CHANNEL_WINDOW_ADJUST);
            w.write_u32(peer_id);
            w.write_u32(add);
            out_packets.push(w.into_bytes());
        }
    }

    fn flush_tx(&mut self, idx: usize, out_packets: &mut Vec<Vec<u8>>) {
        while !self.channels[idx].pending_tx.is_empty() && self.channels[idx].peer_window > 0 {
            let max_chunk = (self.channels[idx].peer_max_packet as usize)
                .min(self.channels[idx].peer_window as usize)
                .min(self.channels[idx].pending_tx.len());
            if max_chunk == 0 {
                break;
            }
            let chunk: Vec<u8> = self.channels[idx].pending_tx.drain(..max_chunk).collect();
            self.channels[idx].peer_window -= chunk.len() as u32;
            let peer_id = self.channels[idx].peer_id;

            let mut w = SshWriter::with_capacity(9 + chunk.len());
            w.write_u8(SSH_MSG_CHANNEL_DATA);
            w.write_u32(peer_id);
            w.write_string(&chunk);
            out_packets.push(w.into_bytes());
        }
    }

    fn find_idx(&self, local_id: u32) -> Option<usize> {
        self.channels.iter().position(|ch| ch.local_id == local_id)
    }
}

fn build_channel_open_failure(peer_channel: u32, reason: u32, description: &str) -> Vec<u8> {
    let mut w = SshWriter::with_capacity(20 + description.len());
    w.write_u8(SSH_MSG_CHANNEL_OPEN_FAILURE);
    w.write_u32(peer_channel);
    w.write_u32(reason);
    w.write_str(description);
    w.write_str("");
    w.into_bytes()
}

fn push_channel_reply(
    peer_id: u32,
    want_reply: bool,
    success: bool,
    out_packets: &mut Vec<Vec<u8>>,
) {
    if !want_reply {
        return;
    }
    let mut w = SshWriter::with_capacity(5);
    w.write_u8(if success {
        SSH_MSG_CHANNEL_SUCCESS
    } else {
        SSH_MSG_CHANNEL_FAILURE
    });
    w.write_u32(peer_id);
    out_packets.push(w.into_bytes());
}
