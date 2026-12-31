// SPDX-License-Identifier: Apache-2.0
//! Non-blocking DHCP wire contract (`CONTRACT B`) and async helpers for `net-srv` IPC.

use rustic_rbus::RBusError;

use crate::net_client::{NET_STATUS_OK, NetCallError, map_net_status, pack_ipv4, unpack_ipv4};

/// Maximum X.509 CA DER/PEM trust bundle size accepted by `net-srv` (128 KiB, CONTRACT B).
pub const MAX_CA_DER_BYTES: usize = 131_072;

/// Non-blocking DHCPv4 RPC opcodes (`CONTRACT B`, lockstep with `apps/net-srv/src/wire.rs`).
pub const NET_OP_DHCP_START: u64 = 28;
pub const NET_OP_DHCP_POLL: u64 = 29;

/// Non-blocking DHCPv4 state machine phase reported by `net-srv`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DhcpState {
    #[default]
    Idle = 0,
    Discovering = 1,
    Requesting = 2,
    Slaac = 3,
    Bound = 4,
    Failed = 5,
}

impl DhcpState {
    pub const fn from_u64(raw: u64) -> Self {
        match raw {
            1 => Self::Discovering,
            2 => Self::Requesting,
            3 => Self::Slaac,
            4 => Self::Bound,
            5 => Self::Failed,
            _ => Self::Idle,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Discovering => "discovering",
            Self::Requesting => "requesting",
            Self::Slaac => "slaac",
            Self::Bound => "bound",
            Self::Failed => "failed",
        }
    }

    pub const fn is_running(self) -> bool {
        matches!(self, Self::Discovering | Self::Requesting | Self::Slaac)
    }

    pub const fn is_done(self) -> bool {
        matches!(self, Self::Bound | Self::Failed)
    }
}

/// Immediate response to `NET_OP_DHCP_START`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DhcpStartResult {
    pub job_id: u64,
    pub state: DhcpState,
}

/// Non-blocking status snapshot returned by `NET_OP_DHCP_POLL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhcpPollResult {
    pub job_id: u64,
    pub state: DhcpState,
    pub attempt: u8,
    pub dhcp_acquired: bool,
    pub elapsed_ms: u64,
    pub ip: [u8; 4],
    pub netmask: [u8; 4],
    pub gateway: [u8; 4],
    pub dns_server: [u8; 4],
    pub err_status: u64,
}

impl Default for DhcpPollResult {
    fn default() -> Self {
        Self {
            job_id: 0,
            state: DhcpState::Idle,
            attempt: 0,
            dhcp_acquired: false,
            elapsed_ms: 0,
            ip: [0, 0, 0, 0],
            netmask: [255, 255, 255, 0],
            gateway: [0, 0, 0, 0],
            dns_server: [0, 0, 0, 0],
            err_status: NET_STATUS_OK,
        }
    }
}

impl DhcpPollResult {
    pub const fn error_detail(&self) -> Option<&'static str> {
        if matches!(self.state, DhcpState::Failed) {
            if self.err_status == NET_STATUS_OK {
                Some("dhcp_timeout")
            } else {
                Some(map_net_status(self.err_status).detail)
            }
        } else {
            None
        }
    }
}

/// Packs DHCP poll metadata according to CONTRACT B.
pub const fn pack_dhcp_meta(
    state: DhcpState,
    attempt: u8,
    dhcp_acquired: bool,
    elapsed_ms: u64,
) -> u64 {
    let flags = if dhcp_acquired { 1u64 } else { 0u64 };
    ((state as u64) & 0xFF)
        | ((attempt as u64) << 8)
        | ((flags & 0xFF) << 16)
        | ((elapsed_ms & 0x00FF_FFFF_FFFF) << 24)
}

/// Decodes a `NET_OP_DHCP_START` 8-word reply.
pub const fn decode_dhcp_start_reply(reply: [u64; 8]) -> Result<DhcpStartResult, NetCallError> {
    if reply[0] != NET_STATUS_OK {
        return Err(map_net_status(reply[0]));
    }
    Ok(DhcpStartResult {
        job_id: reply[1],
        state: DhcpState::from_u64(reply[2]),
    })
}

/// Decodes a `NET_OP_DHCP_POLL` 8-word reply according to CONTRACT B.
pub fn decode_dhcp_poll_reply(reply: [u64; 8]) -> Result<DhcpPollResult, NetCallError> {
    if reply[0] != NET_STATUS_OK {
        return Err(map_net_status(reply[0]));
    }
    let meta = reply[1];
    let state = DhcpState::from_u64(meta & 0xFF);
    let attempt = ((meta >> 8) & 0xFF) as u8;
    let flags = ((meta >> 16) & 0xFF) as u8;
    let elapsed_ms = meta >> 24;
    let ip = unpack_ipv4(reply[2]).ok_or(NetCallError::new(RBusError::Io, "ipc_protocol"))?;
    let raw_mask = unpack_ipv4(reply[3]).ok_or(NetCallError::new(RBusError::Io, "ipc_protocol"))?;
    let netmask = if raw_mask == [0, 0, 0, 0] {
        [255, 255, 255, 0]
    } else {
        raw_mask
    };
    let gateway = unpack_ipv4(reply[4]).ok_or(NetCallError::new(RBusError::Io, "ipc_protocol"))?;
    let dns_server =
        unpack_ipv4(reply[5]).ok_or(NetCallError::new(RBusError::Io, "ipc_protocol"))?;
    Ok(DhcpPollResult {
        job_id: reply[6],
        state,
        attempt,
        dhcp_acquired: (flags & 1) != 0,
        elapsed_ms,
        ip,
        netmask,
        gateway,
        dns_server,
        err_status: reply[7],
    })
}

/// Encodes a `NET_OP_DHCP_POLL` 8-word reply (used in host contract tests).
pub const fn encode_dhcp_poll_reply(res: &DhcpPollResult) -> [u64; 8] {
    [
        NET_STATUS_OK,
        pack_dhcp_meta(res.state, res.attempt, res.dhcp_acquired, res.elapsed_ms),
        pack_ipv4(res.ip),
        pack_ipv4(res.netmask),
        pack_ipv4(res.gateway),
        pack_ipv4(res.dns_server),
        res.job_id,
        res.err_status,
    ]
}

/// Returns `true` when an incoming IPC correlation ID belongs to an older timed-out call
/// and should be silently discarded rather than aborting the current RPC.
pub const fn is_stale_correlation(reply_corr: u64, expected_corr: u64) -> bool {
    reply_corr < expected_corr
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net_client::{
        MAX_NET_REQ_BODY_BYTES, NET_STATUS_CERT_EXPIRED, NET_STATUS_DNS_NXDOMAIN,
        NET_STATUS_EGRESS_DENIED, NET_STATUS_HOSTNAME_MISMATCH, NET_STATUS_REDIRECT_BLOCKED,
        NET_STATUS_TIMEOUT, NET_STATUS_UNTRUSTED_CA, encode_https_payload,
        encode_https_stream_payload, pack_https_meta, proto_to_wire,
    };
    use rustic_net::{HttpMethod, Protocol};

    #[test]
    fn wire_helpers_and_status_mapping_match_net_srv() {
        assert_eq!(
            map_net_status(NET_STATUS_EGRESS_DENIED),
            NetCallError::new(RBusError::Denied, "egress_denied")
        );
        assert_eq!(
            map_net_status(NET_STATUS_DNS_NXDOMAIN),
            NetCallError::new(RBusError::NotFound, "dns_nxdomain")
        );
        assert_eq!(
            map_net_status(NET_STATUS_CERT_EXPIRED),
            NetCallError::new(RBusError::Denied, "cert_expired")
        );
        assert_eq!(
            map_net_status(NET_STATUS_HOSTNAME_MISMATCH),
            NetCallError::new(RBusError::Denied, "hostname_mismatch")
        );
        assert_eq!(
            map_net_status(NET_STATUS_UNTRUSTED_CA),
            NetCallError::new(RBusError::Denied, "untrusted_ca")
        );
        assert_eq!(
            map_net_status(NET_STATUS_REDIRECT_BLOCKED),
            NetCallError::new(RBusError::Denied, "redirect_blocked")
        );

        assert_eq!(unpack_ipv4(pack_ipv4([10, 0, 2, 2])), Some([10, 0, 2, 2]));
        assert_eq!(unpack_ipv4(1u64 << 40), None);
        assert_eq!(
            pack_https_meta(8443, HttpMethod::Get, false),
            8443 | (1 << 16)
        );
        assert_eq!(
            pack_https_meta(8443, HttpMethod::Post, true),
            8443 | (2 << 16) | (1 << 24)
        );
        assert_eq!(proto_to_wire(Protocol::Udp), 1);
        assert_eq!(proto_to_wire(Protocol::Tcp), 2);
        assert_eq!(proto_to_wire(Protocol::Https), 3);

        let encoded = encode_https_payload("fixture.rustic.test", "/hello", b"hi").unwrap();
        assert_eq!(&encoded[0..2], &(19u16).to_le_bytes());
        assert_eq!(&encoded[2..21], b"fixture.rustic.test");

        let large_body = alloc::vec![b'z'; MAX_NET_REQ_BODY_BYTES];
        let large_stream = encode_https_stream_payload(
            "api.openai.com",
            "/v1/chat/completions",
            "Accept: text/event-stream",
            &large_body,
        )
        .unwrap();
        assert!(large_stream.len() > 131_072);
        assert!(
            encode_https_stream_payload(
                "api.openai.com",
                "/v1/chat/completions",
                "",
                &alloc::vec![b'z'; MAX_NET_REQ_BODY_BYTES + 1],
            )
            .is_err()
        );
    }

    #[test]
    fn contract_b_dhcp_async_wire_roundtrip_and_stale_corr() {
        assert_eq!(NET_OP_DHCP_START, 28);
        assert_eq!(NET_OP_DHCP_POLL, 29);
        assert_eq!(MAX_CA_DER_BYTES, 131_072);

        let start = decode_dhcp_start_reply([NET_STATUS_OK, 7, 1, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(start.job_id, 7);
        assert_eq!(start.state, DhcpState::Discovering);

        let expected = DhcpPollResult {
            job_id: 7,
            state: DhcpState::Bound,
            attempt: 2,
            dhcp_acquired: true,
            elapsed_ms: 1_240,
            ip: [192, 168, 1, 42],
            netmask: [255, 255, 255, 0],
            gateway: [192, 168, 1, 1],
            dns_server: [192, 168, 1, 1],
            err_status: NET_STATUS_OK,
        };
        let wire = encode_dhcp_poll_reply(&expected);
        let decoded = decode_dhcp_poll_reply(wire).unwrap();
        assert_eq!(decoded, expected);
        assert_eq!(decoded.error_detail(), None);

        let failed = DhcpPollResult {
            job_id: 8,
            state: DhcpState::Failed,
            attempt: 6,
            dhcp_acquired: false,
            elapsed_ms: 15_000,
            ip: [0, 0, 0, 0],
            netmask: [255, 255, 255, 0],
            gateway: [0, 0, 0, 0],
            dns_server: [0, 0, 0, 0],
            err_status: NET_STATUS_TIMEOUT,
        };
        let decoded_fail = decode_dhcp_poll_reply(encode_dhcp_poll_reply(&failed)).unwrap();
        assert_eq!(decoded_fail.state, DhcpState::Failed);
        assert_eq!(decoded_fail.error_detail(), Some("timeout"));

        assert!(is_stale_correlation(4, 5));
        assert!(!is_stale_correlation(5, 5));
        assert!(!is_stale_correlation(6, 5));
    }
}
