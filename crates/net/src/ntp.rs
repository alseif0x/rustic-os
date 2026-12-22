// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RFC 4330 SNTPv4 / NTPv4 client codec and timestamp validator.
//!
//! Produces standard 48-byte client requests (`LI=0, VN=4, Mode=3`) carrying a
//! caller-supplied originate timestamp nonce and strictly validates server replies
//! against Kiss-o'-Death (`stratum == 0`), unsynchronized clocks (`LI == 3` or
//! `stratum > 15`), spoofed originate timestamps, and pre-Unix-epoch dates.

use crate::error::NetError;

/// Standard NTP/SNTP UDP port (RFC 4330).
pub const NTP_PORT: u16 = 123;
/// Fixed NTPv4 / SNTPv4 packet size in bytes (without optional extensions).
pub const NTP_PACKET_LEN: usize = 48;
/// Seconds between the NTP epoch (`1900-01-01T00:00:00Z`) and the Unix epoch (`1970-01-01T00:00:00Z`).
pub const NTP_UNIX_EPOCH_DELTA: u64 = 2_208_988_800;

const NTP_LI_UNSYNC: u8 = 3;
const NTP_VERSION_4: u8 = 4;
const NTP_MODE_CLIENT: u8 = 3;
const NTP_MODE_SERVER: u8 = 4;
const NTP_MODE_BROADCAST: u8 = 5;
const NTP_MAX_STRATUM: u8 = 15;

/// 64-bit NTP fixed-point timestamp: 32-bit seconds since 1900-01-01 + 32-bit fractional second.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NtpTimestamp {
    pub secs: u32,
    pub frac: u32,
}

impl NtpTimestamp {
    /// Constructs a raw NTP timestamp.
    pub const fn new(secs: u32, frac: u32) -> Self {
        Self { secs, frac }
    }

    /// Converts a Unix UTC timestamp `(unix_secs, nanos)` into an NTP Era-0 timestamp.
    ///
    /// Returns `None` if `nanos >= 1_000_000_000` or the timestamp overflows NTP Era-0 (2036).
    pub const fn from_unix(unix_secs: u64, nanos: u32) -> Option<Self> {
        if nanos >= 1_000_000_000 {
            return None;
        }
        let Some(ntp_secs) = unix_secs.checked_add(NTP_UNIX_EPOCH_DELTA) else {
            return None;
        };
        if ntp_secs > u32::MAX as u64 {
            return None;
        }
        let frac = (((nanos as u64) << 32) / 1_000_000_000) as u32;
        Some(Self {
            secs: ntp_secs as u32,
            frac,
        })
    }

    /// Converts an NTP Era-0 timestamp into `(unix_secs, unix_nanos)`.
    ///
    /// Returns `None` if the timestamp precedes `1970-01-01T00:00:00Z`.
    pub const fn to_unix(self) -> Option<(u64, u32)> {
        let secs64 = self.secs as u64;
        if secs64 < NTP_UNIX_EPOCH_DELTA {
            return None;
        }
        let unix_secs = secs64 - NTP_UNIX_EPOCH_DELTA;
        let unix_nanos = (((self.frac as u64) * 1_000_000_000) >> 32) as u32;
        Some((unix_secs, unix_nanos))
    }

    /// Encodes into big-endian 8-byte wire representation.
    pub const fn to_be_bytes(self) -> [u8; 8] {
        let s = self.secs.to_be_bytes();
        let f = self.frac.to_be_bytes();
        [s[0], s[1], s[2], s[3], f[0], f[1], f[2], f[3]]
    }

    /// Decodes from an 8-byte big-endian wire slice.
    pub fn from_be_slice(bytes: &[u8]) -> Result<Self, NetError> {
        if bytes.len() < 8 {
            return Err(NetError::Invalid);
        }
        let secs = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let frac = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Ok(Self { secs, frac })
    }
}

/// Validated RFC 4330 SNTPv4 server reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtpResponse {
    pub leap_indicator: u8,
    pub version: u8,
    pub mode: u8,
    pub stratum: u8,
    pub originate: NtpTimestamp,
    pub receive: NtpTimestamp,
    pub transmit: NtpTimestamp,
    pub unix_secs: u64,
    pub unix_nanos: u32,
}

/// Builds a 48-byte RFC 4330 SNTPv4 client request packet (`LI=0, VN=4, Mode=3`).
///
/// Places `originate` into the Transmit Timestamp field (`bytes[40..48]`); compliant
/// servers echo this exact 64-bit value back in Originate Timestamp (`bytes[24..32]`).
pub const fn build_sntp_request(originate: NtpTimestamp) -> [u8; NTP_PACKET_LEN] {
    let mut pkt = [0u8; NTP_PACKET_LEN];
    pkt[0] = (NTP_VERSION_4 << 3) | NTP_MODE_CLIENT;
    let ts = originate.to_be_bytes();
    pkt[40] = ts[0];
    pkt[41] = ts[1];
    pkt[42] = ts[2];
    pkt[43] = ts[3];
    pkt[44] = ts[4];
    pkt[45] = ts[5];
    pkt[46] = ts[6];
    pkt[47] = ts[7];
    pkt
}

/// Validates and parses an RFC 4330 SNTPv4 server response matching `expected_originate`.
pub fn parse_sntp_response(
    packet: &[u8],
    expected_originate: NtpTimestamp,
) -> Result<NtpResponse, NetError> {
    if packet.len() < NTP_PACKET_LEN {
        return Err(NetError::Invalid);
    }
    let li_vn_mode = packet[0];
    let leap_indicator = (li_vn_mode >> 6) & 0x03;
    let version = (li_vn_mode >> 3) & 0x07;
    let mode = li_vn_mode & 0x07;
    let stratum = packet[1];

    if leap_indicator == NTP_LI_UNSYNC {
        return Err(NetError::Invalid);
    }
    if !(3..=4).contains(&version) {
        return Err(NetError::Invalid);
    }
    if mode != NTP_MODE_SERVER && mode != NTP_MODE_BROADCAST {
        return Err(NetError::Invalid);
    }
    // Stratum 0 is Kiss-o'-Death / unspecified; stratum > 15 is unsynchronized.
    if stratum == 0 || stratum > NTP_MAX_STRATUM {
        return Err(NetError::Invalid);
    }

    let originate = NtpTimestamp::from_be_slice(&packet[24..32])?;
    if originate != expected_originate {
        return Err(NetError::Invalid);
    }
    let receive = NtpTimestamp::from_be_slice(&packet[32..40])?;
    let transmit = NtpTimestamp::from_be_slice(&packet[40..48])?;
    let (unix_secs, unix_nanos) = transmit.to_unix().ok_or(NetError::Invalid)?;

    Ok(NtpResponse {
        leap_indicator,
        version,
        mode,
        stratum,
        originate,
        receive,
        transmit,
        unix_secs,
        unix_nanos,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_server_reply(
        li_vn_mode: u8,
        stratum: u8,
        originate: NtpTimestamp,
        transmit: NtpTimestamp,
    ) -> [u8; NTP_PACKET_LEN] {
        let mut pkt = [0u8; NTP_PACKET_LEN];
        pkt[0] = li_vn_mode;
        pkt[1] = stratum;
        pkt[24..32].copy_from_slice(&originate.to_be_bytes());
        pkt[32..40].copy_from_slice(&transmit.to_be_bytes());
        pkt[40..48].copy_from_slice(&transmit.to_be_bytes());
        pkt
    }

    #[test]
    fn sntp_request_and_valid_response_round_trip() {
        let nonce = NtpTimestamp::new(0xDEAD_BEEF, 0x1234_5678);
        let req = build_sntp_request(nonce);
        assert_eq!(req.len(), 48);
        assert_eq!(req[0], 0x23); // LI=0, VN=4, Mode=3
        assert_eq!(&req[40..48], &nonce.to_be_bytes());

        // 2026-06-01T00:00:00.5Z -> Unix 1_780_272_000, nanos 500_000_000
        let tx = NtpTimestamp::from_unix(1_780_272_000, 500_000_000).unwrap();
        let reply = make_server_reply((4 << 3) | 4, 1, nonce, tx);
        let parsed = parse_sntp_response(&reply, nonce).unwrap();
        assert_eq!(parsed.leap_indicator, 0);
        assert_eq!(parsed.version, 4);
        assert_eq!(parsed.mode, 4);
        assert_eq!(parsed.stratum, 1);
        assert_eq!(parsed.unix_secs, 1_780_272_000);
        assert!((499_999_990..=500_000_010).contains(&parsed.unix_nanos));
    }

    #[test]
    fn sntp_rejects_kod_unsync_wrong_mode_spoofed_originate_and_pre_1970() {
        let nonce = NtpTimestamp::new(0x1122_3344, 0x5566_7788);
        let valid_tx = NtpTimestamp::from_unix(1_780_272_000, 0).unwrap();

        // Truncated packet
        assert_eq!(
            parse_sntp_response(&[0u8; 47], nonce),
            Err(NetError::Invalid)
        );

        // Kiss-o'-Death (stratum == 0)
        let kod = make_server_reply((4 << 3) | 4, 0, nonce, valid_tx);
        assert_eq!(parse_sntp_response(&kod, nonce), Err(NetError::Invalid));

        // Unsynchronized stratum == 16
        let s16 = make_server_reply((4 << 3) | 4, 16, nonce, valid_tx);
        assert_eq!(parse_sntp_response(&s16, nonce), Err(NetError::Invalid));

        // LI == 3 (clock unsynchronized)
        let li3 = make_server_reply((3 << 6) | (4 << 3) | 4, 1, nonce, valid_tx);
        assert_eq!(parse_sntp_response(&li3, nonce), Err(NetError::Invalid));

        // Client mode (3) echoed back
        let bad_mode = make_server_reply((4 << 3) | 3, 1, nonce, valid_tx);
        assert_eq!(
            parse_sntp_response(&bad_mode, nonce),
            Err(NetError::Invalid)
        );

        // Spoofed originate timestamp
        let spoof = make_server_reply((4 << 3) | 4, 2, NtpTimestamp::new(0x9999_9999, 0), valid_tx);
        assert_eq!(parse_sntp_response(&spoof, nonce), Err(NetError::Invalid));

        // Pre-1970 transmit timestamp
        let pre1970 = make_server_reply((4 << 3) | 4, 1, nonce, NtpTimestamp::new(100, 0));
        assert_eq!(parse_sntp_response(&pre1970, nonce), Err(NetError::Invalid));
    }
}
