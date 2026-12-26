// SPDX-License-Identifier: Apache-2.0
//! SSHv2 `curve25519-sha256` key exchange, RFC 4253 Section 7.2 key derivation,
//! plaintext SSH binary packet framing, and OpenSSH `chacha20-poly1305@openssh.com`
//! authenticated encryption.

use alloc::vec::Vec;

use rustic_crypto::{ChaCha20, Poly1305, sha256, x25519_base, x25519_diffie_hellman};

use crate::error::SshError;
use crate::wire::SshWriter;

/// Maximum permitted SSH packet body length (excluding 4-byte length and MAC tag).
pub const MAX_SSH_PACKET: usize = 65_536;

/// Key length in bytes for OpenSSH `chacha20-poly1305@openssh.com` (`K_1 || K_2`).
pub const CHACHAPOLY_KEY_LEN: usize = 64;

/// Authentication tag length in bytes for Poly1305.
pub const CHACHAPOLY_TAG_LEN: usize = 16;

/// Block alignment in bytes for SSH plaintext and `chacha20-poly1305@openssh.com`.
pub const SSH_BLOCK_SIZE: usize = 8;

/// Minimum random padding length per RFC 4253 Section 6.
pub const MIN_PADDING_LEN: usize = 4;

/// Inputs to the `curve25519-sha256` exchange hash `H` (RFC 8731 / RFC 5656).
#[derive(Clone, Copy, Debug)]
pub struct ExchangeHashInputs<'a> {
    /// Client identification string `V_C` without trailing `\r` or `\n`.
    pub client_banner: &'a [u8],
    /// Server identification string `V_S` without trailing `\r` or `\n`.
    pub server_banner: &'a [u8],
    /// Raw payload of client `SSH_MSG_KEXINIT` (`I_C`).
    pub client_kexinit: &'a [u8],
    /// Raw payload of server `SSH_MSG_KEXINIT` (`I_S`).
    pub server_kexinit: &'a [u8],
    /// Encoded server host public key blob (`K_S`).
    pub host_key_blob: &'a [u8],
    /// Client ephemeral X25519 public key (`Q_C`, 32 bytes).
    pub client_eph_pub: &'a [u8; 32],
    /// Server ephemeral X25519 public key (`Q_S`, 32 bytes).
    pub server_eph_pub: &'a [u8; 32],
    /// X25519 shared secret (`K`, 32 bytes, encoded as big-endian `mpint`).
    pub shared_secret: &'a [u8; 32],
}

/// Computes the server ephemeral X25519 public key `Q_S` and Diffie-Hellman
/// shared secret `K` for `curve25519-sha256`, rejecting low-order peer keys.
pub fn compute_curve25519_kex(
    ephemeral_seed: &[u8; 32],
    client_eph_pub: &[u8; 32],
) -> Result<([u8; 32], [u8; 32]), SshError> {
    let server_eph_pub = x25519_base(ephemeral_seed);
    let shared_secret = x25519_diffie_hellman(ephemeral_seed, client_eph_pub)
        .map_err(|_| SshError::KeyExchangeFailed)?;
    Ok((server_eph_pub, shared_secret))
}

/// Computes `H = SHA-256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)`
/// where `K` is encoded as a canonical unsigned RFC 4251 `mpint`.
pub fn compute_exchange_hash(inputs: &ExchangeHashInputs<'_>) -> [u8; 32] {
    let mut w = SshWriter::with_capacity(
        inputs.client_banner.len()
            + inputs.server_banner.len()
            + inputs.client_kexinit.len()
            + inputs.server_kexinit.len()
            + inputs.host_key_blob.len()
            + 160,
    );
    w.write_string(inputs.client_banner);
    w.write_string(inputs.server_banner);
    w.write_string(inputs.client_kexinit);
    w.write_string(inputs.server_kexinit);
    w.write_string(inputs.host_key_blob);
    w.write_string(inputs.client_eph_pub);
    w.write_string(inputs.server_eph_pub);
    w.write_mpint(inputs.shared_secret);
    sha256(w.as_slice())
}

/// Derives `N` bytes of SSH key material per RFC 4253 Section 7.2:
/// `K1 = SHA256(mpint(K) || H || letter || session_id)`,
/// `Kn = SHA256(mpint(K) || H || K1 || ... || K_{n-1})`.
pub fn derive_ssh_key<const N: usize>(
    shared_secret: &[u8; 32],
    exchange_hash: &[u8; 32],
    session_id: &[u8; 32],
    letter: u8,
) -> [u8; N] {
    let mut k_mpint = SshWriter::with_capacity(37);
    k_mpint.write_mpint(shared_secret);
    let k_bytes = k_mpint.as_slice();

    let mut derived = Vec::with_capacity(N.max(32));

    let mut first = Vec::with_capacity(k_bytes.len() + 32 + 1 + 32);
    first.extend_from_slice(k_bytes);
    first.extend_from_slice(exchange_hash);
    first.push(letter);
    first.extend_from_slice(session_id);
    derived.extend_from_slice(&sha256(&first));

    while derived.len() < N {
        let mut next = Vec::with_capacity(k_bytes.len() + 32 + derived.len());
        next.extend_from_slice(k_bytes);
        next.extend_from_slice(exchange_hash);
        next.extend_from_slice(&derived);
        derived.extend_from_slice(&sha256(&next));
    }

    let mut out = [0u8; N];
    out.copy_from_slice(&derived[..N]);
    out
}

/// Derives the 64-byte `(c2s_key, s2c_key)` pair for `chacha20-poly1305@openssh.com`
/// using RFC 4253 Section 7.2 letters `'C'` (client-to-server) and `'D'`
/// (server-to-client).
pub fn derive_chachapoly_keys(
    shared_secret: &[u8; 32],
    exchange_hash: &[u8; 32],
    session_id: &[u8; 32],
) -> ([u8; CHACHAPOLY_KEY_LEN], [u8; CHACHAPOLY_KEY_LEN]) {
    let c2s = derive_ssh_key::<CHACHAPOLY_KEY_LEN>(shared_secret, exchange_hash, session_id, b'C');
    let s2c = derive_ssh_key::<CHACHAPOLY_KEY_LEN>(shared_secret, exchange_hash, session_id, b'D');
    (c2s, s2c)
}

/// Encodes an unencrypted RFC 4253 Section 6 SSH binary packet.
///
/// Total wire length `4 + packet_length` is a multiple of 8 with at least 4
/// bytes of padding.
pub fn encode_plaintext_packet(payload: &[u8], pad_source: &[u8]) -> Result<Vec<u8>, SshError> {
    let unpadded_total = 4usize
        .checked_add(1)
        .and_then(|v| v.checked_add(payload.len()))
        .ok_or(SshError::PacketTooLarge)?;
    let mut pad_len = (SSH_BLOCK_SIZE - (unpadded_total % SSH_BLOCK_SIZE)) % SSH_BLOCK_SIZE;
    if pad_len < MIN_PADDING_LEN {
        pad_len += SSH_BLOCK_SIZE;
    }
    let packet_length = 1usize
        .checked_add(payload.len())
        .and_then(|v| v.checked_add(pad_len))
        .ok_or(SshError::PacketTooLarge)?;
    if packet_length > MAX_SSH_PACKET {
        return Err(SshError::PacketTooLarge);
    }

    let mut out = Vec::with_capacity(4 + packet_length);
    out.extend_from_slice(&(packet_length as u32).to_be_bytes());
    out.push(pad_len as u8);
    out.extend_from_slice(payload);
    append_padding(&mut out, pad_len, pad_source);
    Ok(out)
}

/// Attempts to decode a single unencrypted RFC 4253 Section 6 SSH binary packet
/// from the front of `buf`.
///
/// Returns `Ok(None)` if `buf` does not yet hold a full packet, or
/// `Ok(Some((payload, consumed_bytes)))`.
pub fn try_decode_plaintext_packet(buf: &[u8]) -> Result<Option<(Vec<u8>, usize)>, SshError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let packet_length = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if packet_length > MAX_SSH_PACKET {
        return Err(SshError::PacketTooLarge);
    }
    if packet_length < 1 + MIN_PADDING_LEN || !(4 + packet_length).is_multiple_of(SSH_BLOCK_SIZE) {
        return Err(SshError::InvalidEncoding);
    }
    let total = 4 + packet_length;
    if buf.len() < total {
        return Ok(None);
    }
    let pad_len = buf[4] as usize;
    if pad_len < MIN_PADDING_LEN || 1 + pad_len > packet_length {
        return Err(SshError::InvalidEncoding);
    }
    let payload_end = total - pad_len;
    Ok(Some((buf[5..payload_end].to_vec(), total)))
}

/// OpenSSH `chacha20-poly1305@openssh.com` packet cipher state.
///
/// Uses `K_1 = key[0..32]` for Poly1305 one-time key derivation (counter 0) and
/// body encryption (counter 1), and `K_2 = key[32..64]` for 4-byte packet length
/// encryption (counter 0), matching OpenSSH's `cipher-chachapoly.c`.
#[derive(Clone, Debug)]
pub struct ChaCha20Poly1305Ssh {
    main_key: [u8; 32],
    header_key: [u8; 32],
}

impl ChaCha20Poly1305Ssh {
    /// Initializes an OpenSSH `chacha20-poly1305@openssh.com` cipher from a
    /// 64-byte SSH derived key.
    pub fn new(key: &[u8; CHACHAPOLY_KEY_LEN]) -> Self {
        let mut main_key = [0u8; 32];
        let mut header_key = [0u8; 32];
        main_key.copy_from_slice(&key[..32]);
        header_key.copy_from_slice(&key[32..64]);
        Self {
            main_key,
            header_key,
        }
    }

    /// Encrypts and authenticates `payload` for packet sequence number `seqno`,
    /// returning `enc_len[4] || enc_body[plain_len] || poly1305_tag[16]`.
    pub fn seal_packet(
        &self,
        seqno: u32,
        payload: &[u8],
        pad_source: &[u8],
    ) -> Result<Vec<u8>, SshError> {
        // Per OpenSSH PROTOCOL.chacha20poly1305, the 4-byte packet_length is
        // encrypted separately as AAD and NOT included in the 8-byte block
        // alignment; `plain_len = 1 + payload.len() + pad_len` is a multiple of 8.
        let unpadded = 1usize
            .checked_add(payload.len())
            .ok_or(SshError::PacketTooLarge)?;
        let mut pad_len = (SSH_BLOCK_SIZE - (unpadded % SSH_BLOCK_SIZE)) % SSH_BLOCK_SIZE;
        if pad_len < MIN_PADDING_LEN {
            pad_len += SSH_BLOCK_SIZE;
        }
        let plain_len = unpadded
            .checked_add(pad_len)
            .ok_or(SshError::PacketTooLarge)?;
        if plain_len > MAX_SSH_PACKET {
            return Err(SshError::PacketTooLarge);
        }

        let nonce = seqno_nonce12(seqno);

        // 1. Encrypt 4-byte big-endian packet_length with K_2 at counter 0.
        let len_mask = ChaCha20::block(&self.header_key, 0, &nonce);
        let plain_len_be = (plain_len as u32).to_be_bytes();
        let enc_len = [
            plain_len_be[0] ^ len_mask[0],
            plain_len_be[1] ^ len_mask[1],
            plain_len_be[2] ^ len_mask[2],
            plain_len_be[3] ^ len_mask[3],
        ];

        // 2. Derive Poly1305 one-time key with K_1 at counter 0.
        let poly_block = ChaCha20::block(&self.main_key, 0, &nonce);
        let mut poly_key = [0u8; 32];
        poly_key.copy_from_slice(&poly_block[..32]);

        // 3. Encrypt `[pad_len] || payload || padding` with K_1 starting at counter 1.
        let mut enc_body = Vec::with_capacity(plain_len);
        enc_body.push(pad_len as u8);
        enc_body.extend_from_slice(payload);
        append_padding(&mut enc_body, pad_len, pad_source);
        let mut body_cipher = ChaCha20::new(&self.main_key, &nonce, 1);
        body_cipher.apply_keystream(&mut enc_body);

        // 4. Authenticate literally `enc_len || enc_body` with Poly1305 (no RFC 8439 padding).
        let mut poly = Poly1305::new(&poly_key);
        poly.update(&enc_len);
        poly.update(&enc_body);
        let tag = poly.finalize();

        // 5. Assemble wire packet `enc_len || enc_body || tag`.
        let mut out = Vec::with_capacity(4 + plain_len + CHACHAPOLY_TAG_LEN);
        out.extend_from_slice(&enc_len);
        out.extend_from_slice(&enc_body);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Attempts to authenticate and decrypt one `chacha20-poly1305@openssh.com`
    /// packet from the front of `buf` using sequence number `seqno`.
    ///
    /// Verifies the Poly1305 tag in constant time before decrypting the body.
    /// Returns `Ok(None)` if `buf` does not yet contain the full packet.
    pub fn try_open_packet(
        &self,
        seqno: u32,
        buf: &[u8],
    ) -> Result<Option<(Vec<u8>, usize)>, SshError> {
        if buf.len() < 4 {
            return Ok(None);
        }

        let nonce = seqno_nonce12(seqno);

        // 1. Decrypt 4-byte packet length with K_2 at counter 0.
        let len_mask = ChaCha20::block(&self.header_key, 0, &nonce);
        let plain_len_bytes = [
            buf[0] ^ len_mask[0],
            buf[1] ^ len_mask[1],
            buf[2] ^ len_mask[2],
            buf[3] ^ len_mask[3],
        ];
        let plain_len = u32::from_be_bytes(plain_len_bytes) as usize;
        if plain_len > MAX_SSH_PACKET {
            return Err(SshError::PacketTooLarge);
        }
        if plain_len < 1 + MIN_PADDING_LEN || !plain_len.is_multiple_of(SSH_BLOCK_SIZE) {
            return Err(SshError::InvalidEncoding);
        }

        let total = 4 + plain_len + CHACHAPOLY_TAG_LEN;
        if buf.len() < total {
            return Ok(None);
        }

        // 2. Verify Poly1305 tag over `enc_len || enc_body` BEFORE decrypting body.
        let poly_block = ChaCha20::block(&self.main_key, 0, &nonce);
        let mut poly_key = [0u8; 32];
        poly_key.copy_from_slice(&poly_block[..32]);

        let mut poly = Poly1305::new(&poly_key);
        poly.update(&buf[..4 + plain_len]);
        let expected_tag = poly.finalize();
        let wire_tag = &buf[4 + plain_len..total];
        if !ct_eq(&expected_tag, wire_tag) {
            return Err(SshError::AuthTagMismatch);
        }

        // 3. Decrypt `enc_body` with K_1 starting at counter 1.
        let mut body = buf[4..4 + plain_len].to_vec();
        let mut body_cipher = ChaCha20::new(&self.main_key, &nonce, 1);
        body_cipher.apply_keystream(&mut body);

        let pad_len = body[0] as usize;
        if pad_len < MIN_PADDING_LEN || 1 + pad_len > plain_len {
            return Err(SshError::InvalidEncoding);
        }
        let payload_end = plain_len - pad_len;
        Ok(Some((body[1..payload_end].to_vec(), total)))
    }
}

/// Builds the 12-byte RFC 8439 nonce equivalent to OpenSSH's DJB ChaCha20
/// `(64-bit LE counter, 64-bit BE seqno)` layout.
pub const fn seqno_nonce12(seqno: u32) -> [u8; 12] {
    let s = seqno.to_be_bytes();
    [0, 0, 0, 0, 0, 0, 0, 0, s[0], s[1], s[2], s[3]]
}

/// Constant-time byte slice comparison without early exit.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn append_padding(out: &mut Vec<u8>, pad_len: usize, pad_source: &[u8]) {
    if pad_source.is_empty() {
        out.resize(out.len() + pad_len, 0);
        return;
    }
    for i in 0..pad_len {
        out.push(pad_source[i % pad_source.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_packet_framing_roundtrip() {
        let payload = b"\x14hello-kexinit-payload";
        let pad = [0xa5u8; 32];
        let wire = encode_plaintext_packet(payload, &pad).unwrap();
        assert_eq!(wire.len() % SSH_BLOCK_SIZE, 0);

        // Partial buffer returns None.
        assert_eq!(try_decode_plaintext_packet(&wire[..3]).unwrap(), None);
        assert_eq!(
            try_decode_plaintext_packet(&wire[..wire.len() - 1]).unwrap(),
            None
        );

        let (decoded, consumed) = try_decode_plaintext_packet(&wire).unwrap().unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(consumed, wire.len());
    }

    #[test]
    fn chachapoly_roundtrip_and_tamper_rejection() {
        let mut key = [0u8; CHACHAPOLY_KEY_LEN];
        for (idx, byte) in key.iter_mut().enumerate() {
            *byte = (idx as u8).wrapping_mul(7).wrapping_add(3);
        }
        let cipher = ChaCha20Poly1305Ssh::new(&key);
        let pad = [0x5au8; 32];

        for (seqno, payload) in [
            (0u32, &b"\x05\x00\x00\x00\x0cssh-userauth"[..]),
            (1, b""),
            (42, &[0x33u8; 513]),
        ] {
            let wire = cipher.seal_packet(seqno, payload, &pad).unwrap();
            let plain_len = wire.len() - 4 - CHACHAPOLY_TAG_LEN;
            assert_eq!(plain_len % SSH_BLOCK_SIZE, 0);

            // Partial packet returns None.
            assert_eq!(
                cipher
                    .try_open_packet(seqno, &wire[..wire.len() - 1])
                    .unwrap(),
                None
            );

            // Authentic decrypt succeeds.
            let (opened, consumed) = cipher.try_open_packet(seqno, &wire).unwrap().unwrap();
            assert_eq!(opened, payload);
            assert_eq!(consumed, wire.len());

            // Wrong seqno fails authentication or header check.
            assert!(cipher.try_open_packet(seqno + 1, &wire).is_err());

            // Flipping a bit in the Poly1305 tag MUST be rejected with AuthTagMismatch.
            let mut bad_tag = wire.clone();
            let last = bad_tag.len() - 1;
            bad_tag[last] ^= 0x01;
            assert_eq!(
                cipher.try_open_packet(seqno, &bad_tag),
                Err(SshError::AuthTagMismatch)
            );

            // Flipping a bit in the encrypted body MUST be rejected with AuthTagMismatch.
            let mut bad_body = wire.clone();
            bad_body[4] ^= 0x80;
            assert_eq!(
                cipher.try_open_packet(seqno, &bad_body),
                Err(SshError::AuthTagMismatch)
            );
        }
    }

    #[test]
    fn curve25519_kex_and_rfc4253_key_derivation() {
        let client_priv = [0x11u8; 32];
        let server_priv = [0x22u8; 32];
        let client_pub = x25519_base(&client_priv);

        let (server_pub, server_shared) =
            compute_curve25519_kex(&server_priv, &client_pub).unwrap();
        let client_shared = x25519_diffie_hellman(&client_priv, &server_pub).unwrap();
        assert_eq!(server_shared, client_shared);

        // Low-order all-zero peer key is rejected.
        assert_eq!(
            compute_curve25519_kex(&server_priv, &[0u8; 32]),
            Err(SshError::KeyExchangeFailed)
        );

        let h = compute_exchange_hash(&ExchangeHashInputs {
            client_banner: b"SSH-2.0-OpenSSH_10.2",
            server_banner: b"SSH-2.0-RusticOS_4.1",
            client_kexinit: &[20, 1, 2, 3],
            server_kexinit: &[20, 4, 5, 6],
            host_key_blob: b"hostkey",
            client_eph_pub: &client_pub,
            server_eph_pub: &server_pub,
            shared_secret: &server_shared,
        });
        let (c2s, s2c) = derive_chachapoly_keys(&server_shared, &h, &h);
        assert_ne!(c2s, s2c);
        assert_ne!(&c2s[..32], &c2s[32..64]);
        assert_ne!(&s2c[..32], &s2c[32..64]);
    }
}
