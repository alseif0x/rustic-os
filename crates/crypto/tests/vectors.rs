// SPDX-License-Identifier: Apache-2.0
//! Official RFC test vectors and tamper-rejection tests for `rustic-crypto`.

#![forbid(unsafe_code)]

use rustic_crypto::chacha20::{ChaCha20, ChaCha20Poly1305, Poly1305};
use rustic_crypto::curve25519::{
    ed25519_public_from_seed, ed25519_sign, ed25519_verify, x25519, x25519_base,
    x25519_diffie_hellman,
};
use rustic_crypto::error::CryptoError;
use rustic_crypto::hmac::{
    derive_secret, hkdf_expand, hkdf_expand_label, hkdf_extract, hmac_sha256, sha256,
};
use rustic_crypto::sha512::{Sha512, sha512};
use rustic_crypto::x509::{X509Cert, dns_name_matches};

fn decode_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let (pairs, rem) = bytes.as_chunks::<2>();
    assert!(rem.is_empty());
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let hi = hex_nibble(pair[0]);
        let lo = hex_nibble(pair[1]);
        out.push((hi << 4) | lo);
    }
    out
}

fn decode_hex_array<const N: usize>(s: &str) -> [u8; N] {
    let vec = decode_hex(s);
    vec.try_into().expect("hex length mismatch")
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte: {b}"),
    }
}

#[test]
fn sha512_nist_rfc6234_vectors() {
    // Empty input
    let empty_expected: [u8; 64] = decode_hex_array(
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
         47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    );
    assert_eq!(sha512(b""), empty_expected);

    // "abc"
    let abc_expected: [u8; 64] = decode_hex_array(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );
    assert_eq!(sha512(b"abc"), abc_expected);

    // 112-byte multi-block NIST vector (triggers extra padding block)
    let multi = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
                  ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    let multi_expected: [u8; 64] = decode_hex_array(
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
         501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
    );
    assert_eq!(sha512(multi), multi_expected);

    // Streaming equivalence across varied chunk sizes
    for step in [1usize, 3, 7, 17, 64, 128] {
        let mut h = Sha512::new();
        for chunk in multi.chunks(step) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), multi_expected);
    }
}

#[test]
fn hmac_sha256_rfc4231_vectors() {
    // Test Case 1
    let tc1_exp: [u8; 32] =
        decode_hex_array("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    assert_eq!(hmac_sha256(&[0x0b; 20], b"Hi There"), tc1_exp);

    // Test Case 2
    let tc2_exp: [u8; 32] =
        decode_hex_array("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    assert_eq!(
        hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
        tc2_exp
    );

    // Test Case 3
    let tc3_exp: [u8; 32] =
        decode_hex_array("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
    assert_eq!(hmac_sha256(&[0xaa; 20], &[0xdd; 50]), tc3_exp);

    // Test Case 6 (key longer than 64-byte block size)
    let tc6_exp: [u8; 32] =
        decode_hex_array("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    assert_eq!(
        hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        ),
        tc6_exp
    );
}

#[test]
fn hkdf_rfc5869_and_tls13_rfc8448_vectors() {
    // RFC 5869 Test Case 1
    let ikm = [0x0bu8; 22];
    let salt = decode_hex("000102030405060708090a0b0c");
    let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
    let exp_prk: [u8; 32] =
        decode_hex_array("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    let exp_okm = decode_hex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
         34007208d5b887185865",
    );

    let prk = hkdf_extract(&salt, &ikm);
    assert_eq!(prk, exp_prk);
    let okm = hkdf_expand(&prk, &info, 42).expect("hkdf_expand failed");
    assert_eq!(okm, exp_okm);

    // RFC 5869 Test Case 3 (empty salt, empty info)
    let exp_prk3: [u8; 32] =
        decode_hex_array("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04");
    let exp_okm3 = decode_hex(
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
         9d201395faa4b61a96c8",
    );
    let prk3 = hkdf_extract(&[], &ikm);
    assert_eq!(prk3, exp_prk3);
    assert_eq!(hkdf_expand(&prk3, &[], 42).unwrap(), exp_okm3);

    // RFC 8448 Section 3 TLS 1.3 Early Secret & Derive-Secret(early, "derived", "")
    let early = hkdf_extract(&[0u8; 32], &[0u8; 32]);
    let exp_early: [u8; 32] =
        decode_hex_array("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
    assert_eq!(early, exp_early);

    let derived = derive_secret(&early, b"derived", &sha256(b"")).unwrap();
    let exp_derived: [u8; 32] =
        decode_hex_array("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba");
    assert_eq!(derived, exp_derived);

    let via_expand = hkdf_expand_label(&early, b"derived", &sha256(b""), 32).unwrap();
    assert_eq!(via_expand.as_slice(), &exp_derived);
}

#[test]
fn chacha20_poly1305_rfc8439_vectors_and_tamper_rejection() {
    // RFC 8439 Section 2.5.2 Poly1305 vector
    let poly_key: [u8; 32] =
        decode_hex_array("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    let poly_msg = b"Cryptographic Forum Research Group";
    let poly_exp: [u8; 16] = decode_hex_array("a8061dc1305136c6c22b8baf0c0127a9");
    assert_eq!(Poly1305::mac(&poly_key, poly_msg), poly_exp);

    // Streaming Poly1305 equivalence
    let mut poly = Poly1305::new(&poly_key);
    for chunk in poly_msg.chunks(5) {
        poly.update(chunk);
    }
    assert_eq!(poly.finalize(), poly_exp);

    // RFC 8439 Section 2.8.2 AEAD test vector
    let plaintext = b"Ladies and Gentlemen of the class of '99: \
                      If I could offer you only one tip for the future, sunscreen would be it.";
    let key: [u8; 32] =
        decode_hex_array("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce: [u8; 12] = decode_hex_array("070000004041424344454647");
    let aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
    let expected_ct = decode_hex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116",
    );
    let expected_tag: [u8; 16] = decode_hex_array("1ae10b594f09e26a7e902ecbd0600691");

    let (ct, tag) = ChaCha20Poly1305::encrypt(&key, &nonce, &aad, plaintext);
    assert_eq!(ct, expected_ct);
    assert_eq!(tag, expected_tag);

    let decrypted = ChaCha20Poly1305::decrypt(&key, &nonce, &aad, &ct, &tag).unwrap();
    assert_eq!(decrypted, plaintext);

    // Tampered ciphertext rejected
    let mut bad_ct = ct.clone();
    bad_ct[10] ^= 0x01;
    assert_eq!(
        ChaCha20Poly1305::decrypt(&key, &nonce, &aad, &bad_ct, &tag),
        Err(CryptoError::AuthFailed)
    );

    // Tampered tag rejected
    let mut bad_tag = tag;
    bad_tag[15] ^= 0x80;
    assert_eq!(
        ChaCha20Poly1305::decrypt(&key, &nonce, &aad, &ct, &bad_tag),
        Err(CryptoError::AuthFailed)
    );

    // Tampered AAD rejected
    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 0x04;
    assert_eq!(
        ChaCha20Poly1305::decrypt(&key, &nonce, &bad_aad, &ct, &tag),
        Err(CryptoError::AuthFailed)
    );

    // ChaCha20 stream symmetry check
    let mut buf = plaintext.to_vec();
    ChaCha20::new(&key, &nonce, 1).apply_keystream(&mut buf);
    assert_eq!(buf, expected_ct);
    ChaCha20::new(&key, &nonce, 1).apply_keystream(&mut buf);
    assert_eq!(buf, plaintext);
}

#[test]
fn x25519_rfc7748_section6_1_and_low_order_rejection() {
    let alice_priv: [u8; 32] =
        decode_hex_array("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let alice_pub_exp: [u8; 32] =
        decode_hex_array("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob_priv: [u8; 32] =
        decode_hex_array("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let bob_pub_exp: [u8; 32] =
        decode_hex_array("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared_exp: [u8; 32] =
        decode_hex_array("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    let alice_pub = x25519_base(&alice_priv);
    let bob_pub = x25519_base(&bob_priv);
    assert_eq!(alice_pub, alice_pub_exp);
    assert_eq!(bob_pub, bob_pub_exp);
    assert_eq!(x25519(&alice_priv, &bob_pub), shared_exp);
    assert_eq!(x25519(&bob_priv, &alice_pub), shared_exp);
    assert_eq!(
        x25519_diffie_hellman(&alice_priv, &bob_pub).unwrap(),
        shared_exp
    );

    // Low-order peer keys produce all-zero shared secret and MUST be rejected.
    let zero_point = [0u8; 32];
    let mut one_point = [0u8; 32];
    one_point[0] = 1;
    assert_eq!(
        x25519_diffie_hellman(&alice_priv, &zero_point),
        Err(CryptoError::InvalidKey)
    );
    assert_eq!(
        x25519_diffie_hellman(&alice_priv, &one_point),
        Err(CryptoError::InvalidKey)
    );
}

#[test]
fn ed25519_rfc8032_section7_1_vectors_and_tamper_rejection() {
    let vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "72",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "af82",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];

    for (seed_hex, msg_hex, pub_hex, sig_hex) in vectors {
        let seed: [u8; 32] = decode_hex_array(seed_hex);
        let msg = decode_hex(msg_hex);
        let exp_pub: [u8; 32] = decode_hex_array(pub_hex);
        let exp_sig: [u8; 64] = decode_hex_array(sig_hex);

        let pubkey = ed25519_public_from_seed(&seed);
        assert_eq!(pubkey, exp_pub);

        let sig = ed25519_sign(&seed, &msg);
        assert_eq!(sig, exp_sig);
        assert_eq!(ed25519_verify(&pubkey, &msg, &sig), Ok(()));

        // Flip bit in signature -> rejected
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert_eq!(
            ed25519_verify(&pubkey, &msg, &bad_sig),
            Err(CryptoError::InvalidSignature)
        );

        // Tampered message -> rejected
        let mut bad_msg = msg.clone();
        bad_msg.push(0x42);
        assert_eq!(
            ed25519_verify(&pubkey, &bad_msg, &sig),
            Err(CryptoError::InvalidSignature)
        );

        // Non-canonical S >= L -> rejected
        let mut non_canon_sig = sig;
        non_canon_sig[63] |= 0x20;
        assert_eq!(
            ed25519_verify(&pubkey, &msg, &non_canon_sig),
            Err(CryptoError::InvalidSignature)
        );
    }
}

#[test]
fn x509_strict_der_and_hostname_matching() {
    // Indefinite length rejected
    assert_eq!(
        X509Cert::parse_der(&[0x30, 0x80, 0x00, 0x00]),
        Err(CryptoError::InvalidDer)
    );
    // Non-minimal long length for < 128 bytes rejected
    assert_eq!(
        X509Cert::parse_der(&[0x30, 0x81, 0x01, 0x00]),
        Err(CryptoError::InvalidDer)
    );
    // Leading zero in length octets rejected
    assert_eq!(
        X509Cert::parse_der(&[0x30, 0x82, 0x00, 0x80]),
        Err(CryptoError::InvalidDer)
    );

    // DNS matching rules
    assert!(dns_name_matches("api.rustic.test", "API.RUSTIC.TEST"));
    assert!(dns_name_matches("*.example.com", "sub.example.com"));
    assert!(!dns_name_matches("*.example.com", "a.b.example.com"));
    assert!(!dns_name_matches("*.example.com", "example.com"));
    assert!(!dns_name_matches("*.com", "example.com"));
    assert!(!dns_name_matches("a*.example.com", "ab.example.com"));
}
