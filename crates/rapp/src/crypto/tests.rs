// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use snow::{
    params::{CipherChoice, DHChoice, HashChoice},
    resolvers::CryptoResolver,
    types::Cipher,
};

use super::{
    CHACHA20_KEY_SIZE, CipherChaChaPoly, Dh25519, NOISE_TAG_SIZE, RappCryptoResolver,
    SHA512_HASH_LEN, X25519_KEY_SIZE,
};

const PROLOGUE_OFFER_HASH_SIZE: usize = 32;
const PROLOGUE_OFFER_HASH_FILL: u8 = 0xaa;
const TEST_DH_PRIVATE_BYTE: u8 = 0x11;
const TEST_DH_PEER_BYTE: u8 = 0x22;
const TEST_CIPHER_KEY_BYTE: u8 = 0x33;
const TEST_NOISE_KEY_BYTE: u8 = 0x42;
const TAMPER_FLIP_MASK: u8 = 0x01;
const SCRATCH_FILL_BYTE: u8 = 0xff;
const PEER_PAD_BYTE: u8 = 0xee;
const X25519_HIGH_BIT_MASK: u8 = 0x80;
const TEST_NONCE_COUNTER: u64 = 0x0102_0304_0506_0708;

/// RAPP v26.12.25 section 4.3 item 1: the pairing prologue on BLE is 146 bytes.
#[test]
fn pairing_prologue_matches_the_specified_length() {
    const BLE_PAIRING_PROLOGUE_LENGTH: usize = 146;
    let prologue = super::pairing_prologue(
        [PROLOGUE_OFFER_HASH_FILL; PROLOGUE_OFFER_HASH_SIZE],
        "fi.refineid.rapp.ble",
    )
    .expect("pairing prologue encodes");
    assert_eq!(prologue.len(), BLE_PAIRING_PROLOGUE_LENGTH);
}

#[test]
fn resolver_admits_only_mandatory_rapp_primitives() {
    let resolver = RappCryptoResolver;
    assert!(resolver.resolve_rng().is_some());
    assert!(resolver.resolve_dh(&DHChoice::Curve25519).is_some());
    assert!(resolver.resolve_dh(&DHChoice::Curve448).is_none());
    assert!(resolver.resolve_cipher(&CipherChoice::ChaChaPoly).is_some());
    assert!(resolver.resolve_cipher(&CipherChoice::AESGCM).is_none());
    assert!(resolver.resolve_hash(&HashChoice::SHA512).is_some());
    assert!(resolver.resolve_hash(&HashChoice::SHA256).is_none());
    assert!(resolver.resolve_hash(&HashChoice::Blake2s).is_none());
    assert!(resolver.resolve_hash(&HashChoice::Blake2b).is_none());
}

#[test]
fn resolver_dh_rejects_low_order_and_short_buffers() {
    let mut dh = Dh25519::default();
    snow::types::Dh::set(&mut dh, &[TEST_DH_PRIVATE_BYTE; X25519_KEY_SIZE]);

    let mut out = [0_u8; X25519_KEY_SIZE];
    let low_order = [0_u8; X25519_KEY_SIZE];
    assert!(snow::types::Dh::dh(&dh, &low_order, &mut out).is_err());

    let short_pub = [TEST_DH_PEER_BYTE; X25519_KEY_SIZE - 1];
    assert!(snow::types::Dh::dh(&dh, &short_pub, &mut out).is_err());

    let mut short_out = [0_u8; X25519_KEY_SIZE - 1];
    let valid_pub = crate::noise::x25519_public_key(&[TEST_DH_PEER_BYTE; X25519_KEY_SIZE]);
    assert!(snow::types::Dh::dh(&dh, &valid_pub, &mut short_out).is_err());
}

#[test]
fn resolver_cipher_rejects_tampered_and_short_ciphertext_and_wipes_output() {
    let mut cipher = CipherChaChaPoly::default();
    cipher.set(&[TEST_CIPHER_KEY_BYTE; CHACHA20_KEY_SIZE]);

    let plaintext = b"rapp-resolver-check";
    let mut sealed = vec![0_u8; plaintext.len() + NOISE_TAG_SIZE];
    // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce counter.
    let sealed_len = cipher.encrypt(0, b"aad", plaintext, &mut sealed);
    assert_eq!(sealed_len, plaintext.len() + NOISE_TAG_SIZE);

    let mut opened = vec![0_u8; plaintext.len()];
    let opened_len = cipher
        // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce counter.
        .decrypt(0, b"aad", &sealed, &mut opened)
        .expect("valid ciphertext opens");
    assert_eq!(&opened[..opened_len], plaintext);

    let mut tampered = sealed.clone();
    tampered[0] ^= TAMPER_FLIP_MASK;
    opened.fill(SCRATCH_FILL_BYTE);
    // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce counter.
    assert!(cipher.decrypt(0, b"aad", &tampered, &mut opened).is_err());
    assert!(
        opened.iter().all(|&byte| byte == 0),
        "failed decryption wipes destination slice"
    );

    let short_ct = [0_u8; NOISE_TAG_SIZE - 1];
    // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce counter.
    assert!(cipher.decrypt(0, b"aad", &short_ct, &mut opened).is_err());

    let mut short_out = vec![0_u8; plaintext.len() - 1];
    // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce counter.
    assert!(cipher.decrypt(0, b"aad", &sealed, &mut short_out).is_err());
}

#[test]
fn resolver_dh_matches_rfc7748_kat_with_snow_sized_buffers() {
    // RFC 7748 section 6.1 X25519 test vector.
    let alice_private =
        hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .expect("valid hex");
    let alice_expected_public =
        hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
            .expect("valid hex");
    let bob_public =
        hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
            .expect("valid hex");
    let expected_shared =
        hex::decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
            .expect("valid hex");

    let mut dh = Dh25519::default();
    snow::types::Dh::set(&mut dh, &alice_private);
    assert_eq!(
        snow::types::Dh::pubkey(&dh),
        alice_expected_public.as_slice()
    );

    // snow allocates MAXDHLEN = 56 byte scratch buffers for peer keys and output.
    const SNOW_MAX_DH_LEN: usize = 56;
    const SENTINEL: u8 = 0xa5;
    let mut padded_peer = [PEER_PAD_BYTE; SNOW_MAX_DH_LEN];
    padded_peer[..X25519_KEY_SIZE].copy_from_slice(&bob_public);
    let mut out = [SENTINEL; SNOW_MAX_DH_LEN];

    snow::types::Dh::dh(&dh, &padded_peer, &mut out).expect("RFC 7748 DH succeeds");
    assert_eq!(&out[..X25519_KEY_SIZE], expected_shared.as_slice());
    assert!(
        out[X25519_KEY_SIZE..].iter().all(|&byte| byte == SENTINEL),
        "trailing bytes beyond X25519_KEY_SIZE must stay untouched"
    );

    // RFC 7748 section 5: the most significant bit of u-coordinate byte 31 is masked.
    padded_peer[X25519_KEY_SIZE - 1] |= X25519_HIGH_BIT_MASK;
    let mut masked_out = [0_u8; X25519_KEY_SIZE];
    snow::types::Dh::dh(&dh, &padded_peer, &mut masked_out).expect("masked high-bit DH succeeds");
    assert_eq!(masked_out.as_slice(), expected_shared.as_slice());
}

#[test]
fn resolver_dh_generate_preserves_existing_key_on_rng_failure() {
    struct FailingRng;
    impl snow::types::Random for FailingRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
            if let Some(first) = dest.first_mut() {
                *first = SCRATCH_FILL_BYTE;
            }
            Err(snow::Error::Rng)
        }
    }

    let initial_private = [TEST_DH_PRIVATE_BYTE; X25519_KEY_SIZE];
    let mut dh = Dh25519::default();
    snow::types::Dh::set(&mut dh, &initial_private);
    let initial_public = snow::types::Dh::pubkey(&dh).to_vec();

    assert!(snow::types::Dh::generate(&mut dh, &mut FailingRng).is_err());
    assert_eq!(snow::types::Dh::privkey(&dh), initial_private.as_slice());
    assert_eq!(snow::types::Dh::pubkey(&dh), initial_public.as_slice());
}

#[test]
fn resolver_cipher_matches_noise_asymmetric_nonce_and_rekey() {
    use chacha20poly1305::{
        ChaCha20Poly1305, KeyInit,
        aead::{Aead, Payload},
    };

    // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test key fixture.
    let key = [TEST_NOISE_KEY_BYTE; CHACHA20_KEY_SIZE];
    let mut cipher = CipherChaChaPoly::default();
    cipher.set(&key);

    // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce counter.
    let nonce_counter: u64 = TEST_NONCE_COUNTER;
    let aad = b"noise-aad";
    let plaintext = b"noise-asymmetric-nonce";
    let mut actual = vec![0_u8; plaintext.len() + NOISE_TAG_SIZE];
    let written = cipher.encrypt(nonce_counter, aad, plaintext, &mut actual);
    assert_eq!(written, actual.len());

    // codeql[rust/hard-coded-cryptographic-value]: Noise 4-byte zero nonce prefix in reference test vector.
    let mut expected_nonce = [0_u8; super::CHACHA20_NONCE_SIZE];
    expected_nonce[super::NOISE_NONCE_ZERO_PREFIX_LEN..]
        .copy_from_slice(&nonce_counter.to_le_bytes());
    let expected = ChaCha20Poly1305::new((&key).into())
        .encrypt(
            (&expected_nonce).into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("reference RFC 8439 encrypt");
    assert_eq!(actual, expected);

    // Noise rev 34 section 4.2 rekey: ENCRYPT(k, 2^64-1, "", zeros(32))[..32].
    cipher.rekey();
    // codeql[rust/hard-coded-cryptographic-value]: Noise rev 34 s4.2 rekey nonce prefix in reference test vector.
    let mut max_nonce = [0_u8; super::CHACHA20_NONCE_SIZE];
    max_nonce[super::NOISE_NONCE_ZERO_PREFIX_LEN..].copy_from_slice(&u64::MAX.to_le_bytes());
    let rekey_ct = ChaCha20Poly1305::new((&key).into())
        .encrypt(
            (&max_nonce).into(),
            Payload {
                msg: &[0_u8; CHACHA20_KEY_SIZE],
                aad: &[],
            },
        )
        .expect("reference rekey encrypt");
    let rekeyed_key: [u8; CHACHA20_KEY_SIZE] = rekey_ct[..CHACHA20_KEY_SIZE]
        .try_into()
        .expect("32-byte rekeyed key");

    let mut post_rekey_actual = vec![0_u8; plaintext.len() + NOISE_TAG_SIZE];
    // codeql[rust/hard-coded-cryptographic-value]: Deterministic post-rekey unit-test nonce counter.
    cipher.encrypt(1, aad, plaintext, &mut post_rekey_actual);
    // codeql[rust/hard-coded-cryptographic-value]: Noise 4-byte zero nonce prefix in reference test vector.
    let mut post_rekey_nonce = [0_u8; super::CHACHA20_NONCE_SIZE];
    post_rekey_nonce[super::NOISE_NONCE_ZERO_PREFIX_LEN..].copy_from_slice(&1_u64.to_le_bytes());
    let post_rekey_expected = ChaCha20Poly1305::new((&rekeyed_key).into())
        .encrypt(
            (&post_rekey_nonce).into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("reference post-rekey encrypt");
    assert_eq!(post_rekey_actual, post_rekey_expected);
}

#[test]
fn resolver_hash_matches_fips180_4_kat_and_resets_cleanly() {
    // FIPS 180-4 SHA-512("abc").
    let expected = hex::decode(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    )
    .expect("valid hex");

    let mut hasher = RappCryptoResolver
        .resolve_hash(&HashChoice::SHA512)
        .expect("SHA512 resolves");
    let mut first = [0_u8; SHA512_HASH_LEN];
    let mut second = [0_u8; SHA512_HASH_LEN];

    // Verify explicit reset() discards prior absorbed bytes.
    hasher.input(b"discarded-prefix");
    hasher.reset();
    hasher.input(b"abc");
    hasher.result(&mut first);
    assert_eq!(first.as_slice(), expected.as_slice());

    // Verify result() resets state via finalize_reset().
    hasher.input(b"abc");
    hasher.result(&mut second);
    assert_eq!(second.as_slice(), expected.as_slice());
}
