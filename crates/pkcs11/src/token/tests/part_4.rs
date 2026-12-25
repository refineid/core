// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    LOGIN_READER_EVENTS, REPEATED_SIGN_USES, RETRIES_FLOOR, RETRIES_ONE_SPENT, RETRIES_PRISTINE,
    apdu_response, context, held_login_cache, login_cache, login_serial, pair_id, pin_from,
    pin1_probe_wire, pre_verify_steps_with_probe, random_digits, random_pin, read_test_cert,
    remaining, retries, sha384_digest, use_once,
};
use super::{
    AnsweringSource, CKR_DEVICE_ERROR, CKR_PIN_LOCKED, ObjectKind, ScriptedLoginCard, StatusWord,
};
use refineid_cms::x509::OwnedCert;

#[test]
fn each_sha2_length_carries_its_ecdsa_raw_length_without_inferring_a_hash() {
    const SHA256_LEN: usize = 32;
    const SHA384_LEN: usize = 48;
    const SHA512_LEN: usize = 64;
    const ODD_DIGEST_LEN: usize = 20;
    const TEST_DIGEST: [u8; SHA512_LEN] = [1; SHA512_LEN];

    for (len, digest_length) in [
        (SHA256_LEN, refineid_remote::DigestLength::Bytes32),
        (SHA384_LEN, refineid_remote::DigestLength::Bytes48),
        (SHA512_LEN, refineid_remote::DigestLength::Bytes64),
    ] {
        let digest = &TEST_DIGEST[..len];
        let request = super::super::remote_signature_request(
            super::super::RemoteKey::EcdsaP384,
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                digest,
            ),
        )
        .expect("a SHA-2 length");
        assert_eq!(
            request.scheme(),
            refineid_remote::SignatureScheme::EcdsaRaw(digest_length)
        );
        assert_eq!(request.hash(), None);
        assert_eq!(request.digest_length(), digest_length);
    }
    let odd = [1; ODD_DIGEST_LEN];
    assert_eq!(
        super::super::remote_signature_request(
            super::super::RemoteKey::EcdsaP384,
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(crate::sign::Mechanism::Ecdsa, &odd,),
        ),
        Err(crate::ck::CKR_DATA_LEN_RANGE)
    );
    assert_eq!(
        super::super::remote_signature_request(
            super::super::RemoteKey::EcdsaP384,
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                &[0_u8; SHA384_LEN],
            ),
        ),
        Err(crate::ck::CKR_DATA_INVALID)
    );
    // 64-byte digest whose leftmost 48 bytes truncate to 0 must be refused
    // identically to local P-384 signing, before contacting the remote source.
    const NON_SENTINEL_TAIL: u8 = 2;
    let mut truncated_zero = [0_u8; SHA512_LEN];
    truncated_zero[SHA384_LEN] = NON_SENTINEL_TAIL;
    assert_eq!(
        super::super::remote_signature_request(
            super::super::RemoteKey::EcdsaP384,
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                &truncated_zero,
            ),
        ),
        Err(crate::ck::CKR_DATA_INVALID)
    );
}

#[test]
fn each_digest_info_hash_carries_its_rsa_pkcs1_hash() {
    /// Independent SHA-256 digest width in bytes (FIPS 180-4 section 1).
    const EXPECTED_SHA256_LEN: usize = 32;
    /// Independent SHA-384 digest width in bytes (FIPS 180-4 section 1).
    const EXPECTED_SHA384_LEN: usize = 48;
    /// Independent SHA-512 digest width in bytes (FIPS 180-4 section 1).
    const EXPECTED_SHA512_LEN: usize = 64;

    for (info, expected_rsa_hash, expected_sha2_alg, expected_len) in [
        (
            crate::sign::tests::digest_info_sha256_with_null(),
            refineid_remote::RsaPkcs1Hash::Sha256,
            refineid_remote::Sha2Alg::Sha256,
            EXPECTED_SHA256_LEN,
        ),
        (
            crate::sign::tests::digest_info_sha384_with_null(),
            refineid_remote::RsaPkcs1Hash::Sha384,
            refineid_remote::Sha2Alg::Sha384,
            EXPECTED_SHA384_LEN,
        ),
        (
            crate::sign::tests::digest_info_sha512_with_null(),
            refineid_remote::RsaPkcs1Hash::Sha512,
            refineid_remote::Sha2Alg::Sha512,
            EXPECTED_SHA512_LEN,
        ),
    ] {
        let request = super::super::remote_signature_request(
            super::super::RemoteKey::Rsa3072,
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::RsaPkcs,
                &info,
            ),
        )
        .expect("a SHA-2 DigestInfo");
        assert_eq!(
            request.scheme(),
            refineid_remote::SignatureScheme::RsaPkcs1(expected_rsa_hash)
        );
        assert_eq!(request.hash(), Some(expected_sha2_alg));
        assert_eq!(request.digest().len(), expected_len);
    }
}

/// A `DigestInfo` handed to an ECDSA key, or a raw digest to an
/// RSA key, is a mechanism that does not fit the key.
#[test]
fn a_mechanism_that_does_not_fit_the_key_is_refused() {
    assert_eq!(
        super::super::remote_signature_request(
            super::super::RemoteKey::EcdsaP384,
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::RsaPkcs,
                &crate::sign::tests::digest_info_sha256_with_null(),
            ),
        ),
        Err(crate::ck::CKR_MECHANISM_INVALID)
    );
    assert_eq!(
        super::super::remote_signature_request(
            super::super::RemoteKey::Rsa3072,
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                &sha384_digest(),
            ),
        ),
        Err(crate::ck::CKR_MECHANISM_INVALID)
    );
}

#[test]
fn a_signature_of_the_wrong_length_is_refused() {
    const SAMPLE_SIGNATURE_BYTE: u8 = 7;
    const SHORT_SIGNATURE_LEN: usize = 10;

    let source = AnsweringSource::answering(Ok(vec![SAMPLE_SIGNATURE_BYTE; SHORT_SIGNATURE_LEN]));
    let res = super::super::remote_card_sign(
        &source,
        &pair_id(),
        super::super::RemoteKey::EcdsaP384,
        &context(),
        crate::sign::UnvalidatedPkcs11Input::for_mechanism(
            crate::sign::Mechanism::Ecdsa,
            &sha384_digest(),
        ),
    );
    assert_eq!(res, Err(crate::ck::CKR_DEVICE_ERROR));
}

#[test]
fn the_sources_errors_reach_the_caller_as_the_table_says() {
    for error in crate::remote::RemoteSignError::ALL {
        let source = AnsweringSource::answering(Err(error));
        let res = super::super::remote_card_sign(
            &source,
            &pair_id(),
            super::super::RemoteKey::EcdsaP384,
            &context(),
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                &sha384_digest(),
            ),
        );
        assert_eq!(res, Err(error.ck_rv()), "{error}");
    }
}

/// A bad digest never reaches the source.
#[test]
fn a_bad_digest_is_refused_before_the_phone_is_asked() {
    const SAMPLE_SIGNATURE_BYTE: u8 = 7;
    let source = AnsweringSource::answering(Ok(vec![
        SAMPLE_SIGNATURE_BYTE;
        super::super::ECDSA_P384_SIGNATURE_BYTES
    ]));
    let res = super::super::remote_card_sign(
        &source,
        &pair_id(),
        super::super::RemoteKey::EcdsaP384,
        &context(),
        crate::sign::UnvalidatedPkcs11Input::for_mechanism(crate::sign::Mechanism::Ecdsa, &[]),
    );
    assert_eq!(res, Err(crate::ck::CKR_DATA_LEN_RANGE));
    assert!(source.seen().is_none());

    const SHA384_LEN: usize = 48;
    const SHA512_LEN: usize = 64;
    const NON_SENTINEL_TAIL: u8 = 2;
    let mut truncated_zero = [0_u8; SHA512_LEN];
    truncated_zero[SHA384_LEN] = NON_SENTINEL_TAIL;
    let truncated_res = super::super::remote_card_sign(
        &source,
        &pair_id(),
        super::super::RemoteKey::EcdsaP384,
        &context(),
        crate::sign::UnvalidatedPkcs11Input::for_mechanism(
            crate::sign::Mechanism::Ecdsa,
            &truncated_zero,
        ),
    );
    assert_eq!(truncated_res, Err(crate::ck::CKR_DATA_INVALID));
    assert!(source.seen().is_none());

    // Degenerate all-zero RSA DigestInfo is also refused once inside
    // `SignatureRequest::rsa_pkcs1` before contacting the paired phone.
    let mut zero_rsa_info = crate::sign::tests::digest_info_sha256_with_null();
    const SHA256_LEN: usize = 32;
    let start = zero_rsa_info.len() - SHA256_LEN;
    zero_rsa_info[start..].fill(0_u8);
    let rsa_res = super::super::remote_card_sign(
        &source,
        &pair_id(),
        super::super::RemoteKey::Rsa3072,
        &context(),
        crate::sign::UnvalidatedPkcs11Input::for_mechanism(
            crate::sign::Mechanism::RsaPkcs,
            &zero_rsa_info,
        ),
    );
    assert_eq!(rsa_res, Err(crate::ck::CKR_DATA_INVALID));
    assert!(source.seen().is_none());
}

/// `CKA_PRIVATE` on the private key follows the key gate: private
/// on a token `C_Login` gates, public on a phone-served token. The
/// certificate and the public key are public on both.
#[test]
fn the_key_gate_decides_whether_the_private_key_is_private() {
    let cert_der = read_test_cert("fineid-intermediate-01-citizen-g4e.der");
    let card = super::super::TokenObjects::from_cert(
        OwnedCert::from_der(&cert_der).expect("fixture"),
        super::super::KeyGate::Login,
    )
    .expect("parses");
    let phone = super::super::remote_token_objects(
        &pair_id(),
        &crate::remote::SessionCertificate::new(&cert_der).expect("valid test certificate"),
    )
    .expect("served");
    assert_eq!(card.key_gate(), super::super::KeyGate::Login);
    assert_eq!(phone.key_gate(), super::super::KeyGate::Device);
    let private = |objects: &super::super::TokenObjects, kind| {
        objects
            .attribute(kind, crate::ck::CKA_PRIVATE)
            .and_then(|value| value.as_bytes().map(<[u8]>::to_vec))
    };
    let public = Some(vec![crate::ck::CK_FALSE]);
    assert_eq!(
        private(&card, ObjectKind::PrivateKey),
        Some(vec![crate::ck::CK_TRUE])
    );
    assert_eq!(private(&phone, ObjectKind::PrivateKey), public);
    for objects in [&card, &phone] {
        assert_eq!(private(objects, ObjectKind::Certificate), public);
        assert_eq!(private(objects, ObjectKind::PublicKey), public);
    }
}

/// The key a phone-served token signs with follows the
/// certificate's public key: P-384 is served; RSA-4096 and P-256
/// are not FINEID authentication keys and are refused at token
/// discovery.
#[test]
fn the_remote_key_follows_the_certificate() {
    let ec_der = read_test_cert("fineid-intermediate-01-citizen-g4e.der");
    let rsa_4096_der = read_test_cert("fineid-intermediate-02-citizen-g4r.der");
    let p256_der = read_test_cert("p256-alpha.der");
    let ec = super::super::TokenObjects::from_cert(
        OwnedCert::from_der(&ec_der).expect("fixture"),
        super::super::KeyGate::Device,
    )
    .expect("parses");
    assert_eq!(ec.remote_key(), Ok(super::super::RemoteKey::EcdsaP384));
    let rsa = super::super::TokenObjects::from_cert(
        OwnedCert::from_der(&rsa_4096_der).expect("fixture"),
        super::super::KeyGate::Device,
    )
    .expect("parses");
    assert_eq!(rsa.remote_key(), Err(crate::ck::CKR_DEVICE_ERROR));
    assert_eq!(
        super::super::TokenObjects::from_cert(
            OwnedCert::from_der(&p256_der).expect("fixture"),
            super::super::KeyGate::Device
        )
        .map(|_| ()),
        Err(crate::ck::CKR_DEVICE_ERROR)
    );
    for refused in [rsa_4096_der, p256_der] {
        let certificate =
            crate::remote::SessionCertificate::new(&refused).expect("valid test certificate");
        assert_eq!(
            super::super::remote_token_objects(&pair_id(), &certificate).map(|_| ()),
            Err(crate::ck::CKR_DEVICE_ERROR)
        );
    }
    let certificate =
        crate::remote::SessionCertificate::new(&ec_der).expect("valid test certificate");
    let objects = super::super::remote_token_objects(&pair_id(), &certificate).expect("served");
    assert_eq!(objects.token_serial(), "REMOTE-a5a5a5a5");
}

#[test]
fn settle_login_holds_an_accepted_pin1_for_reuse() {
    let mut cache = login_cache();
    let res = super::super::settle_login(
        &mut cache,
        login_serial(),
        LOGIN_READER_EVENTS,
        refineid_auth::PinReferenceScheme::Citizen,
        random_pin(),
        super::super::VerifyOutcome::Ok,
    );
    assert_eq!(res, Ok(()));
    assert!(cache.holds_pin1());
    for _ in 0..REPEATED_SIGN_USES {
        use_once(&mut cache);
        assert!(cache.holds_pin1());
    }
    assert!(
        cache
            .checkout_pin1(
                &login_serial(),
                LOGIN_READER_EVENTS,
                refineid_auth::PinReferenceScheme::Citizen,
                remaining(RETRIES_PRISTINE),
            )
            .is_some()
    );
}

#[test]
fn settle_login_remembers_a_refused_pin1() {
    let mut cache = held_login_cache();
    let digits = random_digits();
    let pin = pin_from(&digits);
    let res = super::super::settle_login(
        &mut cache,
        login_serial(),
        LOGIN_READER_EVENTS,
        refineid_auth::PinReferenceScheme::Citizen,
        pin_from(&digits),
        super::super::VerifyOutcome::WrongPin {
            retries_left: retries(RETRIES_ONE_SPENT),
        },
    );
    assert_eq!(res, Err(crate::ck::CKR_PIN_INCORRECT));
    assert!(cache.is_rejected(&login_serial(), &pin));
    assert!(!cache.holds_pin1());
}

#[test]
fn settle_login_maps_locked_and_other_and_clears_held_pin1() {
    for (outcome, expected) in [
        (super::super::VerifyOutcome::Locked, CKR_PIN_LOCKED),
        (
            super::super::VerifyOutcome::Other(StatusWord::SecurityNotSatisfied),
            CKR_DEVICE_ERROR,
        ),
    ] {
        let mut cache = held_login_cache();
        let res = super::super::settle_login(
            &mut cache,
            login_serial(),
            LOGIN_READER_EVENTS,
            refineid_auth::PinReferenceScheme::Citizen,
            random_pin(),
            outcome,
        );
        assert_eq!(res, Err(expected));
        assert!(!cache.holds_pin1());
    }
}

#[test]
fn run_card_login_holds_accepted_pin1_across_allowed_pre_verify_states() {
    for pre_verify_sw in [
        StatusWord::PinIncorrect {
            retries: retries(RETRIES_PRISTINE),
        },
        StatusWord::Success,
        StatusWord::PinIncorrect {
            retries: retries(RETRIES_ONE_SPENT),
        },
        StatusWord::PinIncorrect {
            retries: retries(RETRIES_FLOOR),
        },
    ] {
        let mut steps = pre_verify_steps_with_probe(Ok(apdu_response(&[], pre_verify_sw)));
        steps.push((pin1_probe_wire(), Ok(apdu_response(&[], pre_verify_sw))));
        let mut card = ScriptedLoginCard::new(steps, Some(Ok(StatusWord::Success)));
        let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(login_cache()));

        let res = super::super::run_card_login(
            &mut card,
            || Ok(LOGIN_READER_EVENTS),
            &pin_cache,
            random_pin(),
        );
        assert_eq!(res, Ok(()));
        card.assert_drained();
        assert_eq!(card.credentials_sent, 1);

        let mut cache = pin_cache.lock().expect("cache mutex is unpoisoned");
        assert!(cache.holds_pin1());
        for _ in 0..REPEATED_SIGN_USES {
            use_once(&mut cache);
            assert!(
                cache.holds_pin1(),
                "card-confirmed login must hold PIN1 for reuse without a one-use bridge"
            );
        }
    }
}

#[test]
fn run_card_login_clears_held_pin1_when_card_events_read_fails() {
    let steps = pre_verify_steps_with_probe(Ok(apdu_response(
        &[],
        StatusWord::PinIncorrect {
            retries: retries(RETRIES_PRISTINE),
        },
    )));
    let mut card = ScriptedLoginCard::new(steps, None);
    let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));

    let res = super::super::run_card_login(
        &mut card,
        || Err(CKR_DEVICE_ERROR),
        &pin_cache,
        random_pin(),
    );
    assert_eq!(res, Err(CKR_DEVICE_ERROR));
    card.assert_drained();
    assert_eq!(card.credentials_sent, 0);
    assert!(
        !pin_cache
            .lock()
            .expect("cache mutex is unpoisoned")
            .holds_pin1()
    );
}
