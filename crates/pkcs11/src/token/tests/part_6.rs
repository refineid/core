// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    LOGIN_READER_EVENTS, REPEATED_SIGN_USES, RETRIES_BELOW_FLOOR, RETRIES_ONE_SPENT,
    RETRIES_PRISTINE, apdu_response, held_login_cache, login_cache, login_serial, pin_from,
    pin1_probe_wire, pre_verify_steps_with_probe, random_digits, retries,
};
use super::{CKR_PIN_LOCKED, ScriptedLoginCard, StatusWord};

#[test]
fn run_card_sign_settles_accepted_wrong_locked_and_floor_outcomes() {
    const SIGNATURE_FILL: u8 = 0x5A;
    let digest = refineid_digest::Sha384::of(b"ecdsa p384 sign settlement test");
    let signature = vec![SIGNATURE_FILL; super::super::ECDSA_P384_SIGNATURE_BYTES];
    let mse_wire = refineid_sign::commands::MseSet {
        alg_ref: refineid_sign::commands::SignatureAlgRef::SHA384_ECDSA,
        key_ref: refineid_sign::KeyRef::Auth
            .reference(refineid_sign::SignScheme::Citizen)
            .expect("citizen auth key has a reference"),
    }
    .into_apdu()
    .expect("MSE:Set encodes")
    .as_bytes()
    .to_vec();
    let hash_wire = refineid_sign::commands::PsoHashExternal {
        hash: refineid_sign::commands::ExternalHashValue::Sha384(digest),
    }
    .into_apdu()
    .expect("PSO:HASH encodes")
    .as_bytes()
    .to_vec();
    let cds_le =
        refineid_sign::commands::expected_length_le(super::super::ECDSA_P384_SIGNATURE_BYTES);
    let cds_wire = refineid_sign::commands::PsoComputeDigitalSignature
        .into_apdu(cds_le)
        .as_bytes()
        .to_vec();

    let sign_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
    for _ in 0..REPEATED_SIGN_USES {
        let mut steps = pre_verify_steps_with_probe(Ok(apdu_response(
            &[],
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_PRISTINE),
            },
        )));
        steps.push((
            pin1_probe_wire(),
            Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_PRISTINE),
                },
            )),
        ));
        steps.push((
            mse_wire.clone(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ));
        steps.push((
            hash_wire.clone(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ));
        steps.push((
            cds_wire.clone(),
            Ok(apdu_response(&signature, StatusWord::Success)),
        ));
        let mut card = ScriptedLoginCard::new(steps, Some(Ok(StatusWord::Success)));
        let request =
            crate::sign::CardSignInput::parse(crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                digest.as_bytes(),
            ))
            .expect("SHA-384 ECDSA digest parses");
        let res = super::super::run_card_sign(
            &mut card,
            || Ok(LOGIN_READER_EVENTS),
            &sign_cache,
            request,
        );
        assert_eq!(res.expect("signature").as_bytes(), signature);
        card.assert_drained();
        assert_eq!(card.credentials_sent, 1);
        assert!(
            sign_cache
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1()
        );
    }

    let wrong_digits = random_digits();
    let mut wrong_cache_inner = login_cache();
    wrong_cache_inner
        .store_pin1(
            login_serial(),
            LOGIN_READER_EVENTS,
            refineid_auth::PinReferenceScheme::Citizen,
            pin_from(&wrong_digits),
        )
        .expect("fresh random PIN1 stores cleanly");
    let wrong_cache = std::sync::Arc::new(std::sync::Mutex::new(wrong_cache_inner));
    let mut wrong_steps = pre_verify_steps_with_probe(Ok(apdu_response(
        &[],
        StatusWord::PinIncorrect {
            retries: retries(RETRIES_PRISTINE),
        },
    )));
    wrong_steps.push((
        pin1_probe_wire(),
        Ok(apdu_response(
            &[],
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_PRISTINE),
            },
        )),
    ));
    let mut wrong_card = ScriptedLoginCard::new(
        wrong_steps,
        Some(Ok(StatusWord::PinIncorrect {
            retries: retries(RETRIES_ONE_SPENT),
        })),
    );
    let wrong_req =
        crate::sign::CardSignInput::parse(crate::sign::UnvalidatedPkcs11Input::for_mechanism(
            crate::sign::Mechanism::Ecdsa,
            digest.as_bytes(),
        ))
        .expect("SHA-384 ECDSA digest parses");
    assert_eq!(
        super::super::run_card_sign(
            &mut wrong_card,
            || Ok(LOGIN_READER_EVENTS),
            &wrong_cache,
            wrong_req
        ),
        Err(crate::ck::CKR_PIN_INCORRECT)
    );
    wrong_card.assert_drained();
    let wrong_guard = wrong_cache.lock().expect("cache mutex is unpoisoned");
    assert!(!wrong_guard.holds_pin1());
    assert!(wrong_guard.is_rejected(&login_serial(), &pin_from(&wrong_digits)));
    drop(wrong_guard);

    for (second_probe_sw, cred_outcome, expected_rv, expected_creds) in [
        (
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_PRISTINE),
            },
            Some(Ok(StatusWord::AuthenticationBlocked)),
            CKR_PIN_LOCKED,
            1,
        ),
        (
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_BELOW_FLOOR),
            },
            None,
            CKR_PIN_LOCKED,
            0,
        ),
    ] {
        let mut steps = pre_verify_steps_with_probe(Ok(apdu_response(
            &[],
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_PRISTINE),
            },
        )));
        steps.push((pin1_probe_wire(), Ok(apdu_response(&[], second_probe_sw))));
        let mut card = ScriptedLoginCard::new(steps, cred_outcome);
        let cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
        let req =
            crate::sign::CardSignInput::parse(crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                digest.as_bytes(),
            ))
            .expect("SHA-384 ECDSA digest parses");
        assert_eq!(
            super::super::run_card_sign(&mut card, || Ok(LOGIN_READER_EVENTS), &cache, req),
            Err(expected_rv)
        );
        card.assert_drained();
        assert_eq!(card.credentials_sent, expected_creds);
        assert!(
            !cache
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1()
        );
    }
}

#[test]
fn clear_positive_destroys_held_pin1_through_a_poisoned_mutex() {
    let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
    let poison_ref = std::sync::Arc::clone(&pin_cache);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _guard = poison_ref.lock().expect("cache mutex starts unpoisoned");
        std::panic::panic_any("poison cache mutex");
    }));
    assert!(pin_cache.is_poisoned());
    super::super::clear_positive(&pin_cache);
    let recovered = pin_cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(!recovered.holds_pin1());
}

#[test]
fn verify_ecdsa_covers_all_five_widths_sentinel_compatibility_and_error_precedence() {
    use refineid_cms::testkit::{self, CertificateSpec, TestCurve, TestKey};
    use refineid_cms::x509::{OwnedCert, UnvalidatedSignature};
    use refineid_digest::{Sha1, Sha224, Sha256, Sha384, Sha512};

    const SERIAL_EC: u8 = 1;
    const SERIAL_RSA: u8 = 2;
    const FIRST_DAY: u8 = 1;
    const LAST_DAY: u8 = 28;
    const MESSAGE: &[u8] = b"refineid pkcs11 C_Verify ECDSA matrix";
    const UNSUPPORTED_DIGEST_LEN: usize = 16;
    const SHA384_WIDTH: usize = 48;
    const SHA512_WIDTH: usize = 64;
    const NON_SENTINEL_BYTE: u8 = 0x5A;
    const BIT_FLIP: u8 = 0x01;

    let ec_key = TestKey::derive(TestCurve::P384, b"pkcs11-verify-p384-matrix");
    let ec_cert = OwnedCert::from_der(&testkit::certificate(
        &CertificateSpec {
            serial: SERIAL_EC,
            subject: "EC Verify Leaf",
            issuer: "EC Verify Leaf",
            not_before: testkit::day(FIRST_DAY),
            not_after: testkit::day(LAST_DAY),
            extensions: Vec::new(),
        },
        &ec_key,
        &ec_key,
    ))
    .expect("valid P-384 test certificate");
    let ec_objects = super::super::TokenObjects::from_cert(ec_cert, super::super::KeyGate::Login)
        .expect("P-384 token objects");

    // All five PKCS#11 C_Verify digest widths (20, 28, 32, 48, 64 bytes) verify without hash inference.
    let d1 = Sha1::of(MESSAGE);
    let d224 = Sha224::of(MESSAGE);
    let d256 = Sha256::of(MESSAGE);
    let d384 = Sha384::of(MESSAGE);
    let d512 = Sha512::of(MESSAGE);
    for digest in [
        d1.as_bytes().as_slice(),
        d224.as_bytes().as_slice(),
        d256.as_bytes().as_slice(),
        d384.as_bytes().as_slice(),
        d512.as_bytes().as_slice(),
    ] {
        let sig = ec_key.sign_digest_raw(digest);
        assert_eq!(
            ec_objects.verify_signature(
                crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                    crate::sign::Mechanism::Ecdsa,
                    digest,
                ),
                UnvalidatedSignature::new(&sig),
            ),
            crate::ck::CKR_OK
        );
        let mut tampered = sig.clone();
        if let Some(first) = tampered.first_mut() {
            *first ^= BIT_FLIP;
        }
        assert_eq!(
            ec_objects.verify_signature(
                crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                    crate::sign::Mechanism::Ecdsa,
                    digest,
                ),
                UnvalidatedSignature::new(&tampered),
            ),
            crate::ck::CKR_SIGNATURE_INVALID
        );
    }

    // Wrong signature length takes precedence over data checks.
    let valid_sig = ec_key.sign_digest_raw(d384.as_bytes());
    assert_eq!(
        ec_objects.verify_signature(
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(crate::sign::Mechanism::Ecdsa, &[]),
            UnvalidatedSignature::new(&valid_sig[..SHA384_WIDTH]),
        ),
        crate::ck::CKR_SIGNATURE_LEN_RANGE
    );

    // Unsupported digest lengths return CKR_DATA_LEN_RANGE.
    assert_eq!(
        ec_objects.verify_signature(
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                &[NON_SENTINEL_BYTE; UNSUPPORTED_DIGEST_LEN],
            ),
            UnvalidatedSignature::new(&valid_sig),
        ),
        crate::ck::CKR_DATA_LEN_RANGE
    );

    // Existing valid signatures over sentinel-valued digests remain verifiable
    // (signing-only sentinel refusal must not break verification of historical
    // or third-party signatures), while non-matching signatures still fail.
    let zero_48 = [0_u8; SHA384_WIDTH];
    let zero_48_sig = ec_key.sign_digest_raw(&zero_48);
    assert_eq!(
        ec_objects.verify_signature(
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                &zero_48,
            ),
            UnvalidatedSignature::new(&zero_48_sig),
        ),
        crate::ck::CKR_OK
    );
    assert_eq!(
        ec_objects.verify_signature(
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                &zero_48,
            ),
            UnvalidatedSignature::new(&valid_sig),
        ),
        crate::ck::CKR_SIGNATURE_INVALID
    );
    let mut truncated_zero = [0_u8; SHA512_WIDTH];
    truncated_zero[SHA384_WIDTH] = NON_SENTINEL_BYTE;
    let truncated_zero_sig = ec_key.sign_digest_raw(&truncated_zero);
    assert_eq!(
        ec_objects.verify_signature(
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                &truncated_zero,
            ),
            UnvalidatedSignature::new(&truncated_zero_sig),
        ),
        crate::ck::CKR_OK
    );
    assert_eq!(
        ec_objects.verify_signature(
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                &truncated_zero,
            ),
            UnvalidatedSignature::new(&valid_sig),
        ),
        crate::ck::CKR_SIGNATURE_INVALID
    );

    // Non-EC certificate returns CKR_DEVICE_ERROR even with an unsupported digest width
    // (preserving key-presence precedence).
    let rsa_key = TestKey::rsa_2048();
    let rsa_cert = OwnedCert::from_der(&testkit::certificate(
        &CertificateSpec {
            serial: SERIAL_RSA,
            subject: "RSA Leaf",
            issuer: "RSA Leaf",
            not_before: testkit::day(FIRST_DAY),
            not_after: testkit::day(LAST_DAY),
            extensions: Vec::new(),
        },
        &rsa_key,
        &rsa_key,
    ))
    .expect("valid RSA test certificate");
    let rsa_objects = super::super::TokenObjects::from_cert(rsa_cert, super::super::KeyGate::Login)
        .expect("RSA token objects");
    assert_eq!(
        rsa_objects.verify_signature(
            crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                &[NON_SENTINEL_BYTE; UNSUPPORTED_DIGEST_LEN],
            ),
            UnvalidatedSignature::new(&valid_sig),
        ),
        crate::ck::CKR_DEVICE_ERROR
    );
}

#[test]
fn organizational_pss_sends_one_bare_digest_to_the_authentication_key() {
    use crate::sign::{
        AuthenticationSignature, CardSignInput, Mechanism, RSA3072_SIGNATURE_BYTES,
        UnvalidatedPkcs11Input, sign_with_card,
    };
    use refineid_sign::commands::{
        ExternalHashValue, MseSet, PsoComputeDigitalSignature, SignatureAlgRef, expected_length_le,
    };
    use refineid_sign::{KeyRef, SignScheme};

    let scheme = SignScheme::Organizational;
    let digest = refineid_digest::Sha256::of(b"organizational PSS authentication");
    let request = CardSignInput::parse(UnvalidatedPkcs11Input::for_mechanism(
        Mechanism::RsaPssSha256,
        digest.as_bytes(),
    ))
    .expect("prehash");
    let select = MseSet {
        alg_ref: SignatureAlgRef::SHA256_RSA_PSS,
        key_ref: KeyRef::Auth.reference(scheme).expect("authentication key"),
    }
    .into_apdu()
    .expect("MSE");
    let sign = PsoComputeDigitalSignature
        .into_apdu_with_digest(
            ExternalHashValue::Sha256(digest),
            expected_length_le(RSA3072_SIGNATURE_BYTES),
        )
        .expect("PSO");
    const SIGNATURE_FILL: u8 = 0x5a;
    let response = [SIGNATURE_FILL; RSA3072_SIGNATURE_BYTES];
    let mut card = ScriptedLoginCard::new(
        vec![
            (
                select.as_bytes().to_vec(),
                Ok(apdu_response(&[], StatusWord::Success)),
            ),
            (
                sign.as_bytes().to_vec(),
                Ok(apdu_response(&response, StatusWord::Success)),
            ),
        ],
        None,
    );
    let signed = sign_with_card(&mut card, scheme, None, request).expect("PSS");
    assert!(matches!(signed, AuthenticationSignature::RsaPssSha256(_)));
    assert_eq!(signed.as_bytes(), response);
    card.assert_drained();
}
