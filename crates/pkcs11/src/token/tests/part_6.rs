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
        hash: refineid_sign::commands::ExternalHashValue::Sha384(*digest.as_bytes()),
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
            crate::sign::CardSignInput::parse(crate::sign::Mechanism::Ecdsa, digest.as_bytes())
                .expect("SHA-384 ECDSA digest parses");
        let res = super::super::run_card_sign(
            &mut card,
            || Ok(LOGIN_READER_EVENTS),
            &sign_cache,
            request,
        );
        assert_eq!(res, Ok(signature.clone()));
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
        crate::sign::CardSignInput::parse(crate::sign::Mechanism::Ecdsa, digest.as_bytes())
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
            crate::sign::CardSignInput::parse(crate::sign::Mechanism::Ecdsa, digest.as_bytes())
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
