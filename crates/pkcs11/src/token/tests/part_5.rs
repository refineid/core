// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    LOGIN_READER_EVENTS, RETRIES_BELOW_FLOOR, RETRIES_FLOOR, RETRIES_LOCKDOWN_IMMINENT,
    RETRIES_ONE_SPENT, RETRIES_PRISTINE, apdu_response, held_login_cache, impersonating_local_kind,
    pin1_probe_wire, pre_verify_steps_with_probe, probe_only_steps, random_pin,
    read_token_info_wire, retries, select_pkcs15_wire, select_token_info_wire,
};
use super::{CKR_DEVICE_ERROR, CKR_PIN_LOCKED, ScriptedLoginCard, StatusWord};

#[test]
fn run_card_login_clears_held_pin1_on_pre_verify_and_verify_failures() {
    let select_failed = vec![(
        select_pkcs15_wire(),
        Ok(apdu_response(&[], StatusWord::FileNotFound)),
    )];
    let token_info_failed = vec![
        (
            select_pkcs15_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            pin1_probe_wire(),
            Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_PRISTINE),
                },
            )),
        ),
        (
            select_pkcs15_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            select_token_info_wire(),
            Ok(apdu_response(&[], StatusWord::Success)),
        ),
        (
            read_token_info_wire(),
            Ok(apdu_response(&[], StatusWord::FileNotFound)),
        ),
    ];
    let probe_transport_failed = probe_only_steps(Err("probe fault".to_owned()));
    let floor_one_left = probe_only_steps(Ok(apdu_response(
        &[],
        StatusWord::PinIncorrect {
            retries: retries(RETRIES_LOCKDOWN_IMMINENT),
        },
    )));
    let floor_unreadable =
        probe_only_steps(Ok(apdu_response(&[], StatusWord::AuthenticationFailed)));
    let mut verify_probe_floor_failed = pre_verify_steps_with_probe(Ok(apdu_response(
        &[],
        StatusWord::PinIncorrect {
            retries: retries(RETRIES_FLOOR),
        },
    )));
    verify_probe_floor_failed.push((
        pin1_probe_wire(),
        Ok(apdu_response(
            &[],
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_BELOW_FLOOR),
            },
        )),
    ));
    let mut verify_transport_failed = pre_verify_steps_with_probe(Ok(apdu_response(
        &[],
        StatusWord::PinIncorrect {
            retries: retries(RETRIES_PRISTINE),
        },
    )));
    verify_transport_failed.push((
        pin1_probe_wire(),
        Ok(apdu_response(
            &[],
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_PRISTINE),
            },
        )),
    ));

    for (steps, credential_outcome, expected_rv, expected_credentials) in [
        (select_failed, None, CKR_DEVICE_ERROR, 0),
        (token_info_failed, None, CKR_DEVICE_ERROR, 0),
        (probe_transport_failed, None, CKR_DEVICE_ERROR, 0),
        (floor_one_left, None, CKR_PIN_LOCKED, 0),
        (floor_unreadable, None, CKR_DEVICE_ERROR, 0),
        (verify_probe_floor_failed, None, CKR_PIN_LOCKED, 0),
        (
            verify_transport_failed,
            Some(Err("verify fault".to_owned())),
            CKR_DEVICE_ERROR,
            1,
        ),
    ] {
        let mut card = ScriptedLoginCard::new(steps, credential_outcome);
        let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
        let res = super::super::run_card_login(
            &mut card,
            || Ok(LOGIN_READER_EVENTS),
            &pin_cache,
            random_pin(),
        );
        assert_eq!(res, Err(expected_rv));
        card.assert_drained();
        assert_eq!(card.credentials_sent, expected_credentials);
        assert!(
            !pin_cache
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1()
        );
    }
}

#[test]
fn run_card_login_destroys_prior_held_pin1_before_verify_under_spent_counter() {
    for (pre_verify_sw, verify_sw, expected_res, expected_held_after) in [
        (
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_ONE_SPENT),
            },
            StatusWord::Success,
            Ok(()),
            true,
        ),
        (
            StatusWord::PinIncorrect {
                retries: retries(RETRIES_FLOOR),
            },
            StatusWord::Success,
            Ok(()),
            true,
        ),
        (
            StatusWord::AuthenticationBlocked,
            StatusWord::AuthenticationBlocked,
            Err(CKR_PIN_LOCKED),
            false,
        ),
    ] {
        let mut steps = pre_verify_steps_with_probe(Ok(apdu_response(&[], pre_verify_sw)));
        steps.push((pin1_probe_wire(), Ok(apdu_response(&[], pre_verify_sw))));
        let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
        let cache_in_flight = std::sync::Arc::clone(&pin_cache);
        let saw_cleared_in_flight = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let recorded_flag = std::sync::Arc::clone(&saw_cleared_in_flight);
        let mut card =
            ScriptedLoginCard::new(steps, Some(Ok(verify_sw))).with_credential_hook(move || {
                let held = cache_in_flight
                    .lock()
                    .expect("cache mutex is unpoisoned")
                    .holds_pin1();
                recorded_flag.store(!held, std::sync::atomic::Ordering::SeqCst);
            });

        let res = super::super::run_card_login(
            &mut card,
            || Ok(LOGIN_READER_EVENTS),
            &pin_cache,
            random_pin(),
        );
        assert_eq!(res, expected_res);
        card.assert_drained();
        assert_eq!(card.credentials_sent, 1);
        assert!(
            saw_cleared_in_flight.load(std::sync::atomic::Ordering::SeqCst),
            "disqualifying pre-VERIFY probe must clear prior held PIN1 before VERIFY runs"
        );
        assert_eq!(
            pin_cache
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1(),
            expected_held_after
        );
    }
}

#[test]
fn session_open_failures_clear_held_pin1_across_sign_and_login() {
    let digest = refineid_digest::Sha256::of(b"sign input when reader open fails");
    let sign_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
    let sign_res = super::super::card_sign(
        &impersonating_local_kind(),
        &sign_cache,
        crate::sign::UnvalidatedPkcs11Input::for_mechanism(
            crate::sign::Mechanism::Ecdsa,
            digest.as_bytes(),
        ),
    );
    assert_eq!(sign_res, Err(CKR_DEVICE_ERROR));
    assert!(
        !sign_cache
            .lock()
            .expect("cache mutex is unpoisoned")
            .holds_pin1()
    );

    let login_cache_arc = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
    let login_res =
        super::super::card_login(&impersonating_local_kind(), &login_cache_arc, random_pin());
    assert_eq!(login_res, Err(CKR_DEVICE_ERROR));
    assert!(
        !login_cache_arc
            .lock()
            .expect("cache mutex is unpoisoned")
            .holds_pin1()
    );
}

#[test]
fn run_card_sign_clears_held_pin1_on_disqualifying_or_failed_probes() {
    let digest = refineid_digest::Sha256::of(b"sign input under disqualifying probe");

    for (steps, read_events_res, expected_rv) in [
        (
            vec![(
                select_pkcs15_wire(),
                Ok(apdu_response(&[], StatusWord::FileNotFound)),
            )],
            Ok(LOGIN_READER_EVENTS),
            CKR_DEVICE_ERROR,
        ),
        (
            probe_only_steps(Err("probe fault".to_owned())),
            Ok(LOGIN_READER_EVENTS),
            CKR_DEVICE_ERROR,
        ),
        (
            pre_verify_steps_with_probe(Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_PRISTINE),
                },
            ))),
            Err(CKR_DEVICE_ERROR),
            CKR_DEVICE_ERROR,
        ),
        (
            pre_verify_steps_with_probe(Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_ONE_SPENT),
                },
            ))),
            Ok(LOGIN_READER_EVENTS),
            crate::ck::CKR_USER_NOT_LOGGED_IN,
        ),
        (
            pre_verify_steps_with_probe(Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_FLOOR),
                },
            ))),
            Ok(LOGIN_READER_EVENTS),
            crate::ck::CKR_USER_NOT_LOGGED_IN,
        ),
        (
            probe_only_steps(Ok(apdu_response(
                &[],
                StatusWord::PinIncorrect {
                    retries: retries(RETRIES_BELOW_FLOOR),
                },
            ))),
            Ok(LOGIN_READER_EVENTS),
            CKR_PIN_LOCKED,
        ),
        (
            pre_verify_steps_with_probe(Ok(apdu_response(&[], StatusWord::AuthenticationBlocked))),
            Ok(LOGIN_READER_EVENTS),
            CKR_PIN_LOCKED,
        ),
        (
            probe_only_steps(Ok(apdu_response(&[], StatusWord::AuthenticationFailed))),
            Ok(LOGIN_READER_EVENTS),
            CKR_DEVICE_ERROR,
        ),
    ] {
        let mut card = ScriptedLoginCard::new(steps, None);
        let pin_cache = std::sync::Arc::new(std::sync::Mutex::new(held_login_cache()));
        let request =
            crate::sign::CardSignInput::parse(crate::sign::UnvalidatedPkcs11Input::for_mechanism(
                crate::sign::Mechanism::Ecdsa,
                digest.as_bytes(),
            ))
            .expect("non-degenerate SHA-256 ECDSA digest parses");
        let res = super::super::run_card_sign(&mut card, || read_events_res, &pin_cache, request);
        assert_eq!(res, Err(expected_rv));
        card.assert_drained();
        assert_eq!(card.credentials_sent, 0);
        assert!(
            !pin_cache
                .lock()
                .expect("cache mutex is unpoisoned")
                .holds_pin1()
        );
    }
}
