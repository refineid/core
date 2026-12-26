// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{LOGIN_READER_EVENTS, held_login_cache, login_serial, random_pin};
use crate::ck::{CKR_SESSION_CLOSED, CKR_USER_NOT_LOGGED_IN};
use crate::sign::{CardSignInput, Mechanism, UnvalidatedPkcs11Input};
use crate::state::Session;
use crate::token::{
    CardSessionProfile, SelectedLogin, card_session::card_lane, card_sign_with_profile,
};
use refineid_auth::PinReferenceScheme;
use refineid_pcsc::ReaderId;
use std::sync::{Arc, Mutex};

#[test]
fn a_queued_request_cannot_use_the_next_login() {
    let reader = ReaderId::new("queued-login-test".to_owned());
    let cache = Arc::new(Mutex::new(held_login_cache()));
    let session = Session::default();
    let login = SelectedLogin::capture(Arc::clone(&cache), session.origin()).expect("login");
    let digest = refineid_digest::Sha384::of(b"queued operation");
    let request = CardSignInput::parse(UnvalidatedPkcs11Input::for_mechanism(
        Mechanism::Ecdsa,
        digest.as_bytes(),
    ))
    .expect("request");
    let lane = card_lane(&reader).expect("lane");
    let turn = lane.lock().expect("turn");
    std::thread::scope(|scope| {
        let queued = scope.spawn(|| {
            card_sign_with_profile(&reader, &login, request, &CardSessionProfile::Fineid)
        });
        let mut current = cache.lock().expect("cache");
        current.clear_positive();
        current
            .store_pin1(
                login_serial(),
                LOGIN_READER_EVENTS,
                PinReferenceScheme::Citizen,
                random_pin(),
            )
            .expect("next login");
        drop(current);
        drop(turn);
        assert_eq!(queued.join().expect("joined"), Err(CKR_USER_NOT_LOGGED_IN));
    });
    assert!(cache.lock().expect("cache").holds_pin1());
}

#[test]
fn closing_one_session_retires_its_request_even_when_the_login_survives() {
    let cache = Arc::new(Mutex::new(held_login_cache()));
    let session = Session::default();
    let login = SelectedLogin::capture(Arc::clone(&cache), session.origin()).expect("login");
    drop(session);
    let digest = refineid_digest::Sha384::of(b"closed session");
    let request = CardSignInput::parse(UnvalidatedPkcs11Input::for_mechanism(
        Mechanism::Ecdsa,
        digest.as_bytes(),
    ))
    .expect("request");
    let reader = ReaderId::new("closed-session-test".to_owned());
    assert_eq!(
        card_sign_with_profile(&reader, &login, request, &CardSessionProfile::Fineid),
        Err(CKR_SESSION_CLOSED)
    );
    assert!(cache.lock().expect("cache").holds_pin1());
}
