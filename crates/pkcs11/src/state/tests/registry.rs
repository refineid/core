// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CountingProber, EmptyProber, FineidCardObservation, ModuleState, PAIR_ID_SIZE, ScriptedSource,
    offer, offered_cert, replacement_cert, state_with_slots,
};
use crate::ck::{CKF_SERIAL_SESSION, CKR_DEVICE_ERROR};
use crate::remote::RemoteReading;
use crate::token::ObjectKind;

fn phone() -> ScriptedSource {
    ScriptedSource::offering(Some(offer(
        &"a5".repeat(PAIR_ID_SIZE),
        Some(&offered_cert()),
    )))
}

fn admitted() -> (ModuleState, ScriptedSource) {
    let source = phone();
    let mut state = state_with_slots(&[]);
    state.refresh_remote_slots_with(&source);
    assert!(state.ensure_token(1).is_ok());
    (state, source)
}

#[test]
fn any_local_insertion_withdraws_the_phone_before_probing() {
    for observation in [
        FineidCardObservation::Ineligible,
        FineidCardObservation::TemporarilyUnavailable,
        FineidCardObservation::Absent,
        FineidCardObservation::Present,
    ] {
        let (mut state, phone) = admitted();
        let selection = state.phone_source().expect("phone").clone();
        let original = state
            .ensure_token(1)
            .expect("raised")
            .handle(ObjectKind::PrivateKey);
        let session = state.open_session(1, CKF_SERIAL_SESSION);
        state.set_protected_logged_in(1, true);
        let scan = state.begin_remote().expect("scan");
        let probe = CountingProber {
            reader: "Local",
            card_events: 1,
            observation,
            certificate: Some(replacement_cert().certificate().clone()),
        };
        state.refresh_slots_with(&probe).expect("local inventory");
        assert!(state.ensure_token(1).is_err());
        assert!(state.registry.resolve_remote(&selection).is_none());
        assert!(!state.protected_logged_in.contains(&1));
        assert!(state.session(session).is_some());
        if observation == FineidCardObservation::Present {
            assert_eq!(state.registry.documents().len(), 1);
            let local = &state.registry.documents()[0];
            assert_eq!(local.sources().len(), 1);
            assert_eq!(
                local.authentication_certificate(),
                replacement_cert().certificate()
            );
        }
        state.refresh_remote_slots_with(&phone);
        assert_eq!(phone.offered_calls(), 1);
        state
            .refresh_slots_with(&EmptyProber(Ok(())))
            .expect("empty");
        assert!(state.registry.documents().is_empty());
        assert!(
            state
                .finish_remote(
                    scan,
                    RemoteReading::Offer(Some(offer(
                        &"a5".repeat(PAIR_ID_SIZE),
                        Some(&offered_cert()),
                    ))),
                )
                .is_err()
        );
        assert!(state.ensure_token(1).is_err());
        state.refresh_remote_slots_with(&phone);
        let next = state.ensure_token(1).expect("fresh");
        assert!(original != next.handle(ObjectKind::PrivateKey));
        assert!(state.phone_source() != Some(&selection));
    }
}

#[test]
fn a_failed_reader_inventory_cannot_be_treated_as_an_empty_reader() {
    let (mut state, phone) = admitted();
    assert!(
        state
            .refresh_slots_with(&EmptyProber(Err(CKR_DEVICE_ERROR)))
            .is_err()
    );
    state.refresh_remote_slots_with(&phone);
    assert_eq!(phone.offered_calls(), 1);
    assert!(state.phone_source().is_none());
    assert!(state.ensure_token(1).is_err());
    state
        .refresh_slots_with(&EmptyProber(Ok(())))
        .expect("clear");
    state.refresh_remote_slots_with(&phone);
    assert!(state.ensure_token(1).is_ok());
}

#[test]
fn an_out_of_order_read_cannot_replace_the_latest_slot_or_key() {
    let (mut state, _) = admitted();
    let first = state.begin_remote().expect("first");
    let second = state.begin_remote().expect("second");
    let fresh = offer(&"a5".repeat(PAIR_ID_SIZE), Some(&replacement_cert()));
    state
        .finish_remote(second, RemoteReading::Offer(Some(fresh)))
        .expect("current");
    let handle = state
        .ensure_token(1)
        .expect("new")
        .handle(ObjectKind::Certificate);
    assert!(
        state
            .finish_remote(first, RemoteReading::Offer(None))
            .is_err()
    );
    let current = state.ensure_token(1).expect("still new");
    assert_eq!(current.auth_cert(), replacement_cert().certificate());
    assert_eq!(handle, current.handle(ObjectKind::Certificate));
}

#[test]
fn a_presence_check_alone_suspends_a_muted_local_token() {
    let mut state = state_with_slots(&[]);
    let active = CountingProber {
        reader: "Contact",
        card_events: 1,
        observation: FineidCardObservation::Present,
        certificate: Some(offered_cert().certificate().clone()),
    };
    state.refresh_slots_with(&active).expect("ready");
    let handle = state
        .ensure_token(1)
        .expect("live")
        .handle(ObjectKind::Certificate);
    state.presence = || {
        Ok(vec![refineid_pcsc::ReaderInfo {
            id: refineid_pcsc::ReaderId::new("Contact".to_owned()),
            card_present: true,
            card_mute: true,
            card_events: 1,
        }])
    };
    state.check_presence().expect("muted");
    assert!(state.ensure_token(1).is_err());
    assert!(state.begin_remote().is_none());
    state.refresh_slots_with(&active).expect("responsive");
    assert!(
        state
            .ensure_token(1)
            .expect("fresh")
            .kind_of(handle)
            .is_none()
    );
}

#[test]
fn superseded_read_is_an_error_even_before_the_new_one_returns() {
    let (mut state, _) = admitted();
    let first = state.begin_remote().expect("first");
    let pending = state.begin_remote().expect("pending");
    assert_eq!(
        state.finish_remote(first, RemoteReading::Offer(None)),
        Err(crate::ck::CKR_DEVICE_REMOVED)
    );
    state
        .finish_remote(pending, RemoteReading::Offer(None))
        .expect("current");
    assert!(state.ensure_token(1).is_err());
}

#[test]
fn closing_the_signing_session_does_not_cancel_a_phone_withdrawal() {
    let (mut state, phone) = admitted();
    let signer = state.open_session(1, CKF_SERIAL_SESSION);
    let other = state.open_session(1, CKF_SERIAL_SESSION);
    let source = state.phone_source().expect("phone").clone();
    let scan = state.begin_remote().expect("reading");
    assert!(state.close_session(signer));
    assert!(!state.confirm_remote(scan, &source, RemoteReading::Offer(None)));
    assert!(state.session(other).is_some());
    assert!(state.ensure_token(1).is_err());
    state.refresh_remote_slots_with(&phone);
    assert!(state.phone_source() != Some(&source));
}
