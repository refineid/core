// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;

use super::{
    CKF_SERIAL_SESSION, CountingProber, FineidCardObservation, ReaderId, ReaderIdentity,
    offered_cert, replacement_cert, state_with_slots,
};
use crate::ck::{CKR_DEVICE_ERROR, CkRv};
use crate::state::SlotProber;
use crate::token::TokenObjects;
use refineid_apdu::TransportErrorKind;
use refineid_pcsc::ReaderInfo;

const NEW_SLOT: crate::ck::CkSlotId = 2;

#[test]
fn explicit_arrival_or_no_card_ends_a_counterless_insertion() {
    for evidence in [
        None,
        Some(TransportErrorKind::NoCard),
        Some(TransportErrorKind::ReaderRemoved),
    ] {
        let mut prober = CountingProber {
            reader: "Contact",
            card_events: 0,
            observation: FineidCardObservation::Present,
            certificate: Some(offered_cert().certificate().clone()),
        };
        let mut state = state_with_slots(&[]);
        state.refresh_slots_with(&prober).expect("initial");
        let session = state.open_session(1, CKF_SERIAL_SESSION);
        if let Some(kind) = evidence {
            prober.observation = FineidCardObservation::from_transport_error(kind);
            state
                .refresh_slots_with(&prober)
                .expect("probe observed removal");
        } else {
            state.retire_local_slot(&ReaderId::new(prober.reader.to_owned()));
        }
        assert!(state.session(session).is_none());
        assert!(state.ensure_token(1).is_err());
        let replacement = replacement_cert().certificate().clone();
        prober.certificate = Some(replacement.clone());
        prober.observation = FineidCardObservation::Present;
        state.refresh_slots_with(&prober).expect("fresh token");
        assert_eq!(
            state.ensure_token(1).expect("new certificate").auth_cert(),
            &replacement
        );
    }
    assert!(
        FineidCardObservation::from_transport_error(TransportErrorKind::Backend)
            .preserves_last_known_state()
    );
}

#[test]
fn a_new_pad_presentation_ends_the_old_login_but_can_reuse_the_slot() {
    for arrival in [
        FineidCardObservation::NeedsCitizenAdmission,
        FineidCardObservation::CitizenPresent,
    ] {
        let mut prober = CountingProber {
            reader: "Reader",
            card_events: 1,
            observation: FineidCardObservation::Present,
            certificate: Some(offered_cert().certificate().clone()),
        };
        let mut state = state_with_slots(&[]);
        state.refresh_slots_with(&prober).expect("contact");
        let session = state.open_session(1, CKF_SERIAL_SESSION);
        prober.observation = arrival;
        state
            .refresh_slots_with(&prober)
            .expect("changed interface");
        assert!(state.session(session).is_none());
        assert!(state.ensure_token(1).is_err());
        let replacement = replacement_cert().certificate().clone();
        prober.certificate = Some(replacement.clone());
        prober.observation = FineidCardObservation::NeedsCitizenAdmission;
        state.refresh_slots_with(&prober).expect("fresh admission");
        assert_eq!(
            state.ensure_token(1).expect("new token").auth_cert(),
            &replacement
        );
    }
}

/// The first reader takes long enough to read that the second card
/// changes while the initial inventory is still in use.
struct TwoReaders {
    replaced: Cell<bool>,
}

const FIRST: &str = "First";
const OTHER: &str = "Other";
const SWAPPED: u32 = 2;

impl SlotProber for TwoReaders {
    fn enumerate(&self) -> Result<Vec<ReaderInfo>, CkRv> {
        Ok([FIRST, OTHER]
            .into_iter()
            .map(|name| ReaderInfo {
                id: ReaderId::new(name.to_owned()),
                card_present: true,
                card_mute: false,
                card_events: if name == OTHER && self.replaced.get() {
                    SWAPPED
                } else {
                    0
                },
            })
            .collect())
    }

    fn probe(
        &self,
        _: &ReaderId,
        _: Option<refineid_card_ops::document::AuthenticationProfile>,
        _chip: Option<&refineid_pkcs15::TokenSerial>,
    ) -> FineidCardObservation {
        FineidCardObservation::Present
    }

    fn build_objects(
        &self,
        _scan: &refineid_card_ops::document::LocalScan,
        reader: &ReaderInfo,
        _: &mut Option<refineid_card_ops::document::AuthenticationProfile>,
    ) -> Result<(TokenObjects, ReaderIdentity), CkRv> {
        if reader.id.as_str() != FIRST {
            return Err(CKR_DEVICE_ERROR);
        }
        self.replaced.set(true);
        crate::token::admitted_token(offered_cert().certificate().clone())
            .map(|objects| (objects, ReaderIdentity::default()))
    }
}

#[test]
fn a_slow_read_cannot_hide_a_swap_in_an_already_admitted_slot() {
    let mut state = state_with_slots(&[]);
    let initial = CountingProber {
        reader: OTHER,
        card_events: 0,
        observation: FineidCardObservation::Present,
        certificate: Some(replacement_cert().certificate().clone()),
    };
    state.refresh_slots_with(&initial).expect("one card");
    let session = state.open_session(1, CKF_SERIAL_SESSION);
    let prober = TwoReaders {
        replaced: Cell::new(false),
    };
    state.refresh_slots_with(&prober).expect("two cards");
    assert!(prober.replaced.get());
    assert!(state.session(session).is_none());
    assert!(state.ensure_token(1).is_err());
    assert!(state.ensure_token(NEW_SLOT).is_ok());
}

#[test]
fn loss_of_readiness_ends_the_session_without_ending_the_insertion() {
    let mut prober = CountingProber {
        reader: "Contact",
        card_events: 0,
        observation: FineidCardObservation::Present,
        certificate: Some(offered_cert().certificate().clone()),
    };
    let reader = ReaderId::new(prober.reader.to_owned());
    let mut state = state_with_slots(&[]);
    state.refresh_slots_with(&prober).expect("admit");
    let source = state
        .registry
        .insertion(&reader)
        .expect("insertion")
        .clone();
    let session = state.open_session(1, CKF_SERIAL_SESSION);
    prober.observation = FineidCardObservation::Ineligible;
    state.refresh_slots_with(&prober).expect("withdraw");
    assert!(state.session(session).is_none());
    assert!(state.ensure_token(1).is_err());
    assert!(state.registry.is_current(&source));
    prober.observation = FineidCardObservation::Present;
    state.refresh_slots_with(&prober).expect("ready again");
    assert!(state.ensure_token(1).is_ok());
    assert!(state.session(session).is_none());
}

#[test]
fn issuer_read_requires_continuity_before_and_after_the_transaction() {
    use crate::ck::CKR_DEVICE_REMOVED;
    let initial = CountingProber {
        reader: OTHER,
        card_events: 0,
        observation: FineidCardObservation::Present,
        certificate: Some(offered_cert().certificate().clone()),
    };
    let reader = ReaderId::new(OTHER.to_owned());
    for swapped_before in [true, false] {
        let mut state = state_with_slots(&[]);
        state.refresh_slots_with(&initial).expect("one card");
        let source = state
            .registry
            .insertion(&reader)
            .expect("insertion")
            .clone();
        let session = state.open_session(1, CKF_SERIAL_SESSION);
        let prober = TwoReaders {
            replaced: Cell::new(swapped_before),
        };
        let result = state.on_current_insertion(&prober, &source, || {
            assert!(!swapped_before, "no reads from the replacement");
            prober.replaced.set(true);
            Ok(())
        });
        assert!(prober.replaced.get());
        assert_eq!(result, Err(CKR_DEVICE_REMOVED));
        assert!(state.session(session).is_none());
        assert!(state.ensure_token(1).is_err());
    }
}

/// Exercise the real typed offer from the file-card fixture. After the
/// initial admission the prober cannot supply another leaf.
pub(crate) fn check_suspended_offer(objects: TokenObjects) {
    use crate::token::ObjectKind;
    let mut prober = CountingProber {
        reader: OTHER,
        card_events: SWAPPED,
        observation: FineidCardObservation::Present,
        certificate: Some(offered_cert().certificate().clone()),
    };
    let mut state = state_with_slots(&[]);
    state.refresh_slots_with(&prober).expect("admit");
    let source = state
        .registry
        .insertion(&ReaderId::new(OTHER.to_owned()))
        .expect("insertion")
        .clone();
    let token = state.raise_token_for_test(1, objects);
    let handle = token.handle(ObjectKind::Certificate);
    let session = state.open_session(1, CKF_SERIAL_SESSION);
    prober.certificate = None;
    assert_eq!(
        state.on_current_insertion(&prober, &source, || Err(CKR_DEVICE_ERROR)),
        Err(CKR_DEVICE_ERROR)
    );
    assert!(state.session(session).is_none());
    assert!(state.ensure_token(1).is_err());
    assert!(state.registry.is_current(&source));
    state.refresh_slots_with(&prober).expect("ready again");
    let restored = state.ensure_token(1).expect("no second leaf read");
    assert!(restored.kind_of(handle).is_none());
    assert!(restored.awaits_issuers());
    assert!(!restored.object_exists(ObjectKind::Ca(0)));
    assert!(state.session(session).is_none());

    prober.observation = FineidCardObservation::Ineligible;
    state.refresh_slots_with(&prober).expect("ineligible");
    assert!(state.ensure_token(1).is_err());
    prober.observation = FineidCardObservation::Present;
    prober.card_events += 1;
    state.refresh_slots_with(&prober).expect("replacement");
    assert!(state.ensure_token(1).is_err());
    assert!(!state.registry.is_current(&source));
}

#[test]
fn certificate_batches_keep_issuers_with_the_original_search() {
    const ISSUER: crate::ck::CkObjectHandle = 2;
    const BOTH: usize = 2;
    let mut session = super::super::Session::new(1, 0);
    session.begin_certificates(1);
    assert!(session.pending_issuers(1).is_none());
    assert_eq!(session.next_find_batch(1), Some(vec![1]));
    let stale = session.pending_issuers(1).expect("next page");
    session.begin_certificates(1);
    assert!(!session.append_issuers(&stale, [ISSUER].into_iter()));
    let current = session.pending_issuers(BOTH).expect("larger first page");
    assert!(session.append_issuers(&current, [ISSUER].into_iter()));
    assert_eq!(session.next_find_batch(BOTH), Some(vec![1, ISSUER]));
    assert!(session.pending_issuers(1).is_none());
    assert_eq!(session.next_find_batch(1), Some(vec![]));
    session.begin_certificates(1);
    session.exhaust_find();
    assert!(session.pending_issuers(BOTH).is_none());
    assert_eq!(session.next_find_batch(BOTH), Some(vec![]));
}

#[test]
fn same_leaf_in_the_same_reader_still_requires_a_new_selection() {
    let prober = CountingProber {
        reader: "Contact",
        card_events: 0,
        observation: FineidCardObservation::Present,
        certificate: Some(offered_cert().certificate().clone()),
    };
    let reader = ReaderId::new(prober.reader.to_owned());
    let mut state = state_with_slots(&[]);
    state.refresh_slots_with(&prober).expect("present");
    let token = state.ensure_token(1).expect("token");
    let selected = state.pin_change(&token).expect("selected");
    state.retire_local_slot(&reader);
    assert!(state.pin_change(&token).is_none());
    state.refresh_slots_with(&prober).expect("reinserted");
    let returned = state.ensure_token(1).expect("new token");
    assert_eq!(returned.auth_cert(), token.auth_cert());
    assert!(state.pin_change(&token).is_none());
    let replacement = state.pin_change(&returned).expect("new selection");
    assert!(selected != replacement);
}

#[test]
fn failed_publication_never_raises_a_token() {
    let mut state = state_with_slots(&[FIRST]);
    let objects =
        crate::token::admitted_token(offered_cert().certificate().clone()).expect("fixture");

    assert!(state.cache_token(1, objects).is_none());
    assert!(!state.slot(1).expect("slot").card_present);
    assert!(state.token_ref(1).is_err());
}
