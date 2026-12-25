// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;

use super::{
    CKF_SERIAL_SESSION, CountingProber, FineidCardObservation, ReaderId, ReaderIdentity,
    offered_cert_der, replacement_cert_der, state_with_slots,
};
use crate::ck::{CKR_DEVICE_ERROR, CkRv};
use crate::state::SlotProber;
use crate::token::{KeyGate, TokenObjects};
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
            certificate: Some(offered_cert_der()),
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
        let replacement = replacement_cert_der();
        prober.certificate = Some(replacement.clone());
        prober.observation = FineidCardObservation::Present;
        state.refresh_slots_with(&prober).expect("fresh token");
        assert_eq!(
            state
                .ensure_token(1)
                .expect("new certificate")
                .auth_cert_der(),
            replacement
        );
    }
    assert!(
        FineidCardObservation::from_transport_error(TransportErrorKind::Backend)
            .preserves_last_known_state()
    );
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
    ) -> FineidCardObservation {
        FineidCardObservation::Present
    }

    fn build_objects(
        &self,
        reader: &ReaderInfo,
        _: &mut Option<refineid_card_ops::document::AuthenticationProfile>,
    ) -> Result<TokenObjects, CkRv> {
        if reader.id.as_str() != FIRST {
            return Err(CKR_DEVICE_ERROR);
        }
        self.replaced.set(true);
        TokenObjects::from_cert_der(offered_cert_der(), KeyGate::Login)
    }

    fn reader_identity(&self, _: &ReaderId) -> ReaderIdentity {
        ReaderIdentity::default()
    }
}

#[test]
fn a_slow_read_cannot_hide_a_swap_in_an_already_admitted_slot() {
    let mut state = state_with_slots(&[]);
    let initial = CountingProber {
        reader: OTHER,
        card_events: 0,
        observation: FineidCardObservation::Present,
        certificate: Some(replacement_cert_der()),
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
        certificate: Some(offered_cert_der()),
    };
    let reader = ReaderId::new(prober.reader.to_owned());
    let mut state = state_with_slots(&[]);
    state.refresh_slots_with(&prober).expect("admit");
    let source = state.adapter.insertion(&reader).expect("insertion").clone();
    let session = state.open_session(1, CKF_SERIAL_SESSION);
    prober.observation = FineidCardObservation::Ineligible;
    state.refresh_slots_with(&prober).expect("withdraw");
    assert!(state.session(session).is_none());
    assert!(state.ensure_token(1).is_err());
    assert!(state.adapter.is_current(&source));
    prober.observation = FineidCardObservation::Present;
    state.refresh_slots_with(&prober).expect("ready again");
    assert!(state.ensure_token(1).is_ok());
    assert!(state.session(session).is_none());
}
