// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{CARD_A, CARD_B, FIRST, Inventory, auth, auth_for_key, occupied, ready};
use crate::document::{
    AuthenticationReadiness, DocumentKind, DocumentRegistry, DocumentSources, LocalDocumentReader,
    PAIR_ID_SIZE, RemoteOffer, RemoteSlotId, RemoteSource, SessionCertificate,
};
use refineid_cms::testkit::TestKey;
use refineid_remote::DisplayText;
use std::cell::RefCell;

fn offer(id: &str, context: &str, certificate: Option<SessionCertificate>) -> RemoteOffer {
    RemoteOffer::new(
        RemoteSlotId::parse(&id.repeat(PAIR_ID_SIZE)).expect("pair"),
        "Phone".to_owned(),
        DisplayText::new(context.to_owned()).expect("display"),
        certificate,
    )
}

fn paired(serial: u8) -> RemoteOffer {
    offer(
        "a5",
        "desk",
        Some(SessionCertificate::from_certificate(auth(serial))),
    )
}

fn publish(registry: &mut DocumentRegistry, offered: &RemoteOffer) -> RemoteSource {
    let scan = registry.begin_remote().expect("allowed");
    assert!(registry.finish_remote(scan, Some(offered)));
    registry.remote_source().expect("remote").clone()
}

#[test]
fn unchanged_offer_keeps_selection_without_claiming_a_local_profile() {
    let mut registry = DocumentRegistry::default();
    assert!(registry.begin_remote().is_none());
    let mut empty = occupied("Contact", FIRST);
    empty.card_present = false;
    registry.observe(&[empty]);
    let offered = paired(CARD_A);
    let source = publish(&mut registry, &offered);
    assert_eq!(publish(&mut registry, &paired(CARD_A)), source);
    let document = registry.resolve_remote(&source).expect("same source");
    assert_eq!(source.key(), crate::document::RemoteKey::EcdsaP384);
    assert_eq!(registry.documents().len(), 1);
    assert!(matches!(document.origins(), DocumentSources::Remote(_)));
    assert!(document.sources().is_empty());
    assert_eq!(document.kind(), DocumentKind::Unrecognized);
    assert!(document.capabilities().can_authenticate());
    assert!(!document.capabilities().can_manage_pins());
    assert!(!document.capabilities().can_sign_documents());
    assert!(document.capabilities().travel_access().is_none());
    assert!(document.capabilities().unseal_credential().is_none());
    assert!(std::ptr::eq(
        document.authentication_leaf().key().expect("key"),
        offered
            .certificate()
            .expect("cert")
            .leaf()
            .key()
            .expect("offer key")
    ));
    assert_eq!(format!("{offered:?}"), "RemoteOffer");
    assert_eq!(format!("{source:?}"), "RemoteSource");
    assert_eq!(format!("{:?}", source.pairing()), "RemoteSlotId");
}

#[test]
fn registered_phone_is_retired_by_every_change_of_identity_or_consent() {
    let mut registry = DocumentRegistry::default();
    registry.observe(&[]);
    let first = paired(CARD_A);
    let mut prior = publish(&mut registry, &first);
    for changed in [
        offer("a5", "laptop", first.certificate().cloned()),
        offer("b6", "laptop", first.certificate().cloned()),
        offer("b6", "laptop", paired(CARD_B).certificate().cloned()),
    ] {
        let next = publish(&mut registry, &changed);
        assert!(registry.resolve_remote(&prior).is_none());
        prior = next;
    }
    let unsupported =
        SessionCertificate::from_certificate(auth_for_key(CARD_A, &TestKey::rsa_2048()));
    for absent in [
        None,
        Some(offer("a5", "desk", None)),
        Some(offer("a5", "desk", Some(unsupported))),
    ] {
        let scan = registry.begin_remote().expect("scan");
        assert!(registry.finish_remote(scan, absent.as_ref()));
        assert!(registry.documents().is_empty());
        assert!(publish(&mut registry, &first) != prior);
        prior = registry.remote_source().expect("reoffered").clone();
    }
}

#[test]
fn no_delayed_scan_can_restore_a_withdrawn_or_superseded_source() {
    let mut registry = DocumentRegistry::default();
    registry.observe(&[]);
    let old = registry.begin_remote().expect("first");
    let current = publish(&mut registry, &paired(CARD_B));
    assert!(!registry.finish_remote(old, Some(&paired(CARD_A))));
    assert!(registry.resolve_remote(&current).is_some());
    let mut other = DocumentRegistry::default();
    other.observe(&[]);
    let foreign = other.begin_remote().expect("other");
    let pending = registry.begin_remote().expect("second");
    assert!(!registry.finish_remote(foreign, None));
    registry.observe(&[occupied("Unknown", FIRST)]);
    assert!(registry.begin_remote().is_none());
    assert!(registry.resolve_remote(&current).is_none());
    registry.observe(&[]);
    assert!(!registry.finish_remote(pending, Some(&paired(CARD_B))));
    assert!(registry.documents().is_empty());
    assert!(publish(&mut registry, &paired(CARD_B)) != current);
}

#[test]
fn local_precedence_applies_before_identity_or_activation() {
    for serial in [CARD_A, CARD_B] {
        let mut reader = LocalDocumentReader::new(Inventory(RefCell::new(Some(Vec::new()))));
        reader.refresh().expect("empty");
        let scan = reader.begin_remote().expect("clear");
        assert!(
            reader
                .finish_remote(scan, Some(&paired(CARD_A)))
                .expect("offer")
        );
        let phone = reader.registry().remote_source().expect("phone").clone();
        *reader.backend.0.borrow_mut() = Some(vec![occupied("Contact", FIRST)]);
        let registry = reader
            .refresh_with(|_, _| {
                let mut auth = ready(serial);
                auth.readiness = AuthenticationReadiness::AwaitingActivation;
                Some(auth)
            })
            .expect("local");
        assert!(registry.resolve_remote(&phone).is_none());
        assert_eq!(registry.documents().len(), 1);
        let insertion = registry.documents()[0].sources()[0].insertion().clone();
        assert!(registry.eligible_authentication(&insertion).is_none());
        assert!(reader.begin_remote().is_none());
        *reader.backend.0.borrow_mut() = Some(Vec::new());
        assert!(reader.refresh().expect("gone").documents().is_empty());
        let next = reader.begin_remote().expect("resume");
        assert!(
            reader
                .finish_remote(next, Some(&paired(CARD_A)))
                .expect("fresh")
        );
        assert!(reader.registry().resolve(&insertion).is_none());
        assert!(reader.registry().resolve_remote(&phone).is_none());
    }
}

#[test]
fn final_inventory_failure_mute_or_ambiguity_prevents_publication() {
    let mut reader = LocalDocumentReader::new(Inventory(RefCell::new(Some(Vec::new()))));
    let mut mute = occupied("Mute", FIRST);
    mute.card_mute = true;
    let mut duplicate = occupied("Duplicate", FIRST);
    duplicate.card_present = false;
    for inventory in [
        Some(vec![mute]),
        Some(vec![duplicate.clone(), duplicate]),
        None,
    ] {
        *reader.backend.0.borrow_mut() = Some(Vec::new());
        reader.refresh().expect("clear");
        let scan = reader.begin_remote().expect("scan");
        *reader.backend.0.borrow_mut() = inventory;
        assert!(reader.finish_remote(scan, Some(&paired(CARD_A))) != Ok(true));
        assert!(reader.registry().documents().is_empty());
        assert!(reader.begin_remote().is_none());
    }
}

#[test]
fn a_card_that_came_and_went_between_two_empty_readings_ends_the_offer() {
    let mut registry = DocumentRegistry::default();
    let mut slot = occupied("Contact", FIRST);
    slot.card_present = false;
    registry.observe(&[slot.clone()]);
    let source = publish(&mut registry, &paired(CARD_A));
    let pending = registry.begin_remote().expect("allowed");
    slot.card_events = super::SWAPPED;
    registry.observe(&[slot]);
    assert!(registry.resolve_remote(&source).is_none());
    assert!(!registry.finish_remote(pending, Some(&paired(CARD_A))));
    assert!(publish(&mut registry, &paired(CARD_A)) != source);
}

#[test]
fn withdrawal_and_mute_prevent_late_local_publication() {
    let mut registry = DocumentRegistry::default();
    let mut slot = occupied("Contact", FIRST);
    registry.observe(&[slot.clone()]);
    let insertion = registry.insertion(&slot.id).expect("present").clone();
    let offer = ready(CARD_A).into_offer().expect("ready");
    let kind = DocumentKind::FinnishCitizenV40;
    let pending = registry.begin_local(&insertion).expect("initial");
    let negative = registry.begin_local(&insertion).expect("negative");
    registry.withdraw_local(negative);
    registry.record_offer(pending, kind, &offer);
    assert!(registry.documents().is_empty());
    let stale_negative = registry.begin_local(&insertion).expect("stale");
    let fresh = registry.begin_local(&insertion).expect("retry");
    registry.record_offer(fresh, kind, &offer);
    registry.withdraw_local(stale_negative);
    assert!(registry.eligible_authentication(&insertion).is_some());
    let stale = registry.begin_local(&insertion).expect("before mute");
    slot.card_mute = true;
    registry.observe(&[slot]);
    assert!(registry.resolve(&insertion).is_some());
    assert!(registry.eligible_authentication(&insertion).is_none());
    registry.record_offer(stale, kind, &offer);
    assert!(registry.eligible_authentication(&insertion).is_none());
    assert!(registry.begin_local(&insertion).is_none());
    assert!(registry.begin_remote().is_none());
}

#[test]
fn operation_confirmation_can_withdraw_but_never_replace_the_phone() {
    let mut registry = DocumentRegistry::default();
    registry.observe(&[]);
    let offered = paired(CARD_A);
    let source = publish(&mut registry, &offered);
    let stale = registry.begin_remote().expect("old");
    let current = registry.begin_remote().expect("current");
    assert!(!registry.confirm_remote(stale, &source, None));
    assert!(registry.confirm_remote(current, &source, Some(&offered)));
    let change = registry.begin_remote().expect("changed");
    assert!(!registry.confirm_remote(change, &source, Some(&paired(CARD_B))));
    assert!(registry.documents().is_empty());
    assert!(publish(&mut registry, &offered) != source);
}
