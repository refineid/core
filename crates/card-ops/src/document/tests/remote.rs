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
fn issuer_material_follows_the_confirmed_offer_and_grants_no_continuity() {
    use refineid_cms::testkit::{CertificateSpec, TestCurve, ca_extensions, certificate};
    use refineid_cms::x509::OwnedCert;
    let leaf = auth(CARD_A);
    let valid = leaf.view().not_before;
    let end = leaf.view().not_after;
    let candidate = |key: &TestKey, until| {
        let spec = CertificateSpec {
            serial: CARD_B,
            subject: "Test Issuer",
            issuer: "Test Root",
            not_before: valid,
            not_after: until,
            extensions: ca_extensions(),
        };
        OwnedCert::from_der(&certificate(&spec, key, key)).expect("synthetic intermediate")
    };
    let key = TestKey::derive(TestCurve::P384, b"document-test-issuer");
    let unrelated = candidate(&TestKey::derive(TestCurve::P384, b"unrelated"), end);
    let expired = candidate(&key, valid);
    let issuer = candidate(&key, end);
    let session = SessionCertificate::from_certificate(leaf);
    let missing = session.clone().with_issuers(&[expired, unrelated], end);
    assert_eq!(missing, session);
    let linked = session.with_issuers(core::slice::from_ref(&issuer), end);
    assert_eq!(
        linked.bundle().path().intermediates(),
        core::slice::from_ref(&issuer)
    );
    let mut registry = DocumentRegistry::default();
    registry.observe(&[]);
    let source = publish(&mut registry, &offer("a5", "desk", Some(linked.clone())));
    assert_eq!(
        registry
            .resolve_remote(&source)
            .and_then(crate::document::IdentityDocument::session_certificate),
        Some(&linked)
    );
    let new_source = publish(&mut registry, &offer("a5", "desk", Some(missing)));
    assert!(source != new_source);
    assert!(registry.resolve_remote(&source).is_none());
    let scan = registry.begin_remote().expect("allowed");
    assert!(registry.finish_remote(scan, None));
    assert!(registry.documents().is_empty());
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

#[test]
fn bound_phone_operation_cannot_change_pins_or_follow_a_renewed_offer() {
    let mut registry = DocumentRegistry::default();
    registry.observe(&[]);
    let offer = paired(CARD_A);
    let phone = publish(&mut registry, &offer);
    let doc = registry.resolve_remote(&phone).expect("current document");
    let selection = registry.authenticate(doc).expect("offered").publication();
    assert!(
        registry
            .pin_change(&selection, doc.authentication_certificate())
            .is_none()
    );
    assert!(
        registry
            .authenticate_published(&selection, &auth(CARD_B))
            .is_none()
    );
    let bound = registry
        .authenticate_published(&selection, doc.authentication_certificate())
        .expect("same key");
    assert_eq!(bound.bind(|_| None, Some), Some(phone));
    let scan = registry.begin_remote().expect("allowed");
    assert!(registry.finish_remote(scan, None));
    publish(&mut registry, &offer);
    assert!(
        registry
            .authenticate_published(&selection, &auth(CARD_A))
            .is_none()
    );
}

#[test]
fn withdrawing_one_local_publication_retires_its_handles_even_without_a_slot_event() {
    let mut registry = DocumentRegistry::default();
    let reader = occupied("Contact", FIRST);
    registry.observe(std::slice::from_ref(&reader));
    let card = registry.insertion(&reader.id).expect("inserted").clone();
    let offer = ready(CARD_A).into_offer().expect("ready");
    let scan = registry.begin_local(&card).expect("check");
    registry.record_offer(scan, DocumentKind::FinnishCitizenV40, &offer);
    let old = registry
        .publish_local_key(&card, offer.certificate())
        .expect("published");
    assert_eq!(
        registry.pin_change(&old, offer.certificate()),
        Some(card.clone())
    );
    let scan = registry.begin_local(&card).expect("check");
    registry.withdraw_local(scan);
    let scan = registry.begin_local(&card).expect("check");
    registry.record_offer(scan, DocumentKind::FinnishCitizenV40, &offer);
    assert!(
        registry
            .authenticate_published(&old, offer.certificate())
            .is_none()
    );
    assert!(registry.pin_change(&old, offer.certificate()).is_none());
    assert!(registry.authenticate(&registry.documents()[0]).is_some());
}

#[test]
fn mute_cancels_directory_admission_until_the_next_token_probe() {
    let mut registry = DocumentRegistry::default();
    let mut reader = occupied("Contact", FIRST);
    registry.observe(std::slice::from_ref(&reader));
    let card = registry.insertion(&reader.id).expect("inserted").clone();
    let leaf = crate::document::AuthenticationLeaf::from_certificate(auth(CARD_A));
    let admit = |registry: &mut DocumentRegistry| {
        registry.attach(
            card.clone(),
            DocumentKind::EstonianId2025,
            leaf.clone(),
            crate::document::DocumentReadiness::Directory,
        );
        assert!(registry.eligible_authentication(&card).is_none());
        assert!(
            registry
                .publish_local_key(&card, leaf.certificate())
                .is_none()
        );
        registry.attach(
            card.clone(),
            DocumentKind::EstonianId2025,
            leaf.clone(),
            crate::document::DocumentReadiness::DirectoryToken,
        );
        assert_eq!(
            registry.eligible_authentication(&card),
            Some(leaf.certificate())
        );
        assert!(
            registry
                .authenticate(registry.resolve(&card).expect("document"))
                .is_some()
        );
    };
    admit(&mut registry);
    let old = registry
        .publish_local_key(&card, leaf.certificate())
        .expect("published");
    reader.card_mute = true;
    registry.observe(std::slice::from_ref(&reader));
    reader.card_mute = false;
    registry.observe(&[reader]);
    assert!(
        registry
            .authenticate_published(&old, leaf.certificate())
            .is_none()
    );
    assert!(
        registry
            .publish_local_key(&card, leaf.certificate())
            .is_none()
    );
    admit(&mut registry);
    assert!(
        registry
            .publish_local_key(&card, leaf.certificate())
            .is_some()
    );
    assert!(
        registry
            .authenticate_published(&old, leaf.certificate())
            .is_none()
    );
}
