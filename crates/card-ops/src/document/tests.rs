// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{AuthenticationReadiness, LocalAuthentication, LocalDocumentReader};
use refineid_cms::testkit::{CertificateSpec, TestCurve, TestKey, certificate};
use refineid_cms::x509::{DateTime, OwnedCert};
use refineid_pcsc::{PcscBackend, PcscCard, ReaderAccessCap, ReaderBackend, ReaderId, ReaderInfo};
use std::cell::RefCell;
use std::time::{Duration, Instant};

const TWO: usize = 2;
const FIRST: u32 = 4;
const SWAPPED: u32 = 6;
const CARD_A: u8 = 3;
const CARD_B: u8 = 7;

fn auth(serial: u8) -> OwnedCert {
    auth_for_key(
        serial,
        &TestKey::derive(TestCurve::P384, b"document-test-key"),
    )
}

fn auth_for_key(serial: u8, key: &TestKey) -> OwnedCert {
    const ISSUE: u16 = 2026;
    const EXPIRY: u16 = 2030;
    const JANUARY: u8 = 1;
    const FIRST_DAY: u8 = 1;
    let issuer = TestKey::derive(TestCurve::P384, b"document-test-issuer");
    let spec = CertificateSpec {
        serial,
        subject: "Same Test Holder",
        issuer: "Test Issuer",
        not_before: DateTime::new(ISSUE, JANUARY, FIRST_DAY, 0, 0, 0).expect("start"),
        not_after: DateTime::new(EXPIRY, JANUARY, FIRST_DAY, 0, 0, 0).expect("end"),
        extensions: Vec::new(),
    };
    OwnedCert::from_der(&certificate(&spec, key, &issuer)).expect("fixture")
}

#[test]
fn offer_reuses_checked_key_and_debug_omits_identity() {
    let observation = ready(CARD_A);
    let status = observation.profile();
    let offer = observation.into_offer().expect("ready observation");
    let leaf = offer.leaf().clone();
    assert_eq!(format!("{leaf:?}"), "AuthenticationLeaf");
    assert_eq!(leaf.profile(), status);
    let key = leaf.key().expect("supported fixture key");
    assert!(std::ptr::eq(key, offer.leaf().key().expect("offer key")));
    assert_eq!(&offer.into_certificate(), leaf.certificate());
}

fn ready(serial: u8) -> LocalAuthentication {
    LocalAuthentication {
        certificate: super::AuthenticationLeaf::from_certificate(auth(serial)),
        file: super::AuthenticationFile::Primary,
        readiness: AuthenticationReadiness::Ready,
    }
}

fn occupied(name: &str, events: u32) -> ReaderInfo {
    ReaderInfo {
        id: ReaderId::new(name.to_owned()),
        card_present: true,
        card_mute: false,
        card_events: events,
    }
}

/// Inventory changes can happen inside the certificate read.
struct Inventory(RefCell<Option<Vec<ReaderInfo>>>);

impl ReaderBackend for Inventory {
    type Transport = PcscCard;
    type Error = &'static str;

    fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
        self.0.borrow().clone().ok_or("inventory lost")
    }

    fn card_events(&self, _: &ReaderId) -> Result<u32, Self::Error> {
        Err("no live reader")
    }

    fn open_exclusive(&self, _: &ReaderId, _: ReaderAccessCap) -> Result<PcscCard, Self::Error> {
        Err("busy")
    }
}

mod profiles;
mod readiness;
mod remote;

#[test]
fn each_source_ends_independently_and_names_do_not_merge_cards() {
    let contact = occupied("Contact", FIRST);
    let second = occupied("Second", FIRST);
    let both = vec![contact, second.clone()];
    let mut reader = LocalDocumentReader::new(Inventory(RefCell::new(Some(both))));
    let registry = reader
        .refresh_with(|_, _| Some(ready(CARD_A)))
        .expect("same document");
    assert_eq!(registry.documents().len(), 1);
    let document = registry.documents().first().expect("one document");
    let sources = document.sources().to_vec();
    assert_eq!(sources.len(), TWO);
    *reader.backend.0.borrow_mut() = Some(vec![occupied("Contact", SWAPPED), second]);
    let registry = reader
        .refresh_with(|_, _| Some(ready(CARD_B)))
        .expect("two documents");
    assert_eq!(registry.documents().len(), TWO);
    assert!(registry.resolve(sources[0].insertion()).is_none());
    assert!(registry.resolve(sources[1].insertion()).is_some());
    *reader.backend.0.borrow_mut() = Some(vec![occupied("Contact", SWAPPED)]);
    let registry = reader.refresh().expect("second reader gone");
    assert_eq!(registry.documents().len(), 1);
    assert!(registry.resolve(sources[1].insertion()).is_none());
    assert!(registry.documents()[0].authentication_certificate() == &auth(CARD_B));
}

#[test]
fn duplicate_reader_ids_do_not_establish_absence() {
    let card = occupied("Contact", FIRST);
    let backend = Inventory(RefCell::new(Some(vec![card.clone()])));
    let mut reader = LocalDocumentReader::new(backend);
    let snapshot = reader
        .refresh_with(|_, _| Some(ready(CARD_A)))
        .expect("initial");
    let first = snapshot.documents()[0].sources()[0].insertion().clone();
    assert!(!snapshot.has_ambiguous_slots());
    *reader.backend.0.borrow_mut() = Some(vec![card.clone(), card]);
    let snapshot = reader.refresh().expect("ambiguous");
    assert!(snapshot.resolve(&first).is_none());
    assert!(snapshot.has_ambiguous_slots());
    *reader.backend.0.borrow_mut() = Some(Vec::new());
    let snapshot = reader.refresh().expect("empty");
    assert!(!snapshot.has_ambiguous_slots());
}

#[test]
fn independent_arrival_retires_only_the_notified_counterless_slot() {
    let first = occupied("First", 0);
    let other = occupied("Other", 0);
    let inventory = Inventory(RefCell::new(Some(vec![first.clone(), other])));
    let mut reader = LocalDocumentReader::new(inventory);
    let registry = reader
        .refresh_with(|_, _| Some(ready(CARD_A)))
        .expect("initial");
    let sources = registry.documents()[0].sources().to_vec();
    let mut reread = false;
    let registry = reader
        .refresh_with(|_, _| {
            reread = true;
            None
        })
        .expect("stable");
    assert!(!reread);
    assert_eq!(registry.documents()[0].sources(), sources);
    reader.retire_slot(&first.id);
    let registry = reader
        .refresh_with(|_, source| {
            assert_eq!(source.reader(), &first.id);
            Some(ready(CARD_B))
        })
        .expect("replacement");
    assert!(registry.resolve(sources[0].insertion()).is_none());
    assert!(registry.resolve(sources[1].insertion()).is_some());
    assert_eq!(registry.documents().len(), TWO);
}

#[test]
fn a_late_read_cannot_register_a_card_in_the_replacement_slot() {
    let mut reader =
        LocalDocumentReader::new(Inventory(RefCell::new(Some(vec![occupied("Slot", FIRST)]))));
    let registry = reader
        .refresh_with(|backend, _| {
            *backend.0.borrow_mut() = Some(vec![occupied("Slot", SWAPPED)]);
            Some(ready(CARD_A))
        })
        .expect("swap during read");
    assert!(registry.documents().is_empty());
    assert_eq!(registry.unresolved().len(), 1);
    let registry = reader
        .refresh_with(|_, _| Some(ready(CARD_B)))
        .expect("new insertion");
    assert!(registry.unresolved().is_empty());
    assert!(registry.documents()[0].authentication_certificate() == &auth(CARD_B));
}

#[test]
fn busy_replacement_and_inventory_failure_cannot_restore_an_old_selection() {
    let mut reader =
        LocalDocumentReader::new(Inventory(RefCell::new(Some(vec![occupied("Slot", FIRST)]))));
    let original = reader
        .refresh_with(|_, _| Some(ready(CARD_A)))
        .expect("first")
        .documents()[0]
        .sources()[0]
        .insertion()
        .clone();
    *reader.backend.0.borrow_mut() = Some(vec![occupied("Slot", SWAPPED)]);
    let registry = reader.refresh().expect("busy");
    assert!(registry.resolve(&original).is_none());
    assert_eq!(registry.unresolved().len(), 1);
    let busy = registry.unresolved()[0].clone();
    assert!(
        reader
            .refresh_with(|backend, _| {
                *backend.0.borrow_mut() = None;
                Some(ready(CARD_B))
            })
            .is_err()
    );
    *reader.backend.0.borrow_mut() = Some(vec![occupied("Slot", SWAPPED)]);
    let recovered = reader
        .refresh_with(|_, _| Some(ready(CARD_B)))
        .expect("restored");
    assert!(recovered.resolve(&busy).is_none());
    assert!(recovered.resolve(&original).is_none());
}

/// Run explicitly with a setup card. Report no holder or device data.
#[test]
#[ignore = "requires one unactivated FINEID contact card in a PC/SC reader"]
fn live_setup_document_is_discoverable_but_never_eligible() {
    let mut reader = LocalDocumentReader::new(PcscBackend);
    let first = reader.refresh().expect("initial inventory");
    assert_eq!(first.documents().len(), 1);
    let document = first.documents().first().expect("one setup document");
    assert_eq!(document.sources().len(), 1);
    let source = document.sources().first().expect("one contact insertion");
    let insertion = source.insertion().clone();
    assert_eq!(
        source.authentication(),
        AuthenticationReadiness::AwaitingActivation
    );
    assert!(first.eligible_authentication(&insertion).is_none());
    let second = reader.refresh().expect("second inventory");
    let document = second.resolve(&insertion).expect("same insertion");
    assert_eq!(document.sources().len(), 1);
    let source = document.sources().first().expect("one contact insertion");
    assert_eq!(
        source.authentication(),
        AuthenticationReadiness::AwaitingActivation
    );
    assert!(second.eligible_authentication(&insertion).is_none());
}

/// Run explicitly with an activated contact card. Report no holder or device data.
#[test]
#[ignore = "requires a supported contact card in a PC/SC reader"]
fn live_contact_insertion_survives_a_second_inventory() {
    let mut reader = LocalDocumentReader::new(PcscBackend);
    let first = reader.refresh().expect("initial inventory");
    let source = first
        .documents()
        .first()
        .expect("no contact document")
        .sources()
        .first()
        .expect("missing source")
        .insertion()
        .clone();
    assert!(
        reader
            .refresh()
            .expect("second inventory")
            .resolve(&source)
            .is_some()
    );
}

/// Start with one contact card. Remove it, wait for the empty inventory,
/// then insert a supported card into that same slot.
#[test]
#[ignore = "requires a physical card removal and reinsertion"]
fn live_departure_ends_the_original_selection() {
    const TIMEOUT: Duration = Duration::from_secs(180);
    const POLL: Duration = Duration::from_millis(250);
    let mut reader = LocalDocumentReader::new(PcscBackend);
    let first = reader.refresh().expect("initial inventory");
    assert_eq!(first.documents().len(), 1);
    let document = first.documents().first().expect("one contact document");
    assert_eq!(document.sources().len(), 1);
    let original = document
        .sources()
        .first()
        .expect("one contact source")
        .insertion()
        .clone();
    let deadline = Instant::now() + TIMEOUT;
    eprintln!("Remove the contact card.");
    loop {
        assert!(Instant::now() < deadline, "no empty slot observed");
        if PcscBackend
            .enumerate()
            .expect("read slots")
            .iter()
            .any(|slot| slot.id == *original.reader() && !slot.card_present)
        {
            break;
        }
        std::thread::sleep(POLL);
    }
    let empty = reader.refresh().expect("empty inventory");
    assert!(empty.resolve(&original).is_none());
    assert!(empty.documents().is_empty());
    eprintln!("Old selection withdrawn. Insert a contact card.");
    loop {
        assert!(
            Instant::now() < deadline,
            "no new contact document observed"
        );
        std::thread::sleep(POLL);
        if !PcscBackend
            .enumerate()
            .expect("read slots")
            .iter()
            .any(|slot| slot.id == *original.reader() && slot.card_present)
        {
            continue;
        }
        let current = reader.refresh().expect("new inventory");
        assert!(current.resolve(&original).is_none());
        if current.documents().iter().any(|doc| {
            doc.sources()
                .iter()
                .any(|source| source.insertion().reader() == original.reader())
        }) {
            break;
        }
    }
}

#[test]
fn readiness_belongs_to_one_insertion_even_for_the_same_certificate() {
    let first = occupied("First", FIRST);
    let second = occupied("Second", FIRST);
    let mut reader =
        LocalDocumentReader::new(Inventory(RefCell::new(Some(vec![first.clone(), second]))));
    let registry = reader
        .refresh_with(|_, source| {
            let mut observation = ready(CARD_A);
            if source.reader() == &first.id {
                observation.readiness = AuthenticationReadiness::AwaitingActivation;
            }
            Some(observation)
        })
        .expect("discovery");
    let sources = registry.documents()[0].sources();
    let setup = sources[0].insertion().clone();
    assert!(registry.resolve(&setup).is_some());
    assert!(registry.eligible_authentication(&setup).is_none());
    let action = registry
        .authenticate(&registry.documents()[0])
        .expect("ready peer");
    assert_eq!(
        action.bind(Some, |_| None).as_ref(),
        Some(sources[1].insertion())
    );
    assert!(registry.publish_local_key(&setup, &auth(CARD_A)).is_none());
    assert!(
        registry
            .eligible_authentication(sources[1].insertion())
            .is_some()
    );
    let registry = reader
        .refresh_observations(|_, _| None, |_, _, _| None)
        .expect("busy");
    assert!(registry.resolve(&setup).is_some());
    assert!(registry.eligible_authentication(&setup).is_none());
    assert!(registry.authenticate(&registry.documents()[0]).is_none());
    assert!(registry.publish_local_key(&setup, &auth(CARD_A)).is_none());
    assert!(
        registry.documents()[0]
            .sources()
            .iter()
            .all(|source| source.authentication() == AuthenticationReadiness::Unavailable)
    );
    let registry = reader
        .refresh_with(|_, _| Some(ready(CARD_A)))
        .expect("activated");
    assert!(registry.eligible_authentication(&setup).is_some());
    reader.retire_slot(&first.id);
    let registry = reader.refresh_with(|_, _| None).expect("replacement busy");
    assert!(registry.eligible_authentication(&setup).is_none());
}

#[test]
#[ignore = "requires one unactivated FINEID contact card"]
fn live_unactivated_document_is_discoverable_but_not_offered() {
    let mut reader = LocalDocumentReader::new(PcscBackend);
    let registry = reader.refresh().expect("inventory");
    let document = registry.documents().first().expect("contact document");
    let source = document.sources().first().expect("source");
    assert_eq!(
        source.authentication(),
        AuthenticationReadiness::AwaitingActivation
    );
    assert!(
        registry
            .eligible_authentication(source.insertion())
            .is_none()
    );
}

#[test]
#[ignore = "requires an activated FINEID organizational card with an issuing CA and root"]
fn active_organization_path() {
    use refineid_atr::fineid::FineidCardModel;
    let mut reader = LocalDocumentReader::new(PcscBackend);
    let registry = reader
        .refresh_bundles(
            |_| true,
            |_, card| {
                card.atr()
                    .is_ok_and(|atr| FineidCardModel::from_exact_atr(&atr).is_some())
            },
        )
        .expect("PC/SC inventory");
    assert_eq!(registry.documents().len(), 1);
    let document = registry.documents().first().expect("one document");
    assert_eq!(document.sources().len(), 1);
    assert_eq!(document.kind(), super::DocumentKind::FinnishOrganizationV50);
    assert!(document.capabilities().authentication_key().is_some());
    let source = document.sources().first().expect("one insertion");
    let bundle = registry
        .eligible_bundle(source.insertion())
        .expect("ready authentication");
    let (_, intermediates) = bundle
        .path()
        .complete()
        .expect("verified path to self-signed CA");
    assert_eq!(intermediates.len(), 1);
    assert_eq!(bundle.certificate(), document.authentication_certificate());
    assert!(std::ptr::eq(
        bundle.leaf().key().expect("bundle key"),
        document.authentication_leaf().key().expect("document key"),
    ));
}

#[test]
fn public_identity_survives_setup_but_a_setup_card_never_offers_a_key() {
    let mut setup = ready(CARD_A);
    setup.readiness = AuthenticationReadiness::AwaitingActivation;
    assert!(setup.same_document(&ready(CARD_A)));
    assert!(!setup.same_document(&ready(CARD_B)));
    assert!(setup.offer().is_none());
    assert!(ready(CARD_A).offer().is_some());
}
