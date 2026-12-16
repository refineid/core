// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{PairingConfirmation, PairingError, PairingHandshake, PairingStorage};
use crate::{
    BootstrapAnswer, EndpointRole, OFFER_ID_SIZE, OfferId, PAIR_ID_SIZE, PairId, PairingOffer,
    PairingSecret, ProfileName, STREAM_CANDIDATE_ID, TransportProfile, generate_pair_key_material,
};

fn display_name(text: &str) -> crate::DisplayName {
    crate::DisplayName::parse(text.to_owned()).expect("a valid name")
}

/// Synthetic one-use offer identifier.
const OFFER_ID_BYTE: u8 = b'o';
/// Synthetic pairing secret for the test.
const PAIRING_SECRET_BYTE: u8 = b's';
/// A pair identifier no ceremony derives, for the mismatch test.
const FOREIGN_PAIR_ID_BYTE: u8 = b'x';
/// Monotonic milliseconds at which the confirmation frames are read.
const CONFIRMATION_AT_MS: u64 = 100;
/// Platform time recorded as the record's creation.
const CREATED_AT_MS: u64 = 200;
/// Pairing secret length in bytes.
const PAIRING_SECRET_SIZE: usize = 32;

fn confirmed_pair() -> (PairingConfirmation, PairingConfirmation) {
    let profiles = vec![ProfileName::Authentication];
    let proxy_offer = PairingOffer::create(
        OfferId::from_array([OFFER_ID_BYTE; OFFER_ID_SIZE]),
        profiles,
        &[TransportProfile::Stream],
    )
    .expect("the offer fixture is valid");
    let bootstrap = proxy_offer.to_cbor().expect("the offer encodes");
    let offer = match BootstrapAnswer::from_bootstrap(&bootstrap, TransportProfile::Stream) {
        Ok(BootstrapAnswer::Offer(offer)) => Some(offer),
        _ => None,
    }
    .expect("the bootstrap decodes as the offer");
    let pairing_secret =
        PairingSecret::from_random_bytes([PAIRING_SECRET_BYTE; PAIRING_SECRET_SIZE]);
    let mut requester = PairingHandshake::begin(
        EndpointRole::Requester,
        offer,
        STREAM_CANDIDATE_ID,
        generate_pair_key_material().expect("requester keys"),
        &pairing_secret,
    )
    .expect("requester pairing starts");
    let mut proxy = PairingHandshake::begin(
        EndpointRole::Proxy,
        proxy_offer,
        STREAM_CANDIDATE_ID,
        generate_pair_key_material().expect("proxy keys"),
        &pairing_secret,
    )
    .expect("proxy pairing starts");
    let first = requester.write_message().expect("message one");
    proxy.read_message(&first).expect("proxy reads one");
    let second = proxy.write_message().expect("message two");
    requester
        .read_message(&second)
        .expect("requester reads two");
    let third = requester.write_message().expect("message three");
    proxy.read_message(&third).expect("proxy reads three");
    let mut requester = requester.into_confirmation().expect("requester confirms");
    let mut proxy = proxy.into_confirmation().expect("proxy confirms");
    let requester_hello = requester
        .send_hello(
            display_name("Requester"),
            super::DisplayText::reconstruct("test".to_owned()).expect("valid platform"),
        )
        .expect("requester hello");
    proxy
        .receive_hello(&requester_hello, CONFIRMATION_AT_MS)
        .expect("proxy reads hello");
    let proxy_hello = proxy
        .send_hello(
            display_name("Proxy"),
            super::DisplayText::reconstruct("test".to_owned()).expect("valid platform"),
        )
        .expect("proxy hello");
    requester
        .receive_hello(&proxy_hello, CONFIRMATION_AT_MS)
        .expect("requester reads hello");
    let grants = vec![ProfileName::Authentication];
    let requester_confirmation = requester
        .send_confirmation(grants.clone())
        .expect("requester grants");
    proxy
        .receive_confirmation(&requester_confirmation, CONFIRMATION_AT_MS)
        .expect("proxy reads grants");
    let proxy_confirmation = proxy.send_confirmation(grants).expect("proxy grants");
    requester
        .receive_confirmation(&proxy_confirmation, CONFIRMATION_AT_MS)
        .expect("requester reads grants");
    (requester, proxy)
}

fn storages() -> (PairingStorage, PairingStorage) {
    let (requester, proxy) = confirmed_pair();
    let (_, requester_storage) = requester
        .into_storage(CREATED_AT_MS)
        .expect("requester record");
    let (_, proxy_storage) = proxy.into_storage(CREATED_AT_MS).expect("proxy record");
    (requester_storage, proxy_storage)
}

#[test]
fn both_confirmations_make_the_pairing_active() {
    let (requester, proxy) = confirmed_pair();
    let (requester_record, mut requester) = requester
        .into_storage(CREATED_AT_MS)
        .expect("requester record");
    let (proxy_record, mut proxy) = proxy.into_storage(CREATED_AT_MS).expect("proxy record");
    assert!(!requester_record.is_storage_confirmed());
    assert!(!proxy_record.is_storage_confirmed());
    assert!(!requester.is_confirmed());
    let requester_stored = requester.send_stored().expect("requester confirms");
    let proxy_stored = proxy.send_stored().expect("proxy confirms");
    proxy
        .receive_stored(&requester_stored, CONFIRMATION_AT_MS)
        .expect("proxy reads the confirmation");
    requester
        .receive_stored(&proxy_stored, CONFIRMATION_AT_MS)
        .expect("requester reads the confirmation");
    let pair_id = requester.pair_id();
    let active = requester.into_active().expect("active");
    assert_eq!(active.pair_id(), pair_id);
    let confirmed = active
        .confirm(requester_record)
        .expect("the active pairing confirms its own record");
    assert!(confirmed.is_storage_confirmed());
    assert_eq!(confirmed.pair_id(), pair_id);
    assert_eq!(proxy.into_active().expect("active").pair_id(), pair_id);
}

#[test]
fn an_active_pairing_confirms_only_its_own_record() {
    let (requester, proxy) = confirmed_pair();
    let (requester_record, mut requester) = requester
        .into_storage(CREATED_AT_MS)
        .expect("requester record");
    let (_, mut proxy) = proxy.into_storage(CREATED_AT_MS).expect("proxy record");
    let requester_stored = requester.send_stored().expect("requester confirms");
    let proxy_stored = proxy.send_stored().expect("proxy confirms");
    proxy
        .receive_stored(&requester_stored, CONFIRMATION_AT_MS)
        .expect("proxy reads the confirmation");
    requester
        .receive_stored(&proxy_stored, CONFIRMATION_AT_MS)
        .expect("requester reads the confirmation");
    let (other_requester, _) = confirmed_pair();
    let (other_record, _) = other_requester
        .into_storage(CREATED_AT_MS)
        .expect("another pairing's record");
    assert!(other_record.pair_id() != requester_record.pair_id());
    let active = requester.into_active().expect("active");
    assert!(matches!(
        active.confirm(other_record),
        Err(PairingError::PairIdMismatch)
    ));
}

#[test]
fn a_pairing_without_the_peers_confirmation_is_not_active() {
    let (mut requester, _proxy) = storages();
    requester.send_stored().expect("requester confirms");
    assert!(matches!(
        requester.into_active(),
        Err(PairingError::StorageUnconfirmed)
    ));
}

#[test]
fn a_pairing_without_the_local_confirmation_is_not_active() {
    let (mut requester, mut proxy) = storages();
    let proxy_stored = proxy.send_stored().expect("proxy confirms");
    requester
        .receive_stored(&proxy_stored, CONFIRMATION_AT_MS)
        .expect("requester reads the confirmation");
    assert!(matches!(
        requester.into_active(),
        Err(PairingError::StorageUnconfirmed)
    ));
}

#[test]
fn a_confirmation_naming_another_pairing_is_a_violation() {
    let (mut requester, mut proxy) = storages();
    let foreign = proxy
        .send_stored_as(PairId::from_array([FOREIGN_PAIR_ID_BYTE; PAIR_ID_SIZE]))
        .expect("the frame seals");
    assert!(matches!(
        requester.receive_stored(&foreign, CONFIRMATION_AT_MS),
        Err(PairingError::PairIdMismatch)
    ));
}

#[test]
fn each_confirmation_is_sent_and_received_once() {
    let (mut requester, mut proxy) = storages();
    let stored = requester.send_stored().expect("first confirmation");
    assert!(matches!(
        requester.send_stored(),
        Err(PairingError::DuplicateMessage)
    ));
    proxy
        .receive_stored(&stored, CONFIRMATION_AT_MS)
        .expect("proxy reads it");
    let again = requester
        .send_stored_as(requester.pair_id())
        .expect("seals");
    assert!(matches!(
        proxy.receive_stored(&again, CONFIRMATION_AT_MS),
        Err(PairingError::DuplicateMessage)
    ));
}
