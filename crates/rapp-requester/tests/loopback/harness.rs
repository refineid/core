// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared fixtures, constants, stores, and pairing helpers for loopback tests.

use std::time::Duration;

use refineid_rapp::{
    BinaryFrame, CardKeyProfile as KeyProfile, CardOperation, CardPresence, CardReader,
    CardStatusMessage, CertificateFingerprint, CpaceKc2Responder, DisplayName, DisplayText,
    EndpointRole, OFFER_ID_SIZE, OfferId, PairId, PairRecord, PairingCode, PairingHandshake,
    PairingOffer, ProfileName, RecordStoreError, SignatureAlgorithm, TransportProfile,
    generate_pair_key_material, standard_pairing_context_v2,
};
use refineid_rapp_requester::engine::{OpenedConnection, Requester, RequesterConfig};
use refineid_rapp_requester::store::{MemoryPairingStore, PairingRecord, PairingStore, StoreError};
use refineid_rapp_requester::transport::{FrameTransport, MemoryTransport};

/// A generous deadline for scripted exchanges.
pub(crate) const DEADLINE: Duration = Duration::from_secs(2);
/// The candidate identifier used by every loopback test.
pub(crate) const CANDIDATE: &str = "loopback-1";
/// The custodian's clock at the start of every scripted session.
pub(crate) const SESSION_START_MS: u64 = 1_000_000;
/// The code the scripted custodian shows.
pub(crate) const SHOWN_CODE: &str = "7KX4M9";
/// The name the scripted custodian introduces itself with.
pub(crate) const CUSTODIAN_NAME: &str = "Phone";
/// The name the requester under test gives itself.
pub(crate) const WORKSTATION_NAME: &str = "Linux - workstation";
/// The code another phone in pairing mode shows.
pub(crate) const OTHER_CODE: &str = "7KX4MA";
/// Uniform bytes a `CPace` scalar is drawn from (section 6.1.1).
const CPACE_SCALAR_ENTROPY_BYTES: usize = 64;
/// Fixed custodian scalar entropy for the scripted exchange.
pub(crate) const CUSTODIAN_ENTROPY: [u8; CPACE_SCALAR_ENTROPY_BYTES] =
    *b"synthetic custodian cpace scalar entropy: sixty-four bytes long.";
/// A synthetic authentication certificate of the card on the phone.
pub(crate) const CERTIFICATE: &[u8] = b"synthetic authentication certificate";
/// Bytes of a SHA-256 digest, as `rsa_pkcs1_sha256` signs (section 9.2).
const SHA256_DIGEST_BYTES: usize = 32;
/// The byte a synthetic digest repeats.
const DIGEST_BYTE: u8 = b'd';
/// The lifetime the requester asks for.
pub(crate) const LIFETIME_MS: u64 = 30_000;

/// Aborts a test with `message` without invoking `panic!` directly.
pub(crate) fn fail(message: &str) -> ! {
    std::panic::panic_any(message.to_owned())
}

/// The custodian's random stream offer and its bootstrap bytes (section
/// 4.2), and the CPace context it binds.
pub(crate) fn custodian_offer() -> (PairingOffer, Vec<u8>, Vec<u8>) {
    let mut offer_id = [0_u8; OFFER_ID_SIZE];
    getrandom::fill(&mut offer_id).expect("loopback fixture");
    custodian_offer_with(OfferId::from_array(offer_id))
}

/// As [`custodian_offer`], under `offer_id`.
pub(crate) fn custodian_offer_with(offer_id: OfferId) -> (PairingOffer, Vec<u8>, Vec<u8>) {
    let offer = PairingOffer::create(
        offer_id,
        vec![
            ProfileName::CardStatus,
            ProfileName::Authentication,
            ProfileName::DocumentSigning,
        ],
        &[TransportProfile::Stream],
    )
    .expect("loopback fixture");
    let bytes = offer.to_cbor().expect("loopback fixture");
    let context = standard_pairing_context_v2(
        &offer.offer_hash().expect("loopback fixture"),
        TransportProfile::Stream.name(),
        TransportProfile::Stream.candidate_id(),
    )
    .expect("loopback fixture");
    (offer, bytes, context)
}

/// The requester engine type under test.
pub(crate) type TestRequester = Requester<MemoryPairingStore>;

/// A store whose writes can be refused, standing for a computer that
/// stopped before it could rewrite a record.
#[derive(Debug, Default)]
pub(crate) struct HaltingStore {
    inner: MemoryPairingStore,
    pub(crate) halted: bool,
}

impl PairingStore for HaltingStore {
    fn insert(&mut self, record: PairingRecord) -> Result<(), StoreError> {
        self.inner.insert(record)
    }

    fn get(&self, pair_id: PairId) -> Result<&PairingRecord, StoreError> {
        self.inner.get(pair_id)
    }

    fn update(
        &mut self,
        pair_id: PairId,
        change: &mut dyn FnMut(PairingRecord) -> Option<PairingRecord>,
    ) -> Result<(), StoreError> {
        if self.halted {
            return Err(StoreError::WriteRefused);
        }
        self.inner.update(pair_id, change)
    }

    fn rename_peer(
        &mut self,
        pair_id: PairId,
        name: &DisplayName,
    ) -> Result<bool, RecordStoreError<StoreError>> {
        if self.halted {
            return Err(RecordStoreError::Store(StoreError::WriteRefused));
        }
        self.inner.rename_peer(pair_id, name)
    }

    fn pair_ids(&self) -> Vec<PairId> {
        self.inner.pair_ids()
    }
}

pub(crate) fn test_requester() -> TestRequester {
    requester_over(MemoryPairingStore::new())
}

/// A requester engine over `store`.
pub(crate) fn requester_over<Store: PairingStore>(store: Store) -> Requester<Store> {
    Requester::new(
        RequesterConfig {
            display_name: name(WORKSTATION_NAME),
            platform: "Linux".into(),
        },
        store,
    )
}

/// `text` as a display name.
pub(crate) fn name(text: &str) -> DisplayName {
    DisplayName::parse(text.to_owned()).expect("loopback fixture")
}

/// `text` as a display text value.
pub(crate) fn display_text(text: &str) -> DisplayText {
    DisplayText::reconstruct(text.to_owned()).expect("loopback fixture")
}

/// A registered consequential operation for the authentication tests.
pub(crate) fn authentication_operation() -> CardOperation {
    CardOperation::BrowserAuthenticate {
        origin: display_text("login.example.com"),
        key_profile: KeyProfile::Rsa3072,
        algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        digest: vec![DIGEST_BYTE; SHA256_DIGEST_BYTES],
    }
}

/// A synthetic signing operation for binding tests.
pub(crate) fn signing_operation() -> CardOperation {
    CardOperation::SignDocument {
        document_name: display_text("example.pdf"),
        contained_files: None,
        key_profile: KeyProfile::Rsa3072,
        algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        digest: vec![DIGEST_BYTE; SHA256_DIGEST_BYTES],
    }
}

/// The card report of a phone serving the card whose certificate is
/// `certificate` over NFC, with no card reader attached.
pub(crate) fn present(certificate: &[u8]) -> CardStatusMessage {
    card_report(certificate, refineid_rapp::RappCardTravel::Unavailable)
}

pub(crate) fn travel_card(certificate: &[u8]) -> CardStatusMessage {
    card_report(certificate, refineid_rapp::RappCardTravel::Available)
}

fn card_report(certificate: &[u8], access: refineid_rapp::RappCardTravel) -> CardStatusMessage {
    CardStatusMessage {
        travel: false,
        card: CardPresence::Present(
            CertificateFingerprint::of_certificate(certificate),
            refineid_rapp::RappSigningAvailability::Available,
            access,
        ),
        reader: CardReader::Absent,
    }
}

/// The card report of a phone holding no card, with `reader` as its card
/// reader stands.
pub(crate) const fn absent(reader: CardReader) -> CardStatusMessage {
    CardStatusMessage {
        travel: false,
        card: CardPresence::Absent,
        reader,
    }
}

/// Whether the scripted custodian confirms its storage (section 4.3 item
/// 4) or goes silent after the grant exchange.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StorageConfirmation {
    Confirmed,
    Silent,
}

/// Runs the custodian half of code pairing and returns its stored half:
/// `CPace` KC2 as responder, then `Noise_XXpsk3` under its key, then the
/// hello, confirmation, and storage exchanges.
pub(crate) fn proxy_pair<T: FrameTransport>(transport: T, shown_code: &str) -> PairRecord {
    proxy_pair_confirming(
        transport,
        shown_code,
        CUSTODIAN_NAME,
        StorageConfirmation::Confirmed,
    )
    .expect("the confirming custodian stores its record")
}

/// As [`proxy_pair`], introducing the custodian as `display_name`; a
/// `Silent` custodian stores nothing and leaves the requester without its
/// `pairing.stored`.
pub(crate) fn proxy_pair_confirming<T: FrameTransport>(
    transport: T,
    shown_code: &str,
    display_name: &str,
    confirmation_mode: StorageConfirmation,
) -> Option<PairRecord> {
    proxy_pair_serving(
        transport,
        shown_code,
        display_name,
        confirmation_mode,
        custodian_offer(),
    )
}

/// As [`proxy_pair_confirming`], serving `offer`.
pub(crate) fn proxy_pair_serving<T: FrameTransport>(
    mut transport: T,
    shown_code: &str,
    display_name: &str,
    confirmation_mode: StorageConfirmation,
    (offer, bootstrap, context): (PairingOffer, Vec<u8>, Vec<u8>),
) -> Option<PairRecord> {
    let now_ms = SESSION_START_MS;
    let candidate = TransportProfile::Stream.candidate_id();
    transport.send_frame(&bootstrap).expect("loopback fixture");

    let step_one = BinaryFrame::reconstruct(transport.receive_frame().expect("loopback fixture"))
        .expect("loopback fixture");
    let (step_two, waiting) = CpaceKc2Responder::process_step1_frame(
        &PairingCode::parse(shown_code).expect("loopback fixture"),
        &context,
        &offer.offer_id,
        &step_one,
        &CUSTODIAN_ENTROPY,
    )
    .expect("loopback fixture");
    transport
        .send_frame(step_two.as_bytes())
        .expect("loopback fixture");
    let step_three = BinaryFrame::reconstruct(transport.receive_frame().expect("loopback fixture"))
        .expect("loopback fixture");
    let secret = waiting
        .process_step3_frame(&step_three)
        .expect("loopback fixture");

    let local_keys = generate_pair_key_material().expect("loopback fixture");
    let mut handshake =
        PairingHandshake::begin(EndpointRole::Proxy, offer, candidate, local_keys, &secret)
            .expect("loopback fixture");

    let m1 = BinaryFrame::reconstruct(transport.receive_frame().expect("loopback fixture"))
        .expect("loopback fixture");
    handshake.read_message(&m1).expect("loopback fixture");
    let m2 = handshake.write_message().expect("loopback fixture");
    transport
        .send_frame(m2.as_bytes())
        .expect("loopback fixture");
    let m3 = BinaryFrame::reconstruct(transport.receive_frame().expect("loopback fixture"))
        .expect("loopback fixture");
    handshake.read_message(&m3).expect("loopback fixture");

    let mut confirmation = handshake.into_confirmation().expect("loopback fixture");
    let hello = BinaryFrame::reconstruct(transport.receive_frame().expect("loopback fixture"))
        .expect("loopback fixture");
    confirmation
        .receive_hello(&hello, now_ms)
        .expect("loopback fixture");
    let proxy_hello = confirmation
        .send_hello(name(display_name), display_text("iOS"))
        .expect("loopback fixture");
    transport
        .send_frame(proxy_hello.as_bytes())
        .expect("loopback fixture");
    let requester_confirmation =
        BinaryFrame::reconstruct(transport.receive_frame().expect("loopback fixture"))
            .expect("loopback fixture");
    let granted = confirmation
        .receive_confirmation(&requester_confirmation, now_ms)
        .expect("loopback fixture")
        .to_vec();
    let proxy_confirmation = confirmation
        .send_confirmation(granted)
        .expect("loopback fixture");
    transport
        .send_frame(proxy_confirmation.as_bytes())
        .expect("loopback fixture");
    let (record, mut storage) = confirmation.into_storage(now_ms).expect("loopback fixture");
    let requester_stored =
        BinaryFrame::reconstruct(transport.receive_frame().expect("loopback fixture"))
            .expect("loopback fixture");
    storage
        .receive_stored(&requester_stored, now_ms)
        .expect("loopback fixture");
    if confirmation_mode == StorageConfirmation::Silent {
        return None;
    }
    let proxy_stored = storage.send_stored().expect("loopback fixture");
    transport
        .send_frame(proxy_stored.as_bytes())
        .expect("loopback fixture");
    Some(
        storage
            .into_active()
            .expect("loopback fixture")
            .confirm(record)
            .expect("loopback fixture"),
    )
}

/// Pairs a fresh requester with a custodian thread and returns both halves.
pub(crate) fn paired<Store: PairingStore>(
    requester: &mut Requester<Store>,
    granted: &[ProfileName],
) -> (PairId, PairRecord) {
    let (requester_transport, proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let proxy = std::thread::spawn(move || proxy_pair(proxy_transport, SHOWN_CODE));
    let (pair_id, ()) = requester
        .pair_with_code(
            "7k x4-m9",
            &mut OpenedConnection::new(requester_transport),
            |peer, _requested| {
                assert_eq!(peer.display_name.as_str(), CUSTODIAN_NAME);
                Some(granted.to_vec())
            },
        )
        .expect("loopback fixture");
    let proxy_record = proxy.join().expect("loopback fixture");
    assert_eq!(proxy_record.pair_id(), pair_id);
    (pair_id, proxy_record)
}
