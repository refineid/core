// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    RappAnnouncementCandidate, RappPairRecord, RappPairVault, RappRoute, RappSessionRouter,
    RappVaultError, rapp_pairing_preamble, rapp_session_record, rapp_withdrawn_record,
};
use crate::{
    BLE_PROFILE, EndpointRole, GrantsHash, PAIR_ID_SIZE, PairId, PairRecord, ProfileName,
    STREAM_PROFILE, X25519_KEY_SIZE, noise::x25519_public_key,
};
use std::sync::{Arc, Mutex};

const CUSTODIAN_BYTE: u8 = 0x11;
const REQUESTER_BYTE: u8 = 0x22;
/// The name the custodian sends for itself.
const CUSTODIAN_NAME: &str = "iPhone 16";
/// The name the requester sends for itself.
const REQUESTER_NAME: &str = "macOS - example-host";
const PAIR_BYTE: u8 = 0x33;
const OTHER_PAIR_BYTE: u8 = 0x55;
const GRANTS_BYTE: u8 = 0x66;
const CREATED_AT_MS: u64 = 1;
const UNIX_TIME_SECONDS: u64 = 1_791_504_899;
const MILLISECONDS_PER_SECOND: u64 = 1_000;
const REVOKED_AT_MS: u64 = UNIX_TIME_SECONDS * MILLISECONDS_PER_SECOND;

/// The name a record of `role` keeps for its peer.
fn peer_name(role: EndpointRole) -> crate::DisplayName {
    let name = match role {
        EndpointRole::Requester => CUSTODIAN_NAME,
        EndpointRole::Proxy => REQUESTER_NAME,
    };
    crate::DisplayName::parse(name.to_owned()).expect("a valid name")
}

fn record(own: u8, peer: u8, pair: u8, role: EndpointRole) -> Arc<RappPairRecord> {
    record_serving(own, peer, pair, role, vec![ProfileName::Authentication])
}

fn record_serving(
    own: u8,
    peer: u8,
    pair: u8,
    role: EndpointRole,
    profiles: Vec<ProfileName>,
) -> Arc<RappPairRecord> {
    let own_private = [own; X25519_KEY_SIZE];
    let record = PairRecord::new(
        PairId::from_array([pair; PAIR_ID_SIZE]),
        role,
        own_private,
        x25519_public_key(&own_private),
        x25519_public_key(&[peer; X25519_KEY_SIZE]),
        GrantsHash::from_array([GRANTS_BYTE; crate::GRANTS_HASH_SIZE]),
        profiles,
        peer_name(role),
        CREATED_AT_MS,
    )
    .expect("record");
    Arc::new(RappPairRecord {
        record: Mutex::new(Some(record)),
        cached_routing_key: Mutex::new(None),
    })
}

/// A vault holding one encoded record.
struct StoringVault {
    bytes: Vec<u8>,
    revoked: Mutex<bool>,
}

impl RappPairVault for StoringVault {
    fn insert_device_only(&self, _: Vec<u8>, _: Vec<u8>) -> Result<(), RappVaultError> {
        Err(RappVaultError::IdentifierAlreadyUsed)
    }

    fn load_device_only(&self, _: Vec<u8>) -> Result<Option<Vec<u8>>, RappVaultError> {
        Ok(Some(self.bytes.clone()))
    }

    fn replace_device_only(&self, _: Vec<u8>, _: Vec<u8>) -> Result<(), RappVaultError> {
        Ok(())
    }

    fn revoke_device_only(&self, _: Vec<u8>, _: u64) -> Result<(), RappVaultError> {
        *self.revoked.lock().expect("lock") = true;
        Ok(())
    }

    fn is_revoked(&self, _: Vec<u8>) -> Result<bool, RappVaultError> {
        Ok(*self.revoked.lock().expect("lock"))
    }
}

/// A vault that keeps the record last written in place, after refusing
/// as many writes as it was told to.
struct ReplacingVault {
    replaced: Mutex<Option<Vec<u8>>>,
    writes_to_refuse: Mutex<usize>,
}

impl ReplacingVault {
    fn shared() -> Arc<Self> {
        Self::refusing(0)
    }

    fn refusing(writes_to_refuse: usize) -> Arc<Self> {
        Arc::new(Self {
            replaced: Mutex::new(None),
            writes_to_refuse: Mutex::new(writes_to_refuse),
        })
    }
}

impl RappPairVault for ReplacingVault {
    fn insert_device_only(&self, _: Vec<u8>, _: Vec<u8>) -> Result<(), RappVaultError> {
        Err(RappVaultError::IdentifierAlreadyUsed)
    }

    fn load_device_only(&self, _: Vec<u8>) -> Result<Option<Vec<u8>>, RappVaultError> {
        Ok(self.replaced.lock().expect("lock").clone())
    }

    fn replace_device_only(&self, _: Vec<u8>, record: Vec<u8>) -> Result<(), RappVaultError> {
        let mut refusals = self.writes_to_refuse.lock().expect("lock");
        if *refusals > 0 {
            *refusals -= 1;
            return Err(RappVaultError::Unavailable);
        }
        drop(refusals);
        *self.replaced.lock().expect("lock") = Some(record);
        Ok(())
    }

    fn revoke_device_only(&self, _: Vec<u8>, _: u64) -> Result<(), RappVaultError> {
        Ok(())
    }

    fn is_revoked(&self, _: Vec<u8>) -> Result<bool, RappVaultError> {
        Ok(false)
    }
}

#[test]
fn an_unconfirmed_record_from_the_vault_serves_nothing_and_revokes() {
    let own_private = [REQUESTER_BYTE; X25519_KEY_SIZE];
    let unconfirmed = PairRecord::new(
        PairId::from_array([PAIR_BYTE; PAIR_ID_SIZE]),
        EndpointRole::Requester,
        own_private,
        x25519_public_key(&own_private),
        x25519_public_key(&[CUSTODIAN_BYTE; X25519_KEY_SIZE]),
        GrantsHash::from_array([GRANTS_BYTE; crate::GRANTS_HASH_SIZE]),
        vec![ProfileName::Authentication],
        peer_name(EndpointRole::Requester),
        CREATED_AT_MS,
    )
    .expect("record")
    .awaiting_storage_confirmation();
    let vault = Arc::new(StoringVault {
        bytes: crate::encode_pair_record(&unconfirmed)
            .expect("encode")
            .as_bytes()
            .to_vec(),
        revoked: Mutex::new(false),
    });
    let loaded = RappPairRecord::load_from_vault(
        unconfirmed.pair_id().as_bytes().to_vec(),
        Arc::clone(&vault) as Arc<dyn RappPairVault>,
    )
    .expect("an unconfirmed record loads so that it can be revoked");
    assert!(!loaded.metadata().expect("metadata").storage_confirmed);
    assert!(matches!(
        super::RappSessionBridge::begin_requester(
            Arc::clone(&loaded),
            Arc::clone(&vault) as Arc<dyn RappPairVault>,
            STREAM_PROFILE.to_owned(),
        ),
        Err(super::RappBindingError::StorageUnconfirmed)
    ));
    assert!(matches!(
        loaded.discovery_hint(UNIX_TIME_SECONDS),
        Err(super::RappBindingError::StorageUnconfirmed)
    ));
    assert!(matches!(
        loaded.replace_device_only(Arc::clone(&vault) as Arc<dyn RappPairVault>),
        Err(super::RappBindingError::StorageUnconfirmed)
    ));
    loaded
        .revoke(Arc::clone(&vault) as Arc<dyn RappPairVault>, REVOKED_AT_MS)
        .expect("an unconfirmed record is revoked");
    assert!(*vault.revoked.lock().expect("lock"));
}

fn requester() -> Arc<RappPairRecord> {
    record(
        REQUESTER_BYTE,
        CUSTODIAN_BYTE,
        PAIR_BYTE,
        EndpointRole::Requester,
    )
}

fn custodian(pair: u8) -> Arc<RappPairRecord> {
    record(CUSTODIAN_BYTE, REQUESTER_BYTE, pair, EndpointRole::Proxy)
}

#[test]
fn a_session_preamble_routes_to_its_pairing_once() {
    let router = RappSessionRouter::new();
    let preamble = requester()
        .session_preamble(STREAM_PROFILE.to_owned())
        .expect("preamble");
    let stored = vec![custodian(OTHER_PAIR_BYTE), custodian(PAIR_BYTE)];
    assert_eq!(
        router
            .route(STREAM_PROFILE.to_owned(), preamble.clone(), stored.clone())
            .expect("route"),
        RappRoute::Session { index: 1 }
    );
    assert_eq!(
        router
            .route(STREAM_PROFILE.to_owned(), preamble, stored)
            .expect("route"),
        RappRoute::Refuse
    );
}

#[test]
fn each_dial_carries_a_different_preamble() {
    let first = requester()
        .session_preamble(BLE_PROFILE.to_owned())
        .expect("preamble");
    let second = requester()
        .session_preamble(BLE_PROFILE.to_owned())
        .expect("preamble");
    assert!(first != second);
}

#[test]
fn a_preamble_for_another_profile_or_pairing_is_refused() {
    let router = RappSessionRouter::new();
    let preamble = requester()
        .session_preamble(BLE_PROFILE.to_owned())
        .expect("preamble");
    assert_eq!(
        router
            .route(
                STREAM_PROFILE.to_owned(),
                preamble.clone(),
                vec![custodian(PAIR_BYTE)]
            )
            .expect("route"),
        RappRoute::Refuse
    );
    assert_eq!(
        router
            .route(
                BLE_PROFILE.to_owned(),
                preamble,
                vec![custodian(OTHER_PAIR_BYTE)]
            )
            .expect("route"),
        RappRoute::Refuse
    );
}

#[test]
fn a_pairing_preamble_routes_to_the_offer() {
    let router = RappSessionRouter::new();
    let preamble = rapp_pairing_preamble(STREAM_PROFILE.to_owned()).expect("preamble");
    assert_eq!(
        router
            .route(STREAM_PROFILE.to_owned(), preamble, Vec::new())
            .expect("route"),
        RappRoute::Pairing
    );
}

#[test]
fn discovery_records_match_across_the_pairing() {
    let hint = custodian(PAIR_BYTE)
        .discovery_hint(UNIX_TIME_SECONDS)
        .expect("hint");
    let txt = rapp_session_record(vec![RappAnnouncementCandidate {
        hint,
        last_used_ms: CREATED_AT_MS,
    }])
    .expect("record");
    assert!(
        requester()
            .matches_discovery_record(txt.clone(), UNIX_TIME_SECONDS)
            .expect("match")
    );
    assert!(
        !custodian(OTHER_PAIR_BYTE)
            .matches_discovery_record(txt, UNIX_TIME_SECONDS)
            .expect("match")
    );
}

#[test]
fn a_withdrawn_record_announces_at_most_eight_of_many_pairings() {
    const EVICTED_HINT_BYTE_HEX: &str = "00";
    let candidates = (0..=crate::WITHDRAWN_RECORD_ENTRIES)
        .map(|index| RappAnnouncementCandidate {
            hint: vec![u8::try_from(index).expect("small"); crate::WITHDRAWAL_HINT_SIZE],
            last_used_ms: u64::try_from(index).expect("small"),
        })
        .collect::<Vec<_>>();
    let txt = rapp_withdrawn_record(candidates).expect("record");
    let list = &txt.last().expect("hint list").value;
    assert_eq!(list.split(',').count(), crate::WITHDRAWN_RECORD_ENTRIES);
    assert!(!list.contains(&EVICTED_HINT_BYTE_HEX.repeat(crate::WITHDRAWAL_HINT_SIZE)));
}

/// The session phase of one stored pairing, both ends in memory.
mod session_bridge {
    use super::{
        CREATED_AT_MS, CUSTODIAN_BYTE, CUSTODIAN_NAME, PAIR_BYTE, REQUESTER_BYTE, REQUESTER_NAME,
        RappPairRecord, RappPairVault, ReplacingVault, StoringVault, record_serving,
    };
    use crate::operation_bridge::{RappRequesterSessionEnd, rapp_requester_session_end};

    /// The requester's name after its user renamed the computer.
    const RENAMED_REQUESTER: &str = "macOS - renamed-host";
    use crate::{
        EndpointRole, LIVENESS_CHALLENGE_SIZE, ProfileName, STREAM_PROFILE,
        bindings::{RappBindingError, RappSessionBridge},
        operation_bridge::{
            RappBridgeAction, RappBridgeActionKind, RappCardKeyProfile, RappCardReader,
            RappCloseReason, RappOperationBridge, RappResultKind, RappSignatureAlgorithm,
        },
    };
    use std::sync::{Arc, Mutex};

    /// Monotonic instant the sessions start at.
    const NOW_MS: u64 = 1_000;
    const MAXIMUM_LIFETIME_MS: u64 = 300_000;
    const LIFETIME_MS: u64 = 60_000;
    // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce fixture.
    const NONCE_BYTE: u8 = 0x5a;
    const OPERATION_BYTE: u8 = 0x71;
    const DIGEST_BYTE: u8 = 0xcc;
    const SHA256_DIGEST_SIZE: usize = 32;
    const OPERATION_ID_SIZE: usize = 16;
    const SESSION_READY_NONCE_SIZE: usize = 32;
    /// Opaque certificate bytes; the custodian relays what the card holds.
    const CERTIFICATE_BYTE: u8 = 0x30;
    const CERTIFICATE_SIZE: usize = 64;
    const DOCUMENT_NAME: &str = "contract.pdf";
    /// Opaque signature bytes; the custodian relays what the card makes.
    const SIGNATURE_BYTE: u8 = 0x5e;
    /// ECDSA P-256 `r || s` on the wire (RAPP section 9.2).
    const ECDSA_P256_SIGNATURE_SIZE: usize = 64;

    fn vault() -> Arc<dyn RappPairVault> {
        Arc::new(StoringVault {
            bytes: Vec::new(),
            revoked: Mutex::new(false),
        })
    }

    fn requester_record() -> Arc<RappPairRecord> {
        super::requester()
    }

    fn custodian_record() -> Arc<RappPairRecord> {
        super::custodian(PAIR_BYTE)
    }

    /// A requester record granted every profile.
    fn granted_requester_record() -> Arc<RappPairRecord> {
        record_serving(
            REQUESTER_BYTE,
            CUSTODIAN_BYTE,
            PAIR_BYTE,
            EndpointRole::Requester,
            ProfileName::ALL.to_vec(),
        )
    }

    /// A custodian record granted every profile.
    fn granted_custodian_record() -> Arc<RappPairRecord> {
        record_serving(
            CUSTODIAN_BYTE,
            REQUESTER_BYTE,
            PAIR_BYTE,
            EndpointRole::Proxy,
            ProfileName::ALL.to_vec(),
        )
    }

    /// Both ends after the Noise KK handshake, awaiting `session.ready`.
    fn authenticating(
        requester: &Arc<RappPairRecord>,
        custodian: &Arc<RappPairRecord>,
    ) -> (Arc<RappSessionBridge>, Arc<RappSessionBridge>) {
        let requester = RappSessionBridge::begin_requester(
            Arc::clone(requester),
            vault(),
            STREAM_PROFILE.to_owned(),
        )
        .expect("requester session starts");
        let custodian = RappSessionBridge::begin_proxy(
            Arc::clone(custodian),
            vault(),
            STREAM_PROFILE.to_owned(),
        )
        .expect("custodian session starts");
        custodian
            .read_handshake_frame(requester.write_handshake_frame().expect("message one"))
            .expect("custodian reads message one");
        requester
            .read_handshake_frame(custodian.write_handshake_frame().expect("message two"))
            .expect("requester reads message two");
        requester
            .enter_authentication()
            .expect("requester authenticates");
        custodian
            .enter_authentication()
            .expect("custodian authenticates");
        (requester, custodian)
    }

    fn nonce() -> Vec<u8> {
        vec![NONCE_BYTE; SESSION_READY_NONCE_SIZE]
    }

    /// Both ends healthy, with their operation bridges.
    fn established() -> (Arc<RappOperationBridge>, Arc<RappOperationBridge>) {
        established_with(&requester_record(), &custodian_record())
    }

    /// Both ends of the given records healthy, with their operation
    /// bridges.
    fn established_with(
        requester: &Arc<RappPairRecord>,
        custodian: &Arc<RappPairRecord>,
    ) -> (Arc<RappOperationBridge>, Arc<RappOperationBridge>) {
        let (requester, custodian) = authenticating(requester, custodian);
        let ready = custodian
            .send_ready(nonce(), CUSTODIAN_NAME.to_owned())
            .expect("custodian sends ready");
        custodian.enter_established().expect("custodian is healthy");
        let verified = requester
            .receive_ready(ready, NOW_MS, REQUESTER_NAME.to_owned())
            .expect("requester reads ready");
        assert!(!verified.close_session_after_send);
        assert_eq!(verified.display_name.as_deref(), Some(CUSTODIAN_NAME));
        let hello = frame(verified);
        requester.enter_established().expect("requester is healthy");
        let requester =
            RappOperationBridge::begin_requester(requester, MAXIMUM_LIFETIME_MS, NOW_MS)
                .expect("requester operations");
        let custodian = RappOperationBridge::begin_proxy(custodian, MAXIMUM_LIFETIME_MS, NOW_MS)
            .expect("custodian operations");
        let named = custodian
            .receive_frame(hello, NOW_MS)
            .expect("custodian reads the hello");
        assert_eq!(named.kind, RappBridgeActionKind::PeerNamed);
        assert_eq!(named.display_name.as_deref(), Some(REQUESTER_NAME));
        (requester, custodian)
    }

    /// A received close was answered with its echo: deliver it and drop
    /// the link, waiting for nothing (RAPP section 7.1 item 7).
    fn assert_echoed(action: &RappBridgeAction) {
        assert_eq!(action.kind, RappBridgeActionKind::SendFrame, "{action:?}");
        assert!(action.frame.is_some(), "the echo is sealed");
        assert!(action.close_session_after_send);
        assert!(!action.awaits_close_echo, "an echo is never answered");
    }

    fn frame(action: RappBridgeAction) -> Vec<u8> {
        // codeql[rust/cleartext-logging]: Unit-test assertion on a non-secret protocol action.
        assert_eq!(action.kind, RappBridgeActionKind::SendFrame, "{action:?}");
        action.frame.expect("a frame to send")
    }

    fn operation_id() -> Vec<u8> {
        vec![OPERATION_BYTE; OPERATION_ID_SIZE]
    }

    #[test]
    fn only_the_custodian_sends_ready() {
        let (requester, custodian) = authenticating(&requester_record(), &custodian_record());
        assert!(matches!(
            requester.send_ready(nonce(), CUSTODIAN_NAME.to_owned()),
            Err(RappBindingError::WrongPhase)
        ));
        let ready = custodian
            .send_ready(nonce(), CUSTODIAN_NAME.to_owned())
            .expect("custodian sends ready");
        assert!(matches!(
            custodian.receive_ready(ready, NOW_MS, REQUESTER_NAME.to_owned()),
            Err(RappBindingError::WrongPhase)
        ));
    }

    #[test]
    fn the_requester_learns_the_card_and_the_custodians_reader() {
        let (requester, custodian) = established();
        for (certificate, reader) in [
            (None, RappCardReader::Attached),
            (
                Some(vec![CERTIFICATE_BYTE; CERTIFICATE_SIZE]),
                RappCardReader::Attached,
            ),
            (None, RappCardReader::Absent),
            (
                Some(vec![CERTIFICATE_BYTE; CERTIFICATE_SIZE]),
                RappCardReader::Absent,
            ),
        ] {
            let present = certificate.is_some();
            let action = requester
                .receive_frame(
                    frame(
                        custodian
                            .report_card_status(certificate, reader)
                            .expect("card status"),
                    ),
                    NOW_MS,
                )
                .expect("requester reads the card status");
            assert_eq!(action.kind, RappBridgeActionKind::CardStatus);
            assert_eq!(action.card_present, Some(present));
            assert_eq!(action.certificate_fingerprint.is_some(), present);
            assert_eq!(action.card_reader, Some(reader));
        }
    }

    #[test]
    fn a_read_is_served_without_consent() {
        let (requester, custodian) = established();
        requester
            .receive_frame(
                frame(
                    custodian
                        .report_card_status(None, RappCardReader::Absent)
                        .expect("card status"),
                ),
                NOW_MS,
            )
            .expect("requester reads the card status");
        let request = frame(
            requester
                .begin_read_certificate(operation_id(), false, NOW_MS, LIFETIME_MS)
                .expect("requester asks"),
        );
        assert_eq!(
            custodian
                .receive_frame(request, NOW_MS)
                .expect("custodian admits")
                .kind,
            RappBridgeActionKind::InspectPrerequisites
        );
        assert_eq!(
            custodian
                .prerequisites_complete(operation_id(), NOW_MS)
                .expect("the read has the card")
                .kind,
            RappBridgeActionKind::ExecuteSafeRead
        );
        let result = frame(
            custodian
                .complete_certificate(operation_id(), vec![CERTIFICATE_BYTE; CERTIFICATE_SIZE])
                .expect("completion"),
        );
        let completed = requester
            .receive_frame(result, NOW_MS)
            .expect("requester reads the result");
        assert_eq!(completed.kind, RappBridgeActionKind::Completed);
        assert_eq!(
            completed.result.expect("an answer").kind,
            RappResultKind::Certificate
        );
    }

    #[test]
    fn closing_tells_the_custodian_its_card_command_runs_on() {
        let (requester, custodian) = established();
        let request = frame(
            requester
                .begin_browser_authentication(
                    operation_id(),
                    "https://example.org".to_owned(),
                    RappCardKeyProfile::EcdsaP256,
                    RappSignatureAlgorithm::EcdsaSha256,
                    vec![DIGEST_BYTE; SHA256_DIGEST_SIZE],
                    NOW_MS,
                    LIFETIME_MS,
                )
                .expect("requester asks"),
        );
        custodian
            .receive_frame(request, NOW_MS)
            .expect("custodian admits");
        assert_eq!(
            custodian
                .prerequisites_complete(operation_id(), NOW_MS)
                .expect("consent")
                .kind,
            RappBridgeActionKind::AwaitUserApproval
        );
        assert_eq!(
            custodian
                .approve(operation_id(), NOW_MS)
                .expect("approval")
                .kind,
            RappBridgeActionKind::ExecuteCardCommand
        );
        let closed = custodian.close_session().expect("close");
        assert_eq!(closed.kind, RappBridgeActionKind::SessionClosed);
        assert_eq!(closed.operation_id, Some(operation_id()));
        assert!(closed.card_exchange_continues);
    }

    #[test]
    fn a_requester_withdrawal_reaches_the_custodian_and_ends_its_operation() {
        let (requester, custodian) = established();
        let request = frame(
            requester
                .begin_read_certificate(operation_id(), false, NOW_MS, LIFETIME_MS)
                .expect("requester asks"),
        );
        assert_eq!(
            custodian
                .receive_frame(request, NOW_MS)
                .expect("custodian admits")
                .kind,
            RappBridgeActionKind::InspectPrerequisites
        );
        let notice = requester
            .close_with_reason(RappCloseReason::ServiceWithdrawn)
            .expect("the requester withdraws");
        assert!(notice.close_session_after_send);
        assert_eq!(notice.close_reason, Some(RappCloseReason::ServiceWithdrawn));
        assert_eq!(notice.operation_id, Some(operation_id()));
        let closed = custodian
            .receive_frame(frame(notice), NOW_MS)
            .expect("custodian reads the close");
        assert_echoed(&closed);
        assert_eq!(closed.close_reason, Some(RappCloseReason::ServiceWithdrawn));
        assert_eq!(closed.operation_id, Some(operation_id()));
        assert!(!closed.card_exchange_continues);
        assert!(matches!(
            custodian.report_card_status(None, RappCardReader::Absent),
            Err(RappBindingError::WrongPhase)
        ));
    }

    #[test]
    fn the_requester_learns_how_to_treat_each_close_of_the_custodian() {
        for (reason, expected) in [
            (
                RappCloseReason::ServiceWithdrawn,
                RappRequesterSessionEnd::Withdrawn,
            ),
            (
                RappCloseReason::CardUnavailable,
                RappRequesterSessionEnd::Withdrawn,
            ),
            (
                RappCloseReason::ProtocolViolation,
                RappRequesterSessionEnd::Violation,
            ),
            (RappCloseReason::Normal, RappRequesterSessionEnd::Loss),
            (RappCloseReason::Shutdown, RappRequesterSessionEnd::Loss),
            (
                RappCloseReason::PairingRevoked,
                RappRequesterSessionEnd::Revoked,
            ),
        ] {
            let (requester, custodian) = established();
            let notice = custodian
                .close_with_reason(reason)
                .expect("the custodian closes");
            assert_eq!(notice.session_end, None, "a custodian is told nothing");
            let closed = requester
                .receive_frame(frame(notice), NOW_MS)
                .expect("the requester reads the close");
            assert_echoed(&closed);
            assert_eq!(closed.session_end, Some(expected), "{reason:?}");
        }
        let (requester, _custodian) = established();
        let own = requester
            .close_with_reason(RappCloseReason::ServiceWithdrawn)
            .expect("the requester withdraws");
        assert_eq!(
            own.session_end, None,
            "its own withdrawal is not classified"
        );
        assert_eq!(
            rapp_requester_session_end(None),
            RappRequesterSessionEnd::Loss
        );
    }

    #[test]
    fn a_custodian_whose_vault_refuses_keeps_the_old_name() {
        let record = custodian_record();
        assert!(matches!(
            record.update_peer_display_name(
                ReplacingVault::refusing(1),
                RENAMED_REQUESTER.to_owned()
            ),
            Err(RappBindingError::LocalStateFailure)
        ));
        assert_eq!(
            record.metadata().expect("metadata").peer_display_name,
            REQUESTER_NAME
        );
        assert!(
            !record
                .update_peer_display_name(ReplacingVault::shared(), REQUESTER_NAME.to_owned())
                .expect("an equal name")
        );
        assert!(
            record
                .update_peer_display_name(ReplacingVault::shared(), RENAMED_REQUESTER.to_owned())
                .expect("a new name")
        );
        assert_eq!(
            record.metadata().expect("metadata").peer_display_name,
            RENAMED_REQUESTER
        );
        assert!(matches!(
            record.update_peer_display_name(ReplacingVault::shared(), " ".to_owned()),
            Err(RappBindingError::InvalidInput)
        ));
    }

    #[test]
    fn a_blank_local_name_is_refused_before_anything_is_sent() {
        let (requester, custodian) = authenticating(&requester_record(), &custodian_record());
        assert!(matches!(
            custodian.send_ready(nonce(), String::new()),
            Err(RappBindingError::InvalidInput)
        ));
        let ready = custodian
            .send_ready(nonce(), CUSTODIAN_NAME.to_owned())
            .expect("custodian sends ready");
        let over_long = "a".repeat(super::super::rapp_display_name_max_bytes() as usize + 1);
        assert!(matches!(
            requester.receive_ready(ready.clone(), NOW_MS, over_long),
            Err(RappBindingError::InvalidInput)
        ));
        let verified = requester
            .receive_ready(ready, NOW_MS, REQUESTER_NAME.to_owned())
            .expect("the ready is still unread");
        assert!(!verified.close_session_after_send);
        assert!(!frame(verified).is_empty(), "the hello goes out");
    }

    #[test]
    fn a_withdrawal_in_either_direction_keeps_the_pairing() {
        let requester_record = requester_record();
        let custodian_record = custodian_record();
        for requester_withdraws in [true, false] {
            let (requester, custodian) = established_with(&requester_record, &custodian_record);
            let (withdrawing, peer) = if requester_withdraws {
                (&requester, &custodian)
            } else {
                (&custodian, &requester)
            };
            let notice = withdrawing
                .close_with_reason(RappCloseReason::ServiceWithdrawn)
                .expect("the endpoint withdraws");
            assert!(notice.awaits_close_echo);
            let closed = peer
                .receive_frame(frame(notice), NOW_MS)
                .expect("the peer reads the close");
            assert_echoed(&closed);
            assert_eq!(closed.close_reason, Some(RappCloseReason::ServiceWithdrawn));
            assert_eq!(
                withdrawing
                    .poll_liveness(NOW_MS, vec![NONCE_BYTE; LIVENESS_CHALLENGE_SIZE])
                    .expect("poll")
                    .kind,
                RappBridgeActionKind::NoAction,
                "the wait for the echo pings nothing"
            );
            let acknowledged = withdrawing
                .receive_frame(frame(closed), NOW_MS)
                .expect("the withdrawing endpoint reads the echo");
            assert_eq!(acknowledged.kind, RappBridgeActionKind::CloseAcknowledged);
            assert_eq!(
                acknowledged.close_reason,
                Some(RappCloseReason::ServiceWithdrawn)
            );
            assert_eq!(
                acknowledged.session_end, None,
                "an echo is not a close to act on"
            );
        }
        let (requester, custodian) = established_with(&requester_record, &custodian_record);
        let status = requester
            .receive_frame(
                frame(
                    custodian
                        .report_card_status(None, RappCardReader::Absent)
                        .expect("card status"),
                ),
                NOW_MS,
            )
            .expect("the next session carries the card status");
        assert_eq!(status.kind, RappBridgeActionKind::CardStatus);
    }

    #[test]
    fn a_revoke_between_ready_and_established_establishes_nothing() {
        let requester_record = super::record(
            REQUESTER_BYTE,
            CUSTODIAN_BYTE,
            PAIR_BYTE,
            EndpointRole::Requester,
        );
        let (requester, custodian) = authenticating(&requester_record, &custodian_record());
        let ready = custodian
            .send_ready(nonce(), CUSTODIAN_NAME.to_owned())
            .expect("custodian sends ready");
        requester
            .receive_ready(ready, NOW_MS, REQUESTER_NAME.to_owned())
            .expect("the hello leaves while the record serves");
        requester_record
            .revoke(vault(), CREATED_AT_MS)
            .expect("revoke");
        assert!(
            matches!(
                requester.enter_established(),
                Err(RappBindingError::WrongPhase)
            ),
            "a record revoked after its hello never establishes the session"
        );
    }

    /// The custodian admitted a document signature and awaits the
    /// holder's PIN 2.
    fn awaiting_signature_approval(
        requester: &RappOperationBridge,
        custodian: &RappOperationBridge,
    ) {
        let request = frame(
            requester
                .begin_sign_document(
                    operation_id(),
                    DOCUMENT_NAME.to_owned(),
                    None,
                    RappCardKeyProfile::EcdsaP256,
                    RappSignatureAlgorithm::EcdsaSha256,
                    vec![DIGEST_BYTE; SHA256_DIGEST_SIZE],
                    NOW_MS,
                    LIFETIME_MS,
                )
                .expect("requester asks"),
        );
        assert_eq!(
            custodian
                .receive_frame(request, NOW_MS)
                .expect("custodian admits")
                .kind,
            RappBridgeActionKind::InspectPrerequisites
        );
        assert_eq!(
            custodian
                .prerequisites_complete(operation_id(), NOW_MS)
                .expect("the signature has the card")
                .kind,
            RappBridgeActionKind::AwaitUserApproval
        );
    }

    /// `action` is the sealed `pairing_revoked` close, and the peer
    /// reads it as the end of the session.
    fn assert_pairing_revoked_close(action: RappBridgeAction, peer: &RappOperationBridge) {
        assert_eq!(action.close_reason, Some(RappCloseReason::PairingRevoked));
        assert!(action.close_session_after_send);
        let closed = peer
            .receive_frame(frame(action), NOW_MS)
            .expect("the peer reads the close");
        assert_echoed(&closed);
        assert_eq!(closed.close_reason, Some(RappCloseReason::PairingRevoked));
    }

    fn challenge() -> Vec<u8> {
        vec![NONCE_BYTE; LIVENESS_CHALLENGE_SIZE]
    }

    #[test]
    fn an_approval_after_revoke_closes_with_pairing_revoked() {
        let custodian_record = granted_custodian_record();
        let (requester, custodian) =
            established_with(&granted_requester_record(), &custodian_record);
        awaiting_signature_approval(&requester, &custodian);
        custodian_record
            .revoke(vault(), CREATED_AT_MS)
            .expect("revoke");
        let action = custodian
            .approve(operation_id(), NOW_MS)
            .expect("the approval is answered");
        assert_eq!(action.operation_id, Some(operation_id()));
        assert!(!action.card_exchange_continues);
        assert_pairing_revoked_close(action, &requester);
        assert_eq!(
            custodian
                .poll_liveness(NOW_MS, challenge())
                .expect("the session waits for the echo")
                .kind,
            RappBridgeActionKind::NoAction
        );
        custodian.close_session().expect("the wait ends");
        assert_eq!(
            custodian
                .poll_liveness(NOW_MS, challenge())
                .expect("the session stays closed")
                .kind,
            RappBridgeActionKind::SessionClosed
        );
    }

    #[test]
    fn a_request_on_a_revoked_pairing_is_answered_with_the_close() {
        let custodian_record = granted_custodian_record();
        let (requester, custodian) =
            established_with(&granted_requester_record(), &custodian_record);
        let request = frame(
            requester
                .begin_read_certificate(operation_id(), false, NOW_MS, LIFETIME_MS)
                .expect("requester asks"),
        );
        custodian_record
            .revoke(vault(), CREATED_AT_MS)
            .expect("revoke");
        let action = custodian
            .receive_frame(request, NOW_MS)
            .expect("the request is answered");
        assert_eq!(action.kind, RappBridgeActionKind::SendFrame);
        assert_pairing_revoked_close(action, &requester);
    }

    #[test]
    fn a_batch_signature_on_a_revoked_pairing_is_not_recorded() {
        let custodian_record = granted_custodian_record();
        let (requester, custodian) =
            established_with(&granted_requester_record(), &custodian_record);
        let request = frame(
            requester
                .begin_batch_sign_documents(
                    operation_id(),
                    vec![DOCUMENT_NAME.to_owned()],
                    RappCardKeyProfile::EcdsaP256,
                    RappSignatureAlgorithm::EcdsaSha256,
                    vec![vec![DIGEST_BYTE; SHA256_DIGEST_SIZE]],
                    NOW_MS,
                    LIFETIME_MS,
                )
                .expect("requester asks"),
        );
        custodian
            .receive_frame(request, NOW_MS)
            .expect("custodian admits");
        custodian
            .prerequisites_complete(operation_id(), NOW_MS)
            .expect("the batch has the card");
        assert_eq!(
            custodian
                .approve(operation_id(), NOW_MS)
                .expect("approval")
                .kind,
            RappBridgeActionKind::ExecuteCardCommand
        );
        custodian_record
            .revoke(vault(), CREATED_AT_MS)
            .expect("revoke");
        assert!(matches!(
            custodian.record_batch_signature(
                operation_id(),
                vec![SIGNATURE_BYTE; ECDSA_P256_SIGNATURE_SIZE]
            ),
            Err(RappBindingError::WrongPhase)
        ));
        let action = custodian
            .poll_liveness(NOW_MS, challenge())
            .expect("the liveness poll is answered");
        assert_eq!(action.operation_id, Some(operation_id()));
        assert!(action.card_exchange_continues);
        assert_pairing_revoked_close(action, &requester);
    }

    #[test]
    fn a_denial_after_revoke_closes_with_pairing_revoked() {
        let custodian_record = granted_custodian_record();
        let (requester, custodian) =
            established_with(&granted_requester_record(), &custodian_record);
        awaiting_signature_approval(&requester, &custodian);
        custodian_record
            .revoke(vault(), CREATED_AT_MS)
            .expect("revoke");
        let action = custodian
            .deny(operation_id())
            .expect("the denial is answered");
        assert_eq!(action.operation_id, Some(operation_id()));
        assert!(action.terminal_reason.is_none());
        assert_pairing_revoked_close(action, &requester);
    }

    #[test]
    fn finished_prerequisites_after_revoke_close_with_pairing_revoked() {
        let custodian_record = granted_custodian_record();
        let (requester, custodian) =
            established_with(&granted_requester_record(), &custodian_record);
        let request = frame(
            requester
                .begin_read_certificate(operation_id(), false, NOW_MS, LIFETIME_MS)
                .expect("requester asks"),
        );
        assert_eq!(
            custodian
                .receive_frame(request, NOW_MS)
                .expect("custodian admits")
                .kind,
            RappBridgeActionKind::InspectPrerequisites
        );
        custodian_record
            .revoke(vault(), CREATED_AT_MS)
            .expect("revoke");
        let action = custodian
            .prerequisites_complete(operation_id(), NOW_MS)
            .expect("the prerequisites are answered");
        assert_eq!(action.kind, RappBridgeActionKind::SendFrame);
        assert!(!action.card_exchange_continues);
        assert_pairing_revoked_close(action, &requester);
    }

    #[test]
    fn a_requester_receiving_on_a_revoked_pairing_closes_with_pairing_revoked() {
        let requester_record = granted_requester_record();
        let (requester, custodian) =
            established_with(&requester_record, &granted_custodian_record());
        let status = frame(
            custodian
                .report_card_status(None, RappCardReader::Absent)
                .expect("custodian reports its card"),
        );
        requester_record
            .revoke(vault(), CREATED_AT_MS)
            .expect("revoke");
        let action = requester
            .receive_frame(status, NOW_MS)
            .expect("the frame is answered");
        assert_eq!(action.kind, RappBridgeActionKind::SendFrame);
        assert_pairing_revoked_close(action, &custodian);
    }

    #[test]
    fn a_requester_cannot_begin_an_operation_on_a_revoked_pairing() {
        let requester_record = granted_requester_record();
        let (requester, custodian) =
            established_with(&requester_record, &granted_custodian_record());
        requester_record
            .revoke(vault(), CREATED_AT_MS)
            .expect("revoke");
        let action = requester
            .begin_inspect_card(operation_id(), NOW_MS, LIFETIME_MS)
            .expect("the request is answered");
        assert_eq!(action.kind, RappBridgeActionKind::SendFrame);
        assert_eq!(action.operation_id, None);
        assert_pairing_revoked_close(action, &custodian);
    }

    #[test]
    fn router_rate_limits_preauth_burst_silently() {
        use crate::bindings::{ROUTER_PREAUTH_BURST, RappRoute, RappSessionRouter};
        use crate::{RoutingPreamble, STREAM_PROFILE, TransportProfile};

        const INVALID_PREAMBLE_LEN: usize = 4;

        let router = RappSessionRouter::new();
        let invalid_preamble = vec![0_u8; INVALID_PREAMBLE_LEN];
        for _ in 0..ROUTER_PREAUTH_BURST {
            assert_eq!(
                router
                    .route(
                        STREAM_PROFILE.to_owned(),
                        invalid_preamble.clone(),
                        Vec::new()
                    )
                    .expect("route succeeds"),
                RappRoute::Refuse
            );
        }
        // Even a valid pairing preamble is refused once the burst is exhausted.
        let pairing_preamble = RoutingPreamble::Pairing
            .encode(TransportProfile::Stream)
            .expect("encodes");
        assert_eq!(
            router
                .route(STREAM_PROFILE.to_owned(), pairing_preamble, Vec::new())
                .expect("rate-limited route refuses silently"),
            RappRoute::Refuse
        );
    }
}
