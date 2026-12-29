// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_rapp::{
    AuthenticatedViolation, BinaryFrame, CardOperation, CloseReason, EndpointError,
    LIVENESS_CHALLENGE_SIZE, MessageType, OPERATION_ID_SIZE, OperationId, OperationRequest,
    PairingState, ProfileName, ReadyOutcome, ReceiveOutcome, SessionCloseMessage, SessionError,
    SessionHelloMessage, SessionParameters, SessionReadyMessage, SessionState, TransportProfile,
    TypedMessage,
};

use crate::{
    CUSTODIAN_NAME, REQUESTER_NAME, SESSION_START_MS, authenticating_sessions, greet,
    healthy_proxy, name, paired_records, raw_established_channels,
};

/// The custodian's name after its holder renamed the phone.
const RENAMED_CUSTODIAN: &str = "Kitchen iPhone";
const READY_NONCE_SIZE: usize = 32;
const READ_OP_ID_FILL: u8 = 0x70;
const READ_OP_START_MS: u64 = 400;
const READ_OP_LIFETIME_MS: u64 = 5_000;
const READ_OP_RECEIVED_AT_MS: u64 = 401;
const WRONG_PHASE_NONCE_A_FILL: u8 = 0x71;
const WRONG_PHASE_NONCE_B_FILL: u8 = 0x82;
const VIOLATION_AT_MS: u64 = 10_000;
const POST_VIOLATION_FIRST_MS: u64 = 10_001;
const POST_VIOLATION_SECOND_MS: u64 = 10_002;
const PING_CHALLENGE_FILL: u8 = 0x72;
const SINGLE_BIT_FLIP_MASK: u8 = 0x01;
const TAMPERED_RECEIVE_AT_MS: u64 = 20_000;
/// Monotonic instant the custodian's first message arrives.
const READY_AT_MS: u64 = 300;

fn ready_nonce() -> [u8; READY_NONCE_SIZE] {
    let mut nonce = [0_u8; READY_NONCE_SIZE];
    getrandom::fill(&mut nonce).expect("random ready nonce");
    nonce
}

#[test]
fn pairing_and_fresh_session_interoperate_end_to_end() {
    let (requester_record, proxy_record) = paired_records();
    let (mut requester, mut proxy) = authenticating_sessions(&requester_record, &proxy_record);

    assert!(matches!(
        requester.send_ready(ready_nonce(), &name(REQUESTER_NAME)),
        Err(SessionError::RoleViolation)
    ));
    assert!(matches!(
        proxy.send_hello(&name(CUSTODIAN_NAME)),
        Err(SessionError::RoleViolation)
    ));
    let proxy_ready = proxy
        .send_ready(ready_nonce(), &name(RENAMED_CUSTODIAN))
        .expect("custodian session.ready seals");
    let custodian_name = match requester
        .receive_ready(&proxy_ready, READY_AT_MS)
        .expect("requester reads the custodian's first message")
    {
        ReadyOutcome::Verified { custodian_name } => Some(custodian_name),
        _ => None,
    }
    .expect("session.ready was verified");
    assert_eq!(custodian_name, name(RENAMED_CUSTODIAN));
    let hello = requester
        .send_hello(&name(REQUESTER_NAME))
        .expect("requester session.hello seals");
    assert!(matches!(
        requester.send_hello(&name(REQUESTER_NAME)),
        Err(SessionError::DuplicateHello)
    ));

    let mut requester = requester
        .into_established()
        .expect("requester becomes healthy once it verified ready and sent its hello");
    let mut proxy = proxy
        .into_established()
        .expect("custodian becomes healthy once it sent ready");
    let received_hello = match proxy
        .receive(&hello, READY_AT_MS)
        .expect("custodian reads the hello")
    {
        ReceiveOutcome::Message(TypedMessage::SessionHello(received)) => Some(received),
        _ => None,
    }
    .expect("the hello was admitted");
    assert_eq!(received_hello.display_name, name(REQUESTER_NAME));
    assert!(requester.state().operation_admission_permitted());
    assert!(proxy.state().operation_admission_permitted());

    let request = OperationRequest::reconstruct(
        OperationId::from_array([READ_OP_ID_FILL; OPERATION_ID_SIZE]),
        ProfileName::CardStatus,
        READ_OP_START_MS,
        READ_OP_LIFETIME_MS,
        CardOperation::ReadIdentity,
    )
    .expect("the typed read request is valid");
    let frame = requester
        .send(&TypedMessage::OperationRequest(request.clone()))
        .expect("established requester seals typed traffic");
    let received_request = match proxy
        .receive(&frame, READ_OP_RECEIVED_AT_MS)
        .expect("proxy authenticates typed traffic")
    {
        ReceiveOutcome::Message(TypedMessage::OperationRequest(received)) => Some(received),
        _ => None,
    }
    .expect("expected established-session operation request");
    let expected = OperationRequest::reconstruct(
        request.operation_id,
        request.profile,
        READ_OP_RECEIVED_AT_MS,
        request.expires_after_ms,
        request.operation.clone(),
    )
    .expect("the receiver-local request is valid");
    assert_eq!(received_request, expected);

    let wrong_phase = TypedMessage::SessionReady(SessionReadyMessage {
        parameters: SessionParameters {
            transport_profile: TransportProfile::Stream.name().to_owned(),
            candidate_id: TransportProfile::Stream.candidate_id().to_owned(),
            grants_hash: requester_record.grants_hash(),
        },
        nonce: [WRONG_PHASE_NONCE_A_FILL; READY_NONCE_SIZE],
        display_name: name(CUSTODIAN_NAME),
    });
    assert!(matches!(
        requester.send(&wrong_phase),
        Err(EndpointError::UnexpectedPhase(_))
    ));
}

#[test]
fn encrypted_scs_request_reaches_the_custodian_and_gets_a_terminal_refusal() {
    use refineid_rapp::{
        CardKeyProfile, CertificateFingerprint, CertificateKind, DisplayText, ProxyDispatch,
        ProxyOperationEngine, ResultError, ResultStatus, ScsForm, ScsRequest, SignatureAlgorithm,
        UnvalidatedScsRequest,
    };
    use sha2::{Digest, Sha256};

    let (requester_record, proxy_record) = paired_records();
    let (mut requester, mut proxy) = authenticating_sessions(&requester_record, &proxy_record);
    let ready = proxy
        .send_ready(ready_nonce(), &name(CUSTODIAN_NAME))
        .expect("ready");
    requester
        .receive_ready(&ready, READY_AT_MS)
        .expect("verify ready");
    let hello = requester.send_hello(&name(REQUESTER_NAME)).expect("hello");
    let mut requester = requester.into_established().expect("requester");
    let mut proxy = proxy.into_established().expect("custodian");
    assert!(matches!(
        proxy.receive(&hello, READY_AT_MS),
        Ok(ReceiveOutcome::Message(TypedMessage::SessionHello(_)))
    ));

    let origin = "https://example.test";
    let nonce = b" synthetic nonce".repeat(SCS_NONCE_BLOCKS);
    let fingerprint = CertificateFingerprint::of_certificate(b"synthetic leaf");
    let scs = ScsRequest::reconstruct(UnvalidatedScsRequest {
        origin: DisplayText::reconstruct(origin.into()).expect("origin"),
        authentication_fingerprint: fingerprint,
        certificate_fingerprint: fingerprint,
        kind: CertificateKind::Authentication,
        key_profile: CardKeyProfile::EcdsaP256,
        algorithm: SignatureAlgorithm::EcdsaSha256,
        digest: Sha256::new()
            .chain_update(origin)
            .chain_update(b";")
            .chain_update(&nonce)
            .finalize()
            .to_vec(),
        form: ScsForm::Challenge { nonce },
    })
    .expect("SCS challenge");
    let operation_id = OperationId::from_array(*b"sample-challenge");
    let request = OperationRequest::reconstruct(
        operation_id,
        ProfileName::Authentication,
        READ_OP_START_MS,
        READ_OP_LIFETIME_MS,
        CardOperation::ScsSign(scs),
    )
    .expect("request");
    let mut server = ProxyOperationEngine::new(proxy_record.profiles().to_vec());
    // Simulate an SCS-capable peer without a local card or credentials.
    let frame = requester
        .send(&TypedMessage::OperationRequest(request))
        .expect("seal request");
    let received = match proxy
        .receive(&frame, READ_OP_RECEIVED_AT_MS)
        .expect("open request")
    {
        ReceiveOutcome::Message(message @ TypedMessage::OperationRequest(_)) => Some(message),
        _ => None,
    }
    .expect("authenticated typed request");
    let refusal = match server.receive(received).expect("dispatch") {
        ProxyDispatch::Send(message) => Some(message),
        _ => None,
    }
    .expect("answer without reading a card");
    let frame = proxy.send(&refusal).expect("seal refusal");
    let response = match requester
        .receive(&frame, READ_OP_RECEIVED_AT_MS)
        .expect("open refusal")
    {
        ReceiveOutcome::Message(TypedMessage::OperationResult(result)) => Some(result),
        _ => None,
    }
    .expect("authenticated refusal");
    assert_eq!(response.operation_id, operation_id);
    assert_eq!(response.status, ResultStatus::Rejected);
    assert_eq!(response.error, Some(ResultError::UnsupportedParameter));
    assert!(requester.state().operation_admission_permitted());
    assert!(proxy.state().operation_admission_permitted());
}

/// Four synthetic ASCII blocks reach the minimum SCS nonce length (§9.5).
const SCS_NONCE_BLOCKS: usize = 4;

#[test]
fn an_authenticated_wrong_phase_message_closes_the_session_and_keeps_the_pairing() {
    let (pair_id, mut sender, receiver, grants_hash) = raw_established_channels();
    let mut receiver = healthy_proxy(pair_id, receiver);
    let wrong_phase = TypedMessage::SessionReady(SessionReadyMessage {
        parameters: SessionParameters {
            transport_profile: refineid_rapp::STREAM_PROFILE.into(),
            candidate_id: refineid_rapp::STREAM_CANDIDATE_ID.into(),
            grants_hash,
        },
        nonce: [WRONG_PHASE_NONCE_B_FILL; READY_NONCE_SIZE],
        display_name: name(CUSTODIAN_NAME),
    });
    let frame = sender
        .seal(
            wrong_phase.message_type(),
            wrong_phase.to_wire_body().expect("session.ready encodes"),
        )
        .expect("the paired peer authenticates the wrong-phase message");

    let notice = match receiver.receive(&frame, VIOLATION_AT_MS).expect("receive") {
        ReceiveOutcome::ViolationClosed {
            violation: AuthenticatedViolation::UnexpectedPhase(MessageType::SessionReady),
            outcome,
            notice,
        } => {
            assert!(
                !outcome
                    .actions
                    .contains(&refineid_rapp::Action::DestroyPairKeys)
            );
            Some(notice.expect("the violation close is sealed"))
        }
        _ => None,
    }
    .expect("wrong-phase traffic closed the session");
    let envelope = sender.open(&notice).expect("the sender opens the close");
    assert_eq!(
        TypedMessage::from_envelope(envelope, VIOLATION_AT_MS).expect("the close decodes"),
        TypedMessage::SessionClose(SessionCloseMessage {
            reason: CloseReason::ProtocolViolation
        })
    );
    assert_eq!(receiver.state().pairing, PairingState::PairedConnected);
    assert_eq!(receiver.state().session, SessionState::Closing);
    assert!(
        receiver.awaits_close_echo(),
        "the violation close awaits its echo"
    );
    assert!(matches!(
        receiver.receive(&frame, POST_VIOLATION_FIRST_MS),
        Ok(ReceiveOutcome::SessionClosed(_))
    ));
    assert!(matches!(
        receiver.receive(&frame, POST_VIOLATION_SECOND_MS),
        Err(EndpointError::SessionClosed)
    ));
}

/// A requester whose first message is not `session.hello` or a
/// `pairing_revoked` close.
fn first_message_without_hello(message: &TypedMessage) -> ReceiveOutcome {
    let (pair_id, mut requester, proxy, _) = raw_established_channels();
    let mut proxy = healthy_proxy(pair_id, proxy);
    let frame = requester
        .seal(
            message.message_type(),
            message.to_wire_body().expect("the message encodes"),
        )
        .expect("the message seals");
    proxy.receive(&frame, SESSION_START_MS).expect("receive")
}

#[test]
fn the_custodian_admits_no_request_before_session_hello() {
    let request = OperationRequest::reconstruct(
        OperationId::from_array([READ_OP_ID_FILL; OPERATION_ID_SIZE]),
        ProfileName::CardStatus,
        READ_OP_START_MS,
        READ_OP_LIFETIME_MS,
        CardOperation::ReadIdentity,
    )
    .expect("the typed read request is valid");
    for first in [
        TypedMessage::OperationRequest(request),
        TypedMessage::SessionClose(SessionCloseMessage {
            reason: CloseReason::ServiceWithdrawn,
        }),
        TypedMessage::LivenessPing(refineid_rapp::LivenessMessage {
            challenge: refineid_rapp::PingChallenge::reconstruct(
                [PING_CHALLENGE_FILL; LIVENESS_CHALLENGE_SIZE],
            ),
        }),
    ] {
        let expected = first.message_type();
        let (message_type, notice) = match first_message_without_hello(&first) {
            ReceiveOutcome::ViolationClosed {
                violation: AuthenticatedViolation::UnexpectedPhase(message_type),
                notice,
                ..
            } => Some((message_type, notice)),
            _ => None,
        }
        .expect("pre-hello message must close with unexpected phase");
        assert_eq!(message_type, expected);
        assert!(notice.is_some(), "the protocol_violation close is sealed");
    }
    assert!(matches!(
        first_message_without_hello(&TypedMessage::SessionClose(SessionCloseMessage {
            reason: CloseReason::PairingRevoked,
        })),
        ReceiveOutcome::PeerClosed {
            reason: CloseReason::PairingRevoked,
            echo: Some(_),
        }
    ));
}

#[test]
fn a_second_session_hello_closes_the_session() {
    let (pair_id, mut requester, proxy, _) = raw_established_channels();
    let mut proxy = healthy_proxy(pair_id, proxy);
    greet(&mut requester, &mut proxy);
    let hello = TypedMessage::SessionHello(SessionHelloMessage {
        display_name: name(REQUESTER_NAME),
    });
    let frame = requester
        .seal(
            hello.message_type(),
            hello.to_wire_body().expect("session.hello encodes"),
        )
        .expect("session.hello seals");
    assert!(matches!(
        proxy.receive(&frame, SESSION_START_MS).expect("receive"),
        ReceiveOutcome::ViolationClosed {
            violation: AuthenticatedViolation::UnexpectedPhase(MessageType::SessionHello),
            ..
        }
    ));
}

#[test]
fn unauthenticated_ciphertext_failure_closes_only_session() {
    let (pair_id, mut sender, receiver, _) = raw_established_channels();
    let mut receiver = healthy_proxy(pair_id, receiver);
    let message = TypedMessage::CardStatus(refineid_rapp::CardStatusMessage {
        travel: false,
        card: refineid_rapp::CardPresence::Absent,
        reader: refineid_rapp::CardReader::Absent,
    });
    let valid = sender
        .seal(
            message.message_type(),
            message.to_wire_body().expect("card status encodes"),
        )
        .expect("card status encrypts");
    let mut tampered = valid.as_bytes().to_vec();
    let last = tampered.last_mut().expect("Noise frame is nonempty");
    *last ^= SINGLE_BIT_FLIP_MASK;
    let tampered = BinaryFrame::reconstruct(tampered).expect("frame remains bounded");

    assert!(matches!(
        receiver
            .receive(&tampered, TAMPERED_RECEIVE_AT_MS)
            .expect("integrity failure has a fail-closed outcome"),
        ReceiveOutcome::SessionClosed(_)
    ));
    assert_eq!(receiver.state().pairing, PairingState::PairedConnected);
}
