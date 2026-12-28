// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Scripted custodian session driver for loopback tests.

use std::thread::JoinHandle;

use refineid_rapp::{
    BinaryFrame, CardOperationResult, CardStatusMessage, CloseReason,
    DEFAULT_OPERATION_LIFETIME_MS, EstablishedSessionRuntime, OperationId, OperationRequest,
    OperationResultMessage, PairId, PairRecord, ProgressEvent, ProxyDispatch, ProxyOperationEngine,
    RuntimeReceive, SESSION_READY_NONCE_SIZE, SessionHandshake, TransportProfile, TypedMessage,
};
use refineid_rapp_requester::engine::{Requester, Session};
use refineid_rapp_requester::store::PairingStore;
use refineid_rapp_requester::transport::{FrameTransport, MemoryTransport};

use crate::harness::{
    CANDIDATE, CERTIFICATE, CUSTODIAN_NAME, DEADLINE, SESSION_START_MS, WORKSTATION_NAME, fail,
    name, present,
};

/// The nonce of the scripted custodian's `session.ready`.
// codeql[rust/hard-coded-cryptographic-value]: Deterministic integration-test nonce fixture.
const READY_NONCE: [u8; SESSION_READY_NONCE_SIZE] = *b"synthetic session.ready nonce 32";

/// The custodian half of one healthy session: its runtime and the
/// engine's custodian operation engine.
pub(crate) struct Custodian<T: FrameTransport> {
    pub(crate) runtime: EstablishedSessionRuntime,
    pub(crate) operations: ProxyOperationEngine,
    pub(crate) transport: T,
    /// The requester's close in place of its `session.hello`, already
    /// echoed.
    first_close: Option<CloseReason>,
}

impl<T: FrameTransport> Custodian<T> {
    pub(crate) fn send(&mut self, message: &TypedMessage) {
        let frame = self
            .runtime
            .endpoint_mut()
            .send(message)
            .expect("loopback fixture");
        self.transport
            .send_frame(frame.as_bytes())
            .expect("loopback fixture");
    }

    pub(crate) fn report_card(&mut self, status: CardStatusMessage) {
        if self.first_close.is_none() {
            let (message, rejection) = self.operations.report_card_status(status);
            self.send(&message);
            if let Some(result) = rejection {
                self.send(&TypedMessage::OperationResult(result));
            }
        }
    }

    /// The next frame from the requester, opened by the runtime.
    pub(crate) fn receive(&mut self) -> RuntimeReceive {
        let frame =
            BinaryFrame::reconstruct(self.transport.receive_frame().expect("loopback fixture"))
                .expect("loopback fixture");
        self.runtime
            .receive(&frame, SESSION_START_MS)
            .expect("loopback fixture")
    }

    /// The next message that is not liveness traffic, answering pings.
    pub(crate) fn receive_message(&mut self) -> TypedMessage {
        loop {
            match self.receive() {
                RuntimeReceive::Message(message) => return message,
                RuntimeReceive::Send(pong) => self
                    .transport
                    .send_frame(pong.as_bytes())
                    .expect("loopback fixture"),
                RuntimeReceive::LivenessConfirmed | RuntimeReceive::IgnoredStalePong => {}
                other => fail(&format!("expected a message, got {other:?}")),
            }
        }
    }

    /// The requester's close, answering pings until it arrives, and
    /// answered with its echo (section 7.1 item 7).
    pub(crate) fn receive_close(&mut self) -> CloseReason {
        if let Some(reason) = self.first_close.take() {
            return reason;
        }
        loop {
            match self.receive() {
                RuntimeReceive::PeerClosed { reason, echo } => {
                    if let Some(echo) = echo {
                        let _ = self.transport.send_frame(echo.as_bytes());
                    }
                    return reason;
                }
                RuntimeReceive::Send(pong) => self
                    .transport
                    .send_frame(pong.as_bytes())
                    .expect("loopback fixture"),
                RuntimeReceive::LivenessConfirmed | RuntimeReceive::IgnoredStalePong => {}
                other => fail(&format!("expected the requester's close, got {other:?}")),
            }
        }
    }

    /// Admits the next request into the custodian's engine.
    pub(crate) fn admit(&mut self) -> OperationRequest {
        let TypedMessage::OperationRequest(request) = self.receive_message() else {
            fail("expected an operation request");
        };
        let dispatch = self
            .operations
            .receive(TypedMessage::OperationRequest(request.clone()))
            .expect("loopback fixture");
        assert!(matches!(
            dispatch,
            ProxyDispatch::InspectPrerequisites(id) if id == request.operation_id
        ));
        request
    }

    /// Sends what the custodian's engine produced.
    pub(crate) fn send_dispatch(&mut self, dispatch: ProxyDispatch) {
        let ProxyDispatch::Send(message) = dispatch else {
            fail(&format!("expected a message to send, got {dispatch:?}"));
        };
        self.send(&message);
    }

    /// Runs an admitted read to the card's `answer`.
    pub(crate) fn answer_read(&mut self, operation_id: OperationId, answer: &CardOperationResult) {
        let dispatch = self
            .operations
            .prerequisites_complete(
                operation_id,
                SESSION_START_MS,
                DEFAULT_OPERATION_LIFETIME_MS,
            )
            .expect("loopback fixture");
        assert!(matches!(dispatch, ProxyDispatch::ExecuteSafeRead { .. }));
        let result = OperationResultMessage::completed(operation_id, answer);
        let finished = self
            .operations
            .finish_completed(operation_id, result)
            .expect("loopback fixture");
        self.send_dispatch(finished);
    }

    /// Takes an admitted consequential request to the holder's PIN prompt,
    /// which is the holder's consent (section 8.2 item 3), and reports the
    /// prompt on screen.
    pub(crate) fn show_pin_prompt(&mut self, request: &OperationRequest) {
        let dispatch = self
            .operations
            .prerequisites_complete(
                request.operation_id,
                SESSION_START_MS,
                DEFAULT_OPERATION_LIFETIME_MS,
            )
            .expect("loopback fixture");
        assert!(matches!(dispatch, ProxyDispatch::AwaitConsent(_)));
        let shown = self
            .operations
            .report_progress(request.operation_id, ProgressEvent::ConsentShown)
            .expect("loopback fixture");
        self.send(&shown);
    }
}

/// Accepts one session as the custodian: the `Noise_KK` handshake, then
/// `session.ready`, the custodian's first message (section 7.1 item 5).
pub(crate) fn custodian_session<T: FrameTransport>(
    record: &PairRecord,
    transport: T,
) -> Custodian<T> {
    custodian_session_named(record, transport, CUSTODIAN_NAME)
}

/// As [`custodian_session`], the custodian naming itself `display_name`
/// in its `session.ready`.
pub(crate) fn custodian_session_named<T: FrameTransport>(
    record: &PairRecord,
    mut transport: T,
    display_name: &str,
) -> Custodian<T> {
    let mut handshake =
        SessionHandshake::begin_proxy(record, TransportProfile::Stream).expect("loopback fixture");
    let m1 = BinaryFrame::reconstruct(transport.receive_frame().expect("loopback fixture"))
        .expect("loopback fixture");
    handshake.read_message(&m1).expect("loopback fixture");
    let m2 = handshake.write_message().expect("loopback fixture");
    transport
        .send_frame(m2.as_bytes())
        .expect("loopback fixture");
    let mut authentication = handshake.into_authentication().expect("loopback fixture");
    let ready = authentication
        .send_ready(READY_NONCE, &name(display_name))
        .expect("loopback fixture");
    transport
        .send_frame(ready.as_bytes())
        .expect("loopback fixture");
    let mut custodian = Custodian {
        runtime: EstablishedSessionRuntime::new(
            authentication.into_established().expect("loopback fixture"),
            SESSION_START_MS,
        ),
        operations: ProxyOperationEngine::new(record.profiles().to_vec()),
        transport,
        first_close: None,
    };
    // The requester's first message: its `session.hello`, or the close of
    // a pairing it forgot (section 7.1 item 6), which is echoed.
    match custodian.receive() {
        RuntimeReceive::Message(TypedMessage::SessionHello(hello)) => {
            assert_eq!(hello.display_name.as_str(), WORKSTATION_NAME);
        }
        RuntimeReceive::PeerClosed { reason, echo } => {
            if let Some(echo) = echo {
                let _ = custodian.transport.send_frame(echo.as_bytes());
            }
            custodian.first_close = Some(reason);
        }
        other => fail(&format!("expected the requester's hello, got {other:?}")),
    }
    custodian
}

/// As [`custodian_session`], reporting the card at once (section 8.4).
pub(crate) fn custodian_with_card<T: FrameTransport>(
    record: &PairRecord,
    transport: T,
) -> Custodian<T> {
    let mut custodian = custodian_session(record, transport);
    custodian.report_card(present(CERTIFICATE));
    custodian
}

/// Opens a session with the custodian thread running `script` on its
/// half, and waits for the custodian's first card report.
pub(crate) fn connected<Store: PairingStore, F>(
    requester: &mut Requester<Store>,
    pair_id: PairId,
    record: PairRecord,
    script: F,
) -> (Session<MemoryTransport>, JoinHandle<()>)
where
    F: FnOnce(Custodian<MemoryTransport>) + Send + 'static,
{
    let (requester_transport, proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let custodian = std::thread::spawn(move || {
        script(custodian_with_card(&record, proxy_transport));
    });
    let mut session = requester
        .connect(pair_id, requester_transport)
        .expect("loopback fixture");
    assert_eq!(
        requester.await_card_present(&mut session, DEADLINE),
        Ok(true)
    );
    (session, custodian)
}
