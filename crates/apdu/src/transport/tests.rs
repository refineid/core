// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{CardTransport, ResponseApdu, TransportErrorKind, TransportOutcome};
use crate::command::{
    ApduClass, CommandApdu, CommandHeader, CredentialBody, CredentialCommand,
    UnvalidatedCredentialBlock,
};
use crate::status_word::StatusWord;

/// Synthetic instruction byte for transport tests. ISO/IEC 7816-4 command header, synthetic fixture field.
const TEST_INS: u8 = 0xEE;
/// Synthetic parameter byte for transport tests. ISO/IEC 7816-4 command header, synthetic fixture field.
const TEST_P1: u8 = 0x01;
/// Synthetic parameter byte for transport tests. ISO/IEC 7816-4 command header, synthetic fixture field.
const TEST_P2: u8 = 0x02;
/// Le used by scripted case-2 exchanges.
const TEST_LE: u8 = 0x08;
/// Wire length of a status-word pair. ISO/IEC 7816-4 response trailer (SW1 and SW2).
const SW_LEN: usize = 2;

fn success_bytes() -> [u8; SW_LEN] {
    StatusWord::Success.as_u16().to_be_bytes()
}

fn success_response() -> ResponseApdu {
    let [sw1, sw2] = success_bytes();
    ResponseApdu {
        body: vec![],
        sw1,
        sw2,
    }
}

/// In-memory transport that replays a canned request-response trace
/// and records credential wire lengths without retaining the bytes.
struct MockTransport {
    script: Vec<(Vec<u8>, ResponseApdu)>,
    cursor: usize,
    credential_wire_lens: Vec<usize>,
}

impl MockTransport {
    fn new(script: Vec<(Vec<u8>, ResponseApdu)>) -> Self {
        Self {
            script,
            cursor: 0,
            credential_wire_lens: vec![],
        }
    }
}

impl CardTransport for MockTransport {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let (expected, response) = self
            .script
            .get(self.cursor)
            .ok_or_else(|| format!("script exhausted at step {}", self.cursor))?;
        if expected != command.as_bytes() {
            return Err(format!("unexpected command at step {}", self.cursor));
        }
        self.cursor += 1;
        Ok(TransportOutcome::Response(response.clone()))
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        let wire_len = command.expose_wire(|wire| wire.len());
        self.credential_wire_lens.push(wire_len);
        Ok(TransportOutcome::Response(success_response()))
    }
}

fn header() -> CommandHeader {
    CommandHeader {
        class: ApduClass::Plain,
        instruction: TEST_INS,
        p1: TEST_P1,
        p2: TEST_P2,
    }
}

#[test]
fn response_status_helpers_project_the_typed_word() {
    let ok = success_response();
    assert!(ok.is_ok());
    assert_eq!(ok.status_word(), StatusWord::Success);

    let [sw1, sw2] = StatusWord::SecurityNotSatisfied.as_u16().to_be_bytes();
    let denied = ResponseApdu {
        body: vec![],
        sw1,
        sw2,
    };
    assert!(!denied.is_ok());
    assert_eq!(denied.status_word(), StatusWord::SecurityNotSatisfied);
}

#[test]
fn response_debug_redacts_the_body() {
    // A conspicuous body byte that would show if Debug printed the body.
    const BODY_MARKER: u8 = 0x7F;
    const BODY_LEN: usize = 3;
    let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
    let response = ResponseApdu {
        body: vec![BODY_MARKER; BODY_LEN],
        sw1,
        sw2,
    };
    let rendered = format!("{response:?}");
    assert!(rendered.contains("body_len"));
    // Neither the marker byte nor any body content appears.
    assert!(!rendered.contains(&format!("{BODY_MARKER}")));
}

#[test]
fn outcome_projects_fault_kinds_and_responses() {
    assert_eq!(
        TransportOutcome::CardReset.kind(),
        Some(TransportErrorKind::CardReset)
    );
    assert_eq!(TransportOutcome::Response(success_response()).kind(), None);

    let outcome = TransportOutcome::Response(success_response());
    assert!(outcome.into_response().is_ok());
    assert_eq!(
        TransportOutcome::NoCard.into_response(),
        Err(TransportOutcome::NoCard)
    );
}

#[test]
fn typed_transmit_drives_a_script() {
    let command = CommandApdu::case_2(header(), TEST_LE);
    let mut transport = MockTransport::new(vec![(command.as_bytes().to_vec(), success_response())]);
    let outcome = transport
        .transmit(&command)
        .expect("scripted exchange succeeds");
    let response = outcome.into_response().expect("scripted response is real");
    assert!(response.is_ok());
}

#[test]
fn credential_transmit_consumes_the_command() {
    let octets = [TEST_P1, TEST_P2];
    let body_len = octets.len();
    let mut block = UnvalidatedCredentialBlock::zeroed();
    block.buffer()[..octets.len()].copy_from_slice(&octets);
    block.set_filled(octets.len());
    let body = CredentialBody::from_block(block).expect("fixture length is valid");
    let command = CredentialCommand::assemble(header(), body);
    let wire_len = command.len();

    let mut transport = MockTransport::new(vec![]);
    let outcome = transport
        .transmit_credential(command)
        .expect("mock credential exchange succeeds");
    assert!(outcome.into_response().expect("real response").is_ok());
    assert_eq!(transport.credential_wire_lens, vec![wire_len]);
    assert!(wire_len > body_len);
}
