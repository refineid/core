// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    PcscError, ReaderAccessCap, SW1_WRONG_LE, T0Transmitter, TransmitBreak, TransportOutcome,
    exchange_credential, exchange_plain, pin_sequence_permitted, run_t0_exchange,
    t0_case3_from_short_case4,
};
use pcsc::Protocol;
use refineid_apdu::iso7816::GetResponse;
use refineid_apdu::status_word::StatusWord;
use refineid_apdu::{
    ApduClass, CommandHeader, CredentialBody, CredentialCommand, UnvalidatedCredentialBlock,
};

/// Le the scripted card asks for in its `6Cxx` answer.
const CORRECTED_LE: u8 = 0x05;
/// Le the scripted `GET RESPONSE` starts with.
const INITIAL_LE: u8 = 0x10;
/// Synthetic instruction byte of the scripted credential command.
const TEST_CREDENTIAL_INS: u8 = 0xEE;
/// Synthetic credential octet; never a real credential value.
const TEST_CREDENTIAL_OCTET: u8 = 0x2A;
/// Octets the scripted credential command carries.
const TEST_CREDENTIAL_LEN: usize = 4;

#[allow(dead_code)]
enum Step {
    Reply(Vec<u8>),
    Outcome(TransportOutcome),
    Error(PcscError),
}

struct ScriptedCard {
    steps: Vec<Step>,
    sent: Vec<Vec<u8>>,
}

impl ScriptedCard {
    fn new(mut steps: Vec<Step>) -> Self {
        steps.reverse();
        Self {
            steps,
            sent: Vec::new(),
        }
    }
}

impl T0Transmitter for ScriptedCard {
    fn transmit<'buf>(
        &mut self,
        apdu: &[u8],
        buf: &'buf mut [u8],
    ) -> Result<&'buf [u8], TransmitBreak> {
        self.sent.push(apdu.to_vec());
        match self.steps.pop().expect("scripted card: no step queued") {
            Step::Reply(bytes) => {
                buf[..bytes.len()].copy_from_slice(&bytes);
                Ok(&buf[..bytes.len()])
            }
            Step::Outcome(outcome) => Err(TransmitBreak::Outcome(outcome)),
            Step::Error(err) => Err(TransmitBreak::Error(err)),
        }
    }
}

#[test]
fn single_exchange_returns_response() {
    let mut card = ScriptedCard::new(vec![Step::Reply(vec![0x01, 0x02, 0x90, 0x00])]);
    let outcome = run_t0_exchange(&mut card, &[0x00, 0xA4, 0x00, 0x00]).expect("exchange succeeds");
    match outcome {
        TransportOutcome::Response(resp) => {
            assert_eq!(resp.body, vec![0x01, 0x02]);
            assert_eq!(resp.sw1, 0x90);
            assert_eq!(resp.sw2, 0x00);
        }
        other => panic!("expected response, got {other:?}"),
    }
    assert_eq!(card.sent.len(), 1);
}

#[test]
fn response_chaining_61xx_collects_body() {
    let mut card = ScriptedCard::new(vec![
        Step::Reply(vec![0xAA, 0x61, 0x02]),
        Step::Reply(vec![0xBB, 0xCC, 0x90, 0x00]),
    ]);
    let outcome =
        run_t0_exchange(&mut card, &[0x00, 0xC0, 0x00, 0x00]).expect("chaining exchange succeeds");
    match outcome {
        TransportOutcome::Response(resp) => {
            assert_eq!(resp.body, vec![0xAA, 0xBB, 0xCC]);
            assert_eq!(resp.sw1, 0x90);
            assert_eq!(resp.sw2, 0x00);
        }
        other => panic!("expected response, got {other:?}"),
    }
    assert_eq!(card.sent.len(), 2);
    let get_resp = GetResponse {
        class: ApduClass::Plain,
        le: 0x02,
    }
    .into_apdu();
    assert_eq!(card.sent[1], get_resp.as_bytes());
}

#[test]
fn stalled_61xx_chain_fails() {
    let mut card = ScriptedCard::new(vec![
        Step::Reply(vec![0x61, 0x02]),
        Step::Reply(vec![0x61, 0x02]),
    ]);
    let err = run_t0_exchange(&mut card, &[0x00, 0xC0, 0x00, 0x00])
        .expect_err("stalled exchange must fail");
    assert!(matches!(err, PcscError::Transport(_)));
}

#[test]
fn short_case4_to_case3_conversion() {
    let case4 = vec![0x00, 0x2A, 0x90, 0xA0, 0x02, 0xAA, 0xBB, 0x00];
    let case3 = t0_case3_from_short_case4(&case4).expect("valid short case 4 APDU");
    assert_eq!(case3, vec![0x00, 0x2A, 0x90, 0xA0, 0x02, 0xAA, 0xBB]);
}

fn success_bytes() -> Vec<u8> {
    StatusWord::Success.as_u16().to_be_bytes().to_vec()
}

fn scripted_credential() -> CredentialCommand {
    let header = CommandHeader {
        class: ApduClass::Plain,
        instruction: TEST_CREDENTIAL_INS,
        p1: 0,
        p2: 0,
    };
    let mut block = UnvalidatedCredentialBlock::zeroed();
    block.buffer()[..TEST_CREDENTIAL_LEN].fill(TEST_CREDENTIAL_OCTET);
    block.set_filled(TEST_CREDENTIAL_LEN);
    let body = CredentialBody::from_block(block).expect("scripted credential body");
    CredentialCommand::assemble(header, body)
}

#[test]
fn plain_exchange_corrects_wrong_le_once_for_an_opted_in_read() {
    let command = GetResponse {
        class: ApduClass::Plain,
        le: INITIAL_LE,
    }
    .into_apdu();
    let mut card = ScriptedCard::new(vec![
        Step::Reply(vec![SW1_WRONG_LE, CORRECTED_LE]),
        Step::Reply(success_bytes()),
    ]);
    let outcome = exchange_plain(&mut card, Protocol::T1, &command).expect("exchange succeeds");
    match outcome {
        TransportOutcome::Response(resp) => assert!(resp.is_ok()),
        other => panic!("expected response, got {other:?}"),
    }
    let corrected = command
        .corrected_wrong_le(CORRECTED_LE)
        .expect("GET RESPONSE opts into the correction");
    assert_eq!(card.sent.len(), 2);
    assert_eq!(card.sent[0], command.as_bytes());
    assert_eq!(card.sent[1], corrected.as_bytes());
}

#[test]
fn credential_exchange_sends_once_and_never_corrects_wrong_le() {
    let mut card = ScriptedCard::new(vec![Step::Reply(vec![SW1_WRONG_LE, CORRECTED_LE])]);
    let outcome = exchange_credential(&mut card, Protocol::T1, scripted_credential())
        .expect("exchange succeeds");
    match outcome {
        TransportOutcome::Response(resp) => {
            assert_eq!(resp.sw1, SW1_WRONG_LE);
            assert_eq!(resp.sw2, CORRECTED_LE);
        }
        other => panic!("expected response, got {other:?}"),
    }
    assert_eq!(card.sent.len(), 1);
}

#[test]
fn credential_exchange_on_t0_sends_the_case3_wire_unchanged() {
    // A credential command is case 3 already, so the T=0
    // adaptation leaves it alone.
    let mut card = ScriptedCard::new(vec![Step::Reply(success_bytes())]);
    let expected_wire = scripted_credential().expose_wire(<[u8]>::to_vec);
    exchange_credential(&mut card, Protocol::T0, scripted_credential()).expect("exchange succeeds");
    assert_eq!(card.sent, vec![expected_wire]);
}

#[test]
fn pin_sequence_is_permitted_only_on_a_pin_session() {
    assert!(pin_sequence_permitted(ReaderAccessCap::PinSequence).is_ok());
    assert!(matches!(
        pin_sequence_permitted(ReaderAccessCap::Read),
        Err(PcscError::NotAPinSession)
    ));
}

#[test]
fn protocols_mask_and_fallback_mapping() {
    use super::{other_protocols_mask, protocols_mask};
    use pcsc::{Protocol, Protocols};

    assert_eq!(protocols_mask(Protocol::T0), Protocols::T0);
    assert_eq!(protocols_mask(Protocol::T1), Protocols::T1);
    assert_eq!(protocols_mask(Protocol::RAW), Protocols::T0);

    assert_eq!(other_protocols_mask(Protocol::T0), Protocols::T1);
    assert_eq!(other_protocols_mask(Protocol::T1), Protocols::T0);
    assert_eq!(other_protocols_mask(Protocol::RAW), Protocols::T1);
}

#[test]
fn extended_response_buffer_holds_full_64kib_plus_status_word() {
    const FULL_DATA_FILL: u8 = 0xA5;
    const READ_BINARY_INS: u8 = 0xB0;

    let mut full = vec![FULL_DATA_FILL; super::EXTENDED_RESPONSE_DATA_MAX_BYTES];
    full.extend_from_slice(&success_bytes());
    let mut card = ScriptedCard::new(vec![Step::Reply(full)]);
    let command = refineid_apdu::CommandApdu::case_1(CommandHeader {
        class: ApduClass::Plain,
        instruction: READ_BINARY_INS,
        p1: 0,
        p2: 0,
    });
    let outcome =
        exchange_plain(&mut card, Protocol::T1, &command).expect("64 KiB + SW fits buffer");
    match outcome {
        TransportOutcome::Response(resp) => {
            assert!(resp.is_ok());
            assert_eq!(resp.body.len(), super::EXTENDED_RESPONSE_DATA_MAX_BYTES);
        }
        other => panic!("expected response, got {other:?}"),
    }
}

#[test]
fn get_response_chain_stops_at_iteration_ceiling() {
    const ONE_BYTE_BODY: u8 = 0x01;
    const NEXT_CHUNK_LE: u8 = 0x01;
    const READ_BINARY_INS: u8 = 0xB0;

    let steps = (0..=super::MAX_GET_RESPONSE_CHUNKS + 1)
        .map(|_| {
            Step::Reply(vec![
                ONE_BYTE_BODY,
                super::SW1_BYTES_AVAILABLE,
                NEXT_CHUNK_LE,
            ])
        })
        .collect();
    let mut card = ScriptedCard::new(steps);
    let command = refineid_apdu::CommandApdu::case_1(CommandHeader {
        class: ApduClass::Plain,
        instruction: READ_BINARY_INS,
        p1: 0,
        p2: 0,
    });
    let err = exchange_plain(&mut card, Protocol::T0, &command)
        .expect_err("endless 61xx chain hits iteration ceiling");
    assert!(matches!(err, PcscError::Transport(_)));
}
