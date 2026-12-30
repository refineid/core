// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    PcscError, ReaderAccessCap, SW1_WRONG_LE, T0Transmitter, TransmitBreak, TransportOutcome,
    exchange_credential, exchange_plain, pin_sequence_permitted, run_t0_exchange,
};
use pcsc::Protocol;
use refineid_apdu::iso7816::GetResponse;
use refineid_apdu::status_word::StatusWord;
use refineid_apdu::{
    ApduClass, CommandHeader, CredentialBody, CredentialCommand, UnvalidatedCredentialBlock,
};

/// Synthetic response payload bytes for a single-exchange test.
const SINGLE_RESPONSE_PAYLOAD: &[u8] = &[0x01, 0x02];
/// ISO 7816-4 success status word bytes (`90 00`).
const SW_SUCCESS_HI: u8 = 0x90;
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
const SW_SUCCESS_LO: u8 = 0x00;
/// ISO 7816-4 `SELECT` case-1 command APDU (`00 A4 00 00`).
const SELECT_CASE1_APDU: &[u8] = &[0x00, 0xA4, 0x00, 0x00];
/// ISO 7816-4 `GET RESPONSE` case-1 command APDU (`00 C0 00 00`).
const GET_RESPONSE_CASE1_APDU: &[u8] = &[0x00, 0xC0, 0x00, 0x00];
/// Synthetic first-chunk response byte for `61xx` chaining tests.
const CHAIN_BYTE_0: u8 = 0xAA;
/// Synthetic second-chunk response bytes for `61xx` chaining tests.
const CHAIN_BYTE_1: u8 = 0xBB;
const CHAIN_BYTE_2: u8 = 0xCC;
/// Remaining bytes advertised in `61 02` chaining responses.
const CHAIN_REMAINING_BYTES: u8 = 0x02;
/// Expected number of APDUs sent in a two-step exchange (`61xx` or `6Cxx`).
const TWO_APDU_EXCHANGES: usize = 2;
/// Short case-4 `PSO` APDU (`00 2A 90 A0 02 AA BB 00`) and its T=0 case-3 form.
const SHORT_PSO_LENGTH: usize = 8;
const SHORT_CASE4_APDU: &[u8; SHORT_PSO_LENGTH] = &[0x00, 0x2A, 0x90, 0xA0, 0x02, 0xAA, 0xBB, 0x00];
const SHORT_CASE3_APDU: &[u8] = &[0x00, 0x2A, 0x90, 0xA0, 0x02, 0xAA, 0xBB];

/// Le the scripted card asks for in its `6Cxx` answer.
const CORRECTED_LE: u8 = 0x05;
/// Le the scripted `GET RESPONSE` starts with.
const INITIAL_LE: u8 = 0x10;
/// Synthetic instruction byte of the scripted credential command. ISO/IEC 7816-4 command header, synthetic fixture field.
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

fn expect_response(outcome: TransportOutcome) -> refineid_apdu::ResponseApdu {
    match outcome {
        TransportOutcome::Response(resp) => Some(resp),
        _ => None,
    }
    .expect("expected response outcome")
}

#[test]
fn single_exchange_returns_response() {
    let mut reply = SINGLE_RESPONSE_PAYLOAD.to_vec();
    reply.extend_from_slice(&[SW_SUCCESS_HI, SW_SUCCESS_LO]);
    let mut card = ScriptedCard::new(vec![Step::Reply(reply)]);
    let outcome = run_t0_exchange(&mut card, SELECT_CASE1_APDU).expect("exchange succeeds");
    let resp = expect_response(outcome);
    assert_eq!(resp.body, SINGLE_RESPONSE_PAYLOAD);
    assert_eq!(resp.sw1, SW_SUCCESS_HI);
    assert_eq!(resp.sw2, SW_SUCCESS_LO);
    assert_eq!(card.sent.len(), 1);
}

#[test]
fn response_chaining_61xx_collects_body() {
    let mut card = ScriptedCard::new(vec![
        Step::Reply(vec![
            CHAIN_BYTE_0,
            super::SW1_BYTES_AVAILABLE,
            CHAIN_REMAINING_BYTES,
        ]),
        Step::Reply(vec![
            CHAIN_BYTE_1,
            CHAIN_BYTE_2,
            SW_SUCCESS_HI,
            SW_SUCCESS_LO,
        ]),
    ]);
    let outcome =
        run_t0_exchange(&mut card, GET_RESPONSE_CASE1_APDU).expect("chaining exchange succeeds");
    let resp = expect_response(outcome);
    assert_eq!(resp.body, vec![CHAIN_BYTE_0, CHAIN_BYTE_1, CHAIN_BYTE_2]);
    assert_eq!(resp.sw1, SW_SUCCESS_HI);
    assert_eq!(resp.sw2, SW_SUCCESS_LO);
    assert_eq!(card.sent.len(), TWO_APDU_EXCHANGES);
    let get_resp = GetResponse {
        class: ApduClass::Plain,
        le: CHAIN_REMAINING_BYTES,
    }
    .into_apdu();
    assert_eq!(card.sent[1], get_resp.as_bytes());
}

#[test]
fn stalled_61xx_chain_fails() {
    let stalled_reply = vec![super::SW1_BYTES_AVAILABLE, CHAIN_REMAINING_BYTES];
    let mut card = ScriptedCard::new(vec![
        Step::Reply(stalled_reply.clone()),
        Step::Reply(stalled_reply),
    ]);
    let err = run_t0_exchange(&mut card, GET_RESPONSE_CASE1_APDU)
        .expect_err("stalled exchange must fail");
    assert!(matches!(err, PcscError::Transport(_)));
}

#[test]
fn short_case4_to_case3_conversion() {
    let [_, instruction, p1, p2, _, first, second, le] = *SHORT_CASE4_APDU;
    let command = refineid_apdu::CommandApdu::case_4(
        CommandHeader {
            class: ApduClass::Plain,
            instruction,
            p1,
            p2,
        },
        &[first, second],
        le,
    )
    .expect("valid case 4");
    let mut card = ScriptedCard::new(vec![
        Step::Reply(success_bytes()),
        Step::Reply(success_bytes()),
    ]);
    exchange_plain(&mut card, Protocol::T0, &command).expect("T=0");
    exchange_plain(&mut card, Protocol::T1, &command).expect("T=1");
    assert_eq!(card.sent, [SHORT_CASE3_APDU, SHORT_CASE4_APDU]);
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
    let resp = expect_response(outcome);
    assert!(resp.is_ok());
    let corrected = command
        .corrected_wrong_le(CORRECTED_LE)
        .expect("GET RESPONSE opts into the correction");
    assert_eq!(card.sent.len(), TWO_APDU_EXCHANGES);
    assert_eq!(card.sent[0], command.as_bytes());
    assert_eq!(card.sent[1], corrected.as_bytes());
}

#[test]
fn credential_exchange_sends_once_and_never_corrects_wrong_le() {
    let mut card = ScriptedCard::new(vec![Step::Reply(vec![SW1_WRONG_LE, CORRECTED_LE])]);
    let outcome = exchange_credential(&mut card, Protocol::T1, scripted_credential())
        .expect("exchange succeeds");
    let resp = expect_response(outcome);
    assert_eq!(resp.sw1, SW1_WRONG_LE);
    assert_eq!(resp.sw2, CORRECTED_LE);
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
    /// ISO/IEC 7816-4 READ BINARY.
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
    let resp = expect_response(outcome);
    assert!(resp.is_ok());
    assert_eq!(resp.body.len(), super::EXTENDED_RESPONSE_DATA_MAX_BYTES);
}

#[test]
fn get_response_chain_stops_at_iteration_ceiling() {
    const ONE_BYTE_BODY: u8 = 0x01;
    const NEXT_CHUNK_LE: u8 = 0x01;
    /// ISO/IEC 7816-4 READ BINARY.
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

#[test]
fn t1_collects_the_final_rsa_fragment_without_replaying_the_original_command() {
    // Organizational RSA-3072 cards return 256 signature bytes then 61 80.
    const FIRST: usize = 256;
    const REST: u8 = 128;
    let command = refineid_apdu::CommandApdu::case_1(CommandHeader {
        class: ApduClass::Plain,
        instruction: TEST_CREDENTIAL_INS,
        p1: 0,
        p2: 0,
    });
    let mut first = vec![CHAIN_BYTE_0; FIRST];
    first.extend([super::SW1_BYTES_AVAILABLE, REST]);
    let mut last = vec![CHAIN_BYTE_1; usize::from(REST)];
    last.extend([SW_SUCCESS_HI, SW_SUCCESS_LO]);
    let mut card = ScriptedCard::new(vec![Step::Reply(first), Step::Reply(last)]);
    let reply = expect_response(
        exchange_plain(&mut card, Protocol::T1, &command)
            .expect("T=1 completes a fragmented response"),
    );
    assert!(reply.is_ok());
    assert_eq!(reply.body.len(), FIRST + usize::from(REST));
    assert_eq!(card.sent.len(), TWO_APDU_EXCHANGES);
    assert_eq!(card.sent[0], command.as_bytes());
    assert_eq!(
        card.sent[1],
        GetResponse {
            class: ApduClass::Plain,
            le: REST
        }
        .into_apdu()
        .as_bytes()
    );
}

#[test]
fn credential_continuation_never_replays_even_after_a_failure() {
    for protocol in [Protocol::T0, Protocol::T1] {
        let run = |last: Step| {
            let mut card = ScriptedCard::new(vec![
                Step::Reply(vec![
                    CHAIN_BYTE_0,
                    super::SW1_BYTES_AVAILABLE,
                    CHAIN_REMAINING_BYTES,
                ]),
                last,
            ]);
            let result = exchange_credential(&mut card, protocol, scripted_credential());
            assert_eq!(card.sent.len(), TWO_APDU_EXCHANGES);
            assert_eq!(
                card.sent[1],
                GetResponse {
                    class: ApduClass::Plain,
                    le: CHAIN_REMAINING_BYTES
                }
                .into_apdu()
                .as_bytes()
            );
            result
        };
        assert!(run(Step::Reply(success_bytes())).is_err());
        assert!(run(Step::Error(PcscError::Transport("disconnected".into()))).is_err());
        assert!(matches!(
            run(Step::Reply(vec![])),
            Ok(TransportOutcome::ProtocolDesync)
        ));
        let wrong = run(Step::Reply(vec![SW1_WRONG_LE, CORRECTED_LE])).expect("terminal status");
        assert_eq!(expect_response(wrong).sw1, SW1_WRONG_LE);
        let ok = run(Step::Reply(vec![
            CHAIN_BYTE_1,
            CHAIN_BYTE_2,
            SW_SUCCESS_HI,
            SW_SUCCESS_LO,
        ]))
        .expect("continuation");
        assert_eq!(
            expect_response(ok).body,
            [CHAIN_BYTE_0, CHAIN_BYTE_1, CHAIN_BYTE_2]
        );
    }
}

#[test]
fn refusal_from_get_response_is_not_a_direct_select_refusal() {
    // ISO 7816-4 status for wrong P1/P2.
    const WRONG_PARAMETERS: u16 = 0x6B00;
    let select = refineid_apdu::iso7816::SelectEfNoFci {
        fid: refineid_apdu::FileId::CARD_ACCESS,
    }
    .into_apdu();
    let refusal = || Step::Reply(WRONG_PARAMETERS.to_be_bytes().to_vec());
    let mut direct = ScriptedCard::new(vec![refusal()]);
    let (_, status) =
        super::transport::exchange_standalone(&mut direct, Protocol::T1, &select).expect("direct");
    assert_eq!(status, Some(StatusWord::WrongParametersP1P2));
    let mut chained = ScriptedCard::new(vec![
        Step::Reply(vec![super::SW1_BYTES_AVAILABLE, CHAIN_REMAINING_BYTES]),
        refusal(),
    ]);
    let (outcome, status) =
        super::transport::exchange_standalone(&mut chained, Protocol::T1, &select)
            .expect("chained");
    assert_eq!(
        expect_response(outcome).status_word(),
        StatusWord::WrongParametersP1P2
    );
    assert_eq!(status, None);
}
