// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    APDU_HEADER_LEN, ApduClass, CREDENTIAL_APDU_MAX, CREDENTIAL_BODY_MAX, CREDENTIAL_WIRE_MAX,
    CommandApdu, CommandDataError, CommandHeader, CredentialBody, CredentialBodyError,
    CredentialCommand, LC_LEN, LE_LEN, SHORT_APDU_DATA_MAX, UnvalidatedCredentialBlock,
};

/// Assemble a credential block from octets that fit the capacity, for
/// the border tests.
fn credential_block(octets: &[u8]) -> UnvalidatedCredentialBlock {
    let mut block = UnvalidatedCredentialBlock::zeroed();
    block.buffer()[..octets.len()].copy_from_slice(octets);
    block.set_filled(octets.len());
    block
}

/// Synthetic instruction byte for shape tests. The value has no
/// protocol meaning; command semantics are out of scope here. ISO/IEC 7816-4 command header, synthetic fixture field.
const TEST_INS: u8 = 0xEE;
/// Synthetic P1 byte for shape tests. ISO/IEC 7816-4 command header, synthetic fixture field.
const TEST_P1: u8 = 0x01;
/// Synthetic P2 byte for shape tests. ISO/IEC 7816-4 command header, synthetic fixture field.
const TEST_P2: u8 = 0x02;
/// Synthetic Le byte for case-2 and case-4 shape tests.
const TEST_LE: u8 = 0x10;
/// Corrected Le reported by a card via a wrong-Le status.
const CORRECTED_LE: u8 = 0x2C;
/// Data length above the short-form capacity.
const OVER_SHORT_CAPACITY: usize = SHORT_APDU_DATA_MAX + 1;
/// Data length above the credential-body capacity.
const OVER_CREDENTIAL_CAPACITY: usize = CREDENTIAL_BODY_MAX + 1;
/// Filler byte for the command-chaining shape tests.
const CHAIN_FILL: u8 = 0x5A;
/// Tail chunk length for the two-command chaining test, so the total
/// data field spans one full short-form chunk plus this tail.
const CHAIN_TAIL_LEN: usize = 130;
/// Commands a two-chunk chain produces.
const TWO_CHUNKS: usize = 2;
/// A data length that fits the short form in one command.
const SHORT_FIELD_LEN: usize = 8;

fn header() -> CommandHeader {
    CommandHeader {
        class: ApduClass::Plain,
        instruction: TEST_INS,
        p1: TEST_P1,
        p2: TEST_P2,
    }
}

fn expected_prefix() -> Vec<u8> {
    vec![ApduClass::Plain.as_byte(), TEST_INS, TEST_P1, TEST_P2]
}

#[test]
fn command_chain_splits_a_large_field_across_the_chaining_class() {
    let data = vec![CHAIN_FILL; SHORT_APDU_DATA_MAX + CHAIN_TAIL_LEN];
    let chain =
        CommandApdu::command_chain(header(), &data, TEST_LE).expect("non-empty data chains");
    assert_eq!(chain.len(), TWO_CHUNKS);

    // First command: chaining class, a full short-form chunk, no Le.
    let first = chain[0].as_bytes();
    assert_eq!(first[0], ApduClass::ChainedFirst.as_byte());
    assert_eq!(first[1], TEST_INS);
    assert_eq!(usize::from(first[APDU_HEADER_LEN]), SHORT_APDU_DATA_MAX);
    assert_eq!(first.len(), APDU_HEADER_LEN + LC_LEN + SHORT_APDU_DATA_MAX);

    // Last command: the header's own (plain) class, the tail, then Le.
    let last = chain[1].as_bytes();
    assert_eq!(last[0], ApduClass::Plain.as_byte());
    assert_eq!(usize::from(last[APDU_HEADER_LEN]), CHAIN_TAIL_LEN);
    assert_eq!(last.last().copied(), Some(TEST_LE));
}

#[test]
fn command_chain_of_a_short_field_is_a_single_case_4() {
    let data = vec![CHAIN_FILL; SHORT_FIELD_LEN];
    let chain = CommandApdu::command_chain(header(), &data, TEST_LE).expect("chains");
    assert_eq!(chain.len(), 1);
    assert_eq!(chain[0].as_bytes()[0], ApduClass::Plain.as_byte());
    assert_eq!(chain[0].as_bytes().last().copied(), Some(TEST_LE));
}

#[test]
fn command_chain_rejects_empty_data() {
    let result = CommandApdu::command_chain(header(), &[], TEST_LE);
    assert_eq!(result, Err(CommandDataError::Empty));
}

#[test]
fn apdu_class_with_secure_messaging_preserves_chaining_bit() {
    assert_eq!(
        ApduClass::Plain.with_secure_messaging(),
        ApduClass::SecureMessaging
    );
    assert_eq!(
        ApduClass::SecureMessaging.with_secure_messaging(),
        ApduClass::SecureMessaging
    );
    assert_eq!(
        ApduClass::ChainedFirst.with_secure_messaging(),
        ApduClass::ChainedSecureMessaging
    );
    assert_eq!(
        ApduClass::ChainedSecureMessaging.with_secure_messaging(),
        ApduClass::ChainedSecureMessaging
    );
    assert_eq!(
        ApduClass::ChainedSecureMessaging.as_byte(),
        ApduClass::ChainedFirst.as_byte() | ApduClass::SecureMessaging.as_byte()
    );
}

#[test]
fn command_chain_with_max_chunk_respects_custom_ceiling() {
    const CUSTOM_CHUNK: usize = 223;
    const CUSTOM_TAIL: usize = 162;
    let data = vec![CHAIN_FILL; CUSTOM_CHUNK + CUSTOM_TAIL];
    let chain = CommandApdu::command_chain_with_max_chunk(header(), &data, TEST_LE, CUSTOM_CHUNK)
        .expect("custom ceiling chains");
    assert_eq!(chain.len(), TWO_CHUNKS);
    assert_eq!(chain[0].as_bytes()[0], ApduClass::ChainedFirst.as_byte());
    assert_eq!(
        usize::from(chain[0].as_bytes()[APDU_HEADER_LEN]),
        CUSTOM_CHUNK
    );
    assert_eq!(chain[1].as_bytes()[0], ApduClass::Plain.as_byte());
    assert_eq!(
        usize::from(chain[1].as_bytes()[APDU_HEADER_LEN]),
        CUSTOM_TAIL
    );
    assert_eq!(
        CommandApdu::command_chain_with_max_chunk(header(), &data, TEST_LE, 0),
        Err(CommandDataError::Empty)
    );
    assert_eq!(
        CommandApdu::command_chain_with_max_chunk(header(), &data, TEST_LE, OVER_SHORT_CAPACITY,),
        Err(CommandDataError::TooLong {
            got: OVER_SHORT_CAPACITY,
        })
    );
}

#[test]
fn apdu_class_bytes_are_distinct() {
    assert_eq!(ApduClass::Plain.as_byte(), 0);
    assert!(ApduClass::Plain.as_byte() != ApduClass::SecureMessaging.as_byte());
    assert!(ApduClass::SecureMessaging.as_byte() != ApduClass::ChainedFirst.as_byte());
}

#[test]
fn case_1_is_header_only() {
    let apdu = CommandApdu::case_1(header());
    assert_eq!(apdu.as_bytes(), expected_prefix().as_slice());
    assert_eq!(apdu.as_bytes().len(), APDU_HEADER_LEN);
}

#[test]
fn case_2_appends_le() {
    let apdu = CommandApdu::case_2(header(), TEST_LE);
    let mut expected = expected_prefix();
    expected.push(TEST_LE);
    assert_eq!(apdu.as_bytes(), expected.as_slice());
}

#[test]
fn case_3_appends_lc_and_data() -> Result<(), CommandDataError> {
    let data = [TEST_P1, TEST_P2, TEST_LE];
    let apdu = CommandApdu::case_3(header(), &data)?;
    let mut expected = expected_prefix();
    expected.push(u8::try_from(data.len()).expect("fixture data fits an Lc byte"));
    expected.extend_from_slice(&data);
    assert_eq!(apdu.as_bytes(), expected.as_slice());
    Ok(())
}

#[test]
fn case_4_appends_lc_data_and_le() -> Result<(), CommandDataError> {
    let data = [TEST_P1, TEST_P2];
    let apdu = CommandApdu::case_4(header(), &data, TEST_LE)?;
    let mut expected = expected_prefix();
    expected.push(u8::try_from(data.len()).expect("fixture data fits an Lc byte"));
    expected.extend_from_slice(&data);
    expected.push(TEST_LE);
    assert_eq!(apdu.as_bytes(), expected.as_slice());
    Ok(())
}

#[test]
fn data_field_boundaries_are_enforced() {
    assert!(matches!(
        CommandApdu::case_3(header(), &[]),
        Err(CommandDataError::Empty)
    ));
    let max = vec![TEST_P1; SHORT_APDU_DATA_MAX];
    assert!(CommandApdu::case_3(header(), &max).is_ok());
    let over = vec![TEST_P1; OVER_SHORT_CAPACITY];
    assert!(matches!(
        CommandApdu::case_3(header(), &over),
        Err(CommandDataError::TooLong {
            got: OVER_SHORT_CAPACITY
        })
    ));
    assert!(matches!(
        CommandApdu::case_4(header(), &[], TEST_LE),
        Err(CommandDataError::Empty)
    ));
}

#[test]
fn wrong_le_correction_requires_builder_opt_in() {
    let plain = CommandApdu::case_2(header(), TEST_LE);
    assert!(plain.corrected_wrong_le(CORRECTED_LE).is_none());

    let retryable = CommandApdu::case_2(header(), TEST_LE).allow_wrong_le_retry();
    let corrected = retryable
        .corrected_wrong_le(CORRECTED_LE)
        .expect("builder opted the case-2 command into one correction");
    let mut expected = expected_prefix();
    expected.push(CORRECTED_LE);
    assert_eq!(corrected.as_bytes(), expected.as_slice());
    assert!(
        corrected.corrected_wrong_le(TEST_LE).is_none(),
        "a corrected command cannot be corrected again"
    );
}

#[test]
fn wrong_le_opt_in_is_unreachable_for_non_case_2_shapes() {
    let data = [TEST_P1];
    let case_3 = CommandApdu::case_3(header(), &data)
        .expect("fixture data fits an Lc byte")
        .allow_wrong_le_retry();
    assert!(case_3.corrected_wrong_le(CORRECTED_LE).is_none());
}

#[test]
fn credential_body_takes_custody_of_a_block() {
    let octets = [TEST_P1, TEST_P2, TEST_LE];
    let body =
        CredentialBody::from_block(credential_block(&octets)).expect("fixture length is valid");
    assert_eq!(body.len(), octets.len());
    assert!(!body.is_empty());
}

#[test]
fn credential_body_boundaries_are_enforced() {
    assert!(matches!(
        CredentialBody::from_block(UnvalidatedCredentialBlock::zeroed()),
        Err(CredentialBodyError::Empty)
    ));

    let full = [TEST_P1; CREDENTIAL_BODY_MAX];
    assert!(CredentialBody::from_block(credential_block(&full)).is_ok());

    // A block that declares more octets than fit is refused, not read
    // out of bounds and not truncated.
    let mut over = UnvalidatedCredentialBlock::zeroed();
    over.set_filled(OVER_CREDENTIAL_CAPACITY);
    assert!(matches!(
        CredentialBody::from_block(over),
        Err(CredentialBodyError::TooLong)
    ));
}

#[test]
fn credential_command_assembles_a_case_3_wire_shape() {
    let octets = [TEST_P1, TEST_P2];
    let data_len = octets.len();
    let body =
        CredentialBody::from_block(credential_block(&octets)).expect("fixture length is valid");
    let command = CredentialCommand::assemble(header(), body);
    assert_eq!(command.len(), APDU_HEADER_LEN + LC_LEN + data_len);
    assert!(!command.is_empty());
    assert!(command.len() <= CREDENTIAL_APDU_MAX);

    command.expose_wire(|wire| {
        let mut expected = expected_prefix();
        expected.push(u8::try_from(data_len).expect("fixture data fits an Lc byte"));
        expected.extend_from_slice(&octets);
        assert_eq!(wire, expected.as_slice());
    });
}

#[test]
fn credential_types_debug_is_always_redacted() {
    assert_eq!(
        format!("{:?}", UnvalidatedCredentialBlock::zeroed()),
        "UnvalidatedCredentialBlock([redacted])"
    );

    let body = CredentialBody::from_block(credential_block(&[TEST_P1, TEST_P2]))
        .expect("fixture length is valid");
    assert_eq!(format!("{body:?}"), "CredentialBody([redacted])");

    let command = CredentialCommand::assemble(header(), body);
    assert_eq!(format!("{command:?}"), "CredentialCommand([redacted])");
}

#[test]
fn credential_capacity_covers_a_block_pair_and_nothing_more() {
    assert_eq!(
        CREDENTIAL_APDU_MAX,
        APDU_HEADER_LEN + LC_LEN + CREDENTIAL_BODY_MAX
    );
    assert_eq!(
        usize::from(super::CREDENTIAL_WIRE_PREFIX),
        APDU_HEADER_LEN + LC_LEN
    );
    assert_eq!(LE_LEN, LC_LEN);
}

#[test]
fn protected_parts_assemble_the_case_4_wire() {
    let body = [TEST_P1, TEST_P2, TEST_INS];
    let sm_header = CommandHeader {
        class: ApduClass::SecureMessaging,
        ..header()
    };
    let command = CredentialCommand::from_protected_parts(sm_header, &body, TEST_LE)
        .expect("within capacity");
    assert_eq!(
        command.len(),
        APDU_HEADER_LEN + LC_LEN + body.len() + LE_LEN
    );
    assert!(!command.is_empty());

    command.expose_wire(|wire| {
        let mut expected = sm_header.to_bytes().to_vec();
        expected.push(u8::try_from(body.len()).expect("fixture body fits an Lc byte"));
        expected.extend_from_slice(&body);
        expected.push(TEST_LE);
        assert_eq!(wire, expected.as_slice());
    });
}

#[test]
fn protected_parts_boundaries_are_enforced() {
    let sm_header = CommandHeader {
        class: ApduClass::SecureMessaging,
        ..header()
    };
    assert_eq!(
        CredentialCommand::from_protected_parts(header(), &[TEST_P1], TEST_LE).err(),
        Some(CredentialBodyError::UnprotectedHeader)
    );
    assert!(matches!(
        CredentialCommand::from_protected_parts(sm_header, &[], TEST_LE),
        Err(CredentialBodyError::Empty)
    ));

    // A body that overflows the fixed wire capacity is refused, not
    // truncated.
    let over = vec![TEST_P1; CREDENTIAL_WIRE_MAX];
    assert!(matches!(
        CredentialCommand::from_protected_parts(sm_header, &over, TEST_LE),
        Err(CredentialBodyError::WireTooLong)
    ));
}

#[test]
fn command_chain_preserves_secure_messaging_class() {
    /// Expected number of APDUs when payload is one octet over short-form max.
    const EXPECTED_CHAIN_LEN: usize = 2;
    /// ISO/IEC 7816-4 section 5.1.1: secure messaging + command chaining CLA byte.
    const EXPECTED_CHAINED_SM_CLA: u8 = 0x1C;
    /// ISO/IEC 7816-4 section 5.1.1: secure messaging (final block) CLA byte.
    const EXPECTED_FINAL_SM_CLA: u8 = 0x0C;
    let sm_header = CommandHeader {
        class: ApduClass::SecureMessaging,
        ..header()
    };
    let data = vec![b'A'; SHORT_APDU_DATA_MAX + 1];
    let commands = CommandApdu::command_chain(sm_header, &data, TEST_LE).expect("chain builds");
    assert_eq!(commands.len(), EXPECTED_CHAIN_LEN);
    assert_eq!(
        commands[0].as_bytes().first().copied(),
        Some(EXPECTED_CHAINED_SM_CLA)
    );
    assert_eq!(
        commands[1].as_bytes().first().copied(),
        Some(EXPECTED_FINAL_SM_CLA)
    );
}

#[test]
fn credential_body_error_format_does_not_leak_candidate_length() {
    let empty = CredentialBodyError::Empty;
    assert_eq!(format!("{empty}"), "credential data cannot be empty");
    assert_eq!(format!("{empty:?}"), "Empty");

    let too_long = CredentialBodyError::TooLong;
    assert_eq!(
        format!("{too_long}"),
        format!("credential data exceeds the capacity of {CREDENTIAL_BODY_MAX} bytes")
    );
    assert_eq!(format!("{too_long:?}"), "TooLong");

    let wire_too_long = CredentialBodyError::WireTooLong;
    assert_eq!(
        format!("{wire_too_long}"),
        format!("credential wire command exceeds the capacity of {CREDENTIAL_WIRE_MAX} bytes")
    );
    assert_eq!(format!("{wire_too_long:?}"), "WireTooLong");
}

#[test]
fn t0_uses_builder_evidence_and_never_removes_case_two_le() {
    let payload = b"data";
    let case3 = CommandApdu::case_3(header(), payload).expect("data");
    let case4 = CommandApdu::case_4(header(), payload, TEST_LE).expect("data");
    assert_eq!(case4.as_t0_bytes(), case3.as_bytes());
    assert_eq!(case4.as_t0_bytes().as_ptr(), case4.as_bytes().as_ptr());
    for command in [
        CommandApdu::case_1(header()),
        CommandApdu::case_2(header(), TEST_LE),
        case3,
    ] {
        assert_eq!(command.as_t0_bytes(), command.as_bytes());
    }
    let protected = CommandHeader {
        class: header().class.with_secure_messaging(),
        ..header()
    };
    let command =
        CredentialCommand::from_protected_parts(protected, payload, TEST_LE).expect("protected");
    let expected = CommandApdu::case_3(protected, payload).expect("public fixture");
    command.expose_t0_wire(|wire| assert_eq!(wire, expected.as_bytes()));
}
