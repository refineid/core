// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_apdu::CardTransport;

use super::{
    AES_BLOCK, ApduClass, CASE_DATA, CASE1_APDU, CASE2_APDU, CASE2_LE, COMMAND_DATA, CommandApdu,
    CommandHeader, EXCHANGE_STEPS, FIRST_FILL, FRAGMENTED_EXCHANGE_COUNT, FixedResponse,
    GET_DATA_ODD_INS, K_MAC_FILL, KEY_LEN, LE_ALL_BYTES, LE_INDEX_TEST, Null, OVERFLOW_OFFSET_HIGH,
    P_ZERO, P1_INDEX_TEST, P2_INDEX_TEST, READ_BINARY_INS, READ_LE_TWO, RESPONSE_PAYLOAD,
    ResponseApdu, SECOND_FILL, SECOND_FRAGMENT_LEN, SELECT_EF_APDU, SELECT_INS, SFI_OVERFLOW_P1,
    SFI_PROBE_P1, SHORT_PAYLOAD, SINGLE_EXCHANGE_COUNT, SM_READ_BINARY_MAX_LE, SPLIT_OFFSET_HIGH,
    SPLIT_TOTAL_LE, SURPLUS_EXTRA_LEN, ScriptedInner, SmError, SmTransport, Ssc, StatusWord,
    TAG_CRYPTOGRAM_ODD, TAG_MAC, TransportOutcome, WARNING_SW, aes256_cmac_truncated,
    card_response, case3_apdu, case4_apdu, decode_short_apdu, iso7816_4_pad, iso7816_4_unpad,
    protected_le, read_binary_header, read_command, scripted_response, session,
    split_protected_read, success_bytes,
};

#[test]
fn padding_round_trips() {
    let cases: &[&[u8]] = &[
        b"",
        b"a",
        b"abcdef",
        b"0123456789abcdef",
        b"0123456789abcdef0",
    ];
    for &case in cases {
        let padded = iso7816_4_pad(case);
        assert!(padded.len().is_multiple_of(AES_BLOCK));
        let grew = padded.len() > case.len();
        assert!(grew);
        assert_eq!(iso7816_4_unpad(&padded), Some(case));
    }
    assert_eq!(iso7816_4_unpad(&[]), None);
    assert_eq!(iso7816_4_unpad(&[0_u8; AES_BLOCK]), None);
    assert_eq!(iso7816_4_unpad(&[1_u8; AES_BLOCK]), None);
    const TWO_BLOCKS: usize = AES_BLOCK * 2;
    let mut overlong = [0_u8; TWO_BLOCKS];
    overlong[0] = super::super::PAD_MARKER;
    assert_eq!(iso7816_4_unpad(&overlong), None);
}

#[test]
fn decode_short_apdu_covers_every_case() {
    assert_eq!(decode_short_apdu(CASE1_APDU), Some((&[][..], None)));
    assert_eq!(
        decode_short_apdu(CASE2_APDU),
        Some((&[][..], Some(CASE2_LE)))
    );
    assert_eq!(decode_short_apdu(&case3_apdu()), Some((CASE_DATA, None)));
    assert_eq!(
        decode_short_apdu(&case4_apdu()),
        Some((CASE_DATA, Some(P_ZERO)))
    );
}

#[test]
fn wrap_sets_the_secure_messaging_class() {
    let mut terminal = SmTransport::new(Null, session());
    let (header, _body) = terminal.wrap(SELECT_EF_APDU).expect("wrap succeeds");
    assert_eq!(header.class, ApduClass::SecureMessaging);
    assert_eq!(header.instruction, SELECT_INS);
}

#[test]
fn case_1_command_mac_omits_spurious_trailing_padding_block() {
    // Regression test for #260 (BSI TR-03110-3 section F.3): a Case 1
    // command carries neither DO'87' nor DO'97', so its MAC input is
    // `SSC || pad(header)` with no extra trailing padding block.
    let mut terminal = SmTransport::new(Null, session());
    let (header, body) = terminal.wrap(CASE1_APDU).expect("case 1 wraps");
    assert_eq!(header.class, ApduClass::SecureMessaging);

    let mut ssc = Ssc::INITIAL;
    assert_eq!(u128::from_be_bytes(*ssc.as_bytes()), 0);
    ssc.increment();
    assert_eq!(u128::from_be_bytes(*ssc.as_bytes()), 1);
    let k_mac = [K_MAC_FILL; KEY_LEN];

    let mut strict_input = Vec::new();
    strict_input.extend_from_slice(ssc.as_bytes());
    strict_input.extend_from_slice(&iso7816_4_pad(&header.to_bytes()));
    let expected_tag = aes256_cmac_truncated(&k_mac, &strict_input);
    let expected_body = refineid_ber::tlv(TAG_MAC, expected_tag.as_bytes()).expect("mac tlv");
    assert_eq!(body, expected_body);

    let double_padded = iso7816_4_pad(&strict_input);
    let double_padded_tag = aes256_cmac_truncated(&k_mac, &double_padded);
    assert!(expected_tag.as_bytes() != double_padded_tag.as_bytes());
}

#[test]
fn round_trip_through_a_card_peer() {
    // The terminal wraps a command (stepping its counter once), then
    // the card responds (stepping the shared counter a second time).
    let response_body = card_response(EXCHANGE_STEPS, RESPONSE_PAYLOAD, StatusWord::Success);
    let [sw1, sw2] = success_bytes();
    let mut terminal = SmTransport::new(
        FixedResponse {
            response: Some(ResponseApdu {
                body: response_body,
                sw1,
                sw2,
            }),
        },
        session(),
    );
    let command = CommandApdu::case_3(read_binary_header(), COMMAND_DATA).expect("command encodes");
    let outcome = terminal.transmit(&command).expect("round trip succeeds");
    let response = outcome.into_response().expect("real response");
    assert!(response.is_ok());
    assert_eq!(response.body.as_slice(), RESPONSE_PAYLOAD);
}

#[test]
fn protected_warning_body_is_still_unwrapped() {
    let warning = StatusWord::from_u16(WARNING_SW);
    let response_body = card_response(EXCHANGE_STEPS, SHORT_PAYLOAD, warning);
    let [sw1, sw2] = WARNING_SW.to_be_bytes();
    let mut terminal = SmTransport::new(
        FixedResponse {
            response: Some(ResponseApdu {
                body: response_body,
                sw1,
                sw2,
            }),
        },
        session(),
    );
    let command = CommandApdu::case_2(read_binary_header(), READ_LE_TWO);
    let outcome = terminal
        .transmit(&command)
        .expect("warning body is accepted");
    let response = outcome.into_response().expect("real response");
    assert_eq!(response.status_word(), warning);
    assert_eq!(response.body.as_slice(), SHORT_PAYLOAD);
}

#[test]
fn tampered_authentication_tag_is_rejected() {
    let mut response_body = card_response(EXCHANGE_STEPS, COMMAND_DATA, StatusWord::Success);
    // Flip the last byte, which lands in the authentication object.
    let last = response_body.len() - 1;
    response_body[last] ^= u8::MAX;
    let [sw1, sw2] = success_bytes();
    let mut terminal = SmTransport::new(
        FixedResponse {
            response: Some(ResponseApdu {
                body: response_body,
                sw1,
                sw2,
            }),
        },
        session(),
    );
    let command = CommandApdu::case_2(read_binary_header(), READ_LE_TWO);
    let error = terminal
        .transmit(&command)
        .expect_err("a tampered tag breaks the channel");
    assert!(matches!(error, SmError::MacMismatch));
    let follow_up = terminal
        .transmit(&command)
        .expect_err("a poisoned channel refuses further commands");
    assert!(matches!(follow_up, SmError::Poisoned));
    let (_inner, session) = terminal.into_parts();
    assert!(
        session.is_none(),
        "into_parts must not return session keys from a poisoned channel"
    );
}

#[test]
fn unprotected_response_is_refused() {
    // A response with a status word but no protected objects carries no
    // authentication. The channel must refuse it rather than surface an
    // unverified status word as a result.
    let [sw1, sw2] = success_bytes();
    let mut terminal = SmTransport::new(
        FixedResponse {
            response: Some(ResponseApdu {
                body: Vec::new(),
                sw1,
                sw2,
            }),
        },
        session(),
    );
    let command = CommandApdu::case_2(read_binary_header(), READ_LE_TWO);
    let error = terminal
        .transmit(&command)
        .expect_err("an unprotected response is refused");
    assert!(matches!(error, SmError::Unprotected(sw) if sw == StatusWord::Success));
    let follow_up = terminal
        .transmit(&command)
        .expect_err("unprotected response poisons the channel");
    assert!(matches!(follow_up, SmError::Poisoned));
}

#[test]
fn direct_read_splits_at_the_fragment_ceiling() {
    let command = read_command(SPLIT_OFFSET_HIGH, P_ZERO, SPLIT_TOTAL_LE);
    let (first, second) = split_protected_read::<String>(command.as_bytes())
        .expect("splittable")
        .expect("a 224-byte read must split");
    assert_eq!(
        first,
        [
            P_ZERO,
            READ_BINARY_INS,
            SPLIT_OFFSET_HIGH,
            P_ZERO,
            SM_READ_BINARY_MAX_LE
        ]
    );
    assert_eq!(
        second,
        [
            P_ZERO,
            READ_BINARY_INS,
            SPLIT_OFFSET_HIGH,
            SM_READ_BINARY_MAX_LE,
            SPLIT_TOTAL_LE - SM_READ_BINARY_MAX_LE
        ]
    );
}

#[test]
fn sfi_read_keeps_its_selector_across_fragments() {
    let command = read_command(SFI_PROBE_P1, P_ZERO, SPLIT_TOTAL_LE);
    let (first, second) = split_protected_read::<String>(command.as_bytes())
        .expect("splittable")
        .expect("an SFI read must split");
    assert_eq!(
        first,
        [
            P_ZERO,
            READ_BINARY_INS,
            SFI_PROBE_P1,
            P_ZERO,
            SM_READ_BINARY_MAX_LE
        ]
    );
    assert_eq!(
        second,
        [
            P_ZERO,
            READ_BINARY_INS,
            SFI_PROBE_P1,
            SM_READ_BINARY_MAX_LE,
            SPLIT_TOTAL_LE - SM_READ_BINARY_MAX_LE
        ]
    );
}

#[test]
fn le_zero_reads_all_as_full_fragment_plus_remainder() {
    let command = read_command(P_ZERO, P_ZERO, P_ZERO);
    let (first, second) = split_protected_read::<String>(command.as_bytes())
        .expect("splittable")
        .expect("an Le-zero read must split");
    let remainder = u8::try_from(LE_ALL_BYTES - usize::from(SM_READ_BINARY_MAX_LE))
        .expect("remainder fits one byte");
    assert_eq!(first[LE_INDEX_TEST], SM_READ_BINARY_MAX_LE);
    assert_eq!(second[LE_INDEX_TEST], remainder);
    assert_eq!(second[P1_INDEX_TEST], P_ZERO);
    assert_eq!(second[P2_INDEX_TEST], SM_READ_BINARY_MAX_LE);
}

#[test]
fn short_reads_and_other_commands_transmit_whole() {
    for le in [P_ZERO + 1, SM_READ_BINARY_MAX_LE] {
        let command = read_command(P_ZERO, P_ZERO, le);
        assert!(
            split_protected_read::<String>(command.as_bytes())
                .expect("decodable")
                .is_none(),
            "Le {le} must not split"
        );
    }
    assert!(
        split_protected_read::<String>(SELECT_EF_APDU)
            .expect("decodable")
            .is_none(),
        "a SELECT must not split"
    );
}

#[test]
fn fragment_leaving_its_offset_form_is_rejected() {
    let direct = read_command(OVERFLOW_OFFSET_HIGH, SM_READ_BINARY_MAX_LE, SPLIT_TOTAL_LE);
    let error =
        split_protected_read::<String>(direct.as_bytes()).expect_err("a direct overflow must fail");
    assert!(matches!(error, SmError::Malformed(_)));

    let sfi = read_command(SFI_OVERFLOW_P1, SM_READ_BINARY_MAX_LE, SPLIT_TOTAL_LE);
    let error =
        split_protected_read::<String>(sfi.as_bytes()).expect_err("an SFI overflow must fail");
    assert!(matches!(error, SmError::Malformed(_)));

    // ISO/IEC 7816-4 section 11.2.3: SFI form has an 8-bit offset in P2; crossing
    /// 255 must be rejected rather than carrying into P1's SFI bits. ISO/IEC 7816-4 READ BINARY.
    const SFI_1_P1: u8 = 0x81;
    const SFI_OFFSET_CROSSING_256: u8 = 0x21;
    let sfi_cross = read_command(SFI_1_P1, SFI_OFFSET_CROSSING_256, SPLIT_TOTAL_LE);
    assert!(matches!(
        split_protected_read::<String>(sfi_cross.as_bytes()),
        Err(SmError::Malformed(_))
    ));
}

#[test]
fn fragmented_read_combines_both_fragments() {
    let first_payload = vec![FIRST_FILL; SM_READ_BINARY_MAX_LE as usize];
    let second_payload = vec![SECOND_FILL; SECOND_FRAGMENT_LEN];
    let mut terminal = SmTransport::new(
        ScriptedInner {
            script: vec![
                scripted_response(&first_payload, EXCHANGE_STEPS),
                scripted_response(&second_payload, EXCHANGE_STEPS + EXCHANGE_STEPS),
            ],
            seen: Vec::new(),
        },
        session(),
    );
    let command = read_command(P_ZERO, P_ZERO, SPLIT_TOTAL_LE);
    let outcome = terminal.transmit(&command).expect("fragments combine");
    let response = outcome.into_response().expect("real response");
    assert!(response.is_ok());
    let mut combined = first_payload;
    combined.extend_from_slice(&second_payload);
    assert_eq!(response.body, combined);

    let seen = terminal.into_inner().expect("clean channel").seen;
    assert_eq!(seen.len(), FRAGMENTED_EXCHANGE_COUNT);
    assert_eq!(
        protected_le(&seen[0]).expect("first Le"),
        SM_READ_BINARY_MAX_LE
    );
    assert_eq!(
        protected_le(&seen[1]).expect("second Le"),
        SPLIT_TOTAL_LE - SM_READ_BINARY_MAX_LE
    );
    assert_eq!(seen[1][P1_INDEX_TEST], P_ZERO);
    assert_eq!(seen[1][P2_INDEX_TEST], SM_READ_BINARY_MAX_LE);
}

#[test]
fn short_first_fragment_returns_without_a_second_exchange() {
    let mut terminal = SmTransport::new(
        ScriptedInner {
            script: vec![scripted_response(SHORT_PAYLOAD, EXCHANGE_STEPS)],
            seen: Vec::new(),
        },
        session(),
    );
    let command = read_command(P_ZERO, P_ZERO, SPLIT_TOTAL_LE);
    let outcome = terminal.transmit(&command).expect("short read ends");
    let response = outcome.into_response().expect("real response");
    assert_eq!(response.body.as_slice(), SHORT_PAYLOAD);
    assert_eq!(
        terminal
            .into_inner()
            .unwrap_or_else(super::super::PoisonedTransport::into_transport_for_reset)
            .seen
            .len(),
        SINGLE_EXCHANGE_COUNT
    );
}

#[test]
fn overlong_first_fragment_returns_without_a_second_exchange() {
    let surplus_len = SM_READ_BINARY_MAX_LE as usize + SURPLUS_EXTRA_LEN;
    let surplus = vec![FIRST_FILL; surplus_len];
    let mut terminal = SmTransport::new(
        ScriptedInner {
            script: vec![scripted_response(&surplus, EXCHANGE_STEPS)],
            seen: Vec::new(),
        },
        session(),
    );
    let command = read_command(P_ZERO, P_ZERO, SPLIT_TOTAL_LE);
    let outcome = terminal
        .transmit(&command)
        .expect("a surplus ends the span");
    let response = outcome.into_response().expect("real response");
    assert_eq!(response.body, surplus);
    assert_eq!(
        terminal
            .into_inner()
            .unwrap_or_else(super::super::PoisonedTransport::into_transport_for_reset)
            .seen
            .len(),
        SINGLE_EXCHANGE_COUNT
    );
}

#[test]
fn fault_first_fragment_returns_the_fault() {
    let mut terminal = SmTransport::new(
        ScriptedInner {
            script: vec![TransportOutcome::NoCard],
            seen: Vec::new(),
        },
        session(),
    );
    let command = read_command(P_ZERO, P_ZERO, SPLIT_TOTAL_LE);
    let outcome = terminal.transmit(&command).expect("fault passes through");
    assert!(matches!(outcome, TransportOutcome::NoCard));
    assert_eq!(
        terminal
            .into_inner()
            .unwrap_or_else(super::super::PoisonedTransport::into_transport_for_reset)
            .seen
            .len(),
        SINGLE_EXCHANGE_COUNT
    );
}

#[test]
fn odd_instruction_wraps_with_cryptogram_odd_tag() {
    let mut terminal = SmTransport::new(Null, session());
    let command = CommandApdu::case_3(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: GET_DATA_ODD_INS,
            p1: P_ZERO,
            p2: P_ZERO,
        },
        COMMAND_DATA,
    )
    .expect("command encodes");
    let (header, body) = terminal.wrap(command.as_bytes()).expect("wrap succeeds");
    assert_eq!(header.class, ApduClass::SecureMessaging);
    assert_eq!(header.instruction, GET_DATA_ODD_INS);
    let tlv = refineid_ber::BerTlvIter::new(&body)
        .next()
        .expect("first TLV")
        .expect("valid TLV");
    assert_eq!(tlv.tag(), u16::from(TAG_CRYPTOGRAM_ODD));
}
