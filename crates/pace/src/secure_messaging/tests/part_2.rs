// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_apdu::CardTransport;

use super::{
    ApduClass, CommandApdu, CommandHeader, DATA_INS, EXCHANGE_STEPS, FixedResponse, Null, P_ZERO,
    READ_LE_TWO, RESPONSE_PAYLOAD, ResponseApdu, SmError, SmTransport, StatusWord, TAG_CRYPTOGRAM,
    TAG_PROTECTED_STATUS, card_odd_response, read_binary_header, session, success_bytes,
};

#[test]
fn odd_cryptogram_tag_response_is_unwrapped() {
    let response_body = card_odd_response(EXCHANGE_STEPS, RESPONSE_PAYLOAD, StatusWord::Success);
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
    let outcome = terminal.transmit(&command).expect("round trip succeeds");
    let response = outcome.into_response().expect("real response");
    assert!(response.is_ok());
    assert_eq!(response.body.as_slice(), RESPONSE_PAYLOAD);
}

#[test]
fn chained_command_wraps_with_chained_secure_messaging_class_and_mac() {
    const CHAIN_DATA_LEN: usize = 223;
    const SHORT_APDU_MAX_BODY: usize = 255;
    const FILL_OCTET: u8 = 0x5A;

    let payload = vec![FILL_OCTET; CHAIN_DATA_LEN];
    let chained = CommandApdu::case_3(
        CommandHeader {
            class: ApduClass::ChainedFirst,
            instruction: DATA_INS,
            p1: P_ZERO,
            p2: P_ZERO,
        },
        &payload,
    )
    .expect("chained command encodes");
    let plain = CommandApdu::case_3(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: DATA_INS,
            p1: P_ZERO,
            p2: P_ZERO,
        },
        &payload,
    )
    .expect("plain command encodes");

    let mut chained_sm = SmTransport::new(Null, session());
    let (chained_header, chained_body) = chained_sm
        .wrap(chained.as_bytes())
        .expect("223-byte chained command fits short-form SM");
    assert_eq!(chained_header.class, ApduClass::ChainedSecureMessaging);
    assert!(chained_body.len() <= SHORT_APDU_MAX_BODY);

    let mut plain_sm = SmTransport::new(Null, session());
    let (plain_header, plain_body) = plain_sm
        .wrap(plain.as_bytes())
        .expect("223-byte plain command fits short-form SM");
    assert_eq!(plain_header.class, ApduClass::SecureMessaging);

    // Identical payload and SSC, differing only in the command-chaining
    // class bit, must produce different MAC tags because the wrapped CLA
    // enters CMAC.
    assert!(chained_body != plain_body);
    assert_eq!(
        chained_body[..chained_body.len() - super::super::MAC_LEN],
        plain_body[..plain_body.len() - super::super::MAC_LEN]
    );
    assert!(
        chained_body[chained_body.len() - super::super::MAC_LEN..]
            != plain_body[plain_body.len() - super::super::MAC_LEN..]
    );
}

#[test]
fn command_too_long_after_ssc_increment_poisons_channel() {
    const OVERSIZED_FILL: u8 = 0x42;
    const OVERSIZED_PLAIN_LEN: usize = 240;

    // Fits a plain short-form Case 3 command, but once padded,
    // encrypted, and wrapped with cryptogram and MAC objects it exceeds
    // the short-form maximum.
    let oversized = vec![OVERSIZED_FILL; OVERSIZED_PLAIN_LEN];
    let command = CommandApdu::case_3(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: DATA_INS,
            p1: P_ZERO,
            p2: P_ZERO,
        },
        &oversized,
    )
    .expect("plain 240-byte Case 3 encodes");
    let mut terminal = SmTransport::new(Null, session());
    assert!(matches!(
        terminal.transmit(&command),
        Err(SmError::CommandTooLong)
    ));
    let follow_up = CommandApdu::case_2(read_binary_header(), READ_LE_TWO);
    assert!(matches!(
        terminal.transmit(&follow_up),
        Err(SmError::Poisoned)
    ));
    assert!(terminal.into_parts().1.is_none());
}

#[test]
fn unwrap_rejects_duplicate_status_duplicate_cryptogram_and_unknown_tag() {
    const UNKNOWN_TAG: u8 = 0x9A;
    const UNKNOWN_VALUE: u8 = 0x01;
    const ONE_BLOCK_WITH_INDICATOR: usize = super::super::AES_BLOCK + 1;

    let valid_body = card_odd_response(EXCHANGE_STEPS, RESPONSE_PAYLOAD, StatusWord::Success);
    let [sw1, sw2] = success_bytes();

    // Duplicate status object prepended to valid response.
    let dup_status_tlv = refineid_ber::tlv(TAG_PROTECTED_STATUS, &[sw1, sw2]).expect("encodes");
    let mut dup_status = Vec::new();
    dup_status.extend_from_slice(&dup_status_tlv);
    dup_status.extend_from_slice(&valid_body);
    let mut terminal = SmTransport::new(
        FixedResponse {
            response: Some(ResponseApdu {
                body: dup_status,
                sw1,
                sw2,
            }),
        },
        session(),
    );
    let cmd = CommandApdu::case_2(read_binary_header(), READ_LE_TWO);
    assert!(matches!(
        terminal.transmit(&cmd),
        Err(SmError::Malformed(_))
    ));

    // Unknown TLV appended to valid response.
    let mut with_unknown = valid_body.clone();
    with_unknown
        .extend_from_slice(&refineid_ber::tlv(UNKNOWN_TAG, &[UNKNOWN_VALUE]).expect("encodes"));
    let mut terminal = SmTransport::new(
        FixedResponse {
            response: Some(ResponseApdu {
                body: with_unknown,
                sw1,
                sw2,
            }),
        },
        session(),
    );
    assert!(matches!(
        terminal.transmit(&cmd),
        Err(SmError::Malformed(_))
    ));

    // Duplicate cryptogram carrying both even and odd cryptogram tags.
    let mut dup_crypto = refineid_ber::tlv(
        TAG_CRYPTOGRAM,
        &[super::super::PADDING_INDICATOR; ONE_BLOCK_WITH_INDICATOR],
    )
    .expect("encodes");
    dup_crypto.extend_from_slice(&valid_body);
    let mut terminal = SmTransport::new(
        FixedResponse {
            response: Some(ResponseApdu {
                body: dup_crypto,
                sw1,
                sw2,
            }),
        },
        session(),
    );
    assert!(matches!(
        terminal.transmit(&cmd),
        Err(SmError::Malformed(_))
    ));
}

#[test]
fn into_inner_surfaces_poisoned_channel_state() {
    let clean = SmTransport::new(FixedResponse { response: None }, session());
    assert!(!clean.is_poisoned());
    assert!(clean.into_inner().is_ok());

    let mut poisoned = SmTransport::new(FixedResponse { response: None }, session());
    poisoned.poison();
    assert!(poisoned.is_poisoned());
    let poisoned_res = poisoned.into_inner();
    assert!(poisoned_res.is_err());
    if let Err(err) = poisoned_res {
        let _raw = err.into_transport_for_reset();
    }
}
