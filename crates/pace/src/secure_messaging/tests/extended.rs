// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_apdu::iso7816::{DirectOffset15, ExtendedReadBinary, ReadBinaryOffset};

use super::{
    EXCHANGE_STEPS, K_MAC_FILL, KEY_LEN, P_ZERO, READ_BINARY_INS, RESPONSE_PAYLOAD, ResponseApdu,
    SINGLE_EXCHANGE_COUNT, ScriptedInner, SmError, SmTransport, Ssc, StatusWord, TransportOutcome,
    aes256_cmac_truncated, card_response, iso7816_4_pad, scripted_response, session, success_bytes,
};

const REQUEST: u16 = 4096;
const OFFSET: u16 = 4100;

fn request() -> ExtendedReadBinary {
    let offset = DirectOffset15::try_new(OFFSET).expect("direct offset");
    ExtendedReadBinary::new(ReadBinaryOffset::Direct(offset), REQUEST).expect("bounded request")
}

#[test]
fn authenticates_two_octet_length_in_one_case_4e_exchange() {
    // ISO 7816-4 case 4E with DO97 and DO8E, BSI TR-03110-3 F.3.
    const PROTECTED_CLASS: u8 = 0x0C;
    /// ISO/IEC 7816-4 section 5.1, extended APDU length encoding.
    const EXTENDED_LC: u8 = 0;
    const OBJECT_LENGTH: u16 = 14;
    const LE_OBJECT: u8 = 0x97;
    const LE_OCTETS: u8 = 2;
    const MAC_TAG: u8 = 0x8E;
    const MAC_OCTETS: u8 = 8;
    const ALL: u16 = 0;
    let payload = vec![b'X'; usize::from(REQUEST)];
    let card = ScriptedInner {
        script: vec![scripted_response(&payload, EXCHANGE_STEPS)],
        seen: Vec::new(),
    };
    let mut channel = SmTransport::new(card, session());
    let reply = channel
        .read_binary_extended(request())
        .expect("authenticated exchange")
        .into_response()
        .expect("full response");
    assert!(reply.is_ok() && reply.body == payload);
    let card = channel.into_inner().expect("healthy channel");
    assert_eq!(card.seen.len(), SINGLE_EXCHANGE_COUNT);
    let [p1, p2] = OFFSET.to_be_bytes();
    let header = [PROTECTED_CLASS, READ_BINARY_INS, p1, p2];
    let mut le = vec![LE_OBJECT, LE_OCTETS];
    le.extend_from_slice(&REQUEST.to_be_bytes());
    let mut ssc = Ssc::INITIAL;
    ssc.increment();
    let mut input = ssc.as_bytes().to_vec();
    input.extend_from_slice(&iso7816_4_pad(&header));
    input.extend_from_slice(&iso7816_4_pad(&le));
    let mac = aes256_cmac_truncated(&[K_MAC_FILL; KEY_LEN], &input);
    let mut expected = header.to_vec();
    expected.push(EXTENDED_LC);
    expected.extend_from_slice(&OBJECT_LENGTH.to_be_bytes());
    expected.extend_from_slice(&le);
    expected.extend_from_slice(&[MAC_TAG, MAC_OCTETS]);
    expected.extend_from_slice(mac.as_bytes());
    expected.extend_from_slice(&ALL.to_be_bytes());
    assert!(card.seen[0] == expected);
}

#[test]
fn transport_framing_and_mac_failures_break_the_channel_without_replay() {
    // ISO 7816-4 wrong-Le status class.
    const WRONG_LE: u8 = 0x6C;
    let mut damaged = card_response(EXCHANGE_STEPS, RESPONSE_PAYLOAD, StatusWord::Success);
    *damaged.last_mut().expect("authentication tag") ^= 1;
    let [sw1, sw2] = success_bytes();
    for fault in [
        TransportOutcome::Response(ResponseApdu {
            body: damaged,
            sw1,
            sw2,
        }),
        TransportOutcome::Response(ResponseApdu {
            body: Vec::new(),
            sw1: WRONG_LE,
            sw2: P_ZERO,
        }),
        TransportOutcome::TimeoutUnknownState,
    ] {
        let mut channel = SmTransport::new(
            ScriptedInner {
                script: vec![fault],
                seen: Vec::new(),
            },
            session(),
        );
        assert!(!matches!(
            channel.read_binary_extended(request()),
            Ok(TransportOutcome::Response(_))
        ));
        assert!(channel.is_poisoned());
        assert!(matches!(
            channel.read_binary_extended(request()),
            Err(SmError::Poisoned)
        ));
        let (card, retained) = channel.into_parts();
        assert!(retained.is_none());
        assert_eq!(card.seen.len(), SINGLE_EXCHANGE_COUNT);
    }
}
