// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    BerEncodeError, BerEncoder, BerError, BerTlv, BerTlvAny, BerTlvIter, Integer, OctetString,
    Sequence, tlv, tlv2,
};

/// A one-byte tag whose number bits are all set: a multi-byte-tag leader
/// the decoder would reframe, swallowing the length octet.
const MULTI_BYTE_LEADER_TAG: u8 = 0x9F;
/// A two-byte tag whose high octet is not a multi-byte-tag leader.
const NON_LEADER_TWO_BYTE_TAG: u16 = 0x0206;
/// A two-byte tag whose low octet leaves bits 7 through 1 all zero
/// (forbidden by ITU-T X.690 section 8.1.2.4.2 c).
const ZERO_CONTINUATION_TWO_BYTE_TAG: u16 = 0x7F00;
/// A two-byte tag whose low octet sets the continuation bit, implying a
/// third octet this crate does not frame.
const THREE_OCTET_LEADER_TAG: u16 = 0x7F81;

/// Context-class tag used across the encode round-trip tests.
const TAG_CONTEXT_0: u8 = 0x80;
/// Second context-class tag for heterogeneous-children tests.
const TAG_CONTEXT_1: u8 = 0x81;
/// Constructed dynamic-authentication template tag (ISO/IEC 7816-4 table 63).
const TAG_DYNAMIC_AUTH: u8 = 0x7C;
/// Two-byte public-key template tag used by PACE (BSI TR-03110-3).
const TAG_PUBLIC_KEY_TEMPLATE: u16 = 0x7F49;
/// Expected universal INTEGER tag (ITU-T X.680 table 1).
const EXPECTED_INTEGER_TAG: u8 = 0x02;
/// Expected universal OCTET STRING tag (ITU-T X.680 table 1).
const EXPECTED_OCTET_STRING_TAG: u8 = 0x04;
/// Expected universal constructed SEQUENCE tag (ITU-T X.680 table 1).
const EXPECTED_SEQUENCE_TAG: u8 = 0x30;
/// Expected one-byte long-form length marker (ITU-T X.690 section 8.1.3.5).
const EXPECTED_LONG_FORM_1B: u8 = 0x81;
/// Expected two-byte long-form length marker (ITU-T X.690 section 8.1.3.5).
const EXPECTED_LONG_FORM_2B: u8 = 0x82;
/// Synthetic ASCII filler byte for generated values.
const FILLER: u8 = b'A';
/// Value length that triggers the one-byte long form.
const ONE_BYTE_LONG_FORM_LEN: usize = 200;
/// Value length that triggers the two-byte long form.
const TWO_BYTE_LONG_FORM_LEN: usize = 0x1234;
/// Value length that triggers the three-byte long form: one above
/// the two-byte ceiling.
const THREE_BYTE_LONG_FORM_LEN: usize = 0x0001_0000;
/// Value length that triggers the four-byte long form: one above the
/// three-byte ceiling.
const FOUR_BYTE_LONG_FORM_LEN: usize = 0x0100_0000;
/// An unsupported length-of-length marker.
const UNSUPPORTED_LENGTH_MARKER: u8 = 0x85;
/// Length octet declaring more value bytes than follow.
const OVERLONG_DECLARED_LEN: u8 = 0x05;
/// Tag and length octets of a short-form record.
const TLV_SHORT_OVERHEAD: usize = 2;
/// Bytes kept when truncating after one octet of a three-byte
/// long-form length.
const TRUNCATED_AFTER_ONE_LENGTH_OCTET: usize = 3;
/// Bytes kept when truncating after three octets of a four-byte
/// long-form length.
const TRUNCATED_AFTER_THREE_LENGTH_OCTETS: usize = 5;
/// Short value length for round-trip tests.
const SHORT_VALUE_LEN: usize = 3;
/// Value length inside the two-byte-tag template test.
const TEMPLATE_VALUE_LEN: usize = 6;
/// Nonce length inside the constructed-children test.
const NONCE_LEN: usize = 16;
/// Two-byte value length for promotion tests.
const PAIR_VALUE_LEN: usize = 2;

#[test]
fn rejects_a_one_byte_tag_that_is_a_multi_byte_leader() {
    // The number bits are all set, so the byte is a multi-byte-tag
    // leader rather than a complete one-byte tag.
    assert_eq!(
        tlv(MULTI_BYTE_LEADER_TAG, &[FILLER]),
        Err(BerEncodeError::MalformedTag {
            tag: u16::from(MULTI_BYTE_LEADER_TAG),
        })
    );
}

#[test]
fn rejects_a_malformed_two_byte_tag() {
    // High octet is not a multi-byte-tag leader.
    assert_eq!(
        tlv2(NON_LEADER_TWO_BYTE_TAG, &[FILLER]),
        Err(BerEncodeError::MalformedTag {
            tag: NON_LEADER_TWO_BYTE_TAG,
        })
    );
    // Low octet declares a further continuation octet.
    assert_eq!(
        tlv2(THREE_OCTET_LEADER_TAG, &[FILLER]),
        Err(BerEncodeError::MalformedTag {
            tag: THREE_OCTET_LEADER_TAG,
        })
    );
    // Low octet leaves bits 7 through 1 all zero (X.690 section 8.1.2.4.2 c).
    assert_eq!(
        tlv2(ZERO_CONTINUATION_TWO_BYTE_TAG, &[FILLER]),
        Err(BerEncodeError::MalformedTag {
            tag: ZERO_CONTINUATION_TWO_BYTE_TAG,
        })
    );
    let [zero_hi, zero_lo] = ZERO_CONTINUATION_TWO_BYTE_TAG.to_be_bytes();
    assert_eq!(
        BerTlvAny::parse(&[zero_hi, zero_lo, 1, FILLER]),
        Err(BerError::UnsupportedTagForm)
    );
}

fn encoded(tag: u8, value: &[u8]) -> Vec<u8> {
    tlv(tag, value).expect("fixture length is encodable")
}

#[test]
fn short_form_length_round_trips() {
    let value = [FILLER; SHORT_VALUE_LEN];
    let buf = encoded(TAG_CONTEXT_0, &value);
    assert_eq!(buf.len(), value.len() + TLV_SHORT_OVERHEAD);
    assert_eq!(buf.first().copied(), Some(TAG_CONTEXT_0));
    assert_eq!(
        buf.get(1).copied(),
        Some(u8::try_from(value.len()).expect("fits"))
    );

    let parsed = BerTlvAny::parse(&buf).expect("short-form TLV parses");
    assert_eq!(parsed.tag(), u16::from(TAG_CONTEXT_0));
    assert_eq!(parsed.value(), value);
    assert_eq!(parsed.size(), buf.len());
}

#[test]
fn every_long_form_round_trips() {
    for len in [
        ONE_BYTE_LONG_FORM_LEN,
        TWO_BYTE_LONG_FORM_LEN,
        THREE_BYTE_LONG_FORM_LEN,
        FOUR_BYTE_LONG_FORM_LEN,
    ] {
        let value = vec![FILLER; len];
        let buf = encoded(TAG_CONTEXT_0, &value);
        let parsed = BerTlvAny::parse(&buf).expect("long-form TLV parses");
        assert_eq!(parsed.value().len(), len, "value length {len}");
        assert_eq!(parsed.size(), buf.len(), "consumed size at length {len}");
    }
}

#[test]
fn truncated_long_form_length_octets_are_rejected() {
    let mut buf = encoded(TAG_CONTEXT_0, &vec![FILLER; THREE_BYTE_LONG_FORM_LEN]);
    buf.truncate(TRUNCATED_AFTER_ONE_LENGTH_OCTET);
    assert!(matches!(BerTlvAny::parse(&buf), Err(BerError::Truncated)));

    let mut buf = encoded(TAG_CONTEXT_0, &vec![FILLER; FOUR_BYTE_LONG_FORM_LEN]);
    buf.truncate(TRUNCATED_AFTER_THREE_LENGTH_OCTETS);
    assert!(matches!(BerTlvAny::parse(&buf), Err(BerError::Truncated)));
}

#[test]
fn rejects_length_forms_above_four_bytes() {
    let buf = [
        TAG_CONTEXT_0,
        UNSUPPORTED_LENGTH_MARKER,
        0,
        0,
        0,
        0,
        1,
        FILLER,
    ];
    assert!(matches!(
        BerTlvAny::parse(&buf),
        Err(BerError::UnsupportedLengthForm)
    ));
}

#[test]
fn rejects_the_indefinite_length_marker() {
    // X.690 section 8.1.3.6: a length octet with bit 8 set and no
    // count is the indefinite form, forbidden here -- it must not be
    // read as a short length.
    const INDEFINITE_LENGTH_MARKER: u8 = 0x80;
    let buf = [EXPECTED_SEQUENCE_TAG, INDEFINITE_LENGTH_MARKER, FILLER];
    assert!(matches!(
        BerTlvIter::new(&buf).prefix_children::<Sequence>(buf.len()),
        Err(BerError::UnsupportedLengthForm)
    ));
    assert!(matches!(
        BerTlvAny::parse(&buf),
        Err(BerError::UnsupportedLengthForm)
    ));
}

#[test]
fn rejects_a_three_octet_tag() {
    // First octet marks a multi-octet tag; the second octet's bit 8
    // (X.690 section 8.1.2.4.2 c) claims a third octet this crate does
    // not frame.
    const MULTI_BYTE_TAG_LEADER: u8 = 0x7F;
    const TAG_CONTINUES: u8 = 0x81;
    let buf = [MULTI_BYTE_TAG_LEADER, TAG_CONTINUES, TAG_CONTEXT_0, FILLER];
    assert!(matches!(
        BerTlvAny::parse(&buf),
        Err(BerError::UnsupportedTagForm)
    ));
}

#[test]
fn rejects_truncated_value() {
    let truncated = [TAG_CONTEXT_0, OVERLONG_DECLARED_LEN, FILLER];
    assert!(matches!(
        BerTlvAny::parse(&truncated),
        Err(BerError::Truncated)
    ));
}

#[test]
fn rejects_empty_input() {
    assert!(matches!(BerTlvAny::parse(&[]), Err(BerError::Empty)));
}

#[test]
fn two_byte_tag_round_trips() {
    let inner = [FILLER; TEMPLATE_VALUE_LEN];
    let buf = tlv2(TAG_PUBLIC_KEY_TEMPLATE, &inner).expect("fixture length is encodable");
    let parsed = BerTlvAny::parse(&buf).expect("two-byte-tag TLV parses");
    assert_eq!(parsed.tag(), TAG_PUBLIC_KEY_TEMPLATE);
    assert_eq!(parsed.value(), inner);
}

#[test]
fn iterates_constructed_children() {
    let nonce = [0_u8; NONCE_LEN];
    let inner = encoded(TAG_CONTEXT_0, &nonce);
    let outer = encoded(TAG_DYNAMIC_AUTH, &inner);

    let parsed = BerTlvAny::parse(&outer).expect("outer template parses");
    assert_eq!(parsed.tag(), u16::from(TAG_DYNAMIC_AUTH));
    let mut it = BerTlvIter::new(parsed.value());
    let child = it
        .next()
        .expect("iterator yields the nonce TLV")
        .expect("nonce TLV parses");
    assert_eq!(child.tag(), u16::from(TAG_CONTEXT_0));
    assert_eq!(child.value().len(), nonce.len());
    assert!(it.next().is_none());
}

#[test]
fn typed_parse_matches_and_rejects_tags() {
    let inner = [FILLER, FILLER, FILLER];
    let buf = encoded(EXPECTED_SEQUENCE_TAG, &inner);
    let parsed = BerTlv::<Sequence>::parse(&buf).expect("sequence parses");
    assert_eq!(parsed.value(), inner);
    assert_eq!(parsed.size(), buf.len());

    let err = BerTlv::<Integer>::parse(&buf).expect_err("sequence tag is rejected as integer");
    assert_eq!(
        err,
        BerError::UnexpectedTag {
            expected: u16::from(EXPECTED_INTEGER_TAG),
            got: u16::from(EXPECTED_SEQUENCE_TAG),
        }
    );
}

#[test]
fn any_then_expect_round_trips() {
    let value = [FILLER; PAIR_VALUE_LEN];
    let buf = encoded(EXPECTED_OCTET_STRING_TAG, &value);
    let any = BerTlvAny::parse(&buf).expect("untyped parse");
    let typed = any.expect::<OctetString>().expect("promotion succeeds");
    assert_eq!(typed.value(), value);

    let err = any
        .expect::<Integer>()
        .expect_err("octet-string tag is rejected as integer");
    assert!(matches!(err, BerError::UnexpectedTag { .. }));
}

#[test]
fn iter_children_walks_heterogeneous_tags() {
    let mut inner = BerEncoder::default();
    inner
        .push_tlv(EXPECTED_INTEGER_TAG, &[1_u8])
        .expect("fixture length is encodable");
    inner
        .push_tlv(TAG_CONTEXT_1, &[FILLER, FILLER])
        .expect("fixture length is encodable");
    let buf = encoded(EXPECTED_SEQUENCE_TAG, &inner.finish());

    let seq = BerTlv::<Sequence>::parse(&buf).expect("sequence parses");
    let mut it = seq.iter_children();
    let first = it.next().expect("first child").expect("first child parses");
    assert_eq!(first.tag(), u16::from(EXPECTED_INTEGER_TAG));
    let second = it
        .next()
        .expect("second child")
        .expect("second child parses");
    assert_eq!(second.tag(), u16::from(TAG_CONTEXT_1));
    assert!(it.next().is_none());
}

#[test]
fn iterator_stops_after_a_malformed_child() {
    let mut inner = encoded(TAG_CONTEXT_0, &[FILLER]);
    inner.push(TAG_CONTEXT_1);
    inner.push(OVERLONG_DECLARED_LEN);
    let mut it = BerTlvIter::new(&inner);
    assert!(it.next().expect("first child").is_ok());
    assert!(it.next().expect("second child").is_err());
    assert!(it.next().is_none());
}

#[test]
fn parse_exact_rejects_empty_and_truncated_inputs() {
    assert_eq!(BerTlvAny::parse_exact(&[]), Err(BerError::Empty));
    assert_eq!(
        BerTlv::<Sequence>::parse_exact(&[EXPECTED_SEQUENCE_TAG, OVERLONG_DECLARED_LEN, FILLER]),
        Err(BerError::Truncated)
    );
}

#[test]
fn parser_rejects_non_minimal_long_form_lengths() {
    const ONE_BYTE_LEN: u8 = 1;
    const ZERO_PAD: u8 = 0;
    const SHORT_CEILING_BYTE: u8 = 0x80;

    let short_in_long_form = [
        EXPECTED_SEQUENCE_TAG,
        EXPECTED_LONG_FORM_1B,
        ONE_BYTE_LEN,
        FILLER,
    ];
    assert!(matches!(
        BerTlvIter::new(&short_in_long_form).prefix_children::<Sequence>(short_in_long_form.len()),
        Err(BerError::UnsupportedLengthForm)
    ));
    assert!(matches!(
        BerTlvAny::parse(&short_in_long_form),
        Err(BerError::UnsupportedLengthForm)
    ));

    let mut leading_zero = vec![
        TAG_CONTEXT_0,
        EXPECTED_LONG_FORM_2B,
        ZERO_PAD,
        SHORT_CEILING_BYTE,
    ];
    leading_zero.resize(leading_zero.len() + usize::from(SHORT_CEILING_BYTE), FILLER);
    assert!(matches!(
        BerTlvAny::parse(&leading_zero),
        Err(BerError::UnsupportedLengthForm)
    ));
}

#[test]
fn parent_prefix_preserves_only_complete_children() {
    let first = encoded(EXPECTED_INTEGER_TAG, &[FILLER]);
    for length in [
        SHORT_VALUE_LEN,
        ONE_BYTE_LONG_FORM_LEN,
        TWO_BYTE_LONG_FORM_LEN,
    ] {
        let trailing = encoded(EXPECTED_OCTET_STRING_TAG, &vec![FILLER; length]);
        let parent = encoded(
            EXPECTED_SEQUENCE_TAG,
            &[first.as_slice(), &trailing].concat(),
        );
        let cut = parent.len() - trailing.len();
        let mut children = BerTlvIter::new(&parent[..cut])
            .prefix_children::<Sequence>(parent.len())
            .expect("complete header");
        assert!(
            children
                .next()
                .expect("first")
                .expect("present")
                .expect::<Integer>()
                .is_ok()
        );
        assert!(children.next().is_none());
        let mut shorter = BerTlvIter::new(&parent[..cut - 1])
            .prefix_children::<Sequence>(parent.len())
            .expect("complete header");
        assert!(matches!(shorter.next(), Some(Err(BerError::Truncated))));
    }
}

#[test]
fn parse_exact_accepts_exact_tlv_and_rejects_trailing_bytes() {
    const TRAILING_OCTET: u8 = 0x00;

    let exact = encoded(TAG_CONTEXT_0, &[FILLER]);
    let parsed = BerTlvAny::parse_exact(&exact).expect("exact untyped parses");
    assert_eq!(parsed.tag(), u16::from(TAG_CONTEXT_0));
    assert_eq!(parsed.value(), &[FILLER]);

    let mut with_trailing = exact.clone();
    with_trailing.push(TRAILING_OCTET);
    assert_eq!(
        BerTlvAny::parse_exact(&with_trailing),
        Err(BerError::TrailingBytes)
    );

    let seq_exact = encoded(EXPECTED_SEQUENCE_TAG, &[FILLER]);
    assert!(BerTlv::<Sequence>::parse_exact(&seq_exact).is_ok());

    let mut seq_trailing = seq_exact;
    seq_trailing.extend_from_slice(&exact);
    assert_eq!(
        BerTlv::<Sequence>::parse_exact(&seq_trailing),
        Err(BerError::TrailingBytes)
    );
}

#[test]
fn error_display_messages_are_non_empty() {
    let errors: &[&dyn core::fmt::Display] = &[
        &BerError::Empty,
        &BerError::Truncated,
        &BerError::UnsupportedLengthForm,
        &BerError::UnsupportedTagForm,
        &BerError::IntegerOutOfRange,
        &BerError::UnexpectedTag {
            expected: u16::from(EXPECTED_INTEGER_TAG),
            got: u16::from(EXPECTED_SEQUENCE_TAG),
        },
        &BerError::TrailingBytes,
        &BerEncodeError::LengthTooLarge {
            got: FOUR_BYTE_LONG_FORM_LEN,
        },
        &BerEncodeError::MalformedTag {
            tag: ZERO_CONTINUATION_TWO_BYTE_TAG,
        },
    ];
    for error in errors {
        assert!(!error.to_string().is_empty());
    }
}
