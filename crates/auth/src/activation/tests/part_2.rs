// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    MockTransport, PIN_CHANGED_FLAG_CHANGED, PIN_CHANGED_FLAG_UNCHANGED, PIN_CHANGED_LEN,
    PIN_CHANGED_TAG_HIGH, PIN_CHANGED_TAG_LOW, PinChangeRecord, PinReferenceScheme, PinRetries,
    PinSlot, PinStatus, RETRIES_EXHAUSTED, StatusWord,
};

#[test]
fn estonian_pin_container_parses_a0_template_df2f_and_df21_and_org_sends_nothing() {
    use super::super::{
        PIN_ATTRIBUTES_TAG, PIN_CHANGED_TAG, PIN_CONTAINER_REF_TAG, PIN_CONTAINER_TEMPLATE_TAG,
        read_pin_change_record_with_scheme, read_puk_status_from_container_with_scheme,
    };
    use crate::verify::{PIN2_REFERENCE_ESTONIAN, PUK_REFERENCE_ESTONIAN, PinOps as _};
    use refineid_ber::BerEncoder;

    const ESTONIAN_PRISTINE_TRIES: u8 = 3;
    const ATTR_UNUSED_OCTET: u8 = 0xFF;
    const ATTR_STATE_OCTET: u8 = 0xA5;
    const ATTR_UNBLOCK_METHOD_NONE: u8 = 0x00;

    let build_container = |reference: u8, tries: u8, changed_flag: u8| {
        let mut inner = BerEncoder::default();
        inner
            .push_tlv(PIN_CONTAINER_REF_TAG, &[reference])
            .expect("encodes ref");
        inner
            .push_tlv_tag2(
                PIN_ATTRIBUTES_TAG,
                &[
                    tries,
                    ATTR_UNUSED_OCTET,
                    ATTR_STATE_OCTET,
                    ATTR_UNBLOCK_METHOD_NONE,
                ],
            )
            .expect("encodes df21");
        inner
            .push_tlv_tag2(PIN_CHANGED_TAG, &[changed_flag])
            .expect("encodes df2f");
        let mut outer = BerEncoder::default();
        outer
            .push_tlv(PIN_CONTAINER_TEMPLATE_TAG, &inner.finish())
            .expect("encodes template");
        outer.finish()
    };

    let mut est_unchanged = MockTransport::success(build_container(
        PIN2_REFERENCE_ESTONIAN,
        ESTONIAN_PRISTINE_TRIES,
        PIN_CHANGED_FLAG_UNCHANGED,
    ));
    assert_eq!(
        read_pin_change_record_with_scheme(
            &mut est_unchanged,
            PinReferenceScheme::Estonian,
            PinSlot::Pin2
        )
        .expect("parses A0 container"),
        PinChangeRecord::Unchanged
    );
    const GET_DATA_LC: u8 = 5;
    let expected_get_data = |reference: u8| {
        vec![
            refineid_apdu::ApduClass::Plain.as_byte(),
            super::super::GET_DATA_INS,
            super::super::GET_DATA_P1,
            super::super::GET_DATA_P2,
            GET_DATA_LC,
            PIN_CONTAINER_TEMPLATE_TAG,
            super::super::PIN_CONTAINER_TEMPLATE_LEN,
            PIN_CONTAINER_REF_TAG,
            super::super::PIN_CONTAINER_REF_LEN,
            reference,
            super::super::GET_DATA_LE,
        ]
    };
    assert_eq!(
        est_unchanged.last_command.as_deref(),
        Some(expected_get_data(PIN2_REFERENCE_ESTONIAN).as_slice())
    );
    assert!(
        est_unchanged
            .pin2_requires_change_before_signing_with_scheme(PinReferenceScheme::Estonian)
            .expect("reports unchanged PIN 2")
    );

    // Bare DF 2F without A0 wrapper is also parsed.
    let mut bare_unchanged = MockTransport::success(vec![
        PIN_CHANGED_TAG_HIGH,
        PIN_CHANGED_TAG_LOW,
        PIN_CHANGED_LEN,
        PIN_CHANGED_FLAG_UNCHANGED,
    ]);
    assert_eq!(
        read_pin_change_record_with_scheme(
            &mut bare_unchanged,
            PinReferenceScheme::Estonian,
            PinSlot::Pin2
        )
        .expect("parses bare DF 2F"),
        PinChangeRecord::Unchanged
    );

    // A0 followed by a trailing outer DF 2F does not drop the trailing TLV.
    let mut outer_with_trailing = BerEncoder::default();
    outer_with_trailing
        .push_tlv(PIN_CONTAINER_TEMPLATE_TAG, &[])
        .expect("encodes empty template");
    outer_with_trailing
        .push_tlv_tag2(PIN_CHANGED_TAG, &[PIN_CHANGED_FLAG_UNCHANGED])
        .expect("encodes trailing df2f");
    let mut trailing_transport = MockTransport::success(outer_with_trailing.finish());
    assert_eq!(
        read_pin_change_record_with_scheme(
            &mut trailing_transport,
            PinReferenceScheme::Estonian,
            PinSlot::Pin2
        )
        .expect("parses trailing DF 2F outside A0"),
        PinChangeRecord::Unchanged
    );

    // Non-empty A0 carrying 83 + DF 2F followed by an extra trailing outer TLV
    // still descends into A0 to read DF 2F and validate the echoed 83 reference.
    const TRAILING_AUX_TAG: u8 = 0x99;
    const TRAILING_AUX_VAL: u8 = 0x01;
    let mut a0_plus_extra = build_container(
        PIN2_REFERENCE_ESTONIAN,
        ESTONIAN_PRISTINE_TRIES,
        PIN_CHANGED_FLAG_UNCHANGED,
    );
    let mut trailing_extra = BerEncoder::default();
    trailing_extra
        .push_tlv(TRAILING_AUX_TAG, &[TRAILING_AUX_VAL])
        .expect("encodes trailing aux tlv");
    a0_plus_extra.extend_from_slice(&trailing_extra.finish());
    let mut a0_plus_extra_transport = MockTransport::success(a0_plus_extra);
    assert_eq!(
        read_pin_change_record_with_scheme(
            &mut a0_plus_extra_transport,
            PinReferenceScheme::Estonian,
            PinSlot::Pin2
        )
        .expect("descends into A0 despite trailing outer TLV"),
        PinChangeRecord::Unchanged
    );

    // Non-empty A0 carrying a mismatched 83 followed by a trailing outer DF 2F is rejected.
    let mut bad_ref_inner = BerEncoder::default();
    bad_ref_inner
        .push_tlv(
            PIN_CONTAINER_REF_TAG,
            &[crate::verify::PIN1_REFERENCE_ESTONIAN],
        )
        .expect("encodes mismatched ref");
    let mut bad_ref_plus_trailing = BerEncoder::default();
    bad_ref_plus_trailing
        .push_tlv(PIN_CONTAINER_TEMPLATE_TAG, &bad_ref_inner.finish())
        .expect("encodes template");
    bad_ref_plus_trailing
        .push_tlv_tag2(PIN_CHANGED_TAG, &[PIN_CHANGED_FLAG_UNCHANGED])
        .expect("encodes trailing df2f");
    let mut bad_ref_trailing_transport = MockTransport::success(bad_ref_plus_trailing.finish());
    assert_eq!(
        read_pin_change_record_with_scheme(
            &mut bad_ref_trailing_transport,
            PinReferenceScheme::Estonian,
            PinSlot::Pin2
        )
        .expect("rejects mismatched 83 inside A0 even with trailing DF 2F"),
        PinChangeRecord::Unreadable
    );

    // Mismatched echoed reference (83 01 <other>) is rejected as Unreadable / NoInfo.
    let mut mismatched_ref = MockTransport::success(build_container(
        crate::verify::PIN1_REFERENCE_ESTONIAN,
        ESTONIAN_PRISTINE_TRIES,
        PIN_CHANGED_FLAG_UNCHANGED,
    ));
    assert_eq!(
        read_pin_change_record_with_scheme(
            &mut mismatched_ref,
            PinReferenceScheme::Estonian,
            PinSlot::Pin2
        )
        .expect("mismatched ref yields Unreadable"),
        PinChangeRecord::Unreadable
    );
    assert_eq!(
        read_puk_status_from_container_with_scheme(
            &mut mismatched_ref,
            PinReferenceScheme::Estonian
        )
        .expect("mismatched ref yields NoInfo"),
        PinStatus::NoInfo
    );

    // Missing DF 2F, unknown flag value, and ReferenceDataNotFound all yield Unreadable -> false.
    const UNKNOWN_CHANGED_FLAG: u8 = 0x02;
    let mut missing_df2f_inner = BerEncoder::default();
    missing_df2f_inner
        .push_tlv(PIN_CONTAINER_REF_TAG, &[PIN2_REFERENCE_ESTONIAN])
        .expect("encodes ref");
    let mut missing_df2f_outer = BerEncoder::default();
    missing_df2f_outer
        .push_tlv(PIN_CONTAINER_TEMPLATE_TAG, &missing_df2f_inner.finish())
        .expect("encodes template");
    for mut transport in [
        MockTransport::success(missing_df2f_outer.finish()),
        MockTransport::success(build_container(
            PIN2_REFERENCE_ESTONIAN,
            ESTONIAN_PRISTINE_TRIES,
            UNKNOWN_CHANGED_FLAG,
        )),
        MockTransport::sw(StatusWord::ReferenceDataNotFound),
    ] {
        assert_eq!(
            read_pin_change_record_with_scheme(
                &mut transport,
                PinReferenceScheme::Estonian,
                PinSlot::Pin2
            )
            .expect("unreadable response does not error"),
            PinChangeRecord::Unreadable
        );
        assert!(
            !transport
                .pin2_requires_change_before_signing_with_scheme(PinReferenceScheme::Estonian)
                .expect("unreadable DF 2F answers false")
        );
    }

    let mut est_changed = MockTransport::success(build_container(
        PIN2_REFERENCE_ESTONIAN,
        ESTONIAN_PRISTINE_TRIES,
        PIN_CHANGED_FLAG_CHANGED,
    ));
    assert!(
        !est_changed
            .pin2_requires_change_before_signing_with_scheme(PinReferenceScheme::Estonian)
            .expect("reports changed PIN 2")
    );

    let mut est_puk = MockTransport::success(build_container(
        PUK_REFERENCE_ESTONIAN,
        ESTONIAN_PRISTINE_TRIES,
        PIN_CHANGED_FLAG_UNCHANGED,
    ));
    assert_eq!(
        read_puk_status_from_container_with_scheme(&mut est_puk, PinReferenceScheme::Estonian)
            .expect("parses Estonian PUK DF 21"),
        PinStatus::Remaining(PinRetries::from_nibble(ESTONIAN_PRISTINE_TRIES).expect("fits"))
    );
    assert_eq!(
        est_puk.last_command.as_deref(),
        Some(expected_get_data(PUK_REFERENCE_ESTONIAN).as_slice())
    );

    // Malformed BER-TLV framing, duplicate DF 2F / DF 21 tags, and wrong-length
    // target tags fail closed as Unreadable / NoInfo.
    const TRUNCATED_AUX_TAG: u8 = 0x99;
    const TRUNCATED_AUX_DECLARED_LEN: u8 = 0x05;
    let mut malformed_trailing = build_container(
        PIN2_REFERENCE_ESTONIAN,
        ESTONIAN_PRISTINE_TRIES,
        PIN_CHANGED_FLAG_UNCHANGED,
    );
    malformed_trailing.extend_from_slice(&[TRUNCATED_AUX_TAG, TRUNCATED_AUX_DECLARED_LEN]);
    let mut malformed_transport = MockTransport::success(malformed_trailing);
    assert_eq!(
        read_pin_change_record_with_scheme(
            &mut malformed_transport,
            PinReferenceScheme::Estonian,
            PinSlot::Pin2
        )
        .expect("malformed trailing TLV yields Unreadable"),
        PinChangeRecord::Unreadable
    );

    let mut dup_df2f_inner = BerEncoder::default();
    dup_df2f_inner
        .push_tlv(PIN_CONTAINER_REF_TAG, &[PIN2_REFERENCE_ESTONIAN])
        .expect("encodes ref");
    dup_df2f_inner
        .push_tlv_tag2(PIN_CHANGED_TAG, &[PIN_CHANGED_FLAG_CHANGED])
        .expect("encodes first df2f");
    dup_df2f_inner
        .push_tlv_tag2(PIN_CHANGED_TAG, &[PIN_CHANGED_FLAG_UNCHANGED])
        .expect("encodes second df2f");
    let mut dup_df2f_outer = BerEncoder::default();
    dup_df2f_outer
        .push_tlv(PIN_CONTAINER_TEMPLATE_TAG, &dup_df2f_inner.finish())
        .expect("encodes template");
    let mut dup_df2f_transport = MockTransport::success(dup_df2f_outer.finish());
    assert_eq!(
        read_pin_change_record_with_scheme(
            &mut dup_df2f_transport,
            PinReferenceScheme::Estonian,
            PinSlot::Pin2
        )
        .expect("duplicate DF 2F yields Unreadable"),
        PinChangeRecord::Unreadable
    );

    let mut wrong_len_inner = BerEncoder::default();
    wrong_len_inner
        .push_tlv(PIN_CONTAINER_REF_TAG, &[PIN2_REFERENCE_ESTONIAN])
        .expect("encodes ref");
    wrong_len_inner
        .push_tlv_tag2(
            PIN_CHANGED_TAG,
            &[PIN_CHANGED_FLAG_CHANGED, PIN_CHANGED_FLAG_UNCHANGED],
        )
        .expect("encodes two-byte df2f");
    let mut wrong_len_outer = BerEncoder::default();
    wrong_len_outer
        .push_tlv(PIN_CONTAINER_TEMPLATE_TAG, &wrong_len_inner.finish())
        .expect("encodes template");
    let mut wrong_len_transport = MockTransport::success(wrong_len_outer.finish());
    assert_eq!(
        read_pin_change_record_with_scheme(
            &mut wrong_len_transport,
            PinReferenceScheme::Estonian,
            PinSlot::Pin2
        )
        .expect("wrong-length DF 2F yields Unreadable"),
        PinChangeRecord::Unreadable
    );

    let mut dup_df21_inner = BerEncoder::default();
    dup_df21_inner
        .push_tlv(PIN_CONTAINER_REF_TAG, &[PUK_REFERENCE_ESTONIAN])
        .expect("encodes ref");
    dup_df21_inner
        .push_tlv_tag2(
            PIN_ATTRIBUTES_TAG,
            &[
                ESTONIAN_PRISTINE_TRIES,
                ATTR_UNUSED_OCTET,
                ATTR_STATE_OCTET,
                ATTR_UNBLOCK_METHOD_NONE,
            ],
        )
        .expect("encodes first df21");
    dup_df21_inner
        .push_tlv_tag2(
            PIN_ATTRIBUTES_TAG,
            &[
                RETRIES_EXHAUSTED,
                ATTR_UNUSED_OCTET,
                ATTR_STATE_OCTET,
                ATTR_UNBLOCK_METHOD_NONE,
            ],
        )
        .expect("encodes second df21");
    let mut dup_df21_outer = BerEncoder::default();
    dup_df21_outer
        .push_tlv(PIN_CONTAINER_TEMPLATE_TAG, &dup_df21_inner.finish())
        .expect("encodes template");
    let mut dup_df21_transport = MockTransport::success(dup_df21_outer.finish());
    assert_eq!(
        read_puk_status_from_container_with_scheme(
            &mut dup_df21_transport,
            PinReferenceScheme::Estonian
        )
        .expect("duplicate DF 21 yields NoInfo"),
        PinStatus::NoInfo
    );

    // GED24035_015 Table 61 does not define 6983/6984 for GET DATA, so Estonian
    // PUK container reads keep them as Other (fail-closed in the retry floor)
    // rather than mapping to Locked.
    for sw in [
        StatusWord::AuthenticationBlocked,
        StatusWord::ReferenceDataInvalidated,
    ] {
        let mut blocked_sw = MockTransport::sw(sw);
        assert_eq!(
            read_puk_status_from_container_with_scheme(
                &mut blocked_sw,
                PinReferenceScheme::Estonian
            )
            .expect("Estonian GET DATA SW maps fail-closed"),
            PinStatus::Other(sw)
        );
    }

    // Citizen and organizational cards send zero APDUs for initial-PIN2 check;
    // organizational cards also send zero APDUs for container reads.
    let mut failing = MockTransport::error("must not transmit");
    assert!(
        !failing
            .pin2_requires_change_before_signing_with_scheme(PinReferenceScheme::Citizen)
            .expect("citizen sends zero APDUs")
    );
    assert!(
        !failing
            .pin2_requires_change_before_signing_with_scheme(PinReferenceScheme::Organizational)
            .expect("org sends zero APDUs")
    );
    assert_eq!(
        read_pin_change_record_with_scheme(
            &mut failing,
            PinReferenceScheme::Organizational,
            PinSlot::Pin2
        )
        .expect("org container read sends zero APDUs"),
        PinChangeRecord::Unreadable
    );
    assert_eq!(
        read_puk_status_from_container_with_scheme(
            &mut failing,
            PinReferenceScheme::Organizational
        )
        .expect("org PUK container read sends zero APDUs"),
        PinStatus::NoInfo
    );
}
