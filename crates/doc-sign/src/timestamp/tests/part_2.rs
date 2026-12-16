// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn tsa_rfc822_name_comparison_is_validated_and_byte_exact() {
    let mailbox = b"TSA@example.invalid";
    let encoded_names = tlv(TAG_SEQUENCE, &tlv(0x81, mailbox));
    let names = parse_subject_alt_names(&encoded_names, false).expect("valid rfc822Name SAN");
    assert!(names.contains(&mailbox.as_slice()));
    assert!(!names.contains(&b"tsa@example.invalid".as_slice()));

    assert!(
        parse_subject_alt_names(
            &tlv(TAG_SEQUENCE, &tlv(0x86, b"https://tsa.invalid/")),
            true,
        )
        .is_err()
    );
}
