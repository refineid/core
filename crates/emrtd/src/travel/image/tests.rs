// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    BIOMETRIC_DATA, BIOMETRIC_GROUP, BIOMETRIC_TEMPLATE, DISPLAYED_SIGNATURE, FACE_VERSION,
    FACIAL_INFORMATION, IMAGE_INFORMATION, portrait, signature,
};
use refineid_ber::{tlv, tlv2};

const DG2: u8 = 0x75;
const DG7: u8 = 0x67;
const ONE: &[u8] = b"\x02\x01\x01";
const TWO: &[u8] = b"\x02\x01\x02";
const IMAGE: &[u8] = b"\xff\xd8\xffsynthetic\xff\xd9";
const OTHER: &[u8] = b"\xff\xd8\xffunrelated\xff\xd9";
// Header deliberately contains a decoy JPEG prefix.
const HEADER: &[u8] = b"\xa1\x05\x81\x03\xff\xd8\xff";
const RECORD_HEADER: usize = 14;

fn wire_length(size: usize) -> [u8; size_of::<u32>()] {
    u32::try_from(size).expect("fixture size").to_be_bytes()
}

fn block(image: &[u8]) -> Vec<u8> {
    let fixed = FACIAL_INFORMATION + IMAGE_INFORMATION;
    let mut result = wire_length(fixed + image.len()).to_vec();
    result.resize(fixed, 0);
    result.extend_from_slice(image);
    result
}

fn template(count: u16, blocks: &[u8]) -> Vec<u8> {
    let mut record = FACE_VERSION.to_vec();
    record.extend_from_slice(&wire_length(RECORD_HEADER + blocks.len()));
    record.extend_from_slice(&count.to_be_bytes());
    record.extend_from_slice(blocks);
    let data = tlv2(BIOMETRIC_DATA, &record).expect("data");
    tlv2(BIOMETRIC_TEMPLATE, &[HEADER, &data].concat()).expect("template")
}

fn dg2(templates: &[u8]) -> Vec<u8> {
    tlv(DG2, &tlv2(BIOMETRIC_GROUP, templates).expect("group")).expect("dg2")
}

pub(in crate::travel) fn portrait_file(image: &[u8]) -> Vec<u8> {
    dg2(&[ONE, &template(1, &block(image))].concat())
}

pub(in crate::travel) fn signature_file(image: &[u8]) -> Vec<u8> {
    let first = tlv2(DISPLAYED_SIGNATURE, image).expect("signature");
    tlv(DG7, &[ONE, &first].concat()).expect("dg7")
}

#[test]
fn first_face_excludes_header_later_faces_and_other_templates() {
    const FACE_COUNT: u16 = 2;
    let blocks = [block(IMAGE), block(OTHER)].concat();
    let first = template(FACE_COUNT, &blocks);
    let later = template(1, &block(OTHER));
    let bytes = dg2(&[TWO, &first, &later].concat());
    assert_eq!(portrait(&bytes).expect("portrait").as_bytes(), IMAGE);
    for end in 0..bytes.len() {
        assert!(portrait(&bytes[..end]).is_none());
    }
    assert!(portrait(&dg2(&[ONE, &first, &later].concat())).is_none());
    assert!(portrait(&dg2(&[TWO, &first].concat())).is_none());
    assert!(portrait(&dg2(&[ONE, &template(1, &blocks)].concat())).is_none());
}

#[test]
fn malformed_face_lengths_or_missing_image_are_rejected() {
    let truncated = block(IMAGE);
    let too_short = &truncated[..truncated.len() - 1];
    let wrong_format = block(b"not an image");
    for invalid in [too_short, &wrong_format, &block(b""), &wire_length(0)] {
        assert!(portrait(&dg2(&[ONE, &template(1, invalid)].concat())).is_none());
    }
}

#[test]
fn first_displayed_signature_excludes_later_records_and_rejects_trailing_data() {
    let first = tlv2(DISPLAYED_SIGNATURE, IMAGE).expect("first");
    let later = tlv2(DISPLAYED_SIGNATURE, OTHER).expect("second");
    let group = |content: &[u8]| tlv(DG7, content).expect("dg7");
    let bytes = group(&[TWO, &first, &later].concat());
    assert_eq!(signature(&bytes).expect("signature").as_bytes(), IMAGE);
    assert!(signature(&group(&[ONE, &first, &later].concat())).is_none());
    assert!(signature(&group(&[TWO, &first].concat())).is_none());
    assert!(signature(&group(&[ONE, &first, OTHER].concat())).is_none());
    assert!(signature(&group(&[ONE, OTHER].concat())).is_none());
    assert!(signature(&[bytes, OTHER.to_vec()].concat()).is_none());
}
