// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    ImageFormat, JP2_HEADER_LEN, JP2_MAGIC_BOX, JPEG_HEADER_LEN, JPEG_SOI_PREFIX,
    parse_card_face_image,
};

const TEST_WIDTH: u16 = 300;
const TEST_HEIGHT: u16 = 400;

const TEST_JPEG_PAYLOAD: &[u8] = &[
    0x75, 0x1A, // Tag 75, length 26
    0x01, 0x02, 0x03, // CBEFF header
    0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x11, 0x08, // SOF0 marker, len 17, precision 8
    0x01, 0x90, // Height 400
    0x01, 0x2C, // Width 300
    0x03, 0x01, 0x11, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01, // 3 components
    0xFF, 0xD9, // EOI
];

const TEST_JP2_PAYLOAD: &[u8] = &[
    0x75, 0x20, // Tag 75, length 32
    0x01, 0x02, // CBEFF header
    0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, // JP2 signature box
    0x00, 0x00, 0x00, 0x16, 0x69, 0x68, 0x64, 0x72, // ihdr box header
    0x00, 0x00, 0x01, 0x90, // Height 400
    0x00, 0x00, 0x01, 0x2C, // Width 300
    0x00, 0x03, 0x07, 0x07, 0x00, 0x00,
];

#[test]
fn parses_and_validates_jpeg_portrait() {
    let portrait = parse_card_face_image(TEST_JPEG_PAYLOAD).expect("jpeg portrait parsed");
    assert_eq!(portrait.format(), ImageFormat::Jpeg);
    assert_eq!(portrait.width(), TEST_WIDTH);
    assert_eq!(portrait.height(), TEST_HEIGHT);
    assert_eq!(&portrait.image_bytes()[..JPEG_HEADER_LEN], &JPEG_SOI_PREFIX);
}

#[test]
fn parses_and_validates_jpeg2000_portrait() {
    let portrait = parse_card_face_image(TEST_JP2_PAYLOAD).expect("jp2 portrait parsed");
    assert_eq!(portrait.format(), ImageFormat::Jpeg2000);
    assert_eq!(portrait.width(), TEST_WIDTH);
    assert_eq!(portrait.height(), TEST_HEIGHT);
    assert_eq!(&portrait.image_bytes()[..JP2_HEADER_LEN], &JP2_MAGIC_BOX);
}
