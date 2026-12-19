// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{ImageFormat, parse_card_face_image};

/// EF.DG2 wrapper tag (ICAO Doc 9303-10 section 4.2).
const DG2_TAG: u8 = 0x75;
/// Expected portrait dimensions for the synthetic fixtures.
const TEST_WIDTH: u16 = 300;
const TEST_HEIGHT: u16 = 400;
/// Length of the JPEG Start of Image magic prefix.
const JPEG_SOI_PREFIX_LEN: usize = 3;
/// Expected JPEG Start of Image magic prefix (ISO/IEC 10918-1 section B.2.1).
const EXPECTED_JPEG_SOI: [u8; JPEG_SOI_PREFIX_LEN] = [0xFF, 0xD8, 0xFF];
/// Length of the JP2 Signature box header prefix.
const JP2_SIG_PREFIX_LEN: usize = 8;
/// Expected JP2 Signature box prefix (ISO/IEC 15444-1 section I.5.1).
const EXPECTED_JP2_SIG_PREFIX: [u8; JP2_SIG_PREFIX_LEN] =
    [0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20];
/// Complete JP2 signature box (ISO/IEC 15444-1 section I.5.1).
const JP2_SIGNATURE_BOX: &[u8] = &[
    0x00, 0x00, 0x00, 0x0C, b'j', b'P', b' ', b' ', 0x0D, 0x0A, 0x87, 0x0A,
];
/// JP2 box header size in bytes (ISO/IEC 15444-1 section I.4).
const JP2_BOX_HEADER_LEN: usize = 8;
/// JP2 box type field length in bytes (ISO/IEC 15444-1 section I.4).
const JP2_BOX_TYPE_LEN: usize = 4;
/// Remaining `ihdr` field bytes after height and width (ISO/IEC 15444-1 section I.5.3.1).
const JP2_IHDR_TAIL_BYTES: &[u8] = &[0x00, 0x03, 0x07, 0x07, 0x00, 0x00];
/// Synthetic CBEFF header bytes.
const CBEFF_HEADER: &[u8] = b"CB";
/// JPEG Start of Image marker (ISO/IEC 10918-1 section B.2.1).
const JPEG_SOI: &[u8] = &[0xFF, 0xD8];
/// JPEG trailing EOI marker (ISO/IEC 10918-1 section B.2.1).
const JPEG_EOI: &[u8] = &[0xFF, 0xD9];
/// JPEG standalone restart marker RST0 (ISO/IEC 10918-1 section B.2.1).
const JPEG_RST0: &[u8] = &[0xFF, 0xD0];
/// JPEG SOF0 marker (ISO/IEC 10918-1 section B.2.2).
const JPEG_SOF0: &[u8] = &[0xFF, 0xC0];
/// Sample precision (8 bits per sample) in SOF0 fixture.
const JPEG_PRECISION_8: u8 = 8;
/// Length of a JPEG segment length field (ISO/IEC 10918-1 section B.1.1.4).
const JPEG_SEG_LEN_WIDTH: usize = 2;
/// Truncated SOF0 declared length that lacks width/height bytes.
const SHORT_SOF_LEN: [u8; JPEG_SEG_LEN_WIDTH] = [0x00, 0x05];
/// Truncated height bytes placed inside the short SOF0 fixture.
const SHORT_SOF_HEIGHT: &[u8] = &[0x00, 0x01];
/// JP2 width exceeding `u16::MAX` to verify truncation rejection.
const OVERFLOW_DIM: u32 = 0x0001_0000;
/// Trailing byte appended past DG2 TLV to verify exact parsing.
const TRAILING_BYTE: u8 = b'!';

fn jp2_box(box_type: &[u8; JP2_BOX_TYPE_LEN], body: &[u8]) -> Vec<u8> {
    let total = u32::try_from(JP2_BOX_HEADER_LEN + body.len()).expect("box fits u32");
    let mut out = Vec::with_capacity(JP2_BOX_HEADER_LEN + body.len());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(box_type);
    out.extend_from_slice(body);
    out
}

fn ihdr_box(width: u32, height: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&height.to_be_bytes());
    body.extend_from_slice(&width.to_be_bytes());
    body.extend_from_slice(JP2_IHDR_TAIL_BYTES);
    jp2_box(b"ihdr", &body)
}

fn build_jpeg_dg2(prefix_marker: &[u8], sof_body: &[u8]) -> Vec<u8> {
    let mut jpeg = JPEG_SOI.to_vec();
    jpeg.extend_from_slice(prefix_marker);
    jpeg.extend_from_slice(JPEG_SOF0);
    jpeg.extend_from_slice(sof_body);
    jpeg.extend_from_slice(JPEG_EOI);
    let mut payload = CBEFF_HEADER.to_vec();
    payload.extend_from_slice(&jpeg);
    refineid_ber::tlv(DG2_TAG, &payload).expect("dg2 tlv")
}

fn standard_sof_body(width: u16, height: u16) -> Vec<u8> {
    const COMPONENTS: &[u8] = &[0x03, 0x01, 0x11, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01];
    const SOF_LEN: u16 = 17;
    let mut body = Vec::new();
    body.extend_from_slice(&SOF_LEN.to_be_bytes());
    body.push(JPEG_PRECISION_8);
    body.extend_from_slice(&height.to_be_bytes());
    body.extend_from_slice(&width.to_be_bytes());
    body.extend_from_slice(COMPONENTS);
    body
}

#[test]
fn parses_and_validates_jpeg_portrait() {
    let dg2 = build_jpeg_dg2(JPEG_RST0, &standard_sof_body(TEST_WIDTH, TEST_HEIGHT));
    let portrait = parse_card_face_image(&dg2).expect("jpeg portrait parsed");
    assert_eq!(portrait.format(), ImageFormat::Jpeg);
    assert_eq!(portrait.width(), TEST_WIDTH);
    assert_eq!(portrait.height(), TEST_HEIGHT);
    assert_eq!(
        &portrait.image_bytes()[..EXPECTED_JPEG_SOI.len()],
        &EXPECTED_JPEG_SOI
    );
}

#[test]
fn parses_and_validates_jpeg2000_portrait() {
    let jp2h = jp2_box(
        b"jp2h",
        &ihdr_box(u32::from(TEST_WIDTH), u32::from(TEST_HEIGHT)),
    );
    let mut payload = CBEFF_HEADER.to_vec();
    payload.extend_from_slice(JP2_SIGNATURE_BOX);
    payload.extend_from_slice(&jp2h);
    let dg2 = refineid_ber::tlv(DG2_TAG, &payload).expect("dg2 tlv");

    let portrait = parse_card_face_image(&dg2).expect("jp2 portrait parsed");
    assert_eq!(portrait.format(), ImageFormat::Jpeg2000);
    assert_eq!(portrait.width(), TEST_WIDTH);
    assert_eq!(portrait.height(), TEST_HEIGHT);
    assert_eq!(
        &portrait.image_bytes()[..EXPECTED_JP2_SIG_PREFIX.len()],
        &EXPECTED_JP2_SIG_PREFIX
    );
}

#[test]
fn rejects_malformed_dimensions_and_trailing_dg2_bytes() {
    // Truncated SOF0 body must return None instead of (0, 0) or reading past end.
    let mut short_sof = SHORT_SOF_LEN.to_vec();
    short_sof.push(JPEG_PRECISION_8);
    short_sof.extend_from_slice(SHORT_SOF_HEIGHT);
    assert!(parse_card_face_image(&build_jpeg_dg2(&[], &short_sof)).is_none());

    // Zero dimensions rejected.
    assert!(
        parse_card_face_image(&build_jpeg_dg2(&[], &standard_sof_body(0, TEST_HEIGHT))).is_none()
    );

    // Trailing bytes after DG2 TLV rejected.
    let mut with_trailing = build_jpeg_dg2(&[], &standard_sof_body(TEST_WIDTH, TEST_HEIGHT));
    with_trailing.push(TRAILING_BYTE);
    assert!(parse_card_face_image(&with_trailing).is_none());

    // Top-level ihdr outside jp2h superbox rejected.
    let mut top_level_ihdr = CBEFF_HEADER.to_vec();
    top_level_ihdr.extend_from_slice(JP2_SIGNATURE_BOX);
    top_level_ihdr.extend_from_slice(&ihdr_box(u32::from(TEST_WIDTH), u32::from(TEST_HEIGHT)));
    assert!(
        parse_card_face_image(&refineid_ber::tlv(DG2_TAG, &top_level_ihdr).expect("dg2 tlv"))
            .is_none()
    );

    // JP2 width exceeding u16::MAX rejected instead of truncating.
    let overflow_jp2h = jp2_box(b"jp2h", &ihdr_box(OVERFLOW_DIM, u32::from(TEST_HEIGHT)));
    let mut overflow_payload = CBEFF_HEADER.to_vec();
    overflow_payload.extend_from_slice(JP2_SIGNATURE_BOX);
    overflow_payload.extend_from_slice(&overflow_jp2h);
    assert!(
        parse_card_face_image(&refineid_ber::tlv(DG2_TAG, &overflow_payload).expect("dg2 tlv"))
            .is_none()
    );
}

#[test]
fn parses_extended_length_jp2_and_rejects_short_ihdr_or_bad_jpeg_sof() {
    /// Extended-length box marker (`LBox = 1`, ISO/IEC 15444-1 section I.4).
    const EXTENDED_LBOX: u32 = 1;
    /// Extended box header size (`LBox(4) + TBox(4) + XLBox(8)`).
    const EXTENDED_HEADER_LEN: u64 = 16;
    /// JP2 `ihdr` truncated to only height+width (missing trailing 6 bytes).
    const TRUNCATED_IHD_LEN: usize = 8;

    let ihdr = ihdr_box(u32::from(TEST_WIDTH), u32::from(TEST_HEIGHT));
    let mut ext_jp2h = Vec::new();
    ext_jp2h.extend_from_slice(&EXTENDED_LBOX.to_be_bytes());
    ext_jp2h.extend_from_slice(b"jp2h");
    ext_jp2h.extend_from_slice(&(EXTENDED_HEADER_LEN + ihdr.len() as u64).to_be_bytes());
    ext_jp2h.extend_from_slice(&ihdr);

    // Ancillary bytes containing a false JPEG SOI prefix must not hide a valid JP2 portrait.
    let mut payload = CBEFF_HEADER.to_vec();
    payload.extend_from_slice(&EXPECTED_JPEG_SOI);
    payload.extend_from_slice(JP2_SIGNATURE_BOX);
    payload.extend_from_slice(&ext_jp2h);
    let portrait = parse_card_face_image(&refineid_ber::tlv(DG2_TAG, &payload).expect("dg2 tlv"))
        .expect("valid JP2 with extended-length jp2h parses");
    assert_eq!(portrait.format(), ImageFormat::Jpeg2000);
    assert_eq!(portrait.width(), TEST_WIDTH);
    assert_eq!(portrait.height(), TEST_HEIGHT);

    // Short 8-byte ihdr (missing NC/BPC/C/UnkC/IPR) is rejected.
    let mut short_ihdr_body = Vec::new();
    short_ihdr_body.extend_from_slice(&u32::from(TEST_HEIGHT).to_be_bytes());
    short_ihdr_body.extend_from_slice(&u32::from(TEST_WIDTH).to_be_bytes());
    assert_eq!(short_ihdr_body.len(), TRUNCATED_IHD_LEN);
    let short_jp2h = jp2_box(b"jp2h", &jp2_box(b"ihdr", &short_ihdr_body));
    let mut short_payload = CBEFF_HEADER.to_vec();
    short_payload.extend_from_slice(JP2_SIGNATURE_BOX);
    short_payload.extend_from_slice(&short_jp2h);
    assert!(
        parse_card_face_image(&refineid_ber::tlv(DG2_TAG, &short_payload).expect("dg2 tlv"))
            .is_none()
    );

    // JPEG SOF0 with wrong declared segment length for its component count is rejected.
    let mut bad_sof = standard_sof_body(TEST_WIDTH, TEST_HEIGHT);
    bad_sof[1] = bad_sof[1].saturating_sub(1);
    assert!(parse_card_face_image(&build_jpeg_dg2(&[], &bad_sof)).is_none());
}
