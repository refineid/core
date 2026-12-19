// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ICAO 9303 EF.DG2 / ISO 19794-5 biometric facial portrait image parser and validator.

use refineid_ber::BerTlvAny;

/// Image format of the biometric facial portrait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    /// JPEG image (ISO/IEC 10918-1).
    Jpeg,
    /// JPEG 2000 image (ISO/IEC 15444-1).
    Jpeg2000,
}

/// A cardholder facial portrait extracted from EF.DG2.
///
/// Constructed only by [`parse_card_face_image`] after locating the image
/// stream inside the DG2 template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardFaceImage {
    format: ImageFormat,
    width_pixels: u16,
    height_pixels: u16,
    image_bytes: Vec<u8>,
}

impl CardFaceImage {
    /// Creates a `CardFaceImage` from fields extracted by [`parse_card_face_image`].
    #[must_use]
    const fn new(
        format: ImageFormat,
        width_pixels: u16,
        height_pixels: u16,
        image_bytes: Vec<u8>,
    ) -> Self {
        Self {
            format,
            width_pixels,
            height_pixels,
            image_bytes,
        }
    }

    /// Detected image format.
    #[must_use]
    pub const fn format(&self) -> ImageFormat {
        self.format
    }

    /// Width in pixels.
    #[must_use]
    pub const fn width(&self) -> u16 {
        self.width_pixels
    }

    /// Height in pixels.
    #[must_use]
    pub const fn height(&self) -> u16 {
        self.height_pixels
    }

    /// Encoded raw image bytes.
    #[must_use]
    pub fn image_bytes(&self) -> &[u8] {
        &self.image_bytes
    }

    /// Consumes the structure and returns the underlying image bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.image_bytes
    }
}

const DG2_TEMPLATE_TAG: u16 = 0x75;

const JPEG_HEADER_LEN: usize = 3;
const JP2_HEADER_LEN: usize = 8;
const JP2_BOX_HEADER_LEN: usize = 8;
const JP2_TAG_LEN: usize = 4;
const JPEG_SOI_LEN: usize = 2;
const JPEG_LENGTH_FIELD_LEN: usize = 2;

/// JPEG Start of Image marker prefix (ISO/IEC 10918-1 section B.2.1).
const JPEG_SOI_PREFIX: [u8; JPEG_HEADER_LEN] = [0xFF, 0xD8, 0xFF];
/// JP2 Signature box header (ISO/IEC 15444-1 section I.5.1).
const JP2_MAGIC_BOX: [u8; JP2_HEADER_LEN] = [0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20];

const JPEG_MARKER_LEAD: u8 = 0xFF;
const JPEG_MARKER_TEM: u8 = 0x01;
const JPEG_MARKER_RST0: u8 = 0xD0;
const JPEG_MARKER_RST7: u8 = 0xD7;
const JPEG_MARKER_SOI: u8 = 0xD8;
const JPEG_MARKER_SOF0: u8 = 0xC0;
const JPEG_MARKER_SOF2: u8 = 0xC2;
const JPEG_MARKER_SOS: u8 = 0xDA;
const JPEG_MARKER_EOI: u8 = 0xD9;

/// JP2 Header superbox type `jp2h` (ISO/IEC 15444-1 section I.5.3).
const JP2_HEADER_SUPERBOX_TAG: [u8; JP2_TAG_LEN] = *b"jp2h";
/// JP2 Image Header box type `ihdr` (ISO/IEC 15444-1 section I.5.3.1).
const JP2_IHDR_TAG: [u8; JP2_TAG_LEN] = *b"ihdr";
/// Extended-length box indicator (ISO/IEC 15444-1 section I.4).
const JP2_EXTENDED_LENGTH: u32 = 1;
/// Width of the 64-bit `XLBox` field following the 8-byte header when `LBox == 1`
/// (ISO/IEC 15444-1 section I.4).
const JP2_EXTENDED_LEN_BYTES: usize = 8;
/// Total header length of an extended-length JP2 box (`LBox` + `TBox` + `XLBox`).
const JP2_EXTENDED_HEADER_LEN: usize = JP2_BOX_HEADER_LEN + JP2_EXTENDED_LEN_BYTES;
/// Exact payload width of a JP2 `ihdr` box (ISO/IEC 15444-1 section I.5.3.1):
/// `HEIGHT(4) + WIDTH(4) + NC(2) + BPC(1) + C(1) + UnkC(1) + IPR(1)`.
const JP2_IHDR_BODY_LEN: usize = 14;
const JP2_IHDR_HEIGHT_OFFSET: usize = 0;
const JP2_IHDR_WIDTH_OFFSET: usize = 4;
const JP2_DIMENSION_BYTES: usize = 4;

/// Minimum SOF segment body after the 2-byte length: precision (1) + height (2)
/// + width (2) + component count `Nf` (1) (ISO/IEC 10918-1 section B.2.2).
const MIN_JPEG_SOF_BODY: usize = 6;
/// Minimum SOF segment `Lp` value (length field itself plus fixed body).
const MIN_JPEG_SOF_SEGMENT_LEN: usize = JPEG_LENGTH_FIELD_LEN + MIN_JPEG_SOF_BODY;
/// Offset of `Nf` (number of image components) in a JPEG SOF body (ISO/IEC 10918-1 section B.2.2).
const JPEG_SOF_COMPONENTS_OFFSET: usize = 5;
/// Bytes per component descriptor in a JPEG SOF segment (`Ci`, `Hi/Vi`, `Tqi`).
const JPEG_BYTES_PER_COMPONENT: usize = 3;

const JPEG_SOF_HEIGHT_OFFSET: usize = 1;
const JPEG_SOF_WIDTH_OFFSET: usize = 3;

/// Parses and validates a cardholder facial image from EF.DG2 raw bytes.
///
/// Handles CBEFF/BHT encapsulation, locates the format stream, parses and validates
/// container dimensions, and returns a typed [`CardFaceImage`]. Returns `None`
/// when the wrapper has trailing bytes, no supported image stream is found, or
/// non-zero dimensions fitting in `u16` cannot be parsed.
#[must_use]
pub fn parse_card_face_image(dg2_bytes: &[u8]) -> Option<CardFaceImage> {
    let tlv = BerTlvAny::parse_exact(dg2_bytes).ok()?;
    if tlv.tag() != DG2_TEMPLATE_TAG {
        return None;
    }
    let value = tlv.value();

    if let Some(offset) = find_subsequence(value, &JPEG_SOI_PREFIX)
        && let Some(raw_jpeg) = value.get(offset..)
        && let Some((width, height)) = parse_jpeg_dimensions(raw_jpeg)
    {
        return Some(CardFaceImage::new(
            ImageFormat::Jpeg,
            width,
            height,
            raw_jpeg.to_vec(),
        ));
    }

    if let Some(offset) = find_subsequence(value, &JP2_MAGIC_BOX)
        && let Some(raw_jp2) = value.get(offset..)
        && let Some((width, height)) = parse_jp2_dimensions(raw_jp2)
    {
        return Some(CardFaceImage::new(
            ImageFormat::Jpeg2000,
            width,
            height,
            raw_jp2.to_vec(),
        ));
    }

    None
}

/// Parses JPEG frame headers (SOF0 or SOF2) to extract non-zero dimensions.
fn parse_jpeg_dimensions(jpeg_bytes: &[u8]) -> Option<(u16, u16)> {
    let mut i = JPEG_SOI_LEN;
    while let Some(&lead) = jpeg_bytes.get(i) {
        if lead != JPEG_MARKER_LEAD {
            i = i.checked_add(1)?;
            continue;
        }
        while jpeg_bytes.get(i) == Some(&JPEG_MARKER_LEAD) {
            i = i.checked_add(1)?;
        }
        let marker = *jpeg_bytes.get(i)?;
        i = i.checked_add(1)?;

        if marker == JPEG_MARKER_SOS || marker == JPEG_MARKER_EOI {
            break;
        }
        if marker == JPEG_MARKER_TEM
            || marker == JPEG_MARKER_SOI
            || (JPEG_MARKER_RST0..=JPEG_MARKER_RST7).contains(&marker)
        {
            continue;
        }

        let len_bytes: [u8; JPEG_LENGTH_FIELD_LEN] = jpeg_bytes
            .get(i..i.checked_add(JPEG_LENGTH_FIELD_LEN)?)?
            .try_into()
            .ok()?;
        let len = usize::from(u16::from_be_bytes(len_bytes));
        if len < JPEG_LENGTH_FIELD_LEN {
            return None;
        }
        let segment_end = i.checked_add(len)?;
        if segment_end > jpeg_bytes.len() {
            return None;
        }

        if marker == JPEG_MARKER_SOF0 || marker == JPEG_MARKER_SOF2 {
            if len < MIN_JPEG_SOF_SEGMENT_LEN {
                return None;
            }
            let body_start = i.checked_add(JPEG_LENGTH_FIELD_LEN)?;
            let body = jpeg_bytes.get(body_start..segment_end)?;
            let component_count = usize::from(*body.get(JPEG_SOF_COMPONENTS_OFFSET)?);
            let expected_len = MIN_JPEG_SOF_SEGMENT_LEN
                .checked_add(component_count.checked_mul(JPEG_BYTES_PER_COMPONENT)?)?;
            if component_count == 0 || len != expected_len {
                return None;
            }
            let height_bytes: [u8; JPEG_LENGTH_FIELD_LEN] = body
                .get(JPEG_SOF_HEIGHT_OFFSET..JPEG_SOF_HEIGHT_OFFSET + JPEG_LENGTH_FIELD_LEN)?
                .try_into()
                .ok()?;
            let width_bytes: [u8; JPEG_LENGTH_FIELD_LEN] = body
                .get(JPEG_SOF_WIDTH_OFFSET..JPEG_SOF_WIDTH_OFFSET + JPEG_LENGTH_FIELD_LEN)?
                .try_into()
                .ok()?;
            let height = u16::from_be_bytes(height_bytes);
            let width = u16::from_be_bytes(width_bytes);
            return (width > 0 && height > 0).then_some((width, height));
        }

        i = segment_end;
    }
    None
}

/// Walks JP2 boxes (`jp2h` superbox -> `ihdr`) per ISO/IEC 15444-1 section I.5
/// to extract non-zero dimensions fitting in `u16`.
fn parse_jp2_dimensions(jp2_bytes: &[u8]) -> Option<(u16, u16)> {
    let jp2h_body = find_jp2_box(jp2_bytes, JP2_HEADER_SUPERBOX_TAG)?;
    let ihdr_body = find_jp2_box(jp2h_body, JP2_IHDR_TAG)?;
    if ihdr_body.len() != JP2_IHDR_BODY_LEN {
        return None;
    }
    let h_bytes: [u8; JP2_DIMENSION_BYTES] = ihdr_body
        .get(JP2_IHDR_HEIGHT_OFFSET..JP2_IHDR_HEIGHT_OFFSET + JP2_DIMENSION_BYTES)?
        .try_into()
        .ok()?;
    let w_bytes: [u8; JP2_DIMENSION_BYTES] = ihdr_body
        .get(JP2_IHDR_WIDTH_OFFSET..JP2_IHDR_WIDTH_OFFSET + JP2_DIMENSION_BYTES)?
        .try_into()
        .ok()?;

    let height = u16::try_from(u32::from_be_bytes(h_bytes)).ok()?;
    let width = u16::try_from(u32::from_be_bytes(w_bytes)).ok()?;
    (width > 0 && height > 0).then_some((width, height))
}

/// Walks sequential ISO/IEC 15444-1 boxes and returns the body of the first
/// box matching `target_type`.
fn find_jp2_box(mut bytes: &[u8], target_type: [u8; JP2_TAG_LEN]) -> Option<&[u8]> {
    while !bytes.is_empty() {
        let header = bytes.get(..JP2_BOX_HEADER_LEN)?;
        let len_bytes: [u8; JP2_TAG_LEN] = header.get(..JP2_TAG_LEN)?.try_into().ok()?;
        let box_type: [u8; JP2_TAG_LEN] = header.get(JP2_TAG_LEN..)?.try_into().ok()?;
        let box_len_u32 = u32::from_be_bytes(len_bytes);
        let body = if box_len_u32 == JP2_EXTENDED_LENGTH {
            let xl_bytes: [u8; JP2_EXTENDED_LEN_BYTES] = bytes
                .get(JP2_BOX_HEADER_LEN..JP2_EXTENDED_HEADER_LEN)?
                .try_into()
                .ok()?;
            let box_len = usize::try_from(u64::from_be_bytes(xl_bytes)).ok()?;
            if box_len < JP2_EXTENDED_HEADER_LEN || box_len > bytes.len() {
                return None;
            }
            let body = bytes.get(JP2_EXTENDED_HEADER_LEN..box_len)?;
            bytes = bytes.get(box_len..)?;
            body
        } else if box_len_u32 == 0 {
            let body = bytes.get(JP2_BOX_HEADER_LEN..)?;
            bytes = &[];
            body
        } else {
            let box_len = usize::try_from(box_len_u32).ok()?;
            if box_len < JP2_BOX_HEADER_LEN || box_len > bytes.len() {
                return None;
            }
            let body = bytes.get(JP2_BOX_HEADER_LEN..box_len)?;
            bytes = bytes.get(box_len..)?;
            body
        };
        if box_type == target_type {
            return Some(body);
        }
    }
    None
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() {
        return None;
    }
    (0..=(haystack.len() - needle.len())).find(|&i| &haystack[i..i + needle.len()] == needle)
}

#[cfg(test)]
mod tests;
