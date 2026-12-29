// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Bound each approved image to the explicit record that carries it.
//! ICAO Doc 9303 Part 10 sections 4.7.2 and 4.7.7.

use refineid_ber::{BerTlvAny, BerTlvIter};

use crate::DocumentImage;

const DG2: u16 = 0x75;
const DG7: u16 = 0x67;
const COUNT: u16 = 0x02;
const BIOMETRIC_GROUP: u16 = 0x7F61;
const BIOMETRIC_TEMPLATE: u16 = 0x7F60;
const FIRST_HEADER: u16 = 0xA1;
const BIOMETRIC_DATA: u16 = 0x5F2E;
const DISPLAYED_SIGNATURE: u16 = 0x5F43;

fn exact(bytes: &[u8], tag: u16) -> Option<&[u8]> {
    let item = BerTlvAny::parse_exact(bytes).ok()?;
    (item.tag() == tag).then_some(item.value())
}

fn take<'a>(items: &mut BerTlvIter<'a>, tag: u16) -> Option<&'a [u8]> {
    let item = items.next()?.ok()?;
    (item.tag() == tag).then_some(item.value())
}

/// An additional template is not part of the holder's first image.
fn first_record(bytes: &[u8], tag: u16) -> Option<&[u8]> {
    let mut items = BerTlvIter::new(bytes);
    let &[count] = take(&mut items, COUNT)? else {
        return None;
    };
    let first = take(&mut items, tag)?;
    for _ in 1..count {
        take(&mut items, tag)?;
    }
    (count != 0 && items.next().is_none()).then_some(first)
}

pub(super) fn signature(bytes: &[u8]) -> Option<DocumentImage> {
    let value = first_record(exact(bytes, DG7)?, DISPLAYED_SIGNATURE)?;
    encoded(value)
}

pub(super) fn portrait(bytes: &[u8]) -> Option<DocumentImage> {
    let group = exact(exact(bytes, DG2)?, BIOMETRIC_GROUP)?;
    let template = first_record(group, BIOMETRIC_TEMPLATE)?;
    let mut items = BerTlvIter::new(template);
    take(&mut items, FIRST_HEADER)?;
    let record = take(&mut items, BIOMETRIC_DATA)?;
    if items.next().is_some() {
        return None;
    }
    face_record(record)
}

// ISO/IEC 19794-5:2005 sections 5.4-5.7. Only the two-dimensional 010
// record layout is supported. Image data ends at its own block boundary.
const FACE_VERSION: &[u8] = b"FAC\x00010\0";
const FACIAL_INFORMATION: usize = 20;
const FEATURE_POINT: usize = 8;
const IMAGE_INFORMATION: usize = 12;
const JPEG: u8 = 0;
const JPEG_2000: u8 = 1;

fn length(bytes: &mut &[u8]) -> Option<usize> {
    let (field, rest) = bytes.split_first_chunk()?;
    *bytes = rest;
    usize::try_from(u32::from_be_bytes(*field)).ok()
}

fn face_record(record: &[u8]) -> Option<DocumentImage> {
    let mut data = record.strip_prefix(FACE_VERSION)?;
    if length(&mut data)? != record.len() {
        return None;
    }
    let (count, mut rest) = data.split_first_chunk()?;
    let mut first = None;
    for _ in 0..u16::from_be_bytes(*count) {
        let size = length(&mut &*rest)?;
        let (block, tail) = rest.split_at_checked(size)?;
        let image = face_block(block)?;
        first.get_or_insert(image);
        rest = tail;
    }
    if !rest.is_empty() {
        return None;
    }
    let (kind, bytes) = first?;
    let image = encoded(bytes)?;
    match (&image, kind) {
        (DocumentImage::Jpeg(_), JPEG) | (DocumentImage::Jpeg2000(_), JPEG_2000) => Some(image),
        _ => None,
    }
}

fn face_block(block: &[u8]) -> Option<(u8, &[u8])> {
    let (header, body) = block.split_first_chunk::<FACIAL_INFORMATION>()?;
    let [_, _, _, _, high, low, ..] = *header;
    let points = usize::from(u16::from_be_bytes([high, low]));
    let info = body.get(points.checked_mul(FEATURE_POINT)?..)?;
    let (metadata, image) = info.split_first_chunk::<IMAGE_INFORMATION>()?;
    let [_, kind, ..] = *metadata;
    (!image.is_empty()).then_some((kind, image))
}

// ISO/IEC 10918-1 SOI and EOI, ISO/IEC 15444-1 SOC/SIZ and EOC,
// and the complete JP2 signature box. Never search inside an envelope.
const JPEG_START: &[u8] = b"\xff\xd8\xff";
const J2K_START: &[u8] = b"\xff\x4f\xff\x51";
const END: &[u8] = b"\xff\xd9";
const JP2_SIGNATURE: &[u8] = b"\x00\x00\x00\x0cjP  \r\n\x87\n";

fn encoded(value: &[u8]) -> Option<DocumentImage> {
    if value.starts_with(JPEG_START) && value.ends_with(END) {
        return Some(DocumentImage::Jpeg(value.to_vec()));
    }
    if (value.starts_with(J2K_START) && value.ends_with(END))
        || (value.starts_with(JP2_SIGNATURE) && value.len() > JP2_SIGNATURE.len())
    {
        return Some(DocumentImage::Jpeg2000(value.to_vec()));
    }
    None
}

#[cfg(test)]
pub(super) mod tests;
