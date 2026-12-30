// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The end of central directory records, classic and `ZIP64`: where
//! the central directory sits and how many records it holds.

use crate::asic::SIGNATURE_END_OF_DIRECTORY;

use super::AsicSource;
use super::container::AsicReadError;
use super::zip::Cursor;

/// ZIP64 end of central directory record signature (APPNOTE 4.3.14).
pub(super) const SIGNATURE_ZIP64_END: u32 = 0x0606_4B50;

/// ZIP64 end of central directory locator signature (APPNOTE 4.3.15).
pub(super) const SIGNATURE_ZIP64_LOCATOR: u32 = 0x0706_4B50;

/// Shortest ZIP64 end of central directory record: signature, record
/// size, and the fixed fields through the central directory offset
/// (APPNOTE 4.3.14). An extensible data sector may follow.
const ZIP64_END_MIN_LEN: usize = 56;

/// Length of the ZIP64 end of central directory locator (APPNOTE 4.3.15).
pub(super) const ZIP64_LOCATOR_LEN: usize = 20;

/// Fixed part of the end of central directory record, signature
/// included (APPNOTE 4.3.16).
const END_OF_DIRECTORY_LEN: usize = 22;

/// Longest archive comment: its length field is 16 bits.
const MAX_ARCHIVE_COMMENT_LEN: usize = 0xFFFF;

/// A 16-bit field holding this value defers to a ZIP64 record
/// (APPNOTE 4.4.1.4).
pub(super) const ZIP64_MARKER_U16: u16 = u16::MAX;

/// A 32-bit field holding this value defers to a ZIP64 record.
pub(super) const ZIP64_MARKER_U32: u32 = u32::MAX;

/// The only disk number a single-volume archive carries.
pub(super) const SINGLE_DISK: u16 = 0;

/// Octets of a little-endian `u32`.
const U32_LEN: usize = 4;

/// Octets of a little-endian `u64`.
const U64_LEN: usize = 8;

/// Where the central directory sits, from the end record.
pub(super) struct EndOfDirectory {
    /// Where the central directory must end: the ZIP64 end record
    /// when one is present, otherwise the classic end record.
    pub(super) offset: u64,
    /// Number of central directory records.
    pub(super) count: u64,
    /// Offset of the first central directory record.
    pub(super) central_offset: u64,
}

/// Locate the end of central directory record, which must end exactly
/// at the end of the file, and check the geometry it declares.
///
/// An archive comment may itself contain the signature bytes, so a
/// candidate whose comment does not reach the end of the file is
/// skipped rather than refused.
pub(super) fn find_end_of_directory(source: &AsicSource) -> Result<EndOfDirectory, AsicReadError> {
    /// No candidate record ends the file.
    const MISSING: AsicReadError =
        AsicReadError::Malformed("no end of central directory record ends the file");
    /// A candidate record is cut short.
    const TRUNCATED: AsicReadError =
        AsicReadError::Malformed("truncated end of central directory record");
    /// The central directory geometry does not close.
    const GEOMETRY: AsicReadError =
        AsicReadError::Malformed("central directory does not end at the end record");
    let window = END_OF_DIRECTORY_LEN + MAX_ARCHIVE_COMMENT_LEN;
    let base = source.length.saturating_sub(window as u64);
    let tail = source.block(
        base,
        usize::try_from(source.length - base).map_err(|_| MISSING)?,
    )?;
    let bytes = tail.as_slice();
    let latest = bytes
        .len()
        .checked_sub(END_OF_DIRECTORY_LEN)
        .ok_or(MISSING)?;
    let earliest = latest.saturating_sub(MAX_ARCHIVE_COMMENT_LEN);
    for offset in (earliest..=latest).rev() {
        let mut cursor = Cursor::at(bytes, offset);
        if cursor.u32() != Some(SIGNATURE_END_OF_DIRECTORY) {
            continue;
        }
        let disk = cursor.u16().ok_or(TRUNCATED)?;
        let directory_disk = cursor.u16().ok_or(TRUNCATED)?;
        let count_on_disk = cursor.u16().ok_or(TRUNCATED)?;
        let count = cursor.u16().ok_or(TRUNCATED)?;
        let central_size = cursor.u32().ok_or(TRUNCATED)?;
        let central_offset = cursor.u32().ok_or(TRUNCATED)?;
        let comment_len = cursor.u16().ok_or(TRUNCATED)?;
        if cursor.position().checked_add(usize::from(comment_len)) != Some(bytes.len()) {
            continue;
        }
        let markers = count_on_disk == ZIP64_MARKER_U16
            || count == ZIP64_MARKER_U16
            || central_size == ZIP64_MARKER_U32
            || central_offset == ZIP64_MARKER_U32;
        let offset = base + offset as u64;
        let locator_at = offset.checked_sub(ZIP64_LOCATOR_LEN as u64);
        let locator_bytes = locator_at
            .map(|at| source.block(at, ZIP64_LOCATOR_LEN))
            .transpose()?
            .unwrap_or_default();
        let mut locator = Cursor::new(&locator_bytes);
        let locator_at = locator_at.filter(|_| locator.u32() == Some(SIGNATURE_ZIP64_LOCATOR));
        let Some(locator_at) = locator_at else {
            if markers {
                return Err(AsicReadError::Malformed("ZIP64 locator missing"));
            }
            if disk != SINGLE_DISK || directory_disk != SINGLE_DISK {
                return Err(AsicReadError::Unsupported("multi-volume archive"));
            }
            if count_on_disk != count {
                return Err(AsicReadError::Malformed("entry counts disagree"));
            }
            let central_offset = u64::from(central_offset);
            let central_size = u64::from(central_size);
            if central_offset.checked_add(central_size) != Some(offset) {
                return Err(GEOMETRY);
            }
            return Ok(EndOfDirectory {
                offset,
                count: u64::from(count),
                central_offset,
            });
        };
        // A ZIP64 locator sits immediately before the classic record,
        // whether the classic fields carry markers or a producer wrote
        // ZIP64 defensively for a small archive. The ZIP64 end record
        // it names must end exactly at the locator, and the central
        // directory exactly at that record: nothing hides between
        // them.
        let end_disk = locator.u32().ok_or(TRUNCATED)?;
        let end_offset = locator.u64().ok_or(TRUNCATED)?;
        let total_disks = locator.u32().ok_or(TRUNCATED)?;
        if end_disk != 0 || total_disks != 1 {
            return Err(AsicReadError::Unsupported("multi-volume archive"));
        }
        let fixed = source.block(end_offset, ZIP64_END_MIN_LEN)?;
        let mut end = Cursor::new(&fixed);
        if end.u32() != Some(SIGNATURE_ZIP64_END) {
            return Err(AsicReadError::Malformed(
                "ZIP64 locator does not name a ZIP64 end record",
            ));
        }
        let record_size = end.u64().ok_or(TRUNCATED)?;
        let record_len = record_size
            .checked_add((U32_LEN + U64_LEN) as u64)
            .filter(|len| *len >= ZIP64_END_MIN_LEN as u64)
            .ok_or(AsicReadError::Malformed("truncated ZIP64 end record"))?;
        if end_offset.checked_add(record_len) != Some(locator_at) {
            return Err(AsicReadError::Malformed(
                "ZIP64 end record does not end at its locator",
            ));
        }
        let _version_made_by = end.u16().ok_or(TRUNCATED)?;
        let _version_needed = end.u16().ok_or(TRUNCATED)?;
        let zip64_disk = end.u32().ok_or(TRUNCATED)?;
        let zip64_directory_disk = end.u32().ok_or(TRUNCATED)?;
        let zip64_count_on_disk = end.u64().ok_or(TRUNCATED)?;
        let zip64_count = end.u64().ok_or(TRUNCATED)?;
        let zip64_central_size = end.u64().ok_or(TRUNCATED)?;
        let zip64_central_offset = end.u64().ok_or(TRUNCATED)?;
        if zip64_disk != 0 || zip64_directory_disk != 0 {
            return Err(AsicReadError::Unsupported("multi-volume archive"));
        }
        if zip64_count_on_disk != zip64_count {
            return Err(AsicReadError::Malformed("entry counts disagree"));
        }
        // Every classic field that is not a marker must agree with
        // its ZIP64 counterpart, so two readers cannot see different
        // directories. A marker defers to the ZIP64 value.
        let classic_disks_agree = (disk == SINGLE_DISK || disk == ZIP64_MARKER_U16)
            && (directory_disk == SINGLE_DISK || directory_disk == ZIP64_MARKER_U16);
        let classic_agrees = classic_disks_agree
            && (count_on_disk == ZIP64_MARKER_U16
                || u64::from(count_on_disk) == zip64_count_on_disk)
            && (count == ZIP64_MARKER_U16 || u64::from(count) == zip64_count)
            && (central_size == ZIP64_MARKER_U32 || u64::from(central_size) == zip64_central_size)
            && (central_offset == ZIP64_MARKER_U32
                || u64::from(central_offset) == zip64_central_offset);
        if !classic_agrees {
            return Err(AsicReadError::Malformed(
                "classic and ZIP64 end records disagree",
            ));
        }
        if zip64_central_offset.checked_add(zip64_central_size) != Some(end_offset) {
            return Err(GEOMETRY);
        }
        return Ok(EndOfDirectory {
            offset: end_offset,
            count: zip64_count,
            central_offset: zip64_central_offset,
        });
    }
    Err(MISSING)
}
