// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local ZIP entry headers, extra fields, path validation, and decompression.

use crate::asic::{METHOD_STORED, SIGNATURE_LOCAL_HEADER, crc32};

use super::container::{AsicReadError, Entry};
use super::zip::{CentralRecord, Cursor, LocalExtent, LocatedEntry};

/// Data descriptor signature, which may precede one (APPNOTE 4.3.9.3).
pub(super) const SIGNATURE_DATA_DESCRIPTOR: u32 = 0x0807_4B50;

/// General-purpose bit 0: the entry is encrypted (APPNOTE 4.4.4).
pub(super) const FLAG_ENCRYPTED: u16 = 0x0001;

/// General-purpose bit 3: CRC and sizes follow the data in a data
/// descriptor (APPNOTE 4.4.4).
pub(super) const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;

/// General-purpose bit 6: strong encryption (APPNOTE 4.4.4).
const FLAG_STRONG_ENCRYPTION: u16 = 0x0040;

/// Compression method 8: deflated (APPNOTE 4.4.5).
pub(super) const METHOD_DEFLATED: u16 = 8;

/// Extra field header id of the ZIP64 extended information (APPNOTE
/// 4.5.3).
pub(super) const EXTRA_ZIP64: u16 = 0x0001;

/// Extra field header id of the Info-ZIP Unicode Comment (APPNOTE
/// 4.6.8).
const EXTRA_UNICODE_COMMENT: u16 = 0x6375;

/// Extra field header id of the Info-ZIP Unicode Path (APPNOTE 4.6.9),
/// which would give an extractor another name.
pub(super) const EXTRA_UNICODE_PATH: u16 = 0x7075;

/// Path separator inside an archive (APPNOTE 4.4.17.1).
pub(super) const ENTRY_SEPARATOR: char = '/';

/// The separator an archive name must not use (APPNOTE 4.4.17.1).
const FORBIDDEN_SEPARATOR: char = '\\';

/// A path component naming the directory itself.
const CURRENT_DIRECTORY: &str = ".";

/// A path component naming the parent directory.
const PARENT_DIRECTORY: &str = "..";

/// Walk an extra field as the (id, size, data) records APPNOTE 4.5.1
/// defines, refusing a malformed one and any that would give an
/// extractor another name or size.
pub(super) fn require_plain_extra_field(extra: &[u8]) -> Result<(), AsicReadError> {
    /// The extra field is not a sequence of records.
    const MALFORMED: AsicReadError = AsicReadError::Malformed("malformed extra field");
    let mut cursor = Cursor::new(extra);
    while cursor.position() < extra.len() {
        let id = cursor.u16().ok_or(MALFORMED)?;
        let size = cursor.u16().ok_or(MALFORMED)?;
        cursor.take(usize::from(size)).ok_or(MALFORMED)?;
        match id {
            EXTRA_ZIP64 => return Err(AsicReadError::Unsupported("ZIP64")),
            EXTRA_UNICODE_PATH => {
                return Err(AsicReadError::Unsupported("Unicode Path extra field"));
            }
            EXTRA_UNICODE_COMMENT => {
                return Err(AsicReadError::Unsupported("Unicode Comment extra field"));
            }
            _ => {}
        }
    }
    Ok(())
}

/// The entry name as a plain relative path: UTF-8, not absolute, no
/// backslash or control character, every component non-empty and
/// neither `.` nor `..`. `Ok(None)` for a directory entry, which an
/// archiver may list and which carries no file.
fn plain_entry_name(name: &[u8]) -> Result<Option<String>, AsicReadError> {
    let name = String::from_utf8(name.to_vec())
        .map_err(|_ignored| AsicReadError::Malformed("entry name is not UTF-8"))?;
    if name.is_empty() {
        return Err(AsicReadError::Malformed("empty entry name"));
    }
    if name.starts_with(ENTRY_SEPARATOR) {
        return Err(AsicReadError::Malformed("absolute entry name"));
    }
    if name.contains(FORBIDDEN_SEPARATOR) {
        return Err(AsicReadError::Malformed("backslash in an entry name"));
    }
    if name.chars().any(char::is_control) {
        return Err(AsicReadError::Malformed(
            "control character in an entry name",
        ));
    }
    let (path, directory) = match name.strip_suffix(ENTRY_SEPARATOR) {
        Some(path) => (path, true),
        None => (name.as_str(), false),
    };
    for component in path.split(ENTRY_SEPARATOR) {
        if component.is_empty() || component == CURRENT_DIRECTORY || component == PARENT_DIRECTORY {
            return Err(AsicReadError::Malformed("entry name is not a plain path"));
        }
    }
    Ok((!directory).then_some(name))
}

/// The local header fields a reader compares with the central record
/// (APPNOTE 4.3.7).
struct LocalHeader {
    /// General-purpose flags.
    flags: u16,
    /// Compression method.
    method: u16,
    /// CRC-32, zero when a data descriptor carries it.
    crc: u32,
    /// Stored length, zero when a data descriptor carries it.
    compressed_len: usize,
    /// Decompressed length, zero when a data descriptor carries it.
    uncompressed_len: usize,
    /// Name length.
    name_len: usize,
    /// Extra field length.
    extra_len: usize,
}

impl LocalHeader {
    /// Read one header past its signature.
    fn read(cursor: &mut Cursor<'_>) -> Option<Self> {
        let _version_needed = cursor.u16()?;
        let flags = cursor.u16()?;
        let method = cursor.u16()?;
        let _modification_time = cursor.u16()?;
        let _modification_date = cursor.u16()?;
        let crc = cursor.u32()?;
        let compressed = cursor.u32()?;
        let uncompressed = cursor.u32()?;
        let name_len = cursor.u16()?;
        let extra_len = cursor.u16()?;
        Some(Self {
            flags,
            method,
            crc,
            compressed_len: usize::try_from(compressed).ok()?,
            uncompressed_len: usize::try_from(uncompressed).ok()?,
            name_len: usize::from(name_len),
            extra_len: usize::from(extra_len),
        })
    }
}

/// Read the local entry a central record points at, requiring the two
/// to agree on everything that decides what the entry is. `None` for a
/// directory entry.
pub(super) fn read_local_entry(
    bytes: &[u8],
    record: &CentralRecord,
) -> Result<(Option<LocatedEntry>, LocalExtent), AsicReadError> {
    let mut cursor = Cursor::at(bytes, record.local_offset);
    if cursor.u32() != Some(SIGNATURE_LOCAL_HEADER) {
        return Err(AsicReadError::Malformed(
            "central directory names an offset that is not a local header",
        ));
    }
    let header =
        LocalHeader::read(&mut cursor).ok_or(AsicReadError::Malformed("truncated local header"))?;
    let name_bytes = cursor
        .take(header.name_len)
        .ok_or(AsicReadError::Malformed("truncated entry name"))?;
    let extra = cursor
        .take(header.extra_len)
        .ok_or(AsicReadError::Malformed("truncated extra field"))?;
    if header.flags & (FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION) != 0 {
        return Err(AsicReadError::Unsupported("encrypted entry"));
    }
    let descriptor = header.flags & FLAG_DATA_DESCRIPTOR != 0;
    // With a data descriptor the local header may carry zeros where the
    // CRC and sizes go; the central record and the descriptor carry
    // them (APPNOTE 4.4.4 bit 3).
    let sizes_agree = if descriptor {
        (header.crc == 0 || header.crc == record.crc)
            && (header.compressed_len == 0 || header.compressed_len == record.compressed_len)
            && (header.uncompressed_len == 0 || header.uncompressed_len == record.uncompressed_len)
    } else {
        header.crc == record.crc
            && header.compressed_len == record.compressed_len
            && header.uncompressed_len == record.uncompressed_len
    };
    if header.flags != record.flags
        || header.method != record.method
        || !sizes_agree
        || name_bytes != record.name.as_slice()
    {
        return Err(AsicReadError::Malformed(
            "central directory and local header disagree",
        ));
    }
    require_plain_extra_field(extra)?;
    let stored = cursor
        .take(record.compressed_len)
        .ok_or(AsicReadError::Malformed("truncated entry data"))?;
    if descriptor {
        read_data_descriptor(&mut cursor, record)?;
    }
    let extent = LocalExtent::new(record.local_offset, cursor.position());
    let Some(name) = plain_entry_name(&record.name)? else {
        if record.uncompressed_len != 0 {
            return Err(AsicReadError::Malformed("directory entry with content"));
        }
        return Ok((None, extent));
    };
    if record.directory_attribute {
        return Err(AsicReadError::Malformed(
            "directory attribute on a file entry",
        ));
    }
    let content = match header.method {
        METHOD_STORED => stored.to_vec(),
        METHOD_DEFLATED => {
            miniz_oxide::inflate::decompress_to_vec_with_limit(stored, record.uncompressed_len)
                .map_err(|_ignored| {
                    AsicReadError::Malformed("deflated data does not inflate to its size")
                })?
        }
        _ => return Err(AsicReadError::Unsupported("compression method")),
    };
    if content.len() != record.uncompressed_len {
        return Err(AsicReadError::Malformed(
            "entry size does not match its header",
        ));
    }
    if crc32(&content) != record.crc {
        return Err(AsicReadError::Malformed(
            "entry data does not match its CRC-32",
        ));
    }
    let stored_plain = header.method == METHOD_STORED && extra.is_empty() && !record.has_extra;
    Ok((
        Some(LocatedEntry {
            entry: Entry { name, content },
            local_offset: record.local_offset,
            stored_plain,
        }),
        extent,
    ))
}

/// Read the data descriptor after an entry's data (APPNOTE 4.3.9): an
/// optional signature, the CRC-32 and both sizes, which must equal the
/// central record's.
fn read_data_descriptor(
    cursor: &mut Cursor<'_>,
    record: &CentralRecord,
) -> Result<(), AsicReadError> {
    /// The descriptor is cut short or disagrees with the record.
    const DISAGREES: AsicReadError =
        AsicReadError::Malformed("data descriptor disagrees with the central directory");
    let mut probe = Cursor::at(cursor.bytes, cursor.position());
    if probe.u32() == Some(SIGNATURE_DATA_DESCRIPTOR) {
        cursor.u32().ok_or(DISAGREES)?;
    }
    let crc = cursor.u32().ok_or(DISAGREES)?;
    let compressed = cursor.u32().ok_or(DISAGREES)?;
    let uncompressed = cursor.u32().ok_or(DISAGREES)?;
    if crc != record.crc
        || usize::try_from(compressed).ok() != Some(record.compressed_len)
        || usize::try_from(uncompressed).ok() != Some(record.uncompressed_len)
    {
        return Err(DISAGREES);
    }
    Ok(())
}
