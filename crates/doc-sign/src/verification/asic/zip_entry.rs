// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local ZIP entry headers, extra fields, path validation, and decompression.

use refineid_digest::{Sha256, Sha384, Sha512};
use sha2::Digest as _;

use crate::asic::{METHOD_STORED, SIGNATURE_LOCAL_HEADER};

use super::AsicSource;
use super::container::{AsicReadError, DataFile, Entry};
use super::stream::Payload;
use super::zip::{CentralRecord, Cursor, LocatedEntry, is_metadata_name};
use super::zip_end::ZIP64_MARKER_U32;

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
/// extractor another name. Returns the ZIP64 extended information
/// record's data when one is present; a second one is malformed,
/// since two readers could pick different values.
pub(super) fn plain_extra_field(extra: &[u8]) -> Result<Option<&[u8]>, AsicReadError> {
    /// The extra field is not a sequence of records.
    const MALFORMED: AsicReadError = AsicReadError::Malformed("malformed extra field");
    let mut cursor = Cursor::new(extra);
    let mut zip64 = None;
    while cursor.position() < extra.len() {
        let id = cursor.u16().ok_or(MALFORMED)?;
        let size = cursor.u16().ok_or(MALFORMED)?;
        let data = cursor.take(usize::from(size)).ok_or(MALFORMED)?;
        match id {
            EXTRA_ZIP64 => {
                if zip64.replace(data).is_some() {
                    return Err(MALFORMED);
                }
            }
            EXTRA_UNICODE_PATH => {
                return Err(AsicReadError::Unsupported("Unicode Path extra field"));
            }
            EXTRA_UNICODE_COMMENT => {
                return Err(AsicReadError::Unsupported("Unicode Comment extra field"));
            }
            _ => {}
        }
    }
    Ok(zip64)
}

/// APPNOTE 4.5.3. Central records carry only marked fields. A local
/// extra carries both sizes, including any repeated classic value.
pub(super) fn resolve_zip64_fields<const N: usize>(
    data: Option<&[u8]>,
    fields: &[(bool, u64); N],
) -> Result<[u64; N], AsicReadError> {
    /// The ZIP64 record contradicts or omits a field it must carry.
    const DISAGREES: AsicReadError =
        AsicReadError::Malformed("ZIP64 extra field disagrees with its header");
    /// Fields in a central record's ZIP64 record, the disk number
    /// last and 32-bit (APPNOTE 4.5.3).
    const CENTRAL_FIELDS: usize = 4;
    let mut resolved = [0_u64; N];
    for (slot, (_marker, classic)) in resolved.iter_mut().zip(fields) {
        *slot = *classic;
    }
    let Some(data) = data else {
        if fields.iter().any(|(marker, _classic)| *marker) {
            return Err(AsicReadError::Malformed("ZIP64 extra field missing"));
        }
        return Ok(resolved);
    };
    let mut cursor = Cursor::new(data);
    for (index, (marker, classic)) in fields.iter().enumerate() {
        if N == CENTRAL_FIELDS && !marker {
            continue;
        }
        let value = if index + 1 == N && N == CENTRAL_FIELDS {
            cursor.u32().map(u64::from)
        } else {
            cursor.u64()
        }
        .ok_or(DISAGREES)?;
        if !marker && value != *classic {
            return Err(DISAGREES);
        }
        resolved[index] = value;
    }
    if cursor.position() != data.len() || data.is_empty() {
        return Err(DISAGREES);
    }
    Ok(resolved)
}

/// The entry name as a plain relative path: UTF-8, not absolute, no
/// backslash or control character, every component non-empty and
/// neither `.` nor `..`. `Ok(None)` for a directory entry, which an
/// archiver may list and which carries no file.
fn plain_entry_name(name: &str) -> Result<bool, AsicReadError> {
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
        None => (name, false),
    };
    for component in path.split(ENTRY_SEPARATOR) {
        if component.is_empty() || component == CURRENT_DIRECTORY || component == PARENT_DIRECTORY {
            return Err(AsicReadError::Malformed("entry name is not a plain path"));
        }
    }
    Ok(directory)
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
    /// Stored length as stored, zero when a data descriptor carries
    /// it and the ZIP64 marker when the extra field does.
    compressed: u32,
    /// Decompressed length as stored, likewise.
    uncompressed: u32,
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
            compressed,
            uncompressed,
            name_len: usize::from(name_len),
            extra_len: usize::from(extra_len),
        })
    }
}

pub(super) struct LocalEntry {
    record: CentralRecord,
    payload: Payload,
    directory: bool,
    stored_plain: bool,
}

/// Match each local record against its central declaration before inflation.
pub(super) fn read_local_entry(
    source: &AsicSource,
    record: CentralRecord,
) -> Result<(LocalEntry, u64), AsicReadError> {
    /// Fixed local header, APPNOTE 4.3.7.
    const HEADER: usize = 30;
    let fixed = source.block(record.local_offset, HEADER)?;
    let mut cursor = Cursor::new(&fixed);
    if cursor.u32() != Some(SIGNATURE_LOCAL_HEADER) {
        return Err(AsicReadError::Malformed(
            "central directory names an offset that is not a local header",
        ));
    }
    let header =
        LocalHeader::read(&mut cursor).ok_or(AsicReadError::Malformed("truncated local header"))?;
    let name_at = record.local_offset + HEADER as u64;
    let name_bytes = source.block(name_at, header.name_len)?;
    let extra_at = name_at + header.name_len as u64;
    let extra = source.block(extra_at, header.extra_len)?;
    if header.flags & (FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION) != 0 {
        return Err(AsicReadError::Unsupported("encrypted entry"));
    }
    let descriptor = header.flags & FLAG_DATA_DESCRIPTOR != 0;
    // The local ZIP64 record carries the uncompressed size first,
    // then the compressed size (APPNOTE 4.5.3). With a data
    // descriptor the classic fields may instead be zero, which the
    // resolver would read as a value, so a zero classic size beside
    // a descriptor defers to the extra field or the central record.
    let zip64_data = plain_extra_field(&extra)?;
    let local_fields = [
        (
            header.uncompressed == ZIP64_MARKER_U32
                || (descriptor && header.uncompressed == 0 && zip64_data.is_some()),
            u64::from(header.uncompressed),
        ),
        (
            header.compressed == ZIP64_MARKER_U32
                || (descriptor && header.compressed == 0 && zip64_data.is_some()),
            u64::from(header.compressed),
        ),
    ];
    let [local_uncompressed, local_compressed] = resolve_zip64_fields(zip64_data, &local_fields)?;
    // Bit 3 permits zero placeholders until the descriptor.
    let size_agrees = |local: u64, central: u64| local == central || (descriptor && local == 0);
    let sizes_agree = size_agrees(local_compressed, record.compressed_len)
        && size_agrees(local_uncompressed, record.uncompressed_len);
    let crc_agrees = header.crc == record.crc || (descriptor && header.crc == 0);
    if header.flags != record.flags
        || header.method != record.method
        || !crc_agrees
        || !sizes_agree
        || name_bytes != record.name.as_bytes()
    {
        return Err(AsicReadError::Malformed(
            "central directory and local header disagree",
        ));
    }
    let range = source.range(extra_at + header.extra_len as u64, record.compressed_len)?;
    let payload = Payload::new(range, header.method, record.uncompressed_len, record.crc)?;
    let after = if descriptor {
        read_data_descriptor(
            source,
            range.end(),
            &record,
            zip64_data.is_some() || record.wide_sizes,
        )?
    } else {
        range.end()
    };
    let directory = plain_entry_name(&record.name)?;
    if directory && record.uncompressed_len != 0 {
        return Err(AsicReadError::Malformed("directory entry with content"));
    }
    if !directory && record.directory_attribute {
        return Err(AsicReadError::Malformed(
            "directory attribute on a file entry",
        ));
    }
    let stored_plain = header.method == METHOD_STORED && extra.is_empty() && !record.has_extra;
    Ok((
        LocalEntry {
            record,
            payload,
            directory,
            stored_plain,
        },
        after,
    ))
}

impl LocalEntry {
    pub(super) fn digest(self, source: &AsicSource) -> Result<Option<LocatedEntry>, AsicReadError> {
        let payload = self.payload;
        let name = self.record.name;
        if self.directory {
            payload.feed(source, |_| {})?;
            return Ok(None);
        }
        if is_metadata_name(&name) {
            return Ok(Some(LocatedEntry::Metadata {
                entry: Entry::read(name, source, payload)?,
                local_offset: self.record.local_offset,
                stored_plain: self.stored_plain,
            }));
        }
        let mut sha256 = sha2::Sha256::new();
        let mut sha384 = sha2::Sha384::new();
        let mut sha512 = sha2::Sha512::new();
        payload.feed(source, |chunk| {
            sha256.update(chunk);
            sha384.update(chunk);
            sha512.update(chunk);
        })?;
        Ok(Some(LocatedEntry::Data(DataFile {
            name,
            payload,
            sha256: Sha256::from_bytes(sha256.finalize().into()),
            sha384: Sha384::from_bytes(sha384.finalize().into()),
            sha512: Sha512::from_bytes(sha512.finalize().into()),
        })))
    }
}

/// Read the data descriptor after an entry's data (APPNOTE 4.3.9): an
/// optional signature, the CRC-32 and both sizes, which must equal the
/// central record's.
fn read_data_descriptor(
    source: &AsicSource,
    offset: u64,
    record: &CentralRecord,
    wide_sizes: bool,
) -> Result<u64, AsicReadError> {
    /// APPNOTE 4.3.9: signature, CRC and two ZIP64 sizes.
    const MAX_DESCRIPTOR: usize = 24;
    let bytes = source.block(offset, MAX_DESCRIPTOR)?;
    let mut cursor = Cursor::new(&bytes);
    /// The descriptor is cut short or disagrees with the record.
    const DISAGREES: AsicReadError =
        AsicReadError::Malformed("data descriptor disagrees with the central directory");
    let mut probe = Cursor::at(cursor.bytes, cursor.position());
    if probe.u32() == Some(SIGNATURE_DATA_DESCRIPTOR) {
        cursor.u32().ok_or(DISAGREES)?;
    }
    let crc = cursor.u32().ok_or(DISAGREES)?;
    // ZIP64 sizes in either header widen the descriptor. An offset alone does not.
    let (compressed, uncompressed) = if wide_sizes {
        (
            cursor.u64().ok_or(DISAGREES)?,
            cursor.u64().ok_or(DISAGREES)?,
        )
    } else {
        (
            u64::from(cursor.u32().ok_or(DISAGREES)?),
            u64::from(cursor.u32().ok_or(DISAGREES)?),
        )
    };
    if crc != record.crc
        || compressed != record.compressed_len
        || uncompressed != record.uncompressed_len
    {
        return Err(DISAGREES);
    }
    Ok(offset + cursor.position() as u64)
}
