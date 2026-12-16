// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Archive-level ZIP reading: end record, central directory, and tiling.

use std::collections::HashSet;

use crate::asic::{SIGNATURE_CENTRAL_HEADER, SIGNATURE_END_OF_DIRECTORY, SIGNATURE_LOCAL_HEADER};

use super::container::{AsicReadError, Entry};
use super::zip_entry::{read_local_entry, require_plain_extra_field};

/// ZIP64 end of central directory locator signature (APPNOTE 4.3.15).
pub(super) const SIGNATURE_ZIP64_LOCATOR: u32 = 0x0706_4B50;

/// Length of the ZIP64 end of central directory locator (APPNOTE 4.3.15).
pub(super) const ZIP64_LOCATOR_LEN: usize = 20;

/// Fixed part of the end of central directory record, signature
/// included (APPNOTE 4.3.16).
const END_OF_DIRECTORY_LEN: usize = 22;

/// Longest archive comment: its length field is 16 bits.
const MAX_ARCHIVE_COMMENT_LEN: usize = 0xFFFF;

/// A 16-bit field holding this value defers to a ZIP64 record
/// (APPNOTE 4.4.1.4).
const ZIP64_MARKER_U16: u16 = u16::MAX;

/// A 32-bit field holding this value defers to a ZIP64 record.
const ZIP64_MARKER_U32: u32 = u32::MAX;

/// The only disk number a single-volume archive carries.
const SINGLE_DISK: u16 = 0;

/// Shift to the host-dependent upper half of the external attributes,
/// where a Unix archiver stores the file mode (APPNOTE 4.4.15).
pub(super) const UNIX_MODE_SHIFT: u32 = 16;

/// `S_IFMT`: the file-type bits of a Unix mode (POSIX `<sys/stat.h>`).
const UNIX_FILE_TYPE_MASK: u32 = 0o170_000;

/// `S_IFREG`: the regular-file type.
pub(super) const UNIX_REGULAR_FILE: u32 = 0o100_000;

/// `S_IFDIR`: the directory type.
pub(super) const UNIX_DIRECTORY: u32 = 0o040_000;

/// `S_IFLNK`: the symbolic-link type.
pub(super) const UNIX_SYMBOLIC_LINK: u32 = 0o120_000;

/// The file-type bits of an archive that records no Unix mode.
const UNIX_NO_TYPE: u32 = 0;

/// MS-DOS directory attribute, in the low byte of the external
/// attributes (APPNOTE 4.4.15).
pub(super) const DOS_DIRECTORY_ATTRIBUTE: u32 = 0x10;

/// Most entries a container may carry.
const MAX_ENTRIES: usize = 4096;

/// Most decompressed bytes in the whole container: 512 MiB.
const MAX_TOTAL_BYTES: usize = 512 << 20;

/// Octets of a little-endian `u16`.
const U16_LEN: usize = 2;

/// Octets of a little-endian `u32`.
const U32_LEN: usize = 4;

/// One file entry with the facts about its placement that the
/// `mimetype` rules consult.
pub(super) struct LocatedEntry {
    /// The entry.
    pub(super) entry: Entry,
    /// Offset of its local header.
    pub(super) local_offset: usize,
    /// Whether it is stored uncompressed with no extra field in either
    /// header.
    pub(super) stored_plain: bool,
}

/// Where the central directory sits, from the end record.
struct EndOfDirectory {
    /// Offset of the end record: where the central directory must end.
    offset: usize,
    /// Number of central directory records.
    count: usize,
    /// Offset of the first central directory record.
    central_offset: usize,
}

/// One central directory record.
pub(super) struct CentralRecord {
    /// General-purpose flags.
    pub(super) flags: u16,
    /// Compression method.
    pub(super) method: u16,
    /// CRC-32 of the uncompressed data.
    pub(super) crc: u32,
    /// Stored length.
    pub(super) compressed_len: usize,
    /// Decompressed length.
    pub(super) uncompressed_len: usize,
    /// Entry name as stored.
    pub(super) name: Vec<u8>,
    /// Whether the record carries an extra field.
    pub(super) has_extra: bool,
    /// Whether the external attributes declare a directory.
    pub(super) directory_attribute: bool,
    /// Offset of the local file header.
    pub(super) local_offset: usize,
}

/// The archive extent one local entry occupies.
pub(super) struct LocalExtent {
    /// The local header's offset.
    start: usize,
    /// One past the data, or the data descriptor.
    end: usize,
}

impl LocalExtent {
    /// Record an extent spanning `[start, end)`.
    pub(super) const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }
}

/// Whether `file` starts with a ZIP local file header, as every `ASiC`
/// container does (`ETSI EN 319 162-1` clause A.1).
pub(crate) fn starts_as_zip(file: &[u8]) -> bool {
    Cursor::new(file).u32() == Some(SIGNATURE_LOCAL_HEADER)
}

/// Read every entry the central directory lists.
pub(super) fn read_zip(bytes: &[u8]) -> Result<Vec<LocatedEntry>, AsicReadError> {
    if Cursor::new(bytes).u32() != Some(SIGNATURE_LOCAL_HEADER) {
        return Err(AsicReadError::NotAZip);
    }
    let end = find_end_of_directory(bytes)?;
    let records = read_central_directory(bytes, &end)?;
    let mut entries = Vec::with_capacity(records.len());
    let mut extents = Vec::with_capacity(records.len());
    let mut folded_names: HashSet<String> = HashSet::with_capacity(records.len());
    let mut total = 0_usize;
    for record in &records {
        total = total
            .checked_add(record.uncompressed_len)
            .filter(|declared| *declared <= MAX_TOTAL_BYTES)
            .ok_or(AsicReadError::Unsupported(
                "container exceeds the decompressed-size bound",
            ))?;
        let (entry, extent) = read_local_entry(bytes, record)?;
        extents.push(extent);
        let Some(entry) = entry else {
            continue;
        };
        if !folded_names.insert(entry.entry.name.to_lowercase()) {
            return Err(AsicReadError::Malformed("duplicate entry name"));
        }
        entries.push(entry);
    }
    require_exact_tiling(extents, end.central_offset)?;
    Ok(entries)
}

/// Locate the end of central directory record, which must end exactly
/// at the end of the file, and check the geometry it declares.
///
/// An archive comment may itself contain the signature bytes, so a
/// candidate whose comment does not reach the end of the file is
/// skipped rather than refused.
fn find_end_of_directory(bytes: &[u8]) -> Result<EndOfDirectory, AsicReadError> {
    /// No candidate record ends the file.
    const MISSING: AsicReadError =
        AsicReadError::Malformed("no end of central directory record ends the file");
    /// A candidate record is cut short.
    const TRUNCATED: AsicReadError =
        AsicReadError::Malformed("truncated end of central directory record");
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
        if count_on_disk == ZIP64_MARKER_U16
            || count == ZIP64_MARKER_U16
            || central_size == ZIP64_MARKER_U32
            || central_offset == ZIP64_MARKER_U32
            || offset
                .checked_sub(ZIP64_LOCATOR_LEN)
                .is_some_and(|at| Cursor::at(bytes, at).u32() == Some(SIGNATURE_ZIP64_LOCATOR))
        {
            return Err(AsicReadError::Unsupported("ZIP64"));
        }
        if disk != SINGLE_DISK || directory_disk != SINGLE_DISK {
            return Err(AsicReadError::Unsupported("multi-volume archive"));
        }
        if count_on_disk != count {
            return Err(AsicReadError::Malformed("entry counts disagree"));
        }
        let central_offset = usize::try_from(central_offset).map_err(|_ignored| TRUNCATED)?;
        let central_size = usize::try_from(central_size).map_err(|_ignored| TRUNCATED)?;
        if central_offset.checked_add(central_size) != Some(offset) {
            return Err(AsicReadError::Malformed(
                "central directory does not end at the end record",
            ));
        }
        return Ok(EndOfDirectory {
            offset,
            count: usize::from(count),
            central_offset,
        });
    }
    Err(MISSING)
}

/// Read exactly the declared number of central directory records,
/// which must fill the central directory to the byte.
fn read_central_directory(
    bytes: &[u8],
    end: &EndOfDirectory,
) -> Result<Vec<CentralRecord>, AsicReadError> {
    if end.count > MAX_ENTRIES {
        return Err(AsicReadError::Unsupported("too many entries"));
    }
    let mut cursor = Cursor::at(bytes, end.central_offset);
    let mut records = Vec::with_capacity(end.count);
    for _ in 0..end.count {
        if cursor.u32() != Some(SIGNATURE_CENTRAL_HEADER) {
            return Err(AsicReadError::Malformed(
                "central directory record without its signature",
            ));
        }
        records.push(CentralRecord::read(&mut cursor)?);
    }
    if cursor.position() != end.offset {
        return Err(AsicReadError::Malformed(
            "central directory does not end at the end record",
        ));
    }
    Ok(records)
}

impl CentralRecord {
    /// Read one record past its signature (APPNOTE 4.3.12).
    fn read(cursor: &mut Cursor<'_>) -> Result<Self, AsicReadError> {
        /// The record is cut short.
        const TRUNCATED: AsicReadError =
            AsicReadError::Malformed("truncated central directory record");
        let _version_made_by = cursor.u16().ok_or(TRUNCATED)?;
        let _version_needed = cursor.u16().ok_or(TRUNCATED)?;
        let flags = cursor.u16().ok_or(TRUNCATED)?;
        let method = cursor.u16().ok_or(TRUNCATED)?;
        let _modification_time = cursor.u16().ok_or(TRUNCATED)?;
        let _modification_date = cursor.u16().ok_or(TRUNCATED)?;
        let crc = cursor.u32().ok_or(TRUNCATED)?;
        let compressed = cursor.u32().ok_or(TRUNCATED)?;
        let uncompressed = cursor.u32().ok_or(TRUNCATED)?;
        let name_len = cursor.u16().ok_or(TRUNCATED)?;
        let extra_len = cursor.u16().ok_or(TRUNCATED)?;
        let comment_len = cursor.u16().ok_or(TRUNCATED)?;
        let disk = cursor.u16().ok_or(TRUNCATED)?;
        let _internal_attributes = cursor.u16().ok_or(TRUNCATED)?;
        let external_attributes = cursor.u32().ok_or(TRUNCATED)?;
        let local_offset = cursor.u32().ok_or(TRUNCATED)?;
        let name = cursor
            .take(usize::from(name_len))
            .ok_or(TRUNCATED)?
            .to_vec();
        let extra = cursor.take(usize::from(extra_len)).ok_or(TRUNCATED)?;
        cursor.take(usize::from(comment_len)).ok_or(TRUNCATED)?;
        if compressed == ZIP64_MARKER_U32
            || uncompressed == ZIP64_MARKER_U32
            || local_offset == ZIP64_MARKER_U32
        {
            return Err(AsicReadError::Unsupported("ZIP64"));
        }
        if disk != SINGLE_DISK {
            return Err(AsicReadError::Unsupported("multi-volume archive"));
        }
        let directory_attribute = file_type_is_directory(external_attributes)?;
        require_plain_extra_field(extra)?;
        Ok(Self {
            flags,
            method,
            crc,
            compressed_len: usize::try_from(compressed).map_err(|_ignored| TRUNCATED)?,
            uncompressed_len: usize::try_from(uncompressed).map_err(|_ignored| TRUNCATED)?,
            name,
            has_extra: !extra.is_empty(),
            directory_attribute,
            local_offset: usize::try_from(local_offset).map_err(|_ignored| TRUNCATED)?,
        })
    }
}

/// Whether the external attributes declare a directory, refusing an
/// entry an extractor would create as a symbolic link or a special
/// file (APPNOTE 4.4.15; the Unix mode in the upper half, the MS-DOS
/// attributes in the low byte).
fn file_type_is_directory(external: u32) -> Result<bool, AsicReadError> {
    let unix_type = (external >> UNIX_MODE_SHIFT) & UNIX_FILE_TYPE_MASK;
    let unix_directory = match unix_type {
        UNIX_NO_TYPE | UNIX_REGULAR_FILE => false,
        UNIX_DIRECTORY => true,
        UNIX_SYMBOLIC_LINK => return Err(AsicReadError::Unsupported("symbolic link entry")),
        _ => return Err(AsicReadError::Unsupported("special file entry")),
    };
    Ok(unix_directory || external & DOS_DIRECTORY_ATTRIBUTE != 0)
}

/// The listed local entries must cover the bytes before the central
/// directory exactly, so nothing hides between or beside them.
fn require_exact_tiling(
    mut extents: Vec<LocalExtent>,
    central_offset: usize,
) -> Result<(), AsicReadError> {
    /// Bytes outside every listed entry.
    const GAP: AsicReadError =
        AsicReadError::Malformed("local entries do not tile the archive exactly");
    extents.sort_unstable_by_key(|extent| extent.start);
    let mut expected = 0_usize;
    for extent in &extents {
        if extent.start != expected {
            return Err(GAP);
        }
        expected = extent.end;
    }
    if expected != central_offset {
        return Err(GAP);
    }
    Ok(())
}

/// Byte cursor that fails closed instead of slicing out of range.
pub(super) struct Cursor<'a> {
    /// The whole input.
    pub(super) bytes: &'a [u8],
    /// The next unread offset.
    position: usize,
}

impl<'a> Cursor<'a> {
    /// A cursor at the start of `bytes`.
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    /// A cursor at `position`; reads past the end fail.
    pub(super) const fn at(bytes: &'a [u8], position: usize) -> Self {
        Self { bytes, position }
    }

    /// The next unread offset.
    pub(super) const fn position(&self) -> usize {
        self.position
    }

    /// The next `len` bytes.
    pub(super) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(len)?;
        let slice = self.bytes.get(self.position..end)?;
        self.position = end;
        Some(slice)
    }

    /// A little-endian `u16`.
    pub(super) fn u16(&mut self) -> Option<u16> {
        let pair: [u8; U16_LEN] = self.take(U16_LEN)?.try_into().ok()?;
        Some(u16::from_le_bytes(pair))
    }

    /// A little-endian `u32`.
    pub(super) fn u32(&mut self) -> Option<u32> {
        let quad: [u8; U32_LEN] = self.take(U32_LEN)?.try_into().ok()?;
        Some(u32::from_le_bytes(quad))
    }
}
