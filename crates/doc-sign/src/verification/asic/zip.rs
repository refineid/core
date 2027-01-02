// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Archive-level ZIP reading: end record, central directory, and tiling.

use std::collections::HashSet;

use crate::asic::{MIMETYPE_ENTRY, SIGNATURE_CENTRAL_HEADER, SIGNATURE_LOCAL_HEADER};

use super::AsicSource;
use super::container::{AsicReadError, DataFile, Entry, META_INF};
use super::manifest::percent_decode;
use super::zip_end::{
    EndOfDirectory, SINGLE_DISK, ZIP64_MARKER_U16, ZIP64_MARKER_U32, find_end_of_directory,
};
use super::zip_entry::{LocalEntry, plain_extra_field, read_local_entry, resolve_zip64_fields};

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
pub(super) const MAX_ENTRIES: u64 = 2000;

/// Most data files a container may carry: entries outside
/// `META-INF/` other than `mimetype`.
pub(super) const MAX_DATA_FILES: u64 = 1000;

/// Most decompressed bytes one entry may carry: 1 GiB.
pub(super) const MAX_ENTRY_BYTES: u64 = 1 << 30;

/// Maximum aggregate expanded size, including metadata.
pub(super) const MAX_TOTAL_BYTES: u64 = 2 << 30;

/// Most decompressed bytes the metadata may carry in total: the
/// `mimetype` entry and everything under `META-INF/`, 10 MiB.
/// Metadata is parsed, never merely carried, so it is capped small
/// even though data files may be large.
pub(super) const MAX_METADATA_BYTES: u64 = 10 << 20;

/// Octets of a little-endian `u16`.
const U16_LEN: usize = 2;

/// Octets of a little-endian `u32`.
const U32_LEN: usize = 4;

/// Octets of a little-endian `u64`.
const U64_LEN: usize = 8;

/// One file entry as read: a data file digested in passing, or a
/// metadata entry held with the facts about its placement that the
/// `mimetype` rules consult.
pub(super) enum LocatedEntry {
    /// Outside `META-INF/`, `mimetype` excluded.
    Data(DataFile),
    /// The `mimetype` entry or an entry inside `META-INF/`.
    Metadata {
        /// The entry, content held.
        entry: Entry,
        /// Offset of its local header.
        local_offset: u64,
        /// Whether it is stored uncompressed with no extra field in
        /// either header.
        stored_plain: bool,
    },
}

/// Whether an entry name is metadata this reader holds: the
/// `mimetype` entry or anything inside `META-INF/`. Every other
/// file entry is a data file, digested as it inflates.
pub(super) fn is_metadata_name(name: &str) -> bool {
    name == MIMETYPE_ENTRY || name.starts_with(META_INF)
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
    pub(super) compressed_len: u64,
    /// Decompressed length.
    pub(super) uncompressed_len: u64,
    /// APPNOTE 4.3.9.2 size markers, independent of offset width.
    pub(super) wide_sizes: bool,
    /// UTF-8 entry name.
    pub(super) name: String,
    /// Whether the record carries an extra field.
    pub(super) has_extra: bool,
    /// Whether the external attributes declare a directory.
    pub(super) directory_attribute: bool,
    /// Offset of the local file header.
    pub(super) local_offset: u64,
}

/// Only a fully tiled archive can enter the digest phase.
struct Tiled(Vec<LocalEntry>);

impl Tiled {
    fn parse(source: &AsicSource) -> Result<Self, AsicReadError> {
        let end = find_end_of_directory(source)?;
        let records = read_central_directory(source, &end)?;
        let mut total = 0;
        let mut metadata = 0;
        let mut files = 0;
        let mut names = HashSet::new();
        let mut decoded_names = HashSet::new();
        for record in &records {
            let size = record.uncompressed_len;
            bound("entry bytes", size, MAX_ENTRY_BYTES)?;
            // Each term is at most 1 GiB and there are at most 2000.
            total += size;
            bound("decompressed bytes", total, MAX_TOTAL_BYTES)?;
            if is_metadata_name(&record.name) {
                metadata += size;
                bound("metadata bytes", metadata, MAX_METADATA_BYTES)?;
            } else if !record.name.ends_with('/') {
                files += 1;
                bound("data files", files, MAX_DATA_FILES)?;
            }
            let lower = record.name.to_lowercase();
            if !names.insert(lower.clone()) {
                return Err(AsicReadError::Malformed("duplicate entry name"));
            }
            // A reference URI names an entry as written or percent-decoded
            // (`uri_names`). Refuse any pair whose written or percent-decoded
            // names collide (case-folded), so one reference cannot alias two
            // entries.
            let decoded_lower = percent_decode(&record.name)
                .map(|decoded| decoded.to_lowercase())
                .filter(|decoded| decoded != &lower);
            if decoded_names.contains(&lower)
                || decoded_lower.as_ref().is_some_and(|decoded| {
                    names.contains(decoded) || decoded_names.contains(decoded)
                })
            {
                return Err(AsicReadError::Malformed(
                    "entry names collide under percent-decoding",
                ));
            }
            if let Some(decoded) = decoded_lower {
                decoded_names.insert(decoded);
            }
        }
        let mut entries = Vec::with_capacity(records.len());
        let mut extents = Vec::with_capacity(records.len());
        for record in records {
            let start = record.local_offset;
            let (entry, after) = read_local_entry(source, record)?;
            extents.push((start, after));
            entries.push(entry);
        }
        extents.sort_unstable();
        let mut expected = 0;
        for (start, after) in extents {
            if start != expected {
                return Err(GAP);
            }
            expected = after;
        }
        if expected != end.central_offset {
            return Err(GAP);
        }
        Ok(Self(entries))
    }

    fn digest(self, source: &AsicSource) -> Result<Vec<LocatedEntry>, AsicReadError> {
        self.0
            .into_iter()
            .filter_map(|entry| entry.digest(source).transpose())
            .collect()
    }
}

const GAP: AsicReadError =
    AsicReadError::Malformed("local entries do not tile the archive exactly");

fn bound(what: &'static str, declared: u64, limit: u64) -> Result<(), AsicReadError> {
    if declared > limit {
        return Err(AsicReadError::TooLarge {
            what,
            declared,
            limit,
        });
    }
    Ok(())
}

/// Whether `file` starts with a ZIP local file header, as every `ASiC`
/// container does (`ETSI EN 319 162-1` clause A.1).
pub(crate) fn starts_as_zip(file: &[u8]) -> bool {
    Cursor::new(file).u32() == Some(SIGNATURE_LOCAL_HEADER)
}

/// Read every entry the central directory lists.
pub(super) fn read_zip(source: &AsicSource) -> Result<Vec<LocatedEntry>, AsicReadError> {
    Tiled::parse(source)?.digest(source)
}

fn read_central_directory(
    source: &AsicSource,
    end: &EndOfDirectory,
) -> Result<Vec<CentralRecord>, AsicReadError> {
    bound("entries", end.count, MAX_ENTRIES)?;
    let mut offset = end.central_offset;
    let mut records = Vec::new();
    for _ in 0..end.count {
        records.push(CentralRecord::read(source, &mut offset)?);
    }
    if offset != end.offset {
        return Err(AsicReadError::Malformed(
            "central directory does not end at the end record",
        ));
    }
    Ok(records)
}

impl CentralRecord {
    fn read(source: &AsicSource, offset: &mut u64) -> Result<Self, AsicReadError> {
        /// Fixed central directory header, APPNOTE 4.3.12.
        const HEADER: usize = 46;
        let header = source.block(*offset, HEADER)?;
        let mut cursor = Cursor::new(&header);
        if cursor.u32() != Some(SIGNATURE_CENTRAL_HEADER) {
            return Err(AsicReadError::Malformed(
                "central directory record without its signature",
            ));
        }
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
        let name_at = *offset + HEADER as u64;
        let name = String::from_utf8(source.block(name_at, usize::from(name_len))?)
            .map_err(|_| AsicReadError::Malformed("entry name is not UTF-8"))?;
        let extra_at = name_at + u64::from(name_len);
        let extra = source.block(extra_at, usize::from(extra_len))?;
        *offset = source
            .range(extra_at + u64::from(extra_len), u64::from(comment_len))?
            .end();
        let directory_attribute = file_type_is_directory(external_attributes)?;
        let zip64_data = plain_extra_field(&extra)?;
        // The ZIP64 extended information carries, in order, the
        // uncompressed size, the compressed size, the local header
        // offset and the disk number (APPNOTE 4.5.3), omitting
        // every field that fits its classic slot.
        let wide_sizes = compressed == ZIP64_MARKER_U32 || uncompressed == ZIP64_MARKER_U32;
        let fields = [
            (uncompressed == ZIP64_MARKER_U32, u64::from(uncompressed)),
            (compressed == ZIP64_MARKER_U32, u64::from(compressed)),
            (local_offset == ZIP64_MARKER_U32, u64::from(local_offset)),
            (disk == ZIP64_MARKER_U16, u64::from(disk)),
        ];
        let resolved = resolve_zip64_fields(zip64_data, &fields)?;
        let [uncompressed, compressed, local_offset, disk] = resolved;
        if disk != u64::from(SINGLE_DISK) {
            return Err(AsicReadError::Unsupported("multi-volume archive"));
        }
        Ok(Self {
            flags,
            method,
            crc,
            wide_sizes,
            compressed_len: compressed,
            uncompressed_len: uncompressed,
            name,
            has_extra: !extra.is_empty(),
            directory_attribute,
            local_offset,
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

/// Decoder for a bounded ZIP header or extra field.
pub(super) struct Cursor<'a> {
    /// A single bounded block.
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

    /// A little-endian `u64`.
    pub(super) fn u64(&mut self) -> Option<u64> {
        let octets: [u8; U64_LEN] = self.take(U64_LEN)?.try_into().ok()?;
        Some(u64::from_le_bytes(octets))
    }

    /// A little-endian `u32`.
    pub(super) fn u32(&mut self) -> Option<u32> {
        let quad: [u8; U32_LEN] = self.take(U32_LEN)?.try_into().ok()?;
        Some(u32::from_le_bytes(quad))
    }
}
