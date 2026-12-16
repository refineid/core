// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Transparent file-read wrappers, DER certificate validation, and
//! PKCS#15 `Path` parsing.

use core::fmt;

use refineid_apdu::FileId;
use refineid_ber::BerTlvAny;

use super::ber::{
    TAG_INTEGER, TAG_OCTET_STRING, TAG_PATH_LENGTH, der_sequence_total, parse_non_negative_u32,
};

/// Whether a read reached the end of the file the card reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileEnd {
    /// The card reported the end of the file.
    Confirmed,
    /// The read stopped at a cap before the card reported end of file.
    Incomplete,
}

impl fmt::Display for FileEnd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Confirmed => f.write_str("complete"),
            Self::Incomplete => f.write_str("incomplete"),
        }
    }
}

/// A transparent file's octets paired with the card's end-of-file
/// report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileContent {
    bytes: Vec<u8>,
    end: FileEnd,
}

impl FileContent {
    /// Wrap the octets a READ BINARY loop returned and its end report.
    #[must_use]
    pub const fn from_read(bytes: Vec<u8>, end: FileEnd) -> Self {
        Self { bytes, end }
    }

    /// Number of octets read.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the read returned no octets.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The octets the read returned.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the wrapper and return the raw octets.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Whether the card confirmed end of file.
    #[must_use]
    pub const fn is_confirmed(&self) -> bool {
        matches!(self.end, FileEnd::Confirmed)
    }

    /// The card's end report for this read.
    #[must_use]
    pub const fn end(&self) -> FileEnd {
        self.end
    }

    /// Apply an optional PKCS#15 `Path` byte window `(index, length)`.
    ///
    /// When `slice` is `None`, returns `Some(self)` unchanged. When
    /// `slice` is `Some(window)`, demands a confirmed read whose
    /// `index..index + length` range lies completely inside the file.
    #[must_use]
    pub fn apply_path_slice(self, slice: Option<PathSlice>) -> Option<Self> {
        let Some(window) = slice else {
            return Some(self);
        };
        if !self.is_confirmed() {
            return None;
        }
        let start = usize::try_from(window.index()).ok()?;
        let length = usize::try_from(window.length()).ok()?;
        let end = start.checked_add(length)?;
        let range = self.bytes.get(start..end)?;
        Some(Self::from_read(range.to_vec(), FileEnd::Confirmed))
    }
}

/// One certificate file proven to be a confirmed read of exactly one
/// complete DER SEQUENCE (ITU-T X.690 section 10.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerCertificate {
    bytes: Vec<u8>,
}

/// Outcome of validating a certificate file read at the border.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateRead {
    /// Confirmed EOF and exactly one complete DER SEQUENCE.
    Complete(DerCertificate),
    /// The read stopped before the card confirmed end of file.
    Incomplete,
    /// The octets were not exactly one complete DER SEQUENCE.
    NotOneObject,
}

impl DerCertificate {
    /// Validate a certificate read: requires confirmed EOF and exact
    /// single-SEQUENCE DER framing with no trailing octets.
    #[must_use]
    pub fn of(content: FileContent) -> CertificateRead {
        if !content.is_confirmed() {
            return CertificateRead::Incomplete;
        }
        let bytes = content.into_bytes();
        match der_sequence_total(&bytes) {
            Some(total) if total == bytes.len() => CertificateRead::Complete(Self { bytes }),
            _ => CertificateRead::NotOneObject,
        }
    }

    /// Number of octets in the DER certificate.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Always false for a valid DER SEQUENCE; paired with [`Self::len`].
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Borrow the complete DER octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the wrapper and take the complete DER octets.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Optional byte window `(index, length)` inside the target file of a
/// PKCS#15 `Path` (v1.1 section 6.1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathSlice {
    index: u32,
    length: u32,
}

impl PathSlice {
    /// Byte offset inside the target elementary file.
    #[must_use]
    pub const fn index(self) -> u32 {
        self.index
    }

    /// Byte count of the object slice inside the target elementary file.
    #[must_use]
    pub const fn length(self) -> u32 {
        self.length
    }
}

/// A non-empty PKCS#15 `Path` (v1.1 section 6.1.5): ordered two-byte
/// file identifiers plus an optional `(index, length)` byte slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkcs15Path {
    steps: Vec<FileId>,
    file: FileId,
    slice: Option<PathSlice>,
}

impl Pkcs15Path {
    /// Every two-byte file identifier in path order. Non-empty by
    /// construction.
    #[must_use]
    pub fn steps(&self) -> &[FileId] {
        &self.steps
    }

    /// Leading directory identifiers before [`Self::file`], if any.
    #[must_use]
    pub fn parents(&self) -> &[FileId] {
        self.steps.split_last().map_or(&[], |(_, parents)| parents)
    }

    /// Trailing target file identifier.
    #[must_use]
    pub const fn file(&self) -> FileId {
        self.file
    }

    /// Whether the path starts at the Master File (`FileId::MF`).
    #[must_use]
    pub fn is_absolute_from_mf(&self) -> bool {
        self.steps.first() == Some(&FileId::MF)
    }

    /// Optional `(index, length)` byte window within [`Self::file`].
    #[must_use]
    pub const fn slice(&self) -> Option<PathSlice> {
        self.slice
    }
}

/// Parse a PKCS#15 `Path` SEQUENCE body into a non-empty [`Pkcs15Path`].
pub(super) fn parse_path(sequence: &[u8]) -> Option<Pkcs15Path> {
    let (octets, slice) = parse_path_fields(sequence)?;
    pkcs15_path_from_octets(octets, slice)
}

/// Parse the raw path octets and optional `(index, length)` slice from
/// a PKCS#15 `Path` SEQUENCE body.
pub(super) fn parse_path_fields(sequence: &[u8]) -> Option<(&[u8], Option<PathSlice>)> {
    let path = BerTlvAny::parse(sequence).ok()?;
    if path.tag() != TAG_OCTET_STRING {
        return None;
    }
    let octets = path.value();
    let mut rest = sequence.get(path.size()..)?;
    let slice = if rest.is_empty() {
        None
    } else {
        let index_tlv = BerTlvAny::parse(rest).ok()?;
        if index_tlv.tag() != TAG_INTEGER {
            return None;
        }
        let index = parse_non_negative_u32(index_tlv.value())?;
        rest = rest.get(index_tlv.size()..)?;
        let length_tlv = BerTlvAny::parse(rest).ok()?;
        if length_tlv.tag() != TAG_PATH_LENGTH {
            return None;
        }
        let length = parse_non_negative_u32(length_tlv.value())?;
        rest = rest.get(length_tlv.size()..)?;
        if !rest.is_empty() {
            return None;
        }
        Some(PathSlice { index, length })
    };
    Some((octets, slice))
}

/// Decode a non-empty sequence of two-byte file identifiers and an
/// optional slice into a [`Pkcs15Path`].
pub(super) fn pkcs15_path_from_octets(
    octets: &[u8],
    slice: Option<PathSlice>,
) -> Option<Pkcs15Path> {
    let (chunks, remainder) = octets.as_chunks::<{ FileId::LENGTH }>();
    if chunks.is_empty() || !remainder.is_empty() {
        return None;
    }
    let steps: Vec<FileId> = chunks.iter().copied().map(FileId::new).collect();
    let file = *steps.last()?;
    Some(Pkcs15Path { steps, file, slice })
}
