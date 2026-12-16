// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Signature and document timestamp dictionaries, byte ranges and `/Contents`.

use super::date::pdf_date;
use super::error::PdfReadError;
use crate::ber::{BerTlv, Sequence};
use crate::pades::index::{
    ARRAY_CLOSE, ARRAY_OPEN, ObjectDictionary, PdfDictionary, PdfIndex, PdfValueParser, parse_usize,
};
use crate::verification::revision::{Revision, later_revisions};
use refineid_cms::x509::DateTime;
use std::collections::HashSet;

/// Signature dictionary key naming the signed spans
/// (ISO 32000-1 sec.12.8.1, Table 252).
const KEY_BYTE_RANGE: &[u8] = b"ByteRange";

/// Signature dictionary key holding the signature value.
const KEY_CONTENTS: &[u8] = b"Contents";

/// Dictionary key naming the dictionary's type.
const KEY_TYPE: &[u8] = b"Type";

/// Signature dictionary key naming the encoding of `/Contents`.
const KEY_SUBFILTER: &[u8] = b"SubFilter";

/// Signature dictionary key holding the claimed signing time.
const KEY_SIGNING_TIME: &[u8] = b"M";

/// `/Type` of a signature dictionary (ISO 32000-1 sec.12.8.1).
const TYPE_SIGNATURE: &[u8] = b"Sig";

/// `/Type` of a document timestamp dictionary
/// (`ETSI EN 319 142-1` V1.2.1 clause 5.4.3).
const TYPE_DOCUMENT_TIMESTAMP: &[u8] = b"DocTimeStamp";

/// `/SubFilter` of a `PAdES` signature
/// (`ETSI EN 319 142-2` V1.2.1 clause 5.3).
const SUBFILTER_ETSI_CADES_DETACHED: &[u8] = b"ETSI.CAdES.detached";

/// `/SubFilter` of a PKCS#7 detached signature
/// (`ETSI EN 319 142-2` V1.2.1 clause 4.2.3).
const SUBFILTER_ADBE_PKCS7_DETACHED: &[u8] = b"adbe.pkcs7.detached";

/// `/SubFilter` of a document timestamp
/// (`ETSI EN 319 142-1` V1.2.1 clause 5.4.3).
const SUBFILTER_ETSI_RFC3161: &[u8] = b"ETSI.RFC3161";

/// The marker closing every revision (ISO 32000-1 sec.7.5.5).
pub(super) const END_OF_FILE_MARKER: &[u8] = b"%%EOF";

/// The end-of-line sequences of ISO 32000-1 sec.7.2.3.
pub(super) const END_OF_LINE_CRLF: &[u8] = b"\r\n";

/// A lone LINE FEED end-of-line.
pub(super) const END_OF_LINE_LF: &[u8] = b"\n";

/// A lone CARRIAGE RETURN end-of-line.
pub(super) const END_OF_LINE_CR: &[u8] = b"\r";

/// Spans a `/ByteRange` names: one either side of the hole.
const BYTE_RANGE_SPANS: usize = 2;

/// Integers in a `/ByteRange`: a start and a length per span.
const BYTE_RANGE_ENTRIES: usize = 4;

/// Opening delimiter of a hex string (ISO 32000-1 sec.7.3.4.3).
pub(super) const HEX_STRING_OPEN: u8 = b'<';

/// Closing delimiter of a hex string.
const HEX_STRING_CLOSE: u8 = b'>';

/// Bits carried by one hex digit.
const HEX_DIGIT_BITS: u32 = 4;

/// Hex digits per decoded byte.
const HEX_DIGITS_PER_BYTE: usize = 2;

/// The byte `/Contents` is padded with after the DER element
/// (ISO 32000-1 sec.12.8.1, Table 252, `Contents`).
const CONTENTS_PADDING: u8 = 0;

/// The encoding a signature dictionary declares for `/Contents`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubFilter {
    /// `ETSI.CAdES.detached`: a `PAdES` `CAdES` signature.
    EtsiCadesDetached,
    /// `adbe.pkcs7.detached`: a PKCS#7 detached signature.
    AdbePkcs7Detached,
    /// `ETSI.RFC3161`: an RFC 3161 timestamp token.
    EtsiRfc3161,
    /// Absent, or a subfilter `ETSI EN 319 142-2` does not name.
    Other,
}

impl SubFilter {
    /// The subfilter a decoded `/SubFilter` name declares.
    fn from_name(name: &[u8]) -> Self {
        if name == SUBFILTER_ETSI_CADES_DETACHED {
            Self::EtsiCadesDetached
        } else if name == SUBFILTER_ADBE_PKCS7_DETACHED {
            Self::AdbePkcs7Detached
        } else if name == SUBFILTER_ETSI_RFC3161 {
            Self::EtsiRfc3161
        } else {
            Self::Other
        }
    }
}

/// What a signature dictionary is, from its `/Type` and `/SubFilter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureKind {
    /// `/Type /Sig`, or no `/Type`: a signature in the declared
    /// encoding.
    Signature(SubFilter),
    /// `/Type /DocTimeStamp` with `/SubFilter /ETSI.RFC3161`.
    DocumentTimestamp,
}

/// The two signed spans of one signature, checked against the file.
///
/// The first span starts at offset zero and ends where the hole opens;
/// the second starts where the hole closes. The hole is the
/// `/Contents` hex string of the dictionary that declares the range,
/// with its delimiters (ISO 32000-1 sec.12.8.1), and is never empty;
/// both spans lie within the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    /// Offset of the hole's opening `<`, which is the first span's
    /// length.
    hole_start: usize,
    /// Offset one past the hole's closing `>`, where the second span
    /// starts.
    hole_end: usize,
    /// Offset one past the second span.
    end: usize,
}

impl ByteRange {
    /// Check the four declared integers against a file of
    /// `file_length` bytes.
    fn from_declaration(
        values: [usize; BYTE_RANGE_ENTRIES],
        file_length: usize,
    ) -> Result<Self, PdfReadError> {
        const MALFORMED: PdfReadError = PdfReadError::Malformed("ByteRange");
        let [first_start, first_length, second_start, second_length] = values;
        let end = second_start.checked_add(second_length).ok_or(MALFORMED)?;
        if first_start != 0 || second_start <= first_length || end > file_length {
            return Err(MALFORMED);
        }
        Ok(Self {
            hole_start: first_length,
            hole_end: second_start,
            end,
        })
    }

    /// The two signed spans, in file order.
    #[must_use]
    pub const fn spans(&self) -> [core::ops::Range<usize>; BYTE_RANGE_SPANS] {
        [0..self.hole_start, self.hole_end..self.end]
    }

    /// The hole between the spans: the `/Contents` hex string.
    #[must_use]
    pub const fn hole(&self) -> core::ops::Range<usize> {
        self.hole_start..self.hole_end
    }

    /// Offset one past the second span: the length of the revision
    /// this signature covers.
    #[must_use]
    pub const fn end(&self) -> usize {
        self.end
    }
}

/// One signature or document timestamp dictionary of the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfSignature {
    /// The object number of the dictionary itself.
    object_number: u32,
    /// What the dictionary declares itself to be.
    kind: SignatureKind,
    /// The DER element in the `/Contents` hole, padding removed.
    cms: Vec<u8>,
    /// The signed spans.
    byte_range: ByteRange,
    /// The `/M` entry, converted to UTC.
    signing_time_entry: Option<DateTime>,
    /// What the later revisions do to the revision the range ends;
    /// `None` when the range does not end a revision.
    pub(super) revision: Option<Revision>,
}

impl PdfSignature {
    /// The object number of the signature dictionary, which a later
    /// revision binds a signature field or widget to.
    #[must_use]
    pub const fn object_number(&self) -> u32 {
        self.object_number
    }

    /// What the dictionary declares itself to be.
    #[must_use]
    pub const fn kind(&self) -> SignatureKind {
        self.kind
    }

    /// The DER element in the `/Contents` hole, its zero padding
    /// removed: a `CMS` `ContentInfo`, or an RFC 3161
    /// `TimeStampToken`, for the caller's `CMS` parser.
    #[must_use]
    pub fn cms(&self) -> &[u8] {
        &self.cms
    }

    /// The signed spans.
    #[must_use]
    pub const fn byte_range(&self) -> ByteRange {
        self.byte_range
    }

    /// What the revisions after the one this signature covers do to
    /// the document; `None` when the range does not end a revision.
    #[must_use]
    pub const fn revision(&self) -> Option<Revision> {
        self.revision
    }

    /// The `/M` entry, converted to UTC; `None` when absent, when it
    /// does not parse as an ISO 32000-1 sec.7.9.4 date, or when it
    /// carries no offset from UT. Nothing signs it: the claimed time
    /// the signer's software wrote.
    #[must_use]
    pub const fn signing_time_entry(&self) -> Option<DateTime> {
        self.signing_time_entry
    }

    /// Whether the signed spans end where a revision ends: just after
    /// an `%%EOF` marker and its end-of-line (ISO 32000-1 sec.7.5.5),
    /// with the bytes up to there indexing as a document of their own,
    /// so the whole signed revision is covered (sec.12.8.1, `ETSI EN
    /// 319 142-1` V1.2.1 clause 5.1). A range cut elsewhere signs part
    /// of a revision and is not judged.
    #[must_use]
    pub const fn ends_revision(&self) -> bool {
        self.revision.is_some()
    }
}

/// The signature `object` declares, or `None` when its dictionary
/// carries no `/ByteRange` and `/Contents` pair.
pub(super) fn signature_from_dictionary(
    object: &ObjectDictionary,
    file: &[u8],
    index: &PdfIndex<'_>,
) -> Result<Option<PdfSignature>, PdfReadError> {
    let dictionary = object.bytes.as_slice();
    let parsed = PdfDictionary::parse(dictionary)
        .map_err(|error| PdfReadError::from_index(error, "dictionary"))?;
    let entry = |key: &[u8]| {
        parsed
            .entry(key)
            .map_err(|error| PdfReadError::from_index(error, "signature dictionary"))
    };
    let (Some(contents), Some(byte_range)) = (entry(KEY_CONTENTS)?, entry(KEY_BYTE_RANGE)?) else {
        return Ok(None);
    };
    let value = |key: &[u8]| -> Result<Option<&[u8]>, PdfReadError> {
        Ok(entry(key)?.and_then(|entry| dictionary.get(entry.value.clone())))
    };
    let byte_range_value = dictionary
        .get(byte_range.value.clone())
        .ok_or(PdfReadError::Malformed("ByteRange"))?;
    let byte_range = ByteRange::from_declaration(byte_range_values(byte_range_value)?, file.len())?;

    // The hole must be this dictionary's own `/Contents` value, in
    // place in the file; a dictionary inside an object stream has no
    // bytes of its own in the file and cannot name a hole.
    let contents_span = contents.value.clone();
    let contents_in_file = object.file_offset.and_then(|offset| {
        Some(offset.checked_add(contents_span.start)?..offset.checked_add(contents_span.end)?)
    });
    if contents_in_file != Some(byte_range.hole()) {
        return Err(PdfReadError::Malformed(
            "Contents outside the ByteRange hole",
        ));
    }
    let hole = file
        .get(byte_range.hole())
        .ok_or(PdfReadError::Malformed("ByteRange"))?;
    let cms = contents_element(hole)?;

    let subfilter = value(KEY_SUBFILTER)?
        .map(name_value)
        .transpose()?
        .map_or(SubFilter::Other, |name| SubFilter::from_name(&name));
    let kind = match value(KEY_TYPE)?.map(name_value).transpose()? {
        None => SignatureKind::Signature(subfilter),
        Some(name) if name == TYPE_SIGNATURE => SignatureKind::Signature(subfilter),
        Some(name) if name == TYPE_DOCUMENT_TIMESTAMP => {
            if subfilter != SubFilter::EtsiRfc3161 {
                return Err(PdfReadError::Unsupported("document timestamp subfilter"));
            }
            SignatureKind::DocumentTimestamp
        }
        Some(_) => return Err(PdfReadError::Malformed("signature dictionary type")),
    };
    let signing_time_entry = value(KEY_SIGNING_TIME)?.and_then(pdf_date);

    Ok(Some(PdfSignature {
        object_number: object.number,
        kind,
        cms,
        byte_range,
        signing_time_entry,
        revision: ends_revision(file, byte_range.end())
            .then(|| later_revisions(file, byte_range.end(), index, &HashSet::new()))
            .flatten(),
    }))
}

/// Whether the first `end` bytes of `file` end with the `%%EOF` marker,
/// followed by at most one end-of-line (ISO 32000-1 sec.7.5.5).
pub(super) fn ends_revision(file: &[u8], end: usize) -> bool {
    let Some(signed) = file.get(..end) else {
        return false;
    };
    let marker_end = [END_OF_LINE_CRLF, END_OF_LINE_LF, END_OF_LINE_CR]
        .iter()
        .find_map(|eol| signed.strip_suffix(*eol))
        .unwrap_or(signed);
    marker_end.ends_with(END_OF_FILE_MARKER)
}

/// The DER element a `/Contents` hex string carries, after checking
/// that everything behind it is zero padding.
fn contents_element(hole: &[u8]) -> Result<Vec<u8>, PdfReadError> {
    const MALFORMED: PdfReadError = PdfReadError::Malformed("Contents");
    let mut carried = hex_string(hole).ok_or(MALFORMED)?;
    let size = BerTlv::<Sequence>::parse(&carried)
        .map_err(|_ignored| MALFORMED)?
        .size();
    let padding = carried.get(size..).ok_or(MALFORMED)?;
    if padding.iter().any(|byte| *byte != CONTENTS_PADDING) {
        return Err(PdfReadError::Malformed("Contents padding"));
    }
    carried.truncate(size);
    Ok(carried)
}

/// The four non-negative integers of a `/ByteRange` array.
fn byte_range_values(value: &[u8]) -> Result<[usize; BYTE_RANGE_ENTRIES], PdfReadError> {
    const MALFORMED: PdfReadError = PdfReadError::Malformed("ByteRange");
    let mut parser = PdfValueParser::new(value);
    parser.skip_trivia();
    if !parser.consume(ARRAY_OPEN) {
        return Err(MALFORMED);
    }
    let mut values = [0_usize; BYTE_RANGE_ENTRIES];
    for slot in &mut values {
        *slot = parser
            .unsigned_digits()
            .and_then(parse_usize)
            .ok_or(MALFORMED)?;
    }
    parser.skip_trivia();
    if !parser.consume(ARRAY_CLOSE) {
        return Err(MALFORMED);
    }
    parser.require_end().map_err(|_ignored| MALFORMED)?;
    Ok(values)
}

/// The decoded bytes of a name value such as `/Sig`.
fn name_value(value: &[u8]) -> Result<Vec<u8>, PdfReadError> {
    const MALFORMED: PdfReadError = PdfReadError::Malformed("signature dictionary name");
    let mut parser = PdfValueParser::new(value);
    parser.skip_trivia();
    let name = parser.name().map_err(|_ignored| MALFORMED)?;
    parser.require_end().map_err(|_ignored| MALFORMED)?;
    Ok(name)
}

/// The bytes a hex string `<...>` encodes, with trivia around it.
///
/// White space between digits is ignored and an odd final digit is
/// followed by zero (ISO 32000-1 sec.7.3.4.3). `None` when the value
/// is not exactly one hex string.
pub(super) fn hex_string(value: &[u8]) -> Option<Vec<u8>> {
    let start = value
        .iter()
        .position(|byte| !PdfValueParser::is_whitespace(*byte))?;
    let end = value
        .iter()
        .rposition(|byte| !PdfValueParser::is_whitespace(*byte))?;
    if value.get(start) != Some(&HEX_STRING_OPEN) || value.get(end) != Some(&HEX_STRING_CLOSE) {
        return None;
    }
    let digits = value.get(start.saturating_add(1)..end)?;
    let mut decoded = Vec::with_capacity(digits.len() / HEX_DIGITS_PER_BYTE);
    let mut pending: Option<u8> = None;
    for byte in digits {
        if PdfValueParser::is_whitespace(*byte) {
            continue;
        }
        let digit = PdfValueParser::hex_digit(*byte)?;
        match pending.take() {
            Some(high) => decoded.push((high << HEX_DIGIT_BITS) | digit),
            None => pending = Some(digit),
        }
    }
    if let Some(high) = pending {
        decoded.push(high << HEX_DIGIT_BITS);
    }
    Some(decoded)
}
