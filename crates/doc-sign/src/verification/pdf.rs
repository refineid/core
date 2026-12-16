// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! The signatures, document timestamps and validation store of a PDF.
//!
//! [`PdfDocument::parse`] follows the cross-reference chain from the
//! last `startxref` through every `/Prev` section, classic tables,
//! cross-reference streams and hybrid files alike, with the same index
//! the `PAdES` writer in [`crate::pades`] extends documents with. Every
//! live object carrying both `/ByteRange` and `/Contents` is a
//! signature dictionary; its declared byte range is checked against
//! the file before the `CMS` in the hole is handed out. Nothing here
//! verifies a signature: the caller digests the spans with
//! [`PdfDocument::digest`] and judges the `CMS` itself.
//!
//! # Conformance
//!
//! - ISO 32000-1 sec.12.8.1: the signature dictionary, `/ByteRange`
//!   (two spans of the file around the `/Contents` hex string) and
//!   `/Contents` (a DER-encoded `CMS` object, zero padded to the
//!   reserved size).
//! - ISO 32000-1 sec.7.9.4: the `/M` date string.
//! - ISO 32000-1 sec.7.6.1: an encrypted document names `/Encrypt` in
//!   its trailer; it is refused, since its strings and streams would
//!   need the document key to read.
//! - `ETSI EN 319 142-1` V1.2.1 clause 5.4.2: the `/DSS` dictionary in
//!   the catalog, with `/Certs`, `/OCSPs` and `/CRLs` arrays of
//!   indirect references to streams holding DER. `/VRI` is not read:
//!   clause 6.3 requirement v puts everything a `VRI` entry names in
//!   those arrays too.
//! - `ETSI EN 319 142-1` V1.2.1 clause 5.4.3: the document timestamp
//!   dictionary, `/Type /DocTimeStamp` with `/SubFilter /ETSI.RFC3161`.
//! - `ETSI EN 319 142-2` V1.2.1 clause 4.2.3 and 5.3: the signature
//!   subfilters `adbe.pkcs7.detached` and `ETSI.CAdES.detached`.
//!
//! - ISO 32000-1 sec.12.8.2.2 and sec.12.8.2.4: what the revisions
//!   after a signed one change is judged by [`super::revision`].
//!
//! Only the newest revision's catalog is read for the `/DSS`: an
//! incremental update that extends the store rewrites it with the
//! earlier entries carried forward.

use super::{CadesSignature, Content, EssBinding};
use crate::ber::{BerTlv, Sequence};
use crate::cades::DigestAlgorithm;
use crate::pades::PdfError;
use crate::pades::index::{
    ARRAY_CLOSE, ARRAY_OPEN, ObjectDictionary, PdfDictionary, PdfIndex, PdfValueParser,
    complete_object_reference, dictionary_at, parse_usize, validation_references,
};
use crate::timestamp::verify_token;
use crate::validation::ValidationMaterial;
use crate::verification::revision::{Revision, later_revisions};
use refineid_cms::x509::DateTime;
use std::collections::HashSet;

/// The header every PDF file starts with (ISO 32000-1 sec.7.5.2).
const PDF_HEADER: &[u8] = b"%PDF-";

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

/// Trailer key referencing the catalog (ISO 32000-1 sec.7.5.5).
const KEY_ROOT: &[u8] = b"Root";

/// Catalog key of the document security store
/// (`ETSI EN 319 142-1` V1.2.1 clause 5.4.2.2).
const KEY_DSS: &[u8] = b"DSS";

/// `/DSS` key listing certificate streams.
const KEY_CERTS: &[u8] = b"Certs";

/// `/DSS` key listing `OCSPResponse` streams.
const KEY_OCSPS: &[u8] = b"OCSPs";

/// `/DSS` key listing `CertificateList` streams.
const KEY_CRLS: &[u8] = b"CRLs";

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
const END_OF_FILE_MARKER: &[u8] = b"%%EOF";

/// The end-of-line sequences of ISO 32000-1 sec.7.2.3.
const END_OF_LINE_CRLF: &[u8] = b"\r\n";

/// A lone LINE FEED end-of-line.
const END_OF_LINE_LF: &[u8] = b"\n";

/// A lone CARRIAGE RETURN end-of-line.
const END_OF_LINE_CR: &[u8] = b"\r";

/// Spans a `/ByteRange` names: one either side of the hole.
const BYTE_RANGE_SPANS: usize = 2;

/// Integers in a `/ByteRange`: a start and a length per span.
const BYTE_RANGE_ENTRIES: usize = 4;

/// Opening delimiter of a hex string (ISO 32000-1 sec.7.3.4.3).
const HEX_STRING_OPEN: u8 = b'<';

/// Closing delimiter of a hex string.
const HEX_STRING_CLOSE: u8 = b'>';

/// Opening delimiter of a literal string (ISO 32000-1 sec.7.3.4.2).
const LITERAL_STRING_OPEN: u8 = b'(';

/// Closing delimiter of a literal string.
const LITERAL_STRING_CLOSE: u8 = b')';

/// Escape character inside a literal string.
const LITERAL_STRING_ESCAPE: u8 = b'\\';

/// Bits carried by one hex digit.
const HEX_DIGIT_BITS: u32 = 4;

/// Hex digits per decoded byte.
const HEX_DIGITS_PER_BYTE: usize = 2;

/// The byte `/Contents` is padded with after the DER element
/// (ISO 32000-1 sec.12.8.1, Table 252, `Contents`).
const CONTENTS_PADDING: u8 = 0;

/// Why a PDF yielded no signature list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdfReadError {
    /// The file does not start with the `%PDF-` header.
    NotAPdf,
    /// The structure named does not parse, or contradicts the file.
    Malformed(&'static str),
    /// The document uses a feature this reader does not implement, or
    /// exceeds one of its bounds, named so the refusal says what it
    /// was.
    Unsupported(&'static str),
}

impl core::fmt::Display for PdfReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotAPdf => f.write_str("not a PDF: no %PDF- header"),
            Self::Malformed(what) => write!(f, "malformed PDF: {what}"),
            Self::Unsupported(what) => write!(f, "unsupported PDF: {what}"),
        }
    }
}

impl core::error::Error for PdfReadError {}

impl PdfReadError {
    /// The reader's view of an index failure, `what` naming the
    /// structure that was being read.
    const fn from_index(error: PdfError, what: &'static str) -> Self {
        match error {
            PdfError::NotAPdf => Self::NotAPdf,
            PdfError::UnsupportedCrossReferenceStream => {
                Self::Unsupported("stream filter or predictor")
            }
            PdfError::UnsupportedEncryption => Self::Unsupported("encrypted document"),
            PdfError::NestingTooDeep => Self::Unsupported("value nesting depth"),
            PdfError::TooManyRevisions => Self::Unsupported("cross-reference chain length"),
            PdfError::MissingStartXref
            | PdfError::MissingTrailer
            | PdfError::MissingCatalogReference
            | PdfError::MissingObject(_)
            | PdfError::MissingPageTree
            | PdfError::UnreadableForm
            | PdfError::UnreadableValidationStore
            | PdfError::MalformedValue
            | PdfError::Corrupt
            | PdfError::SignatureTooLarge { .. } => Self::Malformed(what),
        }
    }
}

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
    revision: Option<Revision>,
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

/// Whether `file` starts with the header every PDF starts with.
pub(crate) fn starts_as_pdf(file: &[u8]) -> bool {
    file.starts_with(PDF_HEADER)
}

/// The signatures and validation store of one parsed PDF.
#[derive(Debug, Clone)]
pub struct PdfDocument<'a> {
    /// The file the offsets refer to.
    file: &'a [u8],
    /// Every signature dictionary, in the order its range ends.
    signatures: Vec<PdfSignature>,
    /// The newest catalog's `/DSS` contents.
    validation_store: ValidationMaterial,
}

impl<'a> PdfDocument<'a> {
    /// Index `file` and read its signature dictionaries and `/DSS`.
    ///
    /// # Errors
    /// [`PdfReadError::NotAPdf`] without the header,
    /// [`PdfReadError::Unsupported`] for an encrypted document, a
    /// stream filter the index does not decode, or a file past one of
    /// the index bounds, and [`PdfReadError::Malformed`] when the
    /// cross-reference chain, a live dictionary, a signature dictionary
    /// or the `/DSS` does not parse, or a byte range contradicts the
    /// file or its own dictionary.
    pub fn parse(file: &'a [u8]) -> Result<Self, PdfReadError> {
        if !file.starts_with(PDF_HEADER) {
            return Err(PdfReadError::NotAPdf);
        }
        let index = PdfIndex::parse(file)
            .map_err(|error| PdfReadError::from_index(error, "cross-reference chain"))?;
        let trailer = PdfDictionary::parse(index.trailer())
            .map_err(|error| PdfReadError::from_index(error, "trailer"))?;

        let mut signatures = Vec::new();
        let dictionaries = index
            .object_dictionaries()
            .map_err(|error| PdfReadError::from_index(error, "object"))?;
        for dictionary in &dictionaries {
            if let Some(signature) = signature_from_dictionary(dictionary, file, &index)? {
                signatures.push(signature);
            }
        }
        signatures.sort_by_key(|signature: &PdfSignature| {
            (signature.byte_range.end(), signature.byte_range.hole_start)
        });
        let validation_store = validation_store(&index, index.trailer(), &trailer)?;
        let mut document = Self {
            file,
            signatures,
            validation_store,
        };
        let verified = document.verified_signatures();
        document.judge_revisions(&verified)?;
        Ok(document)
    }

    /// The object numbers of the signature dictionaries whose own CMS or
    /// timestamp token verifies over the bytes it claims. A later
    /// revision may bind a signature field or widget to these only.
    fn verified_signatures(&self) -> HashSet<u32> {
        let mut verified = HashSet::new();
        for found in &self.signatures {
            if !found.ends_revision() {
                continue;
            }
            let range = found.byte_range();
            let valid = match found.kind() {
                SignatureKind::Signature(
                    SubFilter::EtsiCadesDetached | SubFilter::AdbePkcs7Detached,
                ) => {
                    let ess =
                        if found.kind() == SignatureKind::Signature(SubFilter::EtsiCadesDetached) {
                            EssBinding::Required
                        } else {
                            EssBinding::NotRequired
                        };
                    CadesSignature::parse(found.cms()).is_ok_and(|signature| {
                        let verdict = signature.verify(
                            Content::Detached {
                                content: &self.signed_octets(&range),
                            },
                            ess,
                        );
                        verdict.document_intact && verdict.signature_valid
                    })
                }
                SignatureKind::DocumentTimestamp => {
                    verify_token(found.cms(), |algorithm| self.digest(&range, algorithm)).is_ok()
                }
                SignatureKind::Signature(SubFilter::EtsiRfc3161 | SubFilter::Other) => false,
            };
            if valid {
                verified.insert(found.object_number());
            }
        }
        verified
    }

    /// Re-judge what the revisions after each signed one change, now
    /// that `verified` names the signature dictionaries whose own CMS
    /// or timestamp token verifies over the bytes it claims.
    ///
    /// # Errors
    /// [`PdfReadError`] when the document no longer indexes.
    pub fn judge_revisions(&mut self, verified: &HashSet<u32>) -> Result<(), PdfReadError> {
        let index = PdfIndex::parse(self.file)
            .map_err(|error| PdfReadError::from_index(error, "cross-reference chain"))?;
        for signature in &mut self.signatures {
            if signature.revision.is_none() {
                continue;
            }
            signature.revision =
                later_revisions(self.file, signature.byte_range.end(), &index, verified);
        }
        Ok(())
    }

    /// Every signature and document timestamp dictionary, in the order
    /// their byte ranges end: the revision each covers, oldest first.
    #[must_use]
    pub fn signatures(&self) -> &[PdfSignature] {
        &self.signatures
    }

    /// The certificates, `OCSP` responses and `CRL`s of the newest
    /// catalog's `/DSS`, each the decoded stream content; empty when
    /// the document has no store.
    #[must_use]
    pub const fn validation_store(&self) -> &ValidationMaterial {
        &self.validation_store
    }

    /// Both spans of `range` in this document, concatenated in order:
    /// the octets a signature with that range is computed over.
    #[must_use]
    pub fn signed_octets(&self, range: &ByteRange) -> Vec<u8> {
        let mut signed = Vec::with_capacity(range.end.saturating_sub(range.hole().len()));
        for span in range.spans() {
            signed.extend_from_slice(self.file.get(span).unwrap_or_default());
        }
        signed
    }

    /// Digest of [`Self::signed_octets`] under `algorithm`.
    #[must_use]
    pub fn digest(&self, range: &ByteRange, algorithm: DigestAlgorithm) -> Vec<u8> {
        algorithm.digest(&self.signed_octets(range))
    }
}

/// The signature `object` declares, or `None` when its dictionary
/// carries no `/ByteRange` and `/Contents` pair.
fn signature_from_dictionary(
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
fn ends_revision(file: &[u8], end: usize) -> bool {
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
fn hex_string(value: &[u8]) -> Option<Vec<u8>> {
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

/// The bytes of a text string value, literal or hex, when it needs no
/// escape decoding.
fn plain_string(value: &[u8]) -> Option<Vec<u8>> {
    let start = value
        .iter()
        .position(|byte| !PdfValueParser::is_whitespace(*byte))?;
    if value.get(start) == Some(&HEX_STRING_OPEN) {
        return hex_string(value);
    }
    let end = value
        .iter()
        .rposition(|byte| !PdfValueParser::is_whitespace(*byte))?;
    if value.get(start) != Some(&LITERAL_STRING_OPEN)
        || value.get(end) != Some(&LITERAL_STRING_CLOSE)
    {
        return None;
    }
    let text = value.get(start.saturating_add(1)..end)?;
    if text.iter().any(|byte| {
        *byte == LITERAL_STRING_ESCAPE
            || *byte == LITERAL_STRING_OPEN
            || *byte == LITERAL_STRING_CLOSE
    }) {
        return None;
    }
    Some(text.to_vec())
}

/// An ISO 32000-1 sec.7.9.4 date value as a UTC instant.
fn pdf_date(value: &[u8]) -> Option<DateTime> {
    PdfDate::parse(&plain_string(value)?)?.utc()
}

/// The fields of a `D:YYYYMMDDHHmmSSOHH'mm'` date string.
struct PdfDate {
    /// Calendar year.
    year: u16,
    /// Month, `1..=12`.
    month: u8,
    /// Day of the month.
    day: u8,
    /// Hour of the local time.
    hour: u8,
    /// Minute of the local time.
    minute: u8,
    /// Second of the local time.
    second: u8,
    /// Local time minus UT, in seconds.
    offset_seconds: i64,
}

impl PdfDate {
    /// The prefix every date string carries.
    const PREFIX: &'static [u8] = b"D:";
    /// Digits in the year field.
    const YEAR_DIGITS: usize = 4;
    /// Digits in every other field.
    const FIELD_DIGITS: usize = 2;
    /// Default month and day when the string stops before them.
    const FIRST: u8 = 1;
    /// Offset marker: the time is UT.
    const UNIVERSAL: u8 = b'Z';
    /// Offset marker: local time is later than UT.
    const AHEAD: u8 = b'+';
    /// Offset marker: local time is earlier than UT.
    const BEHIND: u8 = b'-';
    /// Separator after the offset hours and minutes.
    const APOSTROPHE: u8 = b'\'';
    /// Seconds in a minute and minutes in an hour.
    const SIXTY: i64 = 60;

    /// The fields of `text`; `None` when it does not parse or carries
    /// no relationship to UT.
    fn parse(text: &[u8]) -> Option<Self> {
        let mut rest = text.strip_prefix(Self::PREFIX)?;
        let year = u16::try_from(Self::digits(&mut rest, Self::YEAR_DIGITS)?).ok()?;
        let mut fields = [Self::FIRST, Self::FIRST, 0, 0, 0];
        for field in &mut fields {
            if !rest.first().is_some_and(u8::is_ascii_digit) {
                break;
            }
            *field = u8::try_from(Self::digits(&mut rest, Self::FIELD_DIGITS)?).ok()?;
        }
        let [month, day, hour, minute, second] = fields;
        let (&marker, mut rest) = rest.split_first()?;
        let sign = match marker {
            Self::UNIVERSAL => 0,
            Self::AHEAD => 1,
            Self::BEHIND => -1,
            _ => return None,
        };
        let mut offset_minutes = 0_i64;
        if !rest.is_empty() {
            let hours = i64::from(Self::digits(&mut rest, Self::FIELD_DIGITS)?);
            rest = rest.strip_prefix(&[Self::APOSTROPHE]).unwrap_or(rest);
            let minutes = if rest.is_empty() {
                0
            } else {
                i64::from(Self::digits(&mut rest, Self::FIELD_DIGITS)?)
            };
            rest = rest.strip_prefix(&[Self::APOSTROPHE]).unwrap_or(rest);
            if !rest.is_empty() || minutes >= Self::SIXTY {
                return None;
            }
            offset_minutes = hours.checked_mul(Self::SIXTY)?.checked_add(minutes)?;
        }
        Some(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            offset_seconds: offset_minutes.checked_mul(Self::SIXTY)?.checked_mul(sign)?,
        })
    }

    /// `count` ASCII digits from the front of `rest`, as a number.
    fn digits(rest: &mut &[u8], count: usize) -> Option<u32> {
        let field = rest.get(..count)?;
        if !field.iter().all(u8::is_ascii_digit) {
            return None;
        }
        *rest = rest.get(count..)?;
        core::str::from_utf8(field).ok()?.parse().ok()
    }

    /// The UTC instant the local fields and offset name.
    fn utc(&self) -> Option<DateTime> {
        let local = DateTime::new(
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
        )
        .ok()?;
        let local_seconds = i64::try_from(local.unix_duration().as_secs()).ok()?;
        let utc_seconds = u64::try_from(local_seconds.checked_sub(self.offset_seconds)?).ok()?;
        DateTime::from_unix_duration(core::time::Duration::from_secs(utc_seconds)).ok()
    }
}

/// The newest catalog's `/DSS` arrays, each entry's stream content.
fn validation_store(
    index: &PdfIndex<'_>,
    trailer_bytes: &[u8],
    trailer: &PdfDictionary,
) -> Result<ValidationMaterial, PdfReadError> {
    const MALFORMED: PdfReadError = PdfReadError::Malformed("DSS");
    let root = trailer
        .entry(KEY_ROOT)
        .map_err(|error| PdfReadError::from_index(error, "trailer"))?
        .and_then(|entry| trailer_bytes.get(entry.value.clone()))
        .ok_or(PdfReadError::Malformed("trailer /Root"))?;
    let catalog_reference = complete_object_reference(root)
        .ok()
        .flatten()
        .ok_or(PdfReadError::Malformed("trailer /Root"))?;
    let catalog = index
        .object_body_reference(catalog_reference)
        .and_then(|body| dictionary_at(&body, 0))
        .map(|(dictionary, _end)| dictionary)
        .ok_or(PdfReadError::Malformed("catalog"))?;
    let parsed = PdfDictionary::parse(&catalog)
        .map_err(|error| PdfReadError::from_index(error, "catalog"))?;
    let Some(store_value) = parsed
        .entry(KEY_DSS)
        .map_err(|error| PdfReadError::from_index(error, "catalog"))?
        .and_then(|entry| catalog.get(entry.value.clone()))
    else {
        return Ok(ValidationMaterial::default());
    };

    let store = match complete_object_reference(store_value).map_err(|_ignored| MALFORMED)? {
        Some(reference) => index
            .object_body_reference(reference)
            .and_then(|body| dictionary_at(&body, 0))
            .map(|(dictionary, _end)| dictionary)
            .ok_or(MALFORMED)?,
        None => store_value.to_vec(),
    };
    let parsed =
        PdfDictionary::parse(&store).map_err(|error| PdfReadError::from_index(error, "DSS"))?;
    let category = |key: &[u8]| -> Result<Vec<Vec<u8>>, PdfReadError> {
        let Some(value) = parsed
            .entry(key)
            .map_err(|error| PdfReadError::from_index(error, "DSS"))?
            .and_then(|entry| store.get(entry.value.clone()))
        else {
            return Ok(Vec::new());
        };
        let references = validation_references(index, value)
            .map_err(|error| PdfReadError::from_index(error, "DSS"))?;
        references
            .into_iter()
            .map(|reference| {
                index
                    .stream_payload(reference)
                    .map_err(|error| PdfReadError::from_index(error, "DSS stream"))?
                    .ok_or(PdfReadError::Malformed("DSS stream"))
            })
            .collect()
    };
    Ok(ValidationMaterial {
        certificates: category(KEY_CERTS)?,
        ocsp_responses: category(KEY_OCSPS)?,
        crls: category(KEY_CRLS)?,
    })
}

#[cfg(test)]
mod tests;
