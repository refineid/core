// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use core::mem::size_of;

pub(super) use super::{
    END_OF_FILE_MARKER, END_OF_LINE_CR, END_OF_LINE_CRLF, END_OF_LINE_LF, PdfDate, PdfDocument,
    PdfReadError, SignatureKind, SubFilter, pdf_date,
};

pub(super) use crate::ber::{BerTag, Sequence, tlv};

pub(super) use crate::cades::DigestAlgorithm;

pub(super) use crate::pades::index::{PdfIndex, PdfObjectReference, find_first, find_last};

pub(super) use crate::pades::{
    SignatureMetadata, append_validation_store, prepare, prepare_document_timestamp,
};

pub(super) use crate::verification::exactly;

pub(super) use crate::verification::revision::{DocumentChange, Revision};

pub(super) use refineid_cms::x509::DateTime;

mod part_1;

mod part_2;

/// Signature space reserved by the fixtures, in bytes.
const FIXTURE_CAPACITY: usize = 256;

/// Payload of the synthetic `CMS` blob.
const SYNTHETIC_SIGNED_DATA: &[u8] = b"synthetic signed data";

/// Payload of the synthetic timestamp token.
const SYNTHETIC_TIMESTAMP_TOKEN: &[u8] = b"synthetic timestamp token";

/// Synthetic `/DSS` certificate stream content.
const SYNTHETIC_CERTIFICATE: &[u8] = b"synthetic certificate";

/// Synthetic `/DSS` `OCSP` stream content.
const SYNTHETIC_OCSP_RESPONSE: &[u8] = b"synthetic ocsp response";

/// Synthetic `/DSS` `CRL` stream content.
const SYNTHETIC_CRL: &[u8] = b"synthetic crl";

/// The `/M` entry the fixtures write: a synthetic local time two
/// hours ahead of UT.
const SIGNING_TIME_ENTRY: &str = "D:20010203040506+02'00'";

/// [`SIGNING_TIME_ENTRY`] in UTC.
const SIGNING_TIME_UTC: (u16, u8, u8, u8, u8, u8) = (2001, 2, 3, 2, 5, 6);

/// The page objects every fixture starts from, numbered from one.
const PAGE_OBJECTS: &[&str] = &[
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
];

/// Number of the first object in a fixture.
const FIRST_OBJECT: usize = 1;

/// Digits of a cross-reference table offset (ISO 32000-1 sec.7.5.4).
const XREF_OFFSET_DIGITS: usize = 10;

/// Digits of a cross-reference table generation.
const XREF_GENERATION_DIGITS: usize = 5;

/// Generation of the free-list head, object zero.
const FREE_HEAD_GENERATION: u32 = 65_535;

/// Offset written for the free-list head, and generation of most
/// fixture objects.
const ZERO: usize = 0;

/// Hour, minute and second of a date string that stops at the day.
const MIDNIGHT: u8 = 0;

/// Cross-reference stream entry type of an object at a byte offset
/// (ISO 32000-1 sec.7.5.8.3, Table 18).
const XREF_TYPE_DIRECT: u8 = 1;

/// Cross-reference stream entry type of an object inside an object
/// stream.
const XREF_TYPE_COMPRESSED: u8 = 2;

/// Cross-reference table keyword of an object in use
/// (ISO 32000-1 sec.7.5.4).
const IN_USE: &str = "n";

/// Cross-reference table keyword of a free entry.
const FREE: &str = "f";

/// A keyword ISO 32000-1 sec.7.5.4 does not define.
const UNDEFINED_FLAG: &str = "x";

/// Number of the object the fixtures add after the page objects.
const EXTRA_OBJECT: usize = PAGE_OBJECTS.len() + FIRST_OBJECT;

/// A white-space character (ISO 32000-1 sec.7.2.2, Table 1).
const NUL: u8 = 0x00;

/// LINE TABULATION, which ISO 32000-1 sec.7.2.2 does not list as
/// white space.
const VERTICAL_TAB: u8 = 0x0B;

/// `/Size` of a fixture whose first update takes high object
/// numbers.
const HIGH_SIZE: usize = 40;

/// `/Size` patched in so a later update takes lower numbers; the
/// same digit count as the size the first update writes.
const LOW_SIZE: usize = 10;

/// `miniz_oxide` compression level for the flate fixture.
const FLATE_LEVEL: u8 = 6;

/// The generation the stream fixture gives the page object.
const PAGE_GENERATION: u16 = 1;

/// A hex digit that is not zero padding.
const NONZERO_HEX_DIGIT: u8 = b'1';

/// A DER `SEQUENCE` around `content`, standing in for a `CMS`
/// `ContentInfo`.
fn sequence(content: &[u8]) -> Vec<u8> {
    tlv(
        u8::try_from(Sequence::TAG).expect("SEQUENCE is a one-byte tag"),
        content,
    )
}

/// Bytes of `objects`, numbered from one, behind the PDF header.
fn objects_prefix(objects: &[Vec<u8>]) -> (Vec<u8>, Vec<usize>) {
    let mut pdf = Vec::from("%PDF-1.7\n");
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n", index + FIRST_OBJECT).as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    (pdf, offsets)
}

/// One classic cross-reference entry line (ISO 32000-1 sec.7.5.4).
fn entry_line(offset: usize, flag: &str) -> String {
    format!(
        "{offset:0width$} {ZERO:0generation$} {flag} \n",
        width = XREF_OFFSET_DIGITS,
        generation = XREF_GENERATION_DIGITS
    )
}

/// The free-list head line.
fn free_head_line() -> String {
    format!(
        "{ZERO:0offset$} {FREE_HEAD_GENERATION} f \n",
        offset = XREF_OFFSET_DIGITS
    )
}

/// A PDF of `objects` closed by a classic cross-reference table,
/// with `trailer_extra` inside the trailer dictionary.
fn classic_pdf(objects: &[Vec<u8>], trailer_extra: &str) -> Vec<u8> {
    let (mut pdf, offsets) = objects_prefix(objects);
    let xref_at = pdf.len();
    let size = objects.len() + FIRST_OBJECT;
    pdf.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
    pdf.extend_from_slice(free_head_line().as_bytes());
    for offset in &offsets {
        pdf.extend_from_slice(entry_line(*offset, IN_USE).as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {size} /Root 1 0 R{trailer_extra} >>\nstartxref\n{xref_at}\n%%EOF\n"
        )
        .as_bytes(),
    );
    pdf
}

/// `pdf` with the one occurrence of `old` replaced by `new`.
fn replaced(pdf: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let at = find_first(pdf, old).expect("the fixture carries the text");
    let mut out = pdf[..at].to_vec();
    out.extend_from_slice(new);
    out.extend_from_slice(&pdf[at + old.len()..]);
    out
}

/// Offset of the header of object `number`.
fn object_offset(pdf: &[u8], number: usize) -> usize {
    find_first(pdf, format!("\n{number} 0 obj").as_bytes()).expect("the object is written")
        + FIRST_OBJECT
}

/// `pdf` with the classic entry of object `number` flagged `flag`.
fn reflagged(pdf: &[u8], number: usize, flag: &str) -> Vec<u8> {
    let offset = object_offset(pdf, number);
    replaced(
        pdf,
        entry_line(offset, IN_USE).as_bytes(),
        entry_line(offset, flag).as_bytes(),
    )
}

/// The offset the last `startxref` of `pdf` names.
fn last_start_xref(pdf: &[u8]) -> usize {
    crate::pades::index::find_start_xref(pdf).expect("the base has a startxref")
}

/// `pdf` extended by an incremental update adding `objects`, its
/// trailer carrying `trailer_extra` before `/Prev`.
fn append_update(pdf: &[u8], objects: &[(usize, &str)], trailer_extra: &str) -> Vec<u8> {
    let previous = last_start_xref(pdf);
    let mut out = pdf.to_vec();
    let mut entries = String::new();
    for (number, body) in objects {
        entries.push_str(&format!("{number} 1\n{}", entry_line(out.len(), IN_USE)));
        out.extend_from_slice(format!("{number} 0 obj\n{body}\nendobj\n").as_bytes());
    }
    let xref_at = out.len();
    let size = EXTRA_OBJECT + objects.len();
    out.extend_from_slice(
        format!(
            "xref\n{entries}trailer\n<< /Size {size} /Root 1 0 R{trailer_extra} /Prev {previous} \
             >>\nstartxref\n{xref_at}\n%%EOF\n"
        )
        .as_bytes(),
    );
    out
}

/// The outcome of reading `pdf`, reduced to the signature count.
fn read(pdf: &[u8]) -> Result<usize, PdfReadError> {
    PdfDocument::parse(pdf).map(|document| document.signatures().len())
}

/// The page objects as owned bodies.
fn page_objects() -> Vec<Vec<u8>> {
    PAGE_OBJECTS.iter().map(|body| Vec::from(*body)).collect()
}

/// One row of a cross-reference stream: the object number, its
/// type, and the second and third fields (ISO 32000-1 Table 18).
struct Row {
    number: usize,
    kind: u8,
    second: usize,
    third: u16,
}

/// A cross-reference stream object numbered `number` listing `rows`
/// and itself at `at`, unfiltered, with `/W [1 4 2]`.
fn xref_stream(number: usize, at: usize, rows: &[Row], size: usize, extra: &str) -> Vec<u8> {
    let [type_width, offset_width, generation_width] =
        [size_of::<u8>(), size_of::<u32>(), size_of::<u16>()];
    let mut index = String::new();
    let mut data = Vec::new();
    let own = Row {
        number,
        kind: XREF_TYPE_DIRECT,
        second: at,
        third: u16::MIN,
    };
    for row in rows.iter().chain(core::iter::once(&own)) {
        index.push_str(&format!("{} 1 ", row.number));
        data.push(row.kind);
        data.extend_from_slice(
            &u32::try_from(row.second)
                .expect("small fixture")
                .to_be_bytes(),
        );
        data.extend_from_slice(&row.third.to_be_bytes());
    }
    let mut object = format!(
        "{number} 0 obj\n<< /Type /XRef /Size {size} /Root 1 0 R{extra} /Index [{index}] \
         /W [{} {} {}] /Length {} >>\nstream\n",
        type_width,
        offset_width,
        generation_width,
        data.len()
    )
    .into_bytes();
    object.extend_from_slice(&data);
    object.extend_from_slice(b"\nendstream\nendobj\n");
    object
}

/// `pdf` closed by `stream`, written at its end, and a `startxref`
/// naming it.
fn closed_by(mut pdf: Vec<u8>, stream: &[u8]) -> Vec<u8> {
    let at = pdf.len();
    pdf.extend_from_slice(stream);
    pdf.extend_from_slice(format!("startxref\n{at}\n%%EOF\n").as_bytes());
    pdf
}

/// The direct rows of objects at `offsets`, numbered from one.
fn direct_rows(offsets: &[usize]) -> Vec<Row> {
    offsets
        .iter()
        .enumerate()
        .map(|(index, offset)| Row {
            number: index + FIRST_OBJECT,
            kind: XREF_TYPE_DIRECT,
            second: *offset,
            third: u16::MIN,
        })
        .collect()
}

/// The page objects closed by an unfiltered cross-reference stream
/// (ISO 32000-1 sec.7.5.8).
fn stream_pdf() -> Vec<u8> {
    let objects = page_objects();
    let (pdf, offsets) = objects_prefix(&objects);
    let stream_number = objects.len() + FIRST_OBJECT;
    let at = pdf.len();
    let rows = direct_rows(&offsets);
    closed_by(
        pdf,
        &xref_stream(stream_number, at, &rows, stream_number + FIRST_OBJECT, ""),
    )
}

/// An unfiltered object stream (ISO 32000-1 sec.7.5.7) holding
/// `bodies` as objects numbered from `first_number`.
fn object_stream(first_number: usize, bodies: &[Vec<u8>]) -> Vec<u8> {
    let mut table = String::new();
    let mut content = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        table.push_str(&format!("{} {} ", first_number + index, content.len()));
        content.extend_from_slice(body);
        content.push(b' ');
    }
    let mut payload = table.clone().into_bytes();
    payload.extend_from_slice(&content);
    let mut object = format!(
        "<< /Type /ObjStm /N {} /First {} /Length {} >>\nstream\n",
        bodies.len(),
        table.len(),
        payload.len()
    )
    .into_bytes();
    object.extend_from_slice(&payload);
    object.extend_from_slice(b"\nendstream");
    object
}

/// A PDF of `direct` objects numbered from one, then `packed`
/// objects inside one object stream, closed by a cross-reference
/// stream.
fn object_stream_pdf(direct: &[Vec<u8>], packed: &[Vec<u8>]) -> Vec<u8> {
    let first_packed = direct.len() + FIRST_OBJECT;
    let container = first_packed + packed.len();
    let (mut pdf, offsets) = objects_prefix(direct);
    let container_at = pdf.len();
    pdf.extend_from_slice(format!("{container} 0 obj\n").as_bytes());
    pdf.extend_from_slice(&object_stream(first_packed, packed));
    pdf.extend_from_slice(b"\nendobj\n");
    let mut rows = direct_rows(&offsets);
    for index in 0..packed.len() {
        rows.push(Row {
            number: first_packed + index,
            kind: XREF_TYPE_COMPRESSED,
            second: container,
            third: u16::try_from(index).expect("small fixture"),
        });
    }
    rows.push(Row {
        number: container,
        kind: XREF_TYPE_DIRECT,
        second: container_at,
        third: u16::MIN,
    });
    let stream_number = container + FIRST_OBJECT;
    let at = pdf.len();
    closed_by(
        pdf,
        &xref_stream(stream_number, at, &rows, stream_number + FIRST_OBJECT, ""),
    )
}

/// `pdf` signed once with the synthetic `CMS`, and the digest the
/// writer computed over the placeholder's spans.
fn signed(pdf: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let metadata = SignatureMetadata {
        signing_time: Some(SIGNING_TIME_ENTRY.to_owned()),
        ..SignatureMetadata::default()
    };
    let placeholder = prepare(pdf, &metadata, FIXTURE_CAPACITY).expect("the fixture prepares");
    let digest = placeholder.digest(DigestAlgorithm::Sha256);
    let document = placeholder
        .finish(&sequence(SYNTHETIC_SIGNED_DATA))
        .expect("the CMS fits");
    (document, digest)
}

/// The one signature of `pdf`.
fn only_signature(pdf: &[u8]) -> super::PdfSignature {
    let document = PdfDocument::parse(pdf).expect("the signed PDF parses");
    let [signature] = exactly(document.signatures(), "exactly one signature");
    signature.clone()
}
