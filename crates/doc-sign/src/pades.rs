//! `PAdES`: a `CAdES` signature carried inside a PDF.
//!
//! The signature is appended as an *incremental update* -- the original
//! bytes are never touched, and everything new goes after them with a
//! fresh cross-reference section pointing back at the old one. That is
//! not a stylistic choice: `/ByteRange` covers the whole file either
//! side of the signature, so any edit to the original would invalidate
//! the signature it is meant to carry.
//!
//! # The circularity, and how it is broken
//!
//! A PDF signature signs the file it lives in. The signature's own
//! octets cannot be part of what is signed, so `/ByteRange` names two
//! spans -- everything before the signature and everything after it --
//! and the hole between them is exactly the `/Contents` hex string.
//!
//! Writing that requires knowing offsets that depend on what is written.
//! [`prepare`] resolves it by emitting the update with fixed-width
//! placeholders, so patching the real numbers in afterwards cannot move
//! a single byte. [`Placeholder::finish`] then splices the DER into the
//! hole without shifting anything.
//!
//! # Scope
//!
//! Both cross-reference shapes: classic tables and the streams that
//! replaced them in PDF 1.5, with the objects those index inside
//! object streams (`xref_stream`). A revision is closed in the shape
//! the document already uses. A stream behind a filter or predictor
//! this reader does not decode is refused with
//! [`PdfError::UnsupportedCrossReferenceStream`] rather than
//! mis-signed: an update whose xref the reader cannot follow produces a
//! file that opens and shows a broken signature, which is worse than a
//! refusal.
//!
//! # Conformance
//!
//! - ISO 32000-1 sec.12.8: signature dictionary, `/ByteRange`.
//! - ETSI EN 319 142-1: the `PAdES` baseline. `/SubFilter` is
//!   `ETSI.CAdES.detached`, which is what makes it `PAdES` rather than a
//!   legacy PKCS#7 signature.

use crate::cades::DigestAlgorithm;

mod appearance;
pub(crate) mod index;
mod spot;
mod stamp;
mod xref_stream;

pub use appearance::VisibleSignature;
#[cfg(test)]
use index::find_first;
use index::{
    ARRAY_CLOSE, ARRAY_OPEN, PdfDictionary, PdfIndex, PdfObjectReference, PdfValueParser,
    complete_object_reference, dictionary_integer, dictionary_reference, dictionary_value,
    validation_references,
};
pub use stamp::StampLanguage;
use std::collections::HashSet;

/// Signature dictionary `/SubFilter` for `PAdES` (EN 319 142-1 sec.5.1).
const SUBFILTER_PADES: &str = "/ETSI.CAdES.detached";

/// Default space reserved for the signature, in bytes.
///
/// A `CAdES` `SignedData` carrying an RSA-3072 signature and a `FINEID`
/// certificate chain lands near 6 KiB. The rest is headroom for
/// timestamp tokens, which a B-T upgrade adds without the file being
/// re-signed from scratch -- and there is room for several, because
/// several is what a signature that wants to outlive one authority's
/// standing asks for.
///
/// 16 KiB was the figure while a signature carried one token. Measured
/// 2026-08-03, a signature over four qualified timestamps with
/// long-term validation material needed 23 500 bytes, so 16 KiB failed
/// at the last step of signing -- after the card operation, after every
/// round trip. A fifth token puts it near 29 KiB. 48 KiB leaves room
/// for a sixth and for an authority whose chain is larger than the ones
/// measured.
///
/// The cost is padding: the hole is written as hex, so this is 96 KiB
/// in the file whether or not it is used. A caller who knows it wants
/// no timestamps can pass less -- [`prepare`] takes the capacity, and
/// this is only the default. Sizing it from the number of authorities
/// requested would be better than either, and wants the count plumbed
/// down to here.
pub const DEFAULT_SIGNATURE_CAPACITY: usize = 49_152;

/// Width of each `/ByteRange` number, in decimal digits.
///
/// Fixed so the array can be patched without moving anything after it.
/// Ten digits addresses just under 10 GB, past any PDF that exists.
const BYTE_RANGE_DIGITS: usize = 10;

/// Why a PDF could not be prepared for signing.
///
/// `SignatureTooLarge` is wider than the other variants because it
/// carries both numbers a caller needs to act on -- what was needed and
/// what was reserved. Boxing two `usize` to even the variants out would
/// trade a pointer chase for nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdfError {
    /// No `%PDF-` header: not a PDF at all.
    NotAPdf,
    /// No `startxref`, or it does not parse.
    MissingStartXref,
    /// The cross-reference chain could not be read.
    MissingTrailer,
    /// The trailer has no `/Root`.
    MissingCatalogReference,
    /// The object the trailer points at is not in the file.
    MissingObject(u32),
    /// A cross-reference or object stream uses a filter or predictor
    /// this reader does not decode.
    UnsupportedCrossReferenceStream,
    /// The document is encrypted; this writer cannot extend it.
    UnsupportedEncryption,
    /// The catalog has no `/Pages`, or the page tree has no leaf.
    MissingPageTree,
    /// Existing `AcroForm` fields cannot be read safely enough to choose
    /// a distinct signature-field name.
    UnreadableForm,
    /// An existing document security store cannot be retained safely.
    UnreadableValidationStore,
    /// The signature did not fit the reserved space.
    ///
    /// Both numbers are `u32` rather than `usize`: a reserved signature
    /// past four gigabytes is not a case worth widening the error for,
    /// and the narrower pair keeps this variant close in size to the
    /// rest.
    SignatureTooLarge {
        /// Bytes the signature needed.
        needed: u32,
        /// Bytes reserved.
        capacity: u32,
    },
    /// The document structure is corrupt or truncated.
    Corrupt,
    /// A PDF value does not follow the value grammar, or a dictionary
    /// repeats a key (ISO 32000-1 sec.7.3).
    MalformedValue,
    /// PDF values nest deeper than this reader accepts.
    NestingTooDeep,
    /// The `/Prev` chain holds more cross-reference sections than this
    /// reader follows.
    TooManyRevisions,
}

impl core::fmt::Display for PdfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::NotAPdf => f.write_str("not a PDF: no %PDF- header"),
            Self::MissingStartXref => f.write_str("no usable startxref"),
            Self::MissingTrailer => f.write_str("the cross-reference chain could not be read"),
            Self::MissingCatalogReference => f.write_str("the trailer has no /Root"),
            Self::MissingObject(number) => write!(f, "object {number} is not in the file"),
            Self::UnsupportedCrossReferenceStream => {
                f.write_str("the cross-reference stream uses an unsupported encoding")
            }
            Self::UnsupportedEncryption => {
                f.write_str("the document is encrypted, which this writer cannot extend")
            }
            Self::MissingPageTree => f.write_str("the catalog has no reachable first page"),
            Self::UnreadableForm => f.write_str("the existing PDF form is not safely readable"),
            Self::UnreadableValidationStore => {
                f.write_str("the existing PDF validation store is not safely readable")
            }
            Self::SignatureTooLarge { needed, capacity } => write!(
                f,
                "the signature needs {needed} bytes but {capacity} were reserved"
            ),
            Self::Corrupt => f.write_str("the document structure is corrupt or truncated"),
            Self::MalformedValue => f.write_str("a PDF value does not parse"),
            Self::NestingTooDeep => f.write_str("PDF values nest too deeply"),
            Self::TooManyRevisions => {
                f.write_str("the cross-reference chain has too many sections")
            }
        }
    }
}

impl core::error::Error for PdfError {}

/// What to record about the signature in the document.
#[derive(Debug, Clone, Default)]
pub struct SignatureMetadata {
    /// `/Reason`, why the document was signed.
    pub reason: Option<String>,
    /// `/Location`, where it was signed.
    pub location: Option<String>,
    /// `/ContactInfo`, how to reach the signer.
    pub contact: Option<String>,
    /// `/Name`, the signer as displayed. Readers prefer the
    /// certificate's subject when this is absent, which is usually
    /// better than a self-asserted string.
    pub name: Option<String>,
    /// `/M`, the claimed signing time as a PDF date string.
    pub signing_time: Option<String>,
    /// Visible widget appearance authenticated by this signature.
    ///
    /// `None` retains the standard invisible signature field.
    pub visible_signature: Option<VisibleSignature>,
}

/// A PDF with the signature update written and the hole still empty.
#[derive(Debug, Clone)]
pub struct Placeholder {
    /// Whole document, placeholders patched, signature hole zeroed.
    document: Vec<u8>,
    /// `[start1, len1, start2, len2]`, as written into `/ByteRange`.
    byte_range: [usize; 4],
    /// Offset of the `<` that opens `/Contents`.
    contents_open: usize,
    /// Signature capacity in bytes (half the hex characters).
    capacity: usize,
}

impl Placeholder {
    /// The octets the signature is computed over.
    ///
    /// The two `/ByteRange` spans concatenated, in order -- everything
    /// except the signature's own hex string. This is what gets hashed
    /// and becomes the `CAdES` `message-digest`.
    #[must_use]
    pub fn signed_octets(&self) -> Vec<u8> {
        let [start1, len1, start2, len2] = self.byte_range;
        let mut out = Vec::with_capacity(len1.saturating_add(len2));
        if let Some(span1) = self.document.get(start1..start1.saturating_add(len1)) {
            out.extend_from_slice(span1);
        }
        if let Some(span2) = self.document.get(start2..start2.saturating_add(len2)) {
            out.extend_from_slice(span2);
        }
        out
    }

    /// Digest of [`Self::signed_octets`] under `algorithm`.
    #[must_use]
    pub fn digest(&self, algorithm: DigestAlgorithm) -> Vec<u8> {
        algorithm.digest(&self.signed_octets())
    }

    /// The placeholder with the last occurrence of `old`, the one in
    /// the dictionary this placeholder adds, replaced by `new` of the
    /// same length, so every offset stays true: a test writes a
    /// dictionary entry the writer does not.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn respelled(mut self, old: &[u8], new: &[u8]) -> Self {
        assert_eq!(old.len(), new.len(), "a respelling keeps every offset");
        let at = self
            .document
            .windows(old.len())
            .rposition(|window| window == old)
            .expect("the placeholder carries the text");
        self.document
            .get_mut(at..at.saturating_add(old.len()))
            .expect("in range")
            .copy_from_slice(new);
        self
    }

    /// Splice the CMS into the reserved hole.
    ///
    /// Nothing moves: the DER is hex-encoded into the placeholder and
    /// the remaining space stays as zero padding, which is what the
    /// reserved length is for. Every offset written earlier stays true.
    ///
    /// # Errors
    /// [`PdfError::SignatureTooLarge`] if the CMS exceeds the capacity
    /// reserved by [`prepare`]. Raise the capacity and prepare again --
    /// the signature cannot be trimmed to fit.
    pub fn finish(mut self, cms_der: &[u8]) -> Result<Vec<u8>, PdfError> {
        if cms_der.len() > self.capacity {
            return Err(PdfError::SignatureTooLarge {
                needed: u32::try_from(cms_der.len()).unwrap_or(u32::MAX),
                capacity: u32::try_from(self.capacity).unwrap_or(u32::MAX),
            });
        }
        // The hex field starts one byte past the opening '<'.
        let mut cursor = self.contents_open.saturating_add(1);
        for byte in cms_der {
            let (high, low) = hex_pair(*byte);
            let high_slot = self.document.get_mut(cursor).ok_or(PdfError::Corrupt)?;
            *high_slot = high;
            let low_slot = self
                .document
                .get_mut(cursor.saturating_add(1))
                .ok_or(PdfError::Corrupt)?;
            *low_slot = low;
            cursor = cursor.saturating_add(2);
        }
        Ok(self.document)
    }
}

/// Uppercase hex digits of one byte.
fn hex_pair(byte: u8) -> (u8, u8) {
    /// Digits used for the hex string.
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    /// Bits in a hex digit.
    const NIBBLE: usize = 4;
    /// Mask for the low nibble.
    const LOW_MASK: usize = 0x0F;
    let value = usize::from(byte);
    (DIGITS[value >> NIBBLE], DIGITS[value & LOW_MASK])
}

/// Append a signature placeholder to `pdf`.
///
/// Produces the complete document with the incremental update in place
/// and the signature hole reserved but empty. Hash
/// [`Placeholder::signed_octets`], sign that on the card, build the
/// `CAdES`, and hand it to [`Placeholder::finish`].
///
/// # Errors
/// See [`PdfError`]. A malformed or unsupported PDF is refused rather
/// than half-signed.
pub fn prepare(
    pdf: &[u8],
    metadata: &SignatureMetadata,
    capacity: usize,
) -> Result<Placeholder, PdfError> {
    prepare_kind(pdf, metadata, capacity, Reserved::Signature)
}

/// Reserve space for a document timestamp rather than a signature.
///
/// A `PAdES` archive timestamp is its own revision: the same
/// placeholder machinery, but `EN 319 142-1 sec.5.4.3` requires
/// `/Type /DocTimeStamp`, asks for `/SubFilter /ETSI.RFC3161`, and puts
/// a bare RFC 3161 token in `/Contents` where a signature would put a
/// `CMS SignedData`. The byte range covers the whole document including
/// this dictionary, so the token attests everything before it -- the
/// earlier signature and the validation store included.
///
/// No metadata is written. The same clause says `Name`, `M`,
/// `Location`, `Reason` and `ContactInfo` should be absent, because the
/// token already carries that information and a reader should trust the
/// token over a dictionary entry nobody signed.
///
/// # Errors
/// See [`PdfError`].
pub fn prepare_document_timestamp(pdf: &[u8], capacity: usize) -> Result<Placeholder, PdfError> {
    prepare_kind(
        pdf,
        &SignatureMetadata::default(),
        capacity,
        Reserved::DocumentTimestamp,
    )
}

/// Which kind of dictionary the reserved hole belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reserved {
    /// `/Type /Sig`, holding a `CAdES` detached signature.
    Signature,
    /// `/Type /DocTimeStamp`, holding an RFC 3161 token.
    DocumentTimestamp,
}

impl Reserved {
    /// The `/Type` and `/SubFilter` this kind carries.
    const fn dictionary_head(self) -> (&'static str, &'static str) {
        match self {
            Self::Signature => ("/Sig", SUBFILTER_PADES),
            Self::DocumentTimestamp => ("/DocTimeStamp", "/ETSI.RFC3161"),
        }
    }

    /// First field-name candidate, derived from the new object number.
    fn field_name_base(self, signature_number: u32) -> String {
        match self {
            Self::Signature => format!("Signature{signature_number}"),
            Self::DocumentTimestamp => format!("Timestamp{signature_number}"),
        }
    }
}

/// Shared body of [`prepare`] and [`prepare_document_timestamp`].
fn prepare_kind(
    pdf: &[u8],
    metadata: &SignatureMetadata,
    capacity: usize,
    kind: Reserved,
) -> Result<Placeholder, PdfError> {
    if !pdf.starts_with(b"%PDF-") {
        return Err(PdfError::NotAPdf);
    }
    let index = PdfIndex::parse(pdf)?;
    // The index refuses an encrypted document: the update this writer
    // produces carries no crypt filter, so it would be unreadable.
    let trailer = index.trailer();
    let catalog =
        dictionary_reference(trailer, b"/Root").ok_or(PdfError::MissingCatalogReference)?;
    let catalog_number = catalog.number;
    let next_object = dictionary_integer(trailer, b"/Size").unwrap_or(0).max(1);

    // Object numbers for what the update adds.
    let signature_number = next_object;
    let field_number = next_object.saturating_add(1);
    let rendered_appearance = rendered_signature_appearance(kind, metadata);
    let new_size = field_number.saturating_add(if rendered_appearance.is_some() { 3 } else { 1 });
    let catalog_reference = catalog;
    let catalog = index
        .object_body_reference(catalog_reference)
        .ok_or(PdfError::MissingObject(catalog_number))?;
    let field_name = unique_field_name(&index, &catalog, kind, signature_number)?;
    let (page_number, page) = signature_page(&index, &catalog, rendered_appearance.is_some())?;

    let mut update = Vec::new();
    let mut offsets: Vec<(PdfObjectReference, usize)> = Vec::new();
    let base = pdf.len();

    // The original file must end with a newline before the update, or
    // the first appended token joins the last existing one.
    let mut out = pdf.to_vec();
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let update_start = out.len();

    // --- the signature dictionary, with placeholders ------------------
    offsets.push((PdfObjectReference::fresh(signature_number), update_start));
    push_dictionary_head(&mut update, signature_number, kind, metadata);
    update.extend_from_slice(b"/ByteRange [");
    let byte_range_at = update_start.saturating_add(update.len());
    // Four fixed-width fields, patched once the offsets are known.
    for _ in 0..4 {
        update.push(b' ');
        update.extend_from_slice(&b"0".repeat(BYTE_RANGE_DIGITS));
    }
    update.extend_from_slice(b" ]\n/Contents ");
    let contents_open = update_start.saturating_add(update.len());
    update.push(b'<');
    update.extend_from_slice(&b"0".repeat(capacity.saturating_mul(2)));
    update.push(b'>');
    update.extend_from_slice(b"\n>>\nendobj\n");

    // --- the signature field and optional visible appearance ----------
    for (number, object) in signature_field_objects(
        &index,
        page_number,
        &page,
        field_number,
        signature_number,
        &field_name,
        rendered_appearance.as_ref(),
    ) {
        offsets.push((
            PdfObjectReference::fresh(number),
            update_start.saturating_add(update.len()),
        ));
        update.extend_from_slice(&object);
    }

    // --- the page the widget lives on ---------------------------------
    //
    // A signature field is a widget annotation, and PDF 32000-1
    // sec.12.7.3.1 requires a widget to appear in the `/Annots` of the
    // page it is on. Listing it only in `/AcroForm/Fields` leaves it
    // orphaned: readers that walk from the field to its page find
    // nothing there. Poppler tolerates that and reports a valid
    // signature; the EU DSS validator throws on it, so the signature
    // is unverifiable exactly where it matters.
    match plan_annotation(&page, field_number)? {
        AnnotsTarget::Page(body) => {
            offsets.push((
                PdfObjectReference::fresh(page_number),
                update_start.saturating_add(update.len()),
            ));
            update.extend_from_slice(format!("{page_number} 0 obj\n").as_bytes());
            update.extend_from_slice(&body);
            update.extend_from_slice(b"\nendobj\n");
        }
        AnnotsTarget::Array(array_number) => {
            let array = index
                .object_body(array_number)
                .ok_or(PdfError::MissingObject(array_number))?;
            let entry = format!("{field_number} 0 R");
            let body = append_to_array_object(&array, &entry)?;
            offsets.push((
                PdfObjectReference::fresh(array_number),
                update_start.saturating_add(update.len()),
            ));
            update.extend_from_slice(format!("{array_number} 0 obj\n").as_bytes());
            update.extend_from_slice(&body);
            update.extend_from_slice(b"\nendobj\n");
        }
    }

    // --- the catalog, reissued with an AcroForm -----------------------
    for target in plan_field_list(&index, &catalog, field_number)? {
        let (edited, edited_body) = match target {
            FieldListTarget::Catalog(body) => (catalog_reference, body),
            FieldListTarget::Object(number, body) => (PdfObjectReference::fresh(number), body),
        };
        offsets.push((edited, update_start.saturating_add(update.len())));
        update.extend_from_slice(format!("{} obj\n", edited.header()).as_bytes());
        update.extend_from_slice(&edited_body);
        update.extend_from_slice(b"\nendobj\n");
    }

    // --- cross-reference section and trailer --------------------------
    push_xref_and_trailer(
        &mut update,
        update_start,
        &mut offsets,
        new_size,
        catalog_reference,
        &index,
    )?;

    out.extend_from_slice(&update);
    let _ = base;
    Ok(finish_placeholder(
        out,
        byte_range_at,
        contents_open,
        capacity,
    ))
}

fn rendered_signature_appearance(
    kind: Reserved,
    metadata: &SignatureMetadata,
) -> Option<appearance::RenderedAppearance> {
    metadata
        .visible_signature
        .filter(|_visible| kind == Reserved::Signature)
        .map(VisibleSignature::render)
}

/// The page carrying the signature widget.
///
/// A visible mark goes where a paper signature does: the end of the
/// document, so it stands under everything it signs. An invisible
/// widget has no such place, and stays on the first page a reader
/// opens.
fn signature_page(
    index: &PdfIndex<'_>,
    catalog: &[u8],
    visible: bool,
) -> Result<(u32, Vec<u8>), PdfError> {
    let number = if visible {
        last_page_number(index, catalog)?
    } else {
        first_page_number(index, catalog)?
    };
    let page = index
        .object_body(number)
        .ok_or(PdfError::MissingObject(number))?;
    Ok((number, page))
}

fn signature_field_objects(
    index: &PdfIndex<'_>,
    page_number: u32,
    page: &[u8],
    field_number: u32,
    signature_number: u32,
    field_name: &str,
    appearance: Option<&appearance::RenderedAppearance>,
) -> Vec<(u32, Vec<u8>)> {
    let Some(appearance) = appearance else {
        let field = format!(
            "{field_number} 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig /T ({field_name}) \
             /V {signature_number} 0 R /P {page_number} 0 R /Rect [0 0 0 0] /F 132 >>\nendobj\n"
        );
        return vec![(field_number, field.into_bytes())];
    };

    let appearance_number = field_number.saturating_add(1);
    let font_number = field_number.saturating_add(2);
    let rectangle = visible_signature_rectangle(index, page_number, page, appearance.side);
    let field = format!(
        "{field_number} 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig \
         /T ({field_name}) /V {signature_number} 0 R /P {page_number} 0 R \
         /Rect [{:.4} {:.4} {:.4} {:.4}] /F 132 \
         /AP << /N {appearance_number} 0 R >> >>\nendobj\n",
        rectangle[0], rectangle[1], rectangle[2], rectangle[3]
    );
    let mut form = format!(
        "{appearance_number} 0 obj\n<< /Type /XObject /Subtype /Form \
         /BBox [0 0 {:.4} {:.4}] \
         /Resources << /Font << /{} {font_number} 0 R >> >> \
         /Length {} >>\nstream\n",
        appearance.side,
        appearance.side,
        appearance::FONT_RESOURCE_NAME,
        appearance.operators.len()
    )
    .into_bytes();
    form.extend_from_slice(&appearance.operators);
    form.extend_from_slice(b"endstream\nendobj\n");
    let font = format!(
        "{font_number} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /{} \
         /Encoding /WinAnsiEncoding >>\nendobj\n",
        appearance.font
    );
    vec![
        (field_number, field.into_bytes()),
        (appearance_number, form),
        (font_number, font.into_bytes()),
    ]
}

/// Keep the first occurrence of each reference.
fn ordered_unique_references(
    references: impl IntoIterator<Item = PdfObjectReference>,
) -> Vec<PdfObjectReference> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for reference in references {
        if seen.insert(reference) {
            unique.push(reference);
        }
    }
    unique
}

/// A direct reference array, in stable first-seen order.
fn reference_array_text(references: &[PdfObjectReference]) -> String {
    let body = references
        .iter()
        .map(|reference| reference.rendered())
        .collect::<Vec<_>>()
        .join(" ");
    format!("[{body}]")
}

/// Replace one byte span without transcoding any retained PDF bytes.
fn replace_bytes(bytes: &[u8], span: core::ops::Range<usize>, replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        bytes
            .len()
            .saturating_sub(span.len())
            .saturating_add(replacement.len()),
    );
    out.extend_from_slice(&bytes[..span.start]);
    out.extend_from_slice(replacement);
    out.extend_from_slice(&bytes[span.end..]);
    out
}

/// Insert one entry before the outer dictionary's closing delimiter.
fn insert_dictionary_entry(bytes: &[u8], closing: usize, entry: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().saturating_add(entry.len()).saturating_add(2));
    out.extend_from_slice(&bytes[..closing]);
    out.extend_from_slice(b"\n");
    out.extend_from_slice(entry);
    out.extend_from_slice(b"\n");
    out.extend_from_slice(&bytes[closing..]);
    out
}

/// Add the new blobs to an existing `/DSS` dictionary.
///
/// A document signed a second time already has a store, and its arrays
/// have to be extended rather than replaced: the earlier signature's
/// evidence is still needed to validate the earlier signature.
fn merge_validation_store(
    index: &PdfIndex<'_>,
    store: Vec<u8>,
    certificates: &[u32],
    ocsp_responses: &[u32],
    crls: &[u32],
) -> Result<Vec<u8>, PdfError> {
    let mut merged = store;
    for (name, spelling, numbers) in [
        (b"Certs".as_slice(), "/Certs", certificates),
        (b"OCSPs".as_slice(), "/OCSPs", ocsp_responses),
        (b"CRLs".as_slice(), "/CRLs", crls),
    ] {
        let dictionary = PdfDictionary::parse(&merged)?;
        let existing = dictionary.entry(name)?;
        if existing.is_none() && numbers.is_empty() {
            continue;
        }
        let mut references = if let Some(entry) = existing {
            validation_references(index, &merged[entry.value.clone()])?
        } else {
            Vec::new()
        };
        references.extend(numbers.iter().map(|number| PdfObjectReference {
            number: *number,
            generation: 0,
        }));
        let references = ordered_unique_references(references);
        let replacement = reference_array_text(&references);
        merged = if let Some(entry) = existing {
            replace_bytes(&merged, entry.value.clone(), replacement.as_bytes())
        } else {
            let entry = format!("{spelling} {replacement}");
            insert_dictionary_entry(&merged, dictionary.closing, entry.as_bytes())
        };
    }
    Ok(merged)
}

/// Keep the first copy of each new evidence blob.
fn ordered_unique_blobs(blobs: &[Vec<u8>]) -> Vec<&[u8]> {
    let mut unique: Vec<&[u8]> = Vec::new();
    for blob in blobs {
        if !unique.contains(&blob.as_slice()) {
            unique.push(blob);
        }
    }
    unique
}

/// A fresh `/DSS` dictionary body referencing the emitted blob objects.
fn validation_store_body(certificates: &[u32], ocsp_responses: &[u32], crls: &[u32]) -> Vec<u8> {
    let mut store = Vec::from("<< /Type /DSS");
    for (key, numbers) in [
        ("/Certs", certificates),
        ("/OCSPs", ocsp_responses),
        ("/CRLs", crls),
    ] {
        if numbers.is_empty() {
            continue;
        }
        store.extend_from_slice(format!(" {key} [").as_bytes());
        for number in numbers {
            store.extend_from_slice(format!("{number} 0 R ").as_bytes());
        }
        store.extend_from_slice(b"]");
    }
    store.extend_from_slice(b" >>");
    store
}

/// Patch `/ByteRange` now that every offset is final, and hand back the
/// placeholder.
///
/// The two spans can only be written once the whole update is in place,
/// because the second runs to the end of the file.
fn finish_placeholder(
    mut out: Vec<u8>,
    byte_range_at: usize,
    contents_open: usize,
    capacity: usize,
) -> Placeholder {
    let contents_close = contents_open
        .saturating_add(1)
        .saturating_add(capacity.saturating_mul(2));
    let start2 = contents_close.saturating_add(1);
    let byte_range = [
        0_usize,
        contents_open,
        start2,
        out.len().saturating_sub(start2),
    ];
    write_byte_range(&mut out, byte_range_at, byte_range);
    debug_assert_eq!(out[contents_open], b'<');
    debug_assert_eq!(out[contents_close], b'>');
    Placeholder {
        document: out,
        byte_range,
        contents_open,
        capacity,
    }
}

/// Close an incremental update: its cross-reference section, then the
/// trailer that points at it.
///
/// Shared by the two writers so the `/Prev` chain and the carried
/// `/ID` are built the same way in both. `offsets` is sorted here
/// rather than by the caller, because a cross-reference section that
/// is not in object order is one a reader may not follow. A document
/// whose newest section is a stream is closed with a stream, in which
/// case the stream object itself takes the number `size` and the
/// written `/Size` moves past it.
fn push_xref_and_trailer(
    update: &mut Vec<u8>,
    update_start: usize,
    offsets: &mut [(PdfObjectReference, usize)],
    size: u32,
    catalog: PdfObjectReference,
    index: &PdfIndex<'_>,
) -> Result<(), PdfError> {
    let previous_xref = index.start_xref();
    let xref_at = update_start.saturating_add(update.len());
    offsets.sort_unstable_by_key(|(reference, _)| reference.number);
    let carried = trailer_carry_forward(index, index.trailer());
    if index.newest_is_stream() {
        return xref_stream::push_stream_close(
            update,
            xref_at,
            offsets,
            size,
            catalog,
            previous_xref,
            &carried,
        );
    }
    update.extend_from_slice(&cross_reference_section(offsets));
    update.extend_from_slice(
        format!(
            "trailer\n<< /Size {size} /Root {} /Prev {previous_xref}",
            catalog.rendered()
        )
        .as_bytes(),
    );
    update.extend_from_slice(&carried);
    update.extend_from_slice(format!(">>\nstartxref\n{xref_at}\n%%EOF\n").as_bytes());
    Ok(())
}

/// What the source trailer must hand to the update's trailer.
///
/// An incremental update writes a fresh trailer, and anything the old
/// one carried that is not repeated is lost. `/ID` identifies the file
/// and some validators treat its absence on a signed document as a
/// defect; `/Info` points at the title, author and dates. Neither is
/// required for the file to parse, which is exactly why losing them is
/// quiet.
///
/// An incremental update carries the file identifier forward. Dropping
/// it changes what a reader believes the file is, and some validators
/// treat a missing `/ID` on a signed document as a defect.
fn trailer_carry_forward(index: &PdfIndex<'_>, trailer: &[u8]) -> Vec<u8> {
    let mut carried = Vec::new();

    // `/ID` is an array of two byte strings (ISO 32000-1 sec.14.4),
    // inline or held in an object; its bytes, which may be binary, are
    // written inline exactly as the source spells the array.
    let indirect;
    let id = match dictionary_value(trailer, b"ID") {
        Some(value) if value.starts_with(ARRAY_OPEN) => Some(value),
        Some(value) => {
            indirect = complete_object_reference(value)
                .ok()
                .flatten()
                .and_then(|reference| index.object_body_reference(reference));
            indirect.as_deref().and_then(sole_array)
        }
        None => None,
    };
    if let Some(id) = id {
        carried.extend_from_slice(b" /ID ");
        carried.extend_from_slice(id);
    }

    // `/Info` is a reference to the document information dictionary,
    // which holds the title, author and dates. Dropping it does not
    // break the file, so nothing complains -- the signed document just
    // arrives with no title, and a reader shows the filename instead.
    if let Some(info) = dictionary_reference(trailer, b"Info") {
        carried.extend_from_slice(format!(" /Info {}", info.rendered()).as_bytes());
    }
    carried
}

/// The array that is the whole of `body`, an object's body, as
/// written; `None` for anything else.
fn sole_array(body: &[u8]) -> Option<&[u8]> {
    let mut parser = PdfValueParser::new(body);
    parser.skip_trivia();
    let span = parser.value(1).ok()?;
    parser.require_end().ok()?;
    body.get(span).filter(|value| value.starts_with(ARRAY_OPEN))
}

/// Open the signature or timestamp dictionary and write its metadata.
fn push_dictionary_head(
    out: &mut Vec<u8>,
    number: u32,
    kind: Reserved,
    metadata: &SignatureMetadata,
) {
    let (type_name, subfilter) = kind.dictionary_head();
    out.extend_from_slice(
        format!(
            "{number} 0 obj\n<< /Type {type_name} /Filter /Adobe.PPKLite /SubFilter {subfilter}\n"
        )
        .as_bytes(),
    );
    push_optional_text(out, "/Reason", metadata.reason.as_deref());
    push_optional_text(out, "/Location", metadata.location.as_deref());
    push_optional_text(out, "/ContactInfo", metadata.contact.as_deref());
    push_optional_text(out, "/Name", metadata.name.as_deref());
    if let Some(time) = metadata.signing_time.as_deref() {
        out.extend_from_slice(format!("/M ({time})\n").as_bytes());
    }
}

/// Maximum number of field dictionaries inspected while choosing a
/// signature-field name.
const MAX_FORM_FIELD_OBJECTS: usize = 4_096;

/// Maximum `/Kids` depth in the `AcroForm` field tree.
const MAX_FORM_FIELD_DEPTH: usize = 64;

/// Maximum decoded byte length accepted for one partial field name.
const MAX_FIELD_NAME_BYTES: usize = 4_096;

/// UTF-16 big-endian byte-order mark used by PDF text strings.
const UTF16_BE_BOM: &[u8] = &[0xFE, 0xFF];

/// UTF-8 byte-order mark admitted by PDF 2.0 text strings.
const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// Choose a top-level field name that is absent from the existing form.
///
/// Object numbers are unique, but field names are user-controlled text.
/// A document can therefore already contain `Signature5` even when the
/// next object happens to be object 5. Keep the old compact spelling
/// when it is available and add the first free numeric suffix when it
/// is not.
fn unique_field_name(
    index: &PdfIndex<'_>,
    catalog: &[u8],
    kind: Reserved,
    signature_number: u32,
) -> Result<String, PdfError> {
    let used = existing_field_names(index, catalog)?;
    let base = kind.field_name_base(signature_number);
    if !used.contains(&base) {
        return Ok(base);
    }
    for suffix in 2..=used.len().saturating_add(2) {
        let candidate = format!("{base}-{suffix}");
        if !used.contains(&candidate) {
            return Ok(candidate);
        }
    }
    Err(PdfError::UnreadableForm)
}

/// Fully-qualified `AcroForm` field names that can collide with an ASCII
/// top-level name emitted by this writer.
fn existing_field_names(index: &PdfIndex<'_>, catalog: &[u8]) -> Result<HashSet<String>, PdfError> {
    let catalog_dictionary =
        PdfDictionary::parse(catalog).map_err(|_ignored| PdfError::UnreadableForm)?;
    let Some(acroform_entry) = catalog_dictionary
        .entry(b"AcroForm")
        .map_err(|_ignored| PdfError::UnreadableForm)?
    else {
        return Ok(HashSet::new());
    };
    let acroform_value = catalog
        .get(acroform_entry.value.clone())
        .ok_or(PdfError::UnreadableForm)?;
    let acroform = if let Some(reference) =
        complete_object_reference(acroform_value).map_err(|_ignored| PdfError::UnreadableForm)?
    {
        index
            .object_body_reference(reference)
            .ok_or(PdfError::UnreadableForm)?
    } else {
        acroform_value.to_vec()
    };
    let acroform_dictionary =
        PdfDictionary::parse(&acroform).map_err(|_ignored| PdfError::UnreadableForm)?;
    let Some(fields_entry) = acroform_dictionary
        .entry(b"Fields")
        .map_err(|_ignored| PdfError::UnreadableForm)?
    else {
        return Ok(HashSet::new());
    };
    let roots = validation_references(index, &acroform[fields_entry.value.clone()])
        .map_err(|_ignored| PdfError::UnreadableForm)?;
    if roots.len() > MAX_FORM_FIELD_OBJECTS {
        return Err(PdfError::UnreadableForm);
    }

    let mut pending: Vec<(PdfObjectReference, Option<String>, usize)> = roots
        .into_iter()
        .rev()
        .map(|reference| (reference, Some(String::new()), 1))
        .collect();
    let mut visited = HashSet::new();
    let mut names = HashSet::new();
    while let Some((reference, parent_name, depth)) = pending.pop() {
        if depth > MAX_FORM_FIELD_DEPTH
            || visited.len() >= MAX_FORM_FIELD_OBJECTS
            || !visited.insert(reference)
        {
            return Err(PdfError::UnreadableForm);
        }
        let field = index
            .object_body_reference(reference)
            .ok_or(PdfError::UnreadableForm)?;
        let dictionary =
            PdfDictionary::parse(&field).map_err(|_ignored| PdfError::UnreadableForm)?;

        let name_entry = dictionary
            .entry(b"T")
            .map_err(|_ignored| PdfError::UnreadableForm)?;
        let field_name = if let Some(entry) = name_entry {
            let component = ascii_field_name(&field[entry.value.clone()])?;
            let qualified = qualified_field_name(parent_name.as_deref(), component.as_deref())?;
            if let Some(name) = qualified.as_ref()
                && !name.is_empty()
            {
                names.insert(name.clone());
            }
            qualified
        } else {
            parent_name
        };

        if let Some(kids_entry) = dictionary
            .entry(b"Kids")
            .map_err(|_ignored| PdfError::UnreadableForm)?
        {
            let children = validation_references(index, &field[kids_entry.value.clone()])
                .map_err(|_ignored| PdfError::UnreadableForm)?;
            if pending.len().saturating_add(children.len()) > MAX_FORM_FIELD_OBJECTS {
                return Err(PdfError::UnreadableForm);
            }
            pending.extend(
                children
                    .into_iter()
                    .rev()
                    .map(|child| (child, field_name.clone(), depth.saturating_add(1))),
            );
        }
    }
    Ok(names)
}

/// Join one partial field name to its parent without allowing the fully
/// qualified name to exceed the same bound as an individual component.
fn qualified_field_name(
    parent: Option<&str>,
    component: Option<&str>,
) -> Result<Option<String>, PdfError> {
    let (Some(parent), Some(component)) = (parent, component) else {
        return Ok(None);
    };
    let separator = usize::from(!parent.is_empty());
    let length = parent
        .len()
        .checked_add(separator)
        .and_then(|length| length.checked_add(component.len()))
        .ok_or(PdfError::UnreadableForm)?;
    if length > MAX_FIELD_NAME_BYTES {
        return Err(PdfError::UnreadableForm);
    }

    let mut qualified = String::with_capacity(length);
    qualified.push_str(parent);
    if separator == 1 {
        qualified.push('.');
    }
    qualified.push_str(component);
    Ok(Some(qualified))
}

/// Decode one PDF text string when its value can equal an ASCII name.
///
/// `None` means a well-formed non-ASCII name, which cannot collide with
/// the ASCII names generated here. Malformed strings are refused.
fn ascii_field_name(value: &[u8]) -> Result<Option<String>, PdfError> {
    let decoded = if value.starts_with(b"(") && value.ends_with(b")") {
        decode_literal_string(&value[1..value.len().saturating_sub(1)])?
    } else if value.starts_with(b"<") && value.ends_with(b">") && !value.starts_with(b"<<") {
        decode_hex_string(&value[1..value.len().saturating_sub(1)])?
    } else {
        return Err(PdfError::UnreadableForm);
    };
    if decoded.len() > MAX_FIELD_NAME_BYTES {
        return Err(PdfError::UnreadableForm);
    }

    if let Some(encoded) = decoded.strip_prefix(UTF16_BE_BOM) {
        if !encoded.len().is_multiple_of(2) {
            return Err(PdfError::UnreadableForm);
        }
        let units: Vec<u16> = encoded
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        let text = String::from_utf16(&units).map_err(|_ignored| PdfError::UnreadableForm)?;
        return Ok(text.is_ascii().then_some(text));
    }
    if let Some(encoded) = decoded.strip_prefix(UTF8_BOM) {
        let text = core::str::from_utf8(encoded)
            .map_err(|_ignored| PdfError::UnreadableForm)?
            .to_owned();
        return Ok(text.is_ascii().then_some(text));
    }
    if decoded.is_ascii() {
        return String::from_utf8(decoded)
            .map(Some)
            .map_err(|_ignored| PdfError::UnreadableForm);
    }
    Ok(None)
}

/// Decode the contents of a PDF literal string.
fn decode_literal_string(encoded: &[u8]) -> Result<Vec<u8>, PdfError> {
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut at = 0_usize;
    while let Some(byte) = encoded.get(at).copied() {
        at = at.saturating_add(1);
        if byte != b'\\' {
            decoded.push(byte);
            continue;
        }
        let escaped = encoded.get(at).copied().ok_or(PdfError::UnreadableForm)?;
        at = at.saturating_add(1);
        match escaped {
            b'n' => decoded.push(b'\n'),
            b'r' => decoded.push(b'\r'),
            b't' => decoded.push(b'\t'),
            b'b' => decoded.push(8),
            b'f' => decoded.push(12),
            b'\r' => {
                if encoded.get(at) == Some(&b'\n') {
                    at = at.saturating_add(1);
                }
            }
            b'\n' => {}
            b'0'..=b'7' => {
                let mut octal = u16::from(escaped.saturating_sub(b'0'));
                for _ in 1..3 {
                    let Some(next @ b'0'..=b'7') = encoded.get(at).copied() else {
                        break;
                    };
                    at = at.saturating_add(1);
                    octal = octal
                        .saturating_mul(8)
                        .saturating_add(u16::from(next.saturating_sub(b'0')));
                }
                decoded.push(u8::try_from(octal).map_err(|_ignored| PdfError::UnreadableForm)?);
            }
            other => decoded.push(other),
        }
        if decoded.len() > MAX_FIELD_NAME_BYTES {
            return Err(PdfError::UnreadableForm);
        }
    }
    Ok(decoded)
}

/// Decode the contents of a PDF hexadecimal string.
fn decode_hex_string(encoded: &[u8]) -> Result<Vec<u8>, PdfError> {
    let mut decoded = Vec::with_capacity(encoded.len().saturating_add(1) / 2);
    let mut high: Option<u8> = None;
    for byte in encoded.iter().copied() {
        if PdfValueParser::is_whitespace(byte) {
            continue;
        }
        let digit = PdfValueParser::hex_digit(byte).ok_or(PdfError::UnreadableForm)?;
        if let Some(first) = high.take() {
            decoded.push(first.saturating_mul(16).saturating_add(digit));
        } else {
            high = Some(digit);
        }
        if decoded.len() > MAX_FIELD_NAME_BYTES {
            return Err(PdfError::UnreadableForm);
        }
    }
    if let Some(first) = high {
        decoded.push(first.saturating_mul(16));
    }
    Ok(decoded)
}

/// Where the new signature field has to be recorded.
///
/// The field list can be in three places, and a document that already
/// has form fields -- which is most documents worth signing -- puts it
/// in the last one.
#[derive(Debug, PartialEq, Eq)]
enum FieldListTarget {
    /// Reissue the catalog with this body.
    Catalog(Vec<u8>),
    /// Reissue this object with this body: the `/AcroForm` dictionary,
    /// or the `/Fields` array, whichever holds the list.
    Object(u32, Vec<u8>),
}

/// Work out how to add the field to the document's `/AcroForm`.
///
/// A second revision -- an archive timestamp over an already-signed
/// document -- meets an `/AcroForm` that exists, and its `/Fields` has
/// to be joined rather than skipped, or the earlier signature's widget
/// is orphaned. But `/AcroForm` is usually an indirect reference, and
/// then the catalog contains no `/Fields` to find: looking only there
/// finds nothing, declines to add an `/AcroForm` because one is already
/// named, and leaves the new field referenced by nobody. The signature
/// is then present in the file and invisible to any reader that walks
/// the form rather than scanning for objects -- which is the difference
/// between poppler reporting a valid signature and `PDFBox` reporting
/// no signature at all.
fn plan_field_list(
    index: &PdfIndex<'_>,
    catalog: &[u8],
    field_number: u32,
) -> Result<Vec<FieldListTarget>, PdfError> {
    let entry = format!("{field_number} 0 R");

    // `/AcroForm` held indirectly: the list is in that object, or in an
    // array the object points at.
    if let Some(acroform_reference) = dictionary_reference(catalog, b"AcroForm")
        && let Some(acroform) = index.object_body(acroform_reference.number)
    {
        let edit = field_list_edit(index, &acroform, &entry)?;
        let mut targets: Vec<FieldListTarget> = edit
            .array
            .into_iter()
            .map(|(number, body)| FieldListTarget::Object(number, body))
            .collect();
        targets.extend(
            edit.form
                .map(|body| FieldListTarget::Object(acroform_reference.number, body)),
        );
        return Ok(targets);
    }

    // Held inline: edit the dictionary in place inside the catalog.
    if let Some(span) = entry_span(catalog, b"AcroForm")?
        && catalog
            .get(span.clone())
            .is_some_and(|value| value.starts_with(index::DICTIONARY_OPEN))
    {
        let inline = catalog.get(span.clone()).unwrap_or_default();
        let edit = field_list_edit(index, inline, &entry)?;
        let mut targets: Vec<FieldListTarget> = edit
            .array
            .into_iter()
            .map(|(number, body)| FieldListTarget::Object(number, body))
            .collect();
        targets.extend(
            edit.form
                .map(|body| FieldListTarget::Catalog(splice(catalog, span, &body))),
        );
        return Ok(targets);
    }

    // Absent: give the catalog a form.
    let acroform = format!("/AcroForm << /Fields [{entry}] /SigFlags 3 >>");
    Ok(vec![FieldListTarget::Catalog(insert_into_dictionary(
        catalog,
        &acroform,
        b"AcroForm",
    )?)])
}

/// The `/SigFlags` value of a form carrying signatures: `SignaturesExist`
/// and `AppendOnly` (ISO 32000-1 sec.12.7.2, Table 219).
const SIG_FLAGS_SIGNED: &str = "/SigFlags 3";

/// How one `/AcroForm` dictionary takes a new field.
struct FieldListEdit {
    /// The array object an indirect `/Fields` names, with the field
    /// appended.
    array: Option<(u32, Vec<u8>)>,
    /// The `/AcroForm` dictionary rewritten, when it changes: the field
    /// added to an inline or new `/Fields`, and `/SigFlags` added when
    /// it has none.
    form: Option<Vec<u8>>,
}

/// Add `entry` to the `/Fields` of the `/AcroForm` dictionary `form`:
/// into the array object an indirect `/Fields` names, into an inline
/// array, or as a new `/Fields` when there is none; and give the form
/// `/SigFlags 3` when it has no `/SigFlags`, since it now holds a
/// signature field (ISO 32000-1 sec.12.7.2).
///
/// # Errors
/// [`PdfError::MalformedValue`] when the form or its field array does
/// not parse.
fn field_list_edit(
    index: &PdfIndex<'_>,
    form: &[u8],
    entry: &str,
) -> Result<FieldListEdit, PdfError> {
    let mut array = None;
    let mut rewritten = None;
    if let Some(fields_reference) = dictionary_reference(form, b"Fields")
        && let Some(fields) = index.object_body(fields_reference.number)
    {
        array = Some((
            fields_reference.number,
            append_to_array_object(&fields, entry)?,
        ));
    } else {
        rewritten = Some(match entry_span(form, b"Fields")? {
            Some(span) => append_to_array_value(form, span, entry)?,
            None => insert_into_dictionary(form, &format!("/Fields [{entry}]"), b"Fields")?,
        });
    }
    if entry_span(form, b"SigFlags")?.is_none() {
        let base = rewritten.as_deref().unwrap_or(form);
        rewritten = Some(insert_into_dictionary(base, SIG_FLAGS_SIGNED, b"SigFlags")?);
    }
    Ok(FieldListEdit {
        array,
        form: rewritten,
    })
}

/// The byte span of the value stored under `key` in the dictionary
/// opening `dictionary`, found through the dictionary grammar; `None`
/// when the key is absent.
///
/// # Errors
/// [`PdfError::MalformedValue`] when the bytes do not open with a
/// dictionary or the key is repeated.
fn entry_span(dictionary: &[u8], key: &[u8]) -> Result<Option<core::ops::Range<usize>>, PdfError> {
    let parsed = PdfDictionary::parse_leading(dictionary)?;
    Ok(parsed.entry(key)?.map(|entry| entry.value.clone()))
}

/// `body` with the bytes at `span` replaced by `replacement`.
fn splice(body: &[u8], span: core::ops::Range<usize>, replacement: &[u8]) -> Vec<u8> {
    let mut out = body.get(..span.start).unwrap_or_default().to_vec();
    out.extend_from_slice(replacement);
    out.extend_from_slice(body.get(span.end..).unwrap_or_default());
    out
}

/// Object numbers assigned to the three validation-material categories.
struct ValidationObjectNumbers {
    certificates: Vec<u32>,
    ocsp_responses: Vec<u32>,
    crls: Vec<u32>,
}

/// Objects that make the newest catalog point at the merged store.
struct ValidationStorePlan {
    next_object: u32,
    objects: Vec<(PdfObjectReference, Vec<u8>)>,
}

/// Emit one stream for each distinct new evidence blob.
fn emit_validation_blobs(
    blobs: &[Vec<u8>],
    next_object: &mut u32,
    update_start: usize,
    update: &mut Vec<u8>,
    offsets: &mut Vec<(PdfObjectReference, usize)>,
) -> Vec<u32> {
    let unique = ordered_unique_blobs(blobs);
    let mut numbers = Vec::with_capacity(unique.len());
    for blob in unique {
        let number = *next_object;
        *next_object = (*next_object).saturating_add(1);
        offsets.push((
            PdfObjectReference::fresh(number),
            update_start.saturating_add(update.len()),
        ));
        update.extend_from_slice(
            format!("{number} 0 obj\n<< /Length {} >>\nstream\n", blob.len()).as_bytes(),
        );
        update.extend_from_slice(blob);
        update.extend_from_slice(b"\nendstream\nendobj\n");
        numbers.push(number);
    }
    numbers
}

/// Plan the store and catalog objects after the evidence streams exist.
fn validation_store_plan(
    index: &PdfIndex<'_>,
    catalog: &[u8],
    catalog_reference: PdfObjectReference,
    next_object: u32,
    numbers: &ValidationObjectNumbers,
) -> Result<ValidationStorePlan, PdfError> {
    let dictionary = PdfDictionary::parse(catalog)?;
    let store_value = dictionary.entry(b"DSS")?.map(|entry| entry.value.clone());
    let Some(value_span) = store_value else {
        let store_number = next_object;
        let entry = format!("/DSS {store_number} 0 R");
        return Ok(ValidationStorePlan {
            next_object: next_object.saturating_add(1),
            objects: vec![
                (
                    PdfObjectReference::fresh(store_number),
                    validation_store_body(
                        &numbers.certificates,
                        &numbers.ocsp_responses,
                        &numbers.crls,
                    ),
                ),
                (
                    catalog_reference,
                    insert_dictionary_entry(catalog, dictionary.closing, entry.as_bytes()),
                ),
            ],
        });
    };

    let value = catalog
        .get(value_span.clone())
        .ok_or(PdfError::UnreadableValidationStore)?;
    if let Some(reference) = complete_object_reference(value)? {
        let store = index
            .object_body_reference(reference)
            .ok_or(PdfError::MissingObject(reference.number))?;
        let merged = merge_validation_store(
            index,
            store,
            &numbers.certificates,
            &numbers.ocsp_responses,
            &numbers.crls,
        )?;
        return Ok(ValidationStorePlan {
            next_object,
            objects: vec![(reference, merged)],
        });
    }

    let store_number = next_object;
    let merged = merge_validation_store(
        index,
        value.to_vec(),
        &numbers.certificates,
        &numbers.ocsp_responses,
        &numbers.crls,
    )?;
    let entry = format!("{store_number} 0 R");
    Ok(ValidationStorePlan {
        next_object: next_object.saturating_add(1),
        objects: vec![
            (PdfObjectReference::fresh(store_number), merged),
            (
                catalog_reference,
                replace_bytes(catalog, value_span, entry.as_bytes()),
            ),
        ],
    })
}

/// Append a `/DSS` dictionary carrying the validation material.
///
/// `PAdES` keeps its long-term evidence in a Document Security Store at
/// the catalog level, not in the `CMS` (`EN 319 142-1 sec.5.4`). The
/// store is added in a further incremental update, *after* signing --
/// which is the point. The signature covers the revisions before it and
/// says nothing about this one, so evidence can be added to a signed
/// document years later without breaking anything, and by someone other
/// than the signer.
///
/// A validator reads the store, sees the signature covers only an
/// earlier revision, and checks that what came after is a permitted
/// addition rather than a change to the signed content.
///
/// # Errors
/// [`PdfError`] if the finished document cannot be re-read well enough
/// to extend it.
pub fn append_validation_store(
    signed_pdf: &[u8],
    certificates: &[Vec<u8>],
    ocsp_responses: &[Vec<u8>],
    crls: &[Vec<u8>],
) -> Result<Vec<u8>, PdfError> {
    if certificates.is_empty() && ocsp_responses.is_empty() && crls.is_empty() {
        return Ok(signed_pdf.to_vec());
    }
    let index = PdfIndex::parse(signed_pdf)?;
    let trailer = index.trailer();
    let catalog_reference =
        dictionary_reference(trailer, b"/Root").ok_or(PdfError::MissingCatalogReference)?;
    let mut next_object = dictionary_integer(trailer, b"/Size").unwrap_or(0).max(1);

    let mut out = signed_pdf.to_vec();
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let update_start = out.len();
    let mut update = Vec::new();
    let mut offsets: Vec<(PdfObjectReference, usize)> = Vec::new();

    // Streams carry binary DER without PDF-string transcoding.
    let numbers = ValidationObjectNumbers {
        certificates: emit_validation_blobs(
            certificates,
            &mut next_object,
            update_start,
            &mut update,
            &mut offsets,
        ),
        ocsp_responses: emit_validation_blobs(
            ocsp_responses,
            &mut next_object,
            update_start,
            &mut update,
            &mut offsets,
        ),
        crls: emit_validation_blobs(
            crls,
            &mut next_object,
            update_start,
            &mut update,
            &mut offsets,
        ),
    };

    let catalog = index
        .object_body_reference(catalog_reference)
        .ok_or(PdfError::MissingObject(catalog_reference.number))?;
    let plan = validation_store_plan(&index, &catalog, catalog_reference, next_object, &numbers)
        .map_err(|error| match error {
            PdfError::MalformedValue | PdfError::NestingTooDeep => {
                PdfError::UnreadableValidationStore
            }
            other => other,
        })?;
    next_object = plan.next_object;
    for (reference, body) in plan.objects {
        offsets.push((reference, update_start.saturating_add(update.len())));
        update.extend_from_slice(format!("{} obj\n", reference.header()).as_bytes());
        update.extend_from_slice(&body);
        update.extend_from_slice(b"\nendobj\n");
    }

    push_xref_and_trailer(
        &mut update,
        update_start,
        &mut offsets,
        next_object,
        catalog_reference,
        &index,
    )?;
    out.extend_from_slice(&update);
    Ok(out)
}

/// Write the four `/ByteRange` values into their reserved fields.
///
/// Each is right-aligned in [`BYTE_RANGE_DIGITS`] characters and
/// preceded by the space written during reservation, so the array's
/// length is identical before and after.
fn write_byte_range(document: &mut [u8], at: usize, values: [usize; 4]) {
    /// One space plus the digits, per field.
    const FIELD_STRIDE: usize = BYTE_RANGE_DIGITS + 1;
    for (index, value) in values.iter().enumerate() {
        let text = format!("{value:>BYTE_RANGE_DIGITS$}");
        let start = at
            .saturating_add(index.saturating_mul(FIELD_STRIDE))
            .saturating_add(1);
        let end = start.saturating_add(BYTE_RANGE_DIGITS);
        if let Some(slot) = document.get_mut(start..end) {
            slot.copy_from_slice(text.as_bytes());
        }
    }
}

/// A classic cross-reference section covering exactly `offsets`.
///
/// Written as one subsection per object so the numbers need not be
/// contiguous -- the catalog keeps its original number while the new
/// objects take fresh ones at the end.
fn cross_reference_section(offsets: &[(PdfObjectReference, usize)]) -> Vec<u8> {
    let mut out = Vec::from("xref\n");
    for (reference, offset) in offsets {
        out.extend_from_slice(
            format!(
                "{} 1\n{offset:010} {:05} n \n",
                reference.number, reference.generation
            )
            .as_bytes(),
        );
    }
    out
}

/// `/Key (text)` when the text is present, with PDF string escaping.
fn push_optional_text(out: &mut Vec<u8>, key: &str, value: Option<&str>) {
    let Some(value) = value else { return };
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(b" (");
    for byte in value.bytes() {
        // Backslash, and both parens, must be escaped inside a literal
        // string or the dictionary ends early (ISO 32000-1 sec.7.3.4.2).
        if byte == b'\\' || byte == b'(' || byte == b')' {
            out.push(b'\\');
        }
        out.push(byte);
    }
    out.extend_from_slice(b")\n");
}

/// Test helper for small PDF fragments. Production reads through
/// [`PdfIndex::object_body`].
#[cfg(test)]
fn object_body(pdf: &[u8], number: u32) -> Option<Vec<u8>> {
    PdfIndex::parse(pdf)
        .ok()
        .and_then(|index| index.object_body(number))
        .or_else(|| raw_object_body(pdf, number))
}

#[cfg(test)]
fn raw_object_body(pdf: &[u8], number: u32) -> Option<Vec<u8>> {
    let header = format!("{number} 0 obj");
    let at = last_object_header(pdf, header.as_bytes())?;
    let after = at.saturating_add(header.len());
    let end = find_first(&pdf[after..], b"endobj")?;
    Some(pdf[after..after.saturating_add(end)].to_vec())
}

/// Offset of the last `N 0 obj` header, matching whole numbers only.
///
/// A plain search for `1 0 obj` also matches the tail of `481 0 obj`,
/// which silently returns a different object -- and in a large file
/// with a low-numbered target, almost always does. The preceding byte
/// must therefore not be a digit. It was this, not the page-tree walk,
/// that first put a signature widget into a content stream.
#[cfg(test)]
fn last_object_header(pdf: &[u8], header: &[u8]) -> Option<usize> {
    let mut found = None;
    let mut from = 0_usize;
    while let Some(offset) = find_first(pdf.get(from..)?, header) {
        let at = from.saturating_add(offset);
        let preceded_by_digit = at
            .checked_sub(1)
            .and_then(|before| pdf.get(before))
            .is_some_and(u8::is_ascii_digit);
        if !preceded_by_digit {
            found = Some(at);
        }
        from = at.saturating_add(1);
    }
    found
}

/// The object number of the first page.
///
/// Walks catalog -> `/Pages` -> `/Kids[0]`, descending through
/// intermediate `/Pages` nodes until a leaf is reached. The signature
/// widget has to live on a page, and with an invisible `/Rect` any page
/// serves; the first is the one a reader opens.
fn first_page_number(index: &PdfIndex<'_>, catalog: &[u8]) -> Result<u32, PdfError> {
    page_leaf(index, catalog, |kids| kids.first().copied())
}

/// The object number of the last page.
///
/// Walks catalog -> `/Pages` -> last of `/Kids`, descending through
/// intermediate `/Pages` nodes until a leaf is reached. This is where a
/// visible signature lives -- see [`signature_page`].
fn last_page_number(index: &PdfIndex<'_>, catalog: &[u8]) -> Result<u32, PdfError> {
    page_leaf(index, catalog, |kids| kids.last().copied())
}

/// Walk the page tree from the catalog's `/Pages`, at each node taking
/// the kid `pick` chooses from its `/Kids`, until a node without
/// `/Kids`: that leaf is the page. `/Kids` is read through the
/// dictionary grammar, direct or as an indirect array, so a key such as
/// `/Kidsx` or a `/Kids` inside a nested dictionary or a string is not
/// taken for the node's own.
fn page_leaf(
    index: &PdfIndex<'_>,
    catalog: &[u8],
    pick: impl Fn(&[PdfObjectReference]) -> Option<PdfObjectReference>,
) -> Result<u32, PdfError> {
    /// Depth bound. A page tree deeper than this is not a document, and
    /// a `/Kids` cycle would otherwise spin here forever.
    const MAX_DEPTH: usize = 32;

    let mut number = dictionary_reference(catalog, b"Pages")
        .ok_or(PdfError::MissingPageTree)?
        .number;
    for _ in 0..MAX_DEPTH {
        let node = index
            .object_body(number)
            .ok_or(PdfError::MissingObject(number))?;
        let Some(kids) = dictionary_value(&node, b"Kids") else {
            // No `/Kids`: this is a leaf, so it is the page.
            return Ok(number);
        };
        let kids =
            validation_references(index, kids).map_err(|_unreadable| PdfError::MissingPageTree)?;
        number = pick(&kids).ok_or(PdfError::MissingPageTree)?.number;
    }
    Err(PdfError::MissingPageTree)
}

/// Placement for a visible signature on its page.
///
/// The mark goes where the page has room: [`spot::free`] reads the
/// page's own content and finds the conventional spot nearest the
/// lower right that covers nothing already printed. When the content
/// cannot be read conservatively, the fixed lower-right corner is the
/// fallback -- ink there is covered rather than misplaced.
///
/// Page boxes are inherited through the page tree. A malformed or unusual box
/// falls back to ISO A4 dimensions rather than putting the annotation at an
/// unbounded coordinate supplied by the input.
fn visible_signature_rectangle(
    index: &PdfIndex<'_>,
    page_number: u32,
    page: &[u8],
    natural_side: f64,
) -> [f64; 4] {
    const A4_WIDTH_POINTS: f64 = 595.0;
    const A4_HEIGHT_POINTS: f64 = 842.0;
    const MAX_MARGIN: f64 = 24.0;
    const MARGIN_SHARE: f64 = 0.05;
    const MINIMUM_SIDE: f64 = 1.0;

    let page_box = inherited_page_rectangle(index, page_number, page).unwrap_or([
        0.0,
        0.0,
        A4_WIDTH_POINTS,
        A4_HEIGHT_POINTS,
    ]);
    let left = page_box[0].min(page_box[2]);
    let right = page_box[0].max(page_box[2]);
    let bottom = page_box[1].min(page_box[3]);
    let top = page_box[1].max(page_box[3]);
    if let Some(rectangle) = spot::free(index, page, [left, bottom, right, top], natural_side) {
        return rectangle;
    }
    let width = right - left;
    let height = top - bottom;
    let shorter = width.min(height).max(MINIMUM_SIDE);
    let margin = (shorter * MARGIN_SHARE).min(MAX_MARGIN);
    let side = natural_side
        .min((width - margin * 2.0).max(MINIMUM_SIDE))
        .min((height - margin * 2.0).max(MINIMUM_SIDE));
    let x1 = right - margin;
    let x0 = x1 - side;
    let y0 = bottom + margin;
    let y1 = y0 + side;
    [x0, y0, x1, y1]
}

/// Nearest inherited `/CropBox`, otherwise nearest inherited `/MediaBox`.
fn inherited_page_rectangle(
    index: &PdfIndex<'_>,
    page_number: u32,
    page: &[u8],
) -> Option<[f64; 4]> {
    const MAX_DEPTH: usize = 32;

    let mut number = page_number;
    let mut body = page.to_vec();
    let mut media_box = None;
    for _ in 0..MAX_DEPTH {
        if let Some(crop) = dictionary_rectangle(&body, b"CropBox") {
            return Some(crop);
        }
        media_box = media_box.or_else(|| dictionary_rectangle(&body, b"MediaBox"));
        let Some(parent) = dictionary_reference(&body, b"/Parent").map(|parent| parent.number)
        else {
            break;
        };
        if parent == number {
            break;
        }
        number = parent;
        body = index.object_body(number)?;
    }
    media_box
}

/// Four finite numbers carried by one direct page-box array.
fn dictionary_rectangle(dictionary: &[u8], name: &[u8]) -> Option<[f64; 4]> {
    let parsed = PdfDictionary::parse(dictionary).ok()?;
    let entry = parsed.entry(name).ok()??;
    let value = core::str::from_utf8(&dictionary[entry.value.clone()]).ok()?;
    let trimmed = value.trim();
    let inner = trimmed.strip_prefix('[')?.strip_suffix(']')?;
    let numbers = inner
        .split_ascii_whitespace()
        .map(str::parse::<f64>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let &[x0, y0, x1, y1] = numbers.as_slice() else {
        return None;
    };
    if [x0, y0, x1, y1].iter().all(|value| value.is_finite()) {
        Some([x0, y0, x1, y1])
    } else {
        None
    }
}

/// Where the widget reference has to be written.
///
/// Three shapes, because real page trees use all of them: no `/Annots`
/// at all, a direct array, or an indirect reference to an array object.
/// The third cannot be fixed by rewriting the page, because the array
/// is not in it.
#[derive(Debug, PartialEq, Eq)]
enum AnnotsTarget {
    /// Reissue the page with this body.
    Page(Vec<u8>),
    /// Reissue this object; it holds the array.
    Array(u32),
}

/// Work out how to get `reference` into the page's `/Annots`.
fn plan_annotation(page: &[u8], reference: u32) -> Result<AnnotsTarget, PdfError> {
    let entry = format!("{reference} 0 R");
    let Some(span) = entry_span(page, b"Annots")? else {
        return Ok(AnnotsTarget::Page(insert_into_dictionary(
            page,
            &format!("/Annots [{entry}]"),
            b"Annots",
        )?));
    };
    let value = page.get(span.clone()).unwrap_or_default();
    if value.starts_with(ARRAY_OPEN) {
        return Ok(AnnotsTarget::Page(append_to_array_value(
            page, span, &entry,
        )?));
    }
    // `/Annots 12 0 R`: the array is its own object.
    let array = complete_object_reference(value)?.ok_or(PdfError::MalformedValue)?;
    Ok(AnnotsTarget::Array(array.number))
}

/// `body` with ` entry` written before the closing `]` of the array
/// value at `span`, the span the value grammar measured, so the closing
/// delimiter is the array's own whatever white space or comments come
/// before it.
///
/// # Errors
/// [`PdfError::MalformedValue`] when the value at `span` is not one
/// complete array.
fn append_to_array_value(
    body: &[u8],
    span: core::ops::Range<usize>,
    entry: &str,
) -> Result<Vec<u8>, PdfError> {
    let value = body.get(span.clone()).ok_or(PdfError::MalformedValue)?;
    let mut parser = PdfValueParser::new(value);
    if !parser.consume(ARRAY_OPEN) {
        return Err(PdfError::MalformedValue);
    }
    parser.array_remainder(1)?;
    parser.require_end()?;
    let close = span.end.saturating_sub(ARRAY_CLOSE.len());
    let mut out = body.get(..close).unwrap_or_default().to_vec();
    out.extend_from_slice(b" ");
    out.extend_from_slice(entry.as_bytes());
    out.extend_from_slice(body.get(close..).unwrap_or_default());
    Ok(out)
}

/// `body`, the body of an array object, with ` entry` appended to the
/// array.
///
/// # Errors
/// [`PdfError::MalformedValue`] when the body is not one array.
fn append_to_array_object(body: &[u8], entry: &str) -> Result<Vec<u8>, PdfError> {
    let mut parser = PdfValueParser::new(body);
    parser.skip_trivia();
    let span = parser.value(1)?;
    parser.require_end()?;
    append_to_array_value(body, span, entry)
}

/// Insert `entry` into the outermost dictionary of `object`, before its
/// closing `>>` as the dictionary grammar finds it.
///
/// # Errors
/// [`PdfError::MalformedValue`] when `object` does not open with a
/// dictionary or `key` is already one of its keys.
fn insert_into_dictionary(object: &[u8], entry: &str, key: &[u8]) -> Result<Vec<u8>, PdfError> {
    let dictionary = PdfDictionary::parse_leading(object)?;
    if dictionary.entry(key)?.is_some() {
        return Err(PdfError::MalformedValue);
    }
    let close = dictionary.closing;
    let mut out = object.get(..close).unwrap_or_default().to_vec();
    out.extend_from_slice(b"\n");
    out.extend_from_slice(entry.as_bytes());
    out.extend_from_slice(b"\n");
    out.extend_from_slice(object.get(close..).unwrap_or_default());
    Ok(out)
}

#[cfg(test)]
mod tests;

/// End-to-end against poppler's `pdfsig` and OpenSSL.
///
/// The structural tests prove the file is shaped the way this module
/// intends. Only an independent verifier can say whether the signature
/// is one: `pdfsig` walks `/ByteRange`, digests the spans itself, and
/// checks the CMS. If it agrees, the two halves of the circularity were
/// resolved consistently.
///
/// Ignored by default -- needs `openssl` and `pdfsig` (poppler). Run:
///
/// ```text
/// cargo test -p refineid-lib-core --lib sign::pades::pdfsig -- --ignored --nocapture
/// ```
#[cfg(test)]
mod pdfsig_interop;
