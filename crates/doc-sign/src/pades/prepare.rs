// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Preparing incremental updates for `PAdES` signatures and document timestamps.

use super::BYTE_RANGE_ENTRIES;
use super::appearance::{self, VisibleSignature};
use super::error::PdfError;
use super::field_names::unique_field_name;
use super::form::{
    AnnotsTarget, FieldListTarget, append_to_array_object, plan_annotation, plan_field_list,
};
use super::index::{
    HEX_DIGITS_PER_BYTE, PdfIndex, PdfObjectReference, dictionary_integer, dictionary_reference,
};
use super::page::{signature_page, visible_signature_rectangle};
use super::placeholder::{BYTE_RANGE_DIGITS, Placeholder, SignatureMetadata, finish_placeholder};
use super::trailer::push_xref_and_trailer;

/// Signature dictionary `/SubFilter` for `PAdES` (EN 319 142-1 sec.5.1).
const SUBFILTER_PADES: &str = "/ETSI.CAdES.detached";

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
    let min_next_object = index
        .min_next_object_number()
        .ok_or(PdfError::MissingTrailer)?;
    let next_object = dictionary_integer(trailer, b"/Size")
        .filter(|&size| size >= min_next_object)
        .ok_or(PdfError::MissingTrailer)?;

    // Object numbers for what the update adds.
    let mut new_size = next_object;
    let mut allocate = || -> Result<u32, PdfError> {
        let number = new_size;
        new_size = new_size.checked_add(1).ok_or(PdfError::MissingTrailer)?;
        Ok(number)
    };
    let signature_number = allocate()?;
    let field_number = allocate()?;
    let rendered_appearance = if let Some(rendered) = rendered_signature_appearance(kind, metadata)
    {
        Some(WidgetAppearance {
            rendered,
            form_number: allocate()?,
            font_number: allocate()?,
        })
    } else {
        None
    };
    let catalog_reference = catalog;
    let catalog = index
        .object_body_reference(catalog_reference)
        .ok_or(PdfError::MissingObject(catalog_number))?;
    let field_name = unique_field_name(&index, &catalog, kind.field_name_base(signature_number))?;
    let (page_number, page) = signature_page(&index, &catalog, rendered_appearance.is_some())?;

    let mut update = Vec::new();
    let mut offsets: Vec<(PdfObjectReference, usize)> = Vec::new();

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
    for _ in 0..BYTE_RANGE_ENTRIES {
        update.push(b' ');
        update.extend_from_slice(&b"0".repeat(BYTE_RANGE_DIGITS));
    }
    update.extend_from_slice(b" ]\n/Contents ");
    let contents_open = update_start.saturating_add(update.len());
    update.push(b'<');
    let digits = capacity
        .checked_mul(HEX_DIGITS_PER_BYTE)
        .ok_or(PdfError::Corrupt)?;
    let end = update.len().checked_add(digits).ok_or(PdfError::Corrupt)?;
    update
        .try_reserve(digits)
        .map_err(|_error| PdfError::Corrupt)?;
    update.resize(end, b'0');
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
    finish_placeholder(out, byte_range_at, contents_open, capacity)
}

/// A visible widget owns both indirect references used by its appearance.
struct WidgetAppearance {
    rendered: appearance::RenderedAppearance,
    form_number: u32,
    font_number: u32,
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

fn signature_field_objects(
    index: &PdfIndex<'_>,
    page_number: u32,
    page: &[u8],
    field_number: u32,
    signature_number: u32,
    field_name: &str,
    appearance: Option<&WidgetAppearance>,
) -> Vec<(u32, Vec<u8>)> {
    let Some(WidgetAppearance {
        rendered: appearance,
        form_number: appearance_number,
        font_number,
    }) = appearance
    else {
        let field = format!(
            "{field_number} 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig /T ({field_name}) \
             /V {signature_number} 0 R /P {page_number} 0 R /Rect [0 0 0 0] /F 132 >>\nendobj\n"
        );
        return vec![(field_number, field.into_bytes())];
    };

    let [left, bottom, right, top] =
        visible_signature_rectangle(index, page_number, page, appearance.side);
    let field = format!(
        "{field_number} 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig \
         /T ({field_name}) /V {signature_number} 0 R /P {page_number} 0 R \
         /Rect [{:.4} {:.4} {:.4} {:.4}] /F 132 \
         /AP << /N {appearance_number} 0 R >> >>\nendobj\n",
        left, bottom, right, top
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
        (*appearance_number, form),
        (*font_number, font.into_bytes()),
    ]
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
    push_optional_text(out, "/M", metadata.signing_time.as_deref());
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
