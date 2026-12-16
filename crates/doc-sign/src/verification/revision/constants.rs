// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PDF syntax markers, dictionary keys, object types, and bounds for revision comparison.

use crate::pades::index::MAX_XREF_ENTRIES;

/// Opens a dictionary (ISO 32000-1 sec.7.3.7).
pub(super) const DICTIONARY_OPEN: &[u8] = b"<<";
/// Closes a dictionary.
pub(super) const DICTIONARY_CLOSE: &[u8] = b">>";
/// Opens an array (ISO 32000-1 sec.7.3.6).
pub(super) const ARRAY_OPEN: &[u8] = b"[";
/// Closes an array.
pub(super) const ARRAY_CLOSE: &[u8] = b"]";
/// Opens a name (ISO 32000-1 sec.7.3.5).
pub(super) const NAME_OPEN: &[u8] = b"/";
/// Opens a literal string (ISO 32000-1 sec.7.3.4.2).
pub(super) const LITERAL_OPEN: &[u8] = b"(";
/// Opens a hexadecimal string (ISO 32000-1 sec.7.3.4.3).
pub(super) const HEX_OPEN: &[u8] = b"<";
/// The keyword that opens a stream's payload (ISO 32000-1 sec.7.3.8).
pub(super) const STREAM_KEYWORD: &[u8] = b"stream";

/// Trailer key of the catalog (ISO 32000-1 sec.7.5.5, Table 15).
pub(super) const KEY_ROOT: &[u8] = b"Root";
/// Trailer key of the file identifier.
pub(super) const KEY_ID: &[u8] = b"ID";
/// Trailer key of the document information dictionary (ISO 32000-1
/// sec.14.3.3).
pub(super) const KEY_INFO: &[u8] = b"Info";
/// Key naming an object's type.
pub(super) const KEY_TYPE: &[u8] = b"Type";
/// Key naming an annotation's or `XObject`'s subtype.
pub(super) const KEY_SUBTYPE: &[u8] = b"Subtype";
/// Key of an annotation's rectangle (ISO 32000-1 sec.12.5.2).
pub(super) const KEY_RECT: &[u8] = b"Rect";
/// Key of a field's type (ISO 32000-1 sec.12.7.3.1, Table 220).
pub(super) const KEY_FIELD_TYPE: &[u8] = b"FT";
/// Key of a field's value.
pub(super) const KEY_VALUE: &[u8] = b"V";
/// Key of a field's or a page's parent.
pub(super) const KEY_PARENT: &[u8] = b"Parent";
/// Key of a field's children.
pub(super) const KEY_KIDS: &[u8] = b"Kids";
/// Key of an annotation's appearance dictionary (ISO 32000-1
/// sec.12.5.5).
pub(super) const KEY_APPEARANCE: &[u8] = b"AP";
/// Key of an annotation's appearance state.
pub(super) const KEY_APPEARANCE_STATE: &[u8] = b"AS";
/// Key of a page's annotations (ISO 32000-1 sec.7.7.3.3, Table 30).
pub(super) const KEY_ANNOTS: &[u8] = b"Annots";
/// Key of the catalog's interactive form (ISO 32000-1 sec.7.7.2).
pub(super) const KEY_ACROFORM: &[u8] = b"AcroForm";
/// Key of the interactive form's root fields (ISO 32000-1
/// sec.12.7.2, Table 218).
pub(super) const KEY_FIELDS: &[u8] = b"Fields";
/// Key of the interactive form's signature flags.
pub(super) const KEY_SIG_FLAGS: &[u8] = b"SigFlags";
/// Key of the catalog's document security store (`ETSI EN 319 142-1`
/// clause 5.4.2).
pub(super) const KEY_DSS: &[u8] = b"DSS";
/// Key of the store's certificates.
pub(super) const KEY_CERTS: &[u8] = b"Certs";
/// Key of the store's OCSP responses.
pub(super) const KEY_OCSPS: &[u8] = b"OCSPs";
/// Key of the store's CRLs.
pub(super) const KEY_CRLS: &[u8] = b"CRLs";
/// Key of the store's validation-related information.
pub(super) const KEY_VRI: &[u8] = b"VRI";
/// Keys of one `/VRI` entry's arrays (`ETSI EN 319 142-1` clause
/// 5.4.2.2).
pub(super) const VRI_ARRAY_KEYS: [&[u8]; 3] = [b"Cert", b"OCSP", b"CRL"];
/// Key of one `/VRI` entry's timestamp stream.
pub(super) const KEY_VRI_TIMESTAMP: &[u8] = b"TS";
/// Key of the catalog's developer extensions (ISO 32000-1 sec.7.12).
pub(super) const KEY_EXTENSIONS: &[u8] = b"Extensions";
/// Key of the catalog's metadata stream (ISO 32000-1 sec.14.3.2).
pub(super) const KEY_METADATA: &[u8] = b"Metadata";
/// Key of a signature dictionary's signed range (ISO 32000-1
/// sec.12.8.1, Table 252).
pub(super) const KEY_BYTE_RANGE: &[u8] = b"ByteRange";
/// Key of a signature dictionary's value.
pub(super) const KEY_CONTENTS: &[u8] = b"Contents";

/// `/Type` of a page (ISO 32000-1 sec.7.7.3.3).
pub(super) const TYPE_PAGE: &[u8] = b"Page";
/// `/Type` of a page tree node (ISO 32000-1 sec.7.7.3.2).
pub(super) const TYPE_PAGES: &[u8] = b"Pages";
/// `/Type` of an annotation (ISO 32000-1 sec.12.5.2).
pub(super) const TYPE_ANNOT: &[u8] = b"Annot";
/// `/Type` of a cross-reference stream (ISO 32000-1 sec.7.5.8.2).
pub(super) const TYPE_XREF: &[u8] = b"XRef";
/// `/Type` of an object stream (ISO 32000-1 sec.7.5.7).
pub(super) const TYPE_OBJECT_STREAM: &[u8] = b"ObjStm";
/// `/Subtype` of a widget annotation (ISO 32000-1 sec.12.5.6.19).
pub(super) const SUBTYPE_WIDGET: &[u8] = b"Widget";
/// `/FT` of a signature field (ISO 32000-1 sec.12.7.4.5).
pub(super) const FIELD_TYPE_SIGNATURE: &[u8] = b"Sig";
/// `/Type` of a document timestamp dictionary (`ETSI EN 319 142-1`
/// V1.2.1 clause 5.4.3).
pub(super) const TYPE_DOCUMENT_TIMESTAMP: &[u8] = b"DocTimeStamp";
/// Key of a page's media box (ISO 32000-1 sec.7.7.3.3, Table 30).
pub(super) const KEY_MEDIA_BOX: &[u8] = b"MediaBox";
/// Key of a page's crop box, the part of the media box a viewer shows.
pub(super) const KEY_CROP_BOX: &[u8] = b"CropBox";
/// Key of the catalog's permissions dictionary (ISO 32000-1
/// sec.12.8.2.3).
pub(super) const KEY_PERMS: &[u8] = b"Perms";
/// Key of the permissions dictionary's `DocMDP` signature.
pub(super) const KEY_DOC_MDP: &[u8] = b"DocMDP";
/// Key of a `DocMDP` signature's permission level (ISO 32000-1
/// sec.12.8.2.2, Table 254).
pub(super) const KEY_PERMISSION: &[u8] = b"P";
/// Key of an annotation's appearance characteristics dictionary (ISO 32000-1 sec.12.5.6.19, Table 189).
pub(super) const KEY_MK: &[u8] = b"MK";
/// Key of a signature dictionary's reference array (ISO 32000-1 sec.12.8.1, Table 252).
pub(super) const KEY_REFERENCE: &[u8] = b"Reference";
/// Key of a signature reference dictionary's transform method (ISO 32000-1 sec.12.8.2.2, Table 253).
pub(super) const KEY_TRANSFORM_METHOD: &[u8] = b"TransformMethod";
/// Key of a signature reference dictionary's transform parameters (ISO 32000-1 sec.12.8.2.2, Table 253).
pub(super) const KEY_TRANSFORM_PARAMS: &[u8] = b"TransformParams";
/// Key of an annotation's modification date (ISO 32000-1 sec.12.5.2, Table 168).
pub(super) const KEY_MODIFICATION_DATE: &[u8] = b"M";
/// Key of an annotation's flags (ISO 32000-1 sec.12.5.3, Table 169).
pub(super) const KEY_ANNOTATION_FLAGS: &[u8] = b"F";
/// Key of a field's default appearance string (ISO 32000-1 sec.12.7.3.3, Table 220).
pub(super) const KEY_DEFAULT_APPEARANCE: &[u8] = b"DA";
/// Keys a post-signature field or widget may not carry: they act or
/// script (ISO 32000-1 sec.12.6), or hide the annotation
/// (sec.12.5.4).
pub(super) const FORBIDDEN_WIDGET_KEYS: [&[u8]; 7] =
    [b"A", b"AA", b"Dest", b"JS", b"JavaScript", b"Launch", b"OC"];
/// The four numbers a rectangle or box holds (ISO 32000-1 sec.7.9.5).
pub(super) const BOX_CORNERS: usize = 4;
/// Most of a page's area a visible post-signature widget may cover.
pub(super) const MAX_WIDGET_PAGE_FRACTION: f64 = 0.20;

/// Most `/Parent` links followed, and most `/Kids` levels walked, in a
/// field tree; a real one is a handful deep.
pub(super) const MAX_FIELD_DEPTH: usize = 32;
/// Most objects followed from one appearance dictionary.
pub(super) const MAX_REACHED_OBJECTS: usize = 4096;
/// Most live objects one view may hold to be compared.
pub(super) const MAX_COMPARED_OBJECTS: usize = MAX_XREF_ENTRIES;
/// Most octets of object bodies read from one view to compare it.
pub(super) const MAX_COMPARED_BYTES: usize = 1 << 30;
