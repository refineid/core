// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! What the revisions after a signed one change in a PDF.
//!
//! A signature covers the revision its `/ByteRange` ends; anyone may
//! append revisions after it. The verifier indexes the signed revision
//! on its own and compares it with the newest view of the document:
//! the trailers, the interactive form's field tree, each page's
//! `/Annots`, the `/DSS`, and every object by its number, each object
//! parsed once per view. An object that is the same value in both is
//! untouched. A later revision may, without changing what the signer
//! saw:
//!
//! - add signature fields and widgets that carry a signature (`/V`),
//!   attached to the form's field tree and, for a widget, to a page's
//!   `/Annots` after the annotations already there; the signature and
//!   document timestamp dictionaries they name; and new objects their
//!   appearance streams draw from;
//! - give an existing signature field without a value its `/V`, `/AP`
//!   and `/AS`;
//! - grow the `/DSS`: new streams in its `/Certs`, `/OCSPs` and
//!   `/CRLs`, and new `/VRI` entries;
//! - add cross-reference and object streams;
//! - change the document information dictionary and the catalog's
//!   `/Metadata` stream, which signing tools update and which change
//!   nothing rendered;
//! - rewrite the catalog only in `/DSS`, `/AcroForm`, `/Extensions` and
//!   `/Metadata`, the interactive form only in `/Fields` and
//!   `/SigFlags`, and the trailer anywhere but `/Root` and the first,
//!   permanent `/ID` element.
//!
//! A signature field or widget is uploaded only by binding its `/V`
//! one to one to a signature dictionary the caller verified
//! cryptographically and that is new in the later revision. A
//! document timestamp's widget is invisible: zero area, no `/AP`. A
//! visible widget is drawn inside its page's visible box, the
//! `/MediaBox` clipped by the `/CropBox`, and covers at most
//! `MAX_WIDGET_PAGE_FRACTION` of it, so a later signer cannot paint
//! over what the earlier signer saw. A signature dictionary must be
//! written inside the ranges its own `/ByteRange` covers: a copy of an
//! older one appended later does not define itself. A widget or field
//! carrying an action or script key is never harmless, and a document
//! certified with `DocMDP` `/P 1` admits no visible widget at all.
//!
//! Anything else, a new object that is none of these included, is a
//! change after signing, typed by what it touches.
//!
//! # Conformance
//!
//! - ISO 32000-1 sec.7.5.6: an incremental update appends changed and
//!   new objects with a cross-reference section of its own. Objects
//!   are compared by number: one whose generation rises replaces the
//!   freed one, and since the signed revision's references to it no
//!   longer resolve, it is a change.
//! - ISO 32000-1 sec.12.8.2.2 (`DocMDP`) and sec.12.8.2.4
//!   (`FieldMDP`): the changes a signature may be followed by are
//!   signing, filling in signature fields, and adding document-level
//!   validation material; `ETSI EN 319 142-1` V1.2.1 clauses 5.4.2 and
//!   5.4.3 add the `/DSS` and document timestamps.
//! - ISO 32000-1 sec.12.7.3.1: a field inherits `/FT` from its parent,
//!   and `/Kids` holds its children; sec.12.5.2: an annotation is a
//!   dictionary with `/Subtype` and `/Rect`, drawn in `/Annots` order.
//! - ISO 32000-1 sec.14.4: the first `/ID` element is permanent; the
//!   second changes with each update.

mod bindings;
mod comparison;
mod constants;
mod geometry;
mod roles;
mod snapshot;
mod value;

use std::collections::HashSet;

use bindings::bindings;
use comparison::{Comparison, refuses_changes};
use roles::Roles;
use snapshot::Snapshot;

use crate::pades::index::PdfIndex;
#[cfg(test)]
use crate::pades::index::PdfObjectReference;
#[cfg(test)]
use geometry::{fits_in_page, parse_pdf_number};

/// What a later revision changes in what the signer saw, in order of
/// precedence: when a revision changes several things, the first in
/// this order is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DocumentChange {
    /// The page tree: a page added, removed or moved.
    Pages,
    /// A form field other than a signature being added, or the
    /// interactive form beyond its signature fields.
    FormField,
    /// An annotation other than a signature widget, or the order of a
    /// page's annotations.
    Annotation,
    /// The catalog, beyond `/DSS`, `/AcroForm`, `/Extensions` and
    /// `/Metadata`.
    Catalog,
    /// The trailer's `/Root` or permanent `/ID`.
    Trailer,
    /// A page's content, its resources, the validation store beyond
    /// growing, or any other object of the document.
    Content,
}

/// How the bytes after a signed revision relate to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revision {
    /// No byte follows the signed revision.
    WholeDocument,
    /// Later revisions only add signatures, document timestamps and
    /// validation material: the document reads as it did when signed.
    LaterRevisionsHarmless,
    /// A later revision changes what the signer saw.
    ChangedAfterSigning(DocumentChange),
}

/// What the revisions after the one ending at `end` do to `file`,
/// whose newest view is `latest`. `None` when the first `end` bytes do
/// not index as a document of their own, or either view exceeds
/// [`constants::MAX_COMPARED_OBJECTS`] or [`constants::MAX_COMPARED_BYTES`].
pub(crate) fn later_revisions(
    file: &[u8],
    end: usize,
    latest: &PdfIndex<'_>,
    verified: &HashSet<u32>,
) -> Option<Revision> {
    if end == file.len() {
        return Some(Revision::WholeDocument);
    }
    let signed = PdfIndex::parse(file.get(..end)?).ok()?;
    let before = Snapshot::new(&signed)?;
    let after = Snapshot::new(latest)?;
    let refuses_changes = refuses_changes(&before);
    Some(
        Comparison {
            before: &before,
            after: &after,
            after_roles: Roles::of(&after),
            before_roles: Roles::of(&before),
            bindings: bindings(&before, &after, verified, refuses_changes),
            refuses_changes,
        }
        .first_change()
        .map_or(
            Revision::LaterRevisionsHarmless,
            Revision::ChangedAfterSigning,
        ),
    )
}

#[cfg(test)]
mod page_geometry_tests;

#[cfg(test)]
mod pdf_number_parsing_tests;
