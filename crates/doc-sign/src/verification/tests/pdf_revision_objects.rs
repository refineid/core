// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! PDF object-graph and indirect-list revision verification tests.

use super::fixtures::{
    Signer, Stamp, UNCONFIRMED_REVOCATION, judged, only, with_document_timestamp,
};
use super::pdf_revisions::{
    ADDED_OBJECT, CATALOG_OBJECT, PAGE_OBJECT, edited, first_signature, newest_body, next_object,
};
use super::world::World;
use crate::testkit::minimal_pdf;
use crate::validation::ValidationMaterial;
use crate::verification::{DocumentChange, Revision, exactly};

#[test]
fn updated_document_information_and_metadata_change_nothing() {
    let world = World::new();
    let signed = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let metadata = next_object(&signed);
    let info = metadata.saturating_add(1);
    let stream = |text: &str| {
        format!(
            "<< /Type /Metadata /Subtype /XML /Length {} >>\nstream\n{text}\nendstream",
            text.len()
        )
    };
    let information = |producer: &str| format!("<< /Producer ({producer}) >>");
    let catalog = edited(
        &newest_body(&signed, CATALOG_OBJECT),
        "/Type /Catalog",
        &format!("/Type /Catalog /Metadata {metadata} 0 R"),
    );
    let described = crate::testkit::incremental_update_with_info(
        &signed,
        &[
            (metadata, stream("<x:xmpmeta/>").as_bytes()),
            (info, information("Synthetic first").as_bytes()),
            (CATALOG_OBJECT, &catalog),
        ],
        info,
    );
    let redescribed = crate::testkit::incremental_update_with_info(
        &described,
        &[
            (metadata, stream("<x:xmpmeta></x:xmpmeta>").as_bytes()),
            (info, information("Synthetic second").as_bytes()),
        ],
        info,
    );
    let report = world.verify(redescribed).expect("report");
    let signature = only(&report);
    assert_eq!(signature.revision(), Revision::LaterRevisionsHarmless);
    assert!(signature.document_intact());
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}
/// The object number `key` references in `body`, as `/Key N 0 R` or
/// the first entry of `/Key [N 0 R ...]`.
fn referenced(body: &[u8], key: &str) -> u32 {
    let text = String::from_utf8(body.to_vec()).expect("ASCII");
    let after = text
        .split_once(&format!("/{key}"))
        .expect("the key")
        .1
        .trim_start()
        .trim_start_matches('[');
    after
        .split_whitespace()
        .next()
        .and_then(|number| number.parse().ok())
        .expect("an object number")
}

/// The revision fact of the first signature of `pdf`, judged at
/// [`NOW`].
fn revision_of(world: &World, pdf: Vec<u8>) -> Revision {
    first_signature(world, pdf).revision()
}

/// The minimal PDF signed by the direct signer, no timestamp.
fn plainly_signed(world: &World, pdf: Vec<u8>) -> Vec<u8> {
    world.sign_pdf(
        pdf,
        Signer::Direct,
        Stamp::None,
        &ValidationMaterial::default(),
    )
}

#[test]
fn a_rewritten_signed_widget_is_a_change() {
    let world = World::new();
    let signed = plainly_signed(&world, minimal_pdf());
    let widget = referenced(&newest_body(&signed, PAGE_OBJECT), "Annots");
    let body = newest_body(&signed, widget);
    let appearance = next_object(&signed);
    for rewritten in [
        edited(&body, "/Rect [0 0 0 0]", "/Rect [0 0 10 10]"),
        edited(&body, " >>", &format!(" /AP << /N {appearance} 0 R >> >>")),
    ] {
        let updated = crate::testkit::incremental_update(
            &signed,
            &[
                (widget, &rewritten),
                (appearance, b"<< /Length 0 >>\nstream\n\nendstream"),
            ],
        );
        assert_eq!(
            revision_of(&world, updated),
            Revision::ChangedAfterSigning(DocumentChange::FormField)
        );
    }
}

#[test]
fn a_replaced_validation_store_object_is_a_change() {
    let world = World::new();
    let stored = world.pdf(Signer::Issued, Stamp::None, &world.lt_material(None));
    let twice = plainly_signed(&world, stored);
    let store = referenced(&newest_body(&twice, CATALOG_OBJECT), "DSS");
    let certificate = referenced(&newest_body(&twice, store), "Certs");
    let replaced = crate::testkit::incremental_update(
        &twice,
        &[(certificate, b"<< /Length 5 >>\nstream\nother\nendstream")],
    );
    let report = world.verify(replaced).expect("report");
    let [_first, second] = exactly(report.rows(), "two signatures");
    assert_eq!(
        judged(second).revision(),
        Revision::ChangedAfterSigning(DocumentChange::Content),
        "the store the second signer saw is rewritten"
    );
}

#[test]
fn a_new_trailer_root_is_a_change() {
    let world = World::new();
    let signed = plainly_signed(&world, minimal_pdf());
    let catalog = newest_body(&signed, CATALOG_OBJECT);
    let root = next_object(&signed);
    let rerooted = crate::testkit::incremental_update_with_root(&signed, &[(root, &catalog)], root);
    assert_eq!(
        revision_of(&world, rerooted),
        Revision::ChangedAfterSigning(DocumentChange::Catalog),
        "a new catalog, named by a new /Root"
    );
}

/// The object number of a text annotation the base PDF of a list test
/// carries before signing.
const NOTE_OBJECT: u32 = 4;
/// The object number of the indirect `/Annots` array of that PDF.
pub(super) const ANNOTS_OBJECT: u32 = 5;
/// The object number of its text field.
const TEXT_FIELD_OBJECT: u32 = 6;
/// The object number of its indirect `/Fields` array.
pub(super) const FIELDS_OBJECT: u32 = 7;

/// The minimal PDF with a text annotation in an indirect `/Annots`
/// array and a text field in an indirect `/Fields` array, signed.
pub(super) fn signed_with_lists(world: &World) -> Vec<u8> {
    let page = edited(
        &newest_body(&minimal_pdf(), PAGE_OBJECT),
        " >>",
        &format!(" /Annots {ANNOTS_OBJECT} 0 R >>"),
    );
    let catalog = edited(
        &newest_body(&minimal_pdf(), CATALOG_OBJECT),
        " >>",
        &format!(" /AcroForm << /Fields {FIELDS_OBJECT} 0 R >> >>"),
    );
    let note = "<< /Type /Annot /Subtype /Text /Rect [0 0 10 10] /Contents (Note) >>";
    let annots = format!("[{NOTE_OBJECT} 0 R]");
    let field = "<< /FT /Tx /T (Name) /V (Value) >>";
    let fields = format!("[{TEXT_FIELD_OBJECT} 0 R]");
    let base = crate::testkit::incremental_update(
        &minimal_pdf(),
        &[
            (NOTE_OBJECT, note.as_bytes()),
            (ANNOTS_OBJECT, annots.as_bytes()),
            (TEXT_FIELD_OBJECT, field.as_bytes()),
            (FIELDS_OBJECT, fields.as_bytes()),
            (PAGE_OBJECT, &page),
            (CATALOG_OBJECT, &catalog),
        ],
    );
    plainly_signed(world, base)
}

/// `array` with its two entries swapped.
fn swapped(array: &[u8]) -> Vec<u8> {
    let text = String::from_utf8(array.to_vec()).expect("ASCII");
    let inner = text.trim().trim_start_matches('[').trim_end_matches(']');
    let entries: Vec<&str> = inner
        .split(" R")
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .collect();
    let [first, second] = exactly(&entries, "two entries");
    format!("[{second} R {first} R]").into_bytes()
}

#[test]
fn indirect_lists_are_judged_through_their_arrays() {
    let world = World::new();
    let signed = signed_with_lists(&world);
    assert_eq!(revision_of(&world, signed.clone()), Revision::WholeDocument);
    let annots = newest_body(&signed, ANNOTS_OBJECT);
    let fields = newest_body(&signed, FIELDS_OBJECT);

    let stamped = with_document_timestamp(&world, &signed);
    assert_eq!(
        revision_of(&world, stamped),
        Revision::LaterRevisionsHarmless,
        "a document timestamp's widget is appended to both arrays"
    );

    let reordered_fields =
        crate::testkit::incremental_update(&signed, &[(FIELDS_OBJECT, &swapped(&fields))]);
    assert_eq!(
        revision_of(&world, reordered_fields),
        Revision::LaterRevisionsHarmless
    );

    let reordered_annots =
        crate::testkit::incremental_update(&signed, &[(ANNOTS_OBJECT, &swapped(&annots))]);
    assert_eq!(
        revision_of(&world, reordered_annots),
        Revision::ChangedAfterSigning(DocumentChange::Annotation)
    );
}

#[test]
fn an_annotation_whose_parent_is_a_signature_field_is_a_change() {
    let world = World::new();
    let signed = plainly_signed(&world, minimal_pdf());
    let page_body = newest_body(&signed, PAGE_OBJECT);
    let widget = referenced(&page_body, "Annots");
    let added = next_object(&signed);
    let note = format!("<< /Type /Annot /Subtype /Text /Rect [0 0 10 10] /Parent {widget} 0 R >>");
    let page = edited(&page_body, "/Annots [", &format!("/Annots [{added} 0 R "));
    let updated = crate::testkit::incremental_update(
        &signed,
        &[(added, note.as_bytes()), (PAGE_OBJECT, &page)],
    );
    assert!(matches!(
        revision_of(&world, updated),
        Revision::ChangedAfterSigning(_)
    ));
}

#[test]
fn a_new_object_that_is_none_of_the_harmless_kinds_is_a_change() {
    let world = World::new();
    let signed = plainly_signed(&world, minimal_pdf());
    let added = next_object(&signed);
    for (body, kind) in [
        (
            b"<< /Length 9 >>\nstream\n0 0 m S Q\nendstream".as_slice(),
            DocumentChange::Content,
        ),
        (
            b"<< /Type /Annot /Subtype /Text /Rect [0 0 10 10] >>".as_slice(),
            DocumentChange::Annotation,
        ),
        (
            b"<< /Unread /Value >> not a stream".as_slice(),
            DocumentChange::Content,
        ),
    ] {
        let updated = crate::testkit::incremental_update(&signed, &[(added, body)]);
        assert_eq!(
            revision_of(&world, updated),
            Revision::ChangedAfterSigning(kind)
        );
    }
}

#[test]
fn a_stream_linked_only_from_a_dummy_store_entry_or_an_unattached_field_is_a_change() {
    let world = World::new();
    let signed = world.pdf(Signer::Issued, Stamp::None, &world.lt_material(None));
    let store = referenced(&newest_body(&signed, CATALOG_OBJECT), "DSS");
    let stream = next_object(&signed);
    let content = b"<< /Length 5 >>\nstream\n0 0 m\nendstream";
    let dummy = edited(
        &newest_body(&signed, store),
        " >>",
        &format!(" /Dummy [{stream} 0 R] >>"),
    );
    let linked = crate::testkit::incremental_update(
        &signed,
        &[(stream, content.as_slice()), (store, &dummy)],
    );
    assert_eq!(
        revision_of(&world, linked),
        Revision::ChangedAfterSigning(DocumentChange::Content)
    );

    let field = stream.saturating_add(1);
    let unattached = format!("<< /FT /Sig /T (Loose) /V {store} 0 R /AP << /N {stream} 0 R >> >>");
    let loose = crate::testkit::incremental_update(
        &signed,
        &[(stream, content.as_slice()), (field, unattached.as_bytes())],
    );
    assert!(matches!(
        revision_of(&world, loose),
        Revision::ChangedAfterSigning(_)
    ));
}

/// The generation an object takes when its number is reused.
const RAISED_GENERATION: u16 = 1;

#[test]
fn a_raised_generation_is_a_replacement_and_a_change() {
    let world = World::new();
    let stream = |text: &str| format!("<< /Length {} >>\nstream\n{text}\nendstream", text.len());
    let page = edited(
        &newest_body(&minimal_pdf(), PAGE_OBJECT),
        " >>",
        &format!(" /Contents {ADDED_OBJECT} 0 R >>"),
    );
    let drawn = crate::testkit::incremental_update(
        &minimal_pdf(),
        &[
            (ADDED_OBJECT, stream("0 0 m 10 10 l S").as_bytes()),
            (PAGE_OBJECT, &page),
        ],
    );
    let signed = plainly_signed(&world, drawn);
    let bumped = crate::testkit::incremental_update_at_generation(
        &signed,
        &[(
            ADDED_OBJECT,
            RAISED_GENERATION,
            stream("0 0 m 10 10 l S").as_bytes(),
        )],
    );
    assert_eq!(
        revision_of(&world, bumped),
        Revision::ChangedAfterSigning(DocumentChange::Content),
        "the signed page's reference no longer resolves"
    );
}

#[test]
fn reference_cycles_end_and_are_changes() {
    let world = World::new();
    let signed = plainly_signed(&world, minimal_pdf());
    let page_body = newest_body(&signed, PAGE_OBJECT);
    let looped = next_object(&signed);
    let note = format!("<< /Type /Annot /Subtype /Text /Rect [0 0 10 10] /Parent {looped} 0 R >>");
    let page = edited(&page_body, "/Annots [", &format!("/Annots [{looped} 0 R "));
    let parent_cycle = crate::testkit::incremental_update(
        &signed,
        &[(looped, note.as_bytes()), (PAGE_OBJECT, &page)],
    );
    assert_eq!(
        revision_of(&world, parent_cycle),
        Revision::ChangedAfterSigning(DocumentChange::Annotation)
    );

    let other = looped.saturating_add(1);
    let first = format!("<< /FT /Tx /T (First) /Kids [{other} 0 R] >>");
    let second = format!("<< /FT /Tx /T (Second) /Kids [{looped} 0 R] >>");
    let catalog = edited(
        &newest_body(&signed, CATALOG_OBJECT),
        "/Fields [",
        &format!("/Fields [{looped} 0 R "),
    );
    let kids_cycle = crate::testkit::incremental_update(
        &signed,
        &[
            (looped, first.as_bytes()),
            (other, second.as_bytes()),
            (CATALOG_OBJECT, &catalog),
        ],
    );
    assert_eq!(
        revision_of(&world, kids_cycle),
        Revision::ChangedAfterSigning(DocumentChange::FormField)
    );
}
