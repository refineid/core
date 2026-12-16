// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! PDF post-signing revision and DocMDP verification tests.

use super::fixtures::{
    MEDIA_BOX, Signer, Stamp, THIRD_ALLOCATED_OFFSET, UNCONFIRMED_REVOCATION, judged, only,
    with_document_timestamp,
};
use super::pdf_revision_objects::{ANNOTS_OBJECT, FIELDS_OBJECT, signed_with_lists};
use super::world::World;
use crate::testkit::minimal_pdf;
use crate::validation::ValidationMaterial;
use crate::verification::{DocumentChange, Revision, SignatureReport, Verdict, exactly};

/// The object number of the content stream, form field or page a
/// revision test adds to the minimal PDF, one past its last object.
pub(super) const ADDED_OBJECT: u32 = 4;
/// The minimal PDF's catalog.
pub(super) const CATALOG_OBJECT: u32 = 1;
/// The minimal PDF's page tree root.
pub(super) const PAGES_OBJECT: u32 = 2;
/// The minimal PDF's one page.
pub(super) const PAGE_OBJECT: u32 = 3;
/// The pages of the minimal PDF once one is added.
pub(super) const PAGES_AFTER_ADDING: u32 = 2;

/// The newest body of object `number` of `pdf`.
pub(super) fn newest_body(pdf: &[u8], number: u32) -> Vec<u8> {
    crate::pades::index::PdfIndex::parse(pdf)
        .expect("indexes")
        .object_body(number)
        .expect("the object")
}

/// One past the highest object number of `pdf`, from its trailer.
pub(super) fn next_object(pdf: &[u8]) -> u32 {
    let index = crate::pades::index::PdfIndex::parse(pdf).expect("indexes");
    crate::pades::index::dictionary_integer(index.trailer(), b"/Size").expect("a /Size")
}

/// `body` with `old` replaced by `new` once.
pub(super) fn edited(body: &[u8], old: &str, new: &str) -> Vec<u8> {
    let text = String::from_utf8(body.to_vec()).expect("ASCII");
    assert!(text.contains(old), "{old} in the body");
    text.replacen(old, new, 1).into_bytes()
}

/// The facts of the first signature of `pdf`, judged at [`NOW`].
pub(super) fn first_signature(world: &World, pdf: Vec<u8>) -> SignatureReport {
    let report = world.verify(pdf).expect("report");
    judged(report.rows().first().expect("a signature")).clone()
}

#[test]
fn a_document_timestamp_and_validation_store_after_signing_change_nothing() {
    let world = World::new();
    let signed = world.pdf(Signer::Issued, Stamp::Anchored, &world.lt_material(None));
    let report = world
        .verify(with_document_timestamp(&world, &signed))
        .expect("report");
    let signature = only(&report);
    assert_eq!(signature.revision(), Revision::LaterRevisionsHarmless);
    assert!(signature.document_intact());
    assert_eq!(signature.verdict(), Verdict::Valid);
    assert_eq!(report.verdict(), Verdict::Valid);
}

#[test]
fn a_second_signature_after_signing_changes_nothing() {
    let world = World::new();
    let once = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let twice = world.sign_pdf(
        once,
        Signer::Rsa,
        Stamp::None,
        &ValidationMaterial::default(),
    );
    let report = world.verify(twice).expect("report");
    let [first, second] = exactly(report.rows(), "two signatures");
    assert_eq!(judged(first).revision(), Revision::LaterRevisionsHarmless);
    assert!(judged(first).document_intact());
    assert_eq!(judged(second).revision(), Revision::WholeDocument);
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}

#[test]
fn a_changed_page_content_stream_is_a_change_after_signing() {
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
    let signed = world.sign_pdf(
        drawn,
        Signer::Direct,
        Stamp::None,
        &ValidationMaterial::default(),
    );
    let redrawn = crate::testkit::incremental_update(
        &signed,
        &[(ADDED_OBJECT, stream("0 0 m 20 20 l S").as_bytes())],
    );
    let signature = first_signature(&world, redrawn);
    assert_eq!(
        signature.revision(),
        Revision::ChangedAfterSigning(DocumentChange::Content)
    );
    assert!(!signature.document_intact());
    assert!(!signature.is_valid());
}

#[test]
fn an_added_page_is_a_change_after_signing() {
    let world = World::new();
    let signed = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let added = next_object(&signed);
    let page = format!(
        "<< /Type /Page /Parent {PAGES_OBJECT} 0 R {} >>",
        core::str::from_utf8(MEDIA_BOX).expect("ASCII")
    );
    let pages = format!(
        "<< /Type /Pages /Kids [{PAGE_OBJECT} 0 R {added} 0 R] /Count {PAGES_AFTER_ADDING} >>"
    );
    let extended = crate::testkit::incremental_update(
        &signed,
        &[(added, page.as_bytes()), (PAGES_OBJECT, pages.as_bytes())],
    );
    let signature = first_signature(&world, extended);
    assert_eq!(
        signature.revision(),
        Revision::ChangedAfterSigning(DocumentChange::Pages)
    );
    assert!(!signature.document_intact());
}

#[test]
fn a_changed_form_field_value_is_a_change_after_signing() {
    let world = World::new();
    let field = |value: &str| format!("<< /FT /Tx /T (Name) /V ({value}) >>");
    let catalog = edited(
        &newest_body(&minimal_pdf(), CATALOG_OBJECT),
        " >>",
        &format!(" /AcroForm << /Fields [{ADDED_OBJECT} 0 R] >> >>"),
    );
    let form = crate::testkit::incremental_update(
        &minimal_pdf(),
        &[
            (ADDED_OBJECT, field("Before").as_bytes()),
            (CATALOG_OBJECT, &catalog),
        ],
    );
    let signed = world.sign_pdf(
        form,
        Signer::Direct,
        Stamp::None,
        &ValidationMaterial::default(),
    );
    let filled =
        crate::testkit::incremental_update(&signed, &[(ADDED_OBJECT, field("After").as_bytes())]);
    let signature = first_signature(&world, filled);
    assert_eq!(
        signature.revision(),
        Revision::ChangedAfterSigning(DocumentChange::FormField)
    );
    assert!(!signature.document_intact());
}

#[test]
fn an_added_annotation_is_a_change_after_signing() {
    let world = World::new();
    let signed = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let added = next_object(&signed);
    let note = "<< /Type /Annot /Subtype /Text /Rect [0 0 10 10] /Contents (Added) >>";
    let page = edited(
        &newest_body(&signed, PAGE_OBJECT),
        "/Annots [",
        &format!("/Annots [{added} 0 R "),
    );
    let annotated = crate::testkit::incremental_update(
        &signed,
        &[(added, note.as_bytes()), (PAGE_OBJECT, &page)],
    );
    let signature = first_signature(&world, annotated);
    assert_eq!(
        signature.revision(),
        Revision::ChangedAfterSigning(DocumentChange::Annotation)
    );
    assert!(!signature.document_intact());
}

/// The object number of the first signature dictionary in `pdf`.
pub(super) fn signature_object_number(pdf: &[u8]) -> u32 {
    let index = crate::pades::index::PdfIndex::parse(pdf).expect("indexes");
    (1..next_object(pdf))
        .find(|number| {
            index.object_body(*number).is_some_and(|body| {
                body.windows(b"/ByteRange".len())
                    .any(|w| w == b"/ByteRange")
            })
        })
        .expect("a signature dictionary")
}

/// `pdf` with `body` appended as annotation `number`, and `extra`
/// objects after it.
pub(super) fn with_annotation(
    pdf: &[u8],
    number: u32,
    body: &str,
    extra: &[(u32, &str)],
) -> Vec<u8> {
    let page = edited(
        &newest_body(pdf, PAGE_OBJECT),
        "/Annots [",
        &format!("/Annots [{number} 0 R "),
    );
    let mut objects: Vec<(u32, Vec<u8>)> =
        vec![(number, body.as_bytes().to_vec()), (PAGE_OBJECT, page)];
    objects.extend(extra.iter().map(|(n, text)| (*n, text.as_bytes().to_vec())));
    let borrowed: Vec<(u32, &[u8])> = objects.iter().map(|(n, b)| (*n, b.as_slice())).collect();
    crate::testkit::incremental_update(pdf, &borrowed)
}

#[test]
fn an_added_signature_widget_reusing_the_signed_value_is_a_change() {
    let world = World::new();
    let signed = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let value = signature_object_number(&signed);
    let widget = format!(
        "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Spoof) /V {value} 0 R /Rect [0 0 595 842] >>"
    );
    let annotated = with_annotation(&signed, next_object(&signed), &widget, &[]);
    let signature = first_signature(&world, annotated);
    assert!(matches!(
        signature.revision(),
        Revision::ChangedAfterSigning(_)
    ));
    assert!(!signature.document_intact());
    assert!(!signature.is_valid());
}

#[test]
fn an_added_widget_with_a_stub_signature_and_full_page_appearance_is_a_change() {
    let world = World::new();
    let signed = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let widget = next_object(&signed);
    let stub = widget + 1;
    let drawn = widget + THIRD_ALLOCATED_OFFSET;
    let body = format!(
        "<< /Type /Annot /Subtype /Widget /FT /Sig /V {stub} 0 R /Rect [0 0 595 842] /AP << /N {drawn} 0 R >> >>"
    );
    let stub_body = "<< /Type /Sig >>";
    let form =
        "<< /Type /XObject /Subtype /Form /BBox [0 0 595 842] /Length 4 >>\nstream\nq Q\nendstream";
    let annotated = with_annotation(&signed, widget, &body, &[(stub, stub_body), (drawn, form)]);
    let signature = first_signature(&world, annotated);
    assert!(matches!(
        signature.revision(),
        Revision::ChangedAfterSigning(_)
    ));
    assert!(!signature.document_intact());
}

#[test]
fn doc_mdp_no_changes_refuses_a_second_signature_but_admits_a_timestamp() {
    let world = World::new();
    let catalog = edited(
        &newest_body(&minimal_pdf(), CATALOG_OBJECT),
        "/Type /Catalog",
        "/Type /Catalog /Perms << /DocMDP << /Type /Sig /P 1 >> >>",
    );
    let certified =
        crate::testkit::incremental_update(&minimal_pdf(), &[(CATALOG_OBJECT, &catalog)]);
    let signed = world.sign_pdf(
        certified,
        Signer::Direct,
        Stamp::None,
        &ValidationMaterial::default(),
    );
    let stamped = with_document_timestamp(&world, &signed);
    let signature = first_signature(&world, stamped);
    assert_eq!(signature.revision(), Revision::LaterRevisionsHarmless);
    let twice = world.sign_pdf(
        signed,
        Signer::Rsa,
        Stamp::None,
        &ValidationMaterial::default(),
    );
    let spoiled = first_signature(&world, twice);
    assert!(matches!(
        spoiled.revision(),
        Revision::ChangedAfterSigning(_)
    ));
}

#[test]
fn doc_mdp_no_changes_is_read_through_a_reference() {
    let world = World::new();
    let catalog = edited(
        &newest_body(&minimal_pdf(), CATALOG_OBJECT),
        "/Type /Catalog",
        &format!("/Type /Catalog /Perms << /DocMDP {ADDED_OBJECT} 0 R >>"),
    );
    let certified = crate::testkit::incremental_update(
        &minimal_pdf(),
        &[
            (ADDED_OBJECT, b"<< /Type /Sig /P 1 >>"),
            (CATALOG_OBJECT, &catalog),
        ],
    );
    let signed = world.sign_pdf(
        certified,
        Signer::Direct,
        Stamp::None,
        &ValidationMaterial::default(),
    );
    let twice = world.sign_pdf(
        signed,
        Signer::Rsa,
        Stamp::None,
        &ValidationMaterial::default(),
    );
    let spoiled = first_signature(&world, twice);
    assert!(
        matches!(spoiled.revision(), Revision::ChangedAfterSigning(_)),
        "an indirectly held /P 1 still refuses a second signature"
    );
}

#[test]
fn an_appended_copy_of_a_signed_dictionary_cannot_pass_for_a_new_signature() {
    let world = World::new();
    let signed = signed_with_lists(&world);
    let copied = newest_body(&signed, signature_object_number(&signed));
    let node = next_object(&signed);
    let copy = node + 1;
    let drawn = node + THIRD_ALLOCATED_OFFSET;
    let widget = format!(
        "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Copy) /V {copy} 0 R \
         /Rect [0 0 40 20] /AP << /N {drawn} 0 R >> >>"
    );
    let form =
        "<< /Type /XObject /Subtype /Form /BBox [0 0 40 20] /Length 4 >>\nstream\nq Q\nendstream";
    let fields = edited(
        &newest_body(&signed, FIELDS_OBJECT),
        "]",
        &format!("{node} 0 R]"),
    );
    let annots = edited(
        &newest_body(&signed, ANNOTS_OBJECT),
        "]",
        &format!("{node} 0 R]"),
    );
    let updated = crate::testkit::incremental_update(
        &signed,
        &[
            (node, widget.as_bytes()),
            (copy, &copied),
            (drawn, form.as_bytes()),
            (FIELDS_OBJECT, &fields),
            (ANNOTS_OBJECT, &annots),
        ],
    );
    assert!(
        world.verify(updated).is_err(),
        "a copy keeps the old /Contents hole and is refused before it can bind"
    );
}

#[test]
fn doc_mdp_iso_standard_sig_ref_refuses_a_second_signature() {
    let world = World::new();
    let sig_obj = ADDED_OBJECT;
    let ref_obj = ADDED_OBJECT + 1;
    let params_obj = ADDED_OBJECT + THIRD_ALLOCATED_OFFSET;
    let catalog = edited(
        &newest_body(&minimal_pdf(), CATALOG_OBJECT),
        "/Type /Catalog",
        &format!("/Type /Catalog /Perms << /DocMDP {sig_obj} 0 R >>"),
    );
    let sig_body = format!("<< /Type /Sig /Reference [{ref_obj} 0 R] >>");
    let ref_body =
        format!("<< /Type /SigRef /TransformMethod /DocMDP /TransformParams {params_obj} 0 R >>");
    let params_body = "<< /Type /TransformParams /P 1 >>";
    let certified = crate::testkit::incremental_update(
        &minimal_pdf(),
        &[
            (sig_obj, sig_body.as_bytes()),
            (ref_obj, ref_body.as_bytes()),
            (params_obj, params_body.as_bytes()),
            (CATALOG_OBJECT, &catalog),
        ],
    );
    let signed = world.sign_pdf(
        certified,
        Signer::Direct,
        Stamp::None,
        &ValidationMaterial::default(),
    );
    let twice = world.sign_pdf(
        signed,
        Signer::Rsa,
        Stamp::None,
        &ValidationMaterial::default(),
    );
    let spoiled = first_signature(&world, twice);
    assert!(
        matches!(spoiled.revision(), Revision::ChangedAfterSigning(_)),
        "ISO 32000-1 /Reference array /P 1 refuses a second signature"
    );
}
