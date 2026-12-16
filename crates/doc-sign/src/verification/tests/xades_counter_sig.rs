// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! XAdES counter-signature verification tests.

use super::fixtures::{OUTER_AND_COUNTER_ROWS, RSA_SIGNER, UNCONFIRMED_REVOCATION, judged};
use super::world::World;
use super::xades_helpers::{
    COUNTER_ID, CounterSpec, OUTER_VALUE_ID, canonical_by_id, counter_report, outer_value,
    place_in_counter, place_in_outer, signature_value_text, xades_container_of, xades_rows,
};
use crate::validation::ValidationMaterial;
use crate::verification::xml::{Algorithm, Canonicalization, Comments};
use crate::verification::{SignatureOutcome, SignatureRow, UnsupportedSignature, exactly};

#[test]
fn a_counter_signature_is_its_own_row_over_the_outer_signature_value() {
    let world = World::new();
    let document = world.xades_note();
    let exclusive = Canonicalization::exclusive(Comments::Omitted);
    let over = canonical_by_id(&document, OUTER_VALUE_ID, &exclusive);
    let report = world
        .verify(xades_container_of(
            &world.counter_signed(&document, &over, true),
        ))
        .expect("report");
    let [outer, counter] = xades_rows(&report);
    assert_eq!(outer.counter_signs(), None);
    assert_eq!(counter.counter_signs(), Some(0));
    assert_eq!(outer.verdict(), UNCONFIRMED_REVOCATION);
    let counter = judged(counter);
    assert_eq!(counter.signer().name(), RSA_SIGNER);
    assert!(counter.document_intact());
    assert!(counter.cryptographic_signature_valid());
    assert!(counter.chain_anchored());
    assert_eq!(counter.verdict(), UNCONFIRMED_REVOCATION);
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}

#[test]
fn a_counter_signature_over_another_signature_value_is_not_valid() {
    let world = World::new();
    let document = world.xades_note();
    let exclusive = Canonicalization::exclusive(Comments::Omitted);
    let real =
        String::from_utf8(canonical_by_id(&document, OUTER_VALUE_ID, &exclusive)).expect("utf-8");
    let value = signature_value_text(&document);
    let mut octets = crate::base64::decode_wrapped(value).expect("base64");
    let last = octets.last_mut().expect("a signature value");
    *last = last.wrapping_add(1);
    let tampered = real.replacen(value, &crate::base64::encode(&octets), 1);
    assert!(tampered != real);
    let report = world
        .verify(xades_container_of(&world.counter_signed(
            &document,
            tampered.as_bytes(),
            true,
        )))
        .expect("report");
    let [outer, counter] = xades_rows(&report);
    assert_eq!(
        outer.verdict(),
        UNCONFIRMED_REVOCATION,
        "the outer verdict does not change"
    );
    let counter = judged(counter);
    assert!(!counter.document_intact());
    assert!(counter.cryptographic_signature_valid());
    assert!(!counter.is_valid());
    assert_eq!(
        report.verdict(),
        UNCONFIRMED_REVOCATION,
        "a counter-signature decides nothing"
    );
}

#[test]
fn a_counter_signature_without_a_signing_certificate_is_not_valid() {
    let world = World::new();
    let document = world.xades_note();
    let exclusive = Canonicalization::exclusive(Comments::Omitted);
    let over = canonical_by_id(&document, OUTER_VALUE_ID, &exclusive);
    let report = world
        .verify(xades_container_of(
            &world.counter_signed(&document, &over, false),
        ))
        .expect("report");
    let [outer, counter] = xades_rows(&report);
    assert_eq!(outer.verdict(), UNCONFIRMED_REVOCATION);
    assert_eq!(counter.counter_signs(), Some(0));
    let counter = judged(counter);
    assert!(counter.document_intact());
    assert!(!counter.cryptographic_signature_valid());
    assert_eq!(
        report.verdict(),
        UNCONFIRMED_REVOCATION,
        "a counter-signature decides nothing"
    );
}

#[test]
fn an_unreadable_counter_signature_is_an_unsupported_row() {
    let world = World::new();
    let document = world.xades_note().replacen(
        "</xades:QualifyingProperties>",
        "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>\
         <xades:CounterSignature></xades:CounterSignature>\
         </xades:UnsignedSignatureProperties></xades:UnsignedProperties>\n\
         </xades:QualifyingProperties>",
        1,
    );
    let report = world.verify(xades_container_of(&document)).expect("report");
    let [outer, counter] = xades_rows(&report);
    assert_eq!(outer.verdict(), UNCONFIRMED_REVOCATION);
    assert_eq!(counter.counter_signs(), Some(0));
    assert!(matches!(
        counter.outcome(),
        SignatureOutcome::Unsupported {
            reason: UnsupportedSignature::XadesMalformed(_),
            ..
        }
    ));
    assert_eq!(
        report.verdict(),
        UNCONFIRMED_REVOCATION,
        "a counter-signature decides nothing"
    );
}
/// A reference over the outer value without the
/// `CountersignedSignature` type is an ordinary same-document reference
/// and does not make the counter-signature cover it (EN 319 132-1
/// clause 5.2.7.1).
#[test]
fn a_counter_signing_reference_needs_its_type() {
    let world = World::new();
    let document = world.xades_note();
    let spec = CounterSpec {
        typed: false,
        ..CounterSpec::over(outer_value(
            &document,
            &Canonicalization::exclusive(Comments::Omitted),
        ))
    };
    let signed = world.sign_counter(
        &place_in_outer(&document, &world.counter_signature_xml(&spec)),
        &spec,
    );
    let report = world.verify(xades_container_of(&signed)).expect("report");
    let counter = counter_report(&report);
    assert!(!counter.document_intact());
    assert!(counter.cryptographic_signature_valid());
}

/// A counter-signature counter-signs the signature it is embedded in: a
/// typed reference naming another signature's value, here a sibling
/// counter-signature's, does not count (EN 319 132-1 clause 5.2.7.2).
#[test]
fn a_counter_signature_over_another_signature_s_value_is_not_accepted() {
    let world = World::new();
    let exclusive = Canonicalization::exclusive(Comments::Omitted);
    let document = world.xades_note();
    let first = CounterSpec::over(outer_value(&document, &exclusive));
    let once = world.sign_counter(
        &place_in_outer(&document, &world.counter_signature_xml(&first)),
        &first,
    );
    let sibling_value = format!("{COUNTER_ID}-SIGVAL");
    let second = CounterSpec {
        id: "CS-2",
        target_value_id: &sibling_value,
        ..CounterSpec::over(canonical_by_id(&once, &sibling_value, &exclusive))
    };
    let twice = world.sign_counter(
        &place_in_outer(&once, &world.counter_signature_xml(&second)),
        &second,
    );
    let report = world.verify(xades_container_of(&twice)).expect("report");
    let [outer, first, second] = exactly(report.rows(), "a signature and two counter-signatures");
    assert_eq!(outer.verdict(), UNCONFIRMED_REVOCATION);
    assert_eq!(first.counter_signs(), Some(0));
    assert_eq!(second.counter_signs(), Some(0));
    assert_eq!(first.verdict(), UNCONFIRMED_REVOCATION);
    let second = judged(second);
    assert!(
        !second.document_intact(),
        "it names a value it is not embedded under"
    );
    assert!(second.cryptographic_signature_valid());
}

/// A counter-signature under Canonical XML 1.1 throughout verifies.
#[test]
fn a_counter_signature_under_inclusive_canonicalisation_verifies() {
    let world = World::new();
    let method = Canonicalization {
        algorithm: Algorithm::Canonical11,
        comments: Comments::Omitted,
    };
    let document = world.xades_note();
    let spec = CounterSpec {
        canonicalization_uri: crate::verification::xades::CANONICALIZATION_INCLUSIVE_11,
        method: method.clone(),
        ..CounterSpec::over(outer_value(&document, &method))
    };
    let signed = world.sign_counter(
        &place_in_outer(&document, &world.counter_signature_xml(&spec)),
        &spec,
    );
    assert!(signed.contains(crate::verification::xades::CANONICALIZATION_INCLUSIVE_11));
    let report = world.verify(xades_container_of(&signed)).expect("report");
    assert_eq!(counter_report(&report).verdict(), UNCONFIRMED_REVOCATION);
}

/// A counter-signature nested in another, carrying no certificate of
/// its own, finds its signer in the outermost signature's
/// `CertificateValues`, and its row names the counter-signature it
/// counter-signs.
#[test]
fn a_nested_counter_signer_is_found_in_an_enclosing_signature() {
    let world = World::new();
    let exclusive = Canonicalization::exclusive(Comments::Omitted);
    let document = world.xades_note_with(&ValidationMaterial {
        certificates: vec![world.rsa_signer.clone()],
        ..ValidationMaterial::default()
    });
    let first = CounterSpec::over(outer_value(&document, &exclusive));
    let once = world.sign_counter(
        &place_in_outer(&document, &world.counter_signature_xml(&first)),
        &first,
    );
    let first_value = format!("{COUNTER_ID}-SIGVAL");
    let nested = CounterSpec {
        id: "CS-2",
        target_value_id: &first_value,
        key_info: false,
        ..CounterSpec::over(canonical_by_id(&once, &first_value, &exclusive))
    };
    let twice = world.sign_counter(
        &place_in_counter(&once, COUNTER_ID, &world.counter_signature_xml(&nested)),
        &nested,
    );
    let report = world.verify(xades_container_of(&twice)).expect("report");
    let [outer, first, nested] = exactly(report.rows(), "a signature and a chain of two");
    assert_eq!(outer.verdict(), UNCONFIRMED_REVOCATION);
    assert_eq!(first.counter_signs(), Some(0));
    assert_eq!(first.verdict(), UNCONFIRMED_REVOCATION);
    assert_eq!(nested.counter_signs(), Some(1));
    let nested = judged(nested);
    assert_eq!(nested.signer().name(), RSA_SIGNER);
    assert_eq!(nested.verdict(), UNCONFIRMED_REVOCATION);

    // Without the certificate in any enclosing signature there is no
    // signer to judge.
    let carried_once = world.xades_note();
    let first = CounterSpec::over(outer_value(&carried_once, &exclusive));
    let once = world.sign_counter(
        &place_in_outer(&carried_once, &world.counter_signature_xml(&first)),
        &first,
    );
    let nested = CounterSpec {
        id: "CS-2",
        target_value_id: &first_value,
        key_info: false,
        ..CounterSpec::over(canonical_by_id(&once, &first_value, &exclusive))
    };
    let twice = world.sign_counter(
        &place_in_counter(&once, COUNTER_ID, &world.counter_signature_xml(&nested)),
        &nested,
    );
    let report = world.verify(xades_container_of(&twice)).expect("report");
    let [_outer, _first, nested] = exactly(report.rows(), "a signature and a chain of two");
    assert!(matches!(
        nested.outcome(),
        SignatureOutcome::Unsupported {
            reason: UnsupportedSignature::XadesSignerNotCarried,
            ..
        }
    ));
}

/// Past [`crate::verification::MAX_COUNTER_SIGNATURE_DEPTH`] levels a counter-signature
/// is an unsupported row and nothing below it is read; none of them
/// decides the document.
#[test]
fn counter_signatures_nest_to_a_bounded_depth() {
    use crate::xades::{CANONICALIZATION_EXCLUSIVE, NAMESPACE_DSIG};
    let world = World::new();
    let levels = crate::verification::MAX_COUNTER_SIGNATURE_DEPTH + OUTER_AND_COUNTER_ROWS;
    let certificate = crate::base64::encode(&world.rsa_signer);
    let mut inner = String::new();
    for level in (1..=levels).rev() {
        let unsigned = if inner.is_empty() {
            String::new()
        } else {
            format!(
                "<xades:UnsignedProperties><xades:UnsignedSignatureProperties>{inner}\
                 </xades:UnsignedSignatureProperties></xades:UnsignedProperties>"
            )
        };
        inner = format!(
            "<xades:CounterSignature><ds:Signature xmlns:ds=\"{NAMESPACE_DSIG}\" Id=\"D{level}\">\
             <ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"/>\
             </ds:SignedInfo><ds:SignatureValue Id=\"D{level}-SIGVAL\">AAAA</ds:SignatureValue>\
             <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{certificate}</ds:X509Certificate>\
             </ds:X509Data></ds:KeyInfo><ds:Object>\
             <xades:QualifyingProperties Target=\"#D{level}\">{unsigned}</xades:QualifyingProperties>\
             </ds:Object></ds:Signature></xades:CounterSignature>"
        );
    }
    let document = place_in_outer(&world.xades_note(), &inner);
    let report = world.verify(xades_container_of(&document)).expect("report");
    let rows = report.rows();
    assert_eq!(
        rows.len(),
        crate::verification::MAX_COUNTER_SIGNATURE_DEPTH + OUTER_AND_COUNTER_ROWS,
        "the outer row, the bounded levels and the refused one"
    );
    for (index, row) in rows.iter().enumerate().skip(1) {
        assert_eq!(row.counter_signs(), Some(index - 1));
    }
    assert!(matches!(
        rows.last().map(SignatureRow::outcome),
        Some(SignatureOutcome::Unsupported {
            reason: UnsupportedSignature::CounterSignatureTooDeep,
            ..
        })
    ));
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}
