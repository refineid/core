// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! XAdES XML canonicalization verification tests.

use super::fixtures::{NOTE_NAME, UNCONFIRMED_REVOCATION, only};
use super::world::World;
use super::xades_helpers::{
    OUTER_ID, OUTER_PROPERTIES_ID, between, canonical_by_id, digest_text, resigned,
    xades_container_of,
};
use crate::verification::xml::{Algorithm, Canonicalization, Comments};

#[test]
fn inclusive_canonical_xml_signed_info_and_properties_verify() {
    let world = World::new();
    for (uri, algorithm) in [
        (
            crate::verification::xades::CANONICALIZATION_INCLUSIVE_10,
            Algorithm::Canonical10,
        ),
        (
            crate::verification::xades::CANONICALIZATION_INCLUSIVE_11,
            Algorithm::Canonical11,
        ),
    ] {
        let document = world.recanonicalised(uri, algorithm);
        assert!(document.contains(uri));
        let report = world.verify(xades_container_of(&document)).expect("report");
        let signature = only(&report);
        assert!(signature.document_intact(), "{uri}");
        assert!(signature.cryptographic_signature_valid(), "{uri}");
        assert!(signature.chain_anchored(), "{uri}");
        assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION, "{uri}");

        // Re-signed under exclusive canonicalisation, the value no
        // longer verifies: the inclusive form differs.
        let exclusive = resigned(
            &document,
            OUTER_ID,
            &Canonicalization::exclusive(Comments::Omitted),
            &world.signer_key,
        );
        let report = world
            .verify(xades_container_of(&exclusive))
            .expect("report");
        assert!(!only(&report).cryptographic_signature_valid(), "{uri}");
    }
}

/// Another producer's spelling of an inclusive `SignedInfo`: the
/// redundant `ds` declaration gone (it is still in scope), empty
/// elements self-closed, single quotes and whitespace inside tags.
#[test]
fn a_respelled_inclusive_signed_info_still_verifies() {
    let world = World::new();
    let document = world.recanonicalised(
        crate::verification::xades::CANONICALIZATION_INCLUSIVE_10,
        Algorithm::Canonical10,
    );
    let signed_info = between(&document, "<ds:SignedInfo", "</ds:SignedInfo>");
    let mut respelled = signed_info
        .replacen(
            &format!(" xmlns:ds=\"{}\"", crate::xades::NAMESPACE_DSIG),
            "",
            1,
        )
        .replace("<ds:SignedInfo>", "<ds:SignedInfo >");
    for element in [
        "CanonicalizationMethod",
        "SignatureMethod",
        "DigestMethod",
        "Transform",
    ] {
        respelled = respelled.replace(&format!("></ds:{element}>"), " />");
    }
    respelled = respelled.replace(
        &format!("URI=\"{NOTE_NAME}\""),
        &format!("URI = '{NOTE_NAME}'"),
    );
    assert!(respelled != signed_info);
    let respelled = document.replacen(signed_info, &respelled, 1);
    let report = world
        .verify(xades_container_of(&respelled))
        .expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(signature.cryptographic_signature_valid());
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}
/// A same-document reference without a transform is canonicalised by
/// Canonical XML 1.0 (XML Signature 1.1 clause 4.4.3.2).
#[test]
fn a_reference_without_a_transform_digests_canonical_xml_1_0() {
    let world = World::new();
    let document = world.xades_note();
    let transforms = format!(
        "<ds:Transforms>\n<ds:Transform Algorithm=\"{}\"></ds:Transform>\n</ds:Transforms>\n",
        crate::xades::CANONICALIZATION_EXCLUSIVE
    );
    assert!(document.contains(&transforms));
    let bare = document.replacen(&transforms, "", 1);
    let inclusive = Canonicalization {
        algorithm: Algorithm::Canonical10,
        comments: Comments::Omitted,
    };
    let exclusive = Canonicalization::exclusive(Comments::Omitted);
    let redigested = bare.replacen(
        &digest_text(&canonical_by_id(&document, OUTER_PROPERTIES_ID, &exclusive)),
        &digest_text(&canonical_by_id(&bare, OUTER_PROPERTIES_ID, &inclusive)),
        1,
    );
    let signed = resigned(&redigested, OUTER_ID, &exclusive, &world.signer_key);
    let report = world.verify(xades_container_of(&signed)).expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(signature.cryptographic_signature_valid());
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}
