// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    DigestAlgorithm, DocumentError, Format, SignatureAlgorithm, SignatureMetadata,
    ValidationMaterial, certificate_der, objects, plan, signer,
};

const STAND_IN_SIG_BYTE: u8 = 0x41;
const P384_RAW_SIG_LEN: usize = 96;
const TWO_DOCUMENTS: usize = 2;
const BAD_CONTROL_CHAR_NAME: &str = "bad\u{7f}.pdf";
const P384_FILLER_BYTE: u8 = 0x7F;
const ODD_ECDSA_SIG_BYTE: u8 = 0x01;
const ODD_ECDSA_SIG_LEN: usize = 95;

/// `XAdES` timestamps the canonicalised `ds:SignatureValue`
/// element rather than the signature octets, so the digest handed
/// to the TSA must be over the element -- angle brackets, namespace
/// declaration, `Id` and all.
#[test]
fn xades_timestamps_the_element_not_the_octets() {
    let cert_der = certificate_der();
    let certificate = crate::test_support::parse_certificate_for_test(&cert_der);
    let parameters = signer(&certificate);
    let document_plan = plan(
        Format::AsicEXades,
        objects(1),
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plan");
    let signature = [STAND_IN_SIG_BYTE; P384_RAW_SIG_LEN];

    let element = crate::xades::SignaturePlan::signature_value_element(&signature);
    assert!(element.starts_with("<ds:SignatureValue xmlns:ds="));
    assert_eq!(
        document_plan
            .timestamp_digest(&parameters, &signature, DigestAlgorithm::Sha256)
            .expect("digest"),
        DigestAlgorithm::Sha256.digest(element.as_bytes()),
        "the digest must be over the canonical element"
    );
    // And not over the raw signature, which is the easy mistake.
    assert!(
        document_plan
            .timestamp_digest(&parameters, &signature, DigestAlgorithm::Sha256)
            .expect("digest")
            != DigestAlgorithm::Sha256.digest(&signature)
    );

    let container = document_plan
        .finish(
            &parameters,
            &signature,
            &[b"a token".to_vec()],
            &ValidationMaterial::default(),
        )
        .expect("finish");
    let text = String::from_utf8_lossy(&container);
    assert!(text.contains("<xades:SignatureTimeStamp"));
    assert!(text.contains("<xades:EncapsulatedTimeStamp>"));
    // The element written must be the element digested.
    assert!(
        text.contains(&element),
        "SignatureValue must match byte for byte"
    );
}

#[test]
fn one_file_formats_refuse_a_set() {
    let cert_der = certificate_der();
    let certificate = crate::test_support::parse_certificate_for_test(&cert_der);
    let parameters = signer(&certificate);
    for format in [Format::Cades, Format::CadesDetached, Format::Pades] {
        assert_eq!(
            plan(
                format,
                objects(TWO_DOCUMENTS),
                &parameters,
                &SignatureMetadata::default()
            )
            .err(),
            Some(DocumentError::SingleFileOnly {
                format,
                offered: TWO_DOCUMENTS
            }),
            "{format:?} must refuse two files"
        );
    }
    assert_eq!(
        plan(
            Format::AsicECades,
            Vec::new(),
            &parameters,
            &SignatureMetadata::default()
        )
        .err(),
        Some(DocumentError::NoInput)
    );
}

#[test]
fn container_formats_refuse_ambiguous_object_names() {
    let cert_der = certificate_der();
    let certificate = crate::test_support::parse_certificate_for_test(&cert_der);
    let parameters = signer(&certificate);
    for name in [
        "",
        "mimetype",
        "META-INF",
        "META-INF/signature.p7s",
        "/absolute.pdf",
        "a/../b.pdf",
        "a/./b.pdf",
        "a//b.pdf",
        r"a\b.pdf",
        BAD_CONTROL_CHAR_NAME,
    ] {
        let mut files = objects(1);
        files[0].name = name.to_owned();
        assert_eq!(
            plan(
                Format::AsicECades,
                files,
                &parameters,
                &SignatureMetadata::default()
            )
            .err(),
            Some(DocumentError::UnusableObjectName),
            "{name:?} must not be accepted as an archive entry"
        );
    }

    for pair in [
        ["contract.pdf", "CONTRACT.PDF"],
        ["a b.txt", "a%20b.txt"],
        ["a%20b.txt", "a b.txt"],
        ["a%20b.txt", "%61%20b.txt"],
    ] {
        let mut files = objects(TWO_DOCUMENTS);
        files[0].name = pair[0].to_owned();
        files[1].name = pair[1].to_owned();
        assert_eq!(
            plan(
                Format::AsicEXades,
                files,
                &parameters,
                &SignatureMetadata::default()
            )
            .err(),
            Some(DocumentError::UnusableObjectName),
            "colliding pair {pair:?} must be refused before signing"
        );
    }
}

#[test]
fn harmless_dots_inside_a_path_component_are_allowed() {
    let cert_der = certificate_der();
    let certificate = crate::test_support::parse_certificate_for_test(&cert_der);
    let parameters = signer(&certificate);
    let mut files = objects(1);
    files[0].name = "a..b.pdf".to_owned();
    assert!(
        plan(
            Format::AsicECades,
            files,
            &parameters,
            &SignatureMetadata::default()
        )
        .is_ok()
    );
}

/// The card returns ECDSA as a raw coordinate pair. CMS needs DER,
/// so the CMS formats must convert and the XML one must not.
#[test]
fn ecdsa_is_re_encoded_only_where_cms_needs_it() {
    let cert_der = certificate_der();
    let certificate = crate::test_support::parse_certificate_for_test(&cert_der);
    let mut parameters = signer(&certificate);
    parameters.signature_algorithm = SignatureAlgorithm::EcdsaSha384;
    parameters.digest_algorithm = DigestAlgorithm::Sha384;

    // 96 octets: P-384's pair.
    let raw = [P384_FILLER_BYTE; P384_RAW_SIG_LEN];
    let cms = plan(
        Format::CadesDetached,
        objects(1),
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plan")
    .finish(&parameters, &raw, &[], &ValidationMaterial::default())
    .expect("finish");
    // The DER form is longer than the raw pair -- two INTEGER
    // headers -- so the raw bytes cannot have been passed through.
    assert!(
        cms.windows(raw.len()).all(|window| window != raw),
        "the raw pair must not appear verbatim in the CMS"
    );

    // An odd length is not a coordinate pair.
    assert_eq!(
        plan(
            Format::CadesDetached,
            objects(1),
            &parameters,
            &SignatureMetadata::default()
        )
        .expect("plan")
        .finish(
            &parameters,
            &[ODD_ECDSA_SIG_BYTE; ODD_ECDSA_SIG_LEN],
            &[],
            &ValidationMaterial::default()
        )
        .err(),
        Some(DocumentError::MalformedEcdsaSignature {
            length: ODD_ECDSA_SIG_LEN
        })
    );
}
