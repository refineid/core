// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// `XAdES` timestamps the canonicalised `ds:SignatureValue`
/// element rather than the signature octets, so the digest handed
/// to the TSA must be over the element -- angle brackets, namespace
/// declaration, `Id` and all.
#[test]
fn xades_timestamps_the_element_not_the_octets() {
    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
    let parameters = signer(&certificate);
    let document_plan = plan(
        Format::AsicEXades,
        objects(1),
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plan");
    let signature = [0x41; 96];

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
    assert_ne!(
        document_plan
            .timestamp_digest(&parameters, &signature, DigestAlgorithm::Sha256)
            .expect("digest"),
        DigestAlgorithm::Sha256.digest(&signature)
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
    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
    let parameters = signer(&certificate);
    for format in [Format::Cades, Format::CadesDetached, Format::Pades] {
        assert_eq!(
            plan(
                format,
                objects(2),
                &parameters,
                &SignatureMetadata::default()
            )
            .err(),
            Some(DocumentError::SingleFileOnly { format, offered: 2 }),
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
    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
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
        "bad\u{7f}.pdf",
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
}

#[test]
fn harmless_dots_inside_a_path_component_are_allowed() {
    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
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
    let certificate = crate::test_support::parse_certificate_for_test(CERTIFICATE_DER);
    let mut parameters = signer(&certificate);
    parameters.signature_algorithm = SignatureAlgorithm::EcdsaSha384;
    parameters.digest_algorithm = DigestAlgorithm::Sha384;

    // 96 octets: P-384's pair.
    let raw = [0x7F; 96];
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
            &[0x01; 95],
            &[],
            &ValidationMaterial::default()
        )
        .err(),
        Some(DocumentError::MalformedEcdsaSignature { length: 95 })
    );
}
