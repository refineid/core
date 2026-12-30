// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AsicContainer, CANONICALIZATION_EXCLUSIVE, CANONICALIZATION_EXCLUSIVE_COMMENTS,
    DigestAlgorithm, FIRST_TOKEN, KIT_FIRST_DAY, KIT_LAST_DAY, KIT_PSS_SALT, KIT_SIGNED_DAY,
    KIT_SIGNING_TIME, KIT_TSA_SERIAL, NAMESPACE_ASIC, NAMESPACE_DSIG, NAMESPACE_XADES_141,
    OwnedCert, SIGNATURE_METHOD_RSA_SHA256, SignaturePlan, SignerParameters, TestCurve, TestKey,
    UNSIGNED_VALUE, ValidationMaterial, WRAP_COLUMN, XadesReadError, base64, certificate_der,
    container_archive, digest, document, document_with, ecdsa_signer, element, exactly, flipped,
    judged, kit, kit_certificate, objects, plan, read, redigest, resign, respell, rsa_signer,
    signatures, signed_document, supported,
};

/// One malformed signature leaves the others in the same file
/// readable.
#[test]
fn a_malformed_signature_does_not_hide_its_neighbours() {
    let document = document();
    let signature = element(&document, "<ds:Signature", "</ds:Signature>");
    let neighbour = signature
        .replace("SIG-1", "SIG-2")
        .replace(&digest(&certificate_der()), &base64::encode(b"short"));
    let file = document.replacen(signature, &format!("{signature}{neighbour}"), 1);
    let archive_container = container_archive(&objects(), &file);
    let container = AsicContainer::parse(
        crate::verification::asic::AsicSource::new(std::io::Cursor::new(
            archive_container.to_vec(),
        ))
        .expect("source"),
    )
    .expect("container reads");
    let read = signatures(&container).expect("the file reads");
    let [first, second] = exactly(&read, "two signatures");
    assert!(first.is_ok());
    assert!(matches!(second, Err(XadesReadError::Malformed(_))));
}

#[test]
fn a_signature_value_wrapped_over_lines_decodes() {
    let encoded = base64::encode(UNSIGNED_VALUE);
    let (head, tail) = encoded.split_at(WRAP_COLUMN);
    let wrapped = document().replace(&encoded, &format!("{head}\n{tail}"));
    assert!(judged(&objects(), &wrapped).document_intact());
}

#[test]
fn our_rsa_signature_is_intact_and_valid() {
    let (key, certificate) = rsa_signer();
    let document = signed_document(&key, &certificate, |_value| Vec::new());
    let judgement = judged(&objects(), &document);
    assert!(judgement.document_intact());
    assert!(judgement.signature_valid());
}

#[test]
fn a_sha_512_reference_recomputes() {
    let (key, certificate) = ecdsa_signer();
    let owned = OwnedCert::from_der(&certificate).expect("kit certificate parses");
    let view = owned.view();
    let parameters = SignerParameters {
        certificate: &view,
        digest_algorithm: DigestAlgorithm::Sha512,
        signature_algorithm: crate::testkit::cades_algorithm(&key),
        signing_time: Some(KIT_SIGNING_TIME),
    };
    let plan = plan(&objects(), &parameters).expect("plan");
    let value = key.sign_raw(plan.signed_info());
    let document =
        String::from_utf8(plan.finish(&value, &[], &ValidationMaterial::default())).expect("utf-8");
    assert!(document.contains(super::super::DIGEST_METHOD_SHA512));
    let judgement = judged(&objects(), &document);
    assert!(judgement.document_intact());
    assert!(judgement.signature_valid());

    let mut changed = objects();
    changed[0].content = b"a different declaration".to_vec();
    assert!(!judged(&changed, &document).document_intact());
}

#[test]
fn our_ecdsa_signature_is_intact_and_valid() {
    let (key, certificate) = ecdsa_signer();
    let document = signed_document(&key, &certificate, |_value| Vec::new());
    let archive = container_archive(&objects(), &document);
    let (container, signature) = read(&archive);
    assert_eq!(
        signature
            .signer_certificate()
            .map(OwnedCert::to_der)
            .as_deref(),
        Some(certificate.as_slice())
    );
    let judgement = supported(signature.verify(&container));
    assert!(judgement.document_intact());
    assert!(judgement.signature_valid());
}

#[test]
fn a_third_party_rsa_pss_signature_verifies() {
    let (key, certificate) = rsa_signer();
    let document = signed_document(&key, &certificate, |_value| Vec::new());
    let pss = document.replacen(
        SIGNATURE_METHOD_RSA_SHA256,
        super::super::SIGNATURE_METHOD_RSA_PSS_SHA256,
        1,
    );
    let pss = resign(&pss, |signed_info| {
        key.sign_pss_sha256(signed_info, KIT_PSS_SALT)
            .expect("an RSA key signs PSS")
    });
    let judgement = judged(&objects(), &pss);
    assert!(judgement.document_intact());
    assert!(judgement.signature_valid());

    // A PKCS#1 value under the PSS identifier does not verify.
    let mislabelled = document.replacen(
        SIGNATURE_METHOD_RSA_SHA256,
        super::super::SIGNATURE_METHOD_RSA_PSS_SHA256,
        1,
    );
    let mislabelled = resign(&mislabelled, |signed_info| key.sign(signed_info));
    assert!(!judged(&objects(), &mislabelled).signature_valid());
}

#[test]
fn a_flipped_signature_byte_is_not_valid() {
    let (key, certificate) = ecdsa_signer();
    let document = signed_document(&key, &certificate, |_value| Vec::new());
    let judgement = judged(&objects(), &flipped(&document));
    assert!(judgement.document_intact());
    assert!(!judgement.signature_valid());
}

#[test]
fn a_binding_naming_another_certificate_is_not_valid() {
    let (key, certificate) = ecdsa_signer();
    let other = kit_certificate(&key, "Another Holder", Vec::new());
    let document = signed_document(&key, &certificate, |_value| Vec::new());
    let rebound = redigest(
        &document,
        |properties| properties.replace(&digest(&certificate), &digest(&other)),
        |signed_info| signed_info.to_owned(),
    );
    let rebound = resign(&rebound, |signed_info| key.sign_raw(signed_info));
    let archive = container_archive(&objects(), &rebound);
    let (container, signature) = read(&archive);
    assert_eq!(
        signature.signer_certificate(),
        None,
        "a binding naming no carried certificate selects no signer"
    );
    let judgement = supported(signature.verify(&container));
    assert!(judgement.document_intact());
    assert!(!judgement.signature_valid());
}

#[test]
fn a_missing_signing_certificate_is_not_valid() {
    let (key, certificate) = ecdsa_signer();
    let document = signed_document(&key, &certificate, |_value| Vec::new());
    let unbound = redigest(
        &document,
        |properties| {
            let binding = element(
                properties,
                "<xades:SigningCertificateV2>",
                "</xades:SigningCertificateV2>",
            );
            properties.replace(binding, "")
        },
        |signed_info| signed_info.to_owned(),
    );
    assert!(!unbound.contains("SigningCertificate"));
    let unbound = resign(&unbound, |signed_info| key.sign_raw(signed_info));
    let judgement = judged(&objects(), &unbound);
    assert!(judgement.document_intact());
    assert!(!judgement.signature_valid());
}

#[test]
fn signature_timestamps_verify_and_archive_timestamps_are_counted() {
    let (key, certificate) = ecdsa_signer();
    let tsa_key = TestKey::derive(TestCurve::P256, b"xades tsa");
    let tsa = kit::certificate(
        &kit::CertificateSpec {
            serial: KIT_TSA_SERIAL,
            subject: "XAdES Time Stamping Unit",
            issuer: "XAdES Time Stamping Unit",
            not_before: kit::day(KIT_FIRST_DAY),
            not_after: kit::day(KIT_LAST_DAY),
            extensions: kit::timestamping_extensions(),
        },
        &tsa_key,
        &tsa_key,
    );
    let document = signed_document(&key, &certificate, |value| {
        vec![crate::testkit::timestamp_token(
            &tsa,
            &tsa_key,
            DigestAlgorithm::Sha256,
            &SignaturePlan::timestamp_digest(value, DigestAlgorithm::Sha256),
            kit::day(KIT_SIGNED_DAY),
        )]
    });
    let archive = format!(
        "<xades141:ArchiveTimeStamp xmlns:xades141=\"{NAMESPACE_XADES_141}\">\
         <ds:CanonicalizationMethod Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"/>\
         <xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp>\
         </xades141:ArchiveTimeStamp>\n</xades:UnsignedSignatureProperties>",
        base64::encode(FIRST_TOKEN)
    );
    let archived = document.replace("</xades:UnsignedSignatureProperties>", &archive);
    let archive = container_archive(&objects(), &archived);
    let (container, signature) = read(&archive);
    let [timestamp] = exactly(signature.signature_timestamps(), "one signature timestamp");
    let input = timestamp
        .imprint_input()
        .expect("exclusive canonicalisation");
    let verified =
        crate::timestamp::verify_token(timestamp.token(), |algorithm| algorithm.digest(input))
            .expect("the signature timestamp verifies");
    assert_eq!(verified.generated_at(), kit::day(KIT_SIGNED_DAY));
    let judgement = supported(signature.verify(&container));
    assert!(judgement.signature_valid());
    assert_eq!(judgement.signature_timestamps_present(), 1);
    assert_eq!(
        signature
            .archive_timestamps(&mut container.replay())
            .expect("timestamp inputs")
            .len(),
        1
    );
}

#[test]
fn a_modified_data_file_leaves_the_signature_valid() {
    let (key, certificate) = ecdsa_signer();
    let document = signed_document(&key, &certificate, |_value| Vec::new());
    let mut changed = objects();
    changed[0].content = b"a different declaration".to_vec();
    let judgement = judged(&changed, &document);
    assert!(!judgement.document_intact());
    assert!(judgement.signature_valid());
}

#[test]
fn a_respelled_signed_info_still_verifies() {
    let (key, certificate) = ecdsa_signer();
    let document = signed_document(&key, &certificate, |_value| Vec::new());
    let canonical = element(&document, "<ds:SignedInfo", "</ds:SignedInfo>").to_owned();
    let respelled = document.replace(&canonical, &respell(&canonical));
    assert!(respelled != document);
    let judgement = judged(&objects(), &respelled);
    assert!(judgement.document_intact());
    assert!(judgement.signature_valid());
}

#[test]
fn a_with_comments_reference_resigned_verifies() {
    let (key, certificate) = ecdsa_signer();
    let document = signed_document(&key, &certificate, |_value| Vec::new());
    let open = "<xades:SignedSignatureProperties>";
    let with_comment = redigest(
        &document,
        |properties| properties.replacen(open, &format!("{open}<!-- a note -->"), 1),
        |signed_info| {
            signed_info.replace(
                &format!("<ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\">"),
                &format!("<ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE_COMMENTS}\">"),
            )
        },
    );
    assert!(!judged(&objects(), &with_comment).signature_valid());
    let resigned = resign(&with_comment, |signed_info| key.sign_raw(signed_info));
    let judgement = judged(&objects(), &resigned);
    assert!(judgement.document_intact());
    assert!(judgement.signature_valid());
}

/// A `SignatureTimeStamp` naming inclusive Canonical XML 1.0 or 1.1,
/// with or without comments, imprints the `ds:SignatureValue` with
/// every namespace in scope rendered, and its comments only when
/// the method keeps them.
#[test]
fn signature_timestamps_under_inclusive_canonicalisation_imprint_their_form() {
    let tokens = vec![FIRST_TOKEN.to_vec()];
    let base = document_with(&tokens, &ValidationMaterial::default());
    let element = SignaturePlan::signature_value_element(UNSIGNED_VALUE);
    let commented = element.replacen("</ds:SignatureValue>", "<!--note--></ds:SignatureValue>", 1);
    let with_comment = base.replacen(&element, &commented, 1);
    assert!(with_comment != base);
    let in_scope = format!("<ds:SignatureValue xmlns:asic=\"{NAMESPACE_ASIC}\" ");
    let omitted = element.replacen("<ds:SignatureValue ", &in_scope, 1);
    let retained = commented.replacen("<ds:SignatureValue ", &in_scope, 1);
    for (uri, expected) in [
        (super::super::CANONICALIZATION_INCLUSIVE_10, &omitted),
        (
            super::super::CANONICALIZATION_INCLUSIVE_10_COMMENTS,
            &retained,
        ),
        (super::super::CANONICALIZATION_INCLUSIVE_11, &omitted),
        (
            super::super::CANONICALIZATION_INCLUSIVE_11_COMMENTS,
            &retained,
        ),
    ] {
        let renamed = with_comment.replacen(
            &format!(
                "<ds:CanonicalizationMethod xmlns:ds=\"{NAMESPACE_DSIG}\" Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"></ds:CanonicalizationMethod>\n<xades:EncapsulatedTimeStamp>"
            ),
            &format!(
                "<ds:CanonicalizationMethod xmlns:ds=\"{NAMESPACE_DSIG}\" Algorithm=\"{uri}\"></ds:CanonicalizationMethod>\n<xades:EncapsulatedTimeStamp>"
            ),
            1,
        );
        assert!(renamed != with_comment, "{uri}");
        let archive = container_archive(&objects(), &renamed);
        let (_container, signature) = read(&archive);
        let [timestamp] = exactly(signature.signature_timestamps(), "one timestamp");
        assert_eq!(
            timestamp.imprint_input(),
            Some(expected.as_bytes()),
            "{uri}"
        );
    }
}

#[test]
fn duplicate_singleton_dsig_and_xades_elements_are_refused() {
    let (key, certificate) = ecdsa_signer();
    let document = signed_document(&key, &certificate, |_value| Vec::new());

    // Duplicate <ds:SignedInfo> (with distinct Reference Ids so XML Id
    // uniqueness passes) is rejected instead of taking first-wins.
    let signed_info = element(&document, "<ds:SignedInfo", "</ds:SignedInfo>").to_owned();
    let second_signed_info = signed_info.replace("Id=\"", "Id=\"dup-");
    let dup_signed_info = document.replacen(
        &signed_info,
        &format!("{signed_info}{second_signed_info}"),
        1,
    );
    assert!(dup_signed_info != document);
    let archive_container_si = container_archive(&objects(), &dup_signed_info);
    let container_si = AsicContainer::parse(
        crate::verification::asic::AsicSource::new(std::io::Cursor::new(
            archive_container_si.to_vec(),
        ))
        .expect("source"),
    )
    .expect("container reads");
    let sigs_si = signatures(&container_si).expect("XML container parses");
    let [sig_si] = exactly(&sigs_si, "one signature");
    assert_eq!(
        sig_si.as_ref().map(|_sig| ()),
        Err(&XadesReadError::Malformed("duplicate SignedInfo"))
    );

    // Duplicate <ds:DigestValue> inside a <ds:Reference> is rejected.
    let digest_value = element(&document, "<ds:DigestValue", "</ds:DigestValue>").to_owned();
    let dup_digest = document.replacen(&digest_value, &format!("{digest_value}{digest_value}"), 1);
    assert!(dup_digest != document);
    let archive_container_dv = container_archive(&objects(), &dup_digest);
    let container_dv = AsicContainer::parse(
        crate::verification::asic::AsicSource::new(std::io::Cursor::new(
            archive_container_dv.to_vec(),
        ))
        .expect("source"),
    )
    .expect("container reads");
    let sigs_dv = signatures(&container_dv).expect("XML container parses");
    let [sig_dv] = exactly(&sigs_dv, "one signature");
    assert_eq!(
        sig_dv.as_ref().map(|_sig| ()),
        Err(&XadesReadError::Malformed(
            "Reference without a readable DigestValue"
        ))
    );
}
