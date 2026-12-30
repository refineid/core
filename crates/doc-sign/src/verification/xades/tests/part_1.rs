// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AsicContainer, CANONICALIZATION_20, CANONICALIZATION_EXCLUSIVE,
    CANONICALIZATION_EXCLUSIVE_COMMENTS, Canonicalization, Comments, DIGEST_METHOD_SHA1,
    DataObject, FIRST_TOKEN, NAMESPACE_ASIC, NAMESPACE_DSIG, NAMESPACE_XADES, NAMESPACE_XADES_141,
    OwnedCert, SECOND_TOKEN, SIGNATURE_METHOD_RSA_SHA1, SignaturePlan, TRANSFORM_ENVELOPED,
    UNSIGNED_VALUE, ValidationMaterial, XadesReadError, XadesUnsupported, XadesVerdict,
    XmlDocument, XmlError, base64, certificate_der, container_archive, digest, document,
    document_with, element, exactly, judged, objects, read, redigest, respell, signature_plan,
    signatures, supported,
};

const TEST_YEAR: u16 = 2026;
const TEST_MONTH: u8 = 6;
const TEST_DAY: u8 = 15;
const TEST_NOON_HOUR: u8 = 12;

#[test]
fn an_xml_date_time_reads_as_utc() {
    /// Noon UTC.
    const UTC: &str = "2026-06-15T12:00:00Z";
    /// The same instant two hours east of UTC, with a fraction.
    const EAST: &str = "2026-06-15T14:00:00.250+02:00";
    /// The same instant three hours west of UTC.
    const WEST: &str = "2026-06-15T09:00:00-03:00";
    /// No time zone: no instant.
    const FLOATING: &str = "2026-06-15T12:00:00";
    let noon =
        refineid_cms::x509::DateTime::new(TEST_YEAR, TEST_MONTH, TEST_DAY, TEST_NOON_HOUR, 0, 0)
            .expect("noon");
    assert_eq!(super::super::xml_date_time(UTC), Some(noon));
    assert_eq!(super::super::xml_date_time(EAST), Some(noon));
    assert_eq!(super::super::xml_date_time(WEST), Some(noon));
    assert_eq!(super::super::xml_date_time(FLOATING), None);
}

#[test]
fn an_unrepresentable_or_malformed_xml_date_time_is_none() {
    /// A second before the epoch.
    const BEFORE_EPOCH: &str = "1969-12-31T23:59:59Z";
    /// Half an hour after the epoch, written an hour east of UTC:
    /// half an hour before the epoch.
    const EAST_OF_EPOCH: &str = "1970-01-01T00:30:00+01:00";
    /// An offset with sixty minutes.
    const SIXTY_MINUTES: &str = "2026-06-15T12:00:00+01:60";
    /// An offset beyond fourteen hours.
    const FIFTEEN_HOURS: &str = "2026-06-15T12:00:00+15:00";
    /// A month that does not fit its field.
    const WIDE_MONTH: &str = "2026-300-15T12:00:00Z";
    /// Fractions that are not one or more digits.
    const LETTER_FRACTION: &str = "2026-06-15T12:00:00.abcZ";
    const EMPTY_FRACTION: &str = "2026-06-15T12:00:00.Z";
    const TWO_FRACTIONS: &str = "2026-06-15T12:00:00.1.2Z";
    /// An offset hidden in the fraction ahead of a `Z`.
    const OFFSET_IN_FRACTION: &str = "2026-06-15T14:00:00.000+02:00Z";
    /// A signed field.
    const SIGNED_YEAR: &str = "+2026-06-15T12:00:00Z";
    for text in [
        BEFORE_EPOCH,
        EAST_OF_EPOCH,
        SIXTY_MINUTES,
        FIFTEEN_HOURS,
        WIDE_MONTH,
        LETTER_FRACTION,
        EMPTY_FRACTION,
        TWO_FRACTIONS,
        OFFSET_IN_FRACTION,
        SIGNED_YEAR,
    ] {
        assert_eq!(super::super::xml_date_time(text), None, "{text}");
    }
}

#[test]
fn more_than_one_signing_time_claims_none() {
    let properties = |times: &[&str]| {
        let inner: String = times
            .iter()
            .map(|time| format!("<x:SigningTime>{time}</x:SigningTime>"))
            .collect();
        format!(
            "<x:SignedSignatureProperties xmlns:x=\"{NAMESPACE_XADES}\">{inner}</x:SignedSignatureProperties>"
        )
    };
    let read = |times: &[&str]| {
        let document = XmlDocument::parse(properties(times).into_bytes()).expect("parses");
        super::super::single_signing_time(document.root())
    };
    /// Noon UTC, and an hour later.
    const NOON: &str = "2026-06-15T12:00:00Z";
    const ONE: &str = "2026-06-15T13:00:00Z";
    let noon =
        refineid_cms::x509::DateTime::new(TEST_YEAR, TEST_MONTH, TEST_DAY, TEST_NOON_HOUR, 0, 0)
            .expect("noon");
    assert_eq!(read(&[NOON]), Some(noon));
    assert_eq!(read(&[NOON, ONE]), None);
    assert_eq!(read(&[NOON, NOON]), None);
    assert_eq!(read(&[]), None);
}

#[test]
fn the_writers_signature_reads_and_its_references_resolve() {
    let cert_der = certificate_der();
    let archive = container_archive(&objects(), &document());
    let (container, signature) = read(&archive);
    assert_eq!(signature.unsupported(), None);
    assert_eq!(
        signature
            .signer_certificate()
            .map(OwnedCert::to_der)
            .as_deref(),
        Some(cert_der.as_slice())
    );
    assert_eq!(signature.embedded_certificates(), [cert_der.as_slice()]);
    assert!(signature.embedded_material().is_empty());
    assert!(signature.signature_timestamps().is_empty());
    let judgement = supported(signature.verify(&container));
    assert!(judgement.document_intact());
    assert!(
        !judgement.signature_valid(),
        "the placeholder value verifies under no key"
    );
    assert_eq!(judgement.signature_timestamps_present(), 0);
    assert!(
        signature
            .archive_timestamps(&mut container.replay())
            .expect("timestamp inputs")
            .is_empty()
    );
}

#[test]
fn a_modified_data_file_breaks_the_document() {
    let mut changed = objects();
    changed[0].content = b"a different declaration".to_vec();
    assert!(!judged(&changed, &document()).document_intact());
}

#[test]
fn an_unreferenced_data_file_breaks_the_document() {
    let mut extended = objects();
    extended.push(DataObject {
        name: "smuggled.txt".to_owned(),
        mime_type: "text/plain".to_owned(),
        content: b"not signed".to_vec(),
    });
    assert!(!judged(&extended, &document()).document_intact());
}

#[test]
fn removed_signed_properties_break_the_document() {
    let document = document();
    let properties = element(
        &document,
        "<xades:SignedProperties",
        "</xades:SignedProperties>",
    );
    let stripped = document.replace(properties, "");
    assert!(!judged(&objects(), &stripped).document_intact());
}

#[test]
fn a_signed_properties_reference_to_another_element_is_not_intact() {
    let document = document();
    let value = element(&document, "<ds:SignatureValue", "</ds:SignatureValue>");
    let canonical_value = XmlDocument::parse(value.as_bytes().to_vec())
        .expect("parses")
        .root()
        .canonicalize(&Canonicalization::exclusive(Comments::Omitted));
    let properties = element(
        &document,
        "<xades:SignedProperties",
        "</xades:SignedProperties>",
    );
    let pointed = document
        .replace("URI=\"#SIG-1-SIGNEDPROPS\"", "URI=\"#SIG-1-SIGVAL\"")
        .replace(&digest(properties.as_bytes()), &digest(&canonical_value));
    assert!(!judged(&objects(), &pointed).document_intact());
}

/// A bare-name reference drops comments before its transforms run
/// (XML Signature 1.1 sec.4.4.3.3), so a `WithComments` transform
/// over a `SignedProperties` holding a comment digests the
/// comment-free form, and the document is intact.
#[test]
fn a_with_comments_transform_on_a_bare_name_reference_digests_without_comments() {
    let open = "<xades:SignedSignatureProperties>";
    let with_comment = redigest(
        &document(),
        |properties| properties.replacen(open, &format!("{open}<!-- a note -->"), 1),
        |signed_info| {
            signed_info.replace(
                &format!("<ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\">"),
                &format!("<ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE_COMMENTS}\">"),
            )
        },
    );
    assert!(with_comment.contains("<!-- a note -->"));
    assert!(with_comment.contains(CANONICALIZATION_EXCLUSIVE_COMMENTS));

    // The comment would change the digest if it were kept.
    let parsed = XmlDocument::parse(with_comment.clone().into_bytes()).expect("parses");
    let properties = parsed
        .elements()
        .find(|element| element.is(NAMESPACE_XADES, "SignedProperties"))
        .expect("properties");
    assert!(
        properties.canonicalize(&Canonicalization::exclusive(Comments::Retained))
            != properties.canonicalize(&Canonicalization::exclusive(Comments::Omitted))
    );
    assert!(judged(&objects(), &with_comment).document_intact());
}

#[test]
fn a_transform_chain_the_reader_does_not_model_is_unsupported() {
    let transform = format!("<ds:Transform Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\">");
    let enveloped = document().replace(
        &transform,
        &format!("<ds:Transform Algorithm=\"{TRANSFORM_ENVELOPED}\">"),
    );
    let doubled = document().replace(
        &format!("{transform}</ds:Transform>"),
        &format!("{transform}</ds:Transform>{transform}</ds:Transform>"),
    );
    assert!(doubled != document());
    for chained in [enveloped, doubled] {
        let archive = container_archive(&objects(), &chained);
        let (container, signature) = read(&archive);
        assert_eq!(
            signature.verify(&container),
            XadesVerdict::Unsupported(XadesUnsupported::TransformChain)
        );
    }
}

#[test]
fn an_algorithm_the_reader_does_not_accept_is_unsupported() {
    let document = document();
    let signed_info = element(&document, "<ds:SignedInfo", "</ds:SignedInfo>");
    let sha1 = document.replacen(
        signed_info,
        &signed_info.replacen(crate::xades::DIGEST_METHOD_SHA256, DIGEST_METHOD_SHA1, 1),
        1,
    );
    let archive = container_archive(&objects(), &sha1);
    let (container, signature) = read(&archive);
    assert_eq!(
        signature.verify(&container),
        XadesVerdict::Unsupported(XadesUnsupported::DigestAlgorithm)
    );
    let rsa_sha1 = document.replacen(
        crate::xades::SIGNATURE_METHOD_RSA_SHA256,
        SIGNATURE_METHOD_RSA_SHA1,
        1,
    );
    assert!(rsa_sha1 != document);
    let archive = container_archive(&objects(), &rsa_sha1);
    let (container, signature) = read(&archive);
    assert_eq!(
        signature.verify(&container),
        XadesVerdict::Unsupported(XadesUnsupported::SignatureAlgorithm)
    );
}

/// The writer's `SignedInfo`, respelled as another producer might:
/// declarations on an ancestor, an unused declaration, attributes
/// reordered and single-quoted, self-closed elements, whitespace
/// inside tags. Canonicalisation lands on the writer's bytes, and
/// the references still resolve.
#[test]
fn a_respelled_signed_info_canonicalises_to_the_writers_bytes() {
    let plan = signature_plan();
    let canonical = core::str::from_utf8(plan.signed_info()).expect("utf-8");
    let respelled = respell(canonical);
    assert!(respelled.contains(" />"), "self-closed elements");
    assert!(
        respelled.contains("URI='dossier.pdf'"),
        "reordered attributes"
    );
    assert!(
        !respelled.contains("xmlns:ds"),
        "declaration moved to an ancestor"
    );
    let wrapper = format!(
        "<outer xmlns:ds=\"{NAMESPACE_DSIG}\" xmlns:unused=\"urn:unused\">{respelled}</outer>"
    );
    let document = XmlDocument::parse(wrapper.into_bytes()).expect("parses");
    let signed_info = document.root().children().next().expect("SignedInfo");
    assert_eq!(
        signed_info.canonicalize(&Canonicalization::exclusive(Comments::Omitted)),
        plan.signed_info()
    );

    let file = self::document().replace(canonical, &respelled);
    assert!(judged(&objects(), &file).document_intact());
}

/// Each `SignatureTimeStamp` token comes out with the canonical
/// `SignatureValue` it must imprint; one naming no canonicalisation
/// imprints it under Canonical XML 1.0; an `ArchiveTimeStamp` is
/// counted apart.
#[test]
fn signature_timestamps_are_collected_with_their_imprint_input() {
    let tokens = vec![FIRST_TOKEN.to_vec(), SECOND_TOKEN.to_vec()];
    let document = document_with(&tokens, &ValidationMaterial::default());
    let unnamed = format!(
        "<xades:SignatureTimeStamp><xades:EncapsulatedTimeStamp>{}\
         </xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>\n",
        base64::encode(b"unnamed canonicalisation")
    );
    let archive = format!(
        "<xades141:ArchiveTimeStamp xmlns:xades141=\"{NAMESPACE_XADES_141}\">\
         <ds:CanonicalizationMethod Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\"/>\
         <xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp>\
         </xades141:ArchiveTimeStamp>\n</xades:UnsignedSignatureProperties>",
        base64::encode(FIRST_TOKEN)
    );
    let extended = document.replace(
        "</xades:UnsignedSignatureProperties>",
        &format!("{unnamed}{archive}"),
    );

    let archive = container_archive(&objects(), &extended);
    let (container, signature) = read(&archive);
    let expected = SignaturePlan::signature_value_element(UNSIGNED_VALUE);
    let collected = signature.signature_timestamps();
    let [first, second, unnamed] = exactly(collected, "three signature timestamps");
    assert_eq!(first.token(), FIRST_TOKEN);
    assert_eq!(second.token(), SECOND_TOKEN);
    assert_eq!(first.imprint_input(), Some(expected.as_bytes()));
    assert_eq!(second.imprint_input(), Some(expected.as_bytes()));
    // No CanonicalizationMethod: Canonical XML 1.0, which renders
    // the namespaces in scope at the element.
    let inclusive = expected.replacen(
        "<ds:SignatureValue ",
        &format!("<ds:SignatureValue xmlns:asic=\"{NAMESPACE_ASIC}\" "),
        1,
    );
    assert_eq!(unnamed.imprint_input(), Some(inclusive.as_bytes()));
    let judgement = supported(signature.verify(&container));
    assert!(judgement.document_intact());
    assert_eq!(judgement.signature_timestamps_present(), collected.len());
    let [archive] = exactly(
        &signature
            .archive_timestamps(&mut container.replay())
            .expect("timestamp inputs"),
        "one archive timestamp",
    )
    .clone();
    assert_eq!(archive.token(), FIRST_TOKEN);
    assert!(matches!(
        archive.imprint_input(),
        super::super::ArchiveInput::Computed(_)
    ));
}

#[test]
fn validation_material_is_read_from_the_unsigned_properties() {
    let material = ValidationMaterial {
        certificates: vec![b"issuer certificate".to_vec()],
        ocsp_responses: vec![b"ocsp response".to_vec()],
        crls: vec![b"crl".to_vec()],
    };
    let archive = container_archive(&objects(), &document_with(&[], &material));
    let (_container, signature) = read(&archive);
    assert_eq!(signature.embedded_material(), &material);
    assert_eq!(
        signature.embedded_certificates(),
        [
            certificate_der().as_slice(),
            b"issuer certificate".as_slice()
        ]
    );
}

#[test]
fn another_signed_info_canonicalisation_is_unsupported() {
    let method = format!("<ds:CanonicalizationMethod Algorithm=\"{CANONICALIZATION_EXCLUSIVE}\">");
    let unknown = document().replacen(
        &method,
        &format!("<ds:CanonicalizationMethod Algorithm=\"{CANONICALIZATION_20}\">"),
        1,
    );
    let archive = container_archive(&objects(), &unknown);
    let (container, signature) = read(&archive);
    assert_eq!(
        signature.verify(&container),
        XadesVerdict::Unsupported(XadesUnsupported::SignedInfoCanonicalization)
    );

    let prefix_list = document().replacen(
        &format!("{method}</ds:CanonicalizationMethod>"),
        &format!(
            "{method}<ec:InclusiveNamespaces xmlns:ec=\"{CANONICALIZATION_EXCLUSIVE}\" \
             PrefixList=\"ds\"/></ds:CanonicalizationMethod>"
        ),
        1,
    );
    let archive = container_archive(&objects(), &prefix_list);
    let (container, signature) = read(&archive);
    assert!(
        matches!(signature.verify(&container), XadesVerdict::Judged(_)),
        "a prefix list is read and applied"
    );

    let other_child = document().replacen(
        &format!("{method}</ds:CanonicalizationMethod>"),
        &format!("{method}<other/></ds:CanonicalizationMethod>"),
        1,
    );
    let archive = container_archive(&objects(), &other_child);
    let (container, signature) = read(&archive);
    assert_eq!(
        signature.verify(&container),
        XadesVerdict::Unsupported(XadesUnsupported::SignedInfoCanonicalization)
    );
}

#[test]
fn a_file_without_a_signature_is_refused() {
    let archive_container = container_archive(&objects(), "<other/>");
    let container = AsicContainer::parse(
        crate::verification::asic::AsicSource::new(std::io::Cursor::new(
            archive_container.to_vec(),
        ))
        .expect("source"),
    )
    .expect("container reads");
    assert_eq!(
        signatures(&container).err(),
        Some(XadesReadError::NoSignature)
    );
}

#[test]
fn a_repeated_id_is_refused() {
    let repeated = document().replace("Id=\"SIG-1-REF-1\"", "Id=\"SIG-1-REF-0\"");
    let archive_container = container_archive(&objects(), &repeated);
    let container = AsicContainer::parse(
        crate::verification::asic::AsicSource::new(std::io::Cursor::new(
            archive_container.to_vec(),
        ))
        .expect("source"),
    )
    .expect("container reads");
    assert_eq!(
        signatures(&container).err(),
        Some(XadesReadError::Xml(XmlError::Malformed("duplicate Id")))
    );
}

#[test]
fn a_certificate_digest_of_the_wrong_length_is_malformed() {
    let document = document();
    let certificate_digest = digest(&certificate_der());
    let truncated = document.replace(&certificate_digest, &base64::encode(b"short"));
    assert!(truncated.as_str() != document);
    let archive_container = container_archive(&objects(), &truncated);
    let container = AsicContainer::parse(
        crate::verification::asic::AsicSource::new(std::io::Cursor::new(
            archive_container.to_vec(),
        ))
        .expect("source"),
    )
    .expect("container reads");
    let read = signatures(&container).expect("the file reads");
    let [only] = exactly(&read, "one signature");
    assert_eq!(
        only.as_ref().err(),
        Some(&XadesReadError::Malformed(
            "SigningCertificate without a readable CertDigest"
        ))
    );
}
