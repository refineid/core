// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::validation::ValidationMaterial;

use super::{
    DataObject, SignerParameters, ecdsa_signature_to_xml, escape_attribute, escape_text, plan,
    write_signed_properties,
};
use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};
use refineid_cms::x509::Certificate;

use std::sync::OnceLock;

/// A certificate to name as the signer. Its contents do not matter
/// to these tests -- only that its bytes are hashed into
/// `CertDigest` -- so a real one on hand serves.
const CERTIFICATE_DER_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test-vectors/fineid-intermediate-01-citizen-g4e.der"
);

fn certificate_der() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| std::fs::read(CERTIFICATE_DER_PATH).expect("read certificate fixture"))
}

const TEST_SIGNING_TIME: SigningTime = SigningTime {
    year: 2026,
    month: 8,
    day: 3,
    hour: 12,
    minute: 34,
    second: 56,
};

fn signer<'a>(certificate: &'a Certificate<'a>) -> SignerParameters<'a> {
    SignerParameters {
        certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: Some(TEST_SIGNING_TIME),
    }
}

fn sample() -> Vec<DataObject> {
    vec![DataObject {
        name: "dossier.pdf".to_owned(),
        mime_type: "application/pdf".to_owned(),
        content: b"a declaration of a means of cryptology".to_vec(),
    }]
}

#[test]
fn the_signed_info_is_already_in_canonical_form() {
    let certificate = crate::test_support::parse_certificate_for_test(certificate_der());
    let plan = plan(&sample(), &signer(&certificate)).expect("plan");
    let signed_info = core::str::from_utf8(plan.signed_info()).expect("utf-8");

    // The three ways generated XML usually fails to be canonical.
    assert!(!signed_info.contains("/>"), "no element may be self-closed");
    assert!(
        !signed_info.contains("<?xml"),
        "a canonicalised subset carries no declaration"
    );
    assert!(
        signed_info.starts_with("<ds:SignedInfo xmlns:ds="),
        "the subset root must declare the prefix it uses: {signed_info}"
    );
    assert!(
        signed_info.ends_with("</ds:SignedInfo>"),
        "the octets end at the element, with no trailing newline"
    );
}

#[test]
fn the_signed_properties_declare_both_prefixes_where_they_are_used() {
    let certificate = crate::test_support::parse_certificate_for_test(certificate_der());
    let parameters = signer(&certificate);
    let properties = write_signed_properties(
        &sample(),
        &parameters,
        parameters.signing_time.expect("time"),
    );

    assert!(properties.starts_with("<xades:SignedProperties xmlns:xades="));
    // `ds` is used only by the digest elements, so it is declared on
    // each of them and on no ancestor.
    assert!(properties.contains(r"<ds:DigestMethod xmlns:ds="));
    assert!(properties.contains(r"<ds:DigestValue xmlns:ds="));
    assert!(
        !properties.contains("<xades:CertDigest xmlns:ds="),
        "no ancestor visibly uses ds, so none may declare it"
    );
    assert!(properties.contains("<xades:SigningTime>2026-08-03T12:34:56Z</xades:SigningTime>"));
}

#[test]
fn every_data_object_gets_a_reference_and_a_format() {
    let certificate = crate::test_support::parse_certificate_for_test(certificate_der());
    let objects = vec![
        DataObject {
            name: "a.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            content: b"one".to_vec(),
        },
        DataObject {
            name: "b.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            content: b"two".to_vec(),
        },
    ];
    let parameters = signer(&certificate);
    let plan = plan(&objects, &parameters).expect("plan");
    let signed_info = core::str::from_utf8(plan.signed_info()).expect("utf-8");
    let document = plan.finish(b"signature", &[], &ValidationMaterial::default());
    let text = String::from_utf8(document).expect("utf-8");

    let expected_a = crate::base64::encode(&DigestAlgorithm::Sha256.digest(b"one"));
    assert!(signed_info.contains(r#"<ds:Reference Id="SIG-1-REF-0" URI="a.pdf">"#));
    assert!(signed_info.contains(&format!("<ds:DigestValue>{expected_a}</ds:DigestValue>")));
    assert!(signed_info.contains(r#"<ds:Reference Id="SIG-1-REF-1" URI="b.txt">"#));
    // Each format entry points back at its reference by Id.
    assert!(text.contains(r##"<xades:DataObjectFormat ObjectReference="#SIG-1-REF-0">"##));
    assert!(text.contains("<xades:MimeType>text/plain</xades:MimeType>"));
}

#[test]
fn the_document_embeds_the_signed_octets_unchanged() {
    let certificate = crate::test_support::parse_certificate_for_test(certificate_der());
    let plan = plan(&sample(), &signer(&certificate)).expect("plan");
    let signed_info = String::from_utf8(plan.signed_info().to_vec()).expect("utf-8");
    let text = String::from_utf8(plan.finish(b"signature", &[], &ValidationMaterial::default()))
        .expect("utf-8");
    assert!(
        text.contains(&signed_info),
        "what was signed must appear in the document byte for byte"
    );
}

#[test]
fn a_missing_signing_time_is_refused() {
    let certificate = crate::test_support::parse_certificate_for_test(certificate_der());
    let mut parameters = signer(&certificate);
    parameters.signing_time = None;
    assert_eq!(
        plan(&sample(), &parameters).err(),
        Some(super::XadesError::SigningTimeRequired)
    );
    parameters.signing_time = signer(&certificate).signing_time;
    assert_eq!(
        plan(&[], &parameters).err(),
        Some(super::XadesError::NoDataObjects)
    );
}

#[test]
fn escaping_follows_the_canonicalisation_rules_not_the_xml_ones() {
    // `>` and `'` stay raw in an attribute value; a canonicaliser
    // writes them raw, so escaping them would change the digest.
    assert_eq!(escape_attribute("a>b'c"), "a>b'c");
    assert_eq!(escape_attribute("a&b\"c<d"), "a&amp;b&quot;c&lt;d");
    assert_eq!(escape_attribute("a\nb"), "a&#xA;b");
    // `>` is escaped in text, where the rule is the other way round.
    assert_eq!(escape_text("a>b'c"), "a&gt;b'c");
    assert_eq!(escape_text("a&b<c"), "a&amp;b&lt;c");
}

#[test]
fn percent_encode_path_preserves_safe_paths_and_encodes_special_characters() {
    assert_eq!(super::percent_encode_path("dossier.pdf"), "dossier.pdf");
    assert_eq!(
        super::percent_encode_path("sub/dir/doc.pdf"),
        "sub/dir/doc.pdf"
    );
    assert_eq!(super::percent_encode_path("a file.pdf"), "a%20file.pdf");
    assert_eq!(super::percent_encode_path("100%.pdf"), "100%25.pdf");
    assert_eq!(super::percent_encode_path("a#b?c.pdf"), "a%23b%3Fc.pdf");
    assert_eq!(super::percent_encode_path("a&b<c.pdf"), "a%26b%3Cc.pdf");
    assert_eq!(
        super::percent_encode_path("asiakirja_§1.pdf"),
        "asiakirja_%C2%A71.pdf"
    );

    // Attribute escaping composition: percent-encoded output contains no '&', '<', '"',
    // so escape_attribute leaves the percent-encoded URI byte-identical.
    let encoded = super::percent_encode_path("a&b<c%20.pdf");
    assert_eq!(escape_attribute(&encoded), encoded);
}

#[test]
fn ecdsa_der_becomes_a_padded_coordinate_pair() {
    // SEQUENCE { INTEGER AABB with leading sign byte, INTEGER 1 } --
    // the first with a DER sign byte that is padding, not magnitude.
    const SAMPLE_DER: &[u8] = &[0x30, 0x08, 0x02, 0x03, 0x00, 0xAA, 0xBB, 0x02, 0x01, 0x01];
    const COORDINATE_LEN: usize = 4;
    const EXPECTED_PAIR: &[u8] = &[0x00, 0x00, 0xAA, 0xBB, 0x00, 0x00, 0x00, 0x01];
    const EMPTY_SEQUENCE: &[u8] = &[0x30, 0x00];

    let pair = ecdsa_signature_to_xml(SAMPLE_DER, COORDINATE_LEN).expect("converted");
    assert_eq!(pair, EXPECTED_PAIR);
    // A coordinate wider than the field is a curve mismatch.
    assert_eq!(ecdsa_signature_to_xml(SAMPLE_DER, 1), None);
    // Not a SEQUENCE of exactly two INTEGERs.
    assert_eq!(ecdsa_signature_to_xml(EMPTY_SEQUENCE, COORDINATE_LEN), None);

    // Trailing bytes after the SEQUENCE must be rejected.
    const TRAILING_BYTE_DER: &[u8] = &[
        0x30, 0x08, 0x02, 0x03, 0x00, 0xAA, 0xBB, 0x02, 0x01, 0x01, 0x00,
    ];
    assert_eq!(
        ecdsa_signature_to_xml(TRAILING_BYTE_DER, COORDINATE_LEN),
        None
    );
    // Overlong leading zero pad on INTEGER r must be rejected (X.690 sec.8.3.2).
    const OVERLONG_ZERO_DER: &[u8] = &[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01];
    assert_eq!(
        ecdsa_signature_to_xml(OVERLONG_ZERO_DER, COORDINATE_LEN),
        None
    );
    // Negative coordinate (high bit set without sign pad) must be rejected.
    const NEGATIVE_COORD_DER: &[u8] = &[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01];
    assert_eq!(
        ecdsa_signature_to_xml(NEGATIVE_COORD_DER, COORDINATE_LEN),
        None
    );
    // Zero coordinate (`r = 0`) must be rejected (FIPS 186-5).
    const ZERO_COORD_DER: &[u8] = &[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01];
    assert_eq!(ecdsa_signature_to_xml(ZERO_COORD_DER, COORDINATE_LEN), None);
}
