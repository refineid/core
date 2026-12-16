// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::validation::ValidationMaterial;
/// The `ats-hash-index-v3` lists the signature timestamps in the
/// DER order `unsignedAttrs` holds them, so the archive input does
/// not depend on the order the authorities answered in.
#[test]
fn the_hash_index_follows_the_der_order_of_the_timestamps() {
    let certificate = crate::test_support::parse_certificate_for_test(fixture_certificate());
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: None,
    };
    let attributes = signed_attributes(&parameters, &[0x11; 32]);
    let material = ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: Vec::new(),
        crls: Vec::new(),
    };
    let first = vec![0x30, 0x01, 0x01];
    let second = vec![0x30, 0x01, 0x02];
    let input = |timestamps: &[Vec<u8>]| {
        archive_input_v3(
            &parameters,
            &attributes,
            &[0xAA_u8; 384],
            b"document",
            &material,
            timestamps,
            DigestAlgorithm::Sha256,
        )
    };
    let in_order = input(&[first.clone(), second.clone()]);
    let reversed = input(&[second.clone(), first.clone()]);
    assert_eq!(in_order, reversed);

    let attribute_hash = |token: &[u8]| {
        let mut value = tlv(TAG_OID, crate::oids::SIGNATURE_TIME_STAMP_TOKEN.as_bytes());
        value.extend_from_slice(token);
        tlv(TAG_OCTET_STRING, &DigestAlgorithm::Sha256.digest(&value))
    };
    let (first_hash, second_hash) = (attribute_hash(&first), attribute_hash(&second));
    let index = &in_order.index;
    let at = |hash: &[u8]| {
        index
            .windows(hash.len())
            .position(|window| window == hash)
            .expect("every timestamp is in the index")
    };
    assert!(at(&first_hash) < at(&second_hash));
}

/// `other [1] IMPLICIT OtherRevocationInfoFormat` replaces the
/// SEQUENCE tag rather than wrapping it. The wrapped form is
/// well-formed DER that parses as far as the `[1]`, then hands a
/// SEQUENCE tag to something expecting an OID -- so a validator
/// throws rather than reporting an invalid signature. Two of them
/// answered HTTP 500 before this was right.
#[test]
fn an_ocsp_response_is_tagged_implicitly_not_wrapped() {
    let certificate = crate::test_support::parse_certificate_for_test(fixture_certificate());
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: None,
    };
    let attributes = signed_attributes(&parameters, &[0x11; 32]);
    // A stand-in response: a SEQUENCE the encoder must not add a
    // second SEQUENCE in front of.
    let response = vec![0x30, 0x03, 0x02, 0x01, 0x07];
    let material = ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: vec![response],
        crls: Vec::new(),
    };
    let cms = signed_data(
        &parameters,
        &attributes,
        &[0xAA_u8; 384],
        Encapsulation::Detached,
        &[],
        &material,
        &[],
    );

    // `A1` then the OID, with no `30` in between.
    let oid = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02];
    let at = cms
        .windows(oid.len())
        .position(|window| window == oid)
        .expect("the RFC 5940 OID must be present");
    assert_eq!(
        cms[at - 2],
        0xA1,
        "the OID must sit directly inside the [1] tag, not behind a SEQUENCE"
    );

    // And the version rises to 5, as RFC 5652 sec.5.1 requires once
    // anything of the `other` choice is present.
    assert!(
        cms.windows(3).any(|w| w == [0x02, 0x01, 0x05]),
        "CMS version must be 5 when crls carries an OCSP response"
    );
}

/// The two encodings of one ECDSA signature, and the round trip
/// between them. A card hands out the raw pair; CMS wants DER; XML
/// wants the raw pair back. Getting either direction wrong produces
/// a document that is well-formed and unverifiable.
#[test]
fn raw_ecdsa_becomes_der_and_back() {
    use crate::xades::ecdsa_signature_to_xml;

    // r has its top bit set, so DER must prepend a zero octet; s
    // has leading zeros, which DER must strip.
    let raw = [0xFF, 0x01, 0x02, 0x03, 0x00, 0x00, 0x0A, 0x0B];
    let der = super::ecdsa_signature_to_cms(&raw).expect("der");
    assert_eq!(
        der,
        vec![
            0x30, 0x0B, // SEQUENCE, 11 bytes: a 7-byte r and a 4-byte s
            0x02, 0x05, 0x00, 0xFF, 0x01, 0x02, 0x03, // r, sign byte added
            0x02, 0x02, 0x0A, 0x0B, // s, leading zeros stripped
        ]
    );
    // Back to the fixed-width form the card produced.
    assert_eq!(
        ecdsa_signature_to_xml(&der, raw.len() / 2).expect("raw"),
        raw.to_vec()
    );

    // A zero coordinate still needs one content octet.
    let zero = super::ecdsa_signature_to_cms(&[0x00, 0x00]).expect("der");
    assert_eq!(zero, vec![0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00]);

    // An odd length cannot be split into two coordinates.
    assert_eq!(super::ecdsa_signature_to_cms(&[0x01, 0x02, 0x03]), None);
    assert_eq!(super::ecdsa_signature_to_cms(&[]), None);
}

/// The card returns only the raw pair (FINEID S1 v4.2 sec.3.8.3), so
/// a pair whose leading bytes spell a SEQUENCE header is split like
/// any other instead of being passed through as DER.
#[test]
fn a_raw_pair_that_starts_like_a_der_sequence_is_still_split() {
    use crate::xades::ecdsa_signature_to_xml;

    /// A P-384 `r || s` pair (FINEID S1 v4.2 sec.3.8.3).
    const P384_RAW_SIGNATURE_LEN: usize = 96;
    /// Long-form length with one following octet (X.690 sec.8.1.3.5).
    const DER_LONG_FORM_ONE_BYTE: u8 = 0x81;
    /// Long-form length with two following octets (X.690 sec.8.1.3.5).
    const DER_LONG_FORM_TWO_BYTES: u8 = 0x82;
    /// Short-form length (X.690 sec.8.1.3.4) equal to the bytes after
    /// a tag and one length octet.
    const DER_SHORT_LENGTH_OF_REMAINDER: u8 = (P384_RAW_SIGNATURE_LEN - 2) as u8;
    /// Bytes after a tag, a long-form marker and one length octet.
    const DER_ONE_BYTE_LENGTH_OF_REMAINDER: u8 = (P384_RAW_SIGNATURE_LEN - 3) as u8;
    /// Bytes after a tag, a long-form marker and two length octets,
    /// as the high and low octet of a two-octet length.
    const DER_TWO_BYTE_LENGTH_OF_REMAINDER: [u8; 2] = [0, (P384_RAW_SIGNATURE_LEN - 4) as u8];

    let short_form = [super::TAG_SEQUENCE, DER_SHORT_LENGTH_OF_REMAINDER];
    let one_byte_form = [
        super::TAG_SEQUENCE,
        DER_LONG_FORM_ONE_BYTE,
        DER_ONE_BYTE_LENGTH_OF_REMAINDER,
    ];
    let two_byte_form = [
        super::TAG_SEQUENCE,
        DER_LONG_FORM_TWO_BYTES,
        DER_TWO_BYTE_LENGTH_OF_REMAINDER[0],
        DER_TWO_BYTE_LENGTH_OF_REMAINDER[1],
    ];

    for header in [&short_form[..], &one_byte_form[..], &two_byte_form[..]] {
        let mut raw = vec![0_u8; P384_RAW_SIGNATURE_LEN];
        raw[..header.len()].copy_from_slice(header);
        raw[P384_RAW_SIGNATURE_LEN - 1] = 1;

        let der = super::ecdsa_signature_to_cms(&raw).expect("der");
        assert_ne!(der, raw, "header {header:?} was passed through as DER");
        assert_eq!(der.first(), Some(&super::TAG_SEQUENCE));
        assert_eq!(
            ecdsa_signature_to_xml(&der, P384_RAW_SIGNATURE_LEN / 2).expect("raw"),
            raw,
            "header {header:?} did not survive the round trip"
        );
    }
}

use super::{
    DigestAlgorithm, Encapsulation, SignatureAlgorithm, SignerParameters, SigningTime,
    TAG_OCTET_STRING, TAG_OID, archive_input_v3, signed_attributes, signed_data, tlv,
};

/// Universal SET, the tag the attributes are signed under.
const TAG_SET: u8 = 0x31;

/// Implicit `[0]`, the tag they wear inside `SignerInfo`.
const TAG_CONTEXT_0: u8 = 0xA0;

/// A fixed signing time, so the attribute bytes are deterministic
/// and a fixture signature stays valid.
const FIXED_TIME: SigningTime = SigningTime {
    year: 2026,
    month: 8,
    day: 3,
    hour: 12,
    minute: 0,
    second: 0,
};

/// A committed FINEID intermediate, used only as a well-formed
/// certificate to encode issuer/serial and hash. Nothing here
/// verifies against its key.
fn fixture_certificate() -> &'static [u8] {
    include_bytes!("../../test-vectors/fineid-intermediate-01-citizen-g4e.der")
}

/// Walk consecutive TLVs, returning each element's whole encoding.
fn elements(mut body: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let (header, length) = length_at(body);
        let total = header + length;
        out.push(&body[..total]);
        body = &body[total..];
    }
    out
}

/// Header size and value length of the TLV at the front of `der`.
fn length_at(der: &[u8]) -> (usize, usize) {
    /// Long-form marker bit.
    const LONG_FORM: u8 = 0x80;
    /// Mask for the count of length octets in the long form.
    const COUNT_MASK: u8 = 0x7F;
    let first = der[1];
    if first & LONG_FORM == 0 {
        return (2, usize::from(first));
    }
    let count = usize::from(first & COUNT_MASK);
    let mut length = 0_usize;
    for byte in &der[2..2 + count] {
        length = (length << 8) | usize::from(*byte);
    }
    (2 + count, length)
}

#[test]
fn signs_the_set_form_not_the_context_form() {
    let der = fixture_certificate();
    let certificate = crate::test_support::parse_certificate_for_test(der);
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: Some(FIXED_TIME),
    };
    let attributes = signed_attributes(&parameters, &[0x11_u8; 32]);

    // What the card signs must be the universal SET.
    assert_eq!(attributes.as_bytes()[0], TAG_SET);

    // What the structure carries must be the implicit [0], and
    // must be otherwise byte-identical: same length, same body.
    let assembled = signed_data(
        &parameters,
        &attributes,
        &[0xAA_u8; 384],
        Encapsulation::Detached,
        &[],
        &ValidationMaterial::default(),
        &[],
    );
    let signed_form = attributes.as_bytes();
    let mut carried_form = signed_form.to_vec();
    carried_form[0] = TAG_CONTEXT_0;
    assert!(
        assembled
            .windows(carried_form.len())
            .any(|window| window == carried_form.as_slice()),
        "SignerInfo must carry the [0] re-tagging of the signed SET"
    );
    assert!(
        !assembled
            .windows(signed_form.len())
            .any(|window| window == signed_form),
        "the universal SET form must not appear in the structure"
    );
}

#[test]
fn attributes_are_in_der_set_order() {
    let der = fixture_certificate();
    let certificate = crate::test_support::parse_certificate_for_test(der);
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: Some(FIXED_TIME),
    };
    let attributes = signed_attributes(&parameters, &[0x22_u8; 32]);

    let (header, _) = length_at(attributes.as_bytes());
    let members = elements(&attributes.as_bytes()[header..]);
    assert_eq!(members.len(), 4, "content-type, digest, time, cert-v2");

    // X.690 sec.11.6: a DER SET OF is sorted by encoded octets.
    let mut sorted = members.clone();
    sorted.sort_unstable();
    assert_eq!(members, sorted, "SET OF members must be in DER order");
}

#[test]
fn omitting_signing_time_drops_the_attribute() {
    let der = fixture_certificate();
    let certificate = crate::test_support::parse_certificate_for_test(der);
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: None,
    };
    let attributes = signed_attributes(&parameters, &[0x33_u8; 32]);
    let (header, _) = length_at(attributes.as_bytes());
    assert_eq!(elements(&attributes.as_bytes()[header..]).len(), 3);
}

#[test]
fn detached_omits_econtent_and_attached_carries_it() {
    let der = fixture_certificate();
    let certificate = crate::test_support::parse_certificate_for_test(der);
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: Some(FIXED_TIME),
    };
    let attributes = signed_attributes(&parameters, &[0x44_u8; 32]);
    let document = b"declaration of a means of cryptology";

    let detached = signed_data(
        &parameters,
        &attributes,
        &[0xBB_u8; 384],
        Encapsulation::Detached,
        document,
        &ValidationMaterial::default(),
        &[],
    );
    let attached = signed_data(
        &parameters,
        &attributes,
        &[0xBB_u8; 384],
        Encapsulation::Attached,
        document,
        &ValidationMaterial::default(),
        &[],
    );
    assert!(
        !detached
            .windows(document.len())
            .any(|window| window == document),
        "a detached signature must not carry the document"
    );
    assert!(
        attached
            .windows(document.len())
            .any(|window| window == document),
        "an attached signature must carry the document"
    );
}
