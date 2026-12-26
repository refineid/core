// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    BerOid, Certificate, CmsError, CmsHelpers, ContentInfoFixture, EC_CMS_HEX, EC_SPKI_HEX,
    FIXTURE_ECONTENT_TYPE, HashAlgorithm, Integer, NOT_AN_OID, NOT_CMS_DER, OctetString,
    OwnedSignedData, RSA_CMS_HEX, RSA_CMS_NOATTR_HEX, RSA_SPKI_HEX, SHA256_LEN, SHA384_LEN,
    SHA512_LEN, SIGNED_DATA_VERSION_V3, Sequence, Set, SignatureScheme, SignedData,
    SignerIdentifier, TWO_SIGNER_INFOS, WRONG_EC_SPKI_HEX, WRONG_RSA_SPKI_HEX, attribute,
    inner_signed_data_seq, known, minimal_signed_data, tag_byte, tlv, typed_spki, unhex,
};

// ----- HashAlgorithm dispatch -----

#[test]
fn hash_algorithm_from_oid_maps_sha2_only() {
    assert_eq!(
        HashAlgorithm::from_oid(known::SHA256),
        Some(HashAlgorithm::Sha256)
    );
    assert_eq!(
        HashAlgorithm::from_oid(known::SHA384),
        Some(HashAlgorithm::Sha384)
    );
    assert_eq!(
        HashAlgorithm::from_oid(known::SHA512),
        Some(HashAlgorithm::Sha512)
    );
    // A valid OID that is not one of the three SHA-2 variants.
    assert_eq!(HashAlgorithm::from_oid(known::RSA_ENCRYPTION), None);
    let other_oid = crate::oid::Oid::new(NOT_AN_OID).expect("valid OID encoding");
    assert_eq!(HashAlgorithm::from_oid(other_oid), None);
    // Empty slice is rejected at the Oid constructor boundary.
    assert!(crate::oid::Oid::new(b"").is_err());
}

#[test]
fn hash_algorithm_digest_known_answers() {
    // NIST FIPS 180-4 known-answer vectors for the input "abc".
    assert_eq!(
        HashAlgorithm::Sha256.digest(b"abc"),
        unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        HashAlgorithm::Sha384.digest(b"abc"),
        unhex(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        )
    );
    assert_eq!(
        HashAlgorithm::Sha512.digest(b"abc"),
        unhex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
    // Output widths.
    assert_eq!(HashAlgorithm::Sha256.digest(b"").len(), SHA256_LEN);
    assert_eq!(HashAlgorithm::Sha384.digest(b"").len(), SHA384_LEN);
    assert_eq!(HashAlgorithm::Sha512.digest(b"").len(), SHA512_LEN);
}

#[test]
fn hash_algorithm_label() {
    assert_eq!(HashAlgorithm::Sha256.label(), "SHA-256");
    assert_eq!(HashAlgorithm::Sha384.label(), "SHA-384");
    assert_eq!(HashAlgorithm::Sha512.label(), "SHA-512");
}

// ----- parse_signed_data: wrappers -----

#[test]
fn parses_contentinfo_wrapped_rsa() {
    let der = unhex(RSA_CMS_HEX);
    let sd = SignedData::parse(&der).expect("parse RSA CMS");
    assert_eq!(sd.econtent_type_oid, FIXTURE_ECONTENT_TYPE);
    // eContent is the embedded LDSSecurityObject SEQUENCE.
    let econtent = sd.econtent_der.expect("eContent is attached");
    assert_eq!(econtent.first(), Some(&tag_byte::<Sequence>()));
    // Exactly the signer certificate was embedded.
    assert_eq!(sd.certificates_der.len(), 1);
    let cert = sd.certificates_der.first().expect("one cert");
    assert_eq!(cert.first(), Some(&tag_byte::<Sequence>()));
    // signedAttrs present: both algorithm OIDs and the
    // messageDigest commitment decoded. OpenSSL emits the bare
    // rsaEncryption OID as the SignerInfo signatureAlgorithm
    // (RFC 5754); the digest comes from digestAlgorithm.
    assert_eq!(sd.signer.digest_algorithm, HashAlgorithm::Sha256);
    assert_eq!(sd.signer.signature_scheme, SignatureScheme::RsaPkcs1);
    assert!(sd.signer.signed_attributes_der().is_some());
    // messageDigest attr == SHA-256(eContent).
    let md = sd.signer.message_digest().expect("messageDigest present");
    assert_eq!(md, HashAlgorithm::Sha256.digest(econtent).as_slice());
}

#[test]
fn both_wrappings_decode_to_same_signeddata() {
    let content_info = unhex(RSA_CMS_HEX);
    let bare = inner_signed_data_seq(ContentInfoFixture { der: &content_info });

    let from_ci = SignedData::parse(&content_info).expect("ContentInfo");
    let from_bare = SignedData::parse(&bare).expect("bare SignedData");

    assert_eq!(from_bare.econtent_der, from_ci.econtent_der);
    assert_eq!(from_bare.signer.signature, from_ci.signer.signature);
    assert_eq!(
        from_bare.signer.message_digest(),
        from_ci.signer.message_digest()
    );
    assert_eq!(
        from_bare.econtent_type_oid.as_bytes(),
        from_ci.econtent_type_oid.as_bytes()
    );
}

// ----- parse_signed_data: structural rejection -----

#[test]
fn rejects_empty_input() {
    assert!(matches!(
        SignedData::parse(b""),
        Err(CmsError::UnexpectedStructure("empty input"))
    ));
}

#[test]
fn rejects_unknown_wrapper_tag() {
    // A leading INTEGER tag is not a SEQUENCE.
    let input = tlv(tag_byte::<Integer>(), &[0_u8]);
    assert!(matches!(
        SignedData::parse(&input),
        Err(CmsError::UnexpectedStructure("unknown wrapper tag"))
    ));
}

#[test]
fn rejects_bytes_after_complete_cms_value() {
    let mut der = unhex(RSA_CMS_HEX);
    der.push(0);
    assert!(matches!(
        SignedData::parse(&der),
        Err(CmsError::UnexpectedStructure(
            "trailing bytes after CMS value"
        ))
    ));
}

#[test]
fn requires_exactly_one_signer_info() {
    SignedData::parse(&minimal_signed_data(1)).expect("one signer is accepted");
    assert!(matches!(
        SignedData::parse(&minimal_signed_data(0)),
        Err(CmsError::UnexpectedStructure("signerInfos is empty"))
    ));
    assert!(matches!(
        SignedData::parse(&minimal_signed_data(TWO_SIGNER_INFOS)),
        Err(CmsError::UnexpectedStructure(
            "SignedData must contain exactly one signerInfo"
        ))
    ));
}

#[test]
fn rejects_empty_sequence() {
    let input = tlv(tag_byte::<Sequence>(), b"");
    assert!(matches!(
        SignedData::parse(&input),
        Err(CmsError::UnexpectedStructure("empty"))
    ));
}

#[test]
fn accepts_detached_encap_content_info() {
    // SignedData whose encapContentInfo carries eContentType but
    // no eContent OCTET STRING: the detached form. The failure
    // must move past the encap stage (missing signerInfos, not
    // missing eContent); the full detached round trip -- parse,
    // supply external content, verify -- is covered by the
    // openssl interop test.
    let encap = tlv(
        tag_byte::<Sequence>(),
        &tlv(tag_byte::<BerOid>(), FIXTURE_ECONTENT_TYPE.as_bytes()),
    );
    let mut body = tlv(tag_byte::<Integer>(), &SIGNED_DATA_VERSION_V3);
    body.extend_from_slice(&tlv(
        tag_byte::<Set>(),
        &tlv(
            tag_byte::<Sequence>(),
            &tlv(tag_byte::<BerOid>(), known::SHA256.as_bytes()),
        ),
    ));
    body.extend_from_slice(&encap);
    let sd_seq = tlv(tag_byte::<Sequence>(), &body);
    assert!(matches!(
        SignedData::parse(&sd_seq),
        Err(CmsError::UnexpectedStructure(
            "SignedData missing signerInfos"
        ))
    ));
}

// ----- parse_signer_info: signedAttrs present vs absent -----

#[test]
fn signer_info_without_signed_attrs() {
    // -noattr fixture: no signedAttrs, so signing is over eContent
    // directly and signatureAlgorithm is the bare rsaEncryption OID.
    let der = unhex(RSA_CMS_NOATTR_HEX);
    let sd = SignedData::parse(&der).expect("parse");
    assert!(sd.signer.signed_attributes_der().is_none());
    assert!(sd.signer.message_digest().is_none());
    assert_eq!(sd.signer.digest_algorithm, HashAlgorithm::Sha256);
    assert_eq!(sd.signer.signature_scheme, SignatureScheme::RsaPkcs1);
}

#[test]
fn signer_identifier_is_retained_for_certificate_selection() {
    let der = unhex(RSA_CMS_HEX);
    let sd = SignedData::parse(&der).expect("parse");
    let cert = Certificate::from_der(
        sd.certificates_der
            .first()
            .copied()
            .expect("embedded certificate"),
    )
    .expect("certificate parses");
    assert_eq!(
        sd.signer.signer_identifier,
        SignerIdentifier::IssuerAndSerialNumber {
            issuer_der: &cert.issuer.to_der(),
            serial_number: cert.serial_der.as_bytes(),
        }
    );
}

#[test]
fn signed_attributes_require_unique_content_type_and_message_digest() {
    let content_type = attribute(
        known::CONTENT_TYPE,
        &tlv(tag_byte::<BerOid>(), known::DATA.as_bytes()),
    );
    // A one-byte stand-in digest: the attribute-shape checks
    // never hash anything.
    let message_digest = attribute(
        known::MESSAGE_DIGEST,
        &tlv(tag_byte::<OctetString>(), &[1_u8]),
    );

    let mut valid = message_digest.clone();
    valid.extend_from_slice(&content_type);
    CmsHelpers::parse_attributes(&valid, true).expect("mandatory attributes present");

    assert!(matches!(
        CmsHelpers::parse_attributes(&content_type, true),
        Err(CmsError::UnexpectedStructure(
            "signedAttrs missing messageDigest"
        ))
    ));

    /// A distinct second one-byte stand-in digest so the duplicate
    /// `messageDigest` attribute still sorts strictly after the first.
    const SECOND_STANDIN_DIGEST_BYTE: u8 = 2;
    let other_digest = attribute(
        known::MESSAGE_DIGEST,
        &tlv(tag_byte::<OctetString>(), &[SECOND_STANDIN_DIGEST_BYTE]),
    );
    let mut duplicate = message_digest;
    duplicate.extend_from_slice(&other_digest);
    duplicate.extend_from_slice(&content_type);
    assert!(matches!(
        CmsHelpers::parse_attributes(&duplicate, true),
        Err(CmsError::UnexpectedStructure(
            "duplicate signed messageDigest attribute"
        ))
    ));
}

#[test]
fn rejects_signed_attributes_out_of_der_order() {
    let content_type = attribute(
        known::CONTENT_TYPE,
        &tlv(tag_byte::<BerOid>(), known::DATA.as_bytes()),
    );
    let message_digest = attribute(
        known::MESSAGE_DIGEST,
        &tlv(tag_byte::<OctetString>(), &[1_u8]),
    );
    let mut reversed = content_type;
    reversed.extend_from_slice(&message_digest);
    assert!(matches!(
        CmsHelpers::parse_attributes(&reversed, true),
        Err(CmsError::UnexpectedStructure(
            "signedAttrs SET OF is not in DER order"
        ))
    ));
}

// ----- SignedData::verify: positive -----

#[test]
fn verify_rsa_with_signed_attrs() {
    let der = unhex(RSA_CMS_HEX);
    let spki = unhex(RSA_SPKI_HEX);
    let sd = SignedData::parse(&der).expect("parse");
    sd.verify(typed_spki(&spki))
        .expect("RSA signature verifies");
}

#[test]
fn verify_ecdsa_with_signed_attrs() {
    let der = unhex(EC_CMS_HEX);
    let spki = unhex(EC_SPKI_HEX);
    let sd = SignedData::parse(&der).expect("parse");
    sd.verify(typed_spki(&spki))
        .expect("ECDSA signature verifies");
}

#[test]
fn verify_rsa_without_signed_attrs() {
    // Exercises the payload = eContent branch and the rsaEncryption
    // -> digestAlgorithm fallback inside verify_dispatch.
    let der = unhex(RSA_CMS_NOATTR_HEX);
    let spki = unhex(RSA_SPKI_HEX);
    let sd = SignedData::parse(&der).expect("parse");
    sd.verify(typed_spki(&spki))
        .expect("RSA signature over eContent verifies");
}

// ----- SignedData::verify: negative -----

#[test]
fn verify_rejects_wrong_rsa_key() {
    let der = unhex(RSA_CMS_HEX);
    let wrong = unhex(WRONG_RSA_SPKI_HEX);
    let sd = SignedData::parse(&der).expect("parse");
    let err = sd
        .verify(typed_spki(&wrong))
        .expect_err("wrong RSA key must fail");
    assert!(matches!(err, CmsError::Rsa(_)), "got {err:?}");
}

#[test]
fn verify_rejects_wrong_ecdsa_key() {
    let der = unhex(EC_CMS_HEX);
    let wrong = unhex(WRONG_EC_SPKI_HEX);
    let sd = SignedData::parse(&der).expect("parse");
    let err = sd
        .verify(typed_spki(&wrong))
        .expect_err("wrong EC key must fail");
    assert!(matches!(err, CmsError::Ecdsa(_)), "got {err:?}");
}

#[test]
fn verify_rejects_mismatched_key_type() {
    // RSA-signed CMS against an EC SPKI is a scheme that does not
    // fit the key (and the symmetric EC-against-RSA case).
    let rsa = unhex(RSA_CMS_HEX);
    let ec = unhex(EC_CMS_HEX);
    let rsa_spki = unhex(RSA_SPKI_HEX);
    let ec_spki = unhex(EC_SPKI_HEX);
    let rsa_sd = SignedData::parse(&rsa).expect("parse rsa");
    let ec_sd = SignedData::parse(&ec).expect("parse ec");
    assert!(matches!(
        rsa_sd.verify(typed_spki(&ec_spki)),
        Err(CmsError::SignatureKeyMismatch)
    ));
    assert!(matches!(
        ec_sd.verify(typed_spki(&rsa_spki)),
        Err(CmsError::SignatureKeyMismatch)
    ));
}

#[test]
fn verify_rejects_tampered_econtent() {
    // signedAttrs commit to messageDigest = hash(eContent); swap
    // eContent and the cross-check fails before any signature math.
    let der = unhex(RSA_CMS_HEX);
    let spki = unhex(RSA_SPKI_HEX);
    let mut sd = SignedData::parse(&der).expect("parse");
    sd.econtent_der = Some(b"tampered LDS content -- not what was signed");
    assert!(matches!(
        sd.verify(typed_spki(&spki)),
        Err(CmsError::SignerHashMismatch)
    ));
}

// ----- Owned wrappers -----

#[test]
fn owned_signed_data_roundtrips() {
    let der = unhex(RSA_CMS_HEX);
    let owned = OwnedSignedData::from_der(&der).expect("construct");
    assert_eq!(owned.as_der(), der.as_slice());
    let view = owned.view();
    assert_eq!(view.econtent_type_oid, FIXTURE_ECONTENT_TYPE);
    assert_eq!(view.certificates_der.len(), 1);
}

#[test]
fn owned_signed_data_rejects_garbage() {
    OwnedSignedData::from_der(NOT_CMS_DER).expect_err("garbage bytes are not SignedData");
}
