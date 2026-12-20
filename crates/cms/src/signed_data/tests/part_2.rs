// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::testkit;

use super::{
    Certificate, CertificateSpec, CmsError, CmsParts, EC_CMS_HEX, HIGH_SERIAL, KIT_CONTENT,
    KIT_NOT_AFTER_DAY, KIT_NOT_BEFORE_DAY, KIT_PSS_SALT, KIT_SERIAL, KIT_SHORT_PSS_SALT,
    OTHER_CONTENT, RSA_CMS_HEX, RevocationInfo, RevocationInfoChoice, SignatureScheme, SignedData,
    TestCurve, TestKey, WRONG_EC_SPKI_HEX, WRONG_RSA_SPKI_HEX, certificate_spki, kit_signer, known,
    tlv, typed_spki, unhex,
};

// ----- CmsError Display -----

#[test]
fn cms_error_display_strings() {
    assert_eq!(
        CmsError::from(refineid_ber::BerError::Empty).to_string(),
        "CMS BER: BER: empty input"
    );
    assert_eq!(
        CmsError::UnexpectedStructure("bad shape").to_string(),
        "CMS: bad shape"
    );
    assert_eq!(
        CmsError::UnsupportedDigestAlgorithm.to_string(),
        "CMS: unsupported digest algorithm"
    );
    assert_eq!(
        CmsError::UnsupportedSignatureAlgorithm.to_string(),
        "CMS: unsupported signature algorithm"
    );
    assert_eq!(
        CmsError::BadSignerKey.to_string(),
        "CMS: signer key is not a supported RSA or EC key"
    );
    assert_eq!(
        CmsError::SignerHashMismatch.to_string(),
        "CMS: messageDigest attr != hash(eContent)"
    );
}

#[test]
fn cms_error_display_wraps_crypto_errors() {
    // Capture the real Rsa / Ecdsa variants from wrong-key verifies
    // and confirm the wrapper prefixes.
    let rsa_der = unhex(RSA_CMS_HEX);
    let rsa_err = SignedData::parse(&rsa_der)
        .expect("parse")
        .verify(typed_spki(&unhex(WRONG_RSA_SPKI_HEX)))
        .expect_err("wrong key");
    assert!(
        rsa_err.to_string().starts_with("CMS: RSA verify:"),
        "{rsa_err}"
    );
    let ec_der = unhex(EC_CMS_HEX);
    let ec_err = SignedData::parse(&ec_der)
        .expect("parse")
        .verify(typed_spki(&unhex(WRONG_EC_SPKI_HEX)))
        .expect_err("wrong key");
    assert!(
        ec_err.to_string().starts_with("CMS: ECDSA verify:"),
        "{ec_err}"
    );
}

#[test]
fn kit_signatures_verify_on_both_curves() {
    for curve in [TestCurve::P256, TestCurve::P384] {
        let (key, certificate) = kit_signer(curve);
        let der = testkit::cms(&CmsParts::attached(&key, &certificate, KIT_CONTENT));
        let sd = SignedData::parse(&der).expect("kit CMS parses");
        assert_eq!(sd.signer.signature_scheme, SignatureScheme::Ecdsa);
        assert_eq!(sd.signer.digest_algorithm, key.hash());
        sd.verify(certificate_spki(&certificate))
            .expect("kit signature verifies");
    }
}

#[test]
fn the_rfc_9500_rsa_key_signs_certificates_and_cms() {
    let key = TestKey::rsa_2048();
    let certificate = testkit::certificate(
        &CertificateSpec {
            serial: KIT_SERIAL,
            subject: "CMS Test RSA Signer",
            issuer: "CMS Test RSA Signer",
            not_before: testkit::day(KIT_NOT_BEFORE_DAY),
            not_after: testkit::day(KIT_NOT_AFTER_DAY),
            extensions: Vec::new(),
        },
        &key,
        &key,
    );
    let parsed = Certificate::from_der(&certificate).expect("RSA certificate parses");
    assert!(matches!(
        parsed.spki.algorithm(),
        crate::x509::PublicKeyAlgorithm::Rsa {
            modulus_bits: crate::rsa::RsaModulus::MIN_BITS
        }
    ));
    parsed
        .verify_signed_by(parsed)
        .expect("the self-signature verifies");

    let der = testkit::cms(&CmsParts::attached(&key, &certificate, KIT_CONTENT));
    let sd = SignedData::parse(&der).expect("RSA CMS parses");
    assert_eq!(sd.signer().signature_scheme(), SignatureScheme::RsaPkcs1);
    sd.verify(parsed.spki)
        .expect("the RSA CMS signature verifies");

    for algorithm in [
        crate::x509::MessageSignatureAlgorithm::RsaPkcs1Sha256,
        crate::x509::MessageSignatureAlgorithm::RsaPssSha256,
    ] {
        let salt = KIT_PSS_SALT;
        let signature = match algorithm {
            crate::x509::MessageSignatureAlgorithm::RsaPssSha256 => key
                .sign_pss_sha256(KIT_CONTENT, salt)
                .expect("an RSA key signs PSS"),
            _ => key.sign(KIT_CONTENT),
        };
        parsed
            .spki
            .verify_message_signature(
                algorithm,
                crate::x509::SignedMessage::new(KIT_CONTENT),
                crate::x509::UnvalidatedSignature::new(&signature),
            )
            .expect("the message signature verifies");
    }
    // RFC 6931 sec.2.3.10 fixes the salt at the digest length; a
    // shorter one does not verify.
    let short_salt = key
        .sign_pss_sha256(KIT_CONTENT, KIT_SHORT_PSS_SALT)
        .expect("an RSA key signs PSS");
    assert!(
        parsed
            .spki
            .verify_message_signature(
                crate::x509::MessageSignatureAlgorithm::RsaPssSha256,
                crate::x509::SignedMessage::new(KIT_CONTENT),
                crate::x509::UnvalidatedSignature::new(&short_salt),
            )
            .is_err()
    );
    assert!(
        TestKey::derive(TestCurve::P256, b"ec")
            .sign_pss_sha256(KIT_CONTENT, KIT_PSS_SALT)
            .is_none()
    );
}

#[test]
fn a_serial_with_its_top_bit_set_stays_positive() {
    let key = TestKey::derive(TestCurve::P256, b"high serial");
    let certificate = testkit::certificate(
        &CertificateSpec {
            serial: HIGH_SERIAL,
            subject: "High Serial",
            issuer: "High Serial",
            not_before: testkit::day(KIT_NOT_BEFORE_DAY),
            not_after: testkit::day(KIT_NOT_AFTER_DAY),
            extensions: Vec::new(),
        },
        &key,
        &key,
    );
    let parsed = Certificate::from_der(&certificate).expect("the certificate parses");
    assert_eq!(
        parsed.serial_der.as_bytes(),
        [testkit::INTEGER_SIGN_PAD, HIGH_SERIAL]
    );
    let der = testkit::cms(&CmsParts::attached(&key, &certificate, KIT_CONTENT));
    SignedData::parse(&der)
        .expect("the CMS parses")
        .verify(parsed.spki)
        .expect("the signer is identified by its positive serial");
}

#[test]
fn unsigned_attributes_are_retained_when_present() {
    let (key, certificate) = kit_signer(TestCurve::P256);
    let plain = testkit::cms(&CmsParts::attached(&key, &certificate, KIT_CONTENT));
    assert!(
        SignedData::parse(&plain)
            .expect("parses")
            .signer
            .unsigned_attributes
            .is_empty()
    );

    let mut parts = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    let token = tlv(testkit::SEQUENCE, b"token");
    parts.unsigned_attributes = vec![testkit::attribute(
        known::SIGNATURE_TIME_STAMP_TOKEN,
        &token,
    )];
    let der = testkit::cms(&parts);
    let sd = SignedData::parse(&der).expect("parses");
    assert_eq!(sd.signer.unsigned_attributes.len(), 1);
    let only = sd
        .signer
        .unsigned_attributes
        .first()
        .expect("one unsigned attribute");
    assert_eq!(only.oid, known::SIGNATURE_TIME_STAMP_TOKEN);
    assert_eq!(only.values_der, token.as_slice());
    sd.verify(certificate_spki(&certificate))
        .expect("unsigned attributes are outside the signature");
}

#[test]
fn unsigned_attributes_longer_than_the_signer_info_are_refused() {
    let (key, certificate) = kit_signer(TestCurve::P256);
    let mut parts = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    let attribute = testkit::attribute(
        known::SIGNATURE_TIME_STAMP_TOKEN,
        &tlv(testkit::SEQUENCE, b"token"),
    );
    parts.unsigned_attributes = vec![attribute.clone()];
    let mut der = testkit::cms(&parts);
    let unsigned = tlv(testkit::CONTEXT_1, &attribute);
    let at = der
        .windows(unsigned.len())
        .position(|window| window == unsigned.as_slice())
        .expect("the unsignedAttrs field");
    let length = der.get_mut(at.saturating_add(1)).expect("its length octet");
    *length = length.saturating_add(1);
    assert!(SignedData::parse(&der).is_err());
}

#[test]
fn the_archive_imprint_fields_are_read_as_encoded() {
    let (key, certificate) = kit_signer(TestCurve::P256);
    let plain = testkit::cms(&CmsParts::attached(&key, &certificate, KIT_CONTENT));
    let plain = SignedData::parse(&plain).expect("parses");
    let mut parts = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    parts.signature = Some(plain.signer().signature().to_vec());
    parts.unsigned_attributes = vec![testkit::attribute(
        known::SIGNATURE_TIME_STAMP_TOKEN,
        &tlv(testkit::SEQUENCE, b"token"),
    )];
    let der = testkit::cms(&parts);
    let stamped = SignedData::parse(&der).expect("parses");
    assert_eq!(
        stamped.signer().archive_fields(),
        plain.signer().archive_fields(),
        "the unsigned attributes are not among the fields"
    );
    assert!(
        stamped
            .signer()
            .archive_fields()
            .as_bytes()
            .ends_with(&tlv(testkit::OCTET_STRING, plain.signer().signature()))
    );
    assert_eq!(
        stamped.econtent_type_der().as_bytes(),
        tlv(testkit::OBJECT_IDENTIFIER, known::DATA.as_bytes())
    );
    let crl = tlv(testkit::SEQUENCE, b"crl");
    let mut listed = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    listed.revocation_info = vec![crl.clone()];
    let listed = testkit::cms(&listed);
    let [entry] = SignedData::parse(&listed)
        .expect("parses")
        .revocation_info
        .clone()
        .try_into()
        .expect("one entry");
    assert_eq!(entry.encoded().as_bytes(), crl);
    let attribute = stamped
        .signer()
        .unsigned_attributes()
        .first()
        .expect("one unsigned attribute");
    assert_eq!(
        attribute.type_der.as_bytes(),
        tlv(
            testkit::OBJECT_IDENTIFIER,
            known::SIGNATURE_TIME_STAMP_TOKEN.as_bytes()
        )
    );
}

#[test]
fn empty_unsigned_attributes_are_refused() {
    let (key, certificate) = kit_signer(TestCurve::P256);
    let mut parts = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    parts.unsigned_attributes = vec![Vec::new()];
    assert!(matches!(
        SignedData::parse(&testkit::cms(&parts)),
        Err(CmsError::UnexpectedStructure("unsignedAttrs is empty"))
    ));
}

#[test]
fn revocation_info_choices_are_parsed_in_order() {
    let (key, certificate) = kit_signer(TestCurve::P256);
    let crl = tlv(testkit::SEQUENCE, b"crl");
    let ocsp = tlv(testkit::SEQUENCE, b"ocsp");
    let mut other = tlv(
        testkit::OBJECT_IDENTIFIER,
        known::OCSP_RESPONSE_REVOCATION_INFO.as_bytes(),
    );
    other.extend_from_slice(&ocsp);
    let mut unknown = tlv(testkit::OBJECT_IDENTIFIER, known::DATA.as_bytes());
    unknown.extend_from_slice(&ocsp);
    let mut parts = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    parts.revocation_info = vec![
        crl.clone(),
        tlv(testkit::CONTEXT_1, &other),
        tlv(testkit::CONTEXT_1, &unknown),
    ];
    let der = testkit::cms(&parts);
    let sd = SignedData::parse(&der).expect("parses");
    assert_eq!(
        sd.revocation_info
            .iter()
            .map(RevocationInfo::choice)
            .collect::<Vec<_>>(),
        vec![
            RevocationInfoChoice::Crl(&crl),
            RevocationInfoChoice::OcspResponse(&ocsp),
            RevocationInfoChoice::Other {
                format: known::DATA,
                info_der: &ocsp,
            },
        ]
    );
    assert!(
        SignedData::parse(&testkit::cms(&CmsParts::attached(
            &key,
            &certificate,
            KIT_CONTENT
        )))
        .expect("parses")
        .revocation_info
        .is_empty()
    );
}

#[test]
fn unknown_or_empty_revocation_info_is_refused() {
    let (key, certificate) = kit_signer(TestCurve::P256);
    let mut unknown = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    unknown.revocation_info = vec![tlv(testkit::OCTET_STRING, b"neither")];
    assert!(matches!(
        SignedData::parse(&testkit::cms(&unknown)),
        Err(CmsError::UnexpectedStructure(
            "unsupported CMS RevocationInfoChoice entry"
        ))
    ));
    let mut empty = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    empty.revocation_info = vec![Vec::new()];
    assert!(matches!(
        SignedData::parse(&testkit::cms(&empty)),
        Err(CmsError::UnexpectedStructure("empty crls field"))
    ));
    let mut trailing = tlv(
        testkit::OBJECT_IDENTIFIER,
        known::OCSP_RESPONSE_REVOCATION_INFO.as_bytes(),
    );
    trailing.extend_from_slice(&tlv(testkit::SEQUENCE, b"one"));
    trailing.extend_from_slice(&tlv(testkit::SEQUENCE, b"two"));
    let mut extra = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    extra.revocation_info = vec![tlv(testkit::CONTEXT_1, &trailing)];
    assert!(matches!(
        SignedData::parse(&testkit::cms(&extra)),
        Err(CmsError::UnexpectedStructure(
            "OtherRevocationInfoFormat has trailing fields"
        ))
    ));
    let mut valueless = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    valueless.revocation_info = vec![tlv(
        testkit::CONTEXT_1,
        &tlv(
            testkit::OBJECT_IDENTIFIER,
            known::OCSP_RESPONSE_REVOCATION_INFO.as_bytes(),
        ),
    )];
    assert!(matches!(
        SignedData::parse(&testkit::cms(&valueless)),
        Err(CmsError::UnexpectedStructure("otherRevInfo missing"))
    ));
    let mut not_a_response = tlv(
        testkit::OBJECT_IDENTIFIER,
        known::OCSP_RESPONSE_REVOCATION_INFO.as_bytes(),
    );
    not_a_response.extend_from_slice(&tlv(testkit::OCTET_STRING, b"ocsp"));
    let mut mistyped = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    mistyped.revocation_info = vec![tlv(testkit::CONTEXT_1, &not_a_response)];
    assert!(matches!(
        SignedData::parse(&testkit::cms(&mistyped)),
        Err(CmsError::UnexpectedStructure(
            "id-ri-ocsp-response value is not an OCSPResponse"
        ))
    ));
}

#[test]
fn detached_content_has_typed_errors() {
    let (key, certificate) = kit_signer(TestCurve::P384);
    let signer_key = certificate_spki(&certificate);
    let detached = testkit::cms(&CmsParts::detached(&key, &certificate, KIT_CONTENT));
    let sd = SignedData::parse(&detached).expect("detached parses");
    assert_eq!(sd.econtent_der, None);
    assert_eq!(sd.verify(signer_key), Err(CmsError::DetachedContent));
    sd.verify_detached(signer_key, KIT_CONTENT)
        .expect("detached signature verifies over its content");
    assert_eq!(
        sd.verify_detached(signer_key, OTHER_CONTENT),
        Err(CmsError::SignerHashMismatch)
    );
    let judged = sd.judge(signer_key, Some(OTHER_CONTENT));
    assert!(!judged.content_intact);
    assert_eq!(
        judged.signature,
        Ok(()),
        "the signature over the attributes needs no content"
    );
    assert!(sd.judge(signer_key, Some(KIT_CONTENT)).content_intact);
    assert!(!sd.judge(signer_key, None).content_intact);

    let attached = testkit::cms(&CmsParts::attached(&key, &certificate, KIT_CONTENT));
    let sd = SignedData::parse(&attached).expect("attached parses");
    assert_eq!(
        sd.verify_detached(signer_key, KIT_CONTENT),
        Err(CmsError::AttachedContent)
    );
}
