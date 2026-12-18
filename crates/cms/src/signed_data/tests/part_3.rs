// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::testkit;

use super::{
    ALL_BITS, CertificateSpec, CmsError, CmsParts, HashAlgorithm, KIT_CONTENT, KIT_NOT_AFTER_DAY,
    KIT_NOT_BEFORE_DAY, KIT_SERIAL, NEGATIVE_INTEGER_BODY, OTHER_CONTENT, P256_SCALAR_LEN,
    PADDED_INTEGER_BODY, RSA_CMS_HEX, RSA_SPKI_HEX, SignatureScheme, SignedData, TestCurve,
    TestKey, algorithm, certificate_spki, ecdsa_value, kit_signer, known, null, tlv, typed_spki,
    unhex,
};

#[test]
fn signer_signature_check_ignores_the_content_binding() {
    let (key, certificate) = kit_signer(TestCurve::P256);
    let der = testkit::cms(&CmsParts::attached(&key, &certificate, KIT_CONTENT));
    let mut sd = SignedData::parse(&der).expect("parses");
    sd.econtent_der = Some(OTHER_CONTENT);
    let signer_key = certificate_spki(&certificate);
    assert_eq!(sd.verify(signer_key), Err(CmsError::SignerHashMismatch));
    let judged = sd.judge(signer_key, None);
    assert!(!judged.content_intact);
    assert_eq!(
        judged.signature,
        Ok(()),
        "the attributes are still what the key signed"
    );
    assert!(!sd.judge(signer_key, Some(KIT_CONTENT)).content_intact);
}

#[test]
fn signature_hash_must_be_the_digest_algorithm() {
    let (key, certificate) = kit_signer(TestCurve::P256);
    for signature_oid in [known::ECDSA_WITH_SHA384, known::SHA384_WITH_RSA] {
        let mut parts = CmsParts::attached(&key, &certificate, KIT_CONTENT);
        let parameters = if signature_oid == known::SHA384_WITH_RSA {
            null()
        } else {
            Vec::new()
        };
        parts.signature_algorithm = Some(algorithm(signature_oid, &parameters));
        assert!(matches!(
            SignedData::parse(&testkit::cms(&parts)),
            Err(CmsError::AlgorithmMismatch)
        ));
    }
}

#[test]
fn bare_key_identifiers_take_the_digest_algorithm() {
    let (key, certificate) = kit_signer(TestCurve::P384);
    let mut parts = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    parts.signature_algorithm = Some(algorithm(known::EC_PUBLIC_KEY, b""));
    let der = testkit::cms(&parts);
    let sd = SignedData::parse(&der).expect("id-ecPublicKey parses");
    assert_eq!(sd.signer.signature_scheme, SignatureScheme::Ecdsa);
    sd.verify(certificate_spki(&certificate))
        .expect("the hash comes from digestAlgorithm");
}

#[test]
fn algorithm_parameters_have_their_fixed_shape() {
    let (key, certificate) = kit_signer(TestCurve::P256);
    let parse = |digest: Vec<u8>, signature: Vec<u8>| {
        let mut parts = CmsParts::attached(&key, &certificate, KIT_CONTENT);
        parts.digest_algorithm = digest;
        parts.signature_algorithm = Some(signature);
        let der = testkit::cms(&parts);
        SignedData::parse(&der).map(|sd| sd.signer.signature_scheme)
    };
    let sha256 = |parameters: &[u8]| algorithm(known::SHA256, parameters);
    let integer = tlv(testkit::INTEGER, &[1_u8]);

    assert_eq!(
        parse(sha256(&null()), algorithm(known::ECDSA_WITH_SHA256, b"")),
        Ok(SignatureScheme::Ecdsa)
    );
    assert_eq!(
        parse(sha256(&integer), algorithm(known::ECDSA_WITH_SHA256, b"")),
        Err(CmsError::AlgorithmParameters)
    );
    assert_eq!(
        parse(sha256(b""), algorithm(known::ECDSA_WITH_SHA256, &null())),
        Err(CmsError::AlgorithmParameters)
    );
    assert_eq!(
        parse(sha256(b""), algorithm(known::SHA256_WITH_RSA, &null())),
        Ok(SignatureScheme::RsaPkcs1)
    );
    assert_eq!(
        parse(sha256(b""), algorithm(known::SHA256_WITH_RSA, b"")),
        Ok(SignatureScheme::RsaPkcs1)
    );
    assert_eq!(
        parse(sha256(b""), algorithm(known::SHA256_WITH_RSA, &integer)),
        Err(CmsError::AlgorithmParameters)
    );
    assert_eq!(
        parse(sha256(b""), algorithm(known::SHA256, b"")),
        Err(CmsError::UnsupportedSignatureAlgorithm)
    );
    assert_eq!(
        parse(
            algorithm(known::SHA1, b""),
            algorithm(known::ECDSA_WITH_SHA256, b"")
        ),
        Err(CmsError::UnsupportedDigestAlgorithm)
    );
    // A third element after the parameters.
    let mut three = null();
    three.extend_from_slice(&null());
    assert!(parse(sha256(&three), algorithm(known::ECDSA_WITH_SHA256, b"")).is_err());
    assert!(parse(sha256(b""), algorithm(known::SHA256_WITH_RSA, &three)).is_err());
    // The bare key identifiers: rsaEncryption with NULL or absent
    // parameters (RFC 3370 sec.3.2, RFC 4055 sec.5), id-ecPublicKey
    // with none at all (RFC 5480 sec.2.1.1 gives NULL no meaning
    // here).
    assert_eq!(
        parse(sha256(b""), algorithm(known::EC_PUBLIC_KEY, b"")),
        Ok(SignatureScheme::Ecdsa)
    );
    assert_eq!(
        parse(sha256(b""), algorithm(known::EC_PUBLIC_KEY, &null())),
        Err(CmsError::AlgorithmParameters)
    );
    for parameters in [null(), Vec::new()] {
        assert_eq!(
            parse(sha256(b""), algorithm(known::RSA_ENCRYPTION, &parameters)),
            Ok(SignatureScheme::RsaPkcs1)
        );
    }
}

#[test]
fn an_rsa_signature_value_of_another_length_than_the_modulus_is_refused() {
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
    let mut parts = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    let mut longer = key.sign(parts.signed_attributes.as_deref().expect("attributes"));
    longer.extend_from_slice(b"+");
    parts.signature = Some(longer);
    let der = testkit::cms(&parts);
    let sd = SignedData::parse(&der).expect("parses");
    assert_eq!(
        sd.verify(certificate_spki(&certificate)),
        Err(CmsError::SignatureShape)
    );
}

#[test]
fn message_digest_is_unique_and_digest_wide() {
    let (key, certificate) = kit_signer(TestCurve::P384);
    let content_type = testkit::attribute(
        known::CONTENT_TYPE,
        &tlv(testkit::OBJECT_IDENTIFIER, known::DATA.as_bytes()),
    );
    let digest_of = |hash: HashAlgorithm| {
        testkit::attribute(
            known::MESSAGE_DIGEST,
            &tlv(testkit::OCTET_STRING, &hash.digest(KIT_CONTENT)),
        )
    };
    let parse = |attributes: Vec<Vec<u8>>| {
        let mut parts = CmsParts::attached(&key, &certificate, KIT_CONTENT);
        parts.signed_attributes = Some(testkit::attribute_set(&attributes));
        let der = testkit::cms(&parts);
        SignedData::parse(&der).map(|sd| sd.signer.message_digest().map(<[u8]>::len))
    };

    assert_eq!(
        parse(vec![content_type.clone(), digest_of(HashAlgorithm::Sha384)]),
        Ok(Some(HashAlgorithm::Sha384.digest_len()))
    );
    assert_eq!(
        parse(vec![content_type.clone(), digest_of(HashAlgorithm::Sha256)]),
        Err(CmsError::MessageDigestLength)
    );
    assert_eq!(
        parse(vec![
            content_type.clone(),
            digest_of(HashAlgorithm::Sha384),
            digest_of(HashAlgorithm::Sha256),
        ]),
        Err(CmsError::UnexpectedStructure(
            "duplicate signed messageDigest attribute"
        ))
    );
    assert_eq!(
        parse(vec![content_type]),
        Err(CmsError::UnexpectedStructure(
            "signedAttrs missing messageDigest"
        ))
    );
}

#[test]
fn ecdsa_signature_value_must_fit_the_key() {
    let (key, certificate) = kit_signer(TestCurve::P256);
    let mut beyond_order = vec![0_u8];
    beyond_order.extend(core::iter::repeat_n(ALL_BITS, P256_SCALAR_LEN));
    let one: &[u8] = &[1];
    let zero: &[u8] = &[0];
    let shapes = [
        ecdsa_value(&[one, one, one]),
        ecdsa_value(&[one]),
        ecdsa_value(&[PADDED_INTEGER_BODY, one]),
        ecdsa_value(&[&NEGATIVE_INTEGER_BODY, one]),
        ecdsa_value(&[zero, one]),
        ecdsa_value(&[&beyond_order, one]),
        tlv(testkit::OCTET_STRING, b"not a sequence"),
    ];
    for shape in shapes {
        let mut parts = CmsParts::attached(&key, &certificate, KIT_CONTENT);
        parts.signature = Some(shape);
        let der = testkit::cms(&parts);
        let sd = SignedData::parse(&der).expect("the value is opaque to the parser");
        assert_eq!(
            sd.verify(certificate_spki(&certificate)),
            Err(CmsError::SignatureShape)
        );
    }
    let mut trailing = key.sign(KIT_CONTENT);
    trailing.push(0);
    let mut parts = CmsParts::attached(&key, &certificate, KIT_CONTENT);
    parts.signature = Some(trailing);
    let der = testkit::cms(&parts);
    let sd = SignedData::parse(&der).expect("parses");
    assert_eq!(
        sd.verify(certificate_spki(&certificate)),
        Err(CmsError::SignatureShape)
    );
}

#[test]
fn rsa_signature_value_must_be_modulus_wide() {
    let der = unhex(RSA_CMS_HEX);
    let key = unhex(RSA_SPKI_HEX);
    let mut sd = SignedData::parse(&der).expect("parse");
    let full = sd.signer.signature;
    sd.signer.signature = full.get(1..).expect("signature is not empty");
    assert_eq!(sd.verify(typed_spki(&key)), Err(CmsError::SignatureShape));
}
