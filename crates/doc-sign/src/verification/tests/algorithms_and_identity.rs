// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Cryptographic algorithm, imprint, content-type and signer identity tests.

use super::fixtures::{
    DIRECT_SIGNER, GIVEN, IDENTIFIER, Kind, NOTE, ORGANISATION, PERSON, PERSON_SERIAL, STAMPED,
    SURNAME, Signer, UNCONFIRMED_REVOCATION, kinds, only,
};
use super::world::{World, spec};
use crate::cades::DigestAlgorithm;
use crate::cms::CmsError;
use crate::pades::{DEFAULT_SIGNATURE_CAPACITY, SignatureMetadata, prepare};
use crate::testkit::{
    CmsParts, NULL, OBJECT_IDENTIFIER, PRINTABLE_STRING, SEQUENCE, TestCurve, TestKey, UTF8_STRING,
    attribute, attribute_set, certificate, certificate_named, cms, content_attributes, day,
    minimal_pdf, name_of, signing_certificate_v2, tlv,
};
use crate::timestamp::TimestampError;
use crate::verification::cades::CadesReadError;
use crate::verification::{
    SignatureOutcome, SignerIdentity, TimestampReport, UnsupportedSignature, exactly,
};
use refineid_cms::oid::known;
use refineid_cms::signed_data::HashAlgorithm;
use refineid_cms::x509::OwnedCert;

#[test]
fn the_signer_name_is_the_common_name_verbatim() {
    let key = TestKey::derive(TestCurve::P256, b"person");
    let person = certificate_named(
        &spec(PERSON_SERIAL, PERSON, PERSON, Vec::new()),
        &name_of(&[
            (known::COMMON_NAME, UTF8_STRING, PERSON),
            (known::SURNAME, UTF8_STRING, SURNAME),
            (known::GIVEN_NAME, UTF8_STRING, GIVEN),
            (known::SERIAL_NUMBER, PRINTABLE_STRING, IDENTIFIER),
        ]),
        &key,
        &key,
    );
    let identity = SignerIdentity::of(&OwnedCert::from_der(&person).expect("parses"));
    assert_eq!(
        identity.name(),
        PERSON,
        "neither recomposed nor case-changed"
    );
    assert_eq!(
        identity.identifier().map(|peuin| peuin.as_str()),
        Some(IDENTIFIER)
    );

    let plain = certificate(
        &spec(PERSON_SERIAL, DIRECT_SIGNER, DIRECT_SIGNER, Vec::new()),
        &key,
        &key,
    );
    let identity = SignerIdentity::of(&OwnedCert::from_der(&plain).expect("parses"));
    assert_eq!(identity.name(), DIRECT_SIGNER);
    assert_eq!(identity.display_name(), Some(DIRECT_SIGNER));
    assert!(identity.identifier().is_none());

    // Without a commonName, the whole subject as RFC 4514 writes it:
    // the last RDN first, a comma in a short-named value escaped, and a
    // type without a short name as its dotted identifier with `#` and
    // the hexadecimal encoding of its value.
    let unnamed = certificate_named(
        &spec(PERSON_SERIAL, PERSON, PERSON, Vec::new()),
        &name_of(&[
            (known::COUNTRY_NAME, PRINTABLE_STRING, "FI"),
            (ORGANIZATION_NAME, UTF8_STRING, ORGANISATION),
            (known::SURNAME, UTF8_STRING, SURNAME),
            (known::SERIAL_NUMBER, PRINTABLE_STRING, IDENTIFIER),
        ]),
        &key,
        &key,
    );
    let identity = SignerIdentity::of(&OwnedCert::from_der(&unnamed).expect("parses"));
    assert_eq!(identity.display_name(), Some(SURNAME));
    assert_eq!(
        identity.name(),
        format!(
            "2.5.4.5=#{},2.5.4.4=#{},O=Synthetic\\, Ltd,C=FI",
            crate::hexcodec::Hex::encode(&tlv(PRINTABLE_STRING, IDENTIFIER.as_bytes())),
            crate::hexcodec::Hex::encode(&tlv(UTF8_STRING, SURNAME.as_bytes())),
        )
    );
    assert_eq!(
        identity.identifier().map(|peuin| peuin.as_str()),
        Some(IDENTIFIER)
    );
}

#[test]
fn the_holder_label_uses_the_two_name_fields_verbatim() {
    let key = TestKey::derive(TestCurve::P256, b"holder");
    let common = "OTHER,VALUE,00000000000";
    let person = certificate_named(
        &spec(PERSON_SERIAL, PERSON, PERSON, Vec::new()),
        &name_of(&[
            (known::COMMON_NAME, UTF8_STRING, common),
            (known::GIVEN_NAME, UTF8_STRING, "ÕIE  Liis-Anne"),
            (known::SURNAME, UTF8_STRING, "van MÄKI"),
            (known::SERIAL_NUMBER, PRINTABLE_STRING, IDENTIFIER),
        ]),
        &key,
        &key,
    );
    let identity = SignerIdentity::of(&OwnedCert::from_der(&person).expect("parses"));
    assert_eq!(identity.display_name(), Some("van MÄKI ÕIE  Liis-Anne"));
    assert_eq!(identity.name(), common);
    assert_eq!(
        identity.identifier().map(|id| id.as_str()),
        Some(IDENTIFIER)
    );
}

#[test]
fn a_personal_common_name_is_not_a_fallback_for_unusable_fields() {
    let key = TestKey::derive(TestCurve::P256, b"partial name");
    let label = |attributes: &[(refineid_cms::oid::Oid<'_>, u8, &str)]| {
        let der = certificate_named(
            &spec(PERSON_SERIAL, PERSON, PERSON, Vec::new()),
            &name_of(attributes),
            &key,
            &key,
        );
        let cert = OwnedCert::from_der(&der).expect("parses");
        cert.view().subject.signer_display_name()
    };
    let cn = (known::COMMON_NAME, UTF8_STRING, PERSON);
    let organization = (ORGANIZATION_NAME, UTF8_STRING, ORGANISATION);
    assert_eq!(
        label(&[cn, (known::SURNAME, UTF8_STRING, SURNAME)]).as_deref(),
        Some(SURNAME)
    );
    assert_eq!(
        label(&[cn, (known::GIVEN_NAME, UTF8_STRING, GIVEN)]).as_deref(),
        Some(GIVEN)
    );
    assert_eq!(label(&[cn, (known::SURNAME, UTF8_STRING, "  ")]), None);
    assert_eq!(label(&[cn, (known::GIVEN_NAME, UTF8_STRING, "A\nB")]), None);
    assert_eq!(
        label(&[cn, (known::SERIAL_NUMBER, PRINTABLE_STRING, IDENTIFIER)]),
        None
    );
    assert_eq!(label(&[organization]).as_deref(), Some(ORGANISATION));
    let service = (known::COMMON_NAME, UTF8_STRING, DIRECT_SIGNER);
    assert_eq!(
        label(&[service, organization]).as_deref(),
        Some(DIRECT_SIGNER)
    );
}

/// The universal tag of `IA5String` (X.680 sec.8.4, Table 1).
const IA5_STRING: u8 = 0x16;

/// `domainComponent` (RFC 4519 sec.2.4), an `IA5String`.
const DOMAIN_COMPONENT: refineid_cms::oid::Oid<'static> = refineid_cms::oid::Oid::const_new(
    ::const_oid::ObjectIdentifier::new_unwrap("0.9.2342.19200300.100.1.25").as_bytes(),
);

/// A subject of `domainComponent` values only renders them as text
/// under their short name `DC` (RFC 4514 sec.3), not as `#` hex.
#[test]
fn domain_components_render_as_text() {
    let key = TestKey::derive(TestCurve::P256, b"person");
    let certificate = certificate_named(
        &spec(PERSON_SERIAL, PERSON, PERSON, Vec::new()),
        &name_of(&[
            (DOMAIN_COMPONENT, IA5_STRING, "org"),
            (DOMAIN_COMPONENT, IA5_STRING, "example"),
        ]),
        &key,
        &key,
    );
    let identity = SignerIdentity::of(&OwnedCert::from_der(&certificate).expect("parses"));
    assert_eq!(identity.name(), "DC=example,DC=org");
    assert_eq!(identity.display_name(), None);
}

/// `organizationName` (X.520, RFC 4519 sec.2.19).
const ORGANIZATION_NAME: refineid_cms::oid::Oid<'static> = refineid_cms::oid::Oid::const_new(
    ::const_oid::ObjectIdentifier::new_unwrap("2.5.4.10").as_bytes(),
);

/// An `AlgorithmIdentifier` of `oid`, with NULL parameters when `null`.
fn algorithm(oid: refineid_cms::oid::Oid<'_>, null: bool) -> Vec<u8> {
    let mut body = tlv(OBJECT_IDENTIFIER, oid.as_bytes());
    if null {
        body.extend_from_slice(&tlv(NULL, &[]));
    }
    tlv(SEQUENCE, &body)
}

#[test]
fn rsa_algorithm_parameters_may_be_null_or_absent() {
    let world = World::new();
    for (digest_null, signature_null) in [(true, true), (false, false), (true, false)] {
        let report = world
            .verify(world.foreign_pdf(Signer::Rsa, &[], |parts| {
                parts.digest_algorithm = algorithm(known::SHA256, digest_null);
                parts.signature_algorithm = Some(algorithm(known::SHA256_WITH_RSA, signature_null));
            }))
            .expect("report");
        let signature = only(&report);
        assert!(signature.document_intact());
        assert!(
            signature.cryptographic_signature_valid(),
            "{digest_null} {signature_null}"
        );
    }
}

#[test]
fn the_bare_ec_public_key_identifier_takes_the_digest_algorithm() {
    let world = World::new();
    let report = world
        .verify(world.foreign_pdf(Signer::Direct, &[], |parts| {
            parts.signature_algorithm = Some(algorithm(known::EC_PUBLIC_KEY, false));
        }))
        .expect("report");
    assert!(only(&report).cryptographic_signature_valid());
}

#[test]
fn a_disagreeing_signature_algorithm_is_refused() {
    let world = World::new();
    let report = world
        .verify(world.foreign_pdf(Signer::Direct, &[], |parts| {
            parts.signature_algorithm = Some(algorithm(known::ECDSA_WITH_SHA384, false));
        }))
        .expect("report");
    let [row] = exactly(report.rows(), "one signature");
    assert!(matches!(
        row.outcome(),
        SignatureOutcome::Unsupported {
            reason: UnsupportedSignature::Cms(CadesReadError::Cms(CmsError::AlgorithmMismatch)),
            ..
        }
    ));
    assert!(!report.is_valid());

    // An RSA scheme over an EC key verifies nothing.
    let report = world
        .verify(world.foreign_pdf(Signer::Direct, &[], |parts| {
            parts.signature_algorithm = Some(algorithm(known::SHA256_WITH_RSA, true));
        }))
        .expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(!signature.cryptographic_signature_valid());
}

#[test]
fn an_ecdsa_identifier_with_null_parameters_is_refused() {
    let world = World::new();
    let report = world
        .verify(world.foreign_pdf(Signer::Direct, &[], |parts| {
            parts.signature_algorithm = Some(algorithm(known::ECDSA_WITH_SHA256, true));
        }))
        .expect("report");
    let [row] = exactly(report.rows(), "one signature");
    assert!(matches!(
        row.outcome(),
        SignatureOutcome::Unsupported {
            reason: UnsupportedSignature::Cms(CadesReadError::Cms(CmsError::AlgorithmParameters)),
            ..
        }
    ));
}

#[test]
fn a_signature_timestamp_verifies_under_its_own_imprint_algorithm() {
    let world = World::new();
    for algorithm in [
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha384,
        DigestAlgorithm::Sha512,
    ] {
        let report = world
            .verify(
                world.foreign_timestamped_pdf(algorithm, |signature| algorithm.digest(signature)),
            )
            .expect("report");
        let signature = only(&report);
        assert_eq!(signature.proof_of_existence(), Some(day(STAMPED)));
        assert_eq!(signature.verdict(), UNCONFIRMED_REVOCATION);
    }
}

#[test]
fn a_sha_512_imprint_verifies_and_a_wrong_length_imprint_is_refused() {
    let world = World::new();
    let sha512 = world.foreign_timestamped_pdf(DigestAlgorithm::Sha512, |signature| {
        DigestAlgorithm::Sha512.digest(signature)
    });
    let report = world.verify(sha512).expect("report");
    let signature = only(&report);
    assert_eq!(
        kinds(signature.timestamps()),
        [Kind::Anchored(day(STAMPED))]
    );
    assert_eq!(signature.proof_of_existence(), Some(day(STAMPED)));
    assert_eq!(signature.verdict(), UNCONFIRMED_REVOCATION);

    // A SHA-256 imprint of SHA-512 length.
    let wrong_length = world.foreign_timestamped_pdf(DigestAlgorithm::Sha256, |signature| {
        DigestAlgorithm::Sha512.digest(signature)
    });
    let report = world.verify(wrong_length).expect("report");
    let signature = only(&report);
    assert!(signature.cryptographic_signature_valid());
    assert!(matches!(
        signature.timestamps(),
        [TimestampReport::Invalid {
            error: TimestampError::Malformed(_),
            ..
        }]
    ));
    assert_eq!(signature.proof_of_existence(), None);
    assert_eq!(
        signature.verdict(),
        UNCONFIRMED_REVOCATION,
        "a timestamp that fails decides nothing"
    );
}

#[test]
fn a_sha_512_pades_signature_verifies_under_ecdsa_and_rsa() {
    let world = World::new();
    for (signer, scheme) in [
        (Signer::Direct, known::ECDSA_WITH_SHA512),
        (Signer::Rsa, known::SHA512_WITH_RSA),
    ] {
        let (key, der) = world.signer(signer);
        let placeholder = prepare(
            &minimal_pdf(),
            &SignatureMetadata::default(),
            DEFAULT_SIGNATURE_CAPACITY,
        )
        .expect("prepares");
        let content = placeholder.signed_octets();
        let mut attributes = content_attributes(known::DATA, HashAlgorithm::Sha512, &content);
        attributes.push(signing_certificate_v2(der));
        let signed = attribute_set(&attributes);
        let mut parts = CmsParts::detached(key, der, &content);
        parts.digest_algorithm = algorithm(known::SHA512, false);
        parts.signature_algorithm = Some(algorithm(scheme, signer == Signer::Rsa));
        parts.signature = Some(key.sign_with(HashAlgorithm::Sha512, &signed));
        parts.signed_attributes = Some(signed);
        let pdf = placeholder.finish(&cms(&parts)).expect("the CMS fits");
        let report = world.verify(pdf).expect("report");
        let signature = only(&report);
        assert!(signature.document_intact(), "{signer:?}");
        assert!(signature.cryptographic_signature_valid(), "{signer:?}");
        assert_eq!(signature.verdict(), UNCONFIRMED_REVOCATION, "{signer:?}");
    }
    assert_eq!(DigestAlgorithm::from_oid(known::SHA1), None);
}

#[test]
fn a_signature_timestamp_over_other_bytes_is_invalid() {
    let world = World::new();
    let report = world
        .verify(
            world.foreign_timestamped_pdf(DigestAlgorithm::Sha256, |_signature| {
                DigestAlgorithm::Sha256.digest(NOTE)
            }),
        )
        .expect("report");
    let signature = only(&report);
    assert!(matches!(
        signature.timestamps(),
        [TimestampReport::Invalid {
            error: TimestampError::ImprintMismatch,
            claimed_time: Some(_),
        }]
    ));
    assert!(signature.cryptographic_signature_valid());
    assert_eq!(signature.proof_of_existence(), None);
    assert_eq!(
        signature.verdict(),
        UNCONFIRMED_REVOCATION,
        "a timestamp that fails decides nothing"
    );
}
/// The content-type signed attribute is mandatory and names `id-data`
/// (RFC 5652 sec.5.3, `ETSI EN 319 122-1` clause 5.1.1): absent, the
/// CMS border refuses the structure; another type is not valid.
#[test]
fn the_content_type_attribute_must_name_data() {
    let world = World::new();
    let pdf = world.foreign_pdf(Signer::Direct, &[], |parts| {
        let attributes = parts.signed_attributes.clone().expect("signed attributes");
        // Re-sign over the attributes with the content type renamed.
        let renamed = attribute_set(&{
            let digest = attribute_from(&attributes, known::MESSAGE_DIGEST);
            vec![
                attribute(
                    known::CONTENT_TYPE,
                    &tlv(OBJECT_IDENTIFIER, known::TST_INFO.as_bytes()),
                ),
                digest,
                signing_certificate_v2(&world.direct_signer),
            ]
        });
        parts.econtent_type = known::TST_INFO;
        parts.signed_attributes = Some(renamed);
    });
    let report = world.verify(pdf).expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(!signature.cryptographic_signature_valid());

    let pdf = world.foreign_pdf(Signer::Direct, &[], |parts| {
        let attributes = parts.signed_attributes.clone().expect("signed attributes");
        parts.signed_attributes = Some(attribute_set(&[
            attribute_from(&attributes, known::MESSAGE_DIGEST),
            signing_certificate_v2(&world.direct_signer),
        ]));
    });
    let report = world.verify(pdf).expect("report");
    let [row] = exactly(report.rows(), "one signature");
    assert!(matches!(
        row.outcome(),
        SignatureOutcome::Unsupported {
            reason: UnsupportedSignature::Cms(CadesReadError::Cms(CmsError::UnexpectedStructure(
                _
            ))),
            ..
        }
    ));
}

/// The complete `Attribute` of type `oid` in the DER `SET OF Attribute`
/// `attributes`.
fn attribute_from(attributes: &[u8], oid: refineid_cms::oid::Oid<'_>) -> Vec<u8> {
    let set = crate::ber::BerTlvAny::parse(attributes).expect("a SET");
    let mut rest = set.value();
    let mut found = None;
    while !rest.is_empty() {
        let attribute = crate::ber::BerTlvAny::parse(rest).expect("an Attribute");
        let (der, tail) = rest.split_at(attribute.size());
        let mut fields = crate::ber::BerTlvIter::new(attribute.value());
        let attribute_oid = fields.next().expect("a type").expect("a TLV");
        if attribute_oid.value() == oid.as_bytes() {
            found = Some(der.to_vec());
            break;
        }
        rest = tail;
    }
    found.expect("the attribute is present")
}
