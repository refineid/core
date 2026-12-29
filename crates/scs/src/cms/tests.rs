// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{DetachedCms, decode_digest, prepare_parts};
use crate::error::TransactionError;
use crate::purpose::KeyAlgorithm;
use crate::test_support::{mint_certificate, mint_certificate_serial};
use refineid_digest::HashAlg;

fn prepare(
    digest: &[u8],
    certificates: &[Vec<u8>],
    hash: HashAlg,
    key: KeyAlgorithm,
    time: i64,
) -> Result<DetachedCms, TransactionError> {
    let chain = certificates
        .iter()
        .map(|der| {
            refineid_cms::x509::OwnedCert::from_der(der)
                .map_err(|_| TransactionError::bad_request("invalid test certificate"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (leaf, issuers) = chain
        .split_first()
        .ok_or_else(|| TransactionError::bad_request("missing test certificate"))?;
    prepare_parts(decode_digest(hash, digest)?, leaf, issuers, key, time)
}

#[test]
fn rapp_execute_cms_hashes_the_canonical_three_attribute_set() {
    use crate::der;
    use refineid_cms::oid::known;

    // RAPP §9.5, request-scs-execute-cms in the independent operation corpus.
    // The synthetic leaf is opaque input to the certificate hash only.
    const EXPECTED_SHA384: &str =
        "PX2GZm3J61CnlCWhU44jfZnmpFVWNrJfCvnRxty/ZCBz8kXFckoydh8mEXYcgm/N";
    let hash = HashAlg::Sha384;
    let document = hash.digest(b"synthetic document");
    let leaf = hash.digest(b"synthetic qualified leaf");
    let content_type = der::oid(known::DATA.as_bytes()).expect("id-data");
    let message_digest = der::octet_string(document.as_bytes()).expect("document digest");
    let certificate = super::signing_certificate_v2(leaf).expect("SigningCertificateV2");
    let attributes = der::set(&[
        &super::attribute(known::SIGNING_CERTIFICATE_V2.as_bytes(), &certificate).expect("leaf"),
        &super::attribute(known::CONTENT_TYPE.as_bytes(), &content_type).expect("content type"),
        &super::attribute(known::MESSAGE_DIGEST.as_bytes(), &message_digest).expect("digest"),
    ])
    .expect("signed attributes");
    assert_eq!(
        crate::base64::encode(hash.digest(&attributes).as_bytes()),
        EXPECTED_SHA384
    );
}

#[test]
fn supplied_digest_keeps_its_algorithm_and_rejects_wrong_width() {
    for hash in [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512] {
        let expected = hash.digest(b"consent");
        assert_eq!(
            decode_digest(hash, expected.as_bytes()).expect("width"),
            expected
        );
        assert!(decode_digest(hash, &[]).is_err());
    }
}

#[test]
fn refuse_a_malformed_issuer_before_requesting_a_signature() {
    let minted = mint_certificate();
    let digest = HashAlg::Sha256.digest(b"document");
    assert!(
        prepare(
            digest.as_bytes(),
            &[minted.der, vec![0]],
            HashAlg::Sha256,
            KeyAlgorithm::Rsa,
            SIGNED_AT
        )
        .is_err()
    );
}

/// Unix seconds of 2023-11-14T22:13:20Z.
const SIGNED_AT: i64 = 1_700_000_000;

/// High-bit serial byte requiring a DER sign-padding octet.
const HIGH_BIT_SERIAL: u8 = u8::MAX;

/// Exercise the production reader and encoder together. A high-bit
/// serial must retain its INTEGER sign padding for either algorithm.
#[test]
fn detached_cms_verifies_for_rsa_and_p384_with_high_bit_serial() {
    use crate::{
        SignPurpose, reader::ScsReader, test_support::ScriptedBackend,
        transaction::AgreedTransaction,
    };
    const ORIGIN: &str = "https://example.com";
    const DOCUMENT: &[u8] = b"document";
    for algorithm in [KeyAlgorithm::Rsa, KeyAlgorithm::Ecdsa] {
        let backend = ScriptedBackend::with_serial(algorithm, HIGH_BIT_SERIAL);
        let selected =
            ScsReader::begin(&backend, SignPurpose::Qualified, ORIGIN).expect("selection");
        let state = AgreedTransaction::new(
            zeroize::Zeroizing::new([0; crate::values::TRANSACTION_KEY_LENGTH]),
            ORIGIN.to_owned(),
            SignPurpose::Qualified,
            String::new(),
            selected.fingerprint(),
        );
        let reader = ScsReader::resume(&backend, &state).expect("same signer");
        let digest = HashAlg::Sha256.digest(DOCUMENT);
        let plan = super::prepare_typed(digest, &reader, SIGNED_AT).expect("prepared");
        let attributes = plan.signed_attributes().expect("signed attributes");
        let signed = plan.signed_data(&reader).expect("verified reply");
        let leaf = reader.leaf().view();
        assert_eq!(leaf.serial_der.as_bytes(), [0, HIGH_BIT_SERIAL]);
        let calls = backend.signed();
        assert_eq!(calls.len(), 1);
        let call = calls.first().expect("single signature");
        assert_eq!(call.data, attributes);
        if algorithm == KeyAlgorithm::Rsa {
            assert!(
                signed
                    .windows(call.signature.len())
                    .any(|window| window == call.signature)
            );
        }
        let cms = refineid_cms::signed_data::SignedData::parse(&signed).expect("parse CMS");
        cms.verify_detached(leaf.spki, DOCUMENT)
            .expect("verify detached CMS");
    }
}

/// Wrong digests, unknown hashes, and missing leaves are refused.
#[test]
fn deviations_are_refused() {
    let minted = mint_certificate();
    assert!(
        prepare(
            b"short",
            std::slice::from_ref(&minted.der),
            HashAlg::Sha256,
            KeyAlgorithm::Rsa,
            SIGNED_AT
        )
        .is_err()
    );
    let digest = refineid_digest::Sha256::of(b"document").into_bytes();
    assert!(prepare(&digest, &[], HashAlg::Sha256, KeyAlgorithm::Rsa, SIGNED_AT).is_err());
    assert!(
        prepare(
            &digest,
            &[b"not-a-cert".to_vec()],
            HashAlg::Sha256,
            KeyAlgorithm::Rsa,
            SIGNED_AT
        )
        .is_err()
    );
    let zero_serial = mint_certificate_serial(0);
    assert!(
        prepare(
            &digest,
            std::slice::from_ref(&zero_serial.der),
            HashAlg::Sha256,
            KeyAlgorithm::Ecdsa,
            SIGNED_AT
        )
        .is_err()
    );
}
