// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{DetachedCms, decode_digest, prepare_parts};
use crate::error::TransactionError;
use crate::purpose::KeyAlgorithm;
use crate::test_support::{mint_certificate, mint_certificate_serial};
use refineid_digest::{HashAlg, SHA256_LEN};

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

/// A SHA-256 digest over the minted leaf builds attributes and a
/// SignedData carrying the signature.
#[test]
fn happy_path_builds_signed_data() {
    let minted = mint_certificate();
    let digest = refineid_digest::Sha256::of(b"document").into_bytes();
    assert_eq!(digest.len(), SHA256_LEN);
    let prepared = prepare(
        &digest,
        &[minted.der],
        HashAlg::Sha256,
        KeyAlgorithm::Rsa,
        SIGNED_AT,
    )
    .expect("prepares");
    assert!(!prepared.signed_attributes().expect("attributes").is_empty());
    let signed = prepared
        .encode_signed_data(b"card-signature")
        .expect("assembles");
    // The finished value parses as CMS SignedData.
    refineid_cms::signed_data::SignedData::parse(&signed).expect("parses as SignedData");
    assert!(
        signed
            .windows(b"card-signature".len())
            .any(|window| window == b"card-signature")
    );
}

/// The ECDSA form converts the raw pair and keeps the RSA form
/// byte-identical.
#[test]
fn ecdsa_signs_der_rsa_signs_raw() {
    use p256::ecdsa::signature::Signer as _;
    let minted = mint_certificate();
    let digest = refineid_digest::Sha256::of(b"document").into_bytes();
    let chain = [minted.der];
    let prepared = prepare(
        &digest,
        &chain,
        HashAlg::Sha256,
        KeyAlgorithm::Ecdsa,
        SIGNED_AT,
    )
    .expect("prepares");
    let signature: p256::ecdsa::Signature = minted
        .key
        .sign(&prepared.signed_attributes().expect("attributes"));
    let signed = prepared
        .encode_signed_data(signature.to_bytes().as_slice())
        .expect("assembles");
    let parsed_cms =
        refineid_cms::signed_data::SignedData::parse(&signed).expect("parses as SignedData");
    let leaf_cert = refineid_cms::x509::Certificate::from_der(&chain[0]).expect("leaf parses");
    parsed_cms
        .verify_detached(leaf_cert.spki, b"document")
        .expect("detached CMS signature verifies");
    let high_serial = mint_certificate_serial(HIGH_BIT_SERIAL);
    let high_prepared = prepare(
        &digest,
        std::slice::from_ref(&high_serial.der),
        HashAlg::Sha256,
        KeyAlgorithm::Ecdsa,
        SIGNED_AT,
    )
    .expect("prepares high-bit serial leaf");
    let high_sig: p256::ecdsa::Signature = high_serial
        .key
        .sign(&high_prepared.signed_attributes().expect("attributes"));
    let high_signed = high_prepared
        .encode_signed_data(high_sig.to_bytes().as_slice())
        .expect("assembles high-bit serial SignedData");
    let high_leaf =
        refineid_cms::x509::Certificate::from_der(&high_serial.der).expect("leaf parses");
    assert_eq!(high_leaf.serial_der.as_bytes(), [0, HIGH_BIT_SERIAL]);
    let high_cms = refineid_cms::signed_data::SignedData::parse(&high_signed)
        .expect("high-bit serial CMS parses");
    high_cms
        .verify_detached(high_leaf.spki, b"document")
        .expect("high-bit serial SignerIdentifier round-trips");
    let prepared = prepare(
        &digest,
        &chain,
        HashAlg::Sha256,
        KeyAlgorithm::Rsa,
        SIGNED_AT,
    )
    .expect("prepares");
    let signed = prepared
        .encode_signed_data(b"card-signature")
        .expect("assembles");
    assert!(
        signed
            .windows(b"card-signature".len())
            .any(|window| window == b"card-signature")
    );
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
