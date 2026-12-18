// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synthetic RFC 3161 timestamp token and CAdES attribute fixtures.

use super::TOKEN_SERIAL;
use crate::cades::DigestAlgorithm;
use refineid_cms::oid::{Oid, known};
use refineid_cms::testkit::{
    CmsParts, INTEGER, OBJECT_IDENTIFIER, OCTET_STRING, SEQUENCE, TestKey, attribute,
    attribute_set, cms, content_attributes, generalized_time, positive_integer, tlv,
};
use refineid_cms::x509::DateTime;

/// `TSTInfo` version 1 (RFC 3161 sec.2.4.2).
pub const TST_INFO_VERSION: u8 = 0x01;
/// A TSA policy under the documentation enterprise number 32473
/// (RFC 5612).
pub const TEST_POLICY: Oid<'static> =
    Oid::const_new(const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.1").as_bytes());

/// An RFC 3161 token from the TSA certificate `tsa`, generated at
/// `generated`, whose `messageImprint` is `imprint` under `algorithm`.
/// The imprint is written as given, so a test can make its length
/// disagree with its algorithm.
#[must_use]
pub fn timestamp_token(
    tsa: &[u8],
    tsa_key: &TestKey,
    algorithm: DigestAlgorithm,
    imprint: &[u8],
    generated: DateTime,
) -> Vec<u8> {
    timestamp_token_imprinting(
        tsa,
        tsa_key,
        &algorithm.algorithm_identifier(),
        imprint,
        generated,
        &[],
    )
}

/// As [`timestamp_token`], with the imprint's `AlgorithmIdentifier`
/// written as given, so a test can name an algorithm the verifier
/// refuses, and `revocation_info` (encoded `RevocationInfoChoice`s, see
/// [`super::ocsp_revocation_info`]) in the token's `SignedData.crls`.
#[must_use]
pub fn timestamp_token_imprinting(
    tsa: &[u8],
    tsa_key: &TestKey,
    imprint_algorithm: &[u8],
    imprint: &[u8],
    generated: DateTime,
    revocation_info: &[Vec<u8>],
) -> Vec<u8> {
    timestamp_token_with(
        tsa,
        tsa_key,
        imprint_algorithm,
        imprint,
        generated,
        revocation_info,
        &[],
    )
}

/// As [`timestamp_token_imprinting`], the token's `SignerInfo`
/// carrying `unsigned_attributes` (complete `Attribute` encodings).
fn timestamp_token_with(
    tsa: &[u8],
    tsa_key: &TestKey,
    imprint_algorithm: &[u8],
    imprint: &[u8],
    generated: DateTime,
    revocation_info: &[Vec<u8>],
    unsigned_attributes: &[Vec<u8>],
) -> Vec<u8> {
    let mut message_imprint = imprint_algorithm.to_vec();
    message_imprint.extend_from_slice(&tlv(OCTET_STRING, imprint));
    let mut tst_info = tlv(INTEGER, &[TST_INFO_VERSION]);
    tst_info.extend_from_slice(&tlv(OBJECT_IDENTIFIER, TEST_POLICY.as_bytes()));
    tst_info.extend_from_slice(&tlv(SEQUENCE, &message_imprint));
    tst_info.extend_from_slice(&positive_integer(&[TOKEN_SERIAL]));
    tst_info.extend_from_slice(&generalized_time(generated));
    let tst_info = tlv(SEQUENCE, &tst_info);
    let hash = tsa_key.hash();
    let mut attributes = content_attributes(known::TST_INFO, hash, &tst_info);
    attributes.push(signing_certificate_v2(tsa));
    let mut parts = CmsParts::attached(tsa_key, tsa, &tst_info);
    parts.econtent_type = known::TST_INFO;
    parts.signed_attributes = Some(attribute_set(&attributes));
    parts.revocation_info = revocation_info.to_vec();
    parts.unsigned_attributes = unsigned_attributes.to_vec();
    cms(&parts)
}

/// An `archive-time-stamp-v3` token (`ETSI EN 319 122-1` clause
/// 5.5.3): [`timestamp_token`] over `imprint`, carrying the
/// `ats-hash-index-v3` unsigned attribute holding `hash_index`.
#[must_use]
pub fn archive_timestamp_token(
    tsa: &[u8],
    tsa_key: &TestKey,
    algorithm: DigestAlgorithm,
    imprint: &[u8],
    generated: DateTime,
    hash_index: &[u8],
) -> Vec<u8> {
    archive_timestamp_token_indexed(
        tsa,
        tsa_key,
        algorithm,
        imprint,
        generated,
        &[hash_index.to_vec()],
    )
}

/// As [`archive_timestamp_token`], carrying one `ats-hash-index-v3`
/// attribute for each of `hash_indexes`, so a test can give none or
/// several.
#[must_use]
pub fn archive_timestamp_token_indexed(
    tsa: &[u8],
    tsa_key: &TestKey,
    algorithm: DigestAlgorithm,
    imprint: &[u8],
    generated: DateTime,
    hash_indexes: &[Vec<u8>],
) -> Vec<u8> {
    let attributes: Vec<Vec<u8>> = hash_indexes
        .iter()
        .map(|index| attribute(known::ATS_HASH_INDEX_V3, index))
        .collect();
    timestamp_token_with(
        tsa,
        tsa_key,
        &algorithm.algorithm_identifier(),
        imprint,
        generated,
        &[],
        &attributes,
    )
}

/// An `ATSHashIndexV3` (`ETSI EN 319 122-1` clause 5.5.2) under
/// `algorithm`: the hash of each of `certificates`, of each of
/// `revocation` (complete `RevocationInfoChoice` encodings), and of
/// each of `attribute_values` (an `attrType` encoding followed by one
/// value's).
#[must_use]
pub fn ats_hash_index_v3(
    algorithm: DigestAlgorithm,
    certificates: &[&[u8]],
    revocation: &[&[u8]],
    attribute_values: &[Vec<u8>],
) -> Vec<u8> {
    let hashes = |items: &mut dyn Iterator<Item = &[u8]>| {
        tlv(
            SEQUENCE,
            &items
                .flat_map(|item| tlv(OCTET_STRING, &algorithm.digest(item)))
                .collect::<Vec<u8>>(),
        )
    };
    let mut index = algorithm.algorithm_identifier();
    index.extend_from_slice(&hashes(&mut certificates.iter().copied()));
    index.extend_from_slice(&hashes(&mut revocation.iter().copied()));
    index.extend_from_slice(&hashes(&mut attribute_values.iter().map(Vec::as_slice)));
    tlv(SEQUENCE, &index)
}

/// The ESS `signing-certificate-v2` attribute binding `certificate`:
/// one `ESSCertIDv2` with the DEFAULT SHA-256 hash algorithm left out
/// (RFC 5035 sec.4).
#[must_use]
pub fn signing_certificate_v2(certificate: &[u8]) -> Vec<u8> {
    let ess = tlv(
        SEQUENCE,
        &tlv(
            SEQUENCE,
            &tlv(
                SEQUENCE,
                &tlv(OCTET_STRING, &DigestAlgorithm::Sha256.digest(certificate)),
            ),
        ),
    );
    attribute(known::SIGNING_CERTIFICATE_V2, &ess)
}
