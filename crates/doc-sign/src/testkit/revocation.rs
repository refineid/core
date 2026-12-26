// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synthetic CRL, OCSP, and revocation-extension fixtures.

use super::TOKEN_SERIAL;
use crate::cades::DigestAlgorithm;
use crate::crl::CrlReason;
use crate::ocsp::{IssuerKeyHash, IssuerNameHash};
use refineid_cms::oid::known;
use refineid_cms::testkit::{
    CONTEXT_0, CONTEXT_0_PRIMITIVE, CONTEXT_1, CONTEXT_2, ENUMERATED, INTEGER, NULL,
    OBJECT_IDENTIFIER, OCTET_STRING, SEQUENCE, TestKey, extended_key_usage, extension,
    generalized_time, name, positive_integer, signed, signed_body, tlv, utc_time,
};
use refineid_cms::x509::{DateTime, OwnedCert, SpkiDer};

/// CRL `Version` v2, encoded as INTEGER 1 (RFC 5280 sec.5.1).
pub const CRL_VERSION_2: u8 = 0x01;
/// `OCSPResponseStatus` successful (RFC 6960 sec.4.2.1).
pub const OCSP_SUCCESSFUL: u8 = 0x00;

/// The `GeneralName` choice `uniformResourceIdentifier` (RFC 5280
/// sec.4.2.1.6).
const GENERAL_NAME_URI_CHOICE: u8 = 6;
/// `uniformResourceIdentifier [6] IA5String`, implicitly tagged.
const GENERAL_NAME_URI: u8 = CONTEXT_0_PRIMITIVE | GENERAL_NAME_URI_CHOICE;

/// The extensions of a delegated OCSP responder (RFC 6960
/// sec.4.2.2.2): critical EKU `id-kp-OCSPSigning`, and the
/// non-critical `id-pkix-ocsp-nocheck` holding DER NULL when
/// `no_check` is set (sec.4.2.2.2.1).
#[must_use]
pub fn ocsp_responder_extensions(no_check: bool) -> Vec<Vec<u8>> {
    let mut extensions = vec![extended_key_usage(known::KP_OCSP_SIGNING)];
    if no_check {
        extensions.push(extension(known::OCSP_NO_CHECK, false, &tlv(NULL, &[])));
    }
    extensions
}

/// A CRL from `issuer`, listing `revoked` serials as revoked on
/// `revoked_on`, carrying `cRLNumber` and `authorityKeyIdentifier`
/// (RFC 5280 sec.5.2.1, sec.5.2.3).
#[must_use]
pub fn crl(
    issuer: &str,
    issuer_key: &TestKey,
    this_update: DateTime,
    next_update: Option<DateTime>,
    revoked: &[u8],
    revoked_on: DateTime,
) -> Vec<u8> {
    crl_with_reason(
        issuer,
        issuer_key,
        this_update,
        next_update,
        revoked,
        revoked_on,
        None,
    )
}

/// As [`crl`], each entry carrying the `reasonCode` `reason` when given
/// (RFC 5280 sec.5.3.1).
#[must_use]
pub fn crl_with_reason(
    issuer: &str,
    issuer_key: &TestKey,
    this_update: DateTime,
    next_update: Option<DateTime>,
    revoked: &[u8],
    revoked_on: DateTime,
    reason: Option<CrlReason>,
) -> Vec<u8> {
    signed(
        &tbs_cert_list_with_reason(
            issuer,
            issuer_key,
            this_update,
            next_update,
            revoked,
            revoked_on,
            reason,
        ),
        issuer_key,
    )
}

/// The `TBSCertList` of [`crl`].
#[must_use]
pub fn tbs_cert_list(
    issuer: &str,
    issuer_key: &TestKey,
    this_update: DateTime,
    next_update: Option<DateTime>,
    revoked: &[u8],
    revoked_on: DateTime,
) -> Vec<u8> {
    tbs_cert_list_with_reason(
        issuer,
        issuer_key,
        this_update,
        next_update,
        revoked,
        revoked_on,
        None,
    )
}

/// The `TBSCertList` of [`crl_with_reason`].
#[must_use]
pub fn tbs_cert_list_with_reason(
    issuer: &str,
    issuer_key: &TestKey,
    this_update: DateTime,
    next_update: Option<DateTime>,
    revoked: &[u8],
    revoked_on: DateTime,
    reason: Option<CrlReason>,
) -> Vec<u8> {
    let mut tbs = tlv(INTEGER, &[CRL_VERSION_2]);
    tbs.extend_from_slice(&issuer_key.algorithm_identifier());
    tbs.extend_from_slice(&name(issuer));
    tbs.extend_from_slice(&utc_time(this_update));
    if let Some(next_update) = next_update {
        tbs.extend_from_slice(&utc_time(next_update));
    }
    if !revoked.is_empty() {
        let mut entries = Vec::new();
        for serial in revoked {
            let mut entry = positive_integer(&[*serial]);
            entry.extend_from_slice(&utc_time(revoked_on));
            if let Some(reason) = reason {
                entry.extend_from_slice(&tlv(
                    SEQUENCE,
                    &extension(known::CRL_REASON, false, &tlv(ENUMERATED, &[reason.code()])),
                ));
            }
            entries.extend_from_slice(&tlv(SEQUENCE, &entry));
        }
        tbs.extend_from_slice(&tlv(SEQUENCE, &entries));
    }
    let spki = issuer_key.spki();
    let key = SpkiDer::try_from(spki.as_slice()).expect("kit SPKI parses");
    let key_identifier = tlv(
        CONTEXT_0_PRIMITIVE,
        &crate::digest::Sha1::of(key.subject_public_key_bits()).into_bytes(),
    );
    let mut extensions = extension(
        crate::oids::CRL_NUMBER,
        false,
        &positive_integer(&[TOKEN_SERIAL]),
    );
    extensions.extend_from_slice(&extension(
        crate::oids::AUTHORITY_KEY_IDENTIFIER,
        false,
        &tlv(SEQUENCE, &key_identifier),
    ));
    tbs.extend_from_slice(&tlv(CONTEXT_0, &tlv(SEQUENCE, &extensions)));
    tlv(SEQUENCE, &tbs)
}

/// How a fixture OCSP response names its signer (RFC 6960 sec.4.2.1).
#[derive(Debug, Clone, Copy)]
pub enum ResponderName<'a> {
    /// `byName`: the responder's subject common name.
    ByName(&'a str),
    /// `byKey`: the SHA-1 of this key's subject public key.
    ByKey(&'a TestKey),
}

/// What one OCSP response says.
#[derive(Debug, Clone)]
pub struct OcspSpec<'a> {
    /// The key that signs the response.
    pub responder_key: &'a TestKey,
    /// The responder identity the response carries.
    pub responder: ResponderName<'a>,
    /// The issuer of the certificate asked about.
    pub issuer: &'a OwnedCert,
    /// Serial of the certificate asked about.
    pub serial: u8,
    /// `Some(revocation time)` for a revoked answer, `None` for good.
    pub revoked: Option<DateTime>,
    /// The `revocationReason` of a revoked answer, when it gives one.
    pub revocation_reason: Option<CrlReason>,
    /// `producedAt`.
    pub produced_at: DateTime,
    /// `thisUpdate`.
    pub this_update: DateTime,
    /// `nextUpdate`.
    pub next_update: Option<DateTime>,
    /// Certificates carried in `BasicOCSPResponse.certs`.
    pub embedded: Vec<Vec<u8>>,
    /// The `CertID.hashAlgorithm` the response names its certificate
    /// under.
    pub cert_id: CertIdAlgorithm,
    /// Complete `Extension` encodings of `responseExtensions`; none
    /// writes no field.
    pub response_extensions: Vec<Vec<u8>>,
}

/// A `CertID.hashAlgorithm` a fixture response uses (RFC 6960
/// sec.4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertIdAlgorithm {
    /// SHA-1, written with NULL parameters as requests write it.
    Sha1,
    /// SHA-256, parameters absent.
    Sha256,
}

/// A successful `OCSPResponse` (RFC 6960 sec.4.2.1).
#[must_use]
pub fn ocsp_response(spec: &OcspSpec<'_>) -> Vec<u8> {
    let issuer = spec.issuer.view();
    let mut cert_id = match spec.cert_id {
        CertIdAlgorithm::Sha1 => {
            let mut hash_algorithm = tlv(OBJECT_IDENTIFIER, known::SHA1.as_bytes());
            hash_algorithm.extend_from_slice(&tlv(NULL, &[]));
            let mut cert_id = tlv(SEQUENCE, &hash_algorithm);
            cert_id.extend_from_slice(&tlv(
                OCTET_STRING,
                &IssuerNameHash::from_name(issuer.subject).as_bytes(),
            ));
            cert_id.extend_from_slice(&tlv(
                OCTET_STRING,
                &IssuerKeyHash::from_subject_public_key(&issuer.spki).as_bytes(),
            ));
            cert_id
        }
        CertIdAlgorithm::Sha256 => {
            let mut cert_id = DigestAlgorithm::Sha256.algorithm_identifier();
            cert_id.extend_from_slice(&tlv(
                OCTET_STRING,
                &DigestAlgorithm::Sha256.digest(&issuer.subject.to_der()),
            ));
            cert_id.extend_from_slice(&tlv(
                OCTET_STRING,
                &DigestAlgorithm::Sha256.digest(issuer.spki.subject_public_key_bits()),
            ));
            cert_id
        }
    };
    cert_id.extend_from_slice(&positive_integer(&[spec.serial]));

    let mut single = tlv(SEQUENCE, &cert_id);
    match spec.revoked {
        None => single.extend_from_slice(&tlv(CONTEXT_0_PRIMITIVE, &[])),
        Some(at) => {
            let mut revoked_info = generalized_time(at);
            if let Some(reason) = spec.revocation_reason {
                revoked_info.extend_from_slice(&tlv(CONTEXT_0, &tlv(ENUMERATED, &[reason.code()])));
            }
            single.extend_from_slice(&tlv(CONTEXT_1, &revoked_info));
        }
    }
    single.extend_from_slice(&generalized_time(spec.this_update));
    if let Some(next_update) = spec.next_update {
        single.extend_from_slice(&tlv(CONTEXT_0, &generalized_time(next_update)));
    }

    let mut response_data = match spec.responder {
        ResponderName::ByName(common_name) => tlv(CONTEXT_1, &name(common_name)),
        ResponderName::ByKey(key) => {
            let spki = key.spki();
            let typed = SpkiDer::try_from(spki.as_slice()).expect("kit SPKI parses");
            tlv(
                CONTEXT_2,
                &tlv(
                    OCTET_STRING,
                    &IssuerKeyHash::from_subject_public_key(&typed).as_bytes(),
                ),
            )
        }
    };
    response_data.extend_from_slice(&generalized_time(spec.produced_at));
    response_data.extend_from_slice(&tlv(SEQUENCE, &tlv(SEQUENCE, &single)));
    if !spec.response_extensions.is_empty() {
        response_data.extend_from_slice(&tlv(
            CONTEXT_1,
            &tlv(SEQUENCE, &spec.response_extensions.concat()),
        ));
    }
    let mut basic = signed_body(&tlv(SEQUENCE, &response_data), spec.responder_key);
    if !spec.embedded.is_empty() {
        basic.extend_from_slice(&tlv(CONTEXT_0, &tlv(SEQUENCE, &spec.embedded.concat())));
    }

    let mut response_bytes = tlv(OBJECT_IDENTIFIER, known::BASIC_OCSP_RESPONSE.as_bytes());
    response_bytes.extend_from_slice(&tlv(OCTET_STRING, &tlv(SEQUENCE, &basic)));
    let mut response = tlv(ENUMERATED, &[OCSP_SUCCESSFUL]);
    response.extend_from_slice(&tlv(CONTEXT_0, &tlv(SEQUENCE, &response_bytes)));
    tlv(SEQUENCE, &response)
}

/// The `RevocationInfoChoice` carrying the `OCSPResponse` `response`
/// (RFC 5940 sec.4.1): `other` with `id-ri-ocsp-response`.
#[must_use]
pub fn ocsp_revocation_info(response: &[u8]) -> Vec<u8> {
    let mut other = tlv(
        OBJECT_IDENTIFIER,
        known::OCSP_RESPONSE_REVOCATION_INFO.as_bytes(),
    );
    other.extend_from_slice(response);
    tlv(CONTEXT_1, &other)
}

/// An `authorityInfoAccess` extension naming `urls` as OCSP responders
/// (RFC 5280 sec.4.2.2.1).
#[must_use]
pub fn ocsp_access(urls: &[&str]) -> Vec<u8> {
    let mut descriptions = Vec::new();
    for url in urls {
        let mut description = tlv(OBJECT_IDENTIFIER, known::AD_OCSP.as_bytes());
        description.extend_from_slice(&tlv(GENERAL_NAME_URI, url.as_bytes()));
        descriptions.extend_from_slice(&tlv(SEQUENCE, &description));
    }
    extension(
        known::AUTHORITY_INFO_ACCESS,
        false,
        &tlv(SEQUENCE, &descriptions),
    )
}

/// A `cRLDistributionPoints` extension naming `urls`, one distribution
/// point each, by `fullName` (RFC 5280 sec.4.2.1.13).
#[must_use]
pub fn crl_distribution_points(urls: &[&str]) -> Vec<u8> {
    let mut points = Vec::new();
    for url in urls {
        let full_name = tlv(CONTEXT_0, &tlv(GENERAL_NAME_URI, url.as_bytes()));
        points.extend_from_slice(&tlv(SEQUENCE, &tlv(CONTEXT_0, &full_name)));
    }
    extension(
        known::CRL_DISTRIBUTION_POINTS,
        false,
        &tlv(SEQUENCE, &points),
    )
}
