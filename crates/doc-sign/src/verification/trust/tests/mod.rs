// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    AnchorError, AnchorRole, ChainVerdict, GrantedPeriod, MAX_PATH_DEPTH,
    MAX_PATH_SEARCH_VERIFICATIONS, MAX_REVOCATION_VERIFICATIONS, MaterialPool, ResponderIndex,
    Revocation, RevocationBudget, SearchBudget, TrustAnchor, TrustAnchors, When, judge,
};

pub(super) use crate::crl::CrlReason;

pub(super) use crate::testkit::{
    BOOLEAN, CertificateSpec, DER_TRUE, INTEGER, OcspSpec, ResponderName, SEQUENCE, TestCurve,
    TestKey, ca_extensions, certificate, crl, crl_with_reason, day, extension, key_usage,
    ocsp_responder_extensions, ocsp_response, tlv,
};

pub(super) use crate::validation::ValidationMaterial;

pub(super) use crate::verification::CertificationPath;

pub(super) use refineid_cms::oid::known;

pub(super) use refineid_cms::testkit::{KEY_USAGE_CA, KEY_USAGE_CA_UNUSED};

pub(super) use refineid_cms::x509::{DateTime, OwnedCert};

mod part_1;

mod part_2;

mod part_3;

mod part_4;

mod part_5;

mod part_6;

mod helpers;

use helpers::{
    ANSWERED, CROSS_SERIAL, ENDS, FIRST_JUNK_SERIAL, INTERMEDIATE, INTERMEDIATE_SERIAL,
    JUNK_RESPONDER, REVOKED, ROOT, SECOND_ROOT, SIGNER_SERIAL, SUB_INTERMEDIATE_SERIAL, VALIDATED,
    at, spec,
};

/// Root, intermediate and signer, each with its key.
struct Chain {
    /// Root key.
    root_key: TestKey,
    /// Intermediate key.
    intermediate_key: TestKey,
    /// Self-signed root.
    root: Vec<u8>,
    /// Intermediate issued by the root.
    intermediate: Vec<u8>,
    /// Signer issued by the intermediate.
    signer: OwnedCert,
}

impl Chain {
    /// The pool a document carrying the intermediate, plus the
    /// caller's root, gives.
    fn pool(&self) -> MaterialPool {
        let mut pool = MaterialPool::new();
        pool.add_certificate_ders(&[self.intermediate.clone(), self.root.clone()]);
        pool
    }

    /// The chain's pool plus these OCSP answers and CRLs.
    fn pool_with(&self, ocsp_responses: Vec<Vec<u8>>, crls: Vec<Vec<u8>>) -> MaterialPool {
        let mut pool = self.pool();
        pool.add_material(&ValidationMaterial {
            certificates: Vec::new(),
            ocsp_responses,
            crls,
        });
        pool
    }

    /// An OCSP answer about the signer from the intermediate,
    /// produced on `answered`, revoked on [`REVOKED`] when
    /// `revoked`, with `nextUpdate` on `next_update` when given.
    fn ocsp(&self, revoked: bool, answered: u8, next_update: Option<u8>) -> Vec<u8> {
        let issuer = OwnedCert::from_der(&self.intermediate).expect("intermediate parses");
        ocsp_response(&OcspSpec {
            responder_key: &self.intermediate_key,
            responder: ResponderName::ByName(INTERMEDIATE),
            issuer: &issuer,
            serial: SIGNER_SERIAL,
            revoked: revoked.then(|| day(REVOKED)),
            produced_at: day(answered),
            this_update: day(answered),
            next_update: next_update.map(day),
            embedded: Vec::new(),
            cert_id: crate::testkit::CertIdAlgorithm::Sha1,
            revocation_reason: None,
            response_extensions: Vec::new(),
        })
    }

    /// A good answer about the signer, produced on [`ANSWERED`].
    fn good(&self) -> Vec<u8> {
        self.ocsp(false, ANSWERED, Some(ENDS))
    }

    /// An OCSP answer about the intermediate from the root.
    fn intermediate_ocsp(&self, revoked: bool) -> Vec<u8> {
        let issuer = OwnedCert::from_der(&self.root).expect("root parses");
        ocsp_response(&OcspSpec {
            responder_key: &self.root_key,
            responder: ResponderName::ByName(ROOT),
            issuer: &issuer,
            serial: INTERMEDIATE_SERIAL,
            revoked: revoked.then(|| day(REVOKED)),
            produced_at: day(ANSWERED),
            this_update: day(ANSWERED),
            next_update: Some(day(ENDS)),
            embedded: Vec::new(),
            cert_id: crate::testkit::CertIdAlgorithm::Sha1,
            revocation_reason: None,
            response_extensions: Vec::new(),
        })
    }

    /// A CRL from the intermediate listing `serials`, revoked on
    /// [`REVOKED`].
    fn crl(&self, serials: &[u8]) -> Vec<u8> {
        crl(
            INTERMEDIATE,
            &self.intermediate_key,
            day(ANSWERED),
            Some(day(ENDS)),
            serials,
            day(REVOKED),
        )
    }
}

/// The chain plus a second root that cross-certifies the
/// intermediate's name and key: two anchored paths above the
/// signer, through two certificates carrying one key.
struct CrossCertified {
    /// The chain under the first root.
    chain: Chain,
    /// Second root key.
    second_root_key: TestKey,
    /// Self-signed second root.
    second_root: Vec<u8>,
    /// The intermediate's name and key, issued by the second root.
    cross: Vec<u8>,
}

impl CrossCertified {
    /// Both roots trusted for certificate issuing.
    fn anchors(&self) -> TrustAnchors {
        TrustAnchors::new(
            [&self.chain.root, &self.second_root]
                .into_iter()
                .map(|root| {
                    TrustAnchor::new(
                        OwnedCert::from_der(root).expect("root parses"),
                        AnchorRole::CertificateIssuing,
                        vec![GrantedPeriod::unbounded()],
                    )
                    .expect("an anchor")
                })
                .collect(),
        )
    }

    /// The pool a document carrying both intermediates and both
    /// roots gives, plus `crls`.
    fn pool_with(&self, crls: Vec<Vec<u8>>) -> MaterialPool {
        let mut pool = self.chain.pool();
        pool.add_certificate_ders(&[self.cross.clone(), self.second_root.clone()]);
        pool.add_material(&ValidationMaterial {
            certificates: Vec::new(),
            ocsp_responses: Vec::new(),
            crls,
        });
        pool
    }

    /// The second root's CRL listing the cross-certificate as
    /// revoked on [`REVOKED`] for `reason`.
    fn cross_crl(&self, reason: CrlReason) -> Vec<u8> {
        crl_with_reason(
            SECOND_ROOT,
            &self.second_root_key,
            day(ANSWERED),
            Some(day(ENDS)),
            &[CROSS_SERIAL],
            day(REVOKED),
            Some(reason),
        )
    }

    /// A CRL from `issuer` listing nothing on either path: a good
    /// answer about every certificate it speaks for.
    fn silent_crl(issuer: &str, issuer_key: &TestKey) -> Vec<u8> {
        crl(
            issuer,
            issuer_key,
            day(ANSWERED),
            Some(day(ENDS)),
            &[SUB_INTERMEDIATE_SERIAL],
            day(REVOKED),
        )
    }

    /// The signer judged over `pool` under both roots at
    /// [`VALIDATED`].
    fn judge(&self, pool: &MaterialPool) -> ChainVerdict {
        judge(
            &self.chain.signer,
            pool,
            &self.anchors(),
            AnchorRole::CertificateIssuing,
            at(VALIDATED),
        )
    }
}

/// The anchored paths `pool` holds above `signer` for certificate
/// issuing at [`VALIDATED`], and the verifications the search paid.
fn search(
    pool: &MaterialPool,
    signer: &OwnedCert,
    anchors: &TrustAnchors,
) -> (Vec<Vec<OwnedCert>>, usize) {
    let mut budget = SearchBudget::new();
    let mut found = Vec::new();
    pool.anchored_paths(
        anchors,
        AnchorRole::CertificateIssuing,
        day(VALIDATED),
        &mut vec![signer.clone()],
        &mut found,
        &mut budget,
    );
    (found, budget.spent())
}

/// Noon of `day_number`, `seconds` later: distinct evidence times
/// so each flooded answer is distinct DER the pool keeps.
fn second(day_number: u8, seconds: u64) -> DateTime {
    DateTime::from_unix_duration(
        day(day_number).unix_duration() + core::time::Duration::from_secs(seconds),
    )
    .expect("a datetime")
}

/// `certificates` junk certificates sharing [`JUNK_RESPONDER`] as
/// subject, each under `junk_key`.
fn junk_certificates(junk_key: &TestKey, certificates: usize) -> Vec<Vec<u8>> {
    (FIRST_JUNK_SERIAL..)
        .take(certificates)
        .map(|serial| {
            certificate(
                &spec(serial, JUNK_RESPONDER, JUNK_RESPONDER, ENDS, Vec::new()),
                junk_key,
                junk_key,
            )
        })
        .collect()
}

/// `responses` OCSP responses under `responder`, each naming
/// `serial` under `issuer` but signed by `attacker_key`, which none
/// of the junk certificates carries.
fn junk_responses(
    attacker_key: &TestKey,
    issuer: &OwnedCert,
    serial: u8,
    responses: usize,
    responder: ResponderName<'_>,
) -> Vec<Vec<u8>> {
    (0..responses)
        .map(|index| {
            ocsp_response(&OcspSpec {
                responder_key: attacker_key,
                responder,
                issuer,
                serial,
                revoked: None,
                produced_at: second(ANSWERED, index as u64),
                this_update: day(ANSWERED),
                next_update: Some(day(ENDS)),
                embedded: Vec::new(),
                cert_id: crate::testkit::CertIdAlgorithm::Sha1,
                revocation_reason: None,
                response_extensions: Vec::new(),
            })
        })
        .collect()
}

/// `lists` CRLs from `issuer_name`, each genuinely signed by `key`, distinct
/// by `thisUpdate` from `this_day` with `next_day` as `nextUpdate`, each
/// listing `serial`.
fn junk_crls(
    issuer_name: &str,
    key: &TestKey,
    serial: u8,
    this_day: u8,
    next_day: Option<u8>,
    lists: usize,
) -> Vec<Vec<u8>> {
    (0..lists)
        .map(|index| {
            crl(
                issuer_name,
                key,
                second(this_day, index as u64),
                next_day.map(day),
                &[serial],
                day(REVOKED),
            )
        })
        .collect()
}

/// `lists` distinct DER CRLs carrying intentionally invalid signatures from an
/// untrusted `key`: signs one template CRL and stamps each entry's `thisUpdate`
/// in place so large adversarial pools avoid hundreds of redundant ECDSA signs.
fn wrong_key_junk_crls(
    issuer_name: &str,
    key: &TestKey,
    serial: u8,
    this_day: u8,
    next_day: Option<u8>,
    lists: usize,
) -> Vec<Vec<u8>> {
    if lists == 0 {
        return Vec::new();
    }
    let first_time = second(this_day, 0);
    let template = crl(
        issuer_name,
        key,
        first_time,
        next_day.map(day),
        &[serial],
        day(REVOKED),
    );
    let base_utc = utc_time_bytes(first_time);
    let Some(offset) = template
        .windows(base_utc.len())
        .position(|window| window == base_utc.as_slice())
    else {
        return junk_crls(issuer_name, key, serial, this_day, next_day, lists);
    };
    (0..lists)
        .map(|index| {
            let mut copy = template.clone();
            let stamped = utc_time_bytes(second(this_day, index as u64));
            copy[offset..offset + stamped.len()].copy_from_slice(&stamped);
            copy
        })
        .collect()
}

/// Format `DateTime` as 13-byte ASN.1 `UTCTime` (`YYMMDDHHMMSSZ`, RFC 5280 sec.4.1.2.5.1).
fn utc_time_bytes(time: DateTime) -> Vec<u8> {
    /// Century base subtracted from a four-digit year for two-digit `UTCTime`.
    const CENTURY_MOD: u16 = 100;
    format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        time.year() % CENTURY_MOD,
        time.month(),
        time.day(),
        time.hour(),
        time.minutes(),
        time.seconds()
    )
    .into_bytes()
}
