// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    ChainAnchor, ChainStart, Collection, CrlReason, EvidenceProvider, MAX_DEPTH, MaterialError,
    NoncePolicy, StatusEvidence, ValidationMaterial, WalkGuard, bounded_certificate_addresses,
    check_crl_times, check_ocsp_times, check_path_reachable, collect_chains_seeded_with,
    collect_chains_with, ocsp, validate_direct_issuer_for_path, validate_issuing_certificate,
    verify_chain_with,
};

pub(super) use crate::uri::Uri;

pub(super) use crate::oids;

pub(super) use crate::test_util::{TestResult, check, check_true};

pub(super) use core::cell::Cell;

pub(super) use refineid_cms::oid::{Oid, known};

pub(super) use refineid_cms::x509::{Certificate, DateTime, OwnedCert};

use std::sync::OnceLock;

mod part_1;

mod part_2;

/// A real directly verified path: this intermediate is signed by
/// the G3 ECC root below.
const DVV_INTERMEDIATE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test-vectors/fineid-intermediate-01-citizen-g4e.der"
);
const DVV_ROOT_ECC_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test-vectors/dvv-gov-root-ca-g3-ecc.der"
);
const DVV_ROOT_RSA_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test-vectors/dvv-gov-root-ca-g3-rsa.der"
);
const APED_OCSP_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test-vectors/aped-ocsp-response.der"
);

fn dvv_intermediate_der() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| std::fs::read(DVV_INTERMEDIATE_PATH).expect("read DVV intermediate"))
}

fn dvv_root_ecc_der() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| std::fs::read(DVV_ROOT_ECC_PATH).expect("read DVV ECC root"))
}

fn dvv_root_rsa_der() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| std::fs::read(DVV_ROOT_RSA_PATH).expect("read DVV RSA root"))
}

fn aped_ocsp_der() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| std::fs::read(APED_OCSP_PATH).expect("read APED OCSP fixture"))
}

const TEST_STATUS: &[u8] = b"authenticated-status-test-sentinel";

const REFERENCE_YEAR: u16 = 2026;
const REFERENCE_MONTH: u8 = 8;
const REFERENCE_DAY: u8 = 4;
const REFERENCE_HOUR: u8 = 12;

fn reference_time() -> Result<DateTime, Box<dyn core::error::Error>> {
    DateTime::new(
        REFERENCE_YEAR,
        REFERENCE_MONTH,
        REFERENCE_DAY,
        REFERENCE_HOUR,
        0,
        0,
    )
    .map_err(Into::into)
}

fn start<'a>(
    leaf_der: &'a [u8],
    anchors: &'a [&'a [u8]],
    include_leaf: bool,
) -> Result<ChainStart<'a>, Box<dyn core::error::Error>> {
    Ok(ChainStart {
        leaf: refineid_cms::x509::OwnedCert::from_der(leaf_der)?,
        reference_time: reference_time()?,
        anchor: ChainAnchor::Approved(anchors),
        nonce_policy: NoncePolicy::RequireEcho,
        include_leaf,
        include_anchor: false,
    })
}

fn replace_extension_oid_last_arc(
    certificate_der: &[u8],
    oid: Oid<'_>,
) -> Result<Vec<u8>, Box<dyn core::error::Error>> {
    let mut changed = certificate_der.to_vec();
    let oid_bytes = oid.as_bytes();
    let at = changed
        .windows(oid_bytes.len())
        .position(|window| window == oid_bytes)
        .ok_or("fixture extension OID not found")?;
    let last = at
        .checked_add(oid_bytes.len().saturating_sub(1))
        .ok_or("fixture OID position overflow")?;
    let replacement = changed
        .get(last)
        .copied()
        .and_then(|arc| arc.checked_add(1))
        .ok_or("fixture OID final arc cannot be incremented")?;
    let target = changed
        .get_mut(last)
        .ok_or("fixture OID final arc is out of bounds")?;
    *target = replacement;
    Ok(changed)
}

#[derive(Debug, Default)]
struct GoodEvidence {
    fetches: Cell<usize>,
    statuses: Cell<usize>,
    last_evidence_time: Cell<Option<DateTime>>,
}

impl EvidenceProvider for GoodEvidence {
    fn fetch_issuer(&self, _url: &Uri) -> Result<Vec<u8>, String> {
        self.fetches.set(self.fetches.get().saturating_add(1));
        Err("offline fixture has no fetched issuer".to_owned())
    }

    fn status(
        &self,
        _nonce_policy: NoncePolicy,
        _subject: &Certificate<'_>,
        _issuer: &Certificate<'_>,
        evidence_time: DateTime,
    ) -> Result<StatusEvidence, MaterialError> {
        self.statuses.set(self.statuses.get().saturating_add(1));
        self.last_evidence_time.set(Some(evidence_time));
        Ok(StatusEvidence::Ocsp(TEST_STATUS.to_vec()))
    }
}

#[derive(Debug, Default)]
struct MissingEvidence {
    statuses: Cell<usize>,
}

impl EvidenceProvider for MissingEvidence {
    fn fetch_issuer(&self, _url: &Uri) -> Result<Vec<u8>, String> {
        Err("issuer unavailable".to_owned())
    }

    fn status(
        &self,
        _nonce_policy: NoncePolicy,
        _subject: &Certificate<'_>,
        _issuer: &Certificate<'_>,
        _reference_time: DateTime,
    ) -> Result<StatusEvidence, MaterialError> {
        self.statuses.set(self.statuses.get().saturating_add(1));
        Err(MaterialError::Revocation(
            "no authenticated current answer".to_owned(),
        ))
    }
}

/// Answers revoked for every certificate asked about, each time
/// with the next of `answers`.
#[derive(Debug)]
struct RevokedEvidence {
    answers: Vec<(DateTime, Option<CrlReason>)>,
    statuses: Cell<usize>,
}

impl EvidenceProvider for RevokedEvidence {
    fn fetch_issuer(&self, _url: &Uri) -> Result<Vec<u8>, String> {
        Err("offline fixture has no fetched issuer".to_owned())
    }

    fn status(
        &self,
        _nonce_policy: NoncePolicy,
        _subject: &Certificate<'_>,
        _issuer: &Certificate<'_>,
        _evidence_time: DateTime,
    ) -> Result<StatusEvidence, MaterialError> {
        let asked = self.statuses.get();
        self.statuses.set(asked.saturating_add(1));
        let (revoked_at, reason) = *self
            .answers
            .get(asked)
            .ok_or_else(|| MaterialError::Revocation("no scripted answer".to_owned()))?;
        Err(MaterialError::Revoked {
            revoked_at,
            reason,
            detail: format!("answer {asked}"),
        })
    }
}

/// The revocation time and reason a result states.
fn revocation_of(
    result: Result<ValidationMaterial, MaterialError>,
) -> Result<(DateTime, Option<CrlReason>), Box<dyn core::error::Error>> {
    match result {
        Err(MaterialError::Revoked {
            revoked_at, reason, ..
        }) => Ok((revoked_at, reason)),
        other => Err(format!("expected a revocation, got {other:?}").into()),
    }
}
