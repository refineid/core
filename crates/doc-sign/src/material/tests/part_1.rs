// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Cell, ChainAnchor, Collection, CrlReason, DateTime, GoodEvidence, MaterialError,
    MissingEvidence, OwnedCert, REFERENCE_HOUR, REFERENCE_MONTH, REFERENCE_YEAR, RevokedEvidence,
    TEST_STATUS, TestResult, Uri, bounded_certificate_addresses, check, check_path_reachable,
    check_true, collect_chains_seeded_with, collect_chains_with, dvv_intermediate_der,
    dvv_root_ecc_der, dvv_root_rsa_der, known, oids, reference_time,
    replace_extension_oid_last_arc, revocation_of, start, verify_chain_with,
};
use crate::material::{
    enforce_non_anchor_extension_policy, enforce_path_length, path_extension_profile,
    validate_non_anchor_extensions,
};

const LATER_REVOCATION_MONTH: u8 = 6;
const BOTH_PATHS_COUNT: usize = 2;
const EVIDENCE_DAY: u8 = 5;

#[test]
fn a_revocation_does_not_end_the_walk_and_the_gravest_is_reported() -> TestResult {
    let earlier = DateTime::new(REFERENCE_YEAR, 1, 1, 0, 0, 0)?;
    let later = DateTime::new(REFERENCE_YEAR, LATER_REVOCATION_MONTH, 1, 0, 0, 0)?;
    let anchors = [dvv_root_ecc_der()];
    let chain = start(dvv_intermediate_der(), &anchors, false)?;
    for (answers, gravest) in [
        (
            vec![
                (earlier, Some(CrlReason::Superseded)),
                (later, Some(CrlReason::KeyCompromise)),
            ],
            (later, Some(CrlReason::KeyCompromise)),
        ),
        (
            vec![
                (later, Some(CrlReason::CaCompromise)),
                (earlier, Some(CrlReason::Superseded)),
            ],
            (later, Some(CrlReason::CaCompromise)),
        ),
        (vec![(later, None), (earlier, None)], (earlier, None)),
    ] {
        let provider = RevokedEvidence {
            answers,
            statuses: Cell::new(0),
        };
        let result = collect_chains_with(
            &[chain.clone(), chain.clone()],
            reference_time()?,
            &provider,
        );
        check(
            &provider.statuses.get(),
            &BOTH_PATHS_COUNT,
            "both paths were asked",
        )?;
        check(&revocation_of(result)?, &gravest, "the gravest revocation")?;
    }
    Ok(())
}

#[test]
fn approved_anchor_ends_the_walk_without_climbing_above_it() -> TestResult {
    let approved = [dvv_intermediate_der()];
    check(
        &ChainAnchor::Approved(&approved).anchor_ders(),
        &approved.as_slice(),
        "approved anchors are taken as given",
    )?;
    let chain = start(dvv_intermediate_der(), &approved, true)?;
    let provider = GoodEvidence::default();
    let material = collect_chains_seeded_with(
        &[chain],
        &[dvv_root_ecc_der()],
        reference_time()?,
        &provider,
    )?;
    check(
        &provider.statuses.get(),
        &0,
        "an approved anchor ends the walk",
    )?;
    check(&material.ocsp_responses.len(), &0, "no status above it")
}

#[test]
fn empty_start_set_cannot_claim_lt() -> TestResult {
    let error = collect_chains_with(&[], reference_time()?, &GoodEvidence::default())
        .err()
        .ok_or("empty start set unexpectedly succeeded")?;
    check(&error, &MaterialError::NoChain, "empty start error")
}

#[test]
fn certificate_addresses_are_distinct_and_bounded() -> TestResult {
    let first = Uri::parse("https://one.example/status".to_owned())?;
    let second = Uri::parse("https://two.example/status".to_owned())?;
    let third = Uri::parse("https://three.example/status".to_owned())?;
    let fourth = Uri::parse("https://four.example/status".to_owned())?;
    let selected = bounded_certificate_addresses(vec![
        first.clone(),
        second.clone(),
        first,
        third.clone(),
        fourth,
    ]);
    check(
        &selected,
        &vec![
            Uri::parse("https://one.example/status".to_owned())?,
            second,
            third,
        ],
        "first three distinct endpoints",
    )
}

#[test]
fn empty_anchor_set_fails_before_path_or_network_work() -> TestResult {
    let provider = GoodEvidence::default();
    let chain = start(dvv_intermediate_der(), &[], false)?;
    let error = collect_chains_with(&[chain], reference_time()?, &provider)
        .err()
        .ok_or("anchorless chain unexpectedly succeeded")?;
    check(&error, &MaterialError::NoTrustAnchor, "anchorless error")?;
    check(&provider.fetches.get(), &0, "issuer fetch count")?;
    check(&provider.statuses.get(), &0, "status count")
}

#[test]
fn verified_link_reaches_only_the_explicit_anchor() -> TestResult {
    let provider = GoodEvidence::default();
    let anchors = [dvv_root_ecc_der()];
    let chain = start(dvv_intermediate_der(), &anchors, false)?;
    let evidence_time = DateTime::new(
        REFERENCE_YEAR,
        REFERENCE_MONTH,
        EVIDENCE_DAY,
        REFERENCE_HOUR,
        0,
        0,
    )?;
    let material = collect_chains_with(&[chain], evidence_time, &provider)?;

    check(&provider.fetches.get(), &0, "local anchor avoids AIA")?;
    check(&provider.statuses.get(), &1, "one non-anchor status")?;
    check(
        &provider.last_evidence_time.get(),
        &Some(evidence_time),
        "revocation freshness uses collection time",
    )?;
    check(&material.certificates.len(), &0, "anchor omitted")?;
    check(
        &material.ocsp_responses,
        &vec![TEST_STATUS.to_vec()],
        "authenticated status retained",
    )
}

#[test]
fn level_t_path_verification_needs_no_revocation_answer() -> TestResult {
    let provider = MissingEvidence::default();
    let anchors = [OwnedCert::from_der(dvv_root_ecc_der())?];
    let mut collection = Collection::default();
    let path = verify_chain_with(
        &OwnedCert::from_der(dvv_intermediate_der())?,
        reference_time()?,
        &anchors,
        &provider,
        &mut collection,
    )?;
    check(
        &path,
        &vec![
            OwnedCert::from_der(dvv_intermediate_der())?,
            OwnedCert::from_der(dvv_root_ecc_der())?,
        ],
        "leaf-to-approved-anchor path",
    )?;
    check(
        &provider.statuses.get(),
        &0,
        "level-T trust does not fetch LT status evidence",
    )
}

#[test]
fn timestamp_path_can_retain_its_exact_policy_anchor() -> TestResult {
    let provider = GoodEvidence::default();
    let anchors = [dvv_root_ecc_der()];
    let mut chain = start(dvv_intermediate_der(), &anchors, true)?;
    chain.include_anchor = true;
    let material = collect_chains_with(&[chain], reference_time()?, &provider)?;
    check(
        &material.certificates,
        &vec![dvv_intermediate_der().to_vec(), dvv_root_ecc_der().to_vec()],
        "complete timestamp path including its anchor",
    )
}

#[test]
fn missing_revocation_evidence_fails_the_whole_chain() -> TestResult {
    let provider = MissingEvidence::default();
    let anchors = [dvv_root_ecc_der()];
    let chain = start(dvv_intermediate_der(), &anchors, false)?;
    let error = collect_chains_with(&[chain], reference_time()?, &provider)
        .err()
        .ok_or("chain without status unexpectedly succeeded")?;
    check_true(
        matches!(error, MaterialError::Revocation(_)),
        "missing evidence is fatal",
    )?;
    check(&provider.statuses.get(), &1, "status attempted")
}

#[test]
fn self_issued_name_is_not_an_implicit_anchor() -> TestResult {
    let provider = GoodEvidence::default();
    let unrelated = [dvv_root_rsa_der()];
    let chain = start(dvv_root_ecc_der(), &unrelated, false)?;
    let error = collect_chains_with(&[chain], reference_time()?, &provider)
        .err()
        .ok_or("unapproved self-issued root unexpectedly succeeded")?;
    check_true(
        matches!(error, MaterialError::NoIssuer(_)),
        "self-issued certificate did not terminate path",
    )?;
    check(&provider.statuses.get(), &0, "no status without issuer")
}

#[test]
fn exact_non_self_signed_service_identity_can_be_an_anchor() -> TestResult {
    let provider = GoodEvidence::default();
    let anchors = [dvv_intermediate_der()];
    let chain = start(dvv_intermediate_der(), &anchors, true)?;
    let material = collect_chains_with(&[chain], reference_time()?, &provider)?;
    check(
        &material.certificates,
        &vec![dvv_intermediate_der().to_vec()],
        "requested anchor leaf retained",
    )?;
    check(&provider.statuses.get(), &0, "anchor needs no status")
}

#[test]
fn exact_anchor_extensions_are_not_treated_as_intermediate_policy() -> TestResult {
    let provider = GoodEvidence::default();
    let anchor_with_unknown_critical_extension =
        replace_extension_oid_last_arc(dvv_root_ecc_der(), known::KEY_USAGE)?;
    let anchors = [anchor_with_unknown_critical_extension.as_slice()];
    let chain = start(dvv_intermediate_der(), &anchors, false)?;

    let material = collect_chains_with(&[chain], reference_time()?, &provider)?;
    check(&provider.statuses.get(), &1, "one non-anchor status")?;
    check(
        &material.certificates.len(),
        &0,
        "explicit trust anchor remains omitted",
    )
}

#[test]
fn non_anchor_unknown_critical_extension_is_rejected() -> TestResult {
    let changed = replace_extension_oid_last_arc(dvv_intermediate_der(), known::KEY_USAGE)?;
    let certificate = OwnedCert::from_der(&changed)?;
    let error = validate_non_anchor_extensions(&certificate.view())
        .err()
        .ok_or("unknown critical extension unexpectedly accepted")?;
    check_true(
        matches!(error, MaterialError::Certificate(detail) if detail.contains("unsupported critical")),
        "unknown critical extension fails closed",
    )
}

#[test]
fn non_anchor_unknown_noncritical_extension_is_allowed() -> TestResult {
    let changed =
        replace_extension_oid_last_arc(dvv_intermediate_der(), oids::CERTIFICATE_POLICIES)?;
    let certificate = OwnedCert::from_der(&changed)?;
    let profile = validate_non_anchor_extensions(&certificate.view())?;
    check_true(
        profile.basic_constraints.ca,
        "unknown non-critical extension does not hide CA constraints",
    )
}

#[test]
fn unsupported_ca_constraints_fail_closed_and_path_len_is_enforced() -> TestResult {
    let certificate = OwnedCert::from_der(dvv_intermediate_der())?;
    let encoded = certificate.view().extensions_der();
    let extensions = encoded
        .as_deref()
        .ok_or("intermediate fixture has no extensions")?;
    let profile = path_extension_profile(extensions)?;
    check(
        &profile.basic_constraints.path_len,
        &Some(0),
        "fixture pathLen",
    )?;
    enforce_path_length(profile.basic_constraints.path_len, 0)?;
    let path_error = enforce_path_length(profile.basic_constraints.path_len, 1)
        .err()
        .ok_or("pathLen zero unexpectedly permitted a subordinate CA")?;
    check_true(
        matches!(path_error, MaterialError::InvalidIssuer(detail) if detail.contains("pathLen")),
        "pathLen violation fails closed",
    )?;

    let mut eku_constrained_ca = profile;
    eku_constrained_ca.extended_key_usage_present = true;
    let eku_error = enforce_non_anchor_extension_policy(eku_constrained_ca)
        .err()
        .ok_or("CA EKU unexpectedly ignored")?;
    check_true(
        eku_error.contains("Extended Key Usage"),
        "unsupported CA purpose constraint fails closed",
    )?;

    let mut name_constrained_ca = profile;
    name_constrained_ca.name_constraints_present = true;
    let name_error = enforce_non_anchor_extension_policy(name_constrained_ca)
        .err()
        .ok_or("Name Constraints unexpectedly ignored")?;
    check_true(
        name_error.contains("Name Constraints"),
        "unsupported name constraint fails closed",
    )
}

#[test]
fn a_path_to_an_anchor_at_hand_is_reachable_before_signing() -> TestResult {
    let anchors = [dvv_root_ecc_der()];
    check(
        &check_path_reachable(dvv_intermediate_der(), reference_time()?, &anchors),
        &Ok(()),
        "issuer among the anchors",
    )
}

#[test]
fn a_link_behind_a_ca_issuers_address_is_left_to_the_collection() -> TestResult {
    let unrelated = [dvv_root_rsa_der()];
    check(
        &check_path_reachable(dvv_intermediate_der(), reference_time()?, &unrelated),
        &Ok(()),
        "the intermediate names a CA Issuers address, fetched only after signing",
    )
}

#[test]
fn a_certificate_without_issuer_or_address_is_refused_before_signing() -> TestResult {
    let unrelated = [dvv_root_rsa_der()];
    let error = check_path_reachable(dvv_root_ecc_der(), reference_time()?, &unrelated)
        .err()
        .ok_or("a root outside the anchors unexpectedly reachable")?;
    check(
        &error,
        &MaterialError::NoIssuer(
            "certificate has no CA Issuers address and is not an approved anchor".to_owned(),
        ),
        "no issuer and nowhere to fetch one",
    )?;
    check(
        &check_path_reachable(dvv_intermediate_der(), reference_time()?, &[]),
        &Err(MaterialError::NoTrustAnchor),
        "no anchor at all",
    )
}

#[test]
fn anchor_is_matched_by_exact_der_not_issuer_name() -> TestResult {
    let provider = GoodEvidence::default();
    let unrelated = [dvv_root_rsa_der()];
    let chain = start(dvv_intermediate_der(), &unrelated, false)?;
    let error = collect_chains_with(&[chain], reference_time()?, &provider)
        .err()
        .ok_or("unrelated anchor unexpectedly terminated path")?;
    check_true(
        matches!(error, MaterialError::NoIssuer(_)),
        "unrelated anchor rejected",
    )?;
    check(
        &provider.fetches.get(),
        &1,
        "AIA tried after anchor mismatch",
    )
}

#[test]
fn embedded_candidate_can_build_a_link_but_cannot_become_an_anchor() -> TestResult {
    let provider = GoodEvidence::default();
    let approved = [dvv_root_rsa_der()];
    let chain = start(dvv_intermediate_der(), &approved, false)?;
    let candidates = [dvv_root_ecc_der()];
    let error = collect_chains_seeded_with(&[chain], &candidates, reference_time()?, &provider)
        .err()
        .ok_or("unapproved embedded issuer unexpectedly became an anchor")?;
    check_true(
        matches!(error, MaterialError::NoIssuer(_)),
        "path still had to reach the separately approved anchor",
    )?;
    check(
        &provider.statuses.get(),
        &0,
        "unanchored dead-end branch does not perform wasted revocation checks",
    )
}

#[test]
fn reachability_requires_a_decodable_anchor_before_deferring_network_work() -> TestResult {
    let bad = b"malformed anchor".as_slice();
    check(
        &check_path_reachable(dvv_intermediate_der(), reference_time()?, &[bad]),
        &Err(MaterialError::NoTrustAnchor),
        "invalid anchors cannot defer a trust decision",
    )?;
    check(
        &check_path_reachable(
            dvv_intermediate_der(),
            reference_time()?,
            &[bad, dvv_root_ecc_der()],
        ),
        &Ok(()),
        "a malformed extra entry does not hide a valid anchor",
    )
}
