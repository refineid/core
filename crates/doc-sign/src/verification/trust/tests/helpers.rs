// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AnchorRole, CertificateSpec, Chain, CrossCertified, GrantedPeriod, MaterialPool, OwnedCert,
    Revocation, TestCurve, TestKey, TrustAnchor, TrustAnchors, When, ca_extensions, certificate,
    day, judge, key_usage,
};

/// Root common name.
pub(super) const ROOT: &str = "Synthetic Root CA";

/// Intermediate common name.
pub(super) const INTERMEDIATE: &str = "Synthetic Issuing CA";

/// Second intermediate common name.
pub(super) const SUB_INTERMEDIATE: &str = "Synthetic Sub-issuing CA";

/// Signer common name.
pub(super) const SIGNER: &str = "Synthetic Signer";

/// Root serial.
pub(super) const ROOT_SERIAL: u8 = 1;

/// Intermediate serial.
pub(super) const INTERMEDIATE_SERIAL: u8 = 2;

/// Signer serial.
pub(super) const SIGNER_SERIAL: u8 = 3;

/// Second intermediate serial.
pub(super) const SUB_INTERMEDIATE_SERIAL: u8 = 4;

/// Common name of a second root, which cross-certifies the
/// intermediate.
pub(super) const SECOND_ROOT: &str = "Synthetic Second Root CA";

/// Second root serial.
pub(super) const SECOND_ROOT_SERIAL: u8 = 5;

/// Serial of the intermediate's cross-certificate under the second
/// root.
pub(super) const CROSS_SERIAL: u8 = 6;

/// Common name of a third root, which cross-certifies the second.
pub(super) const THIRD_ROOT: &str = "Synthetic Third Root CA";

/// Third root serial.
pub(super) const THIRD_ROOT_SERIAL: u8 = 7;

/// Serial of the second root's cross-certificate under the third.
pub(super) const SECOND_CROSS_SERIAL: u8 = 8;

/// Day every certificate starts.
pub(super) const ISSUED: u8 = 1;

/// Day of a revocation.
pub(super) const REVOKED: u8 = 2;

/// A validation day before [`ENDED_EARLY`].
pub(super) const EARLY: u8 = 3;

/// Day a short-lived certificate or answer ends, before
/// [`VALIDATED`].
pub(super) const ENDED_EARLY: u8 = 5;

/// Day revocation answers are produced.
pub(super) const ANSWERED: u8 = 9;

/// The validation day.
pub(super) const VALIDATED: u8 = 10;

/// Day long-lived certificates and answers end.
pub(super) const ENDS: u8 = 28;

/// A `pathLenConstraint` admitting no intermediate below.
pub(super) const PATH_LEN_ZERO: u8 = 0;

/// Common name of the certificates that all issue one another.
pub(super) const LOOPING: &str = "Synthetic Looping CA";

/// Serial of the first looping certificate, above every other
/// serial here.
pub(super) const FIRST_LOOPING_SERIAL: u8 = 16;

/// Looping certificates in the adversarial pool: enough that a
/// search through every path of up to [`MAX_PATH_DEPTH`]
/// certificates among them would spend many times
/// [`MAX_PATH_SEARCH_VERIFICATIONS`].
pub(super) const LOOPING_CERTIFICATES: u8 = 6;

/// Verifications a two-step path costs: the signer under the
/// intermediate, the intermediate under the root.
pub(super) const TWO_STEP_VERIFICATIONS: usize = 2;

/// Paths above the signer when its issuer is also re-issued: one
/// through each issuer certificate.
pub(super) const REISSUED_PATHS: usize = 2;

/// Verifications two two-step paths through two issuers of the
/// signer cost: the signer under each, each under the root.
pub(super) const TWO_PATH_VERIFICATIONS: usize = 4;

/// Common name of the junk certificates an adversarial pool floods.
pub(super) const JUNK_RESPONDER: &str = "Adversarial Responder";

/// Serial of the first junk certificate, above every other serial
/// here.
pub(super) const FIRST_JUNK_SERIAL: u8 = 64;

/// Junk certificates sharing one `ResponderID` name in the
/// adversarial pool.
pub(super) const JUNK_CERTIFICATES: usize = 20;

/// Junk OCSP responses under that `ResponderID` in the adversarial
/// pool, each naming the judged certificate but signed by another
/// key, so without a budget every response is tried against every
/// certificate: far more than [`MAX_REVOCATION_VERIFICATIONS`].
pub(super) const JUNK_RESPONSES: usize = 20;

/// Serial no certificate here carries: answers naming it speak
/// about another certificate.
pub(super) const ELSEWHERE_SERIAL: u8 = 99;

/// Badly signed CRLs from the judged issuer's own name in the
/// adversarial pool: more than [`MAX_REVOCATION_VERIFICATIONS`].
pub(super) const JUNK_CRLS: usize = 300;

/// Common name of the delegated OCSP responder.
pub(super) const RESPONDER: &str = "Synthetic OCSP Responder";

/// The responder's serial, above every chain serial here.
pub(super) const RESPONDER_SERIAL: u8 = 9;

/// A certificate spec from [`ISSUED`] to `ends`.
pub(super) fn spec<'a>(
    serial: u8,
    subject: &'a str,
    issuer: &'a str,
    ends: u8,
    extensions: Vec<Vec<u8>>,
) -> CertificateSpec<'a> {
    CertificateSpec {
        serial,
        subject,
        issuer,
        not_before: day(ISSUED),
        not_after: day(ends),
        extensions,
    }
}

/// A two-step chain; `intermediate_ends` is the intermediate's last
/// valid day.
pub(super) fn chain(intermediate_ends: u8) -> Chain {
    chain_with(intermediate_ends, ENDS, ca_extensions())
}

/// A two-step chain with the intermediate's and the signer's last
/// valid days and the intermediate's extensions.
pub(super) fn chain_with(
    intermediate_ends: u8,
    signer_ends: u8,
    extensions: Vec<Vec<u8>>,
) -> Chain {
    let root_key = TestKey::derive(TestCurve::P384, b"root");
    let intermediate_key = TestKey::derive(TestCurve::P384, b"intermediate");
    let signer_key = TestKey::derive(TestCurve::P256, b"signer");
    let root = certificate(
        &spec(ROOT_SERIAL, ROOT, ROOT, ENDS, ca_extensions()),
        &root_key,
        &root_key,
    );
    let intermediate = certificate(
        &spec(
            INTERMEDIATE_SERIAL,
            INTERMEDIATE,
            ROOT,
            intermediate_ends,
            extensions,
        ),
        &intermediate_key,
        &root_key,
    );
    let signer = certificate(
        &spec(
            SIGNER_SERIAL,
            SIGNER,
            INTERMEDIATE,
            signer_ends,
            vec![key_usage(
                crate::testkit::KEY_USAGE_NON_REPUDIATION_UNUSED,
                crate::testkit::KEY_USAGE_NON_REPUDIATION,
            )],
        ),
        &signer_key,
        &intermediate_key,
    );
    Chain {
        root_key,
        intermediate_key,
        root,
        intermediate,
        signer: OwnedCert::from_der(&signer).expect("signer parses"),
    }
}

/// `der` trusted for certificate issuing without bounds.
pub(super) fn issuing(der: &[u8]) -> TrustAnchors {
    TrustAnchors::new(vec![
        TrustAnchor::new(
            OwnedCert::from_der(der).expect("anchor parses"),
            AnchorRole::CertificateIssuing,
            vec![GrantedPeriod::unbounded()],
        )
        .expect("an anchor"),
    ])
}

/// Validation at noon of `validated`, the clock reading the same.
pub(super) fn at(validated: u8) -> When {
    When {
        at: day(validated),
        now: day(validated),
    }
}

/// No anchors.
pub(super) fn none() -> TrustAnchors {
    TrustAnchors::new(Vec::new())
}

/// The revocation `judge` reports for `chain.signer` over `pool`
/// with no anchors at `at`, the clock reading [`ENDS`].
pub(super) fn signer_revocation(chain: &Chain, pool: &MaterialPool, at: u8) -> Revocation {
    judge(
        &chain.signer,
        pool,
        &none(),
        AnchorRole::CertificateIssuing,
        When {
            at: day(at),
            now: day(ENDS),
        },
    )
    .revocation
}

/// The certificates of `verdict`'s path, as DER.
pub(super) fn der_path(verdict: &super::super::ChainVerdict) -> Vec<Vec<u8>> {
    verdict
        .path
        .certificates()
        .iter()
        .map(|certificate| certificate.to_der().to_vec())
        .collect()
}

/// A signer certificate issued by the chain's intermediate, with
/// `extensions`.
pub(super) fn signer_with(chain: &Chain, extensions: Vec<Vec<u8>>) -> OwnedCert {
    OwnedCert::from_der(&certificate(
        &spec(SIGNER_SERIAL, SIGNER, INTERMEDIATE, ENDS, extensions),
        &TestKey::derive(TestCurve::P256, b"signer"),
        &chain.intermediate_key,
    ))
    .expect("signer parses")
}

/// A cross-certified fixture.
pub(super) fn cross_certified() -> CrossCertified {
    let chain = chain(ENDS);
    let second_root_key = TestKey::derive(TestCurve::P384, b"second root");
    let second_root = certificate(
        &spec(
            SECOND_ROOT_SERIAL,
            SECOND_ROOT,
            SECOND_ROOT,
            ENDS,
            ca_extensions(),
        ),
        &second_root_key,
        &second_root_key,
    );
    let cross = certificate(
        &spec(
            CROSS_SERIAL,
            INTERMEDIATE,
            SECOND_ROOT,
            ENDS,
            ca_extensions(),
        ),
        &chain.intermediate_key,
        &second_root_key,
    );
    CrossCertified {
        chain,
        second_root_key,
        second_root,
        cross,
    }
}
