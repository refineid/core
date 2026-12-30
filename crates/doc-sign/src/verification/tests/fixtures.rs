// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Shared constants, fixtures and report helpers for verification tests.

use super::world::World;
use crate::cades::{DigestAlgorithm, SigningTime};
use crate::pades::{DEFAULT_SIGNATURE_CAPACITY, prepare_document_timestamp};
use crate::testkit::{day, timestamp_token};
use crate::timestamp::TimestampError;
use crate::verification::{
    AnchorRole, CertificationPath, DocumentFailure, DocumentFile, DocumentReport, GrantedPeriod,
    Indeterminate, SignatureOutcome, SignatureReport, SignatureRow, TimestampReport, TrustAnchor,
    TrustAnchors, Verdict, exactly, verify,
};
use refineid_cms::x509::{DateTime, OwnedCert};

pub(super) const ROOT: &str = "Synthetic Root CA";
pub(super) const INTERMEDIATE: &str = "Synthetic Issuing CA";
pub(super) const DIRECT_SIGNER: &str = "Synthetic Signer";
pub(super) const ISSUED_SIGNER: &str = "Synthetic Issued Signer";
pub(super) const RSA_SIGNER: &str = "Synthetic RSA Signer";
pub(super) const TSA_ROOT: &str = "Synthetic Time Stamping Root";
pub(super) const TSA: &str = "Synthetic Time Stamping Unit";
pub(super) const ROGUE_TSA_ROOT: &str = "Synthetic Self-made Time Stamping Root";
pub(super) const ROGUE_TSA: &str = "Synthetic Self-made Time Stamping Unit";
pub(super) const STRANGER: &str = "Synthetic Stranger CA";
pub(super) const SECOND_ROOT: &str = "Synthetic Second Root CA";

pub(super) const ROOT_SERIAL: u8 = 1;
pub(super) const INTERMEDIATE_SERIAL: u8 = 2;
pub(super) const DIRECT_SIGNER_SERIAL: u8 = 3;
pub(super) const ISSUED_SIGNER_SERIAL: u8 = 4;
pub(super) const TSA_SERIAL: u8 = 5;
pub(super) const STRANGER_SERIAL: u8 = 6;
pub(super) const PERSON_SERIAL: u8 = 7;
pub(super) const TSA_ROOT_SERIAL: u8 = 8;
pub(super) const ROGUE_TSA_SERIAL: u8 = 9;
pub(super) const RSA_SIGNER_SERIAL: u8 = 10;
pub(super) const SECOND_ROOT_SERIAL: u8 = 11;
pub(super) const CROSS_SERIAL: u8 = 12;

/// Day every certificate starts.
pub(super) const ISSUED: u8 = 1;
/// Day of a revocation that precedes the timestamps.
pub(super) const REVOKED_EARLY: u8 = 5;
/// Day of the timestamps.
pub(super) const STAMPED: u8 = 10;
/// Day the OCSP answers are produced, after the timestamps.
pub(super) const ANSWERED: u8 = 11;
/// Day of a revocation after the timestamps and before the validation
/// day.
pub(super) const REVOKED_LATER: u8 = 15;
/// The validation day.
pub(super) const NOW: u8 = 20;
/// Day every certificate ends.
pub(super) const ENDS: u8 = 28;
/// Hour of every fixture instant (`testkit::day`).
pub(super) const NOON: u8 = 12;
/// Number of rows for a signature plus its counter-signature.
pub(super) const OUTER_AND_COUNTER_ROWS: usize = 2;
/// Offset of the third allocated PDF object in a three-object fixture.
pub(super) const THIRD_ALLOCATED_OFFSET: u32 = 2;
/// Number of OCSP responders configured on the synthetic signer.
pub(super) const TWO_OCSP_RESPONDERS: usize = 2;
/// Day after [`NOW`] for a post-dated timestamp token.
pub(super) const POST_DATED_DAY: u8 = 25;

/// A container entry's content.
pub(super) const NOTE: &[u8] = b"Synthetic note, signed for the verifier tests";
/// A container entry's name.
pub(super) const NOTE_NAME: &str = "note.txt";
/// A container entry's media type.
pub(super) const NOTE_TYPE: &str = "text/plain";
/// The PDF's entry name for the router.
pub(super) const PDF_NAME: &str = "document.pdf";
/// The PDF media type.
pub(super) const PDF_TYPE: &str = "application/pdf";
/// Text inside the first signed span of every signed fixture PDF.
pub(super) const MEDIA_BOX: &[u8] = b"/MediaBox [0 0 200 200]";
/// The same text with one byte changed.
pub(super) const TAMPERED_MEDIA_BOX: &[u8] = b"/MediaBox [0 0 200 201]";
/// The `PAdES` subfilter the writer writes.
pub(super) const SUBFILTER_PADES: &[u8] = b"/ETSI.CAdES.detached";
/// The PKCS#7 subfilter, the same length.
pub(super) const SUBFILTER_PKCS7: &[u8] = b"/adbe.pkcs7.detached";
/// A subfilter `ETSI EN 319 142-2` does not name, the same length.
pub(super) const SUBFILTER_UNKNOWN: &[u8] = b"/ETSI.CAdES.detacheX";
/// Given name of the person certificate.
pub(super) const GIVEN: &str = "Given Second";
/// Surname of the person certificate.
pub(super) const SURNAME: &str = "Surname";
/// Common name of the person certificate, in the shape a FINEID
/// certificate carries: surname, given names and identifier, the
/// surname in capitals.
pub(super) const PERSON: &str = "SURNAME Given Second 99999999X";
/// An organisation name holding a character RFC 4514 escapes.
pub(super) const ORGANISATION: &str = "Synthetic, Ltd";
/// A synthetic electronic identifier of the right shape.
pub(super) const IDENTIFIER: &str = "99999999X";
/// Bytes that are not a document.
pub(super) const GARBAGE_DER: &[u8] = b"0 not a CMS structure";

/// The signing time the writers assert.
pub(super) const SIGNING_TIME: SigningTime = SigningTime {
    year: 2026,
    month: 6,
    day: STAMPED,
    hour: NOON,
    minute: 0,
    second: 0,
};

/// Which signer signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Signer {
    /// The P-256 signer issued by the root.
    Direct,
    /// The P-256 signer issued by the intermediate.
    Issued,
    /// The RSA-2048 signer issued by the root.
    Rsa,
}

/// Which authority timestamps the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stamp {
    /// No timestamp.
    None,
    /// The TSA under the anchored time-stamping root.
    Anchored,
    /// The TSA under the self-made root.
    SelfMade,
}
/// `der` trusted for `role` without bounds.
pub(super) fn anchor(der: &[u8], role: AnchorRole) -> TrustAnchor {
    TrustAnchor::new(
        OwnedCert::from_der(der).expect("anchor parses"),
        role,
        vec![GrantedPeriod::unbounded()],
    )
    .expect("an anchor with a period")
}

/// Verify `bytes` at [`NOW`] under `anchors`.
pub(super) fn verify_under(
    bytes: Vec<u8>,
    anchors: &TrustAnchors,
) -> Result<DocumentReport, DocumentFailure> {
    verify(
        &DocumentFile::from_file(std::io::Cursor::new(bytes))?,
        anchors,
        day(NOW),
    )
}

/// The one judged signature of a report.
/// The verdict on a fixture that carries no revocation evidence and
/// fetches none: nothing proven wrong, the revocation status unknown.
pub(super) const UNCONFIRMED_REVOCATION: Verdict =
    Verdict::Indeterminate(Indeterminate::RevocationUnknown);

pub(super) fn only(report: &DocumentReport) -> &SignatureReport {
    let [row] = exactly(report.rows(), "one signature");
    judged(row)
}

/// The report of a judged row.
pub(super) fn judged(row: &SignatureRow) -> &SignatureReport {
    match row.outcome() {
        SignatureOutcome::Judged(report) => Some(report),
        SignatureOutcome::Unsupported { .. } => None,
    }
    .expect("the signature was judged")
}

/// What a timestamp report was found to be, without its authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    /// Anchored at this time.
    Anchored(DateTime),
    /// Claiming this time.
    Claimed(DateTime),
    /// Invalid for this reason.
    Invalid(TimestampError),
    /// Not judged.
    Unsupported,
}

/// The kind of `report`.
pub(super) fn kind(report: &TimestampReport) -> Kind {
    match report {
        TimestampReport::Anchored { time, .. } => Kind::Anchored(*time),
        TimestampReport::Claimed { time, .. } => Kind::Claimed(*time),
        TimestampReport::Invalid { error, .. } => Kind::Invalid(*error),
        TimestampReport::Unsupported { .. } => Kind::Unsupported,
    }
}

/// The kinds of `reports`.
pub(super) fn kinds(reports: &[TimestampReport]) -> Vec<Kind> {
    reports.iter().map(kind).collect()
}

/// The DER of each certificate of `path`.
pub(super) fn ders(path: &CertificationPath) -> Vec<Vec<u8>> {
    path.certificates().iter().map(OwnedCert::to_der).collect()
}

/// Change one byte inside the first signed span.
pub(super) fn tamper(mut pdf: Vec<u8>) -> Vec<u8> {
    let at = pdf
        .windows(MEDIA_BOX.len())
        .position(|window| window == MEDIA_BOX)
        .expect("media box present");
    pdf.get_mut(at..at.saturating_add(MEDIA_BOX.len()))
        .expect("in range")
        .copy_from_slice(TAMPERED_MEDIA_BOX);
    pdf
}

/// `pdf` with a document timestamp from the anchored TSA at
/// [`STAMPED`].
pub(super) fn with_document_timestamp(world: &World, pdf: &[u8]) -> Vec<u8> {
    with_document_timestamp_at(world, pdf, day(STAMPED))
}

pub(super) fn with_document_timestamp_at(world: &World, pdf: &[u8], at: DateTime) -> Vec<u8> {
    let placeholder =
        prepare_document_timestamp(pdf, DEFAULT_SIGNATURE_CAPACITY).expect("prepares");
    let token = timestamp_token(
        &world.tsa,
        &world.tsa_key,
        DigestAlgorithm::Sha256,
        &placeholder.digest(DigestAlgorithm::Sha256),
        at,
    );
    placeholder.finish(&token).expect("finishes")
}
