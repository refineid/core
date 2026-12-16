// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use super::{BestSignatureTime, PendingSignedName, signed_document_path};
use crate::document::Format;
use crate::test_util::{TestResult, check};
use crate::timestamp::VerifiedTimestampToken;
use refineid_cms::x509::{DateTime, OwnedCert};

/// A synthetic signing time, 2001-02-03T04:05:06Z.
const SIGNED_YEAR: u16 = 2001;
const SIGNED_MONTH: u8 = 2;
const SIGNED_DAY: u8 = 3;
const SIGNED_HOUR: u8 = 4;
const SIGNED_MINUTE: u8 = 5;
const SIGNED_SECOND: u8 = 6;

fn signed_at() -> Result<DateTime, String> {
    DateTime::new(
        SIGNED_YEAR,
        SIGNED_MONTH,
        SIGNED_DAY,
        SIGNED_HOUR,
        SIGNED_MINUTE,
        SIGNED_SECOND,
    )
    .map_err(|e| format!("signing time: {e}"))
}

fn named(inputs: &[&str], format: Format) -> Result<PathBuf, String> {
    let inputs: Vec<PathBuf> = inputs.iter().map(PathBuf::from).collect();
    Ok(signed_document_path(&inputs, format, signed_at()?))
}

#[test]
fn a_signed_document_is_named_by_stem_and_utc_signing_time() -> TestResult {
    check(
        &named(&["/documents/report.pdf"], Format::Pades)?,
        &PathBuf::from("/documents/report-signed-2001-02-03T04-05-06Z.pdf"),
        "pades",
    )?;
    check(
        &named(&["/documents/report.pdf"], Format::AsicEXades)?,
        &PathBuf::from("/documents/report-signed-2001-02-03T04-05-06Z.asice"),
        "asice over a pdf",
    )
}

#[test]
fn pades_keeps_the_extension_as_written() -> TestResult {
    check(
        &named(&["/documents/Report.PDF"], Format::Pades)?,
        &PathBuf::from("/documents/Report-signed-2001-02-03T04-05-06Z.PDF"),
        "uppercase kept",
    )
}

#[test]
fn a_container_takes_the_container_extension() -> TestResult {
    check(
        &named(&["/documents/notes.txt"], Format::AsicEXades)?,
        &PathBuf::from("/documents/notes-signed-2001-02-03T04-05-06Z.asice"),
        "asice-xades",
    )?;
    check(
        &named(&["/documents/notes.txt"], Format::AsicECades)?,
        &PathBuf::from("/documents/notes-signed-2001-02-03T04-05-06Z.asice"),
        "asice-cades",
    )
}

#[test]
fn a_set_is_a_portfolio_beside_the_first_input() -> TestResult {
    check(
        &named(
            &["/documents/report.pdf", "/attachments/notes.txt"],
            Format::AsicEXades,
        )?,
        &PathBuf::from("/documents/portfolio-signed-2001-02-03T04-05-06Z.asice"),
        "portfolio",
    )
}

#[test]
fn cades_takes_its_cms_extensions() -> TestResult {
    check(
        &named(&["/documents/notes.txt"], Format::Cades)?,
        &PathBuf::from("/documents/notes-signed-2001-02-03T04-05-06Z.p7m"),
        "attached",
    )?;
    check(
        &named(&["/documents/notes.txt"], Format::CadesDetached)?,
        &PathBuf::from("/documents/notes-signed-2001-02-03T04-05-06Z.p7s"),
        "detached",
    )
}

#[test]
fn a_relative_input_names_a_relative_output() -> TestResult {
    check(
        &named(&["report.pdf"], Format::Pades)?,
        &PathBuf::from("report-signed-2001-02-03T04-05-06Z.pdf"),
        "relative",
    )
}

#[test]
fn the_name_without_time_drops_only_the_time() -> TestResult {
    let set = PendingSignedName::new(
        vec![
            PathBuf::from("/documents/report.pdf"),
            PathBuf::from("/attachments/notes.txt"),
        ],
        Format::AsicEXades,
        signed_at()?,
    );
    check(
        &set.file_name_without_time(),
        &"portfolio-signed.asice".to_owned(),
        "portfolio",
    )?;
    let one = PendingSignedName::new(
        vec![PathBuf::from("/documents/report.pdf")],
        Format::AsicECades,
        signed_at()?,
    );
    check(
        &one.file_name_without_time(),
        &"report-signed.asice".to_owned(),
        "one file",
    )
}

/// A synthetic clock reading, 2001-02-03T05:00:00Z.
const CLOCK_HOUR: u8 = 5;
const CLOCK_MINUTE: u8 = 0;
const CLOCK_SECOND: u8 = 0;
/// A later synthetic timestamp generation time,
/// 2001-02-03T04:05:07Z.
const LATER_SECOND: u8 = 7;

fn clock() -> Result<DateTime, String> {
    DateTime::new(
        SIGNED_YEAR,
        SIGNED_MONTH,
        SIGNED_DAY,
        CLOCK_HOUR,
        CLOCK_MINUTE,
        CLOCK_SECOND,
    )
    .map_err(|e| format!("clock: {e}"))
}

fn later() -> Result<DateTime, String> {
    DateTime::new(
        SIGNED_YEAR,
        SIGNED_MONTH,
        SIGNED_DAY,
        SIGNED_HOUR,
        SIGNED_MINUTE,
        LATER_SECOND,
    )
    .map_err(|e| format!("later time: {e}"))
}

/// A certificate standing in for a timestamp signer; only the
/// generation time is consulted.
const SIGNER_DER_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test-vectors/dvv-gov-root-ca-g3-rsa.der"
);

fn token_at(generated_at: DateTime) -> Result<VerifiedTimestampToken, Box<dyn core::error::Error>> {
    let signer_der = std::fs::read(SIGNER_DER_PATH)?;
    Ok(VerifiedTimestampToken::from_parts_for_test(
        Vec::new(),
        OwnedCert::from_der(&signer_der)?,
        Vec::new(),
        generated_at,
    ))
}

fn pending() -> Result<PendingSignedName, String> {
    Ok(PendingSignedName::new(
        vec![PathBuf::from("/documents/report.pdf")],
        Format::Pades,
        clock()?,
    ))
}

#[test]
fn the_name_carries_the_signature_timestamp_time() -> TestResult {
    let best = BestSignatureTime::of_signature_timestamps(&[token_at(signed_at()?)?]);
    check(
        &pending()?.path(best),
        &PathBuf::from("/documents/report-signed-2001-02-03T04-05-06Z.pdf"),
        "timestamp time, not the clock",
    )
}

#[test]
fn without_a_signature_timestamp_the_name_carries_the_clock() -> TestResult {
    let best = BestSignatureTime::of_signature_timestamps(&[]);
    check(&best, &None, "no timestamp, no best time")?;
    check(
        &pending()?.path(best),
        &PathBuf::from("/documents/report-signed-2001-02-03T05-00-00Z.pdf"),
        "the clock",
    )
}

#[test]
fn several_signature_timestamps_give_the_earliest_time() -> TestResult {
    let best =
        BestSignatureTime::of_signature_timestamps(&[token_at(later()?)?, token_at(signed_at()?)?]);
    check(
        &best.map(BestSignatureTime::instant),
        &Some(signed_at()?),
        "earliest genTime",
    )
}
