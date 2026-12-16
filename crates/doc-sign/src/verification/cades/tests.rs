// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CadesArchiveTimestamp, CadesSignature, Content, EssBinding, TimestampError, split_values,
};
use crate::testkit::{
    CertificateSpec, CmsParts, SEQUENCE, TestCurve, TestKey, attribute, certificate, cms, day, tlv,
};
use refineid_cms::oid::known;

/// Serial of the fixture signer.
const SERIAL: u8 = 1;
/// Day the fixture signer's validity starts.
const FIRST_DAY: u8 = 1;
/// Day it ends.
const LAST_DAY: u8 = 28;

#[test]
fn values_split_whole_and_the_walk_ends() {
    assert!(split_values(b"").is_empty());
    let first = tlv(SEQUENCE, b"first");
    let second = tlv(SEQUENCE, b"second");
    let both = [first.clone(), second.clone()].concat();
    assert_eq!(split_values(&both), [first.as_slice(), second.as_slice()]);
    let torn = [first.as_slice(), b"x"].concat();
    assert_eq!(
        split_values(&torn),
        [first.as_slice(), b"x".as_slice()],
        "an unreadable tail is one value, and the walk stops there"
    );
}

#[test]
fn an_archive_timestamp_over_absent_content_is_refused() {
    let key = TestKey::derive(TestCurve::P256, b"archive content signer");
    let der = certificate(
        &CertificateSpec {
            serial: SERIAL,
            subject: "Archive Content Signer",
            issuer: "Archive Content Signer",
            not_before: day(FIRST_DAY),
            not_after: day(LAST_DAY),
            extensions: Vec::new(),
        },
        &key,
        &key,
    );
    let mut parts = CmsParts::detached(&key, &der, b"content");
    parts.unsigned_attributes = vec![attribute(
        known::ARCHIVE_TIME_STAMP_V3,
        &tlv(SEQUENCE, b"token"),
    )];
    let signature = CadesSignature::parse(&cms(&parts)).expect("parses");
    let verdict = signature.verify(Content::Attached, EssBinding::NotRequired);
    assert_eq!(
        verdict.archive_timestamps,
        [CadesArchiveTimestamp::V3(Err(TimestampError::Malformed(
            "archive-time-stamp-v3 over a signature without its content"
        )))]
    );
}
