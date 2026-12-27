// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{DateTime, PublicKeyAlgorithm, renewal_limit};
use refineid_cms::x509::EcCurve;

#[test]
fn dss_limits_never_extend_certificate_validity() {
    const SMALL_KEY: usize = 2048;
    const LARGE_KEY: usize = 3072;
    const RSA_LIMIT: &str = "2027-01-01T00:00:00Z";
    const LARGE_RSA_LIMIT: &str = "2035-01-01T00:00:00Z";
    const BEFORE: &str = "2026-03-01T00:00:00Z";
    const AFTER: &str = "2040-03-01T00:00:00Z";
    let instant = |date: &str| date.parse::<DateTime>().expect("policy date");
    let rsa = |modulus_bits| PublicKeyAlgorithm::Rsa { modulus_bits };
    let end = instant(AFTER);
    assert_eq!(renewal_limit(rsa(SMALL_KEY), end), Some(instant(RSA_LIMIT)));
    assert_eq!(
        renewal_limit(rsa(LARGE_KEY), end),
        Some(instant(LARGE_RSA_LIMIT))
    );
    assert_eq!(
        renewal_limit(rsa(SMALL_KEY), instant(BEFORE)),
        Some(instant(BEFORE))
    );
    assert_eq!(
        renewal_limit(PublicKeyAlgorithm::Ec(EcCurve::Secp256r1), end),
        Some(end)
    );
    assert_eq!(renewal_limit(PublicKeyAlgorithm::Other, end), None);
}
