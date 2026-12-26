// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{EcCurve, NamedCurvePoint};
use refineid_cms::testkit::{TestCurve, TestKey};
use refineid_cms::x509::SpkiDer;

#[test]
fn a_valid_sec1_shape_alone_does_not_establish_a_named_curve_profile() {
    let der = TestKey::derive(TestCurve::P256, b"wrong-width").spki();
    let point = SpkiDer::try_from(der.as_slice())
        .expect("fixture")
        .ec_public_key_point()
        .expect("uncompressed point");
    assert!(NamedCurvePoint::new(EcCurve::Secp384r1, point.clone()).is_none());
    assert!(NamedCurvePoint::new(EcCurve::Other, point).is_none());
}
