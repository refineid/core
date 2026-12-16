// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::parse_pdf_number;

const ZERO_REAL: f64 = 0.0;
const NEGATIVE_ONE_REAL: f64 = -1.0;
const POSITIVE_FORTY_TWO_HALF: f64 = 42.5;
const FORTY_TWO_EIGHTH: f64 = 42.125;
const ONE_HALF: f64 = 0.5;
const TEN_REAL: f64 = 10.0;

#[test]
fn parses_valid_integers_and_reals() {
    assert_eq!(parse_pdf_number(b"0"), Some(ZERO_REAL));
    assert_eq!(parse_pdf_number(b"-1"), Some(NEGATIVE_ONE_REAL));
    assert_eq!(parse_pdf_number(b"+42.5"), Some(POSITIVE_FORTY_TWO_HALF));
    assert_eq!(parse_pdf_number(b"42.125"), Some(FORTY_TWO_EIGHTH));
    assert_eq!(parse_pdf_number(b".5"), Some(ONE_HALF));
    assert_eq!(parse_pdf_number(b"10."), Some(TEN_REAL));
}

#[test]
fn rejects_nan_inf_and_exponents() {
    assert_eq!(parse_pdf_number(b"NaN"), None);
    assert_eq!(parse_pdf_number(b"nan"), None);
    assert_eq!(parse_pdf_number(b"inf"), None);
    assert_eq!(parse_pdf_number(b"-inf"), None);
    assert_eq!(parse_pdf_number(b"+inf"), None);
    assert_eq!(parse_pdf_number(b"1e5"), None);
    assert_eq!(parse_pdf_number(b"1E-3"), None);
    assert_eq!(parse_pdf_number(b"."), None);
    assert_eq!(parse_pdf_number(b"+"), None);
    assert_eq!(parse_pdf_number(b"-"), None);
    assert_eq!(parse_pdf_number(b"+."), None);
    assert_eq!(parse_pdf_number(b""), None);
}
