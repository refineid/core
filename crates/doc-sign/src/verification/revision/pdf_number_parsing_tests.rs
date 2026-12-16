// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::parse_pdf_number;

#[test]
fn parses_valid_integers_and_reals() {
    assert_eq!(parse_pdf_number(b"0"), Some(0.0));
    assert_eq!(parse_pdf_number(b"-1"), Some(-1.0));
    assert_eq!(parse_pdf_number(b"+42.5"), Some(42.5));
    assert_eq!(parse_pdf_number(b"42.125"), Some(42.125));
    assert_eq!(parse_pdf_number(b".5"), Some(0.5));
    assert_eq!(parse_pdf_number(b"10."), Some(10.0));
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
