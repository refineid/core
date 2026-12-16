// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{DecodeError, decode, decode_url, encode, encode_url};

/// First octet of a two-octet fixture whose encoding exercises both
/// alphabet differences (`+` -> `-` and `/` -> `_`).
const SWAPPED_FIRST: u8 = 0xFB;
/// Second octet of the alphabet-difference fixture.
const SWAPPED_SECOND: u8 = 0xFF;

/// Padded standard vectors (RFC 4648 sec.10).
#[test]
fn standard_round_trip_matches_the_rfc_vectors() {
    for (plain, encoded) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(encode(plain.as_bytes()), encoded, "encode {plain:?}");
        assert_eq!(
            decode(encoded).as_deref(),
            Ok(plain.as_bytes()),
            "decode {encoded:?}"
        );
    }
}

/// URL-safe form drops the padding and swaps two characters.
#[test]
fn url_safe_round_trip() {
    let swapped = [SWAPPED_FIRST, SWAPPED_SECOND];
    assert_eq!(encode_url(b"foobar"), "Zm9vYmFy");
    assert_eq!(encode_url(b"f"), "Zg");
    assert_eq!(encode_url(&swapped), "-_8");
    assert_eq!(decode_url("Zm9vYmFy").as_deref(), Ok(b"foobar".as_slice()));
    assert_eq!(decode_url("Zg").as_deref(), Ok(b"f".as_slice()));
    assert_eq!(decode_url("-_8").as_deref(), Ok(swapped.as_slice()));
}

/// Padded URL-safe input is accepted too.
#[test]
fn url_safe_accepts_padding() {
    assert_eq!(decode_url("Zg==").as_deref(), Ok(b"f".as_slice()));
}

/// Bad alphabet, bad length, misplaced padding, and non-canonical
/// trailing bits (RFC 4648 sec.3.5) are refused.
#[test]
fn malformed_input_is_refused() {
    for text in [
        "Zg",
        "Zg=",
        "Zm9vYmFy=",
        "Zm9!",
        "Zm9v\nYmFy",
        "Z=g=",
        "====",
        "Zh==",
        "Zmx=",
    ] {
        assert_eq!(decode(text), Err(DecodeError), "standard {text:?}");
    }
    for text in [
        "Z",
        "Zg=",
        "Zm9vY",
        "Zm9vYmFy=",
        "Zg*=",
        "Z=g",
        "====",
        "Zh==",
        "Zmx=",
        "Zh",
        "Zmx",
    ] {
        assert_eq!(decode_url(text), Err(DecodeError), "url-safe {text:?}");
    }
}
