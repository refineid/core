// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Binding, Challenge, Origin, Sha256, Sha384};
use base64ct::{Base64, Encoding as _};

const NONCE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr";
const SITE: &str = "https://example.test";

#[test]
fn web_eid_hashes_the_exact_challenge_text_and_serialized_origin() -> Result<(), &'static str> {
    let origin = Origin::parse(SITE).ok_or("origin")?;
    let nonce = Challenge::parse(NONCE).ok_or("challenge")?;
    let a = nonce.sha256(origin);
    let b = nonce.sha384(origin);
    // Independently computed with System.Security.Cryptography.
    assert_eq!(
        Base64::encode_string(a.digest()),
        "oGkDpEGgwDSwJAHHmrLRfYY6jq+Gozaj91LdL+lnZyQ="
    );
    assert_eq!(
        Base64::encode_string(b.digest()),
        "eTZMNzoC5Q8x8Sff6Jey1qs9osEh08V6/I8dBE0MEoZhgC3X/5Hx224TVXZzogV5"
    );
    assert!(Binding::<Sha256>::matches(SITE, a.nonce_hash(), a.digest()));
    assert!(Binding::<Sha384>::matches(SITE, b.nonce_hash(), b.digest()));
    assert!(!Binding::<Sha256>::matches(
        SITE,
        b.nonce_hash(),
        a.digest()
    ));
    assert!(!Binding::<Sha384>::matches(
        "https://other.example",
        b.nonce_hash(),
        b.digest()
    ));
    Ok(())
}

#[test]
fn canonical_origin_and_nonce_are_required_at_ingress() {
    const HEX_IPV4: &str = "https://0x7f000001";
    const MAX_NONCE: usize = 128;
    for invalid in [
        "https://127.1",
        "https://0177.0.0.1",
        HEX_IPV4,
        "https://example.test:0",
        "https://example.test:443",
        "https://a/b",
        "https://a?b",
        "https://a#b",
        "https://a@b",
        "http://example.test",
        "https://a..b",
        "https://a.B",
        "https://-a",
        "https://a:014",
        "https://a:65536",
        "https://a\n",
        "https://a\\b",
    ] {
        assert!(Origin::parse(invalid).is_none());
    }
    assert!(Origin::parse("https://xn--tst-qla.example:8443").is_some());
    assert!(super::valid_web_origin("https://example.test:443"));
    assert!(Challenge::parse(&NONCE[1..]).is_none());
    assert!(Challenge::parse(&format!("{NONCE} ")).is_none());
    assert!(Challenge::parse(&format!("{NONCE}\n")).is_none());
    assert!(Challenge::parse(&"a".repeat(MAX_NONCE)).is_some());
    assert!(Challenge::parse(&"a".repeat(MAX_NONCE + 1)).is_none());
}
