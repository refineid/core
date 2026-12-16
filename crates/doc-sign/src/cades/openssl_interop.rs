// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::validation::ValidationMaterial;
use std::process::Command;

use super::{
    DigestAlgorithm, Encapsulation, SignatureAlgorithm, SignerParameters, SigningTime,
    signed_attributes, signed_data,
};

/// RSA modulus bit length passed to `openssl genrsa` for throwaway interop keys.
const INTEROP_RSA_KEY_BITS: &str = "3072";

const INTEROP_YEAR: u16 = 2026;
const INTEROP_MONTH: u8 = 8;
const INTEROP_DAY: u8 = 3;
const INTEROP_HOUR: u8 = 12;

const UNIX_EPOCH_YEAR: u16 = 1970;
const UNIX_2026_START_SECS: u64 = 1_767_225_600;
const UNIX_2024_LEAP_DAY_SECS: u64 = 1_709_210_096;
const LEAP_YEAR: u16 = 2024;
const LEAP_MONTH: u8 = 2;
const LEAP_DAY: u8 = 29;
const LEAP_HOUR: u8 = 12;
const LEAP_MINUTE: u8 = 34;
const LEAP_SECOND: u8 = 56;

/// Runs a command, returning stdout and failing loudly otherwise.
fn run(program: &str, args: &[&str]) -> Vec<u8> {
    let output = Command::new(program)
        .args(args)
        .output()
        .expect("external command runnable");
    assert!(
        output.status.success(),
        "{program} {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[test]
#[ignore = "requires the openssl binary"]
fn openssl_verifies_an_attached_signature() {
    let dir = std::env::temp_dir().join("refineid-cades-interop");
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = |name: &str| dir.join(name).to_string_lossy().into_owned();

    // A throwaway signer. The card is simulated by asking OpenSSL
    // to raw-sign the same digest the card would be given.
    run(
        "openssl",
        &["genrsa", "-out", &path("key.pem"), INTEROP_RSA_KEY_BITS],
    );
    run(
        "openssl",
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            &path("key.pem"),
            "-out",
            &path("cert.pem"),
            "-sha256",
            "-days",
            "1",
            "-subj",
            "/CN=RefineID CAdES interop",
        ],
    );
    run(
        "openssl",
        &[
            "x509",
            "-in",
            &path("cert.pem"),
            "-outform",
            "DER",
            "-out",
            &path("cert.der"),
        ],
    );

    let cert_der = std::fs::read(path("cert.der")).expect("cert der");
    let certificate = crate::test_support::parse_certificate_for_test(&cert_der);
    let document = b"RefineID -- declaration of a means of cryptology";

    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: Some(SigningTime {
            year: INTEROP_YEAR,
            month: INTEROP_MONTH,
            day: INTEROP_DAY,
            hour: INTEROP_HOUR,
            minute: 0,
            second: 0,
        }),
    };

    let content_digest = parameters.digest_algorithm.digest(document);
    let attributes = signed_attributes(&parameters, &content_digest);

    // What the card would be handed. Signed here by OpenSSL over
    // the same octets, using PKCS#1 v1.5 with SHA-256.
    std::fs::write(path("tbs.der"), attributes.as_bytes()).expect("write tbs");
    run(
        "openssl",
        &[
            "dgst",
            "-sha256",
            "-sign",
            &path("key.pem"),
            "-out",
            &path("sig.bin"),
            &path("tbs.der"),
        ],
    );
    let signature = std::fs::read(path("sig.bin")).expect("signature");

    let cms = signed_data(
        &parameters,
        &attributes,
        &signature,
        Encapsulation::Attached,
        document,
        &ValidationMaterial::default(),
        &[],
    );
    std::fs::write(path("out.p7s"), &cms).expect("write cms");

    // The verdict that counts.
    run(
        "openssl",
        &[
            "cms",
            "-verify",
            "-inform",
            "DER",
            "-in",
            &path("out.p7s"),
            "-CAfile",
            &path("cert.pem"),
            "-purpose",
            "any",
            "-out",
            &path("recovered.bin"),
        ],
    );
    let recovered = std::fs::read(path("recovered.bin")).expect("recovered content");
    assert_eq!(recovered, document, "OpenSSL recovered the signed content");
}

#[test]
#[ignore = "requires the openssl binary"]
fn openssl_verifies_a_detached_signature() {
    let dir = std::env::temp_dir().join("refineid-cades-interop-detached");
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = |name: &str| dir.join(name).to_string_lossy().into_owned();

    run(
        "openssl",
        &["genrsa", "-out", &path("key.pem"), INTEROP_RSA_KEY_BITS],
    );
    run(
        "openssl",
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            &path("key.pem"),
            "-out",
            &path("cert.pem"),
            "-sha256",
            "-days",
            "1",
            "-subj",
            "/CN=RefineID CAdES detached",
        ],
    );
    run(
        "openssl",
        &[
            "x509",
            "-in",
            &path("cert.pem"),
            "-outform",
            "DER",
            "-out",
            &path("cert.der"),
        ],
    );

    let cert_der = std::fs::read(path("cert.der")).expect("cert der");
    let certificate = crate::test_support::parse_certificate_for_test(&cert_der);
    let document = b"detached over the document, as PAdES and ASiC need";
    std::fs::write(path("doc.bin"), document).expect("write doc");

    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: None,
    };
    let content_digest = parameters.digest_algorithm.digest(document);
    let attributes = signed_attributes(&parameters, &content_digest);
    std::fs::write(path("tbs.der"), attributes.as_bytes()).expect("write tbs");
    run(
        "openssl",
        &[
            "dgst",
            "-sha256",
            "-sign",
            &path("key.pem"),
            "-out",
            &path("sig.bin"),
            &path("tbs.der"),
        ],
    );
    let signature = std::fs::read(path("sig.bin")).expect("signature");

    let cms = signed_data(
        &parameters,
        &attributes,
        &signature,
        Encapsulation::Detached,
        &[],
        &ValidationMaterial::default(),
        &[],
    );
    std::fs::write(path("out.p7s"), &cms).expect("write cms");

    run(
        "openssl",
        &[
            "cms",
            "-verify",
            "-inform",
            "DER",
            "-in",
            &path("out.p7s"),
            "-content",
            &path("doc.bin"),
            "-CAfile",
            &path("cert.pem"),
            "-purpose",
            "any",
            "-out",
            &path("/dev/null"),
        ],
    );
}

#[test]
fn unix_epoch_is_1970_01_01() {
    let time = SigningTime::from_unix_secs(0);
    assert_eq!(
        (
            time.year,
            time.month,
            time.day,
            time.hour,
            time.minute,
            time.second
        ),
        (UNIX_EPOCH_YEAR, 1, 1, 0, 0, 0)
    );
}

#[test]
fn known_dates_round_trip_through_civil() {
    // 2026-01-01 00:00:00 UTC.
    let time = SigningTime::from_unix_secs(UNIX_2026_START_SECS);
    assert_eq!(
        (
            time.year,
            time.month,
            time.day,
            time.hour,
            time.minute,
            time.second
        ),
        (INTEROP_YEAR, 1, 1, 0, 0, 0)
    );
    // 2024-02-29 12:34:56 UTC: leap day plus a time of day.
    let time = SigningTime::from_unix_secs(UNIX_2024_LEAP_DAY_SECS);
    assert_eq!(
        (
            time.year,
            time.month,
            time.day,
            time.hour,
            time.minute,
            time.second
        ),
        (
            LEAP_YEAR,
            LEAP_MONTH,
            LEAP_DAY,
            LEAP_HOUR,
            LEAP_MINUTE,
            LEAP_SECOND
        )
    );
}
