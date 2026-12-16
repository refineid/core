// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::validation::ValidationMaterial;
use std::process::Command;

use super::tests::minimal_pdf;
use super::{
    DEFAULT_SIGNATURE_CAPACITY, SignatureMetadata, StampLanguage, VisibleSignature, prepare,
};
use crate::cades::{
    DigestAlgorithm, Encapsulation, SignatureAlgorithm, SignerParameters, signed_attributes,
    signed_data,
};

/// RSA modulus bit length passed to `openssl genrsa` for throwaway interop keys.
const INTEROP_RSA_KEY_BITS: &str = "3072";

/// Runs a command, returning stdout, failing loudly otherwise.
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
#[ignore = "requires openssl and pdfsig (poppler)"]
fn pdfsig_accepts_a_signed_document() {
    let dir = std::env::temp_dir().join("refineid-pades-interop");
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
            "/CN=RefineID PAdES interop",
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

    // 1. Reserve the hole and learn what has to be signed.
    let metadata = SignatureMetadata {
        reason: Some("Declaration d'un moyen de cryptologie".to_owned()),
        location: Some("Helsinki".to_owned()),
        visible_signature: Some(VisibleSignature::verification(StampLanguage::Finnish)),
        ..SignatureMetadata::default()
    };
    let placeholder =
        prepare(&minimal_pdf(), &metadata, DEFAULT_SIGNATURE_CAPACITY).expect("prepares");

    // 2. Digest the byte ranges -- what the CAdES attests to.
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: None,
    };
    let content_digest = placeholder.digest(DigestAlgorithm::Sha256);
    let attributes = signed_attributes(&parameters, &content_digest);

    // 3. The card's job, done here by OpenSSL over the same octets.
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

    // 4. Detached CAdES, spliced into the reserved hole.
    let cms = signed_data(
        &parameters,
        &attributes,
        &signature,
        Encapsulation::Detached,
        &[],
        &ValidationMaterial::default(),
        &[],
    );
    let signed_pdf = placeholder.finish(&cms).expect("cms fits");
    std::fs::write(path("signed.pdf"), &signed_pdf).expect("write pdf");

    // 5. The verdict from an implementation that is not ours.
    let report = String::from_utf8_lossy(&run("pdfsig", &[&path("signed.pdf")])).into_owned();
    println!("{report}");
    assert!(
        report.contains("Signature #1"),
        "pdfsig found no signature:\n{report}"
    );
    assert!(
        report.contains("Signature is Valid"),
        "pdfsig rejected the signature:\n{report}"
    );
}
