// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::validation::ValidationMaterial;

use std::path::Path;
use std::process::Command;

use super::{DataObject, Format, SignatureMetadata, SignerParameters, plan};
use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};
use refineid_cms::x509::Certificate;

/// Run a command in `directory` and fail loudly, returning output.
fn run_in(directory: &Path, program: &str, arguments: &[&str]) -> String {
    let output = Command::new(program)
        .current_dir(directory)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{program} not runnable: {error}"));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "{program} {arguments:?} failed:\n{combined}"
    );
    combined
}

/// Stand in for the card: sign the plan's octets with OpenSSL,
/// producing the same PKCS#1 signature a card with an RSA key
/// would.
fn sign_like_a_card(dir: &Path, to_be_signed: &[u8]) -> Vec<u8> {
    std::fs::write(dir.join("tbs.bin"), to_be_signed).expect("write tbs");
    run_in(
        dir,
        "openssl",
        &[
            "dgst", "-sha256", "-sign", "key.pem", "-out", "sig.bin", "tbs.bin",
        ],
    );
    std::fs::read(dir.join("sig.bin")).expect("signature")
}

/// A key and certificate in `dir`, and the parsed DER.
fn issue_certificate(dir: &Path, common_name: &str) -> Vec<u8> {
    run_in(
        dir,
        "openssl",
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:3072",
            "-sha256",
            "-days",
            "1",
            "-nodes",
            "-subj",
            &format!("/CN={common_name}"),
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ],
    );
    run_in(
        dir,
        "openssl",
        &[
            "x509", "-in", "cert.pem", "-outform", "DER", "-out", "cert.der",
        ],
    );
    std::fs::read(dir.join("cert.der")).expect("cert.der")
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(name);
    let _ignored = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn parameters_for<'a>(certificate: &'a Certificate<'a>) -> SignerParameters<'a> {
    SignerParameters {
        certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
        signing_time: Some(SigningTime {
            year: 2026,
            month: 8,
            day: 3,
            hour: 12,
            minute: 34,
            second: 56,
        }),
    }
}

/// A detached `CAdES` routed through this module, checked by
/// OpenSSL against the original file.
#[test]
#[ignore = "requires the openssl binary"]
fn openssl_verifies_a_routed_cades() {
    let dir = scratch("refineid-document-cades");
    let certificate_der = issue_certificate(&dir, "RefineID document CAdES");
    let certificate = crate::test_support::parse_certificate_for_test(&certificate_der);
    let parameters = parameters_for(&certificate);

    let content = b"RefineID -- declaration d'un moyen de cryptologie".to_vec();
    std::fs::write(dir.join("doc.bin"), &content).expect("write doc");
    let objects = vec![DataObject {
        name: "doc.bin".to_owned(),
        mime_type: "application/octet-stream".to_owned(),
        content,
    }];

    let document_plan = plan(
        Format::CadesDetached,
        objects,
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plan");
    let signature = sign_like_a_card(&dir, document_plan.to_be_signed());
    let cms = document_plan
        .finish(&parameters, &signature, &[], &ValidationMaterial::default())
        .expect("finish");
    std::fs::write(dir.join("out.p7s"), &cms).expect("write cms");

    let report = run_in(
        &dir,
        "openssl",
        &[
            "cms",
            "-verify",
            "-inform",
            "DER",
            "-in",
            "out.p7s",
            "-content",
            "doc.bin",
            "-binary",
            "-CAfile",
            "cert.pem",
            "-purpose",
            "any",
            "-out",
            "/dev/null",
        ],
    );
    println!("{report}");

    // And it must refuse a document that changed.
    std::fs::write(dir.join("doc.bin"), b"tampered").expect("tamper");
    let tampered = Command::new("openssl")
        .current_dir(&dir)
        .args([
            "cms",
            "-verify",
            "-inform",
            "DER",
            "-in",
            "out.p7s",
            "-content",
            "doc.bin",
            "-binary",
            "-CAfile",
            "cert.pem",
            "-purpose",
            "any",
            "-out",
            "/dev/null",
        ])
        .output()
        .expect("openssl runnable");
    assert!(
        !tampered.status.success(),
        "a changed document must break the signature"
    );
}

/// An `ASiC-E` container routed through this module, taken apart by
/// `unzip` and checked by `xmlsec1`.
#[test]
#[ignore = "requires the openssl, xmlsec1 and unzip binaries"]
fn xmlsec1_verifies_a_routed_container() {
    let dir = scratch("refineid-document-asice");
    let certificate_der = issue_certificate(&dir, "RefineID document ASiC");
    let certificate = crate::test_support::parse_certificate_for_test(&certificate_der);
    let parameters = parameters_for(&certificate);

    let objects = vec![
        DataObject {
            name: "dossier.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            content: b"declaration d'un moyen de cryptologie".to_vec(),
        },
        DataObject {
            name: "annexe.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            content: b"fiche technique".to_vec(),
        },
    ];

    let document_plan = plan(
        Format::AsicEXades,
        objects,
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plan");
    let signature = sign_like_a_card(&dir, document_plan.to_be_signed());
    let container = document_plan
        .finish(&parameters, &signature, &[], &ValidationMaterial::default())
        .expect("finish");
    std::fs::write(dir.join("out.asice"), &container).expect("write container");

    run_in(&dir, "unzip", &["-o", "-q", "out.asice", "-d", "extracted"]);
    let report = run_in(
        &dir.join("extracted"),
        "xmlsec1",
        &[
            "--verify",
            "--verbose",
            "--trusted-pem",
            "../cert.pem",
            "--id-attr:Id",
            "http://uri.etsi.org/01903/v1.3.2#:SignedProperties",
            "META-INF/signatures0.xml",
        ],
    );
    println!("{report}");
    assert!(
        report.contains("Verification status: OK"),
        "the routed container must verify:\n{report}"
    );
    assert!(
        report.contains("SignedInfo References (ok/all): 3/3"),
        "every reference must be checked:\n{report}"
    );
}
