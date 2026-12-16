// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::validation::ValidationMaterial;

use std::path::Path;
use std::process::Command;

use super::{DataObject, SignerParameters, plan};
use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SigningTime};

/// Run a command in `directory`, returning its output, failing
/// loudly.
///
/// The working directory matters: `xmlsec1` resolves a relative
/// reference URI against the process's directory rather than the
/// document's, so it has to be run from inside the container.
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

#[test]
#[ignore = "requires the xmlsec1 and openssl binaries"]
#[allow(
    clippy::too_many_lines,
    reason = "the external interoperability transcript is clearest as one linear test"
)]
fn xmlsec1_verifies_the_signature() {
    let dir = std::env::temp_dir().join("refineid-xades-interop");
    let _ignored = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let run = |program: &str, arguments: &[&str]| run_in(&dir, program, arguments);

    // A key and certificate standing in for the card.
    run(
        "openssl",
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=RefineID XAdES interop",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ],
    );
    run(
        "openssl",
        &[
            "x509", "-in", "cert.pem", "-outform", "der", "-out", "cert.der",
        ],
    );
    let certificate_der = std::fs::read(dir.join("cert.der")).expect("cert.der");
    let certificate = crate::test_support::parse_certificate_for_test(&certificate_der);

    // The data objects, written where the reference URIs point.
    // Inside a container these resolve against the archive root; on
    // disk that is the directory holding the signature.
    let objects = vec![
        DataObject {
            name: "dossier.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            content: b"RefineID -- declaration d'un moyen de cryptologie".to_vec(),
        },
        DataObject {
            name: "formulaire.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            content: b"annexe I, completee et signee".to_vec(),
        },
    ];
    for object in &objects {
        std::fs::write(dir.join(&object.name), &object.content).expect("write data object");
    }

    let parameters = SignerParameters {
        certificate: &certificate,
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
    };
    let signature_plan = plan(&objects, &parameters).expect("plan");

    // Sign exactly the octets handed out -- no reserialisation.
    std::fs::write(dir.join("signedinfo.xml"), signature_plan.signed_info())
        .expect("write signed info");
    run(
        "openssl",
        &[
            "dgst",
            "-sha256",
            "-sign",
            "key.pem",
            "-out",
            "signature.bin",
            "signedinfo.xml",
        ],
    );
    let signature = std::fs::read(dir.join("signature.bin")).expect("signature");

    let document = signature_plan.finish(&signature, &[], &ValidationMaterial::default());
    std::fs::write(dir.join("signatures0.xml"), &document).expect("write signature document");
    println!("{}", String::from_utf8_lossy(&document));

    // `--id-attr` tells xmlsec1 which attribute the same-document
    // reference resolves against. Nothing in the document declares
    // it, because a container carries no DTD or schema, so every
    // verifier of this format is told the same thing out of band.
    let arguments = [
        "--verify",
        "--verbose",
        "--trusted-pem",
        "cert.pem",
        "--id-attr:Id",
        "http://uri.etsi.org/01903/v1.3.2#:SignedProperties",
        "signatures0.xml",
    ];
    let report = run("xmlsec1", &arguments);
    println!("{report}");
    assert!(
        report.contains("Verification status: OK"),
        "xmlsec1 did not verify the signature:\n{report}"
    );
    // Both references, not just the easy one. The second covers
    // `SignedProperties`, which is the subtree whose canonical form
    // this module has to get right without a canonicaliser; a
    // verifier that skipped it would report OK for the wrong reason.
    assert!(
        report.contains("SignedInfo References (ok/all): 3/3"),
        "xmlsec1 must have checked every reference:\n{report}"
    );

    // A verifier that says OK to a changed document says nothing at
    // all. Change one data object and it must refuse.
    std::fs::write(dir.join("dossier.pdf"), b"tampered").expect("tamper");
    let tampered = Command::new("xmlsec1")
        .current_dir(&dir)
        .args(arguments)
        .output()
        .expect("xmlsec1 runnable");
    assert!(
        !tampered.status.success(),
        "a changed data object must break the signature"
    );
}

/// The whole pipeline, through a real container.
///
/// The test above verifies a signature sitting in a directory. This
/// one puts it where it actually ships -- inside a ZIP, under
/// `META-INF/`, with the files it covers at the archive root -- then
/// has `unzip` take it apart and `xmlsec1` check what falls out.
/// Between the two, nothing about the format is taken on trust from
/// our own writers.
#[test]
#[ignore = "requires the xmlsec1, openssl and unzip binaries"]
#[allow(
    clippy::too_many_lines,
    reason = "the external interoperability transcript is clearest as one linear test"
)]
fn a_container_survives_unzip_and_verifies() {
    let dir = std::env::temp_dir().join("refineid-xades-container");
    let _ignored = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let run = |program: &str, arguments: &[&str]| run_in(&dir, program, arguments);

    run(
        "openssl",
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=RefineID ASiC interop",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ],
    );
    run(
        "openssl",
        &[
            "x509", "-in", "cert.pem", "-outform", "der", "-out", "cert.der",
        ],
    );
    let certificate_der = std::fs::read(dir.join("cert.der")).expect("cert.der");
    let certificate = crate::test_support::parse_certificate_for_test(&certificate_der);

    let objects = vec![
        DataObject {
            name: "dossier.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            content: b"RefineID -- declaration d'un moyen de cryptologie".to_vec(),
        },
        DataObject {
            name: "annexe.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            content: b"fiche technique".to_vec(),
        },
    ];
    let parameters = SignerParameters {
        certificate: &certificate,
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
    };
    let signature_plan = plan(&objects, &parameters).expect("plan");
    std::fs::write(dir.join("signedinfo.xml"), signature_plan.signed_info())
        .expect("write signed info");
    run(
        "openssl",
        &[
            "dgst",
            "-sha256",
            "-sign",
            "key.pem",
            "-out",
            "signature.bin",
            "signedinfo.xml",
        ],
    );
    let signature = std::fs::read(dir.join("signature.bin")).expect("signature");
    let document = signature_plan.finish(&signature, &[], &ValidationMaterial::default());

    let container = crate::asic::xades_container(&objects, &document).expect("fits");
    std::fs::write(dir.join("out.asice"), &container).expect("write container");

    // Taken apart by a reader that knows nothing about us.
    let listing = run("unzip", &["-t", "out.asice"]);
    println!("{listing}");
    assert!(listing.contains("No errors detected"), "{listing}");
    run("unzip", &["-o", "-q", "out.asice", "-d", "extracted"]);

    // Verified from the archive root, which is where a container
    // reader resolves the reference URIs from.
    let root = dir.join("extracted");
    let report = run_in(
        &root,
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
        "the extracted signature must verify:\n{report}"
    );
    assert!(
        report.contains("SignedInfo References (ok/all): 3/3"),
        "every reference must be checked:\n{report}"
    );

    // The unsigned inventory is present and names every file.
    let manifest =
        std::fs::read_to_string(root.join("META-INF/manifest.xml")).expect("META-INF/manifest.xml");
    for object in &objects {
        assert!(
            manifest.contains(&object.name),
            "manifest omits {}: {manifest}",
            object.name
        );
    }
}
