// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::process::Command;

use super::{DataObject, MIMETYPE_ASICE, MIMETYPE_ENTRY, plan};
use crate::cades::DigestAlgorithm;

#[test]
#[ignore = "requires the unzip binary"]
fn unzip_reads_and_verifies_the_container() {
    let dir = std::env::temp_dir().join("refineid-asic-interop");
    let _ignored = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let container = dir.join("out.asice");

    let dossier = b"RefineID -- declaration d'un moyen de cryptologie".to_vec();
    let objects = vec![
        DataObject {
            name: "dossier.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            content: dossier.clone(),
        },
        DataObject {
            name: "formulaire.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            content: b"annexe I, completee et signee".to_vec(),
        },
    ];
    let archive = plan(objects, DigestAlgorithm::Sha256)
        .finish(b"detached CAdES would go here")
        .expect("fits");
    std::fs::write(&container, &archive).expect("write container");

    // Every CRC and every offset, checked by an outside reader.
    let test = Command::new("unzip")
        .args(["-t", &container.to_string_lossy()])
        .output()
        .expect("unzip runnable");
    let report = String::from_utf8_lossy(&test.stdout).into_owned();
    println!("{report}");
    assert!(
        test.status.success(),
        "unzip rejected the archive:\n{report}{}",
        String::from_utf8_lossy(&test.stderr)
    );
    assert!(report.contains("No errors detected"), "{report}");

    // The entries come back byte-identical.
    let extracted = dir.join("x");
    let out = Command::new("unzip")
        .args([
            "-o",
            "-q",
            &container.to_string_lossy(),
            "-d",
            &extracted.to_string_lossy(),
        ])
        .output()
        .expect("unzip runnable");
    assert!(out.status.success(), "extraction failed");
    assert_eq!(
        std::fs::read(extracted.join("dossier.pdf")).expect("extracted"),
        dossier,
        "a data object must survive the round trip unchanged"
    );
    assert_eq!(
        std::fs::read(extracted.join(MIMETYPE_ENTRY)).expect("mimetype"),
        MIMETYPE_ASICE.as_bytes(),
        "the mimetype entry identifies the container"
    );
    assert!(
        extracted.join("META-INF/ASiCManifest.xml").exists(),
        "the manifest must be under META-INF"
    );
}
