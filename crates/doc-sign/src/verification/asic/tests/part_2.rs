// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    A_DIAERESIS, AsicReadError, CADES_NAME, CMS, DataObject, DigestAlgorithm, Entry, FIRST_NAME,
    LITERAL_ESCAPE_NAME, MANIFEST_NAME, P7M_NAME, SECOND_DATA, TEXT, cades_archive, container,
    crc32, exactly, parse, percent_decode, plan, signed_objects, uri_names, writers_manifest,
    writers_manifest_without_references,
};

#[test]
fn a_decoy_with_two_sig_references_binds_nothing() {
    let manifest = writers_manifest();
    let reference = format!("<asic:SigReference URI=\"{CADES_NAME}\"");
    let at = manifest
        .find(&reference)
        .expect("the writer names the signature");
    let close = at + manifest[at..].find("/>").expect("self-closed") + "/>".len();
    let element = &manifest[at..close];
    let decoy = manifest.replacen(element, &format!("{element}{element}"), 1);
    assert!(decoy.matches("SigReference").count() > manifest.matches("SigReference").count());
    // The decoy comes first, the writer's manifest second.
    let container = cades_archive(
        &signed_objects(),
        &[decoy.into_bytes(), manifest.clone().into_bytes()],
    )
    .expect("reads");
    let [cades] = exactly(container.cades_signatures(), "one CAdES signature");
    assert_eq!(
        cades.manifest().map(Entry::content),
        Some(manifest.as_bytes())
    );
    assert!(container.manifest_intact(cades));
}

#[test]
fn two_manifests_binding_one_signature_are_refused() {
    let manifest = writers_manifest().into_bytes();
    assert_eq!(
        cades_archive(&signed_objects(), &[manifest.clone(), manifest]).err(),
        Some(AsicReadError::ManifestConflict)
    );
}

#[test]
fn a_manifest_without_data_object_references_is_not_intact() {
    let empty = writers_manifest_without_references();
    assert!(!String::from_utf8_lossy(&empty).contains("DataObjectReference"));
    assert_eq!(
        cades_archive(&[], core::slice::from_ref(&empty)).err(),
        Some(AsicReadError::NoDataObjects),
        "a container without data objects"
    );
    let container =
        cades_archive(&signed_objects(), &[writers_manifest_without_references()]).expect("reads");
    let [cades] = exactly(container.cades_signatures(), "one CAdES signature");
    assert!(!container.manifest_intact(cades));
}

#[test]
fn unknown_metadata_and_subdirectories_of_meta_inf_are_refused() {
    for name in ["META-INF/notes.txt", "META-INF/sub/signatures0.xml"] {
        let mut archive = container();
        archive.add(FIRST_NAME, TEXT);
        archive.add(name.as_bytes(), b"<x/>");
        assert_eq!(
            parse(&archive.finish()).err(),
            Some(AsicReadError::UnexpectedMetadata),
            "{name}"
        );
    }
    for name in ["META-INF/manifest.xml", "META-INF/container.xml"] {
        let mut archive = container();
        archive.add(FIRST_NAME, TEXT);
        archive.add(name.as_bytes(), b"<x/>");
        assert!(parse(&archive.finish()).is_ok(), "{name}");
    }
}

#[test]
fn a_p7m_signature_file_is_a_cades_signature() {
    let manifest = writers_manifest().replace(CADES_NAME, P7M_NAME);
    let mut archive = container();
    for object in signed_objects() {
        archive.add(object.name.as_bytes(), &object.content);
    }
    archive.add(MANIFEST_NAME.as_bytes(), manifest.as_bytes());
    archive.add(P7M_NAME.as_bytes(), CMS);
    let container = parse(&archive.finish()).expect("reads");
    let [cades] = exactly(container.cades_signatures(), "one CAdES signature");
    assert_eq!(cades.signature().name(), P7M_NAME);
    assert!(container.manifest_intact(cades));
}

#[test]
fn a_reference_matches_an_entry_name_raw_or_decoded() {
    assert!(uri_names("a%20b.txt", "a b.txt"));
    assert!(uri_names("a%20b.txt", "a%20b.txt"));
    assert!(!uri_names("a%20b.txt", "a%2520b.txt"));
    let objects = vec![DataObject {
        name: LITERAL_ESCAPE_NAME.to_owned(),
        mime_type: "text/plain".to_owned(),
        content: TEXT.to_vec(),
    }];
    let manifest = String::from_utf8(
        plan(objects.clone(), DigestAlgorithm::Sha256)
            .manifest()
            .to_vec(),
    )
    .expect("utf-8");
    // A producer that writes the name unescaped.
    let raw = manifest.replace(
        &format!("URI=\"{}\"", LITERAL_ESCAPE_NAME.replace('%', "%25")),
        &format!("URI=\"{LITERAL_ESCAPE_NAME}\""),
    );
    for written in [manifest, raw] {
        let container = cades_archive(&objects, &[written.into_bytes()]).expect("reads");
        let [cades] = exactly(container.cades_signatures(), "one CAdES signature");
        assert!(container.manifest_intact(cades));
    }
}

#[test]
fn percent_escapes_decode_to_utf8_names() {
    assert_eq!(
        percent_decode("a%20b%C3%A4.txt"),
        Some(format!("a b{A_DIAERESIS}.txt"))
    );
    assert_eq!(percent_decode("plain.txt").as_deref(), Some("plain.txt"));
    assert_eq!(percent_decode("bad%2"), None);
    assert_eq!(percent_decode("bad%zz"), None);
    assert_eq!(percent_decode("bad%FF"), None, "not UTF-8");
}

#[test]
fn the_crc_is_the_writers() {
    // The reader and writer share one CRC-32: a container the
    // writer produced reads back.
    let archive = plan(signed_objects(), DigestAlgorithm::Sha256)
        .finish(CMS)
        .expect("fits");
    assert!(parse(&archive).is_ok());
    assert!(crc32(TEXT) != crc32(SECOND_DATA));
}
