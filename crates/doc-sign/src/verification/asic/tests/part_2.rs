// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    A_DIAERESIS, AsicReadError, CADES_NAME, CMS, DataObject, DigestAlgorithm, Entry, FIRST_NAME,
    LITERAL_ESCAPE_NAME, MANIFEST_NAME, MAX_DATA_FILES, MAX_ENTRIES, MAX_ENTRY_BYTES,
    MAX_METADATA_BYTES, MAX_TOTAL_BYTES, MIMETYPE_ASICE, P7M_NAME, SECOND_DATA, SECOND_NAME, TEXT,
    XADES_CONTENT, XADES_NAME, cades_archive, container, content_of, crc32, exactly, parse,
    percent_decode, plan, raw, signed_objects, uri_names, writers_manifest,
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
    let archive = cades_archive(
        &signed_objects(),
        &[decoy.into_bytes(), manifest.clone().into_bytes()],
    );
    let container = parse(&archive).expect("reads");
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
        parse(&cades_archive(
            &signed_objects(),
            &[manifest.clone(), manifest]
        ))
        .err(),
        Some(AsicReadError::ManifestConflict)
    );
}

#[test]
fn a_manifest_without_data_object_references_is_not_intact() {
    let empty = writers_manifest_without_references();
    assert!(!String::from_utf8_lossy(&empty).contains("DataObjectReference"));
    assert_eq!(
        parse(&cades_archive(&[], core::slice::from_ref(&empty))).err(),
        Some(AsicReadError::NoDataObjects),
        "a container without data objects"
    );
    let archive = cades_archive(&signed_objects(), &[writers_manifest_without_references()]);
    let container = parse(&archive).expect("reads");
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
    let archive = archive.finish();
    let container = parse(&archive).expect("reads");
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
        let archive = cades_archive(&objects, &[written.into_bytes()]);
        let container = parse(&archive).expect("reads");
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
fn bounds_refuse_as_too_large_with_the_declared_size_and_limit() {
    // One entry past the per-entry bound, judged on the
    // declared size alone: no data of that size exists.
    let mut declared = raw::Declared::truthful(FIRST_NAME, TEXT);
    declared.uncompressed = u32::try_from(MAX_ENTRY_BYTES + 1).expect("fixture fits");
    let mut archive = container();
    archive.add_declaring(TEXT, &declared, &declared);
    assert_eq!(
        parse(&archive.finish()).err(),
        Some(AsicReadError::TooLarge {
            what: "entry bytes",
            declared: MAX_ENTRY_BYTES + 1,
            limit: MAX_ENTRY_BYTES,
        })
    );

    // The whole container past the decompressed bound, each
    // entry inside its own bound.
    let mut archive = container();
    for name in [FIRST_NAME, SECOND_NAME] {
        let mut declared = raw::Declared::truthful(name, TEXT);
        declared.uncompressed = u32::try_from(MAX_ENTRY_BYTES).expect("fixture fits");
        archive.add_declaring(TEXT, &declared, &declared);
    }
    assert_eq!(
        parse(&archive.finish()).err(),
        Some(AsicReadError::TooLarge {
            what: "decompressed bytes",
            declared: MIMETYPE_ASICE.len() as u64 + MAX_TOTAL_BYTES,
            limit: MAX_TOTAL_BYTES,
        })
    );

    // Metadata past its smaller bound, well inside the whole
    // container bound.
    let mut declared = raw::Declared::truthful(XADES_NAME, XADES_CONTENT);
    declared.uncompressed = u32::try_from(MAX_METADATA_BYTES + 1).expect("fixture fits");
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    archive.add_declaring(XADES_CONTENT, &declared, &declared);
    assert_eq!(
        parse(&archive.finish()).err(),
        Some(AsicReadError::TooLarge {
            what: "metadata bytes",
            declared: MIMETYPE_ASICE.len() as u64 + MAX_METADATA_BYTES + 1,
            limit: MAX_METADATA_BYTES,
        })
    );

    // More data files than the data-file bound, inside the
    // entry bound.
    let mut archive = container();
    for index in 0..=MAX_DATA_FILES {
        archive.add(format!("data{index}.txt").as_bytes(), TEXT);
    }
    assert_eq!(
        parse(&archive.finish()).err(),
        Some(AsicReadError::TooLarge {
            what: "data files",
            declared: MAX_DATA_FILES + 1,
            limit: MAX_DATA_FILES,
        })
    );

    // More entries than the entry bound.
    let mut archive = container();
    for index in 0..MAX_ENTRIES {
        archive.add(format!("META-INF/signatures{index}.xml").as_bytes(), TEXT);
    }
    assert_eq!(
        parse(&archive.finish()).err(),
        Some(AsicReadError::TooLarge {
            what: "entries",
            declared: MAX_ENTRIES + 1,
            limit: MAX_ENTRIES,
        })
    );
}

#[test]
fn a_data_file_larger_than_the_inflate_chunk_is_digested_in_chunks() {
    use sha2::{Digest, Sha256};
    // Hash consecutive counters so that compressed input also spans chunks.
    const BLOCKS: u32 = 8192;
    const DATA_FILES: usize = 2;
    let content: Vec<u8> = (0..BLOCKS)
        .flat_map(|index| Sha256::digest(index.to_le_bytes()))
        .collect();
    let mut archive = container();
    archive.add(FIRST_NAME, &content);
    let (declared, stored) = raw::deflated(SECOND_NAME, &content);
    assert!(stored.len() > super::super::source::CHUNK);
    archive.add_declaring(&stored, &declared, &declared);
    let archive = archive.finish();
    let container = parse(&archive).expect("reads");
    assert_eq!(container.data_files().len(), DATA_FILES);
    for file in container.data_files() {
        assert_eq!(file.uncompressed_len(), content.len() as u64);
        for algorithm in [
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
        ] {
            let method = match algorithm {
                DigestAlgorithm::Sha256 => crate::verification::xades::DigestMethod::Sha256,
                DigestAlgorithm::Sha384 => crate::verification::xades::DigestMethod::Sha384,
                DigestAlgorithm::Sha512 => crate::verification::xades::DigestMethod::Sha512,
            };
            assert!(
                file.digest_matches(method, &algorithm.digest(&content)),
                "{algorithm:?}"
            );
        }
        assert_eq!(content_of(&container, file), content);
    }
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
