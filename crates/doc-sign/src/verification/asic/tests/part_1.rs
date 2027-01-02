// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AsicReadError, CADES_NAME, CMS, DOS_DIRECTORY_ATTRIBUTE, DataObject, DigestAlgorithm,
    EXTRA_UNICODE_PATH, FIRST_NAME, FLAG_DATA_DESCRIPTOR, FLAG_ENCRYPTED, MANIFEST_NAME,
    METHOD_DEFLATED, MIMETYPE_ASICE, MIMETYPE_BDOC, MIMETYPE_ENTRY, Mimetype, SECOND_DATA,
    SECOND_NAME, SIGNATURE_DATA_DESCRIPTOR, TEXT, UNIX_DIRECTORY, UNIX_MODE_SHIFT,
    UNIX_REGULAR_FILE, UNIX_SYMBOLIC_LINK, XADES_CONTENT, XADES_NAME, cades_archive,
    cades_container, container, exactly, malformed, manifest_intact, parse, plan, raw,
    signed_objects, single, unsupported,
};

#[test]
fn stored_deflated_and_descriptor_entries_read_back() {
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    let (declared, stored) = raw::deflated(SECOND_NAME, TEXT);
    archive.add_declaring(&stored, &declared, &declared);

    // A streamed entry: zeros in the local header, a data
    // descriptor after the data.
    let (mut streamed, stored) = raw::deflated(b"streamed.txt", TEXT);
    streamed.flags = FLAG_DATA_DESCRIPTOR;
    let mut local = streamed.clone();
    local.crc = u32::MIN;
    local.compressed = u32::MIN;
    local.uncompressed = u32::MIN;
    let offset = archive.add_unlisted_declaring(&stored, &local);
    let mut descriptor = SIGNATURE_DATA_DESCRIPTOR.to_le_bytes().to_vec();
    descriptor.extend_from_slice(&streamed.crc.to_le_bytes());
    descriptor.extend_from_slice(&streamed.compressed.to_le_bytes());
    descriptor.extend_from_slice(&streamed.uncompressed.to_le_bytes());
    archive.append(&descriptor);
    archive.add_record(&streamed, offset);

    archive.add(b"META-INF/", b"");
    let (declared, stored) = raw::deflated(XADES_NAME, XADES_CONTENT);
    archive.add_declaring(&stored, &declared, &declared);

    let archive = archive.finish();
    let container = parse(&archive).expect("reads");
    assert_eq!(container.mimetype(), Mimetype::AsicE);
    let names: Vec<_> = container
        .data_files()
        .iter()
        .map(|entry| entry.name())
        .collect();
    assert_eq!(names, ["contract.pdf", "annex.txt", "streamed.txt"]);
    assert!(
        container
            .data_files()
            .iter()
            .all(|entry| super::content_of(&container, entry) == TEXT)
    );
    let [xades] = exactly(
        container.xades_signature_files(),
        "one XAdES signature file",
    );
    assert_eq!(xades.content(), XADES_CONTENT);
    assert!(container.cades_signatures().is_empty());
}

#[test]
fn a_data_descriptor_that_disagrees_is_refused() {
    let mut declared = raw::Declared::truthful(FIRST_NAME, TEXT);
    declared.flags = FLAG_DATA_DESCRIPTOR;
    let mut archive = container();
    let offset = archive.add_unlisted_declaring(TEXT, &declared);
    let mut descriptor = SIGNATURE_DATA_DESCRIPTOR.to_le_bytes().to_vec();
    descriptor.extend_from_slice(&declared.crc.wrapping_add(1).to_le_bytes());
    descriptor.extend_from_slice(&declared.compressed.to_le_bytes());
    descriptor.extend_from_slice(&declared.uncompressed.to_le_bytes());
    archive.append(&descriptor);
    archive.add_record(&declared, offset);
    assert_eq!(
        malformed(&archive.finish()),
        "data descriptor disagrees with the central directory"
    );
}

#[test]
fn the_mimetype_entry_is_required_first_stored_and_known() {
    let mut archive = raw::Archive::new();
    archive.add(FIRST_NAME, TEXT);
    assert_eq!(
        parse(&archive.finish()).err(),
        Some(AsicReadError::MissingMimetype)
    );

    let unknown = raw::Archive::with_mimetype(MIMETYPE_ENTRY.as_bytes(), b"text/plain");
    assert_eq!(
        parse(&unknown.finish()).err(),
        Some(AsicReadError::UnknownMimetype)
    );

    let mut bdoc = raw::Archive::with_mimetype(MIMETYPE_ENTRY.as_bytes(), MIMETYPE_BDOC.as_bytes());
    bdoc.add(FIRST_NAME, TEXT);
    assert_eq!(
        parse(&bdoc.finish()).map(|container| container.mimetype()),
        Ok(Mimetype::Bdoc)
    );

    let mut late = raw::Archive::new();
    late.add(FIRST_NAME, TEXT);
    late.add(MIMETYPE_ENTRY.as_bytes(), MIMETYPE_ASICE.as_bytes());
    assert_eq!(malformed(&late.finish()), "mimetype is not the first entry");

    let mut compressed = raw::Archive::new();
    let (declared, stored) = raw::deflated(MIMETYPE_ENTRY.as_bytes(), MIMETYPE_ASICE.as_bytes());
    compressed.add_declaring(&stored, &declared, &declared);
    assert_eq!(
        malformed(&compressed.finish()),
        "mimetype is compressed or carries an extra field"
    );

    let mut extra = raw::Archive::new();
    let mut declared =
        raw::Declared::truthful(MIMETYPE_ENTRY.as_bytes(), MIMETYPE_ASICE.as_bytes());
    declared.extra = raw::extra_field(u16::MAX, b"");
    extra.add_declaring(MIMETYPE_ASICE.as_bytes(), &declared, &declared);
    assert_eq!(
        malformed(&extra.finish()),
        "mimetype is compressed or carries an extra field"
    );
}

#[test]
fn a_crc_mismatch_is_refused() {
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    let mut bytes = archive.finish();
    let at = bytes
        .windows(TEXT.len())
        .position(|window| window == TEXT)
        .expect("stored content");
    bytes[at] ^= 1;
    assert_eq!(malformed(&bytes), "entry data does not match its CRC-32");
}

#[test]
fn deflated_data_is_inflated_only_to_the_declared_size() {
    let (mut declared, stored) = raw::deflated(FIRST_NAME, TEXT);
    declared.uncompressed = declared.uncompressed.saturating_sub(1);
    assert_eq!(
        malformed(&single(&stored, &declared)),
        "deflated data does not inflate to its size"
    );
}

#[test]
fn a_non_zip_is_refused() {
    assert_eq!(
        parse(b"%PDF-1.7 not a container").err(),
        Some(AsicReadError::NotAZip)
    );
    assert_eq!(parse(b"").err(), Some(AsicReadError::NotAZip));
}

#[test]
fn trailing_bytes_after_the_end_record_are_refused() {
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    let mut bytes = archive.finish();
    bytes.extend_from_slice(b"trailing");
    assert_eq!(
        malformed(&bytes),
        "no end of central directory record ends the file"
    );
}

#[test]
fn a_comment_reaching_the_end_is_tolerated() {
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    let bytes = archive.finish_declaring(raw::Ending {
        comment: b"mimetype=application/vnd.etsi.asic-e+zip".to_vec(),
        ..raw::Ending::default()
    });
    assert!(parse(&bytes).is_ok());
}

#[test]
fn hidden_local_entries_are_refused() {
    let mut between = container();
    between.add(FIRST_NAME, TEXT);
    between.add_unlisted(b"hidden.txt", SECOND_DATA);
    between.add(SECOND_NAME, SECOND_DATA);
    assert_eq!(
        malformed(&between.finish()),
        "local entries do not tile the archive exactly"
    );

    let mut before_directory = container();
    before_directory.add(FIRST_NAME, TEXT);
    before_directory.add_unlisted(b"hidden.txt", SECOND_DATA);
    assert_eq!(
        malformed(&before_directory.finish()),
        "local entries do not tile the archive exactly"
    );
}

#[test]
fn unsafe_names_are_refused() {
    for name in [
        "../escape.txt",
        "/absolute.txt",
        "a\\b.txt",
        "a//b.txt",
        "a/./b.txt",
        "a\tb.txt",
    ] {
        let mut archive = container();
        archive.add(name.as_bytes(), TEXT);
        assert!(
            matches!(parse(&archive.finish()), Err(AsicReadError::Malformed(_))),
            "{name}"
        );
    }
}

#[test]
fn duplicate_and_case_folded_duplicate_names_are_refused() {
    for second in [FIRST_NAME, b"CONTRACT.PDF".as_slice()] {
        let mut archive = container();
        archive.add(FIRST_NAME, TEXT);
        archive.add(second, TEXT);
        assert_eq!(malformed(&archive.finish()), "duplicate entry name");
    }
}

#[test]
fn entry_names_colliding_under_percent_decoding_are_refused() {
    for names in [
        [b"a b.txt".as_slice(), b"a%20b.txt".as_slice()],
        [b"a%20b.txt".as_slice(), b"a b.txt".as_slice()],
        [b"A b.txt".as_slice(), b"a%20b.txt".as_slice()],
        [b"a%20b.txt".as_slice(), b"%61%20b.txt".as_slice()],
        [b"a%2520b.txt".as_slice(), b"a%20b.txt".as_slice()],
        [b"a%20b.txt".as_slice(), b"a%2520b.txt".as_slice()],
    ] {
        let mut archive = container();
        for name in names {
            archive.add(name, TEXT);
        }
        assert_eq!(
            malformed(&archive.finish()),
            "entry names collide under percent-decoding"
        );
    }
    // Distinct entries with no percent-decoding collision remain valid.
    let mut archive = container();
    archive.add(b"a b.txt", TEXT);
    archive.add(b"a%2520b.txt", TEXT);
    assert!(parse(&archive.finish()).is_ok());
}

#[test]
fn a_unicode_path_extra_field_is_refused() {
    let mut declared = raw::Declared::truthful(FIRST_NAME, TEXT);
    declared.extra = raw::extra_field(EXTRA_UNICODE_PATH, b"other.pdf");
    assert_eq!(
        unsupported(&single(TEXT, &declared)),
        "Unicode Path extra field"
    );
}

#[test]
fn a_multi_volume_archive_is_refused() {
    let mut archive = container();
    archive.add(FIRST_NAME, TEXT);
    assert_eq!(
        unsupported(&archive.finish_declaring(raw::Ending {
            disk: 1,
            ..raw::Ending::default()
        })),
        "multi-volume archive"
    );
}

#[test]
fn central_and_local_headers_must_agree() {
    let truthful = raw::Declared::truthful(FIRST_NAME, TEXT);
    let mut contradictions = Vec::new();
    let mut name = truthful.clone();
    name.name = b"contract.txt".to_vec();
    contradictions.push(name);
    let mut size = truthful.clone();
    size.compressed = size.compressed.saturating_sub(1);
    size.uncompressed = size.compressed;
    contradictions.push(size);
    let mut crc = truthful.clone();
    crc.crc = crc.crc.wrapping_add(1);
    contradictions.push(crc);
    let mut method = truthful.clone();
    method.method = METHOD_DEFLATED;
    contradictions.push(method);
    for central in contradictions {
        let mut archive = container();
        archive.add_declaring(TEXT, &truthful, &central);
        assert_eq!(
            malformed(&archive.finish()),
            "central directory and local header disagree"
        );
    }
}

#[test]
fn an_encrypted_entry_is_refused() {
    let mut declared = raw::Declared::truthful(FIRST_NAME, TEXT);
    declared.flags = FLAG_ENCRYPTED;
    assert_eq!(unsupported(&single(TEXT, &declared)), "encrypted entry");
}

#[test]
fn symbolic_links_special_files_and_misdeclared_directories_are_refused() {
    let mode = |file_type: u32| file_type << UNIX_MODE_SHIFT;
    let mut link = raw::Declared::truthful(FIRST_NAME, TEXT);
    link.external = mode(UNIX_SYMBOLIC_LINK);
    assert_eq!(unsupported(&single(TEXT, &link)), "symbolic link entry");

    // `S_IFSOCK`, a socket, shares its bits with both of these.
    let mut socket = raw::Declared::truthful(FIRST_NAME, TEXT);
    socket.external = mode(UNIX_DIRECTORY | UNIX_REGULAR_FILE);
    assert_eq!(unsupported(&single(TEXT, &socket)), "special file entry");

    for external in [mode(UNIX_DIRECTORY), DOS_DIRECTORY_ATTRIBUTE] {
        let mut directory = raw::Declared::truthful(FIRST_NAME, TEXT);
        directory.external = external;
        assert_eq!(
            malformed(&single(TEXT, &directory)),
            "directory attribute on a file entry"
        );
    }

    let mut regular = raw::Declared::truthful(FIRST_NAME, TEXT);
    regular.external = mode(UNIX_REGULAR_FILE);
    assert!(parse(&single(TEXT, &regular)).is_ok());

    let mut folder = raw::Declared::truthful(b"folder/", b"");
    folder.external = mode(UNIX_DIRECTORY);
    assert_eq!(
        parse(&single(b"", &folder)).err(),
        Some(AsicReadError::NoDataObjects),
        "a real directory entry reads and is no data object"
    );
    assert_eq!(
        malformed(&single(TEXT, &raw::Declared::truthful(b"folder/", TEXT))),
        "directory entry with content"
    );
}

/// The `CAdES` flavour the writer produces: the signature is paired
/// with the manifest whose `SigReference` names it, and the archive
/// manifest, which names a timestamp, is not mistaken for it.
#[test]
fn the_writers_cades_container_pairs_signature_and_manifest() {
    let plan = plan(signed_objects(), DigestAlgorithm::Sha256);
    let manifest = plan.manifest().to_vec();
    let archive_manifest = plan.archive_manifest(CMS, DigestAlgorithm::Sha256);
    let archive = plan
        .finish_archived(CMS, &archive_manifest, b"token")
        .expect("fits");
    let container = parse(&archive).expect("reads");
    assert_eq!(container.mimetype(), Mimetype::AsicE);
    assert_eq!(container.data_files().len(), signed_objects().len());
    let [cades] = exactly(container.cades_signatures(), "one CAdES signature");
    assert_eq!(cades.signature().name(), CADES_NAME);
    assert_eq!(cades.signature().content(), CMS);
    let paired = cades.manifest().expect("manifest paired");
    assert_eq!(paired.name(), MANIFEST_NAME);
    assert_eq!(paired.content(), manifest);
    assert!(container.manifest_intact(cades));
}

#[test]
fn a_modified_or_unreferenced_data_file_breaks_the_manifest() {
    assert!(manifest_intact(&cades_container(&signed_objects(), None)));
    let mut modified = signed_objects();
    modified[0].content = b"a different declaration".to_vec();
    assert!(!manifest_intact(&cades_container(&modified, None)));
    let mut extended = signed_objects();
    extended.push(DataObject {
        name: "smuggled.txt".to_owned(),
        mime_type: "text/plain".to_owned(),
        content: b"not listed".to_vec(),
    });
    assert!(!manifest_intact(&cades_container(&extended, None)));
}

#[test]
fn a_wrong_digest_method_or_signature_breaks_the_manifest() {
    let manifest = String::from_utf8(
        plan(signed_objects(), DigestAlgorithm::Sha256)
            .manifest()
            .to_vec(),
    )
    .expect("utf-8");
    let right = crate::base64::encode(&DigestAlgorithm::Sha256.digest(TEXT));
    let wrong = crate::base64::encode(&DigestAlgorithm::Sha256.digest(b"other"));
    let wrong_digest = manifest.replace(&right, &wrong);
    assert!(wrong_digest.as_str() != manifest);
    assert!(!manifest_intact(&cades_container(
        &signed_objects(),
        Some(wrong_digest.into_bytes())
    )));

    let sha1 = manifest.replace(
        crate::xades::DIGEST_METHOD_SHA256,
        "http://www.w3.org/2000/09/xmldsig#sha1",
    );
    assert!(sha1.as_str() != manifest);
    assert!(!manifest_intact(&cades_container(
        &signed_objects(),
        Some(sha1.into_bytes())
    )));

    let other_signature = manifest.replace(
        &format!("URI=\"{CADES_NAME}\""),
        "URI=\"META-INF/signature2.p7s\"",
    );
    assert!(other_signature.as_str() != manifest);
    assert_eq!(
        parse(&cades_archive(
            &signed_objects(),
            &[other_signature.into_bytes()]
        ))
        .err(),
        Some(AsicReadError::ManifestConflict),
        "a manifest naming a signature the container does not hold"
    );
}
