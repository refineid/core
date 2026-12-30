// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    DataObject, MANIFEST_ENTRY, MIMETYPE_ASICE, MIMETYPE_ENTRY, SIGNATURE_ENTRY, ZipWriter, crc32,
    crc32_update, plan,
};
use crate::cades::DigestAlgorithm;

/// Local file header length before the entry name begins. A reader
/// identifies the container by looking exactly here.
const LOCAL_HEADER_LEN: usize = 30;

fn sample() -> Vec<DataObject> {
    vec![DataObject {
        name: "dossier.pdf".to_owned(),
        mime_type: "application/pdf".to_owned(),
        content: b"a declaration of a means of cryptology".to_vec(),
    }]
}

/// Standard IEEE 802.3 CRC-32 check input (ASCII digits one through nine).
const CRC32_CHECK_INPUT: &[u8] = b"123456789";
/// Standard IEEE 802.3 CRC-32 check value for [`CRC32_CHECK_INPUT`].
const CRC32_CHECK_VALUE: u32 = 0xCBF4_3926;

#[test]
fn crc32_matches_the_known_check_value() {
    assert_eq!(crc32(CRC32_CHECK_INPUT), CRC32_CHECK_VALUE);
    assert_eq!(crc32(b""), 0);
    // Chunked feeding is the one-shot value.
    /// Where the check input is split between the two feedings.
    const CHUNK_SPLIT: usize = 4;
    let (first, rest) = CRC32_CHECK_INPUT.split_at(CHUNK_SPLIT);
    let state = crc32_update(u32::MAX, first);
    assert_eq!(!crc32_update(state, rest), crc32(CRC32_CHECK_INPUT));
}

#[test]
fn the_manifest_carries_a_digest_of_every_object() {
    let objects = sample();
    let expected = crate::base64::encode(&DigestAlgorithm::Sha256.digest(&objects[0].content));
    let plan = plan(objects, DigestAlgorithm::Sha256);
    let manifest = String::from_utf8(plan.manifest().to_vec()).expect("utf-8");
    assert!(manifest.contains(r#"URI="dossier.pdf""#));
    assert!(manifest.contains(&format!("<ds:DigestValue>{expected}</ds:DigestValue>")));
    assert!(manifest.contains(&format!(r#"URI="{SIGNATURE_ENTRY}""#)));
}

#[test]
fn mimetype_is_first_and_stored_at_a_fixed_offset() {
    let archive = plan(sample(), DigestAlgorithm::Sha256)
        .finish(b"not really a cms")
        .expect("fits");
    let name_at = LOCAL_HEADER_LEN;
    let name_end = name_at + MIMETYPE_ENTRY.len();
    assert_eq!(&archive[name_at..name_end], MIMETYPE_ENTRY.as_bytes());
    assert_eq!(
        &archive[name_end..name_end + MIMETYPE_ASICE.len()],
        MIMETYPE_ASICE.as_bytes()
    );
}

#[test]
fn every_expected_entry_is_present() {
    let archive = plan(sample(), DigestAlgorithm::Sha256)
        .finish(b"cms")
        .expect("fits");
    let text = String::from_utf8_lossy(&archive);
    for entry in [
        MIMETYPE_ENTRY,
        "dossier.pdf",
        MANIFEST_ENTRY,
        SIGNATURE_ENTRY,
    ] {
        assert!(text.contains(entry), "missing entry {entry}");
    }
}

#[test]
fn too_many_entries_are_refused_before_the_count_wraps() {
    let mut archive = ZipWriter::new();
    archive.count = u16::MAX;
    assert!(!archive.add("one-too-many.txt", b""));
    assert!(archive.finish().is_none());
}

/// A name reaches the manifest as a URI, not as text: it is
/// percent-encoded first (RFC 3986) and XML-escaped after. The
/// order matters -- `#` XML-escapes to nothing and would silently
/// truncate the reference to everything before it, so a verifier
/// would digest the wrong file or none.
#[test]
fn names_are_percent_encoded_before_xml_escaping() {
    let objects = vec![DataObject {
        name: "a&b\"c#d e.pdf".to_owned(),
        mime_type: "application/pdf".to_owned(),
        content: b"x".to_vec(),
    }];
    let plan = plan(objects, DigestAlgorithm::Sha256);
    let manifest = String::from_utf8(plan.manifest().to_vec()).expect("utf-8");
    assert!(
        manifest.contains(r#"URI="a%26b%22c%23d%20e.pdf""#),
        "name must be percent-encoded: {manifest}"
    );
    // Nothing XML-special survives the encoding, so the escaper has
    // nothing left to do on a URI -- and the raw `#` never reaches
    // the attribute.
    assert!(!manifest.contains("c#d"), "a bare # would truncate the URI");
}

/// A media type is not a URI: it is XML-escaped and not encoded.
#[test]
fn media_types_are_escaped_but_not_encoded() {
    let objects = vec![DataObject {
        name: "a.bin".to_owned(),
        mime_type: "text/plain; x=\"1&2\"".to_owned(),
        content: b"x".to_vec(),
    }];
    let plan = plan(objects, DigestAlgorithm::Sha256);
    let manifest = String::from_utf8(plan.manifest().to_vec()).expect("utf-8");
    assert!(
        manifest.contains(r#"MimeType="text/plain; x=&quot;1&amp;2&quot;""#),
        "{manifest}"
    );
}
