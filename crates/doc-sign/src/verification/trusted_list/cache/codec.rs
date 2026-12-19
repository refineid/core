// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Record and generation-manifest wire encoding for the trusted-list cache.

use super::super::{CachedList, MAX_LIST_BYTES};
use super::storage::{LIST_EXTENSION, MAX_CACHE_FILES};
use crate::uri::Uri;

/// Record key of the list's location.
pub(super) const KEY_LOCATION: &str = "location";
/// Record key of the fetch time.
const KEY_FETCHED_AT: &str = "fetched-at";
/// Record key of the list's next update.
const KEY_NEXT_UPDATE: &str = "next-update";
/// Manifest key for the monotonic generation counter.
const KEY_GENERATION: &str = "generation";
/// Manifest key for the authenticated LOTL sequence high-water mark.
const KEY_LOTL_SEQUENCE: &str = "lotl-sequence";
/// Manifest key for one content-addressed entry digest.
const KEY_ENTRY: &str = "entry";
/// Separator between a record or manifest key and its value.
pub(super) const KEY_SEPARATOR: &str = ": ";
/// Sentinel value for an absent `next-update` or `lotl-sequence`.
const NONE_VALUE: &str = "-";
/// Marker separating the record header lines from the list body.
const RECORD_END: &[u8] = b"\n\n";
/// Expected SHA-256 hex digest length for content-addressed filenames.
const SHA256_HEX_LEN: usize = 64;

/// Parsed cache generation manifest.
pub(super) struct Manifest {
    pub(super) generation: u64,
    pub(super) lotl_sequence: Option<u64>,
    pub(super) entries: Vec<String>,
}

/// Content-addressed `.list` filename for a SHA-256 lowercase hex digest.
pub(super) fn list_filename(digest: &str) -> String {
    format!("{digest}.{LIST_EXTENSION}")
}

/// Encode a generation manifest.
pub(super) fn encode_manifest(
    generation: u64,
    lotl_sequence: Option<u64>,
    entries: &[String],
) -> Vec<u8> {
    let seq = lotl_sequence.map_or_else(|| NONE_VALUE.to_owned(), |s| s.to_string());
    let mut out = format!(
        "{KEY_GENERATION}{KEY_SEPARATOR}{generation}\n{KEY_LOTL_SEQUENCE}{KEY_SEPARATOR}{seq}\n"
    );
    for entry in entries {
        out.push_str(KEY_ENTRY);
        out.push_str(KEY_SEPARATOR);
        out.push_str(entry);
        out.push('\n');
    }
    out.into_bytes()
}

/// Parse only the `generation` and `lotl-sequence` header lines of a manifest
/// so a trailing entry corruption still preserves the authenticated rollback floor.
pub(super) fn decode_manifest_header(bytes: &[u8]) -> Option<(u64, Option<u64>)> {
    let text = core::str::from_utf8(bytes).ok()?;
    let mut lines = text.lines().map(|line| line.split_once(KEY_SEPARATOR));
    let Some(Some((KEY_GENERATION, gen_str))) = lines.next() else {
        return None;
    };
    let generation = gen_str.parse::<u64>().ok()?;
    let Some(Some((KEY_LOTL_SEQUENCE, seq_str))) = lines.next() else {
        return None;
    };
    let lotl_sequence = match seq_str {
        NONE_VALUE => None,
        digits => Some(digits.parse::<u64>().ok()?),
    };
    Some((generation, lotl_sequence))
}

/// Number of fixed header lines (`generation` + `lotl-sequence`) in a manifest.
const MANIFEST_HEADER_LINES: usize = 2;

/// Decode and validate a generation manifest.
pub(super) fn decode_manifest(bytes: &[u8]) -> Option<Manifest> {
    let (generation, lotl_sequence) = decode_manifest_header(bytes)?;
    let text = core::str::from_utf8(bytes).ok()?;
    let lines = text
        .lines()
        .skip(MANIFEST_HEADER_LINES)
        .map(|line| line.split_once(KEY_SEPARATOR));
    let mut entries = Vec::new();
    for line in lines {
        let Some((KEY_ENTRY, digest)) = line else {
            return None;
        };
        if digest.len() != SHA256_HEX_LEN
            || !digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || entries.len() >= MAX_CACHE_FILES
            || entries.iter().any(|existing| existing == digest)
        {
            return None;
        }
        entries.push(digest.to_owned());
    }
    Some(Manifest {
        generation,
        lotl_sequence,
        entries,
    })
}

/// Encode one cached list record.
pub(super) fn encode_record(record: &CachedList) -> Vec<u8> {
    let next_update = record
        .next_update()
        .map_or_else(|| NONE_VALUE.to_owned(), |due| due.to_string());
    let mut out = String::new();
    for (key, value) in [
        (KEY_LOCATION, record.location().to_string()),
        (KEY_FETCHED_AT, record.fetched_at().to_string()),
        (KEY_NEXT_UPDATE, next_update),
    ] {
        out.push_str(key);
        out.push_str(KEY_SEPARATOR);
        out.push_str(&value);
        out.push('\n');
    }
    out.push('\n');
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(record.bytes());
    bytes
}

/// Decode one cached list record, enforcing the list body size bound.
pub(super) fn decode_record(bytes: &[u8]) -> Option<CachedList> {
    let end = bytes
        .windows(RECORD_END.len())
        .position(|window| window == RECORD_END)?;
    let (head, rest) = bytes.split_at(end);
    let list_bytes = rest.get(RECORD_END.len()..)?;
    if list_bytes.len() > MAX_LIST_BYTES {
        return None;
    }
    let list = list_bytes.to_vec();
    let head = core::str::from_utf8(head).ok()?;
    let mut lines = head.lines().map(|line| line.split_once(KEY_SEPARATOR));
    let mut value = |key: &str| match lines.next() {
        Some(Some((found, value))) if found == key => Some(value),
        _ => None,
    };
    let location = Uri::parse(value(KEY_LOCATION)?.to_owned()).ok()?;
    let fetched_at = value(KEY_FETCHED_AT)?.parse().ok()?;
    let next_update = match value(KEY_NEXT_UPDATE)? {
        NONE_VALUE => None,
        due => Some(due.parse().ok()?),
    };
    if lines.next().is_some() {
        return None;
    }
    Some(CachedList::new(location, fetched_at, next_update, list))
}
