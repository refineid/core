// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `ASiCManifest` and `ASiCArchiveManifest` verification and URI matching.

use std::collections::HashSet;

use crate::asic::NAMESPACE_ASIC;
use crate::base64;
use crate::verification::xades::DigestMethod;
use crate::verification::xml::XmlDocument;
use crate::xades::NAMESPACE_DSIG;

use super::container::{AsicContainer, CadesEntry, Entry};

/// Root element of an `ASiCManifest` (EN 319 162-1 annex A.5).
const ELEMENT_MANIFEST: &str = "ASiCManifest";

/// The element naming the signature a manifest is signed by.
const ELEMENT_SIG_REFERENCE: &str = "SigReference";

/// The element naming one data file and its digest (EN 319 162-1
/// annex A.5).
const ELEMENT_DATA_OBJECT_REFERENCE: &str = "DataObjectReference";

/// The `ds:DigestMethod` inside a `DataObjectReference`.
const ELEMENT_DIGEST_METHOD: &str = "DigestMethod";

/// The `ds:DigestValue` inside a `DataObjectReference`.
const ELEMENT_DIGEST_VALUE: &str = "DigestValue";

/// The attribute carrying a reference's target.
const ATTRIBUTE_URI: &str = "URI";

/// The attribute naming a digest algorithm.
const ATTRIBUTE_ALGORITHM: &str = "Algorithm";

/// Radix of a percent escape's two digits (RFC 3986 sec.2.1).
const PERCENT_RADIX: u32 = 16;

/// Digits in one percent escape.
const PERCENT_DIGITS: usize = 2;

/// Introduces a percent escape.
const PERCENT: u8 = b'%';

/// One `ASiCArchiveManifest` that protects a `CAdES` signature
/// (`ETSI EN 319 162-1` V1.1.1 annex A.7): its bytes, which the token
/// imprints, the token, and whether its references hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveManifest<'a> {
    /// The manifest file as stored: what the token must imprint.
    manifest: &'a [u8],
    /// The token its `SigReference` names, when the container holds
    /// one.
    token: Option<&'a [u8]>,
    /// Why its references do not hold, when they do not.
    broken: Option<&'static str>,
}

impl<'a> ArchiveManifest<'a> {
    /// The manifest file as stored: what the token must imprint.
    #[must_use]
    pub const fn manifest(&self) -> &'a [u8] {
        self.manifest
    }

    /// The RFC 3161 token its `SigReference` names; `None` when the
    /// container holds no such entry.
    #[must_use]
    pub const fn token(&self) -> Option<&'a [u8]> {
        self.token
    }

    /// Why the manifest does not protect the signature it names, when
    /// it does not: a reference that names no entry, a digest under an
    /// unknown method or not the entry's, or a data file, the
    /// signature's `ASiCManifest` or the signature left out.
    #[must_use]
    pub const fn broken(&self) -> Option<&'static str> {
        self.broken
    }
}

impl AsicContainer {
    /// Whether the `ASiCManifest` paired with `entry` binds exactly
    /// this container's data files to its signature (EN 319 162-1
    /// annex A.5 and A.6): it parses, its one `SigReference` names
    /// `entry`'s signature, every `DataObjectReference` names a data
    /// file whose digest under a `SHA-256`, `SHA-384` or `SHA-512`
    /// `DigestMethod` equals its `DigestValue`, and every data file is
    /// referenced. A missing manifest, an unknown digest method, a
    /// missing file or an unreferenced data file gives false.
    ///
    /// The signature over the manifest bytes is judged by the caller.
    #[must_use]
    pub fn manifest_intact(&self, entry: &CadesEntry) -> bool {
        let Some(manifest) = &entry.manifest else {
            return false;
        };
        let Ok(document) = XmlDocument::parse(manifest.content().to_vec()) else {
            return false;
        };
        let root = document.root();
        if !root.is(NAMESPACE_ASIC, ELEMENT_MANIFEST) {
            return false;
        }
        let names_signature = sole_signature_reference(manifest)
            .is_some_and(|reference| uri_names(&reference, &entry.signature.name));
        let mut referenced: HashSet<&str> = HashSet::new();
        let mut references = 0_usize;
        for reference in root.children_named(NAMESPACE_ASIC, ELEMENT_DATA_OBJECT_REFERENCE) {
            references = references.saturating_add(1);
            let Some(file) = reference.attribute(ATTRIBUTE_URI).and_then(|uri| {
                self.data_files
                    .iter()
                    .find(|file| uri_names(uri, &file.name))
            }) else {
                return false;
            };
            let Some(method) = reference
                .child(NAMESPACE_DSIG, ELEMENT_DIGEST_METHOD)
                .and_then(|method| method.attribute(ATTRIBUTE_ALGORITHM))
                .and_then(DigestMethod::from_uri)
            else {
                return false;
            };
            let Some(value) = reference
                .child(NAMESPACE_DSIG, ELEMENT_DIGEST_VALUE)
                .and_then(|value| base64::decode_wrapped(&value.text()).ok())
            else {
                return false;
            };
            if !file.digest_matches(method, &value) {
                return false;
            }
            referenced.insert(&file.name);
        }
        names_signature
            && references > 0
            && self
                .data_files
                .iter()
                .all(|file| referenced.contains(file.name.as_str()))
    }

    /// Every `ASiCArchiveManifest` that names `entry`'s signature among
    /// its `DataObjectReference`s, in central directory order, with the
    /// token its one `SigReference` names and whether it protects the
    /// signature (`ETSI EN 319 162-1` V1.1.1 annex A.7 item 1 b): it
    /// references the signature, the `ASiCManifest` the signature
    /// signs and every data file, and every reference it holds digests
    /// to its `DigestValue` under a `SHA-256`, `SHA-384` or `SHA-512`
    /// `DigestMethod`.
    #[must_use]
    pub fn archive_manifests_of(&self, entry: &CadesEntry) -> Vec<ArchiveManifest<'_>> {
        let mut found = Vec::new();
        for archive in &self.archive_manifests {
            let Ok(document) = XmlDocument::parse(archive.content().to_vec()) else {
                continue;
            };
            let root = document.root();
            if !root.is(NAMESPACE_ASIC, ELEMENT_MANIFEST) {
                continue;
            }
            let references: Vec<_> = root
                .children_named(NAMESPACE_ASIC, ELEMENT_DATA_OBJECT_REFERENCE)
                .collect();
            let names = |name: &str| {
                references.iter().any(|reference| {
                    reference
                        .attribute(ATTRIBUTE_URI)
                        .is_some_and(|uri| uri_names(uri, name))
                })
            };
            if !names(&entry.signature.name) {
                continue;
            }
            let token = sole_signature_reference(archive).and_then(|uri| {
                self.timestamp_tokens
                    .iter()
                    .find(|token| uri_names(&uri, &token.name))
                    .map(|token| token.content())
            });
            let mut broken = None;
            let mut verified_entries = HashSet::new();
            for reference in &references {
                let Some(uri) = reference.attribute(ATTRIBUTE_URI) else {
                    broken = Some("an archive manifest reference names no entry");
                    break;
                };
                let Some(method) = reference
                    .child(NAMESPACE_DSIG, ELEMENT_DIGEST_METHOD)
                    .and_then(|method| method.attribute(ATTRIBUTE_ALGORITHM))
                    .and_then(DigestMethod::from_uri)
                else {
                    broken = Some("an archive manifest reference names an unknown digest");
                    break;
                };
                let resolved = reference
                    .child(NAMESPACE_DSIG, ELEMENT_DIGEST_VALUE)
                    .and_then(|value| base64::decode_wrapped(&value.text()).ok())
                    .and_then(|value| self.entry_digest_matches(uri, method, &value));
                let Some((resolved_name, holds)) = resolved else {
                    broken = Some("an archive manifest reference names no entry");
                    break;
                };
                if !holds {
                    broken = Some("an archive manifest digest does not match its entry");
                    break;
                }
                verified_entries.insert(resolved_name);
            }
            let complete = verified_entries.contains(entry.signature.name.as_str())
                && entry
                    .manifest
                    .as_ref()
                    .is_some_and(|manifest| verified_entries.contains(manifest.name.as_str()))
                && self
                    .data_files
                    .iter()
                    .all(|file| verified_entries.contains(file.name.as_str()));
            if broken.is_none() && !complete {
                broken =
                    Some("an archive manifest leaves out a data file or the signature's manifest");
            }
            found.push(ArchiveManifest {
                manifest: archive.content(),
                token,
                broken,
            });
        }
        found
    }

    /// Resolve the entry `uri` names, among every entry this reader
    /// sorted, and report `(entry_name, digest_matches)`; `None` when no
    /// entry is so named. A data file answers from the digests
    /// computed as it inflated; a metadata entry from its held
    /// content.
    fn entry_digest_matches(
        &self,
        uri: &str,
        method: DigestMethod,
        value: &[u8],
    ) -> Option<(&str, bool)> {
        if let Some(file) = self
            .data_files
            .iter()
            .find(|file| uri_names(uri, &file.name))
        {
            return Some((file.name.as_str(), file.digest_matches(method, value)));
        }
        self.xades_signature_files
            .iter()
            .chain(
                self.cades_signatures
                    .iter()
                    .flat_map(|cades| core::iter::once(&cades.signature).chain(&cades.manifest)),
            )
            .chain(&self.archive_manifests)
            .chain(&self.timestamp_tokens)
            .find(|entry| uri_names(uri, &entry.name))
            .map(|entry| (entry.name.as_str(), method.digest(entry.content()) == value))
    }
}

/// The URI of the one `SigReference` of `manifest`, when it is an
/// `ASiCManifest` holding exactly one; `None` for a manifest that does
/// not parse or holds none or several.
pub(super) fn sole_signature_reference(manifest: &Entry) -> Option<String> {
    let document = XmlDocument::parse(manifest.content().to_vec()).ok()?;
    let root = document.root();
    if !root.is(NAMESPACE_ASIC, ELEMENT_MANIFEST) {
        return None;
    }
    let mut references = root.children_named(NAMESPACE_ASIC, ELEMENT_SIG_REFERENCE);
    match (references.next(), references.next()) {
        (Some(reference), None) => reference.attribute(ATTRIBUTE_URI).map(str::to_owned),
        _ => None,
    }
}

/// Whether the reference `uri` names the entry `name`: percent-decoded
/// (RFC 3986 sec.2.1), or as written, since producers differ on
/// escaping entry names.
pub(crate) fn uri_names(uri: &str, name: &str) -> bool {
    uri == name || percent_decode(uri).is_some_and(|decoded| decoded == name)
}

/// Decode `%XX` escapes in a reference URI (RFC 3986 sec.2.1) into the
/// UTF-8 entry name they spell. `None` for a malformed escape or a
/// result that is not UTF-8.
pub(crate) fn percent_decode(uri: &str) -> Option<String> {
    let mut out = Vec::with_capacity(uri.len());
    let mut bytes = uri.bytes();
    while let Some(byte) = bytes.next() {
        if byte == PERCENT {
            let digits: Vec<u8> = bytes.by_ref().take(PERCENT_DIGITS).collect();
            let text = core::str::from_utf8(&digits).ok()?;
            if text.len() != PERCENT_DIGITS || !text.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(text, PERCENT_RADIX).ok()?);
        } else {
            out.push(byte);
        }
    }
    String::from_utf8(out).ok()
}
