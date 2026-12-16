// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Reading an `ASiC-E` or `BDOC` container: the ZIP archive
//! [`crate::asic`] writes, and the ones other producers write.
//!
//! The archive is read the way an extractor reads it. The end of
//! central directory record names the central directory, the central
//! directory names every entry, and each local header must agree with
//! its record. Whatever could make two readers see different files is
//! refused: bytes after the end record, a central directory that does
//! not end at it, local entries that do not tile the archive exactly,
//! a name that is not a plain relative path or repeats another after
//! case folding, data whose CRC-32 is not the declared one, a data
//! descriptor that contradicts its record, an extra field that would
//! give an extractor another name, an entry an extractor would create
//! as a symbolic link or a special file, a directory attribute on a
//! file name, and ZIP64, multi-volume, encrypted or unknown-method
//! entries. Decompressed sizes are bounded, and inflation stops at the
//! declared size.
//!
//! The `mimetype` entry is required: the first entry, stored, without
//! an extra field, naming `ASiC-E` or `BDOC`. A container without it,
//! or naming another media type, is not one this reader verifies.
//!
//! The entries are then sorted by role: the data files, the `XAdES`
//! signature files, each `CAdES` signature with the `ASiCManifest`
//! that names it, and the `ASiCArchiveManifest` files with the
//! time-stamp tokens over them.
//!
//! # Conformance
//!
//! - `ETSI EN 319 162-1` V1.1.1 clause 4.4 and annex A.1 to A.5: the
//!   `mimetype` entry, `META-INF/*signatures*.xml` for `XAdES`,
//!   `META-INF/*signature*.p7s` with `META-INF/*ASiCManifest*.xml` for
//!   `CAdES`, data files outside `META-INF/`. Clause 4.4.3 lets the
//!   `mimetype` entry be absent; this reader requires it.
//! - `ETSI EN 319 162-1` V1.1.1 clause 4.4.5 item 2 a) and annex A.7:
//!   an `ASiC-E` container with `CAdES` reaches long-term protection
//!   through `META-INF/*ASiCArchiveManifest*.xml`, each an
//!   `ASiCManifest` whose `SigReference` names the
//!   `META-INF/*timestamp*.tst` token over it and whose
//!   `DataObjectReference`s digest the files it protects.
//! - `ISO/IEC 21320-1` and PKWARE `APPNOTE.TXT` 6.3: stored (0) or
//!   deflated (8) entries, single volume, no encryption; sec.4.3.9
//!   the data descriptor, sec.4.3.12 the central directory record,
//!   sec.4.3.16 the end of central directory record, sec.4.4.7 the
//!   CRC-32, sec.4.4.15 the external attributes.

use std::collections::HashSet;

use crate::asic::{
    METHOD_STORED, MIMETYPE_ASICE, MIMETYPE_ENTRY, NAMESPACE_ASIC, SIGNATURE_CENTRAL_HEADER,
    SIGNATURE_END_OF_DIRECTORY, SIGNATURE_LOCAL_HEADER, crc32,
};
use crate::base64;
use crate::verification::xades::DigestMethod;
use crate::verification::xml::XmlDocument;
use crate::xades::NAMESPACE_DSIG;

/// Media type of a `BDOC 1.0` container; `BDOC 2.1` carries the
/// `ASiC-E` media type.
const MIMETYPE_BDOC: &str = "application/vnd.bdoc-1.0";

/// The folder holding signatures and manifests (EN 319 162-1 A.4).
const META_INF: &str = "META-INF/";

/// What an `XAdES` signature file's name contains (EN 319 162-1
/// clause 4.4.3.2).
const XADES_NAME_PART: &str = "signatures";

/// What a `CAdES` signature file's name contains (EN 319 162-1 clause
/// 4.4.3.1).
const CADES_NAME_PART: &str = "signature";

/// What an `ASiCManifest` file's name contains (EN 319 162-1 annex A.5).
const MANIFEST_NAME_PART: &str = "ASiCManifest";

/// Extension of an XML file.
const EXTENSION_XML: &str = ".xml";

/// Extension of a detached `CMS` signature.
const EXTENSION_P7S: &str = ".p7s";

/// The other extension a `CAdES` signature file may carry (EN 319 162-1
/// clause 4.4.3.1).
const EXTENSION_P7M: &str = ".p7m";

/// The OpenDocument manifest, `META-INF/manifest.xml`.
const OPENDOCUMENT_MANIFEST: &str = "manifest.xml";

/// `META-INF/container.xml`.
const CONTAINER_XML: &str = "container.xml";

/// What an `ASiCArchiveManifest` file's name contains (EN 319 162-1
/// annex A.7).
const ARCHIVE_MANIFEST_NAME_PART: &str = "ASiCArchiveManifest";

/// What a time-stamp token file's name contains (EN 319 162-1 clause
/// 4.4.3.3).
const TIMESTAMP_NAME_PART: &str = "timestamp";

/// Extension of a time-stamp token file.
const EXTENSION_TST: &str = ".tst";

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

/// Data descriptor signature, which may precede one (APPNOTE 4.3.9.3).
const SIGNATURE_DATA_DESCRIPTOR: u32 = 0x0807_4B50;

/// ZIP64 end of central directory locator signature (APPNOTE 4.3.15).
const SIGNATURE_ZIP64_LOCATOR: u32 = 0x0706_4B50;

/// Length of the ZIP64 end of central directory locator (APPNOTE 4.3.15).
const ZIP64_LOCATOR_LEN: usize = 20;

/// General-purpose bit 0: the entry is encrypted (APPNOTE 4.4.4).
const FLAG_ENCRYPTED: u16 = 0x0001;

/// General-purpose bit 3: CRC and sizes follow the data in a data
/// descriptor (APPNOTE 4.4.4).
const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;

/// General-purpose bit 6: strong encryption (APPNOTE 4.4.4).
const FLAG_STRONG_ENCRYPTION: u16 = 0x0040;

/// Compression method 8: deflated (APPNOTE 4.4.5).
const METHOD_DEFLATED: u16 = 8;

/// Fixed part of the end of central directory record, signature
/// included (APPNOTE 4.3.16).
const END_OF_DIRECTORY_LEN: usize = 22;

/// Longest archive comment: its length field is 16 bits.
const MAX_ARCHIVE_COMMENT_LEN: usize = 0xFFFF;

/// A 16-bit field holding this value defers to a ZIP64 record
/// (APPNOTE 4.4.1.4).
const ZIP64_MARKER_U16: u16 = u16::MAX;

/// A 32-bit field holding this value defers to a ZIP64 record.
const ZIP64_MARKER_U32: u32 = u32::MAX;

/// The only disk number a single-volume archive carries.
const SINGLE_DISK: u16 = 0;

/// Extra field header id of the ZIP64 extended information (APPNOTE
/// 4.5.3).
const EXTRA_ZIP64: u16 = 0x0001;

/// Extra field header id of the Info-ZIP Unicode Comment (APPNOTE
/// 4.6.8).
const EXTRA_UNICODE_COMMENT: u16 = 0x6375;

/// Extra field header id of the Info-ZIP Unicode Path (APPNOTE 4.6.9),
/// which would give an extractor another name.
const EXTRA_UNICODE_PATH: u16 = 0x7075;

/// Shift to the host-dependent upper half of the external attributes,
/// where a Unix archiver stores the file mode (APPNOTE 4.4.15).
const UNIX_MODE_SHIFT: u32 = 16;

/// `S_IFMT`: the file-type bits of a Unix mode (POSIX `<sys/stat.h>`).
const UNIX_FILE_TYPE_MASK: u32 = 0o170_000;

/// `S_IFREG`: the regular-file type.
const UNIX_REGULAR_FILE: u32 = 0o100_000;

/// `S_IFDIR`: the directory type.
const UNIX_DIRECTORY: u32 = 0o040_000;

/// `S_IFLNK`: the symbolic-link type.
const UNIX_SYMBOLIC_LINK: u32 = 0o120_000;

/// The file-type bits of an archive that records no Unix mode.
const UNIX_NO_TYPE: u32 = 0;

/// MS-DOS directory attribute, in the low byte of the external
/// attributes (APPNOTE 4.4.15).
const DOS_DIRECTORY_ATTRIBUTE: u32 = 0x10;

/// Path separator inside an archive (APPNOTE 4.4.17.1).
const ENTRY_SEPARATOR: char = '/';

/// The separator an archive name must not use (APPNOTE 4.4.17.1).
const FORBIDDEN_SEPARATOR: char = '\\';

/// A path component naming the directory itself.
const CURRENT_DIRECTORY: &str = ".";

/// A path component naming the parent directory.
const PARENT_DIRECTORY: &str = "..";

/// Offset of the first local header: where the `mimetype` entry sits
/// (EN 319 162-1 annex A.1).
const FIRST_ENTRY_OFFSET: usize = 0;

/// Most entries a container may carry.
const MAX_ENTRIES: usize = 4096;

/// Most decompressed bytes in the whole container: 512 MiB.
const MAX_TOTAL_BYTES: usize = 512 << 20;

/// Octets of a little-endian `u16`.
const U16_LEN: usize = 2;

/// Octets of a little-endian `u32`.
const U32_LEN: usize = 4;

/// Radix of a percent escape's two digits (RFC 3986 sec.2.1).
const PERCENT_RADIX: u32 = 16;

/// Digits in one percent escape.
const PERCENT_DIGITS: usize = 2;

/// Introduces a percent escape.
const PERCENT: u8 = b'%';

/// Why a container yielded no entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsicReadError {
    /// The file does not start as a ZIP archive does.
    NotAZip,
    /// The archive structure is inconsistent.
    Malformed(&'static str),
    /// A ZIP feature outside the `ASiC` profile.
    Unsupported(&'static str),
    /// The archive has no `mimetype` entry, so it does not say it is an
    /// `ASiC-E` or `BDOC` container.
    MissingMimetype,
    /// The `mimetype` entry names a media type other than `ASiC-E` or
    /// `BDOC`.
    UnknownMimetype,
    /// `META-INF` holds an entry this reader does not name, or a
    /// subdirectory.
    UnexpectedMetadata,
    /// The container holds no data object (EN 319 162-1 clause 4.2).
    NoDataObjects,
    /// An `ASiCManifest` binds a signature the container does not
    /// hold, or two manifests bind the same signature.
    ManifestConflict,
}

impl core::fmt::Display for AsicReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotAZip => f.write_str("not a ZIP archive"),
            Self::Malformed(what) => write!(f, "malformed container: {what}"),
            Self::Unsupported(what) => write!(f, "unsupported container: {what}"),
            Self::MissingMimetype => f.write_str("unsupported container: no mimetype entry"),
            Self::UnknownMimetype => {
                f.write_str("unsupported container: the mimetype is neither ASiC-E nor BDOC")
            }
            Self::UnexpectedMetadata => {
                f.write_str("unsupported container: an unknown entry in META-INF")
            }
            Self::NoDataObjects => f.write_str("malformed container: no data object"),
            Self::ManifestConflict => {
                f.write_str("malformed container: a manifest binds a signature ambiguously")
            }
        }
    }
}

impl core::error::Error for AsicReadError {}

/// The container's media type, from its `mimetype` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mimetype {
    /// `application/vnd.etsi.asic-e+zip`: `ASiC-E`, and `BDOC 2.1`.
    AsicE,
    /// `application/vnd.bdoc-1.0`.
    Bdoc,
}

impl Mimetype {
    /// The media type `content` names, when it is a known one.
    fn from_content(content: &[u8]) -> Option<Self> {
        if content == MIMETYPE_ASICE.as_bytes() {
            Some(Self::AsicE)
        } else if content == MIMETYPE_BDOC.as_bytes() {
            Some(Self::Bdoc)
        } else {
            None
        }
    }
}

/// One file inside the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The entry name: a plain relative path from the container root.
    name: String,
    /// The decompressed content, CRC-checked.
    content: Vec<u8>,
}

impl Entry {
    /// The entry name: a plain relative path from the container root.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The decompressed content, its CRC-32 checked.
    #[must_use]
    pub fn content(&self) -> &[u8] {
        &self.content
    }
}

/// A `CAdES` signature file with the manifest it signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CadesEntry {
    /// `META-INF/*signature*.p7s`.
    signature: Entry,
    /// The `META-INF/*ASiCManifest*.xml` whose `SigReference` names the
    /// signature.
    manifest: Option<Entry>,
}

impl CadesEntry {
    /// `META-INF/*signature*.p7s`.
    #[must_use]
    pub const fn signature(&self) -> &Entry {
        &self.signature
    }

    /// The `META-INF/*ASiCManifest*.xml` whose `SigReference` names the
    /// signature; `None` when no manifest names it.
    #[must_use]
    pub const fn manifest(&self) -> Option<&Entry> {
        self.manifest.as_ref()
    }
}

/// A read container, its entries sorted by role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsicContainer {
    /// From the `mimetype` entry.
    mimetype: Mimetype,
    /// Entries outside `META-INF/`, `mimetype` excluded.
    data_files: Vec<Entry>,
    /// `META-INF/*signatures*.xml`.
    xades_signature_files: Vec<Entry>,
    /// `META-INF/*signature*.p7s` with their manifests.
    cades_signatures: Vec<CadesEntry>,
    /// `META-INF/*ASiCArchiveManifest*.xml`, in central directory
    /// order.
    archive_manifests: Vec<Entry>,
    /// `META-INF/*timestamp*.tst`, in central directory order.
    timestamp_tokens: Vec<Entry>,
}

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
    /// Read the container in `file`.
    ///
    /// # Errors
    /// [`AsicReadError::NotAZip`] when the file does not start with a
    /// local file header, [`AsicReadError::MissingMimetype`] and
    /// [`AsicReadError::UnknownMimetype`] for an archive that is not an
    /// `ASiC-E` or `BDOC` container, and otherwise the structural
    /// refusals the module documentation lists.
    pub fn parse(file: &[u8]) -> Result<Self, AsicReadError> {
        let entries = read_zip(file)?;
        Self::sort(entries)
    }

    /// Check the `mimetype` entry and sort the others by role.
    fn sort(entries: Vec<LocatedEntry>) -> Result<Self, AsicReadError> {
        let mut mimetype = None;
        let mut data_files = Vec::new();
        let mut xades_signature_files = Vec::new();
        let mut cades_files = Vec::new();
        let mut manifests = Vec::new();
        let mut archive_manifests = Vec::new();
        let mut timestamp_tokens = Vec::new();
        for located in entries {
            let entry = located.entry;
            if entry.name == MIMETYPE_ENTRY {
                if located.local_offset != FIRST_ENTRY_OFFSET {
                    return Err(AsicReadError::Malformed("mimetype is not the first entry"));
                }
                if !located.stored_plain {
                    return Err(AsicReadError::Malformed(
                        "mimetype is compressed or carries an extra field",
                    ));
                }
                mimetype = Some(
                    Mimetype::from_content(&entry.content).ok_or(AsicReadError::UnknownMimetype)?,
                );
                continue;
            }
            let Some(inside) = entry.name.strip_prefix(META_INF) else {
                data_files.push(entry);
                continue;
            };
            // Every entry of META-INF is one this reader names, and sits
            // directly in it.
            if inside.contains(ENTRY_SEPARATOR) {
                return Err(AsicReadError::UnexpectedMetadata);
            }
            if inside.contains(XADES_NAME_PART) && inside.ends_with(EXTENSION_XML) {
                xades_signature_files.push(entry);
            } else if inside.contains(CADES_NAME_PART)
                && (inside.ends_with(EXTENSION_P7S) || inside.ends_with(EXTENSION_P7M))
            {
                cades_files.push(entry);
            } else if inside.contains(MANIFEST_NAME_PART) && inside.ends_with(EXTENSION_XML) {
                manifests.push(entry);
            } else if inside.contains(ARCHIVE_MANIFEST_NAME_PART) && inside.ends_with(EXTENSION_XML)
            {
                archive_manifests.push(entry);
            } else if inside.contains(TIMESTAMP_NAME_PART) && inside.ends_with(EXTENSION_TST) {
                timestamp_tokens.push(entry);
            } else if !is_passive_metadata(inside) {
                return Err(AsicReadError::UnexpectedMetadata);
            }
        }
        let mimetype = mimetype.ok_or(AsicReadError::MissingMimetype)?;
        if data_files.is_empty() {
            return Err(AsicReadError::NoDataObjects);
        }
        // Each manifest with exactly one SigReference binds that one
        // signature; one naming no signature here, or a second manifest
        // binding a signature already bound, is refused.
        let mut bound: Vec<(String, Entry)> = Vec::new();
        for manifest in manifests {
            let Some(reference) = sole_signature_reference(&manifest) else {
                continue;
            };
            let Some(signature) = cades_files
                .iter()
                .find(|signature| uri_names(&reference, &signature.name))
            else {
                return Err(AsicReadError::ManifestConflict);
            };
            if bound.iter().any(|(name, _)| *name == signature.name) {
                return Err(AsicReadError::ManifestConflict);
            }
            bound.push((signature.name.clone(), manifest));
        }
        let cades_signatures = cades_files
            .into_iter()
            .map(|signature| {
                let manifest = bound
                    .iter()
                    .find(|(name, _)| *name == signature.name)
                    .map(|(_, manifest)| manifest.clone());
                CadesEntry {
                    signature,
                    manifest,
                }
            })
            .collect();
        Ok(Self {
            mimetype,
            data_files,
            xades_signature_files,
            cades_signatures,
            archive_manifests,
            timestamp_tokens,
        })
    }

    /// The media type the `mimetype` entry names.
    #[must_use]
    pub const fn mimetype(&self) -> Mimetype {
        self.mimetype
    }

    /// Every entry outside `META-INF/` other than `mimetype`, in
    /// central directory order.
    #[must_use]
    pub fn data_files(&self) -> &[Entry] {
        &self.data_files
    }

    /// `META-INF/*signatures*.xml`, in central directory order.
    #[must_use]
    pub fn xades_signature_files(&self) -> &[Entry] {
        &self.xades_signature_files
    }

    /// `META-INF/*signature*.p7s` with the manifests naming them, in
    /// central directory order.
    #[must_use]
    pub fn cades_signatures(&self) -> &[CadesEntry] {
        &self.cades_signatures
    }

    /// The data file of this name.
    #[must_use]
    pub fn data_file(&self, name: &str) -> Option<&Entry> {
        self.data_files.iter().find(|entry| entry.name == name)
    }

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
        let Ok(document) = XmlDocument::parse(manifest.content.clone()) else {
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
            if method.digest(&file.content) != value {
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
}

impl AsicContainer {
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
            let Ok(document) = XmlDocument::parse(archive.content.clone()) else {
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
                    .map(|token| token.content.as_slice())
            });
            let mut broken = None;
            for reference in &references {
                let Some(target) = reference
                    .attribute(ATTRIBUTE_URI)
                    .and_then(|uri| self.entry_named(uri))
                else {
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
                let holds = reference
                    .child(NAMESPACE_DSIG, ELEMENT_DIGEST_VALUE)
                    .and_then(|value| base64::decode_wrapped(&value.text()).ok())
                    .is_some_and(|value| method.digest(target) == value);
                if !holds {
                    broken = Some("an archive manifest digest does not match its entry");
                    break;
                }
            }
            let complete = entry
                .manifest
                .as_ref()
                .is_some_and(|manifest| names(&manifest.name))
                && self.data_files.iter().all(|file| names(&file.name));
            if broken.is_none() && !complete {
                broken =
                    Some("an archive manifest leaves out a data file or the signature's manifest");
            }
            found.push(ArchiveManifest {
                manifest: &archive.content,
                token,
                broken,
            });
        }
        found
    }

    /// The content of the entry `uri` names, among every entry this
    /// reader sorted.
    fn entry_named(&self, uri: &str) -> Option<&[u8]> {
        self.data_files
            .iter()
            .chain(&self.xades_signature_files)
            .chain(
                self.cades_signatures
                    .iter()
                    .flat_map(|cades| core::iter::once(&cades.signature).chain(&cades.manifest)),
            )
            .chain(&self.archive_manifests)
            .chain(&self.timestamp_tokens)
            .find(|entry| uri_names(uri, &entry.name))
            .map(|entry| entry.content.as_slice())
    }
}

/// The URI of the one `SigReference` of `manifest`, when it is an
/// `ASiCManifest` holding exactly one; `None` for a manifest that does
/// not parse or holds none or several.
fn sole_signature_reference(manifest: &Entry) -> Option<String> {
    let document = XmlDocument::parse(manifest.content.clone()).ok()?;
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

/// Whether `inside`, a name directly in META-INF, is metadata the
/// container may carry and this reader does not judge: the OpenDocument
/// manifest a `BDOC` carries and the `container.xml` of the OEBPS
/// profile.
fn is_passive_metadata(inside: &str) -> bool {
    inside == OPENDOCUMENT_MANIFEST || inside == CONTAINER_XML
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

/// One file entry with the facts about its placement that the
/// `mimetype` rules consult.
struct LocatedEntry {
    /// The entry.
    entry: Entry,
    /// Offset of its local header.
    local_offset: usize,
    /// Whether it is stored uncompressed with no extra field in either
    /// header.
    stored_plain: bool,
}

/// Where the central directory sits, from the end record.
struct EndOfDirectory {
    /// Offset of the end record: where the central directory must end.
    offset: usize,
    /// Number of central directory records.
    count: usize,
    /// Offset of the first central directory record.
    central_offset: usize,
}

/// One central directory record.
struct CentralRecord {
    /// General-purpose flags.
    flags: u16,
    /// Compression method.
    method: u16,
    /// CRC-32 of the uncompressed data.
    crc: u32,
    /// Stored length.
    compressed_len: usize,
    /// Decompressed length.
    uncompressed_len: usize,
    /// Entry name as stored.
    name: Vec<u8>,
    /// Whether the record carries an extra field.
    has_extra: bool,
    /// Whether the external attributes declare a directory.
    directory_attribute: bool,
    /// Offset of the local file header.
    local_offset: usize,
}

/// The archive extent one local entry occupies.
struct LocalExtent {
    /// The local header's offset.
    start: usize,
    /// One past the data, or the data descriptor.
    end: usize,
}

/// Read every entry the central directory lists.
/// Whether `file` starts with a ZIP local file header, as every `ASiC`
/// container does (`ETSI EN 319 162-1` clause A.1).
pub(crate) fn starts_as_zip(file: &[u8]) -> bool {
    Cursor::new(file).u32() == Some(SIGNATURE_LOCAL_HEADER)
}

fn read_zip(bytes: &[u8]) -> Result<Vec<LocatedEntry>, AsicReadError> {
    if Cursor::new(bytes).u32() != Some(SIGNATURE_LOCAL_HEADER) {
        return Err(AsicReadError::NotAZip);
    }
    let end = find_end_of_directory(bytes)?;
    let records = read_central_directory(bytes, &end)?;
    let mut entries = Vec::with_capacity(records.len());
    let mut extents = Vec::with_capacity(records.len());
    let mut folded_names: HashSet<String> = HashSet::with_capacity(records.len());
    let mut total = 0_usize;
    for record in &records {
        total = total
            .checked_add(record.uncompressed_len)
            .filter(|declared| *declared <= MAX_TOTAL_BYTES)
            .ok_or(AsicReadError::Unsupported(
                "container exceeds the decompressed-size bound",
            ))?;
        let (entry, extent) = read_local_entry(bytes, record)?;
        extents.push(extent);
        let Some(entry) = entry else {
            continue;
        };
        if !folded_names.insert(entry.entry.name.to_lowercase()) {
            return Err(AsicReadError::Malformed("duplicate entry name"));
        }
        entries.push(entry);
    }
    require_exact_tiling(extents, end.central_offset)?;
    Ok(entries)
}

/// Locate the end of central directory record, which must end exactly
/// at the end of the file, and check the geometry it declares.
///
/// An archive comment may itself contain the signature bytes, so a
/// candidate whose comment does not reach the end of the file is
/// skipped rather than refused.
fn find_end_of_directory(bytes: &[u8]) -> Result<EndOfDirectory, AsicReadError> {
    /// No candidate record ends the file.
    const MISSING: AsicReadError =
        AsicReadError::Malformed("no end of central directory record ends the file");
    /// A candidate record is cut short.
    const TRUNCATED: AsicReadError =
        AsicReadError::Malformed("truncated end of central directory record");
    let latest = bytes
        .len()
        .checked_sub(END_OF_DIRECTORY_LEN)
        .ok_or(MISSING)?;
    let earliest = latest.saturating_sub(MAX_ARCHIVE_COMMENT_LEN);
    for offset in (earliest..=latest).rev() {
        let mut cursor = Cursor::at(bytes, offset);
        if cursor.u32() != Some(SIGNATURE_END_OF_DIRECTORY) {
            continue;
        }
        let disk = cursor.u16().ok_or(TRUNCATED)?;
        let directory_disk = cursor.u16().ok_or(TRUNCATED)?;
        let count_on_disk = cursor.u16().ok_or(TRUNCATED)?;
        let count = cursor.u16().ok_or(TRUNCATED)?;
        let central_size = cursor.u32().ok_or(TRUNCATED)?;
        let central_offset = cursor.u32().ok_or(TRUNCATED)?;
        let comment_len = cursor.u16().ok_or(TRUNCATED)?;
        if cursor.position().checked_add(usize::from(comment_len)) != Some(bytes.len()) {
            continue;
        }
        if count_on_disk == ZIP64_MARKER_U16
            || count == ZIP64_MARKER_U16
            || central_size == ZIP64_MARKER_U32
            || central_offset == ZIP64_MARKER_U32
            || offset
                .checked_sub(ZIP64_LOCATOR_LEN)
                .is_some_and(|at| Cursor::at(bytes, at).u32() == Some(SIGNATURE_ZIP64_LOCATOR))
        {
            return Err(AsicReadError::Unsupported("ZIP64"));
        }
        if disk != SINGLE_DISK || directory_disk != SINGLE_DISK {
            return Err(AsicReadError::Unsupported("multi-volume archive"));
        }
        if count_on_disk != count {
            return Err(AsicReadError::Malformed("entry counts disagree"));
        }
        let central_offset = usize::try_from(central_offset).map_err(|_ignored| TRUNCATED)?;
        let central_size = usize::try_from(central_size).map_err(|_ignored| TRUNCATED)?;
        if central_offset.checked_add(central_size) != Some(offset) {
            return Err(AsicReadError::Malformed(
                "central directory does not end at the end record",
            ));
        }
        return Ok(EndOfDirectory {
            offset,
            count: usize::from(count),
            central_offset,
        });
    }
    Err(MISSING)
}

/// Read exactly the declared number of central directory records,
/// which must fill the central directory to the byte.
fn read_central_directory(
    bytes: &[u8],
    end: &EndOfDirectory,
) -> Result<Vec<CentralRecord>, AsicReadError> {
    if end.count > MAX_ENTRIES {
        return Err(AsicReadError::Unsupported("too many entries"));
    }
    let mut cursor = Cursor::at(bytes, end.central_offset);
    let mut records = Vec::with_capacity(end.count);
    for _ in 0..end.count {
        if cursor.u32() != Some(SIGNATURE_CENTRAL_HEADER) {
            return Err(AsicReadError::Malformed(
                "central directory record without its signature",
            ));
        }
        records.push(CentralRecord::read(&mut cursor)?);
    }
    if cursor.position() != end.offset {
        return Err(AsicReadError::Malformed(
            "central directory does not end at the end record",
        ));
    }
    Ok(records)
}

impl CentralRecord {
    /// Read one record past its signature (APPNOTE 4.3.12).
    fn read(cursor: &mut Cursor<'_>) -> Result<Self, AsicReadError> {
        /// The record is cut short.
        const TRUNCATED: AsicReadError =
            AsicReadError::Malformed("truncated central directory record");
        let _version_made_by = cursor.u16().ok_or(TRUNCATED)?;
        let _version_needed = cursor.u16().ok_or(TRUNCATED)?;
        let flags = cursor.u16().ok_or(TRUNCATED)?;
        let method = cursor.u16().ok_or(TRUNCATED)?;
        let _modification_time = cursor.u16().ok_or(TRUNCATED)?;
        let _modification_date = cursor.u16().ok_or(TRUNCATED)?;
        let crc = cursor.u32().ok_or(TRUNCATED)?;
        let compressed = cursor.u32().ok_or(TRUNCATED)?;
        let uncompressed = cursor.u32().ok_or(TRUNCATED)?;
        let name_len = cursor.u16().ok_or(TRUNCATED)?;
        let extra_len = cursor.u16().ok_or(TRUNCATED)?;
        let comment_len = cursor.u16().ok_or(TRUNCATED)?;
        let disk = cursor.u16().ok_or(TRUNCATED)?;
        let _internal_attributes = cursor.u16().ok_or(TRUNCATED)?;
        let external_attributes = cursor.u32().ok_or(TRUNCATED)?;
        let local_offset = cursor.u32().ok_or(TRUNCATED)?;
        let name = cursor
            .take(usize::from(name_len))
            .ok_or(TRUNCATED)?
            .to_vec();
        let extra = cursor.take(usize::from(extra_len)).ok_or(TRUNCATED)?;
        cursor.take(usize::from(comment_len)).ok_or(TRUNCATED)?;
        if compressed == ZIP64_MARKER_U32
            || uncompressed == ZIP64_MARKER_U32
            || local_offset == ZIP64_MARKER_U32
        {
            return Err(AsicReadError::Unsupported("ZIP64"));
        }
        if disk != SINGLE_DISK {
            return Err(AsicReadError::Unsupported("multi-volume archive"));
        }
        let directory_attribute = file_type_is_directory(external_attributes)?;
        require_plain_extra_field(extra)?;
        Ok(Self {
            flags,
            method,
            crc,
            compressed_len: usize::try_from(compressed).map_err(|_ignored| TRUNCATED)?,
            uncompressed_len: usize::try_from(uncompressed).map_err(|_ignored| TRUNCATED)?,
            name,
            has_extra: !extra.is_empty(),
            directory_attribute,
            local_offset: usize::try_from(local_offset).map_err(|_ignored| TRUNCATED)?,
        })
    }
}

/// Whether the external attributes declare a directory, refusing an
/// entry an extractor would create as a symbolic link or a special
/// file (APPNOTE 4.4.15; the Unix mode in the upper half, the MS-DOS
/// attributes in the low byte).
fn file_type_is_directory(external: u32) -> Result<bool, AsicReadError> {
    let unix_type = (external >> UNIX_MODE_SHIFT) & UNIX_FILE_TYPE_MASK;
    let unix_directory = match unix_type {
        UNIX_NO_TYPE | UNIX_REGULAR_FILE => false,
        UNIX_DIRECTORY => true,
        UNIX_SYMBOLIC_LINK => return Err(AsicReadError::Unsupported("symbolic link entry")),
        _ => return Err(AsicReadError::Unsupported("special file entry")),
    };
    Ok(unix_directory || external & DOS_DIRECTORY_ATTRIBUTE != 0)
}

/// Walk an extra field as the (id, size, data) records APPNOTE 4.5.1
/// defines, refusing a malformed one and any that would give an
/// extractor another name or size.
fn require_plain_extra_field(extra: &[u8]) -> Result<(), AsicReadError> {
    /// The extra field is not a sequence of records.
    const MALFORMED: AsicReadError = AsicReadError::Malformed("malformed extra field");
    let mut cursor = Cursor::new(extra);
    while cursor.position() < extra.len() {
        let id = cursor.u16().ok_or(MALFORMED)?;
        let size = cursor.u16().ok_or(MALFORMED)?;
        cursor.take(usize::from(size)).ok_or(MALFORMED)?;
        match id {
            EXTRA_ZIP64 => return Err(AsicReadError::Unsupported("ZIP64")),
            EXTRA_UNICODE_PATH => {
                return Err(AsicReadError::Unsupported("Unicode Path extra field"));
            }
            EXTRA_UNICODE_COMMENT => {
                return Err(AsicReadError::Unsupported("Unicode Comment extra field"));
            }
            _ => {}
        }
    }
    Ok(())
}

/// The entry name as a plain relative path: UTF-8, not absolute, no
/// backslash or control character, every component non-empty and
/// neither `.` nor `..`. `Ok(None)` for a directory entry, which an
/// archiver may list and which carries no file.
fn plain_entry_name(name: &[u8]) -> Result<Option<String>, AsicReadError> {
    let name = String::from_utf8(name.to_vec())
        .map_err(|_ignored| AsicReadError::Malformed("entry name is not UTF-8"))?;
    if name.is_empty() {
        return Err(AsicReadError::Malformed("empty entry name"));
    }
    if name.starts_with(ENTRY_SEPARATOR) {
        return Err(AsicReadError::Malformed("absolute entry name"));
    }
    if name.contains(FORBIDDEN_SEPARATOR) {
        return Err(AsicReadError::Malformed("backslash in an entry name"));
    }
    if name.chars().any(char::is_control) {
        return Err(AsicReadError::Malformed(
            "control character in an entry name",
        ));
    }
    let (path, directory) = match name.strip_suffix(ENTRY_SEPARATOR) {
        Some(path) => (path, true),
        None => (name.as_str(), false),
    };
    for component in path.split(ENTRY_SEPARATOR) {
        if component.is_empty() || component == CURRENT_DIRECTORY || component == PARENT_DIRECTORY {
            return Err(AsicReadError::Malformed("entry name is not a plain path"));
        }
    }
    Ok((!directory).then_some(name))
}

/// The local header fields a reader compares with the central record
/// (APPNOTE 4.3.7).
struct LocalHeader {
    /// General-purpose flags.
    flags: u16,
    /// Compression method.
    method: u16,
    /// CRC-32, zero when a data descriptor carries it.
    crc: u32,
    /// Stored length, zero when a data descriptor carries it.
    compressed_len: usize,
    /// Decompressed length, zero when a data descriptor carries it.
    uncompressed_len: usize,
    /// Name length.
    name_len: usize,
    /// Extra field length.
    extra_len: usize,
}

impl LocalHeader {
    /// Read one header past its signature.
    fn read(cursor: &mut Cursor<'_>) -> Option<Self> {
        let _version_needed = cursor.u16()?;
        let flags = cursor.u16()?;
        let method = cursor.u16()?;
        let _modification_time = cursor.u16()?;
        let _modification_date = cursor.u16()?;
        let crc = cursor.u32()?;
        let compressed = cursor.u32()?;
        let uncompressed = cursor.u32()?;
        let name_len = cursor.u16()?;
        let extra_len = cursor.u16()?;
        Some(Self {
            flags,
            method,
            crc,
            compressed_len: usize::try_from(compressed).ok()?,
            uncompressed_len: usize::try_from(uncompressed).ok()?,
            name_len: usize::from(name_len),
            extra_len: usize::from(extra_len),
        })
    }
}

/// Read the local entry a central record points at, requiring the two
/// to agree on everything that decides what the entry is. `None` for a
/// directory entry.
fn read_local_entry(
    bytes: &[u8],
    record: &CentralRecord,
) -> Result<(Option<LocatedEntry>, LocalExtent), AsicReadError> {
    let mut cursor = Cursor::at(bytes, record.local_offset);
    if cursor.u32() != Some(SIGNATURE_LOCAL_HEADER) {
        return Err(AsicReadError::Malformed(
            "central directory names an offset that is not a local header",
        ));
    }
    let header =
        LocalHeader::read(&mut cursor).ok_or(AsicReadError::Malformed("truncated local header"))?;
    let name_bytes = cursor
        .take(header.name_len)
        .ok_or(AsicReadError::Malformed("truncated entry name"))?;
    let extra = cursor
        .take(header.extra_len)
        .ok_or(AsicReadError::Malformed("truncated extra field"))?;
    if header.flags & (FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION) != 0 {
        return Err(AsicReadError::Unsupported("encrypted entry"));
    }
    let descriptor = header.flags & FLAG_DATA_DESCRIPTOR != 0;
    // With a data descriptor the local header may carry zeros where the
    // CRC and sizes go; the central record and the descriptor carry
    // them (APPNOTE 4.4.4 bit 3).
    let sizes_agree = if descriptor {
        (header.crc == 0 || header.crc == record.crc)
            && (header.compressed_len == 0 || header.compressed_len == record.compressed_len)
            && (header.uncompressed_len == 0 || header.uncompressed_len == record.uncompressed_len)
    } else {
        header.crc == record.crc
            && header.compressed_len == record.compressed_len
            && header.uncompressed_len == record.uncompressed_len
    };
    if header.flags != record.flags
        || header.method != record.method
        || !sizes_agree
        || name_bytes != record.name.as_slice()
    {
        return Err(AsicReadError::Malformed(
            "central directory and local header disagree",
        ));
    }
    require_plain_extra_field(extra)?;
    let stored = cursor
        .take(record.compressed_len)
        .ok_or(AsicReadError::Malformed("truncated entry data"))?;
    if descriptor {
        read_data_descriptor(&mut cursor, record)?;
    }
    let extent = LocalExtent {
        start: record.local_offset,
        end: cursor.position(),
    };
    let Some(name) = plain_entry_name(&record.name)? else {
        if record.uncompressed_len != 0 {
            return Err(AsicReadError::Malformed("directory entry with content"));
        }
        return Ok((None, extent));
    };
    if record.directory_attribute {
        return Err(AsicReadError::Malformed(
            "directory attribute on a file entry",
        ));
    }
    let content = match header.method {
        METHOD_STORED => stored.to_vec(),
        METHOD_DEFLATED => {
            miniz_oxide::inflate::decompress_to_vec_with_limit(stored, record.uncompressed_len)
                .map_err(|_ignored| {
                    AsicReadError::Malformed("deflated data does not inflate to its size")
                })?
        }
        _ => return Err(AsicReadError::Unsupported("compression method")),
    };
    if content.len() != record.uncompressed_len {
        return Err(AsicReadError::Malformed(
            "entry size does not match its header",
        ));
    }
    if crc32(&content) != record.crc {
        return Err(AsicReadError::Malformed(
            "entry data does not match its CRC-32",
        ));
    }
    let stored_plain = header.method == METHOD_STORED && extra.is_empty() && !record.has_extra;
    Ok((
        Some(LocatedEntry {
            entry: Entry { name, content },
            local_offset: record.local_offset,
            stored_plain,
        }),
        extent,
    ))
}

/// Read the data descriptor after an entry's data (APPNOTE 4.3.9): an
/// optional signature, the CRC-32 and both sizes, which must equal the
/// central record's.
fn read_data_descriptor(
    cursor: &mut Cursor<'_>,
    record: &CentralRecord,
) -> Result<(), AsicReadError> {
    /// The descriptor is cut short or disagrees with the record.
    const DISAGREES: AsicReadError =
        AsicReadError::Malformed("data descriptor disagrees with the central directory");
    let mut probe = Cursor::at(cursor.bytes, cursor.position());
    if probe.u32() == Some(SIGNATURE_DATA_DESCRIPTOR) {
        cursor.u32().ok_or(DISAGREES)?;
    }
    let crc = cursor.u32().ok_or(DISAGREES)?;
    let compressed = cursor.u32().ok_or(DISAGREES)?;
    let uncompressed = cursor.u32().ok_or(DISAGREES)?;
    if crc != record.crc
        || usize::try_from(compressed).ok() != Some(record.compressed_len)
        || usize::try_from(uncompressed).ok() != Some(record.uncompressed_len)
    {
        return Err(DISAGREES);
    }
    Ok(())
}

/// The listed local entries must cover the bytes before the central
/// directory exactly, so nothing hides between or beside them.
fn require_exact_tiling(
    mut extents: Vec<LocalExtent>,
    central_offset: usize,
) -> Result<(), AsicReadError> {
    /// Bytes outside every listed entry.
    const GAP: AsicReadError =
        AsicReadError::Malformed("local entries do not tile the archive exactly");
    extents.sort_unstable_by_key(|extent| extent.start);
    let mut expected = 0_usize;
    for extent in &extents {
        if extent.start != expected {
            return Err(GAP);
        }
        expected = extent.end;
    }
    if expected != central_offset {
        return Err(GAP);
    }
    Ok(())
}

/// Byte cursor that fails closed instead of slicing out of range.
struct Cursor<'a> {
    /// The whole input.
    bytes: &'a [u8],
    /// The next unread offset.
    position: usize,
}

impl<'a> Cursor<'a> {
    /// A cursor at the start of `bytes`.
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    /// A cursor at `position`; reads past the end fail.
    const fn at(bytes: &'a [u8], position: usize) -> Self {
        Self { bytes, position }
    }

    /// The next unread offset.
    const fn position(&self) -> usize {
        self.position
    }

    /// The next `len` bytes.
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(len)?;
        let slice = self.bytes.get(self.position..end)?;
        self.position = end;
        Some(slice)
    }

    /// A little-endian `u16`.
    fn u16(&mut self) -> Option<u16> {
        let pair: [u8; U16_LEN] = self.take(U16_LEN)?.try_into().ok()?;
        Some(u16::from_le_bytes(pair))
    }

    /// A little-endian `u32`.
    fn u32(&mut self) -> Option<u32> {
        let quad: [u8; U32_LEN] = self.take(U32_LEN)?.try_into().ok()?;
        Some(u32::from_le_bytes(quad))
    }
}

#[cfg(test)]
mod tests;
