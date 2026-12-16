// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Container types, error reporting, and entry classification by role.

use crate::asic::{MIMETYPE_ASICE, MIMETYPE_ENTRY};

use super::manifest::{sole_signature_reference, uri_names};
use super::zip::{LocatedEntry, read_zip};
use super::zip_entry::ENTRY_SEPARATOR;

/// Media type of a `BDOC 1.0` container; `BDOC 2.1` carries the
/// `ASiC-E` media type.
pub(super) const MIMETYPE_BDOC: &str = "application/vnd.bdoc-1.0";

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

/// Offset of the first local header: where the `mimetype` entry sits
/// (EN 319 162-1 annex A.1).
const FIRST_ENTRY_OFFSET: usize = 0;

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
    pub(super) name: String,
    /// The decompressed content, CRC-checked.
    pub(super) content: Vec<u8>,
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
    pub(super) signature: Entry,
    /// The `META-INF/*ASiCManifest*.xml` whose `SigReference` names the
    /// signature.
    pub(super) manifest: Option<Entry>,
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
    pub(super) data_files: Vec<Entry>,
    /// `META-INF/*signatures*.xml`.
    pub(super) xades_signature_files: Vec<Entry>,
    /// `META-INF/*signature*.p7s` with their manifests.
    pub(super) cades_signatures: Vec<CadesEntry>,
    /// `META-INF/*ASiCArchiveManifest*.xml`, in central directory
    /// order.
    pub(super) archive_manifests: Vec<Entry>,
    /// `META-INF/*timestamp*.tst`, in central directory order.
    pub(super) timestamp_tokens: Vec<Entry>,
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
}

/// Whether `inside`, a name directly in META-INF, is metadata the
/// container may carry and this reader does not judge: the OpenDocument
/// manifest a `BDOC` carries and the `container.xml` of the OEBPS
/// profile.
fn is_passive_metadata(inside: &str) -> bool {
    inside == OPENDOCUMENT_MANIFEST || inside == CONTAINER_XML
}
