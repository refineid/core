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

mod container;
mod manifest;
mod zip;
mod zip_entry;

pub use container::{AsicContainer, AsicReadError, CadesEntry, Entry, Mimetype};
pub use manifest::ArchiveManifest;
#[cfg(test)]
use manifest::percent_decode;
pub(crate) use manifest::uri_names;
pub(crate) use zip::starts_as_zip;

#[cfg(test)]
use crate::asic::{
    METHOD_STORED, SIGNATURE_CENTRAL_HEADER, SIGNATURE_END_OF_DIRECTORY, SIGNATURE_LOCAL_HEADER,
    crc32,
};
#[cfg(test)]
use container::MIMETYPE_BDOC;
#[cfg(test)]
use zip::{
    DOS_DIRECTORY_ATTRIBUTE, SIGNATURE_ZIP64_LOCATOR, UNIX_DIRECTORY, UNIX_MODE_SHIFT,
    UNIX_REGULAR_FILE, UNIX_SYMBOLIC_LINK, ZIP64_LOCATOR_LEN,
};
#[cfg(test)]
use zip_entry::{
    EXTRA_UNICODE_PATH, EXTRA_ZIP64, FLAG_DATA_DESCRIPTOR, FLAG_ENCRYPTED, METHOD_DEFLATED,
    SIGNATURE_DATA_DESCRIPTOR,
};

#[cfg(test)]
mod tests;
