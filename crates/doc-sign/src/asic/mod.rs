// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! `ASiC-E` containers: a ZIP holding documents and the signature over
//! them.
//!
//! Where `PAdES` puts the signature inside the document, `ASiC` puts the
//! documents and the signature side by side in one archive. That is the
//! right shape when a submission is several files -- a form, a dossier,
//! an attachment -- because one signature then covers the set rather
//! than one member of it.
//!
//! # What is actually signed
//!
//! Not the files. The signature is a detached `CAdES` over
//! `META-INF/ASiCManifest.xml`, and the manifest carries a digest of
//! each file. So the chain is: signature attests the manifest, manifest
//! attests the files. Changing a byte of any file breaks its digest in
//! the manifest, which breaks the signature over the manifest.
//!
//! This indirection is why the API is two-phase in the same way `CAdES`
//! and `PAdES` are: [`plan`] builds the manifest and hands out the
//! octets to sign, [`ContainerPlan::finish`] takes the signature back
//! and writes the archive.
//!
//! # The mimetype rule
//!
//! `EN 319 162-1 sec.A.1` requires the first archive entry to be named
//! `mimetype`, stored uncompressed, with no extra field. It exists so a
//! reader can identify the container by reading a fixed offset near the
//! start of the file rather than parsing the ZIP directory. This writer
//! stores every entry uncompressed, which satisfies that rule by
//! construction and keeps the archive verifiable without a decompressor.
//!
//! # Conformance
//!
//! - `ETSI EN 319 162-1`: `ASiC-E`, `ASiCManifest`, the mimetype rule.
//! - `ISO/IEC 21320-1`: the ZIP profile -- stored or deflated only, no
//!   encryption, no multi-volume.

mod container;
mod zip;

pub use container::{ContainerPlan, DataObject, plan, xades_container};
pub(crate) use container::{MIMETYPE_ASICE, MIMETYPE_ENTRY, NAMESPACE_ASIC};
#[cfg(test)]
pub(crate) use zip::crc32;
pub(crate) use zip::{
    METHOD_STORED, SIGNATURE_CENTRAL_HEADER, SIGNATURE_END_OF_DIRECTORY, SIGNATURE_LOCAL_HEADER,
    crc32_update,
};

#[cfg(test)]
use container::{MANIFEST_ENTRY, SIGNATURE_ENTRY};
#[cfg(test)]
use zip::ZipWriter;

#[cfg(test)]
mod tests;

/// The archive read back by tools that are not ours.
///
/// A hand-written ZIP that only this crate can open is not a container.
/// `unzip` walks the central directory, checks every CRC, and extracts;
/// if it agrees, the offsets and checksums are right.
///
/// Ignored by default -- needs `unzip`. Run:
///
/// ```text
/// cargo test -p refineid-lib-core --lib sign::asic::unzip -- --ignored --nocapture
/// ```
#[cfg(test)]
mod unzip_interop;
