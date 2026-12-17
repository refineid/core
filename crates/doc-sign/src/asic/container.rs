// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! `ASiC-E` manifests, `CAdES` container plans, and `XAdES` containers.

use core::fmt::Write as _;

use super::zip::ZipWriter;
use crate::base64;
use crate::cades::DigestAlgorithm;
use crate::xades::{
    DIGEST_METHOD_SHA256, DIGEST_METHOD_SHA384, DIGEST_METHOD_SHA512, NAMESPACE_DSIG,
    escape_attribute, percent_encode_path,
};

/// Media type of an `ASiC-E` container.
pub(crate) const MIMETYPE_ASICE: &str = "application/vnd.etsi.asic-e+zip";

/// Entry name the media type must be stored under, first, uncompressed.
pub(crate) const MIMETYPE_ENTRY: &str = "mimetype";

/// Where the manifest lives, in the `CAdES` flavour.
pub(super) const MANIFEST_ENTRY: &str = "META-INF/ASiCManifest.xml";

/// Where the detached `CAdES` lives.
pub(super) const SIGNATURE_ENTRY: &str = "META-INF/signature.p7s";

/// Media type of a `CAdES` detached signature, named by the manifest.
const MIMETYPE_SIGNATURE: &str = "application/pkcs7-signature";

/// Where the archive manifest lives (`EN 319 162-1 clause A.7`).
///
/// The name is fixed: the file called this is always the most recently
/// added one, and earlier ones are renamed as newer ones arrive.
const ARCHIVE_MANIFEST_ENTRY: &str = "META-INF/ASiCArchiveManifest.xml";

/// Where the archive timestamp token lives. The clause allows any
/// `META-INF/*timestamp*.tst`; this picks one and keeps to it.
const ARCHIVE_TIMESTAMP_ENTRY: &str = "META-INF/timestamp.tst";

/// Media type of an RFC 3161 token, named by the archive manifest.
const MIMETYPE_TIMESTAMP: &str = "application/vnd.etsi.timestamp-token";

/// Media type recorded for the XML files the archive manifest covers.
const MIMETYPE_XML: &str = "text/xml";

/// Where the manifest lives, in the `XAdES` flavour.
///
/// A different file with a different schema, not a renaming of the one
/// above. See [`xades_container`].
const MANIFEST_ENTRY_ODF: &str = "META-INF/manifest.xml";

/// Where an `XAdES` signature lives.
///
/// Numbered, because a container may carry several signatures over the
/// same files. This writer produces the first.
const SIGNATURE_ENTRY_XADES: &str = "META-INF/signatures0.xml";

/// `OpenDocument` manifest namespace, which `ASiC` reuses rather than
/// defining its own (`EN 319 162-1 sec.A.5`).
const NAMESPACE_MANIFEST: &str = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";

/// `ASiC` namespace (`EN 319 162-1`).
pub(crate) const NAMESPACE_ASIC: &str = "http://uri.etsi.org/02918/v1.2.1#";

/// One file to be carried and attested.
#[derive(Debug, Clone)]
pub struct DataObject {
    /// Entry name inside the container. Also the `URI` in the manifest.
    pub name: String,
    /// Media type recorded for the entry.
    pub mime_type: String,
    /// The file's bytes.
    pub content: Vec<u8>,
}

/// A container with its manifest built and its signature still missing.
#[derive(Debug, Clone)]
pub struct ContainerPlan {
    /// The files to carry.
    objects: Vec<DataObject>,
    /// `META-INF/ASiCManifest.xml`, exactly as it will be stored.
    manifest: Vec<u8>,
}

impl ContainerPlan {
    /// The octets the signature covers.
    ///
    /// The manifest as it will be written, byte for byte. Signing
    /// anything else -- a re-serialisation, a pretty-printed copy --
    /// produces a container that verifies against nothing.
    #[must_use]
    pub fn manifest(&self) -> &[u8] {
        &self.manifest
    }

    /// Digest of the manifest, for the `CAdES` `message-digest`.
    #[must_use]
    pub fn digest(&self, algorithm: DigestAlgorithm) -> Vec<u8> {
        algorithm.digest(&self.manifest)
    }

    /// The data objects' entry names, in the order the archive holds
    /// them.
    pub fn object_names(&self) -> impl Iterator<Item = &str> {
        self.objects.iter().map(|object| object.name.as_str())
    }

    /// Write the finished `.asice` archive.
    ///
    /// Entry order is fixed and load-bearing: `mimetype` first for the
    /// reason in the module docs, then the data objects, then the
    /// manifest and the signature under `META-INF/`.
    #[must_use]
    pub fn finish(self, signature_der: &[u8]) -> Option<Vec<u8>> {
        let mut archive = ZipWriter::new();
        archive.add(MIMETYPE_ENTRY, MIMETYPE_ASICE.as_bytes());
        for object in &self.objects {
            archive.add(&object.name, &object.content);
        }
        archive.add(MANIFEST_ENTRY, &self.manifest);
        archive.add(SIGNATURE_ENTRY, signature_der);
        archive.finish()
    }
}

impl ContainerPlan {
    /// Build the archive manifest covering everything in the container.
    ///
    /// `EN 319 162-1 clause A.7`. An `ASiC-E` `CAdES` container does not
    /// reach long-term protection through a `CAdES` archive-timestamp
    /// attribute -- clause 4.4.5 item 2 sends it here instead. A second
    /// manifest lists the data objects, the first manifest and the
    /// signature, each with a digest, and a timestamp over that manifest
    /// attests the lot.
    ///
    /// The result covers the signature, so it can only be built once the
    /// card has produced one.
    #[must_use]
    pub fn archive_manifest(&self, signature_der: &[u8], algorithm: DigestAlgorithm) -> Vec<u8> {
        let method = digest_method_uri(algorithm);
        let mut manifest = String::from(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
        let _ignored = writeln!(
            manifest,
            "\n<asic:ASiCManifest xmlns:asic=\"{NAMESPACE_ASIC}\" xmlns:ds=\"{NAMESPACE_DSIG}\">"
        );
        // The token that attests this manifest, not the signature: a
        // reader follows SigReference to whatever protects the file it
        // is reading.
        let _ignored = writeln!(
            manifest,
            "  <asic:SigReference URI=\"{ARCHIVE_TIMESTAMP_ENTRY}\" MimeType=\"{MIMETYPE_TIMESTAMP}\"/>"
        );
        // Everything already in the container: the data, the manifest
        // that binds it, and the signature over that manifest. Leaving
        // any of them out would let it be swapped without detection.
        for (name, mime, content) in self
            .objects
            .iter()
            .map(|object| {
                (
                    object.name.as_str(),
                    object.mime_type.as_str(),
                    object.content.as_slice(),
                )
            })
            .chain([
                (MANIFEST_ENTRY, MIMETYPE_XML, self.manifest.as_slice()),
                (SIGNATURE_ENTRY, MIMETYPE_SIGNATURE, signature_der),
            ])
        {
            let digest = base64::encode(&algorithm.digest(content));
            let uri = escape_attribute(&percent_encode_path(name));
            let media = escape_attribute(mime);
            let _ignored = writeln!(
                manifest,
                "  <asic:DataObjectReference URI=\"{uri}\" MimeType=\"{media}\">"
            );
            let _ignored = writeln!(manifest, "    <ds:DigestMethod Algorithm=\"{method}\"/>");
            let _ignored = writeln!(manifest, "    <ds:DigestValue>{digest}</ds:DigestValue>");
            manifest.push_str("  </asic:DataObjectReference>\n");
        }
        manifest.push_str("</asic:ASiCManifest>\n");
        manifest.into_bytes()
    }

    /// Write the archive-protected `.asice`.
    ///
    /// As [`Self::finish`], plus the archive manifest and the token
    /// that attests it.
    #[must_use]
    pub fn finish_archived(
        self,
        signature_der: &[u8],
        archive_manifest: &[u8],
        token: &[u8],
    ) -> Option<Vec<u8>> {
        let mut archive = ZipWriter::new();
        archive.add(MIMETYPE_ENTRY, MIMETYPE_ASICE.as_bytes());
        for object in &self.objects {
            archive.add(&object.name, &object.content);
        }
        archive.add(MANIFEST_ENTRY, &self.manifest);
        archive.add(SIGNATURE_ENTRY, signature_der);
        archive.add(ARCHIVE_MANIFEST_ENTRY, archive_manifest);
        archive.add(ARCHIVE_TIMESTAMP_ENTRY, token);
        archive.finish()
    }
}

/// The `DigestMethod` identifier for a digest.
const fn digest_method_uri(algorithm: DigestAlgorithm) -> &'static str {
    match algorithm {
        DigestAlgorithm::Sha256 => DIGEST_METHOD_SHA256,
        DigestAlgorithm::Sha384 => DIGEST_METHOD_SHA384,
        DigestAlgorithm::Sha512 => DIGEST_METHOD_SHA512,
    }
}

/// Build the manifest for `objects` and return the plan to sign it.
#[must_use]
pub fn plan(objects: Vec<DataObject>, algorithm: DigestAlgorithm) -> ContainerPlan {
    let method = digest_method_uri(algorithm);

    let mut manifest = String::from(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    // `writeln!` into a String cannot fail; the result is discarded
    // rather than unwrapped so no formatting call can panic here.
    let _ignored = writeln!(
        manifest,
        "\n<asic:ASiCManifest xmlns:asic=\"{NAMESPACE_ASIC}\" xmlns:ds=\"{NAMESPACE_DSIG}\">"
    );
    let _ignored = writeln!(
        manifest,
        "  <asic:SigReference URI=\"{SIGNATURE_ENTRY}\" MimeType=\"{MIMETYPE_SIGNATURE}\"/>"
    );
    for object in &objects {
        let digest = base64::encode(&algorithm.digest(&object.content));
        let uri = escape_attribute(&percent_encode_path(&object.name));
        let mime = escape_attribute(&object.mime_type);
        let _ignored = writeln!(
            manifest,
            "  <asic:DataObjectReference URI=\"{uri}\" MimeType=\"{mime}\">"
        );
        let _ignored = writeln!(manifest, "    <ds:DigestMethod Algorithm=\"{method}\"/>");
        let _ignored = writeln!(manifest, "    <ds:DigestValue>{digest}</ds:DigestValue>");
        manifest.push_str("  </asic:DataObjectReference>\n");
    }
    manifest.push_str("</asic:ASiCManifest>\n");

    ContainerPlan {
        objects,
        manifest: manifest.into_bytes(),
    }
}

/// Write an `ASiC-E` container carrying an `XAdES` signature.
///
/// `signature_xml` is what [`crate::xades::SignaturePlan::finish`]
/// produced.
///
/// # Why this is not [`ContainerPlan::finish`]
///
/// The two flavours of `ASiC-E` differ by more than which signature
/// file they carry. `CAdES` signs `ASiCManifest.xml`, which holds a
/// digest of every file, so the signature reaches the files only
/// through the manifest. `XAdES` has a `ds:Reference` per file and so
/// covers them directly; its `manifest.xml` is a borrowed
/// `OpenDocument` inventory that records media types and is not signed
/// at all. Same archive, opposite direction of attestation.
///
/// That is also why this takes a finished signature rather than
/// returning a plan: for `XAdES` the digests live in the signature, so
/// there is nothing for the container to compute.
///
/// # `.asice` and `.bdoc`
///
/// One writer, because they are one format. `BDOC 2.1` is `ASiC-E` with
/// `XAdES` -- same media type, same entry names, same signature -- and
/// the extension is all that differs. Estonian software writes `.bdoc`;
/// the rest of Europe writes `.asice`. Name the output file either way.
#[must_use]
pub fn xades_container(objects: &[DataObject], signature_xml: &[u8]) -> Option<Vec<u8>> {
    let mut archive = ZipWriter::new();
    archive.add(MIMETYPE_ENTRY, MIMETYPE_ASICE.as_bytes());
    for object in objects {
        archive.add(&object.name, &object.content);
    }
    archive.add(MANIFEST_ENTRY_ODF, &odf_manifest(objects));
    archive.add(SIGNATURE_ENTRY_XADES, signature_xml);
    archive.finish()
}

/// The `OpenDocument` inventory: one entry per file, plus the container.
///
/// Nothing signs this, so it is an aid to readers rather than evidence.
/// A verifier that trusted a media type from here would be trusting an
/// unsigned claim; the signed copy is in `DataObjectFormat`.
fn odf_manifest(objects: &[DataObject]) -> Vec<u8> {
    let mut manifest = String::from(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ignored = writeln!(
        manifest,
        "\n<manifest:manifest xmlns:manifest=\"{NAMESPACE_MANIFEST}\">"
    );
    // The container itself, named by the root path. Required first.
    let _ignored = writeln!(
        manifest,
        r#"  <manifest:file-entry manifest:full-path="/" manifest:media-type="{MIMETYPE_ASICE}"/>"#
    );
    for object in objects {
        let path = escape_attribute(&object.name);
        let media = escape_attribute(&object.mime_type);
        let _ignored = writeln!(
            manifest,
            r#"  <manifest:file-entry manifest:full-path="{path}" manifest:media-type="{media}"/>"#
        );
    }
    manifest.push_str("</manifest:manifest>\n");
    manifest.into_bytes()
}
