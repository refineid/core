// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Archive timestamp authority and LTA fixture builders for verification tests.

use super::fixtures::{ANSWERED, Kind, SIGNING_TIME, STAMPED, Signer, Stamp, anchor, kind, only};
use super::world::{World, spec};
use super::xades_helpers::note_objects;
use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SignerParameters};
use crate::document::{Format, plan};
use crate::pades::{DEFAULT_SIGNATURE_CAPACITY, SignatureMetadata, prepare};
use crate::testkit::{
    CmsParts, OBJECT_IDENTIFIER, SEQUENCE, TestCurve, TestKey, attribute, attribute_set,
    ca_extensions, certificate, cms, content_attributes, day, minimal_pdf, signing_certificate_v2,
    timestamp_token, timestamping_extensions, tlv,
};
use crate::verification::{
    AnchorRole, ArchiveForm, DocumentFile, DocumentReport, SignatureReport, TrustAnchors, Verdict,
    verify,
};
use refineid_cms::oid::known;
use refineid_cms::x509::OwnedCert;

/// Common name of the time-stamping root the archive timestamps chain
/// to.
pub(super) const ARCHIVE_TSA_ROOT: &str = "Synthetic Archive Time Stamping Root";
/// Common name of the TSA that issues the archive timestamps.
pub(super) const ARCHIVE_TSA: &str = "Synthetic Archive Time Stamping Unit";
/// Archive time-stamping root serial.
pub(super) const ARCHIVE_TSA_ROOT_SERIAL: u8 = 11;
/// Archive TSA serial.
pub(super) const ARCHIVE_TSA_SERIAL: u8 = 12;
/// Common name of the issuing CA under the archive root.
pub(super) const ARCHIVE_CA: &str = "Synthetic Archive Issuing CA";
/// Common name of the TSA that issuing CA certifies.
pub(super) const CHAINED_ARCHIVE_TSA: &str = "Synthetic Chained Archive Time Stamping Unit";
/// Archive issuing CA serial.
pub(super) const ARCHIVE_CA_SERIAL: u8 = 13;
/// Chained archive TSA serial.
pub(super) const CHAINED_ARCHIVE_TSA_SERIAL: u8 = 14;
/// Day of the archive timestamps, after the signature timestamps.
pub(super) const ARCHIVED: u8 = 16;
/// A validation day after every fixture certificate has expired.
pub(super) const EXPIRED: u8 = 29;
/// The `XAdES` 1.4.1 namespace of `ArchiveTimeStamp` and
/// `TimeStampValidationData` (`ETSI EN 319 132-1` clause 4.2).
pub(super) const NAMESPACE_XADES_141: &str = "http://uri.etsi.org/01903/v1.4.1#";

/// The authority archive timestamps come from, under a root of its own.
pub(super) struct ArchiveAuthority {
    /// The time-stamping root.
    pub(super) root: Vec<u8>,
    /// The TSA key.
    pub(super) key: TestKey,
    /// The TSA.
    pub(super) tsa: Vec<u8>,
    /// An issuing CA under the root.
    pub(super) ca: Vec<u8>,
    /// A TSA that CA certifies, with the same key, whose token carries
    /// only its own certificate.
    pub(super) chained_tsa: Vec<u8>,
}

impl ArchiveAuthority {
    /// The archive authority's keys and certificates.
    pub(super) fn new() -> Self {
        let root_key = TestKey::derive(TestCurve::P384, b"archive time-stamping root");
        let key = TestKey::derive(TestCurve::P256, b"archive tsa");
        let ca_key = TestKey::derive(TestCurve::P384, b"archive issuing ca");
        Self {
            root: certificate(
                &spec(
                    ARCHIVE_TSA_ROOT_SERIAL,
                    ARCHIVE_TSA_ROOT,
                    ARCHIVE_TSA_ROOT,
                    ca_extensions(),
                ),
                &root_key,
                &root_key,
            ),
            tsa: certificate(
                &spec(
                    ARCHIVE_TSA_SERIAL,
                    ARCHIVE_TSA,
                    ARCHIVE_TSA_ROOT,
                    timestamping_extensions(),
                ),
                &key,
                &root_key,
            ),
            ca: certificate(
                &spec(
                    ARCHIVE_CA_SERIAL,
                    ARCHIVE_CA,
                    ARCHIVE_TSA_ROOT,
                    ca_extensions(),
                ),
                &ca_key,
                &root_key,
            ),
            chained_tsa: certificate(
                &spec(
                    CHAINED_ARCHIVE_TSA_SERIAL,
                    CHAINED_ARCHIVE_TSA,
                    ARCHIVE_CA,
                    timestamping_extensions(),
                ),
                &key,
                &ca_key,
            ),
            key,
        }
    }

    /// The anchors of a relying party years later: the signer's root,
    /// and the archive authority's root, while the authority of the
    /// signature timestamps is no longer listed.
    pub(super) fn anchors(&self, world: &World) -> TrustAnchors {
        TrustAnchors::new(vec![
            anchor(&world.root, AnchorRole::CertificateIssuing),
            anchor(&self.root, AnchorRole::TimeStamping),
        ])
    }

    /// A token from this authority at [`ARCHIVED`] over `input`.
    pub(super) fn token(&self, input: &[u8]) -> Vec<u8> {
        self.token_from(&self.tsa, input)
    }

    /// A token from `tsa`, one of this authority's TSAs, at
    /// [`ARCHIVED`] over `input`.
    pub(super) fn token_from(&self, tsa: &[u8], input: &[u8]) -> Vec<u8> {
        timestamp_token(
            tsa,
            &self.key,
            DigestAlgorithm::Sha256,
            &DigestAlgorithm::Sha256.digest(input),
            day(ARCHIVED),
        )
    }
}

/// How an archive-time-stamp-v3 fixture departs from a sound one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ArchiveFault {
    /// None.
    Sound,
    /// The hash index also names a certificate the signature does not
    /// carry.
    AbsentValue,
    /// The signature timestamp the index names is replaced afterwards.
    TamperedValue,
    /// The archive attribute holds the token twice.
    TwoValues,
    /// The issued signer signs, its intermediate among the certificates
    /// the index lists.
    IntermediateCovered,
    /// The issued signer signs, its intermediate added to the
    /// certificates after the archive timestamp.
    IntermediateAfter,
    /// Another unsigned attribute is added after the archive timestamp.
    AttributeAfter,
    /// The index is under SHA-384 while the token imprints SHA-256.
    IndexAlgorithm,
    /// The token carries no index.
    NoIndex,
    /// The token carries the index twice.
    TwoIndexes,
}

/// `der` by `world`'s TSA at `on` over the signature value `signature`.
pub(super) fn signature_time_stamp(world: &World, signature: &[u8], on: u8) -> Vec<u8> {
    attribute(
        known::SIGNATURE_TIME_STAMP_TOKEN,
        &timestamp_token(
            &world.tsa,
            &world.tsa_key,
            DigestAlgorithm::Sha256,
            &DigestAlgorithm::Sha256.digest(signature),
            day(on),
        ),
    )
}

/// The minimal PDF signed by the direct signer at level LTA in the
/// `CAdES` way: a signature timestamp from the world's TSA at
/// [`STAMPED`], then an `archive-time-stamp-v3` from `archive` at
/// [`ARCHIVED`] whose input is computed as `ETSI EN 319 122-1` clause
/// 5.5.3 lists it, departing as `fault` says.
pub(super) fn archived_pdf(
    world: &World,
    archive: &ArchiveAuthority,
    fault: ArchiveFault,
) -> Vec<u8> {
    let issued = matches!(
        fault,
        ArchiveFault::IntermediateCovered | ArchiveFault::IntermediateAfter
    );
    let (key, der) = world.signer(if issued {
        Signer::Issued
    } else {
        Signer::Direct
    });
    let placeholder = prepare(
        &minimal_pdf(),
        &SignatureMetadata::default(),
        DEFAULT_SIGNATURE_CAPACITY,
    )
    .expect("prepares");
    let content = placeholder.signed_octets();
    let mut attributes = content_attributes(known::DATA, key.hash(), &content);
    attributes.push(signing_certificate_v2(der));
    let mut parts = CmsParts::detached(key, der, &content);
    let signed_attributes = attribute_set(&attributes);
    let signature = key.sign(&signed_attributes);
    parts.signed_attributes = Some(signed_attributes);
    parts.signature = Some(signature.clone());
    parts.unsigned_attributes = vec![signature_time_stamp(world, &signature, STAMPED)];
    if fault == ArchiveFault::IntermediateCovered {
        parts.certificates.push(world.intermediate.clone());
    }

    let unarchived = cms(&parts);
    let signed = crate::cms::SignedData::parse(&unarchived).expect("the CMS parses");
    let attribute_values: Vec<Vec<u8>> = signed
        .signer()
        .unsigned_attributes()
        .iter()
        .map(|attribute| [attribute.type_der.as_bytes(), attribute.values_der].concat())
        .collect();
    let mut certificates: Vec<&[u8]> = signed.certificates().to_vec();
    if fault == ArchiveFault::AbsentValue {
        certificates.push(&world.stranger);
    }
    let revocation: Vec<&[u8]> = signed
        .revocation_info()
        .iter()
        .map(|entry| entry.encoded().as_bytes())
        .collect();
    let index_algorithm = if fault == ArchiveFault::IndexAlgorithm {
        DigestAlgorithm::Sha384
    } else {
        DigestAlgorithm::Sha256
    };
    let index = crate::testkit::ats_hash_index_v3(
        index_algorithm,
        &certificates,
        &revocation,
        &attribute_values,
    );
    let mut input = signed.econtent_type_der().as_bytes().to_vec();
    input.extend_from_slice(&index_algorithm.digest(&content));
    input.extend_from_slice(signed.signer().archive_fields().as_bytes());
    input.extend_from_slice(&index);
    let indexes = match fault {
        ArchiveFault::NoIndex => Vec::new(),
        ArchiveFault::TwoIndexes => vec![index.clone(), index.clone()],
        _ => vec![index],
    };
    let token = crate::testkit::archive_timestamp_token_indexed(
        &archive.tsa,
        &archive.key,
        DigestAlgorithm::Sha256,
        &DigestAlgorithm::Sha256.digest(&input),
        day(ARCHIVED),
        &indexes,
    );
    match fault {
        ArchiveFault::TamperedValue => {
            parts.unsigned_attributes = vec![signature_time_stamp(world, &signature, ANSWERED)];
        }
        ArchiveFault::IntermediateAfter => parts.certificates.push(world.intermediate.clone()),
        _ => {}
    }
    let archive_attribute = if fault == ArchiveFault::TwoValues {
        let mut body = tlv(OBJECT_IDENTIFIER, known::ARCHIVE_TIME_STAMP_V3.as_bytes());
        body.extend_from_slice(&tlv(crate::testkit::SET, &[token.clone(), token].concat()));
        tlv(SEQUENCE, &body)
    } else {
        attribute(known::ARCHIVE_TIME_STAMP_V3, &token)
    };
    parts.unsigned_attributes.push(archive_attribute);
    if fault == ArchiveFault::AttributeAfter {
        parts
            .unsigned_attributes
            .push(signature_time_stamp(world, &signature, ANSWERED));
    }
    placeholder.finish(&cms(&parts)).expect("the CMS fits")
}

/// The archive timestamps of `signature` as kinds, each with its form.
pub(super) fn archive_kinds(signature: &SignatureReport) -> Vec<(ArchiveForm, Kind)> {
    signature
        .archive_timestamps()
        .iter()
        .map(|archive| (archive.form(), kind(archive.timestamp())))
        .collect()
}

/// Verify `bytes` on [`EXPIRED`] under `anchors`.
pub(super) fn verify_expired(bytes: Vec<u8>, anchors: &TrustAnchors) -> DocumentReport {
    verify(
        &DocumentFile::from_file(std::io::Cursor::new(bytes)).expect("a known shape"),
        anchors,
        day(EXPIRED),
    )
    .expect("report")
}
/// The archive kinds and chain verdict of `pdf`'s one signature on
/// [`EXPIRED`] under the archive authority's anchors.
pub(super) fn judged_on_expiry(
    world: &World,
    archive: &ArchiveAuthority,
    bytes: Vec<u8>,
) -> (Vec<(ArchiveForm, Kind)>, bool, Verdict) {
    let report = verify_expired(bytes, &archive.anchors(world));
    let signature = only(&report);
    (
        archive_kinds(signature),
        signature.chain_anchored(),
        report.verdict(),
    )
}
/// The archive construction of a container or CMS signature, as the signing service
/// assembles it after the card signed: the issued signer over the note,
/// a signature timestamp from the world's authority, the LT material,
/// then the archive timestamp `obtain` answers with over the digest of
/// [`crate::document::DocumentPlan::archive_input`].
pub(super) fn container_archived_by(
    world: &World,
    format: Format,
    obtain: impl FnOnce(
        &[u8],
    ) -> Result<
        crate::timestamp::VerifiedTimestampToken,
        crate::service::SignErrorKind,
    >,
) -> Result<Vec<u8>, crate::service::SignErrorKind> {
    let (key, der) = world.signer(Signer::Issued);
    let owned = OwnedCert::from_der(der).expect("signer parses");
    let certificate = owned.view();
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::EcdsaSha256,
        signing_time: Some(SIGNING_TIME),
    };
    let planned = plan(
        format,
        note_objects(),
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plans");
    let signature = key.sign_raw(planned.to_be_signed().as_bytes());
    let imprint = planned
        .timestamp_digest(&parameters, &signature, DigestAlgorithm::Sha256)
        .expect("timestamp digest");
    let timestamps: Vec<Vec<u8>> = world.token(Stamp::Anchored, &imprint).into_iter().collect();
    let material = world.lt_material(None);
    let input = planned
        .archive_input(&parameters, &signature, &timestamps, &material)
        .expect("a container archives");
    crate::service::archived_container(
        planned,
        &parameters,
        &signature,
        &timestamps,
        &material,
        &input,
        obtain,
    )
}

/// `archive`'s token over `digest`, verified as the service verifies an
/// authority's answer.
pub(super) fn archive_answer(
    archive: &ArchiveAuthority,
    digest: &[u8],
) -> crate::timestamp::VerifiedTimestampToken {
    let token = timestamp_token(
        &archive.tsa,
        &archive.key,
        DigestAlgorithm::Sha256,
        digest,
        day(ARCHIVED),
    );
    crate::timestamp::verify_token(&token, |_algorithm| digest.to_vec()).expect("token verifies")
}
