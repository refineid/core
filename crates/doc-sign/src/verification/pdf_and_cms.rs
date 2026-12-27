// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Verification of PDF signatures/document timestamps and standalone CMS
//! files.

use crate::timestamp::claimed_generation_time;
use crate::validation::ValidationMaterial;

use super::MaterialPool;
use super::cades::{CadesArchiveTimestamp, CadesSignature, CadesTimestamp, Content, EssBinding};
use super::dispatch::{DocumentFailure, Unreadable, UnsupportedProfile};
use super::evidence::{ArchiveFact, Context, Facts, Imprint, Timestamp};
use super::pdf::{ByteRange, PdfDocument, PdfReadError, SignatureKind, SubFilter};
use super::preservation::{PdfEvidence, PdfStamp};
use super::report::{SignatureRow, UnsupportedSignature};
use super::revision::Revision;
use super::timestamps::{ArchiveForm, DocumentTimestampReport, TimestampReport};
use std::sync::Arc;

impl Context<'_> {
    /// Judge every signature dictionary and document timestamp of a PDF.
    pub(super) fn verify_pdf(
        &self,
        bytes: &[u8],
    ) -> Result<(Vec<SignatureRow>, Vec<DocumentTimestampReport>), DocumentFailure> {
        let document = PdfDocument::parse(bytes).map_err(|error| match error {
            PdfReadError::NotAPdf => DocumentFailure::NotASignedDocument,
            PdfReadError::Malformed(_) => DocumentFailure::Unreadable(Unreadable::Pdf(error)),
            PdfReadError::Unsupported(_) => {
                DocumentFailure::UnsupportedProfile(UnsupportedProfile::Pdf(error))
            }
        })?;
        let mut store = MaterialPool::new();
        store.add_material(document.validation_store());
        let store = Arc::new(store);
        let mut base = self.anchor_pool();
        base.include(&store);

        // A document stamp seals all previous stamps, even those before
        // a second signature. Check revision order before filtering by signer.
        let mut latest_stamp = None;
        let stamps: Vec<(PdfStamp, ByteRange)> = document
            .signatures()
            .iter()
            .filter(|found| found.kind() == SignatureKind::DocumentTimestamp)
            .map(|found| {
                let range = found.byte_range();
                let timestamp = if found.ends_revision() {
                    self.judge_token(
                        found.cms(),
                        |algorithm| document.digest(&range, algorithm),
                        &base,
                    )
                } else {
                    TimestampReport::Unsupported {
                        claimed_time: claimed_generation_time(found.cms()),
                    }
                };
                let ordered = timestamp.proven_time().is_some_and(|time| {
                    if latest_stamp.is_some_and(|prior| time < prior) {
                        return false;
                    }
                    latest_stamp = Some(time);
                    true
                });
                let covered = if !ordered {
                    None
                } else if range.end() == bytes.len() {
                    Some(Arc::clone(&store))
                } else {
                    document.timestamp_store(range).map(|snapshot| {
                        let mut prior = MaterialPool::new();
                        prior.add_material(&snapshot);
                        Arc::new(prior)
                    })
                };
                let report = DocumentTimestampReport {
                    timestamp,
                    covers: range.end(),
                };
                (PdfStamp { report, covered }, range)
            })
            .collect();

        let mut pending = Vec::new();
        let mut reversed = Vec::new();
        for found in document.signatures() {
            let ess = match found.kind() {
                SignatureKind::Signature(SubFilter::EtsiCadesDetached) => EssBinding::Required,
                SignatureKind::Signature(SubFilter::AdbePkcs7Detached) => EssBinding::NotRequired,
                SignatureKind::Signature(SubFilter::EtsiRfc3161 | SubFilter::Other) => {
                    pending.push(Err(unsupported_cms(
                        UnsupportedSignature::PdfSubFilter,
                        found.cms(),
                    )));
                    continue;
                }
                SignatureKind::DocumentTimestamp => continue,
            };
            let Some(revision) = found.revision() else {
                pending.push(Err(unsupported_cms(
                    UnsupportedSignature::PdfRangeNotARevision,
                    found.cms(),
                )));
                continue;
            };
            let signature = match CadesSignature::parse(found.cms()) {
                Ok(signature) => signature,
                Err(error) => {
                    pending.push(Err(SignatureRow::unsupported(UnsupportedSignature::Cms(
                        error,
                    ))));
                    continue;
                }
            };
            let range = found.byte_range();
            let signed_octets = document.signed_octets(&range);
            let verdict = signature.verify(
                Content::Detached {
                    content: &signed_octets,
                },
                ess,
            );
            let baseline_time_attribute =
                ess == EssBinding::Required && signature.has_signing_time_attribute();
            let mut pool = MaterialPool::new();
            pool.add_material(signature.embedded_material());
            let covering = stamps
                .iter()
                .filter(|(_, stamp_range)| stamp_range.hole().start >= range.end())
                .map(|(stamp, _)| stamp.clone())
                .collect();
            let assessed = self.assess(Facts {
                signer: signature.signer_certificate().clone(),
                document_intact: verdict.document_intact,
                signature_valid: verdict.signature_valid && !baseline_time_attribute,
                timestamps: cades_timestamps(&verdict.signature_timestamps),
                archive_timestamps: cades_archive_timestamps(verdict.archive_timestamps),
                pdf: Some(PdfEvidence {
                    store: Arc::clone(&store),
                    covering,
                }),
                revision,
                claimed_signing_time: signature.signing_time().or(found.signing_time_entry()),
                pool,
            });
            if let Some(latest) = assessed.latest_token() {
                for (stamp, stamp_range) in &stamps {
                    if stamp_range.hole().start >= range.end()
                        && stamp
                            .report
                            .timestamp()
                            .proven_time()
                            .is_some_and(|time| time < latest)
                        && !reversed.contains(&stamp_range.end())
                    {
                        reversed.push(stamp_range.end());
                    }
                }
            }
            pending.push(Ok(assessed));
        }
        let rows = pending
            .into_iter()
            .map(|row| match row {
                Ok(assessed) => SignatureRow::judged(assessed.finish(&reversed)),
                Err(unsupported) => unsupported,
            })
            .collect();
        Ok((
            rows,
            stamps.into_iter().map(|(stamp, _)| stamp.report).collect(),
        ))
    }

    /// Judge a CMS file carrying its content as `eContent`
    /// (`ETSI EN 319 122-1`).
    pub(super) fn verify_attached_cms(
        &self,
        bytes: &[u8],
    ) -> Result<SignatureRow, DocumentFailure> {
        let signature = CadesSignature::parse(bytes)
            .map_err(|error| DocumentFailure::UnsupportedProfile(UnsupportedProfile::Cms(error)))?;
        if !signature.content_attached() {
            return Err(DocumentFailure::UnsupportedProfile(
                UnsupportedProfile::DetachedCms,
            ));
        }
        Ok(self.cms_row(&signature, Content::Attached))
    }

    /// Judge a detached CMS signature over `content` (`ETSI EN 319
    /// 122-1`).
    pub(super) fn verify_detached_cms(
        &self,
        bytes: &[u8],
        content: &[u8],
    ) -> Result<SignatureRow, DocumentFailure> {
        let signature = CadesSignature::parse(bytes)
            .map_err(|error| DocumentFailure::UnsupportedProfile(UnsupportedProfile::Cms(error)))?;
        if signature.content_attached() {
            return Err(DocumentFailure::UnsupportedProfile(
                UnsupportedProfile::AttachedCmsGivenContent,
            ));
        }
        Ok(self.cms_row(&signature, Content::Detached { content }))
    }

    /// The row of a standalone CMS signature over `content`.
    fn cms_row(&self, signature: &CadesSignature, content: Content<'_>) -> SignatureRow {
        let verdict = signature.verify(content, EssBinding::Required);
        let mut pool = MaterialPool::new();
        pool.add_material(signature.embedded_material());
        SignatureRow::judged(self.report(Facts {
            signer: signature.signer_certificate().clone(),
            document_intact: verdict.document_intact,
            signature_valid: verdict.signature_valid,
            timestamps: cades_timestamps(&verdict.signature_timestamps),
            archive_timestamps: cades_archive_timestamps(verdict.archive_timestamps),
            pdf: None,
            revision: Revision::WholeDocument,
            claimed_signing_time: signature.signing_time(),
            pool,
        }))
    }
}

/// The row of a PDF signature not judged, its signer taken from its
/// CMS structure when that parses.
fn unsupported_cms(reason: UnsupportedSignature, cms: &[u8]) -> SignatureRow {
    match CadesSignature::parse(cms) {
        Ok(signature) => {
            SignatureRow::unsupported_signed_by(reason, signature.signer_certificate())
        }
        Err(_unreadable) => SignatureRow::unsupported(reason),
    }
}

/// The `CAdES` signature timestamps as the report judges them.
pub(super) fn cades_timestamps(timestamps: &[CadesTimestamp]) -> Vec<Timestamp> {
    timestamps
        .iter()
        .map(|timestamp| Timestamp::Token {
            token: timestamp.token().to_vec(),
            imprint: Imprint::Octets(timestamp.imprint_input().to_vec()),
        })
        .collect()
}

/// The `CAdES` archive timestamps as the report judges them.
pub(super) fn cades_archive_timestamps(timestamps: Vec<CadesArchiveTimestamp>) -> Vec<ArchiveFact> {
    timestamps
        .into_iter()
        .map(|timestamp| match timestamp {
            CadesArchiveTimestamp::V3(Ok(archive)) => ArchiveFact {
                form: ArchiveForm::CadesV3,
                timestamp: Timestamp::Token {
                    token: archive.token().to_vec(),
                    imprint: Imprint::Archive(archive.imprint().clone()),
                },
                covered: archive.covered().clone(),
                authority_material: ValidationMaterial::default(),
            },
            CadesArchiveTimestamp::V3(Err(error)) => ArchiveFact {
                form: ArchiveForm::CadesV3,
                timestamp: Timestamp::Refused(error),
                covered: ValidationMaterial::default(),
                authority_material: ValidationMaterial::default(),
            },
            CadesArchiveTimestamp::V2 => ArchiveFact {
                form: ArchiveForm::CadesV2,
                timestamp: Timestamp::Uncomputable(None),
                covered: ValidationMaterial::default(),
                authority_material: ValidationMaterial::default(),
            },
        })
        .collect()
}
