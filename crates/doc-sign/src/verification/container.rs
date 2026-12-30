// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Verification of `ASiC-E` and `BDOC` containers (`XAdES` and `CAdES`
//! signatures over manifests).

use crate::timestamp::{TimestampError, claimed_generation_time};
use crate::validation::ValidationMaterial;

use super::asic::{ArchiveReplay, AsicContainer, AsicReadError, AsicSource, CadesEntry};
use super::cades::{CadesSignature, Content, EssBinding};
use super::dispatch::{DocumentFailure, Unreadable, UnsupportedProfile};
use super::evidence::{ArchiveFact, Context, Facts, Imprint, Timestamp};
use super::pdf_and_cms::{cades_archive_timestamps, cades_timestamps};
use super::report::{MAX_COUNTER_SIGNATURE_DEPTH, SignatureRow, UnsupportedSignature};
use super::revision::Revision;
use super::signer::SignerIdentity;
use super::timestamps::ArchiveForm;
use super::xades::{self, ArchiveInput, XadesReadError, XadesSignature, XadesVerdict};

impl Context<'_> {
    /// Judge every signature of an `ASiC-E` or `BDOC` container: the
    /// `XAdES` signature files and the `CAdES` signatures with their
    /// manifests.
    pub(super) fn verify_asic(
        &self,
        source: &AsicSource,
    ) -> Result<Vec<SignatureRow>, DocumentFailure> {
        let container = AsicContainer::parse(source.clone()).map_err(container_failure)?;
        let mut rows = Vec::new();
        if !container.xades_signature_files().is_empty() {
            match xades::signatures(&container) {
                Err(error) => rows.push(SignatureRow::unsupported(
                    UnsupportedSignature::XadesFile(error),
                )),
                Ok(signatures) => {
                    let mut replay = container.replay();
                    for signature in &signatures {
                        self.push_xades_rows(&mut replay, signature, &[], &mut rows)
                            .map_err(container_failure)?;
                    }
                }
            }
        }
        for entry in container.cades_signatures() {
            rows.push(self.asic_cades_row(&container, entry));
        }
        Ok(rows)
    }

    /// The row of one `XAdES` signature, then the rows of its
    /// counter-signatures, each naming the row it counter-signs.
    /// `enclosing` holds the signatures this one is nested in, the
    /// outermost first, each with its row; the last is the one it
    /// counter-signs. Past [`MAX_COUNTER_SIGNATURE_DEPTH`] levels a
    /// counter-signature is an unsupported row and its own
    /// counter-signatures are not read.
    fn push_xades_rows(
        &self,
        replay: &mut ArchiveReplay<'_>,
        signature: &Result<XadesSignature, XadesReadError>,
        enclosing: &[(usize, &XadesSignature)],
        rows: &mut Vec<SignatureRow>,
    ) -> Result<(), AsicReadError> {
        let row = rows.len();
        let counter_signs = enclosing.last().map(|(row, _)| *row);
        if enclosing.len() > MAX_COUNTER_SIGNATURE_DEPTH {
            let signer = signature
                .as_ref()
                .ok()
                .and_then(XadesSignature::signer_certificate)
                .map(SignerIdentity::of);
            rows.push(
                SignatureRow::unsupported_by(UnsupportedSignature::CounterSignatureTooDeep, signer)
                    .counter_signing(counter_signs),
            );
            return Ok(());
        }
        match signature {
            Ok(signature) => {
                let outer: Vec<&XadesSignature> =
                    enclosing.iter().map(|(_, outer)| *outer).collect();
                rows.push(
                    self.xades_row(replay, signature, &outer)?
                        .counter_signing(counter_signs),
                );
                let mut nested = enclosing.to_vec();
                nested.push((row, signature));
                for counter_signature in signature.counter_signatures() {
                    self.push_xades_rows(replay, counter_signature, &nested, rows)?;
                }
            }
            Err(error) => rows.push(
                SignatureRow::unsupported(UnsupportedSignature::XadesMalformed(*error))
                    .counter_signing(counter_signs),
            ),
        }
        Ok(())
    }

    /// The row of one `XAdES` signature. A counter-signature's evidence
    /// includes that of every signature in `enclosing`, the signatures
    /// it is nested in, whose `CertificateValues` and `RevocationValues`
    /// may carry the counter-signer's path (`ETSI EN 319 132-1` clause
    /// 5.4.2).
    fn xades_row(
        &self,
        replay: &mut ArchiveReplay<'_>,
        signature: &XadesSignature,
        enclosing: &[&XadesSignature],
    ) -> Result<SignatureRow, AsicReadError> {
        let judgement = match signature.verify(replay.container) {
            XadesVerdict::Unsupported(unsupported) => {
                return Ok(SignatureRow::unsupported_by(
                    UnsupportedSignature::Xades(unsupported),
                    signature.signer_certificate().map(SignerIdentity::of),
                ));
            }
            XadesVerdict::Judged(judgement) => judgement,
        };
        let Some(signer) = signature.signer_certificate() else {
            return Ok(SignatureRow::unsupported(
                UnsupportedSignature::XadesSignerNotCarried,
            ));
        };
        let mut pool = super::MaterialPool::new();
        pool.add_material(signature.embedded_material());
        pool.add_certificate_ders(signature.embedded_certificates());
        for outer in enclosing {
            pool.add_material(outer.embedded_material());
            pool.add_certificate_ders(outer.embedded_certificates());
        }
        let timestamps = signature
            .signature_timestamps()
            .iter()
            .map(|timestamp| match timestamp.imprint_input() {
                Some(input) => Timestamp::Token {
                    token: timestamp.token().to_vec(),
                    imprint: Imprint::Octets(input.to_vec()),
                },
                None => Timestamp::Uncomputable(claimed_generation_time(timestamp.token())),
            })
            .collect();
        let archive_timestamps = signature
            .archive_timestamps(replay)?
            .into_iter()
            .map(|archive| {
                let timestamp = match archive.imprint_input() {
                    ArchiveInput::Computed(digests) => Timestamp::Token {
                        token: archive.token().to_vec(),
                        imprint: Imprint::XadesArchive(digests.clone()),
                    },
                    ArchiveInput::Uncomputable(_) => {
                        Timestamp::Uncomputable(claimed_generation_time(archive.token()))
                    }
                };
                ArchiveFact {
                    form: ArchiveForm::Xades,
                    timestamp,
                    covered: archive.covered().clone(),
                    authority_material: archive.authority_material().clone(),
                }
            })
            .collect();
        Ok(SignatureRow::judged(self.report(Facts {
            signer: signer.clone(),
            document_intact: judgement.document_intact(),
            signature_valid: judgement.signature_valid(),
            timestamps,
            archive_timestamps,
            pdf: None,
            revision: Revision::WholeDocument,
            claimed_signing_time: signature.signing_time(),
            pool,
        })))
    }

    /// The row of one `CAdES` signature over an `ASiCManifest`.
    fn asic_cades_row(&self, container: &AsicContainer, entry: &CadesEntry) -> SignatureRow {
        let signature = match CadesSignature::parse(entry.signature().content()) {
            Ok(signature) => signature,
            Err(error) => return SignatureRow::unsupported(UnsupportedSignature::Cms(error)),
        };
        let Some(manifest) = entry.manifest() else {
            return SignatureRow::unsupported_signed_by(
                UnsupportedSignature::CadesWithoutManifest,
                signature.signer_certificate(),
            );
        };
        let verdict = signature.verify(
            Content::Detached {
                content: manifest.content(),
            },
            EssBinding::Required,
        );
        let mut pool = super::MaterialPool::new();
        pool.add_material(signature.embedded_material());
        let mut archive_timestamps = cades_archive_timestamps(verdict.archive_timestamps);
        // A.7 item 1: the signature carries its full material in
        // SignedData before the first archive manifest is added, so
        // that is what the manifest's token protects.
        archive_timestamps.extend(container.archive_manifests_of(entry).into_iter().map(
            |archive| ArchiveFact {
                form: ArchiveForm::AsicArchiveManifest,
                timestamp: match (archive.broken(), archive.token()) {
                    (Some(why), _) => Timestamp::Refused(TimestampError::Malformed(why)),
                    (None, None) => Timestamp::Refused(TimestampError::Malformed(
                        "the archive manifest's time-stamp token is missing",
                    )),
                    (None, Some(token)) => Timestamp::Token {
                        token: token.to_vec(),
                        imprint: Imprint::Octets(archive.manifest().to_vec()),
                    },
                },
                covered: signature.embedded_material().clone(),
                authority_material: ValidationMaterial::default(),
            },
        ));
        SignatureRow::judged(self.report(Facts {
            signer: signature.signer_certificate().clone(),
            document_intact: verdict.document_intact && container.manifest_intact(entry),
            signature_valid: verdict.signature_valid,
            timestamps: cades_timestamps(&verdict.signature_timestamps),
            archive_timestamps,
            pdf: None,
            revision: Revision::WholeDocument,
            claimed_signing_time: signature.signing_time(),
            pool,
        }))
    }
}

fn container_failure(error: AsicReadError) -> DocumentFailure {
    match error {
        AsicReadError::NotAZip => DocumentFailure::NotASignedDocument,
        AsicReadError::Read
        | AsicReadError::Malformed(_)
        | AsicReadError::NoDataObjects
        | AsicReadError::ManifestConflict => {
            DocumentFailure::Unreadable(Unreadable::Container(error))
        }
        AsicReadError::TooLarge { .. } => DocumentFailure::TooLarge(error),
        AsicReadError::Unsupported(_)
        | AsicReadError::MissingMimetype
        | AsicReadError::UnknownMimetype
        | AsicReadError::UnexpectedMetadata => {
            DocumentFailure::UnsupportedProfile(UnsupportedProfile::Container(error))
        }
    }
}
