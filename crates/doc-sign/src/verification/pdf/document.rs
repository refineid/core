// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Parsing a PDF document's signatures, validation store and revisions.

use super::dss::validation_store;
use super::error::PdfReadError;
use super::signature::{
    ByteRange, PdfSignature, SignatureKind, SubFilter, signature_from_dictionary,
};
use crate::cades::DigestAlgorithm;
use crate::pades::index::{PdfDictionary, PdfIndex};
use crate::timestamp::verify_token;
use crate::validation::ValidationMaterial;
use crate::verification::revision::later_revisions;
use crate::verification::{CadesSignature, Content, EssBinding};
use std::collections::HashSet;

/// The header every PDF file starts with (ISO 32000-1 sec.7.5.2).
const PDF_HEADER: &[u8] = b"%PDF-";

/// Whether `file` starts with the header every PDF starts with.
pub(crate) fn starts_as_pdf(file: &[u8]) -> bool {
    file.starts_with(PDF_HEADER)
}

/// The signatures and validation store of one parsed PDF.
#[derive(Debug, Clone)]
pub struct PdfDocument<'a> {
    /// The file the offsets refer to.
    file: &'a [u8],
    /// Every signature dictionary, in the order its range ends.
    signatures: Vec<PdfSignature>,
    /// The newest catalog's `/DSS` contents.
    validation_store: ValidationMaterial,
}

impl<'a> PdfDocument<'a> {
    /// Index `file` and read its signature dictionaries and `/DSS`.
    ///
    /// # Errors
    /// [`PdfReadError::NotAPdf`] without the header,
    /// [`PdfReadError::Unsupported`] for an encrypted document, a
    /// stream filter the index does not decode, or a file past one of
    /// the index bounds, and [`PdfReadError::Malformed`] when the
    /// cross-reference chain, a live dictionary, a signature dictionary
    /// or the `/DSS` does not parse, or a byte range contradicts the
    /// file or its own dictionary.
    pub fn parse(file: &'a [u8]) -> Result<Self, PdfReadError> {
        if !file.starts_with(PDF_HEADER) {
            return Err(PdfReadError::NotAPdf);
        }
        let index = PdfIndex::parse(file)
            .map_err(|error| PdfReadError::from_index(error, "cross-reference chain"))?;
        let trailer = PdfDictionary::parse(index.trailer())
            .map_err(|error| PdfReadError::from_index(error, "trailer"))?;

        let mut signatures = Vec::new();
        let dictionaries = index
            .object_dictionaries()
            .map_err(|error| PdfReadError::from_index(error, "object"))?;
        for dictionary in &dictionaries {
            if let Some(signature) = signature_from_dictionary(dictionary, file)? {
                signatures.push(signature);
            }
        }
        signatures.sort_by_key(|signature: &PdfSignature| {
            let range = signature.byte_range();
            (range.end(), range.hole().start)
        });
        let validation_store = validation_store(&index, index.trailer(), &trailer)?;
        let mut document = Self {
            file,
            signatures,
            validation_store,
        };
        let verified = document.verified_signatures();
        document.judge_revisions_with(&index, &verified);
        Ok(document)
    }

    /// The object numbers of the signature dictionaries whose own CMS or
    /// timestamp token verifies over the bytes it claims. A later
    /// revision may bind a signature field or widget to these only.
    fn verified_signatures(&self) -> HashSet<u32> {
        let mut verified = HashSet::new();
        for found in &self.signatures {
            if !found.ends_revision() {
                continue;
            }
            let range = found.byte_range();
            let valid = match found.kind() {
                SignatureKind::Signature(
                    SubFilter::EtsiCadesDetached | SubFilter::AdbePkcs7Detached,
                ) => {
                    let ess =
                        if found.kind() == SignatureKind::Signature(SubFilter::EtsiCadesDetached) {
                            EssBinding::Required
                        } else {
                            EssBinding::NotRequired
                        };
                    CadesSignature::parse(found.cms()).is_ok_and(|signature| {
                        let verdict = signature.verify(
                            Content::Detached {
                                content: &self.signed_octets(&range),
                            },
                            ess,
                        );
                        verdict.document_intact && verdict.signature_valid
                    })
                }
                SignatureKind::DocumentTimestamp => {
                    verify_token(found.cms(), |algorithm| self.digest(&range, algorithm)).is_ok()
                }
                SignatureKind::Signature(SubFilter::EtsiRfc3161 | SubFilter::Other) => false,
            };
            if valid {
                verified.insert(found.object_number());
            }
        }
        verified
    }

    /// Re-judge what the revisions after each signed one change, now
    /// that `verified` names the signature dictionaries whose own CMS
    /// or timestamp token verifies over the bytes it claims.
    ///
    /// # Errors
    /// [`PdfReadError`] when the document no longer indexes.
    pub fn judge_revisions(&mut self, verified: &HashSet<u32>) -> Result<(), PdfReadError> {
        let index = PdfIndex::parse(self.file)
            .map_err(|error| PdfReadError::from_index(error, "cross-reference chain"))?;
        self.judge_revisions_with(&index, verified);
        Ok(())
    }

    fn judge_revisions_with(&mut self, index: &PdfIndex<'_>, verified: &HashSet<u32>) {
        for signature in &mut self.signatures {
            if !signature.ends_revision() {
                continue;
            }
            signature.revision =
                later_revisions(self.file, signature.byte_range().end(), index, verified);
        }
    }

    /// Every signature and document timestamp dictionary, in the order
    /// their byte ranges end: the revision each covers, oldest first.
    #[must_use]
    pub fn signatures(&self) -> &[PdfSignature] {
        &self.signatures
    }

    /// The certificates, `OCSP` responses and `CRL`s of the newest
    /// catalog's `/DSS`, each the decoded stream content; empty when
    /// the document has no store.
    #[must_use]
    pub const fn validation_store(&self) -> &ValidationMaterial {
        &self.validation_store
    }

    /// Resolve only the catalog and DSS visible to this document timestamp.
    /// A later incremental update can replace any of those objects.
    pub(in crate::verification) fn timestamp_store(
        &self,
        range: ByteRange,
    ) -> Option<ValidationMaterial> {
        let revision = self.file.get(..range.end())?;
        let index = PdfIndex::parse(revision).ok()?;
        let trailer = PdfDictionary::parse(index.trailer()).ok()?;
        validation_store(&index, index.trailer(), &trailer).ok()
    }

    /// Both spans of `range` in this document, concatenated in order:
    /// the octets a signature with that range is computed over.
    #[must_use]
    pub fn signed_octets(&self, range: &ByteRange) -> Vec<u8> {
        let mut signed = Vec::with_capacity(range.end().saturating_sub(range.hole().len()));
        for span in range.spans() {
            signed.extend_from_slice(self.file.get(span).unwrap_or_default());
        }
        signed
    }

    /// Digest of [`Self::signed_octets`] under `algorithm`.
    #[must_use]
    pub fn digest(&self, range: &ByteRange, algorithm: DigestAlgorithm) -> Vec<u8> {
        algorithm.digest(&self.signed_octets(range))
    }
}
