// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Signer identity, signature verdict, and judged per-signature report.

use refineid_cms::x509::{DateTime, OwnedCert};

use crate::identity::Peuin;
use crate::x509_ext::NameExt;

use super::revision::Revision;
use super::timestamps::{ArchiveTimestampReport, DocumentTimestampReport, TimestampReport};
use super::trust::{CertificationPath, CompromisedKey, Revocation};

/// The holder a signer certificate names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerIdentity {
    /// The subject's `commonName` as the certificate carries it, else
    /// the whole subject as RFC 4514 writes it.
    name: String,
    /// Holder label for people reading a verification result.
    display_name: Option<String>,
    /// The Finnish electronic user identifier.
    identifier: Option<Peuin>,
}

impl SignerIdentity {
    /// The holder `certificate`'s subject names: its `commonName`
    /// exactly as encoded, neither recomposed from other attributes nor
    /// case-changed, or the whole subject as RFC 4514 sec.2 writes it
    /// when there is no `commonName`; and the `serialNumber` attribute
    /// when it has the shape of a Finnish electronic user identifier.
    #[must_use]
    pub fn of(certificate: &OwnedCert) -> Self {
        let subject = certificate.view().subject;
        let name = subject.common_name().map_or_else(
            || subject.rfc4514().unwrap_or_default(),
            |name| name.as_str().to_owned(),
        );
        Self {
            name,
            display_name: subject.signer_display_name(),
            identifier: subject.peuin(),
        }
    }

    /// The subject's `commonName` verbatim, else the RFC 4514 subject;
    /// empty when the subject is an empty name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Short, non-unique label for display only. See [`Self::name`] for the certificate fact.
    #[must_use]
    pub fn display_name(&self) -> Option<&str> {
        self.display_name.as_deref()
    }

    /// The Finnish electronic user identifier from the subject's
    /// `serialNumber`, on certificates issued to a person; for machine
    /// use, and not part of [`Self::name`].
    #[must_use]
    pub const fn identifier(&self) -> Option<&Peuin> {
        self.identifier.as_ref()
    }
}

/// The verdict on a signature or a document, as `ETSI EN 319 102-1`
/// clause 5.1.3 states one: three answers, each meaning one thing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Everything the verdict needs was established: the document is
    /// intact, the signature verifies, the signer's chain reaches an
    /// anchor, and a verified revocation answer speaks for the signer.
    Valid,
    /// Nothing is proven wrong, but something the verdict needs could
    /// not be established; the reason names the first such thing. A
    /// relying party treats the signature as unconfirmed, not as bad.
    Indeterminate(Indeterminate),
    /// Something is proven wrong: the document changed, the signature
    /// does not verify, or the signer was revoked before the proof of
    /// existence.
    NotValid,
}

/// What an [`Verdict::Indeterminate`] verdict could not establish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Indeterminate {
    /// No path from the signer to a certificate-issuing anchor was found
    /// in the evidence.
    NoCertificateChain,
    /// The chain search spent its whole budget of signature
    /// verifications before it could finish
    /// ([`SignatureReport::chain_search_exhausted`]).
    ChainSearchExhausted,
    /// No verified revocation answer speaks for the signer at the
    /// validation time ([`Revocation::Unavailable`]).
    RevocationUnknown,
}

/// One judged signature's facts.
#[derive(Debug, Clone)]
pub struct SignatureReport {
    /// Proven preservation evidence, fixed before any live lookup.
    pub(super) level: super::SignatureLevel,
    /// The holder the signer certificate names.
    pub(super) signer: SignerIdentity,
    /// The signer certificate.
    pub(super) signer_certificate: OwnedCert,
    /// The certification path above the signer, anchored at the
    /// validation time or partial.
    pub(super) chain: CertificationPath,
    /// The chain search spent its whole verification budget
    /// ([`Self::chain_search_exhausted`]).
    pub(super) chain_search_exhausted: bool,
    /// Every byte the signature claims to cover digests to the value it
    /// states, and no later revision changes what was signed.
    pub(super) document_intact: bool,
    /// The signature verifies under the signer's key, bound as the
    /// profile requires.
    pub(super) signature_valid: bool,
    /// The earliest time an anchored timestamp proves.
    pub(super) proof_of_existence: Option<DateTime>,
    /// The PDF document timestamps whose range covers the signature,
    /// in document order.
    pub(super) covering_document_timestamps: Vec<DocumentTimestampReport>,
    /// The signature's own timestamps, in encoded order.
    pub(super) timestamps: Vec<TimestampReport>,
    /// The archive timestamps, in encoded order.
    pub(super) archive_timestamps: Vec<ArchiveTimestampReport>,
    /// When the chain and revocation were judged.
    pub(super) validation_time: DateTime,
    /// The revocation status of the path.
    pub(super) revocation: Revocation,
    /// The compromise that decided `revocation`, naming the certificate
    /// it was found on, when one did.
    pub(super) compromise: Option<CompromisedKey>,
    /// What the revisions after the signed one do to the document.
    pub(super) revision: Revision,
    /// The signing time the signature claims.
    pub(super) claimed_signing_time: Option<DateTime>,
}

impl SignatureReport {
    /// Highest evidence tier established from the file at verification time.
    /// This does not replace the signature verdict or certify profile conformance.
    #[must_use]
    pub const fn level(&self) -> super::SignatureLevel {
        self.level
    }

    /// The holder the signer certificate names.
    #[must_use]
    pub const fn signer(&self) -> &SignerIdentity {
        &self.signer
    }

    /// The signer certificate.
    #[must_use]
    pub const fn signer_certificate(&self) -> &OwnedCert {
        &self.signer_certificate
    }

    /// The certification path above the signer, its issuer first:
    /// [`CertificationPath::Anchored`], ending in the certificate-issuing
    /// anchor, when [`Self::chain_anchored`]; otherwise
    /// [`CertificationPath::Partial`], as far as the evidence reaches.
    #[must_use]
    pub const fn chain(&self) -> &CertificationPath {
        &self.chain
    }

    /// Every byte the signature claims to cover digests to the value
    /// the signature states, for a container every data file is
    /// covered, and for a PDF no later revision changes what was signed
    /// ([`Self::revision`]).
    #[must_use]
    pub const fn document_intact(&self) -> bool {
        self.document_intact
    }

    /// The signature verifies cryptographically under the signer's key
    /// with the binding the profile requires, and a `PAdES` baseline
    /// signature carries no `signing-time` attribute.
    ///
    /// This is only the cryptographic check, not an overall trust
    /// decision: use [`Self::verdict`] for the full judgement including
    /// document integrity, trust anchoring, and revocation.
    #[must_use]
    pub const fn cryptographic_signature_valid(&self) -> bool {
        self.signature_valid
    }

    /// A path from the signer to a certificate-issuing anchor granted at
    /// [`Self::validation_time`], every certificate below the anchor
    /// valid at that time.
    ///
    /// This checks chain anchoring only, not revocation or overall
    /// validity: use [`Self::verdict`] for the full judgement.
    #[must_use]
    pub const fn chain_anchored(&self) -> bool {
        self.chain.is_anchored()
    }

    /// The search for the signer's chain spent its whole budget of
    /// signature verifications and may have stopped before a path it
    /// would otherwise have found. The evidence held far more
    /// verifiable issuers than any legitimate document carries, so a
    /// shell reports this as the reason the chain is not verified
    /// rather than as missing evidence. Never set when the search ended
    /// on its own.
    #[must_use]
    pub const fn chain_search_exhausted(&self) -> bool {
        self.chain_search_exhausted
    }

    /// The earliest time an anchored timestamp proves: a signature
    /// timestamp, an archive timestamp, or a document timestamp whose
    /// range covers this signature.
    #[must_use]
    pub const fn proof_of_existence(&self) -> Option<DateTime> {
        self.proof_of_existence
    }

    /// The PDF document timestamps whose range covers the revision this
    /// signature signs (`ETSI EN 319 142-1` clause 5.4.3), in document
    /// order, whatever each was found to be; empty outside a PDF. The
    /// anchored ones count toward [`Self::proof_of_existence`].
    #[must_use]
    pub fn covering_document_timestamps(&self) -> &[DocumentTimestampReport] {
        &self.covering_document_timestamps
    }

    /// The signing time the signature claims, from the signer's own
    /// clock and proving nothing: the CMS `signing-time` signed
    /// attribute (RFC 5652 sec.11.3), else for a PDF signature its
    /// `/M` entry (ISO 32000-1 sec.12.8.1, Table 252); the `XAdES`
    /// `SigningTime` property (`ETSI EN 319 132-1` clause 5.2.1).
    /// `None` when the signature claims none it states readably.
    #[must_use]
    pub const fn claimed_signing_time(&self) -> Option<DateTime> {
        self.claimed_signing_time
    }

    /// The signature's own timestamps, in encoded order.
    #[must_use]
    pub fn timestamps(&self) -> &[TimestampReport] {
        &self.timestamps
    }

    /// The archive timestamps, in encoded order.
    #[must_use]
    pub fn archive_timestamps(&self) -> &[ArchiveTimestampReport] {
        &self.archive_timestamps
    }

    /// The proof of existence, else the `now` the caller passed: the
    /// time the chain and revocation were judged at.
    #[must_use]
    pub const fn validation_time(&self) -> DateTime {
        self.validation_time
    }

    /// The revocation status of the path at the validation time.
    #[must_use]
    pub const fn revocation(&self) -> Revocation {
        self.revocation
    }

    /// The compromise revocation that decided [`Self::revocation`],
    /// naming the certificate it was found on: one of the reported
    /// path, or one carrying the same key on another anchored path the
    /// file's evidence reached. `None` when no compromise in the file's
    /// evidence decided the status; a live answer sets the status
    /// alone.
    #[must_use]
    pub const fn compromise(&self) -> Option<&CompromisedKey> {
        self.compromise.as_ref()
    }

    /// What the revisions after the one the signature covers do to
    /// the document: none follow, they only add signatures, document
    /// timestamps and validation material, or they change what was
    /// signed, which also makes [`Self::document_intact`] false. Always
    /// [`Revision::WholeDocument`] outside a PDF.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// The verdict on the signature. Not valid when the document
    /// changed, the signature does not verify, or a revocation before
    /// the proof of existence is known (any revocation, without a
    /// proof). Otherwise indeterminate when the chain is not anchored
    /// or no verified revocation answer speaks for the signer, naming
    /// the first; otherwise valid. A timestamp that does not verify is
    /// reported and decides nothing: it sits in unprotected attributes
    /// anyone can append to.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        if !self.document_intact
            || !self.signature_valid
            || self.revocation.revoked_before(self.proof_of_existence)
        {
            return Verdict::NotValid;
        }
        if !self.chain.is_anchored() {
            return Verdict::Indeterminate(if self.chain_search_exhausted {
                Indeterminate::ChainSearchExhausted
            } else {
                Indeterminate::NoCertificateChain
            });
        }
        if matches!(self.revocation, Revocation::Unavailable) {
            return Verdict::Indeterminate(Indeterminate::RevocationUnknown);
        }
        Verdict::Valid
    }

    /// Whether the verdict is [`Verdict::Valid`].
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.verdict() == Verdict::Valid
    }

    /// This report with `answer`, a revocation answer the shell fetched
    /// and judged at its own `now`, in place of an unavailable status.
    /// The answer is taken only when the file left revocation
    /// [`Revocation::Unavailable`] and the chain is verified; otherwise
    /// the report is returned unchanged.
    #[must_use]
    pub const fn with_live_revocation(mut self, answer: Revocation) -> Self {
        if self.chain.is_anchored() && matches!(self.revocation, Revocation::Unavailable) {
            self.revocation = answer;
        }
        self
    }
}
