// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Document-level verification report, signature rows, and unsupported
//! signature reasons.

use refineid_cms::x509::{DateTime, OwnedCert};

use super::cades::CadesReadError;
use super::signer::{Indeterminate, SignatureReport, SignerIdentity, Verdict};
use super::timestamps::DocumentTimestampReport;
use super::trust::Revocation;
use super::xades::{XadesReadError, XadesUnsupported};

/// Why a signature was not judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedSignature {
    /// A PDF signature dictionary under a subfilter other than
    /// `ETSI.CAdES.detached` and `adbe.pkcs7.detached`.
    PdfSubFilter,
    /// A PDF signature whose `/ByteRange` does not end where a revision
    /// ends, so it signs part of one.
    PdfRangeNotARevision,
    /// A CMS signature this verifier does not read.
    Cms(CadesReadError),
    /// A `CAdES` signature in a container that no `ASiCManifest` names.
    CadesWithoutManifest,
    /// An `XAdES` signature using a feature this verifier does not
    /// implement.
    Xades(XadesUnsupported),
    /// The container's `XAdES` signature files could not be read.
    XadesFile(XadesReadError),
    /// One `XAdES` signature lacks a part every signature has, or
    /// carries one that does not decode.
    XadesMalformed(XadesReadError),
    /// An `XAdES` signature whose signing-certificate binding names a
    /// certificate it does not carry, so it has no signer to judge.
    XadesSignerNotCarried,
    /// An `XAdES` counter-signature nested more than
    /// [`MAX_COUNTER_SIGNATURE_DEPTH`] levels below the signature over
    /// the document.
    CounterSignatureTooDeep,
}

/// Most levels of `XAdES` counter-signatures judged below a signature
/// over the document: a counter-signature, its counter-signature, and
/// so on. EN 319 132-1 clause 5.2.7.2 allows chains of any length; a
/// real one has one or two levels, and the bound keeps a hostile file
/// from making the report as deep as its XML.
pub const MAX_COUNTER_SIGNATURE_DEPTH: usize = 4;

/// What became of one signature found in the document.
#[derive(Debug, Clone)]
pub enum SignatureOutcome {
    /// The signature was judged.
    Judged(Box<SignatureReport>),
    /// The signature was found and not judged.
    Unsupported {
        /// Why.
        reason: UnsupportedSignature,
        /// The holder the signer certificate names, when the signature
        /// identifies one; unverified, since nothing was judged.
        signer: Option<SignerIdentity>,
    },
}

/// One signature found in the document.
#[derive(Debug, Clone)]
pub struct SignatureRow {
    /// Whether it was judged, and the facts or the reason.
    outcome: SignatureOutcome,
    /// The row of the signature whose `ds:SignatureValue` this one
    /// counter-signs, for an `XAdES` counter-signature.
    counter_signs: Option<usize>,
}

impl SignatureRow {
    /// A judged signature that counter-signs nothing.
    pub(super) fn judged(report: SignatureReport) -> Self {
        Self {
            outcome: SignatureOutcome::Judged(Box::new(report)),
            counter_signs: None,
        }
    }

    /// A signature found and not judged, that counter-signs nothing.
    pub(super) const fn unsupported(reason: UnsupportedSignature) -> Self {
        Self::unsupported_by(reason, None)
    }

    /// A signature found and not judged whose signer certificate is
    /// `signer`, that counter-signs nothing.
    pub(super) fn unsupported_signed_by(reason: UnsupportedSignature, signer: &OwnedCert) -> Self {
        Self::unsupported_by(reason, Some(SignerIdentity::of(signer)))
    }

    /// A signature found and not judged, its signer as identified.
    pub(super) const fn unsupported_by(
        reason: UnsupportedSignature,
        signer: Option<SignerIdentity>,
    ) -> Self {
        Self {
            outcome: SignatureOutcome::Unsupported { reason, signer },
            counter_signs: None,
        }
    }

    /// This row as the counter-signature of the signature at `row`.
    pub(super) fn counter_signing(self, row: Option<usize>) -> Self {
        Self {
            counter_signs: row,
            ..self
        }
    }

    /// Whether the signature was judged, and the facts or the reason.
    #[must_use]
    pub const fn outcome(&self) -> &SignatureOutcome {
        &self.outcome
    }

    /// The index in [`DocumentReport::rows`] of the signature whose
    /// `ds:SignatureValue` this one counter-signs (`ETSI EN 319 132-1`
    /// clause 5.2.7); always an earlier row. `None` for a signature
    /// over the document itself.
    #[must_use]
    pub const fn counter_signs(&self) -> Option<usize> {
        self.counter_signs
    }

    /// The holder the signer certificate names: a judged signature's
    /// [`SignatureReport::signer`], or the signer an unsupported one
    /// identifies; `None` when nothing identifies one.
    #[must_use]
    pub const fn signer(&self) -> Option<&SignerIdentity> {
        match &self.outcome {
            SignatureOutcome::Judged(report) => Some(&report.signer),
            SignatureOutcome::Unsupported { signer, .. } => signer.as_ref(),
        }
    }

    /// The verdict on the signature: the judged report's, or not valid
    /// for a signature whose profile this verifier does not implement,
    /// which it can confirm nothing about.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        match &self.outcome {
            SignatureOutcome::Judged(report) => report.verdict(),
            SignatureOutcome::Unsupported { .. } => Verdict::NotValid,
        }
    }

    /// Whether the signature was judged and its verdict is
    /// [`Verdict::Valid`].
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.verdict() == Verdict::Valid
    }
}

/// The verification of one document.
#[derive(Debug, Clone)]
pub struct DocumentReport {
    /// Every signature found, in document order.
    pub(super) rows: Vec<SignatureRow>,
    /// Every PDF document timestamp, in document order.
    pub(super) document_timestamps: Vec<DocumentTimestampReport>,
    /// When the anchors' lists were fetched.
    pub(super) anchors_fetched_at: Option<DateTime>,
    /// Whether a list the anchors came from was past its next update
    /// at the verifier's clock.
    pub(super) anchors_stale: bool,
}

impl DocumentReport {
    /// Every signature found, in document order.
    #[must_use]
    pub fn rows(&self) -> &[SignatureRow] {
        &self.rows
    }

    /// Every PDF document timestamp, in document order.
    #[must_use]
    pub fn document_timestamps(&self) -> &[DocumentTimestampReport] {
        &self.document_timestamps
    }

    /// When the lists the anchors came from were fetched; `None` for
    /// anchors from no list.
    #[must_use]
    pub const fn anchors_fetched_at(&self) -> Option<DateTime> {
        self.anchors_fetched_at
    }

    /// Whether a list the anchors came from was past its next update
    /// when the report was made. When stale, dispatch withholds those
    /// anchors rather than anchoring verdicts on them, and the shell
    /// surfaces the staleness.
    #[must_use]
    pub const fn anchors_stale(&self) -> bool {
        self.anchors_stale
    }

    /// The verdict on the document, from the signatures over the
    /// document itself: not valid when there is none or any is not
    /// valid, otherwise indeterminate when any is, with the first such
    /// reason, otherwise valid. A document timestamp that does not
    /// verify, and an `XAdES` counter-signature of any verdict, are
    /// reported and decide nothing: both sit in unsigned material anyone
    /// can append to.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        let verdicts: Vec<Verdict> = self
            .rows
            .iter()
            .filter(|row| row.counter_signs.is_none())
            .map(SignatureRow::verdict)
            .collect();
        if verdicts.is_empty() || verdicts.contains(&Verdict::NotValid) {
            return Verdict::NotValid;
        }
        verdicts
            .iter()
            .copied()
            .find(|verdict| matches!(verdict, Verdict::Indeterminate(_)))
            .unwrap_or(Verdict::Valid)
    }

    /// Whether the verdict on the document is [`Verdict::Valid`].
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.verdict() == Verdict::Valid
    }

    /// Only a missing primary chain can benefit from newer lists. Inspect
    /// every primary because an earlier signer may lack revocation data.
    pub(super) fn missing_trust_anchor(&self) -> bool {
        let mut missing = false;
        for row in self.rows.iter().filter(|row| row.counter_signs.is_none()) {
            match row.verdict() {
                Verdict::NotValid => return false,
                Verdict::Indeterminate(Indeterminate::NoCertificateChain) => missing = true,
                Verdict::Indeterminate(_) | Verdict::Valid => {}
            }
        }
        missing
    }

    /// This report with live revocation answers: `ask` is called for
    /// each judged signature whose revocation the file left unavailable
    /// on a verified chain, and its answer applied as by
    /// [`SignatureReport::with_live_revocation`].
    #[must_use]
    pub fn with_live_revocation(
        mut self,
        mut ask: impl FnMut(&SignatureReport) -> Revocation,
    ) -> Self {
        for row in &mut self.rows {
            if let SignatureOutcome::Judged(report) = &mut row.outcome
                && report.chain.is_anchored()
                && report.revocation == Revocation::Unavailable
            {
                report.revocation = ask(report);
            }
        }
        self
    }
}
