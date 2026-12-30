// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Judgement of timestamp tokens and per-signature evidence into a
//! [`SignatureReport`].

use refineid_cms::x509::{DateTime, OwnedCert, path_extension_profile};

use crate::cades::DigestAlgorithm;
use crate::timestamp::{TimestampError, claimed_generation_time, verify_token};
use crate::validation::ValidationMaterial;

use super::cades::ArchiveImprint;
use super::preservation::{PdfEvidence, Preservation, SignatureLevel};
use super::revision::Revision;
use super::signer::{SignatureReport, SignerIdentity};
use super::timestamps::{ArchiveForm, ArchiveTimestampReport, TimestampAuthority, TimestampReport};
use super::trust::{
    AnchorRole, MAX_CLOCK_SKEW, MaterialPool, Revocation, TrustAnchors, When, judge,
};
use super::xades::ArchiveDigests;

/// What every judgement in one verification consults.
pub(super) struct Context<'a> {
    /// The anchors.
    pub(super) anchors: &'a TrustAnchors,
    /// The caller's clock.
    pub(super) now: DateTime,
}

/// What a format reader established about one signature, before its
/// timestamps, chain and revocation are judged.
pub(super) struct Facts {
    /// The signer certificate.
    pub(super) signer: OwnedCert,
    /// Whether every covered byte digests to the stated value.
    pub(super) document_intact: bool,
    /// Whether the signature verifies, bound as required.
    pub(super) signature_valid: bool,
    /// The signature's own timestamps.
    pub(super) timestamps: Vec<Timestamp>,
    /// The archive timestamps.
    pub(super) archive_timestamps: Vec<ArchiveFact>,
    /// A PDF's profile store and the timestamps that cover this signature.
    pub(super) pdf: Option<PdfEvidence>,
    /// What the revisions after the signed one do to the document.
    pub(super) revision: Revision,
    /// The signing time the signature claims.
    pub(super) claimed_signing_time: Option<DateTime>,
    /// Retained material in the signature, before anchors and PDF stores.
    pub(super) pool: MaterialPool,
}

/// One timestamp as a reader found it.
pub(super) enum Timestamp {
    /// A token and what its imprint must digest.
    Token {
        /// The token DER.
        token: Vec<u8>,
        /// What it imprints.
        imprint: Imprint,
    },
    /// A token whose imprinted octets this verifier does not compute,
    /// with the `genTime` it claims when there is one.
    Uncomputable(Option<DateTime>),
    /// A token found not valid before it is verified: an archive
    /// timestamp whose hash index does not hold.
    Refused(TimestampError),
}

/// One archive timestamp as a reader found it.
pub(super) struct ArchiveFact {
    /// Its form.
    pub(super) form: ArchiveForm,
    /// The token and what it imprints.
    pub(super) timestamp: Timestamp,
    /// The validation material it covers: what the signer is judged
    /// from when its time is the proof of existence.
    pub(super) covered: ValidationMaterial,
    /// Validation data placed for this token alone, after it: its own
    /// authority may be judged from it, nothing else.
    pub(super) authority_material: ValidationMaterial,
}

/// What a token's message imprint must digest.
pub(super) enum Imprint {
    /// These octets, under the token's own imprint algorithm.
    Octets(Vec<u8>),
    /// An `archive-time-stamp-v3` input, under its index's algorithm.
    Archive(ArchiveImprint),
    /// A XAdES `ArchiveTimeStamp` input, already digested under
    /// every algorithm a token may name: its octets include data
    /// files too large to assemble.
    XadesArchive(ArchiveDigests),
}

impl Imprint {
    /// The digest a token imprinting under `algorithm` must carry; an
    /// archive input under another algorithm than its index's matches
    /// no token.
    fn digest(&self, algorithm: DigestAlgorithm) -> Vec<u8> {
        match self {
            Self::Octets(octets) => algorithm.digest(octets),
            Self::Archive(imprint) => imprint.digest(algorithm).unwrap_or_default(),
            Self::XadesArchive(digests) => digests.digest(algorithm),
        }
    }
}

/// Whether `certificate` carries the non-critical `id-pkix-ocsp-nocheck`
/// extension (RFC 6960 sec.4.2.2.2.1; ETSI EN 319 422 clause 4.3.4).
fn has_ocsp_no_check(certificate: &OwnedCert) -> bool {
    certificate
        .view()
        .extensions_der()
        .as_deref()
        .is_some_and(|extensions| {
            path_extension_profile(extensions).is_ok_and(|profile| profile.ocsp_no_check_present)
        })
}

impl Context<'_> {
    /// A pool holding the anchors' certificates.
    pub(super) fn anchor_pool(&self) -> MaterialPool {
        let mut pool = MaterialPool::new();
        pool.add_anchors(self.anchors);
        pool
    }

    /// Judge one token: [`verify_token`] for the token itself, then its
    /// authority against the time-stamping anchors at the token's time.
    /// A revocation of the authority at or before that time unanchors
    /// it.
    pub(super) fn judge_token(
        &self,
        token: &[u8],
        imprint_of: impl FnOnce(DigestAlgorithm) -> Vec<u8>,
        pool: &MaterialPool,
    ) -> TimestampReport {
        let verified = match verify_token(token, imprint_of) {
            Ok(verified) => verified,
            Err(error) => {
                return TimestampReport::Invalid {
                    error,
                    claimed_time: claimed_generation_time(token),
                };
            }
        };
        let mut pool = pool.clone();
        for certificate in verified.embedded_certificates() {
            pool.add_certificate(certificate.clone());
        }
        pool.add_material(verified.embedded_revocation());
        let time = verified.generated_at();
        let chain = judge(
            verified.signer_certificate(),
            &pool,
            self.anchors,
            AnchorRole::TimeStamping,
            When {
                at: time,
                now: self.now,
            },
        );
        let anchored = chain.path.is_anchored();
        let authority = TimestampAuthority {
            signer: verified.signer_certificate().clone(),
            chain: chain.path,
        };
        let post_dated =
            time.unix_duration() > self.now.unix_duration().saturating_add(MAX_CLOCK_SKEW);
        let acceptable_revocation = if authority.chain.certificates().is_empty() {
            !chain.revocation.revoked_before(Some(time))
        } else if matches!(chain.revocation, Revocation::Good { .. }) {
            true
        } else {
            has_ocsp_no_check(verified.signer_certificate())
                && !chain.revocation.revoked_before(Some(time))
        };
        if anchored && !post_dated && acceptable_revocation {
            TimestampReport::Anchored { time, authority }
        } else {
            TimestampReport::Claimed { time, authority }
        }
    }

    /// Turn one signature's facts into a report: its timestamps judged,
    /// the proof of existence taken from the anchored ones, and the
    /// chain and revocation judged at the validation time.
    ///
    /// An archive timestamp is judged from the anchors, its own token,
    /// the material it covers and the validation data placed after it
    /// for it only. When an archive time is the
    /// earliest proof of existence, the signer's chain and revocation
    /// are judged from the anchors and the material the anchored
    /// archive timestamps cover, never from material none of them
    /// protects (`ETSI EN 319 122-1` clause 5.5.2).
    pub(super) fn report(&self, facts: Facts) -> SignatureReport {
        self.assess(facts).finish(&[])
    }

    /// Judge each token and signer once. A PDF must see all signers before
    /// deciding which document timestamps can renew the archive.
    pub(super) fn assess(&self, mut facts: Facts) -> Assessed {
        let judge_one = |timestamp: &Timestamp, pool: &MaterialPool| match timestamp {
            Timestamp::Token { token, imprint } => {
                self.judge_token(token, |algorithm| imprint.digest(algorithm), pool)
            }
            Timestamp::Uncomputable(claimed_time) => TimestampReport::Unsupported {
                claimed_time: *claimed_time,
            },
            Timestamp::Refused(error) => TimestampReport::Invalid {
                error: *error,
                claimed_time: None,
            },
        };
        let mut pool = self.anchor_pool();
        if let Some(pdf) = &facts.pdf {
            pool.include(&pdf.store);
        }
        pool.include(&facts.pool);
        let timestamps: Vec<TimestampReport> = facts
            .timestamps
            .iter()
            .map(|timestamp| judge_one(timestamp, &pool))
            .collect();
        let mut archive_pool = self.anchor_pool();
        let mut archive_timestamps = Vec::new();
        let mut covered_stores = Vec::new();
        for archive in &facts.archive_timestamps {
            let mut covered = MaterialPool::new();
            covered.add_material(&archive.covered);
            let mut authority = self.anchor_pool();
            authority.include(&covered);
            authority.add_material(&archive.authority_material);
            let timestamp = judge_one(&archive.timestamp, &authority);
            if timestamp.proven_time().is_some() {
                archive_pool.include(&covered);
            }
            covered_stores.push(covered);
            archive_timestamps.push(ArchiveTimestampReport {
                form: archive.form,
                timestamp,
            });
        }
        // Pending PDF rows retain the verified results, not duplicate token
        // imprints or raw archive material.
        facts.timestamps.clear();
        facts.archive_timestamps.clear();
        let covering = facts
            .pdf
            .as_ref()
            .into_iter()
            .flat_map(|pdf| &pdf.covering)
            .map(|stamp| &stamp.report);
        let primary = timestamps
            .iter()
            .filter_map(TimestampReport::proven_time)
            .chain(covering.filter_map(|stamp| stamp.timestamp.proven_time()))
            .min();
        let archived = archive_timestamps
            .iter()
            .filter_map(|archive| archive.timestamp.proven_time())
            .min();
        let (proof_of_existence, pool) = match (primary, archived) {
            (Some(primary), Some(archived)) if archived < primary => {
                (Some(archived), &archive_pool)
            }
            (None, Some(archived)) => (Some(archived), &archive_pool),
            (primary, _) => (primary, &pool),
        };
        let validation_time = proof_of_existence.unwrap_or(self.now);
        let chain = judge(
            &facts.signer,
            pool,
            self.anchors,
            AnchorRole::CertificateIssuing,
            When {
                at: validation_time,
                now: self.now,
            },
        );
        Assessed {
            facts,
            chain,
            timestamps,
            archive_timestamps,
            covered_stores,
            proof_of_existence,
            when: When {
                at: validation_time,
                now: self.now,
            },
        }
    }
}

/// Verified signer evidence before the document-wide ordering check.
pub(super) struct Assessed {
    facts: Facts,
    chain: super::trust::ChainVerdict,
    timestamps: Vec<TimestampReport>,
    archive_timestamps: Vec<ArchiveTimestampReport>,
    covered_stores: Vec<MaterialPool>,
    proof_of_existence: Option<DateTime>,
    when: When,
}

impl Assessed {
    /// A later document timestamp must be at least as new as every
    /// anchored token inside this signature.
    pub(super) fn latest_token(&self) -> Option<DateTime> {
        self.timestamps
            .iter()
            .chain(
                self.archive_timestamps
                    .iter()
                    .map(ArchiveTimestampReport::timestamp),
            )
            .filter_map(TimestampReport::proven_time)
            .max()
    }

    pub(super) fn finish(self, reversed: &[usize]) -> SignatureReport {
        let Self {
            mut facts,
            chain,
            timestamps,
            archive_timestamps,
            covered_stores,
            proof_of_existence,
            when,
        } = self;
        let validation_time = when.at;
        let mut covering = Vec::new();
        if let Some(pdf) = &mut facts.pdf {
            for stamp in &mut pdf.covering {
                if reversed.contains(&stamp.report.covers) {
                    stamp.covered = None;
                }
                covering.push(stamp.report.clone());
            }
        }
        let document_intact =
            facts.document_intact && !matches!(facts.revision, Revision::ChangedAfterSigning(_));
        let level = if !document_intact || !facts.signature_valid {
            SignatureLevel::Unverified
        } else if proof_of_existence.is_none() {
            SignatureLevel::Basic
        } else {
            Preservation {
                signer: &facts.signer,
                chain: &chain,
                embedded: &facts.pool,
                pdf: facts.pdf.as_ref(),
                when,
            }
            .timestamped(
                timestamps
                    .iter()
                    .filter_map(TimestampReport::proven_time)
                    .max(),
                archive_timestamps
                    .iter()
                    .map(ArchiveTimestampReport::timestamp)
                    .zip(&covered_stores),
            )
        };
        SignatureReport {
            level,
            signer: SignerIdentity::of(&facts.signer),
            signer_certificate: facts.signer,
            chain: chain.path,
            chain_search_exhausted: chain.search_exhausted,
            document_intact,
            signature_valid: facts.signature_valid,
            proof_of_existence,
            timestamps,
            archive_timestamps,
            validation_time,
            revocation: chain.revocation,
            compromise: chain.compromise,
            revision: facts.revision,
            claimed_signing_time: facts.claimed_signing_time,
            covering_document_timestamps: covering,
        }
    }
}
