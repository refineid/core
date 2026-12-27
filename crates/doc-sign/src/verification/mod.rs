// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Verifying a signed document: a PDF carrying `PAdES` signatures, an
//! `ASiC-E` or `BDOC` container carrying `XAdES` or `CAdES` signatures,
//! or a CMS file with attached content.
//!
//! [`DocumentFile::from_file`] is the border for the file, [`TrustAnchors`]
//! for what the relying party trusts, and the caller's `now` for the
//! clock. [`verify`] reads every signature and every piece of
//! validation evidence the file carries and returns a [`DocumentReport`]:
//! one [`SignatureRow`] per signature found, each either judged into
//! independent facts or marked unsupported, and one
//! [`DocumentTimestampReport`] per PDF document timestamp. The design
//! is `Documentation/architecture/document-verification.md`.
//!
//! [`verify`] does no network access. A shell that wants a live
//! revocation answer for a signature the file says nothing about asks
//! for one with [`live::live_revocation`] and hands it to
//! [`DocumentReport::with_live_revocation`], which applies it only
//! where the file left revocation unavailable on a verified chain.
//!
//! Each reader below is the single border for its format: it checks
//! every structural rule its specification states and hands out typed
//! facts.
//!
//! # Conformance
//!
//! - `ETSI EN 319 102-1` V1.3.1 clause 5.4: a time-stamp token is
//!   validated as a signature whose signer chains to a time-stamping
//!   anchor at the token's time; clause 5.6.2: the validation time is
//!   the earliest proven existence, and a revocation after it leaves
//!   the signature valid.
//! - `ETSI EN 319 142-1` V1.2.1 clause 5.4.2 (the `/DSS` feeds the
//!   evidence pool), clause 5.4.3 (a document timestamp proves the
//!   existence of every signature its range covers) and table 1 (a
//!   `PAdES` baseline signature carries no `signing-time` attribute).
//! - `ETSI EN 319 142-2` V1.2.1 clause 4.2.3: `adbe.pkcs7.detached`
//!   without the ESS binding, and annex A.4: serial signatures, each
//!   against its own byte range.
//! - `ETSI EN 319 122-1` V1.3.1 clause 5.5.3 and `ETSI EN 319 132-1`
//!   V1.3.1 clause 5.5.2: an anchored archive timestamp proves the
//!   existence of the signature with its validation material.
//! - ISO 32000-1 sec.12.8.2.2 and sec.12.8.2.4: a later revision that
//!   changes more than signatures, document timestamps and validation
//!   material leaves the document not intact.
//! - `ETSI EN 319 162-1` V1.1.1 annex A: `XAdES` signature files and
//!   `CAdES` signatures over an `ASiCManifest`.

pub mod asic;
pub mod cades;
pub mod live;
pub mod pdf;
pub mod revision;
pub mod trust;
pub mod trusted_list;
pub mod xades;
pub mod xml;

mod container;
mod dispatch;
mod evidence;
mod pdf_and_cms;
mod preservation;
mod report;
mod signer;
mod timestamps;

use self::cades::{CadesSignature, Content, EssBinding};

pub use self::dispatch::{DocumentFailure, DocumentFile, Unreadable, UnsupportedProfile, verify};
pub use self::preservation::{ArchiveValidity, SignatureLevel};
pub use self::report::{
    DocumentReport, MAX_COUNTER_SIGNATURE_DEPTH, SignatureOutcome, SignatureRow,
    UnsupportedSignature,
};
pub use self::revision::{DocumentChange, Revision};
pub use self::signer::{Indeterminate, SignatureReport, SignerIdentity, Verdict};
pub use self::timestamps::{
    ArchiveForm, ArchiveTimestampReport, DocumentTimestampReport, TimestampAuthority,
    TimestampReport,
};
pub use self::trust::{
    AnchorError, AnchorRole, CertificationPath, CompromisedKey, GrantedPeriod, MaterialPool,
    Revocation, TrustAnchor, TrustAnchors,
};

#[cfg(test)]
mod tests;

/// The elements of `items` as an array of the length the caller's
/// pattern names, for tests that destructure a result.
#[cfg(test)]
fn exactly<'a, T, const N: usize>(items: &'a [T], what: &str) -> &'a [T; N] {
    items.try_into().expect(what)
}
