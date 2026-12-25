// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Minimal X.509 CRL (Certificate Revocation List) parser,
//! scoped to revocation checking.
//!
//! Given the DER bytes of an RFC 5280 `CertificateList`, exposes
//! the issuer DN, `thisUpdate`, optional `nextUpdate`, and a
//! `Crl::find_serial` lookup over the revoked-cert list. The parser
//! does **not** verify the CRL's signature -- that ties to the issuer
//! trust store and lives a layer up.
//!
//! A [`Crl`] exists only for a *complete* list: one whose absence of a
//! serial means "not revoked by this issuer". The parser refuses a
//! delta CRL (RFC 5280 sec.5.2.4), a CRL scoped by an issuing
//! distribution point (sec.5.2.5), any critical CRL or entry extension
//! this reader does not process (sec.5.2, sec.5.3), and a revoked list
//! with an entry that does not decode.
//!
//! Per-entry extensions: the `reasonCode` extension (OID
//! `2.5.29.21`) is parsed and surfaced as
//! [`RevokedEntry::reason`]. Non-critical extensions at either level
//! say nothing about which certificates the list covers and are
//! passed over.
//!
//! Decoded with the `der` / `x509-cert` `RustCrypto` stack and reuses
//! the time parser from [`crate::x509`]. The module ships in full;
//! the higher-level revocation flow that wires it in is queued.

mod parse;
mod types;

pub use types::{CrlError, CrlReason, CrlVerifyError, RevokedEntry};

#[cfg(test)]
use refineid_cms::x509::X509Error;
#[cfg(test)]
use types::OID_CRL_REASONS;

use crate::identity::CertSerial;
use refineid_cms::oid::Oid;
use refineid_cms::x509::{Certificate, DateTime, SignatureOctets, path_extension_profile};
use spki::der::asn1::AnyRef;
use spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};
use types::OID_CRL_REASONS as REASON_OID;
use x509_cert::crl::RevokedCert;
use x509_cert::ext::Extension;

/// A complete X.509 v2 CRL, parsed enough to check whether a given
/// cert serial is on the revocation list.
///
/// Trust by construction: `Crl::parse` is the only constructor and
/// it refuses every CRL that is not a complete list for its issuer
/// (see the module documentation), so a serial absent from a `Crl`
/// is not revoked by that issuer as of `this_update`.
#[non_exhaustive]
#[derive(Debug, Clone)]
#[expect(
    clippy::partial_pub_fields,
    reason = "the parsed-once typed values (raw_der, tbs_der, signature_alg_oid, ...) are intentionally pub for read; revoked_seq_value is intentionally private because it requires the typed `revoked_certificates()` iterator accessor below to be walked.  Making all-public would expose the iterator-only field to direct walking that bypasses BER-typed parsing; making all-private would force ceremony on every typed-value reader."
)]
pub struct Crl<'a> {
    /// Full CRL DER bytes (outer `SEQUENCE` and downward).
    pub raw_der: &'a [u8],
    /// `tbsCertList` SEQUENCE bytes including outer tag + length
    /// -- exactly the bytes covered by the CRL signature.
    pub tbs_der: &'a [u8],
    /// `issuer` Distinguished Name (the whole `Name` SEQUENCE,
    /// outer tag/length included). Typed [`crate::x509::Name`] so a
    /// CRL's issuer pairs against a cert's issuer with the same
    /// byte-exact `==` the rest of chain building uses.
    pub issuer: crate::x509::Name<'a>,
    /// `thisUpdate` -- timestamp at which the CRL is current
    /// per RFC 5280 §5.1.2.4.
    pub this_update: DateTime,
    /// `nextUpdate` -- timestamp at which the issuer commits to
    /// publishing the next CRL per RFC 5280 §5.1.2.5. `None` for
    /// CRLs without the optional field.
    pub next_update: Option<DateTime>,
    /// Value bytes of the `revokedCertificates` SEQUENCE -- a
    /// sequence of `RevokedCertificate` SEQUENCEs, every one of which
    /// decoded at parse. `None` if the CRL declares no revoked
    /// entries (the field is OPTIONAL).
    revoked_seq_value: Option<&'a [u8]>,
    /// Signature algorithm OID body (the value of the `06 LL`
    /// TLV inside the outer `signatureAlgorithm`).
    pub signature_alg_oid: Oid<'a>,
    /// Outer signature BIT STRING value with its zero unused-bits
    /// leading byte stripped.
    pub signature_bits: SignatureOctets<'a>,
}

impl<'a> Crl<'a> {
    /// Verify the CRL signature against the issuer's SPKI.
    /// Returns `Ok(())` on success.
    ///
    /// # Errors
    /// As for `x509::verify_tbs_signature`.
    #[inline]
    pub(crate) fn verify_signature(
        &self,
        issuer_spki: &crate::x509::SpkiDer<'_>,
    ) -> Result<(), crate::x509::VerifyError> {
        crate::x509::verify_tbs_signature(crate::x509::TbsSignature {
            tbs_der: self.tbs_der,
            signature_alg_oid: self.signature_alg_oid,
            signature_bits: self.signature_bits,
            issuer_spki: *issuer_spki,
        })
    }

    /// Lazily iterate the revoked-certificate entries. [`Crl::parse`]
    /// decoded every entry, so the walk reaches the end of the list.
    #[inline]
    #[must_use]
    pub(crate) fn entries(&self) -> RevokedIter<'a> {
        RevokedIter {
            reader: self
                .revoked_seq_value
                .and_then(|body| SliceReader::new(body).ok()),
        }
    }

    /// Walk the CRL's revoked entries looking for `serial`. Returns
    /// the matching entry or `None` when the serial isn't listed.
    #[inline]
    #[must_use]
    pub(crate) fn find_serial(&self, serial: &CertSerial) -> Option<RevokedEntry> {
        self.entries().find(|entry| &entry.serial == serial)
    }
}

/// A [`Crl`] whose issuer identity, `cRLSign` authorization, and
/// signature have been verified against an issuer certificate.
///
/// Trust by construction (see `Documentation/policy/refinement-types.md`): the only
/// production constructor is [`VerifiedCrl::verify`], so holding this
/// type is proof the CRL is the issuer's.
/// [`crate::revocation::check_against_crl`] takes a `VerifiedCrl`, so
/// a CRL's revocation list cannot be consulted without a checked
/// signature -- the same gate as [`crate::ocsp::VerifiedOcspResponse`].
#[derive(Debug, Clone)]
pub struct VerifiedCrl<'a> {
    /// The verified CRL.
    crl: Crl<'a>,
}

impl<'a> VerifiedCrl<'a> {
    /// Bind `crl` to `issuer`: the CRL issuer must be the issuer's
    /// subject, the issuer must be a CA whose Key Usage, when present,
    /// asserts `cRLSign`, and the CRL signature must verify under the
    /// issuer's key. The only production door to a verified CRL.
    ///
    /// # Errors
    /// [`CrlVerifyError`] when the name, authorization, or signature
    /// check fails.
    pub fn verify(crl: &Crl<'a>, issuer: Certificate<'_>) -> Result<Self, CrlVerifyError> {
        if crl.issuer != issuer.subject {
            return Err(CrlVerifyError::IssuerNameMismatch);
        }
        // The issuer is a CA (RFC 5280 sec.4.2.1.9) whose Key Usage, when
        // present, asserts cRLSign (sec.4.2.1.3); extensions that do not
        // parse strictly authorize nothing.
        let authorized = issuer
            .extensions_der()
            .as_deref()
            .is_some_and(|extensions| {
                path_extension_profile(extensions).is_ok_and(|profile| {
                    profile.basic_constraints.ca
                        && profile
                            .key_usage
                            .is_none_or(|usage| usage.key_usage.crl_sign)
                })
            });
        if !authorized {
            return Err(CrlVerifyError::IssuerNotAuthorized);
        }
        crl.verify_signature(&issuer.spki)
            .map_err(CrlVerifyError::Signature)?;
        Ok(Self { crl: crl.clone() })
    }

    /// Borrow the verified CRL. `pub(crate)`: reachable only on a
    /// verified CRL, and only within the crate's revocation logic --
    /// so any revocation-list read is downstream of a checked
    /// signature.
    #[inline]
    #[must_use]
    pub(crate) const fn as_crl(&self) -> &Crl<'a> {
        &self.crl
    }

    /// Test-only: wrap a CRL *without* verifying its signature, to
    /// exercise revocation-status logic in isolation. `#[cfg(test)]`-
    /// gated, so the production "only door is `verify`" guarantee is
    /// unaffected.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn from_unverified_for_test(crl: Crl<'a>) -> Self {
        Self { crl }
    }
}

/// Owning wrapper around a parsed X.509 CRL.
///
/// Same pattern as [`crate::x509::OwnedCert`]: holds the CRL's
/// DER bytes plus a re-parseable view. Public entry point under
/// typing-discipline rule D; free `parse_crl` is `pub(crate)`
/// because it returns a borrowed view tied to the input.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct OwnedCrl {
    /// DER-encoded `CertificateList` SEQUENCE bytes (RFC 5280
    /// §5.1). Stored verbatim so re-parsing and signature
    /// re-verification both work; the parser view inside
    /// `OwnedCrl` borrows back into this buffer.
    der: Vec<u8>,
}

impl OwnedCrl {
    /// Parse `der` as an X.509 v2 CRL, allocating an owned copy
    /// of the bytes so the resulting wrapper is independent of
    /// the input borrow.
    ///
    /// # Errors
    /// [`CrlError`] from the CRL parser.
    #[inline]
    pub fn from_der(der: &[u8]) -> Result<Self, CrlError> {
        let bytes = der.to_vec();
        Crl::parse(&bytes)?;
        Ok(Self { der: bytes })
    }

    /// Re-parse the owned DER and hand back the borrowed view.
    ///
    /// # Performance
    /// Parses the DER on **every call** (O(n) in the DER length). For
    /// repeated field access bind the view once (`let crl = owned.view();`)
    /// and reuse it, rather than calling `view()` per field.
    ///
    /// # Panics
    /// Never -- [`from_der`] validated at construction.
    ///
    /// [`from_der`]: Self::from_der
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "Invariant: `from_der` parsed the same bytes and returned `Ok` before constructing `Self`; the bytes are owned and immutable, so re-parse cannot fail."
    )]
    #[inline]
    pub fn view(&self) -> Crl<'_> {
        Crl::parse(&self.der).expect("OwnedCrl: from_der validated DER at construction")
    }

    /// Raw DER bytes the wrapper owns.
    #[inline]
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }
}

/// Iterator yielded by `Crl::entries`.
#[non_exhaustive]
#[derive(Debug)]
pub struct RevokedIter<'a> {
    /// Reader over the `revokedCertificates SEQUENCE OF` body; each
    /// `next()` decodes one `RevokedCert`. `None` when the CRL lists
    /// no revoked certs.
    reader: Option<SliceReader<'a>>,
}

impl Iterator for RevokedIter<'_> {
    type Item = RevokedEntry;

    fn next(&mut self) -> Option<Self::Item> {
        let reader = self.reader.as_mut()?;
        if reader.is_finished() {
            return None;
        }
        // Peel one RevokedCert TLV and decode it with the typed
        // x509-cert structure -- trust the type for field validation.
        let revoked =
            RevokedCert::<x509_cert::certificate::Rfc5280>::from_der(reader.tlv_bytes().ok()?)
                .ok()?;
        let serial = CertSerial::from_bytes(revoked.serial_number.as_bytes().to_vec());
        let revocation_date = revoked.revocation_date.to_date_time();
        let reason = revoked
            .crl_entry_extensions
            .as_deref()
            .and_then(RevokedIter::find_reason_code);
        Some(RevokedEntry {
            serial,
            revocation_date,
            reason,
        })
    }
}

impl RevokedIter<'_> {
    /// Find the `reasonCode` extension (OID 2.5.29.21) among an
    /// entry's `crlEntryExtensions` and decode its ENUMERATED value
    /// into a [`CrlReason`]. `None` if absent, unrecognised, or
    /// malformed.
    fn find_reason_code(extensions: &[Extension]) -> Option<CrlReason> {
        let reason_ext = extensions.iter().find(|ext| ext.extn_id == REASON_OID)?;
        // extnValue OCTET STRING wraps the `CRLReason` ENUMERATED.
        let inner = AnyRef::from_der(reason_ext.extn_value.as_bytes()).ok()?;
        if inner.tag() != Tag::Enumerated {
            return None;
        }
        let value = inner.value();
        if value.len() == 1 {
            value.first().copied().and_then(CrlReason::from_code)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod issuer_binding_tests;
