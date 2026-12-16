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

use crate::identity::CertSerial;
use refineid_cms::oid::Oid;
use refineid_cms::x509::{
    Certificate, DateTime, SignatureOctets, X509Error, path_extension_profile,
};
use spki::der::asn1::{AnyRef, ObjectIdentifier};
use spki::der::{Decode as _, Reader as _, SliceReader, Tag, TagNumber, Tagged as _};
use x509_cert::crl::RevokedCert;
use x509_cert::ext::{Extension, Extensions};

/// The `Version` value of a v2 CRL (RFC 5280 sec.5.1.2.1: `v2(1)`).
/// A v1 CRL omits the field and carries no extensions at either level
/// (sec.5.1.2.6, sec.5.1.2.7).
const CRL_VERSION_2: u8 = 1;

/// Why bytes are not a complete CRL this reader can answer from.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrlError {
    /// The DER does not have the `CertificateList` shape (RFC 5280
    /// sec.5.1), or a field inside it does not decode.
    Malformed(X509Error),
    /// The CRL carries `deltaCRLIndicator` (RFC 5280 sec.5.2.4): it
    /// lists only changes since a base CRL.
    Delta,
    /// The CRL carries `issuingDistributionPoint` (RFC 5280
    /// sec.5.2.5): it covers only one partition of the issuer's
    /// certificates, which no caller here names.
    Scoped,
    /// A critical CRL extension this reader does not process (RFC
    /// 5280 sec.5.2: such a CRL MUST NOT be used).
    UnsupportedCriticalExtension,
    /// A critical CRL entry extension this reader does not process
    /// (RFC 5280 sec.5.3: such a CRL MUST NOT be used).
    UnsupportedCriticalEntryExtension,
}

impl From<X509Error> for CrlError {
    #[inline]
    fn from(error: X509Error) -> Self {
        Self::Malformed(error)
    }
}

impl core::fmt::Display for CrlError {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::Malformed(ref error) => write!(f, "{error}"),
            Self::Delta => f.write_str("a delta CRL is not a complete list"),
            Self::Scoped => {
                f.write_str("a CRL scoped by an issuing distribution point is not a complete list")
            }
            Self::UnsupportedCriticalExtension => f.write_str("unsupported critical CRL extension"),
            Self::UnsupportedCriticalEntryExtension => {
                f.write_str("unsupported critical CRL entry extension")
            }
        }
    }
}

impl core::error::Error for CrlError {}

/// `id-ce-cRLReasons` (RFC 5280 sec.5.3.1) -- the per-entry
/// `reasonCode` extension OID.
const OID_CRL_REASONS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.21");

/// `CRLReason` ENUMERATED (RFC 5280 sec.5.3.1).
///
/// Shared by the CRL per-entry `reasonCode` extension and OCSP
/// `RevokedInfo` (RFC 6960 sec.4.2.1 reuses the same ENUMERATED). A
/// closed set: an unassigned code (the reserved `7`, or anything out
/// of range) is treated as "no recognised reason" at the parse
/// boundary -- the cert is still revoked, the reason is simply
/// absent. `Display` renders `<name> (<0xNN>)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrlReason {
    /// `0` -- no specific reason given.
    Unspecified,
    /// `1` -- the private key is suspected compromised.
    KeyCompromise,
    /// `2` -- the issuing CA's key is suspected compromised.
    CaCompromise,
    /// `3` -- the subject's affiliation changed.
    AffiliationChanged,
    /// `4` -- replaced by a newer cert (DVV uses this on FINEID
    /// card swaps).
    Superseded,
    /// `5` -- the cert is no longer needed.
    CessationOfOperation,
    /// `6` -- temporarily suspended (certificateHold).
    CertificateHold,
    /// `8` -- remove from a delta-CRL.
    RemoveFromCrl,
    /// `9` -- a privilege in the cert was withdrawn.
    PrivilegeWithdrawn,
    /// `10` -- the attribute-authority key is compromised.
    AaCompromise,
}

impl CrlReason {
    /// Map a `CRLReason` ENUMERATED byte to its variant. `None` for
    /// the reserved `7` or any out-of-range code (treated as "no
    /// recognised reason" -- see the type docs).
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Unspecified,
            1 => Self::KeyCompromise,
            2 => Self::CaCompromise,
            3 => Self::AffiliationChanged,
            4 => Self::Superseded,
            5 => Self::CessationOfOperation,
            6 => Self::CertificateHold,
            8 => Self::RemoveFromCrl,
            9 => Self::PrivilegeWithdrawn,
            10 => Self::AaCompromise,
            _ => return None,
        })
    }

    /// The on-wire ENUMERATED code for this reason.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Unspecified => 0,
            Self::KeyCompromise => 1,
            Self::CaCompromise => 2,
            Self::AffiliationChanged => 3,
            Self::Superseded => 4,
            Self::CessationOfOperation => 5,
            Self::CertificateHold => 6,
            Self::RemoveFromCrl => 8,
            Self::PrivilegeWithdrawn => 9,
            Self::AaCompromise => 10,
        }
    }
}

impl core::fmt::Display for CrlReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match *self {
            Self::Unspecified => "unspecified",
            Self::KeyCompromise => "keyCompromise",
            Self::CaCompromise => "cACompromise",
            Self::AffiliationChanged => "affiliationChanged",
            Self::Superseded => "superseded",
            Self::CessationOfOperation => "cessationOfOperation",
            Self::CertificateHold => "certificateHold",
            Self::RemoveFromCrl => "removeFromCRL",
            Self::PrivilegeWithdrawn => "privilegeWithdrawn",
            Self::AaCompromise => "aACompromise",
        };
        write!(f, "{name} ({:#04x})", self.code())
    }
}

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

impl Crl<'_> {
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
}

/// Why a parsed CRL could not be bound to its claimed issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrlVerifyError {
    /// The CRL issuer name is not the issuer certificate's subject
    /// name (RFC 5280 sec.5.1.2.3).
    IssuerNameMismatch,
    /// The issuer certificate is not a CA (RFC 5280 sec.4.2.1.9), its
    /// Key Usage is present and does not assert `cRLSign` (sec.4.2.1.3),
    /// or its extensions do not parse strictly.
    IssuerNotAuthorized,
    /// The CRL signature did not verify under the issuer key.
    Signature(crate::x509::VerifyError),
}

impl core::fmt::Display for CrlVerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::IssuerNameMismatch => {
                f.write_str("CRL issuer name does not match issuer certificate")
            }
            Self::IssuerNotAuthorized => {
                f.write_str("issuer certificate Key Usage does not authorize cRLSign")
            }
            Self::Signature(why) => write!(f, "CRL signature: {why}"),
        }
    }
}

impl core::error::Error for CrlVerifyError {}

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
        let authorized = issuer.extensions.is_some_and(|extensions| {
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

/// One entry in `revokedCertificates`.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct RevokedEntry {
    /// The revoked cert's serial number.
    pub serial: CertSerial,
    /// `revocationDate` per RFC 5280 §5.3.1.
    pub revocation_date: DateTime,
    /// `CRLReason` from the `reasonCode` per-entry extension (OID
    /// 2.5.29.21) when present and recognised. `None` when the
    /// issuer didn't include the extension (or used an unassigned
    /// code).
    pub reason: Option<CrlReason>,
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

impl<'a> Crl<'a> {
    /// Parse a `CertificateList` DER blob.
    ///
    /// # Errors
    /// [`CrlError::Malformed`] for any der decode failure, or a shape
    /// that doesn't look like `CertificateList ::= SEQUENCE {
    /// TBSCertList, AlgorithmIdentifier, BIT STRING }`; the other
    /// [`CrlError`] variants for a CRL that is not a complete list.
    #[inline]
    pub(crate) fn parse(der: &'a [u8]) -> Result<Self, CrlError> {
        // CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm,
        //                                signatureValue BIT STRING }
        let outer = AnyRef::from_der(der)
            .map_err(|_ignored| X509Error::UnexpectedStructure("CRL not a TLV"))?;
        if outer.tag() != Tag::Sequence {
            return Err(X509Error::UnexpectedStructure("CRL not SEQUENCE").into());
        }
        let mut reader = SliceReader::new(outer.value())
            .map_err(|_ignored| X509Error::UnexpectedStructure("CRL body"))?;

        // tbsCertList -- the exact bytes the signature covers.
        let tbs_der = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList"))?;

        // signatureAlgorithm AlgorithmIdentifier -- enforce RFC parameter
        // rules and keep the whole TLV for the comparison with
        // tbsCertList.signature.
        let sig_alg_der = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("CRL signatureAlgorithm"))?;
        let signature_alg_oid = refineid_cms::x509::parse_signature_algorithm_identifier(
            sig_alg_der,
            "CRL signatureAlgorithm",
        )?;

        // signatureValue BIT STRING -- whole octets behind a zero
        // unused-bits byte.
        let sig_bits = AnyRef::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("CRL signature"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("CRL signature"))?;
        if sig_bits.tag() != Tag::BitString {
            return Err(X509Error::UnexpectedStructure("CRL signature not BIT STRING").into());
        }
        let signature_bits = SignatureOctets::parse(sig_bits.value(), "CRL signature BIT STRING")?;
        if !reader.is_finished() {
            return Err(
                X509Error::UnexpectedStructure("trailing fields in CertificateList").into(),
            );
        }

        let parsed = parse_tbs_cert_list(tbs_der, der, signature_alg_oid, signature_bits)?;
        // RFC 5280 sec.5.1.1.2: signatureAlgorithm MUST contain the same
        // algorithm identifier as tbsCertList.signature.
        if parsed.tbs_signature_algorithm_der != sig_alg_der {
            return Err(X509Error::UnexpectedStructure(
                "CRL signatureAlgorithm differs from tbsCertList.signature",
            )
            .into());
        }
        Ok(parsed.crl)
    }
}

/// Decode a `TBSCertList` SEQUENCE into a borrowing [`Crl`].
///
/// RFC 5280 §5.1.2 -- `TBSCertList` is the part of a CRL covered
/// by the issuer's signature. `tbs_der` is the un-tagged
/// SEQUENCE bytes; `raw` is the full CRL DER (for signature
/// verification reference); `signature_alg_oid` and
/// `signature_bits` are the outer wrapper's fields, already
/// validated by the caller to match the TBS's `signature` field.
///
/// The function does not verify the signature; it only parses
/// the TBS payload. Signature verification lives on
/// [`VerifiedCrl::verify`] in this module.
fn parse_tbs_cert_list<'a>(
    tbs_der: &'a [u8],
    raw: &'a [u8],
    signature_alg_oid: Oid<'a>,
    signature_bits: SignatureOctets<'a>,
) -> Result<ParsedTbsCertList<'a>, CrlError> {
    // TBSCertList ::= SEQUENCE {
    //     version                 INTEGER OPTIONAL,
    //     signature               AlgorithmIdentifier,
    //     issuer                  Name,
    //     thisUpdate              Time,
    //     nextUpdate              Time OPTIONAL,
    //     revokedCertificates     SEQUENCE OF ... OPTIONAL,
    //     crlExtensions           [0] EXPLICIT Extensions OPTIONAL
    // }
    // crlExtensions [0] EXPLICIT, matched as a value rather than as
    // a pattern so the tag number stays one expression.
    const CRL_EXTENSIONS_TAG: Tag = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber(0),
    };

    let tbs = AnyRef::from_der(tbs_der)
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList not a TLV"))?;
    if tbs.tag() != Tag::Sequence {
        return Err(X509Error::UnexpectedStructure("tbsCertList not SEQUENCE").into());
    }
    let mut reader = SliceReader::new(tbs.value())
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList body"))?;

    // version INTEGER OPTIONAL, then signature AlgorithmIdentifier.
    // Read the first field: if it is the version INTEGER, the
    // signature is the next field; otherwise this field WAS the
    // signature (version absent) and is already consumed.
    let first_der = reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList version/signature"))?;
    let first = AnyRef::from_der(first_der)
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList version/signature"))?;
    let is_v2 = first.tag() == Tag::Integer;
    let tbs_signature_algorithm_der = if is_v2 {
        if first.decode_as::<u8>().ok() != Some(CRL_VERSION_2) {
            return Err(X509Error::UnexpectedStructure("tbsCertList version").into());
        }
        reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList signature"))?
    } else {
        first_der
    };

    // issuer Name -- exact bytes (byte-exact for OCSP issuer match).
    let issuer_dn_der = reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList issuer"))?;

    // thisUpdate Time -- decoded by x509-cert (UTCTime /
    // GeneralizedTime choice + RFC 5280 YY normalisation).
    let this_update = x509_cert::time::Time::from_der(
        reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList thisUpdate"))?,
    )
    .map_err(|_ignored| X509Error::InvalidTime)?
    .to_date_time();

    // Optional nextUpdate (Time) / revokedCertificates (SEQUENCE) /
    // crlExtensions ([0] EXPLICIT), each at most once and in this
    // order: `seen` is how many of the three positions are behind.
    let mut next_update: Option<DateTime> = None;
    let mut revoked_seq_value: Option<&[u8]> = None;
    let mut seen = TrailingField::Start;
    while !reader.is_finished() {
        let field_tlv = reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList trailing field"))?;
        let any = AnyRef::from_der(field_tlv)
            .map_err(|_ignored| X509Error::UnexpectedStructure("tbsCertList trailing field"))?;
        #[expect(
            clippy::wildcard_enum_match_arm,
            reason = "der's Tag enum is large and open-ended; only the three TBSCertList trailing-field tags are valid here, and any other tag is a structural error"
        )]
        match any.tag() {
            Tag::UtcTime | Tag::GeneralizedTime => {
                seen = seen.advance_to(TrailingField::NextUpdate)?;
                next_update = Some(
                    x509_cert::time::Time::from_der(field_tlv)
                        .map_err(|_ignored| X509Error::InvalidTime)?
                        .to_date_time(),
                );
            }
            Tag::Sequence => {
                seen = seen.advance_to(TrailingField::RevokedCertificates)?;
                check_revoked_entries(any.value(), is_v2)?;
                revoked_seq_value = Some(any.value());
            }
            tag if tag == CRL_EXTENSIONS_TAG => {
                seen = seen.advance_to(TrailingField::CrlExtensions)?;
                if !is_v2 {
                    return Err(X509Error::UnexpectedStructure("crlExtensions in a v1 CRL").into());
                }
                check_crl_extensions(any.value())?;
            }
            _ => return Err(X509Error::UnexpectedStructure("unexpected CRL field").into()),
        }
    }

    Ok(ParsedTbsCertList {
        crl: Crl {
            raw_der: raw,
            tbs_der,
            issuer: crate::x509::Name::try_from(issuer_dn_der)?,
            this_update,
            next_update,
            revoked_seq_value,
            signature_alg_oid,
            signature_bits,
        },
        tbs_signature_algorithm_der,
    })
}

/// A parsed `TBSCertList` and the exact `signature`
/// `AlgorithmIdentifier` it carries, for the RFC 5280 sec.5.1.1.2
/// comparison against the outer `signatureAlgorithm`.
struct ParsedTbsCertList<'a> {
    /// The CRL view.
    crl: Crl<'a>,
    /// `tbsCertList.signature`, tag and length included.
    tbs_signature_algorithm_der: &'a [u8],
}

/// The optional trailing fields of `TBSCertList`, in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TrailingField {
    /// None read yet.
    Start,
    /// `nextUpdate`.
    NextUpdate,
    /// `revokedCertificates`.
    RevokedCertificates,
    /// `crlExtensions`.
    CrlExtensions,
}

impl TrailingField {
    /// Move past `next`, which must come after every field read so far.
    fn advance_to(self, next: Self) -> Result<Self, X509Error> {
        if next > self {
            Ok(next)
        } else {
            Err(X509Error::UnexpectedStructure(
                "tbsCertList field repeated or out of order",
            ))
        }
    }
}

/// Refuse a CRL that is not a complete list for its issuer, or that
/// carries a critical extension: this reader processes none, so a
/// critical one means the CRL MUST NOT be used (RFC 5280 sec.5.2).
///
/// `extensions` is the value of the `[0] EXPLICIT` wrapper: the
/// `Extensions` SEQUENCE (RFC 5280 sec.5.1.2.7).
fn check_crl_extensions(extensions: &[u8]) -> Result<(), CrlError> {
    let extensions = Extensions::from_der(extensions)
        .map_err(|_ignored| X509Error::UnexpectedStructure("crlExtensions"))?;
    let mut seen_oids: Vec<&[u8]> = Vec::new();
    for extension in &extensions {
        let oid = extension.extn_id.as_bytes();
        if seen_oids.contains(&oid) {
            return Err(X509Error::UnexpectedStructure("duplicate CRL extension").into());
        }
        seen_oids.push(oid);
        if oid == crate::oids::DELTA_CRL_INDICATOR.as_bytes() {
            return Err(CrlError::Delta);
        }
        if oid == crate::oids::ISSUING_DISTRIBUTION_POINT.as_bytes() {
            return Err(CrlError::Scoped);
        }
        if extension.critical {
            return Err(CrlError::UnsupportedCriticalExtension);
        }
    }
    Ok(())
}

/// Decode every `revokedCertificates` entry, refusing the CRL when one
/// does not decode, carries extensions in a v1 CRL (`is_v2` false,
/// RFC 5280 sec.5.1.2.6), carries duplicate entry extensions, or carries
/// a critical extension other than `reasonCode` (sec.5.3). `body` is
/// the SEQUENCE OF's value.
fn check_revoked_entries(body: &[u8], is_v2: bool) -> Result<(), CrlError> {
    let mut reader = SliceReader::new(body)
        .map_err(|_ignored| X509Error::UnexpectedStructure("revokedCertificates"))?;
    while !reader.is_finished() {
        let revoked = RevokedCert::<x509_cert::certificate::Rfc5280>::from_der(
            reader
                .tlv_bytes()
                .map_err(|_ignored| X509Error::UnexpectedStructure("revokedCertificates entry"))?,
        )
        .map_err(|_ignored| X509Error::UnexpectedStructure("revokedCertificates entry"))?;
        if !is_v2 && revoked.crl_entry_extensions.is_some() {
            return Err(X509Error::UnexpectedStructure("crlEntryExtensions in a v1 CRL").into());
        }
        if let Some(entry_extensions) = &revoked.crl_entry_extensions {
            let mut seen_entry_oids: Vec<&[u8]> = Vec::new();
            for extension in entry_extensions {
                let oid = extension.extn_id.as_bytes();
                if seen_entry_oids.contains(&oid) {
                    return Err(
                        X509Error::UnexpectedStructure("duplicate CRL entry extension").into(),
                    );
                }
                seen_entry_oids.push(oid);
                if extension.critical && extension.extn_id != OID_CRL_REASONS {
                    return Err(CrlError::UnsupportedCriticalEntryExtension);
                }
            }
        }
    }
    Ok(())
}

impl<'a> Crl<'a> {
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
        let reason_ext = extensions
            .iter()
            .find(|ext| ext.extn_id == OID_CRL_REASONS)?;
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
