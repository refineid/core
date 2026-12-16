// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Public error, reason, and entry types for CRL parsing and verification.

use crate::identity::CertSerial;
use refineid_cms::x509::{DateTime, X509Error};
use spki::der::asn1::ObjectIdentifier;

/// `id-ce-cRLReasons` (RFC 5280 sec.5.3.1) -- the per-entry
/// `reasonCode` extension OID.
pub(super) const OID_CRL_REASONS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.21");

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
