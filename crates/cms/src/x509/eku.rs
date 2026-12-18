// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Extended Key Usage (RFC 5280 §4.2.1.12) types, extractors, and OID formatting.

use super::extensions::{find_extension, find_extension_with_meta};
use crate::oid::{Oid, OwnedOid, known};
use refineid_ber::Oid as BerOid;
use refineid_ber::{BerTag, BerTlv, BerTlvIter, Sequence};

/// `OID_EXT_KEY_USAGE` constant.
const OID_EXT_KEY_USAGE: Oid<'static> = known::EXT_KEY_USAGE;
/// `OID_KP_SERVER_AUTH` constant.
const OID_KP_SERVER_AUTH: Oid<'static> = known::KP_SERVER_AUTH;
/// `OID_KP_CLIENT_AUTH` constant.
const OID_KP_CLIENT_AUTH: Oid<'static> = known::KP_CLIENT_AUTH;
/// `OID_KP_CODE_SIGNING` constant.
const OID_KP_CODE_SIGNING: Oid<'static> = known::KP_CODE_SIGNING;
/// `OID_KP_EMAIL_PROTECTION` constant.
const OID_KP_EMAIL_PROTECTION: Oid<'static> = known::KP_EMAIL_PROTECTION;
/// `OID_KP_TIME_STAMPING` constant.
const OID_KP_TIME_STAMPING: Oid<'static> = known::KP_TIME_STAMPING;
/// `OID_KP_OCSP_SIGNING` constant.
const OID_KP_OCSP_SIGNING: Oid<'static> = known::KP_OCSP_SIGNING;
/// `OID_ANY_EXTENDED_KEY_USAGE` constant.
const OID_ANY_EXTENDED_KEY_USAGE: Oid<'static> = known::ANY_EXTENDED_KEY_USAGE;
/// `OID_KP_DOCUMENT_SIGNING` constant.
const OID_KP_DOCUMENT_SIGNING: Oid<'static> = known::KP_DOCUMENT_SIGNING;
/// `OID_KP_ADOBE_AUTHENTIC_DOCUMENTS` constant.
const OID_KP_ADOBE_AUTHENTIC_DOCUMENTS: Oid<'static> = known::KP_ADOBE_AUTHENTIC_DOCUMENTS;

/// Extract Extended Key Usage (RFC 5280 sec.4.2.1.12).
///
/// Returns a list of human-readable strings -- recognised OIDs
/// get a friendly label, others fall through to
/// `"oid:1.2.3.4..."`. Empty when the extension is absent.
#[must_use]
pub fn extract_extended_key_usage(extensions: &[u8]) -> Vec<String> {
    let Some(extn_value) = find_extension(extensions, OID_EXT_KEY_USAGE) else {
        return Vec::new();
    };
    let Ok(outer) = BerTlv::<Sequence>::parse(extn_value) else {
        return Vec::new();
    };
    if outer.size() != extn_value.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for entry in BerTlvIter::new(outer.value()) {
        let Ok(entry) = entry else {
            return Vec::new();
        };
        if entry.tag() != <BerOid as BerTag>::TAG {
            return Vec::new();
        }
        let Ok(oid) = Oid::new(entry.value()) else {
            return Vec::new();
        };
        out.push(EkuHelpers::eku_label(oid));
    }
    out
}

/// Parsed Extended Key Usage extension with raw OID bytes.
///
/// Carries the OID values plus the critical-flag, for callers
/// that need exact-OID comparison (e.g. ICAO Doc 9303 §12
/// mandates EKU `id-icao-mlSigner` critical on every Master
/// List Signer cert).
#[derive(Debug, Clone)]
pub struct ExtendedKeyUsage<'a> {
    /// EKU OID values from the `KeyPurposeId` SEQUENCE (RFC
    /// 5280 §4.2.1.12). Each `Oid<'a>` is borrow-validated at
    /// the BER trust boundary; consumers compare against
    /// constants from [`crate::oid::known`] without re-parsing.
    pub oids: Vec<Oid<'a>>,
    /// The extension's `critical` flag (RFC 5280 §4.2). When
    /// set, a relying party that doesn't recognise every OID
    /// in `oids` must reject the cert.
    pub critical: bool,
}

/// Owned counterpart of [`ExtendedKeyUsage<'_>`]. Used at trust-
/// boundary returns where the result can't borrow from the input
/// extensions buffer (rule-D-clean signature).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedKeyUsageOwned {
    /// Validated OID values from the `KeyPurposeId` SEQUENCE (RFC 5280
    /// §4.2.1.12).
    oids: Vec<OwnedOid>,
    /// The extension's `critical` flag (RFC 5280 §4.2).
    critical: bool,
}

impl ExtendedKeyUsageOwned {
    /// The validated OID values from the `KeyPurposeId` SEQUENCE.
    #[must_use]
    pub fn oids(&self) -> &[OwnedOid] {
        &self.oids
    }

    /// Whether the extension was marked critical (RFC 5280 §4.2).
    #[must_use]
    pub const fn is_critical(&self) -> bool {
        self.critical
    }

    /// `true` if any OID matches `target`.
    #[must_use]
    pub fn contains(&self, target: Oid<'_>) -> bool {
        self.oids.iter().any(|o| *o == target)
    }
}

/// Extract Extended Key Usage with criticality and validated OIDs.
/// Returns `None` when the extension is absent or malformed (including an
/// empty `ExtKeyUsageSyntax` `SEQUENCE`, which RFC 5280 §4.2.1.12 forbids).
#[must_use]
pub fn extract_extended_key_usage_meta(extensions: &[u8]) -> Option<ExtendedKeyUsageOwned> {
    let meta = find_extension_with_meta(extensions, OID_EXT_KEY_USAGE)?;
    let outer = BerTlv::<Sequence>::parse(meta.value).ok()?;
    if outer.size() != meta.value.len() {
        return None;
    }
    let mut oids = Vec::new();
    for entry in BerTlvIter::new(outer.value()) {
        let entry = entry.ok()?;
        if entry.tag() != <BerOid as BerTag>::TAG {
            return None;
        }
        oids.push(OwnedOid::new(entry.value()).ok()?);
    }
    if oids.is_empty() {
        return None;
    }
    Some(ExtendedKeyUsageOwned {
        oids,
        critical: meta.critical,
    })
}

/// Strictly parsed Extended Key Usage purpose profile (RFC 5280 §4.2.1.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtendedKeyUsageMeta {
    /// Whether the extension was marked critical.
    pub critical: bool,
    /// Whether `anyExtendedKeyUsage` (2.5.29.37.0) is present.
    pub any: bool,
    /// Whether `id-kp-serverAuth` (1.3.6.1.5.5.7.3.1) is present.
    pub server_auth: bool,
    /// Whether `id-kp-clientAuth` (1.3.6.1.5.5.7.3.2) is present.
    pub client_auth: bool,
    /// Whether `id-kp-codeSigning` (1.3.6.1.5.5.7.3.3) is present.
    pub code_signing: bool,
    /// Whether `id-kp-emailProtection` (1.3.6.1.5.5.7.3.4) is present.
    pub email_protection: bool,
    /// Whether `id-kp-timeStamping` (1.3.6.1.5.5.7.3.8) is present.
    pub time_stamping: bool,
    /// Whether `id-kp-OCSPSigning` (1.3.6.1.5.5.7.3.9) is present.
    pub ocsp_signing: bool,
    /// Whether Microsoft Document Signing (1.3.6.1.4.1.311.10.3.12) or Adobe Document Vault (1.2.840.113583.1.1.5) is present.
    pub document_signing: bool,
    /// Whether at least one other (unrecognized) purpose OID is present.
    pub other_purposes_present: bool,
}

impl ExtendedKeyUsageMeta {
    /// Whether this Extended Key Usage explicitly permits document signing:
    /// `anyExtendedKeyUsage`, Microsoft Document Signing, Adobe Document Vault,
    /// RFC 9336 Document Signing, or `id-kp-emailProtection` (CMS / S/MIME).
    #[must_use]
    pub fn permits_document_signing(&self) -> bool {
        self.any || self.document_signing || self.email_protection
    }

    /// Whether this Extended Key Usage permits time stamping:
    /// `anyExtendedKeyUsage` or `id-kp-timeStamping`.
    #[must_use]
    pub fn permits_time_stamping(&self) -> bool {
        self.any || self.time_stamping
    }

    /// Whether this Extended Key Usage satisfies document signing policy:
    /// When ExtendedKeyUsage is present, at least one recognized document-signing
    /// purpose must be asserted (RFC 5280 §4.2.1.12, EN 319 412-2 §4.3.1).
    #[must_use]
    pub fn fit_for_document_signing(&self) -> bool {
        self.permits_document_signing()
    }
}

/// Internal EKU label and OID dotted-decimal formatting helpers.
struct EkuHelpers;

impl EkuHelpers {
    /// `eku_label` associated function.
    fn eku_label(oid: Oid<'_>) -> String {
        let oid_bytes = oid.as_bytes();
        let name = match oid_bytes {
            v if v == OID_KP_SERVER_AUTH => "serverAuth",
            v if v == OID_KP_CLIENT_AUTH => "clientAuth",
            v if v == OID_KP_CODE_SIGNING => "codeSigning",
            v if v == OID_KP_EMAIL_PROTECTION => "emailProtection",
            v if v == OID_KP_TIME_STAMPING => "timeStamping",
            v if v == OID_KP_OCSP_SIGNING => "ocspSigning",
            v if v == OID_ANY_EXTENDED_KEY_USAGE => "anyExtendedKeyUsage",
            v if v == OID_KP_DOCUMENT_SIGNING => "documentSigning",
            v if v == OID_KP_ADOBE_AUTHENTIC_DOCUMENTS => "adobeAuthenticDocuments",
            _ => "",
        };
        if name.is_empty() {
            format!("oid:{}", Self::oid_dot_notation(oid))
        } else {
            name.to_owned()
        }
    }

    /// Render a DER-encoded OID body (without the `06 LL`
    /// header) as dotted decimal -- e.g. the six body bytes
    /// `[42, 134, 72, 134, 247, 13]` -> `"1.2.840.113549"`.
    fn oid_dot_notation(oid: Oid<'_>) -> String {
        use core::fmt::Write as _;

        /// X.690 sec.8.19.4 packs the first two arcs into one
        /// octet as `first_arc * 40 + second_arc`, the first
        /// arc lying in 0..=2.
        const FIRST_TWO_ARCS_RADIX: u8 = 40;
        /// Payload bits per subsequent-arc octet: X.690
        /// sec.8.19.2 encodes each later arc base 128, seven
        /// bits per octet.
        const ARC_PAYLOAD_BITS: u32 = 7;
        /// Mask selecting the seven payload bits of an arc octet.
        const ARC_PAYLOAD_MASK: u8 = 0x7F;
        /// Continuation flag of an arc octet -- set on every
        /// octet of an arc except its last (X.690 sec.8.19.2).
        const ARC_CONTINUATION_BIT: u8 = 0x80;

        let bytes = oid.as_bytes();
        let mut out = String::new();
        if let Some(&first) = bytes.first() {
            // X.690 §8.19 packs the first two arcs as one octet,
            // with the first arc in 0..=2. The divisor is the
            // non-zero first-two-arcs radix; integer division and
            // modulo are exact.
            let x = u32::from(first.div_euclid(FIRST_TWO_ARCS_RADIX));
            let y = u32::from(first.rem_euclid(FIRST_TWO_ARCS_RADIX));
            let _fmt: core::fmt::Result = write!(out, "{x}.{y}");
            let mut acc: u32 = 0;
            // `bytes` is non-empty (first() succeeded), so `bytes.get(1..)`
            // never returns None.
            let tail = bytes.get(1..).unwrap_or(&[]);
            for &b in tail {
                // Subsequent arc bytes pack 7 bits per byte, top bit
                // = "more bytes". A 32-bit accumulator overflows on
                // arcs longer than ~4.6 bytes; FINEID OIDs stay well
                // under that, so wrapping is the chosen failure mode
                // (a 32-bit arc would already be a malformed input).
                acc = acc.wrapping_shl(ARC_PAYLOAD_BITS) | u32::from(b & ARC_PAYLOAD_MASK);
                if b & ARC_CONTINUATION_BIT == 0 {
                    let _fmt: core::fmt::Result = write!(out, ".{acc}");
                    acc = 0;
                }
            }
        }
        out
    }
}
