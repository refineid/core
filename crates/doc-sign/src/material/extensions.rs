// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Strict parsing and path-policy enforcement for X.509 certificate
//! extensions.

use crate::ber::{
    BerTag, BerTlv, BerTlvAny, BerTlvIter, BitString, Boolean, Integer, OctetString, Oid as BerOid,
    Sequence,
};
use crate::oids;
use refineid_cms::oid::Oid;
use refineid_cms::x509::{BasicConstraints, Certificate, KeyUsage, KeyUsageMeta};

/// Strictly parsed certificate-extension facts needed by path construction.
///
/// Ported from the sibling `unix` `x509` module
/// (Apache-2.0, same copyright holder), which the Windows port
/// of `refineid-lib-core` does not carry. This is intentionally
/// narrower than a general X.509 extension model. It exposes
/// only constraints that the path builder can either enforce or
/// reject explicitly; unknown non-critical extensions remain
/// ignorable as RFC 5280 permits.
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "this strict parsed profile records independent presence and policy facts"
)]
pub(super) struct PathExtensionProfile {
    /// Basic Constraints, or `present = false` when the extension is absent.
    pub(super) basic_constraints: BasicConstraints,
    /// Key Usage with its critical flag, when present.
    pub(super) key_usage: Option<KeyUsageMeta>,
    /// Whether an Extended Key Usage extension is present and well formed.
    pub(super) extended_key_usage_present: bool,
    /// Whether the strict Extended Key Usage contains `id-kp-OCSPSigning`.
    pub(super) ocsp_signing_extended_key_usage: bool,
    /// Whether the strict Extended Key Usage contains `id-kp-timeStamping`.
    pub(super) time_stamping_extended_key_usage: bool,
    /// Whether an Extended Key Usage extension contains any purpose
    /// other than `id-kp-OCSPSigning` or `id-kp-timeStamping`.
    pub(super) other_extended_key_usage_present: bool,
    /// Whether an exact, non-critical `id-pkix-ocsp-nocheck` is present.
    pub(super) ocsp_no_check_present: bool,
    /// Whether Name Constraints is present. The path builder currently rejects
    /// this rather than silently ignoring constraints it cannot enforce.
    pub(super) name_constraints_present: bool,
}

/// Failure while decoding the certificate extensions used for path policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PathExtensionError {
    /// An Extension or a supported extension value is not strict DER.
    Malformed(&'static str),
    /// Two extensions carry the same OID.
    Duplicate,
    /// A critical extension is outside the small set the path builder handles.
    UnsupportedCritical,
    /// `id-pkix-ocsp-nocheck` was critical or did not contain exactly DER NULL.
    InvalidOcspNoCheck,
}

impl core::fmt::Display for PathExtensionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Malformed(detail) => write!(f, "malformed certificate extension: {detail}"),
            Self::Duplicate => f.write_str("duplicate certificate extension"),
            Self::UnsupportedCritical => f.write_str("unsupported critical certificate extension"),
            Self::InvalidOcspNoCheck => f.write_str("malformed id-pkix-ocsp-nocheck extension"),
        }
    }
}

impl core::error::Error for PathExtensionError {}

/// DER tag for NULL.
const TAG_NULL: u16 = 0x05;

/// Strictly parse path-relevant certificate extensions.
///
/// Basic Constraints, Key Usage, and Extended Key Usage are decoded rather
/// than merely recognized. Name Constraints is reported to the path builder,
/// which must either enforce or reject it. Any other critical extension fails
/// closed; unknown non-critical extensions are retained as ignorable input.
///
/// # Errors
/// [`PathExtensionError`] for malformed, duplicate, or unsupported critical
/// extensions.
pub(super) fn path_extension_profile(
    extensions: &[u8],
) -> Result<PathExtensionProfile, PathExtensionError> {
    let absent_constraints = BasicConstraints {
        ca: false,
        path_len: None,
        critical: false,
        present: false,
    };
    let mut profile = PathExtensionProfile {
        basic_constraints: absent_constraints,
        key_usage: None,
        extended_key_usage_present: false,
        ocsp_signing_extended_key_usage: false,
        time_stamping_extended_key_usage: false,
        other_extended_key_usage_present: false,
        ocsp_no_check_present: false,
        name_constraints_present: false,
    };
    let mut seen = Vec::new();

    for extension in BerTlvIter::new(extensions) {
        let extension = extension
            .map_err(|_ignored| PathExtensionError::Malformed("Extension encoding"))?
            .expect::<Sequence>()
            .map_err(|_ignored| PathExtensionError::Malformed("Extension is not a SEQUENCE"))?;
        let mut fields = extension.iter_children();
        let oid = fields
            .next()
            .ok_or(PathExtensionError::Malformed("Extension has no OID"))?
            .map_err(|_ignored| PathExtensionError::Malformed("Extension OID encoding"))?
            .expect::<BerOid>()
            .map_err(|_ignored| PathExtensionError::Malformed("Extension OID tag"))?;
        let oid = Oid::new(oid.value())
            .map_err(|_ignored| PathExtensionError::Malformed("Extension OID value"))?;
        if seen.contains(&oid) {
            return if oid == oids::OCSP_NO_CHECK {
                Err(PathExtensionError::InvalidOcspNoCheck)
            } else {
                Err(PathExtensionError::Duplicate)
            };
        }
        seen.push(oid);

        let next = fields
            .next()
            .ok_or(PathExtensionError::Malformed("Extension has no value"))?
            .map_err(|_ignored| PathExtensionError::Malformed("Extension value encoding"))?;
        let (critical, value) = if next.tag() == <Boolean as BerTag>::TAG {
            if next.value() != [u8::MAX] {
                return Err(PathExtensionError::Malformed(
                    "critical BOOLEAN is not canonical TRUE",
                ));
            }
            let value = fields
                .next()
                .ok_or(PathExtensionError::Malformed("Extension has no value"))?
                .map_err(|_ignored| PathExtensionError::Malformed("Extension value encoding"))?
                .expect::<OctetString>()
                .map_err(|_ignored| PathExtensionError::Malformed("extnValue tag"))?;
            (true, value)
        } else {
            let value = next
                .expect::<OctetString>()
                .map_err(|_ignored| PathExtensionError::Malformed("extnValue tag"))?;
            (false, value)
        };
        if fields.next().is_some() {
            return Err(PathExtensionError::Malformed(
                "Extension has trailing fields",
            ));
        }

        if oid == oids::BASIC_CONSTRAINTS {
            profile.basic_constraints = parse_path_basic_constraints(value.value(), critical)?;
        } else if oid == oids::KEY_USAGE {
            profile.key_usage = Some(parse_path_key_usage(value.value(), critical)?);
        } else if oid == oids::EXT_KEY_USAGE {
            let (ocsp, ts, other) = parse_path_extended_key_usage(value.value())?;
            profile.ocsp_signing_extended_key_usage = ocsp;
            profile.time_stamping_extended_key_usage = ts;
            profile.other_extended_key_usage_present = other;
            profile.extended_key_usage_present = true;
        } else if oid == oids::NAME_CONSTRAINTS {
            profile.name_constraints_present = true;
        } else if oid == oids::OCSP_NO_CHECK {
            parse_path_ocsp_no_check(value.value(), critical)?;
            profile.ocsp_no_check_present = true;
        } else if critical {
            return Err(PathExtensionError::UnsupportedCritical);
        }
    }

    Ok(profile)
}

fn parse_path_basic_constraints(
    value: &[u8],
    critical: bool,
) -> Result<BasicConstraints, PathExtensionError> {
    let outer = exact_path_extension_tlv::<Sequence>(value, "Basic Constraints")?;
    let mut fields = outer.iter_children();
    let mut ca = false;
    let mut next = fields
        .next()
        .transpose()
        .map_err(|_ignored| PathExtensionError::Malformed("Basic Constraints child encoding"))?;
    if next.is_some_and(|field| field.tag() == <Boolean as BerTag>::TAG) {
        let flag = next.ok_or(PathExtensionError::Malformed(
            "Basic Constraints cA is absent",
        ))?;
        match flag.value() {
            [0] => {
                // DVV cardholder certificates explicitly encode the DEFAULT
                // FALSE value. DER would omit it, but accepting the exact
                // canonical FALSE value is safe: it cannot grant CA status.
            }
            [u8::MAX] => ca = true,
            _ => {
                return Err(PathExtensionError::Malformed(
                    "Basic Constraints cA is not a canonical DER BOOLEAN",
                ));
            }
        }
        next = fields.next().transpose().map_err(|_ignored| {
            PathExtensionError::Malformed("Basic Constraints pathLen encoding")
        })?;
    }
    let path_len = if let Some(path_len) = next {
        let path_len = path_len
            .expect::<Integer>()
            .map_err(|_ignored| PathExtensionError::Malformed("Basic Constraints pathLen tag"))?;
        if !ca {
            return Err(PathExtensionError::Malformed(
                "Basic Constraints pathLen without cA",
            ));
        }
        Some(parse_path_length(path_len.value())?)
    } else {
        None
    };
    if fields.next().is_some() {
        return Err(PathExtensionError::Malformed(
            "Basic Constraints has trailing fields",
        ));
    }
    Ok(BasicConstraints {
        ca,
        path_len,
        critical,
        present: true,
    })
}

fn parse_path_length(value: &[u8]) -> Result<u32, PathExtensionError> {
    const INTEGER_SIGN_BIT: u8 = 1_u8 << 7_u32;
    /// Maximum number of value octets representable by the public `u32` field.
    const MAX_PATH_LENGTH_OCTETS: usize = 4;
    let Some((&first, rest)) = value.split_first() else {
        return Err(PathExtensionError::Malformed(
            "Basic Constraints pathLen is empty",
        ));
    };
    if first & INTEGER_SIGN_BIT != 0 {
        return Err(PathExtensionError::Malformed(
            "Basic Constraints pathLen is negative",
        ));
    }
    let magnitude = if first == 0 {
        let Some(&second) = rest.first() else {
            return Ok(0);
        };
        if second & INTEGER_SIGN_BIT == 0 {
            return Err(PathExtensionError::Malformed(
                "Basic Constraints pathLen is not DER-minimal",
            ));
        }
        rest
    } else {
        value
    };
    if magnitude.len() > MAX_PATH_LENGTH_OCTETS {
        return Err(PathExtensionError::Malformed(
            "Basic Constraints pathLen is too large",
        ));
    }
    Ok(magnitude
        .iter()
        .fold(0_u32, |length, byte| (length << 8_u32) | u32::from(*byte)))
}

fn parse_path_key_usage(value: &[u8], critical: bool) -> Result<KeyUsageMeta, PathExtensionError> {
    /// Maximum DER BIT STRING count of unused bits in its final octet.
    const MAX_UNUSED_BITS: u8 = 7;
    /// First Key Usage octet: digitalSignature.
    const DIGITAL_SIGNATURE: u8 = 1_u8 << 7_u32;
    /// First Key Usage octet: contentCommitment.
    const CONTENT_COMMITMENT: u8 = 1_u8 << 6_u32;
    /// First Key Usage octet: keyEncipherment.
    const KEY_ENCIPHERMENT: u8 = 1_u8 << 5_u32;
    /// First Key Usage octet: dataEncipherment.
    const DATA_ENCIPHERMENT: u8 = 1_u8 << 4_u32;
    /// First Key Usage octet: keyAgreement.
    const KEY_AGREEMENT: u8 = 1_u8 << 3_u32;
    /// First Key Usage octet: keyCertSign.
    const KEY_CERT_SIGN: u8 = 1_u8 << 2_u32;
    /// First Key Usage octet: cRLSign.
    const CRL_SIGN: u8 = 1_u8 << 1_u32;
    /// First Key Usage octet: encipherOnly.
    const ENCIPHER_ONLY: u8 = 1;
    /// Second Key Usage octet: decipherOnly.
    const DECIPHER_ONLY: u8 = 1_u8 << 7_u32;

    let bit_string = exact_path_extension_tlv::<BitString>(value, "Key Usage")?;
    let Some((&unused, bits)) = bit_string.value().split_first() else {
        return Err(PathExtensionError::Malformed("Key Usage is empty"));
    };
    if unused > MAX_UNUSED_BITS || bits.is_empty() || bits.len() > 2 {
        return Err(PathExtensionError::Malformed("Key Usage width"));
    }
    let last = bits
        .last()
        .copied()
        .ok_or(PathExtensionError::Malformed("Key Usage bits are empty"))?;
    let unused_mask = if unused == 0 {
        0
    } else {
        u8::MAX >> u32::from(8_u8.saturating_sub(unused))
    };
    if last & unused_mask != 0 || last == 0 || last.trailing_zeros() != u32::from(unused) {
        return Err(PathExtensionError::Malformed(
            "Key Usage is not a DER named bit list",
        ));
    }
    let first = bits.first().copied().unwrap_or(0);
    let second = bits.get(1).copied().unwrap_or(0);
    if second & !DECIPHER_ONLY != 0 {
        return Err(PathExtensionError::Malformed("Key Usage has unknown bits"));
    }
    Ok(KeyUsageMeta {
        key_usage: KeyUsage {
            digital_signature: first & DIGITAL_SIGNATURE != 0,
            non_repudiation: first & CONTENT_COMMITMENT != 0,
            key_encipherment: first & KEY_ENCIPHERMENT != 0,
            data_encipherment: first & DATA_ENCIPHERMENT != 0,
            key_agreement: first & KEY_AGREEMENT != 0,
            key_cert_sign: first & KEY_CERT_SIGN != 0,
            crl_sign: first & CRL_SIGN != 0,
            encipher_only: first & ENCIPHER_ONLY != 0,
            decipher_only: second & DECIPHER_ONLY != 0,
        },
        critical,
    })
}

fn parse_path_extended_key_usage(value: &[u8]) -> Result<(bool, bool, bool), PathExtensionError> {
    let outer = exact_path_extension_tlv::<Sequence>(value, "Extended Key Usage")?;
    let mut seen = Vec::new();
    let mut other = false;
    for purpose in outer.iter_children() {
        let purpose = purpose
            .map_err(|_ignored| PathExtensionError::Malformed("Extended Key Usage entry"))?
            .expect::<BerOid>()
            .map_err(|_ignored| PathExtensionError::Malformed("Extended Key Usage entry tag"))?;
        let purpose = Oid::new(purpose.value())
            .map_err(|_ignored| PathExtensionError::Malformed("Extended Key Usage OID"))?;
        if seen.contains(&purpose) {
            return Err(PathExtensionError::Malformed(
                "duplicate Extended Key Usage purpose",
            ));
        }
        if purpose != oids::KP_OCSP_SIGNING && purpose != oids::KP_TIME_STAMPING {
            other = true;
        }
        seen.push(purpose);
    }
    if seen.is_empty() {
        return Err(PathExtensionError::Malformed("Extended Key Usage is empty"));
    }
    Ok((
        seen.contains(&oids::KP_OCSP_SIGNING),
        seen.contains(&oids::KP_TIME_STAMPING),
        other,
    ))
}

fn parse_path_ocsp_no_check(value: &[u8], critical: bool) -> Result<(), PathExtensionError> {
    if critical {
        return Err(PathExtensionError::InvalidOcspNoCheck);
    }
    let null =
        BerTlvAny::parse(value).map_err(|_ignored| PathExtensionError::InvalidOcspNoCheck)?;
    if null.tag() != TAG_NULL || !null.value().is_empty() || null.size() != value.len() {
        return Err(PathExtensionError::InvalidOcspNoCheck);
    }
    Ok(())
}

fn exact_path_extension_tlv<'a, T: BerTag>(
    value: &'a [u8],
    label: &'static str,
) -> Result<BerTlv<'a, T>, PathExtensionError> {
    let parsed =
        BerTlv::<T>::parse(value).map_err(|_ignored| PathExtensionError::Malformed(label))?;
    if parsed.size() != value.len() {
        return Err(PathExtensionError::Malformed(
            "extension value has trailing bytes",
        ));
    }
    Ok(parsed)
}

pub(super) fn validate_path_extensions(
    certificate: &Certificate<'_>,
) -> Result<PathExtensionProfile, String> {
    let profile =
        path_extension_profile(certificate.extensions_der().as_deref().unwrap_or_default())
            .map_err(|error| error.to_string())?;
    enforce_non_anchor_extension_policy(profile)?;
    Ok(profile)
}

pub(super) fn enforce_non_anchor_extension_policy(
    profile: PathExtensionProfile,
) -> Result<(), String> {
    if profile.name_constraints_present {
        return Err(
            "non-anchor certificate carries Name Constraints, which this path builder cannot enforce"
                .to_owned(),
        );
    }
    if profile.basic_constraints.ca
        && profile.extended_key_usage_present
        && (!profile.time_stamping_extended_key_usage || profile.other_extended_key_usage_present)
    {
        return Err(
            "non-anchor CA carries Extended Key Usage other than exclusive Time Stamping, whose purpose constraints this generic path builder cannot enforce"
                .to_owned(),
        );
    }
    Ok(())
}
