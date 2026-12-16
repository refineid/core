// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Strict path-construction certificate extension profile (RFC 5280).

use super::eku::ExtendedKeyUsageMeta;
use super::extensions::{
    BasicConstraints, CONTENT_COMMITMENT, CRL_SIGN, DATA_ENCIPHERMENT, DECIPHER_ONLY,
    DIGITAL_SIGNATURE, ENCIPHER_ONLY, KEY_AGREEMENT, KEY_CERT_SIGN, KEY_ENCIPHERMENT, KeyUsage,
    KeyUsageMeta,
};
use crate::oid::{Oid, known};
use refineid_ber::Oid as BerOid;
use refineid_ber::{
    BerTag, BerTlv, BerTlvAny, BerTlvIter, BitString, Boolean, Integer, OctetString, Sequence,
};

/// Universal ASN.1 NULL tag used by the OCSP no-check extension.
const TAG_NULL: u16 = 0x05;

/// Strictly parsed certificate-extension facts needed by path construction.
///
/// This is intentionally narrower than a general X.509 extension model. It
/// exposes only constraints that the path builder can either enforce or reject
/// explicitly; unknown non-critical extensions remain ignorable as RFC 5280
/// permits.
// This strict parsed profile records independent presence and
// policy facts, so several booleans genuinely live here.
#[derive(Debug, Clone, Copy)]
pub struct PathExtensionProfile {
    /// Basic Constraints, or `present = false` when the extension is absent.
    pub basic_constraints: BasicConstraints,
    /// Key Usage with its critical flag, when present.
    pub key_usage: Option<KeyUsageMeta>,
    /// Whether an Extended Key Usage extension is present and well formed.
    pub extended_key_usage_present: bool,
    /// Whether the strict Extended Key Usage contains `id-kp-OCSPSigning`.
    pub ocsp_signing_extended_key_usage: bool,
    /// Extended Key Usage metadata with its critical flag and parsed purposes, when present.
    pub extended_key_usage: Option<ExtendedKeyUsageMeta>,
    /// Whether an exact, non-critical `id-pkix-ocsp-nocheck` is present.
    pub ocsp_no_check_present: bool,
    /// Whether Name Constraints is present. The path builder currently rejects
    /// this rather than silently ignoring constraints it cannot enforce.
    pub name_constraints_present: bool,
}

/// Failure while decoding the certificate extensions used for path policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathExtensionError {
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
pub fn path_extension_profile(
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
        extended_key_usage: None,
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
            return if oid == known::OCSP_NO_CHECK {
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

        if oid == known::BASIC_CONSTRAINTS {
            profile.basic_constraints = parse_path_basic_constraints(value.value(), critical)?;
        } else if oid == known::KEY_USAGE {
            profile.key_usage = Some(parse_path_key_usage(value.value(), critical)?);
        } else if oid == known::EXT_KEY_USAGE {
            let eku = parse_path_extended_key_usage(value.value(), critical)?;
            profile.ocsp_signing_extended_key_usage = eku.ocsp_signing;
            profile.extended_key_usage_present = true;
            profile.extended_key_usage = Some(eku);
        } else if oid == known::NAME_CONSTRAINTS {
            profile.name_constraints_present = true;
        } else if oid == known::OCSP_NO_CHECK {
            parse_path_ocsp_no_check(value.value(), critical)?;
            profile.ocsp_no_check_present = true;
        } else if critical {
            return Err(PathExtensionError::UnsupportedCritical);
        }
    }

    Ok(profile)
}

pub(super) fn parse_path_basic_constraints(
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
    Ok(magnitude.iter().fold(0_u32, |length, byte| {
        (length << u8::BITS) | u32::from(*byte)
    }))
}

fn parse_path_key_usage(value: &[u8], critical: bool) -> Result<KeyUsageMeta, PathExtensionError> {
    /// Maximum DER BIT STRING count of unused bits in its final octet.
    const MAX_UNUSED_BITS: u8 = 7;
    /// RFC 5280 sec.4.2.1.3 names nine Key Usage bits, so a DER
    /// named bit list carries at most two content octets.
    const MAX_KEY_USAGE_OCTETS: usize = 2;

    let bit_string = exact_path_extension_tlv::<BitString>(value, "Key Usage")?;
    let Some((&unused, bits)) = bit_string.value().split_first() else {
        return Err(PathExtensionError::Malformed("Key Usage is empty"));
    };
    if unused > MAX_UNUSED_BITS || bits.is_empty() || bits.len() > MAX_KEY_USAGE_OCTETS {
        return Err(PathExtensionError::Malformed("Key Usage width"));
    }
    let last = bits
        .last()
        .copied()
        .ok_or(PathExtensionError::Malformed("Key Usage bits are empty"))?;
    let unused_mask = if unused == 0 {
        0
    } else {
        u8::MAX >> u8::BITS.saturating_sub(u32::from(unused))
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

fn parse_path_extended_key_usage(
    value: &[u8],
    critical: bool,
) -> Result<ExtendedKeyUsageMeta, PathExtensionError> {
    let outer = exact_path_extension_tlv::<Sequence>(value, "Extended Key Usage")?;
    let mut seen = Vec::new();
    let mut meta = ExtendedKeyUsageMeta {
        critical,
        any: false,
        server_auth: false,
        client_auth: false,
        code_signing: false,
        email_protection: false,
        time_stamping: false,
        ocsp_signing: false,
        document_signing: false,
        other_purposes_present: false,
    };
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
        seen.push(purpose);
        if purpose == known::ANY_EXTENDED_KEY_USAGE {
            meta.any = true;
        } else if purpose == known::KP_SERVER_AUTH {
            meta.server_auth = true;
        } else if purpose == known::KP_CLIENT_AUTH {
            meta.client_auth = true;
        } else if purpose == known::KP_CODE_SIGNING {
            meta.code_signing = true;
        } else if purpose == known::KP_EMAIL_PROTECTION {
            meta.email_protection = true;
        } else if purpose == known::KP_TIME_STAMPING {
            meta.time_stamping = true;
        } else if purpose == known::KP_OCSP_SIGNING {
            meta.ocsp_signing = true;
        } else if purpose == known::KP_DOCUMENT_SIGNING
            || purpose == known::KP_ADOBE_AUTHENTIC_DOCUMENTS
            || purpose == known::KP_RFC9336_DOCUMENT_SIGNING
        {
            meta.document_signing = true;
        } else {
            meta.other_purposes_present = true;
        }
    }
    if seen.is_empty() {
        return Err(PathExtensionError::Malformed("Extended Key Usage is empty"));
    }
    Ok(meta)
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
