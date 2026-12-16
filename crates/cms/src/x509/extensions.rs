// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! X.509 v3 extension lookup, key identifiers, Key Usage, and Basic Constraints.

use crate::oid::{Oid, known};
use refineid_ber::{
    BerTag, BerTlv, BerTlvIter, BitString, Boolean, Integer, OctetString, Sequence,
};

/// Context-specific primitive `[0]` (`keyIdentifier` inside
/// `AuthorityKeyIdentifier`, RFC 5280 §4.2.1.1).
const TAG_AKI_KEY_IDENTIFIER: u16 = 0x80;

/// `OID_KEY_USAGE` constant.
pub(super) const OID_KEY_USAGE: Oid<'static> = known::KEY_USAGE;
/// `OID_BASIC_CONSTRAINTS` constant.
const OID_BASIC_CONSTRAINTS: Oid<'static> = known::BASIC_CONSTRAINTS;
/// `OID_SUBJECT_KEY_IDENTIFIER` constant.
const OID_SUBJECT_KEY_IDENTIFIER: Oid<'static> = known::SUBJECT_KEY_IDENTIFIER;
/// `OID_AUTHORITY_KEY_IDENTIFIER` constant.
const OID_AUTHORITY_KEY_IDENTIFIER: Oid<'static> = known::AUTHORITY_KEY_IDENTIFIER;

/// DER-encoded `BOOLEAN FALSE` content octet (X.690 sec.11.1).
pub(super) const DER_BOOLEAN_FALSE: u8 = 0x00;
/// DER-encoded `BOOLEAN TRUE` content octet (X.690 sec.11.1).
pub(super) const DER_BOOLEAN_TRUE: u8 = 0xFF;

// Key Usage named-bit masks, RFC 5280 sec.4.2.1.3. BIT STRING
// bits are numbered from the MSB, so named bit 0 is the top bit
// of the first octet and named bit 8 the top bit of the second.

/// First Key Usage octet: digitalSignature (named bit 0).
pub(super) const DIGITAL_SIGNATURE: u8 = 1_u8 << 7_u32;
/// First Key Usage octet: contentCommitment, historically
/// nonRepudiation (named bit 1).
pub(super) const CONTENT_COMMITMENT: u8 = 1_u8 << 6_u32;
/// First Key Usage octet: keyEncipherment (named bit 2).
pub(super) const KEY_ENCIPHERMENT: u8 = 1_u8 << 5_u32;
/// First Key Usage octet: dataEncipherment (named bit 3).
pub(super) const DATA_ENCIPHERMENT: u8 = 1_u8 << 4_u32;
/// First Key Usage octet: keyAgreement (named bit 4).
pub(super) const KEY_AGREEMENT: u8 = 1_u8 << 3_u32;
/// First Key Usage octet: keyCertSign (named bit 5).
pub(super) const KEY_CERT_SIGN: u8 = 1_u8 << 2_u32;
/// First Key Usage octet: cRLSign (named bit 6).
pub(super) const CRL_SIGN: u8 = 1_u8 << 1_u32;
/// First Key Usage octet: encipherOnly (named bit 7).
pub(super) const ENCIPHER_ONLY: u8 = 1;
/// Second Key Usage octet: decipherOnly (named bit 8).
pub(super) const DECIPHER_ONLY: u8 = 1_u8 << 7_u32;

/// Per-extension metadata returned by `find_extension_with_meta`.
#[derive(Debug, Clone, Copy)]
pub struct ExtensionMeta<'a> {
    /// The `extnValue` OCTET STRING contents (the inner DER).
    pub value: &'a [u8],
    /// `true` when the extension carried `critical = TRUE`. RFC
    /// 5280 defaults absent to FALSE.
    pub critical: bool,
}

/// Find the first extension whose OID matches `oid_value`
/// and return the wrapped `extnValue` OCTET STRING contents
/// (the inner DER). The extension SEQUENCE is `{ OID,
/// BOOLEAN critical OPTIONAL, OCTET STRING extnValue }`.
pub(super) fn find_extension<'a>(extensions: &'a [u8], oid_value: Oid<'_>) -> Option<&'a [u8]> {
    find_extension_with_meta(extensions, oid_value).map(|m| m.value)
}

/// Same as `find_extension` but also reports whether the
/// extension carried `critical = TRUE`. Per RFC 5280 the
/// `critical` BOOLEAN defaults to FALSE when absent.
#[must_use]
pub(crate) fn find_extension_with_meta<'a>(
    extensions: &'a [u8],
    oid_value: Oid<'_>,
) -> Option<ExtensionMeta<'a>> {
    use ::spki::der::asn1::AnyRef;
    use ::spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

    // Walk the SEQUENCE OF Extension with the vetted der reader.
    let mut reader = SliceReader::new(extensions).ok()?;
    while !reader.is_finished() {
        let Ok(ext_bytes) = reader.tlv_bytes() else {
            break;
        };
        let Ok(ext) = AnyRef::from_der(ext_bytes) else {
            continue;
        };
        if ext.tag() != Tag::Sequence {
            continue;
        }
        // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN
        // DEFAULT FALSE, extnValue OCTET STRING }.
        let Ok(mut fields) = SliceReader::new(ext.value()) else {
            continue;
        };
        let Ok(oid_bytes) = fields.tlv_bytes() else {
            continue;
        };
        let Ok(oid) = AnyRef::from_der(oid_bytes) else {
            continue;
        };
        if oid.tag() != Tag::ObjectIdentifier || oid.value() != oid_value.as_bytes() {
            continue;
        }
        // Optional `critical BOOLEAN` -- absent encodes FALSE; when
        // present, X.690 sec.11.1 fixes DER encoding to
        // `DER_BOOLEAN_FALSE` or `DER_BOOLEAN_TRUE`.
        let Ok(mut next) = fields.tlv_bytes().and_then(AnyRef::from_der) else {
            return None;
        };
        let mut critical = false;
        if next.tag() == Tag::Boolean {
            critical = match next.value() {
                [DER_BOOLEAN_FALSE] => false,
                [DER_BOOLEAN_TRUE] => true,
                _ => return None,
            };
            let Ok(val) = fields.tlv_bytes().and_then(AnyRef::from_der) else {
                return None;
            };
            next = val;
        }
        if next.tag() != Tag::OctetString || !fields.is_finished() {
            return None;
        }
        return Some(ExtensionMeta {
            value: next.value(),
            critical,
        });
    }
    None
}

/// Decode `SubjectKeyIdentifier ::= OCTET STRING` (RFC 5280 §4.2.1.2).
pub(super) fn extract_subject_key_identifier(extensions: &[u8]) -> Option<&[u8]> {
    let extn_value = find_extension(extensions, OID_SUBJECT_KEY_IDENTIFIER)?;
    let octet = BerTlv::<OctetString>::parse(extn_value).ok()?;
    if octet.size() != extn_value.len() || octet.value().is_empty() {
        return None;
    }
    Some(octet.value())
}

/// Decode `AuthorityKeyIdentifier.keyIdentifier` (`[0] IMPLICIT
/// OCTET STRING`, RFC 5280 §4.2.1.1).
pub(super) fn extract_authority_key_identifier_key_id(extensions: &[u8]) -> Option<&[u8]> {
    let extn_value = find_extension(extensions, OID_AUTHORITY_KEY_IDENTIFIER)?;
    let seq = BerTlv::<Sequence>::parse(extn_value).ok()?;
    if seq.size() != extn_value.len() {
        return None;
    }
    let mut key_id: Option<&[u8]> = None;
    for child in BerTlvIter::new(seq.value()) {
        let child = child.ok()?;
        if child.tag() == TAG_AKI_KEY_IDENTIFIER {
            if key_id.is_some() || child.value().is_empty() {
                return None;
            }
            key_id = Some(child.value());
        }
    }
    key_id
}

/// Key usage bits per RFC 5280 sec.4.2.1.3.
///
/// Bit indices match the ASN.1 BIT STRING bit positions; higher
/// bits map to lower indices (`digitalSignature` is bit 0 of
/// the leftmost byte).
///
/// Nine flag-bits genuinely live here, one per RFC 5280 named
/// usage; refactoring to enums would just hide the spec mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyUsage {
    /// RFC 5280 §4.2.1.3 bit 0: signing for entity
    /// authentication or to provide a data-origin
    /// authentication service. FINEID auth-slot cert.
    pub digital_signature: bool,
    /// Bit 1: non-repudiation (a.k.a. content commitment in
    /// RFC 5280 §4.2.1.3). MUST NOT combine with any other
    /// usage bit per §4.2.1.3. FINEID signature-slot cert.
    pub non_repudiation: bool,
    /// Bit 2: key transport (RSA key encryption).
    pub key_encipherment: bool,
    /// Bit 3: direct encryption of user data (not a session
    /// key). Rare in practice.
    pub data_encipherment: bool,
    /// Bit 4: key-agreement (e.g. ECDH).
    pub key_agreement: bool,
    /// Bit 5: signing of other certificates. CA / issuer cert.
    pub key_cert_sign: bool,
    /// Bit 6: signing of CRLs. CA / issuer cert.
    pub crl_sign: bool,
    /// Bit 7: key-agreement that may only be used to
    /// encipher data (paired with `key_agreement`).
    pub encipher_only: bool,
    /// Bit 8: key-agreement that may only be used to
    /// decipher data (paired with `key_agreement`).
    pub decipher_only: bool,
}

impl core::fmt::Display for KeyUsage {
    /// Renders the same RFC 5280 §4.2.1.3 flag-name list as
    /// [`KeyUsage::label`], so error-message format strings that
    /// embed `{key_usage}` produce a human-readable spec-named
    /// flag list (`digitalSignature, nonRepudiation`) rather than
    /// the struct's debug shape.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.label())
    }
}

impl KeyUsage {
    /// Render as a comma-separated list of the bits that are set.
    /// Empty string if no bits are set (which a real cert never
    /// emits; the extension would be absent).
    #[must_use]
    pub fn label(self) -> String {
        let mut parts: Vec<&'static str> = Vec::new();
        if self.digital_signature {
            parts.push("digitalSignature");
        }
        if self.non_repudiation {
            parts.push("nonRepudiation");
        }
        if self.key_encipherment {
            parts.push("keyEncipherment");
        }
        if self.data_encipherment {
            parts.push("dataEncipherment");
        }
        if self.key_agreement {
            parts.push("keyAgreement");
        }
        if self.key_cert_sign {
            parts.push("keyCertSign");
        }
        if self.crl_sign {
            parts.push("cRLSign");
        }
        if self.encipher_only {
            parts.push("encipherOnly");
        }
        if self.decipher_only {
            parts.push("decipherOnly");
        }
        parts.join(", ")
    }
}

/// Extract the `KeyUsage` BIT STRING from a parsed extensions
/// block. Returns `None` when the extension is absent or
/// malformed.
#[must_use]
pub fn extract_key_usage(extensions: &[u8]) -> Option<KeyUsage> {
    let extn_value = find_extension(extensions, OID_KEY_USAGE)?;
    let bit_string = BerTlv::<BitString>::parse(extn_value).ok()?;
    if bit_string.size() != extn_value.len() {
        return None;
    }
    // First byte = unused-bits count; we don't need it. `.get(1..)?`
    // is `None` exactly when the BIT STRING value is empty.
    let bytes = bit_string.value().get(1..)?;
    let b0 = bytes.first().copied().unwrap_or(0);
    let b1 = bytes.get(1).copied().unwrap_or(0);
    // BIT STRING bits are numbered from MSB (named bit 0 = bit 7 of
    // the first byte).
    Some(KeyUsage {
        digital_signature: b0 & DIGITAL_SIGNATURE != 0,
        non_repudiation: b0 & CONTENT_COMMITMENT != 0,
        key_encipherment: b0 & KEY_ENCIPHERMENT != 0,
        data_encipherment: b0 & DATA_ENCIPHERMENT != 0,
        key_agreement: b0 & KEY_AGREEMENT != 0,
        key_cert_sign: b0 & KEY_CERT_SIGN != 0,
        crl_sign: b0 & CRL_SIGN != 0,
        encipher_only: b0 & ENCIPHER_ONLY != 0,
        decipher_only: b1 & DECIPHER_ONLY != 0,
    })
}

/// Parsed Key Usage extension with criticality.
///
/// Carries the `KeyUsage` flags and the critical-flag.
#[derive(Debug, Clone, Copy)]
pub struct KeyUsageMeta {
    /// The parsed Key Usage flags. See [`KeyUsage`] for the
    /// nine bit semantics.
    pub key_usage: KeyUsage,
    /// The extension's `critical` flag (RFC 5280 §4.2).
    pub critical: bool,
}

/// Extract Key Usage with criticality. Returns `None` when the
/// extension is absent or malformed.
#[must_use]
pub fn extract_key_usage_meta(extensions: &[u8]) -> Option<KeyUsageMeta> {
    let meta = find_extension_with_meta(extensions, OID_KEY_USAGE)?;
    let bit_string = BerTlv::<BitString>::parse(meta.value).ok()?;
    if bit_string.size() != meta.value.len() {
        return None;
    }
    // First byte = unused-bits count; we don't need it. `.get(1..)?`
    // is `None` exactly when the BIT STRING value is empty.
    let bytes = bit_string.value().get(1..)?;
    let b0 = bytes.first().copied().unwrap_or(0);
    let b1 = bytes.get(1).copied().unwrap_or(0);
    Some(KeyUsageMeta {
        key_usage: KeyUsage {
            digital_signature: b0 & DIGITAL_SIGNATURE != 0,
            non_repudiation: b0 & CONTENT_COMMITMENT != 0,
            key_encipherment: b0 & KEY_ENCIPHERMENT != 0,
            data_encipherment: b0 & DATA_ENCIPHERMENT != 0,
            key_agreement: b0 & KEY_AGREEMENT != 0,
            key_cert_sign: b0 & KEY_CERT_SIGN != 0,
            crl_sign: b0 & CRL_SIGN != 0,
            encipher_only: b0 & ENCIPHER_ONLY != 0,
            decipher_only: b1 & DECIPHER_ONLY != 0,
        },
        critical: meta.critical,
    })
}

/// Parsed Basic Constraints (RFC 5280 sec.4.2.1.9). The
/// `cA` flag indicates whether the subject is a CA; `path_len`
/// (when present) caps the length of subsequent issued
/// intermediate certs.
#[derive(Debug, Clone, Copy)]
pub struct BasicConstraints {
    /// Subject is a CA when `true`. Per RFC 5280 §4.2.1.9, the
    /// CA flag identifies whether the subject can issue
    /// further certificates.
    pub ca: bool,
    /// When `Some(n)`, the cert can issue intermediates `n`
    /// levels deep. `None` means no path-length constraint
    /// applies (the field is OPTIONAL in the extension).
    pub path_len: Option<u32>,
    /// The extension's `critical` flag (RFC 5280 §4.2). RFC
    /// 5280 §4.2.1.9 mandates that a CA cert MUST mark
    /// `BasicConstraints` critical; end-entity certs typically
    /// omit the extension entirely.
    pub critical: bool,
    /// `true` when the extension was present at all. `false`
    /// means the cert had no Basic Constraints extension, which
    /// per RFC 5280 means "not a CA"; a non-CA leaf cert may
    /// legitimately omit it.
    pub present: bool,
}

/// Extract Basic Constraints. Returns a `BasicConstraints`
/// whose `present` flag distinguishes "extension present and
/// parsed" from "extension absent" -- both are valid states
/// for a non-CA cert.
#[must_use]
pub fn extract_basic_constraints(extensions: &[u8]) -> BasicConstraints {
    let absent = BasicConstraints {
        ca: false,
        path_len: None,
        critical: false,
        present: false,
    };
    let Some(meta) = find_extension_with_meta(extensions, OID_BASIC_CONSTRAINTS) else {
        return absent;
    };
    let Ok(outer) = BerTlv::<Sequence>::parse(meta.value) else {
        return absent;
    };
    if outer.size() != meta.value.len() {
        return absent;
    }
    let mut ca = false;
    let mut saw_ca = false;
    let mut path_len: Option<u32> = None;
    for child in BerTlvIter::new(outer.value()) {
        let Ok(child) = child else { return absent };
        match child.tag() {
            <Boolean as BerTag>::TAG if !saw_ca && path_len.is_none() => {
                saw_ca = true;
                let Ok(flag) = child.expect::<Boolean>() else {
                    return absent;
                };
                if flag.value().len() != 1 {
                    return absent;
                }
                ca = flag.value()[0] != 0;
            }
            <Integer as BerTag>::TAG if path_len.is_none() => {
                const DER_INTEGER_SIGN_BIT: u8 = 0x80;
                let bytes = child.value();
                if bytes.is_empty() || bytes[0] & DER_INTEGER_SIGN_BIT != 0 {
                    return absent;
                }
                let trimmed = if bytes.len() > 1 && bytes[0] == 0 {
                    &bytes[1..]
                } else {
                    bytes
                };
                if trimmed.len() > core::mem::size_of::<u32>() {
                    return absent;
                }
                let mut acc: u32 = 0;
                for &b in trimmed {
                    acc = (acc << u8::BITS) | u32::from(b);
                }
                path_len = Some(acc);
            }
            _ => return absent,
        }
    }
    BasicConstraints {
        ca,
        path_len,
        critical: meta.critical,
        present: true,
    }
}
