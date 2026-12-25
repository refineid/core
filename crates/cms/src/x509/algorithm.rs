// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Signature / digest `AlgorithmIdentifier` parsing and RSA SPKI key extraction.

use super::error::X509Error;
use crate::oid::{Oid, known};
use crate::rsa::{RsaModulus, RsaPublicExponent, RsaPublicKey};

/// `OID_RSA_ENCRYPTION` constant.
pub(super) const OID_RSA_ENCRYPTION: Oid<'static> = known::RSA_ENCRYPTION;
/// `OID_SHA256_WITH_RSA` constant.
const OID_SHA256_WITH_RSA: Oid<'static> = known::SHA256_WITH_RSA;
/// `OID_SHA384_WITH_RSA` constant.
const OID_SHA384_WITH_RSA: Oid<'static> = known::SHA384_WITH_RSA;
/// `OID_SHA512_WITH_RSA` constant.
const OID_SHA512_WITH_RSA: Oid<'static> = known::SHA512_WITH_RSA;
/// `OID_ECDSA_SHA256` constant.
const OID_ECDSA_SHA256: Oid<'static> = known::ECDSA_WITH_SHA256;
/// `OID_ECDSA_SHA384` constant.
const OID_ECDSA_SHA384: Oid<'static> = known::ECDSA_WITH_SHA384;
/// `OID_ECDSA_SHA512` constant.
const OID_ECDSA_SHA512: Oid<'static> = known::ECDSA_WITH_SHA512;

/// Subset of `signatureAlgorithm` OIDs we know how to verify.
///
/// Constructed from a parsed OID via
/// [`SignatureAlgorithm::from_oid`]. Each named variant maps to
/// a single OID; unrecognised algorithms collapse to
/// [`SignatureAlgorithm::Other`] so the cert chain can still
/// report a meaningful error rather than panicking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// `sha256WithRSAEncryption` -- RSASSA-PKCS1-v1_5 over
    /// SHA-256 (OID `1.2.840.113549.1.1.11`). The DVV G3 / G4R
    /// chains use this.
    Sha256WithRsa,
    /// `sha384WithRSAEncryption` -- RSASSA-PKCS1-v1_5 over
    /// SHA-384 (OID `1.2.840.113549.1.1.12`).
    Sha384WithRsa,
    /// `sha512WithRSAEncryption` -- RSASSA-PKCS1-v1_5 over
    /// SHA-512 (OID `1.2.840.113549.1.1.13`).
    Sha512WithRsa,
    /// `ecdsa-with-SHA256` (OID `1.2.840.10045.4.3.2`).
    EcdsaWithSha256,
    /// `ecdsa-with-SHA384` (OID `1.2.840.10045.4.3.3`). FINEID
    /// G4E chains use this.
    EcdsaWithSha384,
    /// `ecdsa-with-SHA512` (OID `1.2.840.10045.4.3.4`).
    EcdsaWithSha512,
    /// Any OID this matcher doesn't recognise. Verification
    /// callers surface this as an "unsupported algorithm"
    /// error rather than attempting to verify.
    Other,
}

impl SignatureAlgorithm {
    /// Resolve a `signatureAlgorithm` OID body to its named
    /// variant. Returns [`SignatureAlgorithm::Other`] for any
    /// OID this matcher doesn't recognise.
    #[must_use]
    pub fn from_oid(oid: Oid<'_>) -> Self {
        match oid.as_bytes() {
            v if v == OID_SHA256_WITH_RSA => Self::Sha256WithRsa,
            v if v == OID_SHA384_WITH_RSA => Self::Sha384WithRsa,
            v if v == OID_SHA512_WITH_RSA => Self::Sha512WithRsa,
            v if v == OID_ECDSA_SHA256 => Self::EcdsaWithSha256,
            v if v == OID_ECDSA_SHA384 => Self::EcdsaWithSha384,
            v if v == OID_ECDSA_SHA512 => Self::EcdsaWithSha512,
            _ => Self::Other,
        }
    }

    /// Short human-readable label for the algorithm (e.g.
    /// `"sha256WithRSAEncryption"`). Used by diagnostic output
    /// in `card check` / `cert show`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sha256WithRsa => "sha256WithRSAEncryption",
            Self::Sha384WithRsa => "sha384WithRSAEncryption",
            Self::Sha512WithRsa => "sha512WithRSAEncryption",
            Self::EcdsaWithSha256 => "ecdsa-with-SHA256",
            Self::EcdsaWithSha384 => "ecdsa-with-SHA384",
            Self::EcdsaWithSha512 => "ecdsa-with-SHA512",
            Self::Other => "unrecognised",
        }
    }
}

/// Message-signature profiles used outside an X.509
/// `signatureAlgorithm` field.
///
/// `XMLDSig` identifies algorithms with URI strings rather than OIDs;
/// callers map a strictly allowed URI and parameter set to this enum
/// before asking a typed SPKI to verify the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageSignatureAlgorithm {
    /// RSA PKCS#1 v1.5 with SHA-256.
    RsaPkcs1Sha256,
    /// RSA PKCS#1 v1.5 with SHA-384.
    RsaPkcs1Sha384,
    /// RSA PKCS#1 v1.5 with SHA-512.
    RsaPkcs1Sha512,
    /// RSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt.
    RsaPssSha256,
    /// Raw-concatenation ECDSA with SHA-256.
    EcdsaSha256Raw,
    /// Raw-concatenation ECDSA with SHA-384.
    EcdsaSha384Raw,
    /// Raw-concatenation ECDSA with SHA-512.
    EcdsaSha512Raw,
}

/// `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent
/// INTEGER }` (RFC 8017 A.1.1) as the two canonical big-endian
/// magnitudes.
///
/// Written out rather than delegated to `pkcs1`, whose only released
/// version speaks the previous `der`. It is two INTEGERs, and the one
/// subtlety is theirs rather than ours: DER prepends a zero octet
/// when the top bit of the magnitude would otherwise read as a sign,
/// and PKCS#1 magnitudes carry no such octet. Stripping it here means
/// callers get what `try_from_pkcs1` expects.
pub(super) fn rsa_public_key_parts(der: &[u8]) -> Option<(&[u8], &[u8])> {
    use ::spki::der::asn1::AnyRef;
    use ::spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

    /// One INTEGER, as its magnitude.
    fn magnitude<'a>(reader: &mut SliceReader<'a>) -> Option<&'a [u8]> {
        const INTEGER_SIGN_OCTET: u8 = 0;
        const INTEGER_SIGN_BIT: u8 = 1 << (u8::BITS - 1);

        let any = AnyRef::from_der(reader.tlv_bytes().ok()?).ok()?;
        if any.tag() != Tag::Integer {
            return None;
        }
        match any.value() {
            // A positive DER INTEGER needs one sign octet exactly when
            // the magnitude starts with its sign bit set. Reject a
            // redundant sign octet instead of normalizing non-DER input.
            [INTEGER_SIGN_OCTET, first, rest @ ..] if first & INTEGER_SIGN_BIT != 0 => {
                let magnitude_len = rest.len().checked_add(1)?;
                any.value().get(1..=magnitude_len)
            }
            // No sign octet is valid only when the first magnitude bit
            // is clear. Empty, zero and negative INTEGERs are not RSA
            // public-key components.
            [first, ..] if *first != INTEGER_SIGN_OCTET && first & INTEGER_SIGN_BIT == 0 => {
                Some(any.value())
            }
            _ => None,
        }
    }

    let sequence = AnyRef::from_der(der).ok()?;
    if sequence.tag() != Tag::Sequence {
        return None;
    }
    let mut reader = SliceReader::new(sequence.value()).ok()?;
    let modulus = magnitude(&mut reader)?;
    let exponent = magnitude(&mut reader)?;
    reader.is_finished().then_some((modulus, exponent))
}

/// Parse an X.509/CRL/OCSP signature `AlgorithmIdentifier` (`SEQUENCE {
/// algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL }`), enforcing
/// RFC parameter rules for every supported signature algorithm:
///
/// - RSASSA-PKCS1-v1_5 (`sha256/384/512WithRSAEncryption`): parameters
///   must be `NULL` or absent (RFC 4055 / RFC 8017).
/// - ECDSA (`ecdsa-with-SHA256/384/512`): parameters must be absent
///   (RFC 5758 sec.3.2).
/// - Unrecognised OIDs: at most one well-formed parameter TLV, no
///   trailing fields.
///
/// # Errors
/// [`X509Error::UnexpectedStructure`] on wrong tag, malformed OID,
/// disallowed parameters, or trailing fields.
pub fn parse_signature_algorithm_identifier<'a>(
    der: &'a [u8],
    what: &'static str,
) -> Result<Oid<'a>, X509Error> {
    use ::spki::der::asn1::AnyRef;
    use ::spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

    let sig_alg = AnyRef::from_der(der).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    if sig_alg.tag() != Tag::Sequence {
        return Err(X509Error::UnexpectedStructure(
            "signatureAlgorithm not SEQUENCE",
        ));
    }
    let mut alg_reader = SliceReader::new(sig_alg.value())
        .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    let oid_tlv = alg_reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    let oid_any =
        AnyRef::from_der(oid_tlv).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    if oid_any.tag() != Tag::ObjectIdentifier {
        return Err(X509Error::UnexpectedStructure(
            "signatureAlgorithm OID not OBJECT IDENTIFIER",
        ));
    }
    let oid = Oid::new(oid_any.value()).or(Err(X509Error::UnexpectedStructure(what)))?;
    let parameters = if alg_reader.is_finished() {
        None
    } else {
        let param_tlv = alg_reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
        let param =
            AnyRef::from_der(param_tlv).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
        if !alg_reader.is_finished() {
            return Err(X509Error::UnexpectedStructure(
                "signatureAlgorithm trailing fields",
            ));
        }
        Some(param)
    };

    match SignatureAlgorithm::from_oid(oid) {
        SignatureAlgorithm::Sha256WithRsa
        | SignatureAlgorithm::Sha384WithRsa
        | SignatureAlgorithm::Sha512WithRsa => {
            if !is_null_or_absent_param(parameters) {
                return Err(X509Error::UnexpectedStructure(what));
            }
        }
        SignatureAlgorithm::EcdsaWithSha256
        | SignatureAlgorithm::EcdsaWithSha384
        | SignatureAlgorithm::EcdsaWithSha512 => {
            if parameters.is_some() {
                return Err(X509Error::UnexpectedStructure(what));
            }
        }
        SignatureAlgorithm::Other => {}
    }

    Ok(oid)
}

/// Parse a digest `AlgorithmIdentifier` (`SEQUENCE { algorithm OID,
/// parameters ANY OPTIONAL }`), requiring `NULL` or absent parameters
/// for SHA-1 and the SHA-2 family (RFC 5754 sec.2) and rejecting
/// trailing fields.
///
/// # Errors
/// [`X509Error::UnexpectedStructure`] on wrong tag, malformed OID,
/// disallowed parameters, or trailing fields.
pub fn parse_hash_algorithm_identifier<'a>(
    der: &'a [u8],
    what: &'static str,
) -> Result<Oid<'a>, X509Error> {
    use ::spki::der::asn1::AnyRef;
    use ::spki::der::{Decode as _, Reader as _, SliceReader, Tag, Tagged as _};

    let alg = AnyRef::from_der(der).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    if alg.tag() != Tag::Sequence {
        return Err(X509Error::UnexpectedStructure(what));
    }
    let mut alg_reader =
        SliceReader::new(alg.value()).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    let oid_tlv = alg_reader
        .tlv_bytes()
        .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    let oid_any =
        AnyRef::from_der(oid_tlv).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
    if oid_any.tag() != Tag::ObjectIdentifier {
        return Err(X509Error::UnexpectedStructure(what));
    }
    let oid = Oid::new(oid_any.value()).or(Err(X509Error::UnexpectedStructure(what)))?;
    let parameters = if alg_reader.is_finished() {
        None
    } else {
        let param_tlv = alg_reader
            .tlv_bytes()
            .map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
        let param =
            AnyRef::from_der(param_tlv).map_err(|_ignored| X509Error::UnexpectedStructure(what))?;
        if !alg_reader.is_finished() {
            return Err(X509Error::UnexpectedStructure(what));
        }
        Some(param)
    };
    if (oid == known::SHA1 || oid == known::SHA256 || oid == known::SHA384 || oid == known::SHA512)
        && !is_null_or_absent_param(parameters)
    {
        return Err(X509Error::UnexpectedStructure(what));
    }
    Ok(oid)
}

/// Whether an optional `AlgorithmIdentifier.parameters` field is absent
/// or an explicit DER `NULL` (`05 00`).
pub(super) fn is_null_or_absent_param(parameters: Option<::spki::der::asn1::AnyRef<'_>>) -> bool {
    use ::spki::der::{Tag, Tagged as _};
    match parameters {
        None => true,
        Some(param) => param.tag() == Tag::Null && param.value().is_empty(),
    }
}

/// Parse an RSA public key out of a `SubjectPublicKeyInfo` DER
/// blob. Returns `None` if the SPKI is not an RSA key or the
/// structure is malformed.
#[must_use]
pub fn extract_rsa_public_key(spki_der: &[u8]) -> Option<RsaPublicKey> {
    use ::spki::SubjectPublicKeyInfoRef;
    use ::spki::der::Decode as _;

    // Standards-based decode: `spki` for the envelope, the typed
    // The `SEQUENCE { modulus, exponent }`
    // inside the BIT STRING -- no hand-rolled BerTlv walk.
    let info = SubjectPublicKeyInfoRef::from_der(spki_der).ok()?;
    if info.algorithm.oid.as_bytes() != OID_RSA_ENCRYPTION
        || !is_null_or_absent_param(info.algorithm.parameters)
    {
        return None;
    }
    rsa_key_from_subject_public_key(info.subject_public_key)
}

/// Parse the narrowly restricted `id-RSASSA-PSS` SPKI currently used
/// by Germany's trusted-list signer.
///
/// An absent parameter field does not describe a reusable RSA-PSS
/// profile. The caller therefore exposes this key only for the fixed
/// SHA-256/MGF1-SHA-256/salt-32 XML method; ordinary RSA extraction
/// deliberately refuses it.
pub(super) fn extract_rsa_pss_public_key_with_absent_parameters(
    spki_der: &[u8],
) -> Option<RsaPublicKey> {
    use ::spki::SubjectPublicKeyInfoRef;
    use ::spki::der::Decode as _;

    let info = SubjectPublicKeyInfoRef::from_der(spki_der).ok()?;
    if info.algorithm.oid.as_bytes() != known::RSASSA_PSS || info.algorithm.parameters.is_some() {
        return None;
    }
    rsa_key_from_subject_public_key(info.subject_public_key)
}

fn rsa_key_from_subject_public_key(
    subject_public_key: ::spki::der::asn1::BitStringRef<'_>,
) -> Option<RsaPublicKey> {
    // RSA's DER RSAPublicKey is octet-aligned. `as_bytes`, unlike
    // `raw_bytes`, refuses a BIT STRING with declared unused bits.
    decode_rsa_components(subject_public_key.as_bytes()?)
}

impl super::SpkiDer<'_> {
    /// Refine the PKCS#1 components of an admitted rsaEncryption key.
    /// The SPKI envelope has already established the algorithm and octet alignment.
    #[must_use]
    pub fn rsa_public_key(&self) -> Option<RsaPublicKey> {
        match self.algorithm() {
            super::PublicKeyAlgorithm::Rsa { .. } => {
                decode_rsa_components(self.subject_public_key_bits())
            }
            super::PublicKeyAlgorithm::Ec(_) | super::PublicKeyAlgorithm::Other => None,
        }
    }
}

fn decode_rsa_components(bits: &[u8]) -> Option<RsaPublicKey> {
    let (modulus_bytes, exponent_bytes) = rsa_public_key_parts(bits)?;
    let modulus = RsaModulus::try_from_pkcs1(modulus_bytes).ok()?;
    let exponent = RsaPublicExponent::try_from_pkcs1(exponent_bytes).ok()?;
    Some(RsaPublicKey { modulus, exponent })
}
