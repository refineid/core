// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Structural ICAO Doc 9303-10 `EF.SOD` (`[APPLICATION 23]`) and
//! `LDSSecurityObject` parser.
//!
//! Extracts the attached `LDSSecurityObject` (`eContent`), the embedded
//! Document Signer Certificates (`certificates`), and the data-group hash
//! inventory without restricting `SignerInfo` to algorithms verified locally
//! (real eMRTD `EF.SOD` files commonly carry `id-RSASSA-PSS` or Brainpool
//! ECDSA). No cryptographic passive authentication is performed here.

use core::fmt;

use refineid_ber::{
    BerError, BerTag, BerTlv, BerTlvAny, BerTlvIter, Integer, OctetString, Oid, Sequence, Set,
};
use refineid_cms::oid::known;
use refineid_cms::signed_data::HashAlgorithm;

/// `[APPLICATION 23]` outer wrapper tag of `EF.SOD` (ICAO Doc 9303-10 section
/// 4.6.2).
#[derive(Debug, Clone, Copy)]
struct EfSodWrapper;
impl BerTag for EfSodWrapper {
    const TAG: u16 = 0x77;
}

/// `[0]` constructed context-specific tag (`ContentInfo.content` and
/// `SignedData.certificates`).
#[derive(Debug, Clone, Copy)]
struct ContextExplicit0;
impl BerTag for ContextExplicit0 {
    const TAG: u16 = 0xA0;
}

/// `[1]` constructed context-specific tag (`SignedData.crls`).
#[derive(Debug, Clone, Copy)]
struct ContextImplicit1;
impl BerTag for ContextImplicit1 {
    const TAG: u16 = 0xA1;
}

mod data_group;
mod verify;
pub use data_group::DataGroupNumber;
pub use verify::{DataGroupHashStatus, SodHashVerification, verify_sod_hashes};

/// `id-ldsSecurityObject` OID content bytes (`2.23.136.1.1.1`; ICAO Doc
/// 9303-10 section 4.6.2).
const ID_LDS_SECURITY_OBJECT_OID: &[u8] = &[0x67, 0x81, 0x08, 0x01, 0x01, 0x01];

/// Error returned when decoding an eMRTD `EF.SOD` or `LDSSecurityObject`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SodError {
    /// Underlying BER-TLV decode failure.
    Ber(BerError),
    /// Structural ASN.1 shape mismatch.
    UnexpectedStructure(&'static str),
    /// `LDSSecurityObject.hashAlgorithm` is not a supported SHA-2 digest.
    UnsupportedDigestAlgorithm,
}

impl From<BerError> for SodError {
    fn from(err: BerError) -> Self {
        Self::Ber(err)
    }
}

impl fmt::Display for SodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ber(err) => write!(f, "SOD BER: {err}"),
            Self::UnexpectedStructure(detail) => write!(f, "SOD: {detail}"),
            Self::UnsupportedDigestAlgorithm => f.write_str("SOD: unsupported digest algorithm"),
        }
    }
}

impl core::error::Error for SodError {}

/// Structurally parsed view of an eMRTD `EF.SOD` CMS `SignedData`.
#[derive(Debug, Clone)]
pub struct EfSod<'a> {
    /// `EncapsulatedContentInfo.eContentType` OID bytes.
    pub econtent_type_oid: refineid_cms::oid::Oid<'a>,
    /// Attached `eContent` (`LDSSecurityObject` DER), when present.
    pub econtent_der: Option<&'a [u8]>,
    /// Embedded X.509 certificates (typically the Document Signer Certificate),
    /// each slice carrying the full certificate DER `SEQUENCE`.
    pub certificates_der: Vec<&'a [u8]>,
}

/// Parsed `LDSSecurityObject` (ICAO Doc 9303-10 section 4.6.2).
#[derive(Debug, Clone)]
pub struct LdsSecurityObject<'a> {
    /// Hash algorithm OID mapped to SHA-256, SHA-384, or SHA-512.
    pub hash_algorithm: HashAlgorithm,
    /// Per-data-group `(data_group_number, hash_bytes)` entries.
    pub data_group_hashes: Vec<(DataGroupNumber, &'a [u8])>,
}

impl<'a> EfSod<'a> {
    /// Parse an `EF.SOD` from raw DER bytes (accepting `[APPLICATION 23]`
    /// wrapped, `ContentInfo` wrapped, or bare `SignedData`).
    ///
    /// # Errors
    /// Returns [`SodError`] on malformed BER or CMS structure.
    pub fn parse(input: &'a [u8]) -> Result<Self, SodError> {
        let Some((&first, _)) = input.split_first() else {
            return Err(SodError::UnexpectedStructure("empty SOD input"));
        };
        let signed_data_body = match u16::from(first) {
            <EfSodWrapper as BerTag>::TAG => {
                let outer = BerTlv::<EfSodWrapper>::parse(input)?;
                if outer.size() != input.len() {
                    return Err(SodError::UnexpectedStructure(
                        "trailing bytes after EF.SOD wrapper",
                    ));
                }
                unwrap_content_info(outer.value())?
            }
            <Sequence as BerTag>::TAG => {
                let outer = BerTlv::<Sequence>::parse(input)?;
                if outer.size() != input.len() {
                    return Err(SodError::UnexpectedStructure(
                        "trailing bytes after EF.SOD SEQUENCE",
                    ));
                }
                let mut it = BerTlvIter::new(outer.value());
                let first_child = it.next().ok_or(SodError::UnexpectedStructure("empty"))??;
                if first_child.tag() == <Oid as BerTag>::TAG {
                    unwrap_content_info(input)?
                } else {
                    outer.value()
                }
            }
            _ => return Err(SodError::UnexpectedStructure("unknown SOD outer tag")),
        };
        parse_signed_data_body(signed_data_body)
    }
}

fn unwrap_content_info(input: &[u8]) -> Result<&[u8], SodError> {
    let ci = BerTlv::<Sequence>::parse(input)?;
    if ci.size() != input.len() {
        return Err(SodError::UnexpectedStructure(
            "trailing bytes after ContentInfo",
        ));
    }
    let mut it = BerTlvIter::new(ci.value());
    let oid = it
        .next()
        .ok_or(SodError::UnexpectedStructure(
            "ContentInfo missing contentType",
        ))??
        .expect::<Oid>()
        .or(Err(SodError::UnexpectedStructure(
            "ContentInfo contentType not OID",
        )))?;
    if oid.value() != known::SIGNED_DATA.as_bytes() {
        return Err(SodError::UnexpectedStructure(
            "ContentInfo contentType is not id-signedData",
        ));
    }
    let explicit = it
        .next()
        .ok_or(SodError::UnexpectedStructure("ContentInfo missing content"))??
        .expect::<ContextExplicit0>()
        .or(Err(SodError::UnexpectedStructure(
            "ContentInfo content not [0] EXPLICIT",
        )))?;
    if it.next().is_some() {
        return Err(SodError::UnexpectedStructure(
            "trailing elements in ContentInfo",
        ));
    }
    let sd = BerTlv::<Sequence>::parse(explicit.value())?;
    if sd.size() != explicit.value().len() {
        return Err(SodError::UnexpectedStructure(
            "trailing bytes after SignedData in ContentInfo",
        ));
    }
    Ok(sd.value())
}

fn parse_signed_data_body(body: &[u8]) -> Result<EfSod<'_>, SodError> {
    let mut it = BerTlvIter::new(body);
    let _version = it
        .next()
        .ok_or(SodError::UnexpectedStructure("SignedData missing version"))??
        .expect::<Integer>()
        .or(Err(SodError::UnexpectedStructure(
            "SignedData version not INTEGER",
        )))?;
    let _digest_algs = it
        .next()
        .ok_or(SodError::UnexpectedStructure(
            "SignedData missing digestAlgorithms",
        ))??
        .expect::<Set>()
        .or(Err(SodError::UnexpectedStructure(
            "SignedData digestAlgorithms not SET",
        )))?;
    let eci = it
        .next()
        .ok_or(SodError::UnexpectedStructure(
            "SignedData missing encapContentInfo",
        ))??
        .expect::<Sequence>()
        .or(Err(SodError::UnexpectedStructure(
            "SignedData encapContentInfo not SEQUENCE",
        )))?;

    let mut eci_it = BerTlvIter::new(eci.value());
    let oid_tlv = eci_it
        .next()
        .ok_or(SodError::UnexpectedStructure("eContentType missing"))??
        .expect::<Oid>()
        .or(Err(SodError::UnexpectedStructure("eContentType not OID")))?;
    let econtent_type_oid = refineid_cms::oid::Oid::new(oid_tlv.value())
        .or(Err(SodError::UnexpectedStructure("eContentType invalid")))?;
    if econtent_type_oid.as_bytes() != ID_LDS_SECURITY_OBJECT_OID {
        return Err(SodError::UnexpectedStructure(
            "eContentType is not id-ldsSecurityObject",
        ));
    }
    let econtent_der = match eci_it.next().transpose()? {
        Some(wrapped) => {
            let explicit =
                wrapped
                    .expect::<ContextExplicit0>()
                    .or(Err(SodError::UnexpectedStructure(
                        "eContent not [0] EXPLICIT",
                    )))?;
            let octets = BerTlv::<OctetString>::parse(explicit.value())?;
            if octets.size() != explicit.value().len() {
                return Err(SodError::UnexpectedStructure(
                    "trailing bytes after eContent OCTET STRING",
                ));
            }
            Some(octets.value())
        }
        None => None,
    };
    if eci_it.next().is_some() {
        return Err(SodError::UnexpectedStructure(
            "trailing elements in EncapsulatedContentInfo",
        ));
    }

    let mut certificates_der = Vec::new();
    let mut saw_certificates = false;
    let mut saw_crls = false;
    let mut saw_signer_infos = false;
    for next in it {
        let item = next?;
        if item.tag() == <ContextExplicit0 as BerTag>::TAG
            && !saw_certificates
            && !saw_crls
            && !saw_signer_infos
        {
            saw_certificates = true;
            certificates_der = collect_certificates(item.value())?;
        } else if item.tag() == <ContextImplicit1 as BerTag>::TAG && !saw_crls && !saw_signer_infos
        {
            // Optional crls SET; skipped for structural SOD extraction.
            saw_crls = true;
        } else if item.tag() == <Set as BerTag>::TAG && !saw_signer_infos {
            saw_signer_infos = true;
        } else {
            return Err(SodError::UnexpectedStructure(
                "unexpected or duplicate element in SignedData",
            ));
        }
    }
    if !saw_signer_infos {
        return Err(SodError::UnexpectedStructure(
            "SignedData missing signerInfos",
        ));
    }

    Ok(EfSod {
        econtent_type_oid,
        econtent_der,
        certificates_der,
    })
}

fn collect_certificates(bytes: &[u8]) -> Result<Vec<&[u8]>, SodError> {
    let mut out = Vec::new();
    let mut cursor = 0_usize;
    while cursor < bytes.len() {
        let tail = bytes
            .get(cursor..)
            .ok_or(SodError::UnexpectedStructure("certificate cursor invalid"))?;
        let item = BerTlvAny::parse(tail)?;
        if item.tag() != <Sequence as BerTag>::TAG {
            return Err(SodError::UnexpectedStructure(
                "certificate entry in SignedData.certificates is not SEQUENCE",
            ));
        }
        let end = cursor.saturating_add(item.size());
        let cert_der = bytes
            .get(cursor..end)
            .ok_or(SodError::UnexpectedStructure("certificate truncated"))?;
        out.push(cert_der);
        cursor = cursor.saturating_add(item.size());
    }
    Ok(out)
}

impl<'a> LdsSecurityObject<'a> {
    /// Parse `LDSSecurityObject` from the `econtent_der` slice of an [`EfSod`].
    ///
    /// # Errors
    /// Returns [`SodError`] on malformed BER or unsupported digest OID.
    pub fn parse(der: &'a [u8]) -> Result<Self, SodError> {
        let outer = BerTlv::<Sequence>::parse(der)?;
        if outer.size() != der.len() {
            return Err(SodError::UnexpectedStructure(
                "trailing bytes after LDSSecurityObject",
            ));
        }
        let mut it = BerTlvIter::new(outer.value());
        let _version = it
            .next()
            .ok_or(SodError::UnexpectedStructure(
                "LDSSecurityObject missing version",
            ))??
            .expect::<Integer>()
            .or(Err(SodError::UnexpectedStructure(
                "LDSSecurityObject version not INTEGER",
            )))?;
        let hash_alg_seq = it
            .next()
            .ok_or(SodError::UnexpectedStructure(
                "LDSSecurityObject missing hashAlgorithm",
            ))??
            .expect::<Sequence>()
            .or(Err(SodError::UnexpectedStructure(
                "hashAlgorithm not SEQUENCE",
            )))?;
        let mut alg_it = BerTlvIter::new(hash_alg_seq.value());
        let hash_oid_tlv = alg_it
            .next()
            .ok_or(SodError::UnexpectedStructure("hashAlgorithm OID missing"))??
            .expect::<Oid>()
            .or(Err(SodError::UnexpectedStructure(
                "hashAlgorithm OID not OID",
            )))?;
        // Optional AlgorithmIdentifier parameters (e.g. NULL); reject extras.
        let _alg_params = alg_it.next().transpose()?;
        if alg_it.next().is_some() {
            return Err(SodError::UnexpectedStructure(
                "trailing elements in hashAlgorithm",
            ));
        }
        let hash_oid = refineid_cms::oid::Oid::new(hash_oid_tlv.value()).or(Err(
            SodError::UnexpectedStructure("hashAlgorithm OID invalid"),
        ))?;
        let hash_algorithm =
            HashAlgorithm::from_oid(hash_oid).ok_or(SodError::UnsupportedDigestAlgorithm)?;
        let dgh_seq = it
            .next()
            .ok_or(SodError::UnexpectedStructure(
                "LDSSecurityObject missing dataGroupHashValues",
            ))??
            .expect::<Sequence>()
            .or(Err(SodError::UnexpectedStructure(
                "dataGroupHashValues not SEQUENCE",
            )))?;
        // Optional LDSVersionInfo SEQUENCE (ICAO Doc 9303-10 section 4.6.2).
        if let Some(version_info) = it.next().transpose()? {
            let _ = version_info
                .expect::<Sequence>()
                .or(Err(SodError::UnexpectedStructure(
                    "ldsVersionInfo not SEQUENCE",
                )))?;
        }
        if it.next().is_some() {
            return Err(SodError::UnexpectedStructure(
                "trailing elements in LDSSecurityObject",
            ));
        }
        let mut data_group_hashes = Vec::new();
        let mut seen_dgs = 0_u32;
        for dg in BerTlvIter::new(dgh_seq.value()) {
            let dg = dg?
                .expect::<Sequence>()
                .or(Err(SodError::UnexpectedStructure(
                    "DataGroupHash entry not SEQUENCE",
                )))?;
            let mut dit = BerTlvIter::new(dg.value());
            let num_tlv = dit
                .next()
                .ok_or(SodError::UnexpectedStructure("DG hash missing number"))??
                .expect::<Integer>()
                .or(Err(SodError::UnexpectedStructure(
                    "DG hash number not INTEGER",
                )))?;
            let num = parse_data_group_number(num_tlv.value())?;
            let bit = 1_u32 << num.as_u8();
            if seen_dgs & bit != 0 {
                return Err(SodError::UnexpectedStructure(
                    "duplicate data group number in LDSSecurityObject",
                ));
            }
            seen_dgs |= bit;
            let hash_tlv = dit
                .next()
                .ok_or(SodError::UnexpectedStructure(
                    "DG hash missing OCTET STRING",
                ))??
                .expect::<OctetString>()
                .or(Err(SodError::UnexpectedStructure(
                    "DG hash value not OCTET STRING",
                )))?;
            if hash_tlv.value().len() != hash_algorithm.digest_len() {
                return Err(SodError::UnexpectedStructure(
                    "DG hash length does not match hashAlgorithm",
                ));
            }
            if dit.next().is_some() {
                return Err(SodError::UnexpectedStructure(
                    "trailing elements in DataGroupHash",
                ));
            }
            data_group_hashes.push((num, hash_tlv.value()));
        }
        Ok(Self {
            hash_algorithm,
            data_group_hashes,
        })
    }
}

/// Parses an ICAO Doc 9303 `DataGroupNumber ::= INTEGER (1..16)` without
/// accepting multi-byte integers that could wrap or alias.
fn parse_data_group_number(bytes: &[u8]) -> Result<DataGroupNumber, SodError> {
    let &[byte] = bytes else {
        return Err(SodError::UnexpectedStructure(
            "DG number out of range (expected single-byte 1..=16)",
        ));
    };
    DataGroupNumber::from_u8(byte).ok_or(SodError::UnexpectedStructure(
        "DG number out of range (expected 1..=16)",
    ))
}

#[cfg(test)]
mod tests;
