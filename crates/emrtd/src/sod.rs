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

const MIN_DATA_GROUP_NUMBER: u8 = 1;
const MAX_DATA_GROUP_NUMBER: u8 = 16;
const SIGN_BIT_MASK: u8 = 0x80;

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
    pub data_group_hashes: Vec<(u32, &'a [u8])>,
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
        if item.tag() == <Sequence as BerTag>::TAG {
            let end = cursor.saturating_add(item.size());
            let cert_der = bytes
                .get(cursor..end)
                .ok_or(SodError::UnexpectedStructure("certificate truncated"))?;
            out.push(cert_der);
        }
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
            let bit = 1_u32 << num;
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
            if dit.next().is_some() {
                return Err(SodError::UnexpectedStructure(
                    "trailing elements in DataGroupHash",
                ));
            }
            data_group_hashes.push((u32::from(num), hash_tlv.value()));
        }
        Ok(Self {
            hash_algorithm,
            data_group_hashes,
        })
    }
}

/// Parses an ICAO Doc 9303 `DataGroupNumber ::= INTEGER (1..16)` without
/// accepting multi-byte integers that could wrap or alias.
fn parse_data_group_number(bytes: &[u8]) -> Result<u8, SodError> {
    let &[byte] = bytes else {
        return Err(SodError::UnexpectedStructure(
            "DG number out of range (expected single-byte 1..=16)",
        ));
    };
    if byte & SIGN_BIT_MASK != 0 || !(MIN_DATA_GROUP_NUMBER..=MAX_DATA_GROUP_NUMBER).contains(&byte)
    {
        return Err(SodError::UnexpectedStructure(
            "DG number out of range (expected 1..=16)",
        ));
    }
    Ok(byte)
}

#[cfg(test)]
mod tests {
    use refineid_cms::oid::known;
    use refineid_cms::signed_data::HashAlgorithm;

    use super::{EfSod, LdsSecurityObject};

    const TAG_SEQUENCE: u8 = 0x30;
    const TAG_SET: u8 = 0x31;
    const TAG_INTEGER: u8 = 0x02;
    const TAG_OCTET_STRING: u8 = 0x04;
    const TAG_OID: u8 = 0x06;
    const TAG_APP_23: u8 = 0x77;
    const TAG_EXPLICIT_0: u8 = 0xA0;
    const DG1_NUM: u8 = 1;
    const DG14_NUM: u8 = 14;
    const SAMPLE_HASH_BYTE: u8 = 0xAB;
    const SAMPLE_HASH_LEN: usize = 32;
    const CMS_SIGNED_DATA_V3: u8 = 3;
    const EXPECTED_DG_COUNT: usize = 2;

    #[test]
    fn parses_application_23_wrapped_sod_and_lds_inventory() {
        let dg1 = refineid_ber::tlv(
            TAG_SEQUENCE,
            [
                refineid_ber::tlv(TAG_INTEGER, [DG1_NUM]).expect("dg1 num"),
                refineid_ber::tlv(TAG_OCTET_STRING, [SAMPLE_HASH_BYTE; SAMPLE_HASH_LEN])
                    .expect("dg1 hash"),
            ]
            .concat(),
        )
        .expect("dg1");
        let dg14 = refineid_ber::tlv(
            TAG_SEQUENCE,
            [
                refineid_ber::tlv(TAG_INTEGER, [DG14_NUM]).expect("dg14 num"),
                refineid_ber::tlv(TAG_OCTET_STRING, [SAMPLE_HASH_BYTE; SAMPLE_HASH_LEN])
                    .expect("dg14 hash"),
            ]
            .concat(),
        )
        .expect("dg14");
        let lds = refineid_ber::tlv(
            TAG_SEQUENCE,
            [
                refineid_ber::tlv(TAG_INTEGER, [0_u8]).expect("lds ver"),
                refineid_ber::tlv(
                    TAG_SEQUENCE,
                    refineid_ber::tlv(TAG_OID, known::SHA256.as_bytes()).expect("sha256 oid"),
                )
                .expect("hash alg"),
                refineid_ber::tlv(TAG_SEQUENCE, [dg1, dg14].concat()).expect("dgh seq"),
            ]
            .concat(),
        )
        .expect("lds");

        let eci = refineid_ber::tlv(
            TAG_SEQUENCE,
            [
                refineid_ber::tlv(TAG_OID, known::SHA256.as_bytes()).expect("econtent oid"),
                refineid_ber::tlv(
                    TAG_EXPLICIT_0,
                    refineid_ber::tlv(TAG_OCTET_STRING, &lds).expect("econtent octets"),
                )
                .expect("econtent wrap"),
            ]
            .concat(),
        )
        .expect("eci");
        let sd = refineid_ber::tlv(
            TAG_SEQUENCE,
            [
                refineid_ber::tlv(TAG_INTEGER, [CMS_SIGNED_DATA_V3]).expect("sd ver"),
                refineid_ber::tlv(TAG_SET, []).expect("digest algs"),
                eci,
                refineid_ber::tlv(TAG_SET, []).expect("signer infos"),
            ]
            .concat(),
        )
        .expect("sd");
        let ci = refineid_ber::tlv(
            TAG_SEQUENCE,
            [
                refineid_ber::tlv(TAG_OID, known::SIGNED_DATA.as_bytes()).expect("sd oid"),
                refineid_ber::tlv(TAG_EXPLICIT_0, sd).expect("ci wrap"),
            ]
            .concat(),
        )
        .expect("ci");
        let sod_der = refineid_ber::tlv(TAG_APP_23, ci).expect("sod wrap");

        let sod = EfSod::parse(&sod_der).expect("parse EF.SOD");
        let parsed_lds =
            LdsSecurityObject::parse(sod.econtent_der.expect("eContent present")).expect("LDS");
        assert_eq!(parsed_lds.hash_algorithm, HashAlgorithm::Sha256);
        assert_eq!(parsed_lds.data_group_hashes.len(), EXPECTED_DG_COUNT);
        assert_eq!(parsed_lds.data_group_hashes[0].0, u32::from(DG1_NUM));
        assert_eq!(parsed_lds.data_group_hashes[1].0, u32::from(DG14_NUM));
    }

    fn make_dg_entry(num_bytes: &[u8]) -> Vec<u8> {
        refineid_ber::tlv(
            TAG_SEQUENCE,
            [
                refineid_ber::tlv(TAG_INTEGER, num_bytes).expect("dg num"),
                refineid_ber::tlv(TAG_OCTET_STRING, [SAMPLE_HASH_BYTE; SAMPLE_HASH_LEN])
                    .expect("dg hash"),
            ]
            .concat(),
        )
        .expect("dg entry")
    }

    fn make_lds(dgh_body: Vec<u8>) -> Vec<u8> {
        refineid_ber::tlv(
            TAG_SEQUENCE,
            [
                refineid_ber::tlv(TAG_INTEGER, [0_u8]).expect("lds ver"),
                refineid_ber::tlv(
                    TAG_SEQUENCE,
                    refineid_ber::tlv(TAG_OID, known::SHA256.as_bytes()).expect("sha256 oid"),
                )
                .expect("hash alg"),
                refineid_ber::tlv(TAG_SEQUENCE, dgh_body).expect("dgh seq"),
            ]
            .concat(),
        )
        .expect("lds")
    }

    const TRAILING_GARBAGE_BYTE: u8 = 0x00;
    const OUT_OF_RANGE_DG_HIGH: u8 = 17;
    const ALIASING_DG1_BYTES: &[u8] = &[0x01, 0x00, 0x00, 0x00, DG1_NUM];

    #[test]
    fn lds_rejects_trailing_bytes_duplicates_and_aliasing_dg_numbers() {
        let dg1 = make_dg_entry(&[DG1_NUM]);

        // Trailing byte after LDSSecurityObject SEQUENCE.
        let mut with_trailing = make_lds(dg1.clone());
        with_trailing.push(TRAILING_GARBAGE_BYTE);
        assert!(LdsSecurityObject::parse(&with_trailing).is_err());

        // Duplicate DG1 entry.
        let dup_lds = make_lds([dg1.clone(), dg1].concat());
        assert!(LdsSecurityObject::parse(&dup_lds).is_err());

        // Multi-byte DG integer that would alias DG1 under wrapping_shl.
        let aliasing = make_lds(make_dg_entry(ALIASING_DG1_BYTES));
        assert!(LdsSecurityObject::parse(&aliasing).is_err());

        // Out-of-range DG number (0 and 17).
        assert!(LdsSecurityObject::parse(&make_lds(make_dg_entry(&[0]))).is_err());
        assert!(
            LdsSecurityObject::parse(&make_lds(make_dg_entry(&[OUT_OF_RANGE_DG_HIGH]))).is_err()
        );

        // Non-SEQUENCE element inside dataGroupHashValues is rejected rather than skipped.
        let bogus = make_lds(refineid_ber::tlv(TAG_OCTET_STRING, [0_u8]).expect("bogus"));
        assert!(LdsSecurityObject::parse(&bogus).is_err());
    }

    #[test]
    fn sod_rejects_trailing_bytes_and_duplicate_signed_data_fields() {
        let eci = refineid_ber::tlv(
            TAG_SEQUENCE,
            refineid_ber::tlv(TAG_OID, known::SHA256.as_bytes()).expect("oid"),
        )
        .expect("eci");
        let sd_with_dup_signer_infos = refineid_ber::tlv(
            TAG_SEQUENCE,
            [
                refineid_ber::tlv(TAG_INTEGER, [CMS_SIGNED_DATA_V3]).expect("ver"),
                refineid_ber::tlv(TAG_SET, []).expect("algs"),
                eci.clone(),
                refineid_ber::tlv(TAG_SET, []).expect("si1"),
                refineid_ber::tlv(TAG_SET, []).expect("si2"),
            ]
            .concat(),
        )
        .expect("sd");
        assert!(EfSod::parse(&sd_with_dup_signer_infos).is_err());

        let mut sd_with_trailing = refineid_ber::tlv(
            TAG_SEQUENCE,
            [
                refineid_ber::tlv(TAG_INTEGER, [CMS_SIGNED_DATA_V3]).expect("ver"),
                refineid_ber::tlv(TAG_SET, []).expect("algs"),
                eci,
                refineid_ber::tlv(TAG_SET, []).expect("si"),
            ]
            .concat(),
        )
        .expect("sd");
        sd_with_trailing.push(TRAILING_GARBAGE_BYTE);
        assert!(EfSod::parse(&sd_with_trailing).is_err());
    }
}
