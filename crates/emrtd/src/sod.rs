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

const BITS_PER_BYTE: u32 = 8;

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
                unwrap_content_info(outer.value())?
            }
            <Sequence as BerTag>::TAG => {
                let outer = BerTlv::<Sequence>::parse(input)?;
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
    let sd = BerTlv::<Sequence>::parse(explicit.value())?;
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
            Some(octets.value())
        }
        None => None,
    };

    let mut certificates_der = Vec::new();
    let mut saw_signer_infos = false;
    for next in it {
        let item = next?;
        if item.tag() == <ContextExplicit0 as BerTag>::TAG && !saw_signer_infos {
            certificates_der = collect_certificates(item.value())?;
        } else if item.tag() == <ContextImplicit1 as BerTag>::TAG && !saw_signer_infos {
            // Optional crls SET; skipped for structural SOD extraction.
        } else if item.tag() == <Set as BerTag>::TAG {
            saw_signer_infos = true;
        } else {
            return Err(SodError::UnexpectedStructure(
                "unexpected element in SignedData",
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
        let mut it = BerTlvIter::new(outer.value());
        let _version = it.next().ok_or(SodError::UnexpectedStructure(
            "LDSSecurityObject missing version",
        ))??;
        let hash_alg_seq = it
            .next()
            .ok_or(SodError::UnexpectedStructure(
                "LDSSecurityObject missing hashAlgorithm",
            ))??
            .expect::<Sequence>()
            .or(Err(SodError::UnexpectedStructure(
                "hashAlgorithm not SEQUENCE",
            )))?;
        let hash_oid_tlv = BerTlv::<Oid>::parse(hash_alg_seq.value()).or(Err(
            SodError::UnexpectedStructure("hashAlgorithm OID missing"),
        ))?;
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
        let mut data_group_hashes = Vec::new();
        for dg in BerTlvIter::new(dgh_seq.value()) {
            let Ok(dg) = dg?.expect::<Sequence>() else {
                continue;
            };
            let mut dit = BerTlvIter::new(dg.value());
            let num_tlv = dit
                .next()
                .ok_or(SodError::UnexpectedStructure("DG hash missing number"))??;
            let Ok(num_tlv) = num_tlv.expect::<Integer>() else {
                continue;
            };
            let mut num = 0_u32;
            for &b in num_tlv.value() {
                num = num.wrapping_shl(BITS_PER_BYTE) | u32::from(b);
            }
            let hash_tlv = dit.next().ok_or(SodError::UnexpectedStructure(
                "DG hash missing OCTET STRING",
            ))??;
            let Ok(hash_tlv) = hash_tlv.expect::<OctetString>() else {
                continue;
            };
            data_group_hashes.push((num, hash_tlv.value()));
        }
        Ok(Self {
            hash_algorithm,
            data_group_hashes,
        })
    }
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
}
