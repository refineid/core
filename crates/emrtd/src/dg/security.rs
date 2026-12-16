// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Parsers for security data groups: `EF.DG14` (`SecurityInfos`) and
//! `EF.DG15` (Active Authentication `SubjectPublicKeyInfo`).

use refineid_ber::{BerError, BerTag, BerTlv, BerTlvIter, Integer, Oid, Sequence, Set};
use refineid_cms::x509::SpkiDer;

#[derive(Debug, Clone, Copy)]
struct Dg14Wrapper;
impl BerTag for Dg14Wrapper {
    const TAG: u16 = 0x6E;
}

#[derive(Debug, Clone, Copy)]
struct Dg15Wrapper;
impl BerTag for Dg15Wrapper {
    const TAG: u16 = 0x6F;
}

const BSI_OID_PREFIX_LEN: usize = 8;
const OID_PREFIX_CA: [u8; BSI_OID_PREFIX_LEN] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03];
const OID_PREFIX_PK: [u8; BSI_OID_PREFIX_LEN] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x01];
const OID_PREFIX_TA: [u8; BSI_OID_PREFIX_LEN] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02];
const OID_PREFIX_PACE: [u8; BSI_OID_PREFIX_LEN] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04];

const OID_CA_FAMILY_DH: u8 = 0x01;
const OID_CA_FAMILY_ECDH: u8 = 0x02;
const OID_CA_CIPHER_3DES: u8 = 0x01;
const OID_CA_CIPHER_AES_128: u8 = 0x02;
const OID_CA_CIPHER_AES_192: u8 = 0x03;
const OID_CA_CIPHER_AES_256: u8 = 0x04;
const CA_ECDH_AES256_LABEL: &str = "id-CA-ECDH-AES-CBC-CMAC-256";
const SEQUENCE_TAG_BYTE: u8 = 0x30;
const BITS_PER_BYTE: u32 = 8;

/// One `SecurityInfo` entry recognized from `EF.DG14`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dg14SecurityInfo {
    /// Chip Authentication protocol info (`id-CA-*`).
    ChipAuthenticationInfo {
        /// Human-readable protocol name.
        protocol_label: &'static str,
        /// Raw DER OID body bytes.
        oid: Vec<u8>,
        /// Optional protocol version integer.
        version: Option<u32>,
    },
    /// Chip Authentication public key info (`id-PK-*`).
    ChipAuthenticationPublicKeyInfo {
        /// Raw DER OID body bytes.
        oid: Vec<u8>,
        /// Standalone `SubjectPublicKeyInfo` DER sequence bytes.
        spki_der: Vec<u8>,
    },
    /// Terminal Authentication protocol info (`id-TA-*`).
    TerminalAuthenticationInfo {
        /// Raw DER OID body bytes.
        oid: Vec<u8>,
    },
    /// PACE protocol info (`id-PACE-*`).
    PaceInfo {
        /// Raw DER OID body bytes.
        oid: Vec<u8>,
    },
    /// Unrecognized `SecurityInfo` entry.
    Other {
        /// Raw DER OID body bytes.
        oid: Vec<u8>,
    },
}

/// Validated `EF.DG14` wire bytes (`[APPLICATION 14]` wrapping `SET OF SecurityInfo`).
#[derive(Debug, Clone, Copy)]
pub struct Dg14Bytes<'a> {
    security_infos_set: BerTlv<'a, Set>,
}

impl<'a> TryFrom<&'a [u8]> for Dg14Bytes<'a> {
    type Error = BerError;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let outer = BerTlv::<Dg14Wrapper>::parse(bytes)?;
        let security_infos_set = BerTlv::<Set>::parse(outer.value())?;
        Ok(Self { security_infos_set })
    }
}

/// Parse `EF.DG14` into its [`Dg14SecurityInfo`] entries.
#[must_use]
pub fn parse_dg14(dg14: Dg14Bytes<'_>) -> Vec<Dg14SecurityInfo> {
    let mut out = Vec::new();
    for entry in BerTlvIter::new(dg14.security_infos_set.value()) {
        let Ok(any) = entry else { break };
        let Ok(seq) = any.expect::<Sequence>() else {
            continue;
        };
        let mut inner = BerTlvIter::new(seq.value());
        let Some(Ok(oid_any)) = inner.next() else {
            continue;
        };
        let Ok(oid_tlv) = oid_any.expect::<Oid>() else {
            continue;
        };
        out.push(classify_dg14_entry(oid_tlv.value(), &mut inner));
    }
    out
}

fn classify_dg14_entry(oid: &[u8], rest: &mut BerTlvIter<'_>) -> Dg14SecurityInfo {
    if let Some(tail) = oid.strip_prefix(&OID_PREFIX_CA)
        && let [family, cipher, ..] = *tail
    {
        let protocol_label = match (family, cipher) {
            (OID_CA_FAMILY_ECDH, OID_CA_CIPHER_3DES) => "id-CA-ECDH-3DES-CBC-CBC",
            (OID_CA_FAMILY_ECDH, OID_CA_CIPHER_AES_128) => "id-CA-ECDH-AES-CBC-CMAC-128",
            (OID_CA_FAMILY_ECDH, OID_CA_CIPHER_AES_192) => "id-CA-ECDH-AES-CBC-CMAC-192",
            (OID_CA_FAMILY_ECDH, OID_CA_CIPHER_AES_256) => CA_ECDH_AES256_LABEL,
            (OID_CA_FAMILY_DH, OID_CA_CIPHER_3DES) => "id-CA-DH-3DES-CBC-CBC",
            (OID_CA_FAMILY_DH, OID_CA_CIPHER_AES_128) => "id-CA-DH-AES-CBC-CMAC-128",
            (OID_CA_FAMILY_DH, OID_CA_CIPHER_AES_192) => "id-CA-DH-AES-CBC-CMAC-192",
            (OID_CA_FAMILY_DH, OID_CA_CIPHER_AES_256) => "id-CA-DH-AES-CBC-CMAC-256",
            _ => "id-CA-?",
        };
        let version = read_u32_integer(rest);
        return Dg14SecurityInfo::ChipAuthenticationInfo {
            protocol_label,
            oid: oid.to_vec(),
            version,
        };
    }
    if oid.starts_with(&OID_PREFIX_PK) {
        let spki_der = rest
            .next()
            .and_then(Result::ok)
            .and_then(|item| item.expect::<Sequence>().ok())
            .and_then(|seq| refineid_ber::tlv(SEQUENCE_TAG_BYTE, seq.value()).ok())
            .unwrap_or_default();
        return Dg14SecurityInfo::ChipAuthenticationPublicKeyInfo {
            oid: oid.to_vec(),
            spki_der,
        };
    }
    if oid.starts_with(&OID_PREFIX_TA) {
        return Dg14SecurityInfo::TerminalAuthenticationInfo { oid: oid.to_vec() };
    }
    if oid.starts_with(&OID_PREFIX_PACE) {
        return Dg14SecurityInfo::PaceInfo { oid: oid.to_vec() };
    }
    Dg14SecurityInfo::Other { oid: oid.to_vec() }
}

fn read_u32_integer(it: &mut BerTlvIter<'_>) -> Option<u32> {
    let tlv = it.next()?.ok()?.expect::<Integer>().ok()?;
    let mut value = 0_u32;
    for &b in tlv.value() {
        value = value
            .checked_shl(BITS_PER_BYTE)?
            .checked_add(u32::from(b))?;
    }
    Some(value)
}

/// Select the supported `id-CA-ECDH-AES-CBC-CMAC-256` protocol entry and
/// matching public-key bit-string bytes from parsed DG14 entries.
#[must_use]
pub fn pick_ca_ecdh_aes256_inputs(
    entries: &[Dg14SecurityInfo],
) -> Option<(&[u8], &'static str, Vec<u8>)> {
    let (proto_oid, proto_label) = entries.iter().find_map(|entry| match entry {
        Dg14SecurityInfo::ChipAuthenticationInfo {
            protocol_label,
            oid,
            ..
        } if *protocol_label == CA_ECDH_AES256_LABEL => Some((oid.as_slice(), *protocol_label)),
        _ => None,
    })?;
    let point_bytes = entries.iter().find_map(|entry| match entry {
        Dg14SecurityInfo::ChipAuthenticationPublicKeyInfo { spki_der, .. } => {
            let spki = SpkiDer::try_from(spki_der.as_slice()).ok()?;
            Some(spki.subject_public_key_bits().to_vec())
        }
        _ => None,
    })?;
    Some((proto_oid, proto_label, point_bytes))
}

/// Validated `EF.DG15` wire bytes (`[APPLICATION 15]` wrapping an SPKI `SEQUENCE`).
#[derive(Debug, Clone, Copy)]
pub struct Dg15Bytes<'a> {
    spki_tlv_bytes: &'a [u8],
}

impl<'a> TryFrom<&'a [u8]> for Dg15Bytes<'a> {
    type Error = BerError;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let outer = BerTlv::<Dg15Wrapper>::parse(bytes)?;
        let first = outer.value().first().copied().unwrap_or(0);
        if u16::from(first) != <Sequence as BerTag>::TAG {
            return Err(BerError::UnexpectedTag {
                expected: <Sequence as BerTag>::TAG,
                got: u16::from(first),
            });
        }
        Ok(Self {
            spki_tlv_bytes: outer.value(),
        })
    }
}

/// Extract the owned `SubjectPublicKeyInfo` DER sequence from validated DG15.
#[must_use]
pub fn parse_dg15_spki(dg15: Dg15Bytes<'_>) -> Vec<u8> {
    dg15.spki_tlv_bytes.to_vec()
}
