// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Parsers for security data groups: `EF.DG14` (`SecurityInfos`) and
//! `EF.DG15` (Active Authentication `SubjectPublicKeyInfo`).

use refineid_ber::{
    BerError, BerTag, BerTlv, BerTlvIter, BitString, Integer, OctetString, Oid, Sequence, Set,
};
use refineid_cms::oid::{Oid as CmsOid, OwnedOid};
use refineid_cms::x509::{OwnedSpki, X509Error};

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
/// `id-PK-ECDH` OID content bytes (BSI TR-03110-3 section A.1).
const OID_PK_ECDH: [u8; BSI_OID_PREFIX_LEN + 1] =
    [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x01, 0x02];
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
/// Base-128 subidentifier continuation bit (ITU-T X.690 section 8.19.2).
const OID_ARC_CONTINUATION_BIT: u8 = 0x80;
/// `id-ecPublicKey` OID content bytes (1.2.840.10045.2.1; RFC 5480 section 2.1.1).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// Explicit `ECParameters.version` value `ecpVer1` (ANSI X9.62 / SEC 1 section C.2;
/// BSI TR-03110-3 section A.1.1.3).
const ECP_VERSION_1: &[u8] = &[0x01];
/// Zero unused-bits leading octet for an octet-aligned DER `BIT STRING`
/// (ITU-T X.690 section 8.6.2.2).
const BIT_STRING_ZERO_UNUSED_BITS: u8 = 0x00;
const CA_ECDH_AES256_LABEL: &str = "id-CA-ECDH-AES-CBC-CMAC-256";
const BITS_PER_BYTE: u32 = 8;

/// Validated `SubjectPublicKeyInfo` extracted from an `EF.DG14`
/// `ChipAuthenticationPublicKeyInfo` entry (BSI TR-03110-3 section A.1.1.3).
///
/// Unlike PKIX X.509 certificates (RFC 5480 section 2.1.1), BSI TR-03110-3
/// Chip Authentication public keys commonly encode `id-ecPublicKey` with
/// explicit `ECParameters` domain parameters rather than a `namedCurve` OID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChipAuthPublicKey {
    algorithm_oid: OwnedOid,
    subject_public_key_bits: Vec<u8>,
}

impl ChipAuthPublicKey {
    /// Validate a `SubjectPublicKeyInfo` `SEQUENCE` from `EF.DG14`.
    fn from_spki_sequence(seq: BerTlv<'_, Sequence>) -> Option<Self> {
        let mut children = BerTlvIter::new(seq.value());
        let alg_seq = children.next()?.ok()?.expect::<Sequence>().ok()?;
        let key_bits_tlv = children.next()?.ok()?.expect::<BitString>().ok()?;
        if children.next().is_some() {
            return None;
        }

        let (&BIT_STRING_ZERO_UNUSED_BITS, key_bits) = key_bits_tlv.value().split_first()? else {
            return None;
        };
        if key_bits.is_empty() {
            return None;
        }

        let mut alg_children = BerTlvIter::new(alg_seq.value());
        let alg_oid_tlv = alg_children.next()?.ok()?.expect::<Oid>().ok()?;
        let algorithm_oid = OwnedOid::new(alg_oid_tlv.value()).ok()?;
        let params = alg_children.next().transpose().ok()?;
        if alg_children.next().is_some() {
            return None;
        }

        if algorithm_oid.as_bytes() == OID_EC_PUBLIC_KEY {
            let params = params?;
            if let Ok(curve_oid) = params.expect::<Oid>() {
                OwnedOid::new(curve_oid.value()).ok()?;
            } else if let Ok(explicit_params) = params.expect::<Sequence>() {
                validate_explicit_ec_parameters(explicit_params)?;
            } else {
                return None;
            }
        }

        Some(Self {
            algorithm_oid,
            subject_public_key_bits: key_bits.to_vec(),
        })
    }

    /// Validated `AlgorithmIdentifier.algorithm` OID.
    #[must_use]
    pub const fn algorithm_oid(&self) -> &OwnedOid {
        &self.algorithm_oid
    }

    /// Validated octet-aligned `subjectPublicKey` BIT STRING payload (unused-bits
    /// leading octet verified zero and stripped).
    #[must_use]
    pub fn subject_public_key_bits(&self) -> &[u8] {
        &self.subject_public_key_bits
    }
}

/// Validate explicit `ECParameters` per ANSI X9.62 / SEC 1 section C.2 and
/// BSI TR-03110-3 section A.1.1.3:
/// `SEQUENCE { version INTEGER(1), fieldID SEQUENCE, curve SEQUENCE, base OCTET STRING, order INTEGER, cofactor INTEGER OPTIONAL }`.
fn validate_explicit_ec_parameters(seq: BerTlv<'_, Sequence>) -> Option<()> {
    let mut fields = BerTlvIter::new(seq.value());
    let version = fields.next()?.ok()?.expect::<Integer>().ok()?;
    if version.value() != ECP_VERSION_1 {
        return None;
    }
    let _field_id = fields.next()?.ok()?.expect::<Sequence>().ok()?;
    let _curve = fields.next()?.ok()?.expect::<Sequence>().ok()?;
    let base = fields.next()?.ok()?.expect::<OctetString>().ok()?;
    if base.value().is_empty() {
        return None;
    }
    let order = fields.next()?.ok()?.expect::<Integer>().ok()?;
    if order.value().is_empty() {
        return None;
    }
    if let Some(cofactor_res) = fields.next() {
        let cofactor = cofactor_res.ok()?.expect::<Integer>().ok()?;
        if cofactor.value().is_empty() {
            return None;
        }
    }
    if fields.next().is_some() {
        return None;
    }
    Some(())
}

/// One `SecurityInfo` entry recognized from `EF.DG14`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dg14SecurityInfo {
    /// Chip Authentication protocol info (`id-CA-*`).
    ChipAuthenticationInfo {
        /// Human-readable protocol name.
        protocol_label: &'static str,
        /// Validated protocol OID.
        oid: OwnedOid,
        /// Optional protocol version integer.
        version: Option<u32>,
        /// Optional key identifier pairing this protocol with a
        /// [`Self::ChipAuthenticationPublicKeyInfo`] entry (BSI TR-03110-3
        /// section A.1.1.2).
        key_id: Option<u32>,
    },
    /// Chip Authentication public key info (`id-PK-*`).
    ChipAuthenticationPublicKeyInfo {
        /// Validated protocol OID.
        oid: OwnedOid,
        /// Validated Chip Authentication public key (`SubjectPublicKeyInfo`,
        /// supporting both `namedCurve` and BSI TR-03110-3 explicit `ECParameters`).
        public_key: ChipAuthPublicKey,
        /// Optional key identifier matching a [`Self::ChipAuthenticationInfo`]
        /// entry (BSI TR-03110-3 section A.1.1.3).
        key_id: Option<u32>,
    },
    /// Terminal Authentication protocol info (`id-TA-*`).
    TerminalAuthenticationInfo {
        /// Validated protocol OID.
        oid: OwnedOid,
    },
    /// PACE protocol info (`id-PACE-*`).
    PaceInfo {
        /// Validated protocol OID.
        oid: OwnedOid,
    },
    /// Unrecognized `SecurityInfo` entry.
    Other {
        /// Validated protocol OID.
        oid: OwnedOid,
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
        let outer = BerTlv::<Dg14Wrapper>::parse_exact(bytes)?;
        let security_infos_set = BerTlv::<Set>::parse_exact(outer.value())?;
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
        let Ok(oid) = OwnedOid::new(oid_tlv.value()) else {
            continue;
        };
        if let Some(entry) = classify_dg14_entry(oid, &mut inner) {
            out.push(entry);
        }
    }
    out
}

fn classify_dg14_entry(oid: OwnedOid, rest: &mut BerTlvIter<'_>) -> Option<Dg14SecurityInfo> {
    if let Some(tail) = oid.as_bytes().strip_prefix(&OID_PREFIX_CA)
        && let [family, cipher] = *tail
        && family < OID_ARC_CONTINUATION_BIT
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
        let key_id = read_u32_integer(rest);
        return Some(Dg14SecurityInfo::ChipAuthenticationInfo {
            protocol_label,
            oid,
            version,
            key_id,
        });
    }
    if oid.as_bytes().starts_with(&OID_PREFIX_PK) {
        let public_key = rest
            .next()
            .and_then(Result::ok)
            .and_then(|item| item.expect::<Sequence>().ok())
            .and_then(ChipAuthPublicKey::from_spki_sequence)?;
        let key_id = read_u32_integer(rest);
        return Some(Dg14SecurityInfo::ChipAuthenticationPublicKeyInfo {
            oid,
            public_key,
            key_id,
        });
    }
    if oid.as_bytes().starts_with(&OID_PREFIX_TA) {
        return Some(Dg14SecurityInfo::TerminalAuthenticationInfo { oid });
    }
    if oid.as_bytes().starts_with(&OID_PREFIX_PACE) {
        return Some(Dg14SecurityInfo::PaceInfo { oid });
    }
    Some(Dg14SecurityInfo::Other { oid })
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

/// Selected `id-CA-ECDH-AES-CBC-CMAC-256` protocol and matching public key
/// paired by optional BSI TR-03110-3 `keyId`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaEcdhAes256Inputs<'a> {
    /// Protocol OID (`id-CA-ECDH-AES-CBC-CMAC-256`).
    pub protocol_oid: CmsOid<'a>,
    /// Human-readable protocol name.
    pub protocol_label: &'static str,
    /// Octet-aligned uncompressed EC public point (`Q_PICC`).
    pub public_key_point: Vec<u8>,
    /// Optional `keyId` linking protocol and public key in `MSE:Set AT`.
    pub key_id: Option<u32>,
}

/// Select the supported `id-CA-ECDH-AES-CBC-CMAC-256` protocol entry and its
/// matching `id-PK-ECDH` public-key bit-string bytes from parsed DG14 entries.
///
/// When `keyId` is present on `ChipAuthenticationInfo`, pairs it with the
/// `ChipAuthenticationPublicKeyInfo` carrying the same `keyId` (BSI TR-03110-3
/// sections A.1.1.2 and A.1.1.3).
#[must_use]
pub fn pick_ca_ecdh_aes256_inputs(entries: &[Dg14SecurityInfo]) -> Option<CaEcdhAes256Inputs<'_>> {
    for entry in entries {
        let Dg14SecurityInfo::ChipAuthenticationInfo {
            protocol_label,
            oid,
            key_id,
            ..
        } = entry
        else {
            continue;
        };
        if *protocol_label != CA_ECDH_AES256_LABEL {
            continue;
        }
        let matching_key = entries.iter().find_map(|candidate| match candidate {
            Dg14SecurityInfo::ChipAuthenticationPublicKeyInfo {
                oid: pk_oid,
                public_key,
                key_id: pk_key_id,
            } if pk_oid.as_bytes() == OID_PK_ECDH && pk_key_id == key_id => {
                Some(public_key.subject_public_key_bits().to_vec())
            }
            _ => None,
        });
        if let Some(public_key_point) = matching_key {
            return Some(CaEcdhAes256Inputs {
                protocol_oid: oid.as_oid(),
                protocol_label,
                public_key_point,
                key_id: *key_id,
            });
        }
    }
    None
}

/// Validated `EF.DG15` wire bytes (`[APPLICATION 15]` wrapping an SPKI `SEQUENCE`).
#[derive(Debug, Clone, Copy)]
pub struct Dg15Bytes<'a> {
    spki_tlv_bytes: &'a [u8],
}

impl<'a> TryFrom<&'a [u8]> for Dg15Bytes<'a> {
    type Error = BerError;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let outer = BerTlv::<Dg15Wrapper>::parse_exact(bytes)?;
        let _spki = BerTlv::<Sequence>::parse_exact(outer.value())?;
        Ok(Self {
            spki_tlv_bytes: outer.value(),
        })
    }
}

/// Validate and extract the owned `SubjectPublicKeyInfo` from validated DG15.
///
/// # Errors
/// [`X509Error`] when the embedded sequence does not decode as a
/// `SubjectPublicKeyInfo`.
pub fn parse_dg15_spki(dg15: Dg15Bytes<'_>) -> Result<OwnedSpki, X509Error> {
    OwnedSpki::new(dg15.spki_tlv_bytes)
}
