// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CardAccess, CardAccessError, INTEGER_PAD_OCTET, INTEGER_SIGN_BIT, INTEGER_SIGN_EXTENSION_OCTET,
    PACE_ECDH_GM_AES_256_OID, PACE_ECDH_IM_AES_256_OID, PACE_INFO_VERSION, PaceDomain, PaceInfo,
    PaceMapping, UnvalidatedCardAccess,
};
use refineid_ber::{BerEncoder, BerTag, Integer, Oid, Sequence, Set};

/// A one-byte tag of a universal-class ASN.1 type.
fn tag(marker: u16) -> u8 {
    u8::try_from(marker).expect("universal tags fit one octet")
}

/// DER object identifier body for
/// `id-PACE-ECDH-CAM-AES-CBC-CMAC-256` (OID 0.4.0.127.0.7.2.2.4.6.4,
/// BSI TR-03110-3 section A.1.1.1), the citizen card's second entry.
const PACE_ECDH_CAM_AES_256_OID: [u8; super::PACE_PROTOCOL_OID_LEN] =
    [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x06, 0x04];

/// A deprecated `PACEInfo` version.
const PACE_INFO_VERSION_ONE: u8 = 1;
/// A table 4 identifier this crate does not implement:
/// brainpoolP256r1.
const PARAMETER_ID_BRAINPOOL_P256_R1: u8 = 13;

/// A `PACEInfo` SEQUENCE: the protocol, the version, and the
/// optional parameter identifier, each assembled from named tags.
pub(crate) fn pace_info(protocol: &[u8], version: u8, parameter_id: Option<u8>) -> Vec<u8> {
    let mut fields = BerEncoder::default();
    fields.push_tlv(tag(Oid::TAG), protocol).expect("encodes");
    fields
        .push_tlv(tag(Integer::TAG), &[version])
        .expect("encodes");
    if let Some(id) = parameter_id {
        fields.push_tlv(tag(Integer::TAG), &[id]).expect("encodes");
    }
    refineid_ber::tlv(tag(Sequence::TAG), &fields.finish()).expect("encodes")
}

/// EF.CardAccess: the SET of the given `SecurityInfo` encodings.
pub(crate) fn card_access_file(infos: &[Vec<u8>]) -> Vec<u8> {
    refineid_ber::tlv(tag(Set::TAG), &infos.concat()).expect("encodes")
}

/// The organizational card's EF.CardAccess: generic and integrated
/// mapping over NIST P-256 and NIST P-384 (FINEID S4-2 v4.0 section
/// 6).
pub(crate) fn organizational_card_access() -> Vec<u8> {
    card_access_file(&[
        pace_info(
            &PACE_ECDH_GM_AES_256_OID,
            PACE_INFO_VERSION,
            Some(PaceDomain::NistP256.parameter_id()),
        ),
        pace_info(
            &PACE_ECDH_GM_AES_256_OID,
            PACE_INFO_VERSION,
            Some(PaceDomain::NistP384.parameter_id()),
        ),
        pace_info(
            &PACE_ECDH_IM_AES_256_OID,
            PACE_INFO_VERSION,
            Some(PaceDomain::NistP256.parameter_id()),
        ),
        pace_info(
            &PACE_ECDH_IM_AES_256_OID,
            PACE_INFO_VERSION,
            Some(PaceDomain::NistP384.parameter_id()),
        ),
    ])
}

/// The citizen card's EF.CardAccess: generic and chip-authentication
/// mapping over brainpoolP384r1 (FINEID S4-1 v4.2 section 3.2).
pub(crate) fn citizen_card_access() -> Vec<u8> {
    card_access_file(&[
        pace_info(
            &PACE_ECDH_GM_AES_256_OID,
            PACE_INFO_VERSION,
            Some(PaceDomain::BrainpoolP384r1.parameter_id()),
        ),
        pace_info(
            &PACE_ECDH_CAM_AES_256_OID,
            PACE_INFO_VERSION,
            Some(PaceDomain::BrainpoolP384r1.parameter_id()),
        ),
    ])
}

fn parse(bytes: Vec<u8>) -> Result<CardAccess, CardAccessError> {
    CardAccess::parse(UnvalidatedCardAccess::from_card_bytes(bytes))
}

#[test]
fn the_organizational_set_parses_to_four_suites_and_picks_p384() {
    let access = parse(organizational_card_access()).expect("parses");
    let suites: Vec<(PaceMapping, PaceDomain)> = access
        .pace_infos()
        .iter()
        .map(|info| (info.mapping(), info.domain()))
        .collect();
    assert_eq!(
        suites,
        vec![
            (PaceMapping::Generic, PaceDomain::NistP256),
            (PaceMapping::Generic, PaceDomain::NistP384),
            (PaceMapping::Integrated, PaceDomain::NistP256),
            (PaceMapping::Integrated, PaceDomain::NistP384),
        ]
    );
    assert_eq!(
        access.generic_mapping_suite(),
        Some(PaceInfo {
            mapping: PaceMapping::Generic,
            domain: PaceDomain::NistP384
        })
    );
}

#[test]
fn the_organizational_file_is_eighty_two_bytes() {
    /// The size of the organizational card's EF.CardAccess as read.
    const ORGANIZATIONAL_FILE_LEN: usize = 82;
    assert_eq!(organizational_card_access().len(), ORGANIZATIONAL_FILE_LEN);
}

#[test]
fn the_citizen_set_keeps_generic_mapping_and_skips_chip_authentication_mapping() {
    let access = parse(citizen_card_access()).expect("parses");
    let expected = PaceInfo {
        mapping: PaceMapping::Generic,
        domain: PaceDomain::BrainpoolP384r1,
    };
    assert_eq!(access.pace_infos(), &[expected]);
    assert_eq!(access.generic_mapping_suite(), Some(expected));
}

#[test]
fn p256_alone_is_picked_when_nothing_stronger_is_listed() {
    let access = parse(card_access_file(&[pace_info(
        &PACE_ECDH_GM_AES_256_OID,
        PACE_INFO_VERSION,
        Some(PaceDomain::NistP256.parameter_id()),
    )]))
    .expect("parses");
    assert_eq!(
        access.generic_mapping_suite().map(PaceInfo::domain),
        Some(PaceDomain::NistP256)
    );
}

#[test]
fn integrated_mapping_alone_offers_no_generic_suite() {
    let access = parse(card_access_file(&[pace_info(
        &PACE_ECDH_IM_AES_256_OID,
        PACE_INFO_VERSION,
        Some(PaceDomain::NistP384.parameter_id()),
    )]))
    .expect("parses");
    assert_eq!(access.generic_mapping_suite(), None);
}

#[test]
fn unimplemented_entries_are_skipped() {
    let access = parse(card_access_file(&[
        pace_info(
            &PACE_ECDH_GM_AES_256_OID,
            PACE_INFO_VERSION_ONE,
            Some(PaceDomain::NistP384.parameter_id()),
        ),
        pace_info(&PACE_ECDH_GM_AES_256_OID, PACE_INFO_VERSION, None),
        pace_info(
            &PACE_ECDH_GM_AES_256_OID,
            PACE_INFO_VERSION,
            Some(PARAMETER_ID_BRAINPOOL_P256_R1),
        ),
    ]))
    .expect("parses");
    assert!(access.pace_infos().is_empty());
    assert_eq!(access.generic_mapping_suite(), None);
}

#[test]
fn trailing_bytes_after_the_set_are_refused() {
    let mut bytes = citizen_card_access();
    bytes.push(INTEGER_PAD_OCTET);
    assert_eq!(parse(bytes), Err(CardAccessError::NotSecurityInfos));
}

#[test]
fn another_outer_tag_is_refused() {
    let sequence = refineid_ber::tlv(tag(Sequence::TAG), &citizen_card_access()).expect("encodes");
    assert_eq!(parse(sequence), Err(CardAccessError::NotSecurityInfos));
    assert_eq!(parse(Vec::new()), Err(CardAccessError::NotSecurityInfos));
}

#[test]
fn a_security_info_that_is_not_a_sequence_is_refused() {
    let oid = refineid_ber::tlv(tag(Oid::TAG), &PACE_ECDH_GM_AES_256_OID).expect("encodes");
    assert_eq!(
        parse(card_access_file(&[oid])),
        Err(CardAccessError::MalformedSecurityInfo)
    );
    let empty = refineid_ber::tlv(tag(Sequence::TAG), &[]).expect("encodes");
    assert_eq!(
        parse(card_access_file(&[empty])),
        Err(CardAccessError::MalformedSecurityInfo)
    );
}

#[test]
fn a_pace_info_without_a_version_or_with_extra_fields_is_refused() {
    let protocol_only = refineid_ber::tlv(
        tag(Sequence::TAG),
        &refineid_ber::tlv(tag(Oid::TAG), &PACE_ECDH_GM_AES_256_OID).expect("encodes"),
    )
    .expect("encodes");
    assert_eq!(
        parse(card_access_file(&[protocol_only])),
        Err(CardAccessError::MalformedPaceInfo)
    );

    let mut extra = BerEncoder::default();
    extra
        .push_tlv(tag(Oid::TAG), &PACE_ECDH_GM_AES_256_OID)
        .expect("encodes");
    extra
        .push_tlv(tag(Integer::TAG), &[PACE_INFO_VERSION])
        .expect("encodes");
    extra
        .push_tlv(tag(Integer::TAG), &[PaceDomain::NistP384.parameter_id()])
        .expect("encodes");
    extra
        .push_tlv(tag(Integer::TAG), &[PACE_INFO_VERSION])
        .expect("encodes");
    let extra = refineid_ber::tlv(tag(Sequence::TAG), &extra.finish()).expect("encodes");
    assert_eq!(
        parse(card_access_file(&[extra])),
        Err(CardAccessError::MalformedPaceInfo)
    );
}

#[test]
fn a_non_minimal_integer_is_refused() {
    let mut fields = BerEncoder::default();
    fields
        .push_tlv(tag(Oid::TAG), &PACE_ECDH_GM_AES_256_OID)
        .expect("encodes");
    fields
        .push_tlv(tag(Integer::TAG), &[INTEGER_PAD_OCTET, PACE_INFO_VERSION])
        .expect("encodes");
    let info = refineid_ber::tlv(tag(Sequence::TAG), &fields.finish()).expect("encodes");
    assert_eq!(
        parse(card_access_file(&[info])),
        Err(CardAccessError::MalformedPaceInfo)
    );
}

#[test]
fn a_non_minimal_negative_integer_is_refused() {
    let mut fields = BerEncoder::default();
    fields
        .push_tlv(tag(Oid::TAG), &PACE_ECDH_GM_AES_256_OID)
        .expect("encodes");
    fields
        .push_tlv(
            tag(Integer::TAG),
            &[INTEGER_SIGN_EXTENSION_OCTET, INTEGER_SIGN_BIT],
        )
        .expect("encodes");
    let info = refineid_ber::tlv(tag(Sequence::TAG), &fields.finish()).expect("encodes");
    assert_eq!(
        parse(card_access_file(&[info])),
        Err(CardAccessError::MalformedPaceInfo)
    );
}

#[test]
fn a_padded_large_parameter_id_names_no_domain() {
    let mut fields = BerEncoder::default();
    fields
        .push_tlv(tag(Oid::TAG), &PACE_ECDH_GM_AES_256_OID)
        .expect("encodes");
    fields
        .push_tlv(tag(Integer::TAG), &[PACE_INFO_VERSION])
        .expect("encodes");
    fields
        .push_tlv(tag(Integer::TAG), &[INTEGER_PAD_OCTET, INTEGER_SIGN_BIT])
        .expect("encodes");
    let info = refineid_ber::tlv(tag(Sequence::TAG), &fields.finish()).expect("encodes");
    let access = parse(card_access_file(&[info])).expect("parses");
    assert!(access.pace_infos().is_empty());
}
