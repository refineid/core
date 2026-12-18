// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Synthetic `EF.CardAccess` fixture for the organizational PACE card emulator.

use refineid_ber::{BerEncoder, BerTag, Integer, Oid, Sequence, Set};

use crate::card_access::{
    CardAccess, PACE_ECDH_GM_AES_256_OID, PACE_INFO_VERSION, PaceDomain, UnvalidatedCardAccess,
};

/// A one-byte tag of a universal-class ASN.1 type.
fn universal_tag(marker: u16) -> u8 {
    u8::try_from(marker).unwrap_or(u8::MAX)
}

/// The organizational card's EF.CardAccess reduced to the suite the
/// emulator runs: generic mapping over NIST P-384 (FINEID S4-2 v4.0
/// section 6).
///
/// # Panics
///
/// Never for this fixed fixture; a failure is a defect in the fixture.
#[must_use]
pub fn organizational_card_access() -> CardAccess {
    let mut fields = BerEncoder::default();
    fields
        .push_tlv(universal_tag(Oid::TAG), &PACE_ECDH_GM_AES_256_OID)
        .expect("the OID encodes");
    fields
        .push_tlv(universal_tag(Integer::TAG), &[PACE_INFO_VERSION])
        .expect("the version encodes");
    fields
        .push_tlv(
            universal_tag(Integer::TAG),
            &[PaceDomain::NistP384.parameter_id()],
        )
        .expect("the parameter encodes");
    let info = refineid_ber::tlv(universal_tag(Sequence::TAG), &fields.finish())
        .expect("PACEInfo encodes");
    let file = refineid_ber::tlv(universal_tag(Set::TAG), &info).expect("the SET encodes");
    CardAccess::parse(UnvalidatedCardAccess::from_card_bytes(file)).expect("the fixture parses")
}
