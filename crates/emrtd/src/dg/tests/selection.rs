// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_cms::oid::OwnedOid;
use refineid_cms::testkit::{TestCurve, TestKey};

use super::super::{Dg14Bytes, Dg14SecurityInfo, parse_dg14, pick_ca_ecdh_aes256_inputs};
use super::security::{
    BIT_STRING_ZERO_UNUSED, CA_VERSION_1_BYTES, DG14_TAG, ID_CA_ECDH_AES256_OID, ID_PK_ECDH_OID,
    TAG_BIT_STRING, TAG_NULL, TAG_SET, int_tlv, oid_tlv, seq_tlv,
};

/// `rsaEncryption` OID content bytes (1.2.840.113549.1.1.1; RFC 8017 section A.1.1).
const ID_RSA_ENCRYPTION_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
/// `id-CA-ECDH-3DES-CBC-CBC` OID content bytes (BSI TR-03110-3 section A.1).
const ID_CA_ECDH_3DES_OID: &[u8] = &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x02, 0x01];

#[test]
fn dg14_pick_requires_ec_public_key_algorithm() {
    const SYNTHETIC_RSA_KEY_BITS: &[u8] = b"rsa-key-bits";

    let mut rsa_bit_string_body = vec![BIT_STRING_ZERO_UNUSED];
    rsa_bit_string_body.extend_from_slice(SYNTHETIC_RSA_KEY_BITS);
    let rsa_spki = seq_tlv(&[
        seq_tlv(&[
            oid_tlv(ID_RSA_ENCRYPTION_OID),
            refineid_ber::tlv(TAG_NULL, &[]).expect("null tlv"),
        ]),
        refineid_ber::tlv(TAG_BIT_STRING, &rsa_bit_string_body).expect("bit string"),
    ]);
    let pk_rsa = seq_tlv(&[oid_tlv(ID_PK_ECDH_OID), rsa_spki]);
    let ca_valid = seq_tlv(&[oid_tlv(ID_CA_ECDH_AES256_OID), int_tlv(CA_VERSION_1_BYTES)]);

    let set =
        refineid_ber::tlv(TAG_SET, &[ca_valid.clone(), pk_rsa.clone()].concat()).expect("set");
    let dg14_bytes = refineid_ber::tlv(DG14_TAG, &set).expect("dg14");
    let entries = parse_dg14(Dg14Bytes::try_from(dg14_bytes.as_slice()).expect("dg14 parses"));
    assert_eq!(pick_ca_ecdh_aes256_inputs(&entries), None);

    // Non-EC entry is skipped so a valid id-ecPublicKey entry after it still pairs.
    let ec_spki = TestKey::derive(TestCurve::P384, b"dg14-ec-after-rsa").spki();
    let pk_ec = seq_tlv(&[oid_tlv(ID_PK_ECDH_OID), ec_spki.clone()]);
    let set = refineid_ber::tlv(TAG_SET, &[ca_valid, pk_rsa, pk_ec].concat()).expect("set");
    let dg14_bytes = refineid_ber::tlv(DG14_TAG, &set).expect("dg14");
    let entries = parse_dg14(Dg14Bytes::try_from(dg14_bytes.as_slice()).expect("dg14 parses"));
    let inputs = pick_ca_ecdh_aes256_inputs(&entries).expect("selects id-ecPublicKey entry");
    let expected_point = refineid_cms::x509::SpkiDer::try_from(ec_spki.as_slice())
        .expect("valid test spki")
        .subject_public_key_bits()
        .to_vec();
    assert_eq!(inputs.public_key_point, expected_point);
}

#[test]
fn dg14_pick_rejects_ambiguous_key_ids_and_mismatched_protocol_oid() {
    /// Synthetic `keyId` for duplicate/multi-key ambiguity checks.
    const KEY_ID_ONE_BYTES: &[u8] = &[0x01];
    const KEY_ID_ONE: u32 = 1;

    let key_a = TestKey::derive(TestCurve::P384, b"dg14-ambig-a").spki();
    let key_b = TestKey::derive(TestCurve::P384, b"dg14-ambig-b").spki();

    // Two keys sharing the same explicit keyId are ambiguous.
    let ca_id1 = seq_tlv(&[
        oid_tlv(ID_CA_ECDH_AES256_OID),
        int_tlv(CA_VERSION_1_BYTES),
        int_tlv(KEY_ID_ONE_BYTES),
    ]);
    let pk_a_id1 = seq_tlv(&[
        oid_tlv(ID_PK_ECDH_OID),
        key_a.clone(),
        int_tlv(KEY_ID_ONE_BYTES),
    ]);
    let pk_b_id1 = seq_tlv(&[
        oid_tlv(ID_PK_ECDH_OID),
        key_b.clone(),
        int_tlv(KEY_ID_ONE_BYTES),
    ]);
    let dup_set = refineid_ber::tlv(
        TAG_SET,
        &[ca_id1.clone(), pk_a_id1.clone(), pk_b_id1].concat(),
    )
    .expect("set");
    let dup_entries = parse_dg14(
        Dg14Bytes::try_from(
            refineid_ber::tlv(DG14_TAG, &dup_set)
                .expect("dg14")
                .as_slice(),
        )
        .expect("dg14 parses"),
    );
    assert_eq!(pick_ca_ecdh_aes256_inputs(&dup_entries), None);

    // Anonymous keyId in a multi-key set is ambiguous, while unique keyId=1 still pairs.
    let ca_anon = seq_tlv(&[oid_tlv(ID_CA_ECDH_AES256_OID), int_tlv(CA_VERSION_1_BYTES)]);
    let pk_b_anon = seq_tlv(&[oid_tlv(ID_PK_ECDH_OID), key_b]);
    let mixed_set = refineid_ber::tlv(
        TAG_SET,
        &[ca_anon.clone(), pk_b_anon.clone(), pk_a_id1.clone()].concat(),
    )
    .expect("set");
    let mixed_entries = parse_dg14(
        Dg14Bytes::try_from(
            refineid_ber::tlv(DG14_TAG, &mixed_set)
                .expect("dg14")
                .as_slice(),
        )
        .expect("dg14 parses"),
    );
    assert_eq!(pick_ca_ecdh_aes256_inputs(&mixed_entries), None);

    let mixed_with_id1 =
        refineid_ber::tlv(TAG_SET, &[ca_anon, ca_id1, pk_b_anon, pk_a_id1].concat()).expect("set");
    let mixed_id1_entries = parse_dg14(
        Dg14Bytes::try_from(
            refineid_ber::tlv(DG14_TAG, &mixed_with_id1)
                .expect("dg14")
                .as_slice(),
        )
        .expect("dg14 parses"),
    );
    let selected = pick_ca_ecdh_aes256_inputs(&mixed_id1_entries)
        .expect("unique keyId=1 pairs despite anonymous sibling");
    assert_eq!(selected.key_id, Some(KEY_ID_ONE));

    // A forged ChipAuthenticationInfo carrying the AES-256 display label with a
    // different protocol OID is not selected.
    let pk_single = parse_dg14(
        Dg14Bytes::try_from(
            refineid_ber::tlv(
                DG14_TAG,
                &refineid_ber::tlv(TAG_SET, &seq_tlv(&[oid_tlv(ID_PK_ECDH_OID), key_a]))
                    .expect("set"),
            )
            .expect("dg14")
            .as_slice(),
        )
        .expect("dg14 parses"),
    );
    let mut forged = vec![Dg14SecurityInfo::ChipAuthenticationInfo {
        protocol_label: "id-CA-ECDH-AES-CBC-CMAC-256",
        oid: OwnedOid::new(ID_CA_ECDH_3DES_OID).expect("valid oid"),
        version: 1,
        key_id: None,
    }];
    forged.extend(pk_single);
    assert_eq!(pick_ca_ecdh_aes256_inputs(&forged), None);
}
