// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CRDO_ALG_REF, CRDO_KEY_REF, CRDO_VALUE_LEN, DECIPHER_PADDING_INDICATOR, DecipherAlgRef,
    ExternalHashValue, HASH_VALUE_HEADER_LEN, MSE_INS, MSE_P1_SET, MSE_P2_CT, MSE_P2_DST, MseSet,
    MseSetCt, PSO_CDS_LE_ANY, PSO_CDS_P1, PSO_CDS_P2, PSO_DECIPHER_P1, PSO_DECIPHER_P2,
    PSO_HASH_P1, PSO_HASH_P2_EXTERNAL, PSO_HASH_TAG_VALUE, PSO_INS, PsoComputeDigitalSignature,
    PsoDecipher, PsoHashExternal, SHA256_LEN, SHA384_LEN, SHA512_LEN, SignatureAlgRef,
};
use crate::{
    KEY_REF_AUTH, KEY_REF_SIGN, ORG_QUALIFIED_KEY_REF, RSA_3072_MODULUS_BYTES, RsaCryptogram,
};
use refineid_apdu::ApduClass;
use refineid_digest::{Sha256, Sha384, Sha512};

/// A digest filler byte.
const FILL: u8 = 0xAB;
/// The documented SHA-256 + RSA-PKCS1 algorithm-reference byte.
const ALG_SHA256_RSA: u8 = 0x42;
/// The documented SHA-384 + RSA-PKCS1 algorithm-reference byte.
const ALG_SHA384_RSA: u8 = 0x52;
/// The documented SHA-512 + RSA-PKCS1 algorithm-reference byte.
const ALG_SHA512_RSA: u8 = 0x62;
/// The documented SHA-384 + ECDSA algorithm-reference byte.
const ALG_SHA384_ECDSA: u8 = 0x54;
/// The documented SHA-256 + ECDSA algorithm-reference byte.
const ALG_SHA256_ECDSA: u8 = 0x44;
/// The documented SHA-256 + RSASSA-PSS algorithm-reference byte.
const ALG_SHA256_RSA_PSS: u8 = 0x45;
/// The documented SHA-384 + RSASSA-PSS algorithm-reference byte.
const ALG_SHA384_RSA_PSS: u8 = 0x55;
/// The documented SHA-512 + RSASSA-PSS algorithm-reference byte.
const ALG_SHA512_RSA_PSS: u8 = 0x65;
/// The documented RSA PKCS#1 v1.5 decipher algorithm-reference byte.
const ALG_DECIPHER_PKCS1: u8 = 0x1A;
/// Commands a modulus-wide cryptogram chains into.
const TWO_DECIPHER_COMMANDS: usize = 2;
/// Wire index of the instruction byte. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const INS_INDEX: usize = 1;
/// Wire index of the P1 byte. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const P1_INDEX: usize = 2;
/// Wire index of the P2 byte. ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const P2_INDEX: usize = 3;
/// Wire index of the short-form Lc byte.
const LC_INDEX: usize = 4;
/// Wire offset of the data field: past the header and the Lc byte.
const DATA_OFFSET: usize = 5;

/// The expected MSE:Set wire for `template_p2`, `alg`, and `key_ref`,
/// assembled from the named framing constants: header, Lc, then the
/// algorithm and key control-reference objects.
fn mse_set_wire(template_p2: u8, alg: u8, key_ref: u8) -> Vec<u8> {
    let body = [
        CRDO_ALG_REF,
        CRDO_VALUE_LEN,
        alg,
        CRDO_KEY_REF,
        CRDO_VALUE_LEN,
        key_ref,
    ];
    let mut wire = vec![ApduClass::Plain.as_byte(), MSE_INS, MSE_P1_SET, template_p2];
    wire.push(body.len() as u8);
    wire.extend_from_slice(&body);
    wire
}

/// The expected PSO:HASH prefix for a digest of `digest_len`: header,
/// Lc, then the hash-value tag and length, before the digest bytes.
fn pso_hash_prefix(digest_len: usize) -> Vec<u8> {
    let object_len = HASH_VALUE_HEADER_LEN + digest_len;
    vec![
        ApduClass::Plain.as_byte(),
        PSO_INS,
        PSO_HASH_P1,
        PSO_HASH_P2_EXTERNAL,
        object_len as u8,
        PSO_HASH_TAG_VALUE,
        digest_len as u8,
    ]
}

/// The expected empty-bodied PSO:CDS wire: header and the expected-
/// length byte `le`, no data.
fn pso_cds_empty_wire(le: u8) -> Vec<u8> {
    vec![
        ApduClass::Plain.as_byte(),
        PSO_INS,
        PSO_CDS_P1,
        PSO_CDS_P2,
        le,
    ]
}

/// The expected inline-digest PSO:CDS wire: header, Lc, the digest,
/// then the expected-length byte `le`.
fn pso_cds_inline_wire(digest: &[u8], le: u8) -> Vec<u8> {
    let mut wire = vec![ApduClass::Plain.as_byte(), PSO_INS, PSO_CDS_P1, PSO_CDS_P2];
    wire.push(digest.len() as u8);
    wire.extend_from_slice(digest);
    wire.push(le);
    wire
}

#[test]
fn algorithm_references_pack_the_documented_bytes() {
    assert_eq!(SignatureAlgRef::SHA256_RSA_PKCS1.as_byte(), ALG_SHA256_RSA);
    assert_eq!(SignatureAlgRef::SHA384_RSA_PKCS1.as_byte(), ALG_SHA384_RSA);
    assert_eq!(SignatureAlgRef::SHA512_RSA_PKCS1.as_byte(), ALG_SHA512_RSA);
    assert_eq!(SignatureAlgRef::SHA384_ECDSA.as_byte(), ALG_SHA384_ECDSA);
    assert_eq!(SignatureAlgRef::SHA256_ECDSA.as_byte(), ALG_SHA256_ECDSA);
    assert_eq!(
        SignatureAlgRef::SHA256_RSA_PSS.as_byte(),
        ALG_SHA256_RSA_PSS
    );
    assert_eq!(
        SignatureAlgRef::SHA384_RSA_PSS.as_byte(),
        ALG_SHA384_RSA_PSS
    );
    assert_eq!(
        SignatureAlgRef::SHA512_RSA_PSS.as_byte(),
        ALG_SHA512_RSA_PSS
    );
}

#[test]
fn mse_set_for_the_signature_key_matches_the_specified_wire() {
    let apdu = MseSet {
        alg_ref: SignatureAlgRef::SHA256_RSA_PKCS1,
        key_ref: KEY_REF_SIGN,
    }
    .into_apdu()
    .expect("fixed body encodes");
    assert_eq!(
        apdu.as_bytes(),
        mse_set_wire(MSE_P2_DST, ALG_SHA256_RSA, KEY_REF_SIGN)
    );
}

#[test]
fn mse_set_names_the_authentication_key_in_the_signature_template() {
    // The authentication key signs under the digital-signature
    // template too: FINEID defines no authentication template for
    // PSO:CDS.
    let apdu = MseSet {
        alg_ref: SignatureAlgRef::SHA384_ECDSA,
        key_ref: KEY_REF_AUTH,
    }
    .into_apdu()
    .expect("fixed body encodes");
    assert_eq!(
        apdu.as_bytes(),
        mse_set_wire(MSE_P2_DST, ALG_SHA384_ECDSA, KEY_REF_AUTH)
    );
}

#[test]
fn organizational_mse_set_names_the_local_qualified_key() {
    let apdu = MseSet {
        alg_ref: SignatureAlgRef::SHA256_ECDSA,
        key_ref: ORG_QUALIFIED_KEY_REF,
    }
    .into_apdu()
    .expect("fixed body encodes");
    assert_eq!(
        apdu.as_bytes(),
        mse_set_wire(MSE_P2_DST, ALG_SHA256_ECDSA, ORG_QUALIFIED_KEY_REF)
    );
}

#[test]
fn pso_hash_sha256_matches_the_specified_wire() {
    let apdu = PsoHashExternal {
        hash: ExternalHashValue::Sha256(Sha256::from_bytes([FILL; SHA256_LEN])),
    }
    .into_apdu()
    .expect("digest object encodes");
    let wire = apdu.as_bytes();
    let prefix = pso_hash_prefix(SHA256_LEN);
    assert_eq!(&wire[..prefix.len()], prefix.as_slice());
    assert_eq!(wire.len(), prefix.len() + SHA256_LEN);
}

#[test]
fn pso_hash_length_byte_tracks_the_digest() {
    /// Expected SHA-256 digest length octet (FIPS 180-4 section 1).
    const EXPECTED_SHA256_LEN_BYTE: u8 = 32;
    /// Expected SHA-384 digest length octet (FIPS 180-4 section 1).
    const EXPECTED_SHA384_LEN_BYTE: u8 = 48;
    /// Expected SHA-512 digest length octet (FIPS 180-4 section 1).
    const EXPECTED_SHA512_LEN_BYTE: u8 = 64;

    assert_eq!(
        ExternalHashValue::Sha256(Sha256::from_bytes([FILL; SHA256_LEN])).len_byte(),
        EXPECTED_SHA256_LEN_BYTE
    );
    assert_eq!(
        ExternalHashValue::Sha384(Sha384::from_bytes([FILL; SHA384_LEN])).len_byte(),
        EXPECTED_SHA384_LEN_BYTE
    );
    assert_eq!(
        ExternalHashValue::Sha512(Sha512::from_bytes([FILL; SHA512_LEN])).len_byte(),
        EXPECTED_SHA512_LEN_BYTE
    );
}

#[test]
fn pso_cds_empty_matches_the_specified_wire() {
    assert_eq!(
        PsoComputeDigitalSignature
            .into_apdu(PSO_CDS_LE_ANY)
            .as_bytes(),
        pso_cds_empty_wire(PSO_CDS_LE_ANY)
    );
}

#[test]
fn pso_cds_inline_carries_the_digest_between_lc_and_le() {
    let digest = [FILL; SHA384_LEN];
    let apdu = PsoComputeDigitalSignature
        .into_apdu_with_digest(
            ExternalHashValue::Sha384(Sha384::from_bytes(digest)),
            PSO_CDS_LE_ANY,
        )
        .expect("digest fits the short form");
    assert_eq!(
        apdu.as_bytes(),
        pso_cds_inline_wire(&digest, PSO_CDS_LE_ANY)
    );
}

#[test]
fn expected_length_le_is_exact_when_it_fits_and_maximal_otherwise() {
    assert_eq!(
        super::expected_length_le(crate::ECDSA_P384_SIG_BYTES),
        crate::ECDSA_P384_SIG_BYTES as u8
    );
    assert_eq!(
        super::expected_length_le(crate::RSA_3072_SIG_BYTES),
        PSO_CDS_LE_ANY
    );
}

#[test]
fn decipher_references_pack_the_documented_bytes() {
    assert_eq!(DecipherAlgRef::RSA_PKCS1.as_byte(), ALG_DECIPHER_PKCS1);
}

#[test]
fn mse_set_ct_names_the_confidentiality_template() {
    let apdu = MseSetCt {
        alg_ref: DecipherAlgRef::RSA_PKCS1,
        key_ref: KEY_REF_AUTH,
    }
    .into_apdu()
    .expect("fixed body encodes");
    assert_eq!(
        apdu.as_bytes(),
        mse_set_wire(MSE_P2_CT, ALG_DECIPHER_PKCS1, KEY_REF_AUTH)
    );
}

#[test]
fn pso_decipher_chains_the_padding_indicator_and_cryptogram() {
    let cryptogram =
        RsaCryptogram::from_bytes(vec![FILL; RSA_3072_MODULUS_BYTES]).expect("modulus-wide");
    let chain = PsoDecipher {
        cryptogram: &cryptogram,
    }
    .into_chain()
    .expect("cryptogram chains");
    assert_eq!(chain.len(), TWO_DECIPHER_COMMANDS);

    // First command: chaining class, the DECIPHER header, and a data
    // field that opens with the padding-content indicator and stays
    // within the short-form secure-messaging chunk ceiling.
    let first = chain[0].as_bytes();
    assert_eq!(first[0], ApduClass::ChainedFirst.as_byte());
    assert_eq!(first[INS_INDEX], PSO_INS);
    assert_eq!(first[P1_INDEX], PSO_DECIPHER_P1);
    assert_eq!(first[P2_INDEX], PSO_DECIPHER_P2);
    assert!(usize::from(first[LC_INDEX]) <= super::DECIPHER_CHAIN_CHUNK_MAX);
    assert_eq!(first[DATA_OFFSET], DECIPHER_PADDING_INDICATOR);

    // Last command: plain class, chunk within the SM ceiling, ending in Le.
    let last = chain[1].as_bytes();
    assert_eq!(last[0], ApduClass::Plain.as_byte());
    assert!(usize::from(last[LC_INDEX]) <= super::DECIPHER_CHAIN_CHUNK_MAX);
    assert_eq!(last.last().copied(), Some(PSO_CDS_LE_ANY));
}
