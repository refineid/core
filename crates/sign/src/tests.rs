// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, ResponseApdu, StatusWord, TransportOutcome,
};
use refineid_digest::{EcdsaPrehash, Sha256, Sha384, Sha512, UnvalidatedDigest};
use refineid_pkcs15::{FileContent, FileEnd, PrivateKeyDirectory, PrivateKeyDirectoryRead};

use super::{
    ECDSA_P384_SIG_BYTES, KeyRef, KeyTarget, P384PrehashInt, QualifiedSignSession, SHA384_LEN,
    SignError, SignOps, SignScheme, SigningKey,
};
use crate::commands::{MseSet, SignatureAlgRef};

const REKEYED_AUTH_KEY_REF: u8 = 0x03;
/// DER-encoded PKCS#15 PrivateECKey (`[0]` constructed) entry:
/// empty CommonObjectAttributes, CommonKeyAttributes with
/// `id = [11]`, `usage = sign | derive`, `keyReference = 03`,
/// and empty typeAttributes path.
const REKEYED_PRKDF_DER: &[u8] = &[
    0xA0,
    0x17,
    0x30,
    0x00,
    0x30,
    0x0B,
    0x04,
    0x01,
    0x11,
    0x03,
    0x03,
    0x07,
    0x20,
    0x80,
    0x02,
    0x01,
    REKEYED_AUTH_KEY_REF,
    0xA1,
    0x06,
    0x30,
    0x04,
    0x30,
    0x02,
    0x04,
    0x00,
];
const SIG_FILL: u8 = 0x5A;

#[derive(Clone, Copy)]
struct NeverTransmitting;

impl CardTransport for NeverTransmitting {
    type Error = &'static str;

    fn transmit(&mut self, _command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        Err("unexpected plain APDU")
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("unexpected credential APDU")
    }
}

struct RecordingSignCard {
    commands: Vec<Vec<u8>>,
    signature: Vec<u8>,
    signature_command_index: usize,
}

impl CardTransport for RecordingSignCard {
    type Error = &'static str;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        self.commands.push(command.as_bytes().to_vec());
        let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
        let body = if self.commands.len() == self.signature_command_index {
            self.signature.clone()
        } else {
            Vec::new()
        };
        Ok(TransportOutcome::Response(ResponseApdu { body, sw1, sw2 }))
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("unexpected credential APDU")
    }
}

const THREE_COMMANDS: usize = 3;

#[test]
fn drive_chain_drives_estonian_qualified_key_with_default_reference() {
    let mut card = RecordingSignCard {
        commands: Vec::new(),
        signature: vec![SIG_FILL; ECDSA_P384_SIG_BYTES],
        signature_command_index: THREE_COMMANDS,
    };
    let key = SigningKey {
        transport: &mut card,
        scheme: SignScheme::Estonian,
        key: KeyTarget::Fixed(KeyRef::Sign),
    };
    let sig = key
        .sign_prehashed_sha384_ecdsa(Sha384::from_bytes([SIG_FILL; SHA384_LEN]))
        .expect("EstEID 2025 qualified key signs over PSO:HASH and PSO:CDS");
    assert_eq!(sig.as_bytes().len(), ECDSA_P384_SIG_BYTES);
    assert_eq!(card.commands.len(), THREE_COMMANDS);
    let expected_mse = MseSet {
        alg_ref: SignatureAlgRef::SHA384_ECDSA,
        key_ref: super::ESTONIAN_QUALIFIED_KEY_REF,
    }
    .into_apdu()
    .expect("MSE encodes");
    assert_eq!(card.commands[0], expected_mse.as_bytes());
}

#[test]
fn authentication_key_with_reference_passes_discovered_key_reference_to_mse_set() {
    let prkdf = match PrivateKeyDirectory::of(FileContent::from_read(
        REKEYED_PRKDF_DER.to_vec(),
        FileEnd::Confirmed,
    )) {
        PrivateKeyDirectoryRead::Parsed(prkdf) => Some(prkdf),
        PrivateKeyDirectoryRead::Incomplete | PrivateKeyDirectoryRead::Malformed => None,
    }
    .expect("PrKDF fixture must parse");
    let discovered = prkdf.entries()[0]
        .authentication_key_reference()
        .expect("PrKDF fixture carries authentication key reference");
    assert_eq!(discovered.as_u8(), REKEYED_AUTH_KEY_REF);

    let mut card = RecordingSignCard {
        commands: Vec::new(),
        signature: vec![SIG_FILL; ECDSA_P384_SIG_BYTES],
        signature_command_index: THREE_COMMANDS,
    };
    let sig = card
        .authentication_key_with_reference(SignScheme::Estonian, discovered)
        .sign_prehashed_sha384_ecdsa(Sha384::from_bytes([SIG_FILL; SHA384_LEN]))
        .expect("re-keyed Estonian signing succeeds");
    assert_eq!(sig.as_bytes().len(), ECDSA_P384_SIG_BYTES);
    assert_eq!(card.commands.len(), THREE_COMMANDS);
    let expected_mse = MseSet {
        alg_ref: SignatureAlgRef::SHA384_ECDSA,
        key_ref: REKEYED_AUTH_KEY_REF,
    }
    .into_apdu()
    .expect("MSE encodes");
    assert_eq!(card.commands[0], expected_mse.as_bytes());
}

#[test]
fn qualified_sign_session_is_neither_clone_nor_copy_nor_card_transport() {
    trait AmbiguousIfImplemented<Disambiguator, Marker> {
        fn marker() {}
    }

    impl<T: ?Sized, Marker> AmbiguousIfImplemented<(), Marker> for T {}

    struct CloneMarker;
    impl<T: Clone> AmbiguousIfImplemented<bool, CloneMarker> for T {}

    struct CopyMarker;
    impl<T: Copy> AmbiguousIfImplemented<bool, CopyMarker> for T {}

    struct TransportMarker;
    impl<T: CardTransport> AmbiguousIfImplemented<bool, TransportMarker> for T {}

    let _ =
        <QualifiedSignSession<NeverTransmitting> as AmbiguousIfImplemented<_, CloneMarker>>::marker;
    let _ =
        <QualifiedSignSession<NeverTransmitting> as AmbiguousIfImplemented<_, CopyMarker>>::marker;
    let _ = <QualifiedSignSession<NeverTransmitting> as AmbiguousIfImplemented<
        _,
        TransportMarker,
    >>::marker;
}

/// Independent expected P-384 order width in bytes (NIST SP 800-186 section 3.2.1.4).
const EXPECTED_P384_ORDER_LEN: usize = 48;
/// Independent expected P-384 raw `r || s` signature width in bytes (NIST FIPS 186-5 section 6.4).
const EXPECTED_P384_SIG_LEN: usize = 96;
/// SHA-256 width used to verify shorter-prehash left-padding in P-384 signing (FIPS 180-4 section 1).
const SHORT_PREHASH_LEN: usize = 32;
/// SHA-512 width used to verify longer-prehash leftmost truncation in P-384 signing (FIPS 180-4 section 1).
const LONG_PREHASH_LEN: usize = 64;
/// Standard ISO/IEC 7816-4 CLA byte for interindustry commands.
const ISO7816_CLA: u8 = 0x00;
/// MSE:SET INS byte (ISO/IEC 7816-4 section 7.5.11).
const MSE_SET_INS: u8 = 0x22;
/// MSE:SET P1 for SET computation (ISO/IEC 7816-4 section 7.5.11).
const MSE_SET_P1_COMPUTATION: u8 = 0x41;
/// MSE:SET P2 for Digital Signature Template (ISO/IEC 7816-4 section 7.5.11).
const MSE_SET_P2_DST: u8 = 0xB6;
/// Length of MSE:SET data carrying the algorithm-reference DO and key-reference DO.
const MSE_SET_DATA_LEN: u8 = 6;
/// MSE:SET algorithm reference DO tag (ISO/IEC 7816-4 Table 99).
const DO_TAG_ALG_REF: u8 = 0x80;
/// MSE:SET key reference DO tag (ISO/IEC 7816-4 Table 99).
const DO_TAG_KEY_REF: u8 = 0x84;
/// Length of a single-octet MSE:SET DO value.
const SINGLE_BYTE_DO_LEN: u8 = 1;
/// FINEID / EstEID algorithm reference for ECDSA with 48-byte prehash
/// (FINEID S1 v4.2 section 3.6.3 Table 6).
const ALG_REF_SHA384_ECDSA: u8 = 0x54;
/// Citizen / EstEID authentication key reference (FINEID S4-1 v4.2 section 4.2).
const AUTH_KEY_REF: u8 = 0x01;
/// PSO INS byte (ISO/IEC 7816-8 section 11.5). FINEID S1 v4.2 sections 3.6 through 3.8, PERFORM SECURITY OPERATION.
const PSO_INS: u8 = 0x2A;
/// PSO:HASH P1 for external hash loading (FINEID S1 v4.2 section 3.7.2.3).
const PSO_HASH_P1: u8 = 0x90;
/// PSO:HASH P2 for external hash loading (FINEID S1 v4.2 section 3.7.2.3).
const PSO_HASH_P2: u8 = 0xA0;
/// External hash DO tag inside PSO:HASH (FINEID S1 v4.2 section 3.7.2.3).
const DO_TAG_EXTERNAL_HASH: u8 = 0x90;
/// Lc for PSO:HASH carrying the external-hash TLV header plus a 48-byte digest
/// (FINEID S1 v4.2 section 3.7.2.3).
const PSO_HASH_48_LC: u8 = 0x32;
/// Length octet for a 48-byte P-384 prehash (FINEID S1 v4.2 section 3.7.2.3).
const P384_HASH_LEN_BYTE: u8 = 0x30;
/// PSO:COMPUTE DIGITAL SIGNATURE P1 (ISO/IEC 7816-8 section 11.5.5). FINEID S1 v4.2 sections 3.6 through 3.8, PERFORM SECURITY OPERATION.
const PSO_CDS_P1: u8 = 0x9E;
/// PSO:COMPUTE DIGITAL SIGNATURE P2 (ISO/IEC 7816-8 section 11.5.5). FINEID S1 v4.2 sections 3.6 through 3.8, PERFORM SECURITY OPERATION.
const PSO_CDS_P2: u8 = 0x9A;
/// Expected Le byte for a 96-byte P-384 raw `r || s` signature (ISO/IEC 7816-4).
const EXPECTED_P384_LE_BYTE: u8 = 0x60;
/// Independent expected MSE:SET APDU for auth key with SHA384_ECDSA
/// (ISO/IEC 7816-4 section 7.5.11, FINEID S1 v4.2 section 3.6.3 Table 6).
const EXPECTED_AUTH_P384_MSE_WIRE: &[u8] = &[
    ISO7816_CLA,
    MSE_SET_INS,
    MSE_SET_P1_COMPUTATION,
    MSE_SET_P2_DST,
    MSE_SET_DATA_LEN,
    DO_TAG_ALG_REF,
    SINGLE_BYTE_DO_LEN,
    ALG_REF_SHA384_ECDSA,
    DO_TAG_KEY_REF,
    SINGLE_BYTE_DO_LEN,
    AUTH_KEY_REF,
];
/// Independent expected PSO:HASH prefix for a 48-byte external hash
/// (FINEID S1 v4.2 section 3.7.2.3).
const EXPECTED_PSO_HASH_48_PREFIX: &[u8] = &[
    ISO7816_CLA,
    PSO_INS,
    PSO_HASH_P1,
    PSO_HASH_P2,
    PSO_HASH_48_LC,
    DO_TAG_EXTERNAL_HASH,
    P384_HASH_LEN_BYTE,
];
/// Independent expected empty PSO:CDS command requesting a 96-byte P-384 raw signature
/// (ISO/IEC 7816-8 section 11.5.5, FINEID S1 v4.2 section 3.7.2.4).
const EXPECTED_PSO_CDS_EMPTY_96_WIRE: &[u8] = &[
    ISO7816_CLA,
    PSO_INS,
    PSO_CDS_P1,
    PSO_CDS_P2,
    EXPECTED_P384_LE_BYTE,
];
/// Independent expected inline-digest PSO:CDS prefix for a 48-byte digest on
/// Finnish organizational cards (ISO/IEC 7816-8 section 11.5.5).
const EXPECTED_PSO_CDS_INLINE_48_PREFIX: &[u8] = &[
    ISO7816_CLA,
    PSO_INS,
    PSO_CDS_P1,
    PSO_CDS_P2,
    P384_HASH_LEN_BYTE,
];
/// Index of the third command (PSO:CDS) in a three-APDU signing chain.
const THIRD_COMMAND_INDEX: usize = 2;
/// Expected command count for organizational inline signing (MSE:Set + PSO:CDS).
const TWO_COMMANDS: usize = 2;
/// Sentinel least-significant byte value (big-endian or little-endian 1).
const SENTINEL_ONE_BYTE: u8 = 1;

#[test]
fn sign_prehashed_ecdsa_p384_fits_shorter_equal_and_longer_prehashes_across_card_families() {
    // Shorter (32-byte) prehash on citizen card: left-padded to 48 bytes via PSO:HASH + empty PSO:CDS.
    let short_input = [SIG_FILL; SHORT_PREHASH_LEN];
    let short_prehash = P384PrehashInt::from_ecdsa_prehash(
        EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&short_input))
            .expect("32-byte prehash is valid"),
    )
    .expect("32-byte prehash fits P-384");
    let mut citizen = RecordingSignCard {
        commands: Vec::new(),
        signature: vec![SIG_FILL; EXPECTED_P384_SIG_LEN],
        signature_command_index: THREE_COMMANDS,
    };
    let sig = citizen
        .authentication_key(SignScheme::Citizen)
        .sign_prehashed_ecdsa_p384(short_prehash)
        .expect("citizen P-384 shorter prehash sign succeeds");
    assert_eq!(sig.len(), EXPECTED_P384_SIG_LEN);
    assert_eq!(citizen.commands.len(), THREE_COMMANDS);
    assert_eq!(citizen.commands[0], EXPECTED_AUTH_P384_MSE_WIRE);
    let mut expected_short_pso_hash = EXPECTED_PSO_HASH_48_PREFIX.to_vec();
    expected_short_pso_hash.extend(core::iter::repeat_n(
        0_u8,
        EXPECTED_P384_ORDER_LEN - SHORT_PREHASH_LEN,
    ));
    expected_short_pso_hash.extend_from_slice(&short_input);
    assert_eq!(citizen.commands[1], expected_short_pso_hash);
    assert_eq!(
        citizen.commands[THIRD_COMMAND_INDEX],
        EXPECTED_PSO_CDS_EMPTY_96_WIRE
    );

    // Equal-width (48-byte) prehash on EstEID 2025 card: passes through unchanged.
    let equal_input: Vec<u8> = (0_u8..EXPECTED_P384_ORDER_LEN as u8).collect();
    let equal_prehash = P384PrehashInt::from_ecdsa_prehash(
        EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&equal_input))
            .expect("48-byte prehash is valid"),
    )
    .expect("48-byte prehash fits P-384");
    let mut estonian = RecordingSignCard {
        commands: Vec::new(),
        signature: vec![SIG_FILL; EXPECTED_P384_SIG_LEN],
        signature_command_index: THREE_COMMANDS,
    };
    let est_sig = estonian
        .authentication_key(SignScheme::Estonian)
        .sign_prehashed_ecdsa_p384(equal_prehash)
        .expect("Estonian P-384 equal-width prehash sign succeeds");
    assert_eq!(est_sig.len(), EXPECTED_P384_SIG_LEN);
    assert_eq!(estonian.commands.len(), THREE_COMMANDS);
    assert_eq!(estonian.commands[0], EXPECTED_AUTH_P384_MSE_WIRE);
    let mut expected_equal_pso_hash = EXPECTED_PSO_HASH_48_PREFIX.to_vec();
    expected_equal_pso_hash.extend_from_slice(&equal_input);
    assert_eq!(estonian.commands[1], expected_equal_pso_hash);
    assert_eq!(
        estonian.commands[THIRD_COMMAND_INDEX],
        EXPECTED_PSO_CDS_EMPTY_96_WIRE
    );

    // Longer (64-byte) prehash on organizational card: leftmost 48 bytes carried inline in PSO:CDS.
    let long_input: Vec<u8> = (0_u8..LONG_PREHASH_LEN as u8).collect();
    let long_prehash = P384PrehashInt::from_ecdsa_prehash(
        EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&long_input))
            .expect("64-byte prehash is valid"),
    )
    .expect("64-byte prehash fits P-384");
    let mut org = RecordingSignCard {
        commands: Vec::new(),
        signature: vec![SIG_FILL; EXPECTED_P384_SIG_LEN],
        signature_command_index: TWO_COMMANDS,
    };
    let org_sig = org
        .authentication_key(SignScheme::Organizational)
        .sign_prehashed_ecdsa_p384(long_prehash)
        .expect("organizational P-384 inline prehash sign succeeds");
    assert_eq!(org_sig.len(), EXPECTED_P384_SIG_LEN);
    assert_eq!(org.commands.len(), TWO_COMMANDS);
    assert_eq!(org.commands[0], EXPECTED_AUTH_P384_MSE_WIRE);
    let mut expected_org_pso_cds = EXPECTED_PSO_CDS_INLINE_48_PREFIX.to_vec();
    expected_org_pso_cds.extend_from_slice(&long_input[..EXPECTED_P384_ORDER_LEN]);
    expected_org_pso_cds.push(EXPECTED_P384_LE_BYTE);
    assert_eq!(org.commands[1], expected_org_pso_cds);
}

#[test]
fn named_signing_methods_refuse_degenerate_digests_before_any_apdu() {
    let mut card = NeverTransmitting;
    let err = card
        .authentication_key(SignScheme::Citizen)
        .sign_prehashed_sha256_rsa(Sha256::from_bytes([0_u8; SHORT_PREHASH_LEN]))
        .expect_err("all-zero SHA-256 digest must refuse before transmitting");
    assert!(matches!(err, SignError::DegenerateDigest));

    let err = card
        .authentication_key(SignScheme::Estonian)
        .sign_prehashed_sha384_ecdsa(Sha384::from_bytes([u8::MAX; EXPECTED_P384_ORDER_LEN]))
        .expect_err("all-ones SHA-384 digest must refuse before transmitting");
    assert!(matches!(err, SignError::DegenerateDigest));

    // Named SHA-512 on a P-384 key must reject both full-64-byte sentinels and
    // digests whose leftmost 48 bytes (the effective P-384 integer per FIPS 186-5
    // section 6.4 step 3) reduce to a degenerate sentinel, before any APDU.
    let mut prefix_zero = [SIG_FILL; LONG_PREHASH_LEN];
    prefix_zero[..EXPECTED_P384_ORDER_LEN].fill(0_u8);
    let mut prefix_ones = [SIG_FILL; LONG_PREHASH_LEN];
    prefix_ones[..EXPECTED_P384_ORDER_LEN].fill(u8::MAX);
    let mut prefix_be_one = prefix_zero;
    prefix_be_one[EXPECTED_P384_ORDER_LEN - 1] = SENTINEL_ONE_BYTE;
    let mut prefix_le_one = prefix_zero;
    prefix_le_one[0] = SENTINEL_ONE_BYTE;

    for degenerate_sha512 in [
        [0_u8; LONG_PREHASH_LEN],
        [u8::MAX; LONG_PREHASH_LEN],
        prefix_zero,
        prefix_ones,
        prefix_be_one,
        prefix_le_one,
    ] {
        let err = card
            .authentication_key(SignScheme::Citizen)
            .sign_prehashed_sha512_ecdsa(Sha512::from_bytes(degenerate_sha512))
            .expect_err("SHA-512 with degenerate full or P-384 prefix must refuse before APDU");
        assert!(matches!(err, SignError::DegenerateDigest));
    }
}
