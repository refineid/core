// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use bp384::BrainpoolP384r1;
use elliptic_curve::{FieldBytes, NonZeroScalar};
use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, ResponseApdu, StatusWord, TransportOutcome,
};

use super::{
    CA_MSE_SET_AT_P1, CaOutcome, TAG_CA_MECHANISM_OR_KEY, TAG_DYNAMIC_AUTH_DATA,
    run_chip_authentication_brainpool_p384,
};
use crate::can::{Can, UnvalidatedCan};
use crate::commands::MSE_INS;
use crate::crypto::curve::Point;
use crate::handshake::{PASSWORD_REF_CAN, run_pace};
use crate::secure_messaging::SmTransport;
use crate::testkit::{OrganizationalCard, organizational_card_access};

/// `id-CA-ECDH-AES-CBC-CMAC-256` (`0.4.0.127.0.7.2.2.3.2.4`).
const OID_CA_ECDH_AES256: &[u8] = &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x02, 0x04];
const PROTOCOL_LABEL: &str = "id-CA-ECDH-AES-CBC-CMAC-256";
// codeql[rust/hard-coded-cryptographic-value]: Synthetic unit-test CAN fixture.
const TEST_CAN: &str = "654321";
const TEST_PICC_SCALAR_BYTE: u8 = 0x37;
const DG1_PROBE_SFI: u8 = 0x01;
/// ISO/IEC 7816-4 GENERAL AUTHENTICATE.
const GA_INS: u8 = 0x86;
/// ISO/IEC 7816-4 READ BINARY.
const READ_BINARY_INS: u8 = 0xB0;
const PROBE_BODY: &[u8] = &[0x61, 0x5B, 0x5F, 0x1F];
/// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const HEADER_INS_INDEX: usize = 1;
/// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const HEADER_P1_INDEX: usize = 2;
const HEADER_LC_INDEX: usize = 4;
const HEADER_DATA_START: usize = 5;

struct CaMockCard {
    inner: OrganizationalCard,
    ca_scalar: NonZeroScalar<BrainpoolP384r1>,
    wrong_key: bool,
    probe_status: StatusWord,
    last_mse_data: Vec<u8>,
}

impl CaMockCard {
    fn new(wrong_key: bool) -> (Self, Vec<u8>) {
        let mut scalar_bytes = FieldBytes::<BrainpoolP384r1>::default();
        scalar_bytes.as_mut_slice().fill(TEST_PICC_SCALAR_BYTE);
        let ca_scalar =
            NonZeroScalar::<BrainpoolP384r1>::from_repr(scalar_bytes).expect("valid scalar");
        let q_picc = Point::<BrainpoolP384r1>::generator()
            .scalar_mul(&ca_scalar)
            .encode_uncompressed()
            .expect("finite point")
            .as_bytes()
            .to_vec();
        let card = Self {
            inner: OrganizationalCard::new(PASSWORD_REF_CAN, TEST_CAN.as_bytes(), Vec::new()),
            ca_scalar,
            wrong_key,
            probe_status: StatusWord::Success,
            last_mse_data: Vec::new(),
        };
        (card, q_picc)
    }
}

fn ok_response(body: &[u8]) -> ResponseApdu {
    let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
    ResponseApdu {
        body: body.to_vec(),
        sw1,
        sw2,
    }
}

impl CardTransport for CaMockCard {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        if !self.inner.has_channel() {
            return self.inner.transmit(command);
        }
        let plain = self.inner.unwrap_command(command.as_bytes())?;
        if plain[HEADER_INS_INDEX] == MSE_INS && plain[HEADER_P1_INDEX] == CA_MSE_SET_AT_P1 {
            let lc = usize::from(plain[HEADER_LC_INDEX]);
            self.last_mse_data = plain[HEADER_DATA_START..HEADER_DATA_START + lc].to_vec();
            let resp = self.inner.wrap_response(&ok_response(&[]))?;
            return Ok(TransportOutcome::Response(resp));
        }
        if plain[HEADER_INS_INDEX] == GA_INS {
            let lc = usize::from(plain[HEADER_LC_INDEX]);
            let data = &plain[HEADER_DATA_START..HEADER_DATA_START + lc];
            let outer =
                refineid_ber::BerTlvAny::parse(data).map_err(|e| format!("7C parse: {e}"))?;
            assert_eq!(outer.tag(), u16::from(TAG_DYNAMIC_AUTH_DATA));
            let inner = refineid_ber::BerTlvAny::parse(outer.value())
                .map_err(|e| format!("80 parse: {e}"))?;
            assert_eq!(inner.tag(), u16::from(TAG_CA_MECHANISM_OR_KEY));
            let q_pcd = Point::<BrainpoolP384r1>::decode_uncompressed(inner.value())
                .ok_or_else(|| "invalid host point".to_owned())?;
            let reply = self.inner.wrap_response(&ok_response(&[]))?;
            let shared = q_pcd.scalar_mul(&self.ca_scalar);
            let mut k_x = shared
                .x_coordinate()
                .ok_or_else(|| "identity shared point".to_owned())?;
            if self.wrong_key {
                k_x.as_mut_slice()[0] ^= 1;
            }
            self.inner.rekey_channel(k_x.as_slice());
            return Ok(TransportOutcome::Response(reply));
        }
        assert_eq!(plain[HEADER_INS_INDEX], READ_BINARY_INS);
        let [sw1, sw2] = self.probe_status.as_u16().to_be_bytes();
        let probe_reply = ResponseApdu {
            body: if self.probe_status == StatusWord::Success {
                PROBE_BODY.to_vec()
            } else {
                Vec::new()
            },
            sw1,
            sw2,
        };
        let resp = self.inner.wrap_response(&probe_reply)?;
        Ok(TransportOutcome::Response(resp))
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        self.inner.transmit_credential(command)
    }
}

#[test]
fn chip_authentication_rekeys_and_verifies_probe() {
    let (mut card, q_picc) = CaMockCard::new(false);
    let access = organizational_card_access();
    let can =
        Can::reconstruct(UnvalidatedCan::from_owned_text(TEST_CAN.to_owned())).expect("valid CAN");
    let session = run_pace(&mut card, &access, &can).expect("PACE succeeds");
    let mut sm = SmTransport::new(card, session);
    let outcome = run_chip_authentication_brainpool_p384(
        &mut sm,
        OID_CA_ECDH_AES256,
        PROTOCOL_LABEL,
        &q_picc,
        None,
        DG1_PROBE_SFI,
    )
    .expect("CA executes");
    assert_eq!(
        outcome,
        CaOutcome::Verified {
            protocol_label: PROTOCOL_LABEL
        }
    );
}

#[test]
fn chip_authentication_reports_verification_failure_on_wrong_chip_key() {
    let (mut card, q_picc) = CaMockCard::new(true);
    let access = organizational_card_access();
    let can =
        Can::reconstruct(UnvalidatedCan::from_owned_text(TEST_CAN.to_owned())).expect("valid CAN");
    let session = run_pace(&mut card, &access, &can).expect("PACE succeeds");
    let mut sm = SmTransport::new(card, session);
    let outcome = run_chip_authentication_brainpool_p384(
        &mut sm,
        OID_CA_ECDH_AES256,
        PROTOCOL_LABEL,
        &q_picc,
        None,
        DG1_PROBE_SFI,
    )
    .expect("CA executes");
    assert!(matches!(outcome, CaOutcome::VerificationFailed { .. }));
    assert!(sm.into_parts().1.is_none());
}

#[test]
fn chip_authentication_poisons_channel_when_probe_returns_error_status() {
    /// ISO/IEC 7816-4 response status bytes SW1 and SW2.
    const SW_FILE_NOT_FOUND_SW1: u8 = 0x6A;
    /// ISO/IEC 7816-4 response status bytes SW1 and SW2.
    const SW_FILE_NOT_FOUND_SW2: u8 = 0x82;

    let (mut card, q_picc) = CaMockCard::new(false);
    card.probe_status = StatusWord::from_bytes(SW_FILE_NOT_FOUND_SW1, SW_FILE_NOT_FOUND_SW2);
    let access = organizational_card_access();
    let can =
        Can::reconstruct(UnvalidatedCan::from_owned_text(TEST_CAN.to_owned())).expect("valid CAN");
    let session = run_pace(&mut card, &access, &can).expect("PACE succeeds");
    let mut sm = SmTransport::new(card, session);
    let outcome = run_chip_authentication_brainpool_p384(
        &mut sm,
        OID_CA_ECDH_AES256,
        PROTOCOL_LABEL,
        &q_picc,
        None,
        DG1_PROBE_SFI,
    )
    .expect("CA executes");
    assert!(matches!(outcome, CaOutcome::VerificationFailed { .. }));
    assert!(sm.into_parts().1.is_none());
}

#[test]
fn chip_authentication_invalid_sfi_leaves_channel_untouched() {
    const INVALID_PROBE_SFI: u8 = 0xFF;

    let (mut card, q_picc) = CaMockCard::new(false);
    let access = organizational_card_access();
    let can =
        Can::reconstruct(UnvalidatedCan::from_owned_text(TEST_CAN.to_owned())).expect("valid CAN");
    let session = run_pace(&mut card, &access, &can).expect("PACE succeeds");
    let mut sm = SmTransport::new(card, session);
    let outcome = run_chip_authentication_brainpool_p384(
        &mut sm,
        OID_CA_ECDH_AES256,
        PROTOCOL_LABEL,
        &q_picc,
        None,
        INVALID_PROBE_SFI,
    )
    .expect("CA executes");
    assert!(matches!(outcome, CaOutcome::VerificationFailed { .. }));
    // Channel was never rekeyed or poisoned, so a subsequent valid CA succeeds.
    let retry = run_chip_authentication_brainpool_p384(
        &mut sm,
        OID_CA_ECDH_AES256,
        PROTOCOL_LABEL,
        &q_picc,
        None,
        DG1_PROBE_SFI,
    )
    .expect("valid CA succeeds after invalid-SFI rejection");
    assert_eq!(
        retry,
        CaOutcome::Verified {
            protocol_label: PROTOCOL_LABEL
        }
    );
}

#[test]
fn chip_authentication_includes_key_id_tag_in_mse_when_present() {
    /// BSI TR-03110-3 Annex B.11.1 tag for private key reference (`keyId`).
    const EXPECTED_KEY_ID_TAG: u8 = 0x84;
    const TEST_KEY_ID: u32 = 2;
    const EXPECTED_KEY_ID_VALUE: &[u8] = &[0x02];

    let (mut card, q_picc) = CaMockCard::new(false);
    let access = organizational_card_access();
    let can =
        Can::reconstruct(UnvalidatedCan::from_owned_text(TEST_CAN.to_owned())).expect("valid CAN");
    let session = run_pace(&mut card, &access, &can).expect("PACE succeeds");
    let mut sm = SmTransport::new(card, session);
    let outcome = run_chip_authentication_brainpool_p384(
        &mut sm,
        OID_CA_ECDH_AES256,
        PROTOCOL_LABEL,
        &q_picc,
        Some(TEST_KEY_ID),
        DG1_PROBE_SFI,
    )
    .expect("CA executes");
    assert_eq!(
        outcome,
        CaOutcome::Verified {
            protocol_label: PROTOCOL_LABEL
        }
    );

    let (card, _session) = sm.into_parts();
    let mut expected_mse =
        refineid_ber::tlv(TAG_CA_MECHANISM_OR_KEY, OID_CA_ECDH_AES256).expect("oid tlv");
    expected_mse.extend_from_slice(
        &refineid_ber::tlv(EXPECTED_KEY_ID_TAG, EXPECTED_KEY_ID_VALUE).expect("keyId tlv"),
    );
    assert_eq!(card.last_mse_data, expected_mse);
}
