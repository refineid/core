// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, ResponseApdu, StatusWord, TransportOutcome,
};
use refineid_cms::testkit::TestKey;
use refineid_cms::x509::extract_rsa_public_key;

use super::{AA_CHALLENGE_LEN, AaOutcome, INS_INTERNAL_AUTHENTICATE, run_active_authentication};

/// ISO/IEC 7816-4 command header (CLA, INS, P1, P2).
const HEADER_INS_INDEX: usize = 1;
const HEADER_DATA_START: usize = 5;
/// ISO/IEC 7816-4 response status bytes SW1 and SW2.
const SW_SECURITY_NOT_SATISFIED: u16 = 0x6982;
const BOGUS_SIGNATURE_LEN: usize = 256;
const BOGUS_SIGNATURE_BYTE: u8 = 0x55;

struct ScriptedAaCard {
    response: ResponseApdu,
    seen_challenge_len: usize,
}

impl CardTransport for ScriptedAaCard {
    type Error = &'static str;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let wire = command.as_bytes();
        assert_eq!(wire[HEADER_INS_INDEX], INS_INTERNAL_AUTHENTICATE);
        self.seen_challenge_len = wire
            .len()
            .saturating_sub(HEADER_DATA_START)
            .saturating_sub(1);
        Ok(TransportOutcome::Response(self.response.clone()))
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err("unexpected credential command")
    }
}

#[test]
fn card_rejection_and_invalid_signature_are_classified() {
    let key = TestKey::rsa_2048();
    let pubkey = extract_rsa_public_key(&key.spki()).expect("RSA pubkey");

    let [sw1, sw2] = SW_SECURITY_NOT_SATISFIED.to_be_bytes();
    let mut rejected_card = ScriptedAaCard {
        response: ResponseApdu {
            body: Vec::new(),
            sw1,
            sw2,
        },
        seen_challenge_len: 0,
    };
    let outcome = run_active_authentication(&mut rejected_card, &pubkey).expect("AA runs");
    assert_eq!(rejected_card.seen_challenge_len, AA_CHALLENGE_LEN);
    assert_eq!(
        outcome,
        AaOutcome::CardRejected {
            sw: SW_SECURITY_NOT_SATISFIED
        }
    );

    let [ok1, ok2] = StatusWord::Success.as_u16().to_be_bytes();
    let mut bogus_card = ScriptedAaCard {
        response: ResponseApdu {
            body: vec![BOGUS_SIGNATURE_BYTE; BOGUS_SIGNATURE_LEN],
            sw1: ok1,
            sw2: ok2,
        },
        seen_challenge_len: 0,
    };
    let outcome = run_active_authentication(&mut bogus_card, &pubkey).expect("AA runs");
    assert!(matches!(outcome, AaOutcome::SignatureInvalid { .. }));
}
