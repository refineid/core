// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Active Authentication (ICAO Doc 9303-11 section 6.1).
//!
//! Sends an 8-byte host challenge via `INTERNAL AUTHENTICATE` over an
//! established Secure Messaging channel and verifies the chip's
//! ISO/IEC 9796-2 Digital Signature Scheme 1 response against the RSA public
//! key published in `EF.DG15`.

use core::fmt;

use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CommandDataError, CommandHeader, TransportOutcome,
};
use refineid_cms::rsa::RsaPublicKey;
use refineid_digest::HashAlg;

/// Length of the Active Authentication host challenge in bytes (ICAO 9303-11).
const AA_CHALLENGE_LEN: usize = 8;
/// ISO 7816-4 `INTERNAL AUTHENTICATE` instruction byte.
const INS_INTERNAL_AUTHENTICATE: u8 = 0x88;
/// `INTERNAL AUTHENTICATE` P1 (no algorithm reference).
const AA_P1: u8 = 0x00;
/// `INTERNAL AUTHENTICATE` P2 (no key reference).
const AA_P2: u8 = 0x00;
/// Request all available signature bytes (`Le` wildcard zero).
const AA_LE_ANY: u8 = 0x00;

/// Outcome of an Active Authentication round-trip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AaOutcome {
    /// Chip's ISO/IEC 9796-2 DS1 signature verified against DG15's public key.
    ///
    /// Note: ICAO Doc 9303-11 section 6.1 specifies ISO/IEC 9796-2 DS1 with
    /// SHA-1 (single-byte trailer) on legacy eMRTDs alongside SHA-256+ on
    /// newer chips. The decoded `hash` is surfaced explicitly so callers can
    /// distinguish SHA-1 from SHA-256+.
    Verified {
        /// Hash algorithm decoded from the ISO 9796-2 trailer.
        hash: HashAlg,
        /// Byte length of the recovered chip random padding `M1`.
        m1_len: usize,
    },
    /// Card refused `INTERNAL AUTHENTICATE` with a non-success status word.
    CardRejected {
        /// Card-returned status word.
        sw: u16,
    },
    /// Card responded, but the signature failed ISO/IEC 9796-2 DS1
    /// verification against DG15's public key.
    SignatureInvalid {
        /// Diagnostic description of the verification rejection.
        detail: String,
    },
}

/// Transport, command-assembly, or RNG failure during Active Authentication.
#[derive(Debug)]
pub enum AaError<E> {
    /// Underlying transport or secure-messaging error.
    Transport(E),
    /// Transport state transition instead of a response APDU.
    Outcome(TransportOutcome),
    /// Command APDU assembly error.
    Command(CommandDataError),
    /// Operating-system randomness failure.
    Random(refineid_pace::rng::Failure),
}

impl<E: fmt::Display> fmt::Display for AaError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(err) => write!(f, "AA transport: {err}"),
            Self::Outcome(outcome) => write!(f, "AA transport state: {outcome}"),
            Self::Command(err) => write!(f, "AA command: {err}"),
            Self::Random(err) => write!(f, "AA random: {err}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display + 'static> core::error::Error for AaError<E> {}

/// Run an Active Authentication round-trip against `transport` using
/// `dg15_pubkey`.
///
/// # Errors
/// Returns [`AaError`] on RNG, command-assembly, transport, or state-transition
/// failures. Card rejections and invalid signatures are surfaced in
/// [`AaOutcome`].
pub fn run_active_authentication<T: CardTransport>(
    transport: &mut T,
    dg15_pubkey: &RsaPublicKey,
) -> Result<AaOutcome, AaError<T::Error>> {
    let mut challenge = [0_u8; AA_CHALLENGE_LEN];
    refineid_pace::rng::fill(&mut challenge).map_err(AaError::Random)?;

    let command = CommandApdu::case_4(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: INS_INTERNAL_AUTHENTICATE,
            p1: AA_P1,
            p2: AA_P2,
        },
        &challenge,
        AA_LE_ANY,
    )
    .map_err(AaError::Command)?;

    let response = transport
        .transmit(&command)
        .map_err(AaError::Transport)?
        .into_response()
        .map_err(AaError::Outcome)?;
    if !response.is_ok() {
        return Ok(AaOutcome::CardRejected {
            sw: response.status_word().as_u16(),
        });
    }
    match dg15_pubkey.verify_iso9796_2_ds1(&challenge, &response.body) {
        Ok(recovered) => Ok(AaOutcome::Verified {
            hash: recovered.hash,
            m1_len: recovered.m1.len(),
        }),
        Err(err) => Ok(AaOutcome::SignatureInvalid {
            detail: format!("{err}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use refineid_apdu::{
        CardTransport, CommandApdu, CredentialCommand, ResponseApdu, StatusWord, TransportOutcome,
    };
    use refineid_cms::testkit::TestKey;
    use refineid_cms::x509::extract_rsa_public_key;

    use super::{
        AA_CHALLENGE_LEN, AaOutcome, INS_INTERNAL_AUTHENTICATE, run_active_authentication,
    };

    const HEADER_INS_INDEX: usize = 1;
    const HEADER_DATA_START: usize = 5;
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
}
