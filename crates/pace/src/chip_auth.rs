// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Chip Authentication v1 (BSI TR-03110-3 section 3.4, ICAO Doc 9303-11
//! section 6.2).
//!
//! Proves the eMRTD chip holds the private key matching the public key
//! published in `EF.DG14` and rotates the active [`SmTransport`] session keys
//! to fresh AES-256 keys derived from the ephemeral Brainpool P-384 ECDH
//! agreement, verified by a post-rekey SM-MAC'd `READ BINARY` probe.

use core::fmt;

use bp384::BrainpoolP384r1;
use elliptic_curve::{FieldBytes, NonZeroScalar};
use refineid_apdu::iso7816::{ReadBinary, ReadBinaryOffset};
use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CommandDataError, CommandHeader, Sfi, TransportOutcome,
};
use zeroize::Zeroizing;

use crate::commands::{GeneralAuthenticate, MSE_INS, MSE_P2_AUTH_TEMPLATE};
use crate::crypto::curve::Point;
use crate::secure_messaging::{SmError, SmTransport};

/// `MSE:Set AT` P1 for Chip Authentication ("set for computation",
/// BSI TR-03110-3 Annex B.11.1).
const CA_MSE_SET_AT_P1: u8 = 0x41;
/// Tag for the cryptographic mechanism OID and ephemeral public key object.
const TAG_CA_MECHANISM_OR_KEY: u8 = 0x80;
/// ISO 7816-4 Dynamic Authentication Data wrapper tag.
const TAG_DYNAMIC_AUTH_DATA: u8 = 0x7C;
/// Short-read byte count for the post-rekey SM verification probe.
const VERIFY_PROBE_READ_LEN: u8 = 4;

/// Outcome of a Chip Authentication round-trip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaOutcome {
    /// `MSE:Set AT` was refused by the card; existing PACE keys stay intact.
    MseRejected {
        /// Card-returned status word.
        sw: u16,
    },
    /// `GENERAL AUTHENTICATE` was refused by the card; existing PACE keys stay
    /// intact.
    GaRejected {
        /// Card-returned status word.
        sw: u16,
    },
    /// DG14 did not advertise a supported CA protocol/key pair; nothing was
    /// transmitted.
    NoSupportedProtocol,
    /// The DG14 CA public key was not a valid Brainpool P-384 uncompressed
    /// point; nothing was transmitted.
    UnsupportedCurve,
    /// MSE + GA succeeded and session keys rotated, but the post-rekey SM probe
    /// failed (MAC mismatch or card rejection).
    VerificationFailed {
        /// Diagnostic summary of the post-rekey verification failure.
        detail: String,
    },
    /// CA succeeded and the post-rekey SM probe verified under the CA-derived
    /// session keys.
    Verified {
        /// Human-readable protocol name (for example
        /// `id-CA-ECDH-AES-CBC-CMAC-256`).
        protocol_label: &'static str,
    },
}

/// Transport, command-assembly, or RNG failure during Chip Authentication.
#[derive(Debug)]
pub enum CaError<E> {
    /// Underlying secure-messaging / transport error before key rotation.
    Transport(SmError<E>),
    /// Transport state transition instead of a response APDU.
    Outcome(TransportOutcome),
    /// Command APDU exceeded short-form bounds.
    Command(CommandDataError),
    /// Operating-system randomness failure.
    Random(crate::rng::Failure),
}

impl<E: fmt::Display> fmt::Display for CaError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(err) => write!(f, "CA transport: {err}"),
            Self::Outcome(outcome) => write!(f, "CA transport state: {outcome}"),
            Self::Command(err) => write!(f, "CA command: {err}"),
            Self::Random(err) => write!(f, "CA random: {err}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display + 'static> core::error::Error for CaError<E> {}

fn random_brainpool_scalar()
-> Result<Zeroizing<NonZeroScalar<BrainpoolP384r1>>, crate::rng::Failure> {
    loop {
        let mut buffer = Zeroizing::new(FieldBytes::<BrainpoolP384r1>::default());
        crate::rng::fill(buffer.as_mut_slice())?;
        if let Some(scalar) = NonZeroScalar::<BrainpoolP384r1>::from_repr(*buffer).into_option() {
            return Ok(Zeroizing::new(scalar));
        }
    }
}

/// Drive a Chip Authentication v1 ECDH-AES-256 round-trip over Brainpool P-384
/// on an established [`SmTransport`], rotating its keys on success and
/// validating the rotation with a short SM-protected `READ BINARY` on
/// `probe_sfi` (typically `EF.DG1`).
///
/// # Errors
/// Returns [`CaError`] on transport, state-transition, command-assembly, or
/// OS-RNG failures before key rotation.
pub fn run_chip_authentication_brainpool_p384<T: CardTransport, O>(
    transport: &mut SmTransport<T, O>,
    proto_oid: &[u8],
    proto_label: &'static str,
    q_picc_uncompressed: &[u8],
    probe_sfi: u8,
) -> Result<CaOutcome, CaError<T::Error>> {
    let Some(q_picc) = Point::<BrainpoolP384r1>::decode_uncompressed(q_picc_uncompressed) else {
        return Ok(CaOutcome::UnsupportedCurve);
    };
    let Ok(sfi) = Sfi::new(probe_sfi) else {
        return Ok(CaOutcome::VerificationFailed {
            detail: "invalid post-rekey probe SFI".to_owned(),
        });
    };

    let mse_data = refineid_ber::tlv(TAG_CA_MECHANISM_OR_KEY, proto_oid).map_err(|_| {
        CaError::Command(CommandDataError::TooLong {
            got: proto_oid.len(),
        })
    })?;
    let mse_apdu = CommandApdu::case_3(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: MSE_INS,
            p1: CA_MSE_SET_AT_P1,
            p2: MSE_P2_AUTH_TEMPLATE,
        },
        &mse_data,
    )
    .map_err(CaError::Command)?;
    let mse_resp = transport
        .transmit(&mse_apdu)
        .map_err(CaError::Transport)?
        .into_response()
        .map_err(CaError::Outcome)?;
    if !mse_resp.is_ok() {
        return Ok(CaOutcome::MseRejected {
            sw: mse_resp.status_word().as_u16(),
        });
    }

    let d_pcd = random_brainpool_scalar().map_err(CaError::Random)?;
    let q_pcd = Point::<BrainpoolP384r1>::generator().scalar_mul(&d_pcd);
    let Some(q_pcd_encoded) = q_pcd.encode_uncompressed() else {
        return Ok(CaOutcome::UnsupportedCurve);
    };

    let inner_key =
        refineid_ber::tlv(TAG_CA_MECHANISM_OR_KEY, q_pcd_encoded.as_bytes()).map_err(|_| {
            CaError::Command(CommandDataError::TooLong {
                got: q_pcd_encoded.as_bytes().len(),
            })
        })?;
    let ga_payload = refineid_ber::tlv(TAG_DYNAMIC_AUTH_DATA, &inner_key).map_err(|_| {
        CaError::Command(CommandDataError::TooLong {
            got: inner_key.len(),
        })
    })?;
    let ga_apdu = GeneralAuthenticate {
        chain: false,
        payload: ga_payload,
    }
    .into_apdu()
    .map_err(CaError::Command)?;
    let ga_resp = transport
        .transmit(&ga_apdu)
        .map_err(CaError::Transport)?
        .into_response()
        .map_err(CaError::Outcome)?;
    if !ga_resp.is_ok() {
        return Ok(CaOutcome::GaRejected {
            sw: ga_resp.status_word().as_u16(),
        });
    }

    let shared_point = Zeroizing::new(q_picc.scalar_mul(&d_pcd));
    drop(d_pcd);
    let Some(k_x) = shared_point.x_coordinate() else {
        return Ok(CaOutcome::UnsupportedCurve);
    };
    transport
        .rekey_from_shared_secret(k_x.as_slice())
        .map_err(CaError::Transport)?;

    let probe_apdu = ReadBinary {
        class: ApduClass::Plain,
        offset: ReadBinaryOffset::BySfi { sfi, offset: 0 },
        le: VERIFY_PROBE_READ_LEN,
    }
    .into_apdu();
    match transport.transmit(&probe_apdu) {
        Ok(outcome) => match outcome.into_response() {
            Ok(resp) if resp.is_ok() => Ok(CaOutcome::Verified {
                protocol_label: proto_label,
            }),
            Ok(resp) => {
                transport.poison();
                Ok(CaOutcome::VerificationFailed {
                    detail: format!("post-rekey probe returned {}", resp.status_word()),
                })
            }
            Err(state) => {
                transport.poison();
                Ok(CaOutcome::VerificationFailed {
                    detail: format!("post-rekey probe state: {state}"),
                })
            }
        },
        Err(err) => {
            transport.poison();
            Ok(CaOutcome::VerificationFailed {
                detail: format!("{err}"),
            })
        }
    }
}

#[cfg(test)]
mod tests {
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
    const GA_INS: u8 = 0x86;
    const READ_BINARY_INS: u8 = 0xB0;
    const PROBE_BODY: &[u8] = &[0x61, 0x5B, 0x5F, 0x1F];
    const HEADER_INS_INDEX: usize = 1;
    const HEADER_P1_INDEX: usize = 2;
    const HEADER_LC_INDEX: usize = 4;
    const HEADER_DATA_START: usize = 5;

    struct CaMockCard {
        inner: OrganizationalCard,
        ca_scalar: NonZeroScalar<BrainpoolP384r1>,
        wrong_key: bool,
        probe_status: StatusWord,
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
        let can = Can::reconstruct(UnvalidatedCan::from_owned_text(TEST_CAN.to_owned()))
            .expect("valid CAN");
        let session = run_pace(&mut card, &access, &can).expect("PACE succeeds");
        let mut sm = SmTransport::new(card, session);
        let outcome = run_chip_authentication_brainpool_p384(
            &mut sm,
            OID_CA_ECDH_AES256,
            PROTOCOL_LABEL,
            &q_picc,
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
        let can = Can::reconstruct(UnvalidatedCan::from_owned_text(TEST_CAN.to_owned()))
            .expect("valid CAN");
        let session = run_pace(&mut card, &access, &can).expect("PACE succeeds");
        let mut sm = SmTransport::new(card, session);
        let outcome = run_chip_authentication_brainpool_p384(
            &mut sm,
            OID_CA_ECDH_AES256,
            PROTOCOL_LABEL,
            &q_picc,
            DG1_PROBE_SFI,
        )
        .expect("CA executes");
        assert!(matches!(outcome, CaOutcome::VerificationFailed { .. }));
        assert!(sm.into_parts().1.is_none());
    }

    #[test]
    fn chip_authentication_poisons_channel_when_probe_returns_error_status() {
        const SW_FILE_NOT_FOUND_SW1: u8 = 0x6A;
        const SW_FILE_NOT_FOUND_SW2: u8 = 0x82;

        let (mut card, q_picc) = CaMockCard::new(false);
        card.probe_status = StatusWord::from_bytes(SW_FILE_NOT_FOUND_SW1, SW_FILE_NOT_FOUND_SW2);
        let access = organizational_card_access();
        let can = Can::reconstruct(UnvalidatedCan::from_owned_text(TEST_CAN.to_owned()))
            .expect("valid CAN");
        let session = run_pace(&mut card, &access, &can).expect("PACE succeeds");
        let mut sm = SmTransport::new(card, session);
        let outcome = run_chip_authentication_brainpool_p384(
            &mut sm,
            OID_CA_ECDH_AES256,
            PROTOCOL_LABEL,
            &q_picc,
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
        let can = Can::reconstruct(UnvalidatedCan::from_owned_text(TEST_CAN.to_owned()))
            .expect("valid CAN");
        let session = run_pace(&mut card, &access, &can).expect("PACE succeeds");
        let mut sm = SmTransport::new(card, session);
        let outcome = run_chip_authentication_brainpool_p384(
            &mut sm,
            OID_CA_ECDH_AES256,
            PROTOCOL_LABEL,
            &q_picc,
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
}
