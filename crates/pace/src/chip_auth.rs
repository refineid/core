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
use elliptic_curve::NonZeroScalar;
use refineid_apdu::iso7816::{ReadBinary, ReadBinaryOffset};
use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CommandDataError, CommandHeader, Sfi, TransportOutcome,
};
use zeroize::Zeroizing;

use crate::commands::{GeneralAuthenticate, MSE_INS, MSE_P2_AUTH_TEMPLATE};
use crate::crypto::curve::Point;
use crate::handshake::random_scalar_mod_n;
use crate::secure_messaging::{SmError, SmTransport};

/// `id-CA-ECDH-AES-CBC-CMAC-256` OID content bytes (BSI TR-03110-3 section A.1).
const OID_CA_ECDH_AES256: &[u8] = &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x02, 0x04];

/// `MSE:Set AT` P1 for Chip Authentication ("set for computation",
/// BSI TR-03110-3 Annex B.11.1).
const CA_MSE_SET_AT_P1: u8 = 0x41;
/// Tag for the cryptographic mechanism OID and ephemeral public key object.
const TAG_CA_MECHANISM_OR_KEY: u8 = 0x80;
/// Tag for the Chip Authentication private key reference (`keyId`,
/// BSI TR-03110-3 Annex B.11.1 Table B.1).
const TAG_CA_KEY_ID: u8 = 0x84;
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
    random_scalar_mod_n::<BrainpoolP384r1, ()>(&mut crate::rng::fill).map_err(|err| match err {
        crate::handshake::PaceError::Random(failure) => failure,
        _ => crate::rng::Failure::UNEXPECTED,
    })
}

/// Encode a Chip Authentication `keyId` as minimal non-empty big-endian
/// unsigned octets for the `MSE:Set AT` private-key-reference tag
/// ([`TAG_CA_KEY_ID`], BSI TR-03110-3 Annex B.11.1).
fn encode_ca_key_id(key_id: u32) -> Vec<u8> {
    let bytes = key_id.to_be_bytes();
    let start = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    bytes[start..].to_vec()
}

/// Drive a Chip Authentication v1 ECDH-AES-256 round-trip over Brainpool P-384
/// on an established [`SmTransport`], rotating its keys on success and
/// validating the rotation with a short SM-protected `READ BINARY` on
/// `probe_sfi` (typically `EF.DG1`).
///
/// When `key_id` is `Some`, includes the BSI TR-03110-3 Annex B.11.1
/// private-key-reference tag in `MSE:Set AT` so multi-key cards select
/// the matching CA key.
///
/// # Errors
/// Returns [`CaError`] on transport, state-transition, command-assembly, or
/// OS-RNG failures before key rotation.
pub fn run_chip_authentication_brainpool_p384<T: CardTransport, O>(
    transport: &mut SmTransport<T, O>,
    proto_oid: &[u8],
    proto_label: &'static str,
    q_picc_uncompressed: &[u8],
    key_id: Option<u32>,
    probe_sfi: u8,
) -> Result<CaOutcome, CaError<T::Error>> {
    if proto_oid != OID_CA_ECDH_AES256 {
        return Ok(CaOutcome::NoSupportedProtocol);
    }
    let Some(q_picc) = Point::<BrainpoolP384r1>::decode_uncompressed(q_picc_uncompressed) else {
        return Ok(CaOutcome::UnsupportedCurve);
    };
    let Ok(sfi) = Sfi::new(probe_sfi) else {
        return Ok(CaOutcome::VerificationFailed {
            detail: "invalid post-rekey probe SFI".to_owned(),
        });
    };

    let mut mse_data = refineid_ber::tlv(TAG_CA_MECHANISM_OR_KEY, proto_oid).map_err(|_| {
        CaError::Command(CommandDataError::TooLong {
            got: proto_oid.len(),
        })
    })?;
    if let Some(id) = key_id {
        let encoded_id = encode_ca_key_id(id);
        let key_ref_tlv = refineid_ber::tlv(TAG_CA_KEY_ID, &encoded_id).map_err(|_| {
            CaError::Command(CommandDataError::TooLong {
                got: encoded_id.len(),
            })
        })?;
        mse_data.extend_from_slice(&key_ref_tlv);
    }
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
    if q_pcd_encoded.as_bytes() == q_picc_uncompressed {
        return Ok(CaOutcome::UnsupportedCurve);
    }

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
mod tests;
