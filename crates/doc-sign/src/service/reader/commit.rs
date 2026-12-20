// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! In-transaction PIN verification, algorithm dispatch, and card signing.

use super::discovery::{SlotKeyReference, live_token_serial};
use super::error::{ReaderSignError, sign_err_to_kind, unlock_err_to_kind};
use super::flow::CARD_CHANGED_DURING_PROMPT;
use super::session::Prepared;
use crate::digest::Sha256;
use crate::document::DocumentPlan;
use crate::pin::{CardPin, PinEntryError, PinRole};
use crate::service::{LocalVerifyOutcome, SignSlot, verify_against_certificate};
use refineid_apdu::CardTransport;
use refineid_auth::{AuthError, PinOps as _, PinReferenceScheme, VerifyOutcome};
use refineid_cms::x509::{
    Certificate, EcCurve, MessageSignatureAlgorithm, OwnedCert, PublicKeyAlgorithm, SignedMessage,
    UnvalidatedSignature,
};
use refineid_digest::Sha384 as CoreSha384;
use refineid_pkcs15::{Pkcs15Ops as _, UnvalidatedCertificate};
use refineid_sign::{SignOps as _, SignScheme, SigningKey};

/// What VERIFY and the sign chain produced.
pub(super) struct Committed {
    /// Retry count surfaced by a non-Ok VERIFY status word.
    pub(super) pin_retries_after: Option<u8>,
    /// Raw signature bytes off the card.
    pub(super) signature_bytes: Vec<u8>,
    /// Rule E7 local-verify outcome.
    pub(super) local_verify: LocalVerifyOutcome,
    /// The retry status read immediately before VERIFY.
    pub(super) pin_status_before_verify: refineid_auth::verify::PinStatus,
}

/// What the card produced inside the PIN sequence: everything
/// [`super::flow::finish_signature`] needs once the card session is closed.
pub(super) struct CardSignOutput {
    /// DER of the slot cert that produced the signature.
    pub(super) cert_der: UnvalidatedCertificate,
    /// The same certificate, parsed, for the assembly parameters.
    pub(super) cert_owned: OwnedCert,
    /// Retry count surfaced by a non-Ok VERIFY status word.
    pub(super) pin_retries_after: Option<u8>,
    /// Raw signature bytes off the card.
    pub(super) signature_bytes: Vec<u8>,
    /// Rule E7 local-verify outcome.
    pub(super) local_verify: LocalVerifyOutcome,
    /// The half-built document the signature completes, when a
    /// format was asked for.
    pub(super) plan: Option<DocumentPlan>,
}

/// VERIFY `pin` for `slot` under the resolved `scheme` and hand back the
/// slot's key, ready to sign one digest.
///
/// The typed digits become the slot's [`crate::pin::Pin1`] or
/// [`crate::pin::Pin2`], so a PIN outside that role's bounds is refused
/// before any command. The citizen card is sent the padded stored-length
/// block, the organization card the bare typed digits. PIN 2 goes through
/// [`SignOps::unlock_qualified_key`](refineid_sign::SignOps::unlock_qualified_key),
/// which on the organization card makes DF.ESIGN -- where the qualified key
/// and PIN 2 live -- current before PIN 2 is sent.
pub(super) fn unlock_slot_key<'t, T: CardTransport>(
    transport: &'t mut T,
    slot: SignSlot,
    scheme: PinReferenceScheme,
    key_reference: Option<SlotKeyReference>,
    pin: CardPin,
) -> Result<SigningKey<'t, T>, ReaderSignError> {
    let sign_scheme = SignScheme::from(scheme);
    match (slot.pin_role(), pin) {
        (PinRole::Pin1, CardPin::Pin1(pin1)) => {
            let outcome = transport
                .verify_pin1_with_scheme(scheme, pin1)
                .map_err(|e| match e {
                    AuthError::RetryFloor(refusal) => ReaderSignError::RetryFloor(refusal),
                    AuthError::Pin2ChangeRequired => ReaderSignError::Pin2ChangeRequired,
                    other => ReaderSignError::Transport(format!("{other}")),
                })?;
            match outcome {
                VerifyOutcome::Ok => match key_reference {
                    Some(SlotKeyReference::Auth(reference)) => {
                        Ok(transport.authentication_key_with_reference(sign_scheme, reference))
                    }
                    None => Ok(transport.authentication_key(sign_scheme)),
                    Some(SlotKeyReference::Qualified(_)) => Err(ReaderSignError::Transport(
                        "discovered qualified-signature key reference cannot unlock authentication slot"
                            .to_owned(),
                    )),
                },
                rejected @ (VerifyOutcome::WrongPin { .. }
                | VerifyOutcome::Locked
                | VerifyOutcome::Other(_)) => Err(ReaderSignError::PinRejected {
                    slot,
                    outcome: rejected,
                }),
            }
        }
        (PinRole::Pin2, CardPin::Pin2(pin2)) => {
            let result = match key_reference {
                Some(SlotKeyReference::Qualified(reference)) => {
                    transport.unlock_qualified_key_with_reference(sign_scheme, reference, pin2)
                }
                None => transport.unlock_qualified_key(sign_scheme, pin2),
                Some(SlotKeyReference::Auth(_)) => {
                    return Err(ReaderSignError::Transport(
                        "discovered authentication key reference cannot unlock qualified-signature slot"
                            .to_owned(),
                    ));
                }
            };
            result.map_err(|e| unlock_err_to_kind(slot, e))
        }
        _ => Err(ReaderSignError::PinEntry(PinEntryError::Unavailable)),
    }
}

/// Dispatch the per-cert sign chain: RSA (PKCS#1 v1.5 SHA-256) or
/// ECDSA P-384 SHA-384, returning the raw signature bytes plus the
/// local-verify outcome. Unsupported curves / non-RSA SPKIs raise
/// the typed error kind without doing any APDU.
fn sign_dispatch_by_alg<T: CardTransport>(
    key: SigningKey<'_, T>,
    slot: SignSlot,
    cert: &Certificate<'_>,
    cert_algorithm: PublicKeyAlgorithm,
    signed_octets: SignedMessage<'_>,
    input_sha256: Sha256,
) -> Result<(Vec<u8>, LocalVerifyOutcome), ReaderSignError> {
    match cert_algorithm {
        PublicKeyAlgorithm::Rsa { .. } => {
            let signature = key
                .sign_prehashed_sha256_rsa(input_sha256)
                .map_err(sign_err_to_kind)?;
            verify_against_certificate(
                cert,
                MessageSignatureAlgorithm::RsaPkcs1Sha256,
                signed_octets,
                UnvalidatedSignature::new(signature.as_bytes()),
            )
            .map_err(ReaderSignError::LocalVerifyFailed)?;
            Ok((signature.into_bytes(), LocalVerifyOutcome::Ok))
        }
        PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => {
            let hash_sha384 = CoreSha384::of(signed_octets.as_bytes());
            let signature = key
                .sign_prehashed_sha384_ecdsa(hash_sha384)
                .map_err(sign_err_to_kind)?;
            verify_against_certificate(
                cert,
                MessageSignatureAlgorithm::EcdsaSha384Raw,
                signed_octets,
                UnvalidatedSignature::new(signature.as_bytes()),
            )
            .map_err(ReaderSignError::LocalVerifyFailed)?;
            Ok((signature.into_bytes(), LocalVerifyOutcome::Ok))
        }
        PublicKeyAlgorithm::Ec(curve) => Err(ReaderSignError::UnsupportedCurve { slot, curve }),
        PublicKeyAlgorithm::Other => Err(ReaderSignError::UnsupportedKeyType(slot)),
    }
}

/// The PIN transaction's body on either interface: select the PKCS#15
/// application -- the preparation ran outside the transaction, and the
/// context VERIFY relies on is established inside it -- then
/// [`commit_on_card`].
pub(super) fn commit_in_transaction<T: CardTransport>(
    transport: &mut T,
    slot: SignSlot,
    prepared: &Prepared,
    pin: CardPin,
    input_bytes: &[u8],
    input_sha256: Sha256,
) -> Result<Committed, ReaderSignError> {
    let selected = match prepared.application_aid.as_ref() {
        Some(aid) => transport.select_application(aid),
        None => transport.select_pkcs15_application(),
    };
    selected.map_err(|e| ReaderSignError::CertUnavailable {
        slot,
        detail: format!("select pkcs15 app: {e}"),
    })?;
    commit_on_card(transport, slot, prepared, pin, input_bytes, input_sha256)
}

/// VERIFY and the sign chain, inside the PIN transaction.
///
/// The prompt is the one moment the card is out of the flow's hands,
/// so the card that answers VERIFY must be the card prepared: its
/// serial is read again and compared before the PIN is sent. The VERIFY
/// then reads the counter again and applies the retry floor itself.
fn commit_on_card<T: CardTransport>(
    transport: &mut T,
    slot: SignSlot,
    prepared: &Prepared,
    pin: CardPin,
    input_bytes: &[u8],
    input_sha256: Sha256,
) -> Result<Committed, ReaderSignError> {
    if live_token_serial(transport, prepared.application_aid.as_ref())? != prepared.serial {
        return Err(ReaderSignError::DisplayedCard(
            CARD_CHANGED_DURING_PROMPT.to_owned(),
        ));
    }

    let signed_octets = prepared.plan.as_ref().map_or_else(
        || SignedMessage::new(input_bytes),
        DocumentPlan::to_be_signed,
    );
    // The RSA path signs this digest; the ECDSA path recomputes its
    // own SHA-384 from the same octets. Both stay in step with the
    // digest named in `document_signer`.
    let signed_sha256 = match prepared.plan {
        None => input_sha256,
        Some(_) => Sha256::of(signed_octets.as_bytes()),
    };

    // Branch on cert public-key shape per FINEID S4-1 v4.2 §4.2:
    // Older-scheme cards have an RSA-3072 key; Newer-scheme cards
    // have ECC P-384 (secp384r1) + SHA-384. The PSO chain selects the
    // right algRef, the right PSO:HASH hash size, and the right
    // signature-length expectation for each.
    let cert = prepared.cert_owned.view();
    let pin_status_before_verify = transport
        .pin_status_with_scheme(prepared.scheme, slot.pin_slot())
        .map_err(|e| ReaderSignError::Transport(format!("{e}")))?;
    let key = unlock_slot_key(
        transport,
        slot,
        prepared.scheme,
        prepared.key_reference,
        pin,
    )?;
    let (signature_bytes, local_verify) = sign_dispatch_by_alg(
        key,
        slot,
        &cert,
        cert.spki.algorithm(),
        signed_octets,
        signed_sha256,
    )?;
    Ok(Committed {
        pin_retries_after: None,
        signature_bytes,
        local_verify,
        pin_status_before_verify,
    })
}

/// The card's part of the signature, once the transaction has ended.
pub(super) fn finish_on_card(prepared: Prepared, committed: Committed) -> CardSignOutput {
    CardSignOutput {
        cert_der: prepared.cert_der,
        cert_owned: prepared.cert_owned,
        pin_retries_after: committed.pin_retries_after,
        signature_bytes: committed.signature_bytes,
        local_verify: committed.local_verify,
        plan: prepared.plan,
    }
}
