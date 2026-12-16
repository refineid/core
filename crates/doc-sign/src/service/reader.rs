// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Signing with a card in this computer's reader.
//!
//! The one part of the service that needs PC/SC. The reader is picked
//! and the card session opened -- through PACE from the CAN on the
//! contactless interface -- the slot's certificate is read and the
//! document planned around it, the PIN is asked for and VERIFYed inside
//! one transaction that ends with a card reset, and the card's
//! signature is verified against that certificate before the document
//! is finished on the service's shared path.
//!
//! [`ReaderSignError`] names what fails here; what fails in the shared
//! part arrives as [`ReaderSignError::Document`].

use core::fmt;
use std::path::PathBuf;

use super::{
    AssembledDocument, BelowRequestedLevel, DocumentRequest, LocalVerifyOutcome, SignErrorKind,
    SignOutput, SignReport, SignSlot, SigningDevice, document_signer,
    ensure_visible_signature_format, finish_document, load_data_objects,
    verify_against_certificate,
};
use crate::digest::Sha256;
use crate::document::{self, DocumentPlan};
use crate::identity::{ChipSerial, CommonName, render_chip_serial};
use crate::pin::{CardPin, PinEntryError, PinRole, PinSource};
use crate::signed_name::BestSignatureTime;
use refineid_apdu::iso7816::AbsolutePath;
use refineid_apdu::status_word::StatusWord;
use refineid_apdu::{Aid, CardTransport};
use refineid_auth::{
    AuthError, PinOps as _, PinReferenceScheme, PinSlot, RetryFloorRefusal, VerifyOutcome,
    check_retry_floor_with_scheme,
};
use refineid_cms::x509::{
    Certificate, EcCurve, MessageSignatureAlgorithm, OwnedCert, PublicKeyAlgorithm,
};
use refineid_digest::Sha384 as CoreSha384;
use refineid_pace::{Can, PaceError, SmTransport, read_card_access, run_pace};
use refineid_pcsc::{
    PcscCard, PcscError, PcscTransactionCard, ReaderAccessCap, ReaderBackend,
    ReaderBackendOps as _, ReaderFilter, ReaderPickError,
};
use refineid_pkcs15::Pkcs15Ops as _;
use refineid_pkcs15::{
    AuthenticationKeyReference, CertSlot, DF_ESTONIAN_AWP_FID, DF_ESTONIAN_QSCD_FID,
    EF_ESTONIAN_2025_AUTH_CERT_FID, EF_ESTONIAN_2025_SIGN_CERT_FID, PKCS15_AID, Pkcs15Error,
    QualifiedKeyReference, UnvalidatedCertificate,
};
use refineid_sign::{
    KeyRef, QualifiedUnlockError, SignError, SignOps as _, SignScheme, SigningKey,
};

impl SignSlot {
    /// The key reference `MSE:SET DST` names for the key; a report's
    /// [`SignReport::slot`] gives the one it signed with.
    #[must_use]
    pub const fn key_ref(self) -> KeyRef {
        match self {
            Self::Authentication => KeyRef::Auth,
            Self::Qualified => KeyRef::Sign,
        }
    }

    /// The PIN that gates the key.
    const fn pin_slot(self) -> PinSlot {
        match self {
            Self::Authentication => PinSlot::Pin1,
            Self::Qualified => PinSlot::Pin2,
        }
    }

    /// The certificate whose public key pairs with the key, read once
    /// at session start and reused by the local verify.
    const fn cert_slot(self) -> CertSlot {
        match self {
            Self::Authentication => CertSlot::Authentication,
            Self::Qualified => CertSlot::Signature,
        }
    }
}

/// Why the flow refuses to VERIFY when the card in the reader after the
/// PIN prompt is not the card checked before it.
pub const CARD_CHANGED_DURING_PROMPT: &str = "the card changed while the PIN was entered";

/// Inputs.
#[derive(Debug)]
pub struct SignOptions {
    /// Filesystem path to the message bytes to sign. Loaded
    /// whole-file; the SHA-256 hash is computed inside refineid
    /// and sent to the card via `PSO:HASH` per FINEID S1
    /// v4.2 §3.5.
    pub input: PathBuf,
    /// Where the raw signature, or the finished document when
    /// [`Self::document`] is set, is written.
    pub output: SignOutput,
    /// Which key signs.
    pub slot: SignSlot,
    /// Optional output path for the DER bytes of the on-card cert
    /// that produced the signature. Pairs the signature with the
    /// cert it can be verified against -- enables offline
    /// third-party verify with no card.
    pub save_cert: Option<PathBuf>,
    /// Optional substring match against reader names. Required
    /// when more than one card is present; the picker errors
    /// out rather than guess.
    pub reader_filter: Option<String>,
    /// Card Access Number for the contactless interface, where
    /// the card seals PKCS#15 behind PACE. `None` on the contact
    /// interface. When the seal is hit and this is `None`, the
    /// flow fails with [`ReaderSignError::NeedCan`] so the CLI can
    /// prompt and retry. Never logged.
    pub can: Option<Can>,
    /// The serial of the card the operator was shown, as EF.TokenInfo
    /// names it, when a trusted inspection view captured one. Compared
    /// with the card in the reader before the PIN is asked for and
    /// again inside the PIN transaction, so a card swap cannot spend
    /// the PIN on an undisplayed identity. `None` signs whichever card
    /// is present (the CLI).
    pub expected_serial: Option<ChipSerial>,
    /// Produce a signed document rather than raw signature bytes.
    ///
    /// `None` keeps the original behaviour: `--out` receives the
    /// signature the card computed over the input file, and nothing
    /// else.
    pub document: Option<DocumentRequest>,
}

/// Why the card in this computer's reader did not sign.
///
/// The reader, the card session, the PIN and the sign chain have their
/// own variants. What fails in the service's shared part -- the
/// request, the document, the timestamps, the files -- arrives as
/// [`Self::Document`], the same [`SignErrorKind`] the phone path
/// reports. Card-side outcomes that don't preclude further action
/// (wrong PIN with retries left, etc.) are folded into
/// [`Self::PinRejected`].
#[derive(Debug)]
pub enum ReaderSignError {
    /// Reader-selection failure (none / multiple / bad filter).
    ReaderPick(ReaderPickError),
    /// PC/SC connect / transmit error.
    Pcsc(PcscError),
    /// The live card is not the card the operator was shown; refused
    /// before PIN verification.
    DisplayedCard(String),
    /// VERIFY of the slot's PIN returned a non-Ok outcome.
    PinRejected {
        /// Which key's PIN the VERIFY targeted.
        slot: SignSlot,
        /// Card-side outcome (`WrongPin{retries}`, `Locked`,
        /// `AuthenticationFailed`, ...).
        outcome: VerifyOutcome,
    },
    /// The card's retry counter for the slot's PIN is at or below the
    /// shared retry floor, blocked, or unreadable, so no VERIFY was
    /// sent. The counter is unaffected.
    RetryFloor(RetryFloorRefusal),
    /// The card enforces changing its initial PIN 2 before qualified
    /// signing is allowed (EstEID 2025, `GED24035_015` sections 3.1,
    /// 7.8.1 and 8.3.4: `DF 2F == 00`). No VERIFY PIN 2 was sent.
    Pin2ChangeRequired,
    /// The PIN entry produced no PIN; nothing was sent to the card.
    PinEntry(PinEntryError),
    /// Card returned an unexpected status word at one of the
    /// sign-chain stages.
    SignSw {
        /// Pipeline stage label (e.g. "MSE:SET DST",
        /// "PSO:HASH", "PSO:Compute Digital Signature").
        stage: &'static str,
        /// Card-returned status word per ISO 7816-4 §5.1.3, as the
        /// raw wire value for the diagnostic.
        sw: u16,
    },
    /// Card returned a signature with the wrong length (e.g. an
    /// ECDSA card on this RSA-pinned path).
    UnexpectedSignatureLength(usize),
    /// The on-card cert is missing or unparseable.
    CertUnavailable {
        /// Which key's certificate was read.
        slot: SignSlot,
        /// Human-readable detail from the cert reader / parser.
        detail: String,
    },
    /// Cert was readable but its public key type is not supported
    /// (not RSA, not ECDSA P-384, or uses explicit EC params).
    UnsupportedKeyType(SignSlot),
    /// Cert carries an EC key on a curve other than secp384r1.
    /// The Newer-scheme sign chain handles only secp384r1 + SHA-384
    /// (S4-1 v4.2 §4.2); the other supported curve OIDs land here
    /// rather than at the wire layer where the card would reject
    /// the algRef byte.
    UnsupportedCurve {
        /// Which key's certificate carried the curve.
        slot: SignSlot,
        /// Curve the cert was issued on.
        curve: EcCurve,
    },
    /// Cert + signature parsed but the local verify failed -- the card
    /// returned a signature that doesn't match the on-card public key
    /// over our input.
    LocalVerifyFailed(String),
    /// Lower-level transport / APDU failure not covered by the
    /// per-stage variants.
    Transport(String),
    /// The card sealed PKCS#15 behind PACE (contactless
    /// interface) and no CAN was provided to open it.
    NeedCan,
    /// PACE failed with the wrong-CAN signature: card-reported
    /// authentication failure or a mutual-auth tag mismatch.
    BadCan,
    /// PACE establishment failed for a non-CAN reason.
    Pace(String),
    /// The document's own failure, as the shared part of the service
    /// reports it: the request, the format, the certificate pairing,
    /// a timestamp authority, the long-term material, the input or
    /// the output file.
    Document(SignErrorKind),
}

impl fmt::Display for ReaderSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReaderPick(e) => write!(f, "{e}"),
            Self::Pcsc(e) => write!(f, "PC/SC: {e}"),
            Self::DisplayedCard(detail) => write!(f, "displayed card: {detail}"),
            Self::RetryFloor(refusal) => write!(f, "{refusal}"),
            Self::Pin2ChangeRequired => f.write_str("Change PIN 2 so you can sign documents."),
            Self::PinEntry(error) => write!(f, "{error}"),
            Self::PinRejected {
                slot,
                outcome: VerifyOutcome::WrongPin { retries_left },
            } => {
                write!(
                    f,
                    "{} rejected (wrong PIN, {retries_left} retries left)",
                    slot.pin_label()
                )
            }
            Self::PinRejected {
                slot,
                outcome: VerifyOutcome::Locked,
            } => {
                write!(
                    f,
                    "{} is blocked -- card needs a PUK unblock",
                    slot.pin_label()
                )
            }
            Self::PinRejected {
                slot,
                outcome: VerifyOutcome::Other(sw),
            } => {
                let sw_val = sw.as_u16();
                write!(
                    f,
                    "{} verify: unexpected SW={sw_val:#06X}",
                    slot.pin_label()
                )
            }
            Self::PinRejected {
                outcome: VerifyOutcome::Ok,
                ..
            } => write!(f, "internal: PinRejected(Ok) is not an error state"),
            Self::SignSw { stage, sw } => {
                write!(f, "sign chain failed at {stage}: SW={sw:#06X}")
            }
            Self::UnexpectedSignatureLength(n) => {
                write!(
                    f,
                    "card returned {n}-byte signature; expected 384 (RSA-3072)"
                )
            }
            Self::CertUnavailable { slot, detail } => {
                write!(
                    f,
                    "{} cert unavailable for local verify: {detail}",
                    slot.key_label()
                )
            }
            Self::UnsupportedKeyType(slot) => {
                write!(
                    f,
                    "{} cert has an unsupported key type (not RSA, not ECDSA P-384, or explicit EC params)",
                    slot.key_label()
                )
            }
            Self::UnsupportedCurve { slot, curve } => {
                write!(
                    f,
                    "{} cert is EC on {} ({}-bit); refineid currently only signs ECDSA on secp384r1",
                    slot.key_label(),
                    curve.label(),
                    curve.bits()
                )
            }
            Self::LocalVerifyFailed(s) => write!(f, "local verify failed: {s}"),
            Self::Transport(s) => write!(f, "transport: {s}"),
            Self::NeedCan => write!(
                f,
                "contactless card: the PKCS#15 application is sealed behind \
                 PACE; enter the CAN printed on the front of a personal card"
            ),
            Self::BadCan => write!(f, "PACE failed: the CAN did not match the card"),
            Self::Pace(s) => write!(f, "PACE: {s}"),
            Self::Document(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for ReaderSignError {}

impl From<PcscError> for ReaderSignError {
    fn from(e: PcscError) -> Self {
        Self::Pcsc(e)
    }
}

impl From<ReaderPickError> for ReaderSignError {
    fn from(e: ReaderPickError) -> Self {
        Self::ReaderPick(e)
    }
}

impl From<SignErrorKind> for ReaderSignError {
    fn from(e: SignErrorKind) -> Self {
        Self::Document(e)
    }
}

/// Ask the card which reference numbering it speaks.
///
/// A VERIFY status probe against an absent reference answers
/// `SW=6A88` without touching any retry counter, so the probe
/// costs one command and no risk.
fn resolve_pin_reference_scheme<T: CardTransport>(
    transport: &mut T,
) -> Result<PinReferenceScheme, ReaderSignError> {
    transport
        .resolve_pin_reference_scheme()
        .map_err(|e| ReaderSignError::Transport(format!("{e}")))
}

/// EF.PrKDF-discovered key reference typed by signing role so an
/// authentication reference can never reach a qualified unlock path.
#[derive(Debug, Clone, Copy)]
enum SlotKeyReference {
    Auth(AuthenticationKeyReference),
    Qualified(QualifiedKeyReference),
}

/// VERIFY `pin` for `slot` under the resolved `scheme` and hand back the
/// slot's key, ready to sign one digest.
///
/// The typed digits become the slot's [`Pin1`] or [`Pin2`], so a PIN
/// outside that role's bounds is refused before any command. The citizen
/// card is sent the padded stored-length block, the organization card
/// the bare typed digits. PIN 2 goes through
/// [`SignOps::unlock_qualified_key`], which on the organization card
/// makes DF.ESIGN -- where the qualified key and PIN 2 live -- current
/// before PIN 2 is sent.
fn unlock_slot_key<'t, T: CardTransport>(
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

/// Hoist [`QualifiedUnlockError`] onto [`ReaderSignError`]: a refused
/// PIN 2 is [`ReaderSignError::PinRejected`], a refused walk from the MF
/// to DF.ESIGN is a sign-chain status, and the rest is transport.
fn unlock_err_to_kind<TE: fmt::Display>(
    slot: SignSlot,
    e: QualifiedUnlockError<TE>,
) -> ReaderSignError {
    match e {
        QualifiedUnlockError::UnsupportedScheme(scheme) => ReaderSignError::Transport(format!(
            "qualified signing is not supported under {scheme:?}"
        )),
        QualifiedUnlockError::Pin2ChangeRequired
        | QualifiedUnlockError::Verify(AuthError::Pin2ChangeRequired) => {
            ReaderSignError::Pin2ChangeRequired
        }
        QualifiedUnlockError::PinRefused(outcome) => ReaderSignError::PinRejected { slot, outcome },
        QualifiedUnlockError::Directory(Pkcs15Error::Status(sw)) => ReaderSignError::SignSw {
            stage: "SELECT MF and DF.ESIGN",
            sw: sw.as_u16(),
        },
        directory @ QualifiedUnlockError::Directory(_) => {
            ReaderSignError::Transport(format!("{directory}"))
        }
        QualifiedUnlockError::Verify(AuthError::RetryFloor(refusal)) => {
            ReaderSignError::RetryFloor(refusal)
        }
        QualifiedUnlockError::Verify(verify) => ReaderSignError::Transport(format!("{verify}")),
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
    input_bytes: &[u8],
    input_sha256: Sha256,
) -> Result<(Vec<u8>, LocalVerifyOutcome), ReaderSignError> {
    match cert_algorithm {
        PublicKeyAlgorithm::Rsa { .. } => {
            let core_digest = *input_sha256.as_bytes();
            let signature = key
                .sign_prehashed_sha256_rsa(core_digest)
                .map_err(sign_err_to_kind)?;
            verify_against_certificate(
                cert,
                MessageSignatureAlgorithm::RsaPkcs1Sha256,
                input_bytes,
                signature.as_bytes(),
            )
            .map_err(ReaderSignError::LocalVerifyFailed)?;
            Ok((signature.into_bytes(), LocalVerifyOutcome::Ok))
        }
        PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => {
            let hash_sha384 = CoreSha384::of(input_bytes);
            let signature = key
                .sign_prehashed_sha384_ecdsa(*hash_sha384.as_bytes())
                .map_err(sign_err_to_kind)?;
            verify_against_certificate(
                cert,
                MessageSignatureAlgorithm::EcdsaSha384Raw,
                input_bytes,
                signature.as_bytes(),
            )
            .map_err(ReaderSignError::LocalVerifyFailed)?;
            Ok((signature.into_bytes(), LocalVerifyOutcome::Ok))
        }
        PublicKeyAlgorithm::Ec(curve) => Err(ReaderSignError::UnsupportedCurve { slot, curve }),
        PublicKeyAlgorithm::Other => Err(ReaderSignError::UnsupportedKeyType(slot)),
    }
}

/// A card session the signing flow drives: a reset in place, which
/// PACE starts from, and one PIN-bearing transaction ended with a card
/// reset.
pub trait SigningSession: CardTransport + Sized {
    /// The transport the PIN sequence's body receives.
    type Sequence<'a>: CardTransport;

    /// Reset the card in place, returning it to its post-ATR state.
    ///
    /// # Errors
    /// The backend's reset failure.
    fn reset_card(&mut self) -> Result<(), PcscError>;

    /// Run `body` inside one transaction that ends with a card reset,
    /// consuming the session.
    ///
    /// # Errors
    /// The backend's failure to begin or to end the transaction.
    fn pin_sequence<R>(
        self,
        body: impl for<'a> FnOnce(Self::Sequence<'a>) -> R,
    ) -> Result<R, PcscError>;
}

impl SigningSession for PcscCard {
    type Sequence<'a> = PcscTransactionCard<'a, 'a>;

    fn reset_card(&mut self) -> Result<(), PcscError> {
        self.reset()
    }

    fn pin_sequence<R>(
        self,
        body: impl for<'a> FnOnce(Self::Sequence<'a>) -> R,
    ) -> Result<R, PcscError> {
        Self::pin_sequence(self, |card: PcscTransactionCard<'_, '_>| body(card))
    }
}

/// Drive the full sign flow for `options.slot` on the one reader with a
/// card.
///
/// FINEID S1 v4.2 §3.5 + §3.6 + §3.7. Steps:
///
///   1. Open a PIN-sequence session against the picked reader; on the
///      contactless interface, establish PACE from `options.can`.
///   2. Select the FINEID PKCS#15 application, read the slot's
///      certificate, bind the document to it and to the displayed
///      card, and check the PIN's retry counter against the floor.
///   3. Ask `pin` for the PIN -- only now, with the card in hand and
///      its counter served -- holding no transaction while it asks.
///   4. Inside one transaction that ends with a card reset: refuse when
///      the card is not the one checked before the prompt, check the
///      counter again, VERIFY -- PIN 2 on an organization card after
///      selecting DF.ESIGN, where its qualified key lives -- run the
///      MSE:SET DST / PSO chain, and verify the signature locally
///      (Rule E7).
///   5. Assemble the document and fetch its timestamps with the card
///      session closed, and write the output.
///
/// A PIN that did not end in a signature is forgotten by `pin`
/// ([`PinSource::forget`]), so a source shared across documents asks
/// again rather than present it twice.
///
/// # Errors
/// Every failure surfaces as [`ReaderSignError`]: the reader, card,
/// PIN and sign-chain failures as its own variants, and the document's
/// own -- format, certificate pairing, timestamp, material, input and
/// output -- as [`ReaderSignError::Document`].
pub fn sign<B>(
    backend: &B,
    mut options: SignOptions,
    pin: &mut dyn PinSource,
) -> Result<SignReport, ReaderSignError>
where
    B: ReaderBackend<Error = PcscError>,
    B::Transport: SigningSession,
{
    if let Some(request) = options.document.as_ref() {
        request.validate_signing_policy()?;
    }
    let reader_id =
        backend.pick_single_reader(options.reader_filter.as_deref().map(ReaderFilter::new))?;

    let input_bytes = std::fs::read(&options.input).map_err(|source| SignErrorKind::InputRead {
        path: options.input.clone(),
        source,
    })?;
    // `Vec<u8>::len()` is bounded by available RAM; `usize`-to-`u64`
    // is a widening conversion on every target we ship (32-bit
    // `usize` fits in `u64`; 64-bit `usize` IS `u64`).
    let input_len: u64 = u64::try_from(input_bytes.len()).unwrap_or(u64::MAX);
    let input_sha256 = Sha256::of(&input_bytes);
    let slot = options.slot;

    let mut transport = backend.open_session(&reader_id, ReaderAccessCap::PinSequence)?;

    // SELECT the FINEID PKCS#15 application first: the slot's cert
    // lives under it, and the card needs it active before the cert can
    // be selected from the post-ATR state.
    //
    // Over the contactless interface the card refuses every
    // pre-PACE command with SW 6982 -- PKCS#15 only opens inside
    // a PACE secure channel keyed from the CAN. On that answer,
    // establish PACE and run the identical chain through the SM
    // wrapper: the ops traits are generic over `CardTransport`
    // and `SmTransport` is one, so the chain code is shared. The
    // sign key's access condition is plain CHV with no interface
    // restriction (FINEID S4-1 v4.2 s8.1.7-9), which is what
    // licenses contactless signing at all.
    let on_card = match transport.select_pkcs15_application() {
        Ok(()) => {
            let prepared =
                prepare_on_card(&mut transport, &options, &input_bytes).inspect_err(|_| {
                    pin.forget();
                })?;
            let presented = present_pin(
                pin,
                slot,
                prepared.scheme,
                prepared.pin_status,
                |pin_bytes| {
                    transport.pin_sequence(|mut card| {
                        commit_in_transaction(
                            &mut card,
                            slot,
                            &prepared,
                            pin_bytes,
                            &input_bytes,
                            input_sha256,
                        )
                    })?
                },
            );
            finish_on_card(prepared, presented?)
        }
        Err(Pkcs15Error::Status(StatusWord::SecurityNotSatisfied)) => {
            let Some(can) = options.can.take() else {
                return Err(ReaderSignError::NeedCan);
            };
            // Start PACE from a clean card. The reset clears two
            // states that otherwise make PACE fail for reasons
            // that have nothing to do with the CAN the operator
            // typed: the probe SELECT above (which left the card
            // outside MF, so MSE:Set AT answers SW=0x6999), and a
            // CAN suspended by an earlier failed PACE, which the
            // card reports exactly like a wrong CAN until it is
            // reset (BSI TR-03110-3 §2.4).
            transport
                .reset_card()
                .map_err(|e| ReaderSignError::Pace(format!("reset before PACE: {e}")))?;
            // EF.CardAccess is read from the MF and PACE's MSE:Set AT
            // is only accepted in MF context: the reset lands the card
            // there already; selecting MF makes the requirement
            // explicit and survives a backend whose reset leaves
            // selection elsewhere.
            transport
                .select_mf()
                .map_err(|e| ReaderSignError::Pace(format!("SELECT MF before PACE: {e}")))?;
            // EF.CardAccess names the domain parameter PACE runs over.
            let card_access = read_card_access(&mut transport).map_err(|e| pace_err_to_kind(&e))?;
            let session =
                run_pace(&mut transport, &card_access, &can).map_err(|e| pace_err_to_kind(&e))?;
            drop(can);
            let mut sm = SmTransport::new(transport, session);
            sm.select_pkcs15_application()
                .map_err(|e| ReaderSignError::CertUnavailable {
                    slot,
                    detail: format!("select pkcs15 app under SM: {e}"),
                })?;
            let prepared = prepare_on_card(&mut sm, &options, &input_bytes).inspect_err(|_| {
                pin.forget();
            })?;
            // The secure channel's keys and counter carry into the
            // transaction: the card is not reset between the two.
            let (transport, Some(session)) = sm.into_parts() else {
                return Err(ReaderSignError::CertUnavailable {
                    slot,
                    detail: "PACE secure channel poisoned before PIN presentation".to_owned(),
                });
            };
            let presented = present_pin(
                pin,
                slot,
                prepared.scheme,
                prepared.pin_status,
                |pin_bytes| {
                    transport.pin_sequence(|card| {
                        let mut sm = SmTransport::new(card, session);
                        commit_in_transaction(
                            &mut sm,
                            slot,
                            &prepared,
                            pin_bytes,
                            &input_bytes,
                            input_sha256,
                        )
                    })?
                },
            );
            finish_on_card(prepared, presented?)
        }
        Err(e) => {
            return Err(ReaderSignError::CertUnavailable {
                slot,
                detail: format!("select pkcs15 app: {e}"),
            });
        }
    };
    let chain = finish_signature(&options, on_card)?;

    let signature_len = chain.signature_bytes.len();
    let output_len = chain.output_bytes.len();
    let signature_path = options.output.write(
        chain.best_signature_time,
        chain.below_requested_level.as_ref(),
        &chain.output_bytes,
    )?;

    let cert_path = if let Some(path) = &options.save_cert {
        std::fs::write(path, chain.cert_der.as_bytes()).map_err(|source| {
            SignErrorKind::SignatureWrite {
                path: path.clone(),
                source,
            }
        })?;
        Some(path.clone())
    } else {
        None
    };

    Ok(SignReport {
        device: SigningDevice::Reader(reader_id.as_str().to_owned()),
        slot,
        input_len,
        input_sha256,
        signature_path,
        cert_path,
        signature_len,
        timestamps: chain.timestamps,
        best_signature_time: chain.best_signature_time,
        output_len,
        cert_subject_cn: chain.cert_subject_cn,
        pin_retries_after: chain.pin_retries_after,
        local_verify: chain.local_verify,
        below_requested_level: chain.below_requested_level,
        timestamp_warnings: chain.timestamp_warnings,
    })
}

/// Ask `pin` for `slot`'s PIN and hand it to `verify`. Unless the card
/// signed, the source forgets the PIN: one the card refused, one typed
/// for a card that has since changed, or one whose sequence failed
/// before or after VERIFY is never presented again.
fn present_pin(
    pin: &mut dyn PinSource,
    slot: SignSlot,
    scheme: PinReferenceScheme,
    pin_status: refineid_auth::verify::PinStatus,
    verify: impl FnOnce(CardPin) -> Result<Committed, ReaderSignError>,
) -> Result<Committed, ReaderSignError> {
    let retry_limit = scheme.pin_retry_limit();
    if slot.pin_role() == PinRole::Pin1 {
        let keep_pre = matches!(
            pin_status,
            refineid_auth::verify::PinStatus::Remaining(r) if r.get() == retry_limit
        );
        if !keep_pre {
            pin.forget();
        }
    }

    let outcome = verify(
        pin.pin(slot.pin_role())
            .map_err(ReaderSignError::PinEntry)?,
    );

    match &outcome {
        Ok(committed) => {
            let keep = if slot.pin_role() == PinRole::Pin1 {
                matches!(
                    committed.pin_status_before_verify,
                    refineid_auth::verify::PinStatus::Remaining(r) if r.get() == retry_limit
                )
            } else {
                true
            };
            if !keep {
                pin.forget();
            }
        }
        Err(_) => {
            pin.forget();
        }
    }
    outcome
}

/// The PIN transaction's body on either interface: select the PKCS#15
/// application -- the preparation ran outside the transaction, and the
/// context VERIFY relies on is established inside it -- then
/// [`commit_on_card`].
fn commit_in_transaction<T: CardTransport>(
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

/// What the card established before the PIN prompt: the slot's
/// certificate, the document bound to it, the PIN reference numbering
/// and the card's serial.
struct Prepared {
    /// DER of the slot cert.
    cert_der: UnvalidatedCertificate,
    /// The same certificate, parsed.
    cert_owned: OwnedCert,
    /// The half-built document the signature completes, when a format
    /// was asked for.
    plan: Option<DocumentPlan>,
    /// The PIN reference numbering the card declared.
    scheme: PinReferenceScheme,
    /// Discovered PKCS#15 application AID when directory discovery
    /// resolved the card; `None` selects standard [`PKCS15_AID`].
    application_aid: Option<Aid>,
    /// Optional EF.PrKDF-discovered key reference for cards whose key
    /// references are discovered via PKCS#15 directories (e.g. EstEID 2025).
    key_reference: Option<SlotKeyReference>,
    /// The serial EF.TokenInfo named before the prompt.
    serial: Option<ChipSerial>,
    /// The retry status read before the prompt.
    pin_status: refineid_auth::verify::PinStatus,
}

/// Certificate and directory metadata resolved for one signing slot.
struct SlotCertificateDiscovery {
    cert_der: UnvalidatedCertificate,
    key_reference: Option<SlotKeyReference>,
    application_aid: Option<Aid>,
    discovered_pin_reference: Option<u8>,
}

/// Whether a PKCS#15 read failure indicates a fatal transport, card
/// state, or secure-channel error that must abort certificate fallback
/// immediately instead of probing further paths.
fn is_fatal_pkcs15_error<E>(error: &Pkcs15Error<E>) -> bool {
    matches!(
        error,
        Pkcs15Error::Transport(_)
            | Pkcs15Error::Outcome(_)
            | Pkcs15Error::Status(
                StatusWord::SecurityNotSatisfied | StatusWord::SmDataObjectsIncorrect
            )
    )
}

/// Whether a PKCS#15 directory-discovery failure must terminate fallback
/// immediately rather than dropping through to hardcoded paths.
///
/// In addition to transport/card-state errors, [`Pkcs15Error::InvalidData`]
/// indicates that a live PKCS#15 directory exists and is malformed or
/// ambiguous (for example multiple `nonRepudiation` signing keys), so
/// bypassing it via hardcoded paths would violate fail-closed discovery.
fn is_terminal_discovery_error<E>(error: &Pkcs15Error<E>) -> bool {
    is_fatal_pkcs15_error(error) || matches!(error, Pkcs15Error::InvalidData(_))
}

/// Read the slot certificate using the FINEID direct paths first, falling
/// back to ISO/IEC 7816-15 EF.ODF discovery (standard [`PKCS15_AID`], then
/// EF.DIR `"Estonian eID"` label discovery for custom AIDs) and EstEID
/// 2025 default paths (`ADF1/3411` or `ADF2/3421`) when FINEID EFs are
/// absent. Aborts immediately on fatal transport/card-state errors or
/// ambiguous/malformed PKCS#15 directories, and leaves the resolved
/// PKCS#15 application selected on success.
fn read_slot_certificate<T: CardTransport>(
    transport: &mut T,
    slot: SignSlot,
) -> Result<SlotCertificateDiscovery, ReaderSignError> {
    let primary_err = match transport.read_certificate(slot.cert_slot()) {
        Ok(cert_der) => {
            return Ok(SlotCertificateDiscovery {
                cert_der,
                key_reference: None,
                application_aid: None,
                discovered_pin_reference: None,
            });
        }
        Err(err) => {
            if is_fatal_pkcs15_error(&err) {
                return Err(ReaderSignError::CertUnavailable {
                    slot,
                    detail: format!("read: {err}"),
                });
            }
            err
        }
    };

    let alt = match slot.cert_slot() {
        CertSlot::Authentication => CertSlot::AuthenticationAlt,
        CertSlot::Signature => CertSlot::SignatureAlt,
        other => other,
    };
    let alt_err = match transport.read_certificate(alt) {
        Ok(cert_der) => {
            return Ok(SlotCertificateDiscovery {
                cert_der,
                key_reference: None,
                application_aid: None,
                discovered_pin_reference: None,
            });
        }
        Err(err) => {
            if is_fatal_pkcs15_error(&err) {
                return Err(ReaderSignError::CertUnavailable {
                    slot,
                    detail: format!("read alt: {err}"),
                });
            }
            err
        }
    };

    // Fallback 1: ISO/IEC 7816-15 EF.ODF discovery under standard PKCS15_AID.
    let mut fallback_notes = Vec::new();
    if let Ok(standard_aid) = Aid::from_slice(PKCS15_AID) {
        let std_result = match slot {
            SignSlot::Authentication => transport
                .discover_authentication_profile(&standard_aid)
                .and_then(|profile| {
                    let cert = transport.read_certificate_at(profile.auth_cert_path())?;
                    let aid = profile.application_aid().clone();
                    transport.select_application(&aid)?;
                    Ok(SlotCertificateDiscovery {
                        cert_der: UnvalidatedCertificate::new(cert.into_bytes()),
                        key_reference: Some(SlotKeyReference::Auth(profile.auth_key_reference())),
                        application_aid: Some(aid),
                        discovered_pin_reference: Some(profile.pin1().reference()),
                    })
                }),
            SignSlot::Qualified => transport
                .discover_qualified_signature_profile(&standard_aid)
                .and_then(|profile| {
                    let cert = transport.read_certificate_at(profile.sign_cert_path())?;
                    let aid = profile.application_aid().clone();
                    transport.select_application(&aid)?;
                    Ok(SlotCertificateDiscovery {
                        cert_der: UnvalidatedCertificate::new(cert.into_bytes()),
                        key_reference: Some(SlotKeyReference::Qualified(
                            profile.sign_key_reference(),
                        )),
                        application_aid: Some(aid),
                        discovered_pin_reference: Some(profile.pin2().reference()),
                    })
                }),
        };
        match std_result {
            Ok(found) => return Ok(found),
            Err(err) => {
                if is_terminal_discovery_error(&err) {
                    return Err(ReaderSignError::CertUnavailable {
                        slot,
                        detail: format!("pkcs15 discovery: {err}"),
                    });
                }
                fallback_notes.push(format!("pkcs15 discovery: {err}"));
            }
        }
    }

    // Fallback 2: EF.DIR "Estonian eID" label discovery (custom AIDs).
    let dir_result = match slot {
        SignSlot::Authentication => transport
            .discover_estonian_authentication_profile()
            .and_then(|profile| {
                let cert = transport.read_certificate_at(profile.auth_cert_path())?;
                let aid = profile.application_aid().clone();
                transport.select_application(&aid)?;
                Ok(SlotCertificateDiscovery {
                    cert_der: UnvalidatedCertificate::new(cert.into_bytes()),
                    key_reference: Some(SlotKeyReference::Auth(profile.auth_key_reference())),
                    application_aid: Some(aid),
                    discovered_pin_reference: Some(profile.pin1().reference()),
                })
            }),
        SignSlot::Qualified => transport
            .discover_estonian_qualified_signature_profile()
            .and_then(|profile| {
                let cert = transport.read_certificate_at(profile.sign_cert_path())?;
                let aid = profile.application_aid().clone();
                transport.select_application(&aid)?;
                Ok(SlotCertificateDiscovery {
                    cert_der: UnvalidatedCertificate::new(cert.into_bytes()),
                    key_reference: Some(SlotKeyReference::Qualified(profile.sign_key_reference())),
                    application_aid: Some(aid),
                    discovered_pin_reference: Some(profile.pin2().reference()),
                })
            }),
    };
    match dir_result {
        Ok(found) => return Ok(found),
        Err(err) => {
            if is_terminal_discovery_error(&err) {
                return Err(ReaderSignError::CertUnavailable {
                    slot,
                    detail: format!("EF.DIR discovery: {err}"),
                });
            }
            fallback_notes.push(format!("EF.DIR discovery: {err}"));
        }
    }

    // Fallback 3: documented EstEID 2025 default paths (GED24035_015 s8.5).
    let default_steps = match slot {
        SignSlot::Authentication => vec![DF_ESTONIAN_AWP_FID, EF_ESTONIAN_2025_AUTH_CERT_FID],
        SignSlot::Qualified => vec![DF_ESTONIAN_QSCD_FID, EF_ESTONIAN_2025_SIGN_CERT_FID],
    };
    if let Ok(path) = AbsolutePath::new(default_steps) {
        let default_result = transport.select_pkcs15_application().and_then(|()| {
            transport.select_path(&path)?;
            let read_result = transport.read_binary_der_object(slot.cert_slot().label());
            let reselect_result = transport.select_pkcs15_application();
            let bytes = read_result?;
            reselect_result?;
            Ok(UnvalidatedCertificate::new(bytes))
        });
        match default_result {
            Ok(cert_der) => {
                return Ok(SlotCertificateDiscovery {
                    cert_der,
                    key_reference: None,
                    application_aid: None,
                    discovered_pin_reference: None,
                });
            }
            Err(err) => {
                if is_fatal_pkcs15_error(&err) {
                    return Err(ReaderSignError::CertUnavailable {
                        slot,
                        detail: format!("default EstEID path: {err}"),
                    });
                }
                fallback_notes.push(format!("default EstEID path: {err}"));
            }
        }
    }

    Err(ReaderSignError::CertUnavailable {
        slot,
        detail: format!(
            "read: {primary_err}; alt: {alt_err}; {}",
            fallback_notes.join("; ")
        ),
    })
}

/// What VERIFY and the sign chain produced.
struct Committed {
    /// Retry count surfaced by a non-Ok VERIFY status word.
    pin_retries_after: Option<u8>,
    /// Raw signature bytes off the card.
    signature_bytes: Vec<u8>,
    /// Rule E7 local-verify outcome.
    local_verify: LocalVerifyOutcome,
    /// The retry status read immediately before VERIFY.
    pin_status_before_verify: refineid_auth::verify::PinStatus,
}

/// The card-facing preparation both interface paths share once the
/// PKCS#15 application is selected on `transport`: cert read + parse,
/// the document bound to the cert and the displayed card, the PIN
/// reference numbering, and the retry floor. Runs before the PIN is
/// asked for, so a missing cert, a swapped card, a malformed request
/// or a counter below the floor ends the flow without a prompt.
fn prepare_on_card<T: CardTransport>(
    transport: &mut T,
    options: &SignOptions,
    input_bytes: &[u8],
) -> Result<Prepared, ReaderSignError> {
    let slot = options.slot;
    let SlotCertificateDiscovery {
        cert_der,
        key_reference,
        application_aid,
        discovered_pin_reference,
    } = read_slot_certificate(transport, slot)?;
    let serial = live_token_serial(transport, application_aid.as_ref())?;
    if let Some(expected) = options.expected_serial.as_ref() {
        ensure_expected_serial(expected, serial.as_ref())?;
    }
    let cert_owned =
        OwnedCert::from_der(cert_der.as_bytes()).map_err(|e| ReaderSignError::CertUnavailable {
            slot,
            detail: format!("parse: {e}"),
        })?;

    // What the card will sign, for a document: a structure built around
    // the certificate just read -- CAdES signed attributes, or a
    // canonical ds:SignedInfo -- which is why this cannot happen before
    // the card is open.
    let plan = match options.document {
        None => None,
        Some(ref request) => {
            let cert = cert_owned.view();
            let parameters =
                document_signer(&cert, cert.spki.algorithm(), slot, request.signing_time)?;
            let objects = load_data_objects(&options.input, request, input_bytes)?;
            ensure_visible_signature_format(request)?;
            request.check_signer_path(cert_der.as_bytes())?;
            Some(
                document::plan(request.format, objects, &parameters, &request.metadata)
                    .map_err(SignErrorKind::Document)?,
            )
        }
    };

    // The reference numbering is the card's to declare (citizen
    // S1 v4.2, organizational S4-2 v4.0, or Estonian eID), resolved by
    // counter-safe probes before any PIN is asked for.
    let scheme = resolve_pin_reference_scheme(transport)?;
    if let Some(discovered_ref) = discovered_pin_reference
        && discovered_ref != scheme.reference(slot.pin_slot())
    {
        return Err(ReaderSignError::CertUnavailable {
            slot,
            detail: format!(
                "EF.AOD PIN reference {discovered_ref:#04X} disagrees with resolved {:?} reference {:#04X}",
                scheme,
                scheme.reference(slot.pin_slot())
            ),
        });
    }
    let pin_status = check_slot_retry_floor(transport, slot, scheme)?;
    let pin_is_blocked = matches!(pin_status, refineid_auth::verify::PinStatus::Locked)
        || matches!(
            pin_status,
            refineid_auth::verify::PinStatus::Remaining(retries) if retries.is_exhausted()
        );
    if slot.pin_role() == PinRole::Pin2 && !pin_is_blocked {
        let requires_change = transport
            .pin2_requires_change_before_signing_with_scheme(scheme)
            .map_err(|e| ReaderSignError::Transport(format!("{e}")))?;
        if requires_change {
            return Err(ReaderSignError::Pin2ChangeRequired);
        }
    }
    Ok(Prepared {
        cert_der,
        cert_owned,
        plan,
        scheme,
        application_aid,
        key_reference,
        serial,
        pin_status,
    })
}

/// Refuse when the slot's PIN counter is below the shared retry floor,
/// before the PIN is asked for. The VERIFY applies the same rule on its
/// own probe when the PIN is presented; this earlier reading spares the
/// holder a prompt whose entry would not be sent.
fn check_slot_retry_floor<T: CardTransport>(
    transport: &mut T,
    slot: SignSlot,
    scheme: PinReferenceScheme,
) -> Result<refineid_auth::verify::PinStatus, ReaderSignError> {
    let status = transport
        .pin_status_with_scheme(scheme, slot.pin_slot())
        .map_err(|e| ReaderSignError::Transport(format!("{e}")))?;
    check_retry_floor_with_scheme(slot.pin_slot().into(), status, scheme)
        .map_err(ReaderSignError::RetryFloor)?;
    Ok(status)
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

    let signed_octets: &[u8] = prepared
        .plan
        .as_ref()
        .map_or(input_bytes, DocumentPlan::to_be_signed);
    // The RSA path signs this digest; the ECDSA path recomputes its
    // own SHA-384 from the same octets. Both stay in step with the
    // digest named in `document_signer`.
    let signed_sha256 = match prepared.plan {
        None => input_sha256,
        Some(_) => Sha256::of(signed_octets),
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
fn finish_on_card(prepared: Prepared, committed: Committed) -> CardSignOutput {
    CardSignOutput {
        cert_der: prepared.cert_der,
        cert_owned: prepared.cert_owned,
        pin_retries_after: committed.pin_retries_after,
        signature_bytes: committed.signature_bytes,
        local_verify: committed.local_verify,
        plan: prepared.plan,
    }
}

/// What the card produced inside the PIN sequence: everything
/// [`finish_signature`] needs once the card session is closed.
struct CardSignOutput {
    /// DER of the slot cert that produced the signature.
    cert_der: UnvalidatedCertificate,
    /// The same certificate, parsed, for the assembly parameters.
    cert_owned: OwnedCert,
    /// Retry count surfaced by a non-Ok VERIFY status word.
    pin_retries_after: Option<u8>,
    /// Raw signature bytes off the card.
    signature_bytes: Vec<u8>,
    /// Rule E7 local-verify outcome.
    local_verify: LocalVerifyOutcome,
    /// The half-built document the signature completes, when a
    /// format was asked for.
    plan: Option<DocumentPlan>,
}

/// Output of [`finish_signature`]: what [`sign`] still needs once the
/// document is assembled.
struct SignChainOutput {
    /// DER of the slot cert that produced the signature.
    cert_der: UnvalidatedCertificate,
    /// Subject CN for the report.
    cert_subject_cn: Option<CommonName>,
    /// Retry count surfaced by a non-Ok VERIFY status word; see
    /// [`SignReport::pin_retries_after`].
    pin_retries_after: Option<u8>,
    /// Raw signature bytes off the card.
    signature_bytes: Vec<u8>,
    /// Timestamp tokens actually obtained.
    timestamps: usize,
    /// The earliest validated signature timestamp's `genTime`.
    best_signature_time: Option<BestSignatureTime>,
    /// What gets written to the output: the raw signature for a bare
    /// sign, or the finished document when a format was asked for.
    output_bytes: Vec<u8>,
    /// Rule E7 local-verify outcome.
    local_verify: LocalVerifyOutcome,
    /// Set when a development build saved the document below the
    /// requested level.
    below_requested_level: Option<BelowRequestedLevel>,
    /// Non-fatal timestamp authority refusals when another authority
    /// succeeded.
    timestamp_warnings: Vec<String>,
}

/// Complete the signature once the card session is closed.
///
/// The local verify inside the PIN sequence proved the card signed
/// what was asked. Only now is it worth assembling, because assembly
/// can still fail -- a CAdES that outgrew the hole reserved in a
/// PDF -- and because assembly fetches timestamps from the network,
/// which never happens while the reader is held.
fn finish_signature(
    options: &SignOptions,
    on_card: CardSignOutput,
) -> Result<SignChainOutput, ReaderSignError> {
    let CardSignOutput {
        cert_der,
        cert_owned,
        pin_retries_after,
        signature_bytes,
        local_verify,
        plan,
    } = on_card;
    let cert_subject_cn = cert_owned.view().subject.common_name();
    let assembled = match (options.document.as_ref(), plan) {
        (Some(request), Some(plan)) => {
            finish_document(request, plan, &cert_owned, options.slot, &signature_bytes)?
        }
        (None, _) | (Some(_), None) => AssembledDocument {
            bytes: signature_bytes.clone(),
            timestamps: 0,
            best_signature_time: None,
            below_requested: None,
            timestamp_warnings: Vec::new(),
        },
    };

    Ok(SignChainOutput {
        cert_der,
        cert_subject_cn,
        pin_retries_after,
        signature_bytes,
        timestamps: assembled.timestamps,
        best_signature_time: assembled.best_signature_time,
        output_bytes: assembled.bytes,
        local_verify,
        below_requested_level: assembled.below_requested,
        timestamp_warnings: assembled.timestamp_warnings,
    })
}

/// The serial of the card in the reader, as EF.TokenInfo names it.
fn live_token_serial<T: CardTransport>(
    transport: &mut T,
    application_aid: Option<&Aid>,
) -> Result<Option<ChipSerial>, ReaderSignError> {
    let token = match application_aid {
        Some(aid) => transport.read_token_info_in_application(aid),
        None => transport.read_token_info(),
    }
    .map_err(|error| {
        ReaderSignError::DisplayedCard(format!("cannot re-read EF.TokenInfo: {error}"))
    })?;
    Ok(token.serial_number_hex().cloned().map(render_chip_serial))
}

fn ensure_expected_serial(
    expected: &ChipSerial,
    live: Option<&ChipSerial>,
) -> Result<(), ReaderSignError> {
    match live {
        Some(live) if live == expected => Ok(()),
        Some(_different) => Err(ReaderSignError::DisplayedCard(
            "the card in the reader is not the card displayed by the application".to_owned(),
        )),
        None => Err(ReaderSignError::DisplayedCard(
            "the card does not publish a PKCS#15 serial for session binding".to_owned(),
        )),
    }
}

/// Hoist [`PaceError`] onto [`ReaderSignError`], with the
/// same wrong-CAN classification `emrtd::read_personal_data`
/// applies: a card-reported authentication failure or a
/// mutual-auth tag mismatch both mean the CAN-derived key
/// disagreed with the card.
fn pace_err_to_kind<TE: fmt::Display>(e: &PaceError<TE>) -> ReaderSignError {
    match e {
        PaceError::Status(_, sw) if *sw == StatusWord::AuthenticationFailed => {
            ReaderSignError::BadCan
        }
        PaceError::AuthMismatch => ReaderSignError::BadCan,
        _ => ReaderSignError::Pace(format!("{e}")),
    }
}

/// Hoist [`SignError`] variants onto [`ReaderSignError`].
fn sign_err_to_kind<TE: fmt::Display>(e: SignError<TE>) -> ReaderSignError {
    match e {
        SignError::Transport(t) => ReaderSignError::Transport(format!("{t}")),
        SignError::Outcome(outcome) => ReaderSignError::Transport(format!("{outcome}")),
        SignError::Status(stage, sw) => ReaderSignError::SignSw {
            stage,
            sw: sw.as_u16(),
        },
        SignError::Command(err) => ReaderSignError::Transport(format!("{err}")),
        SignError::UnsupportedKey { scheme, key } => {
            ReaderSignError::Transport(format!("key {key:?} is not supported under {scheme:?}"))
        }
        SignError::UnexpectedSignatureLength { got, .. } => {
            ReaderSignError::UnexpectedSignatureLength(got)
        }
        SignError::MalformedSignature => {
            ReaderSignError::Transport("card returned a degenerate zero signature".to_owned())
        }
    }
}

#[cfg(test)]
mod tests;
