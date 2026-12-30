// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Reader signing options, slot mappings, and end-to-end orchestration.

use std::path::PathBuf;

use super::commit::{CardSignOutput, commit_in_transaction, finish_on_card};
use super::error::{ReaderSignError, pace_err_to_kind};
use super::session::{SigningSession, prepare_on_card, present_pin};
use crate::digest::Sha256;
use crate::identity::{ChipSerial, CommonName};
use crate::pin::PinSource;
use crate::service::VerifiedSignature;
use crate::service::{
    AssembledDocument, BelowRequestedLevel, DocumentRequest, LocalVerifyOutcome, SignErrorKind,
    SignOutput, SignReport, SignSlot, SigningDevice, finish_document,
};
use crate::signed_name::BestSignatureTime;
use refineid_apdu::status_word::StatusWord;
use refineid_auth::PinSlot;
use refineid_pace::{Can, SmTransport, read_card_access, run_pace};
use refineid_pcsc::{
    CardInsertion, PcscBackend, PcscError, ReaderAccessCap, ReaderBackend, ReaderFilter,
    ReaderPickError,
};
use refineid_pkcs15::{CertSlot, Pkcs15Error, Pkcs15Ops as _};
use refineid_remote::DocumentReader;
use refineid_sign::KeyRef;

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
    pub(super) const fn pin_slot(self) -> PinSlot {
        match self {
            Self::Authentication => PinSlot::Pin1,
            Self::Qualified => PinSlot::Pin2,
        }
    }

    /// The certificate whose public key pairs with the key, read once
    /// at session start and reused by the local verify.
    pub(super) const fn cert_slot(self) -> CertSlot {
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

/// Output of [`finish_signature`]: what [`sign`] still needs once the
/// document is assembled.
struct SignChainOutput {
    /// Certificate and signature retained through optional export.
    signature: VerifiedSignature,
    /// Subject CN for the report.
    cert_subject_cn: Option<CommonName>,
    /// Retry count surfaced by a non-Ok VERIFY status word; see
    /// [`SignReport::pin_retries_after`].
    pin_retries_after: Option<u8>,
    /// Timestamp tokens actually obtained.
    timestamps: usize,
    /// The earliest validated signature timestamp's `genTime`.
    best_signature_time: Option<BestSignatureTime>,
    /// What gets written to the output: the raw signature for a bare
    /// sign, or the finished document when a format was asked for.
    output_bytes: Vec<u8>,
    /// Set when a development build saved the document below the
    /// requested level.
    below_requested_level: Option<BelowRequestedLevel>,
    /// Non-fatal timestamp authority refusals when another authority
    /// succeeded.
    timestamp_warnings: Vec<String>,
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
    options: SignOptions,
    pin: &mut dyn PinSource,
) -> Result<SignReport, ReaderSignError>
where
    B: ReaderBackend<Error = PcscError>,
    B::Transport: SigningSession,
{
    let mut registry = refineid_card_ops::document::DocumentRegistry::default();
    sign_selected(backend, options, pin, |filter| {
        registry.local_signing(backend, filter)
    })
}

/// Sign through the native host's shared insertion registry.
///
/// # Errors
/// As for [`sign`]. The registry is released before requesting a PIN.
pub fn sign_local(
    options: SignOptions,
    pin: &mut dyn PinSource,
) -> Result<SignReport, ReaderSignError> {
    sign_selected(&PcscBackend, options, pin, |filter| {
        refineid_card_ops::document::LocalDocumentReader::with_workstation(|reader| {
            reader.operate(|registry, backend| registry.local_signing(backend, filter))
        })
    })
}

fn sign_selected<B>(
    backend: &B,
    options: SignOptions,
    pin: &mut dyn PinSource,
    select: impl FnOnce(Option<ReaderFilter>) -> Result<CardInsertion, ReaderPickError>,
) -> Result<SignReport, ReaderSignError>
where
    B: ReaderBackend<Error = PcscError>,
    B::Transport: SigningSession,
{
    if let Some(request) = options.document.as_ref() {
        request.validate_signing_policy()?;
    }
    let insertion = select(options.reader_filter.as_deref().map(ReaderFilter::new))?;
    LocalSigningReader {
        backend,
        insertion,
        pin,
    }
    .bind(options)
    .run()
}

// A filter is resolved once. This operation cannot select a different
// reader after the prompt or fall back to a phone on failure.
struct LocalSigningReader<'a, B> {
    backend: &'a B,
    insertion: CardInsertion,
    pin: &'a mut dyn PinSource,
}

impl<B> DocumentReader for LocalSigningReader<'_, B>
where
    B: ReaderBackend<Error = PcscError>,
    B::Transport: SigningSession,
{
    type Request = SignOptions;
    type Output = SignReport;
    type Error = ReaderSignError;

    fn execute(&mut self, mut options: SignOptions) -> Result<SignReport, ReaderSignError> {
        let backend = self.backend;
        let reader_id = self.insertion.reader();
        let confirm = || {
            if self.insertion.is_observed() && self.insertion.events_unchanged(backend)? {
                Ok(())
            } else {
                Err(ReaderSignError::DisplayedCard(
                    "signing insertion changed".to_owned(),
                ))
            }
        };
        let pin = &mut *self.pin;
        // Retain the selected connection across file I/O. A reconnect
        // can reset the platform event count even for the same reader.
        let mut transport = backend
            .open_session(reader_id, ReaderAccessCap::PinSequence)
            .inspect_err(|_| pin.forget())?;
        confirm().inspect_err(|_| pin.forget())?;

        let input_bytes = std::fs::read(&options.input)
            .map_err(|source| SignErrorKind::InputRead {
                path: options.input.clone(),
                source,
            })
            .inspect_err(|_| pin.forget())?;
        // `Vec<u8>::len()` is bounded by available RAM; `usize`-to-`u64`
        // is a widening conversion on every target we ship (32-bit
        // `usize` fits in `u64`; 64-bit `usize` IS `u64`).
        let input_len: u64 = u64::try_from(input_bytes.len()).unwrap_or(u64::MAX);
        let input_sha256 = Sha256::of(&input_bytes);
        let slot = options.slot;

        confirm().inspect_err(|_| pin.forget())?;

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
                let prepared = prepare_on_card(&mut transport, &options, &input_bytes)
                    .inspect_err(|_| {
                        pin.forget();
                    })?;
                confirm().inspect_err(|_| pin.forget())?;
                let presented = present_pin(
                    pin,
                    slot,
                    prepared.scheme,
                    prepared.pin_status,
                    |pin_bytes| {
                        transport.pin_sequence(|mut card| {
                            confirm()?;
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
                // outside MF, so MSE:Set AT answers SW=6999), and a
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
                let card_access =
                    read_card_access(&mut transport).map_err(|e| pace_err_to_kind(&e))?;
                confirm().inspect_err(|_| pin.forget())?;
                let session = run_pace(&mut transport, &card_access, &can)
                    .map_err(|e| pace_err_to_kind(&e))?;
                drop(can);
                let mut sm = SmTransport::new(transport, session);
                sm.select_pkcs15_application()
                    .map_err(|e| ReaderSignError::CertUnavailable {
                        slot,
                        detail: format!("select pkcs15 app under SM: {e}"),
                    })?;
                let prepared =
                    prepare_on_card(&mut sm, &options, &input_bytes).inspect_err(|_| {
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
                confirm().inspect_err(|_| pin.forget())?;
                let presented = present_pin(
                    pin,
                    slot,
                    prepared.scheme,
                    prepared.pin_status,
                    |pin_bytes| {
                        transport.pin_sequence(|card| {
                            let mut sm = SmTransport::new(card, session);
                            confirm()?;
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
        confirm().inspect_err(|_| pin.forget())?;
        let chain = finish_signature(&options, on_card).inspect_err(|_| pin.forget())?;
        // Verification and timestamp retrieval may outlive the insertion.
        confirm().inspect_err(|_| pin.forget())?;

        let signature_len = chain.signature.as_bytes().len();
        let output_len = chain.output_bytes.len();
        // Once publication starts, removal cannot undo a completed
        // signature. Report the outcome of that write without replaying it.
        let signature_path = options.output.write(
            chain.best_signature_time,
            chain.below_requested_level.as_ref(),
            &chain.output_bytes,
        )?;

        let cert_path = if let Some(path) = &options.save_cert {
            std::fs::write(path, chain.signature.certificate().to_der()).map_err(|source| {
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
            local_verify: LocalVerifyOutcome::Ok,
            below_requested_level: chain.below_requested_level,
            timestamp_warnings: chain.timestamp_warnings,
        })
    }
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
        pin_retries_after,
        signature,
        plan,
    } = on_card;
    let cert_subject_cn = signature.certificate().view().subject.common_name();
    let assembled = match (options.document.as_ref(), plan) {
        (Some(request), Some(plan)) => finish_document(request, plan, &signature, options.slot)?,
        (None, _) | (Some(_), None) => AssembledDocument {
            bytes: signature.as_bytes().to_vec(),
            timestamps: 0,
            best_signature_time: None,
            below_requested: None,
            timestamp_warnings: Vec::new(),
        },
    };

    Ok(SignChainOutput {
        signature,
        cert_subject_cn,
        pin_retries_after,
        timestamps: assembled.timestamps,
        best_signature_time: assembled.best_signature_time,
        output_bytes: assembled.bytes,
        below_requested_level: assembled.below_requested,
        timestamp_warnings: assembled.timestamp_warnings,
    })
}
