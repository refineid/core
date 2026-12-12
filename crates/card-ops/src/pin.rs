// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card-session binding and PIN maintenance (`change-pin`, `unblock-pin`, and
//! FINEID factory `activate`) for FINEID and Estonian eID cards.
//!
//! Every credential-bearing operation:
//! - binds a physical card by its PKCS#15 [`ChipSerial`] before any secret is
//!   collected or transmitted,
//! - runs inside one exclusive transaction via
//!   [`CardOpsBackend::run_pin_sequence`] so verified state never outlives the
//!   sequence,
//! - re-verifies `EF.TokenInfo` inside the transaction before every modifying
//!   APDU so a card swap revokes the session before any credential leaves the
//!   host, and
//! - consumes typed non-`Clone`, `ZeroizeOnDrop` credentials by value so secret
//!   digits wipe on return.

use core::fmt;

use refineid_apdu::{Aid, CardTransport, StatusWord};
use refineid_atr::fineid::{CardClassificationError, FineidCardModel};
use refineid_auth::credentials::{CredentialRole, PIN_MAX_LENGTH, PIN_MIN_LENGTH};
use refineid_auth::{
    ActivationCode, ActivationScheme, AuthError, CardPinLengths, CredentialInputError,
    FlooredCredential, ManageOutcome, Pin1, Pin2, PinChangeRecord, PinLengthRefusal,
    PinManageOps as _, PinOps as _, PinReferenceScheme, PinSlot, PinStatus, Puk, RetryFloorRefusal,
    UnvalidatedSecret, check_retry_floor_with_scheme, pin_awaits_activation,
    read_pin_change_record_with_scheme,
};
use refineid_cms::x509::{DateTime, OwnedCert};
use refineid_pcsc::{PcscError, ReaderAccessCap, ReaderFilter, ReaderId, ReaderPickError};
use refineid_pkcs15::{
    CertSlot as CoreCertSlot, ChipSerial, PKCS15_AID, Pkcs15Error, Pkcs15Ops as _,
    render_chip_serial,
};
use zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing};

use crate::backend::{CardOpsBackend, CardSessionTransport as _};
use crate::reader_pick::{CredentialIdentity, FineidReaderPick, pick_fineid_reader};

/// Shared notice shown when an `EstEID` 2025 card's initial Signature PIN 2
/// must be changed before document signing is permitted.
pub const PIN2_CHANGE_NOTICE: &str = "Change PIN 2 so you can sign documents.";

/// Which PIN slot a manage-PIN operation targets. Thin layer over [`PinSlot`]
/// that also carries the canonical user-facing label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinManageSlot {
    /// Authentication PIN; gates the authentication key.
    Pin1,
    /// Qualified-signature PIN; gates the non-repudiation signing key.
    Pin2,
}

impl PinManageSlot {
    /// Projects onto [`PinSlot`] from `refineid-auth`.
    #[must_use]
    pub const fn as_pin_slot(self) -> PinSlot {
        match self {
            Self::Pin1 => PinSlot::Pin1,
            Self::Pin2 => PinSlot::Pin2,
        }
    }

    /// Canonical user-facing slot name (`"Basic PIN 1"` or
    /// `"Signature PIN 2"`).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pin1 => "Basic PIN 1",
            Self::Pin2 => "Signature PIN 2",
        }
    }
}

/// Whether one PIN still awaits its FINEID factory activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinActivation {
    /// The PIN still holds its factory state.
    AwaitsActivation,
    /// The PIN does not await activation.
    Activated,
}

impl PinActivation {
    /// Judges one PIN from its counter-safe probes via
    /// [`refineid_auth::pin_awaits_activation`].
    #[must_use]
    pub const fn judge(
        scheme: ActivationScheme,
        record: PinChangeRecord,
        status: Option<PinStatus>,
    ) -> Self {
        let effective_status = match status {
            Some(status) => status,
            None => PinStatus::NoInfo,
        };
        if pin_awaits_activation(scheme, record, effective_status) {
            Self::AwaitsActivation
        } else {
            Self::Activated
        }
    }
}

/// What the counter-safe probes say about whether a card has been activated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationEvidence {
    /// At least one PIN still awaits its factory activation.
    Unactivated,
    /// No PIN awaits factory activation.
    Activated,
}

/// Judges the card's overall activation evidence from the per-PIN verdicts.
#[must_use]
pub const fn judge_activation(pin1: PinActivation, pin2: PinActivation) -> ActivationEvidence {
    match (pin1, pin2) {
        (PinActivation::AwaitsActivation, _) | (_, PinActivation::AwaitsActivation) => {
            ActivationEvidence::Unactivated
        }
        (PinActivation::Activated, PinActivation::Activated) => ActivationEvidence::Activated,
    }
}

/// Shared `EstEID` 2025 initial-PIN-2 check across contact and contactless
/// snapshots.
///
/// When `DF 2F == 00` (`pin2_changed == Some(false)`) was positively observed
/// on an Estonian eID card, only a proven blocked PIN 2 (`Locked` or `0`
/// retries, where recovery takes precedence) suppresses the change-PIN-2
/// requirement; an unreadable PIN 2 status (`None`) fails closed to `true`.
#[must_use]
pub const fn pin2_requires_change(
    numbering: PinReferenceScheme,
    pin2: Option<PinStatus>,
    pin2_changed: Option<bool>,
) -> bool {
    if !matches!(numbering, PinReferenceScheme::Estonian) {
        return false;
    }
    if !matches!(pin2_changed, Some(false)) {
        return false;
    }
    match pin2 {
        Some(PinStatus::Locked) => false,
        Some(PinStatus::Remaining(retries)) => retries.get() > 0,
        Some(PinStatus::Verified | PinStatus::NoInfo | PinStatus::Other(_)) | None => true,
    }
}

/// Decides the card's [`ActivationScheme`] from its resolved credential
/// numbering and authentication certificate validity start.
#[must_use]
pub(crate) fn activation_scheme_for_card(
    numbering: PinReferenceScheme,
    validity_start: Option<DateTime>,
) -> Option<ActivationScheme> {
    let validity_start_seconds =
        validity_start.and_then(|start| i64::try_from(start.unix_duration().as_secs()).ok());
    ActivationScheme::from_numbering_and_validity_start(numbering, validity_start_seconds)
}

/// Typed credentials for `change_pin`.
#[derive(Debug)]
pub enum ChangePinCredentials {
    /// Rotate Basic PIN 1.
    Pin1 {
        /// Current PIN 1 value.
        current: Pin1,
        /// New PIN 1 value.
        new: Pin1,
    },
    /// Rotate Signature PIN 2.
    Pin2 {
        /// Current PIN 2 value.
        current: Pin2,
        /// New PIN 2 value.
        new: Pin2,
    },
}

impl ChangePinCredentials {
    /// Which PIN slot these credentials target.
    #[must_use]
    pub const fn slot(&self) -> PinManageSlot {
        match self {
            Self::Pin1 { .. } => PinManageSlot::Pin1,
            Self::Pin2 { .. } => PinManageSlot::Pin2,
        }
    }
}

/// Outcome report of [`change_pin`].
#[derive(Debug, Clone)]
pub struct ChangePinReport {
    /// PC/SC reader name the modify APDU landed against.
    pub reader: String,
    /// Printed serial (`CredentialIdentity::best_serial()`) of the bound card.
    pub card_serial: String,
    /// Cardholder name (`CredentialIdentity::person_string()`).
    pub person: String,
    /// Which PIN slot the modify APDU targeted.
    pub slot: PinManageSlot,
    /// Card-side outcome from `CHANGE REFERENCE DATA`.
    pub outcome: ManageOutcome,
}

fn fmt_line(f: &mut fmt::Formatter<'_>, line: &str) -> fmt::Result {
    f.write_str(line)?;
    f.write_str("\n")
}

impl fmt::Display for ChangePinReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_line(f, &format!("reader: {}", self.reader))?;
        if !self.card_serial.is_empty() {
            fmt_line(f, &format!("card:   {}", self.card_serial))?;
        }
        if !self.person.is_empty() {
            fmt_line(f, &format!("person: {}", self.person))?;
        }
        let label = self.slot.label();
        match &self.outcome {
            ManageOutcome::Ok => fmt_line(
                f,
                &format!(
                    "{label} changed; retry counter reset; re-VERIFY required for further ops"
                ),
            ),
            ManageOutcome::WrongCredential { retries_left } => fmt_line(
                f,
                &format!("current {label} was wrong ({retries_left} retries left)"),
            ),
            ManageOutcome::Locked => fmt_line(
                f,
                &format!("{label} is blocked -- use the PUK to unblock before retrying"),
            ),
            ManageOutcome::Other(StatusWord::WrongLength) => {
                fmt_line(f, "card rejected APDU length (SW=6700) -- host bug")
            }
            ManageOutcome::Other(sw) => fmt_line(
                f,
                &format!("card returned unexpected SW={:#06X}", sw.as_u16()),
            ),
        }
    }
}

/// Target PIN slot and validated replacement value for [`unblock_pin`].
#[derive(Debug)]
pub enum UnblockPinTarget {
    /// Unblock and replace Basic PIN 1.
    Pin1(Pin1),
    /// Unblock and replace Signature PIN 2.
    Pin2(Pin2),
}

impl UnblockPinTarget {
    /// Which PIN slot this unblock targets.
    #[must_use]
    pub const fn slot(&self) -> PinManageSlot {
        match self {
            Self::Pin1(_) => PinManageSlot::Pin1,
            Self::Pin2(_) => PinManageSlot::Pin2,
        }
    }
}

/// Outcome report of [`unblock_pin`].
#[derive(Debug, Clone)]
pub struct UnblockPinReport {
    /// PC/SC reader name the unblock APDU landed against.
    pub reader: String,
    /// Printed serial (`CredentialIdentity::best_serial()`) of the bound card.
    pub card_serial: String,
    /// Cardholder name (`CredentialIdentity::person_string()`).
    pub person: String,
    /// Which PIN slot the unblock APDU targeted.
    pub slot: PinManageSlot,
    /// Card-side outcome from `RESET RETRY COUNTER`.
    pub outcome: ManageOutcome,
}

impl fmt::Display for UnblockPinReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_line(f, &format!("reader: {}", self.reader))?;
        if !self.card_serial.is_empty() {
            fmt_line(f, &format!("card:   {}", self.card_serial))?;
        }
        if !self.person.is_empty() {
            fmt_line(f, &format!("person: {}", self.person))?;
        }
        let label = self.slot.label();
        match &self.outcome {
            ManageOutcome::Ok => fmt_line(
                f,
                &format!(
                    "{label} unblocked; retry counter reset to max; re-VERIFY required for further ops"
                ),
            ),
            ManageOutcome::WrongCredential { retries_left } => fmt_line(
                f,
                &format!(
                    "PUK was wrong ({retries_left} retries left on the PUK itself; \
                     exhausting it permanently bricks the card)"
                ),
            ),
            ManageOutcome::Locked => fmt_line(
                f,
                "PUK is itself blocked -- card needs DVV reissue, no software recovery",
            ),
            ManageOutcome::Other(StatusWord::WrongLength) => {
                fmt_line(f, "card rejected APDU length (SW=6700) -- host bug")
            }
            ManageOutcome::Other(sw) => fmt_line(
                f,
                &format!("card returned unexpected SW={:#06X}", sw.as_u16()),
            ),
        }
    }
}

/// Syntactically validated activation code entered before the card's
/// [`ActivationScheme`] has been read.
///
/// Enforces ASCII-digit shape (`4..=12` digits) at the input boundary and
/// zeroizes on drop; exact scheme length (7 or 8 digits) is verified through
/// [`ActivationCode::reconstruct`] once the card session decides the scheme.
#[derive(ZeroizeOnDrop)]
pub struct ActivationInput(Zeroizing<Vec<u8>>);

impl ActivationInput {
    /// Validates and takes ownership of `bytes` as an activation code
    /// candidate.
    ///
    /// # Errors
    /// Returns [`CredentialInputError`] unless `bytes` contains
    /// `PIN_MIN_LENGTH..=PIN_MAX_LENGTH` ASCII digits.
    pub fn new(mut bytes: Vec<u8>) -> Result<Self, CredentialInputError> {
        let role = CredentialRole::ActivationCode;
        if bytes.is_empty() {
            bytes.zeroize();
            return Err(CredentialInputError::Empty { role });
        }
        if bytes.len() < PIN_MIN_LENGTH || bytes.len() > PIN_MAX_LENGTH {
            bytes.zeroize();
            return Err(CredentialInputError::WrongLength {
                role,
                expected_min: PIN_MIN_LENGTH,
                expected_max: PIN_MAX_LENGTH,
            });
        }
        if bytes.iter().any(|byte| !byte.is_ascii_digit()) {
            bytes.zeroize();
            return Err(CredentialInputError::NonDigit { role });
        }
        Ok(Self(Zeroizing::new(bytes)))
    }
}

impl fmt::Debug for ActivationInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ActivationInput([redacted])")
    }
}

/// Activation code validated against the card's [`ActivationScheme`] via
/// [`ActivationCode::reconstruct`] and retained only for the duration of a
/// single activation transaction.
struct ValidatedActivationCode {
    digits: Zeroizing<Vec<u8>>,
    scheme: ActivationScheme,
}

impl ValidatedActivationCode {
    fn for_scheme(scheme: ActivationScheme, input: ActivationInput) -> Result<Self, CardPinError> {
        let _verified: ActivationCode = ActivationCode::reconstruct(
            UnvalidatedSecret::from_owned_bytes(input.0.to_vec()),
            scheme,
        )
        .map_err(|error| match error {
            CredentialInputError::NonDigit { .. } => CardPinError::PinInput(error),
            CredentialInputError::Empty { .. } | CredentialInputError::WrongLength { .. } => {
                CardPinError::ActivationLengthMismatch {
                    scheme,
                    expected: scheme.activation_entry_digit_count(),
                }
            }
        })?;
        let digits = Zeroizing::new(input.0.to_vec());
        Ok(Self { digits, scheme })
    }

    fn as_pin1(&self) -> Result<Pin1, CardPinError> {
        Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(self.digits.to_vec()))
            .map_err(CardPinError::PinInput)
    }

    fn as_pin2(&self) -> Result<Pin2, CardPinError> {
        Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(self.digits.to_vec()))
            .map_err(CardPinError::PinInput)
    }

    fn as_puk(&self) -> Result<Puk, CardPinError> {
        Puk::reconstruct(UnvalidatedSecret::from_owned_bytes(self.digits.to_vec()))
            .map_err(CardPinError::PinInput)
    }
}

/// Error returned by card inspection and PIN-management entrypoints.
#[derive(Debug)]
pub enum CardPinError {
    /// Reader enumeration / filter resolution failed.
    ReaderPick(ReaderPickError),
    /// PC/SC transport / transmit error.
    Pcsc(PcscError),
    /// Local credential-shape rejection before any APDU went out.
    PinInput(CredentialInputError),
    /// Card PIN-length policy rejection before any APDU went out.
    PinLength(PinLengthRefusal),
    /// Could not SELECT the PKCS#15 or qualified-signature application.
    Pkcs15Select(String),
    /// Lower-level transport / APDU / certificate-parse failure.
    Transport(String),
    /// PACE refused the access number (CAN); the card was power-reset so the
    /// next attempt starts clean.
    AccessNumberRejected(String),
    /// Factory activation is not supported for this card (e.g. Estonian eID).
    ActivationUnsupported,
    /// The entered activation code length does not match the card's
    /// [`ActivationScheme`].
    ActivationLengthMismatch {
        /// The card's activation scheme.
        scheme: ActivationScheme,
        /// Exact digit count accepted by `scheme`.
        expected: usize,
    },
    /// The card published no PKCS#15 serial to bind the session to.
    CardSerialUnavailable {
        /// Human-readable detail naming where the serial was missing.
        description: String,
    },
    /// The bound card session was invalidated between session open and the
    /// operation (card swap, removal, or reader change).
    CardSessionRevoked {
        /// Human-readable detail from [`re_verify_session`] or
        /// [`ensure_serial`].
        reason: String,
    },
    /// The card's contact-interface ATR did not match a supported citizen
    /// FINEID card model.
    CardModelNotSupported(CardClassificationError),
    /// `change_pin`: the PIN's counter-safe probes show a PIN awaiting factory
    /// activation, or the status probe returned no status word.
    CardLooksUnactivated {
        /// Which PIN slot the probe targeted.
        slot: PinManageSlot,
        /// Raw status probe outcome, or `None` if no status word arrived.
        probe: Option<PinStatus>,
    },
    /// The retry floor refused a command that would spend an attempt: one try
    /// left or an unreadable counter. Nothing was sent.
    RetryFloor(RetryFloorRefusal),
    /// `EstEID` 2025 initial Signature PIN 2 has not been changed yet.
    Pin2ChangeRequired,
    /// `activate`: the new PINs supplied do not match the requested or
    /// awaiting slots. Nothing was sent.
    ActivationEntriesMismatch {
        /// Whether PIN 1 awaits activation.
        pin1_awaits: bool,
        /// Whether PIN 2 awaits activation.
        pin2_awaits: bool,
    },
}

impl fmt::Display for CardPinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReaderPick(e) => write!(f, "{e}"),
            Self::Pcsc(e) => write!(f, "PC/SC: {e}"),
            Self::PinInput(r) => write!(f, "PIN / PUK rejected locally: {r}"),
            Self::PinLength(r) => write!(f, "PIN / PUK rejected locally: {r}"),
            Self::Pkcs15Select(s) => write!(f, "SELECT PKCS#15 app: {s}"),
            Self::Transport(s) => write!(f, "transport: {s}"),
            Self::AccessNumberRejected(s) => write!(f, "access number rejected: {s}"),
            Self::ActivationUnsupported => {
                f.write_str("factory activation is not supported on this card")
            }
            Self::ActivationLengthMismatch {
                scheme: _,
                expected,
            } => write!(
                f,
                "activation PIN length wrong for this card: the card \
                 expects {expected} digits. Sending it anyway would \
                 burn a card-side try; refusing"
            ),
            Self::CardSerialUnavailable { description } => {
                write!(f, "card serial unavailable -- {description}")
            }
            Self::CardSessionRevoked { reason } => write!(
                f,
                "card session revoked before the operation: \
                 {reason}. The session does not survive card removal, reader unplug, \
                 reader rename, or card swap. Re-run the command after restoring \
                 the original reader + card."
            ),
            Self::CardModelNotSupported(e) => write!(f, "{e}"),
            Self::CardLooksUnactivated { slot, probe } => {
                let probe_desc = probe
                    .as_ref()
                    .map_or_else(|| "no probe result".to_owned(), |s| format!("{s:?}"));
                write!(
                    f,
                    "{} looks unactivated (pin_status probe: {probe_desc}); refusing to send \
                     a modify APDU that could land on an unset slot. Activate the card \
                     first to set Basic PIN 1 and Signature PIN 2.",
                    slot.label()
                )
            }
            Self::RetryFloor(refusal) => write!(f, "{refusal}"),
            Self::Pin2ChangeRequired => f.write_str(PIN2_CHANGE_NOTICE),
            Self::ActivationEntriesMismatch {
                pin1_awaits,
                pin2_awaits,
            } => {
                let awaiting = match (pin1_awaits, pin2_awaits) {
                    (true, true) => "Basic PIN 1 and Signature PIN 2",
                    (true, false) => "Basic PIN 1",
                    (false, true) => "Signature PIN 2",
                    (false, false) => "no PIN",
                };
                write!(
                    f,
                    "{awaiting} awaits activation on this card; enter a new value for exactly \
                     the PINs that await it. Nothing was sent to the card."
                )
            }
        }
    }
}

impl core::error::Error for CardPinError {}

impl From<PcscError> for CardPinError {
    fn from(e: PcscError) -> Self {
        Self::Pcsc(e)
    }
}

impl From<ReaderPickError> for CardPinError {
    fn from(e: ReaderPickError) -> Self {
        Self::ReaderPick(e)
    }
}

/// Maps a `refineid-auth` [`AuthError`] into [`CardPinError`].
pub(crate) fn auth_to_card_pin(e: AuthError<impl fmt::Display>) -> CardPinError {
    match e {
        AuthError::Transport(t) => CardPinError::Transport(format!("{t}")),
        AuthError::Outcome(o) => CardPinError::Transport(format!("{o}")),
        AuthError::Command(c) => CardPinError::Transport(format!("{c}")),
        AuthError::RetryFloor(r) => CardPinError::RetryFloor(r),
        AuthError::Pin2ChangeRequired => CardPinError::Pin2ChangeRequired,
        AuthError::PinLength(r) => CardPinError::PinLength(r),
        AuthError::UnsupportedSlot { scheme, slot } => {
            CardPinError::Transport(format!("{slot:?} is not supported under {scheme:?}"))
        }
        AuthError::PinNotAwaitingActivation(slot) => {
            CardPinError::Transport(format!("{slot:?} is not awaiting activation"))
        }
    }
}

/// Reads the card's PIN-changed record (`DF 2F`), returning
/// [`PinChangeRecord::Unreadable`] when the numbering/slot does not publish
/// the flag or the card does not report it.
pub(crate) fn probe_pin_change_record<T: CardTransport>(
    transport: &mut T,
    numbering: PinReferenceScheme,
    slot: PinSlot,
) -> PinChangeRecord {
    let supported = match numbering {
        PinReferenceScheme::Citizen => true,
        PinReferenceScheme::Estonian => slot == PinSlot::Pin2,
        PinReferenceScheme::Organizational => false,
    };
    if !supported {
        return PinChangeRecord::Unreadable;
    }
    read_pin_change_record_with_scheme(transport, numbering, slot)
        .unwrap_or(PinChangeRecord::Unreadable)
}

/// Which card application owns Signature PIN 2 on an Estonian eID card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QualifiedApplication {
    /// Signature PIN 2 lives in the standard PKCS#15 application
    /// (`PKCS15_AID`).
    Standard,
    /// Signature PIN 2 lives in a distinct qualified-signature application
    /// AID.
    Distinct(Aid),
    /// Neither `PKCS15_AID` nor `EF.DIR` published a qualified-signature
    /// profile.
    Absent,
}

/// Bound card session: a [`ChipSerial`], reference numbering, and optional
/// FINEID activation scheme have been captured from the physical card.
///
/// Downstream flows promote this session into either
/// [`PinManagementCardContext`] (for `change_pin` / `unblock_pin`) or
/// [`ActivationCardContext`] (for `activate`).
#[derive(Debug, Clone)]
pub struct BoundCardSession {
    /// PC/SC reader id captured at session open; subsequent operations bind
    /// to this exact reader.
    pub reader_id: ReaderId,
    /// Person identity extracted from the auth cert's subject DN.
    pub identity: CredentialIdentity,
    /// PKCS#15 chip serial bound at session open; re-verified before every
    /// modifying APDU.
    pub bound_serial: ChipSerial,
    /// ATR-classified FINEID card model; `None` for organizational and
    /// Estonian eID cards.
    pub model: Option<FineidCardModel>,
    /// The credential-reference numbering the card answered to.
    pub numbering: PinReferenceScheme,
    /// Authentication certificate validity start, when read.
    pub validity_start: Option<DateTime>,
    /// The card's FINEID activation scheme; `None` for cards without FINEID
    /// factory activation (Estonian eID).
    pub scheme: Option<ActivationScheme>,
    /// Qualified-signature application location discovered on an Estonian eID
    /// card (`Standard` for non-Estonian cards).
    pub qualified_application: QualifiedApplication,
    /// Card-advertised PIN/PUK length constraints captured counter-safely
    /// when opening the session, if readable.
    pub lengths: Option<CardPinLengths>,
}

impl BoundCardSession {
    /// Promotes a bound session into [`PinManagementCardContext`].
    #[must_use]
    pub const fn into_pin_management_context(self) -> PinManagementCardContext {
        PinManagementCardContext { session: self }
    }

    /// Promotes a bound session into [`ActivationCardContext`].
    #[must_use]
    pub fn into_activation_context(self) -> ActivationCardContext {
        ActivationCardContext {
            reader_id: self.reader_id,
            identity: self.identity,
            numbering: self.numbering,
            validity_start: self.validity_start,
            scheme: self.scheme,
            bound_serial: self.bound_serial,
            model: self.model,
            qualified_application: self.qualified_application,
            lengths: self.lengths,
        }
    }
}

/// Card session promoted into the PIN-management (`change_pin` / `unblock_pin`)
/// typestate.
#[derive(Debug, Clone)]
pub struct PinManagementCardContext {
    session: BoundCardSession,
}

impl PinManagementCardContext {
    /// Borrows the reader id this context is bound to.
    #[must_use]
    pub const fn reader_id(&self) -> &ReaderId {
        &self.session.reader_id
    }

    /// Borrows the person identity captured at session open.
    #[must_use]
    pub const fn identity(&self) -> &CredentialIdentity {
        &self.session.identity
    }

    /// Borrows the PKCS#15 chip serial bound at session open.
    #[must_use]
    pub const fn bound_serial(&self) -> &ChipSerial {
        &self.session.bound_serial
    }

    /// ATR-classified FINEID card model captured at session open, if any.
    #[must_use]
    pub const fn model(&self) -> Option<FineidCardModel> {
        self.session.model
    }

    /// Credential-reference numbering captured at session open.
    #[must_use]
    pub const fn numbering(&self) -> PinReferenceScheme {
        self.session.numbering
    }

    /// FINEID activation scheme captured at session open, if any.
    #[must_use]
    pub const fn scheme(&self) -> Option<ActivationScheme> {
        self.session.scheme
    }

    /// Discovered Estonian qualified-signature application location.
    #[must_use]
    pub const fn qualified_application(&self) -> &QualifiedApplication {
        &self.session.qualified_application
    }

    /// Card-advertised PIN/PUK length constraints captured at session open.
    #[must_use]
    pub const fn lengths(&self) -> Option<&CardPinLengths> {
        self.session.lengths.as_ref()
    }
}

/// Pre-activation card context for [`activate`] and [`probe_activation_gate`].
#[derive(Debug, Clone)]
pub struct ActivationCardContext {
    /// PC/SC reader id captured at session open.
    pub reader_id: ReaderId,
    /// Person identity extracted from the auth cert's subject DN.
    pub identity: CredentialIdentity,
    /// Credential-reference numbering the card answered to.
    pub numbering: PinReferenceScheme,
    /// Authentication certificate validity start, when read.
    pub validity_start: Option<DateTime>,
    /// FINEID activation scheme; `None` for cards without FINEID factory
    /// activation (Estonian eID).
    pub scheme: Option<ActivationScheme>,
    /// PKCS#15 chip serial bound at session open.
    pub bound_serial: ChipSerial,
    /// ATR-classified FINEID card model, when recognized.
    pub model: Option<FineidCardModel>,
    /// Discovered Estonian qualified-signature application location.
    pub qualified_application: QualifiedApplication,
    /// Card-advertised PIN/PUK length constraints captured at session open.
    pub lengths: Option<CardPinLengths>,
}

impl ActivationCardContext {
    /// Exact activation-code digit count for the card's FINEID scheme, if any.
    #[must_use]
    pub fn expected_activation_pin_length(&self) -> Option<usize> {
        self.scheme
            .map(ActivationScheme::activation_entry_digit_count)
    }

    /// Whether the card answers the organization reference numbering.
    #[must_use]
    pub const fn is_organization_card(&self) -> bool {
        matches!(self.numbering, PinReferenceScheme::Organizational)
    }
}

/// Opens and binds a card session on the picked contact reader.
///
/// # Errors
/// Returns [`CardPinError::CardModelNotSupported`] if a citizen FINEID card's
/// ATR is not recognized, [`CardPinError::CardSerialUnavailable`] if
/// `EF.TokenInfo` publishes no serial, or reader/PC/SC/PKCS#15/cert failures.
pub fn establish_card_session<B: CardOpsBackend>(
    backend: &B,
    reader_filter: Option<&ReaderFilter>,
) -> Result<BoundCardSession, CardPinError> {
    let FineidReaderPick {
        reader_id,
        identity,
    } = pick_fineid_reader(backend, reader_filter)?;
    let mut transport = backend
        .open_exclusive(&reader_id, ReaderAccessCap::Read)
        .map_err(B::map_error)?;

    let atr = transport
        .atr()
        .map_err(|e| CardPinError::Transport(format!("ATR parse failed: {e}")))?;
    let classified = FineidCardModel::from_atr(&atr);

    transport
        .select_pkcs15_application()
        .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;

    let token = transport
        .read_token_info()
        .map_err(|e| CardPinError::Transport(format!("EF.TokenInfo read: {e}")))?;
    let bound_serial = match token.serial_number_hex().cloned() {
        Some(hex) => render_chip_serial(hex),
        None => {
            return Err(CardPinError::CardSerialUnavailable {
                description: "card did not publish a PKCS#15 serial; can't pin session identity"
                    .to_owned(),
            });
        }
    };

    transport
        .select_pkcs15_application()
        .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
    let numbering = transport
        .resolve_pin_reference_scheme()
        .map_err(auth_to_card_pin)?;
    let model = match (classified, numbering) {
        (Ok(model), _) => Some(model),
        (Err(_), PinReferenceScheme::Organizational | PinReferenceScheme::Estonian) => None,
        (Err(e), PinReferenceScheme::Citizen) => {
            return Err(CardPinError::CardModelNotSupported(e));
        }
    };
    let (validity_start, scheme) = match numbering {
        PinReferenceScheme::Organizational => {
            let scheme = activation_scheme_for_card(numbering, None).ok_or_else(|| {
                CardPinError::Transport("organization activation scheme unavailable".to_owned())
            })?;
            (None, Some(scheme))
        }
        PinReferenceScheme::Citizen => {
            let der = transport
                .read_certificate(CoreCertSlot::Authentication)
                .map_err(|e| CardPinError::Transport(format!("auth cert read: {e}")))?;
            let cert = OwnedCert::from_der(der.as_bytes())
                .map_err(|e| CardPinError::Transport(format!("auth cert parse: {e}")))?;
            let not_before = cert.view().not_before;
            let scheme =
                activation_scheme_for_card(numbering, Some(not_before)).ok_or_else(|| {
                    CardPinError::Transport("auth cert gives no validity start".to_owned())
                })?;
            (Some(not_before), Some(scheme))
        }
        PinReferenceScheme::Estonian => (None, None),
    };

    let qualified_application = discover_qualified_application(&mut transport, numbering)?;
    let lengths = transport.read_card_pin_lengths_with_scheme(numbering).ok();

    Ok(BoundCardSession {
        reader_id,
        identity,
        bound_serial,
        model,
        numbering,
        validity_start,
        scheme,
        qualified_application,
        lengths,
    })
}

/// Opens and binds a session on the picked contact reader and promotes it into
/// [`ActivationCardContext`].
///
/// # Errors
/// As [`establish_card_session`].
pub fn classify_card_for_activation<B: CardOpsBackend>(
    backend: &B,
    reader_filter: Option<&ReaderFilter>,
) -> Result<ActivationCardContext, CardPinError> {
    establish_card_session(backend, reader_filter).map(BoundCardSession::into_activation_context)
}

/// Verifies that the card currently displayed to the operator matches the live
/// card serial.
///
/// # Errors
/// Returns [`CardPinError::CardSessionRevoked`] on mismatch.
pub fn ensure_serial(expected: &ChipSerial, live: &ChipSerial) -> Result<(), CardPinError> {
    if expected == live {
        return Ok(());
    }
    Err(CardPinError::CardSessionRevoked {
        reason: "the displayed card no longer matches the card in the reader".to_owned(),
    })
}

/// Re-verifies the bound card session by re-reading `EF.TokenInfo` and
/// checking that the physical card's [`ChipSerial`] still matches
/// `bound_serial`.
///
/// # Errors
/// Returns [`CardPinError::CardSessionRevoked`] on any divergence or read
/// failure.
pub fn re_verify_session<T: CardTransport>(
    transport: &mut T,
    bound_serial: &ChipSerial,
) -> Result<(), CardPinError> {
    let token = transport
        .read_token_info()
        .map_err(|e| CardPinError::CardSessionRevoked {
            reason: format!("re-read EF.TokenInfo failed: {e}"),
        })?;
    let now_serial =
        token
            .serial_number_hex()
            .cloned()
            .ok_or_else(|| CardPinError::CardSessionRevoked {
                reason: "card no longer publishes EF.TokenInfo serial".to_owned(),
            })?;
    let current_full = render_chip_serial(now_serial);
    if &current_full != bound_serial {
        return Err(CardPinError::CardSessionRevoked {
            reason: format!(
                "card serial changed mid-flow: bound to {bound_serial:?}, \
                 reader now reports {current_full:?}"
            ),
        });
    }
    Ok(())
}

/// Discovers which application holds Signature PIN 2 on an Estonian eID card,
/// restoring `PKCS15_AID` before returning.
fn discover_qualified_application<T: CardTransport>(
    transport: &mut T,
    numbering: PinReferenceScheme,
) -> Result<QualifiedApplication, CardPinError> {
    if numbering != PinReferenceScheme::Estonian {
        return Ok(QualifiedApplication::Standard);
    }
    let standard_aid =
        Aid::from_slice(PKCS15_AID).map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
    let discovered = match transport.discover_qualified_signature_profile(&standard_aid) {
        Ok(profile) => Some(profile),
        Err(err) if is_slot_absent_error(&err) => {
            match transport.discover_estonian_qualified_signature_profile() {
                Ok(profile) => Some(profile),
                Err(dir_err) if is_slot_absent_error(&dir_err) => None,
                Err(dir_err) => {
                    return Err(CardPinError::Transport(format!(
                        "EstEID qualified profile discovery: {dir_err}"
                    )));
                }
            }
        }
        Err(err) => {
            return Err(CardPinError::Transport(format!(
                "EstEID qualified profile discovery: {err}"
            )));
        }
    };
    transport
        .select_pkcs15_application()
        .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
    Ok(match discovered {
        Some(profile) if profile.application_aid().as_bytes() == PKCS15_AID => {
            QualifiedApplication::Standard
        }
        Some(profile) => QualifiedApplication::Distinct(profile.application_aid().clone()),
        None => QualifiedApplication::Absent,
    })
}

/// Whether a PKCS#15 read error indicates an absent slot or file rather than
/// a transport or protocol failure.
const fn is_slot_absent_error<E>(error: &Pkcs15Error<E>) -> bool {
    matches!(
        error,
        Pkcs15Error::Status(StatusWord::FileNotFound | StatusWord::ReferenceDataNotFound)
    )
}

/// Selects the discovered Estonian qualified-signature application AID before
/// PIN 2 probes or management commands.
pub(crate) fn select_qualified_application_for_pin2<T: CardTransport>(
    transport: &mut T,
    numbering: PinReferenceScheme,
    qualified_application: &QualifiedApplication,
) -> Result<(), CardPinError> {
    if numbering != PinReferenceScheme::Estonian {
        return Ok(());
    }
    match qualified_application {
        QualifiedApplication::Standard => Ok(()),
        QualifiedApplication::Distinct(aid) => transport
            .select_application(aid)
            .map_err(|e| CardPinError::Pkcs15Select(format!("select qualified app: {e}"))),
        QualifiedApplication::Absent => Err(CardPinError::Pkcs15Select(
            "EstEID qualified-signature application was not found on the card".to_owned(),
        )),
    }
}

/// Restores `PKCS15_AID` after probing or operating inside a distinct Estonian
/// qualified-signature application.
pub(crate) fn restore_pkcs15_after_qualified_application<T: CardTransport>(
    transport: &mut T,
    numbering: PinReferenceScheme,
    qualified_application: &QualifiedApplication,
) -> Result<(), CardPinError> {
    if numbering == PinReferenceScheme::Estonian
        && matches!(qualified_application, QualifiedApplication::Distinct(_))
    {
        transport
            .select_pkcs15_application()
            .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
    }
    Ok(())
}

/// Selects the discovered Estonian qualified-signature application AID before
/// PIN 2 probes and management commands.
fn select_pin2_application_if_needed<T: CardTransport>(
    transport: &mut T,
    ctx: &PinManagementCardContext,
    slot: PinSlot,
) -> Result<(), CardPinError> {
    if slot == PinSlot::Pin2 {
        select_qualified_application_for_pin2(
            transport,
            ctx.numbering(),
            ctx.qualified_application(),
        )?;
    }
    Ok(())
}

/// Restores `PKCS15_AID` before `EF.TokenInfo` re-verification when a distinct
/// Estonian qualified-signature application was selected for PIN 2.
fn restore_pkcs15_if_pin2_selected<T: CardTransport>(
    transport: &mut T,
    ctx: &PinManagementCardContext,
    slot: PinSlot,
) -> Result<(), CardPinError> {
    if slot == PinSlot::Pin2 {
        restore_pkcs15_after_qualified_application(
            transport,
            ctx.numbering(),
            ctx.qualified_application(),
        )?;
    }
    Ok(())
}

/// Reads one PIN's counter-safe probes under the session's numbering and
/// judges whether it awaits activation.
fn probe_pin_activation<T: CardTransport>(
    transport: &mut T,
    numbering: PinReferenceScheme,
    scheme: Option<ActivationScheme>,
    slot: PinSlot,
) -> (Option<PinStatus>, PinActivation) {
    let status = transport.pin_status_with_scheme(numbering, slot).ok();
    let Some(activation_scheme) = scheme else {
        return (status, PinActivation::Activated);
    };
    let record = probe_pin_change_record(transport, numbering, slot);
    (
        status,
        PinActivation::judge(activation_scheme, record, status),
    )
}

/// Requires that `slot` does not await factory activation and returns its
/// counter-safe [`PinStatus`].
fn require_activated<T: CardTransport>(
    transport: &mut T,
    ctx: &PinManagementCardContext,
    slot: PinManageSlot,
) -> Result<PinStatus, CardPinError> {
    let (probe, verdict) =
        probe_pin_activation(transport, ctx.numbering(), ctx.scheme(), slot.as_pin_slot());
    match (verdict, probe) {
        (PinActivation::Activated, Some(status)) => Ok(status),
        (PinActivation::AwaitsActivation, _) | (PinActivation::Activated, None) => {
            Err(CardPinError::CardLooksUnactivated { slot, probe })
        }
    }
}

/// Runs the counter-safe pre-prompt gate for [`change_pin`] on a read-only
/// session so callers can refuse an unactivated slot or retry-floor counter
/// before prompting for PINs.
///
/// # Errors
/// Returns [`CardPinError::CardSessionRevoked`],
/// [`CardPinError::CardLooksUnactivated`], [`CardPinError::RetryFloor`], or
/// reader/transport failures.
pub fn probe_change_gate<B: CardOpsBackend>(
    backend: &B,
    ctx: &PinManagementCardContext,
    slot: PinManageSlot,
) -> Result<PinStatus, CardPinError> {
    let mut transport = backend
        .open_exclusive(ctx.reader_id(), ReaderAccessCap::Read)
        .map_err(B::map_error)?;
    transport
        .select_pkcs15_application()
        .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
    re_verify_session(&mut transport, ctx.bound_serial())?;
    select_pin2_application_if_needed(&mut transport, ctx, slot.as_pin_slot())?;
    let status = require_activated(&mut transport, ctx, slot)?;
    check_retry_floor_with_scheme(slot.as_pin_slot().into(), status, ctx.numbering())
        .map_err(CardPinError::RetryFloor)?;
    Ok(status)
}

/// Counter-safe pre-prompt summary returned by [`probe_unblock_gate_for_slot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnblockGateReport {
    /// PUK status that cleared the retry floor.
    pub puk_status: PinStatus,
    /// Current counter-safe status of the target PIN slot, if readable.
    pub target_status: Option<PinStatus>,
}

/// Runs the counter-safe pre-prompt gate for [`unblock_pin`] on a read-only
/// session so callers can refuse a PUK at the retry floor before prompting for
/// the PUK and replacement PIN.
///
/// # Errors
/// Returns [`CardPinError::CardSessionRevoked`], [`CardPinError::RetryFloor`],
/// or reader/transport failures.
pub fn probe_unblock_gate<B: CardOpsBackend>(
    backend: &B,
    ctx: &PinManagementCardContext,
) -> Result<PinStatus, CardPinError> {
    let mut transport = backend
        .open_exclusive(ctx.reader_id(), ReaderAccessCap::Read)
        .map_err(B::map_error)?;
    transport
        .select_pkcs15_application()
        .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
    re_verify_session(&mut transport, ctx.bound_serial())?;
    let status = transport
        .probe_puk_status_with_scheme(ctx.numbering())
        .unwrap_or(PinStatus::NoInfo);
    check_retry_floor_with_scheme(FlooredCredential::Puk, status, ctx.numbering())
        .map_err(CardPinError::RetryFloor)?;
    Ok(status)
}

/// As [`probe_unblock_gate`], also reporting the target PIN slot's current
/// counter-safe status in the same read session (for CLI informational notes
/// when the target PIN is not currently locked).
///
/// # Errors
/// As [`probe_unblock_gate`].
pub fn probe_unblock_gate_for_slot<B: CardOpsBackend>(
    backend: &B,
    ctx: &PinManagementCardContext,
    slot: PinManageSlot,
) -> Result<UnblockGateReport, CardPinError> {
    let mut transport = backend
        .open_exclusive(ctx.reader_id(), ReaderAccessCap::Read)
        .map_err(B::map_error)?;
    transport
        .select_pkcs15_application()
        .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
    re_verify_session(&mut transport, ctx.bound_serial())?;
    let puk_status = transport
        .probe_puk_status_with_scheme(ctx.numbering())
        .unwrap_or(PinStatus::NoInfo);
    check_retry_floor_with_scheme(FlooredCredential::Puk, puk_status, ctx.numbering())
        .map_err(CardPinError::RetryFloor)?;
    select_pin2_application_if_needed(&mut transport, ctx, slot.as_pin_slot())?;
    let target_status = transport
        .pin_status_with_scheme(ctx.numbering(), slot.as_pin_slot())
        .ok();
    Ok(UnblockGateReport {
        puk_status,
        target_status,
    })
}

/// Rotates Basic PIN 1 or Signature PIN 2 inside a single transactional PIN
/// sequence that resets the card on exit.
///
/// Card-side answers such as a wrong current PIN or a locked slot are returned
/// in [`ChangePinReport::outcome`] rather than as `Err`.
///
/// # Errors
/// Returns card-swap, unactivated-slot, retry-floor, length-policy, PKCS#15,
/// or transport failures.
pub fn change_pin<B: CardOpsBackend>(
    backend: &B,
    ctx: PinManagementCardContext,
    credentials: ChangePinCredentials,
) -> Result<ChangePinReport, CardPinError> {
    let person = ctx.identity().person_string();
    let card_serial = ctx.identity().best_serial().unwrap_or("").to_owned();
    let reader_name = ctx.reader_id().as_str().to_owned();
    let manage_slot = credentials.slot();
    let slot = manage_slot.as_pin_slot();
    let numbering = ctx.numbering();

    let outcome = backend
        .run_pin_sequence(
            ctx.reader_id(),
            |tx| -> Result<ManageOutcome, CardPinError> {
                tx.select_pkcs15_application()
                    .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
                re_verify_session(tx, ctx.bound_serial())?;
                let lengths = tx
                    .read_card_pin_lengths_with_scheme(numbering)
                    .map_err(auth_to_card_pin)?;

                select_pin2_application_if_needed(tx, &ctx, slot)?;
                let status = require_activated(tx, &ctx, manage_slot)?;
                check_retry_floor_with_scheme(slot.into(), status, numbering)
                    .map_err(CardPinError::RetryFloor)?;

                restore_pkcs15_if_pin2_selected(tx, &ctx, slot)?;
                re_verify_session(tx, ctx.bound_serial())?;
                select_pin2_application_if_needed(tx, &ctx, slot)?;

                match credentials {
                    ChangePinCredentials::Pin1 { current, new } => tx
                        .change_pin1(&lengths, current, new)
                        .map_err(auth_to_card_pin),
                    ChangePinCredentials::Pin2 { current, new } => tx
                        .change_pin2(&lengths, current, new)
                        .map_err(auth_to_card_pin),
                }
            },
        )
        .map_err(B::map_error)??;

    Ok(ChangePinReport {
        reader: reader_name,
        card_serial,
        person,
        slot: manage_slot,
        outcome,
    })
}

/// Unblocks and replaces Basic PIN 1 or Signature PIN 2 with the PUK inside a
/// single transactional PIN sequence that resets the card on exit.
///
/// The gate checks only the PUK's own retry floor — not the target PIN's
/// activation state — so blocked organizational PINs and post-2026 preset PINs
/// locked before activation can always be recovered with the PUK.
///
/// # Errors
/// Returns card-swap, PUK retry-floor, length-policy, PKCS#15, or transport
/// failures.
pub fn unblock_pin<B: CardOpsBackend>(
    backend: &B,
    ctx: PinManagementCardContext,
    puk: Puk,
    new_pin: UnblockPinTarget,
) -> Result<UnblockPinReport, CardPinError> {
    let person = ctx.identity().person_string();
    let card_serial = ctx.identity().best_serial().unwrap_or("").to_owned();
    let reader_name = ctx.reader_id().as_str().to_owned();
    let manage_slot = new_pin.slot();
    let numbering = ctx.numbering();

    let outcome = backend
        .run_pin_sequence(
            ctx.reader_id(),
            |tx| -> Result<ManageOutcome, CardPinError> {
                tx.select_pkcs15_application()
                    .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
                re_verify_session(tx, ctx.bound_serial())?;
                let lengths = tx
                    .read_card_pin_lengths_with_scheme(numbering)
                    .map_err(auth_to_card_pin)?;

                let puk_status = tx
                    .probe_puk_status_with_scheme(numbering)
                    .unwrap_or(PinStatus::NoInfo);
                check_retry_floor_with_scheme(FlooredCredential::Puk, puk_status, numbering)
                    .map_err(CardPinError::RetryFloor)?;

                re_verify_session(tx, ctx.bound_serial())?;
                select_pin2_application_if_needed(tx, &ctx, manage_slot.as_pin_slot())?;

                match new_pin {
                    UnblockPinTarget::Pin1(new) => tx
                        .unblock_pin1(&lengths, puk, new)
                        .map_err(auth_to_card_pin),
                    UnblockPinTarget::Pin2(new) => tx
                        .unblock_pin2(&lengths, puk, new)
                        .map_err(auth_to_card_pin),
                }
            },
        )
        .map_err(B::map_error)??;

    Ok(UnblockPinReport {
        reader: reader_name,
        card_serial,
        person,
        slot: manage_slot,
        outcome,
    })
}

// ---- FINEID factory activation ----

/// Which PIN slots an activation run targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationTarget {
    /// Both Basic PIN 1 and Signature PIN 2.
    Both,
    /// Only one PIN slot; the other keeps its existing state.
    One(PinManageSlot),
}

/// How [`activate`] reconciles the entered new PINs against the card's
/// per-PIN awaiting flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationMode {
    /// Require the supplied new PINs to match the exact set of PINs that await
    /// activation (unless `allow_reactivate` is set). Suitable for card-manager
    /// UI forms that display both awaiting slots together.
    AllAwaiting,
    /// Activate only the supplied slot(s), checking preflight on the targeted
    /// slot(s) alone (unless `allow_reactivate` is set). Suitable for CLI
    /// commands such as `pin activate 1` or `pin activate 2`.
    SelectedSlots,
}

/// Inputs for [`activate`].
#[derive(Debug)]
pub struct ActivateOptions {
    /// The activation PIN from the DVV activation letter.
    pub activation_code: ActivationInput,
    /// New Basic PIN 1 value, if PIN 1 is being activated.
    pub new_pin1: Option<Pin1>,
    /// New Signature PIN 2 value, if PIN 2 is being activated.
    pub new_pin2: Option<Pin2>,
    /// Override the pre-flight refusal when targeted PINs already look
    /// activated.
    pub allow_reactivate: bool,
    /// Slot-matching policy against the card's awaiting flags.
    pub mode: ActivationMode,
}

/// What the per-PIN pre-flight saw before any modification was attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivatePreflightOutcome {
    /// At least one PIN (or every targeted PIN in [`ActivationMode::SelectedSlots`])
    /// awaits factory activation; activation proceeded.
    AwaitsActivation {
        /// PIN 1 verdict.
        pin1: PinActivation,
        /// PIN 2 verdict.
        pin2: PinActivation,
    },
    /// No targeted PIN awaits factory activation (or a targeted PIN in
    /// [`ActivationMode::SelectedSlots`] already looks activated). Refused
    /// unless `allow_reactivate` is set.
    NothingAwaits {
        /// PIN 1 verdict.
        pin1: PinActivation,
        /// PIN 2 verdict.
        pin2: PinActivation,
    },
}

impl ActivatePreflightOutcome {
    /// `true` when the pre-flight reports that activation is not needed.
    #[must_use]
    pub const fn looks_activated(&self) -> bool {
        matches!(self, Self::NothingAwaits { .. })
    }
}

/// Outcome report of [`activate`] or a refused [`probe_activation_gate`].
#[derive(Debug, Clone)]
pub struct ActivateReport {
    /// PC/SC reader name the activation APDUs landed against.
    pub reader: String,
    /// Which PIN slot(s) the run set out to activate.
    pub target: ActivationTarget,
    /// For [`ActivationTarget::One`]: `true` when the other PIN's probes
    /// showed it still awaiting activation before the run.
    pub other_looks_unactivated: bool,
    /// The per-PIN pre-flight verdict.
    pub preflight: ActivatePreflightOutcome,
    /// Card outcome for the PIN 1 activation command, or `None` if skipped.
    pub pin1_outcome: Option<ManageOutcome>,
    /// Card outcome for the PIN 2 activation command, or `None` if skipped.
    pub pin2_outcome: Option<ManageOutcome>,
}

impl ActivateReport {
    /// `true` when every slot in [`Self::target`] returned
    /// [`ManageOutcome::Ok`].
    #[must_use]
    pub const fn all_set(&self) -> bool {
        match self.target {
            ActivationTarget::Both => matches!(
                (self.pin1_outcome, self.pin2_outcome),
                (Some(ManageOutcome::Ok), Some(ManageOutcome::Ok))
            ),
            ActivationTarget::One(PinManageSlot::Pin1) => {
                matches!(self.pin1_outcome, Some(ManageOutcome::Ok))
            }
            ActivationTarget::One(PinManageSlot::Pin2) => {
                matches!(self.pin2_outcome, Some(ManageOutcome::Ok))
            }
        }
    }
}

impl fmt::Display for ActivateReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_line(f, &format!("reader: {}", self.reader))?;
        match &self.preflight {
            ActivatePreflightOutcome::AwaitsActivation { pin1, pin2 } => {
                fmt_line(
                    f,
                    &format!(
                        "preflight: card awaits activation (Basic PIN 1: {pin1:?}, Signature PIN 2: {pin2:?}); proceeding"
                    ),
                )?;
            }
            ActivatePreflightOutcome::NothingAwaits { pin1, pin2 } => {
                fmt_line(
                    f,
                    &format!(
                        "preflight: no targeted PIN awaits activation \
                         (Basic PIN 1: {pin1:?}, Signature PIN 2: {pin2:?})"
                    ),
                )?;
                if self.pin1_outcome.is_none() && self.pin2_outcome.is_none() {
                    fmt_line(
                        f,
                        "  refused without --allow-reactivate; nothing was sent to the card",
                    )?;
                    return Ok(());
                }
            }
        }
        match self.pin1_outcome {
            Some(o) => fmt_line(
                f,
                &format!(
                    "{} setup: {}",
                    PinManageSlot::Pin1.label(),
                    fmt_activation_outcome(o, PinManageSlot::Pin1.label())
                ),
            )?,
            None => fmt_line(
                f,
                &format!("{} setup: not attempted", PinManageSlot::Pin1.label()),
            )?,
        }
        match (self.pin1_outcome, self.pin2_outcome) {
            (_, Some(o)) => fmt_line(
                f,
                &format!(
                    "{} setup: {}",
                    PinManageSlot::Pin2.label(),
                    fmt_activation_outcome(o, PinManageSlot::Pin2.label())
                ),
            )?,
            (Some(o), None) if !activation_continues_after_pin1(o) => fmt_line(
                f,
                &format!(
                    "{} setup: not attempted ({} setup failed; re-run after fixing \
                     the activation PIN -- each invocation consumes one card-side try)",
                    PinManageSlot::Pin2.label(),
                    PinManageSlot::Pin1.label()
                ),
            )?,
            _ => fmt_line(
                f,
                &format!("{} setup: not attempted", PinManageSlot::Pin2.label()),
            )?,
        }
        Ok(())
    }
}

fn fmt_activation_outcome(o: ManageOutcome, label: &str) -> String {
    match o {
        ManageOutcome::Ok => format!("ok ({label} set; retry counter reset to max)"),
        ManageOutcome::WrongCredential { retries_left } => {
            format!("WRONG activation PIN ({retries_left} card-side tries left; lockout pending)")
        }
        ManageOutcome::Locked => {
            "ACTIVATION PIN LOCKED -- order a PUK from DVV to recover (paid)".to_owned()
        }
        ManageOutcome::Other(StatusWord::WrongLength) => {
            "card rejected APDU length (SW=6700) -- host bug".to_owned()
        }
        ManageOutcome::Other(sw) => format!("card returned unexpected SW={:#06X}", sw.as_u16()),
    }
}

const fn activation_continues_after_pin1(outcome: ManageOutcome) -> bool {
    matches!(outcome, ManageOutcome::Ok)
}

/// Ensures the card supports FINEID factory activation and extracts its
/// [`ActivationScheme`].
fn require_activation_scheme(
    ctx: &ActivationCardContext,
) -> Result<ActivationScheme, CardPinError> {
    ctx.scheme
        .filter(|_| ctx.numbering != PinReferenceScheme::Estonian)
        .ok_or(CardPinError::ActivationUnsupported)
}

/// Classifies per-PIN activation probes under `mode` and `target`.
const fn classify_preflight(
    mode: ActivationMode,
    target: ActivationTarget,
    pin1: PinActivation,
    pin2: PinActivation,
) -> ActivatePreflightOutcome {
    let awaits = match mode {
        ActivationMode::AllAwaiting => {
            matches!(pin1, PinActivation::AwaitsActivation)
                || matches!(pin2, PinActivation::AwaitsActivation)
        }
        ActivationMode::SelectedSlots => match target {
            ActivationTarget::Both => {
                matches!(pin1, PinActivation::AwaitsActivation)
                    && matches!(pin2, PinActivation::AwaitsActivation)
            }
            ActivationTarget::One(PinManageSlot::Pin1) => {
                matches!(pin1, PinActivation::AwaitsActivation)
            }
            ActivationTarget::One(PinManageSlot::Pin2) => {
                matches!(pin2, PinActivation::AwaitsActivation)
            }
        },
    };
    if awaits {
        ActivatePreflightOutcome::AwaitsActivation { pin1, pin2 }
    } else {
        ActivatePreflightOutcome::NothingAwaits { pin1, pin2 }
    }
}

/// Checks that the entered new PINs match the chosen [`ActivationMode`].
const fn validate_activation_entries(
    mode: ActivationMode,
    pin1: PinActivation,
    pin2: PinActivation,
    pin1_entered: bool,
    pin2_entered: bool,
    allow_reactivate: bool,
) -> Result<ActivationTarget, CardPinError> {
    let pin1_awaits = matches!(pin1, PinActivation::AwaitsActivation);
    let pin2_awaits = matches!(pin2, PinActivation::AwaitsActivation);
    let target = match (pin1_entered, pin2_entered) {
        (true, true) => ActivationTarget::Both,
        (true, false) => ActivationTarget::One(PinManageSlot::Pin1),
        (false, true) => ActivationTarget::One(PinManageSlot::Pin2),
        (false, false) => {
            return Err(CardPinError::ActivationEntriesMismatch {
                pin1_awaits,
                pin2_awaits,
            });
        }
    };
    match mode {
        ActivationMode::AllAwaiting => {
            let matches_card = pin1_entered == pin1_awaits && pin2_entered == pin2_awaits;
            if allow_reactivate || matches_card {
                Ok(target)
            } else {
                Err(CardPinError::ActivationEntriesMismatch {
                    pin1_awaits,
                    pin2_awaits,
                })
            }
        }
        ActivationMode::SelectedSlots => Ok(target),
    }
}

/// Checks every activation entry's digit length against the card's
/// [`CardPinLengths`] before any APDU goes out.
fn check_activation_lengths(
    lengths: &CardPinLengths,
    activation_code: &ValidatedActivationCode,
    new_pin1: Option<&Pin1>,
    new_pin2: Option<&Pin2>,
) -> Result<(), CardPinError> {
    if let Some(pin1) = new_pin1 {
        match activation_code.scheme {
            ActivationScheme::PresetActivationPin => {
                let current = activation_code.as_pin1()?;
                lengths
                    .check_pin1(&current)
                    .map_err(CardPinError::PinLength)?;
            }
            ActivationScheme::ActivationCodeIsPuk => {
                let puk = activation_code.as_puk()?;
                lengths.check_puk(&puk).map_err(CardPinError::PinLength)?;
            }
        }
        lengths.check_pin1(pin1).map_err(CardPinError::PinLength)?;
    }
    if let Some(pin2) = new_pin2 {
        match activation_code.scheme {
            ActivationScheme::PresetActivationPin => {
                let current = activation_code.as_pin2()?;
                lengths
                    .check_pin2(&current)
                    .map_err(CardPinError::PinLength)?;
            }
            ActivationScheme::ActivationCodeIsPuk => {
                let puk = activation_code.as_puk()?;
                lengths.check_puk(&puk).map_err(CardPinError::PinLength)?;
            }
        }
        lengths.check_pin2(pin2).map_err(CardPinError::PinLength)?;
    }
    Ok(())
}

/// Applies the retry floor to every counter that activation will present the
/// activation code against, BEFORE sending any modifying APDU.
fn check_activation_retry_floors<T: CardTransport>(
    transport: &mut T,
    numbering: PinReferenceScheme,
    scheme: ActivationScheme,
    target: ActivationTarget,
    pin1_status: Option<PinStatus>,
    pin2_status: Option<PinStatus>,
) -> Result<(), CardPinError> {
    match scheme {
        ActivationScheme::PresetActivationPin => {
            if matches!(
                target,
                ActivationTarget::Both | ActivationTarget::One(PinManageSlot::Pin1)
            ) {
                check_retry_floor_with_scheme(
                    FlooredCredential::Pin1,
                    pin1_status.unwrap_or(PinStatus::NoInfo),
                    numbering,
                )
                .map_err(CardPinError::RetryFloor)?;
            }
            if matches!(
                target,
                ActivationTarget::Both | ActivationTarget::One(PinManageSlot::Pin2)
            ) {
                check_retry_floor_with_scheme(
                    FlooredCredential::Pin2,
                    pin2_status.unwrap_or(PinStatus::NoInfo),
                    numbering,
                )
                .map_err(CardPinError::RetryFloor)?;
            }
            Ok(())
        }
        ActivationScheme::ActivationCodeIsPuk => {
            let puk_status = transport
                .probe_puk_status_with_scheme(numbering)
                .unwrap_or(PinStatus::NoInfo);
            check_retry_floor_with_scheme(FlooredCredential::Puk, puk_status, numbering)
                .map_err(CardPinError::RetryFloor)
        }
    }
}

fn activate_slot_setup<T: CardTransport>(
    transport: &mut T,
    lengths: &CardPinLengths,
    activation_code: &ValidatedActivationCode,
    target: UnblockPinTarget,
) -> Result<ManageOutcome, CardPinError> {
    match (activation_code.scheme, target) {
        (ActivationScheme::PresetActivationPin, UnblockPinTarget::Pin1(new)) => transport
            .change_pin1(lengths, activation_code.as_pin1()?, new)
            .map_err(auth_to_card_pin),
        (ActivationScheme::PresetActivationPin, UnblockPinTarget::Pin2(new)) => transport
            .change_pin2(lengths, activation_code.as_pin2()?, new)
            .map_err(auth_to_card_pin),
        (ActivationScheme::ActivationCodeIsPuk, UnblockPinTarget::Pin1(new)) => transport
            .unblock_pin1(lengths, activation_code.as_puk()?, new)
            .map_err(auth_to_card_pin),
        (ActivationScheme::ActivationCodeIsPuk, UnblockPinTarget::Pin2(new)) => transport
            .unblock_pin2(lengths, activation_code.as_puk()?, new)
            .map_err(auth_to_card_pin),
    }
}

/// Runs the counter-safe activation pre-flight gate on a read-only session so
/// CLI/UI callers can refuse before prompting for the activation PIN and new
/// PINs.
///
/// Returns `Ok(Some(report))` when the card looks activated and
/// `allow_reactivate` is `false`, or `Ok(None)` when activation may proceed.
///
/// # Errors
/// Returns [`CardPinError::ActivationUnsupported`],
/// [`CardPinError::CardSessionRevoked`], [`CardPinError::RetryFloor`], or
/// reader/transport failures.
pub fn probe_activation_gate<B: CardOpsBackend>(
    backend: &B,
    ctx: &ActivationCardContext,
    target: ActivationTarget,
    mode: ActivationMode,
    allow_reactivate: bool,
) -> Result<Option<ActivateReport>, CardPinError> {
    let scheme = require_activation_scheme(ctx)?;
    let mut transport = backend
        .open_exclusive(&ctx.reader_id, ReaderAccessCap::Read)
        .map_err(B::map_error)?;
    transport
        .select_pkcs15_application()
        .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
    re_verify_session(&mut transport, &ctx.bound_serial)?;

    let (pin1_status, pin1_verdict) =
        probe_pin_activation(&mut transport, ctx.numbering, Some(scheme), PinSlot::Pin1);
    let (pin2_status, pin2_verdict) =
        probe_pin_activation(&mut transport, ctx.numbering, Some(scheme), PinSlot::Pin2);
    let preflight = classify_preflight(mode, target, pin1_verdict, pin2_verdict);
    let other_looks_unactivated = match target {
        ActivationTarget::Both => false,
        ActivationTarget::One(PinManageSlot::Pin1) => {
            matches!(pin2_verdict, PinActivation::AwaitsActivation)
        }
        ActivationTarget::One(PinManageSlot::Pin2) => {
            matches!(pin1_verdict, PinActivation::AwaitsActivation)
        }
    };

    if !allow_reactivate && preflight.looks_activated() {
        return Ok(Some(ActivateReport {
            reader: ctx.reader_id.as_str().to_owned(),
            target,
            other_looks_unactivated,
            preflight,
            pin1_outcome: None,
            pin2_outcome: None,
        }));
    }

    check_activation_retry_floors(
        &mut transport,
        ctx.numbering,
        scheme,
        target,
        pin1_status,
        pin2_status,
    )?;
    Ok(None)
}

/// Runs the FINEID factory activation flow inside a single transactional PIN
/// sequence that resets the card on exit.
///
/// Validates activation code length, card lengths, and every targeted retry
/// floor before issuing the first credential-bearing APDU. If PIN 1 fails,
/// PIN 2 is not attempted so no second try is spent on a wrong activation
/// code.
///
/// # Errors
/// Returns [`CardPinError::ActivationUnsupported`],
/// [`CardPinError::ActivationLengthMismatch`],
/// [`CardPinError::ActivationEntriesMismatch`],
/// [`CardPinError::CardSessionRevoked`], [`CardPinError::RetryFloor`],
/// [`CardPinError::PinLength`], or reader/transport failures.
pub fn activate<B: CardOpsBackend>(
    backend: &B,
    ctx: ActivationCardContext,
    options: ActivateOptions,
) -> Result<ActivateReport, CardPinError> {
    let ActivateOptions {
        activation_code: raw_code,
        new_pin1,
        new_pin2,
        allow_reactivate,
        mode,
    } = options;
    let reader_label = ctx.reader_id.as_str().to_owned();
    let scheme = require_activation_scheme(&ctx)?;
    let activation_code = ValidatedActivationCode::for_scheme(scheme, raw_code)?;

    let report = backend
        .run_pin_sequence(
            &ctx.reader_id,
            |tx| -> Result<ActivateReport, CardPinError> {
                tx.select_pkcs15_application()
                    .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;

                re_verify_session(tx, &ctx.bound_serial)?;
                let lengths = tx
                    .read_card_pin_lengths_with_scheme(ctx.numbering)
                    .map_err(auth_to_card_pin)?;

                let (pin1_status, pin1_verdict) =
                    probe_pin_activation(tx, ctx.numbering, Some(scheme), PinSlot::Pin1);
                let (pin2_status, pin2_verdict) =
                    probe_pin_activation(tx, ctx.numbering, Some(scheme), PinSlot::Pin2);

                let requested_target = match (new_pin1.is_some(), new_pin2.is_some()) {
                    (true, true) => ActivationTarget::Both,
                    (true, false) => ActivationTarget::One(PinManageSlot::Pin1),
                    (false, true) => ActivationTarget::One(PinManageSlot::Pin2),
                    (false, false) => ActivationTarget::Both,
                };
                let preflight =
                    classify_preflight(mode, requested_target, pin1_verdict, pin2_verdict);
                let other_looks_unactivated = match requested_target {
                    ActivationTarget::Both => false,
                    ActivationTarget::One(PinManageSlot::Pin1) => {
                        matches!(pin2_verdict, PinActivation::AwaitsActivation)
                    }
                    ActivationTarget::One(PinManageSlot::Pin2) => {
                        matches!(pin1_verdict, PinActivation::AwaitsActivation)
                    }
                };

                if !allow_reactivate && preflight.looks_activated() {
                    return Ok(ActivateReport {
                        reader: reader_label,
                        target: requested_target,
                        other_looks_unactivated,
                        preflight,
                        pin1_outcome: None,
                        pin2_outcome: None,
                    });
                }

                let target = validate_activation_entries(
                    mode,
                    pin1_verdict,
                    pin2_verdict,
                    new_pin1.is_some(),
                    new_pin2.is_some(),
                    allow_reactivate,
                )?;
                check_activation_lengths(
                    &lengths,
                    &activation_code,
                    new_pin1.as_ref(),
                    new_pin2.as_ref(),
                )?;
                check_activation_retry_floors(
                    tx,
                    ctx.numbering,
                    scheme,
                    target,
                    pin1_status,
                    pin2_status,
                )?;

                let mut pin1_outcome = None;
                if let Some(new_pin1) = new_pin1 {
                    re_verify_session(tx, &ctx.bound_serial)?;
                    let outcome = activate_slot_setup(
                        tx,
                        &lengths,
                        &activation_code,
                        UnblockPinTarget::Pin1(new_pin1),
                    )?;
                    pin1_outcome = Some(outcome);
                    if !activation_continues_after_pin1(outcome) {
                        return Ok(ActivateReport {
                            reader: reader_label,
                            target,
                            other_looks_unactivated,
                            preflight,
                            pin1_outcome,
                            pin2_outcome: None,
                        });
                    }
                }

                let pin2_outcome = if let Some(new_pin2) = new_pin2 {
                    re_verify_session(tx, &ctx.bound_serial)?;
                    Some(activate_slot_setup(
                        tx,
                        &lengths,
                        &activation_code,
                        UnblockPinTarget::Pin2(new_pin2),
                    )?)
                } else {
                    None
                };

                Ok(ActivateReport {
                    reader: reader_label,
                    target,
                    other_looks_unactivated,
                    preflight,
                    pin1_outcome,
                    pin2_outcome,
                })
            },
        )
        .map_err(B::map_error)??;

    drop(activation_code);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use core::cell::RefCell;

    use refineid_apdu::iso7816::{ReadBinary, SelectByAidNoFci, SelectEfNoFci};
    use refineid_apdu::{
        Aid, CardTransport, CommandApdu, CredentialCommand, PinRetries, ResponseApdu, StatusWord,
        TransportOutcome,
    };
    use refineid_atr::{Atr, AtrError};
    use refineid_auth::manage::{CHANGE_REFERENCE_DATA_INS, RESET_RETRY_COUNTER_INS};
    use refineid_auth::verify::VERIFY_INS;
    use refineid_auth::{
        ActivationScheme, ManageOutcome, PIN1_REFERENCE, PIN1_REFERENCE_ORGANIZATIONAL,
        PIN2_REFERENCE, PUK_REFERENCE, PUK_REFERENCE_ORGANIZATIONAL, Pin1, Pin2,
        PinReferenceScheme, PinStatus, Puk, UnvalidatedSecret,
    };
    use refineid_ber::{BerEncoder, BerTag, Integer, OctetString, Sequence};
    use refineid_cms::testkit::{CertificateSpec, TestCurve, TestKey, certificate};
    use refineid_cms::x509::DateTime;
    use refineid_pcsc::{ReaderAccessCap, ReaderBackend, ReaderId, ReaderInfo};
    use refineid_pkcs15::{ChipSerial, EF_AUTH_CERT_FID, EF_TOKEN_INFO_FID, PKCS15_AID};
    use zeroize::ZeroizeOnDrop;

    use super::{
        ActivateOptions, ActivatePreflightOutcome, ActivationEvidence, ActivationInput,
        ActivationMode, ActivationTarget, CardPinError, ChangePinCredentials, PinActivation,
        PinManageSlot, UnblockPinTarget, activate, change_pin, classify_card_for_activation,
        ensure_serial, establish_card_session, judge_activation, pin2_requires_change,
        probe_activation_gate, probe_change_gate, probe_unblock_gate, unblock_pin,
    };
    use crate::backend::{CardOpsBackend, CardSessionTransport, PinSequenceTransport};

    /// Valid FINEID v4.2 citizen ATR (Thales IDPrime MD 940 / FINEID S1 v4.2).
    const FINEID_CITIZEN_ATR: &[u8] = &[
        0x3B, 0x7F, 0x96, 0x00, 0x00, 0x80, 0x31, 0xB8, 0x65, 0xB0, 0x85, 0x05, 0x00, 0x11, 0x12,
        0x24, 0x60, 0x82, 0x90, 0x00,
    ];
    /// Generic non-citizen ATR for organizational/Estonian tests.
    const GENERIC_T0_ATR: &[u8] = &[0x3B, 0x00];
    /// GET DATA odd instruction (FINEID S1 v4.2 section 3.15.2).
    const GET_DATA_ODD_INS: u8 = 0xCB;
    /// PIN container template tag (A0).
    const CONTAINER_TAG: u8 = 0xA0;
    /// PIN reference tag inside GET DATA request (83).
    const REF_TAG: u8 = 0x83;
    /// PIN changed tag high byte (DF).
    const PIN_CHANGED_HI: u8 = 0xDF;
    /// PIN changed tag low byte (2F).
    const PIN_CHANGED_LO: u8 = 0x2F;
    /// Offset of INS byte in an APDU.
    const INS_OFFSET: usize = 1;
    /// Offset of P1 byte in an APDU.
    const P1_OFFSET: usize = 2;
    /// Offset of P2 byte in an APDU.
    const P2_OFFSET: usize = 3;
    /// Offset of the reference byte in the GET DATA request payload.
    const GET_DATA_REF_OFFSET: usize = 9;
    /// ISO 7816-4 instruction-not-supported status word.
    const SW_INS_NOT_SUPPORTED: u16 = 0x6D00;
    /// TLV header length (tag + 1-byte length).
    const TLV_HEADER_LEN: usize = 2;
    /// PKCS#15 `TokenInfo.version`.
    const TOKEN_VERSION: u8 = 0;
    /// Initial card event count.
    const INITIAL_EVENTS: u32 = 0;
    /// Serial number byte for test certificates.
    const CERT_SERIAL: u8 = 9;
    /// Post-cutover validity year (2026-02-01, after 2026-01-13 cutover).
    const POST_CUTOVER_YEAR: u16 = 2026;
    /// Post-cutover month (February).
    const POST_CUTOVER_MONTH: u8 = 2;
    /// Pre-cutover validity year (2025-06-01, before 2026-01-13 cutover).
    const PRE_CUTOVER_YEAR: u16 = 2025;
    /// Pre-cutover month (June).
    const PRE_CUTOVER_MONTH: u8 = 6;
    /// End year for test certificates.
    const CERT_END_YEAR: u16 = 2030;
    /// Day of month for test certificates.
    const CERT_DAY: u8 = 1;
    /// Five tries left (pristine FINEID counter).
    const FIVE_RETRIES: u8 = 5;
    /// Three tries left (pristine EstEID counter).
    const THREE_RETRIES: u8 = 3;
    /// One try left (retry floor).
    const ONE_RETRY: u8 = 1;
    /// Zero tries left.
    const ZERO_RETRIES: u8 = 0;
    /// Exact digit count for preset activation PIN.
    const SEVEN_DIGITS: usize = 7;
    /// Exact digit count for PUK activation code.
    const EIGHT_DIGITS: usize = 8;

    fn status_sw(sw: StatusWord) -> TransportOutcome {
        let [sw1, sw2] = sw.as_u16().to_be_bytes();
        TransportOutcome::Response(ResponseApdu {
            body: Vec::new(),
            sw1,
            sw2,
        })
    }

    fn ok_body(body: Vec<u8>) -> TransportOutcome {
        let [sw1, sw2] = StatusWord::Success.as_u16().to_be_bytes();
        TransportOutcome::Response(ResponseApdu { body, sw1, sw2 })
    }

    fn encode_token_info(serial: &[u8]) -> Vec<u8> {
        let mut inner = BerEncoder::default();
        let int_tag = u8::try_from(Integer::TAG).expect("int tag");
        let oct_tag = u8::try_from(OctetString::TAG).expect("oct tag");
        let seq_tag = u8::try_from(Sequence::TAG).expect("seq tag");
        inner.push_tlv(int_tag, [TOKEN_VERSION]).expect("version");
        inner.push_tlv(oct_tag, serial).expect("serial");
        refineid_ber::tlv(seq_tag, inner.finish()).expect("seq")
    }

    fn test_auth_cert(year: u16, month: u8) -> Vec<u8> {
        let key = TestKey::derive(TestCurve::P384, b"card-ops-auth-key");
        let issuer = TestKey::derive(TestCurve::P384, b"card-ops-auth-issuer");
        let spec = CertificateSpec {
            serial: CERT_SERIAL,
            subject: "Matti Meikalainen",
            issuer: "Test FINEID CA",
            not_before: DateTime::new(year, month, CERT_DAY, 0, 0, 0).expect("valid start"),
            not_after: DateTime::new(CERT_END_YEAR, month, CERT_DAY, 0, 0, 0).expect("valid end"),
            extensions: Vec::new(),
        };
        certificate(&spec, &key, &issuer)
    }

    fn pin_container_body(reference: u8, changed: Option<bool>) -> Vec<u8> {
        let mut inner = vec![REF_TAG, 1, reference];
        if let Some(flag) = changed {
            inner.extend_from_slice(&[PIN_CHANGED_HI, PIN_CHANGED_LO, 1, u8::from(flag)]);
        }
        let mut out = Vec::with_capacity(inner.len() + TLV_HEADER_LEN);
        out.push(CONTAINER_TAG);
        out.push(u8::try_from(inner.len()).expect("short len"));
        out.extend_from_slice(&inner);
        out
    }

    #[derive(Clone)]
    struct CardState {
        atr: Vec<u8>,
        serial: Vec<u8>,
        numbering: PinReferenceScheme,
        auth_cert: Vec<u8>,
        pin1_status: StatusWord,
        pin2_status: StatusWord,
        puk_status: StatusWord,
        pin1_changed: Option<bool>,
        pin2_changed: Option<bool>,
        modify_reply: StatusWord,
        credential_ins_sent: Vec<u8>,
        pin_sequences_run: usize,
        swap_serial_on_tx: Option<Vec<u8>>,
    }

    impl CardState {
        fn citizen(year: u16, month: u8) -> Self {
            Self {
                atr: FINEID_CITIZEN_ATR.to_vec(),
                serial: b"1122334455".to_vec(),
                numbering: PinReferenceScheme::Citizen,
                auth_cert: test_auth_cert(year, month),
                pin1_status: StatusWord::PinIncorrect {
                    retries: PinRetries::from_nibble(FIVE_RETRIES).expect("5"),
                },
                pin2_status: StatusWord::PinIncorrect {
                    retries: PinRetries::from_nibble(FIVE_RETRIES).expect("5"),
                },
                puk_status: StatusWord::PinIncorrect {
                    retries: PinRetries::from_nibble(FIVE_RETRIES).expect("5"),
                },
                pin1_changed: Some(true),
                pin2_changed: Some(true),
                modify_reply: StatusWord::Success,
                credential_ins_sent: Vec::new(),
                pin_sequences_run: 0,
                swap_serial_on_tx: None,
            }
        }

        fn organizational() -> Self {
            Self {
                atr: GENERIC_T0_ATR.to_vec(),
                serial: b"9988776655".to_vec(),
                numbering: PinReferenceScheme::Organizational,
                auth_cert: test_auth_cert(PRE_CUTOVER_YEAR, PRE_CUTOVER_MONTH),
                pin1_status: StatusWord::AuthenticationBlocked,
                pin2_status: StatusWord::AuthenticationBlocked,
                puk_status: StatusWord::PinIncorrect {
                    retries: PinRetries::from_nibble(FIVE_RETRIES).expect("5"),
                },
                pin1_changed: None,
                pin2_changed: None,
                modify_reply: StatusWord::Success,
                credential_ins_sent: Vec::new(),
                pin_sequences_run: 0,
                swap_serial_on_tx: None,
            }
        }
    }

    enum SelectedFile {
        None,
        TokenInfo,
        AuthCert,
    }

    struct MockCard<'a> {
        state: &'a RefCell<CardState>,
        allow_credentials: bool,
        selected: SelectedFile,
    }

    impl CardSessionTransport for MockCard<'_> {
        fn atr(&self) -> Result<Atr, AtrError> {
            Atr::new(&self.state.borrow().atr)
        }

        fn reset(&mut self) -> Result<(), Self::Error> {
            self.selected = SelectedFile::None;
            Ok(())
        }
    }

    impl CardTransport for MockCard<'_> {
        type Error = String;

        fn transmit(&mut self, apdu: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            let bytes = apdu.as_bytes();
            let select_pkcs15 = SelectByAidNoFci {
                aid: Aid::from_slice(PKCS15_AID).expect("aid"),
            }
            .into_apdu();
            let select_token = SelectEfNoFci {
                fid: EF_TOKEN_INFO_FID,
            }
            .into_apdu();
            let select_auth = SelectEfNoFci {
                fid: EF_AUTH_CERT_FID,
            }
            .into_apdu();
            let read_binary_ins = ReadBinary::INS;

            if bytes == select_pkcs15.as_bytes() {
                self.selected = SelectedFile::None;
                return Ok(status_sw(StatusWord::Success));
            }
            if bytes == select_token.as_bytes() {
                self.selected = SelectedFile::TokenInfo;
                return Ok(status_sw(StatusWord::Success));
            }
            if bytes == select_auth.as_bytes() {
                self.selected = SelectedFile::AuthCert;
                return Ok(status_sw(StatusWord::Success));
            }
            let st = self.state.borrow();
            if bytes.get(INS_OFFSET) == Some(&read_binary_ins) {
                let offset = usize::from(u16::from_be_bytes([bytes[P1_OFFSET], bytes[P2_OFFSET]]));
                let data = match self.selected {
                    SelectedFile::TokenInfo => encode_token_info(&st.serial),
                    SelectedFile::AuthCert => st.auth_cert.clone(),
                    SelectedFile::None => return Ok(status_sw(StatusWord::FileNotFound)),
                };
                if offset >= data.len() {
                    return Ok(status_sw(StatusWord::WrongParametersP1P2));
                }
                return Ok(ok_body(data[offset..].to_vec()));
            }
            if bytes.get(INS_OFFSET) == Some(&VERIFY_INS) {
                let p2 = bytes[P2_OFFSET];
                let expected_pin1 = st.numbering.reference(refineid_auth::PinSlot::Pin1);
                let expected_pin2 = st.numbering.reference(refineid_auth::PinSlot::Pin2);
                let expected_puk = match st.numbering {
                    PinReferenceScheme::Citizen => PUK_REFERENCE,
                    PinReferenceScheme::Organizational => PUK_REFERENCE_ORGANIZATIONAL,
                    PinReferenceScheme::Estonian => refineid_auth::PUK_REFERENCE_ESTONIAN,
                };
                if p2 == expected_pin1 {
                    return Ok(status_sw(st.pin1_status));
                }
                if p2 == expected_pin2 {
                    return Ok(status_sw(st.pin2_status));
                }
                if p2 == expected_puk {
                    return Ok(status_sw(st.puk_status));
                }
                return Ok(status_sw(StatusWord::ReferenceDataNotFound));
            }
            if bytes.get(INS_OFFSET) == Some(&GET_DATA_ODD_INS) {
                if st.numbering == PinReferenceScheme::Organizational {
                    return Ok(status_sw(StatusWord::Other(SW_INS_NOT_SUPPORTED)));
                }
                let reference = bytes.get(GET_DATA_REF_OFFSET).copied().unwrap_or(0);
                let changed = if reference == PIN1_REFERENCE {
                    st.pin1_changed
                } else if reference == PIN2_REFERENCE {
                    st.pin2_changed
                } else {
                    None
                };
                return Ok(ok_body(pin_container_body(reference, changed)));
            }
            Ok(status_sw(StatusWord::FileNotFound))
        }

        fn transmit_credential(
            &mut self,
            command: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            if !self.allow_credentials {
                return Err("credential command sent outside pin_sequence".to_owned());
            }
            let mut ins = 0_u8;
            command.expose_wire(|wire| {
                if let Some(&b) = wire.get(INS_OFFSET) {
                    ins = b;
                }
            });
            let mut st = self.state.borrow_mut();
            st.credential_ins_sent.push(ins);
            Ok(status_sw(st.modify_reply))
        }
    }

    struct OwnedMockCard {
        state: std::rc::Rc<RefCell<CardState>>,
        allow_credentials: bool,
        selected: SelectedFile,
    }

    impl CardSessionTransport for OwnedMockCard {
        fn atr(&self) -> Result<Atr, AtrError> {
            Atr::new(&self.state.borrow().atr)
        }

        fn reset(&mut self) -> Result<(), Self::Error> {
            self.selected = SelectedFile::None;
            Ok(())
        }
    }

    impl CardTransport for OwnedMockCard {
        type Error = String;

        fn transmit(&mut self, apdu: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
            let mut inner = MockCard {
                state: &self.state,
                allow_credentials: self.allow_credentials,
                selected: match self.selected {
                    SelectedFile::None => SelectedFile::None,
                    SelectedFile::TokenInfo => SelectedFile::TokenInfo,
                    SelectedFile::AuthCert => SelectedFile::AuthCert,
                },
            };
            let result = inner.transmit(apdu);
            self.selected = inner.selected;
            result
        }

        fn transmit_credential(
            &mut self,
            command: CredentialCommand,
        ) -> Result<TransportOutcome, Self::Error> {
            let mut inner = MockCard {
                state: &self.state,
                allow_credentials: self.allow_credentials,
                selected: SelectedFile::None,
            };
            inner.transmit_credential(command)
        }
    }

    struct OwnedMockBackend {
        reader: String,
        state: std::rc::Rc<RefCell<CardState>>,
    }

    impl OwnedMockBackend {
        fn new(state: CardState) -> Self {
            Self {
                reader: "Mock Reader 0".to_owned(),
                state: std::rc::Rc::new(RefCell::new(state)),
            }
        }
    }

    impl ReaderBackend for OwnedMockBackend {
        type Transport = OwnedMockCard;
        type Error = String;

        fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
            Ok(vec![ReaderInfo {
                id: ReaderId::new(self.reader.clone()),
                card_present: true,
                card_events: INITIAL_EVENTS,
            }])
        }

        fn card_events(&self, _reader: &ReaderId) -> Result<u32, Self::Error> {
            Ok(INITIAL_EVENTS)
        }

        fn open_exclusive(
            &self,
            reader: &ReaderId,
            _access: ReaderAccessCap,
        ) -> Result<Self::Transport, Self::Error> {
            if reader.as_str() != self.reader {
                return Err("unknown reader".to_owned());
            }
            Ok(OwnedMockCard {
                state: std::rc::Rc::clone(&self.state),
                allow_credentials: false,
                selected: SelectedFile::None,
            })
        }
    }

    impl CardOpsBackend for OwnedMockBackend {
        fn run_pin_sequence<R>(
            &self,
            reader: &ReaderId,
            body: impl FnOnce(&mut PinSequenceTransport<'_, Self::Error>) -> R,
        ) -> Result<R, Self::Error> {
            if reader.as_str() != self.reader {
                return Err("unknown reader".to_owned());
            }
            {
                let mut st = self.state.borrow_mut();
                st.pin_sequences_run += 1;
                if let Some(swapped) = st.swap_serial_on_tx.take() {
                    st.serial = swapped;
                }
            }
            let mut card = OwnedMockCard {
                state: std::rc::Rc::clone(&self.state),
                allow_credentials: true,
                selected: SelectedFile::None,
            };
            let mut wrapped = PinSequenceTransport::new(&mut card);
            let out = body(&mut wrapped);
            card.reset()?;
            Ok(out)
        }
    }

    fn pin1(digits: &[u8]) -> Pin1 {
        Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(digits.to_vec())).expect("pin1")
    }

    fn pin2(digits: &[u8]) -> Pin2 {
        Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(digits.to_vec())).expect("pin2")
    }

    fn puk(digits: &[u8]) -> Puk {
        Puk::reconstruct(UnvalidatedSecret::from_owned_bytes(digits.to_vec())).expect("puk")
    }

    fn require_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn activation_input_enforces_zeroize_on_drop_and_redacts_debug() {
        require_zeroize_on_drop::<ActivationInput>();
        let input = ActivationInput::new(b"1234567".to_vec()).expect("valid digits");
        assert_eq!(format!("{input:?}"), "ActivationInput([redacted])");
        assert!(ActivationInput::new(Vec::new()).is_err());
        assert!(ActivationInput::new(b"12a4".to_vec()).is_err());
    }

    #[test]
    fn citizen_change_pin_runs_inside_pin_sequence_and_detects_card_swap() {
        let backend =
            OwnedMockBackend::new(CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH));
        let session = establish_card_session(&backend, None).expect("session bound");
        assert_eq!(session.scheme, Some(ActivationScheme::PresetActivationPin));
        let ctx = session.into_pin_management_context();

        probe_change_gate(&backend, &ctx, PinManageSlot::Pin1).expect("change gate passes");
        let report = change_pin(
            &backend,
            ctx.clone(),
            ChangePinCredentials::Pin1 {
                current: pin1(b"1234"),
                new: pin1(b"5678"),
            },
        )
        .expect("change succeeds");
        assert_eq!(report.outcome, ManageOutcome::Ok);
        assert_eq!(backend.state.borrow().pin_sequences_run, 1);
        assert_eq!(
            backend.state.borrow().credential_ins_sent,
            vec![CHANGE_REFERENCE_DATA_INS]
        );

        // Now simulate a card swap before the transaction begins.
        backend.state.borrow_mut().swap_serial_on_tx = Some(b"9999999999".to_vec());
        let err = change_pin(
            &backend,
            ctx,
            ChangePinCredentials::Pin1 {
                current: pin1(b"5678"),
                new: pin1(b"1234"),
            },
        )
        .expect_err("card swap must revoke session");
        assert!(matches!(err, CardPinError::CardSessionRevoked { .. }));
        assert_eq!(backend.state.borrow().credential_ins_sent.len(), 1);
    }

    #[test]
    fn change_pin_refuses_unactivated_slot_and_retry_floor() {
        let mut st = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
        st.pin1_changed = Some(false);
        let backend = OwnedMockBackend::new(st);
        let ctx = establish_card_session(&backend, None)
            .expect("session")
            .into_pin_management_context();

        let err = probe_change_gate(&backend, &ctx, PinManageSlot::Pin1)
            .expect_err("unactivated slot refused");
        assert!(matches!(
            err,
            CardPinError::CardLooksUnactivated {
                slot: PinManageSlot::Pin1,
                ..
            }
        ));

        let mut st = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
        st.pin1_status = StatusWord::PinIncorrect {
            retries: PinRetries::from_nibble(ONE_RETRY).expect("1"),
        };
        let backend = OwnedMockBackend::new(st);
        let ctx = establish_card_session(&backend, None)
            .expect("session")
            .into_pin_management_context();
        let err = change_pin(
            &backend,
            ctx,
            ChangePinCredentials::Pin1 {
                current: pin1(b"1234"),
                new: pin1(b"5678"),
            },
        )
        .expect_err("retry floor refuses last try");
        assert!(matches!(err, CardPinError::RetryFloor(_)));
        assert!(backend.state.borrow().credential_ins_sent.is_empty());
    }

    #[test]
    fn organizational_unblock_succeeds_on_locked_pin_without_pin_changed_flag() {
        let backend = OwnedMockBackend::new(CardState::organizational());
        let ctx = establish_card_session(&backend, None)
            .expect("org session")
            .into_pin_management_context();
        assert_eq!(ctx.numbering(), PinReferenceScheme::Organizational);
        assert_eq!(ctx.scheme(), Some(ActivationScheme::ActivationCodeIsPuk));

        probe_unblock_gate(&backend, &ctx).expect("puk gate passes");
        let report = unblock_pin(
            &backend,
            ctx,
            puk(b"12345678"),
            UnblockPinTarget::Pin1(pin1(b"123456")),
        )
        .expect("org unblock succeeds");
        assert_eq!(report.outcome, ManageOutcome::Ok);
        assert_eq!(
            backend.state.borrow().credential_ins_sent,
            vec![VERIFY_INS, RESET_RETRY_COUNTER_INS]
        );
    }

    #[test]
    fn preset_activation_refuses_atomically_when_pin2_is_at_retry_floor() {
        let mut st = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
        st.pin1_changed = Some(false);
        st.pin2_changed = Some(false);
        st.pin2_status = StatusWord::PinIncorrect {
            retries: PinRetries::from_nibble(ONE_RETRY).expect("1"),
        };
        let backend = OwnedMockBackend::new(st);
        let ctx = classify_card_for_activation(&backend, None).expect("activation ctx");
        assert_eq!(ctx.expected_activation_pin_length(), Some(SEVEN_DIGITS));

        let err = activate(
            &backend,
            ctx,
            ActivateOptions {
                activation_code: ActivationInput::new(b"1234567".to_vec()).expect("7 digits"),
                new_pin1: Some(pin1(b"1234")),
                new_pin2: Some(pin2(b"123456")),
                allow_reactivate: false,
                mode: ActivationMode::AllAwaiting,
            },
        )
        .expect_err("pin2 floor must prevent pin1 modification too");
        assert!(matches!(err, CardPinError::RetryFloor(_)));
        assert!(backend.state.borrow().credential_ins_sent.is_empty());
    }

    #[test]
    fn preset_activation_single_slot_and_full_activation_work_cleanly() {
        let mut st = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
        st.pin1_changed = Some(false);
        st.pin2_changed = Some(false);
        let backend = OwnedMockBackend::new(st);
        let ctx = classify_card_for_activation(&backend, None).expect("activation ctx");

        let preflight = probe_activation_gate(
            &backend,
            &ctx,
            ActivationTarget::One(PinManageSlot::Pin1),
            ActivationMode::SelectedSlots,
            false,
        )
        .expect("probe ok");
        assert!(preflight.is_none());

        let report = activate(
            &backend,
            ctx,
            ActivateOptions {
                activation_code: ActivationInput::new(b"1234567".to_vec()).expect("7 digits"),
                new_pin1: Some(pin1(b"1234")),
                new_pin2: None,
                allow_reactivate: false,
                mode: ActivationMode::SelectedSlots,
            },
        )
        .expect("single-slot activation ok");
        assert!(report.all_set());
        assert!(report.other_looks_unactivated);
        assert!(matches!(
            report.preflight,
            ActivatePreflightOutcome::AwaitsActivation {
                pin1: PinActivation::AwaitsActivation,
                pin2: PinActivation::AwaitsActivation
            }
        ));
        assert_eq!(
            backend.state.borrow().credential_ins_sent,
            vec![CHANGE_REFERENCE_DATA_INS]
        );
    }

    #[test]
    fn pre_cutover_citizen_uses_puk_activation_and_rejects_seven_digit_code() {
        let mut st = CardState::citizen(PRE_CUTOVER_YEAR, PRE_CUTOVER_MONTH);
        st.pin1_changed = Some(false);
        st.pin2_changed = Some(false);
        st.pin1_status = StatusWord::AuthenticationBlocked;
        st.pin2_status = StatusWord::AuthenticationBlocked;
        let backend = OwnedMockBackend::new(st);
        let ctx = classify_card_for_activation(&backend, None).expect("activation ctx");
        assert_eq!(ctx.expected_activation_pin_length(), Some(EIGHT_DIGITS));

        let err = activate(
            &backend,
            ctx.clone(),
            ActivateOptions {
                activation_code: ActivationInput::new(b"1234567".to_vec()).expect("7 digits"),
                new_pin1: Some(pin1(b"1234")),
                new_pin2: Some(pin2(b"123456")),
                allow_reactivate: false,
                mode: ActivationMode::AllAwaiting,
            },
        )
        .expect_err("wrong activation code length refused before card");
        assert!(matches!(
            err,
            CardPinError::ActivationLengthMismatch {
                expected: EIGHT_DIGITS,
                ..
            }
        ));
        assert!(backend.state.borrow().credential_ins_sent.is_empty());

        let report = activate(
            &backend,
            ctx,
            ActivateOptions {
                activation_code: ActivationInput::new(b"12345678".to_vec()).expect("8 digits"),
                new_pin1: Some(pin1(b"1234")),
                new_pin2: Some(pin2(b"123456")),
                allow_reactivate: false,
                mode: ActivationMode::AllAwaiting,
            },
        )
        .expect("puk activation ok");
        assert!(report.all_set());
        assert_eq!(
            backend.state.borrow().credential_ins_sent,
            vec![RESET_RETRY_COUNTER_INS, RESET_RETRY_COUNTER_INS]
        );
    }

    #[test]
    fn serial_matching_and_estonian_pin2_change_rules_hold() {
        let a = ChipSerial::new("same-card".to_owned());
        let b = ChipSerial::new("other-card".to_owned());
        assert!(ensure_serial(&a, &a).is_ok());
        assert!(matches!(
            ensure_serial(&a, &b),
            Err(CardPinError::CardSessionRevoked { .. })
        ));

        assert_eq!(
            judge_activation(PinActivation::Activated, PinActivation::Activated),
            ActivationEvidence::Activated
        );
        assert_eq!(
            judge_activation(PinActivation::AwaitsActivation, PinActivation::Activated),
            ActivationEvidence::Unactivated
        );

        let ready = PinStatus::Remaining(PinRetries::from_nibble(THREE_RETRIES).expect("3"));
        let zero = PinStatus::Remaining(PinRetries::from_nibble(ZERO_RETRIES).expect("0"));
        assert!(pin2_requires_change(
            PinReferenceScheme::Estonian,
            Some(ready),
            Some(false)
        ));
        assert!(!pin2_requires_change(
            PinReferenceScheme::Estonian,
            Some(ready),
            Some(true)
        ));
        assert!(!pin2_requires_change(
            PinReferenceScheme::Estonian,
            Some(PinStatus::Locked),
            Some(false)
        ));
        assert!(!pin2_requires_change(
            PinReferenceScheme::Estonian,
            Some(zero),
            Some(false)
        ));
        assert!(pin2_requires_change(
            PinReferenceScheme::Estonian,
            None,
            Some(false)
        ));
        assert!(!pin2_requires_change(
            PinReferenceScheme::Citizen,
            Some(ready),
            Some(false)
        ));

        let _ = PIN1_REFERENCE_ORGANIZATIONAL;
    }

    #[test]
    fn contact_inspect_and_displayed_serial_binding_work_end_to_end() {
        let mut st = CardState::citizen(POST_CUTOVER_YEAR, POST_CUTOVER_MONTH);
        st.pin1_changed = Some(false);
        st.pin2_changed = Some(true);
        let backend = OwnedMockBackend::new(st);

        let snapshot = crate::inspect::inspect(&backend, None).expect("contact inspect ok");
        assert_eq!(snapshot.reader, "Mock Reader 0");
        assert_eq!(snapshot.numbering, PinReferenceScheme::Citizen);
        assert_eq!(snapshot.scheme, Some(ActivationScheme::PresetActivationPin));
        assert_eq!(snapshot.activation_code_length, Some(SEVEN_DIGITS));
        assert_eq!(snapshot.activation, ActivationEvidence::Unactivated);
        assert_eq!(snapshot.pin1_activation, PinActivation::AwaitsActivation);
        assert_eq!(snapshot.pin2_activation, PinActivation::Activated);
        assert_eq!(snapshot.pin1_changed, Some(false));
        assert_eq!(snapshot.pin2_changed, Some(true));
        assert!(!snapshot.pin2_requires_change_before_signing());
        assert!(!snapshot.model_label().is_empty());

        // Displayed-serial mismatch is refused before any PIN-sequence runs.
        let wrong_serial = ChipSerial::new("wrong-serial".to_owned());
        let err = crate::inspect::change_pin_displayed(
            &backend,
            &wrong_serial,
            None,
            ChangePinCredentials::Pin2 {
                current: pin2(b"123456"),
                new: pin2(b"654321"),
            },
        )
        .expect_err("wrong displayed serial must fail");
        assert!(matches!(err, CardPinError::CardSessionRevoked { .. }));
        assert_eq!(backend.state.borrow().pin_sequences_run, 0);

        // Matching displayed serial succeeds for activated PIN 2.
        let report = crate::inspect::change_pin_displayed(
            &backend,
            &snapshot.serial,
            None,
            ChangePinCredentials::Pin2 {
                current: pin2(b"123456"),
                new: pin2(b"654321"),
            },
        )
        .expect("matching displayed serial succeeds");
        assert_eq!(report.outcome, ManageOutcome::Ok);
        assert_eq!(backend.state.borrow().pin_sequences_run, 1);
    }

    #[test]
    fn estonian_card_refuses_factory_activation_fail_closed() {
        let mut st = CardState::organizational();
        st.numbering = PinReferenceScheme::Estonian;
        st.pin1_status = StatusWord::PinIncorrect {
            retries: PinRetries::from_nibble(THREE_RETRIES).expect("3"),
        };
        st.pin2_status = StatusWord::PinIncorrect {
            retries: PinRetries::from_nibble(THREE_RETRIES).expect("3"),
        };
        st.puk_status = StatusWord::PinIncorrect {
            retries: PinRetries::from_nibble(THREE_RETRIES).expect("3"),
        };
        let backend = OwnedMockBackend::new(st);

        let ctx = classify_card_for_activation(&backend, None).expect("estonian ctx");
        assert_eq!(ctx.numbering, PinReferenceScheme::Estonian);
        assert_eq!(ctx.scheme, None);
        assert_eq!(ctx.expected_activation_pin_length(), None);

        let gate_err = probe_activation_gate(
            &backend,
            &ctx,
            ActivationTarget::Both,
            ActivationMode::AllAwaiting,
            false,
        )
        .expect_err("estonian activation gate must refuse");
        assert!(matches!(gate_err, CardPinError::ActivationUnsupported));

        let act_err = activate(
            &backend,
            ctx,
            ActivateOptions {
                activation_code: ActivationInput::new(b"12345678".to_vec()).expect("8 digits"),
                new_pin1: Some(pin1(b"1234")),
                new_pin2: Some(pin2(b"12345")),
                allow_reactivate: true,
                mode: ActivationMode::AllAwaiting,
            },
        )
        .expect_err("estonian activate must refuse even with allow_reactivate");
        assert!(matches!(act_err, CardPinError::ActivationUnsupported));
        assert_eq!(backend.state.borrow().pin_sequences_run, 0);
    }
}
