// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Qualified-signature PIN 2 verification, sealed sessions, and PIN 2 PACE channel ops.

use refineid_apdu::CardTransport;
use refineid_auth::{
    AuthError, FlooredCredential, Pin2, Pin2PaceChannel as _, Pin2PaceChannelOps as _, PinOps as _,
    VerifyOutcome, check_retry_floor,
};
use refineid_pace::{OpenedByPin2, Pin2PresentationSpent, SmTransport};
use refineid_pkcs15::{Pkcs15Error, Pkcs15Ops as _, QualifiedKeyReference};

use crate::{KeyRef, KeyTarget, SignScheme, SigningKey};

/// Why the qualified-signature key was not made ready to sign.
#[derive(Debug)]
pub enum QualifiedUnlockError<E> {
    /// Qualified signing is not supported for this card family; nothing
    /// was sent to the card.
    UnsupportedScheme(SignScheme),
    /// The card requires changing its initial Signature PIN 2 before
    /// qualified signing is allowed (EstEID 2025, `GED24035_015`
    /// sections 3.1, 7.8.1 and 8.3.4: `DF 2F == 00`); PIN 2 was not
    /// verified and no retry was spent.
    Pin2ChangeRequired,
    /// DF.ESIGN could not be made current; PIN 2 was not sent.
    Directory(Pkcs15Error<E>),
    /// VERIFY PIN 2 failed in transport or assembly.
    Verify(AuthError<E>),
    /// The card refused PIN 2. Never [`VerifyOutcome::Ok`].
    PinRefused(VerifyOutcome),
}

impl<E: core::fmt::Display> core::fmt::Display for QualifiedUnlockError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnsupportedScheme(scheme) => {
                write!(f, "qualified signing is not supported under {scheme:?}")
            }
            Self::Pin2ChangeRequired => {
                f.write_str("Signature PIN 2 must be changed before signing documents")
            }
            Self::Directory(e) => write!(f, "select DF.ESIGN: {e}"),
            Self::Verify(e) => write!(f, "VERIFY Signature PIN 2: {e}"),
            Self::PinRefused(outcome) => write!(f, "the card refused Signature PIN 2: {outcome:?}"),
        }
    }
}

impl<E: core::fmt::Debug + core::fmt::Display + 'static> core::error::Error
    for QualifiedUnlockError<E>
{
}

/// Verify Signature PIN 2 in the directory the qualified-signature key lives
/// in. On EstEID 2025, `verify_pin2_with_scheme` enforces both the retry
/// floor and the counter-safe `DF 2F` initial-PIN-2 requirement before
/// transmitting any VERIFY credential APDU.
pub(crate) fn verify_qualified_in_place<T: CardTransport>(
    transport: &mut T,
    scheme: SignScheme,
    pin: Pin2,
) -> Result<(), QualifiedUnlockError<T::Error>> {
    if scheme == SignScheme::Organizational {
        transport
            .select_esign_directory()
            .map_err(QualifiedUnlockError::Directory)?;
    }
    let outcome = transport
        .verify_pin2_with_scheme(scheme.pin_numbering(), pin)
        .map_err(|error| match error {
            AuthError::Pin2ChangeRequired => QualifiedUnlockError::Pin2ChangeRequired,
            other => QualifiedUnlockError::Verify(other),
        })?;
    match outcome {
        VerifyOutcome::Ok => Ok(()),
        refused @ (VerifyOutcome::WrongPin { .. }
        | VerifyOutcome::Locked
        | VerifyOutcome::Other(_)) => Err(QualifiedUnlockError::PinRefused(refused)),
    }
}

/// A card transport that owns a single-use, session-bound Signature PIN 2
/// verification in the directory its qualified-signature key lives in
/// (`DF.ESIGN` on the organizational card).
///
/// Constructed only by [`QualifiedSignSession::open`] or
/// [`QualifiedSignSession::open_with_reference`] after a card-accepted
/// VERIFY of PIN 2. While this session exists it owns the transport
/// exclusively and exposes no accessor to `T` and no [`CardTransport`]
/// implementation, so no caller can send commands through it, clone an
/// inner transport out of it, or redeem the verification against a
/// different transport. The transport provider remains responsible for
/// holding exclusive access to the underlying card session (no aliased
/// handles or out-of-band commands) across both calls.
///
/// Neither `Clone` nor `Copy`. Calling [`Self::sign_once`] consumes the
/// session, drives at most one qualified signature on that verified
/// transport, and hands the transport back alongside the signing result.
/// Calling [`Self::into_transport`] releases only this Rust capability and
/// returns the transport without sending any deauthentication or reset
/// command to the card.
///
/// Intended for split-call native ABIs such as the Windows Card Module,
/// where PIN 2 authentication and signing arrive as separate FFI calls on
/// the same card session. Callers that can keep the transport borrowed
/// across VERIFY and signing should prefer [`SignOps::unlock_qualified_key`](crate::SignOps::unlock_qualified_key).
#[must_use = "a qualified sign session holds a verified transport until signed or returned"]
pub struct QualifiedSignSession<T: CardTransport> {
    transport: T,
    scheme: SignScheme,
    key: KeyTarget,
}

impl<T: CardTransport> QualifiedSignSession<T> {
    /// VERIFY PIN 2 where the qualified-signature key lives and seal the
    /// verified transport into a single-use [`QualifiedSignSession`].
    ///
    /// On the organizational card this selects DF.ESIGN by name from the MF
    /// before probing and verifying PIN 2; on the citizen card it verifies
    /// PIN 2 in the current context; on [`SignScheme::Estonian`] it checks
    /// the counter-safe `DF 2F` PIN-changed flag first (failing with
    /// [`QualifiedUnlockError::Pin2ChangeRequired`] without verifying PIN 2
    /// when initial PIN 2 is unchanged) and then probes and verifies PIN 2
    /// in the shared PKCS#15 eID application.
    ///
    /// On any failure the caller receives the original `transport` back
    /// paired with the [`QualifiedUnlockError`].
    ///
    /// # Errors
    ///
    /// Returns `(transport, error)` with the same [`QualifiedUnlockError`]
    /// variants as [`SignOps::unlock_qualified_key`](crate::SignOps::unlock_qualified_key).
    pub fn open(
        mut transport: T,
        scheme: SignScheme,
        pin: Pin2,
    ) -> Result<Self, (T, QualifiedUnlockError<T::Error>)> {
        if let Err(error) = verify_qualified_in_place(&mut transport, scheme, pin) {
            return Err((transport, error));
        }
        Ok(Self {
            transport,
            scheme,
            key: KeyTarget::Fixed(KeyRef::Sign),
        })
    }

    /// As [`Self::open`], targeting an EF.PrKDF-discovered
    /// [`QualifiedKeyReference`] instead of the default scheme reference
    /// (supporting re-keyed cards such as EstEID 2025 while rejecting
    /// authentication key references at compile time).
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn open_with_reference(
        mut transport: T,
        scheme: SignScheme,
        key_reference: QualifiedKeyReference,
        pin: Pin2,
    ) -> Result<Self, (T, QualifiedUnlockError<T::Error>)> {
        if let Err(error) = verify_qualified_in_place(&mut transport, scheme, pin) {
            return Err((transport, error));
        }
        Ok(Self {
            transport,
            scheme,
            key: KeyTarget::Directory(key_reference.key_reference()),
        })
    }

    /// The signing family under which Signature PIN 2 was verified.
    #[must_use]
    pub fn scheme(&self) -> SignScheme {
        self.scheme
    }

    /// Consume this session, run `sign` with the single-use qualified
    /// [`SigningKey`] on the verified transport, and return the transport
    /// alongside the closure's result.
    pub fn sign_once<R>(mut self, sign: impl FnOnce(SigningKey<'_, T>) -> R) -> (T, R) {
        let key = SigningKey {
            transport: &mut self.transport,
            scheme: self.scheme,
            key: self.key,
        };
        let result = sign(key);
        (self.transport, result)
    }

    /// Release this Rust-side qualified-signing capability and return the
    /// underlying transport.
    ///
    /// This sends no APDU to the card: card-side PIN 2 authorization may
    /// remain active until the card is reset, re-selected, or otherwise
    /// deauthenticated. Callers implementing an ABI deauthentication entry
    /// point must explicitly clear or reset card-side authorization on the
    /// returned transport when required.
    #[must_use]
    pub fn into_transport(self) -> T {
        self.transport
    }
}

impl<T: CardTransport> core::fmt::Debug for QualifiedSignSession<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QualifiedSignSession")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

/// Why the qualified-signature key was not made ready on a secure channel
/// PIN 2 opened.
#[derive(Debug)]
pub enum Pin2ChannelError<E> {
    /// The channel's PIN 2 presentation was already spent on an earlier
    /// qualified key; nothing was sent. A further signature on the channel
    /// takes [`Pin2ChannelSignOps::unlock_qualified_key_after_pin2_pace`].
    PresentationSpent(Pin2PresentationSpent),
    /// DF.ESIGN could not be made current.
    Directory(Pkcs15Error<E>),
}

impl<E: core::fmt::Display> core::fmt::Display for Pin2ChannelError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PresentationSpent(e) => write!(f, "{e}"),
            Self::Directory(e) => write!(f, "select DF.ESIGN: {e}"),
        }
    }
}

impl<E: core::fmt::Debug + core::fmt::Display + 'static> core::error::Error
    for Pin2ChannelError<E>
{
}

/// The qualified-signature key on a PACE secure channel that PIN 2
/// opened.
///
/// Implemented only for `SmTransport<T, OpenedByPin2>`: the channel's type
/// is the proof that the card authenticated PACE with PIN 2, which only
/// `refineid_pace::run_pace` given a [`Pin2`] produces. A channel the Card
/// Access Number or PIN 1 opened does not implement it.
pub trait Pin2ChannelSignOps: CardTransport + Sized {
    /// Enter DF.ESIGN and hand back the qualified-signature key, ready to
    /// sign one digest, without sending PIN 2 again.
    ///
    /// PACE with PIN 2 is the organizational card's PIN 2 presentation:
    /// the card enables PACE under the PIN SIG reference (FINEID S4-2 v4.0
    /// section 6) and counts PIN 2 verified on the channel, so a VERIFY
    /// would transmit the PIN once more for nothing. The key is local to
    /// DF.ESIGN (section 4.2), so this selects DF.ESIGN by name from the
    /// MF, as [`SignOps::unlock_qualified_key`](crate::SignOps::unlock_qualified_key) does, and names the key by
    /// [`ORG_QUALIFIED_KEY_REF`](crate::ORG_QUALIFIED_KEY_REF) in the organizational chain. PIN PACE
    /// exists only on the organizational card, so the chain is not a
    /// parameter.
    ///
    /// The channel carries one PIN 2 presentation and this spends it,
    /// before any command, whatever follows: one presentation, one
    /// signature. The returned key borrows the channel exclusively and
    /// signing consumes it.
    ///
    /// # Errors
    ///
    /// [`Pin2ChannelError::PresentationSpent`] when the presentation was
    /// already spent (nothing is sent), and
    /// [`Pin2ChannelError::Directory`] when DF.ESIGN cannot be made
    /// current.
    fn qualified_key_after_pin2_pace(
        &mut self,
    ) -> Result<SigningKey<'_, Self>, Pin2ChannelError<Self::Error>>;

    /// VERIFY PIN 2 once more inside the channel and hand back the
    /// qualified-signature key: the way every signature after the first
    /// presents PIN 2 on a channel PIN 2 opened.
    ///
    /// The organizational card does not answer the counter-safe empty
    /// VERIFY over secure messaging with a counter, so the retry floor
    /// is applied to the channel's own record of PIN 2's counter
    /// (`refineid_auth::Pin2PaceChannel`) and no probe is sent: refused
    /// at one try left or an unknown record before any command,
    /// sent otherwise. DF.ESIGN is then made current, as
    /// [`SignOps::unlock_qualified_key`](crate::SignOps::unlock_qualified_key) does; the card's answer settles
    /// the record. On a plain transport, [`SignOps::unlock_qualified_key`](crate::SignOps::unlock_qualified_key)
    /// floors on the probe instead.
    ///
    /// # Errors
    ///
    /// [`QualifiedUnlockError::Directory`] when DF.ESIGN cannot be made
    /// current (PIN 2 is not sent), [`QualifiedUnlockError::Verify`] on a
    /// retry-floor refusal (`AuthError::RetryFloor`, PIN 2 is not sent)
    /// or a VERIFY transport failure, and
    /// [`QualifiedUnlockError::PinRefused`] when the card refuses PIN 2.
    fn unlock_qualified_key_after_pin2_pace(
        &mut self,
        pin: Pin2,
    ) -> Result<SigningKey<'_, Self>, QualifiedUnlockError<Self::Error>>;
}

impl<T: CardTransport> Pin2ChannelSignOps for SmTransport<T, OpenedByPin2> {
    fn qualified_key_after_pin2_pace(
        &mut self,
    ) -> Result<SigningKey<'_, Self>, Pin2ChannelError<Self::Error>> {
        self.spend_pin2_presentation()
            .map_err(Pin2ChannelError::PresentationSpent)?;
        self.select_esign_directory()
            .map_err(Pin2ChannelError::Directory)?;
        Ok(SigningKey {
            transport: self,
            scheme: SignScheme::Organizational,
            key: KeyTarget::Fixed(KeyRef::Sign),
        })
    }

    fn unlock_qualified_key_after_pin2_pace(
        &mut self,
        pin: Pin2,
    ) -> Result<SigningKey<'_, Self>, QualifiedUnlockError<Self::Error>> {
        // The floor first, so a refusal sends nothing, not even the
        // directory selection; the VERIFY applies it again to the same
        // record, at no cost.
        check_retry_floor(FlooredCredential::Pin2, self.pin2_counter())
            .map_err(|refusal| QualifiedUnlockError::Verify(AuthError::RetryFloor(refusal)))?;
        self.select_esign_directory()
            .map_err(QualifiedUnlockError::Directory)?;
        let outcome = self
            .verify_pin2_after_pin2_pace(pin)
            .map_err(QualifiedUnlockError::Verify)?;
        match outcome {
            VerifyOutcome::Ok => Ok(SigningKey {
                transport: self,
                scheme: SignScheme::Organizational,
                key: KeyTarget::Fixed(KeyRef::Sign),
            }),
            refused @ (VerifyOutcome::WrongPin { .. }
            | VerifyOutcome::Locked
            | VerifyOutcome::Other(_)) => Err(QualifiedUnlockError::PinRefused(refused)),
        }
    }
}
