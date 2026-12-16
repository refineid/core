// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card-side private-key operations trait layered over [`CardTransport`].

use refineid_apdu::{CardTransport, CommandApdu, CommandDataError, ResponseApdu};
use refineid_auth::Pin2;
use refineid_pkcs15::{AuthenticationKeyReference, QualifiedKeyReference};
use zeroize::Zeroizing;

use crate::commands::{DecipherAlgRef, MseSetCt, PsoDecipher};
use crate::container::{RecoveredPlaintext, RsaCryptogram};
use crate::qualified::{QualifiedUnlockError, verify_qualified_in_place};
use crate::{KeyRef, KeyTarget, SignError, SignScheme, SigningKey};

/// Card-side private-key operations -- signing and RSA decipher --
/// layered as default methods on every [`CardTransport`].
///
/// Bring the trait into scope to use the methods; the blanket
/// implementation applies to every transport, so a plain contact
/// transport and a PACE secure-messaging transport both gain the same
/// operations. A signature is made through a [`SigningKey`]:
/// [`SignOps::authentication_key`] names the PIN 1 key, and
/// [`SignOps::unlock_qualified_key`] verifies PIN 2 in the context the
/// qualified key lives in and hands back that key.
pub trait SignOps: CardTransport {
    /// The authentication key, ready to sign one digest.
    ///
    /// PIN 1 must already be verified in the card session, and `scheme`
    /// must be the family the session resolved. The key keeps its own
    /// reference under both numberings and is reached from the PKCS#15
    /// application.
    fn authentication_key(&mut self, scheme: SignScheme) -> SigningKey<'_, Self>
    where
        Self: Sized,
    {
        SigningKey {
            transport: self,
            scheme,
            key: KeyTarget::Fixed(KeyRef::Auth),
        }
    }

    /// The authentication key identified by a card's EF.PrKDF
    /// [`AuthenticationKeyReference`], ready to sign one digest.
    ///
    /// PIN 1 must already be verified in the card session. Taking the
    /// role-typed [`AuthenticationKeyReference`] rather than a generic
    /// [`KeyReference`](refineid_pkcs15::KeyReference) prevents qualified-signature key references from
    /// bypassing the PIN 2 typestate while letting MSE:SET follow re-keyed
    /// cards and future generations without hardcoded key references.
    fn authentication_key_with_reference(
        &mut self,
        scheme: SignScheme,
        key_reference: AuthenticationKeyReference,
    ) -> SigningKey<'_, Self>
    where
        Self: Sized,
    {
        SigningKey {
            transport: self,
            scheme,
            key: KeyTarget::Directory(key_reference.key_reference()),
        }
    }

    /// VERIFY PIN 2 where the qualified-signature key lives and hand back
    /// that key, ready to sign one digest.
    ///
    /// On the organizational card the qualified key and PIN 2 are local
    /// to DF.ESIGN (FINEID S4-2 v4.0 section 4.2, SE#7 "local Signature
    /// PIN SIG"; IAS-ECC v1.0.1 section 4.4 for the local key
    /// reference), and the card answers `6A88` to the signature unless
    /// DF.ESIGN is the current DF. So this selects DF.ESIGN by name from
    /// the MF first and only then sends PIN 2. On EstEID 2025, this first
    /// checks the counter-safe `DF 2F` PIN-changed flag (`GED24035_015`
    /// section 8.3.4) and refuses with
    /// [`QualifiedUnlockError::Pin2ChangeRequired`] before verifying PIN 2
    /// when initial PIN 2 has not been changed yet. Citizen and EstEID
    /// 2025 cards verify PIN 2 in the PKCS#15 application context.
    ///
    /// The returned key borrows the transport exclusively, so no command
    /// can move the card out of that context between the VERIFY and the
    /// signature, and signing consumes it: one verification, one
    /// signature. The VERIFY reads PIN 2's counter without spending a
    /// try and applies the retry floor itself before PIN 2 is sent. On a
    /// channel PACE opened with PIN 2 that probe is not answered with a
    /// counter, so a further signature there takes
    /// [`Pin2ChannelSignOps::unlock_qualified_key_after_pin2_pace`](crate::Pin2ChannelSignOps::unlock_qualified_key_after_pin2_pace),
    /// floored on the channel's record.
    ///
    /// # Errors
    ///
    /// [`QualifiedUnlockError::Pin2ChangeRequired`] on EstEID 2025 when
    /// initial PIN 2 has not yet been changed (PIN 2 is not verified),
    /// [`QualifiedUnlockError::Directory`] when DF.ESIGN cannot be made
    /// current (PIN 2 is not sent), [`QualifiedUnlockError::Verify`] on a
    /// VERIFY transport failure or a retry-floor refusal
    /// (`AuthError::RetryFloor`; PIN 2 is not sent), and
    /// [`QualifiedUnlockError::PinRefused`] when the card refuses PIN 2.
    fn unlock_qualified_key(
        &mut self,
        scheme: SignScheme,
        pin: Pin2,
    ) -> Result<SigningKey<'_, Self>, QualifiedUnlockError<Self::Error>>
    where
        Self: Sized,
    {
        verify_qualified_in_place(self, scheme, pin)?;
        Ok(SigningKey {
            transport: self,
            scheme,
            key: KeyTarget::Fixed(KeyRef::Sign),
        })
    }

    /// As [`SignOps::unlock_qualified_key`], targeting an
    /// EF.PrKDF-discovered [`QualifiedKeyReference`] so re-keyed cards
    /// (such as EstEID 2025) pass their live directory key reference to
    /// MSE:SET while rejecting authentication key references at compile
    /// time.
    ///
    /// # Errors
    ///
    /// As [`SignOps::unlock_qualified_key`].
    fn unlock_qualified_key_with_reference(
        &mut self,
        scheme: SignScheme,
        key_reference: QualifiedKeyReference,
        pin: Pin2,
    ) -> Result<SigningKey<'_, Self>, QualifiedUnlockError<Self::Error>>
    where
        Self: Sized,
    {
        verify_qualified_in_place(self, scheme, pin)?;
        Ok(SigningKey {
            transport: self,
            scheme,
            key: KeyTarget::Directory(key_reference.key_reference()),
        })
    }

    /// Decipher an RSA cryptogram with a card private key, returning the
    /// recovered plaintext; the card strips the padding.
    ///
    /// The key's PIN must already be verified in the card session, and
    /// `scheme` must be the family the session resolved. `algorithm` names
    /// the padding the card expects (see [`DecipherAlgRef`]). The
    /// modulus-wide cryptogram is shipped by command chaining, so the
    /// caller need not manage extended-length APDUs. The recovered
    /// plaintext comes back in [`RecoveredPlaintext`], which zeroises its
    /// storage on drop.
    ///
    /// # Errors
    ///
    /// [`SignError::UnsupportedKey`] when `key` has no supported RSA
    /// decipher reference under `scheme` (nothing is sent), transport
    /// failures, a state transition, or a non-success status word at
    /// MSE:SET or any chained PSO:DECIPHER command.
    fn decipher_rsa(
        &mut self,
        scheme: SignScheme,
        key: KeyRef,
        algorithm: DecipherAlgRef,
        cryptogram: &RsaCryptogram,
    ) -> Result<RecoveredPlaintext, SignError<Self::Error>>
    where
        Self: Sized,
    {
        if scheme == SignScheme::Estonian && key == KeyRef::Sign {
            return Err(SignError::UnsupportedKey { scheme, key });
        }
        let key_ref = key
            .reference(scheme)
            .ok_or(SignError::UnsupportedKey { scheme, key })?;
        let mse = MseSetCt {
            alg_ref: algorithm,
            key_ref,
        }
        .into_apdu()
        .map_err(SignError::Command)?;
        self.exchange(&mse, "MSE:Set CT")?;

        let chain = PsoDecipher { cryptogram }
            .into_chain()
            .map_err(SignError::Command)?;
        let (last, leading) = chain
            .split_last()
            .ok_or(SignError::Command(CommandDataError::Empty))?;
        for command in leading {
            // A non-final chained command draws a status only; any body
            // the card does return is decipher output and is zeroised
            // before the next exchange.
            let body = Zeroizing::new(self.exchange(command, "PSO:DECIPHER")?.body);
            drop(body);
        }
        let plaintext = self.exchange(last, "PSO:DECIPHER")?.body;
        Ok(RecoveredPlaintext::new(plaintext))
    }

    /// Transmit one signing command and demand a success response.
    ///
    /// # Errors
    ///
    /// Transport failures, a state transition, or a non-success status
    /// word.
    fn exchange(
        &mut self,
        command: &CommandApdu,
        stage: &'static str,
    ) -> Result<ResponseApdu, SignError<Self::Error>>
    where
        Self: Sized,
    {
        let response = self
            .transmit(command)
            .map_err(SignError::Transport)?
            .into_response()
            .map_err(SignError::Outcome)?;
        if !response.is_ok() {
            return Err(SignError::Status(stage, response.status_word()));
        }
        Ok(response)
    }
}

impl<T: CardTransport + ?Sized> SignOps for T {}
