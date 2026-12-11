// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Role-typed card PIN acquisition for document signing.
//!
//! Validation delegates directly to `refineid_auth::Pin1` and
//! `refineid_auth::Pin2` (behind the `pcsc` feature). No crate-local
//! PIN byte wrapper, `Clone` implementation, or raw-byte accessor
//! exists here.

#[cfg(feature = "pcsc")]
use core::fmt;

#[cfg(feature = "pcsc")]
use refineid_auth::credentials::PIN_MAX_LENGTH;
#[cfg(feature = "pcsc")]
use refineid_auth::{CredentialInputError, Pin1, Pin2, UnvalidatedSecret};
#[cfg(feature = "pcsc")]
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Which PIN a flow asks for (FINEID S1 v4.2 §3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinRole {
    /// PIN 1, which gates the authentication key.
    Pin1,
    /// PIN 2, which gates the qualified-signature key.
    Pin2,
}

/// A validated, single-use card PIN carrying its [`refineid_auth`] role
/// type.
///
/// Neither `Clone`, `Copy`, nor raw-debuggable; consumed by the card
/// VERIFY path on presentation.
#[cfg(feature = "pcsc")]
pub enum CardPin {
    /// Validated PIN 1 for authentication-slot signing.
    Pin1(Pin1),
    /// Validated PIN 2 for qualified-signature signing.
    Pin2(Pin2),
}

#[cfg(feature = "pcsc")]
impl CardPin {
    /// Consume `secret` and validate it for `role` through
    /// [`refineid_auth::Pin1::reconstruct`] or [`refineid_auth::Pin2::reconstruct`].
    ///
    /// # Errors
    /// [`CredentialInputError`] when `secret` fails the role's length or
    /// ASCII-digit check.
    pub fn reconstruct(
        role: PinRole,
        secret: UnvalidatedSecret,
    ) -> Result<Self, CredentialInputError> {
        match role {
            PinRole::Pin1 => Pin1::reconstruct(secret).map(Self::Pin1),
            PinRole::Pin2 => Pin2::reconstruct(secret).map(Self::Pin2),
        }
    }

    /// Which PIN role this credential was reconstructed for.
    #[must_use]
    pub const fn role(&self) -> PinRole {
        match self {
            Self::Pin1(_) => PinRole::Pin1,
            Self::Pin2(_) => PinRole::Pin2,
        }
    }
}

#[cfg(feature = "pcsc")]
impl fmt::Debug for CardPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pin1(_) => f.write_str("CardPin::Pin1([redacted])"),
            Self::Pin2(_) => f.write_str("CardPin::Pin2([redacted])"),
        }
    }
}

/// Why a PIN entry produced no PIN.
#[cfg(feature = "pcsc")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinEntryError {
    /// The holder ended the entry without a PIN.
    Cancelled,
    /// No entry could be offered: no terminal, no dialog.
    Unavailable,
    /// What was entered is not a valid PIN for the requested role.
    NotAPin(CredentialInputError),
}

#[cfg(feature = "pcsc")]
impl fmt::Display for PinEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("PIN entry ended without a PIN"),
            Self::Unavailable => f.write_str("no PIN entry is available"),
            Self::NotAPin(reason) => write!(f, "PIN entry: {reason}"),
        }
    }
}

#[cfg(feature = "pcsc")]
impl core::error::Error for PinEntryError {}

/// Where a signing flow gets a validated [`CardPin`], at the moment it
/// is needed: after the card is found, checked and its retry counter
/// served, right before VERIFY.
#[cfg(feature = "pcsc")]
pub trait PinSource {
    /// A fresh validated [`CardPin`] for `role`, asked for now unless the
    /// source already holds that role's PIN for the current batch.
    ///
    /// # Errors
    /// [`PinEntryError`] when the entry produced no valid PIN.
    fn pin(&mut self, role: PinRole) -> Result<CardPin, PinEntryError>;

    /// The PIN [`Self::pin`] gave did not end in a signature -- the card
    /// refused it, the card changed, or the flow failed before or after
    /// VERIFY; a source that keeps it forgets it, so a later use asks
    /// again.
    fn forget(&mut self);
}

/// Private zeroizing storage held inside [`PromptedPin`] for a single
/// multi-document signing batch. Never exposed publicly and never `Clone`.
#[cfg(feature = "pcsc")]
#[derive(Zeroize, ZeroizeOnDrop)]
struct HeldDigits {
    bytes: [u8; PIN_MAX_LENGTH],
    length: u8,
}

#[cfg(feature = "pcsc")]
impl HeldDigits {
    fn from_validated(role: PinRole, mut raw: Vec<u8>) -> Result<(Self, CardPin), PinEntryError> {
        // Validate through the canonical `refineid_auth` role constructor
        // before storing anything, scrubbing the temporary copy either way.
        let copy = raw.clone();
        let validated = CardPin::reconstruct(role, UnvalidatedSecret::from_owned_bytes(copy))
            .map_err(|error| {
                raw.zeroize();
                PinEntryError::NotAPin(error)
            })?;
        let Ok(length) = u8::try_from(raw.len()) else {
            raw.zeroize();
            return Err(PinEntryError::Unavailable);
        };
        let mut storage = [0_u8; PIN_MAX_LENGTH];
        storage[..raw.len()].copy_from_slice(&raw);
        raw.zeroize();
        Ok((
            Self {
                bytes: storage,
                length,
            },
            validated,
        ))
    }

    fn reconstruct_pin(&self, role: PinRole) -> Result<CardPin, PinEntryError> {
        let secret =
            UnvalidatedSecret::from_owned_bytes(self.bytes[..usize::from(self.length)].to_vec());
        CardPin::reconstruct(role, secret).map_err(PinEntryError::NotAPin)
    }
}

/// A [`PinSource`] that runs its prompt at first use and reconstructs a
/// fresh [`CardPin`] for every later use of the same [`PinRole`] in one
/// batch until a use does not end in a signature. A request for the other
/// role forgets the held PIN and asks again. A failed or invalid prompt
/// is never remembered. Held bytes zeroize when dropped or forgotten.
#[cfg(feature = "pcsc")]
pub struct PromptedPin<F> {
    prompt: F,
    answer: Option<(PinRole, HeldDigits)>,
}

#[cfg(feature = "pcsc")]
impl<F> PromptedPin<F>
where
    F: FnMut(PinRole) -> Result<Vec<u8>, PinEntryError>,
{
    /// A source that asks `prompt` for a role's PIN bytes when first
    /// needed and validates them through [`CardPin::reconstruct`].
    #[must_use]
    pub const fn new(prompt: F) -> Self {
        Self {
            prompt,
            answer: None,
        }
    }
}

#[cfg(feature = "pcsc")]
impl<F> PinSource for PromptedPin<F>
where
    F: FnMut(PinRole) -> Result<Vec<u8>, PinEntryError>,
{
    fn pin(&mut self, role: PinRole) -> Result<CardPin, PinEntryError> {
        if let Some((held_role, held)) = self.answer.as_ref()
            && *held_role == role
        {
            return held.reconstruct_pin(role);
        }
        self.answer = None;
        let raw = (self.prompt)(role)?;
        let (held, pin) = HeldDigits::from_validated(role, raw)?;
        self.answer = Some((role, held));
        Ok(pin)
    }

    fn forget(&mut self) {
        self.answer = None;
    }
}

#[cfg(feature = "pcsc")]
impl<F> fmt::Debug for PromptedPin<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PromptedPin([redacted])")
    }
}

#[cfg(all(test, feature = "pcsc"))]
mod tests {
    use super::*;

    /// A synthetic PIN in the shape every PIN role accepts.
    const SYNTHETIC_PIN: &[u8] = b"123456";

    /// A boxed PIN prompt.
    type Prompt = Box<dyn FnMut(PinRole) -> Result<Vec<u8>, PinEntryError>>;

    fn counting() -> (PromptedPin<Prompt>, std::rc::Rc<core::cell::Cell<usize>>) {
        let asked = std::rc::Rc::new(core::cell::Cell::new(0));
        let counter = std::rc::Rc::clone(&asked);
        let source = PromptedPin::new(Box::new(move |_role| {
            counter.set(counter.get() + 1);
            Ok(SYNTHETIC_PIN.to_vec())
        }) as Prompt);
        (source, asked)
    }

    #[test]
    fn a_prompted_pin_asks_only_when_needed_and_then_once() {
        let (mut source, asked) = counting();
        assert_eq!(asked.get(), 0, "nothing asked before use");
        let first = source.pin(PinRole::Pin2).expect("first pin");
        assert_eq!(first.role(), PinRole::Pin2);
        assert_eq!(format!("{first:?}"), "CardPin::Pin2([redacted])");
        let second = source.pin(PinRole::Pin2).expect("second pin");
        assert_eq!(second.role(), PinRole::Pin2);
        assert_eq!(asked.get(), 1, "asked once for every use");
    }

    #[test]
    fn a_forgotten_pin_is_asked_again() {
        let (mut source, asked) = counting();
        assert!(source.pin(PinRole::Pin2).is_ok());
        source.forget();
        assert!(source.pin(PinRole::Pin2).is_ok());
        assert_eq!(asked.get(), 2, "asked again after the card refused it");
    }

    #[test]
    fn a_held_pin_is_never_given_for_the_other_role() {
        let roles = std::rc::Rc::new(core::cell::RefCell::new(Vec::new()));
        let seen = std::rc::Rc::clone(&roles);
        let mut source = PromptedPin::new(move |role| {
            seen.borrow_mut().push(role);
            Ok(SYNTHETIC_PIN.to_vec())
        });
        assert_eq!(
            source.pin(PinRole::Pin2).expect("pin2").role(),
            PinRole::Pin2
        );
        assert_eq!(
            source.pin(PinRole::Pin1).expect("pin1").role(),
            PinRole::Pin1
        );
        assert_eq!(
            source.pin(PinRole::Pin1).expect("pin1").role(),
            PinRole::Pin1
        );
        assert_eq!(
            *roles.borrow(),
            vec![PinRole::Pin2, PinRole::Pin1],
            "the other role is asked for, the same role is not"
        );
    }

    #[test]
    fn a_failed_or_invalid_prompt_is_not_remembered() {
        let mut attempts = 0;
        let mut source = PromptedPin::new(move |_role| {
            attempts += 1;
            match attempts {
                1 => Err(PinEntryError::Cancelled),
                2 => Ok(b"12".to_vec()),
                _ => Ok(SYNTHETIC_PIN.to_vec()),
            }
        });
        assert_eq!(
            source.pin(PinRole::Pin2).err(),
            Some(PinEntryError::Cancelled)
        );
        assert!(matches!(
            source.pin(PinRole::Pin2),
            Err(PinEntryError::NotAPin(
                CredentialInputError::WrongLength { .. }
            ))
        ));
        assert_eq!(
            source.pin(PinRole::Pin2).expect("pin2").role(),
            PinRole::Pin2
        );
        assert_eq!(format!("{source:?}"), "PromptedPin([redacted])");
    }
}
