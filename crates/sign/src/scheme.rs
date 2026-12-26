// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card family schemes, key references, signature lengths, and signing errors.

use refineid_apdu::{CommandDataError, StatusWord, TransportOutcome};
use refineid_auth::PinReferenceScheme;

use crate::container::SignatureError;

/// PKCS#15 key reference for the authentication key (PIN1-gated).
pub const KEY_REF_AUTH: u8 = 0x01;
/// PKCS#15 key reference for the qualified-signature key (PIN2-gated).
pub const KEY_REF_SIGN: u8 = 0x02;
/// Organizational card's qualified-signature key reference. That key is
/// local to DF.ESIGN, and a local security-data-object reference sets
/// bit 8 over the object number (IAS-ECC v1.0.1 section 4.4); the global
/// form names no key and the signature answers `6A88`.
pub const ORG_QUALIFIED_KEY_REF: u8 = 0x82;
/// Default EstEID 2025 qualified-signature key reference (`GED24035_015`
/// section 8.3.4 / Annex C, `EF.PrKD`). Callers that have read `EF.PrKDF`
/// should prefer [`SignOps::unlock_qualified_key_with_reference`](crate::SignOps::unlock_qualified_key_with_reference) so
/// re-keyed cards use their discovered key reference.
pub const ESTONIAN_QUALIFIED_KEY_REF: u8 = 0x05;

/// Which card family's signing chain and key numbering to drive.
///
/// The citizen card and EstEID 2025 card load the host digest with
/// PSO:HASH and sign an empty PSO:CDS; the organizational card carries
/// the digest inline in PSO:CDS and names its qualified key by the local
/// reference. On EstEID 2025, qualified signing checks the counter-safe
/// `DF 2F` PIN 2 changed flag before verifying PIN 2 so initial-PIN-2
/// cards fail cleanly without spending a try. The family is resolved
/// once - the auth crate's counter-safe probe settles it when a PIN is
/// verified - and passed to the signing entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignScheme {
    /// FINEID S1 numbering and chain: the citizen cards.
    Citizen,
    /// FINEID S4 numbering and chain: the organizational cards.
    Organizational,
    /// EstEID 2025 numbering and chain (`GED24035_015`) in the shared
    /// PKCS#15 eID application: authentication key and
    /// qualified-signature key (EF.PrKDF-discovered reference or the
    /// default [`ESTONIAN_QUALIFIED_KEY_REF`]) over PSO:HASH plus an
    /// empty PSO:CDS.
    Estonian,
}

impl SignScheme {
    /// The credential numbering of the same card family.
    #[must_use]
    pub const fn pin_numbering(self) -> PinReferenceScheme {
        match self {
            Self::Citizen => PinReferenceScheme::Citizen,
            Self::Organizational => PinReferenceScheme::Organizational,
            Self::Estonian => PinReferenceScheme::Estonian,
        }
    }
}

impl From<PinReferenceScheme> for SignScheme {
    /// The signing family of the card whose credential numbering the
    /// session resolved.
    fn from(numbering: PinReferenceScheme) -> Self {
        match numbering {
            PinReferenceScheme::Citizen => Self::Citizen,
            PinReferenceScheme::Organizational => Self::Organizational,
            PinReferenceScheme::Estonian => Self::Estonian,
        }
    }
}

/// RSA-3072 modulus width in bytes. The signature and the decipher
/// cryptogram are each exactly one modulus-wide block.
pub const RSA_3072_MODULUS_BYTES: usize = 384;
/// Expected RSA-3072 signature length in bytes.
pub const RSA_3072_SIG_BYTES: usize = RSA_3072_MODULUS_BYTES;
/// Expected ECDSA P-384 raw signature length in bytes.
pub const ECDSA_P384_SIG_BYTES: usize = 96;
/// Expected ECDSA P-256 raw signature length in bytes.
pub const ECDSA_P256_SIG_BYTES: usize = 64;

/// The FINEID private-key reference, typed at the sign-API boundary so
/// the chain refuses an arbitrary byte. The card publishes exactly two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRef {
    /// The authentication key, PIN1-gated.
    Auth,
    /// The qualified-signature key, PIN2-gated.
    Sign,
}

impl KeyRef {
    /// The card-side reference byte under `scheme`, or `None` when
    /// `key` has no supported reference under `scheme`.
    ///
    /// The organizational qualified-signature key is local to DF.ESIGN
    /// and named by [`ORG_QUALIFIED_KEY_REF`]. The EstEID 2025 default
    /// qualified-signature key is [`ESTONIAN_QUALIFIED_KEY_REF`];
    /// callers with a discovered EF.PrKDF [`KeyReference`](refineid_pkcs15::KeyReference) should pass
    /// it to [`SignOps::unlock_qualified_key_with_reference`](crate::SignOps::unlock_qualified_key_with_reference) so
    /// re-keyed cards follow EF.PrKDF.
    #[must_use]
    pub const fn reference(self, scheme: SignScheme) -> Option<u8> {
        match (scheme, self) {
            (SignScheme::Citizen, Self::Auth) => Some(KEY_REF_AUTH),
            (SignScheme::Citizen, Self::Sign) => Some(KEY_REF_SIGN),
            (SignScheme::Organizational, Self::Auth) => Some(KEY_REF_AUTH),
            (SignScheme::Organizational, Self::Sign) => Some(ORG_QUALIFIED_KEY_REF),
            (SignScheme::Estonian, Self::Auth) => Some(KEY_REF_AUTH),
            (SignScheme::Estonian, Self::Sign) => Some(ESTONIAN_QUALIFIED_KEY_REF),
        }
    }
}

/// A signing-path failure.
#[derive(Debug)]
pub enum SignError<E> {
    /// An adapter-level transport failure.
    Transport(E),
    /// A transport-level state transition instead of a response.
    Outcome(TransportOutcome),
    /// The card returned a non-success status word at a named stage.
    Status(&'static str, StatusWord),
    /// A command could not be assembled; unreachable for the fixed
    /// signing bodies, kept fail-closed.
    Command(CommandDataError),
    /// The requested key reference is not supported under `scheme`;
    /// refused before transmitting any APDU.
    UnsupportedKey {
        /// Signing family resolved for the card.
        scheme: SignScheme,
        /// The key reference that cannot be addressed under `scheme`.
        key: KeyRef,
    },
    /// The card returned a signature of an unexpected length for the
    /// selected algorithm.
    UnexpectedSignatureLength {
        /// The length the card returned.
        got: usize,
        /// The length the algorithm requires.
        expected: usize,
    },
    /// The card returned a structurally degenerate signature (all-zero
    /// RSA signature or zero ECDSA `r`/`s` component).
    MalformedSignature,
    /// The supplied digest equals a degenerate sentinel (all-zero, all-ones,
    /// big-endian 1, or little-endian 1); refused before transmitting any APDU.
    DegenerateDigest,
}

impl<E: core::fmt::Display> core::fmt::Display for SignError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "sign transport: {e}"),
            Self::Outcome(outcome) => write!(f, "sign transport state: {outcome}"),
            Self::Status(stage, sw) => write!(f, "sign {stage}: card returned {sw}"),
            Self::Command(e) => write!(f, "sign command: {e}"),
            Self::UnsupportedKey { scheme, key } => {
                write!(f, "sign: key {key:?} is not supported under {scheme:?}")
            }
            Self::UnexpectedSignatureLength { got, expected } => {
                write!(
                    f,
                    "sign: card returned a {got}-byte signature, expected {expected}"
                )
            }
            Self::MalformedSignature => {
                f.write_str("sign: card returned a degenerate zero signature")
            }
            Self::DegenerateDigest => {
                f.write_str("sign: digest equals a degenerate sentinel value")
            }
        }
    }
}

impl<E: core::fmt::Debug + core::fmt::Display + 'static> core::error::Error for SignError<E> {}

impl<E> From<SignatureError> for SignError<E> {
    fn from(error: SignatureError) -> Self {
        match error {
            SignatureError::Width { got, expected } => {
                Self::UnexpectedSignatureLength { got, expected }
            }
            SignatureError::Degenerate => Self::MalformedSignature,
        }
    }
}
