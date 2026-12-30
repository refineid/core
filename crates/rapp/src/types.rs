// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt;
use sha2::{Digest, Sha256};
use zeroize::ZeroizeOnDrop;

/// The one RAPP stamp. DNS-SD publishes its exact dotted spelling.
pub const WIRE_VERSION_TEXT: &str = "26.12.29";

/// RAPP section 2.1 encodes the date in year, month, day order.
pub(crate) const WIRE_VERSION_COMPONENTS: usize = 3;
/// RAPP section 4.2 binds the deterministic offer with SHA-256.
pub const OFFER_HASH_SIZE: usize = size_of::<sha2::digest::Output<Sha256>>();

pub(crate) fn version_triple() -> Vec<crate::WireValue> {
    WIRE_VERSION_BYTES
        .map(|byte| crate::WireValue::Unsigned(u64::from(byte)))
        .into()
}

pub(crate) fn version_value() -> crate::WireValue {
    crate::WireValue::Array(version_triple())
}

/// Year, month and day in local pairing-store headers.
pub const WIRE_VERSION_BYTES: [u8; WIRE_VERSION_COMPONENTS] = {
    let &[y, yy, b'.', m, mm, b'.', d, dd] = WIRE_VERSION_TEXT.as_bytes() else {
        panic!("RAPP stamp must be YY.MM.DD");
    };
    [component(y, yy), component(m, mm), component(d, dd)]
};

const fn component(tens: u8, units: u8) -> u8 {
    const RADIX: u8 = 10;
    assert!(tens.is_ascii_digit() && units.is_ascii_digit());
    (tens - b'0') * RADIX + (units - b'0')
}

/// The same stamp in channel envelopes, offers, handshake prologues and pair records.
pub const WIRE_VERSION: (u16, u16, u16) = {
    let [year, month, day] = WIRE_VERSION_BYTES;
    (year as u16, month as u16, day as u16)
};
/// Mandatory RAPP pairing Noise suite.
pub const MANDATORY_PAIRING_SUITE: &str = "Noise_XXpsk3_25519_ChaChaPoly_SHA512";
/// Mandatory RAPP session Noise suite (RAPP v26.12.29 section 6.3).
pub const MANDATORY_SESSION_SUITE: &str = "Noise_KK_25519_ChaChaPoly_SHA512";
/// Byte length of an X25519 public or private key.
pub const X25519_KEY_SIZE: usize = 32;
/// Byte length of a Noise ChaCha20Poly1305 authentication tag.
pub const NOISE_TAG_SIZE: usize = 16;
/// Maximum encoded Noise frame size.
pub const MAX_FRAME_SIZE: usize = 65_535;
/// Maximum plaintext carried by one Noise transport message.
pub const MAX_FRAME_PLAINTEXT: usize = 65_519;
/// Maximum simultaneously active operations at an authorization proxy.
pub const MAX_ACTIVE_OPERATIONS: usize = 1;
/// Pairing-offer lifetime in milliseconds (RAPP v26.12.29 §3.3, §4.2).
pub const OFFER_TTL_MS: u64 = 300_000;
/// Fewest tries left at which a PIN verification may spend a try (RAPP
/// v26.12.29 section 10.2): a Custodian reserves the last try. It is not a
/// bound on what is sent: at zero or blocked the verification goes to the
/// card, which answers for itself and spends nothing. The floor itself is
/// `check_retry_floor` in `refineid-auth`, which every surface applies.
pub const MINIMUM_REMAINING_ATTEMPTS: u8 = 2;
/// How long a requester keeps offering a confirmed certificate with no
/// session open or the card reported absent (RAPP v26.12.29 section 8.4
/// item 3).
pub const IDENTITY_OFFER_GRACE_MS: u64 = 120_000;
/// How long a requester redials on its own back-off after a loss of the
/// session, or after a dial that ended before `session.ready`, counted from
/// the loss or from the first failed dial since the custodian last appeared
/// (RAPP v26.12.29 section 8.3 item 3). It equals
/// [`IDENTITY_OFFER_GRACE_MS`].
pub const REDIAL_WINDOW_MS: u64 = IDENTITY_OFFER_GRACE_MS;
/// How long a requester that quits waits for its `service_withdrawn` closes
/// to leave before it exits (RAPP v26.12.29 section 4.5 item 8), and one
/// whose user forgot a pairing waits for the echo of its `pairing_revoked`
/// close (section 4.6 item 6).
pub const QUIT_WITHDRAWAL_BOUND_MS: u64 = 1_000;

/// Byte length of an offer identifier.
pub const OFFER_ID_SIZE: usize = 32;
/// Byte length of a pair identifier.
pub const PAIR_ID_SIZE: usize = 16;
/// Byte length of a session identifier.
pub const SESSION_ID_SIZE: usize = 16;
/// Byte length of an operation identifier.
pub const OPERATION_ID_SIZE: usize = 16;
/// Byte length of a certificate fingerprint.
pub const CERTIFICATE_FINGERPRINT_SIZE: usize = 32;
/// Byte length of a grant-set hash.
pub const GRANTS_HASH_SIZE: usize = 32;
/// Byte length of the pairing pre-shared key CPace establishes.
pub const PAIRING_SECRET_SIZE: usize = 32;
/// Byte length of a fresh bilateral session-ready nonce.
pub const SESSION_READY_NONCE_SIZE: usize = 32;
/// Byte length of a fresh authenticated liveness challenge.
pub const LIVENESS_CHALLENGE_SIZE: usize = 32;

/// Structural error while reconstructing a fixed-size protocol value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentifierError {
    /// Required byte length.
    pub expected: usize,
    /// Supplied byte length.
    pub got: usize,
}

impl fmt::Display for IdentifierError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "identifier requires {} bytes, got {}",
            self.expected, self.got
        )
    }
}

impl core::error::Error for IdentifierError {}

macro_rules! public_identifier {
    ($name:ident, $size:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; $size]);

        impl $name {
            /// Reconstruct an identifier from an exact-size byte slice.
            ///
            /// # Errors
            /// [`IdentifierError`] when the slice has the wrong length.
            pub fn reconstruct(bytes: &[u8]) -> Result<Self, IdentifierError> {
                let value: [u8; $size] = bytes.try_into().map_err(|_| IdentifierError {
                    expected: $size,
                    got: bytes.len(),
                })?;
                Ok(Self(value))
            }

            /// Construct an identifier from an exact-size array.
            #[must_use]
            pub const fn from_array(bytes: [u8; $size]) -> Self {
                Self(bytes)
            }

            /// Public protocol bytes. Identifiers are not credentials.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $size] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(concat!(stringify!($name), "("))?;
                for byte in self.0 {
                    write!(formatter, "{byte:02x}")?;
                }
                formatter.write_str(")")
            }
        }
    };
}

public_identifier!(
    OfferId,
    OFFER_ID_SIZE,
    "Random identifier for one pairing offer."
);
public_identifier!(
    PairId,
    PAIR_ID_SIZE,
    "Derived identifier for one stored pairing."
);
public_identifier!(
    SessionId,
    SESSION_ID_SIZE,
    "Derived identifier for one secure channel."
);
public_identifier!(
    OperationId,
    OPERATION_ID_SIZE,
    "Random identifier for one semantic operation."
);
public_identifier!(
    CertificateFingerprint,
    CERTIFICATE_FINGERPRINT_SIZE,
    "SHA-256 of a card certificate's DER encoding (sections 8.4 and 9.5)."
);

impl CertificateFingerprint {
    /// The fingerprint of a DER-encoded certificate.
    #[must_use]
    pub fn of_certificate(der: &[u8]) -> Self {
        Self(Sha256::digest(der).into())
    }
}
public_identifier!(
    GrantsHash,
    GRANTS_HASH_SIZE,
    "Hash binding the granted profile set."
);

/// The 256-bit pairing pre-shared key CPace establishes, mixed into
/// `Noise_XXpsk3` as `psk3`.
///
/// It is non-clonable, always redacted, constant-time compared, and zeroized
/// on drop. Only the RAPP cryptographic layer can borrow its bytes.
#[derive(ZeroizeOnDrop)]
pub struct PairingSecret([u8; PAIRING_SECRET_SIZE]);

impl PartialEq for PairingSecret {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq as _;
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for PairingSecret {}

impl PairingSecret {
    /// Take ownership of fresh random bytes supplied by a platform CSPRNG.
    #[must_use]
    pub const fn from_random_bytes(bytes: [u8; PAIRING_SECRET_SIZE]) -> Self {
        Self(bytes)
    }

    pub(super) const fn expose(&self) -> &[u8; PAIRING_SECRET_SIZE] {
        &self.0
    }
}

impl fmt::Debug for PairingSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PairingSecret([redacted])")
    }
}

/// Registered credential profile name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProfileName {
    /// Safe card and retry-state inspection.
    CardStatus,
    /// Browser or application authentication using PIN 1.
    Authentication,
    /// Document-digest signing using PIN 2.
    DocumentSigning,
}

/// RAPP v26.12.29 section 9, number of registered profiles.
const REGISTERED_PROFILE_COUNT: usize = 3;

impl ProfileName {
    /// Every registered profile, in registry order (section 9).
    pub const ALL: [Self; REGISTERED_PROFILE_COUNT] = [
        Self::CardStatus,
        Self::Authentication,
        Self::DocumentSigning,
    ];

    /// A profile list is nonempty and each registered name occurs once
    /// at most. Bound work by the registry before comparing any entries.
    pub(crate) fn valid_set(profiles: &[Self]) -> bool {
        !profiles.is_empty()
            && profiles.len() <= Self::ALL.len()
            && profiles
                .iter()
                .enumerate()
                .all(|(index, profile)| !profiles[..index].contains(profile))
    }

    /// Stable wire registry name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CardStatus => "fi.refineid.card-status",
            Self::Authentication => "fi.refineid.authentication",
            Self::DocumentSigning => "fi.refineid.document-signing",
        }
    }

    /// Parse a registered wire profile name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "fi.refineid.card-status" => Some(Self::CardStatus),
            "fi.refineid.authentication" => Some(Self::Authentication),
            "fi.refineid.document-signing" => Some(Self::DocumentSigning),
            _ => None,
        }
    }
}

/// Stable session-close reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// Orderly close, such as a sequence or lifetime restart.
    Normal,
    /// The session's work is complete.
    Complete,
    /// Explicit user disconnect.
    UserDisconnect,
    /// Local policy refusal.
    Policy,
    /// Authenticated peer protocol violation.
    ProtocolViolation,
    /// Deliberate pairing revocation.
    PairingRevoked,
    /// Local process shutdown.
    Shutdown,
    /// The custodian can no longer serve the card.
    CardUnavailable,
    /// The sender withdrew: a custodian stopped serving, or a requester
    /// stopped using, every pairing (section 4.5).
    ServiceWithdrawn,
}
