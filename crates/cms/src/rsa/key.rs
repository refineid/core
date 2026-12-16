// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! RSA public key types, validation, and raw modular exponentiation.

use crypto_bigint::{
    BoxedUint, Odd,
    modular::{BoxedMontyForm, BoxedMontyParams},
};

/// Leading-zero byte in a big-endian integer magnitude
/// representation. A zero byte in this position has no
/// numeric weight -- canonical PKCS#1 form (RFC 8017 §3.1)
/// strips every such byte. Used by the value-to-bytes
/// constructors and the corresponding round-trip tests.
pub(super) const LEADING_ZERO_BYTE: u8 = 0;

/// Bits in one byte. The host platform's byte is 8 bits (POSIX
/// `CHAR_BIT` is mandated to 8 on every platform this code
/// targets; Rust additionally pins `u8` at 8 bits). Used by
/// `raw_recover` to convert a modulus byte-length into the bit
/// count `BoxedUint::from_be_slice` wants.
pub(super) const BITS_PER_BYTE: u32 = 8;

/// `usize` companion to [`BITS_PER_BYTE`] for buffer arithmetic.
pub(super) const BITS_PER_BYTE_USIZE: usize = 8;

/// `BoxedUint` limb size in bits. The crypto-bigint crate
/// stores arbitrary-precision integers as a sequence of `u64`
/// "limbs"; precision arguments to its constructors round up
/// to a multiple of one limb. Used to align the bit-precision
/// argument in `raw_recover` so the modulus and signature fit
/// in a whole number of limbs.
pub(super) const BOXED_UINT_LIMB_BITS: u32 = 64;

/// RSA modulus in PKCS#1 form (RFC 8017 §3.1): big-endian
/// magnitude bytes, no leading-zero sign byte. Constructor
/// enforces:
///
/// - non-empty;
/// - first byte non-zero (canonical PKCS#1; the ASN.1 INTEGER
///   sign-byte must already be stripped by the parser before
///   calling here);
/// - bit length in [2048, 8192] -- below 2048 is weak RSA, above
///   8192 is past anything the eIDAS/FINEID ecosystem produces and
///   bounds worst-case modular exponentiation work on untrusted inputs;
/// - low byte odd -- RSA moduli are products of two odd primes;
///   an even modulus means the parser gave us garbage and the
///   verifier would reject it later anyway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaModulus(Vec<u8>);

/// Construction errors for [`RsaModulus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaModulusError {
    /// Input slice was empty.
    Empty,
    /// First byte was zero -- modulus must be in canonical
    /// PKCS#1 form with the ASN.1 sign byte already stripped.
    LeadingZero,
    /// Bit length below the floor.
    BitsTooFew {
        /// Observed modulus bit length. Tier 0 `usize`;
        /// arithmetic count.
        bits: usize,
        /// Refineid's accepted floor. Tier 0 `usize`.
        min: usize,
    },
    /// Bit length above the ceiling.
    BitsTooMany {
        /// Observed modulus bit length. Tier 0 `usize`.
        bits: usize,
        /// Refineid's accepted ceiling. Tier 0 `usize`.
        max: usize,
    },
    /// Low byte was even.
    Even,
}

impl core::fmt::Display for RsaModulusError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => write!(f, "RSA modulus: empty"),
            Self::LeadingZero => write!(f, "RSA modulus: leading zero byte (not canonical PKCS#1)"),
            Self::BitsTooFew { bits, min } => {
                write!(f, "RSA modulus: {bits}-bit, minimum is {min}")
            }
            Self::BitsTooMany { bits, max } => {
                write!(f, "RSA modulus: {bits}-bit, maximum is {max}")
            }
            Self::Even => write!(f, "RSA modulus: even (not a product of odd primes)"),
        }
    }
}

impl core::error::Error for RsaModulusError {}

impl RsaModulus {
    /// Minimum modulus size accepted. The keys this type admits
    /// are the FINEID issuing CAs (RSA 4096 or elliptic-curve) and the
    /// card's own authentication key as the PKCS#11 module reads it
    /// (RSA 3072 on FINEID S4-1 v3.1, secp384r1 on v4.0). 512-bit
    /// RSA has been factored publicly since 1999 and 1024-bit is
    /// deprecated everywhere; nothing legitimate here is below 2048.
    pub const MIN_BITS: usize = 2048;
    /// Maximum modulus size accepted. An 8192-bit ceiling stays twice the
    /// largest real eIDAS/FINEID CA key (4096-bit RSA) while bounding
    /// worst-case modular exponentiation work on untrusted inputs.
    pub const MAX_BITS: usize = 8192;

    /// Build from PKCS#1 magnitude bytes (no sign byte).
    ///
    /// # Errors
    /// [`RsaModulusError`] when the bytes don't satisfy the
    /// canonical PKCS#1 form / size / parity invariants.
    pub fn try_from_pkcs1(bytes: &[u8]) -> Result<Self, RsaModulusError> {
        let first = *bytes.first().ok_or(RsaModulusError::Empty)?;
        if first == 0 {
            return Err(RsaModulusError::LeadingZero);
        }
        let last = *bytes.last().ok_or(RsaModulusError::Empty)?;
        if last & 1 == 0 {
            return Err(RsaModulusError::Even);
        }
        let leading: usize =
            usize::try_from(first.leading_zeros()).map_err(|_e| RsaModulusError::Empty)?;
        let bits = bytes
            .len()
            .checked_mul(BITS_PER_BYTE_USIZE)
            .and_then(|n| n.checked_sub(leading))
            .ok_or(RsaModulusError::Empty)?;
        if bits < Self::MIN_BITS {
            return Err(RsaModulusError::BitsTooFew {
                bits,
                min: Self::MIN_BITS,
            });
        }
        if bits > Self::MAX_BITS {
            return Err(RsaModulusError::BitsTooMany {
                bits,
                max: Self::MAX_BITS,
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Magnitude bytes, big-endian, leading zero stripped.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Byte length of the modulus -- this is `k` in PKCS#1
    /// terminology (RFC 8017 §3.1), the natural signature
    /// length.
    #[must_use]
    pub const fn byte_len(&self) -> usize {
        self.0.len()
    }

    /// Bit length of the modulus.
    #[must_use]
    pub fn bit_length(&self) -> usize {
        // Invariant: try_from_pkcs1 rejects empty input and caps
        // bit-length at MAX_BITS, so byte_len stays small enough
        // that multiplying by the bits-per-byte factor cannot
        // overflow usize on any supported platform.
        // `leading_zeros()` of a u8 fits in [0, 8] which trivially
        // converts to usize, and a non-zero first byte (also enforced
        // at construction) guarantees the subtraction cannot wrap.
        // Arithmetic stays total (never panics): the zero fallbacks
        // are unreachable for any constructed value.
        let Some(first) = self.0.first().copied() else {
            return 0;
        };
        let leading = usize::try_from(first.leading_zeros()).unwrap_or(0);
        self.0
            .len()
            .checked_mul(BITS_PER_BYTE_USIZE)
            .and_then(|n| n.checked_sub(leading))
            .unwrap_or(0)
    }
}

/// RSA public exponent in PKCS#1 form (RFC 8017 §3.1):
/// big-endian magnitude bytes, no leading-zero sign byte.
/// Constructor enforces:
///
/// - non-empty;
/// - first byte non-zero (canonical PKCS#1 form);
/// - low byte odd -- public exponents are odd (the common
///   values 3, 17, 65537 all are; an even exponent breaks
///   coprimality with phi(n) = (p-1)(q-1) since both p-1 and
///   q-1 are even).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicExponent(Vec<u8>);

/// Construction errors for [`RsaPublicExponent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaPublicExponentError {
    /// Input slice was empty.
    Empty,
    /// First byte was zero.
    LeadingZero,
    /// Low byte was even.
    Even,
    /// Public exponent was below the RFC 8017 minimum of three.
    TooSmall,
    /// Public exponent exceeded the bounded 256-bit verification profile.
    TooLarge {
        /// Observed exponent bit length.
        bits: usize,
        /// Accepted ceiling.
        max: usize,
    },
}

impl core::fmt::Display for RsaPublicExponentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => write!(f, "RSA public exponent: empty"),
            Self::LeadingZero => write!(
                f,
                "RSA public exponent: leading zero byte (not canonical PKCS#1)"
            ),
            Self::Even => write!(f, "RSA public exponent: even (not coprime with phi(n))"),
            Self::TooSmall => write!(f, "RSA public exponent: below three"),
            Self::TooLarge { bits, max } => {
                write!(f, "RSA public exponent: {bits}-bit, maximum is {max}")
            }
        }
    }
}

impl core::error::Error for RsaPublicExponentError {}

impl RsaPublicExponent {
    /// Largest exponent accepted by the public verification path.
    /// FIPS 186-5 bounds newly generated RSA exponents to 256 bits.
    pub const MAX_BITS: usize = 256;

    /// Build from PKCS#1 magnitude bytes (no sign byte).
    ///
    /// # Errors
    /// [`RsaPublicExponentError`] when the bytes don't satisfy
    /// the canonical PKCS#1 form / parity invariants.
    pub fn try_from_pkcs1(bytes: &[u8]) -> Result<Self, RsaPublicExponentError> {
        let first = *bytes.first().ok_or(RsaPublicExponentError::Empty)?;
        if first == 0 {
            return Err(RsaPublicExponentError::LeadingZero);
        }
        let last = *bytes.last().ok_or(RsaPublicExponentError::Empty)?;
        if last & 1 == 0 {
            return Err(RsaPublicExponentError::Even);
        }
        /// Smallest valid RSA public exponent (RFC 8017 sec. 3.1:
        /// `e` is an integer between 3 and `n - 1`).
        const MIN_PUBLIC_EXPONENT: u8 = 3;
        if bytes.len() == 1 && first < MIN_PUBLIC_EXPONENT {
            return Err(RsaPublicExponentError::TooSmall);
        }
        let leading = usize::try_from(first.leading_zeros())
            .map_err(|_error| RsaPublicExponentError::Empty)?;
        let bits = bytes
            .len()
            .checked_mul(BITS_PER_BYTE_USIZE)
            .and_then(|width| width.checked_sub(leading))
            .ok_or(RsaPublicExponentError::Empty)?;
        if bits > Self::MAX_BITS {
            return Err(RsaPublicExponentError::TooLarge {
                bits,
                max: Self::MAX_BITS,
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Build from a `u64` integer value. The integer is encoded
    /// big-endian with leading zeros stripped to canonical
    /// PKCS#1 form.
    ///
    /// # Errors
    /// [`RsaPublicExponentError::Empty`] when the value is zero,
    /// [`RsaPublicExponentError::TooSmall`] when the value is one,
    /// [`RsaPublicExponentError::Even`] when the value is even.
    pub fn try_from_value(value: u64) -> Result<Self, RsaPublicExponentError> {
        if value == 0 {
            return Err(RsaPublicExponentError::Empty);
        }
        let be = value.to_be_bytes();
        // Strip leading zero bytes to canonical PKCS#1 form.
        let leading_zeros = be.iter().take_while(|&&b| b == LEADING_ZERO_BYTE).count();
        let stripped = be
            .get(leading_zeros..)
            .ok_or(RsaPublicExponentError::Empty)?;
        Self::try_from_pkcs1(stripped)
    }

    /// `e = 65537` (Fermat prime `F_4` / `2^16 + 1`), the standard
    /// RSA public exponent per NIST SP 800-56B and the value
    /// FINEID issues. Wire form: `01 00 01`.
    #[must_use]
    pub fn e_65537() -> Self {
        /// Canonical big-endian PKCS#1 wire form of 65537 -- the
        /// three magnitude bytes of `2^16 + 1` (RFC 8017 sec. 3.1).
        /// Constructor invariants (non-empty, no leading zero, odd
        /// low byte) are satisfied by inspection of the literal.
        const E_65537_PKCS1_BYTES: &[u8] = &[0x01, 0x00, 0x01];
        Self(E_65537_PKCS1_BYTES.to_vec())
    }

    /// `e = 3`, the smallest valid RSA public exponent
    /// (RFC 8017 §3.1 / "e is an integer between 3 and n−1").
    /// Largely historical; FIPS 186-5 §A.1.1.2 requires e in
    /// `[2^16 + 1, 2^256 - 1]` for new keys.
    #[must_use]
    pub fn e_3() -> Self {
        /// Canonical big-endian PKCS#1 wire form of 3 -- a single
        /// magnitude byte. Constructor invariants satisfied by
        /// inspection.
        const E_3_PKCS1_BYTES: &[u8] = &[0x03];
        Self(E_3_PKCS1_BYTES.to_vec())
    }

    /// Magnitude bytes, big-endian, leading zero stripped.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Parsed RSA public key. Constructors of the field types
/// validate at the trust boundary; downstream code receives
/// parse-and-checked values.
#[derive(Debug, Clone)]
pub struct RsaPublicKey {
    /// RSA modulus `n` (Tier 1 newtype enforcing PKCS#1 canonical
    /// form: non-empty, no leading zero, odd, in
    /// `MIN_BITS..=MAX_BITS`).
    pub modulus: RsaModulus,
    /// RSA public exponent `e` (Tier 1 newtype enforcing odd,
    /// at least 3, and within an accepted range).
    pub exponent: RsaPublicExponent,
}

/// Error returned from the PKCS#1 v1.5 RSA verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaVerifyError {
    /// Modulus parsed as zero or even.
    BadModulus,
    /// Signature is a different size than the modulus (or
    /// signature ≥ modulus).
    SignatureOutOfRange,
    /// Decoded message didn't match the PKCS#1 v1.5 padding shape.
    BadPadding,
    /// Decoded payload didn't carry the SHA-256 `DigestInfo`
    /// prefix.
    BadDigestInfo,
    /// Decoded payload's hash didn't match `SHA-256(message)`.
    BadDigest,
}

impl core::fmt::Display for RsaVerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadModulus => write!(f, "RSA: malformed modulus"),
            Self::SignatureOutOfRange => write!(f, "RSA: signature out of range vs modulus"),
            Self::BadPadding => write!(f, "RSA: PKCS#1 v1.5 padding mismatch"),
            Self::BadDigestInfo => write!(f, "RSA: SHA-256 DigestInfo prefix mismatch"),
            Self::BadDigest => write!(f, "RSA: signature digest does not match message"),
        }
    }
}

impl core::error::Error for RsaVerifyError {}

impl RsaPublicKey {
    /// RSA-recover the encoded message `EM = s^e mod n` and
    /// return it as exactly `k` big-endian bytes (where `k` is
    /// the modulus byte size). Shared between the PKCS#1 v1.5,
    /// RSA-PSS, and ISO/IEC 9796-2 verification paths.
    pub(super) fn raw_recover(&self, signature: &[u8]) -> Result<Vec<u8>, RsaVerifyError> {
        let key = self;
        let k = key.modulus.byte_len();
        if signature.len() != k {
            return Err(RsaVerifyError::SignatureOutOfRange);
        }
        // bits_precision = k bytes * BITS_PER_BYTE, rounded up
        // to BOXED_UINT_LIMB_BITS.
        let bits_precision = u32::try_from(k)
            .map_err(|_e| RsaVerifyError::BadModulus)?
            .checked_mul(BITS_PER_BYTE)
            .ok_or(RsaVerifyError::BadModulus)?
            .next_multiple_of(BOXED_UINT_LIMB_BITS);
        let modulus = BoxedUint::from_be_slice(key.modulus.as_bytes(), bits_precision)
            .map_err(|_e| RsaVerifyError::BadModulus)?;
        let exponent = BoxedUint::from_be_slice_vartime(key.exponent.as_bytes());
        let signature_uint = BoxedUint::from_be_slice(signature, bits_precision)
            .map_err(|_e| RsaVerifyError::SignatureOutOfRange)?;
        if signature_uint >= modulus {
            return Err(RsaVerifyError::SignatureOutOfRange);
        }
        let odd_modulus: Odd<BoxedUint> =
            Option::from(Odd::new(modulus)).ok_or(RsaVerifyError::BadModulus)?;
        let params = BoxedMontyParams::new(odd_modulus);
        let sig_form = BoxedMontyForm::new(signature_uint, &params);
        let m_form = sig_form.pow(&exponent);
        let m = m_form.retrieve();
        let em_box = m.to_be_bytes();
        let em = match em_box.len().cmp(&k) {
            core::cmp::Ordering::Greater => {
                let extra = em_box
                    .len()
                    .checked_sub(k)
                    .ok_or(RsaVerifyError::BadPadding)?;
                let prefix = em_box.get(..extra).ok_or(RsaVerifyError::BadPadding)?;
                if prefix.iter().any(|&b| b != 0) {
                    return Err(RsaVerifyError::BadPadding);
                }
                em_box
                    .get(extra..)
                    .ok_or(RsaVerifyError::BadPadding)?
                    .to_vec()
            }
            core::cmp::Ordering::Less => {
                let pad = k
                    .checked_sub(em_box.len())
                    .ok_or(RsaVerifyError::BadPadding)?;
                let mut padded = vec![0_u8; pad];
                padded.extend_from_slice(&em_box);
                padded
            }
            core::cmp::Ordering::Equal => em_box.to_vec(),
        };
        Ok(em)
    }
}
