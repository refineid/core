// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Refined Machine Readable Zone (MRZ) key input for `PACE(MRZ)`
//! (ICAO Doc 9303 Part 11 section 4.4.1; BSI TR-03110-3 section B.14.1).
//!
//! Passports without a printed Card Access Number authenticate PACE using
//! three fields from the MRZ: document number, date of birth (`YYMMDD`),
//! and date of expiry (`YYMMDD`), each paired with its ICAO Doc 9303
//! weighted mod-10 check digit:
//!
//! `MRZ_information = doc_no || cd(doc_no) || dob || cd(dob) || expiry || cd(expiry)`
//! `K_pi = KDF_pi(SHA-1(MRZ_information))`
//!
//! Like [`crate::Can`], [`MrzKey`] is non-clonable, non-copyable,
//! debug-redacted, and zeroized on drop, and never exports raw MRZ bytes.

use core::fmt;
use refineid_digest::{SHA1_LEN, Sha1};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Standard ICAO Doc 9303 document number field width (padded with `<`).
pub const MRZ_DOC_NUMBER_MIN_PADDED_LEN: usize = 9;
/// Maximum accepted document number length (covering TD1 extended numbers).
pub const MRZ_DOC_NUMBER_MAX_LEN: usize = 20;
/// Exact length of an MRZ `YYMMDD` date field.
pub const MRZ_DATE_LEN: usize = 6;
/// Minimum length of a pre-composed `MRZ_information` string (`9+1+6+1+6+1`).
pub const MRZ_INFO_MIN_LEN: usize = 24;
/// Maximum length of a pre-composed `MRZ_information` string (`20+1+6+1+6+1`).
pub const MRZ_INFO_MAX_LEN: usize = 35;

const MRZ_CHECK_WEIGHTS: &[u32] = &[7, 3, 1];
const MRZ_CHECK_MODULUS: u32 = 10;
const MRZ_LETTER_OFFSET: u32 = 10;

/// Explicitly unvalidated, owned MRZ key input at a UI or CLI boundary.
///
/// Zeroizes the underlying string allocation on every exit path.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UnvalidatedMrzKey {
    document_number: String,
    date_of_birth: String,
    date_of_expiry: String,
}

impl UnvalidatedMrzKey {
    /// Take ownership of raw MRZ fields (`document_number`, `YYMMDD`
    /// `date_of_birth`, and `YYMMDD` `date_of_expiry`) read from an input
    /// surface.
    #[must_use]
    pub fn from_fields(
        document_number: String,
        date_of_birth: String,
        date_of_expiry: String,
    ) -> Self {
        Self {
            document_number,
            date_of_birth,
            date_of_expiry,
        }
    }
}

impl fmt::Debug for UnvalidatedMrzKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnvalidatedMrzKey([redacted])")
    }
}

/// Crate-private wrapper keeping the SHA-1 MRZ seed unnameable outside
/// `refineid-pace`.
pub(crate) mod secret {
    use crate::crypto::symmetric::{Aes256Key, KdfParam, kdf_aes256};
    use core::fmt;
    use refineid_digest::SHA1_LEN;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    /// Zeroizing `SHA-1(MRZ_information)` seed owned exclusively by
    /// [`super::MrzKey`].
    pub struct MrzSecret(pub(super) [u8; SHA1_LEN]);

    impl Drop for MrzSecret {
        fn drop(&mut self) {
            self.0.zeroize();
        }
    }

    impl ZeroizeOnDrop for MrzSecret {}

    impl fmt::Debug for MrzSecret {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("MrzSecret([redacted])")
        }
    }

    impl MrzSecret {
        /// Derive the PACE nonce key `K_pi = KDF_pi(SHA-1(MRZ_information))`
        /// (ICAO Doc 9303 Part 11 section 4.4.1 / 9.7.1).
        pub(crate) fn pace_password_key(&self) -> Aes256Key {
            kdf_aes256(&self.0, KdfParam::Password)
        }
    }
}

pub(crate) use secret::MrzSecret;

/// A validated, opaque MRZ access key for `PACE(MRZ)`.
///
/// Deliberately non-clonable, non-copyable, debug-redacted, and zeroizing
/// on drop. Holds only `SHA-1(MRZ_information)`.
pub struct MrzKey(MrzSecret);

impl ZeroizeOnDrop for MrzKey {}

impl fmt::Debug for MrzKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MrzKey([redacted])")
    }
}

/// Structural reason candidate MRZ key fields were rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MrzKeyError {
    /// Document number was empty, too long, or contained non-MRZ characters.
    InvalidDocumentNumber,
    /// Date of birth was not six ASCII digits or `<` fillers (`YYMMDD`,
    /// ICAO Doc 9303 Part 3 section 4.8).
    InvalidDateOfBirth,
    /// Date of expiry was not six ASCII digits (`YYMMDD`).
    InvalidDateOfExpiry,
}

impl fmt::Display for MrzKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDocumentNumber => {
                f.write_str("document number must contain 1..20 ASCII A-Z, 0-9, or '<' characters")
            }
            Self::InvalidDateOfBirth => {
                f.write_str("date of birth must be six ASCII digits or '<' fillers (YYMMDD)")
            }
            Self::InvalidDateOfExpiry => f.write_str("date of expiry must be six digits (YYMMDD)"),
        }
    }
}

impl core::error::Error for MrzKeyError {}

/// Compute one ICAO Doc 9303 Part 3 section 4.9 weighted mod-10 check digit.
#[must_use]
fn compute_check_digit(bytes: &[u8]) -> Option<u8> {
    let mut sum = 0_u32;
    for (index, &byte) in bytes.iter().enumerate() {
        let value = match byte {
            b'0'..=b'9' => u32::from(byte - b'0'),
            b'A'..=b'Z' => u32::from(byte - b'A') + MRZ_LETTER_OFFSET,
            b'<' => 0,
            _ => return None,
        };
        sum += value * MRZ_CHECK_WEIGHTS[index % MRZ_CHECK_WEIGHTS.len()];
    }
    let digit = u8::try_from(sum % MRZ_CHECK_MODULUS).ok()?;
    Some(b'0' + digit)
}

impl MrzKey {
    /// Validate and reconstruct an [`MrzKey`] from its three MRZ fields,
    /// uppercasing the document number, right-padding short document numbers
    /// with `<` to 9 characters per ICAO Doc 9303 Part 11 section 4.4.1,
    /// appending ICAO mod-10 check digits, and hashing to the 20-byte seed.
    ///
    /// # Errors
    /// Returns [`MrzKeyError`] if any field has invalid length or characters.
    pub fn reconstruct(input: UnvalidatedMrzKey) -> Result<Self, MrzKeyError> {
        let trimmed_doc = input.document_number.trim();
        if trimmed_doc.is_empty() || trimmed_doc.len() > MRZ_DOC_NUMBER_MAX_LEN {
            return Err(MrzKeyError::InvalidDocumentNumber);
        }
        let mut doc_bytes: Vec<u8> = trimmed_doc
            .bytes()
            .map(|b| b.to_ascii_uppercase())
            .collect();
        if doc_bytes
            .iter()
            .any(|b| !(b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'<'))
            || !doc_bytes.iter().any(u8::is_ascii_alphanumeric)
        {
            doc_bytes.zeroize();
            return Err(MrzKeyError::InvalidDocumentNumber);
        }
        while doc_bytes.len() < MRZ_DOC_NUMBER_MIN_PADDED_LEN {
            doc_bytes.push(b'<');
        }

        // ICAO Doc 9303 Part 3 section 4.8 allows `<` fillers for unknown
        // positions in the date of birth; they contribute 0 to the check digit
        // and stay verbatim in `MRZ_information`.
        let dob = input.date_of_birth.trim().as_bytes();
        if dob.len() != MRZ_DATE_LEN || !dob.iter().all(|&b| b.is_ascii_digit() || b == b'<') {
            doc_bytes.zeroize();
            return Err(MrzKeyError::InvalidDateOfBirth);
        }

        let expiry = input.date_of_expiry.trim().as_bytes();
        if expiry.len() != MRZ_DATE_LEN || !expiry.iter().all(u8::is_ascii_digit) {
            doc_bytes.zeroize();
            return Err(MrzKeyError::InvalidDateOfExpiry);
        }

        let doc_cd = compute_check_digit(&doc_bytes).ok_or_else(|| {
            doc_bytes.zeroize();
            MrzKeyError::InvalidDocumentNumber
        })?;
        let dob_cd = compute_check_digit(dob).ok_or_else(|| {
            doc_bytes.zeroize();
            MrzKeyError::InvalidDateOfBirth
        })?;
        let expiry_cd = compute_check_digit(expiry).ok_or_else(|| {
            doc_bytes.zeroize();
            MrzKeyError::InvalidDateOfExpiry
        })?;

        let mut mrz_info = Vec::with_capacity(MRZ_INFO_MAX_LEN);
        mrz_info.extend_from_slice(&doc_bytes);
        mrz_info.push(doc_cd);
        mrz_info.extend_from_slice(dob);
        mrz_info.push(dob_cd);
        mrz_info.extend_from_slice(expiry);
        mrz_info.push(expiry_cd);
        doc_bytes.zeroize();

        let digest: [u8; SHA1_LEN] = Sha1::of(&mrz_info).into_bytes();
        mrz_info.zeroize();
        Ok(Self(MrzSecret(digest)))
    }

    /// Borrow the redacted MRZ seed for the PACE handshake.
    pub(crate) const fn secret(&self) -> &MrzSecret {
        &self.0
    }
}

#[cfg(test)]
mod tests;
