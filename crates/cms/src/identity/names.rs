// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed X.509 subject name newtypes and given-name splitting.

use core::fmt;
use core::ops::Deref;

use super::free_text::{FreeTextError, NativeName, validate_free_text};

/// Token slot index for the first given name during [`GivenNamesText::split`].
const GIVEN_NAME_SLOT_FIRST: usize = 0;
/// Token slot index for the second given name during [`GivenNamesText::split`].
const GIVEN_NAME_SLOT_SECOND: usize = 1;
/// Token slot index for third-and-further given names during
/// [`GivenNamesText::split`].
const GIVEN_NAME_SLOT_ADDITIONAL: usize = 2;

/// X.509 `commonName` attribute value (X.520 `cn`, OID `2.5.4.3`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CommonName(String);

impl CommonName {
    /// Construct a validated `CommonName`.
    ///
    /// # Errors
    /// [`FreeTextError::Empty`] if `s` is empty,
    /// [`FreeTextError::TooLong`] if `s` exceeds [`FREE_TEXT_MAX_BYTES`](super::FREE_TEXT_MAX_BYTES).
    pub fn new(s: String) -> Result<Self, FreeTextError> {
        validate_free_text(&s)?;
        Ok(Self(s))
    }

    /// Borrow the common name text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for CommonName {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for CommonName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CommonName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for CommonName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for CommonName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// X.509 `surName` attribute value (X.520 `sn`, OID `2.5.4.4`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Surname(String);

impl Surname {
    /// Construct a validated `Surname`.
    ///
    /// # Errors
    /// [`FreeTextError::Empty`] if `s` is empty,
    /// [`FreeTextError::TooLong`] if `s` exceeds [`FREE_TEXT_MAX_BYTES`](super::FREE_TEXT_MAX_BYTES).
    pub fn new(s: String) -> Result<Self, FreeTextError> {
        validate_free_text(&s)?;
        Ok(Self(s))
    }

    /// Borrow the surname text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Render this `Surname` as its case-normalized [`NativeName`].
    #[must_use]
    pub fn to_native(&self) -> NativeName {
        NativeName::from_validated(&self.0)
    }
}

impl Deref for Surname {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for Surname {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Surname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for Surname {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for Surname {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// X.509 `organizationName` attribute value (X.520 `o`, OID `2.5.4.10`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OrganizationName(String);

impl OrganizationName {
    /// Construct a validated `OrganizationName`.
    ///
    /// # Errors
    /// [`FreeTextError::Empty`] if `s` is empty,
    /// [`FreeTextError::TooLong`] if `s` exceeds [`FREE_TEXT_MAX_BYTES`](super::FREE_TEXT_MAX_BYTES).
    pub fn new(s: String) -> Result<Self, FreeTextError> {
        validate_free_text(&s)?;
        Ok(Self(s))
    }

    /// Borrow the organization-name text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for OrganizationName {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for OrganizationName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OrganizationName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for OrganizationName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for OrganizationName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// First given name extracted from X.520 `givenName` (OID `2.5.4.42`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FirstName(String);

impl FirstName {
    /// Construct a validated `FirstName`.
    ///
    /// # Errors
    /// [`FreeTextError::Empty`] if `s` is empty,
    /// [`FreeTextError::TooLong`] if `s` exceeds [`FREE_TEXT_MAX_BYTES`](super::FREE_TEXT_MAX_BYTES).
    pub fn new(s: String) -> Result<Self, FreeTextError> {
        validate_free_text(&s)?;
        Ok(Self(s))
    }

    /// Borrow the first-name text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Render as case-normalized [`NativeName`].
    #[must_use]
    pub fn to_native(&self) -> NativeName {
        NativeName::from_validated(&self.0)
    }
}

impl Deref for FirstName {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for FirstName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FirstName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for FirstName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for FirstName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// Second given name extracted from X.520 `givenName` (OID `2.5.4.42`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SecondName(String);

impl SecondName {
    /// Construct a validated `SecondName`.
    ///
    /// # Errors
    /// [`FreeTextError::Empty`] if `s` is empty,
    /// [`FreeTextError::TooLong`] if `s` exceeds [`FREE_TEXT_MAX_BYTES`](super::FREE_TEXT_MAX_BYTES).
    pub fn new(s: String) -> Result<Self, FreeTextError> {
        validate_free_text(&s)?;
        Ok(Self(s))
    }

    /// Borrow the second-name text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Render as case-normalized [`NativeName`].
    #[must_use]
    pub fn to_native(&self) -> NativeName {
        NativeName::from_validated(&self.0)
    }
}

impl Deref for SecondName {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SecondName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecondName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for SecondName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for SecondName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// Third-or-further given name extracted from X.520 `givenName` (OID `2.5.4.42`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AdditionalName(String);

impl AdditionalName {
    /// Construct a validated `AdditionalName`.
    ///
    /// # Errors
    /// [`FreeTextError::Empty`] if `s` is empty,
    /// [`FreeTextError::TooLong`] if `s` exceeds [`FREE_TEXT_MAX_BYTES`](super::FREE_TEXT_MAX_BYTES).
    pub fn new(s: String) -> Result<Self, FreeTextError> {
        validate_free_text(&s)?;
        Ok(Self(s))
    }

    /// Borrow the additional-name text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Render as case-normalized [`NativeName`].
    #[must_use]
    pub fn to_native(&self) -> NativeName {
        NativeName::from_validated(&self.0)
    }
}

impl Deref for AdditionalName {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for AdditionalName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AdditionalName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for AdditionalName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for AdditionalName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// Given names structured into typed slots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SplitGivenNames {
    /// First given name; `None` when the source attribute had no tokens.
    pub first: Option<FirstName>,
    /// Second given name when the source attribute had at least two tokens.
    pub second: Option<SecondName>,
    /// Third and subsequent given names, one per token in source order.
    pub additional: Vec<AdditionalName>,
}

/// Validated source text containing one or more given-name tokens.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GivenNamesText(String);

impl GivenNamesText {
    /// Validate raw given-name text before splitting.
    ///
    /// # Errors
    /// [`FreeTextError`] if `value` is empty or exceeds [`FREE_TEXT_MAX_BYTES`](super::FREE_TEXT_MAX_BYTES).
    pub fn new(value: String) -> Result<Self, FreeTextError> {
        validate_free_text(&value)?;
        Ok(Self(value))
    }

    /// Borrow the complete givenName with its original spelling and spacing.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Split into typed slots.
    #[must_use]
    pub fn split(&self) -> SplitGivenNames {
        let mut out = SplitGivenNames::default();
        let mut slot = GIVEN_NAME_SLOT_FIRST;
        for tok in self.0.split_whitespace() {
            if tok.is_empty() {
                continue;
            }
            let owned = tok.to_owned();
            match slot {
                GIVEN_NAME_SLOT_FIRST => {
                    if let Ok(name) = FirstName::new(owned) {
                        out.first = Some(name);
                        slot = GIVEN_NAME_SLOT_SECOND;
                    }
                }
                GIVEN_NAME_SLOT_SECOND => {
                    if let Ok(name) = SecondName::new(owned) {
                        out.second = Some(name);
                        slot = GIVEN_NAME_SLOT_ADDITIONAL;
                    }
                }
                _ => {
                    if let Ok(name) = AdditionalName::new(owned) {
                        out.additional.push(name);
                    }
                }
            }
        }
        out
    }
}
