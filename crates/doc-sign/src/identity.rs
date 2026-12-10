// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Minimal identity types for document signing and verification.

use core::fmt;

pub use crate::email::EmailAddress;
pub use refineid_cms::identity::{
    AdditionalName, CommonName, FREE_TEXT_MAX_BYTES, FirstName, FreeTextError, GivenNamesText,
    NativeName, OrganizationName, PEUIN_LEN, Peuin, PeuinError, SecondName, SplitGivenNames,
    SubjectIdentity, Surname, holder_line,
};

#[cfg(feature = "pcsc")]
pub use refineid_pkcs15::{TokenSerial, render_token_serial};

/// Serial number of an X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CertSerial(Vec<u8>);

impl CertSerial {
    /// Wrap a byte iterator into a certificate serial number.
    #[must_use]
    pub fn from_bytes<I>(bytes: I) -> Self
    where
        I: IntoIterator<Item = u8>,
    {
        Self(bytes.into_iter().collect())
    }

    /// Borrow the raw integer content bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for CertSerial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}
