// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Display identity captured while picking a reader.

use core::fmt;
use refineid_cms::identity::SubjectIdentity;
use refineid_cms::x509::Certificate;
use refineid_pcsc::ReaderId;
use refineid_pkcs15::PrintedSerial;

/// Cardholder subject identity paired with the card's printed serial number.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialIdentity {
    /// Subject attributes extracted from the authentication certificate.
    pub subject: SubjectIdentity,
    /// Printed card serial derived from `EF.TokenInfo`, when available.
    pub printed_serial: Option<PrintedSerial>,
}

impl CredentialIdentity {
    /// Constructs an empty identity.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Constructs an identity from certificate subject attributes.
    #[must_use]
    pub const fn from_subject(subject: SubjectIdentity) -> Self {
        Self {
            subject,
            printed_serial: None,
        }
    }

    /// Attaches the card's printed serial and returns `self`.
    #[must_use]
    pub fn with_printed_serial(mut self, serial: PrintedSerial) -> Self {
        self.printed_serial = Some(serial);
        self
    }

    /// Best available serial for human-facing render paths.
    #[must_use]
    pub fn best_serial(&self) -> Option<&str> {
        self.printed_serial.as_deref()
    }

    /// Surname and given names, space-separated.
    #[must_use]
    pub fn person_string(&self) -> String {
        self.subject.person_string()
    }

    /// Holder line for window display: person name followed by organization
    /// when present.
    #[must_use]
    pub fn holder_line(&self) -> String {
        self.subject.holder_line()
    }
}

impl fmt::Display for CredentialIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let subject = self.subject.to_string();
        match (subject.is_empty(), self.best_serial()) {
            (false, Some(serial)) if !serial.is_empty() => write!(f, "{subject} {serial}"),
            (false, _) => f.write_str(&subject),
            (true, Some(serial)) => f.write_str(serial),
            (true, None) => Ok(()),
        }
    }
}

/// Output of [`super::pick_fineid_reader`]: a matched reader plus the best-effort
/// identity of the card currently inserted in it.
#[derive(Debug, Clone)]
pub struct FineidReaderPick {
    /// PC/SC reader id of the matched reader.
    pub reader_id: ReaderId,
    /// Credential identity captured at pick time.
    pub identity: CredentialIdentity,
}

/// Extracts a [`CredentialIdentity`] from a parsed X.509 certificate's subject.
#[must_use]
pub fn identity_from_certificate(certificate: &Certificate<'_>) -> CredentialIdentity {
    CredentialIdentity::from_subject(certificate.subject.subject_identity())
}
