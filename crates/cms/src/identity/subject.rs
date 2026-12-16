// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Subject identity aggregate and holder-line formatting.

use core::fmt;

use crate::x509::Name;

use super::names::{AdditionalName, FirstName, OrganizationName, SecondName, Surname};
use super::peuin::Peuin;

/// Separator joining the holder's name to the organization on the holder line.
const ORGANIZATION_SEPARATOR: &str = ", ";

/// Format the holder line a window shows: the holder's name followed by
/// the organization when the certificate names one. Returns the name
/// alone when there is no organization, and empty when there is no name.
#[must_use]
pub fn holder_line(person: String, organization: Option<&OrganizationName>) -> String {
    match organization {
        Some(organization) if !person.is_empty() => {
            format!("{person}{ORGANIZATION_SEPARATOR}{organization}")
        }
        _ => person,
    }
}

/// Cardholder identity attributes extracted from an X.509 certificate's
/// subject Distinguished Name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectIdentity {
    /// First given name split from X.520 `givenName` (OID `2.5.4.42`).
    pub first_name: Option<FirstName>,
    /// Second given name split from X.520 `givenName`.
    pub second_name: Option<SecondName>,
    /// Third-and-further given names split from X.520 `givenName`.
    pub additional_names: Vec<AdditionalName>,
    /// X.520 `surName` (OID `2.5.4.4`).
    pub surname: Option<Surname>,
    /// Personal Electronic Unique Identification Number (`serialNumber`
    /// DN attribute, OID `2.5.4.5`).
    pub peuin: Option<Peuin>,
    /// X.520 `organizationName` (OID `2.5.4.10`) from the certificate
    /// subject.
    pub organization: Option<OrganizationName>,
}

impl SubjectIdentity {
    /// Empty subject identity. Equivalent to [`Default::default`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Extract a [`SubjectIdentity`] from an X.509 [`Name`].
    #[must_use]
    pub fn from_name(subject: Name<'_>) -> Self {
        let given_names = subject.given_names();
        Self {
            first_name: given_names.first,
            second_name: given_names.second,
            additional_names: given_names.additional,
            surname: subject.surname(),
            peuin: subject.peuin(),
            organization: subject.organization_name(),
        }
    }

    /// Set [`first_name`](Self::first_name) and return `self`.
    #[must_use]
    pub fn with_first_name(mut self, value: FirstName) -> Self {
        self.first_name = Some(value);
        self
    }

    /// Set [`second_name`](Self::second_name) and return `self`.
    #[must_use]
    pub fn with_second_name(mut self, value: SecondName) -> Self {
        self.second_name = Some(value);
        self
    }

    /// Append one entry to [`additional_names`](Self::additional_names).
    #[must_use]
    pub fn with_additional_name(mut self, value: AdditionalName) -> Self {
        self.additional_names.push(value);
        self
    }

    /// Replace [`additional_names`](Self::additional_names) wholesale.
    #[must_use]
    pub fn with_additional_names(mut self, values: Vec<AdditionalName>) -> Self {
        self.additional_names = values;
        self
    }

    /// Set [`surname`](Self::surname) and return `self`.
    #[must_use]
    pub fn with_surname(mut self, value: Surname) -> Self {
        self.surname = Some(value);
        self
    }

    /// Set [`organization`](Self::organization) and return `self`.
    #[must_use]
    pub fn with_organization(mut self, value: OrganizationName) -> Self {
        self.organization = Some(value);
        self
    }

    /// Set [`peuin`](Self::peuin) and return `self`.
    #[must_use]
    pub const fn with_peuin(mut self, value: Peuin) -> Self {
        self.peuin = Some(value);
        self
    }

    /// Surname and given names, space-separated, `None` fields elided.
    #[must_use]
    pub fn person_string(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if let Some(s) = self.surname.as_deref()
            && !s.is_empty()
        {
            parts.push(s);
        }
        for given in self.iter_given_names() {
            if !given.is_empty() {
                parts.push(given);
            }
        }
        parts.join(" ")
    }

    /// The holder line a window shows: [`person_string`](Self::person_string)
    /// followed by the organization when present.
    #[must_use]
    pub fn holder_line(&self) -> String {
        holder_line(self.person_string(), self.organization.as_ref())
    }

    /// Iterate every given-name slot in canonical order: first, second,
    /// then each additional name.
    pub fn iter_given_names(&self) -> impl Iterator<Item = &str> {
        self.first_name
            .as_deref()
            .into_iter()
            .chain(self.second_name.as_deref())
            .chain(self.additional_names.iter().map(AsRef::as_ref))
    }

    /// `true` when every field is `None` / empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.first_name.is_none()
            && self.second_name.is_none()
            && self.additional_names.is_empty()
            && self.surname.is_none()
            && self.peuin.is_none()
            && self.organization.is_none()
    }
}

impl fmt::Display for SubjectIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        let mut emit = |s: &str, f: &mut fmt::Formatter<'_>| -> fmt::Result {
            if s.is_empty() {
                return Ok(());
            }
            if !first {
                f.write_str(" ")?;
            }
            f.write_str(s)?;
            first = false;
            Ok(())
        };
        if let Some(s) = self.surname.as_deref() {
            emit(s, f)?;
        }
        for given in self.iter_given_names() {
            emit(given, f)?;
        }
        if let Some(s) = self.peuin.as_deref() {
            emit(s, f)?;
        }
        Ok(())
    }
}
