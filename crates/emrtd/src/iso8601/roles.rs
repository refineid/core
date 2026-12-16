// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Domain role wrappers over [`Date`] and [`DateTime`].

use core::fmt;

use super::date::Date;
use super::datetime::DateTime;
use super::error::Iso8601Error;
use super::wire::{MRZ_YYMMDD_LEN, YYYYMMDD_LEN, YYYYMMDDHHMMSS_LEN};

/// Holder date of birth (DG11 tag `5F 2B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DateOfBirth(Date);

impl DateOfBirth {
    /// Construct from validated calendar components.
    ///
    /// # Errors
    /// See [`Date::new`].
    pub const fn from_calendar(year: u16, month: u8, day: u8) -> Result<Self, Iso8601Error> {
        match Date::new(year, month, day) {
            Ok(date) => Ok(Self(date)),
            Err(err) => Err(err),
        }
    }

    /// Parse the ICAO 9303-10 `YYYYMMDD` wire form.
    ///
    /// # Errors
    /// See [`Date::from_yyyymmdd`].
    pub fn from_yyyymmdd(bytes: [u8; YYYYMMDD_LEN]) -> Result<Self, Iso8601Error> {
        Date::from_yyyymmdd(bytes).map(Self)
    }

    /// Borrow the underlying validated calendar [`Date`].
    #[must_use]
    pub const fn date(&self) -> &Date {
        &self.0
    }
}

impl fmt::Display for DateOfBirth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Document issue date (DG12 tag `5F 26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IssueDate(Date);

impl IssueDate {
    /// Construct from validated calendar components.
    ///
    /// # Errors
    /// See [`Date::new`].
    pub const fn from_calendar(year: u16, month: u8, day: u8) -> Result<Self, Iso8601Error> {
        match Date::new(year, month, day) {
            Ok(date) => Ok(Self(date)),
            Err(err) => Err(err),
        }
    }

    /// Parse the ICAO 9303-10 `YYYYMMDD` wire form.
    ///
    /// # Errors
    /// See [`Date::from_yyyymmdd`].
    pub fn from_yyyymmdd(bytes: [u8; YYYYMMDD_LEN]) -> Result<Self, Iso8601Error> {
        Date::from_yyyymmdd(bytes).map(Self)
    }

    /// Borrow the underlying validated calendar [`Date`].
    #[must_use]
    pub const fn date(&self) -> &Date {
        &self.0
    }
}

impl fmt::Display for IssueDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Century-resolved MRZ calendar date (DG1 birth or expiry date).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MrzDate(Date);

impl MrzDate {
    /// Parse the MRZ `YYMMDD` wire form.
    ///
    /// # Errors
    /// See [`Date::from_mrz_yymmdd`].
    pub fn from_mrz_yymmdd(bytes: [u8; MRZ_YYMMDD_LEN]) -> Result<Self, Iso8601Error> {
        Date::from_mrz_yymmdd(bytes).map(Self)
    }

    /// Construct from validated calendar components.
    ///
    /// # Errors
    /// See [`Date::new`].
    pub const fn from_calendar(year: u16, month: u8, day: u8) -> Result<Self, Iso8601Error> {
        match Date::new(year, month, day) {
            Ok(date) => Ok(Self(date)),
            Err(err) => Err(err),
        }
    }

    /// Borrow the underlying validated calendar [`Date`].
    #[must_use]
    pub const fn date(&self) -> &Date {
        &self.0
    }

    /// Emit the on-card 6-digit `YYMMDD` wire form.
    #[must_use]
    pub fn to_mrz_yymmdd(&self) -> String {
        self.0.to_mrz_yymmdd()
    }
}

impl fmt::Display for MrzDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Document personalisation timestamp (DG12 tag `5F 55`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PersonalisationTime(DateTime);

impl PersonalisationTime {
    /// Parse the 14-digit `YYYYMMDDhhmmss` wire form.
    ///
    /// # Errors
    /// See [`DateTime::from_yyyymmddhhmmss`].
    pub fn from_yyyymmddhhmmss(bytes: [u8; YYYYMMDDHHMMSS_LEN]) -> Result<Self, Iso8601Error> {
        DateTime::from_yyyymmddhhmmss(bytes).map(Self)
    }

    /// Borrow the underlying validated [`DateTime`].
    #[must_use]
    pub const fn datetime(&self) -> &DateTime {
        &self.0
    }
}

impl fmt::Display for PersonalisationTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
