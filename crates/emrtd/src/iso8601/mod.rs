// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ISO 8601-1:2019 calendar date and timestamp storage plus ICAO 9303 eMRTD
//! wire-format parsers and role wrappers (`DateOfBirth`, `IssueDate`,
//! `MrzDate`, `PersonalisationTime`).

mod date;
mod datetime;
mod error;
mod roles;
mod wire;

pub use date::{Date, YEAR_MAX, YEAR_MIN};
pub use datetime::{DateTime, Iso8601, TimeOffset};
pub use error::Iso8601Error;
pub use roles::{DateOfBirth, IssueDate, MrzDate, PersonalisationTime};
pub use wire::{MRZ_YYMMDD_LEN, YYYYMMDD_LEN, YYYYMMDDHHMMSS_LEN};

#[cfg(test)]
mod tests;
