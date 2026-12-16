// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed X.509 subject identity values and holder-line formatting.

mod free_text;
mod names;
mod peuin;
mod subject;

#[cfg(test)]
use free_text::{
    BIDI_EMBEDDINGS_AND_OVERRIDES, BIDI_ISOLATES, BYTE_ORDER_MARK, ZERO_WIDTH_AND_MARKS,
};
pub use free_text::{FREE_TEXT_MAX_BYTES, FreeTextError, NativeName, validate_free_text};
pub use names::{
    AdditionalName, CommonName, FirstName, GivenNamesText, OrganizationName, SecondName,
    SplitGivenNames, Surname,
};
pub use peuin::{PEUIN_LEN, Peuin, PeuinError};
pub use subject::{SubjectIdentity, holder_line};

#[cfg(test)]
mod tests;
