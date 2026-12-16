// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Command ownership paths.
//!
//! Outgoing commands have exactly two representations. Replay-safe public
//! commands use the debuggable [`CommandApdu`]; it is built through the
//! ISO 7816-4 case constructors or the typed builders in
//! [`crate::iso7816`], never from an opaque byte blob. Credential-bearing
//! commands use the separate [`CredentialCommand`]; it is zeroizing,
//! non-clonable, non-debuggable, and consumed by an at-most-once transport
//! operation.

mod apdu;
mod credential;

#[cfg(test)]
mod tests;

#[cfg(test)]
use credential::CREDENTIAL_WIRE_PREFIX;

pub use apdu::{
    APDU_HEADER_LEN, ApduClass, CommandApdu, CommandDataError, CommandHeader, SHORT_APDU_DATA_MAX,
};
pub(crate) use apdu::{LC_LEN, LE_LEN};
pub use credential::{
    CREDENTIAL_APDU_MAX, CREDENTIAL_BODY_MAX, CREDENTIAL_WIRE_MAX, CredentialBody,
    CredentialBodyError, CredentialCommand, UnvalidatedCredentialBlock,
};
