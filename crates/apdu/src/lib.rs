// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed ISO 7816-4 commands and the card transport port.
//!
//! Outgoing commands have exactly two ownership paths. Replay-safe public
//! commands are debuggable [`CommandApdu`] values built by typed
//! builders; credential-bearing commands are zeroizing, non-clonable
//! [`CredentialCommand`] values consumed exactly once by the transport.
//! Neither path accepts or exposes an unstructured byte blob, and the
//! [`CardTransport`] port carries only the typed forms.

/// The project version `YY.M.D.B`: the workspace version `YY.M.D`, the UTC
/// day the code last changed, and the build number `B` from this crate's
/// `build.rs` (`refineid-build-number`), the UTC time of day of the build as
/// hour * 100 + minute.
pub const BUILD_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    ".",
    env!("REFINEID_BUILD_NUMBER")
);

pub mod command;
pub mod continuation;
pub mod iso7816;
pub mod primitives;
pub mod status_word;
pub mod transport;

pub use command::{
    APDU_HEADER_LEN, ApduClass, CREDENTIAL_APDU_MAX, CREDENTIAL_BODY_MAX, CREDENTIAL_WIRE_MAX,
    CommandApdu, CommandDataError, CommandHeader, CredentialBody, CredentialBodyError,
    CredentialCommand, SHORT_APDU_DATA_MAX, UnvalidatedCredentialBlock,
};
pub use primitives::{Aid, AidError, FileId, Sfi, SfiError};
pub use status_word::{PinRetries, StatusWord};
pub use transport::{
    CardTransport, ResponseApdu, TransportErrorExt, TransportErrorKind, TransportOutcome,
};

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod build_version_tests;

#[cfg(test)]
mod public_contract_tests;
