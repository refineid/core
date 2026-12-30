// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PC/SC smart card adapter that implements [`ReaderBackend`] and
//! [`refineid_apdu::CardTransport`] over the cross-platform `pcsc` crate.
//!
//! Two ISO 7816 transport conventions live here rather than leaking up
//! into use cases:
//!
//! - **`SW=61xx` `GET RESPONSE` chaining.** The card signals "more
//!   bytes available, ask with `Le=xx`". The adapter loops until
//!   the chain terminates and surfaces a single concatenated
//!   body to the caller.
//! - **`SW=6Cxx` wrong-Le retry.** A typed read-only case-2
//!   command may be corrected and resent exactly once via
//!   [`refineid_apdu::CommandApdu::corrected_wrong_le`]. Credential-bearing commands
//!   treat `6Cxx` as terminal and never retry.
//!
//! Both paths are bounded so a pathological card cannot deadlock
//! the session: the correction permission is consumed by its one
//! use, and the `61xx` chain is bounded by progress plus the
//! `EXTENDED_RESPONSE_DATA_MAX_BYTES` ceiling.
//!
//! ATR and status snapshots are taken with `SCardGetStatusChange`
//! and `SCardStatus2` so the same handle can be reused across
//! many `transmit` calls without an `SCardReconnect`.
//!
//! Every card is connected in shared mode, and the access
//! capability a session is opened with decides what may travel
//! on it:
//!
//! - A [`ReaderAccessCap::Read`] session carries replay-safe
//!   commands only. [`DocumentSession::read_document`] keeps the public
//!   files of one document in a transaction. Otherwise each APDU runs in its own transaction
//!   (`SCardBeginTransaction`/`SCardEndTransaction` via the
//!   `pcsc` crate's `Card::transaction()`), so one command stream
//!   is atomic against concurrent peers. A credential command is
//!   refused on it.
//! - A [`ReaderAccessCap::PinSequence`] session carries a
//!   credential only inside [`PcscCard::pin_sequence`]: one PC/SC
//!   transaction spans the whole sequence (application selection,
//!   counter probe, VERIFY and the key operation), the transaction
//!   ends with a card reset so no verified state outlives it, and
//!   the handle is released. No other PC/SC client can interleave
//!   a command between the VERIFY and the operation it authorizes,
//!   or use the verified state afterwards.

#![forbid(unsafe_code)]

extern crate alloc;

pub mod acr1581;
mod adapter;
mod backend;
mod card;
mod reader;
mod transport;

pub use adapter::{CardInsertion, SmartCardAdapter};
pub use backend::{
    IfdVersion, PcscBackend, PresenceSignature, ReaderIdentity, ReaderStatus, presence_signature,
    reader_escape, wait_for_presence_change,
};
pub use card::{PcscCard, PcscError, establish_context};
pub use reader::{
    ReaderAccessCap, ReaderBackend, ReaderBackendOps, ReaderFilter, ReaderId, ReaderInfo,
    ReaderPickError, pick_observed_reader, pick_single_reader,
};
pub use transport::{DocumentSession, PcscReadCard, PcscTransactionCard};

pub(crate) use card::{connect, list_readers};
#[cfg(test)]
use card::{other_protocols_mask, pin_sequence_permitted, protocols_mask};
#[cfg(test)]
use refineid_apdu::TransportOutcome;
#[cfg(test)]
use transport::{
    EXTENDED_RESPONSE_DATA_MAX_BYTES, MAX_GET_RESPONSE_CHUNKS, SW1_BYTES_AVAILABLE, SW1_WRONG_LE,
    T0Transmitter, TransmitBreak, exchange_credential, exchange_plain, run_t0_exchange,
};

#[cfg(test)]
mod tests;
