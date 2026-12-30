// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Signing with a card in this computer's reader.
//!
//! The one part of the service that needs PC/SC. The reader is picked
//! and the card session opened -- through PACE from the CAN on the
//! contactless interface -- the slot's certificate is read and the
//! document planned around it, the PIN is asked for and VERIFYed inside
//! one transaction that ends with a card reset, and the card's
//! signature is verified against that certificate before the document
//! is finished on the service's shared path.
//!
//! [`ReaderSignError`] names what fails here; what fails in the shared
//! part arrives as [`ReaderSignError::Document`].

mod commit;
mod discovery;
mod error;
mod flow;
mod session;

pub use self::error::ReaderSignError;
pub use self::flow::{CARD_CHANGED_DURING_PROMPT, SignOptions, sign, sign_local};
pub use self::session::SigningSession;

#[cfg(test)]
use super::{SignOutput, SignReport, SignSlot};
#[cfg(test)]
use crate::digest::Sha256;
#[cfg(test)]
use crate::identity::ChipSerial;
#[cfg(test)]
use refineid_apdu::status_word::StatusWord;
#[cfg(test)]
use refineid_auth::VerifyOutcome;
#[cfg(test)]
use refineid_cms::x509::EcCurve;
#[cfg(test)]
use refineid_pkcs15::CertSlot;
#[cfg(test)]
use refineid_sign::{KeyRef, SignError};

#[cfg(test)]
use self::commit::{commit_in_transaction, unlock_slot_key};
#[cfg(test)]
use self::discovery::{ensure_expected_serial, read_slot_certificate};
#[cfg(test)]
use self::error::sign_err_to_kind;
#[cfg(test)]
use self::session::prepare_on_card;

#[cfg(test)]
mod tests;
