// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card-session binding and PIN maintenance (`change-pin`, `unblock-pin`, and
//! FINEID factory `activate`) for FINEID and Estonian eID cards.
//!
//! Every credential-bearing operation:
//! - binds a physical card by its PKCS#15 [`refineid_pkcs15::ChipSerial`]
//!   before any secret is collected or transmitted,
//! - runs inside one exclusive transaction via
//!   [`crate::backend::CardOpsBackend::run_pin_sequence`] so verified state
//!   never outlives the sequence,
//! - re-verifies `EF.TokenInfo` inside the transaction before every modifying
//!   APDU so a card swap revokes the session before any credential leaves the
//!   host, and
//! - consumes typed non-`Clone`, `ZeroizeOnDrop` credentials by value so secret
//!   digits wipe on return.

mod activate;
mod activate_types;
mod contactless;
mod continuity;
mod error;
mod manage;
/// Preflight for callers already holding a local card transaction.
pub mod preflight;
mod prompt;
pub use prompt::{DisplayedMaintenance, MaintenanceEntry, Prompt as MaintenancePrompt};
mod reader;
mod session;
mod types;

pub use activate::{activate, probe_activation_gate};
pub use activate_types::{
    ActivateOptions, ActivatePreflightOutcome, ActivateReport, ActivationInput, ActivationMode,
    ActivationTarget,
};
pub use contactless::{
    ContactlessSelection, change_org_pin_contactless, change_pin_contactless_with_can,
    select_contactless, unblock_org_pin_contactless, unblock_pin_contactless_with_can,
};
pub use continuity::{ensure_serial, live_chip_serial, re_verify_session};
pub use error::CardPinError;
pub(crate) use error::auth_to_card_pin;
pub use manage::{
    ChangePinCredentials, ChangePinReport, UnblockGateReport, UnblockPinReport, UnblockPinTarget,
    change_pin, probe_change_gate, probe_unblock_gate, probe_unblock_gate_for_slot, unblock_pin,
};
pub use session::{
    ActivationCardContext, BoundCardSession, CardDetails, PinManagementCardContext,
    QualifiedApplication, classify_card_for_activation, establish_card_session,
};
pub(crate) use session::{
    restore_pkcs15_after_qualified_application, select_qualified_application_for_pin2,
};
pub use types::{
    ActivationEvidence, PIN2_CHANGE_NOTICE, PinActivation, PinManageSlot, judge_activation,
    pin2_requires_change,
};
pub(crate) use types::{activation_scheme_for_card, probe_pin_change_record};

#[cfg(test)]
pub(crate) mod tests;
