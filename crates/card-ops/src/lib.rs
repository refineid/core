// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared workstation card inspection, reader selection, and PIN maintenance
//! workflows for FINEID and Estonian eID cards.
//!
//! This crate layers OS-neutral card-session binding, multi-card-safe reader
//! discovery, counter-safe contact and contactless (PACE) inspection, and
//! transactional PIN change, PUK unblock, and FINEID factory activation on top
//! of `refineid-auth`, `refineid-pkcs15`, `refineid-pace`, `refineid-pcsc`,
//! `refineid-atr`, and `refineid-cms`.
//!
//! Every credential-bearing operation executes inside a single card
//! transaction via [`CardOpsBackend::run_pin_sequence`] (which on
//! [`refineid_pcsc::PcscBackend`] runs [`refineid_pcsc::PcscCard::pin_sequence`]
//! and resets the card on exit), re-verifies the bound [`ChipSerial`] before
//! sending any modifying APDU, and consumes typed non-`Clone`, `ZeroizeOnDrop`
//! credentials by value so secret digits drop and wipe on return.

pub mod backend;
pub mod document;
pub mod inspect;
pub mod pin;
pub mod reader_pick;

pub use backend::{CardOpsBackend, CardSessionTransport, PinSequenceTransport};
pub use inspect::{
    CardSnapshot, ContactlessSnapshot, activate_displayed, change_pin_displayed,
    contactless_lookup_atr, inspect, inspect_contactless, present_readers, unblock_pin_displayed,
};
pub use pin::{
    ActivateOptions, ActivatePreflightOutcome, ActivateReport, ActivationCardContext,
    ActivationEvidence, ActivationInput, ActivationMode, ActivationTarget, BoundCardSession,
    CardPinError, ChangePinCredentials, ChangePinReport, PIN2_CHANGE_NOTICE, PinActivation,
    PinManageSlot, PinManagementCardContext, QualifiedApplication, UnblockGateReport,
    UnblockPinReport, UnblockPinTarget, activate, change_org_pin_contactless, change_pin,
    change_pin_contactless_with_can, classify_card_for_activation, ensure_serial,
    establish_card_session, judge_activation, pin2_requires_change, probe_activation_gate,
    probe_change_gate, probe_unblock_gate, probe_unblock_gate_for_slot, re_verify_session,
    unblock_org_pin_contactless, unblock_pin, unblock_pin_contactless_with_can,
};
pub use reader_pick::{
    CredentialIdentity, FineidReaderPick, enumerate_contactless_readers, enumerate_fineid_readers,
    identity_from_certificate, pick_contactless_reader, pick_fineid_reader,
};
pub use refineid_pcsc::ReaderFilter;
pub use refineid_pkcs15::ChipSerial;
