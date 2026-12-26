// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared card inspection, reader selection, PIN maintenance, and
//! transport-agnostic document issuer-path workflows for FINEID and Estonian
//! eID cards.
//!
//! With the default `pcsc` feature enabled, this crate layers OS-neutral
//! card-session binding, multi-card-safe reader discovery, counter-safe
//! contact and contactless (PACE) inspection, and transactional PIN change,
//! PUK unblock, and FINEID factory activation on top of `refineid-auth`,
//! `refineid-pkcs15`, `refineid-pace`, `refineid-pcsc`, `refineid-atr`, and
//! `refineid-cms`.
//!
//! With `--no-default-features` (without `pcsc`), platforms without PC/SC
//! still share transport-agnostic on-card issuer discovery in [`document`]
//! (`document::IssuerPath`, `document::LeafSlot`) over any
//! `refineid_apdu::CardTransport`.

#[cfg(feature = "pcsc")]
pub mod backend;
pub mod document;
#[cfg(feature = "pcsc")]
pub mod inspect;
#[cfg(feature = "pcsc")]
pub mod pin;
#[cfg(feature = "pcsc")]
pub mod reader_pick;

#[cfg(feature = "pcsc")]
pub use backend::{CardOpsBackend, CardSessionTransport, PinSequenceTransport};
#[cfg(feature = "pcsc")]
pub use inspect::{
    CardSnapshot, ContactlessSnapshot, activate_displayed, change_pin_displayed,
    contactless_lookup_atr, inspect, inspect_contactless, present_readers, unblock_pin_displayed,
};
#[cfg(feature = "pcsc")]
pub use pin::{
    ActivateOptions, ActivatePreflightOutcome, ActivateReport, ActivationCardContext,
    ActivationEvidence, ActivationInput, ActivationMode, ActivationTarget, BoundCardSession,
    CardPinError, ChangePinCredentials, ChangePinReport, ContactlessSelection, PIN2_CHANGE_NOTICE,
    PinActivation, PinManageSlot, PinManagementCardContext, QualifiedApplication,
    UnblockGateReport, UnblockPinReport, UnblockPinTarget, activate, change_org_pin_contactless,
    change_pin, change_pin_contactless_with_can, classify_card_for_activation, ensure_serial,
    establish_card_session, judge_activation, pin2_requires_change, probe_activation_gate,
    probe_change_gate, probe_unblock_gate, probe_unblock_gate_for_slot, re_verify_session,
    select_contactless, unblock_org_pin_contactless, unblock_pin, unblock_pin_contactless_with_can,
};
#[cfg(feature = "pcsc")]
pub use reader_pick::{
    CredentialIdentity, FineidReaderPick, enumerate_contactless_readers, enumerate_fineid_readers,
    identity_from_certificate, pick_contactless_reader, pick_fineid_reader,
};
#[cfg(feature = "pcsc")]
pub use refineid_pcsc::ReaderFilter;
pub use refineid_pkcs15::ChipSerial;
