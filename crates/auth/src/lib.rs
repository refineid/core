// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Reviewed FINEID and Estonian eID PIN role types and verification.
//!
//! Values crossing a trust boundary are deconstructed, validated once, and
//! reconstructed as types whose constructors preserve their invariants.
//! The verification chain consumes a validated PIN through a
//! crate-private path and ships it as a credential command, consumed
//! exactly once; the retry floor refuses a PIN 1 or PIN 2 attempt at one
//! try left or an unreadable counter and sends it otherwise, the card
//! answering for itself at zero or blocked, the one floor every surface
//! stops at.

pub mod activation;
pub mod credentials;
pub mod manage;
pub mod pace_channel;
pub mod pace_password;
pub mod pin_cache;
pub mod pin_lengths;
pub mod retry_risk;
pub mod verify;

pub use activation::{
    ActivationCode, ActivationInput, ActivationReport, ActivationScheme, CardActivationNeeds,
    CredentialHealthReport, CredentialPolicyCounters, PinChangeProbe, PinChangeRecord,
    UnblockingCounter, UsageCounter, parse_policy_counters, pin_awaits_activation,
    probe_pin_change_record_with_scheme, read_pin_change_record,
    read_pin_change_record_with_scheme, read_pin_policy_counters_with_scheme,
    read_puk_policy_counters_with_scheme, read_puk_status_from_container,
    read_puk_status_from_container_with_scheme,
};
pub use credentials::{
    CredentialInputError, CredentialRole, ESTONIAN_PIN2_MIN_LENGTH, Pin1, Pin2, Puk,
    UnvalidatedSecret,
};
pub use manage::{ManageOutcome, PinManageOps, classify_manage_sw};
pub use pace_channel::{
    ChannelProof, Pin1PaceChannel, Pin1PaceChannelOps, Pin2ChangeError, Pin2PaceChannel,
    Pin2PaceChannelOps, PukPaceChannel, PukPaceChannelOps, counter_after_unanswered,
    counter_after_verify, lowered_counter,
};
pub use pace_password::{PACE_PASSWORD_KEY_LEN, PacePasswordKey};
pub use pin_cache::PinSafetyCache;
pub use pin_lengths::{
    CardLengthSource, CardPinLengths, CredentialLengths, ListedLength, PinLengthRefusal,
};
pub use refineid_pkcs15::PasswordLengthRange;
pub use retry_risk::{
    FlooredCredential, PinRetryRisk, RetryFloorRefusal, check_retry_floor,
    check_retry_floor_with_scheme, pin1_status_permits_reusable_cache,
};
pub use verify::{
    AodPinParametersError, AuthError, CardPinParameters, HeldPin1Use, MAX_PADDED_PIN_BLOCK_LENGTH,
    PIN_STORED_LENGTH, PIN1_REFERENCE, PIN1_REFERENCE_ESTONIAN, PIN1_REFERENCE_ORGANIZATIONAL,
    PIN2_REFERENCE, PIN2_REFERENCE_ESTONIAN, PIN2_REFERENCE_ORGANIZATIONAL, PUK_REFERENCE,
    PUK_REFERENCE_ESTONIAN, PUK_REFERENCE_ORGANIZATIONAL, Pin1Role, Pin2Role, PinBlockEncoding,
    PinOps, PinPadByte, PinParameterRole, PinReferenceScheme, PinSlot, PinStatus, PukRole,
    VerifyOutcome, classify_pin_status_sw, classify_verify_sw,
};

#[cfg(test)]
mod public_contract_tests;
