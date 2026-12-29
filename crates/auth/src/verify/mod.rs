// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! VERIFY PIN1 and PIN2 against a FINEID or Estonian eID card.
//!
//! On a citizen card the typed PIN digits are right-padded with the pad
//! byte to the slot's stored length; on an organization card they travel
//! bare at their typed length. The Estonian eID uses its own AOD
//! references on the same padded twelve-byte block as a citizen card.
//! Either way they are shipped as a credential command, consumed exactly
//! once by the transport. Because `Pin1` and `Pin2` are
//! validated at construction, no local re-check is needed and the slot
//! is fixed by the argument type, so a PIN2 can never be sent to the
//! PIN1 slot.
//!
//! The counter-safe status probe (`VERIFY` with an empty data field)
//! reads the retry state without decrementing any counter, per FINEID
//! S1 v4.2 section 4.1.2. Every VERIFY that carries a PIN sends that
//! probe first and applies the retry floor
//! ([`crate::retry_risk::check_retry_floor`]) to its answer: refused at
//! one try left or an unreadable counter; sent otherwise, the card
//! answering for itself at zero or blocked. The primitive enforces the
//! rule itself, so no caller can spend a try by mistake; a caller that
//! has already read the counter for a purpose of its own may apply the
//! same rule first, to refuse before it asks for the PIN.

mod exchange;
mod ops;
mod parameters;
mod scheme;

#[cfg(test)]
use refineid_apdu::CREDENTIAL_BODY_MAX;

pub use exchange::{
    AuthError, PinStatus, VerifyOutcome, classify_pin_status_sw, classify_verify_sw,
};
#[cfg(test)]
pub(crate) use exchange::{CREDENTIAL_BODY_SCRATCH, write_credential_blocks};
pub(crate) use exchange::{credential_exchange, credential_exchange_groups, verify_digits};
#[expect(
    unused_imports,
    reason = "preserve crate-visible paths for sibling module docs and callers"
)]
pub(crate) use exchange::{
    probe_status_word_for_reference, verify_under_floor, write_credential_groups,
};
pub use ops::{HeldPin1Use, PinOps};
pub use parameters::{
    AodPinParametersError, CardPinParameters, Pin1Role, Pin2Role, PinParameterRole, PukRole,
};
pub use scheme::{
    ESTONIAN_EID_PAD_OCTET, FINEID_PAD_OCTET, MAX_PADDED_PIN_BLOCK_LENGTH, PIN_STORED_LENGTH,
    PIN1_REFERENCE, PIN1_REFERENCE_ESTONIAN, PIN1_REFERENCE_ORGANIZATIONAL, PIN2_REFERENCE,
    PIN2_REFERENCE_ESTONIAN, PIN2_REFERENCE_ORGANIZATIONAL, PUK_REFERENCE, PUK_REFERENCE_ESTONIAN,
    PUK_REFERENCE_ORGANIZATIONAL, PinBlockEncoding, PinPadByte, PinReferenceScheme, PinSlot,
    VERIFY_INS, VERIFY_P1,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod profile_pad_tests;
