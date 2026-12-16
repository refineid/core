// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use refineid_apdu::{
    CredentialBodyError, PinRetries, StatusWord, TransportErrorExt, TransportErrorKind,
    TransportOutcome,
};

pub(super) use refineid_auth::{AuthError, PinReferenceScheme, PinStatus, VerifyOutcome};

pub(super) use refineid_pkcs15::ChipSerial;

pub(super) use refineid_sign::SignError;

pub(super) use super::{AcceptedPin1, PinSafetyCache, PreviouslyRejectedPin};

pub(super) use crate::pin::PinBytes;

mod part_1;

mod part_2;

/// Retry count of a pristine FINEID PIN.
const RETRIES_PRISTINE: u8 = 5;

/// Retry count after one refused presentation.
const RETRIES_ONE_SPENT: u8 = 4;

const DECIMAL_DIGIT_RADIX: u8 = 10;

/// Uses of one held value in a row.
const REPEATED_USES: usize = 3;

/// The signing stage a scripted card refuses.
const REFUSED_STAGE: &str = "PSO:CDS";

/// Distinct synthetic card serials.
const CARD_A_SERIAL: &str = "CARD-A-FULL-SERIAL";

const CARD_B_SERIAL: &str = "CARD-B-FULL-SERIAL";

/// The reader's card insertion and removal count while the card
/// stays in it.
const READER_EVENTS: u32 = 4;

/// The count after the card left the reader and came back.
const READER_EVENTS_AFTER_RETURN: u32 = READER_EVENTS + 2;

/// The adapter-level failure a scripted link reports, of the kind it
/// names.
#[derive(Debug)]
struct ScriptedFault(TransportErrorKind);

impl TransportErrorExt for ScriptedFault {
    fn kind(&self) -> TransportErrorKind {
        self.0
    }
}

type VerifyAnswer = Result<VerifyOutcome, AuthError<ScriptedFault>>;

fn cache() -> PinSafetyCache {
    PinSafetyCache::new().expect("operating system random source is available")
}

fn serial(text: &str) -> ChipSerial {
    ChipSerial::new(text.to_owned())
}

fn random_digits() -> Vec<u8> {
    let mut digits = vec![0_u8; PinBytes::MAX_LENGTH];
    getrandom::fill(&mut digits).expect("operating system random source is available");
    for digit in &mut digits {
        *digit = b'0' + (*digit % DECIMAL_DIGIT_RADIX);
    }
    digits
}

fn pin_from(digits: &[u8]) -> PinBytes {
    PinBytes::new(digits.to_vec()).expect("random digits satisfy the PIN policy")
}

fn random_pin() -> PinBytes {
    pin_from(&random_digits())
}

fn remaining(count: u8) -> PinStatus {
    PinStatus::Remaining(
        PinRetries::from_nibble(count).expect("test retry count fits the status-word nibble"),
    )
}

fn pristine() -> PinStatus {
    remaining(RETRIES_PRISTINE)
}

fn holding(pin: PinBytes) -> PinSafetyCache {
    let mut cache = cache();
    cache
        .store_pin1(
            serial(CARD_A_SERIAL),
            READER_EVENTS,
            PinReferenceScheme::Citizen,
            pin,
        )
        .expect("a fresh PIN1 is not a rejected one");
    cache
}

fn accepted() -> VerifyAnswer {
    Ok(VerifyOutcome::Ok)
}

fn fault(kind: TransportErrorKind) -> ScriptedFault {
    ScriptedFault(kind)
}

const UNANSWERED_VERIFY_COUNT: usize = 5;
const CARD_LEFT_VERIFY_COUNT: usize = 4;

fn unanswered_verifies() -> [VerifyAnswer; UNANSWERED_VERIFY_COUNT] {
    [
        Err(AuthError::Transport(fault(TransportErrorKind::Backend))),
        Err(AuthError::Transport(fault(
            TransportErrorKind::TimeoutUnknownState,
        ))),
        Err(AuthError::Outcome(TransportOutcome::TimeoutUnknownState)),
        Err(AuthError::Outcome(TransportOutcome::CardReset)),
        Err(AuthError::Outcome(TransportOutcome::ProtocolDesync)),
    ]
}

fn card_left_verifies() -> [VerifyAnswer; CARD_LEFT_VERIFY_COUNT] {
    [
        Err(AuthError::Outcome(TransportOutcome::NoCard)),
        Err(AuthError::Outcome(TransportOutcome::ReaderRemoved)),
        Err(AuthError::Transport(fault(TransportErrorKind::NoCard))),
        Err(AuthError::Transport(fault(
            TransportErrorKind::ReaderRemoved,
        ))),
    ]
}

/// Check the held value out and have the card accept it.
fn accepted_held(cache: &mut PinSafetyCache) -> AcceptedPin1 {
    let checkout = cache
        .checkout_pin1(
            &serial(CARD_A_SERIAL),
            READER_EVENTS,
            PinReferenceScheme::Citizen,
            pristine(),
        )
        .expect("the held value is checked out");
    checkout
        .settle_verify(cache, &accepted())
        .expect("an accepted VERIFY leads to the operation")
}

fn completed(accepted: AcceptedPin1, cache: &mut PinSafetyCache) {
    accepted.settle_operation::<ScriptedFault>(cache, None);
}
