// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{State, decode_status};

#[test]
fn a_zero_counter_cannot_confirm_a_departed_card() {
    let card = decode_status(true, State::PRESENT, 0).expect("present");
    assert_eq!(card.occupied_events().expect("occupied"), 0);
    let empty = decode_status(true, State::EMPTY, 0).expect("empty");
    assert!(!empty.card_present);
    assert!(empty.occupied_events().is_err());
}

#[test]
fn no_answer_or_ambiguous_status_is_not_an_empty_reader() {
    assert!(decode_status(false, State::UNAWARE, 0).is_err());
    for state in [
        State::UNKNOWN,
        State::UNAVAILABLE,
        State::CHANGED,
        State::PRESENT | State::EMPTY,
    ] {
        assert!(decode_status(true, state, 0).is_err());
    }
}
