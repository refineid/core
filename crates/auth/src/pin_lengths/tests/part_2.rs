// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use crate::manage::PinManageOps;

use super::{AuthError, FailingCard, PinReferenceScheme};

#[test]
fn a_failed_session_is_an_error_not_an_empty_listing() {
    let result = FailingCard.read_card_pin_lengths_with_scheme(PinReferenceScheme::Citizen);
    assert!(matches!(result, Err(AuthError::Transport(_))));
}
