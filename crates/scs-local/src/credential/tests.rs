// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{FlooredCredential, PinFailure, PinStatus, ready};
use refineid_apdu::PinRetries;

#[test]
fn both_estonian_roles_protect_unreadable_blocked_and_last_attempts() {
    // A submission is allowed only if a rejection would leave a retry.
    const LAST_TRY: u8 = 1;
    let remaining = |n| PinStatus::Remaining(PinRetries::from_nibble(n).expect("retry count"));
    for role in [FlooredCredential::Pin1, FlooredCredential::Pin2] {
        assert_eq!(ready(role, PinStatus::Locked), Err(PinFailure::Blocked));
        assert_eq!(ready(role, remaining(0)), Err(PinFailure::Blocked));
        assert_eq!(ready(role, PinStatus::NoInfo), Err(PinFailure::Unavailable));
        assert!(matches!(
            ready(role, remaining(LAST_TRY)),
            Err(PinFailure::Protected(_))
        ));
        assert!(ready(role, remaining(LAST_TRY + 1)).is_ok());
        assert!(ready(role, PinStatus::Verified).is_ok());
    }
}
