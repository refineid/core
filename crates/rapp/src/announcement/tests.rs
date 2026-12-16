// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{CardAnnouncement, INSTANCE_NAME_PREFIX, fresh_instance_name};
use crate::RandomUnavailable;

const RANDOM_FILL: u8 = 0xa5;

#[test]
fn a_fresh_name_is_the_prefix_and_eight_lowercase_digits() {
    let name = fresh_instance_name(|bytes| {
        bytes.fill(RANDOM_FILL);
        Ok(())
    })
    .expect("a name");
    let text = core::str::from_utf8(name.as_bytes()).expect("utf-8");
    let digits = text
        .strip_prefix(INSTANCE_NAME_PREFIX)
        .expect("the prefix leads");
    assert_eq!(digits, "a5a5a5a5");
    assert_eq!(
        fresh_instance_name(|_| Err(RandomUnavailable)),
        Err(RandomUnavailable)
    );
}

#[test]
fn a_card_back_after_card_unavailable_announces_once_while_serving() {
    let mut announcement = CardAnnouncement::new();
    assert!(!announcement.card_available(true), "nothing was closed");
    announcement.closed_with_card_unavailable();
    assert!(announcement.card_available(true));
    assert!(
        announcement.card_available(true),
        "owed until the registration is reported"
    );
    announcement.registered_fresh_instance();
    assert!(!announcement.card_available(true), "announced once");

    announcement.closed_with_card_unavailable();
    assert!(!announcement.card_available(false), "not serving");
    assert!(
        !announcement.card_available(true),
        "serving again registered afresh"
    );

    announcement.closed_with_card_unavailable();
    announcement.registered_fresh_instance();
    assert!(!announcement.card_available(true));
}
