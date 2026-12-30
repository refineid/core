// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::validate_transport_name;

#[test]
fn transport_identifiers_use_the_same_ascii_limit_as_the_peer() {
    const PEER_NAME_LIMIT: usize = 255;
    const FIELD: &str = "candidate_id";
    let mut name = "a".repeat(PEER_NAME_LIMIT);
    assert!(validate_transport_name(&name, FIELD).is_ok());
    name.push('b');
    assert!(validate_transport_name(&name, FIELD).is_err());
    assert!(validate_transport_name("", FIELD).is_err());
    assert!(validate_transport_name("ab/c", FIELD).is_err());
}
