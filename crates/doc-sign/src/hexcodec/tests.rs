// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::Hex;

#[test]
fn hex_encode_empty() {
    assert_eq!(Hex::encode(&[]), "");
}

#[test]
fn hex_encode_bytes() {
    assert_eq!(Hex::encode(&[0x00, 0x01, 0x0a, 0x0f, 0xff]), "00010a0fff");
}
