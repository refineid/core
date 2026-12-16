// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{format_pairing_code, normalize_pairing_code, pairing_code_character};

/// Fullwidth digit nine (U+FF19), outside ASCII and therefore refused.
const FULLWIDTH_DIGIT_CODE: &str = "7KX4M\u{FF19}";

#[test]
fn a_typed_character_maps_to_its_code_character() {
    assert_eq!(pairing_code_character('k'), Some('K'));
    assert_eq!(pairing_code_character('l'), None);
    assert_eq!(pairing_code_character('O'), None);
    assert_eq!(pairing_code_character('U'), None);
    assert_eq!(pairing_code_character(' '), None);
    assert_eq!(pairing_code_character('ä'), None);
}

#[test]
fn normalization_follows_section_3_1() {
    assert_eq!(normalize_pairing_code("7kx4m9").as_deref(), Some("7KX4M9"));
    assert_eq!(
        normalize_pairing_code("7K X4-M9").as_deref(),
        Some("7KX4M9")
    );
    for excluded in ["7KX4MI", "7KX4Mi", "7KX4ML", "7KX4Ml", "7KX4MO", "7KX4Mo"] {
        assert_eq!(normalize_pairing_code(excluded), None, "{excluded}");
    }
    assert_eq!(normalize_pairing_code("7KX4MU"), None);
    assert_eq!(normalize_pairing_code("7KX4M"), None);
    assert_eq!(normalize_pairing_code("7KX4M99"), None);
    assert_eq!(normalize_pairing_code(FULLWIDTH_DIGIT_CODE), None);
}

#[test]
fn formatted_code_groups_in_pairs() {
    assert_eq!(format_pairing_code("7KX4M9"), "7K X4 M9");
}
