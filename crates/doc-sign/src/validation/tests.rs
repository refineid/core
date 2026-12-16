// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::ValidationMaterial;

#[test]
fn empty_material_is_recognised_as_empty() {
    const EMPTY_DER_SEQUENCE: &[u8] = &[0x30, 0x00];

    let mut material = ValidationMaterial::default();
    assert!(material.is_empty());
    assert_eq!(material.revocation_count(), 0);

    // A chain with no revocation answer is still material: it saves
    // a verifier a fetch, even though it does not on its own make
    // the signature checkable offline.
    material.certificates.push(EMPTY_DER_SEQUENCE.to_vec());
    assert!(!material.is_empty());
    assert_eq!(material.revocation_count(), 0);

    material.ocsp_responses.push(EMPTY_DER_SEQUENCE.to_vec());
    assert_eq!(material.revocation_count(), 1);
}
