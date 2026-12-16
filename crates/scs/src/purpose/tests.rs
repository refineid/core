// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::KeyAlgorithm;
use refineid_digest::HashAlg;

/// The composed names follow the Java convention.
#[test]
fn composed_names() {
    assert_eq!(
        KeyAlgorithm::Rsa.scs_name(HashAlg::Sha256),
        "SHA256withRSA".to_owned()
    );
    assert_eq!(
        KeyAlgorithm::Ecdsa.scs_name(HashAlg::Sha384),
        "SHA384withECDSA".to_owned()
    );
}
