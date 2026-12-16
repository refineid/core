// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{LOTL_SIGNER_DER, LOTL_SIGNER_SHA256};
use crate::test_util::{TestResult, check, check_true};
use refineid_digest::Sha256;

/// The embedded DER of each LOTL signer must hash to the pinned
/// fingerprint, and each must parse as a certificate. A mismatch
/// means somebody swapped a file in `trust-anchors/` without
/// updating the pin (or vice versa).
#[test]
fn lotl_signer_fingerprints_match_pins() -> TestResult {
    check(
        &LOTL_SIGNER_DER.len(),
        &LOTL_SIGNER_SHA256.len(),
        "LOTL_SIGNER_DER and LOTL_SIGNER_SHA256 must have the same length",
    )?;
    for ((label_der, der), (label_pin, pin)) in
        LOTL_SIGNER_DER.iter().zip(LOTL_SIGNER_SHA256.iter())
    {
        check(label_der, label_pin, "label order must match")?;
        check(
            &Sha256::of(der),
            pin,
            &format!("fingerprint mismatch for {label_der}"),
        )?;
        check_true(
            refineid_cms::x509::OwnedCert::from_der(der).is_ok(),
            &format!("{label_der} parses as a certificate"),
        )?;
    }
    Ok(())
}

/// The shipped directory holds the LOTL signers and nothing else:
/// every certificate the crate embeds from it is in the table.
#[test]
fn the_lotl_signers_are_the_only_shipped_certificates() -> TestResult {
    let mut shipped: Vec<String> =
        std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/trust-anchors"))?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_, std::io::Error>>()?;
    shipped.sort();
    let listed: Vec<String> = (1..=LOTL_SIGNER_DER.len())
        .map(|index| format!("eu-lotl-signer-{index}.der"))
        .collect();
    check(
        &shipped,
        &listed,
        "shipped certificates are the LOTL signers",
    )
}
