// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_rapp::{CertificateFingerprint, IDENTITY_OFFER_GRACE_MS, PAIR_ID_SIZE};

use super::{CardSighting, LEGACY_WINDOWS_SIGHTING_MAGIC, decode_sighting, encode_sighting};
use crate::ids::PairId;

/// The wall-clock time the card is heard present in these tests.
const HEARD_AT_MS: u64 = 1_700_000_000_000;
/// A synthetic pairing identifier.
const FIRST_PAIR: PairId = PairId::from_array([0x11; PAIR_ID_SIZE]);
/// Synthetic certificate fingerprint for the observed card.
const OBSERVED_CARD: CertificateFingerprint =
    CertificateFingerprint::from_array(*b"the fingerprint of observed card");
/// A fingerprint no certificate here has.
const OTHER_CARD: CertificateFingerprint =
    CertificateFingerprint::from_array(*b"the fingerprint of another card.");

fn heard() -> CardSighting {
    CardSighting::new(OBSERVED_CARD, HEARD_AT_MS)
}

#[test]
fn a_sighting_lapses_when_the_grace_has_passed_and_not_before() {
    assert!(!heard().lapsed_at(HEARD_AT_MS));
    assert!(!heard().lapsed_at(HEARD_AT_MS + IDENTITY_OFFER_GRACE_MS - 1));
    assert!(heard().lapsed_at(HEARD_AT_MS + IDENTITY_OFFER_GRACE_MS));
    assert!(!heard().lapsed_at(HEARD_AT_MS - 1));
    assert!(!heard().lapsed_at(HEARD_AT_MS - IDENTITY_OFFER_GRACE_MS + 1));
    assert!(heard().lapsed_at(HEARD_AT_MS - IDENTITY_OFFER_GRACE_MS));
    assert_eq!(
        heard().offer_lapses_at_ms(),
        HEARD_AT_MS + IDENTITY_OFFER_GRACE_MS
    );
    assert!(heard().fingerprint() != OTHER_CARD);
}

#[test]
fn a_sighting_round_trips_and_accepts_legacy_windows_magic() {
    let encoded = encode_sighting(FIRST_PAIR, heard());
    assert_eq!(decode_sighting(&encoded), Ok((FIRST_PAIR, heard())));

    let mut legacy = LEGACY_WINDOWS_SIGHTING_MAGIC.to_vec();
    legacy.extend_from_slice(FIRST_PAIR.as_bytes());
    legacy.extend_from_slice(OBSERVED_CARD.as_bytes());
    legacy.extend_from_slice(&HEARD_AT_MS.to_be_bytes());
    assert_eq!(decode_sighting(&legacy), Ok((FIRST_PAIR, heard())));
}

#[test]
fn a_foreign_or_cut_sighting_does_not_decode() {
    assert!(decode_sighting(b"not a sighting").is_err());
    let encoded = encode_sighting(FIRST_PAIR, heard());
    let cut = encoded.get(..encoded.len() - 1).unwrap_or_default();
    assert!(decode_sighting(cut).is_err());
}
