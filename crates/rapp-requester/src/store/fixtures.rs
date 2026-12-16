// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_rapp::{
    DisplayName, EndpointRole, PairRecord, ProfileName, compute_grants_hash,
    generate_pair_key_material,
};

use super::PairingRecord;
use crate::ids::PairId;

/// When the fixtures' pairings were made.
pub(crate) const CREATED_AT_MS: u64 = 1_700_000_000_000;

/// The name of the phone every fixture is paired with.
pub(crate) const PHONE_NAME: &str = "Alpha Phone";
/// The platform of the phone every fixture is paired with.
pub(crate) const PHONE_PLATFORM: &str = "iOS";

/// The phone's display name.
pub(crate) fn phone_name() -> DisplayName {
    DisplayName::parse(PHONE_NAME.to_owned()).expect("a valid name")
}

/// A confirmed requester record of `pair_id` granting `profiles`, with
/// fresh keys.
pub(crate) fn pair_record(pair_id: PairId, profiles: Vec<ProfileName>) -> PairRecord {
    let local = generate_pair_key_material().expect("local keys");
    let peer = generate_pair_key_material().expect("peer keys");
    let grants_hash = compute_grants_hash(&profiles).expect("grants hash");
    local
        .with_private_key(|private| {
            PairRecord::new(
                pair_id,
                EndpointRole::Requester,
                *private,
                *local.public_key(),
                *peer.public_key(),
                grants_hash,
                profiles,
                phone_name(),
                CREATED_AT_MS,
            )
        })
        .expect("a valid record")
}

/// A usable record of `pair_id` granting card status.
pub(crate) fn record(pair_id: PairId) -> PairingRecord {
    PairingRecord::new(
        pair_record(pair_id, vec![ProfileName::CardStatus]),
        PHONE_PLATFORM.to_owned(),
    )
    .expect("a requester record")
}
