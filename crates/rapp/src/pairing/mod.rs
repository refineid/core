// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Durable pairing records and the device-only persistence boundary.
//!
//! RAPP deliberately does not provide an in-memory default store. Platform
//! integrations must place the private key in device-only, non-backup secret
//! storage and make insertion/revocation atomic.

mod codec;
mod record;
#[cfg(test)]
mod tests;

const X25519_KEY_SIZE: usize = 32;

#[cfg(test)]
use super::{DisplayName, EndpointRole, GrantsHash, PairId, ProfileName};
#[cfg(test)]
use codec::LOCAL_STATIC_PRIVATE_KEY;

pub use codec::{
    PAIR_RECORD_FORMAT_VERSION, PairRecordCodecError, decode_pair_record, encode_pair_record,
};
pub use record::{EncodedPairRecord, PairRecord, PairRecordError, RecordStoreError};
