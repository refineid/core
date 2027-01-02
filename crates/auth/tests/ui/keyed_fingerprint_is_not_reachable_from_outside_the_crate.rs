// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_auth::CachedPin;
use refineid_auth::credentials::CachedPin as CredentialsCachedPin;
use refineid_auth::{Pin1, Pin2};

const HMAC_SHA256_KEY_LEN: usize = 32;

fn probe(pin1: &Pin1, pin2: &Pin2, key: &[u8; HMAC_SHA256_KEY_LEN]) {
    let _ = pin1.keyed_fingerprint(b"", key);
    let _ = pin2.keyed_fingerprint(b"", key);
}

fn main() {}
