// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! EF.CardAccess border: arbitrary bytes parse to the PACE suites the
//! crate implements or to a typed error, and the suite the handshake
//! would run is one of those listed.

#![no_main]

use refineid_pace::{CardAccess, UnvalidatedCardAccess};

libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    let Ok(card_access) = CardAccess::parse(UnvalidatedCardAccess::from_card_bytes(bytes.to_vec()))
    else {
        return;
    };
    for info in card_access.pace_infos() {
        let _ = (info.mapping(), info.domain(), info.domain().parameter_id());
    }
    if let Some(suite) = card_access.generic_mapping_suite() {
        assert!(card_access.pace_infos().contains(&suite));
    }
});
