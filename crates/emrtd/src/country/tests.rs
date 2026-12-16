// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{CountryError, IcaoCountry, IsoAlpha2};

#[test]
fn icao_maps_to_iso_alpha2_for_eu_states_and_legacy_germany() {
    assert_eq!(
        IcaoCountry::new("fin")
            .expect("FIN")
            .to_iso_alpha2()
            .as_ref()
            .map(IsoAlpha2::as_str),
        Some("FI")
    );
    assert_eq!(
        IcaoCountry::new("EST")
            .expect("EST")
            .to_iso_alpha2()
            .as_ref()
            .map(IsoAlpha2::as_str),
        Some("EE")
    );
    assert_eq!(
        IcaoCountry::new("D")
            .expect("D")
            .to_iso_alpha2()
            .as_ref()
            .map(IsoAlpha2::as_str),
        Some("DE")
    );
}

#[test]
fn invalid_codes_are_rejected() {
    assert_eq!(IcaoCountry::new(""), Err(CountryError::Empty));
    assert!(matches!(
        IcaoCountry::new("FINN"),
        Err(CountryError::WrongLength { .. })
    ));
    assert!(matches!(
        IsoAlpha2::new("F1"),
        Err(CountryError::NotAsciiLetter { .. })
    ));
}
