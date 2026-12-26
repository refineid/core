// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

// A host cannot manufacture local PIN change eligibility from PIN numbering.
fn main() {
    let _ = refineid_pkcs11::token::card_session::AcceptedFineid(
        refineid_auth::PinReferenceScheme::Citizen,
    );
}
