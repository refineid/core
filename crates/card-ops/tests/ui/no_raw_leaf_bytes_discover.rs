// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_apdu::{CardTransport, CommandApdu, CredentialCommand, TransportOutcome};
use refineid_card_ops::document::{IssuerPath, LeafSlot};

struct Stub;

impl CardTransport for Stub {
    type Error = &'static str;

    fn transmit(&mut self, _: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        Err("stub")
    }

    fn transmit_credential(&mut self, _: CredentialCommand) -> Result<TransportOutcome, Self::Error> {
        Err("stub")
    }
}

fn attempt(card: &mut Stub, raw_leaf: &[u8]) {
    // Unvalidated DER bytes cannot be passed where an admitted OwnedCert is required.
    let _ = IssuerPath::discover(card, raw_leaf, LeafSlot::Authentication, &[]);
}

fn main() {}
