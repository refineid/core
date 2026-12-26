// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_apdu::{CardTransport, CommandApdu, CredentialCommand, FileId, TransportOutcome};
use refineid_card_ops::document::IssuerPath;
use refineid_cms::x509::OwnedCert;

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

fn attempt(card: &mut Stub, leaf: &OwnedCert, raw_fid: FileId) {
    // Raw FileId values cannot be passed where a nominal LeafSlot is required.
    let _ = IssuerPath::discover(card, leaf, raw_fid, &[]);
}

fn main() {}
