// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Credential, DocumentKind, LocalDocumentReader, OnceLock, PcscBackend, Selection, SignPurpose,
};
use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CommandHeader, CredentialBody, CredentialCommand,
    TransportOutcome, UnvalidatedCredentialBlock,
};
use refineid_pcsc::PcscError;

struct CountTransmits(usize);

impl CardTransport for CountTransmits {
    type Error = PcscError;

    fn transmit(&mut self, _: &CommandApdu) -> Result<TransportOutcome, PcscError> {
        self.0 += 1;
        Ok(TransportOutcome::NoCard)
    }

    fn transmit_credential(&mut self, _: CredentialCommand) -> Result<TransportOutcome, PcscError> {
        self.0 += 1;
        Ok(TransportOutcome::NoCard)
    }
}

#[test]
fn cancellation_after_a_counter_probe_consumes_no_credential() -> Result<(), &'static str> {
    let mut block = UnvalidatedCredentialBlock::zeroed();
    block.set_filled(1);
    let command = CredentialCommand::assemble(
        CommandHeader {
            class: ApduClass::Plain,
            instruction: 0,
            p1: 0,
            p2: 0,
        },
        CredentialBody::from_block(block).map_err(|_| "fixture")?,
    );
    let mut tx = super::Authorized {
        card: CountTransmits(0),
        active: &|| false,
    };
    assert!(tx.transmit_credential(command).is_err());
    assert_eq!(tx.card.0, 0);
    Ok(())
}

use super::{PinFailure, take_pending};
use refineid_apdu::PinRetries;
use refineid_auth::VerifyOutcome;
use refineid_pcsc::{ReaderId, ReaderInfo, SmartCardAdapter};
use std::sync::Mutex;

#[test]
fn rejected_pin_and_blocked_pin_are_distinct() -> Result<(), &'static str> {
    for value in 0..=PinRetries::MAX {
        let retries_left = PinRetries::from_nibble(value).ok_or("retry count")?;
        let expected = if value == 0 {
            PinFailure::Blocked
        } else {
            PinFailure::Wrong(retries_left)
        };
        assert_eq!(
            PinFailure::card(VerifyOutcome::WrongPin { retries_left }),
            expected
        );
    }
    assert_eq!(PinFailure::card(VerifyOutcome::Locked), PinFailure::Blocked);
    Ok(())
}

#[test]
fn pending_selection_is_single_use_and_reinsertion_changes_identity() -> Result<(), &'static str> {
    let pending = Mutex::new(None);
    let mut slots = SmartCardAdapter::default();
    let card = ReaderInfo {
        id: ReaderId::new("Contact".into()),
        card_present: true,
        card_mute: false,
        card_events: 1,
    };
    slots.observe(core::slice::from_ref(&card));
    let before = slots
        .insertion(&card.id)
        .ok_or("missing insertion")?
        .clone();
    let begin = || -> Result<(), &'static str> {
        *pending.lock().map_err(|_| "poisoned")? = Some(before.clone());
        Ok(())
    };
    begin()?;
    assert_eq!(take_pending(&pending).as_ref(), Some(&before));
    assert!(take_pending(&pending).is_none());
    begin()?;
    slots.observe(&[]);
    slots.observe(core::slice::from_ref(&card));
    assert_ne!(take_pending(&pending).as_ref(), slots.insertion(&card.id));
    Ok(())
}

#[test]
#[ignore = "requires one activated EstEID 2025 card in a contact reader"]
fn estonian_contact_selection() {
    let mut reader = LocalDocumentReader::new(PcscBackend);
    let registry = reader.refresh().expect("PC/SC inventory");
    let [document] = registry.documents() else {
        panic!("expected one document")
    };
    assert_eq!(document.kind(), DocumentKind::EstonianId2025);
    assert!(registry.authenticate(document).is_some());
    let (auth, _) = Selection::discover(
        &mut reader,
        SignPurpose::Authentication,
        &|| true,
        &OnceLock::new(),
    )
    .expect("PIN1 key");
    let (sign, _) = Selection::discover(
        &mut reader,
        SignPurpose::Qualified,
        &|| true,
        &OnceLock::new(),
    )
    .expect("PIN2 key");
    assert!(matches!(auth.credential, Credential::Authentication { .. }));
    assert!(matches!(sign.credential, Credential::Qualified { .. }));
    assert!(auth.insertion == sign.insertion && auth.leaf != sign.leaf);
}
