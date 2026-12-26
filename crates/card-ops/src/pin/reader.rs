// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local maintenance binds a command to the original insertion. A phone
//! offer is never a maintenance source, even for the same certificate.

use super::{
    ActivationCardContext, CardPinError, ContactlessSelection, PinManagementCardContext,
    prompt::Prompt, re_verify_session,
};
use crate::backend::{CardOpsBackend, PinSequenceTransport};
use core::fmt::{Debug, Display};
use refineid_apdu::TransportErrorExt;
use refineid_pcsc::{CardInsertion, ReaderAccessCap};
use refineid_pkcs15::{ChipSerial, Pkcs15Ops as _};
use refineid_remote::DocumentReader;

pub(super) fn confirm<B: CardOpsBackend>(
    backend: &B,
    insertion: &CardInsertion,
) -> Result<(), CardPinError> {
    if insertion.events_unchanged(backend).map_err(B::map_error)? {
        Ok(())
    } else {
        Err(CardPinError::CardSessionRevoked {
            reason: "card insertion changed".to_owned(),
        })
    }
}

pub(super) trait Selected {
    fn source(&self) -> &CardInsertion;
    fn prompt(&self) -> &Prompt;
}

impl Selected for PinManagementCardContext {
    fn source(&self) -> &CardInsertion {
        self.insertion()
    }
    fn prompt(&self) -> &Prompt {
        &self.session.prompt
    }
}

impl Selected for ActivationCardContext {
    fn source(&self) -> &CardInsertion {
        self.insertion()
    }
    fn prompt(&self) -> &Prompt {
        &self.session.prompt
    }
}

impl Selected for ContactlessSelection {
    fn prompt(&self) -> &Prompt {
        &self.prompt
    }
    fn source(&self) -> &CardInsertion {
        &self.insertion
    }
}

pub(super) trait Maintenance: Sized {
    type Selection: Selected;
    type Output;
    fn apply<E: Debug + Display + TransportErrorExt>(
        self,
        ctx: &Self::Selection,
        tx: &mut PinSequenceTransport<'_, E>,
        recheck: impl Fn() -> Result<(), CardPinError>,
    ) -> Result<Self::Output, CardPinError>;
}

struct MaintenanceReader<'a, B, M: Maintenance> {
    backend: &'a B,
    selected: &'a M::Selection,
}

impl<B: CardOpsBackend, M: Maintenance> DocumentReader for MaintenanceReader<'_, B, M> {
    type Request = M;
    type Output = M::Output;
    type Error = CardPinError;

    fn execute(&mut self, command: M) -> Result<Self::Output, Self::Error> {
        let insertion = self.selected.source();
        let _dispatch = self.selected.prompt().dispatch()?;
        self.backend
            .run_pin_sequence(insertion.reader(), |tx| {
                // Check after acquiring the exclusive transaction. Never retry
                // or turn a completed mutation into a stale-selection error.
                confirm(self.backend, insertion)?;
                command.apply(self.selected, tx, || confirm(self.backend, insertion))
            })
            .map_err(B::map_error)?
    }
}

pub(super) fn perform<B: CardOpsBackend, M: Maintenance>(
    backend: &B,
    selected: &M::Selection,
    command: M,
) -> Result<M::Output, CardPinError> {
    MaintenanceReader::<B, M> { backend, selected }
        .bind(command)
        .run()
}

// A read-only probe returns evidence for prompting. It cannot grant a write.
pub(super) struct Gate<'a, B> {
    pub(super) backend: &'a B,
    pub(super) source: &'a CardInsertion,
    pub(super) serial: &'a ChipSerial,
}

impl<B: CardOpsBackend> DocumentReader for Gate<'_, B> {
    type Request = ();
    type Output = B::Transport;
    type Error = CardPinError;

    fn execute(&mut self, _: Self::Request) -> Result<Self::Output, Self::Error> {
        let mut transport = self
            .backend
            .open_exclusive(self.source.reader(), ReaderAccessCap::Read)
            .map_err(B::map_error)?;
        confirm(self.backend, self.source)?;
        transport
            .select_pkcs15_application()
            .map_err(|e| CardPinError::Pkcs15Select(format!("{e}")))?;
        re_verify_session(&mut transport, self.serial)?;
        Ok(transport)
    }
}
